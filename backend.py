"""FastFIDO: opt-in direct USB FIDO2 experiment for Windows.

Run interactively as the same Windows user with elevation, manually or at
logon. No service, network socket, PIN/token cache, or credential changes.
"""
import argparse
import base64
import ctypes
from ctypes import wintypes
import hashlib
import io
import ipaddress
import json
import os
import queue
import re
import sys
from concurrent.futures import Future
from pathlib import Path
import struct
import threading
import time
import tkinter as tk
import unicodedata
from functools import lru_cache
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils
from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction
from fido2.ctap2 import Ctap2, ClientPin
from fido2.hid import CtapHidDevice
from fido2.rpid import suffixes, verify_rp_id
import pywintypes
import win32api
import win32file
import win32pipe
import win32security

MAX_MESSAGE = 1024 * 1024
DEADLINE = 60
AGENT_INSTANCES = 8
AGENT_IDLE_TIMEOUT = 300
AGENT_MAX_MESSAGE = 256 * 1024
BITWARDEN_EXTENSION_ORIGIN = "chrome-extension://nngceckbapebfimnlniiiahkandclblb"
BITWARDEN_RP_ID = "vault.bitwarden.com"
KERNEL = ctypes.WinDLL("kernel32", use_last_error=True)
KERNEL.GetNamedPipeClientProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
KERNEL.GetNamedPipeClientProcessId.restype = wintypes.BOOL
KERNEL.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
KERNEL.OpenProcess.restype = wintypes.HANDLE
KERNEL.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD,
	wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
KERNEL.QueryFullProcessImageNameW.restype = wintypes.BOOL
KERNEL.CloseHandle.argtypes = [wintypes.HANDLE]
KERNEL.CloseHandle.restype = wintypes.BOOL
KERNEL.PeekNamedPipe.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
	ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
KERNEL.PeekNamedPipe.restype = wintypes.BOOL
USER = ctypes.WinDLL("user32", use_last_error=True)
USER.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
USER.GetAncestor.restype = wintypes.HWND
USER.GetForegroundWindow.argtypes = []
USER.GetForegroundWindow.restype = wintypes.HWND
USER.SetForegroundWindow.argtypes = [wintypes.HWND]
USER.SetForegroundWindow.restype = wintypes.BOOL


class Rejected(Exception):
	pass


def require(condition, message):
	if not condition:
		raise Rejected(message)


def read_exact(stream, count):
	data = stream.read(count)
	require(len(data) == count, "Truncated input")
	return data


def ssh_string(stream, limit=65536):
	count, = struct.unpack(">I", read_exact(stream, 4))
	require(count <= limit, "Oversized SSH field")
	return read_exact(stream, count)


def ssh_key(path):
	lines = Path(path).read_text(encoding="ascii").splitlines()
	require(lines[0] == "-----BEGIN OPENSSH PRIVATE KEY-----" and
		lines[-1] == "-----END OPENSSH PRIVATE KEY-----", "Expected an OpenSSH key file")
	stream = io.BytesIO(base64.b64decode("".join(lines[1:-1]), validate=True))
	require(read_exact(stream, 15) == b"openssh-key-v1\0", "Invalid key format")
	require(ssh_string(stream) == b"none" and ssh_string(stream) == b"none",
		"Encrypted SSH key files are not supported")
	ssh_string(stream)
	require(read_exact(stream, 4) == b"\0\0\0\1", "Expected one SSH key")
	public_blob = ssh_string(stream)
	stream = io.BytesIO(ssh_string(stream))
	require(read_exact(stream, 4) == read_exact(stream, 4), "Invalid SSH check values")
	kind = ssh_string(stream)
	if kind == b"sk-ssh-ed25519@openssh.com":
		alg = 1
		public_key = ed25519.Ed25519PublicKey.from_public_bytes(ssh_string(stream, 32))
	elif kind == b"sk-ecdsa-sha2-nistp256@openssh.com":
		alg = 0
		require(ssh_string(stream) == b"nistp256", "Unsupported EC curve")
		public_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ssh_string(stream, 65))
	else:
		raise Rejected("Expected a hardware-backed OpenSSH SK key")
	rp = ssh_string(stream, 1024)
	require(rp.startswith(b"ssh:") and rp.isascii() and all(32 <= c < 127 for c in rp),
		"Invalid SSH application")
	read_exact(stream, 1)
	handle = ssh_string(stream, 4096)
	require(bool(handle), "Empty credential handle")
	public = io.BytesIO(public_blob)
	require(ssh_string(public) == kind, "Public and private SSH key types differ")
	if alg == 1:
		listed = ed25519.Ed25519PublicKey.from_public_bytes(ssh_string(public, 32))
		require(listed.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) ==
			public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw), "SSH public key mismatch")
	else:
		require(ssh_string(public) == b"nistp256", "Invalid public key curve")
		listed = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ssh_string(public, 65))
		require(listed.public_numbers() == public_key.public_numbers(), "SSH public key mismatch")
	require(ssh_string(public, 1024) == rp and not public.read(1), "SSH public application mismatch")
	return alg, kind, rp, handle, public_key, public_blob


def validate_ssh_packet(data, kind, public_blob):
	stream = io.BytesIO(data)
	require(16 <= len(ssh_string(stream, 128)) <= 128, "Invalid SSH session identifier")
	require(read_exact(stream, 1) == b"\x32", "Only SSH user authentication is supported")
	user = ssh_string(stream, 256)
	require(bool(user) and all(32 <= c < 127 for c in user), "Invalid SSH username")
	require(ssh_string(stream) == b"ssh-connection", "Unsupported SSH service")
	method = ssh_string(stream)
	require(method in (b"publickey", b"publickey-hostbound-v00@openssh.com"), "Unsupported SSH method")
	require(read_exact(stream, 1) == b"\1", "Not an SSH signing request")
	require(ssh_string(stream) == kind and ssh_string(stream) == public_blob,
		"SSH authentication key does not match configured key")
	if method == b"publickey-hostbound-v00@openssh.com":
		require(bool(ssh_string(stream)), "Missing SSH host key")
	require(not stream.read(1), "Unexpected SSH data")
	return user.decode("ascii")


def json_bytes(value):
	return json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def pipe_read(pipe, count, idle_timeout=3):
	result = bytearray()
	deadline = time.monotonic() + idle_timeout
	available = wintypes.DWORD()
	while len(result) < count:
		require(time.monotonic() < deadline, "Incomplete request")
		require(KERNEL.PeekNamedPipe(int(pipe), None, 0, None, ctypes.byref(available), None),
			"Disconnected pipe")
		if not available.value:
			time.sleep(0.005 if idle_timeout == 3 or result else 0.025)
			continue
		if not result:
			deadline = time.monotonic() + 3
		_, part = win32file.ReadFile(pipe, min(available.value, count - len(result)))
		require(bool(part), "Disconnected pipe")
		result.extend(part)
	return bytes(result)


def pipe_write(pipe, data, byte_order="<"):
	require(0 < len(data) <= MAX_MESSAGE, "Invalid response length")
	payload = struct.pack(byte_order + "I", len(data)) + data
	_, written = win32file.WriteFile(pipe, payload)
	require(written == len(payload), "Incomplete pipe write")


def client_image(pipe):
	pid = wintypes.ULONG()
	require(KERNEL.GetNamedPipeClientProcessId(int(pipe), ctypes.byref(pid)), "Unknown client")
	process = KERNEL.OpenProcess(0x1000, False, pid.value)
	require(bool(process), "Cannot query client process")
	try:
		path = ctypes.create_unicode_buffer(32768)
		length = wintypes.DWORD(len(path))
		require(KERNEL.QueryFullProcessImageNameW(process, 0, path, ctypes.byref(length)),
			"Cannot identify client executable")
		return os.path.normcase(os.path.abspath(path.value))
	finally:
		KERNEL.CloseHandle(process)


def watch_connection(pipe, cancel, done):
	end = time.monotonic() + DEADLINE
	while not done.wait(0.05):
		if time.monotonic() >= end or not KERNEL.PeekNamedPipe(int(pipe), None, 0, None, None, None):
			cancel.set()
			return


class AuthenticationUI:
	"""Keep Tk on the main thread while the authenticator performs blocking I/O."""
	def __init__(self, root, pin_auto_submit_length):
		self.root = root
		self.pin_auto_submit_length = pin_auto_submit_length
		self.calls = queue.Queue()
		self.jobs = queue.Queue()

	def call(self, function, *args):
		future = Future()
		self.calls.put((future, function, args))
		return future.result()

	def submit(self, function, *args):
		# Pipe listeners are not UI threads. All hardware operations are
		# serialized through this queue, including browser authentication.
		future = Future()
		self.jobs.put((future, function, args))
		return future.result()

	def serve(self):
		while True:
			self.root.update()
			try:
				future, function, arguments = self.jobs.get(timeout=0.01)
			except queue.Empty:
				continue
			try:
				future.set_result(self.run(function, *arguments))
			except Exception as error:
				future.set_exception(error)

	def run(self, function, *args):
		result = Future()

		def work():
			try:
				result.set_result(function(self, *args))
			except BaseException as error:
				result.set_exception(error)

		worker = threading.Thread(target=work, daemon=True)
		worker.start()
		while not result.done():
			self.root.update()
			try:
				future, callback, arguments = self.calls.get(timeout=0.01)
			except queue.Empty:
				continue
			try:
				future.set_result(callback(*arguments))
			except BaseException as error:
				future.set_exception(error)
		worker.join()
		return result.result()


def fingerprint_icon(parent):
	canvas = tk.Canvas(parent, width=42, height=42, highlightthickness=0,
		borderwidth=0, background=parent.cget("background"))
	# Draw a small fingerprint at runtime; no external image or font needed.
	for points in (
		(3, 15, 6, 7, 15, 3, 23, 2, 32, 5, 38, 12),
		(2, 25, 4, 17, 10, 10, 19, 7, 28, 9, 35, 15, 39, 24),
		(5, 33, 9, 26, 9, 19, 14, 14, 22, 12, 29, 15, 33, 21, 34, 31),
		(10, 38, 15, 31, 16, 23, 17, 18, 23, 18, 27, 22, 28, 29, 25, 39),
		(17, 40, 21, 33, 22, 26),
		(32, 38, 38, 32),
	):
		canvas.create_line(*points, fill="#3876ae", width=2.2, smooth=True,
			capstyle="round", joinstyle="round")
	return canvas


class AuthenticationWindow:
	def __init__(self, root, context, cancel, pin_auto_submit_length):
		self.root = root
		self.cancel = cancel
		self.pin_auto_submit_length = pin_auto_submit_length
		self.auto_submit_job = None
		self.pin = None
		self.waiting = True
		self.finished = tk.BooleanVar(master=root, value=False)
		self.cancel_job = None
		self.focus_job = None
		self.focus_retries = 0
		self.initial_focus_pending = True
		self.window = window = tk.Toplevel(root)
		window.withdraw()
		window.title("FastFIDO - YubiKey")
		window.attributes("-topmost", True)
		window.resizable(False, False)
		window.columnconfigure(0, weight=1)
		header = tk.Frame(window)
		header.grid(row=0, column=0, columnspan=2, sticky="ew", padx=18, pady=(14, 0))
		header.columnconfigure(1, weight=1)
		fingerprint_icon(header).grid(row=0, column=0, sticky="nw", padx=(0, 12))
		tk.Label(header, text=context, justify="left", anchor="w", wraplength=390,
			font=("Segoe UI", 12, "bold")).grid(row=0, column=1, sticky="ew")
		self.status = tk.Label(window, text="Enter PIN", anchor="w")
		self.status.grid(row=2, column=0, columnspan=2, sticky="ew", padx=18, pady=(8, 8))
		self.entry = tk.Entry(window, show="*", exportselection=False, font=("Segoe UI", 13), width=34)
		if self.pin_auto_submit_length:
			self.entry.configure(validate="key",
				validatecommand=(window.register(self.pin_changed), "%P"))
		self.entry.grid(row=3, column=0, columnspan=2, sticky="ew", padx=18, pady=(0, 10))
		self.touch_label = tk.Label(window, text="Touch your YubiKey", font=("Segoe UI", 13), anchor="w")
		self.touch_label.grid(row=3, column=0, columnspan=2, sticky="ew", padx=18, pady=(0, 10))
		self.touch_label.grid_remove()
		for sequence in ("<Control-c>", "<Control-x>", "<Control-Insert>", "<Shift-Delete>"):
			self.entry.bind(sequence, lambda event: "break")
		tk.Button(window, text="Cancel", width=12, command=self.cancel_request).grid(
			row=4, column=0, padx=18, pady=(0, 16), sticky="e")
		self.verify = tk.Button(window, text="Verify PIN", width=12, command=self.submit)
		self.verify.grid(row=4, column=1, padx=(0, 18), pady=(0, 16), sticky="w")
		window.protocol("WM_DELETE_WINDOW", self.cancel_request)
		window.bind("<Return>", self.submit)
		window.bind("<Escape>", lambda event: self.cancel_request())
		window.bind("<ButtonPress>", self.stop_focus_retry, add="+")
		window.bind("<KeyPress>", self.stop_focus_retry, add="+")
		window.bind("<FocusIn>", self.on_focus_in, add="+")
		window.update_idletasks()
		width, height = window.winfo_reqwidth(), window.winfo_reqheight()
		x = max(0, (window.winfo_screenwidth()-width)//2)
		y = max(0, (window.winfo_screenheight()-height)//2)
		window.geometry(f"{width}x{height}+{x}+{y}")

	def stop_focus_retry(self, event=None):
		if self.focus_job is not None:
			self.window.after_cancel(self.focus_job)
			self.focus_job = None
		self.focus_retries = 0
		self.initial_focus_pending = False

	def on_focus_in(self, event):
		# If Windows activates the dialog asynchronously (or the user clicks
		# its title bar), place the caret in the entry on first activation.
		if event.widget is self.window and self.waiting and self.initial_focus_pending:
			self.entry.focus_set()

	def focus_pin(self):
		if not self.waiting or self.cancel.is_set() or not self.initial_focus_pending:
			return False
		# Tk's window ID can refer to a child of the native wrapper window.
		hwnd = USER.GetAncestor(self.window.winfo_id(), 2) or self.window.winfo_id()
		if USER.GetForegroundWindow() != hwnd:
			USER.SetForegroundWindow(hwnd)
		if USER.GetForegroundWindow() != hwnd:
			# Set Tk's intended focus without trying to capture keys from a
			# different foreground application.
			self.entry.focus_set()
			return False
		if self.window.focus_get() != self.entry:
			self.entry.focus_force()
		return self.window.focus_get() == self.entry

	def retry_focus(self):
		self.focus_job = None
		if not self.waiting or self.cancel.is_set() or not self.initial_focus_pending:
			return
		if self.focus_pin():
			self.focus_retries = 0
		elif self.focus_retries > 0:
			self.focus_retries -= 1
			self.focus_job = self.window.after(60, self.retry_focus)

	def request_pin(self):
		if self.cancel.is_set():
			return None
		self.entry.focus_set()
		self.window.deiconify()
		self.window.update_idletasks()
		if not self.window.winfo_viewable():
			self.window.wait_visibility()
		self.window.lift()
		self.focus_pin()
		# The native client grants foreground permission when it can. Recheck
		# after activation settles, without retrying indefinitely or stealing
		# focus after the user has started interacting with the dialog.
		self.focus_retries = 7
		self.focus_job = self.window.after(25, self.retry_focus)
		self.check_cancel()
		if self.waiting:
			self.window.wait_variable(self.finished)
		pin = self.pin
		self.pin = None
		return pin

	def pin_changed(self, proposed):
		if (self.waiting and not self.cancel.is_set() and self.auto_submit_job is None
				and len(proposed) == self.pin_auto_submit_length):
			# Let Tk finish the edit before reading or clearing the entry.
			self.auto_submit_job = self.window.after_idle(self.auto_submit)
		return True

	def auto_submit(self):
		self.auto_submit_job = None
		if (self.waiting and not self.cancel.is_set()
				and len(self.entry.get()) == self.pin_auto_submit_length):
			self.submit()

	def submit(self, event=None):
		if not self.waiting or self.cancel.is_set():
			return
		pin = self.entry.get()
		if not 4 <= len(pin.encode("utf-8")) <= 63:
			self.status.configure(text="Enter a valid YubiKey PIN.")
			return
		self.pin = pin
		self.waiting = False
		self.stop_focus_retry()
		self.entry.delete(0, "end")
		self.entry.configure(state="disabled")
		self.verify.configure(state="disabled")
		self.status.configure(text="Verifying PIN...")
		self.finished.set(True)
		self.window.update_idletasks()

	def show_touch(self):
		if self.cancel.is_set():
			return
		self.status.configure(text="")
		self.entry.grid_remove()
		self.touch_label.grid()
		self.verify.grid_remove()
		self.window.update_idletasks()

	def cancel_request(self):
		self.cancel.set()
		self.stop_focus_retry()
		self.pin = None
		if self.waiting:
			self.waiting = False
			self.entry.delete(0, "end")
			self.entry.configure(state="disabled")
			self.finished.set(True)
		self.verify.configure(state="disabled")
		self.status.configure(text="Canceling...")
		self.touch_label.configure(text="")

	def check_cancel(self):
		self.cancel_job = None
		if self.cancel.is_set():
			self.cancel_request()
		else:
			self.cancel_job = self.window.after(50, self.check_cancel)

	def close(self):
		for job in (self.cancel_job, self.focus_job, self.auto_submit_job):
			if job is not None:
				self.window.after_cancel(job)
		self.pin = None
		if self.waiting:
			self.entry.delete(0, "end")
		# Drop the Tk variable on the UI thread, not when the worker releases
		# its last reference to this window.
		del self.finished
		self.window.destroy()


class Interaction(UserInteraction):
	def __init__(self, ui, context, cancel):
		self.ui = ui
		self.context = context
		self.cancel = cancel
		self.attempted = False
		self.approved = False
		self.dialog = None

	def request_pin(self, permissions, rp_id):
		if self.attempted or self.cancel.is_set():
			return None
		self.attempted = True
		self.dialog = self.ui.call(AuthenticationWindow, self.ui.root, self.context, self.cancel,
			self.ui.pin_auto_submit_length)
		pin = self.ui.call(self.dialog.request_pin)
		self.approved = bool(pin)
		return pin

	def request_uv(self, permissions, rp_id):
		return False

	def prompt_up(self):
		if self.approved and self.dialog:
			self.ui.call(self.dialog.show_touch)

	def close(self):
		if self.dialog:
			self.ui.call(self.dialog.close)
			self.dialog = None


def one_yubikey():
	devices = list(CtapHidDevice.list_devices())
	if len(devices) != 1 or "YubiKey" not in (devices[0].product_name or ""):
		for device in devices:
			device.close()
		raise Rejected("Connect exactly one YubiKey FIDO device")
	return devices[0]


def ssh_pack(value):
	return struct.pack(">I", len(value)) + value


def ssh_mpint(value):
	require(value > 0, "Invalid ECDSA signature integer")
	raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
	if raw[0] & 0x80:
		raw = b"\0" + raw
	return ssh_pack(raw)


def ssh_signature(kind, signature, flags, counter):
	if kind == b"sk-ssh-ed25519@openssh.com":
		require(len(signature) == 64, "Invalid Ed25519 signature length")
	elif kind == b"sk-ecdsa-sha2-nistp256@openssh.com":
		r, s = utils.decode_dss_signature(signature)
		signature = ssh_mpint(r) + ssh_mpint(s)
	else:
		raise Rejected("Unsupported SSH signature algorithm")
	return ssh_pack(kind) + ssh_pack(signature) + struct.pack(">BI", flags, counter)


def ssh_context(data, kind, public_blob):
	# pam_rssh's default challenge is 32 random bytes. This shape alone
	# does not prove it came from sudo; do not claim a verified purpose.
	if len(data) == 32:
		return "SSH challenge\nApprove only if expected"
	return f"SSH: {validate_ssh_packet(data, kind, public_blob)}"


def agent_request(payload, configured_key, sign):
	# Standard SSH agent protocol (RFC 9987). Only list and sign are
	# implemented. No dynamic key changes, lock bypass, or extensions.
	require(bool(payload), "Empty agent request")
	if payload == b"\x0b":
		if configured_key is None:
			return b"\x0c" + struct.pack(">I", 0)
		return b"\x0c" + struct.pack(">I", 1) + ssh_pack(configured_key[5]) + ssh_pack(b"FastFIDO YubiKey")
	if payload[0] == 27:
		# Session binding and destination constraints are not implemented.
		# OpenSSH 9.5 continues with ordinary unconstrained agent forwarding.
		return b"\x1c"
	if payload[0] != 13:
		return b"\x05"
	require(configured_key is not None, "SSH disabled")
	stream = io.BytesIO(payload[1:])
	blob = ssh_string(stream)
	data = ssh_string(stream)
	flags, = struct.unpack(">I", read_exact(stream, 4))
	require(flags == 0 and not stream.read(1), "Invalid SSH agent signing flags or trailing data")
	require(blob == configured_key[5], "SSH credential not configured")
	context = ssh_context(data, configured_key[1], blob)
	return b"\x0e" + ssh_pack(sign(data, context))


def ssh_sign(ui, data, context, configured_key, cancel):
	require(not cancel.is_set(), "Canceled")
	alg, kind, app, handle, pub, public_blob = configured_key
	start = time.perf_counter()
	device = one_yubikey()
	dialog = None
	try:
		ctap = Ctap2(device)
		client = ClientPin(ctap)
		dialog = ui.call(AuthenticationWindow, ui.root, context, cancel, ui.pin_auto_submit_length)
		print(f"SSH PIN dialog prepared: {(time.perf_counter()-start)*1000:.1f} ms", flush=True)
		pin = ui.call(dialog.request_pin)
		require(bool(pin) and not cancel.is_set(), "Canceled")
		try:
			token = client.get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, app.decode("ascii"))
		finally:
			del pin
		challenge = hashlib.sha256(data).digest()
		ui.call(dialog.show_touch)
		try:
			result = ctap.get_assertion(app.decode("ascii"), challenge,
				allow_list=[{"type": "public-key", "id": handle}], options={"up": True},
				pin_uv_param=client.protocol.authenticate(token, challenge),
				pin_uv_protocol=client.protocol.VERSION, event=cancel)
		finally:
			del token
		auth = result.auth_data
		require(not cancel.is_set() and len(auth) == 37 and auth.is_user_present() and auth.is_user_verified()
			and auth.rp_id_hash == hashlib.sha256(app).digest(), "Invalid authenticator response")
		if result.credential is not None:
			require(result.credential.get("id") == handle, "Unexpected credential")
		if alg == 1:
			pub.verify(result.signature, bytes(auth) + challenge)
		else:
			pub.verify(result.signature, bytes(auth) + challenge, ec.ECDSA(hashes.SHA256()))
		return ssh_signature(kind, result.signature, int(auth.flags), auth.counter)
	finally:
		if dialog is not None:
			ui.call(dialog.close)
		device.close()


def browser_prf_results(result, requested):
	# Serialize the raw extension output explicitly for Chromium. The optional
	# second result must be absent when no second evaluation was requested.
	prf = result.client_extension_results.prf
	values = prf.results if prf is not None else None
	require(values is not None, "Authenticator did not provide PRF results")
	selected = (requested.get("evalByCredential") or {}).get(result.id, requested.get("eval"))
	require(isinstance(selected, dict) and selected.get("first") is not None,
		"Missing PRF evaluation for selected credential")
	first, second = values.first, values.second
	require(isinstance(first, bytes) and len(first) == 32, "Invalid first PRF result length")
	encoded = {"first": base64.urlsafe_b64encode(first).rstrip(b"=").decode("ascii")}
	if selected.get("second") is not None:
		require(isinstance(second, bytes) and len(second) == 32, "Invalid second PRF result length")
		encoded["second"] = base64.urlsafe_b64encode(second).rstrip(b"=").decode("ascii")
	else:
		require(second is None or second == b"", "Unexpected second PRF result")
	return {"results": encoded}


def dns_name(name):
	if not isinstance(name, str) or not name.isascii() or len(name) > 253:
		return False
	if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
		for label in name.split(".")):
		return False
	try:
		ipaddress.ip_address(name)
		return False
	except ValueError:
		return True


@lru_cache(maxsize=1)
def public_suffix_rules():
	# python-fido2 ships a PSL snapshot including ICANN and private rules.
	# Convert Unicode rules to DNS A-labels, retaining wildcards/exceptions.
	# The browser already validates the caller; this is an independent check.
	exact, wildcard, exception = set(), set(), set()
	for rule in suffixes:
		if rule.startswith("!"):
			group, rule = exception, rule[1:]
		elif rule.startswith("*."):
			group, rule = wildcard, rule[2:]
		else:
			group = exact
		labels = unicodedata.normalize("NFC", rule).lower().split(".")
		group.add(".".join(label if label.isascii() else
			"xn--" + label.encode("punycode").decode("ascii") for label in labels))
	return exact, wildcard, exception


def is_public_suffix(rp):
	if "." not in rp:
		return True
	exact, wildcard, exception = public_suffix_rules()
	return rp not in exception and (rp in exact or rp.split(".", 1)[1] in wildcard)


def https_origin_host(origin):
	# Chrome supplies a serialized origin, not an arbitrary URL. Reject
	# credentials, paths, fragments, noncanonical hosts and malformed ports.
	if not isinstance(origin, str) or not origin.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in origin):
		return None
	try:
		parts = urlsplit(origin)
		host, port = parts.hostname, parts.port
	except ValueError:
		return None
	if parts.scheme != "https" or not dns_name(host):
		return None
	canonical = "https://" + host
	if port is not None:
		if not 1 <= port <= 65535:
			return None
		canonical += ":" + str(port)
	return host if origin == canonical else None


def verify_browser_rp_id(rp, origin):
	# Chrome extension origins are not DNS names. Keep this exact pair as
	# the only exception; never rewrite the origin in signed client data.
	if origin == BITWARDEN_EXTENSION_ORIGIN:
		return rp == BITWARDEN_RP_ID
	host = https_origin_host(origin)
	if host is None or not dns_name(rp):
		return False
	if host != rp and not host.endswith("." + rp):
		return False
	if rp != "localhost" and is_public_suffix(rp):
		return False
	return verify_rp_id(rp, origin)


def authorize_browser(origin, rp, allow_web, allow_prf, prf_requested):
	require(isinstance(origin, str) and isinstance(rp, str) and verify_browser_rp_id(rp, origin),
		"Invalid relying-party ID for origin")
	require(not allow_web or (origin, rp) in allow_web, "Browser origin/RP pair not allowlisted")
	# No allowlists means standard WebAuthn origins and PRF are enabled.
	# Explicit lists preserve the earlier restrictive policy: when a web
	# list is supplied, PRF needs its own permission as before.
	if prf_requested:
		require((not allow_web and not allow_prf) or origin in allow_prf,
			"PRF is not enabled for this origin")


def browser_assert(ui, request, allow_web, allow_prf, cancel):
	require(not cancel.is_set(), "Canceled")
	require(isinstance(request, dict), "Invalid browser request")
	if request.get("kind") == "ping":
		return {"ok": True}
	require(request.get("kind") == "get", "Only existing passkey authentication is supported")
	options = request.get("options")
	require(isinstance(options, dict), "Invalid assertion options")
	options = dict(options)
	extensions = options.get("extensions")
	require(isinstance(extensions, dict), "Missing browser-supplied origin")
	extensions = dict(extensions)
	override = extensions.pop("remoteDesktopClientOverride", None)
	require(isinstance(override, dict) and override.get("sameOriginWithAncestors") is True,
		"Missing verified same-origin request")
	origin, rp = override.get("origin"), options.get("rpId")
	if rp is None:
		# The default RP ID is the origin's DNS hostname, not its port.
		rp = https_origin_host(origin)
		options["rpId"] = rp
	# WebAuthn client extensions are optional. Process only the extensions
	# implemented here; never forward unknown inputs or claim their support.
	if set(extensions) - {"prf"}:
		print("Browser request: ignored unsupported optional WebAuthn extensions", flush=True)
		extensions = {key: value for key, value in extensions.items() if key == "prf"}
	authorize_browser(origin, rp, allow_web, allow_prf, "prf" in extensions)
	if "prf" in extensions:
		require(isinstance(extensions["prf"], dict), "Invalid PRF request")
	options["extensions"] = extensions
	# Transports are client-side routing hints, not credential restrictions.
	# We have already selected a direct USB authenticator. python-fido2
	# converts unfamiliar transport strings to None, which CTAP CBOR cannot
	# encode. Keep the original credential IDs and types, but omit the hints.
	if "allowCredentials" in options:
		credentials = options["allowCredentials"]
		require(isinstance(credentials, list), "Invalid allowed credential list")
		cleaned = []
		for credential in credentials:
			require(isinstance(credential, dict) and credential.get("type") == "public-key"
				and isinstance(credential.get("id"), str) and bool(credential["id"]),
				"Invalid credential descriptor")
			cleaned.append({"type": credential["type"], "id": credential["id"]})
		options["allowCredentials"] = cleaned
	options["userVerification"] = "required"
	options["timeout"] = 60000
	device = one_yubikey()
	if origin == BITWARDEN_EXTENSION_ORIGIN:
		context = f"Bitwarden extension\n{rp}"
	else:
		context = origin
		if urlsplit(origin).hostname != rp:
			context += f"\nRP: {rp}"
	if "prf" in extensions:
		context += "\nEncryption key request"
	interaction = Interaction(ui, context, cancel)
	try:
		client = Fido2Client(device, DefaultClientDataCollector(origin, verify=verify_browser_rp_id),
			user_interaction=interaction)
		selection = client.get_assertion(options, event=cancel)
		require(len(selection.get_assertions()) == 1, "Multiple credentials returned; use the normal browser chooser")
		result = selection.get_response(0)
		auth = result.response.authenticator_data
		require(interaction.approved and not cancel.is_set() and auth.is_user_present() and auth.is_user_verified()
			and auth.rp_id_hash == hashlib.sha256(rp.encode()).digest(), "Invalid authenticator response")
		response = dict(result)
		if "prf" in extensions:
			response["clientExtensionResults"]["prf"] = browser_prf_results(result, extensions["prf"])
			print("Browser PRF response validated (32-byte values, no padding)", flush=True)
		return {"ok": True, "response": response}
	finally:
		interaction.close()
		device.close()


def pipe_identity():
	token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), 0x0008)
	try:
		sid, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
		return win32security.ConvertSidToStringSid(sid)
	finally:
		token.Close()


def create_pipe(name, sid, instances=1, first=True):
	# The medium-integrity label permits this user's non-elevated clients.
	# Explicit owner and protected DACL; no remote pipe connections.
	sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
		f"O:{sid}D:P(A;;GA;;;{sid})S:(ML;;NW;;;ME)", 1)
	attributes = pywintypes.SECURITY_ATTRIBUTES()
	attributes.SECURITY_DESCRIPTOR = sd
	attributes.bInheritHandle = False
	return win32pipe.CreateNamedPipe(
		"\\\\.\\pipe\\" + name,
		win32pipe.PIPE_ACCESS_DUPLEX | (0x00080000 if first else 0),
		win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT | 0x8,
		instances, 65536, 65536, 1000, attributes)


def pipe_connect(pipe):
	try:
		win32pipe.ConnectNamedPipe(pipe, None)
	except pywintypes.error as error:
		if error.winerror != 535:
			raise


def pipe_disconnect(pipe):
	try:
		win32pipe.DisconnectNamedPipe(pipe)
	except pywintypes.error as error:
		if error.winerror not in (109, 232, 233):
			raise


def log_rejection(kind, error):
	# Never log request objects, signatures, PINs, PRF values, or exception
	# messages from external libraries. Only fixed errors and locations.
	print(f"{kind} rejected:", str(error) if isinstance(error, Rejected) else type(error).__name__, flush=True)
	if not isinstance(error, Rejected):
		cause = error
		seen = set()
		while cause is not None and id(cause) not in seen and len(seen) < 8:
			seen.add(id(cause))
			print("Error type:", type(cause).__name__, flush=True)
			trace = cause.__traceback__
			while trace is not None:
				code = trace.tb_frame.f_code
				print(f"  {Path(code.co_filename).name}:{trace.tb_lineno} in {code.co_name}", flush=True)
				trace = trace.tb_next
			cause = cause.__cause__ or (None if cause.__suppress_context__ else cause.__context__)


def watched_request(pipe, function):
	cancel, done = threading.Event(), threading.Event()
	watcher = threading.Thread(target=watch_connection, args=(pipe, cancel, done), daemon=True)
	watcher.start()
	try:
		response = function(cancel)
		require(not cancel.is_set(), "Canceled")
		return response
	finally:
		done.set()
		watcher.join()


def browser_connection(pipe, ui, native, allow_web, allow_prf):
	require(client_image(pipe) == native, "Unrecognized browser client executable")
	try:
		length, = struct.unpack("<I", pipe_read(pipe, 4))
		require(0 < length <= MAX_MESSAGE, "Invalid request length")
		payload = pipe_read(pipe, length)
		require(payload[:1] == b"B", "Unexpected browser request type")
		request = json.loads(payload[1:])
		if isinstance(request, dict) and request.get("kind") == "ping":
			response = {"ok": True}
		else:
			response = watched_request(pipe, lambda cancel:
				ui.submit(browser_assert, request, allow_web, allow_prf, cancel))
		pipe_write(pipe, json_bytes(response))
		print("Browser request completed", flush=True)
	except Exception as error:
		log_rejection("Browser request", error)
		try:
			pipe_write(pipe, json_bytes({"ok": False, "error": "FastFIDO request rejected or canceled"}))
		except Exception:
			return
	# The native host reads one frame and closes. Do not disconnect before
	# it has consumed the response. This runs outside the UI/agent workers.
	try:
		win32file.FlushFileBuffers(pipe)
	except pywintypes.error:
		pass


def agent_connection(pipe, ui, configured_key, clients):
	require(client_image(pipe) in clients, "Unrecognized SSH agent client executable")
	while True:
		# A forwarded connection can send several messages (session binding,
		# identity list, then sign). Keep it open between requests.
		length, = struct.unpack(">I", pipe_read(pipe, 4, AGENT_IDLE_TIMEOUT))
		require(0 < length <= AGENT_MAX_MESSAGE, "Invalid SSH agent frame length")
		payload = pipe_read(pipe, length)

		def sign(data, context):
			return watched_request(pipe, lambda cancel:
				ui.submit(ssh_sign, data, context, configured_key, cancel))

		try:
			response = agent_request(payload, configured_key, sign)
			if response[:1] == b"\x0e":
				print("SSH agent signature completed", flush=True)
		except Exception as error:
			log_rejection("SSH agent request", error)
			response = b"\x05"
		pipe_write(pipe, response, ">")


def pipe_listener(pipe, connection, *args):
	# Each handle is a reusable instance. All are created at startup, so
	# an idle forwarded connection cannot monopolize the agent listener.
	try:
		while True:
			try:
				pipe_connect(pipe)
				connection(pipe, *args)
			except Rejected as error:
				if str(error) not in ("Disconnected pipe", "Incomplete request"):
					log_rejection("Pipe connection", error)
			except pywintypes.error as error:
				if error.winerror not in (109, 232, 233):
					log_rejection("Pipe connection", error)
					time.sleep(0.1)
			except Exception as error:
				log_rejection("Pipe connection", error)
			finally:
				pipe_disconnect(pipe)
	finally:
		pipe.Close()


def main():
	parser = argparse.ArgumentParser()
	parser.add_argument("--ssh-key", help="Exactly one existing, unencrypted OpenSSH SK key")
	parser.add_argument("--allow-web", action="append", default=[], metavar="ORIGIN=RP_ID",
		help="Optional restrictive list of allowed origin/RP pairs")
	parser.add_argument("--allow-prf", action="append", default=[], metavar="ORIGIN",
		help="Optional restrictive PRF list; required for PRF in allowlisted web mode")
	parser.add_argument("--disable-web", action="store_true", help="Only allow configured SSH integration")
	parser.add_argument("--log-file", help="Optional administrator-owned log file for pythonw startup")
	parser.add_argument("--pin-auto-submit-length", type=int, default=0, metavar="N",
		help="Automatically submit a PIN of N characters (4-63); 0 disables it")
	args = parser.parse_args()
	if args.pin_auto_submit_length != 0 and not 4 <= args.pin_auto_submit_length <= 63:
		parser.error("--pin-auto-submit-length must be 0 or between 4 and 63")
	require(ctypes.windll.shell32.IsUserAnAdmin(), "Run this process as administrator")
	if args.log_file:
		sys.stdout = open(args.log_file, "a", encoding="utf-8", buffering=1)
		sys.stderr = sys.stdout
	configured_key = ssh_key(args.ssh_key) if args.ssh_key else None
	allow_web = set()
	for pair in args.allow_web:
		origin, rp = pair.rsplit("=", 1)
		require(verify_browser_rp_id(rp, origin),
			"Expected a valid exact HTTPS or official Bitwarden extension origin/RP pair")
		allow_web.add((origin, rp))
	allow_prf = set(args.allow_prf)
	require(all(origin == BITWARDEN_EXTENSION_ORIGIN or https_origin_host(origin) is not None
		for origin in allow_prf), "Invalid PRF allowlist origin")
	require(not allow_web or allow_prf <= {origin for origin, rp in allow_web},
		"PRF origin must be in the web allowlist")
	require(not args.disable_web or (configured_key is not None and not allow_web and not allow_prf),
		"SSH-only mode requires an SSH key and no web allowlists")
	root = tk.Tk()
	root.withdraw()
	ui = AuthenticationUI(root, args.pin_auto_submit_length)
	sid = pipe_identity()
	base = Path(__file__).resolve().parent
	native = os.path.normcase(str(base / "fastfido-native.exe"))
	ssh_dir = Path(os.environ["WINDIR"]) / "System32" / "OpenSSH"
	clients = {os.path.normcase(str(ssh_dir / exe)) for exe in ("ssh.exe", "ssh-add.exe")}
	listeners = []
	# Create every pipe before starting the listeners. A name collision
	# fails startup instead of silently connecting to an unexpected server.
	try:
		if not args.disable_web:
			pipe = create_pipe("FastFIDO.v1." + sid, sid)
			listeners.append((pipe, browser_connection, ui, native, allow_web, allow_prf))
		if configured_key is not None:
			name = "FastFIDO.agent." + sid
			for index in range(AGENT_INSTANCES):
				pipe = create_pipe(name, sid, AGENT_INSTANCES, index == 0)
				listeners.append((pipe, agent_connection, ui, configured_key, clients))
			print("SSH agent: //./pipe/" + name, flush=True)
	except BaseException:
		for listener in listeners:
			listener[0].Close()
		root.destroy()
		raise
	for listener in listeners:
		threading.Thread(target=pipe_listener, args=listener, daemon=True).start()
	print("FastFIDO ready. No credentials or PINs are logged.", flush=True)
	try:
		ui.serve()
	finally:
		root.destroy()


if __name__ == "__main__":
	main()
