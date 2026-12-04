"""Portable protocol tests, without Windows or FIDO hardware.
Run beside backend.py with Python 3.10+ and cryptography installed.
"""
import ast
import base64
import hashlib
import io
import queue
import struct
import tempfile
import threading
import unittest
from concurrent.futures import Future
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils

source = Path(__file__).with_name("backend.py")
tree = ast.parse(source.read_text(encoding="utf-8"))
names = {"Rejected", "require", "read_exact", "ssh_string", "ssh_key", "validate_ssh_packet",
	"AuthenticationUI", "ssh_pack", "ssh_mpint", "ssh_signature", "ssh_context", "agent_request",
	"ssh_sign", "agent_connection"}
ns = dict(globals())
exec(compile(ast.Module(body=[node for node in tree.body if getattr(node, "name", None) in names],
	type_ignores=[]), str(source), "exec"), ns)
pack = ns["ssh_pack"]
read_string = ns["ssh_string"]
Rejected = ns["Rejected"]


class TestProtocol(unittest.TestCase):
	def setUp(self):
		self.kind = b"sk-ssh-ed25519@openssh.com"
		self.rp = b"ssh:"
		self.handle = b"test-credential-handle"
		self.private_key = ed25519.Ed25519PrivateKey.generate()
		self.pub = self.private_key.public_key()
		self.raw = self.pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
		self.public = pack(self.kind) + pack(self.raw) + pack(self.rp)
		self.key = (1, self.kind, self.rp, self.handle, self.pub, self.public)
		self.private = b"ABCDABCD" + self.public + b"\x35" + pack(self.handle) + pack(b"") + pack(b"test")
		self.file = b"openssh-key-v1\0" + pack(b"none") + pack(b"none") + pack(b"") + b"\0\0\0\1" + pack(self.public) + pack(self.private)

	def packet(self, method=b"publickey"):
		data = pack(b"A"*32) + b"\x32" + pack(b"test") + pack(b"ssh-connection") + pack(method) + b"\x01" + pack(self.kind) + pack(self.public)
		if method == b"publickey-hostbound-v00@openssh.com":
			data += pack(b"test-host-key")
		return data

	def sign_request(self, data, blob=None, flags=0):
		return b"\x0d" + pack(self.public if blob is None else blob) + pack(data) + struct.pack(">I", flags)

	def sign(self, data, context):
		# Synthetic test key emulates FIDO's signed data; no hardware or PIN.
		auth = hashlib.sha256(self.rp).digest() + struct.pack(">BI", 5, 0x01020304)
		sig = self.private_key.sign(auth + hashlib.sha256(data).digest())
		return ns["ssh_signature"](self.kind, sig, 5, 0x01020304)

	def parse_sign_response(self, response, data):
		frame = io.BytesIO(response)
		self.assertEqual(frame.read(1), b"\x0e")
		stream = io.BytesIO(read_string(frame))
		self.assertEqual(frame.read(), b"")
		self.assertEqual(read_string(stream), self.kind)
		signature = read_string(stream)
		self.assertEqual(len(signature), 64)
		flags, counter = struct.unpack(">BI", stream.read())
		self.assertEqual((flags, counter), (5, 0x01020304))
		self.pub.verify(signature, hashlib.sha256(self.rp).digest() + struct.pack(">BI", flags, counter) + hashlib.sha256(data).digest())
		return signature

	def test_parse_key(self):
		with tempfile.TemporaryDirectory() as directory:
			path = Path(directory) / "test-key"
			path.write_bytes(b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + base64.b64encode(self.file) + b"\n-----END OPENSSH PRIVATE KEY-----\n")
			alg, kind, rp, handle, pub, blob = ns["ssh_key"](path)
			self.assertEqual((alg, kind, rp, handle, blob), (1, self.kind, self.rp, self.handle, self.public))
			self.assertEqual(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw), self.raw)

	def test_mismatched_public_key(self):
		with tempfile.TemporaryDirectory() as directory:
			path = Path(directory) / "test-key"
			bad_public = self.public.replace(self.raw, b"\xff"*32, 1)
			file = self.file.replace(pack(self.public), pack(bad_public), 1)
			path.write_bytes(b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + base64.b64encode(file) + b"\n-----END OPENSSH PRIVATE KEY-----\n")
			with self.assertRaises(Rejected):
				ns["ssh_key"](path)

	def test_authentication(self):
		self.assertEqual(ns["validate_ssh_packet"](self.packet(), self.kind, self.public), "test")
		self.assertEqual(ns["validate_ssh_packet"](self.packet(b"publickey-hostbound-v00@openssh.com"), self.kind, self.public), "test")

	def test_reject_mismatches(self):
		for data, key in ((self.packet()[:-1], self.public), (self.packet()+b"X", self.public), (self.packet(), b"other key"), (b"arbitrary", self.public)):
			with self.subTest(data=data[:10]), self.assertRaises(Rejected):
				ns["validate_ssh_packet"](data, self.kind, key)

	def test_identities(self):
		stream = io.BytesIO(ns["agent_request"](b"\x0b", self.key, self.sign))
		self.assertEqual(stream.read(5), b"\x0c\0\0\0\1")
		self.assertEqual(read_string(stream), self.public)
		self.assertEqual(read_string(stream), b"FastFIDO YubiKey")
		self.assertEqual(stream.read(), b"")
		self.assertEqual(ns["agent_request"](b"\x0b", None, self.sign), b"\x0c\0\0\0\0")

	def test_agent_login(self):
		for method in (b"publickey", b"publickey-hostbound-v00@openssh.com"):
			data = self.packet(method)
			response = ns["agent_request"](self.sign_request(data), self.key, self.sign)
			self.parse_sign_response(response, data)

	def test_pam_challenge(self):
		data = bytes(range(32))
		def sign(challenge, context):
			self.assertEqual(challenge, data)
			self.assertIn("SSH challenge", context)
			self.assertNotIn("sudo", context)
			return self.sign(challenge, context)
		response = ns["agent_request"](self.sign_request(data), self.key, sign)
		self.parse_sign_response(response, data)

	def test_bad_agent_sign_requests(self):
		def unexpected(*args):
			self.fail("Invalid request reached signer")
		for request in (self.sign_request(b"arbitrary"), self.sign_request(self.packet(), blob=b"wrong"),
			self.sign_request(self.packet(), flags=2), self.sign_request(self.packet())[:-1],
			self.sign_request(self.packet())+b"\0", self.sign_request(b"X"*31),
			self.sign_request(b"X"*33), b"\x0d\xff\xff\xff\xff"):
			with self.subTest(request=request[:10]), self.assertRaises(Rejected):
				ns["agent_request"](request, self.key, unexpected)

	def test_unsupported_operations(self):
		for opcode in (17, 18, 19, 22, 23, 25):
			self.assertEqual(ns["agent_request"](bytes([opcode]), self.key, self.sign), b"\x05")
		self.assertEqual(ns["agent_request"](b"\x1b"+pack(b"session-bind@openssh.com"), self.key, self.sign), b"\x1c")

	def test_ecdsa_wire(self):
		kind = b"sk-ecdsa-sha2-nistp256@openssh.com"
		key = ec.generate_private_key(ec.SECP256R1())
		message = hashlib.sha256(self.rp).digest() + struct.pack(">BI", 5, 123) + hashlib.sha256(b"fixture").digest()
		signature = key.sign(message, ec.ECDSA(hashes.SHA256()))
		frame = io.BytesIO(ns["ssh_signature"](kind, signature, 5, 123))
		self.assertEqual(read_string(frame), kind)
		sig = io.BytesIO(read_string(frame))
		r = int.from_bytes(read_string(sig), "big", signed=True)
		s = int.from_bytes(read_string(sig), "big", signed=True)
		self.assertEqual(sig.read(), b"")
		self.assertEqual(frame.read(), struct.pack(">BI", 5, 123))
		key.public_key().verify(utils.encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
		self.assertEqual(ns["ssh_mpint"](128), pack(b"\0\x80"))

	def test_agent_connection_multiple_frames(self):
		requests = [b"\x1b"+pack(b"session-bind@openssh.com"), b"\x0b", self.sign_request(bytes(range(32)))]
		wire = io.BytesIO(b"".join(pack(request) for request in requests))
		output = []
		old = dict(ns)
		try:
			ns.update(client_image=lambda pipe: "ssh.exe", AGENT_IDLE_TIMEOUT=300, AGENT_MAX_MESSAGE=262144,
				pipe_read=lambda pipe, count, *args: ns["read_exact"](wire, count),
				pipe_write=lambda pipe, data, order: output.append(struct.pack(order+"I", len(data))+data),
				watched_request=lambda pipe, function: function(threading.Event()),
				ssh_sign=lambda *args: None, log_rejection=lambda *args: None)
			ui = SimpleNamespace(submit=lambda function, data, context, *args: self.sign(data, context))
			with self.assertRaises(Rejected):
				ns["agent_connection"](None, ui, self.key, {"ssh.exe"})
			self.assertEqual(output[0], pack(b"\x1c"))
			self.assertEqual(output[1], pack(ns["agent_request"](b"\x0b", self.key, self.sign)))
			self.parse_sign_response(output[2][4:], bytes(range(32)))
		finally:
			ns.clear()
			ns.update(old)

	def test_canceled_ssh_request(self):
		cancel = threading.Event()
		cancel.set()
		with self.assertRaises(Rejected):
			ns["ssh_sign"](None, self.packet(), "SSH: test", self.key, cancel)

	def test_queued_ui_operations(self):
		main = threading.get_ident()
		completed = threading.Event()
		results = []
		class Finished(Exception):
			pass
		class Root:
			def update(self):
				if completed.is_set():
					raise Finished()
		ui = ns["AuthenticationUI"](Root())
		def worker(dispatch, value):
			self.assertNotEqual(threading.get_ident(), main)
			return value, dispatch.call(threading.get_ident)
		def submit():
			try:
				results.append(ui.submit(worker, 1))
				results.append(ui.submit(worker, 2))
			finally:
				completed.set()
		thread = threading.Thread(target=submit, daemon=True)
		thread.start()
		with self.assertRaises(Finished):
			ui.serve()
		thread.join(1)
		self.assertEqual(results, [(1, main), (2, main)])

	def test_ui_dispatch(self):
		main = threading.get_ident()
		class Root:
			def update(self):
				pass
		ui = ns["AuthenticationUI"](Root())
		def worker(dispatch):
			self.assertNotEqual(threading.get_ident(), main)
			return dispatch.call(threading.get_ident)
		self.assertEqual(ui.run(worker), main)


if __name__ == "__main__":
	unittest.main()
