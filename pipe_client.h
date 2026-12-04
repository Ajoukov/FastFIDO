#ifndef FASTFIDO_PIPE_CLIENT_H
#define FASTFIDO_PIPE_CLIENT_H

#include <windows.h>
#include <sddl.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#define FF_MAX_MESSAGE (1024u * 1024u)

static void ff_diag(const char *message, DWORD error)
{
	char buf[256];
	DWORD saved = GetLastError();

	if (error)
		snprintf(buf, sizeof(buf), "FastFIDO diagnostic: %s (Win32 error %lu)\n",
			message, (unsigned long)error);
	else
		snprintf(buf, sizeof(buf), "FastFIDO diagnostic: %s\n", message);
	OutputDebugStringA(buf);
#ifdef FASTFIDO_DIAGNOSTICS
	fputs(buf, stderr);
	fflush(stderr);
#endif
	SetLastError(saved);
}

static int ff_read(HANDLE h, void *buf, DWORD len)
{
	unsigned char *p = buf;
	DWORD n;

	while (len) {
		if (!ReadFile(h, p, len, &n, NULL) || !n)
			return 0;
		p += n;
		len -= n;
	}
	return 1;
}

static int ff_write(HANDLE h, const void *buf, DWORD len)
{
	const unsigned char *p = buf;
	DWORD n;

	while (len) {
		if (!WriteFile(h, p, len, &n, NULL) || !n)
			return 0;
		p += n;
		len -= n;
	}
	return 1;
}

static uint32_t ff_get32(const unsigned char *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
		(uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void ff_put32(unsigned char *p, uint32_t n)
{
	p[0] = (unsigned char)n;
	p[1] = (unsigned char)(n >> 8);
	p[2] = (unsigned char)(n >> 16);
	p[3] = (unsigned char)(n >> 24);
}

static TOKEN_USER *ff_token_user(HANDLE token)
{
	DWORD n = 0;
	TOKEN_USER *user;

	GetTokenInformation(token, TokenUser, NULL, 0, &n);
	if (!n)
		return NULL;
	user = malloc(n);
	if (!user)
		return NULL;
	if (!GetTokenInformation(token, TokenUser, user, n, &n)) {
		free(user);
		return NULL;
	}
	return user;
}

/* Require the other end to be an elevated process of this same user.
 * This is not a defense against an already compromised administrator. */
static int ff_verify_server(HANDLE pipe, PSID sid)
{
	ULONG pid;
	DWORD n;
	HANDLE process = NULL, token = NULL;
	TOKEN_ELEVATION elevation;
	TOKEN_USER *user = NULL;
	int ok = 0;

	if (!GetNamedPipeServerProcessId(pipe, &pid)) {
		ff_diag("GetNamedPipeServerProcessId failed", GetLastError());
		goto out;
	}
	process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
	if (!process) {
		ff_diag("OpenProcess(server) failed", GetLastError());
		goto out;
	}
	if (!OpenProcessToken(process, TOKEN_QUERY, &token)) {
		ff_diag("OpenProcessToken(server) failed", GetLastError());
		goto out;
	}
	user = ff_token_user(token);
	if (!user || !EqualSid(sid, user->User.Sid)) {
		ff_diag("server user SID check failed", 0);
		goto out;
	}
	if (!GetTokenInformation(token, TokenElevation, &elevation,
		sizeof(elevation), &n)) {
		ff_diag("GetTokenInformation(TokenElevation) failed", GetLastError());
		goto out;
	}
	if (!elevation.TokenIsElevated) {
		ff_diag("server is not elevated", 0);
		goto out;
	}
	ok = 1;
out:
	free(user);
	if (token)
		CloseHandle(token);
	if (process)
		CloseHandle(process);
	return ok;
}

static HANDLE ff_connect(void)
{
	HANDLE token = NULL, pipe = INVALID_HANDLE_VALUE;
	TOKEN_USER *user = NULL;
	LPSTR sid = NULL;
	char path[256];

	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
		ff_diag("OpenProcessToken(client) failed", GetLastError());
		goto out;
	}
	user = ff_token_user(token);
	if (!user || !ConvertSidToStringSidA(user->User.Sid, &sid)) {
		ff_diag("client SID lookup failed", GetLastError());
		goto out;
	}
	if (snprintf(path, sizeof(path), "\\\\.\\pipe\\FastFIDO.v1.%s", sid) >= (int)sizeof(path))
		goto out;
	if (!WaitNamedPipeA(path, 1000)) {
		ff_diag("WaitNamedPipe failed", GetLastError());
		goto out;
	}
	pipe = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
		OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
	if (pipe == INVALID_HANDLE_VALUE)
		ff_diag("CreateFile(pipe) failed", GetLastError());
	else
		ff_diag("pipe connected; verifying server", 0);
	if (pipe != INVALID_HANDLE_VALUE && !ff_verify_server(pipe, user->User.Sid)) {
		CloseHandle(pipe);
		pipe = INVALID_HANDLE_VALUE;
	}
out:
	if (sid)
		LocalFree(sid);
	free(user);
	if (token)
		CloseHandle(token);
	return pipe;
}

static unsigned char *ff_exchange(const void *request, uint32_t request_len,
	uint32_t *response_len)
{
	HANDLE pipe;
	unsigned char size[4], *response = NULL;
	uint32_t n;
	ULONG server_pid;

	*response_len = 0;
	if (!request_len || request_len > FF_MAX_MESSAGE)
		return NULL;
	pipe = ff_connect();
	if (pipe == INVALID_HANDLE_VALUE) {
		OutputDebugStringA("FastFIDO: elevated backend unavailable or verification failed\n");
		return NULL;
	}
	ff_diag("server verified", 0);
	/* Hand foreground permission to the verified backend, if Windows
	 * allows this client to grant it. Never grant it to all processes. */
	if (GetNamedPipeServerProcessId(pipe, &server_pid)) {
		if (!AllowSetForegroundWindow(server_pid))
			ff_diag("foreground permission not granted", GetLastError());
	}
	ff_put32(size, request_len);
	if (!ff_write(pipe, size, 4) || !ff_write(pipe, request, request_len)) {
		ff_diag("request write failed", GetLastError());
		goto out;
	}
	ff_diag("request sent; waiting for reply", 0);
	if (!ff_read(pipe, size, 4)) {
		ff_diag("response header read failed", GetLastError());
		goto out;
	}
	n = ff_get32(size);
	if (!n || n > FF_MAX_MESSAGE)
		goto out;
	response = malloc(n);
	if (!response)
		goto out;
	if (!ff_read(pipe, response, n)) {
		free(response);
		response = NULL;
		goto out;
	}
	*response_len = n;
	ff_diag("backend reply received", 0);
out:
	CloseHandle(pipe);
	return response;
}
#endif
