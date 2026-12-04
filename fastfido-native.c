#include "pipe_client.h"
#include <wchar.h>

static int allowed_extension(const char *origin)
{
	wchar_t path[MAX_PATH], *end;
	char expected[128];
	DWORD n;
	HANDLE file;

	if (!origin)
		return 0;
	n = GetModuleFileNameW(NULL, path, MAX_PATH);
	if (!n || n >= MAX_PATH)
		return 0;
	end = wcsrchr(path, L'\\');
	if (!end || end - path + 17 >= MAX_PATH)
		return 0;
	wcscpy(end + 1, L"allowed-id.txt");
	file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
		OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
	if (file == INVALID_HANDLE_VALUE)
		return 0;
	if (!ReadFile(file, expected, sizeof(expected) - 1, &n, NULL)) {
		CloseHandle(file);
		return 0;
	}
	CloseHandle(file);
	while (n && (expected[n - 1] == '\r' || expected[n - 1] == '\n'))
		n--;
	expected[n] = 0;
	if (n != 52 || strncmp(expected, "chrome-extension://", 19) || expected[51] != '/')
		return 0;
	if (!strcmp(origin, expected))
		return 1;
	expected[51] = 0;
	return !strcmp(origin, expected);
}

int main(int argc, char **argv)
{
	static const char error[] = "{\"ok\":false,\"error\":\"FastFIDO backend unavailable or request rejected\"}";
	HANDLE in = GetStdHandle(STD_INPUT_HANDLE), out = GetStdHandle(STD_OUTPUT_HANDLE);
	unsigned char size[4], *request = NULL, *reply = NULL;
	uint32_t n, reply_len;
	int ok = 0;

	if (argc < 2 || !allowed_extension(argv[1]))
		return 1;
	if (!ff_read(in, size, 4))
		return 1;
	n = ff_get32(size);
	if (!n || n >= FF_MAX_MESSAGE)
		return 1;
	request = malloc(n + 1);
	if (!request)
		return 1;
	request[0] = 'B';
	if (!ff_read(in, request + 1, n))
		goto done;
	reply = ff_exchange(request, n + 1, &reply_len);
	if (reply) {
		ff_put32(size, reply_len);
		ok = ff_write(out, size, 4) && ff_write(out, reply, reply_len);
	} else {
		ff_put32(size, sizeof(error) - 1);
		ok = ff_write(out, size, 4) && ff_write(out, error, sizeof(error) - 1);
	}
done:
	if (reply) {
		SecureZeroMemory(reply, reply_len);
		free(reply);
	}
	SecureZeroMemory(request, n + 1);
	free(request);
	return ok ? 0 : 1;
}
