CC = x86_64-w64-mingw32-gcc
CFLAGS = -O2 -Wall -Wextra -D_WIN32_WINNT=0x0601
LDLIBS = -ladvapi32 -luser32

ifeq ($(DEBUG),1)
CPPFLAGS += -DFASTFIDO_DIAGNOSTICS
endif

.PHONY: all clean
all: fastfido-native.exe

fastfido-native.exe: fastfido-native.c pipe_client.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ fastfido-native.c $(LDLIBS)

clean:
	rm -f fastfido-native.exe
