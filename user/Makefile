CC ?= mipsel-linux-gnu-gcc
CFLAGS ?= -Os -Wall -Wextra -march=mips1 -mfp32 -msoft-float -mabi=32
CFLAGS += -mno-abicalls -fno-pic -fno-pie -ffreestanding -fno-builtin
LDFLAGS ?= -nostdlib -static -no-pie -Wl,-e,_start -Wl,--build-id=none

all: cahookctl

cahookctl: cahookctl_min.c start.S ../include/cahook_uapi.h
	$(CC) $(CFLAGS) -I../include -c cahookctl_min.c -o cahookctl_min.o
	$(CC) $(CFLAGS) -c start.S -o start.o
	$(CC) $(CFLAGS) cahookctl_min.o start.o $(LDFLAGS) -o $@

clean:
	rm -f cahookctl cahookctl_min.o start.o
