CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror
LDFLAGS ?= -static

all: beacon

beacon: beacon.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o beacon beacon.c

clean:
	rm -f beacon
