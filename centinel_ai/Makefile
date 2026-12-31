CC ?= gcc
CFLAGS ?= -Wall -Wextra -O2 -std=gnu99 -D_GNU_SOURCE
LIBS = libevent libcurl json-c libpq

all: centinel-ai launcher.o

centinel-ai: main.c context.c context.h
	$(CC) $(CFLAGS) $(shell pkg-config --cflags $(LIBS)) main.c context.c -o $@ $(shell pkg-config --libs $(LIBS))

# Only the small process launcher links into the engine.
launcher.o: main.c context.h
	$(CC) $(CFLAGS) -DCENTINEL_LAUNCHER -c main.c -o $@

clean:
	rm -f launcher.o centinel-ai

.PHONY: all clean
