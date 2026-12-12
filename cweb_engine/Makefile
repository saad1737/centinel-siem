CC      = gcc
CFLAGS  = -Wall -Wextra -std=gnu99 -O2 -D_GNU_SOURCE -g
LDFLAGS = -lcweb -lsodium -ljwt -lpq -lpcre2-8 -Wl,-z,now

TARGET  = centinel-engine
SRCS    = $(wildcard *.c)
OBJS    = $(SRCS:.c=.o)

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) $(OBJS) -o $@ $(LDFLAGS)

%.o: %.c engine.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET)

.PHONY: all clean