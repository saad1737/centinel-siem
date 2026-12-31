CC      = gcc
CFLAGS  = -Wall -Wextra -std=gnu99 -O2 -D_GNU_SOURCE -g
LDFLAGS = -lcweb -lsodium -ljwt -lpq -lpcre2-8 -Wl,-z,now

TARGET  = centinel-engine
SRCS    = $(wildcard *.c)
OBJS    = $(SRCS:.c=.o)

all: $(TARGET)

AI = ../centinel_ai
$(TARGET): $(OBJS) $(AI)/launcher.o | assistant
	$(CC) $(CFLAGS) $(OBJS) $(AI)/launcher.o -o $@ $(LDFLAGS)

assistant:
	$(MAKE) -C $(AI) centinel-ai

$(AI)/launcher.o: $(AI)/main.c $(AI)/context.h
	$(MAKE) -C $(AI) launcher.o

engine.o: $(AI)/context.h

%.o: %.c engine.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	$(MAKE) -C $(AI) clean
	rm -f $(OBJS) $(TARGET)

.PHONY: all clean assistant