CC = gcc
CPPFLAGS =
CFLAGS = -std=c11 -Wall -Wextra -Wpedantic -O2
LDFLAGS =
LDLIBS =

.PHONY: all clean test
all: user

OBJECTS = main.o protocol.o fields.o udp.o tcp.o peer.o shares.o

user: $(OBJECTS)
	$(CC) $(LDFLAGS) -pthread -o $@ $^ $(LDLIBS)

%.o: %.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -pthread -MMD -MP -c $< -o $@

-include $(OBJECTS:.o=.d)

test: user
	python3 tests/test_phase2.py ./user
	python3 tests/test_phase3.py ./user

clean:
	rm -f user $(OBJECTS) $(OBJECTS:.o=.d)
