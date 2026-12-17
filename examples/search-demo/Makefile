# Run from the repository root: make -C examples/search-demo
# Requires make and a C compiler (Apple Command Line Tools on macOS).
CC ?= cc
# Required for the walkthrough: unoptimized, uninlined functions that match demo.c.
# These come after CFLAGS so an exported or command-line CFLAGS cannot drop them.
DEMO_CFLAGS := -std=c11 -O0 -fno-inline
# Extra user flags.
CFLAGS ?= -Wall -Wextra
TARGET = build/demo

.PHONY: all run clean

all: $(TARGET)

$(TARGET): demo.c Makefile
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(DEMO_CFLAGS) demo.c $(LDFLAGS) $(LDLIBS) -o $@

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
