
CC = clang
CFLAGS = -Wall -Wextra -Wpedantic -I./include
LDFLAGS = -lcrypto

SRC = src/main.c src/cli.c src/hash.c src/baseline.c
TARGET = fim

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(SRC) $(LDFLAGS) -o $(TARGET)

clean:
	rm -f $(TARGET)

.PHONY: all clean
