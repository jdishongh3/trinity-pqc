CXX      ?= g++
CXXFLAGS := -std=c++20 -O3 -Wall -Wextra -Wpedantic -Werror -Iinclude -pthread
SANFLAGS := -std=c++20 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -Wall -Wextra -Wpedantic -Werror -Iinclude -pthread

SRC_CORE := src/main.cpp
HEADERS  := $(wildcard include/trinity/*.hpp)

.PHONY: all build test asan clang-asan chaos bench interop clean check

all: build

trinity-pqc: $(SRC_CORE) $(HEADERS)
	$(CXX) $(CXXFLAGS) $(SRC_CORE) -o trinity-pqc
	strip --strip-unneeded trinity-pqc 2>/dev/null || true

build: trinity-pqc

test: tests/test_trinity.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) tests/test_trinity.cpp -o test_trinity
	./test_trinity

asan: tests/test_trinity.cpp $(HEADERS)
	$(CXX) $(SANFLAGS) tests/test_trinity.cpp -o test_trinity_asan
	./test_trinity_asan

clang-asan: tests/test_trinity.cpp $(HEADERS)
	clang++ $(SANFLAGS) tests/test_trinity.cpp -o test_trinity_clang_asan
	./test_trinity_clang_asan

chaos: trinity-pqc
	./trinity-pqc chaos --report docs/report.html

bench: trinity-pqc
	./trinity-pqc bench

interop: trinity-pqc
	./trinity-pqc openssl-interop

check: test asan build
	./trinity-pqc chaos --report docs/report.html
	./trinity-pqc bench

clean:
	rm -f trinity-pqc trinity-pqc-* test_trinity test_trinity_asan test_trinity_clang_asan
