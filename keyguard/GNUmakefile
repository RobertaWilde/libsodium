CC ?= cc

ROOT_DIR := $(CURDIR)/..
BUILD_DIR := $(CURDIR)/build
VERSION_INPUT := $(ROOT_DIR)/src/libsodium/include/sodium/version.h.in
VERSION_HEADER := $(BUILD_DIR)/include/sodium/version.h

PKG_CONFIG ?= pkg-config

ifeq ($(shell $(PKG_CONFIG) --exists libsodium 2>/dev/null && echo yes),yes)
SODIUM_CFLAGS := $(shell $(PKG_CONFIG) --cflags libsodium)
SODIUM_LDLIBS := $(shell $(PKG_CONFIG) --libs libsodium)
else
SODIUM_CFLAGS := -I$(BUILD_DIR)/include \
                 -I$(ROOT_DIR)/src/libsodium/include \
                 -I$(ROOT_DIR)/src/libsodium/include/sodium
SODIUM_LDLIBS := -l:libsodium.so.23
endif

WARNING_CFLAGS := -Wall -Wextra -Wpedantic -Wshadow
BASE_CFLAGS := -O2 -g -std=c11 -D_GNU_SOURCE $(WARNING_CFLAGS) -pthread \
               $(SODIUM_CFLAGS) -I$(CURDIR) -Itests
BUILD_CFLAGS := $(BASE_CFLAGS) $(EXTRA_CFLAGS)
BUILD_LDFLAGS := -pthread $(EXTRA_LDFLAGS)

TEST_BINARIES := test_basic test_zeroize test_crash test_threads test_leak
ALL_BINARIES := $(TEST_BINARIES) bench soak

.PHONY: all check test bench-run bench-budget soak-quick soak-long \
        check-asan check-tsan clean

all: keyguard.o $(ALL_BINARIES)

$(VERSION_HEADER): $(VERSION_INPUT)
	@mkdir -p $(dir $@)
	sed -e 's/@VERSION@/1.0.18-compat/' \
	    -e 's/@SODIUM_LIBRARY_VERSION_MAJOR@/1/' \
	    -e 's/@SODIUM_LIBRARY_VERSION_MINOR@/0/' \
	    -e 's/@SODIUM_LIBRARY_MINIMAL_DEF@//' \
	    $< > $@

keyguard.o: keyguard.c keyguard.h $(VERSION_HEADER)
	$(CC) $(BUILD_CFLAGS) -c -o $@ keyguard.c

test_%: tests/test_%.c keyguard.o keyguard.h tests/testutil.h
	$(CC) $(BUILD_CFLAGS) -o $@ $< keyguard.o $(BUILD_LDFLAGS) \
	    $(SODIUM_LDLIBS)

bench: bench.c keyguard.o keyguard.h
	$(CC) $(BUILD_CFLAGS) -o $@ $< keyguard.o $(BUILD_LDFLAGS) \
	    $(SODIUM_LDLIBS)

soak: soak.c keyguard.o keyguard.h tests/testutil.h
	$(CC) $(BUILD_CFLAGS) -o $@ $< keyguard.o $(BUILD_LDFLAGS) \
	    $(SODIUM_LDLIBS)

check: all
	@set -e; \
	for test_binary in $(TEST_BINARIES); do \
	    echo "== $$test_binary =="; \
	    ./$$test_binary; \
	done; \
	echo "== soak quick =="; \
	./soak --cycles=128; \
	echo "== bench quick smoke =="; \
	./bench --quick; \
	echo KEYGUARD_CHECK_OK

test: check

bench-run: all
	./bench --rounds=7

bench-budget: all
	./bench --budget=1.2 --rounds=7

soak-quick: all
	./soak --cycles=4096

soak-long: all
	./soak --cycles=0 --seconds=90

check-asan:
	$(MAKE) clean
	$(MAKE) all EXTRA_CFLAGS='-fsanitize=address,undefined -fno-omit-frame-pointer' \
	           EXTRA_LDFLAGS='-fsanitize=address,undefined'
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./test_basic
	KG_SKIP_MEMORY_SCAN=1 ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./test_zeroize
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./test_crash
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./test_threads
	KG_SKIP_MEMORY_SCAN=1 ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
	    UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./test_leak

check-tsan:
	$(MAKE) clean
	$(MAKE) all EXTRA_CFLAGS='-fsanitize=thread -fno-omit-frame-pointer' \
	           EXTRA_LDFLAGS='-fsanitize=thread'
	TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1 ./test_basic
	TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1 ./test_threads

clean:
	rm -f keyguard.o $(TEST_BINARIES) bench soak
	rm -rf $(BUILD_DIR)
