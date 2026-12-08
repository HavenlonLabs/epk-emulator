.DEFAULT_GOAL := all

HOST_OS := $(shell uname -s)
CFLAGS ?= -O2 -g
WARN := -std=c11 -Wall -Wextra -Wpedantic -Werror
PKG_CONFIG ?= pkg-config
OPENSSL_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags libcrypto)
OPENSSL_LIBS ?= $(shell $(PKG_CONFIG) --libs libcrypto)

FACTORY_MODE ?= 0
ifneq ($(FACTORY_MODE),0)
ifneq ($(FACTORY_MODE),1)
$(error FACTORY_MODE must be 0 or 1)
endif
endif

BUILD_DIR ?= build
CORE := src/protocol/protocol.c src/protocol/epk_mutual.c src/device/commands.c src/device/device.c \
        src/security/crypto.c src/security/pin.c src/storage/storage.c
GADGET := src/main.c src/transport/linux_gadget.c
HEADERS := $(wildcard include/*.h src/*/*.h)
COMPILE = $(CC) $(CPPFLAGS) -Iinclude $(CFLAGS) $(WARN) $(OPENSSL_CFLAGS)
LINK = $(LDFLAGS) $(OPENSSL_LIBS) $(LDLIBS)

LINUX_BIN := $(BUILD_DIR)/linux-factory$(FACTORY_MODE)/epk-emulator
CHECK_BIN := $(BUILD_DIR)/s03-check
GADGET_CHECK_BIN := $(BUILD_DIR)/gadget-session-check
SANITIZE_BIN := $(BUILD_DIR)/s03-check-sanitized
SANITIZERS := -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer

.PHONY: all check check-sanitize run stop clean linux-build offline-build cross-arm64 check-firmware check-codec
ifeq ($(HOST_OS),Linux)
all: linux-build
check: linux-build
else
all: offline-build
endif

check: offline-build $(GADGET_CHECK_BIN)
	"$(abspath $(CHECK_BIN))"
	@state=$$(mktemp -d); trap 'rm -rf "$$state"' EXIT; "$(abspath $(GADGET_CHECK_BIN))" "$$state"
	sh -n scripts/gadget.sh
	sh -n scripts/check-env.sh
	sh -n tests/gadget-properties.sh
	sh -n tests/codec.sh
ifeq ($(HOST_OS),Linux)
	sh tests/gadget-properties.sh "$(abspath $(LINUX_BIN))"
endif

check-sanitize: $(SANITIZE_BIN)
	"$(abspath $(SANITIZE_BIN))"

linux-build: $(LINUX_BIN)
offline-build: $(CHECK_BIN)

$(LINUX_BIN): $(GADGET) $(CORE) $(HEADERS) Makefile
	mkdir -p "$(@D)"
	$(COMPILE) -DEPK_FACTORY_MODE=$(FACTORY_MODE) $(GADGET) $(CORE) $(LINK) -o "$@"

$(CHECK_BIN): tests/s02.c $(CORE) $(HEADERS) Makefile
	mkdir -p "$(@D)"
	$(COMPILE) tests/s02.c $(CORE) $(LINK) -o "$@"

$(GADGET_CHECK_BIN): tests/gadget-session.c src/transport/linux_gadget.c $(CORE) $(HEADERS) Makefile
	mkdir -p "$(@D)"
	$(COMPILE) tests/gadget-session.c $(CORE) $(LINK) -o "$@"

$(SANITIZE_BIN): tests/s02.c $(CORE) $(HEADERS) Makefile
	mkdir -p "$(@D)"
	$(COMPILE) $(SANITIZERS) tests/s02.c $(CORE) $(LINK) -o "$@"

ifeq ($(HOST_OS),Linux)
run:
	sh scripts/gadget.sh run "./$(LINUX_BIN)"

stop:
	sh scripts/gadget.sh stop
else
run stop:
	@printf '%s\n' "USB Gadget run and stop require Linux." >&2
	@exit 1
endif

CROSS_CC ?= aarch64-linux-gnu-gcc
CROSS_PKG_CONFIG ?= aarch64-linux-gnu-pkg-config
cross-arm64:
	$(MAKE) BUILD_DIR="$(BUILD_DIR)/arm64" CC="$(CROSS_CC)" PKG_CONFIG="$(CROSS_PKG_CONFIG)" FACTORY_MODE=0 linux-build offline-build
	$(MAKE) BUILD_DIR="$(BUILD_DIR)/arm64" CC="$(CROSS_CC)" PKG_CONFIG="$(CROSS_PKG_CONFIG)" FACTORY_MODE=1 linux-build

EPK ?= ../EPK
check-firmware:
	$(MAKE) -C "$(EPK)/tests/host" BUILD="$(abspath $(BUILD_DIR))/firmware-host" CC="$(CC)" test

HDC ?= ../HDC
check-codec:
	CC="$(CC)" CGO_CPPFLAGS="$(CPPFLAGS) $(OPENSSL_CFLAGS)" CGO_LDFLAGS="$(LINK)" \
		sh tests/codec.sh "$(abspath $(HDC))" $(CORE)

clean:
	rm -rf "$(BUILD_DIR)/linux-factory0" "$(BUILD_DIR)/linux-factory1" "$(BUILD_DIR)/arm64" \
		"$(CHECK_BIN)" "$(CHECK_BIN).dSYM" "$(GADGET_CHECK_BIN)" "$(GADGET_CHECK_BIN).dSYM" "$(SANITIZE_BIN)" "$(SANITIZE_BIN).dSYM" \
		"$(BUILD_DIR)/firmware-host" "$(BUILD_DIR)/mutual-transport" "$(BUILD_DIR)/mutual-transport.dSYM" \
		"$(BUILD_DIR)/mutual-test-device.o" "$(BUILD_DIR)/mutual-test-storage.o"

# 合成对端的 HID 测试入口，独立于生产 Linux Gadget 二进制。
.PHONY: mutual-transport
mutual-transport: $(BUILD_DIR)/mutual-transport
MUTUAL_TEST_CORE := $(filter-out src/device/device.c src/storage/storage.c,$(CORE))
$(BUILD_DIR)/mutual-test-device.o: src/device/device.c $(HEADERS) Makefile
	mkdir -p "$(@D)"
	$(COMPILE) -Dmt_sha256=mt_test_identity_sha256 -Dmt_platform_now=mt_test_real_now -Dmt_platform_sign=mt_test_real_sign -c "$<" -o "$@"

$(BUILD_DIR)/mutual-test-storage.o: src/storage/storage.c $(HEADERS) Makefile
	mkdir -p "$(@D)"
	$(COMPILE) -Depk_storage_read=mt_test_real_storage_read -c "$<" -o "$@"

$(BUILD_DIR)/mutual-transport: tests/mutual_transport.c tests/mutual_vector_test.h $(MUTUAL_TEST_CORE) \
                             $(BUILD_DIR)/mutual-test-device.o $(BUILD_DIR)/mutual-test-storage.o $(HEADERS) Makefile
	mkdir -p "$(@D)"
	$(COMPILE) $(filter %.c %.o,$^) $(LINK) -o "$@"

PYTHON ?= python3
.PHONY: check-mutual
check-mutual: mutual-transport
	$(PYTHON) tests/mutual.py "$(abspath $(BUILD_DIR))/mutual-transport"
