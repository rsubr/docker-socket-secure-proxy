BIN := bin/docker-socket-secure-proxy
ARCH := $(shell uname -m)
ifeq ($(ARCH),aarch64)
TARGET ?= aarch64-unknown-linux-musl
else ifeq ($(ARCH),arm64)
TARGET ?= aarch64-unknown-linux-musl
else
TARGET ?= x86_64-unknown-linux-musl
endif
# Static musl build; rust-lld also lets this cross-compile between x86_64 and aarch64.
RUSTFLAGS_RELEASE := -C linker=rust-lld -C link-self-contained=yes --remap-path-prefix=$(CURDIR)=/src --remap-path-prefix=$(HOME)/.cargo=/cargo

.PHONY: build test vet e2e clean
build:
	rustup target add $(TARGET) 2>/dev/null || true
	RUSTFLAGS="$(RUSTFLAGS_RELEASE)" cargo build --release --locked --target $(TARGET)
	mkdir -p bin
	cp target/$(TARGET)/release/docker-socket-secure-proxy $(BIN)
	@file $(BIN)

test:
	cargo test --locked

vet:
	cargo fmt --check
	cargo clippy --all-targets --locked -- -D warnings

e2e: build
	./scripts/e2e.sh

clean:
	cargo clean
	rm -rf bin
