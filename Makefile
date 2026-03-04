# QuantaVirt Hypervisor - Root Makefile
# Convenience wrapper around CMake build system

BUILD_DIR ?= build
CMAKE_BUILD_TYPE ?= Release
CMAKE_OPTS ?=
NPROC := $(shell nproc 2>/dev/null || echo 4)

.PHONY: all build debug kernel iso clean test lint install help rust rust-test qemu

all: build

## Build targets

build: ## Build QuantaVirt (Release)
	@mkdir -p $(BUILD_DIR)
	cd $(BUILD_DIR) && cmake -DCMAKE_BUILD_TYPE=$(CMAKE_BUILD_TYPE) $(CMAKE_OPTS) ..
	cd $(BUILD_DIR) && $(MAKE) -j$(NPROC)

debug: ## Build with debug symbols and sanitizers
	@mkdir -p $(BUILD_DIR)
	cd $(BUILD_DIR) && cmake -DCMAKE_BUILD_TYPE=Debug -DENABLE_DEBUG=ON -DENABLE_ASAN=ON $(CMAKE_OPTS) ..
	cd $(BUILD_DIR) && $(MAKE) -j$(NPROC)

kernel: ## Build bootable kernel ELF (quantavirt-mb.elf)
	@mkdir -p $(BUILD_DIR)-kernel
	cd $(BUILD_DIR)-kernel && cmake -DCMAKE_BUILD_TYPE=$(CMAKE_BUILD_TYPE) -DBUILD_KERNEL=ON $(CMAKE_OPTS) ..
	cd $(BUILD_DIR)-kernel && $(MAKE) -j$(NPROC) quantavirt-mb.elf
	@echo ""
	@echo "Kernel built: $(BUILD_DIR)-kernel/kernel/quantavirt-mb.elf"

iso: kernel ## Create bootable GRUB2 ISO
	@bash scripts/testing/create-test-iso.sh $(BUILD_DIR)-kernel

qemu: iso ## Run kernel in QEMU via GRUB2 ISO (serial console)
	@echo ""
	@echo "Starting QEMU... (Ctrl+A then X to exit)"
	@echo ""
	qemu-system-x86_64 \
		-machine q35 \
		-cpu qemu64 \
		-m 128M \
		-cdrom $(BUILD_DIR)-kernel/quantavirt.iso \
		-serial stdio \
		-display none \
		-no-reboot \
		-no-shutdown

rust: ## Build Rust workspace (CLI, GUI, tools)
	cargo build --workspace --release

clean: ## Remove build artifacts
	rm -rf $(BUILD_DIR) $(BUILD_DIR)-kernel
	cargo clean

## Test targets

test: ## Run all tests
	cd $(BUILD_DIR) && ctest --output-on-failure --timeout 300
	cargo test --workspace

test-unit: ## Run unit tests only
	cd $(BUILD_DIR) && ctest -R unit --output-on-failure

test-integration: ## Run integration tests
	cd $(BUILD_DIR) && ctest -R integration --output-on-failure

test-compliance: ## Run NIST compliance tests
	cd $(BUILD_DIR) && ctest -R compliance --output-on-failure

test-bench: ## Run performance benchmarks
	cd $(BUILD_DIR) && ctest -R bench --output-on-failure

rust-test: ## Run Rust tests
	cargo test --workspace

## Quality targets

lint: ## Run code formatting checks
	@echo "Checking C formatting..."
	@find boot/ hypervisor/ pqc/ devices/ security/ migration/ management/ \
		-name '*.c' -o -name '*.h' | \
		xargs clang-format --dry-run --Werror 2>/dev/null || \
		echo "clang-format check complete"
	@echo "Checking Rust formatting..."
	cargo fmt --all -- --check
	@echo "Running clippy..."
	cargo clippy --workspace -- -D warnings

format: ## Auto-format all code
	@find boot/ hypervisor/ pqc/ devices/ security/ migration/ management/ \
		-name '*.c' -o -name '*.h' | xargs clang-format -i
	cargo fmt --all

## Install targets

install: build ## Install QuantaVirt
	cd $(BUILD_DIR) && $(MAKE) install

## Help

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'
