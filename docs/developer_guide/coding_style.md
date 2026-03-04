# Coding Style Guide

## C Style (Hypervisor Core)

### Language Standard

All C code targets **C11** (`-std=c11`). Use C11 features including
`_Atomic`, `_Static_assert`, `alignas`, and anonymous structs/unions.

### Naming Conventions

| Element          | Convention            | Example                        |
|------------------|-----------------------|--------------------------------|
| Functions        | `qv_<module>_<verb>`  | `qv_vm_create()`               |
| Structs          | `qv_<name>_t`         | `qv_vm_config_t`               |
| Enums            | `QV_<MODULE>_<VALUE>` | `QV_SCHED_CREDIT`              |
| Macros           | `QV_<MODULE>_<NAME>`  | `QV_MAX_VCPUS`                 |
| Local variables  | `snake_case`          | `page_count`                   |
| Global variables | `g_qv_<name>`         | `g_qv_host_info`               |
| File-static vars | `s_<name>`            | `s_initialized`                |

### Indentation and Formatting

- 4 spaces per indentation level. No tabs.
- Opening braces on the same line for functions, structs, and control flow.
- Maximum line length: 100 characters.
- Single blank line between functions. No trailing whitespace.

```c
int qv_vm_create(const qv_vm_config_t *config, qv_vm_t **out_vm) {
    if (config == NULL || out_vm == NULL) {
        return -QV_ERR_INVALID_ARG;
    }

    qv_vm_t *vm = qv_slab_alloc(&g_qv_vm_cache);
    if (vm == NULL) {
        return -QV_ERR_NOMEM;
    }

    vm->id = qv_atomic_inc(&s_next_vm_id);
    vm->state = QV_VM_STATE_CREATED;

    *out_vm = vm;
    return 0;
}
```

### Error Handling

- Functions return `int` with 0 for success and negative `QV_ERR_*` codes
  for failure.
- Resource cleanup uses `goto cleanup` pattern for multi-step operations.
- Never silently ignore error codes from called functions.

```c
int qv_migration_start(qv_vm_t *vm, const char *dest_host) {
    int ret;

    ret = qv_pqc_establish_tunnel(dest_host, &vm->mig_tunnel);
    if (ret < 0) {
        goto err_tunnel;
    }

    ret = qv_vm_pause(vm);
    if (ret < 0) {
        goto err_pause;
    }

    return 0;

err_pause:
    qv_pqc_destroy_tunnel(vm->mig_tunnel);
err_tunnel:
    return ret;
}
```

### Memory Patterns

- Always check allocation return values.
- Use `qv_mem_zeroize()` for security-sensitive data before freeing.
- Prefer stack allocation for small, fixed-size buffers.
- Document ownership semantics in function comments (caller-frees vs
  callee-frees).

### Struct Naming and Layout

```c
/* Forward declaration */
typedef struct qv_vm qv_vm_t;

struct qv_vm {
    uint64_t       id;
    qv_vm_state_t  state;
    qv_vcpu_t     *vcpus;
    uint32_t       vcpu_count;
    qv_mem_slot_t *mem_slots;
    uint32_t       mem_slot_count;
    /* PQC keys for this VM */
    qv_pqc_key_t  *encryption_key;
};
```

### File Headers

Every `.c` and `.h` file must begin with the license header:

```c
/*
 * QuantaVirt Hypervisor
 * Copyright (c) Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
 *
 * <brief description of the file's purpose>
 */
```

### Header File Patterns

- Use `#pragma once` as the include guard.
- Group includes: system headers, then project headers, separated by a
  blank line.
- Declare public API functions with `QV_API` attribute macro.

```c
#pragma once

#include <stdint.h>
#include <stdbool.h>

#include "qv_types.h"
#include "qv_error.h"

QV_API int qv_vm_create(const qv_vm_config_t *config, qv_vm_t **out_vm);
QV_API int qv_vm_destroy(qv_vm_t *vm);
```

## Rust Style (CLI and GUI)

### Edition and Toolchain

All Rust code uses **edition 2021**. The minimum supported Rust version
(MSRV) is 1.75.

### Formatting and Linting

- All code must pass `cargo fmt` with default settings.
- All code must pass `cargo clippy -- -D warnings` with no warnings.
- Run both before committing:
  ```bash
  cargo fmt --check
  cargo clippy -- -D warnings
  ```

### Error Handling

- Use `anyhow::Result` for application-level errors in the CLI.
- Use `thiserror` for library-level error types.
- Never use `.unwrap()` in production code; use `.expect("reason")` only
  for invariants that are truly impossible to violate.

### Module Organization

```
cli/src/
  main.rs          # Entry point, argument parsing
  commands/
    mod.rs         # Command dispatch
    vm.rs          # VM subcommands
    crypto.rs      # Crypto subcommands
    storage.rs     # Storage subcommands
    network.rs     # Network subcommands
    system.rs      # System subcommands
  api/
    mod.rs         # API client
    rest.rs        # REST client implementation
    grpc.rs        # gRPC client implementation
  output/
    mod.rs         # Output formatting (table, JSON, YAML)
```

## Logging Conventions

### C Logging

Use the `qv_log` family of macros with severity levels:

| Level   | Macro             | Purpose                              |
|---------|-------------------|--------------------------------------|
| ERROR   | `qv_log_error()`  | Unrecoverable errors                 |
| WARN    | `qv_log_warn()`   | Recoverable issues, degraded state   |
| INFO    | `qv_log_info()`   | Significant operational events       |
| DEBUG   | `qv_log_debug()`  | Development/troubleshooting detail   |
| TRACE   | `qv_log_trace()`  | Fine-grained execution tracing       |

```c
qv_log_info("vm", "VM %lu created with %u VCPUs", vm->id, vm->vcpu_count);
qv_log_error("pqc", "ML-KEM decapsulation failed: %s", qv_strerror(ret));
```

### Rust Logging

Use the `tracing` crate with the same severity levels:

```rust
tracing::info!(vm_id = %id, vcpus = count, "VM created");
tracing::error!(error = %e, "Failed to connect to API");
```

## Further Reading

- [Building](building.md)
- [Testing](testing.md)
- [Contributing](contributing.md)
