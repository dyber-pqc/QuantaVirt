# Contributing to QuantaVirt

Thank you for your interest in contributing to QuantaVirt. This guide covers everything you need to get started.

## Getting Started

1. Fork the repository on GitHub
2. Clone your fork locally
3. Create a feature branch from `main`
4. Make your changes following the guidelines below
5. Submit a pull request

## Development Setup

### Prerequisites

- GCC 11+ or Clang 14+ (C11 support required)
- CMake 3.20+
- Rust 1.75+ (for CLI and GUI tools)
- Python 3.8+ (for testing scripts)
- QEMU (for integration testing)

### Building

```bash
git clone https://github.com/<your-fork>/quantavirt.git
cd quantavirt
mkdir build && cd build
cmake -DENABLE_DEBUG=ON -DENABLE_TESTS=ON ..
make -j$(nproc)
```

### Running Tests

```bash
# All tests
cd build && ctest --output-on-failure

# Unit tests only
ctest -R unit

# Rust tests
cargo test --workspace
```

## Code Style

### C Code

- **Standard**: C11
- **Formatting**: Use `.clang-format` (run `clang-format -i <file>` before committing)
- **Naming**: `snake_case` for functions and variables, `UPPER_CASE` for macros and constants
- **Function prefixes**: Use module-specific prefixes (e.g., `svm_init`, `pci_device_alloc`)
- **Error handling**: Return negative errno values (`-EINVAL`, `-ENOMEM`, etc.)
- **Memory**: Always check allocation return values, clean up on error paths
- **Headers**: Use `#ifndef QUANTAVIRT_PATH_FILE_H` include guards

### Rust Code

- **Edition**: 2021
- **Formatting**: Run `cargo fmt` before committing
- **Linting**: Run `cargo clippy` and address all warnings
- **Error handling**: Use `anyhow::Result` for application code, `thiserror` for library errors

### File Headers

Every source file must include the SPDX license header:

```c
/* ===========================================================================
 * QuantaVirt Hypervisor - Module Name
 * File: path/to/file.c
 * Copyright (c) 2024-2025 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
 * ===========================================================================
 */
```

## Pull Request Process

1. **One concern per PR**: Keep pull requests focused on a single change
2. **Write tests**: New features must include tests; bug fixes should include a regression test
3. **Update docs**: If your change affects user-facing behavior, update the relevant documentation
4. **Sign your commits**: Use `git commit -s` to add a Signed-off-by line (DCO)
5. **Pass CI**: All checks must pass before review

### Commit Messages

Follow conventional commit format:

```
<type>(<scope>): <description>

[optional body]

Signed-off-by: Your Name <email@example.com>
```

Types: `feat`, `fix`, `docs`, `refactor`, `test`, `build`, `ci`, `perf`

Scopes: `hypervisor`, `pqc`, `devices`, `security`, `migration`, `management`, `cli`, `gui`, `boot`

Examples:
- `feat(pqc): add ML-KEM-1024 parameter set`
- `fix(devices): correct PCIe BAR sizing for 64-bit BARs`
- `docs(security): add attestation protocol specification`

### Review Criteria

- Code follows the project style guidelines
- Changes are well-tested and pass CI
- Security-sensitive changes have been reviewed for vulnerabilities
- PQC-related changes reference relevant NIST standards
- No regressions in existing tests or benchmarks

## Areas for Contribution

### Good First Issues

Look for issues labeled `good-first-issue` on GitHub. These typically include:
- Documentation improvements
- Test coverage expansion
- Minor bug fixes
- Code style cleanup

### High-Impact Areas

- **PQC optimization**: Algorithm performance improvements
- **Device emulation**: New device models or improvements to existing ones
- **Platform support**: ARM64 feature parity with x86_64
- **Security**: Fuzzing, static analysis, vulnerability fixes
- **Documentation**: Architecture guides, API docs, tutorials

## Security Vulnerabilities

**Do NOT submit security vulnerabilities as public issues or pull requests.**

Please see [SECURITY.md](SECURITY.md) for responsible disclosure instructions.

## Communication

- **GitHub Issues**: Bug reports and feature requests
- **GitHub Discussions**: Questions and design proposals
- **Pull Requests**: Code contributions

## License

By contributing, you agree that your contributions will be licensed under the same dual license as the project (Apache 2.0 OR GPLv2). See [LICENSE](LICENSE) for details.
