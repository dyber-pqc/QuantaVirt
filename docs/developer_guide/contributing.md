# Contributing to QuantaVirt

Thank you for your interest in contributing to QuantaVirt. This document
describes the process for submitting changes to the project.

## Getting Started

1. Fork the repository on GitHub.
2. Clone your fork locally:
   ```bash
   git clone https://github.com/<your-user>/quantavirt.git
   cd quantavirt
   ```
3. Add the upstream remote:
   ```bash
   git remote add upstream https://github.com/dyber-inc/quantavirt.git
   ```
4. Create a feature branch from `main`:
   ```bash
   git checkout -b feat/my-feature main
   ```

## Branch Naming Convention

Use the following prefixes:

| Prefix     | Purpose                           | Example                    |
|------------|-----------------------------------|----------------------------|
| `feat/`    | New feature                       | `feat/arm64-svm`           |
| `fix/`     | Bug fix                           | `fix/ept-violation-crash`  |
| `refactor/`| Code restructuring                | `refactor/slab-allocator`  |
| `docs/`    | Documentation changes             | `docs/pqc-architecture`    |
| `test/`    | Test additions or fixes           | `test/migration-fuzz`      |
| `ci/`      | CI/CD pipeline changes            | `ci/arm64-build`           |

## Commit Message Format

QuantaVirt uses Conventional Commits. Each commit message must follow this
format:

```
<type>(<scope>): <description>

[optional body]

[optional footer(s)]
Signed-off-by: Your Name <your.email@example.com>
```

**Types**: `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `ci`, `perf`,
`build`, `chore`.

**Scopes**: `vmm`, `pqc`, `memory`, `scheduler`, `migration`, `device`,
`api`, `cli`, `gui`, `build`, `docs`.

**Examples**:
```
feat(pqc): add ML-KEM-1024 support for cross-datacenter migration

Implements FIPS 203 ML-KEM-1024 parameter set for establishing
PQC tunnels between geographically separated datacenters.

Signed-off-by: Jane Doe <jane@example.com>
```

```
fix(memory): prevent double-free in buddy allocator coalesce

The buddy allocator could double-free a page when two adjacent
buddies were freed concurrently from different VCPUs. Add a
spinlock around the coalesce path.

Fixes: #142
Signed-off-by: John Smith <john@example.com>
```

## Developer Certificate of Origin (DCO)

All commits must include a `Signed-off-by` line certifying that you have the
right to submit the code under the project's license. Add it with:

```bash
git commit -s -m "feat(scope): description"
```

This certifies compliance with the Developer Certificate of Origin v1.1
(https://developercertificate.org/).

## Code Style

See [Coding Style](coding_style.md) for detailed style requirements. The
short version:

- C code: C11, 4-space indentation, `snake_case` functions, `qv_` prefix.
- Rust code: `rustfmt` and `clippy` must pass with no warnings.
- Run `make format` before submitting.

## Pull Request Process

1. Ensure your branch is up to date with `main`:
   ```bash
   git fetch upstream
   git rebase upstream/main
   ```
2. Run the full test suite locally:
   ```bash
   make test          # C tests
   cargo test --all   # Rust tests
   ```
3. Push your branch and open a pull request on GitHub.
4. Fill in the PR template with a description of the change, testing
   performed, and any relevant issue numbers.
5. Ensure CI passes (all checks green).
6. Request review from at least one maintainer.

## Review Criteria

Reviewers will evaluate PRs against these criteria:

- **Correctness**: Does the change work as intended?
- **Security**: Does it introduce any vulnerabilities? Is crypto used correctly?
- **Performance**: Are there unnecessary allocations or VM exits?
- **Style**: Does it follow the coding style guide?
- **Testing**: Are new tests provided for new functionality?
- **Documentation**: Are user-facing changes documented?
- **Commit hygiene**: Are commits atomic and well-described?

## Good First Issues

Issues labeled `good-first-issue` are suitable for new contributors. These
typically involve:

- Adding unit tests for existing functions.
- Improving documentation or code comments.
- Small bug fixes with clear reproduction steps.
- Adding CLI output formatting improvements.

Browse the issue tracker filtered by the `good-first-issue` label to find
a starting point.

## Communication

- **GitHub Issues**: Bug reports, feature requests, and task tracking.
- **GitHub Discussions**: Architecture questions and design proposals.
- **Pull Request comments**: Code review and implementation discussion.

## License

By contributing to QuantaVirt, you agree that your contributions will be
dual-licensed under the Apache License 2.0 and GPLv2, consistent with the
project's licensing.
