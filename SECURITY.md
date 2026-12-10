# Security Policy

QuantaVirt is experimental software: a research hypervisor, not production
infrastructure, and nothing in it is FIPS 140-3 validated. We still want to
hear about every vulnerability, and we handle reports as described here.

What is missing or not yet validated is listed under
[Known Limitations](README.md#known-limitations) in the README, and how to
harden an installation is in the
[Security Hardening Guide](docs/admin_guide/security.md). Read them before
reporting: a gap listed there as known is still worth a report if you can
show impact beyond what it describes, but it is not news to us.

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a security
problem.**

Report it privately through GitHub:

1. Go to <https://github.com/dyber-pqc/QuantaVirt/security/advisories/new>
   (the repository's **Security** tab, then **Report a vulnerability**).
2. Describe the problem: affected component and version (release tag or
   commit), how to reproduce it, what an attacker gains, and any fix you
   suggest. A proof of concept helps; please keep it minimal.

This opens a private security advisory visible only to you and the
maintainers. We discuss, fix and coordinate disclosure there, and can add
you to a temporary private fork to work on the fix with us.

If you cannot use GitHub, open a public issue that says only that you have a
security report and need another way to send it, with no details, and we
will arrange one.

## What happens next

These are targets, not guarantees: QuantaVirt is maintained by a small team.
If we are going to miss one, we will tell you in the advisory.

| Step | Target |
|------|--------|
| Acknowledge the report | 3 business days |
| Triage: confirm or reject, assign a severity | 10 business days |
| Status updates while a fix is in progress | at least every 14 days |
| Fix released: Critical / High | 30 days from triage |
| Fix released: Medium / Low | 90 days from triage, or the next release |
| Public disclosure | when the fix is released, and no later than 90 days after the report unless we agree otherwise with you |

If a vulnerability is being exploited or is already public, we will move
faster and may publish a mitigation before a fix.

## CVEs and advisories

We publish every confirmed vulnerability as a GitHub Security Advisory on
this repository and request CVE IDs through it (GitHub is a CVE Numbering
Authority); we do not request CVEs elsewhere. The advisory names the
affected and fixed versions and credits the reporter unless you ask us not
to. Fixed releases are listed in [CHANGELOG.md](CHANGELOG.md).

## Supported versions

| Version | Security fixes |
|---------|----------------|
| 1.5.x | Yes |
| < 1.5 | No: upgrade to the latest 1.5.x |

Fixes ship as a new 1.5.x patch release; we do not backport to older lines.
Unreleased code on `main` is in scope, and we fix it there.

## Severity

We rate severity with CVSS (in the advisory) and this rough guide:

| Severity | Examples |
|----------|----------|
| Critical | Guest-to-host escape (VM exit handling, device emulation, virtio); remote code execution on a host without credentials; bypass of boot-manifest verification |
| High | Unauthenticated access to the QuantaCenter or agent API; privilege escalation from a low QuantaCenter role or a guest to host root; key or secret disclosure; forging a signature the project verifies |
| Medium | Information disclosure between guests or tenants; denial of service of the hypervisor or management plane from a guest or unauthenticated network position |
| Low | Hardening gaps with limited impact; issues needing an already-privileged attacker |

## Scope

In scope: everything in this repository, including

- the bare-metal hypervisor (`boot/`, `kernel/`, `hypervisor/`, `devices/`):
  VM exit handling, guest memory isolation, device emulation and virtio;
- the boot chain: the signed boot manifest, `tools/pqc-sign`, the in-hypervisor
  verifier and the UEFI loader `qvboot` (`boot/efi`);
- QuantaVirt's cryptographic glue (`pqc/`) and how it uses the vendored PQCA
  libraries;
- the management plane: QuantaCenter (`quantacenterd`), the host agent
  (`quantavirt-agent`), the CLI, `quantavirt-tls`, QuantaProtect backups and
  the guest agent;
- the QuantaVirt QEMU build ([dyber-pqc/qemu](https://github.com/dyber-pqc/qemu))
  as the host agent runs it, including the `-sandbox` policy and the firmware
  it loads: report those here;
- the Linux installer, the `.deb`/`.rpm` packages, the container image and
  the release process (workflows, signing, SBOM).

Out of scope:

- Features the README lists as not functional (confidential computing,
  QUAC 100 driver, IOMMU and passthrough in the bare-metal kernel, PQC live
  migration in the kernel). Do report it if code presents a stub as a
  working security control.
- Vulnerabilities in third-party code itself: report those upstream (the
  vendored PQCA libraries in `third_party/pqca` have their own
  `SECURITY.md`; QuantaVNC is a separate repository,
  [dyber-pqc/QuantaVNC](https://github.com/dyber-pqc/QuantaVNC)). Tell us
  too if QuantaVirt is affected or uses the code unsafely.
- Settings documented as insecure, weaker or for development only, such as
  `--no-tls`, `insecure_skip_verify`, `[tls] pqc = "preferred"` (accepts
  classical-only key exchange from outside clients), `[qemu] sandbox = false`,
  a Debug build with `debug_monitor=1`, or disabling
  `QV_SECURE_BOOT_ENFORCE`. A default that silently falls back to one of
  these is in scope.
- Attacks that need an already-compromised host root account, physical
  access to unlocked hardware, or social engineering of maintainers.
- Reports from automated scanners without a demonstrated impact.

## Testing guidelines

Test only against installations you own. Do not access or modify other
people's data, degrade services others depend on, or test against
infrastructure operated by Dyber, Inc. We will not pursue or support legal
action against research done in good faith within this policy, and we will
work with you to understand and fix what you found.
