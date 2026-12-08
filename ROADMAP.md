# QuantaVirt Roadmap

QuantaVirt is a Type-1 post-quantum hypervisor with a full management plane. The early
stabilization, security, migration, and tooling milestones are **shipped**; this roadmap
now tracks ongoing hardening and the path to production bare-metal deployment.

## Current Release: v1.4.2

GPU passthrough (VFIO), cloud-init provisioning, VM templates, per-VM firewall/security
groups, Ceph RBD storage, and WebSocket VNC — on top of the full PQC hypervisor and the
QuantaCenter management plane.

---

## Shipped

These milestones are complete and released (see [CHANGELOG.md](CHANGELOG.md) for detail):

| Version | Highlights |
|---------|-----------|
| v1.0.0 | Core hypervisor (Intel VMX + AMD SVM), PQC crypto suite, CLI, KAT-validated tests |
| v1.0.1 | Linux guest boot, VirtIO (blk/net), multi-vCPU scheduling |
| v1.0.2 | QuantaCenter: auth, RBAC, pagination, Prometheus/Grafana, Dyber BIOS host integration |
| v1.1.0 | liboqs integration, PQC-hybrid TLS, GUI |
| v1.2.0 | UEFI/OVMF, vTPM, VXLAN/Geneve, iSCSI/NVMe-oF, FIPS 140-3 module, packaging |
| v1.3.x | ISO boot, VM networking, QuantaVNC + noVNC, snapshots, HA failover, backup foundation |
| **v1.4.0** | GPU passthrough, cloud-init, templates, firewall, Ceph RBD, WebSocket VNC |

The original alpha-era milestones (REST/gRPC management, SEV-SNP/TDX/CCA interfaces,
RBAC/MAC, live migration with PQC tunnels, the CLI/GUI/img/keytool toolchain) all landed
across these releases.

---

## v1.5.0 — Hardening & Data Protection (in progress)

**Focus**: closing the gaps called out in [Known Limitations](README.md#known-limitations)
and finishing the data-protection stack.

- [x] Version/build metadata consistency across CMake, Cargo, packaging
- [x] PQC keystore wired to real ML-KEM / ML-DSA / AEAD primitives (no placeholder crypto)
- [x] Authenticated at-rest key storage (AES-256-GCM) replacing XOR
- [x] QuantaProtect backup/restore: full + incremental, encrypted, with integration tests
- [x] Verified software-only operation (no QUAC100 accelerator required)
- [ ] SLH-DSA (FIPS 205) sign/verify exposed through the keystore
- [ ] Backup scheduling, retention enforcement, and S3 target end-to-end coverage
- [ ] Expanded aarch64 test coverage to parity with x86_64

## v1.6.0 — Nested Virtualization

**Focus**: running hypervisors inside guests.

- [ ] Nested VMX: VMXON/VMXOFF state machine, VMCS12 shadowing
- [ ] VMLAUNCH/VMRESUME L1→L2 entry and exit routing
- [ ] Nested EPT and INVEPT/INVVPID emulation
- [ ] Nested-VMX capability MSR reporting
- [ ] AMD nested SVM (parity track)

## v2.0.0 — Production Bare-Metal

**Focus**: shipping on real hardware at scale.

- [ ] Production bare-metal deployment and installer hardening
- [ ] QUAC100 silicon support (hardware PQC acceleration in the field)
- [ ] Confidential computing validated end-to-end (SEV-SNP, TDX, ARM CCA)
- [ ] Multi-node cluster, HA, and live-migration at scale
- [ ] Third-party security audit and certification
- [ ] Complete documentation suite

---

## Long-term Vision

- **QUAC100 Gen2**: next-generation accelerator with higher throughput
- **Hybrid Cloud**: integration with cloud orchestration platforms
- **Container Support**: lightweight container isolation using hypervisor primitives
- **Formal Verification**: formal proofs for critical isolation properties
