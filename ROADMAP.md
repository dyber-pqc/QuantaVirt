# QuantaVirt Roadmap

## Current Release: v0.1.0 (Alpha)

Initial release with core hypervisor functionality and PQC integration.

---

## v0.2.0 - Stabilization

**Focus**: Hardening the core and completing the management layer.

- [ ] Full REST API with OpenAPI specification
- [ ] gRPC management interface
- [ ] Structured logging with syslog support
- [ ] Prometheus metrics exporter
- [ ] Health check and alerting framework
- [ ] Configuration file validation and hot-reload
- [ ] Unix socket API for local CLI communication

## v0.3.0 - Security Hardening

**Focus**: Production security features.

- [ ] AMD SEV-SNP confidential VM support
- [ ] Intel TDX trust domain support
- [ ] ARM CCA realm management
- [ ] Role-based access control (RBAC)
- [ ] Mandatory access control (MAC) policies
- [ ] Security audit logging
- [ ] VM introspection and anomaly detection
- [ ] Side-channel mitigation hardening

## v0.4.0 - Live Migration

**Focus**: Quantum-safe VM mobility.

- [ ] Pre-copy live migration with dirty page tracking
- [ ] Post-copy migration with demand paging
- [ ] PQC-encrypted migration tunnels (ML-KEM key exchange)
- [ ] TCP and RDMA transport backends
- [ ] LZ4/ZSTD memory page compression
- [ ] Migration bandwidth throttling and scheduling

## v0.5.0 - Tooling & UX

**Focus**: User-facing tools and developer experience.

- [ ] Full CLI implementation (`quantavirt` command)
- [ ] Desktop GUI application (Tauri + Svelte)
- [ ] Disk image management tool (`quantavirt-img`)
- [ ] Key management tool (`quantavirt-keytool`)
- [ ] Interactive VM console
- [ ] Snapshot and restore support

## v1.0.0 - Production Ready

**Focus**: Stability, performance, and certification.

- [ ] FIPS 140-3 compliance for PQC modules
- [ ] NIST PQC test vector validation (full KAT suite)
- [ ] Performance benchmarks vs. KVM/Xen baselines
- [ ] Comprehensive fuzzing campaign
- [ ] Third-party security audit
- [ ] Multi-node cluster support
- [ ] High availability and failover
- [ ] Complete documentation suite

---

## Long-term Vision

- **QUAC100 Gen2**: Next-generation accelerator with higher throughput
- **Hybrid Cloud**: Integration with cloud orchestration platforms
- **Container Support**: Lightweight container isolation using hypervisor primitives
- **GPU Passthrough**: Secure GPU virtualization for AI/ML workloads
- **Formal Verification**: Formal proofs for critical isolation properties
