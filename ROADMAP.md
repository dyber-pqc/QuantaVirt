# QuantaVirt Roadmap

QuantaVirt is an experimental Type-1 post-quantum hypervisor with a management plane.
The bare-metal kernel is tested under emulators; production workloads are not supported
yet. This roadmap tracks the path from that prototype to production bare-metal
deployment. Current status of each capability: [Known Limitations](README.md#known-limitations).

## Current Release: v1.5.0

Correctness and validation: FIPS 203/204/205 post-quantum crypto from the PQCA libraries
(checked against NIST ACVP vectors), enforced ML-DSA-65 secure boot, TLS verification
between the CLI, agents and QuantaCenter, Intel VMX booted in CI under Bochs, and device
passthrough tested on emulated IOMMUs. Not FIPS 140-3 validated.

---

## Shipped

These milestones are complete and released (see [CHANGELOG.md](CHANGELOG.md) for detail):

| Version | Highlights |
|---------|-----------|
| v1.0.0 | Core hypervisor (Intel VMX + AMD SVM), PQC crypto suite, CLI, self-tests |
| v1.0.1 | Linux guest boot, VirtIO (blk/net), multi-vCPU scheduling |
| v1.0.2 | QuantaCenter: auth, RBAC, pagination, Prometheus/Grafana, Dyber BIOS host integration |
| v1.1.0 | liboqs integration, PQC-hybrid TLS, GUI |
| v1.2.0 | UEFI/OVMF, vTPM, VXLAN/Geneve, iSCSI/NVMe-oF, self-test framework, packaging |
| v1.3.x | ISO boot, VM networking, QuantaVNC + noVNC, snapshots, HA failover, backup foundation |
| v1.4.x | GPU passthrough, cloud-init, templates, firewall, Ceph RBD, WebSocket VNC |
| **v1.5.0** | FIPS 203/204/205 crypto (PQCA), enforced secure boot, TLS verification, VMX and passthrough CI |

Of the original alpha-era milestones, REST/gRPC management, RBAC/MAC and the
CLI/GUI/img/keytool toolchain landed. SEV-SNP/TDX/CCA, live migration with PQC tunnels and
attestation landed as interfaces or prototypes, not working features.

---

## v1.5.x — Correctness and validation (in progress)

- [x] Signed, enforced boot manifest covering the hypervisor and every boot module
- [x] Intel VMX + EPT boot in CI (Bochs); AMD SVM + NPT boot in CI (QEMU)
- [x] Device passthrough on emulated IOMMU (Intel, AMD) and SR-IOV in CI
- [x] Measured benchmarks replacing simulated ones
- [x] Replace the in-tree ML-KEM / ML-DSA with vetted FIPS 203 / 204 implementations (PQCA
      mlkem-native, mldsa-native; SLH-DSA from slhdsa-c), with a blocking ACVP known-answer test
- [ ] Bare-metal validation runs ([docs/testing/HARDWARE_VALIDATION.md](docs/testing/HARDWARE_VALIDATION.md))
- [x] PQC-protected migration for agent-managed VMs (hybrid X25519MLKEM768 TLS tunnel between agents, pinned certificates)
- [x] Signed boot on the UEFI path (`qvboot.efi` verifies the manifest before the hypervisor; UEFI Secure Boot verifies `qvboot`)

---

## v1.5.x — Hardening & Data Protection (in progress)

**Focus**: closing the gaps called out in [Known Limitations](README.md#known-limitations)
and finishing the data-protection stack.

- [x] Version/build metadata consistency across CMake, Cargo, packaging
- [x] PQC keystore wired to real ML-KEM / ML-DSA / SLH-DSA / AEAD primitives (replacing placeholder key material)
- [x] Authenticated at-rest key storage (AES-256-GCM) replacing XOR
- [x] QuantaProtect backup/restore: full + incremental, encrypted, with integration tests
- [x] Verified software-only operation (no QUAC100 accelerator required)
- [x] SLH-DSA (FIPS 205) sign/verify exposed through the keystore
- [x] Backup scheduling, retention enforcement, and S3 target end-to-end coverage
- [x] Expanded aarch64 test coverage to parity with x86_64: host unit tests (stage 2, vGIC, ESR decode, SMMUv3), a QEMU boot test at EL2 with an EL1 guest, an SMMUv3 DMA passthrough test, and fuzzing of exit decoding and stage 2
- [x] aarch64: boot an OS guest (Linux 6.12, SMP), SMP vCPUs (PSCI), lazy FP/SIMD switching, GICv3 redistributor and virtual timer emulation, EL2 MMU on. Tested only under QEMU TCG
- [ ] aarch64: run on ARM hardware
- [x] Side-channel mitigations on VM entry/exit: IBPB, IBRS, L1D flush/VERW, retpolines, Retbleed return thunks (untrained on AMD Zen 1/2 and Hygon), RSB fill on every exit
- [x] SRSO (Inception) mitigation for AMD Zen 3/4 (safe-RET or IBPB on VM exit)
- [ ] Side-channel mitigations validated on affected hardware (AMD Zen 1/2, Intel Skylake-era)

## v1.6.0 — Nested Virtualization

**Focus**: running hypervisors inside guests.

- [x] Nested VMX: VMXON/VMXOFF state machine, VMCS12 shadowing
- [x] VMLAUNCH/VMRESUME L1→L2 entry and exit routing
- [x] Nested EPT and INVEPT/INVVPID emulation
- [x] Nested-VMX capability MSR reporting, including the TRUE_* MSRs
- [x] Full SDM VM-entry checks (segment registers, PDPTEs, host and guest state)
- [x] VM-entry/VM-exit MSR-load and MSR-store areas, VMX-preemption timer
- [x] VMCS shadowing for L1 (VMREAD/VMWRITE bitmaps, shadow VMCS)
- [x] TPR shadow and APIC-access virtualization for L2
- [x] APIC-register virtualization, virtual-interrupt delivery, posted interrupts and x2APIC virtualization for L2
- [ ] PML and VMFUNC (EPTP switching) for L1
- [x] L2 MMIO through L1's EPT; EPT accessed/dirty flags and execute-only pages
- [x] VMX instructions in L2 exit to L1 (L1 can run an L3)
- [x] SMP L1 guests: per-vCPU nested state, VMCS shared across vCPUs
- [x] Per-VM opt-in (`nested_vmx=1`) for the Linux guest
- [x] Nested VMX tested in CI on real VT-x under KVM (Intel runners) as well as Bochs
- [ ] Nested VMX tested on bare-metal Intel hardware
- [x] AMD nested SVM: VMRUN/#VMEXIT, VMLOAD/VMSAVE, STGI/CLGI, INVLPGA, EFER.SVME, VM_CR, VM_HSAVE_PA
- [x] Nested SVM: APM VMRUN consistency checks (VMEXIT_INVALID), intercept merge, L1's I/O and MSR permission maps
- [x] Nested SVM: shadow NPT (NPT12 × NPT01), #NPF to L1, TLB_CONTROL and ASIDs, L2 MMIO through NPT12
- [x] Nested SVM: event injection and EXITINTINFO both ways, V_IRQ/V_TPR, SMP L1 with per-vCPU state
- [x] Per-VM opt-in (`nested_svm=1`) for the Linux guest
- [x] Nested SVM tested in CI under QEMU TCG and on real AMD-V under KVM (AMD runners)
- [x] Nested SVM: decode assists (decoded by L0 when the processor has none) and virtual GIF for L2
- [x] Nested SVM: virtual VMLOAD/VMSAVE and vNMI for L2 (emulated, without the processor's)
- [ ] Nested SVM: LBR virtualization, pause filter, TSC ratio
- [ ] Nested SVM: AVIC for L2
- [ ] Nested SVM: a third level (SVM instructions in L2 that L1 does not intercept)
- [ ] Nested SVM tested on bare-metal AMD hardware

## v2.0.0 — Production Bare-Metal

**Focus**: shipping on real hardware at scale.

- [ ] Production bare-metal deployment and installer hardening
- [ ] QUAC100 silicon support (hardware PQC acceleration in the field)
- [ ] Confidential computing validated end-to-end (SEV-SNP, TDX, ARM CCA)
- [x] Cluster quorum lease between agents (ML-KEM TLS, majority of members); a host that loses it self-fences its HA VMs
- [x] Fencing before HA restart: quorum-lease revocation, fence command (IPMI/PDU script) or admin confirmation; fence watchdog kills HA VMs of a dead agent
- [x] HA restart exactly once, on healthy hosts, by priority, capacity and anti-affinity; a minority partition restarts nothing
- [x] Live migration with shared storage: concurrency limits, bandwidth caps, auto-converge, progress and cancel (API and CLI), over the PQ tunnel
- [x] Host evacuation and maintenance mode
- [x] Tested in CI on three emulated nodes on one runner (migration under memory load, evacuation, fencing, partition)
- [ ] Block migration of VMs on local disks
- [ ] Postcopy migration
- [x] Fencing, HA restarts and migrations carry on after a QuantaCenter restart
- [x] Fence watchdog packaged as a systemd service
- [ ] VMs that survive an agent restart or upgrade (today systemd stops them with the agent, and HA does not notice)
- [ ] Redundant QuantaCenter (needs numbered membership pushes, so that a late one from the old instance is refused)
- [ ] Validated on a real multi-host cluster with shared storage and power fencing
- [ ] Independent security assessment; FIPS 140-3 (CMVP) submission only after the vetted implementations are in
- [ ] Complete documentation suite

---

## Long-term Vision

- **QUAC100 Gen2**: next-generation accelerator with higher throughput
- **Hybrid Cloud**: integration with cloud orchestration platforms
- **Container Support**: lightweight container isolation using hypervisor primitives
- **Formal Verification**: formal proofs for critical isolation properties
