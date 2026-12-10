# Hardware validation

What CI proves, what only real hardware can, and how to run the hardware
checks. Record each run in the table at the end; a claim in the README or a
datasheet should point to a row here.

## What CI covers (emulated)

| Area | CI job | What it shows | What it does not |
|---|---|---|---|
| AMD SVM + NPT | `boot-smoke` (QEMU TCG) | Hypervisor boots, guest self-tests pass, 256M/1G/6G RAM layouts | Real SVM silicon, timing, errata |
| Intel VMX + EPT | `vmx-bochs` (Bochs, SeaBIOS) | VMCS setup, EPT, EPT-violation MMIO path in real mode and in a 64-bit paged guest (the guest page walk) | Real VT-x silicon, timing, errata |
| PQC secure boot | `boot-smoke` | Signed manifest verifies; unsigned, tampered (code, `.data`, modules, module or hypervisor command line), unlisted-module, wrong-key and rollback boots are refused | TPM measurement |
| UEFI Secure Boot + `qvboot` | `uefi-secure-boot` (QEMU TCG, OVMF with a CI key enrolled) | Firmware runs only the signed `qvboot.efi`; `qvboot` verifies the manifest, hands off to the hypervisor, which verifies again and passes its guest self-tests; `qvboot` refuses a changed hypervisor, entry point, module, command line, unlisted module, wrong key and broken signature | Vendor firmware, real ESPs, TPM measurement |
| IOMMU + SR-IOV passthrough | `passthrough-vm` (QEMU intel-iommu / amd-iommu, igb) | Agent's passthrough checks and vfio binding on real sysfs; VF IOMMU-group isolation; VFIO DMA mapping | Physical IOMMU, real NICs/GPUs, booting a guest with the device |
| Instruction decoder, page walk, virtio | `fuzz` (libFuzzer) | No crashes or out-of-bounds on arbitrary input | - |

## What is not implemented (validation cannot start yet)

These are listed so nobody schedules hardware time for them: they need code
first.

- **SEV-SNP / TDX / CCA in the QuantaVirt kernel.** SEV-SNP is simulated,
  TDX initialization never runs, CCA is a stub. Agent-managed VMs run on
  QEMU/KVM, which supports SNP and TDX on suitable hosts, but the agent does
  not configure them.
- **QUAC 100.** There is no working driver; the code has conflicting device
  IDs and does not link. Needs the device and its SDK.
- **PQC live migration.** The kernel's PQC migration is a self-test mock.
  Agent migrations use QEMU migration over plain TCP.
- **SR-IOV / IOMMU in the QuantaVirt kernel.** The kernel has no IOMMU or
  SR-IOV support; passthrough exists only for agent-managed (QEMU/KVM) VMs.
- **Persistent storage, multiple guests** in the QuantaVirt kernel: it boots
  one Linux guest with a RAM disk.

## Procedures

### 1. Bare-metal boot (Intel and AMD)

Needs: one Intel host with VT-x + EPT, one AMD host with SVM + NPT, serial
console (or IPMI SoL), USB stick.

```
cmake -B build-kernel -DBUILD_KERNEL=ON -DQV_BOOT_PUBKEY=/secure/boot_pk.bin
cmake --build build-kernel --target quantavirt-mb.elf
make -C tools/pqc-sign
QV_SIGN_KEY=/secure/boot_sk.bin bash scripts/build-usb-image.sh
```

Boot with serial at 115200 and capture the log. Pass: `[PQC] VERIFIED`,
`All guest execution tests passed!`, and the guest Linux reaches its
console. Repeat with the manifest removed and with one byte of
`quantavirt-mb.elf` changed on the stick: both must stop at
`Secure boot is enforced; halting`.

Record: CPU model and microcode, firmware version, RAM, the full serial log.

### 2. VM exit latency

The self-tests print `[BENCH] svm_cpuid_exit_roundtrip_cycles=N` or
`vmx_...`. Collect them from the bare-metal log of procedure 1:

```
bash scripts/testing/benchmark.sh --serial-log serial.log --output results.json
```

For a KVM reference on the same host, run a guest with `cpuid` in a loop
(e.g. `perf stat -e kvm:kvm_exit` while it runs) and compare cycles per
exit. Numbers from QEMU TCG, Bochs or nested KVM are not meaningful.

### 3. PQC performance

```
make -C tools/pqc-bench && tools/pqc-bench/bench-pqc --iterations 1000
```

These time the vendored PQCA implementations (portable C backends), the
code the kernel runs.

### 4. IOMMU and DMA isolation (agent-managed VMs)

Needs: host with VT-d or AMD-Vi enabled in firmware, `intel_iommu=on` or
`amd_iommu=on`, and a spare PCIe device (NIC or GPU).

```
quantavirt-agent --hw-report
quantavirt-agent --passthrough-check 0000:BB:DD.F
quantavirt-agent --passthrough-bind  0000:BB:DD.F
gcc -O2 -o vfio_dma_test tests/passthrough/vfio_dma_test.c
./vfio_dma_test GROUP 0000:BB:DD.F
```

Then start a VM with the device through QuantaCenter. Pass: the device works
in the guest; `dmesg` on the host shows no DMAR/AMD-Vi faults during normal
use. Negative check: try to pass through a device whose IOMMU group also
contains a host-owned device; the agent must refuse (`group-not-viable`).

### 5. SR-IOV tenant isolation

Needs: SR-IOV NIC (e.g. Intel E810/X710, Mellanox ConnectX-5+), switch port.

1. `echo 4 > /sys/bus/pci/devices/PF/sriov_numvfs`; check each VF has its
   own IOMMU group (`--passthrough-check` on each).
2. Give VF0 to tenant VM A and VF1 to tenant VM B, each on its own VLAN
   (`ip link set PF vf 0 vlan 100 spoofchk on trust off`).
3. From VM A: spoof B's MAC, send to B's VLAN, try to change its own VLAN.
   Pass: nothing reaches B (capture on B and on the switch), and the PF
   driver reports spoofed packets dropped.
4. Check the agent refuses to pass through the PF while VFs are active.

### 6. Comparison with KVM / Proxmox

Agent-managed VMs *are* QEMU/KVM, so comparing them with plain KVM or
Proxmox measures configuration (CPU model, virtio options, hugepages), not a
different hypervisor. Run the same guest image and benchmark (`fio` 4k
random read/write on virtio-blk, `iperf3` on virtio-net, `sysbench cpu`) on
all three with matched settings, and publish the settings with the numbers.

The QuantaVirt kernel itself cannot be compared yet: it runs one built-in
guest from a RAM disk, with no disk or network path to benchmark.

### 7. Third-party

- **Independent security assessment**: scope the QuantaVirt kernel's guest
  exit handlers and device emulation, the agent and QuantaCenter APIs, and
  the boot chain. Provide this file, the fuzz targets and CI logs.
- **FIPS 140-3**: nothing in QuantaVirt is a validated module. ML-KEM,
  ML-DSA and SLH-DSA are the PQCA implementations and pass NIST ACVP
  vectors in CI, so "uses algorithms specified in FIPS 203/204/205" is
  accurate; "FIPS validated" or "FIPS compliant" is not. A validation would
  also need an SP 800-90B assessment of the entropy source (RDSEED/RDRAND,
  or the QUAC 100 QRNG once its driver works).

## Results

| Date | Procedure | Hardware | Result | Log |
|---|---|---|---|---|
| | | | | |
