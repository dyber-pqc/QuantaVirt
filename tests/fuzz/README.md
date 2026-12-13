# Fuzzing the guest-facing attack surface

These harnesses link the **real** hypervisor sources (not mocks) into a
userspace binary and drive them with attacker-controlled input under
AddressSanitizer and UndefinedBehaviorSanitizer. The older programs in
`tests/fuzzing/` exercise mock copies of the device models instead.

| Harness | Code under test | What the input controls |
|---|---|---|
| `fuzz_virtio_devices` | `boot/common/guest_virtio_{net,blk}.c`, `guest_mem_window.c`, `devices/virtio/virtio_{core,pci}.c`, `devices/bus/pci/pci_core.c`, `devices/common/pio.c` | Guest RAM contents (descriptor tables, rings, headers) and port I/O to every BAR of both devices |
| `fuzz_insn_decode` | `boot/common/insn_decode.c` | Instruction bytes the MMIO exit handler decodes, in 16/32/64-bit mode |
| `fuzz_pt_walk` | `boot/common/guest_pt_walk.c`, `guest_mem_window.c` | Guest CR3, page tables and the linear address walked |
| `fuzz_aarch64_exit` | `hypervisor/arch/aarch64/el2/el2_exit.c` | ESR_EL2/FAR_EL2/HPFAR_EL2 and the guest register file at an AArch64 exit; checks PC stepping, data-abort decode and the exact register value an emulated load leaves |
| `fuzz_aarch64_stage2` | `hypervisor/arch/aarch64/stage2/stage2.c` | A sequence of stage-2 page/block maps, unmaps and write-protects (and table-allocation failures); checks every translation against a shadow map and that destroy frees every table |
| `fuzz_aarch64_vgic` | `hypervisor/arch/aarch64/gic/vgic.c`, `vm/fdt.c` | Any interleaving of distributor/redistributor MMIO, ICC_SGI1R_EL1 writes, injected and hardware-backed interrupts, and vCPUs entering and leaving the guest (which acknowledges and completes what its list registers hold); checks an interrupt is in at most one LR, reads stay within their size, SGIs and routes name only existing vCPUs. Also reads corrupted guest DTBs: a property returned always lies inside the blob |

The AArch64 harnesses run the code on the build host through
`tests/unit/aarch64_host.h`, as the `tests/unit/test_aarch64_*` tests do.

Guest RAM is a heap allocation, so any device access that escapes it is
reported as a heap-buffer-overflow. That is the guest-to-host escape class.

## Run locally (Linux, clang)

```sh
tests/fuzz/build.sh
mkdir -p corpus/virtio
./build-fuzz/fuzz_virtio_devices -max_total_time=300 corpus/virtio
```

Reproduce a crash: `./build-fuzz/fuzz_virtio_devices crash-<hash>`.

## Run without libFuzzer (any compiler, including Windows/MinGW)

```sh
CC=gcc tests/fuzz/build.sh standalone
FUZZ_ITERS=100000 ./build-fuzz/fuzz_virtio_devices    # random inputs
./build-fuzz/fuzz_virtio_devices crash-<hash>          # replay a CI crash
```

Set `FUZZ_VERBOSE=1` to see the kernel's log output.

## CI

`.github/workflows/security.yml` fuzzes each harness for 2 minutes on every
push and 30 minutes weekly. It keeps a corpus in the Actions cache and uploads
crash reproducers as artifacts.

## Bugs found so far

- VirtIO device-config reads with `offset > sizeof(config)` underflowed the
  length clamp in net, blk and balloon. One guest `inl` from BAR3 made the
  hypervisor `memcpy` about 4 GB onto its own stack. Fixed centrally in
  `virtio_device_read_config` and in each device.
- `insn_decode_mmio` could report `insn_len` greater than the bytes it was
  given, past the architectural 15-byte limit, so guest RIP was advanced by an
  undecoded length.

## Adding a harness

1. Write `fuzz_<name>.c` exporting `LLVMFuzzerTestOneInput`, and optionally
   `LLVMFuzzerInitialize`.
2. Add any missing kernel services to `kernel_stubs.c`, backed by libc so ASan
   sees them.
3. Add a build line in `build.sh` and the harness name to the `fuzz` matrix in
   `security.yml`.

Good next targets: `migration/pqc_migration.c` (decrypt and stream parsing),
the SVM/VMX exit handlers' I/O-string paths, and `devices/storage/nvme.c`.
