# Hardware compatibility, GPUs and accelerator cards

QuantaVirt hosts can hand GPUs and accelerator cards to guests with VFIO. Before
you plan a deployment, or when a passthrough VM will not start, ask the host
agent what it sees:

```sh
quantavirt-agent --hw-report          # human-readable
quantavirt-agent --hw-report --json   # machine-readable
```

The same report is served by a running agent at `GET /api/v1/system/hardware`
(agent token required, like every `/api/v1` route). The command exits non-zero
only when the host cannot run VMs at all.

## What is checked

| Check | Pass | Otherwise |
|-------|------|-----------|
| `cpu-virtualization` | VT-x (`vmx`) or AMD-V (`svm`) | **Fail**: enable virtualization in firmware |
| `cpu-slat` | EPT / NPT present | Warn: guest memory virtualization is slow |
| `cpu-crypto` | AES-NI and AVX2 | Warn: software PQC and encryption are slow |
| `kvm` | `/dev/kvm` exists | **Fail**: load `kvm_intel` / `kvm_amd` |
| `memory` | 4 GiB or more | Warn: test VMs only |
| `hugepages` | hugepages reserved | Info: set `vm.nr_hugepages` for large VMs |
| `ecc` | EDAC memory controller present | Info: ECC recommended for production |
| `numa` | — | Info on multi-socket hosts: pin VMs, GPUs and accelerators to one node |
| `iommu` | IOMMU groups exist | Warn: no passthrough (boot with `intel_iommu=on` / `amd_iommu=on`) |
| `gpu-passthrough` | one line per GPU | see below |
| `accelerator-passthrough` | one line per accelerator | see below |

## Device classes

The report recognises these devices by PCI vendor, device and class:

- **GPUs**: NVIDIA, AMD, Intel (discrete and integrated), and others such as BMC VGA. Compute GPUs that report as 3D controllers (`0x0302`) or display controllers (`0x0380`) are included.
- **GPU audio**: the HDMI/DP audio function of a discrete card. It is passed through together with its GPU.
- **QUAC100**: Dyber's post-quantum crypto accelerator (`1de5:0100`).
- **Crypto offload**: Intel QuickAssist (QAT) physical and virtual functions, and PCI encryption controllers.
- **FPGA**: Xilinx/AMD (`10ee`) and Altera/Intel (`1172`) cards.
- **AI / processing accelerators**: PCI class `0x12`, for example NPUs and Habana Gaudi.
- **Co-processors**: PCI class `0x0b40`.

## Passthrough verdicts

Each GPU and accelerator gets a verdict of `ready`, `ready_with_warnings` or
`blocked`, plus findings with stable codes:

| Code | Severity | Meaning |
|------|----------|---------|
| `no-iommu` | blocker | Device has no IOMMU group |
| `group-not-viable` | blocker | Its IOMMU group contains a device the host is using (driver other than vfio-pci, pci-stub, pcieport). Move the card or enable ACS. |
| `sriov-pf-active` | blocker | SR-IOV VFs are enabled on this physical function: pass a VF instead |
| `bridge` | blocker | PCI bridges cannot be passed through |
| `boot-vga` | warning | The GPU drives the host console |
| `amd-reset` | warning | AMD GPU without FLR: may not recover after a guest reboot (see `vendor-reset`) |
| `no-reset` | warning | The kernel has no reset method for the device |
| `companions` | info | Other functions of the card (e.g. HDMI audio) that go to the same guest |
| `sriov-capable`, `sriov-vf`, `prefer-vf` | info | SR-IOV sharing options |
| `mdev-capable` | info | Mediated device (vGPU / SIOV) types for sharing a card |
| `quac100`, `fpga`, `igpu` | info | Device-specific notes |
| `will-unbind`, `already-bound` | info | What happens to the host driver |

## Assigning devices to a VM

- `gpu_passthrough`: one PCI address, e.g. `"0000:01:00.0"`.
- `pci_devices`: a list of further devices (accelerator cards, extra GPUs, QAT VFs), up to 16.

At VM start the agent assesses each device and refuses to start the VM if any is
`blocked`. It then gives the device and its companion functions to vfio-pci
through each device's `driver_override`. Only those exact functions change
driver. Earlier releases wrote the vendor:device ID to `vfio-pci/new_id`, which
also grabbed every identical card the host was using.

## How this is tested

- **Simulated hosts:** `tools/quantavirt-agent/src/hw/` is unit-tested against simulated sysfs/procfs trees:
  - an NVIDIA workstation with HDMI audio;
  - an identical second GPU that must not be touched;
  - an AMD card with no FLR on the boot display;
  - a GPU sharing an IOMMU group with the SATA controller;
  - a host with the IOMMU off;
  - QAT PF/VF with SR-IOV;
  - an Alveo FPGA, a Gaudi NPU, a QUAC100, and an A100 with vGPU types;
  - a dual-socket H100 server, and a laptop without VT-x.
- **Real runner:** CI also runs the report on a real Linux runner and uploads it as the `hw-report` artifact.
- **Allocators:** guest RAM handling in the bootable hypervisor is covered by unit tests of the real page, heap and slab allocators, under ASan and UBSan in CI.
- **Boot test:** a QEMU boot test boots the hypervisor with 256 MiB, 1 GiB and 6 GiB of RAM. The 6 GiB run has memory above the 4 GiB PCI hole.
