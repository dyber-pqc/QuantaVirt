# ===========================================================================
# QuantaVirt Hypervisor - Device Emulation Makefile
# File: devices/Makefile
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================

# Module name
MODULE := devices

# Common device infrastructure (always built)
obj-$(CONFIG_DEVICE_EMULATION) += common/device_model.o
obj-$(CONFIG_DEVICE_EMULATION) += common/dma.o
obj-$(CONFIG_DEVICE_EMULATION) += common/mmio.o
obj-$(CONFIG_DEVICE_EMULATION) += common/pio.o

# ===========================================================================
# Bus Support
# ===========================================================================

# ISA Bus
obj-$(CONFIG_ISA_BUS) += bus/isa/isa_core.o

# PCI Bus
obj-$(CONFIG_PCI_BUS) += bus/pci/pci_core.o
obj-$(CONFIG_PCI_BUS) += bus/pci/pci_config.o
obj-$(CONFIG_PCI_BUS) += bus/pci/pci_bar.o
obj-$(CONFIG_PCI_BUS) += bus/pci/pci_bridge.o
obj-$(CONFIG_PCIE_BUS) += bus/pci/pcie.o
obj-$(CONFIG_PCI_PASSTHROUGH) += bus/pci/passthrough.o

# USB Bus
obj-$(CONFIG_USB_BUS) += bus/usb/usb_core.o
obj-$(CONFIG_USB_XHCI) += bus/usb/xhci.o
obj-$(CONFIG_USB_PASSTHROUGH) += bus/usb/usb_passthrough.o

# ===========================================================================
# Legacy Devices
# ===========================================================================

# Serial
obj-$(CONFIG_SERIAL_8250) += serial/uart_8250.o
obj-$(CONFIG_SERIAL_8250) += serial/pty.o
obj-$(CONFIG_SERIAL_VIRTIO) += serial/virtio_console.o

# Interrupt Controllers
obj-$(CONFIG_PIC_8259) += legacy/pic_8259.o
obj-$(CONFIG_IOAPIC) += legacy/ioapic.o

# Timers
obj-$(CONFIG_PIT_8254) += legacy/pit_8254.o
obj-$(CONFIG_HPET) += legacy/hpet.o

# RTC/CMOS
obj-$(CONFIG_RTC_CMOS) += legacy/rtc_cmos.o

# Input
obj-$(CONFIG_PS2_CONTROLLER) += input/ps2.o
obj-$(CONFIG_INPUT_KEYBOARD) += input/keyboard.o
obj-$(CONFIG_INPUT_MOUSE) += input/mouse.o
obj-$(CONFIG_INPUT_TABLET) += input/tablet.o
obj-$(CONFIG_VIRTIO_INPUT) += input/virtio_input.o

# DMA
obj-$(CONFIG_DMA_8237) += legacy/dma_8237.o

# Floppy
obj-$(CONFIG_FDC) += legacy/fdc.o

# ===========================================================================
# Graphics Devices
# ===========================================================================

obj-$(CONFIG_VGA) += graphics/vga.o
obj-$(CONFIG_VGA) += graphics/framebuffer.o
obj-$(CONFIG_VGA_BOCHS_VBE) += graphics/bochs_vbe.o
obj-$(CONFIG_VIRTIO_GPU) += graphics/virtio_gpu.o
obj-$(CONFIG_QXL) += graphics/qxl.o
obj-$(CONFIG_GPU_PASSTHROUGH) += graphics/gpu_passthrough.o

# ===========================================================================
# Storage Devices
# ===========================================================================

# Controllers
obj-$(CONFIG_IDE) += storage/ide.o
obj-$(CONFIG_AHCI) += storage/ahci.o
obj-$(CONFIG_NVME) += storage/nvme.o
obj-$(CONFIG_SCSI) += storage/scsi.o
obj-$(CONFIG_VIRTIO_BLK) += storage/virtio_blk.o

# Backends
obj-$(CONFIG_STORAGE_RAW) += storage/backends/raw.o
obj-$(CONFIG_STORAGE_QCOW2) += storage/backends/qcow2.o
obj-$(CONFIG_STORAGE_ENCRYPTED) += storage/backends/encrypted.o
obj-$(CONFIG_STORAGE_NETWORK) += storage/backends/network.o
obj-$(CONFIG_STORAGE_FILE) += storage/backends/file.o

# ===========================================================================
# Network Devices
# ===========================================================================

# NICs
obj-$(CONFIG_E1000) += network/e1000.o
obj-$(CONFIG_E1000E) += network/e1000e.o
obj-$(CONFIG_RTL8139) += network/rtl8139.o
obj-$(CONFIG_VIRTIO_NET) += network/virtio_net.o

# Backends
obj-$(CONFIG_NET_TAP) += network/backends/tap.o
obj-$(CONFIG_NET_BRIDGE) += network/backends/bridge.o
obj-$(CONFIG_NET_NAT) += network/backends/nat.o
obj-$(CONFIG_NET_VHOST) += network/backends/vhost.o
obj-$(CONFIG_NET_PQC_TUNNEL) += network/backends/pqc_tunnel.o

# ===========================================================================
# VirtIO
# ===========================================================================

obj-$(CONFIG_VIRTIO) += virtio/virtio_core.o
obj-$(CONFIG_VIRTIO) += virtio/virtqueue.o
obj-$(CONFIG_VIRTIO_PCI) += virtio/virtio_pci.o
obj-$(CONFIG_VIRTIO_MMIO) += virtio/virtio_mmio.o
obj-$(CONFIG_VIRTIO_BALLOON) += virtio/virtio_balloon.o
obj-$(CONFIG_VIRTIO_RNG) += virtio/virtio_rng.o
obj-$(CONFIG_VIRTIO_FS) += virtio/virtio_fs.o
obj-$(CONFIG_VIRTIO_CRYPTO) += virtio/virtio_crypto.o

# ===========================================================================
# TPM
# ===========================================================================

obj-$(CONFIG_TPM) += tpm/tpm_core.o
obj-$(CONFIG_TPM) += tpm/vtpm.o
obj-$(CONFIG_TPM_TIS) += tpm/tpm_tis.o
obj-$(CONFIG_TPM_CRB) += tpm/tpm_crb.o
obj-$(CONFIG_TPM_PQC) += tpm/tpm_pqc.o

# NOTE: the CMake kernel build (build-kernel) compiles every devices/**/*.c via
# GLOB_RECURSE, so vtpm.c/tpm_*.c are already built there; this kbuild list is
# kept in sync for the standalone/legacy make path.

# ===========================================================================
# Firmware
# ===========================================================================

obj-$(CONFIG_FW_CFG) += firmware/fw_cfg.o
obj-$(CONFIG_ACPI_BUILDER) += firmware/acpi_builder.o
obj-$(CONFIG_SMBIOS) += firmware/smbios.o
obj-$(CONFIG_FDT) += firmware/fdt.o

# ===========================================================================
# Build Rules
# ===========================================================================

# Compiler flags for device code
DEVICE_CFLAGS := -I$(src)/include
DEVICE_CFLAGS += -DQUANTAVIRT_DEVICES

# Apply flags to all device objects
ccflags-y += $(DEVICE_CFLAGS)

# Subdirectory builds
subdir-ccflags-y := $(DEVICE_CFLAGS)

# ===========================================================================
# Clean Rules
# ===========================================================================

clean-files := *.o */*.o */*/*.o

# ===========================================================================
# Dependencies
# ===========================================================================

# Ensure common infrastructure is built first
$(obj)/bus/isa/isa_core.o: $(obj)/common/device_model.o
$(obj)/bus/pci/pci_core.o: $(obj)/common/device_model.o
$(obj)/serial/uart_8250.o: $(obj)/bus/isa/isa_core.o
$(obj)/virtio/virtio_core.o: $(obj)/common/device_model.o

# VirtIO devices depend on VirtIO core
$(obj)/virtio/virtio_pci.o: $(obj)/virtio/virtio_core.o
$(obj)/virtio/virtio_mmio.o: $(obj)/virtio/virtio_core.o
$(obj)/virtio/virtio_balloon.o: $(obj)/virtio/virtio_core.o
$(obj)/virtio/virtio_rng.o: $(obj)/virtio/virtio_core.o
$(obj)/virtio/virtio_fs.o: $(obj)/virtio/virtio_core.o
$(obj)/virtio/virtio_crypto.o: $(obj)/virtio/virtio_core.o
$(obj)/storage/virtio_blk.o: $(obj)/virtio/virtio_core.o
$(obj)/network/virtio_net.o: $(obj)/virtio/virtio_core.o
$(obj)/graphics/virtio_gpu.o: $(obj)/virtio/virtio_core.o
$(obj)/input/virtio_input.o: $(obj)/virtio/virtio_core.o
$(obj)/serial/virtio_console.o: $(obj)/virtio/virtio_core.o

# PCI devices depend on PCI core
$(obj)/bus/pci/pci_bridge.o: $(obj)/bus/pci/pci_core.o
$(obj)/bus/pci/pcie.o: $(obj)/bus/pci/pci_core.o
$(obj)/bus/pci/passthrough.o: $(obj)/bus/pci/pci_core.o
$(obj)/storage/ahci.o: $(obj)/bus/pci/pci_core.o
$(obj)/storage/nvme.o: $(obj)/bus/pci/pci_core.o
$(obj)/network/e1000.o: $(obj)/bus/pci/pci_core.o
$(obj)/network/e1000e.o: $(obj)/bus/pci/pci_core.o

# ISA devices depend on ISA core
$(obj)/serial/uart_8250.o: $(obj)/bus/isa/isa_core.o
$(obj)/legacy/pic_8259.o: $(obj)/bus/isa/isa_core.o
$(obj)/legacy/pit_8254.o: $(obj)/bus/isa/isa_core.o
$(obj)/legacy/rtc_cmos.o: $(obj)/bus/isa/isa_core.o
$(obj)/input/ps2.o: $(obj)/bus/isa/isa_core.o