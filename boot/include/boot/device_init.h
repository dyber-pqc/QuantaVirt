/* ===========================================================================
 * QuantaVirt Hypervisor - Device Subsystem Initialization
 * File: boot/include/boot/device_init.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_DEVICE_INIT_H
#define QUANTAVIRT_BOOT_DEVICE_INIT_H

#include <boot/types.h>

/**
 * Initialize the device emulation subsystem.
 * Sets up PIO dispatch, MMIO dispatch, and registers standard device ports.
 * Must be called after memory/heap initialization.
 *
 * @return 0 on success, negative error code on failure
 */
int device_init(void);

/**
 * Shut down the device emulation subsystem.
 */
void device_shutdown(void);

/**
 * Get the PCI discovery guest test bytecode and size.
 * This guest enumerates PCI bus, finds VirtIO device at slot 1,
 * reads BAR0, accesses VirtIO common config, and reports results
 * via debug port (0xE9).
 *
 * Expected output characters:
 *   'P' = PCI device found (vendor 0x1AF4)
 *   'V' = VirtIO features read successfully
 *   'F' = PCI device not found (failure)
 *
 * @param code_out  Pointer to receive bytecode pointer
 * @param size_out  Pointer to receive bytecode size
 */
void device_get_pci_test_guest(const uint8_t **code_out, size_t *size_out);

/**
 * Get the MMIO test guest bytecode and size.
 * This guest reads from an MMIO region at 0x00A00000 and verifies
 * it returns the expected magic value (0xCAFEBABE).
 *
 * Expected output characters:
 *   'M' = MMIO read returned correct value
 *   'F' = MMIO read failed (wrong value)
 *
 * @param code_out  Pointer to receive bytecode pointer
 * @param size_out  Pointer to receive bytecode size
 */
void device_get_mmio_test_guest(const uint8_t **code_out, size_t *size_out);

/* 64-bit long-mode version of the same guest (position-independent; the
 * guest needs page tables mapping 0xA00000). Also resets the device. */
void device_get_mmio_test_guest64(const uint8_t **code_out, size_t *size_out);

/* Last value the MMIO self-test guest stored at offset 4 (expect 0x12345678). */
uint32_t device_mmio_test_scratch(void);

/**
 * Get the interrupt injection test guest bytecode and size.
 * This guest sets up an IVT entry for vector 0x30, enables interrupts,
 * then HLTs.  The hypervisor should inject INT 0x30 on the HLT exit.
 * The ISR outputs 'I' via debug port, then IRETs back to a second HLT.
 *
 * Expected output: 'I' = interrupt delivered successfully
 *
 * @param code_out  Pointer to receive bytecode pointer
 * @param size_out  Pointer to receive bytecode size
 */
void device_get_irq_test_guest(const uint8_t **code_out, size_t *size_out);

/**
 * Check for and consume a pending IRQ injection request.
 * Called by VM exit handlers after processing PIO exits.
 *
 * @return  Vector number (0-255) if injection requested, -1 if none
 */
int device_get_pending_irq(void);

/**
 * Get the VirtIO initialization test guest bytecode and size.
 * This guest performs the full VirtIO status register dance via PIO:
 *   Reset → ACKNOWLEDGE → DRIVER → FEATURES_OK → DRIVER_OK
 *
 * Expected output: 'D' = DRIVER_OK reached successfully
 *                  'F' = FEATURES_OK was rejected
 *
 * @param code_out  Pointer to receive bytecode pointer
 * @param size_out  Pointer to receive bytecode size
 */
void device_get_virtio_init_test_guest(const uint8_t **code_out, size_t *size_out);

/**
 * Get VirtIO balloon init test guest bytecode.
 *
 * x86 real-mode code that performs VirtIO init dance on the balloon
 * device at PCI slot 4 (BAR0 = 0xF000, BAR3 = 0xF200):
 *   Reset → ACKNOWLEDGE → DRIVER → FEATURES_OK → DRIVER_OK
 *   Then reads device config (num_pages) and verifies it is 0.
 *
 * Success: outputs 'B' via port 0xE9
 * Failure: outputs 'F' via port 0xE9
 *
 * @param code_out  Pointer to receive bytecode pointer
 * @param size_out  Pointer to receive bytecode size
 */
void device_get_balloon_init_test_guest(const uint8_t **code_out, size_t *size_out);

/**
 * Get VirtIO-net loopback test guest bytecode.
 *
 * x86 real-mode code that performs VirtIO init dance on the net device
 * at PCI slot 3 (BAR0=0xE000), sets up RX queue 0 and TX queue 1
 * with pre-populated descriptor rings at 0x8000-0x8FFF, kicks TX,
 * then verifies that loopback echoed the packet into RX.
 *
 * The C test function must pre-populate descriptor rings before
 * running this guest code.
 *
 * Success: outputs 'L' via port 0xE9
 * Failure: outputs 'F' via port 0xE9
 *
 * @param code_out  Pointer to receive bytecode pointer
 * @param size_out  Pointer to receive bytecode size
 */
void device_get_net_loopback_test_guest(const uint8_t **code_out, size_t *size_out);

/**
 * Get the PCI host bridge.
 * Used by VirtIO-blk/net to register PCI devices on the bus.
 *
 * @return Pointer to PCI host, or NULL if not initialized
 */
struct pci_host *device_get_pci_host(void);

#endif /* QUANTAVIRT_BOOT_DEVICE_INIT_H */
