/* ===========================================================================
 * QuantaVirt Hypervisor - AMD PSP (Platform Security Processor) Mailbox
 * File: hypervisor/arch/x86_64/svm/psp_mailbox.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Low-level interface to the AMD Platform Security Processor (PSP) via
 * MMIO mailbox registers. The PSP manages SEV/SEV-ES/SEV-SNP encryption
 * keys and enforces platform security policy.
 *
 * Reference: AMD SEV API Specification, Rev 0.24
 * Reference: AMD SEV-SNP ABI Specification, Rev 1.55
 */

#ifndef QUANTAVIRT_SVM_PSP_MAILBOX_H
#define QUANTAVIRT_SVM_PSP_MAILBOX_H

#include <stdint.h>

/* ===========================================================================
 * PSP Mailbox Register Offsets (from PSP MMIO base)
 * ===========================================================================
 */

/* SEV command buffer register — physical address of command struct */
#define PSP_CMDRESP_ADDR        0x9C0
/* SEV command/response register — write command ID, read response */
#define PSP_CMDRESP_CMD         0x9C4
/* Command response status */
#define PSP_CMDRESP_STATUS      0x9C8

/* Command register bits */
#define PSP_CMD_IOC             (1U << 0)    /* Interrupt on completion */
#define PSP_CMD_SEV_CMD_SHIFT   16           /* Command ID shifted left 16 */
#define PSP_CMD_RESPONSE_READY  (1U << 31)   /* Set by PSP when done */

/* PSP PCI Device IDs (to discover PSP BAR) */
#define PSP_PCI_VENDOR_AMD      0x1022
#define PSP_PCI_DEVICE_ZEN1     0x1456       /* Zen 1 (Naples) */
#define PSP_PCI_DEVICE_ZEN2     0x1486       /* Zen 2 (Rome) */
#define PSP_PCI_DEVICE_ZEN3     0x14B5       /* Zen 3 (Milan) */
#define PSP_PCI_DEVICE_ZEN4     0x14CA       /* Zen 4 (Genoa) */

/* Timeout for PSP command completion (milliseconds) */
#define PSP_CMD_TIMEOUT_MS      10000

/* ===========================================================================
 * PSP Command Structures (placed in physical memory, address given to PSP)
 * ===========================================================================
 */

/* SEV INIT command (0x001) — no additional data */

/* SEV LAUNCH_START command (0x030) */
typedef struct __attribute__((packed)) {
    uint32_t    handle;         /* Out: guest handle */
    uint32_t    policy;         /* In: guest policy */
    uint64_t    dh_cert_addr;   /* In: DH certificate address (0 if none) */
    uint32_t    dh_cert_len;    /* In: DH certificate length */
    uint32_t    reserved;
    uint64_t    session_addr;   /* In: session data address (0 if none) */
    uint32_t    session_len;    /* In: session data length */
    uint32_t    reserved2;
} psp_launch_start_t;

/* SEV LAUNCH_UPDATE_DATA command (0x031) */
typedef struct __attribute__((packed)) {
    uint32_t    handle;         /* In: guest handle */
    uint32_t    reserved;
    uint64_t    address;        /* In: physical address of data to encrypt */
    uint32_t    length;         /* In: length of data */
    uint32_t    reserved2;
} psp_launch_update_data_t;

/* SEV LAUNCH_MEASURE command (0x033) */
typedef struct __attribute__((packed)) {
    uint32_t    handle;         /* In: guest handle */
    uint32_t    reserved;
    uint64_t    measure_addr;   /* In/Out: physical address of measurement buffer */
    uint32_t    measure_len;    /* In/Out: measurement buffer length */
    uint32_t    reserved2;
} psp_launch_measure_t;

/* SEV LAUNCH_FINISH command (0x035) */
typedef struct __attribute__((packed)) {
    uint32_t    handle;         /* In: guest handle */
    uint32_t    reserved;
} psp_launch_finish_t;

/* SEV ACTIVATE command (0x080) */
typedef struct __attribute__((packed)) {
    uint32_t    handle;         /* In: guest handle */
    uint32_t    asid;           /* In: ASID to assign */
} psp_activate_t;

/* SEV DEACTIVATE command (0x081) */
typedef struct __attribute__((packed)) {
    uint32_t    handle;         /* In: guest handle */
    uint32_t    reserved;
} psp_deactivate_t;

/* SEV DECOMMISSION command (0x082) */
typedef struct __attribute__((packed)) {
    uint32_t    handle;         /* In: guest handle */
    uint32_t    reserved;
} psp_decommission_t;

/* SEV GUEST_STATUS command (0x060) */
typedef struct __attribute__((packed)) {
    uint32_t    handle;         /* In: guest handle */
    uint32_t    policy;         /* Out: guest policy */
    uint32_t    asid;           /* Out: assigned ASID */
    uint8_t     state;          /* Out: guest state */
    uint8_t     reserved[3];
} psp_guest_status_t;

/* SEV PLATFORM_STATUS command (0x004) */
typedef struct __attribute__((packed)) {
    uint8_t     api_major;      /* Out: API major version */
    uint8_t     api_minor;      /* Out: API minor version */
    uint8_t     state;          /* Out: platform state */
    uint8_t     flags;          /* Out: platform flags */
    uint32_t    config;         /* Out: platform configuration */
    uint32_t    build_id;       /* Out: firmware build ID */
    uint32_t    guest_count;    /* Out: number of active guests */
} psp_platform_status_t;

/* PSP command result */
typedef struct {
    int         ret;            /* 0 on success, -errno on failure */
    uint32_t    psp_error;      /* PSP-specific error code */
    uint32_t    fw_error;       /* Firmware error code */
} psp_result_t;

/* ===========================================================================
 * PSP State
 * ===========================================================================
 */

typedef struct {
    int         initialized;
    uint64_t    mmio_base;      /* PSP MMIO base (mapped from PCI BAR) */
    volatile uint32_t *regs;    /* Mapped MMIO register pointer */
    uint8_t     api_major;
    uint8_t     api_minor;
    uint32_t    build_id;
    uint32_t    guest_count;
    uint64_t    cmd_buf_phys;   /* Physical address of command buffer page */
    void       *cmd_buf_virt;   /* Virtual address of command buffer page */
} psp_state_t;

/* ===========================================================================
 * API
 * ===========================================================================
 */

/* Discover the PSP via PCI configuration space and map its MMIO registers */
int psp_init(void);

/* Shutdown the PSP interface */
void psp_shutdown(void);

/* Check if PSP is available */
int psp_is_available(void);

/* Send a raw command to the PSP
 * @param cmd_id   SEV command ID (e.g., SEV_CMD_LAUNCH_START)
 * @param cmd_data Physical address of command data structure
 * @param result   Output: command result
 * @return         0 on success, negative errno on failure
 */
int psp_send_command(uint32_t cmd_id, uint64_t cmd_data, psp_result_t *result);

/* Get platform status from PSP */
int psp_platform_status(psp_platform_status_t *status);

/* High-level SEV guest lifecycle via PSP */
int psp_sev_init(void);
int psp_sev_shutdown(void);
int psp_launch_start(uint32_t policy, uint32_t *out_handle);
int psp_launch_update_data(uint32_t handle, uint64_t phys_addr, uint32_t len);
int psp_launch_measure(uint32_t handle, uint8_t *measurement, uint32_t *meas_len);
int psp_launch_finish(uint32_t handle);
int psp_activate(uint32_t handle, uint32_t asid);
int psp_deactivate(uint32_t handle);
int psp_decommission(uint32_t handle);
int psp_guest_status(uint32_t handle, psp_guest_status_t *status);

#endif /* QUANTAVIRT_SVM_PSP_MAILBOX_H */
