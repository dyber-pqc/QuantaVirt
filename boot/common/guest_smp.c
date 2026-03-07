/* ===========================================================================
 * QuantaVirt Hypervisor - Guest SMP (Multi-vCPU) Support
 * File: boot/common/guest_smp.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Cooperative multi-vCPU scheduling for guest Linux SMP boot.
 *
 * How it works:
 *   1. BSP runs normally via VMRUN loop
 *   2. Linux sends INIT+SIPI+SIPI via LAPIC ICR writes to wake APs
 *   3. We intercept ICR writes and set AP state/startup vector
 *   4. When BSP halts (HLT) and APs are runnable, we switch to an AP
 *   5. APs run until they HLT, then we switch back to BSP
 *
 * All vCPUs share the same NPT (guest physical memory).
 * Cooperative scheduling: only one vCPU runs at a time on the host CPU.
 * ===========================================================================
 */

#include <boot/guest_smp.h>
#include <boot/print.h>
#include <boot/memory.h>
#include <boot/svm.h>

/* ===========================================================================
 * AP vCPU State
 * ===========================================================================
 */

typedef struct {
    svm_vcpu_t *vcpu;
    ap_state_t  state;
    uint8_t     apic_id;
    uint32_t    sipi_vector;    /* SIPI startup vector (page number) */
} ap_info_t;

static svm_vcpu_t *g_bsp;
static ap_info_t   g_aps[GUEST_SMP_MAX_CPUS - 1];
static int         g_num_aps;

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

int guest_smp_init(svm_vcpu_t *bsp, int num_cpus)
{
    if (!bsp || num_cpus < 2 || num_cpus > GUEST_SMP_MAX_CPUS)
        return -1;

    g_bsp = bsp;
    g_num_aps = num_cpus - 1;
    memset(g_aps, 0, sizeof(g_aps));

    /* BSP gets APIC ID 0 (already set) */
    bsp->lapic_id = 0;

    for (int i = 0; i < g_num_aps; i++) {
        /* Create AP vCPU sharing BSP's NPT */
        svm_vcpu_t *ap = svm_vcpu_create_ap(bsp);
        if (!ap) {
            kprintf("[SMP] Failed to create AP %d\n", i);
            return -1;
        }

        ap->lapic_id = (uint32_t)(i + 1);
        ap->linux_guest = bsp->linux_guest;

        g_aps[i].vcpu = ap;
        g_aps[i].state = AP_STATE_WAIT_INIT;
        g_aps[i].apic_id = (uint8_t)(i + 1);
        g_aps[i].sipi_vector = 0;

        kprintf("[SMP] AP %d created (APIC ID %d)\n", i, i + 1);
    }

    kprintf("[SMP] %d vCPUs configured (1 BSP + %d APs)\n",
            num_cpus, g_num_aps);
    return 0;
}

/* ===========================================================================
 * LAPIC ICR Handling
 * ===========================================================================
 * ICR_LO (0x300):
 *   [7:0]   Vector
 *   [10:8]  Delivery Mode: 000=Fixed, 101=INIT, 110=SIPI
 *   [11]    Destination Mode: 0=Physical, 1=Logical
 *   [12]    Delivery Status
 *   [14]    Level: 0=Deassert, 1=Assert
 *   [15]    Trigger Mode: 0=Edge, 1=Level
 *   [19:18] Destination Shorthand: 00=No, 01=Self, 10=All incl self, 11=All excl self
 *
 * ICR_HI (0x310):
 *   [31:24] Destination APIC ID (physical mode)
 */

#define ICR_DELIVERY_MODE_MASK  0x00000700
#define ICR_DELIVERY_INIT       0x00000500
#define ICR_DELIVERY_SIPI       0x00000600
#define ICR_DEST_SHORTHAND_MASK 0x000C0000
#define ICR_DEST_ALL_EXCL_SELF  0x000C0000
#define ICR_LEVEL_ASSERT        0x00004000

static uint32_t g_icr_hi;

void guest_smp_handle_icr(svm_vcpu_t *bsp, uint32_t icr_lo, uint32_t icr_hi)
{
    (void)bsp;
    uint32_t delivery = icr_lo & ICR_DELIVERY_MODE_MASK;
    uint32_t shorthand = icr_lo & ICR_DEST_SHORTHAND_MASK;
    uint8_t vector = (uint8_t)(icr_lo & 0xFF);

    if (delivery == ICR_DELIVERY_INIT) {
        /* INIT IPI */
        if (shorthand == ICR_DEST_ALL_EXCL_SELF) {
            /* INIT to all APs */
            for (int i = 0; i < g_num_aps; i++) {
                if (g_aps[i].state != AP_STATE_DISABLED) {
                    g_aps[i].state = AP_STATE_WAIT_SIPI;
                    kprintf("[SMP] INIT IPI → AP %d\n", i);
                }
            }
        } else {
            /* INIT to specific APIC ID */
            uint8_t dest = (uint8_t)(icr_hi >> 24);
            for (int i = 0; i < g_num_aps; i++) {
                if (g_aps[i].apic_id == dest &&
                    g_aps[i].state != AP_STATE_DISABLED) {
                    g_aps[i].state = AP_STATE_WAIT_SIPI;
                    kprintf("[SMP] INIT IPI → AP %d (APIC %d)\n", i, dest);
                }
            }
        }
    } else if (delivery == ICR_DELIVERY_SIPI) {
        /* Startup IPI — vector is the page number of the startup code */
        uint32_t startup_addr = (uint32_t)vector * 0x1000;

        if (shorthand == ICR_DEST_ALL_EXCL_SELF) {
            for (int i = 0; i < g_num_aps; i++) {
                if (g_aps[i].state == AP_STATE_WAIT_SIPI) {
                    g_aps[i].sipi_vector = startup_addr;
                    g_aps[i].state = AP_STATE_RUNNING;

                    /* Set up AP to start in real mode at the SIPI vector */
                    svm_vcpu_t *ap = g_aps[i].vcpu;
                    ap->vmcb->state.cs.selector = (uint16_t)(vector << 8);
                    ap->vmcb->state.cs.base = startup_addr;
                    ap->vmcb->state.rip = 0;

                    kprintf("[SMP] SIPI → AP %d: start at 0x%x (CS=%04x:0000)\n",
                            i, startup_addr, vector << 8);
                }
            }
        } else {
            uint8_t dest = (uint8_t)(icr_hi >> 24);
            for (int i = 0; i < g_num_aps; i++) {
                if (g_aps[i].apic_id == dest &&
                    g_aps[i].state == AP_STATE_WAIT_SIPI) {
                    g_aps[i].sipi_vector = startup_addr;
                    g_aps[i].state = AP_STATE_RUNNING;

                    svm_vcpu_t *ap = g_aps[i].vcpu;
                    ap->vmcb->state.cs.selector = (uint16_t)(vector << 8);
                    ap->vmcb->state.cs.base = startup_addr;
                    ap->vmcb->state.rip = 0;

                    kprintf("[SMP] SIPI → AP %d (APIC %d): start at 0x%x\n",
                            i, dest, startup_addr);
                }
            }
        }
    }
    /* Other IPI types (Fixed, etc.) — absorb silently */
}

/* ===========================================================================
 * Cooperative Scheduling
 * ===========================================================================
 */

svm_vcpu_t *guest_smp_get_runnable_ap(void)
{
    for (int i = 0; i < g_num_aps; i++) {
        if (g_aps[i].state == AP_STATE_RUNNING)
            return g_aps[i].vcpu;
    }
    return NULL;
}

void guest_smp_ap_halted(svm_vcpu_t *vcpu)
{
    for (int i = 0; i < g_num_aps; i++) {
        if (g_aps[i].vcpu == vcpu) {
            g_aps[i].state = AP_STATE_HALTED;
            return;
        }
    }
}

bool guest_smp_is_bsp(svm_vcpu_t *vcpu)
{
    return vcpu == g_bsp;
}

int guest_smp_num_cpus(void)
{
    return g_num_aps + 1;
}
