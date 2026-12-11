/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt - AArch64 virtual GICv3, on the build host
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Runs hypervisor/arch/aarch64/gic/vgic.c against fake list registers:
 * pending/active state for edge and level interrupts, priority order when
 * there are more pending interrupts than LRs (and the underflow
 * maintenance request), one LR per interrupt, the guest acknowledging and
 * completing interrupts through the LRs, SPI routing, and the distributor
 * registers the guest programs over MMIO.
 */

#include "aarch64_host.h"

#include "../../hypervisor/arch/aarch64/gic/vgic.c"

/* --- fake hardware list registers (gic.c's interface) -------------------- */

static uint32_t fake_num_lrs = 4;
static uint64_t fake_lr[16];
static int fake_lr_writes;

uint32_t gic_get_num_lrs(void) { return fake_num_lrs; }
uint32_t gic_get_num_pri_bits(void) { return 5; }
void gic_write_lr(uint32_t lr, uint64_t val) {
    fake_lr[lr] = val;
    fake_lr_writes++;
}
uint64_t gic_read_lr(uint32_t lr) { return fake_lr[lr]; }

#define LR_STATE(v) (((v) >> 62) & 3)
#define LR_INTID(v) ((uint32_t)((v)&0xFFFFFFFF))
#define LR_PRIO(v) ((uint32_t)(((v) >> 48) & 0xFF))

static int lr_holding(uint32_t intid) {
    int n = 0;
    for (uint32_t i = 0; i < fake_num_lrs; i++)
        if (LR_STATE(fake_lr[i]) && LR_INTID(fake_lr[i]) == intid)
            n++;
    return n;
}

static int find_lr(uint32_t intid) {
    for (uint32_t i = 0; i < fake_num_lrs; i++)
        if (LR_STATE(fake_lr[i]) && LR_INTID(fake_lr[i]) == intid)
            return (int)i;
    return -1;
}

static vgic_t vg;
#define GICD GICD_BASE_DEFAULT

static void wr(uint32_t off, uint64_t val, int size) {
    vgic_mmio_write(&vg, GICD + off, val, size);
}
static uint64_t rd(uint32_t off, int size) {
    uint64_t v = 0xDEAD;
    vgic_mmio_read(&vg, GICD + off, &v, size);
    return v;
}

/* Guest-side view: enable SPI intid at the distributor */
static void guest_enable(uint32_t intid) {
    wr(0x0100 + (intid / 32) * 4, 1u << (intid % 32), 4);
}

static void test_create(void) {
    printf("\n[create]\n");
    int base = host_pages_live;

    CHECK(vgic_create(&vg, 2, 1, 32) < 0, "GICv2 model refused");
    CHECK(vgic_create(&vg, 3, 0, 32) < 0, "0 vCPUs refused");
    CHECK(vgic_create(&vg, 3, VGIC_MAX_CPUS + 1, 32) < 0, "too many vCPUs refused");
    CHECK(vgic_create(&vg, 3, 1, 989) < 0, "more SPIs than INTIDs refused");
    CHECK(vgic_create(&vg, 3, 2, 64) == 0, "3/2 vCPUs/64 SPIs");
    CHECK(vg.cpu[0].num_lrs == 4 && vg.cpu[1].num_lrs == 4, "LR count from the GIC");
    CHECK(vg.spis[0].intid == 32 && vg.spis[63].intid == 95 &&
              vg.spis[5].priority == 0xA0 && vg.spis[5].config == 0 &&
              vg.spis[5].lr == -1 && !vg.spis[5].enabled,
          "SPIs: INTID 32.., priority 0xA0, level, disabled, in no LR");
    CHECK(vg.cpu[1].private_irqs[3].config == 1 && vg.cpu[1].private_irqs[3].enabled,
          "SGIs: edge, enabled");
    CHECK(vg.cpu[1].private_irqs[27].config == 0 && !vg.cpu[1].private_irqs[27].enabled,
          "PPIs: level, disabled");
    CHECK(vg.cpu[0].ich_hcr_el2 == ICH_HCR_EN &&
              (vg.cpu[0].ich_vmcr_el2 >> ICH_VMCR_VPMR_SHIFT) == 0xFF,
          "ICH_HCR.En, virtual PMR open");
    vgic_destroy(&vg);
    CHECK(host_pages_live == base, "destroy freed the SPI array");
}

static void test_injection_and_lrs(void) {
    printf("\n[injection, priority, list registers]\n");
    memset(fake_lr, 0, sizeof(fake_lr));
    vgic_create(&vg, 3, 2, 64);

    /* SPIs 40-46 edge-triggered (ICFGR2, 2 bits per INTID from 32) */
    uint32_t icfgr = 0;
    for (uint32_t i = 40; i <= 46; i++)
        icfgr |= 2u << ((i - 32) * 2);
    wr(0x0C08, icfgr, 4);
    CHECK(vg.spis[8].config == 1 && vg.spis[14].config == 1 && vg.spis[15].config == 0,
          "ICFGR2 makes SPIs 40-46 edge-triggered");

    CHECK(vgic_inject_irq(&vg, 2, 40, true) < 0, "vCPU out of range refused");
    CHECK(vgic_inject_spi(&vg, 96, true) < 0, "SPI beyond the 64 configured refused");
    CHECK(vgic_inject_spi(&vg, 20, true) < 0, "inject_spi with a PPI refused");
    CHECK(vgic_inject_irq(&vg, 0, 1020, true) < 0, "INTID 1020 refused");

    /* pending is latched while disabled, delivered once enabled */
    vgic_inject_spi(&vg, 40, true);
    CHECK(vg.spis[8].state == VGIC_STATE_PENDING, "SPI 40 pending while disabled");
    vgic_sync_to_lrs(&vg, 0);
    CHECK(find_lr(40) < 0, "not delivered: disabled, distributor off");
    guest_enable(40);
    vgic_sync_to_lrs(&vg, 0);
    CHECK(find_lr(40) < 0, "still not delivered: distributor (GICD_CTLR) off");
    wr(GICD_CTLR, GICD_CTLR_EN_GRP1_NS | GICD_CTLR_ARE_NS, 4);
    host_log_reset();
    vgic_sync_to_lrs(&vg, 0);
    int lr = find_lr(40);
    CHECK(lr >= 0, "delivered once enabled at the SPI and the distributor");
    CHECK(LR_STATE(fake_lr[lr]) == 1 && LR_PRIO(fake_lr[lr]) == 0xA0 &&
              (fake_lr[lr] & ICH_LR_GROUP) && !(fake_lr[lr] & ICH_LR_HW),
          "LR: pending, priority 0xA0, group 1, not HW");
    CHECK(host_sysreg_writes(ICH_HCR_EL2) == 1 && host_sysreg_writes(ICH_VMCR_EL2) == 1,
          "ICH_HCR_EL2 and ICH_VMCR_EL2 loaded");
    CHECK(!(host_sysreg_get(ICH_HCR_EL2) & ICH_HCR_UIE),
          "no underflow interrupt requested (everything fitted)");

    /* more pending than LRs: best priority wins, the rest wait */
    for (uint32_t i = 41; i <= 46; i++)
        guest_enable(i);
    wr(0x0400 + 41, 0x20, 1);
    wr(0x0400 + 42, 0x80, 1);
    wr(0x0400 + 46, 0x10, 1);
    for (uint32_t i = 41; i <= 46; i++)
        vgic_inject_spi(&vg, i, true);
    vgic_sync_to_lrs(&vg, 0);
    CHECK(find_lr(40) >= 0, "SPI 40 keeps its LR");
    CHECK(find_lr(46) >= 0 && find_lr(41) >= 0 && find_lr(42) >= 0,
          "the three best priorities (0x10, 0x20, 0x80) took the free LRs");
    CHECK(find_lr(43) < 0 && find_lr(44) < 0 && find_lr(45) < 0,
          "0xA0 ones wait");
    CHECK(vg.cpu[0].pending_count == 3, "3 left over (%u)", vg.cpu[0].pending_count);
    CHECK(host_sysreg_get(ICH_HCR_EL2) & ICH_HCR_UIE,
          "underflow maintenance interrupt requested");

    /* re-injecting an edge that is already in an LR never duplicates it */
    vgic_inject_spi(&vg, 46, true);
    vgic_sync_to_lrs(&vg, 0);
    CHECK(lr_holding(46) == 1, "SPI 46 in exactly one LR");

    /* guest acknowledges 46 (pending -> active) */
    lr = find_lr(46);
    fake_lr[lr] = (fake_lr[lr] & ~ICH_LR_STATE_MASK) | ICH_LR_STATE_ACTIVE;
    vgic_sync_from_lrs(&vg, 0);
    CHECK(vg.spis[14].state == VGIC_STATE_ACTIVE && vg.spis[14].lr == lr,
          "after IAR: active, still owns its LR");
    vgic_inject_spi(&vg, 46, true); /* another edge while active */
    vgic_sync_to_lrs(&vg, 0);
    CHECK(LR_STATE(fake_lr[lr]) == 3 && lr_holding(46) == 1,
          "edge while active: LR active+pending, still one LR");

    /* guest completes everything it had */
    for (uint32_t i = 0; i < fake_num_lrs; i++)
        fake_lr[i] &= ~ICH_LR_STATE_MASK;
    vgic_sync_from_lrs(&vg, 0);
    CHECK(vg.spis[14].lr == -1 && vg.spis[8].lr == -1 && vg.spis[8].state == 0,
          "EOI'd interrupts released their LRs");
    vgic_sync_to_lrs(&vg, 0);
    CHECK(find_lr(43) >= 0 && find_lr(44) >= 0 && find_lr(45) >= 0,
          "the waiting ones are delivered now");
    CHECK(vg.cpu[0].pending_count == 0 && !(host_sysreg_get(ICH_HCR_EL2) & ICH_HCR_UIE),
          "nothing left; underflow interrupt no longer requested");

    vgic_destroy(&vg);
}

static void test_level(void) {
    printf("\n[level-triggered]\n");
    memset(fake_lr, 0, sizeof(fake_lr));
    vgic_create(&vg, 3, 1, 32);
    wr(GICD_CTLR, GICD_CTLR_EN_GRP1_NS, 4);
    guest_enable(50);

    vgic_inject_spi(&vg, 50, true);
    vgic_sync_to_lrs(&vg, 0);
    int lr = find_lr(50);
    CHECK(lr >= 0, "line high: delivered");

    /* guest acks and EOIs, line still high */
    fake_lr[lr] &= ~ICH_LR_STATE_MASK;
    vgic_sync_from_lrs(&vg, 0);
    CHECK(vg.spis[18].state == VGIC_STATE_PENDING && vg.spis[18].lr == -1,
          "EOI with the line still high: pending again");
    vgic_sync_to_lrs(&vg, 0);
    CHECK(find_lr(50) >= 0, "and delivered again");

    vgic_inject_spi(&vg, 50, false);
    vgic_sync_to_lrs(&vg, 0);
    CHECK(find_lr(50) < 0 && vg.spis[18].lr == -1 && vg.spis[18].state == 0,
          "line dropped before the guest took it: withdrawn from the LR");

    vgic_inject_spi(&vg, 50, true);
    vgic_sync_to_lrs(&vg, 0);
    lr = find_lr(50);
    fake_lr[lr] = (fake_lr[lr] & ~ICH_LR_STATE_MASK) | ICH_LR_STATE_ACTIVE;
    vgic_sync_from_lrs(&vg, 0);
    vgic_inject_spi(&vg, 50, false);
    vgic_sync_to_lrs(&vg, 0);
    CHECK(LR_STATE(fake_lr[lr]) == 2, "line dropped while active: stays active");
    fake_lr[lr] &= ~ICH_LR_STATE_MASK;
    vgic_sync_from_lrs(&vg, 0);
    CHECK(vg.spis[18].state == 0 && vg.spis[18].lr == -1,
          "EOI with the line low: idle");

    /* the guest's VMCR survives an exit/entry */
    host_sysreg_set(ICH_VMCR_EL2, 0x80000002ULL);
    vgic_sync_from_lrs(&vg, 0);
    host_sysreg_set(ICH_VMCR_EL2, 0);
    vgic_sync_to_lrs(&vg, 0);
    CHECK(host_sysreg_get(ICH_VMCR_EL2) == 0x80000002ULL,
          "ICH_VMCR_EL2 saved on exit and restored on entry");

    vgic_destroy(&vg);
}

static void test_routing(void) {
    printf("\n[SPI routing]\n");
    memset(fake_lr, 0, sizeof(fake_lr));
    vgic_create(&vg, 3, 2, 64);
    wr(GICD_CTLR, GICD_CTLR_EN_GRP1_NS, 4);
    guest_enable(60);

    wr(0x6000 + 8 * 60, 0x0000000100000001ULL, 8); /* Aff3=1, Aff0=1 */
    CHECK(vg.spis[28].target == 0x0000000100000001ULL,
          "64-bit IROUTER write for SPI 60 at 0x6000 + 8*60");
    CHECK(rd(0x6000 + 8 * 60, 8) == 0x0000000100000001ULL, "and reads back");
    vgic_inject_spi(&vg, 60, true);
    vgic_sync_to_lrs(&vg, 0);
    CHECK(find_lr(60) < 0, "not delivered to vCPU 0");
    vgic_sync_to_lrs(&vg, 1);
    CHECK(find_lr(60) >= 0, "delivered to vCPU 1");

    wr(0x6000 + 8 * 61, 0, 4);
    wr(0x6000 + 8 * 61 + 4, 0x7, 4);
    CHECK(vg.spis[29].target == 0x0000000700000000ULL,
          "32-bit write of the upper half sets Aff3 only");
    CHECK(rd(0x6000 + 8 * 61 + 4, 4) == 0x7 && rd(0x6000 + 8 * 61, 4) == 0,
          "32-bit halves read back");
    wr(0x6000 + 8 * 62, 0xFFFFFFFFFFFFFFFFULL, 8);
    CHECK(vg.spis[30].target == 0x000000FF80FFFFFFULL,
          "reserved IROUTER bits dropped");

    vgic_destroy(&vg);
}

static void test_distributor_mmio(void) {
    printf("\n[distributor registers]\n");
    vgic_create(&vg, 3, 2, 64);

    CHECK((rd(GICD_TYPER, 4) & 0x1F) == 2,
          "TYPER.ITLinesNumber = 2 for 64 SPIs (96 INTIDs)");
    CHECK(((rd(GICD_TYPER, 4) >> 5) & 7) == 1, "TYPER.CPUNumber = 1 (2 vCPUs)");
    CHECK(((rd(GICD_TYPER, 4) >> 19) & 0x1F) == 9, "TYPER.IDbits: 10-bit INTIDs");
    CHECK(((rd(GICD_PIDR2, 4) >> 4) & 0xF) == 3, "PIDR2.ArchRev = GICv3");
    CHECK((rd(GICD_CTLR, 4) & GICD_CTLR_ARE_NS) && !(rd(GICD_CTLR, 4) & 1 << 1),
          "CTLR: affinity routing on, group 1 off");
    wr(GICD_CTLR, GICD_CTLR_EN_GRP1_NS, 4);
    CHECK(vg.enabled && (rd(GICD_CTLR, 4) & GICD_CTLR_EN_GRP1_NS) &&
              (rd(GICD_CTLR, 4) & GICD_CTLR_ARE_NS),
          "CTLR enable; ARE stays set (RAO/WI)");

    wr(0x0104, 0x00000003, 4); /* ISENABLER1: SPIs 32, 33 */
    CHECK(vg.spis[0].enabled && vg.spis[1].enabled && !vg.spis[2].enabled,
          "ISENABLER1 enables INTIDs 32 and 33");
    CHECK(rd(0x0104, 4) == 3 && rd(0x0184, 4) == 3, "ISENABLER1/ICENABLER1 read back");
    wr(0x0184, 0x00000001, 4);
    CHECK(!vg.spis[0].enabled && vg.spis[1].enabled, "ICENABLER1 disables INTID 32");
    wr(0x0100, 0xFFFFFFFF, 4);
    CHECK(!vg.cpu[0].private_irqs[20].enabled && rd(0x0100, 4) == 0,
          "ISENABLER0 (SGIs/PPIs) is RAZ/WI with affinity routing");

    wr(0x0204, 1u << 5, 4); /* ISPENDR1: INTID 37 */
    CHECK(vg.spis[5].state == VGIC_STATE_PENDING && rd(0x0204, 4) == 1u << 5,
          "ISPENDR sets pending, reads back");
    wr(0x0284, 1u << 5, 4);
    CHECK(vg.spis[5].state == 0, "ICPENDR clears it");
    wr(0x0304, 1u << 6, 4);
    CHECK(vg.spis[6].state == VGIC_STATE_ACTIVE && rd(0x0384, 4) == 1u << 6,
          "ISACTIVER sets active");
    wr(0x0384, 1u << 6, 4);
    CHECK(vg.spis[6].state == 0, "ICACTIVER clears it");

    wr(0x0400 + 45, 0x40, 1);
    CHECK(vg.spis[13].priority == 0x40 && vg.spis[12].priority == 0xA0 &&
              vg.spis[14].priority == 0xA0,
          "byte write to IPRIORITYR sets one INTID's priority");
    wr(0x0400 + 48, 0x11223344, 4);
    CHECK(vg.spis[16].priority == 0x44 && vg.spis[19].priority == 0x11,
          "word write sets four");
    CHECK(rd(0x0400 + 48, 4) == 0x11223344 && rd(0x0400 + 45, 1) == 0x40,
          "word and byte reads");
    wr(0x0400 + 27, 0x00, 1);
    CHECK(vg.cpu[0].private_irqs[27].priority == 0xA0 && rd(0x0400 + 27, 1) == 0,
          "private INTID priority at the distributor is RAZ/WI");

    wr(0x0C08, 0x2, 4); /* ICFGR2: INTID 32 edge */
    CHECK(vg.spis[0].config == 1 && vg.spis[1].config == 0 && rd(0x0C08, 4) == 2,
          "ICFGR sets INTID 32 edge-triggered");
    wr(0x0084, 0, 4);
    CHECK(vg.spis[0].group == 0 && rd(0x0084, 4) == 0, "IGROUPR1 to group 0");

    wr(0x0106, 0xFF, 4);
    CHECK(!vg.spis[16].enabled, "unaligned 32-bit write ignored");
    wr(0x0104, 0xFF, 2);
    CHECK(!vg.spis[2].enabled, "16-bit write to a 32-bit register ignored");

    uint64_t v;
    CHECK(vgic_mmio_read(&vg, GICD - 4, &v, 4) < 0 &&
              vgic_mmio_write(&vg, GICD + 0x10000, 0, 4) < 0,
          "addresses outside the distributor are not handled here");
    CHECK(vgic_mmio_read(&vg, GICD + 0x8000, &v, 4) == 0 && v == 0,
          "unimplemented register reads as zero");

    vgic_destroy(&vg);

    vgic_create(&vg, 3, 1, 0);
    CHECK((rd(GICD_TYPER, 4) & 0x1F) == 0, "no SPIs: ITLinesNumber 0");
    vgic_destroy(&vg);
    vgic_create(&vg, 3, 1, 988);
    CHECK((rd(GICD_TYPER, 4) & 0x1F) == 31, "988 SPIs: ITLinesNumber 31");
    vgic_destroy(&vg);
}

static void test_maintenance(void) {
    printf("\n[maintenance interrupt]\n");
    memset(fake_lr, 0, sizeof(fake_lr));
    fake_num_lrs = 2;
    vgic_create(&vg, 3, 1, 32);
    wr(GICD_CTLR, GICD_CTLR_EN_GRP1_NS, 4);
    for (uint32_t i = 32; i < 35; i++) {
        guest_enable(i);
        vgic_inject_spi(&vg, i, true);
    }
    vgic_sync_to_lrs(&vg, 0);
    CHECK(find_lr(32) >= 0 && find_lr(33) >= 0 && find_lr(34) < 0,
          "2 LRs, 3 pending: 34 waits");
    /* guest completes 32; underflow fires */
    fake_lr[find_lr(32)] &= ~ICH_LR_STATE_MASK;
    vg.spis[0].line_level = 0;
    vgic_handle_maint_irq(&vg, 0);
    CHECK(find_lr(34) >= 0 && find_lr(33) >= 0,
          "maintenance handler refilled the freed LR with 34");
    fake_num_lrs = 4;
    vgic_destroy(&vg);
}

int main(void) {
    printf("QuantaVirt AArch64 vGIC tests\n");
    test_create();
    test_injection_and_lrs();
    test_level();
    test_routing();
    test_distributor_mmio();
    test_maintenance();
    return host_test_done("test_aarch64_vgic");
}
