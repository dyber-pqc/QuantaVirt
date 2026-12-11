/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt - AArch64 SMMUv3 driver, on the build host
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Drives hypervisor/arch/aarch64/smmu/smmu.c against a small model of the
 * SMMUv3 programming interface (CR0/CR0ACK, GBPA, stream table and queue
 * base registers, a command queue the model consumes and logs, an event
 * queue the test fills). Checks the stream table and context descriptor
 * encodings field by field against the SMMUv3 architecture, the queue
 * index/wrap arithmetic, the STE update sequence, and the per-VM vsmmu
 * view built on a real stage-2 context.
 */

#include "aarch64_host.h"

#include "../../hypervisor/arch/aarch64/stage2/stage2.c"
#include "../../hypervisor/arch/aarch64/smmu/smmu.c"

/* --- SMMUv3 model ------------------------------------------------------- */

#define SMMU_BASE 0x09050000ULL

static struct {
    uint32_t idr0, idr1;
    uint32_t cr0, cr0ack, gbpa;
    uint64_t strtab_base;
    uint32_t strtab_cfg;
    uint64_t cmdq_base;
    uint32_t cmdq_prod, cmdq_cons;
    uint64_t evtq_base;
    uint32_t evtq_prod, evtq_cons;
    int consume;    /* 0: command queue stalls */
    int ack_cr0;    /* 0: CR0ACK never follows CR0 */
    uint64_t cmds[256][2];
    int ncmds;
    int gbpa_cleared_abort; /* GBPA ever written without ABORT */
} m;

static void model_reset(void) {
    memset(&m, 0, sizeof(m));
    m.idr0 = IDR0_TTF_AARCH64 | IDR0_S1P | IDR0_S2P | IDR0_VMID16 | IDR0_ASID16;
    m.idr1 = (16u << IDR1_SIDSIZE_SHIFT) | (8u << IDR1_CMDQS_SHIFT) |
             (7u << IDR1_EVTQS_SHIFT);
    m.consume = 1;
    m.ack_cr0 = 1;
}

static void model_consume(void) {
    uint32_t log2 = (uint32_t)(m.cmdq_base & 0x1F);
    uint32_t mask = (2u << log2) - 1;
    smmu_cmd_t *q = phys_to_virt_impl(m.cmdq_base & CMDQ_BASE_ADDR_MASK);
    if (m.cmdq_cons & (0x7Fu << CMDQ_CONS_ERR_SHIFT))
        return; /* a real SMMU stops consuming on a command error */
    while ((m.cmdq_cons & mask) != (m.cmdq_prod & mask)) {
        smmu_cmd_t *c = &q[m.cmdq_cons & ((1u << log2) - 1)];
        if (m.ncmds < 256) {
            m.cmds[m.ncmds][0] = c->dword[0];
            m.cmds[m.ncmds][1] = c->dword[1];
            m.ncmds++;
        }
        m.cmdq_cons = (m.cmdq_cons + 1) & mask;
    }
}

static uint64_t model_read(uint64_t addr, int size) {
    (void)size;
    switch (addr - SMMU_BASE) {
    case SMMU_IDR0: return m.idr0;
    case SMMU_IDR1: return m.idr1;
    case SMMU_CR0: return m.cr0;
    case SMMU_CR0ACK: return m.cr0ack;
    case SMMU_GBPA: return m.gbpa;
    case SMMU_STRTAB_BASE: return m.strtab_base;
    case SMMU_STRTAB_BASE_CFG: return m.strtab_cfg;
    case SMMU_CMDQ_BASE: return m.cmdq_base;
    case SMMU_CMDQ_PROD: return m.cmdq_prod;
    case SMMU_CMDQ_CONS: return m.cmdq_cons;
    case SMMU_EVTQ_BASE: return m.evtq_base;
    case SMMU_EVTQ_PROD: return m.evtq_prod;
    case SMMU_EVTQ_CONS: return m.evtq_cons;
    default: return 0;
    }
}

static void model_write(uint64_t addr, uint64_t val, int size) {
    (void)size;
    switch (addr - SMMU_BASE) {
    case SMMU_CR0:
        m.cr0 = (uint32_t)val;
        if (m.ack_cr0)
            m.cr0ack = m.cr0;
        break;
    case SMMU_GBPA:
        if (!(val & GBPA_ABORT))
            m.gbpa_cleared_abort = 1;
        m.gbpa = (uint32_t)val & ~GBPA_UPDATE;
        break;
    case SMMU_STRTAB_BASE: m.strtab_base = val; break;
    case SMMU_STRTAB_BASE_CFG: m.strtab_cfg = (uint32_t)val; break;
    case SMMU_CMDQ_BASE: m.cmdq_base = val; break;
    case SMMU_CMDQ_PROD:
        m.cmdq_prod = (uint32_t)val;
        if (m.consume)
            model_consume();
        break;
    case SMMU_CMDQ_CONS: m.cmdq_cons = (uint32_t)val; break;
    case SMMU_EVTQ_BASE: m.evtq_base = val; break;
    case SMMU_EVTQ_PROD: m.evtq_prod = (uint32_t)val; break;
    case SMMU_EVTQ_CONS: m.evtq_cons = (uint32_t)val; break;
    default: break;
    }
}

static int cmd_seen(uint8_t op, uint64_t dw0_hi, uint64_t dw1) {
    for (int i = 0; i < m.ncmds; i++)
        if ((m.cmds[i][0] & 0xFF) == op && (m.cmds[i][0] >> 32) == dw0_hi &&
            m.cmds[i][1] == dw1)
            return 1;
    return 0;
}

static smmu_device_t smmu;

static int bring_up(void) {
    model_reset();
    return smmu_init(&smmu, SMMU_BASE) == 0 && smmu_alloc_strtab(&smmu, 64) == 0 &&
           smmu_cmdq_init(&smmu, 64) == 0 && smmu_evtq_init(&smmu, 16) == 0;
}

static void test_init(void) {
    printf("\n[probe, init, enable]\n");
    host_mmio_read = model_read;
    host_mmio_write = model_write;

    model_reset();
    m.idr0 = IDR0_S2P; /* TTF = 0: no AArch64 tables */
    CHECK(smmu_init(&smmu, SMMU_BASE) < 0, "SMMU without AArch64 tables refused");

    model_reset();
    CHECK(smmu_init(&smmu, SMMU_BASE) == 0, "init");
    CHECK(smmu.has_s1 && smmu.has_s2 && smmu.has_vmid16 && smmu.sid_bits == 16 &&
              smmu.cmdq_bits == 8 && smmu.evtq_bits == 7,
          "IDR0/IDR1 capabilities parsed");
    CHECK(m.cr0 == 0 && (m.gbpa & GBPA_ABORT),
          "left disabled, GBPA aborts all traffic meanwhile");
    CHECK(smmu_enable(&smmu) < 0, "enable refused before tables and queues exist");

    CHECK(smmu_alloc_strtab(&smmu, 40) == 0, "stream table for 40 StreamIDs");
    CHECK(smmu.strtab_entries == 64, "rounded up to 64 entries");
    CHECK((m.strtab_base & STRTAB_BASE_ADDR_MASK) ==
                  virt_to_phys_impl(smmu.strtab) &&
              (m.strtab_base & STRTAB_BASE_RA),
          "STRTAB_BASE = table PA | RA");
    CHECK((virt_to_phys_impl(smmu.strtab) & (64 * 64 - 1)) == 0,
          "stream table aligned to its size (4 KiB for 64 STEs)");
    CHECK((m.strtab_cfg & 0x3F) == 6 && ((m.strtab_cfg >> 16) & 3) == 0,
          "STRTAB_BASE_CFG: LOG2SIZE 6, linear format");
    int allzero = 1;
    for (uint32_t i = 0; i < smmu.strtab_entries; i++)
        if (smmu.strtab[i].dword[0])
            allzero = 0;
    CHECK(allzero, "every STE starts invalid (V=0: stream aborted)");

    CHECK(smmu_cmdq_init(&smmu, 300) == 0 && smmu.cmdq_log2 == 8,
          "command queue: 300 entries rounded to 256 (IDR1.CMDQS = 8)");
    CHECK((m.cmdq_base & 0x1F) == 8 &&
              (m.cmdq_base & CMDQ_BASE_ADDR_MASK) == virt_to_phys_impl(smmu.cmdq),
          "CMDQ_BASE: LOG2SIZE and PA");
    CHECK((virt_to_phys_impl(smmu.cmdq) & (256 * 16 - 1)) == 0,
          "command queue aligned to its size");
    CHECK(smmu_evtq_init(&smmu, 1000) == 0 && smmu.evtq_log2 == 7,
          "event queue capped at IDR1.EVTQS = 7");
    CHECK((virt_to_phys_impl(smmu.evtq) & (128 * 32 - 1)) == 0,
          "event queue aligned to its size");

    /* a 1024-entry table (64 KiB) must be 64 KiB aligned */
    smmu_free_strtab(&smmu);
    CHECK(smmu_alloc_strtab(&smmu, 1024) == 0 &&
              (virt_to_phys_impl(smmu.strtab) & 0xFFFF) == 0,
          "64 KiB stream table aligned to 64 KiB");

    m.ncmds = 0;
    CHECK(smmu_enable(&smmu) == 0, "enable");
    CHECK(m.cr0 == (CR0_SMMUEN | CR0_CMDQEN | CR0_EVTQEN) && m.cr0ack == m.cr0,
          "CR0: SMMUEN, CMDQEN, EVTQEN acknowledged");
    CHECK(cmd_seen(CMDQ_OP_CFGI_ALL, 0, 31), "CFGI_ALL (range 31) before enabling");
    CHECK(!m.gbpa_cleared_abort, "GBPA abort never lifted (no bypass window)");

    model_reset();
    smmu_init(&smmu, SMMU_BASE);
    smmu_alloc_strtab(&smmu, 4);
    smmu_cmdq_init(&smmu, 4);
    smmu_evtq_init(&smmu, 4);
    m.ack_cr0 = 0;
    CHECK(smmu_enable(&smmu) < 0, "enable gives up if CR0ACK never follows");
}

static void test_queues(void) {
    printf("\n[command and event queues]\n");
    model_reset();
    smmu_init(&smmu, SMMU_BASE);
    smmu_alloc_strtab(&smmu, 16);
    CHECK(smmu_cmdq_init(&smmu, 8) == 0 && smmu.cmdq_log2 == 3, "8-entry command queue");

    smmu_cmd_t c;
    int ok = 1;
    for (int i = 0; i < 20; i++) {
        smmu_cmdq_tlbi_s2_vmall(&c, (uint16_t)i);
        if (smmu_cmdq_issue(&smmu, &c) < 0)
            ok = 0;
    }
    CHECK(ok && m.ncmds == 20, "20 commands through an 8-entry queue");
    CHECK(smmu.cmdq_prod == (20 & 15), "PROD carries the wrap bit (%u)", smmu.cmdq_prod);
    CHECK((m.cmds[19][0] >> 32) == 19 && (m.cmds[19][0] & 0xFF) == CMDQ_OP_TLBI_S12_VMALL,
          "TLBI_S12_VMALL: opcode 0x28, VMID in [47:32]");
    CHECK(smmu_cmdq_sync(&smmu) == 0 && (m.cmds[20][0] & 0xFF) == CMDQ_OP_CMD_SYNC,
          "CMD_SYNC completes");

    m.consume = 0; /* the SMMU stops consuming */
    int n = 0;
    while (n < 20) {
        smmu_cmdq_tlbi_s2_vmall(&c, 1);
        if (smmu_cmdq_issue(&smmu, &c) < 0)
            break;
        n++;
    }
    CHECK(n == 8, "a stalled queue takes exactly 8 more, then reports full (%d)", n);
    CHECK(smmu_cmdq_sync(&smmu) < 0, "sync on a stalled queue times out");
    m.consume = 1;
    model_consume();

    m.cmdq_cons |= 1u << CMDQ_CONS_ERR_SHIFT; /* CERROR_ILL */
    CHECK(smmu_cmdq_sync(&smmu) < 0, "CONS.ERR reported as failure");
    m.cmdq_cons &= ~(0x7Fu << CMDQ_CONS_ERR_SHIFT);

    smmu_cmdq_tlbi_s2_ipa(&c, 9, 0x0000123456789ABCULL);
    CHECK((c.dword[0] & 0xFF) == CMDQ_OP_TLBI_S2_IPA && (c.dword[0] >> 32) == 9 &&
              c.dword[1] == 0x0000123456789000ULL,
          "TLBI_S2_IPA: opcode 0x2A, VMID, address [51:12] in place");
    smmu_cmdq_cfgi_ste(&c, 0x1234);
    CHECK(c.dword[0] == (0x3 | (0x1234ULL << 32)) && c.dword[1] == 1,
          "CFGI_STE: opcode 3, StreamID [63:32], Leaf");

    /* event queue: 4 entries, read across the wrap */
    smmu_evtq_init(&smmu, 4);
    smmu_evt_t e;
    CHECK(smmu_evtq_read(&smmu, &e) < 0, "empty event queue");
    int good = 1;
    uint32_t prod = 0;
    for (int round = 0; round < 3; round++) {
        for (int i = 0; i < 3; i++) {
            smmu.evtq[prod & 3].dword[0] = EVT_F_TRANSLATION | ((uint64_t)(round * 3 + i) << 32);
            prod = (prod + 1) & 7;
        }
        m.evtq_prod = prod;
        for (int i = 0; i < 3; i++) {
            if (smmu_evtq_read(&smmu, &e) < 0 || (e.dword[0] >> 32) != (uint64_t)(round * 3 + i))
                good = 0;
            smmu_evtq_ack(&smmu);
        }
        if (smmu_evtq_read(&smmu, &e) == 0)
            good = 0;
    }
    CHECK(good, "9 events read in order across two wraps of a 4-entry queue");
    CHECK(m.evtq_cons == prod, "EVTQ_CONS written back with the wrap bit");
}

static void test_ste_cd(void) {
    printf("\n[stream table entries and context descriptors]\n");
    smmu_ste_t ste;
    s2_context_t s2;

    smmu_ste_bypass(&ste);
    CHECK(ste.dword[0] == (STE_VALID | (4ULL << 1)), "bypass: V, Config 0b100");
    smmu_ste_abort(&ste);
    CHECK(ste.dword[0] == STE_VALID, "abort: V, Config 0b000");

    s2_init(&s2, 0x1234, 40);
    smmu_ste_s2_only(&ste, 0x1234, s2.vttbr_el2 & 0x0000FFFFFFFFFFFEULL, s2.vtcr_el2);
    CHECK(((ste.dword[0] >> 1) & 7) == 6 && (ste.dword[0] & 1),
          "S2 only: V, Config 0b110");
    CHECK((ste.dword[2] & 0xFFFF) == 0x1234, "S2VMID");
    CHECK(((ste.dword[2] >> 32) & 0x3F) == 24, "S2T0SZ = 24 (40-bit IPA)");
    CHECK(((ste.dword[2] >> 38) & 3) == 2, "S2SL0 = 2 (start at level 0)");
    CHECK(((ste.dword[2] >> 46) & 3) == 0, "S2TG = 4 KiB");
    CHECK(((ste.dword[2] >> 48) & 7) == 2, "S2PS = 40 bits");
    CHECK((ste.dword[2] >> 51) & 1, "S2AA64");
    CHECK((ste.dword[2] >> 58) & 1, "S2R: stage-2 faults recorded");
    CHECK(((ste.dword[2] >> 40) & 3) == 1 && ((ste.dword[2] >> 42) & 3) == 1 &&
              ((ste.dword[2] >> 44) & 3) == 3,
          "S2IR0/S2OR0 write-back, S2SH0 inner shareable");
    CHECK(ste.dword[3] == s2.root_pa, "S2TTB = stage-2 root PA");

    smmu_ste_s1_s2(&ste, 0x0000000080001040ULL, 7, s2.root_pa, s2.vtcr_el2);
    CHECK(((ste.dword[0] >> 1) & 7) == 7, "nested: Config 0b111");
    CHECK((ste.dword[0] & STE_S1CONTEXTPTR_MASK) == 0x80001040ULL &&
              ((ste.dword[0] >> 4) & 3) == 0,
          "S1ContextPtr [51:6], S1Fmt linear");

    smmu_cd_t cd;
    uint64_t tcr = 25 | (0ULL << 14) | (2ULL << 32); /* T0SZ 25, 4K, IPS 40-bit */
    smmu_cd_init(&cd, 0xBEEF, 0x0000004000123000ULL, tcr, 0x00000000000044FFULL);
    CHECK((cd.dword[0] >> 31) & 1, "CD.V is bit 31");
    CHECK((cd.dword[0] & 0x3F) == 25, "T0SZ intact (V no longer lands in it)");
    CHECK(((cd.dword[0] >> 6) & 3) == 0, "TG0 4 KiB");
    CHECK(((cd.dword[0] >> 32) & 7) == 2, "IPS from TCR");
    CHECK((cd.dword[0] >> 30) & 1, "EPD1: no TTB1 walks");
    CHECK((cd.dword[0] >> 41) & 1, "AA64");
    CHECK((cd.dword[0] >> 48) == 0xBEEF, "ASID [63:48]");
    CHECK(cd.dword[1] == 0x0000004000123000ULL, "TTB0");
    CHECK(cd.dword[3] == 0x44FF, "MAIR");

    s2_destroy(&s2);
}

static void test_write_ste(void) {
    printf("\n[STE update sequence]\n");
    CHECK(bring_up(), "SMMU up");
    smmu_ste_t ste;

    smmu_ste_bypass(&ste);
    m.ncmds = 0;
    CHECK(smmu_write_ste(&smmu, 5, &ste) == 0, "install STE 5");
    CHECK(smmu.strtab[5].dword[0] == ste.dword[0], "written to strtab[5]");
    CHECK(m.ncmds == 2 && cmd_seen(CMDQ_OP_CFGI_STE, 5, 1) &&
              (m.cmds[1][0] & 0xFF) == CMDQ_OP_CMD_SYNC,
          "new STE: CFGI_STE(5) + CMD_SYNC");

    smmu_ste_abort(&ste);
    m.ncmds = 0;
    CHECK(smmu_write_ste(&smmu, 5, &ste) == 0, "replace a live STE");
    CHECK(m.ncmds == 4, "live STE: invalidate+sync, then install+sync (%d cmds)", m.ncmds);
    CHECK(smmu_write_ste(&smmu, 64, &ste) < 0, "StreamID beyond the table refused");
}

static void test_vsmmu(void) {
    printf("\n[per-VM view (vsmmu)]\n");
    CHECK(bring_up(), "SMMU up");
    int base = host_pages_live;
    vsmmu_t v;
    s2_context_t s2;

    smmu.has_s2 = 0;
    CHECK(vsmmu_create(&v, &smmu, 3) < 0, "SMMU without stage 2 refused");
    smmu.has_s2 = 1;
    CHECK(vsmmu_create(&v, &smmu, 3) == 0, "vsmmu for VMID 3");
    CHECK(vsmmu_attach_device(&v, 0, 8) < 0,
          "attach before stage-2 tables are set refused (would DMA through PA 0)");

    s2_init(&s2, 3, 40);
    s2_map_page(&s2, 0x1000000, 0x40100000, S2_NORMAL_MEMORY);
    CHECK(vsmmu_set_s2(&v, s2.root_pa, s2.vtcr_el2) == 0, "set stage-2 tables");
    m.ncmds = 0;
    CHECK(vsmmu_attach_device(&v, 0, 8) == 0, "attach host StreamID 8 as guest SID 0");
    CHECK(((smmu.strtab[8].dword[0] >> 1) & 7) == 6 && smmu.strtab[8].dword[3] == s2.root_pa &&
              (smmu.strtab[8].dword[2] & 0xFFFF) == 3,
          "STE 8: stage-2 translate through the VM's tables, VMID 3");
    CHECK(cmd_seen(CMDQ_OP_CFGI_STE, 8, 1), "SMMU told about STE 8");
    CHECK(vsmmu_attach_device(&v, 1, 64) < 0, "host StreamID beyond the table refused");

    m.ncmds = 0;
    CHECK(vsmmu_detach_device(&v, 0) == 0, "detach");
    CHECK(smmu.strtab[8].dword[0] == STE_VALID, "STE 8 now aborts");
    CHECK(cmd_seen(CMDQ_OP_TLBI_S12_VMALL, 3, 0), "VMID 3's IOTLB entries dropped");

    vsmmu_attach_device(&v, 2, 9);
    vsmmu_destroy(&v);
    CHECK(smmu.strtab[9].dword[0] == STE_VALID, "destroy detaches what is left");
    s2_destroy(&s2);
    CHECK(host_pages_live == base, "everything freed");
}

int main(void) {
    printf("QuantaVirt AArch64 SMMUv3 tests\n");
    test_init();
    test_queues();
    test_ste_cd();
    test_write_ste();
    test_vsmmu();
    return host_test_done("test_aarch64_smmu");
}
