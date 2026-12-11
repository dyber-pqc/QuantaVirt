/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt - AArch64 stage-2 page tables, on the build host
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Builds and walks real stage-2 tables with
 * hypervisor/arch/aarch64/stage2/stage2.c: VTCR/VTTBR encoding, page and
 * block (2 MiB, 1 GiB) mappings, the walk and translation, permissions as
 * the MMU would check them (s2_check_access), break-before-make on remap,
 * TLB invalidation under the right VMID, refusing to clobber tables or
 * split blocks, the access-flag fault fix-up, dirty logging, and that
 * s2_destroy frees every table it allocated.
 */

#include "aarch64_host.h"

#include "../../hypervisor/arch/aarch64/stage2/stage2.c"

#define GiB (1ULL << 30)
#define MiB (1ULL << 20)

static int walk_level(s2_context_t *ctx, uint64_t ipa, s2_desc_t *out) {
    s2_desc_t *pte;
    int level;
    if (s2_walk(ctx, ipa, &pte, &level) < 0)
        return -1;
    if (out)
        *out = *pte;
    return level;
}

static void test_vtcr_vttbr(void) {
    printf("\n[VTCR_EL2 / VTTBR_EL2]\n");

    uint64_t v40 = s2_make_vtcr(40, 0);
    CHECK((v40 & 0x3F) == 24, "40-bit IPA: T0SZ = 24");
    CHECK(((v40 >> 6) & 3) == VTCR_SL0_L0, "40-bit IPA: walk starts at level 0");
    CHECK(((v40 >> 16) & 7) == 2, "40-bit IPA: PS = 40 bits");
    CHECK(((v40 >> 14) & 3) == 0, "TG0 = 4 KiB");
    CHECK(((v40 >> 12) & 3) == 3, "SH0 = inner shareable");
    CHECK(v40 & (1ULL << 31), "RES1 bit 31 set");

    uint64_t v39 = s2_make_vtcr(39, 0);
    CHECK((v39 & 0x3F) == 25 && ((v39 >> 6) & 3) == VTCR_SL0_L1,
          "39-bit IPA: T0SZ = 25, starts at level 1");

    uint64_t v32 = s2_make_vtcr(32, 0);
    CHECK((v32 & 0x3F) == 32 && ((v32 >> 6) & 3) == VTCR_SL0_L1 &&
              ((v32 >> 16) & 7) == 0,
          "32-bit IPA: T0SZ = 32, level 1, PS = 32 bits");

    uint64_t vt = s2_make_vttbr(0x0000123456789000ULL, 0xBEEF);
    CHECK((vt >> 48) == 0xBEEF, "VTTBR: VMID in bits [63:48]");
    CHECK((vt & 0x0000FFFFFFFFFFFFULL) == 0x0000123456789000ULL,
          "VTTBR: table base kept");
    CHECK((s2_make_vttbr(0x1001, 1) & 1) == 0, "VTTBR: CnP bit never set");

    s2_context_t ctx;
    CHECK(s2_init(&ctx, 1, 31) < 0, "s2_init rejects a 31-bit IPA");
    CHECK(s2_init(&ctx, 1, 49) < 0, "s2_init rejects a 49-bit IPA");
    CHECK(s2_init(NULL, 1, 40) < 0, "s2_init rejects NULL");
}

static void test_pages(void) {
    printf("\n[4 KiB pages]\n");
    s2_context_t ctx;
    int base = host_pages_live;

    CHECK(s2_init(&ctx, 7, 40) == 0, "s2_init (40-bit IPA, VMID 7)");
    CHECK(ctx.start_level == S2_LEVEL_0, "start level 0");
    CHECK((ctx.root_pa & 0xFFF) == 0, "root table page aligned");
    CHECK(((uint64_t *)ctx.root)[0] == 0 && ((uint64_t *)ctx.root)[511] == 0,
          "root table zeroed (the pool hands out dirty pages)");

    uint64_t ipa = 0x40001000ULL, pa = 0x8000ABCD000ULL;
    CHECK(s2_map_page(&ctx, ipa, pa, S2_NORMAL_MEMORY) == 0, "map one page");
    CHECK(ctx.tables_allocated == 4, "root + L1 + L2 + L3 tables (%llu)",
          (unsigned long long)ctx.tables_allocated);

    s2_desc_t d = 0;
    CHECK(walk_level(&ctx, ipa, &d) == S2_LEVEL_3, "walk ends at level 3");
    CHECK((d & S2_DESC_TYPE_MASK) == S2_DESC_PAGE, "page descriptor type");
    CHECK((d & S2_PAGE_ADDR_MASK) == pa, "output address");
    CHECK((d & S2_AF) && (d & S2_AP_MASK) == S2_AP_RW, "AF set, read/write");
    CHECK(((d & S2_ATTR_MEMATTR_MASK) >> 2) == S2_MATTR_NORMAL_WB,
          "MemAttr normal write-back");

    uint64_t out = 0;
    CHECK(s2_translate(&ctx, ipa + 0x123, &out) == 0 && out == pa + 0x123,
          "translate keeps the page offset");
    CHECK(s2_translate(&ctx, ipa + 0x1000, &out) < 0,
          "next page is not mapped");

    /* attrs that try to smuggle in address or type bits */
    uint64_t evil = S2_NORMAL_MEMORY | 0x0000777777777000ULL | 0x3;
    CHECK(s2_map_page(&ctx, 0x40005000ULL, 0x9000ULL, evil) == 0,
          "map with stray bits in attrs");
    walk_level(&ctx, 0x40005000ULL, &d);
    CHECK((d & S2_PAGE_ADDR_MASK) == 0x9000ULL,
          "stray attr bits do not change the output address");

    CHECK(s2_map_page(&ctx, 0x40002800ULL, 0x2000, S2_NORMAL_MEMORY) < 0,
          "unaligned IPA refused");
    CHECK(s2_map_page(&ctx, 0x40002000ULL, 0x2800, S2_NORMAL_MEMORY) < 0,
          "unaligned PA refused");
    CHECK(s2_map_page(&ctx, 1ULL << 40, 0x2000, S2_NORMAL_MEMORY) < 0,
          "IPA beyond the 40-bit IPA space refused");
    CHECK(s2_translate(&ctx, 1ULL << 40, &out) < 0,
          "translate beyond the IPA space fails");

    /* remap: break-before-make, TLBI for the old entry */
    host_sysreg_set("vttbr_el2", ctx.vttbr_el2);
    host_log_reset();
    CHECK(s2_map_page(&ctx, ipa, 0x7000ULL, S2_NORMAL_RO) == 0, "remap page");
    CHECK(s2_translate(&ctx, ipa, &out) == 0 && out == 0x7000ULL,
          "remap points at the new page");
    CHECK(host_tlbi_seen("ipas2e1is", ipa >> 12, 0, ctx.vttbr_el2),
          "remap invalidated the old TLB entry (TLBI IPAS2E1IS, IPA>>12)");
    CHECK(host_tlbi_seen("vmalle1is", 0, 1, ctx.vttbr_el2),
          "and combined stage-1/2 entries (TLBI VMALLE1IS)");

    /* unmap: TLBI under this context's VMID even when another VM's VTTBR
     * is live, and the live VTTBR is put back */
    uint64_t other = s2_make_vttbr(0x5000, 99);
    host_sysreg_set("vttbr_el2", other);
    host_log_reset();
    uint64_t mapped = ctx.pages_mapped;
    CHECK(s2_unmap_page(&ctx, ipa) == 0, "unmap page");
    CHECK(s2_translate(&ctx, ipa, &out) < 0, "unmapped page no longer translates");
    CHECK(ctx.pages_mapped == mapped - 1, "pages_mapped drops by one");
    CHECK(host_tlbi_seen("ipas2e1is", ipa >> 12, 0, ctx.vttbr_el2),
          "TLBI issued with this VM's VTTBR (VMID 7) loaded");
    CHECK(!host_tlbi_seen("ipas2e1is", ipa >> 12, 0, other),
          "not under the other VM's VMID");
    CHECK(host_sysreg_get("vttbr_el2") == other, "previous VTTBR restored");
    CHECK(s2_unmap_page(&ctx, ipa) == 0, "unmapping it again is a no-op");

    s2_destroy(&ctx);
    CHECK(ctx.root == NULL, "destroy clears the root");
    CHECK(host_pages_live == base, "destroy freed every table (%d live)",
          host_pages_live - base);
}

static void test_blocks(void) {
    printf("\n[2 MiB and 1 GiB blocks]\n");
    s2_context_t ctx;
    int base = host_pages_live;
    s2_desc_t d = 0;
    uint64_t out = 0;

    s2_init(&ctx, 2, 40);

    CHECK(s2_map_block_2m(&ctx, 0x40200000ULL, 0x80400000ULL, S2_NORMAL_MEMORY) == 0,
          "map 2 MiB block");
    CHECK(walk_level(&ctx, 0x40234567ULL, &d) == S2_LEVEL_2,
          "walk stops at level 2");
    CHECK((d & S2_DESC_TYPE_MASK) == S2_DESC_BLOCK, "block descriptor type");
    CHECK(s2_translate(&ctx, 0x40234567ULL, &out) == 0 && out == 0x80434567ULL,
          "translate inside the block keeps the 21-bit offset");
    CHECK(ctx.pages_mapped == 512, "a 2 MiB block counts as 512 pages");

    CHECK(s2_map_block_2m(&ctx, 0x40201000ULL, 0x80400000ULL, S2_NORMAL_MEMORY) < 0,
          "2 MiB block at an unaligned IPA refused");
    CHECK(s2_map_page(&ctx, 0x40210000ULL, 0x1000, S2_NORMAL_MEMORY) < 0,
          "page inside a block refused (no splitting)");
    CHECK(s2_unmap_page(&ctx, 0x40210000ULL) < 0,
          "4 KiB unmap inside a block refused");
    CHECK(s2_unmap_range(&ctx, 0x40200000ULL, MiB) < 0,
          "unmapping half the block refused");
    CHECK(s2_protect(&ctx, 0x40200000ULL, 4096) < 0,
          "write-protecting one page of a block refused");
    CHECK(s2_translate(&ctx, 0x40200000ULL, &out) == 0,
          "block still mapped after the refused calls");

    /* a block never replaces a table */
    CHECK(s2_map_page(&ctx, 0x40600000ULL, 0x1000, S2_NORMAL_MEMORY) == 0,
          "map a page");
    CHECK(s2_map_block_2m(&ctx, 0x40600000ULL, 0x80600000ULL, S2_NORMAL_MEMORY) < 0,
          "2 MiB block over that page's table refused");
    CHECK(s2_translate(&ctx, 0x40600000ULL, &out) == 0 && out == 0x1000,
          "page still mapped");

    host_sysreg_set("vttbr_el2", ctx.vttbr_el2);
    host_log_reset();
    CHECK(s2_unmap_range(&ctx, 0x40200000ULL, 2 * MiB) == 0,
          "unmap exactly the block");
    CHECK(s2_translate(&ctx, 0x40200000ULL, &out) < 0, "block gone");
    CHECK(host_tlbi_seen("ipas2e1is", 0x40200000ULL >> 12, 0, ctx.vttbr_el2),
          "block unmap invalidated the TLB");

    /* 1 GiB: level 1 */
    CHECK(s2_map_block_1g(&ctx, 0x80000000ULL, 0x100000000ULL, S2_NORMAL_MEMORY) == 0,
          "map 1 GiB block");
    CHECK(walk_level(&ctx, 0x80000000ULL + 0x3456789, &d) == S2_LEVEL_1,
          "1 GiB block at level 1");
    CHECK(s2_translate(&ctx, 0x83456789ULL, &out) == 0 && out == 0x103456789ULL,
          "translate inside the 1 GiB block keeps the 30-bit offset");
    CHECK(s2_map_block_2m(&ctx, 0x80200000ULL, 0x1000000ULL, S2_NORMAL_MEMORY) < 0,
          "2 MiB block inside a 1 GiB block refused");

    s2_destroy(&ctx);
    CHECK(host_pages_live == base, "destroy freed every table");

    /* map_range picks the largest blocks alignment allows */
    s2_init(&ctx, 3, 40);
    CHECK(s2_map_range(&ctx, 0x40000000ULL, 0x80000000ULL, GiB + 2 * MiB + 8192,
                       S2_NORMAL_MEMORY) == 0,
          "map 1 GiB + 2 MiB + 8 KiB, all aligned");
    CHECK(walk_level(&ctx, 0x40000000ULL, NULL) == S2_LEVEL_1 &&
              walk_level(&ctx, 0x80000000ULL, NULL) == S2_LEVEL_2 &&
              walk_level(&ctx, 0x80200000ULL, NULL) == S2_LEVEL_3 &&
              walk_level(&ctx, 0x80201000ULL, NULL) == S2_LEVEL_3,
          "1 GiB block, 2 MiB block, then two pages");
    CHECK(walk_level(&ctx, 0x80202000ULL, &d) == S2_LEVEL_3 &&
              !(d & 1),
          "and nothing past the end");
    CHECK(s2_map_range(&ctx, 0x100000000ULL, 0x200001000ULL, 2 * MiB,
                       S2_NORMAL_MEMORY) == 0,
          "map 2 MiB with a PA that is only 4 KiB aligned");
    CHECK(walk_level(&ctx, 0x100000000ULL, NULL) == S2_LEVEL_3 &&
              walk_level(&ctx, 0x1001FF000ULL, NULL) == S2_LEVEL_3,
          "falls back to 512 pages");
    CHECK(s2_translate(&ctx, 0x1001FF123ULL, &out) == 0 && out == 0x200200123ULL,
          "last page translates");
    CHECK(s2_map_range(&ctx, 0x1000, 0x1000, 100, S2_NORMAL_MEMORY) < 0,
          "unaligned size refused");
    s2_destroy(&ctx);
    CHECK(host_pages_live == base, "destroy freed every table");

    /* 39-bit IPA: walk starts at level 1, 1 GiB blocks live in the root */
    s2_init(&ctx, 4, 39);
    CHECK(ctx.start_level == S2_LEVEL_1, "39-bit IPA starts at level 1");
    CHECK(s2_map_block_1g(&ctx, 0x40000000ULL, 0x40000000ULL, S2_NORMAL_MEMORY) == 0 &&
              ctx.tables_allocated == 1,
          "1 GiB block straight in the root table");
    CHECK(s2_map_page(&ctx, 1ULL << 39, 0, S2_NORMAL_MEMORY) < 0,
          "IPA bit 39 out of range");
    s2_destroy(&ctx);
}

static void test_permissions(void) {
    printf("\n[permissions, as the MMU checks them]\n");
    s2_context_t ctx;
    uint64_t pa;

    s2_init(&ctx, 5, 40);
    s2_map_page(&ctx, 0x1000, 0x11000, S2_NORMAL_MEMORY);
    s2_map_page(&ctx, 0x2000, 0x12000, S2_NORMAL_RO);
    s2_map_page(&ctx, 0x3000, 0x13000, S2_NORMAL_MEMORY & ~S2_AF);
    s2_map_page(&ctx, 0x4000, 0x14000,
                (S2_NORMAL_MEMORY & ~S2_XN_MASK) | S2_XN_EXEC);
    s2_map_page(&ctx, 0x5000, 0x15000,
                (S2_NORMAL_MEMORY & ~S2_XN_MASK) | S2_XN_EL0_ONLY);
    s2_map_page(&ctx, 0x6000, 0x16000,
                (S2_NORMAL_MEMORY & ~S2_XN_MASK) | S2_XN_EL1_ONLY);
    s2_map_page(&ctx, 0x7000, 0x17000, (S2_NORMAL_MEMORY & ~S2_AP_MASK) | S2_AP_WO);
    s2_map_block_2m(&ctx, 0x200000, 0x400000, S2_NORMAL_RO);

    CHECK(s2_check_access(&ctx, 0x1008, S2_ACCESS_READ, &pa) == S2_FSC_NONE &&
              pa == 0x11008,
          "RW page: read allowed, PA returned");
    CHECK(s2_check_access(&ctx, 0x1008, S2_ACCESS_WRITE, NULL) == S2_FSC_NONE,
          "RW page: write allowed");
    CHECK(s2_check_access(&ctx, 0x1000, S2_ACCESS_EXEC, NULL) == S2_FSC_PERM(3),
          "XN page (S2_NORMAL_MEMORY): fetch is a level-3 permission fault");
    CHECK(s2_check_access(&ctx, 0x2000, S2_ACCESS_READ, NULL) == S2_FSC_NONE,
          "RO page: read allowed");
    CHECK(s2_check_access(&ctx, 0x2000, S2_ACCESS_WRITE, NULL) == S2_FSC_PERM(3),
          "RO page: write is a level-3 permission fault (0x0F)");
    CHECK(s2_check_access(&ctx, 0x3000, S2_ACCESS_READ, NULL) == S2_FSC_ACCESS(3),
          "AF clear: level-3 access-flag fault (0x0B)");
    CHECK(s2_check_access(&ctx, 0x4000, S2_ACCESS_EXEC, NULL) == S2_FSC_NONE,
          "XN=00: EL1 fetch allowed");
    CHECK(s2_check_access(&ctx, 0x5000, S2_ACCESS_EXEC, NULL) == S2_FSC_PERM(3),
          "XN=01 (EL0 only): EL1 fetch faults");
    CHECK(s2_check_access(&ctx, 0x6000, S2_ACCESS_EXEC, NULL) == S2_FSC_NONE,
          "XN=11 (EL1 only): EL1 fetch allowed");
    CHECK(s2_check_access(&ctx, 0x7000, S2_ACCESS_READ, NULL) == S2_FSC_PERM(3) &&
              s2_check_access(&ctx, 0x7000, S2_ACCESS_WRITE, NULL) == S2_FSC_NONE,
          "write-only page: read faults, write allowed");
    CHECK(s2_check_access(&ctx, 0x8000, S2_ACCESS_READ, NULL) == S2_FSC_TRANS(3),
          "unmapped page in an existing L3 table: level-3 translation fault");
    CHECK(s2_check_access(&ctx, 0x40000000, S2_ACCESS_READ, NULL) == S2_FSC_TRANS(1),
          "nothing under that L1 entry: level-1 translation fault");
    CHECK(s2_check_access(&ctx, 0x8000000000ULL, S2_ACCESS_READ, NULL) ==
              S2_FSC_TRANS(0),
          "nothing under that L0 entry: level-0 translation fault");
    CHECK(s2_check_access(&ctx, 0x2ABCDE, S2_ACCESS_WRITE, NULL) == S2_FSC_PERM(2),
          "RO 2 MiB block: write is a level-2 permission fault");
    CHECK(s2_check_access(&ctx, 0x2ABCDE, S2_ACCESS_READ, &pa) == S2_FSC_NONE &&
              pa == 0x4ABCDE,
          "RO 2 MiB block: read allowed, PA inside the block");

    /* protect / unprotect change only the write bit */
    s2_map_page(&ctx, 0x9000, 0x19000, S2_DEVICE_MEMORY);
    s2_desc_t before, after;
    walk_level(&ctx, 0x9000, &before);
    host_sysreg_set("vttbr_el2", ctx.vttbr_el2);
    host_log_reset();
    CHECK(s2_protect(&ctx, 0x9000, 4096) == 0, "protect a device page");
    walk_level(&ctx, 0x9000, &after);
    CHECK((after & S2_AP_MASK) == S2_AP_RO, "now read-only");
    CHECK((after & ~S2_AP_MASK) == (before & ~S2_AP_MASK),
          "memory type, PA, AF, XN untouched (still device memory)");
    CHECK(host_tlbi_seen("ipas2e1is", 0x9, 0, ctx.vttbr_el2),
          "protect invalidated the TLB entry");
    CHECK(s2_check_access(&ctx, 0x9000, S2_ACCESS_WRITE, NULL) == S2_FSC_PERM(3),
          "write now faults");
    CHECK(s2_unprotect(&ctx, 0x9000, 4096) == 0, "unprotect");
    walk_level(&ctx, 0x9000, &after);
    CHECK(after == before, "descriptor back to exactly what it was");
    CHECK(s2_unprotect(&ctx, 0x2000, 4096) == 0 &&
              s2_check_access(&ctx, 0x2000, S2_ACCESS_WRITE, NULL) == S2_FSC_NONE,
          "unprotect makes an RO page writable");

    CHECK(s2_set_perms(&ctx, 0x1000, 4096, S2_NORMAL_RO) == 0, "set_perms RO");
    CHECK(s2_check_access(&ctx, 0x1000, S2_ACCESS_WRITE, NULL) == S2_FSC_PERM(3) &&
              s2_translate(&ctx, 0x1000, &pa) == 0 && pa == 0x11000,
          "set_perms replaced attributes and kept the PA");

    s2_destroy(&ctx);
}

static void test_faults_and_dirty(void) {
    printf("\n[fault fix-up and dirty logging]\n");
    s2_context_t ctx;
    s2_fault_t f;

    s2_init(&ctx, 6, 40);
    s2_map_page(&ctx, 0x3000, 0x13000, S2_NORMAL_MEMORY & ~S2_AF);

    memset(&f, 0, sizeof(f));
    f.ipa = 0x3000;
    f.fsc = S2_FSC_ACCESS(3);
    CHECK(s2_handle_fault(&ctx, &f) == 0, "access-flag fault fixed here");
    CHECK(s2_check_access(&ctx, 0x3000, S2_ACCESS_READ, NULL) == S2_FSC_NONE,
          "retry succeeds (AF now set)");
    f.ipa = 0x7000;
    CHECK(s2_handle_fault(&ctx, &f) == 1,
          "access-flag fault on an unmapped IPA goes to the host");
    f.fsc = S2_FSC_TRANS(3);
    CHECK(s2_handle_fault(&ctx, &f) == 1, "translation fault goes to the host");
    f.fsc = S2_FSC_PERM(2);
    CHECK(s2_handle_fault(&ctx, &f) == 1, "permission fault goes to the host");
    f.fsc = 0x21; /* alignment */
    CHECK(s2_handle_fault(&ctx, &f) == -1, "non-stage-2 fault code rejected");

    for (int i = 0; i < 4; i++)
        s2_map_page(&ctx, 0x100000 + i * 4096ULL, 0x200000 + i * 4096ULL,
                    S2_NORMAL_MEMORY);
    uint8_t bitmap[1] = {0};
    CHECK(s2_enable_dirty_log(&ctx, 0x100000, 4 * 4096) == 0, "enable dirty log");
    s2_get_dirty_log(&ctx, 0x100000, 4 * 4096, bitmap);
    CHECK(bitmap[0] == 0, "nothing dirty after enabling");
    /* the host's write-fault handler unprotects the page it faulted on */
    s2_unprotect(&ctx, 0x102000, 4096);
    s2_get_dirty_log(&ctx, 0x100000, 4 * 4096, bitmap);
    CHECK(bitmap[0] == 0x4, "page 2 reported dirty after its write fault");
    CHECK(s2_clear_dirty_log(&ctx, 0x100000, 4 * 4096) == 0, "clear dirty log");
    bitmap[0] = 0;
    s2_get_dirty_log(&ctx, 0x100000, 4 * 4096, bitmap);
    CHECK(bitmap[0] == 0, "clean again");

    s2_destroy(&ctx);
}

static void test_alloc_failure(void) {
    printf("\n[allocation failure]\n");
    s2_context_t ctx;
    int base = host_pages_live;

    s2_init(&ctx, 8, 40);
    host_alloc_fail_after = 1; /* L1 table ok, L2 fails */
    CHECK(s2_map_page(&ctx, 0x40000000ULL, 0x1000, S2_NORMAL_MEMORY) < 0,
          "map fails cleanly when a table cannot be allocated");
    host_alloc_fail_after = -1;
    CHECK(s2_map_page(&ctx, 0x40000000ULL, 0x1000, S2_NORMAL_MEMORY) == 0,
          "and works once memory is back (half-built path reused)");
    s2_destroy(&ctx);
    CHECK(host_pages_live == base, "nothing leaked");
}

int main(void) {
    printf("QuantaVirt AArch64 stage-2 tests\n");
    test_vtcr_vttbr();
    test_pages();
    test_blocks();
    test_permissions();
    test_faults_and_dirty();
    test_alloc_failure();
    return host_test_done("test_aarch64_stage2");
}
