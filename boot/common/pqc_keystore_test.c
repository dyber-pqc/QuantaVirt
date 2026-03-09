/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Keystore End-to-End Tests
 * File: boot/common/pqc_keystore_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * End-to-end validation of PQC key derivation hierarchy, determinism,
 * key separation, and secure memory operations.
 *
 * Tests exercise the key derivation tree:
 *   Hypervisor Master Key
 *     └── VM Master Key (per VM)
 *         ├── Memory Key
 *         ├── Disk Keys (0..N)
 *         ├── Network Keys (0..N)
 *         ├── Migration Key
 *         └── Attestation Seed
 * ===========================================================================
 */

#include <boot/pqc_keystore_test.h>
#include <boot/types.h>
#include <boot/print.h>

#include <string.h>

/* ===========================================================================
 * Key derivation functions (pqc/keystore/key_derivation.c)
 * ===========================================================================
 */
extern int pqc_derive_key_hkdf(
    const uint8_t *master_key, size_t master_len,
    const uint8_t *salt, size_t salt_len,
    const uint8_t *context, size_t context_len,
    uint8_t *derived_key, size_t derived_len);

extern int pqc_derive_key_shake256(
    const uint8_t *master_key, size_t master_len,
    const uint8_t *context, size_t context_len,
    uint8_t *derived_key, size_t derived_len);

extern int pqc_derive_vm_master_key(
    const uint8_t *hypervisor_key, size_t hv_key_len,
    uint64_t vm_id,
    uint8_t *vm_master_key, size_t vm_key_len);

extern int pqc_derive_vm_key(
    const uint8_t *vm_master_key, size_t vm_key_len,
    const char *purpose, uint32_t key_index,
    uint8_t *derived_key, size_t derived_len);

extern int pqc_derive_memory_key(
    const uint8_t *vm_master_key, size_t vm_key_len,
    uint8_t memory_key[32]);

extern int pqc_derive_disk_key(
    const uint8_t *vm_master_key, size_t vm_key_len,
    uint32_t disk_index, uint8_t disk_key[32]);

extern int pqc_derive_network_key(
    const uint8_t *vm_master_key, size_t vm_key_len,
    uint32_t nic_index, uint8_t network_key[32]);

extern int pqc_derive_migration_key(
    const uint8_t *vm_master_key, size_t vm_key_len,
    uint64_t session_id, uint8_t migration_key[32]);

extern int pqc_derive_attestation_key(
    const uint8_t *vm_master_key, size_t vm_key_len,
    uint8_t *attest_key, size_t attest_key_len);

extern int pqc_derive_session_keys(
    const uint8_t shared_secret[32],
    const uint8_t *context, size_t context_len,
    uint8_t encryption_key[32],
    uint8_t mac_key[32],
    uint8_t iv[16]);

extern int pqc_derive_page_key(
    const uint8_t memory_key[32],
    uint64_t page_addr,
    uint8_t page_key[32]);

extern int pqc_derive_sector_key(
    const uint8_t disk_key[32],
    uint64_t sector_num,
    uint8_t sector_key[32]);

/* Secure zero (pqc/keystore/secure_memory.c) */
extern void secure_zero(void *ptr, size_t size);

/* ===========================================================================
 * Test Helpers
 * ===========================================================================
 */

/**
 * Check if a buffer is all zeros.
 */
static bool is_all_zeros(const uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0)
            return false;
    }
    return true;
}

/**
 * Check if two buffers are equal.
 */
static bool buffers_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    return memcmp(a, b, len) == 0;
}

/**
 * Print first 16 bytes of a key as hex.
 */
static void print_key_prefix(const char *label, const uint8_t *key, size_t len)
{
    kprintf("  %s: ", label);
    size_t show = len < 16 ? len : 16;
    for (size_t i = 0; i < show; i++)
        kprintf("%02x", key[i]);
    if (len > show)
        kprintf("...");
    kprintf("\n");
}

/* ===========================================================================
 * Test 1: HKDF-SHA3-256 Determinism
 * ===========================================================================
 */
static int test_hkdf_determinism(void)
{
    kprintf("\n[KEYSTORE] Test 1: HKDF-SHA3-256 Determinism\n");

    /* Known input keying material */
    uint8_t master[32];
    for (int i = 0; i < 32; i++)
        master[i] = (uint8_t)(i + 1);

    uint8_t salt[16] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
                          0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                          0x77, 0x88, 0x99, 0x00 };
    const char *context = "test-hkdf-determinism";

    uint8_t key1[32], key2[32];

    /* Derive twice with same inputs */
    int ret = pqc_derive_key_hkdf(master, 32, salt, 16,
        (const uint8_t *)context, strlen(context), key1, 32);
    if (ret != 0) {
        kprintf("  FAILED: First HKDF call returned %d\n", ret);
        return -1;
    }

    ret = pqc_derive_key_hkdf(master, 32, salt, 16,
        (const uint8_t *)context, strlen(context), key2, 32);
    if (ret != 0) {
        kprintf("  FAILED: Second HKDF call returned %d\n", ret);
        return -1;
    }

    /* Must be identical */
    if (!buffers_equal(key1, key2, 32)) {
        kprintf("  FAILED: HKDF not deterministic!\n");
        print_key_prefix("key1", key1, 32);
        print_key_prefix("key2", key2, 32);
        return -1;
    }

    /* Must not be all zeros */
    if (is_all_zeros(key1, 32)) {
        kprintf("  FAILED: HKDF produced all-zero key\n");
        return -1;
    }

    print_key_prefix("derived", key1, 32);
    kprintf("  Test 1 PASSED: HKDF deterministic\n");
    return 0;
}

/* ===========================================================================
 * Test 2: SHAKE256 Key Derivation
 * ===========================================================================
 */
static int test_shake256_derivation(void)
{
    kprintf("\n[KEYSTORE] Test 2: SHAKE256 Key Derivation\n");

    uint8_t master[32];
    for (int i = 0; i < 32; i++)
        master[i] = (uint8_t)(0x42 + i);

    const char *context = "test-shake256";
    uint8_t key1[48], key2[48];

    int ret = pqc_derive_key_shake256(master, 32,
        (const uint8_t *)context, strlen(context), key1, 48);
    if (ret != 0) {
        kprintf("  FAILED: First SHAKE256 call returned %d\n", ret);
        return -1;
    }

    ret = pqc_derive_key_shake256(master, 32,
        (const uint8_t *)context, strlen(context), key2, 48);
    if (ret != 0) {
        kprintf("  FAILED: Second SHAKE256 call returned %d\n", ret);
        return -1;
    }

    if (!buffers_equal(key1, key2, 48)) {
        kprintf("  FAILED: SHAKE256 not deterministic!\n");
        return -1;
    }

    if (is_all_zeros(key1, 48)) {
        kprintf("  FAILED: SHAKE256 produced all-zero key\n");
        return -1;
    }

    print_key_prefix("derived", key1, 48);
    kprintf("  Test 2 PASSED: SHAKE256 deterministic (48-byte output)\n");
    return 0;
}

/* ===========================================================================
 * Test 3: VM Master Key Derivation
 * ===========================================================================
 */
static int test_vm_master_key(void)
{
    kprintf("\n[KEYSTORE] Test 3: VM Master Key Derivation\n");

    /* Simulated hypervisor master key */
    uint8_t hv_master[32];
    for (int i = 0; i < 32; i++)
        hv_master[i] = (uint8_t)(0x10 + i);

    uint8_t vm_key1[32], vm_key2[32];

    /* Derive VM master key for VM ID=1 */
    int ret = pqc_derive_vm_master_key(hv_master, 32, 1, vm_key1, 32);
    if (ret != 0) {
        kprintf("  FAILED: VM master key derivation returned %d\n", ret);
        return -1;
    }

    /* Derive again — must be same */
    ret = pqc_derive_vm_master_key(hv_master, 32, 1, vm_key2, 32);
    if (ret != 0) {
        kprintf("  FAILED: Second VM master key derivation returned %d\n", ret);
        return -1;
    }

    if (!buffers_equal(vm_key1, vm_key2, 32)) {
        kprintf("  FAILED: VM master key not deterministic!\n");
        return -1;
    }

    if (is_all_zeros(vm_key1, 32)) {
        kprintf("  FAILED: VM master key is all zeros\n");
        return -1;
    }

    print_key_prefix("VM1 master", vm_key1, 32);
    kprintf("  Test 3 PASSED: VM master key deterministic\n");
    return 0;
}

/* ===========================================================================
 * Test 4: VM Key Separation
 * ===========================================================================
 */
static int test_vm_key_separation(void)
{
    kprintf("\n[KEYSTORE] Test 4: VM Key Separation\n");

    uint8_t hv_master[32];
    for (int i = 0; i < 32; i++)
        hv_master[i] = (uint8_t)(0x10 + i);

    uint8_t vm1_key[32], vm2_key[32], vm3_key[32];

    /* Derive master keys for 3 different VMs */
    int ret = pqc_derive_vm_master_key(hv_master, 32, 1, vm1_key, 32);
    if (ret != 0) { kprintf("  FAILED: VM1 key derivation\n"); return -1; }

    ret = pqc_derive_vm_master_key(hv_master, 32, 2, vm2_key, 32);
    if (ret != 0) { kprintf("  FAILED: VM2 key derivation\n"); return -1; }

    ret = pqc_derive_vm_master_key(hv_master, 32, 3, vm3_key, 32);
    if (ret != 0) { kprintf("  FAILED: VM3 key derivation\n"); return -1; }

    /* All three must be different */
    if (buffers_equal(vm1_key, vm2_key, 32)) {
        kprintf("  FAILED: VM1 == VM2 (key separation violated)\n");
        return -1;
    }
    if (buffers_equal(vm1_key, vm3_key, 32)) {
        kprintf("  FAILED: VM1 == VM3 (key separation violated)\n");
        return -1;
    }
    if (buffers_equal(vm2_key, vm3_key, 32)) {
        kprintf("  FAILED: VM2 == VM3 (key separation violated)\n");
        return -1;
    }

    print_key_prefix("VM1", vm1_key, 32);
    print_key_prefix("VM2", vm2_key, 32);
    print_key_prefix("VM3", vm3_key, 32);
    kprintf("  Test 4 PASSED: All 3 VM keys are unique\n");
    return 0;
}

/* ===========================================================================
 * Test 5: Full VM Key Set Derivation
 * ===========================================================================
 */
static int test_vm_key_set(void)
{
    kprintf("\n[KEYSTORE] Test 5: Full VM Key Set\n");

    uint8_t hv_master[32];
    for (int i = 0; i < 32; i++)
        hv_master[i] = (uint8_t)(0x10 + i);

    /* Derive VM master key */
    uint8_t vm_master[64];
    int ret = pqc_derive_vm_master_key(hv_master, 32, 42, vm_master, 64);
    if (ret != 0) { kprintf("  FAILED: VM master key\n"); return -1; }

    /* Derive sub-keys */
    uint8_t mem_key[32], disk0_key[32], disk1_key[32];
    uint8_t net0_key[32], net1_key[32];
    uint8_t mig_key[32], attest_key[32];

    ret = pqc_derive_memory_key(vm_master, 64, mem_key);
    if (ret != 0) { kprintf("  FAILED: memory key\n"); return -1; }

    ret = pqc_derive_disk_key(vm_master, 64, 0, disk0_key);
    if (ret != 0) { kprintf("  FAILED: disk0 key\n"); return -1; }

    ret = pqc_derive_disk_key(vm_master, 64, 1, disk1_key);
    if (ret != 0) { kprintf("  FAILED: disk1 key\n"); return -1; }

    ret = pqc_derive_network_key(vm_master, 64, 0, net0_key);
    if (ret != 0) { kprintf("  FAILED: net0 key\n"); return -1; }

    ret = pqc_derive_network_key(vm_master, 64, 1, net1_key);
    if (ret != 0) { kprintf("  FAILED: net1 key\n"); return -1; }

    ret = pqc_derive_migration_key(vm_master, 64, 0x1234, mig_key);
    if (ret != 0) { kprintf("  FAILED: migration key\n"); return -1; }

    ret = pqc_derive_attestation_key(vm_master, 64, attest_key, 32);
    if (ret != 0) { kprintf("  FAILED: attestation key\n"); return -1; }

    /* Verify none are all-zero */
    if (is_all_zeros(mem_key, 32) || is_all_zeros(disk0_key, 32) ||
        is_all_zeros(disk1_key, 32) || is_all_zeros(net0_key, 32) ||
        is_all_zeros(net1_key, 32) || is_all_zeros(mig_key, 32) ||
        is_all_zeros(attest_key, 32)) {
        kprintf("  FAILED: One or more sub-keys are all zeros\n");
        return -1;
    }

    print_key_prefix("memory ", mem_key, 32);
    print_key_prefix("disk[0]", disk0_key, 32);
    print_key_prefix("disk[1]", disk1_key, 32);
    print_key_prefix("net[0] ", net0_key, 32);
    print_key_prefix("net[1] ", net1_key, 32);
    print_key_prefix("migrate", mig_key, 32);
    print_key_prefix("attest ", attest_key, 32);

    kprintf("  Test 5 PASSED: 7 sub-keys derived successfully\n");
    return 0;
}

/* ===========================================================================
 * Test 6: Key Isolation (all sub-keys are unique)
 * ===========================================================================
 */
static int test_key_isolation(void)
{
    kprintf("\n[KEYSTORE] Test 6: Key Isolation\n");

    uint8_t hv_master[32];
    for (int i = 0; i < 32; i++)
        hv_master[i] = (uint8_t)(0x10 + i);

    uint8_t vm_master[64];
    pqc_derive_vm_master_key(hv_master, 32, 99, vm_master, 64);

    /* Derive all sub-keys */
    uint8_t keys[5][32];
    pqc_derive_memory_key(vm_master, 64, keys[0]);
    pqc_derive_disk_key(vm_master, 64, 0, keys[1]);
    pqc_derive_network_key(vm_master, 64, 0, keys[2]);
    pqc_derive_migration_key(vm_master, 64, 0, keys[3]);
    pqc_derive_attestation_key(vm_master, 64, keys[4], 32);

    const char *names[] = { "memory", "disk", "network", "migration", "attest" };

    /* All pairs must be different */
    for (int i = 0; i < 5; i++) {
        for (int j = i + 1; j < 5; j++) {
            if (buffers_equal(keys[i], keys[j], 32)) {
                kprintf("  FAILED: %s == %s (isolation violated)\n",
                        names[i], names[j]);
                return -1;
            }
        }
    }

    /* Also check disk[0] != disk[1] */
    uint8_t disk1[32];
    pqc_derive_disk_key(vm_master, 64, 1, disk1);
    if (buffers_equal(keys[1], disk1, 32)) {
        kprintf("  FAILED: disk[0] == disk[1]\n");
        return -1;
    }

    kprintf("  All 5 purpose keys are unique\n");
    kprintf("  disk[0] != disk[1] (index isolation OK)\n");
    kprintf("  Test 6 PASSED: Full key isolation verified\n");
    return 0;
}

/* ===========================================================================
 * Test 7: Session Key Derivation
 * ===========================================================================
 */
static int test_session_keys(void)
{
    kprintf("\n[KEYSTORE] Test 7: Session Key Derivation\n");

    /* Simulated ML-KEM shared secret */
    uint8_t shared_secret[32];
    for (int i = 0; i < 32; i++)
        shared_secret[i] = (uint8_t)(0xA0 + i);

    const char *ctx = "session-42";
    uint8_t enc_key1[32], mac_key1[32], iv1[16];
    uint8_t enc_key2[32], mac_key2[32], iv2[16];

    int ret = pqc_derive_session_keys(shared_secret,
        (const uint8_t *)ctx, strlen(ctx),
        enc_key1, mac_key1, iv1);
    if (ret != 0) {
        kprintf("  FAILED: Session key derivation returned %d\n", ret);
        return -1;
    }

    /* Derive again — must match */
    ret = pqc_derive_session_keys(shared_secret,
        (const uint8_t *)ctx, strlen(ctx),
        enc_key2, mac_key2, iv2);
    if (ret != 0) {
        kprintf("  FAILED: Second session key derivation returned %d\n", ret);
        return -1;
    }

    if (!buffers_equal(enc_key1, enc_key2, 32) ||
        !buffers_equal(mac_key1, mac_key2, 32) ||
        !buffers_equal(iv1, iv2, 16)) {
        kprintf("  FAILED: Session keys not deterministic\n");
        return -1;
    }

    /* All three outputs must be different from each other */
    if (buffers_equal(enc_key1, mac_key1, 32)) {
        kprintf("  FAILED: enc_key == mac_key\n");
        return -1;
    }

    if (is_all_zeros(enc_key1, 32) || is_all_zeros(mac_key1, 32) ||
        is_all_zeros(iv1, 16)) {
        kprintf("  FAILED: One or more session keys are zero\n");
        return -1;
    }

    print_key_prefix("enc_key", enc_key1, 32);
    print_key_prefix("mac_key", mac_key1, 32);
    print_key_prefix("iv     ", iv1, 16);
    kprintf("  Test 7 PASSED: Session keys derived and isolated\n");
    return 0;
}

/* ===========================================================================
 * Test 8: Per-Page and Per-Sector Key Derivation
 * ===========================================================================
 */
static int test_page_sector_keys(void)
{
    kprintf("\n[KEYSTORE] Test 8: Per-Page/Sector Key Derivation\n");

    /* Derive a memory key and disk key first */
    uint8_t hv_master[32];
    for (int i = 0; i < 32; i++)
        hv_master[i] = (uint8_t)(0x10 + i);

    uint8_t vm_master[64];
    pqc_derive_vm_master_key(hv_master, 32, 1, vm_master, 64);

    uint8_t mem_key[32], disk_key[32];
    pqc_derive_memory_key(vm_master, 64, mem_key);
    pqc_derive_disk_key(vm_master, 64, 0, disk_key);

    /* Derive page keys for two different addresses */
    uint8_t page_key_0[32], page_key_1[32], page_key_0b[32];

    int ret = pqc_derive_page_key(mem_key, 0x1000, page_key_0);
    if (ret != 0) { kprintf("  FAILED: page key @0x1000\n"); return -1; }

    ret = pqc_derive_page_key(mem_key, 0x2000, page_key_1);
    if (ret != 0) { kprintf("  FAILED: page key @0x2000\n"); return -1; }

    /* Same address must produce same key */
    ret = pqc_derive_page_key(mem_key, 0x1000, page_key_0b);
    if (ret != 0) { kprintf("  FAILED: page key @0x1000 (2nd)\n"); return -1; }

    if (!buffers_equal(page_key_0, page_key_0b, 32)) {
        kprintf("  FAILED: Page key not deterministic\n");
        return -1;
    }

    if (buffers_equal(page_key_0, page_key_1, 32)) {
        kprintf("  FAILED: page@0x1000 == page@0x2000\n");
        return -1;
    }

    /* Derive sector keys */
    uint8_t sect_key_0[32], sect_key_1[32];
    ret = pqc_derive_sector_key(disk_key, 0, sect_key_0);
    if (ret != 0) { kprintf("  FAILED: sector key 0\n"); return -1; }

    ret = pqc_derive_sector_key(disk_key, 1, sect_key_1);
    if (ret != 0) { kprintf("  FAILED: sector key 1\n"); return -1; }

    if (buffers_equal(sect_key_0, sect_key_1, 32)) {
        kprintf("  FAILED: sector[0] == sector[1]\n");
        return -1;
    }

    kprintf("  Page keys:   deterministic + address-separated\n");
    kprintf("  Sector keys: sector-number-separated\n");
    kprintf("  Test 8 PASSED: Per-page/sector key derivation\n");
    return 0;
}

/* ===========================================================================
 * Test 9: Secure Zero Verification
 * ===========================================================================
 */
static int test_secure_zero(void)
{
    kprintf("\n[KEYSTORE] Test 9: Secure Zero\n");

    /* Fill a buffer with known pattern */
    uint8_t buf[128];
    for (int i = 0; i < 128; i++)
        buf[i] = (uint8_t)(0xFF - i);

    /* Verify it's non-zero */
    if (is_all_zeros(buf, 128)) {
        kprintf("  FAILED: Buffer should not be zero before wipe\n");
        return -1;
    }

    /* Secure-zero the buffer */
    secure_zero(buf, 128);

    /* Verify it's now all zeros */
    if (!is_all_zeros(buf, 128)) {
        kprintf("  FAILED: Buffer not fully zeroed after secure_zero\n");
        /* Find first non-zero byte for diagnostics */
        for (int i = 0; i < 128; i++) {
            if (buf[i] != 0) {
                kprintf("  First non-zero at [%d] = 0x%02x\n", i, buf[i]);
                break;
            }
        }
        return -1;
    }

    /* Test with small buffer (edge case) */
    uint8_t small[1] = { 0xAA };
    secure_zero(small, 1);
    if (small[0] != 0) {
        kprintf("  FAILED: 1-byte secure_zero failed\n");
        return -1;
    }

    /* Test with NULL and zero size (should not crash) */
    secure_zero(NULL, 0);
    secure_zero(buf, 0);

    kprintf("  128-byte wipe: OK\n");
    kprintf("  1-byte wipe:   OK\n");
    kprintf("  NULL/zero:     OK (no crash)\n");
    kprintf("  Test 9 PASSED: Secure zero verified\n");
    return 0;
}

/* ===========================================================================
 * Run All Tests
 * ===========================================================================
 */
int pqc_keystore_test(void)
{
    int failures = 0;

    kprintf("\n");
    kprintf("==============================================================\n");
    kprintf("  PQC Keystore End-to-End Tests\n");
    kprintf("==============================================================\n");

    if (test_hkdf_determinism() != 0)   failures++;
    if (test_shake256_derivation() != 0) failures++;
    if (test_vm_master_key() != 0)       failures++;
    if (test_vm_key_separation() != 0)   failures++;
    if (test_vm_key_set() != 0)          failures++;
    if (test_key_isolation() != 0)       failures++;
    if (test_session_keys() != 0)        failures++;
    if (test_page_sector_keys() != 0)    failures++;
    if (test_secure_zero() != 0)         failures++;

    kprintf("\n==============================================================\n");
    if (failures == 0) {
        kprintf("  All PQC Keystore Tests PASSED! (9/9)\n");
    } else {
        kprintf("  %d PQC Keystore Test(s) FAILED\n", failures);
    }
    kprintf("==============================================================\n\n");

    return failures;
}
