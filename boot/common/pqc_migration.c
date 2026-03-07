/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Encrypted VM Migration Test
 * File: boot/common/pqc_migration.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Round-trip test: serialize vCPU → encrypt → decrypt → deserialize → compare.
 *
 * Crypto pipeline:
 *   ML-KEM-768 encaps → 32-byte shared secret
 *   HKDF-SHA3-256(ss, "quantavirt-migration-v1") → AES-256 key (32B) + IV (12B)
 *   AES-256-GCM encrypt(key, iv, serialized_state) → ciphertext + 16B tag
 *
 * Decryption is the reverse: decaps → HKDF → AES-256-GCM decrypt + verify tag.
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/string.h>
#include <boot/svm.h>
#include <boot/cpu.h>

/* PQC crypto */
#include <pqc/sha3.h>

extern int kprintf(const char *fmt, ...);

/* ML-KEM-768 sizes */
#define MLKEM_768_PUBLICKEYBYTES    1184
#define MLKEM_768_SECRETKEYBYTES    2400
#define MLKEM_768_CIPHERTEXTBYTES   1088
#define MLKEM_SYMBYTES              32

/* AES-256-GCM sizes */
#define AES_256_KEY_SIZE            32
#define GCM_IV_SIZE                 12
#define GCM_TAG_SIZE                16

/* ML-KEM-768 functions */
extern int mlkem_768_keypair(uint8_t pk[MLKEM_768_PUBLICKEYBYTES],
                             uint8_t sk[MLKEM_768_SECRETKEYBYTES],
                             const uint8_t entropy[64]);

extern int mlkem_768_encaps(uint8_t ct[MLKEM_768_CIPHERTEXTBYTES],
                            uint8_t ss[MLKEM_SYMBYTES],
                            const uint8_t pk[MLKEM_768_PUBLICKEYBYTES],
                            const uint8_t entropy[32]);

extern int mlkem_768_decaps(uint8_t ss[MLKEM_SYMBYTES],
                            const uint8_t ct[MLKEM_768_CIPHERTEXTBYTES],
                            const uint8_t sk[MLKEM_768_SECRETKEYBYTES]);

/* AES-256-GCM functions */
extern int aes_gcm_encrypt_full(const uint8_t key[AES_256_KEY_SIZE],
                                const uint8_t *iv, size_t iv_len,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *plaintext,
                                uint8_t *ciphertext, size_t len,
                                uint8_t tag[GCM_TAG_SIZE]);

extern int aes_gcm_decrypt_full(const uint8_t key[AES_256_KEY_SIZE],
                                const uint8_t *iv, size_t iv_len,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *ciphertext,
                                uint8_t *plaintext, size_t len,
                                const uint8_t tag[GCM_TAG_SIZE]);

/* HKDF */
extern int hkdf(const uint8_t *salt, size_t salt_len,
                const uint8_t *ikm, size_t ikm_len,
                const uint8_t *info, size_t info_len,
                uint8_t *okm, size_t okm_len);

/* ===========================================================================
 * Entropy
 * ===========================================================================
 */

static void migration_get_entropy(uint8_t *buf, size_t len)
{
    size_t pos = 0;
    while (pos < len) {
        uint64_t tsc1 = rdtsc();
        uint64_t tsc2 = rdtsc();
        uint8_t seed[32];
        memcpy(seed + 0,  &tsc1, 8);
        memcpy(seed + 8,  &tsc2, 8);
        memcpy(seed + 16, &pos, sizeof(pos));
        memset(seed + 24, 0, 8);

        uint8_t hash[32];
        sha3_256(seed, sizeof(seed), hash);

        size_t copy = len - pos;
        if (copy > 32) copy = 32;
        memcpy(buf + pos, hash, copy);
        pos += copy;
    }
}

/* ===========================================================================
 * Migration Snapshot — serializable vCPU state
 * ===========================================================================
 */

#define MIGRATION_MAGIC     0x4D475251  /* 'QRGM' */
#define MIGRATION_VERSION   1

typedef struct {
    uint32_t    magic;
    uint32_t    version;
    uint32_t    state_size;     /* Total size of serialized state */
    uint32_t    vcpu_id;

    /* General-purpose registers */
    uint64_t    rax, rbx, rcx, rdx;
    uint64_t    rsi, rdi, rbp, rsp;
    uint64_t    r8, r9, r10, r11;
    uint64_t    r12, r13, r14, r15;
    uint64_t    rip, rflags;

    /* Control registers */
    uint64_t    cr0, cr2, cr3, cr4;
    uint64_t    efer;

    /* Segment selectors */
    uint16_t    cs, ds, es, fs, gs, ss;

    /* MSRs */
    uint64_t    msr_star, msr_lstar, msr_cstar, msr_sfmask;
    uint64_t    msr_apic_base;

    /* vCPU metadata */
    uint64_t    exit_count;
    uint64_t    xcr0;
    uint32_t    asid;
    bool        launched;
    bool        linux_guest;

    uint8_t     padding[2];
} PACKED migration_snapshot_t;

/* ===========================================================================
 * Serialize / Deserialize
 * ===========================================================================
 */

static int migration_serialize(const svm_vcpu_t *vcpu, uint8_t *buf, size_t bufsize,
                               size_t *out_size)
{
    if (bufsize < sizeof(migration_snapshot_t))
        return -1;

    migration_snapshot_t *snap = (migration_snapshot_t *)buf;
    memset(snap, 0, sizeof(*snap));

    snap->magic = MIGRATION_MAGIC;
    snap->version = MIGRATION_VERSION;
    snap->state_size = sizeof(migration_snapshot_t);
    snap->vcpu_id = vcpu->vcpu_id;

    /* GPRs from vCPU struct (not in VMCB) */
    snap->rbx = vcpu->rbx;
    snap->rcx = vcpu->rcx;
    snap->rdx = vcpu->rdx;
    snap->rsi = vcpu->rsi;
    snap->rdi = vcpu->rdi;
    snap->rbp = vcpu->rbp;
    snap->r8  = vcpu->r8;
    snap->r9  = vcpu->r9;
    snap->r10 = vcpu->r10;
    snap->r11 = vcpu->r11;
    snap->r12 = vcpu->r12;
    snap->r13 = vcpu->r13;
    snap->r14 = vcpu->r14;
    snap->r15 = vcpu->r15;

    /* GPRs from VMCB state save area */
    if (vcpu->vmcb) {
        snap->rax    = vcpu->vmcb->state.rax;
        snap->rsp    = vcpu->vmcb->state.rsp;
        snap->rip    = vcpu->vmcb->state.rip;
        snap->rflags = vcpu->vmcb->state.rflags;
        snap->cr0    = vcpu->vmcb->state.cr0;
        snap->cr2    = vcpu->vmcb->state.cr2;
        snap->cr3    = vcpu->vmcb->state.cr3;
        snap->cr4    = vcpu->vmcb->state.cr4;
        snap->efer   = vcpu->vmcb->state.efer;
        snap->cs     = vcpu->vmcb->state.cs.selector;
        snap->ds     = vcpu->vmcb->state.ds.selector;
        snap->es     = vcpu->vmcb->state.es.selector;
        snap->fs     = vcpu->vmcb->state.fs.selector;
        snap->gs     = vcpu->vmcb->state.gs.selector;
        snap->ss     = vcpu->vmcb->state.ss.selector;
    }

    /* MSRs */
    snap->msr_star = vcpu->msr_star;
    snap->msr_lstar = vcpu->msr_lstar;
    snap->msr_cstar = vcpu->msr_cstar;
    snap->msr_sfmask = vcpu->msr_sfmask;
    snap->msr_apic_base = vcpu->msr_apic_base;

    /* Metadata */
    snap->exit_count = vcpu->exit_count;
    snap->xcr0 = vcpu->xcr0;
    snap->asid = vcpu->asid;
    snap->launched = vcpu->launched;
    snap->linux_guest = vcpu->linux_guest;

    *out_size = sizeof(migration_snapshot_t);
    return 0;
}

static int migration_deserialize(svm_vcpu_t *vcpu, const uint8_t *buf, size_t len)
{
    if (len < sizeof(migration_snapshot_t))
        return -1;

    const migration_snapshot_t *snap = (const migration_snapshot_t *)buf;

    if (snap->magic != MIGRATION_MAGIC || snap->version != MIGRATION_VERSION)
        return -1;

    /* Restore GPRs */
    vcpu->rbx = snap->rbx;
    vcpu->rcx = snap->rcx;
    vcpu->rdx = snap->rdx;
    vcpu->rsi = snap->rsi;
    vcpu->rdi = snap->rdi;
    vcpu->rbp = snap->rbp;
    vcpu->r8  = snap->r8;
    vcpu->r9  = snap->r9;
    vcpu->r10 = snap->r10;
    vcpu->r11 = snap->r11;
    vcpu->r12 = snap->r12;
    vcpu->r13 = snap->r13;
    vcpu->r14 = snap->r14;
    vcpu->r15 = snap->r15;

    /* Restore VMCB state */
    if (vcpu->vmcb) {
        vcpu->vmcb->state.rax    = snap->rax;
        vcpu->vmcb->state.rsp    = snap->rsp;
        vcpu->vmcb->state.rip    = snap->rip;
        vcpu->vmcb->state.rflags = snap->rflags;
        vcpu->vmcb->state.cr0    = snap->cr0;
        vcpu->vmcb->state.cr2    = snap->cr2;
        vcpu->vmcb->state.cr3    = snap->cr3;
        vcpu->vmcb->state.cr4    = snap->cr4;
        vcpu->vmcb->state.efer   = snap->efer;
        vcpu->vmcb->state.cs.selector = snap->cs;
        vcpu->vmcb->state.ds.selector = snap->ds;
        vcpu->vmcb->state.es.selector = snap->es;
        vcpu->vmcb->state.fs.selector = snap->fs;
        vcpu->vmcb->state.gs.selector = snap->gs;
        vcpu->vmcb->state.ss.selector = snap->ss;
    }

    /* Restore MSRs */
    vcpu->msr_star = snap->msr_star;
    vcpu->msr_lstar = snap->msr_lstar;
    vcpu->msr_cstar = snap->msr_cstar;
    vcpu->msr_sfmask = snap->msr_sfmask;
    vcpu->msr_apic_base = snap->msr_apic_base;

    /* Restore metadata */
    vcpu->exit_count = snap->exit_count;
    vcpu->xcr0 = snap->xcr0;
    vcpu->asid = snap->asid;
    vcpu->launched = snap->launched;
    vcpu->linux_guest = snap->linux_guest;
    vcpu->vcpu_id = snap->vcpu_id;

    return 0;
}

/* ===========================================================================
 * Key Derivation
 * ===========================================================================
 * HKDF-SHA3-256(ss) → AES-256 key (32 bytes) + IV (12 bytes)
 */

static const char *HKDF_INFO = "quantavirt-migration-v1";

static int derive_key_iv(const uint8_t ss[MLKEM_SYMBYTES],
                         uint8_t key[AES_256_KEY_SIZE],
                         uint8_t iv[GCM_IV_SIZE])
{
    uint8_t okm[AES_256_KEY_SIZE + GCM_IV_SIZE];  /* 44 bytes */
    int ret;

    ret = hkdf(NULL, 0,                 /* no salt */
               ss, MLKEM_SYMBYTES,      /* shared secret as IKM */
               (const uint8_t *)HKDF_INFO, 23,  /* info string */
               okm, sizeof(okm));

    if (ret != 0)
        return -1;

    memcpy(key, okm, AES_256_KEY_SIZE);
    memcpy(iv, okm + AES_256_KEY_SIZE, GCM_IV_SIZE);
    memset(okm, 0, sizeof(okm));
    return 0;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int pqc_migration_test(void)
{
    int ret;

    kprintf("\n[MIGRATION] PQC Encrypted VM Migration Test\n");
    kprintf("[MIGRATION] ML-KEM-768 + AES-256-GCM + HKDF-SHA3-256\n");

    /* -----------------------------------------------------------------------
     * Step 1: Create mock vCPU with known state
     * ----------------------------------------------------------------------- */
    svm_vcpu_t src_vcpu;
    vmcb_t src_vmcb;
    memset(&src_vcpu, 0, sizeof(src_vcpu));
    memset(&src_vmcb, 0, sizeof(src_vmcb));
    src_vcpu.vmcb = &src_vmcb;

    /* Set distinctive register values for verification */
    src_vmcb.state.rax = 0xDEADBEEFCAFEBABEULL;
    src_vcpu.rbx       = 0x1111111122222222ULL;
    src_vcpu.rcx       = 0x3333333344444444ULL;
    src_vcpu.rdx       = 0x5555555566666666ULL;
    src_vcpu.rsi       = 0x7777777788888888ULL;
    src_vcpu.rdi       = 0x9999999AAAAAAAABULL;
    src_vcpu.rbp       = 0xBBBBBBBBCCCCCCCCULL;
    src_vcpu.r8        = 0xDDDDDDDDEEEEEEEEULL;
    src_vcpu.r9        = 0x0123456789ABCDEFULL;
    src_vcpu.r10       = 0xFEDCBA9876543210ULL;
    src_vcpu.r11       = 0xAAAABBBBCCCCDDDDULL;
    src_vcpu.r12       = 0xEEEEFFFF00001111ULL;
    src_vcpu.r13       = 0x2222333344445555ULL;
    src_vcpu.r14       = 0x6666777788889999ULL;
    src_vcpu.r15       = 0xA0A0B0B0C0C0D0D0ULL;
    src_vmcb.state.rsp = 0x00007FFFFFFFE000ULL;
    src_vmcb.state.rip = 0xFFFFFFFF80000000ULL;
    src_vmcb.state.rflags = 0x0000000000000202ULL;
    src_vmcb.state.cr0 = 0x80010033;
    src_vmcb.state.cr3 = 0x00000000001A0000ULL;
    src_vmcb.state.cr4 = 0x000006F0;
    src_vmcb.state.efer = 0x00000D01;
    src_vmcb.state.cs.selector = 0x0008;
    src_vmcb.state.ds.selector = 0x0010;
    src_vmcb.state.ss.selector = 0x0010;
    src_vcpu.msr_star  = 0x0023001000000000ULL;
    src_vcpu.msr_lstar = 0xFFFFFFFF81000000ULL;
    src_vcpu.vcpu_id   = 42;
    src_vcpu.asid      = 7;
    src_vcpu.exit_count = 12345;
    src_vcpu.launched  = true;
    src_vcpu.linux_guest = true;

    kprintf("[MIGRATION]   Source vCPU: RAX=0x%lx RIP=0x%lx\n",
            (unsigned long)src_vmcb.state.rax,
            (unsigned long)src_vmcb.state.rip);

    /* -----------------------------------------------------------------------
     * Step 2: Serialize vCPU state
     * ----------------------------------------------------------------------- */
    uint8_t serial_buf[512];
    size_t serial_size = 0;

    ret = migration_serialize(&src_vcpu, serial_buf, sizeof(serial_buf), &serial_size);
    if (ret != 0) {
        kprintf("[MIGRATION]   ERROR: Serialize failed\n");
        return -1;
    }
    kprintf("[MIGRATION]   Serialized: %lu bytes\n", (unsigned long)serial_size);

    /* -----------------------------------------------------------------------
     * Step 3: ML-KEM-768 key exchange
     *
     * Stack budget note: ML-KEM-768 keypair uses ~6KB internally.
     * We allocate pk+sk+ct+ss here (~4700 bytes on stack).
     * ----------------------------------------------------------------------- */
    uint8_t kem_pk[MLKEM_768_PUBLICKEYBYTES];   /* 1184 */
    uint8_t kem_sk[MLKEM_768_SECRETKEYBYTES];   /* 2400 */
    uint8_t kem_ct[MLKEM_768_CIPHERTEXTBYTES];  /* 1088 */
    uint8_t ss_enc[MLKEM_SYMBYTES];             /* 32 */
    uint8_t ss_dec[MLKEM_SYMBYTES];             /* 32 */

    /* Generate KEM keypair */
    uint8_t kem_entropy[64];
    migration_get_entropy(kem_entropy, 64);

    kprintf("[MIGRATION]   ML-KEM-768 keypair...\n");
    ret = mlkem_768_keypair(kem_pk, kem_sk, kem_entropy);
    memset(kem_entropy, 0, 64);
    if (ret != 0) {
        kprintf("[MIGRATION]   ERROR: ML-KEM-768 keygen failed (ret=%d)\n", ret);
        return -1;
    }
    kprintf("[MIGRATION]     pk[0..3]=%02x%02x%02x%02x sk[0..3]=%02x%02x%02x%02x\n",
            kem_pk[0], kem_pk[1], kem_pk[2], kem_pk[3],
            kem_sk[0], kem_sk[1], kem_sk[2], kem_sk[3]);

    /* Encapsulate — sender derives shared secret */
    uint8_t encaps_entropy[32];
    migration_get_entropy(encaps_entropy, 32);

    kprintf("[MIGRATION]   ML-KEM-768 encaps...\n");
    ret = mlkem_768_encaps(kem_ct, ss_enc, kem_pk, encaps_entropy);
    /* Save encaps m for debug comparison (don't zero yet) */
    if (ret != 0) {
        kprintf("[MIGRATION]   ERROR: ML-KEM-768 encaps failed (ret=%d)\n", ret);
        return -1;
    }
    kprintf("[MIGRATION]     ss_enc=%02x%02x%02x%02x%02x%02x%02x%02x (ret=%d)\n",
            ss_enc[0], ss_enc[1], ss_enc[2], ss_enc[3],
            ss_enc[4], ss_enc[5], ss_enc[6], ss_enc[7], ret);

    memset(encaps_entropy, 0, 32);

    /* Decapsulate — receiver recovers shared secret */
    kprintf("[MIGRATION]   ML-KEM-768 decaps...\n");
    ret = mlkem_768_decaps(ss_dec, kem_ct, kem_sk);
    kprintf("[MIGRATION]     ss_dec=%02x%02x%02x%02x%02x%02x%02x%02x (ret=%d)\n",
            ss_dec[0], ss_dec[1], ss_dec[2], ss_dec[3],
            ss_dec[4], ss_dec[5], ss_dec[6], ss_dec[7], ret);
    memset(kem_sk, 0, MLKEM_768_SECRETKEYBYTES);
    if (ret != 0) {
        kprintf("[MIGRATION]   ERROR: ML-KEM-768 decaps failed (ret=%d)\n", ret);
        return -1;
    }

    /* Verify shared secrets match */
    if (memcmp(ss_enc, ss_dec, MLKEM_SYMBYTES) != 0) {
        kprintf("[MIGRATION]   ERROR: Shared secrets DO NOT MATCH!\n");
        kprintf("[MIGRATION]     sk still valid? sk[0..3]=%02x%02x%02x%02x\n",
                kem_sk[0], kem_sk[1], kem_sk[2], kem_sk[3]);
        return -1;
    }
    kprintf("[MIGRATION]   Shared secrets MATCH (%02x%02x%02x%02x...)\n",
            ss_enc[0], ss_enc[1], ss_enc[2], ss_enc[3]);

    /* -----------------------------------------------------------------------
     * Step 4: Derive AES-256 key + IV from shared secret
     * ----------------------------------------------------------------------- */
    uint8_t aes_key[AES_256_KEY_SIZE];
    uint8_t aes_iv[GCM_IV_SIZE];

    ret = derive_key_iv(ss_enc, aes_key, aes_iv);
    memset(ss_enc, 0, MLKEM_SYMBYTES);
    memset(ss_dec, 0, MLKEM_SYMBYTES);
    if (ret != 0) {
        kprintf("[MIGRATION]   ERROR: HKDF key derivation failed\n");
        return -1;
    }

    kprintf("[MIGRATION]   HKDF derived AES-256 key + IV\n");

    /* -----------------------------------------------------------------------
     * Step 5: AES-256-GCM encrypt
     * ----------------------------------------------------------------------- */
    uint8_t ciphertext[512];
    uint8_t tag[GCM_TAG_SIZE];
    const char *aad = "quantavirt-migration";

    kprintf("[MIGRATION]   AES-256-GCM encrypt (%lu bytes)...\n", (unsigned long)serial_size);
    ret = aes_gcm_encrypt_full(aes_key, aes_iv, GCM_IV_SIZE,
                               (const uint8_t *)aad, 20,
                               serial_buf, ciphertext, serial_size,
                               tag);
    if (ret != 0) {
        kprintf("[MIGRATION]   ERROR: AES-256-GCM encrypt failed (ret=%d)\n", ret);
        memset(aes_key, 0, AES_256_KEY_SIZE);
        return -1;
    }

    /* -----------------------------------------------------------------------
     * Step 6: AES-256-GCM decrypt + verify tag
     * ----------------------------------------------------------------------- */
    uint8_t decrypted[512];

    kprintf("[MIGRATION]   AES-256-GCM decrypt + verify...\n");
    ret = aes_gcm_decrypt_full(aes_key, aes_iv, GCM_IV_SIZE,
                               (const uint8_t *)aad, 20,
                               ciphertext, decrypted, serial_size,
                               tag);
    memset(aes_key, 0, AES_256_KEY_SIZE);
    if (ret != 0) {
        kprintf("[MIGRATION]   ERROR: AES-256-GCM decrypt/verify failed (ret=%d)\n", ret);
        return -1;
    }
    kprintf("[MIGRATION]   Tag verified OK\n");

    /* -----------------------------------------------------------------------
     * Step 7: Deserialize into destination vCPU and compare
     * ----------------------------------------------------------------------- */
    svm_vcpu_t dst_vcpu;
    vmcb_t dst_vmcb;
    memset(&dst_vcpu, 0, sizeof(dst_vcpu));
    memset(&dst_vmcb, 0, sizeof(dst_vmcb));
    dst_vcpu.vmcb = &dst_vmcb;

    ret = migration_deserialize(&dst_vcpu, decrypted, serial_size);
    if (ret != 0) {
        kprintf("[MIGRATION]   ERROR: Deserialize failed\n");
        return -1;
    }

    /* Compare all fields */
    int mismatches = 0;

    #define CHECK_REG(field, name) do { \
        if (src_vcpu.field != dst_vcpu.field) { \
            kprintf("[MIGRATION]   MISMATCH: %s src=0x%lx dst=0x%lx\n", \
                    name, (unsigned long)src_vcpu.field, (unsigned long)dst_vcpu.field); \
            mismatches++; \
        } \
    } while (0)

    #define CHECK_VMCB(field, name) do { \
        if (src_vmcb.state.field != dst_vmcb.state.field) { \
            kprintf("[MIGRATION]   MISMATCH: %s src=0x%lx dst=0x%lx\n", \
                    name, (unsigned long)src_vmcb.state.field, \
                    (unsigned long)dst_vmcb.state.field); \
            mismatches++; \
        } \
    } while (0)

    CHECK_VMCB(rax, "RAX");
    CHECK_REG(rbx, "RBX");
    CHECK_REG(rcx, "RCX");
    CHECK_REG(rdx, "RDX");
    CHECK_REG(rsi, "RSI");
    CHECK_REG(rdi, "RDI");
    CHECK_REG(rbp, "RBP");
    CHECK_REG(r8, "R8");
    CHECK_REG(r9, "R9");
    CHECK_REG(r10, "R10");
    CHECK_REG(r11, "R11");
    CHECK_REG(r12, "R12");
    CHECK_REG(r13, "R13");
    CHECK_REG(r14, "R14");
    CHECK_REG(r15, "R15");
    CHECK_VMCB(rsp, "RSP");
    CHECK_VMCB(rip, "RIP");
    CHECK_VMCB(rflags, "RFLAGS");
    CHECK_VMCB(cr0, "CR0");
    CHECK_VMCB(cr3, "CR3");
    CHECK_VMCB(cr4, "CR4");
    CHECK_VMCB(efer, "EFER");
    CHECK_VMCB(cs.selector, "CS");
    CHECK_VMCB(ds.selector, "DS");
    CHECK_VMCB(ss.selector, "SS");
    CHECK_REG(msr_star, "MSR_STAR");
    CHECK_REG(msr_lstar, "MSR_LSTAR");
    CHECK_REG(vcpu_id, "VCPU_ID");
    CHECK_REG(asid, "ASID");
    CHECK_REG(exit_count, "EXIT_COUNT");

    if (mismatches > 0) {
        kprintf("[MIGRATION]   State comparison: %d MISMATCHES\n", mismatches);
        kprintf("pqc_migration_test: FAILED\n");
        return -1;
    }

    kprintf("[MIGRATION]   State comparison: ALL MATCH\n");
    kprintf("[MIGRATION]   Pipeline: ML-KEM-768 -> HKDF -> AES-256-GCM -> verified\n");
    kprintf("pqc_migration_test: PASSED\n");
    return 0;
}
