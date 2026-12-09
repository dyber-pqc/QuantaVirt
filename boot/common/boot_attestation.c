/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Boot Attestation Report
 * File: boot/common/boot_attestation.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Generates a signed attestation report after PQC secure boot.
 *
 * Measurements:
 *   PCR[0] = Kernel image hash (SHA3-512 from PQC boot verify)
 *   PCR[1] = CPU identity (CPUID vendor + family/model/stepping)
 *   PCR[2] = Memory configuration (total memory size)
 *   PCR[3] = Boot configuration (hypervisor version, boot flags)
 *
 * The report is signed with an ephemeral ML-DSA-65 keypair. The public key
 * is included in the report — trust is anchored by PQC-verified boot.
 * ===========================================================================
 */

#include <boot/pqc_boot_verify.h>
#include <boot/boot_attestation.h>
#include <boot/types.h>
#include <boot/string.h>
#include <boot/boot.h>
#include <boot/cpu.h>

/* PQC crypto */
#include <pqc/sha3.h>

/* ML-DSA-65 sizes */
#define MLDSA_65_PUBLICKEYBYTES     1952
#define MLDSA_65_SECRETKEYBYTES     4032
#define MLDSA_65_SIGNATUREBYTES     3309
#define MLDSA_SEEDBYTES             32

/* ML-DSA-65 functions */
extern int mldsa_65_keypair(uint8_t pk[MLDSA_65_PUBLICKEYBYTES],
                            uint8_t sk[MLDSA_65_SECRETKEYBYTES],
                            const uint8_t seed[MLDSA_SEEDBYTES]);

extern int mldsa_65_sign(uint8_t *sig, size_t *siglen,
                         const uint8_t *m, size_t mlen,
                         const uint8_t sk[MLDSA_65_SECRETKEYBYTES]);

extern int mldsa_65_verify(const uint8_t *sig, size_t siglen,
                           const uint8_t *m, size_t mlen,
                           const uint8_t pk[MLDSA_65_PUBLICKEYBYTES]);

extern int kprintf(const char *fmt, ...);

/* ===========================================================================
 * Software PCRs
 * ===========================================================================
 * Each PCR is a SHA3-256 register. Extend operation:
 *   PCR[i] = SHA3-256( PCR[i] || SHA3-256(data) )
 */

static uint8_t g_pcrs[ATTEST_NUM_PCRS][ATTEST_PCR_SIZE];

static void pcr_extend(int idx, const uint8_t *data, size_t len)
{
    uint8_t data_hash[ATTEST_PCR_SIZE];
    uint8_t combined[ATTEST_PCR_SIZE * 2];

    /* Hash the measurement data */
    sha3_256(data, len, data_hash);

    /* Concatenate old PCR value with data hash */
    memcpy(combined, g_pcrs[idx], ATTEST_PCR_SIZE);
    memcpy(combined + ATTEST_PCR_SIZE, data_hash, ATTEST_PCR_SIZE);

    /* New PCR = SHA3-256(old || hash(data)) */
    sha3_256(combined, sizeof(combined), g_pcrs[idx]);
}

/* ===========================================================================
 * Entropy Generation
 * ===========================================================================
 * Uses RDTSC-seeded SHA3-256 for deterministic-enough entropy.
 * Not cryptographically strong in QEMU, but sufficient for demonstration.
 */

static void get_entropy(uint8_t *buf, size_t len)
{
    uint8_t seed_material[64];
    size_t pos = 0;

    while (pos < len) {
        /* Gather entropy from RDTSC (varies each call) */
        uint64_t tsc1 = rdtsc();
        uint64_t tsc2 = rdtsc();
        uint64_t tsc3 = rdtsc();

        memcpy(seed_material + 0,  &tsc1, 8);
        memcpy(seed_material + 8,  &tsc2, 8);
        memcpy(seed_material + 16, &tsc3, 8);
        /* Mix in the output position for uniqueness */
        memcpy(seed_material + 24, &pos, sizeof(pos));
        /* Mix in previous output if available */
        if (pos >= ATTEST_PCR_SIZE)
            memcpy(seed_material + 32, buf + pos - ATTEST_PCR_SIZE, ATTEST_PCR_SIZE);

        uint8_t hash[ATTEST_PCR_SIZE];
        sha3_256(seed_material, sizeof(seed_material), hash);

        size_t copy = len - pos;
        if (copy > ATTEST_PCR_SIZE)
            copy = ATTEST_PCR_SIZE;
        memcpy(buf + pos, hash, copy);
        pos += copy;
    }
}

/* ===========================================================================
 * Attestation Report Structure
 * ===========================================================================
 */

#define ATTEST_MAGIC    0x52415651  /* 'QVAR' */
#define ATTEST_VERSION  1

typedef struct {
    uint32_t    magic;
    uint32_t    version;
    uint64_t    timestamp;          /* RDTSC at report generation */
    uint8_t     kernel_hash[64];    /* SHA3-512 kernel hash */
    uint8_t     pcrs[ATTEST_NUM_PCRS][ATTEST_PCR_SIZE];
    uint32_t    cpu_vendor[3];      /* CPUID leaf 0: EBX, EDX, ECX */
    uint32_t    cpu_family;         /* CPUID leaf 1: EAX */
    uint64_t    total_memory;
    uint32_t    num_pcrs;
} PACKED boot_attestation_report_t;

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int boot_attestation_generate(const uint8_t *kernel_hash, uint64_t total_mem)
{
    int ret;

    kprintf("[ATTEST] Generating PQC attestation report\n");

    /* -----------------------------------------------------------------------
     * Step 1: Initialize PCRs to zero (already zero from BSS, but explicit)
     * ----------------------------------------------------------------------- */
    memset(g_pcrs, 0, sizeof(g_pcrs));

    /* -----------------------------------------------------------------------
     * Step 2: Measure boot components into PCRs
     * ----------------------------------------------------------------------- */

    /* PCR[0]: Kernel image hash */
    if (kernel_hash) {
        pcr_extend(0, kernel_hash, 64);
        kprintf("[ATTEST]   PCR[0] (kernel):  %02x%02x%02x%02x%02x%02x%02x%02x...\n",
                g_pcrs[0][0], g_pcrs[0][1], g_pcrs[0][2], g_pcrs[0][3],
                g_pcrs[0][4], g_pcrs[0][5], g_pcrs[0][6], g_pcrs[0][7]);
    } else {
        kprintf("[ATTEST]   PCR[0] (kernel):  NO HASH (unsigned boot)\n");
    }

    /* PCR[1]: CPU identity (vendor string + family/model/stepping) */
    {
        uint32_t eax, ebx, ecx, edx;
        uint8_t cpu_data[32];

        boot_cpuid(0, &eax, &ebx, &ecx, &edx);
        memcpy(cpu_data + 0,  &ebx, 4);  /* "Genu" or "Auth" */
        memcpy(cpu_data + 4,  &edx, 4);  /* "ineI" or "enti" */
        memcpy(cpu_data + 8,  &ecx, 4);  /* "ntel" or "cAMD" */

        boot_cpuid(1, &eax, &ebx, &ecx, &edx);
        memcpy(cpu_data + 12, &eax, 4);  /* Family/model/stepping */
        memcpy(cpu_data + 16, &ecx, 4);  /* Feature flags */
        memcpy(cpu_data + 20, &edx, 4);  /* Feature flags */

        pcr_extend(1, cpu_data, 24);
        kprintf("[ATTEST]   PCR[1] (cpu):     %02x%02x%02x%02x%02x%02x%02x%02x...\n",
                g_pcrs[1][0], g_pcrs[1][1], g_pcrs[1][2], g_pcrs[1][3],
                g_pcrs[1][4], g_pcrs[1][5], g_pcrs[1][6], g_pcrs[1][7]);
    }

    /* PCR[2]: Memory configuration */
    {
        pcr_extend(2, (const uint8_t *)&total_mem, sizeof(total_mem));
        kprintf("[ATTEST]   PCR[2] (memory):  %02x%02x%02x%02x%02x%02x%02x%02x...\n",
                g_pcrs[2][0], g_pcrs[2][1], g_pcrs[2][2], g_pcrs[2][3],
                g_pcrs[2][4], g_pcrs[2][5], g_pcrs[2][6], g_pcrs[2][7]);
    }

    /* PCR[3]: Boot configuration (version + flags) */
    {
        uint8_t boot_cfg[16];
        uint32_t version = 0x01000100;  /* v1.0.1.0 */
        uint32_t flags = pqc_boot_signature_verified() ? 0x01 : 0x00;  /* bit 0 = PQC verified */
        memcpy(boot_cfg + 0, &version, 4);
        memcpy(boot_cfg + 4, &flags, 4);
        memset(boot_cfg + 8, 0, 8);
        pcr_extend(3, boot_cfg, sizeof(boot_cfg));
        kprintf("[ATTEST]   PCR[3] (config):  %02x%02x%02x%02x%02x%02x%02x%02x...\n",
                g_pcrs[3][0], g_pcrs[3][1], g_pcrs[3][2], g_pcrs[3][3],
                g_pcrs[3][4], g_pcrs[3][5], g_pcrs[3][6], g_pcrs[3][7]);
    }

    /* PCR[4..7] reserved — remain zero */

    /* -----------------------------------------------------------------------
     * Step 3: Build attestation report
     * ----------------------------------------------------------------------- */
    boot_attestation_report_t report;
    memset(&report, 0, sizeof(report));
    report.magic = ATTEST_MAGIC;
    report.version = ATTEST_VERSION;
    report.timestamp = rdtsc();
    report.total_memory = total_mem;
    report.num_pcrs = ATTEST_NUM_PCRS;

    if (kernel_hash)
        memcpy(report.kernel_hash, kernel_hash, 64);

    memcpy(report.pcrs, g_pcrs, sizeof(g_pcrs));

    /* CPU vendor */
    {
        uint32_t eax, ebx, ecx, edx;
        boot_cpuid(0, &eax, &ebx, &ecx, &edx);
        report.cpu_vendor[0] = ebx;
        report.cpu_vendor[1] = edx;
        report.cpu_vendor[2] = ecx;
        boot_cpuid(1, &eax, &ebx, &ecx, &edx);
        report.cpu_family = eax;
    }

    kprintf("[ATTEST]   Report: %u bytes, timestamp=%lu\n",
            (unsigned)sizeof(report), (unsigned long)report.timestamp);

    /* -----------------------------------------------------------------------
     * Step 4: Generate ephemeral ML-DSA-65 keypair and sign the report
     *
     * The keypair is ephemeral — generated fresh for each boot. The public
     * key is included in the report. Trust is anchored by PQC-verified boot:
     * if the kernel is authenticated, this attestation report is trustworthy.
     *
     * WARNING: ML-DSA-65 keypair + sign uses ~65KB stack each.
     * Boot stack is 128KB — sufficient for one operation at a time.
     * ----------------------------------------------------------------------- */

    /* Allocate key material on stack (pk=1952, sk=4032, sig=3309) */
    uint8_t attest_pk[MLDSA_65_PUBLICKEYBYTES];
    uint8_t attest_sk[MLDSA_65_SECRETKEYBYTES];
    uint8_t seed[MLDSA_SEEDBYTES];

    kprintf("[ATTEST]   Generating ephemeral ML-DSA-65 keypair...\n");

    get_entropy(seed, MLDSA_SEEDBYTES);
    ret = mldsa_65_keypair(attest_pk, attest_sk, seed);
    /* Clear seed immediately */
    memset(seed, 0, MLDSA_SEEDBYTES);

    if (ret != 0) {
        kprintf("[ATTEST]   ERROR: ML-DSA-65 keygen failed (ret=%d)\n", ret);
        memset(attest_sk, 0, MLDSA_65_SECRETKEYBYTES);
        return -1;
    }

    kprintf("[ATTEST]   Public key: %02x%02x%02x%02x...  (%u bytes)\n",
            attest_pk[0], attest_pk[1], attest_pk[2], attest_pk[3],
            (unsigned)MLDSA_65_PUBLICKEYBYTES);

    /* Sign the report */
    uint8_t signature[MLDSA_65_SIGNATUREBYTES];
    size_t sig_len = 0;

    kprintf("[ATTEST]   Signing report (%u bytes)...\n", (unsigned)sizeof(report));

    ret = mldsa_65_sign(signature, &sig_len,
                        (const uint8_t *)&report, sizeof(report),
                        attest_sk);

    /* Clear secret key immediately after signing */
    memset(attest_sk, 0, MLDSA_65_SECRETKEYBYTES);

    if (ret != 0) {
        kprintf("[ATTEST]   ERROR: ML-DSA-65 sign failed (ret=%d)\n", ret);
        return -1;
    }

    kprintf("[ATTEST]   Signature: %lu bytes\n", (unsigned long)sig_len);

    /* -----------------------------------------------------------------------
     * Step 5: Self-verify — prove the report + signature are valid
     * ----------------------------------------------------------------------- */
    ret = mldsa_65_verify(signature, sig_len,
                          (const uint8_t *)&report, sizeof(report),
                          attest_pk);

    if (ret != 0) {
        kprintf("[ATTEST]   Self-verify: FAILED (ret=%d)\n", ret);
        return -1;
    }

    kprintf("[ATTEST]   Self-verify: PASSED\n");
    kprintf("[ATTEST] Attestation report ready (signed, %lu + %lu bytes)\n",
            (unsigned long)sizeof(report), (unsigned long)sig_len);

    return 0;
}
