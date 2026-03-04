// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - CPU Topology Detection
 * File: hypervisor/arch/x86_64/cpu/topology.c
 *
 * Detects the CPU topology of the host system: packages (sockets),
 * cores per package, threads per core (SMT), and NUMA node assignments.
 * Uses CPUID leaves 0xB (Extended Topology Enumeration) and 0x1F
 * (V2 Extended Topology Enumeration) when available, with fallbacks
 * to leaf 0x1 and leaf 0x4 for older CPUs.
 *
 * Also detects cache topology via CPUID leaf 0x4 (Intel deterministic
 * cache parameters) and leaf 0x8000001D (AMD cache topology).
 *
 * Reference: Intel 64 and IA-32 Architectures Software Developer's Manual
 *            Volume 2A: CPUID leaves 0x04, 0x0B, 0x1F
 *            AMD64 Architecture Programmer's Manual, Volume 3
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/compiler.h>
#include <quantavirt/config.h>
#include <quantavirt/cpuid_defs.h>
#include <asm/x86_64/cpu.h>
#include <asm/x86_64/msr.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define MAX_CPUS            CONFIG_MAX_PCPUS
#define MAX_PACKAGES        64
#define MAX_CACHE_LEVELS    4
#define MAX_NUMA_NODES      64

/* CPUID topology level types (leaf 0xB / 0x1F) */
#define TOPO_LEVEL_INVALID  0
#define TOPO_LEVEL_SMT      1
#define TOPO_LEVEL_CORE     2
#define TOPO_LEVEL_MODULE   3
#define TOPO_LEVEL_TILE     4
#define TOPO_LEVEL_DIE      5

/* Cache types from CPUID leaf 0x4 */
#define CACHE_TYPE_NULL     0
#define CACHE_TYPE_DATA     1
#define CACHE_TYPE_INSTR    2
#define CACHE_TYPE_UNIFIED  3

/* ===========================================================================
 * Topology Data Structures
 * ===========================================================================
 */

/**
 * Per-logical-CPU topology information
 */
typedef struct {
    uint32_t    cpu_id;         /* Logical CPU index */
    uint32_t    apic_id;        /* Hardware APIC ID */
    uint32_t    package_id;     /* Physical package (socket) */
    uint32_t    core_id;        /* Core within package */
    uint32_t    thread_id;      /* Thread within core (SMT) */
    uint32_t    die_id;         /* Die within package (MCM) */
    uint32_t    module_id;      /* Module (Intel Hybrid) */
    uint32_t    numa_node;      /* NUMA node assignment */
    bool        valid;
} cpu_topology_t;

/**
 * Cache descriptor
 */
typedef struct {
    uint32_t    level;          /* Cache level (1, 2, 3) */
    uint32_t    type;           /* CACHE_TYPE_* */
    uint32_t    size_kb;        /* Total cache size in KB */
    uint32_t    line_size;      /* Cache line size in bytes */
    uint32_t    ways;           /* Associativity (ways) */
    uint32_t    sets;           /* Number of sets */
    uint32_t    partitions;     /* Number of physical partitions */
    uint32_t    shared_by;      /* Number of threads sharing this cache */
    bool        self_init;      /* Self-initializing */
    bool        inclusive;      /* Fully inclusive of lower levels */
    bool        valid;
} cache_info_t;

/**
 * System-wide topology summary
 */
typedef struct {
    uint32_t    nr_cpus;            /* Total logical CPUs */
    uint32_t    nr_packages;        /* Number of physical packages */
    uint32_t    nr_cores_per_pkg;   /* Cores per package */
    uint32_t    nr_threads_per_core; /* Threads per core (1 = no SMT) */
    uint32_t    nr_dies_per_pkg;    /* Dies per package */
    uint32_t    nr_numa_nodes;      /* NUMA nodes */

    /* Bit shift values for APIC ID decomposition */
    uint32_t    smt_shift;          /* Bits for thread ID */
    uint32_t    core_shift;         /* Bits for core+thread ID */
    uint32_t    pkg_shift;          /* Bits for package ID */

    /* Per-CPU topology */
    cpu_topology_t cpus[MAX_CPUS];

    /* Cache information */
    cache_info_t caches[MAX_CACHE_LEVELS];
    uint32_t    nr_caches;

    bool        has_smt;
    bool        detected;
} topology_t;

static topology_t g_topology;

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

static int  topology_detect_leaf_1f(void);
static int  topology_detect_leaf_0b(void);
static int  topology_detect_legacy(void);
static void topology_detect_cache_intel(void);
static void topology_detect_cache_amd(void);
static void topology_assign_ids(void);
static void topology_detect_numa(void);
static uint32_t count_bits_needed(uint32_t value);

/* ===========================================================================
 * Utility
 * ===========================================================================
 */

/**
 * count_bits_needed - Count the number of bits needed to represent a value
 * @value: The maximum value to represent
 *
 * Returns the minimum number of bits needed such that (1 << bits) >= value.
 * E.g., count_bits_needed(4) = 2, count_bits_needed(8) = 3.
 */
static uint32_t count_bits_needed(uint32_t value)
{
    uint32_t bits = 0;
    uint32_t v = value;

    if (v == 0)
        return 0;

    v--;
    while (v > 0) {
        bits++;
        v >>= 1;
    }

    return bits;
}

/* ===========================================================================
 * Topology Detection via CPUID leaf 0x1F (V2 Extended Topology)
 * ===========================================================================
 */

/**
 * topology_detect_leaf_1f - Detect topology via CPUID leaf 0x1F
 *
 * Leaf 0x1F is the V2 Extended Topology Enumeration leaf, available on
 * newer Intel CPUs.  It extends leaf 0xB with additional levels:
 * Module, Tile, and Die.
 *
 * @return 0 on success, -ENOTSUP if leaf not available
 */
static int topology_detect_leaf_1f(void)
{
    cpuid_regs_t regs;
    uint32_t subleaf;
    uint32_t prev_shift = 0;
    bool found_smt = false;
    bool found_core = false;

    /* Check if leaf 0x1F is available */
    cpuid(0, 0, &regs);
    if (regs.eax < 0x1F)
        return -ENOTSUP;

    /* Probe subleaf 0 to verify it's valid */
    cpuid(0x1F, 0, &regs);
    if (regs.ebx == 0)
        return -ENOTSUP;

    pr_debug("topology: using CPUID leaf 0x1F (V2 topology)\n");

    for (subleaf = 0; subleaf < 10; subleaf++) {
        uint32_t level_type, level_shift, level_cpus;

        cpuid(0x1F, subleaf, &regs);

        level_type  = (regs.ecx >> 8) & 0xFF;
        level_shift = regs.eax & 0x1F;
        level_cpus  = regs.ebx & 0xFFFF;

        if (level_type == TOPO_LEVEL_INVALID)
            break;

        pr_debug("topology: leaf 0x1F sub=%u: type=%u shift=%u "
                 "cpus=%u\n", subleaf, level_type, level_shift,
                 level_cpus);

        switch (level_type) {
        case TOPO_LEVEL_SMT:
            g_topology.smt_shift = level_shift;
            g_topology.nr_threads_per_core = level_cpus;
            found_smt = true;
            break;

        case TOPO_LEVEL_CORE:
            g_topology.core_shift = level_shift;
            if (g_topology.nr_threads_per_core > 0) {
                g_topology.nr_cores_per_pkg =
                    level_cpus / g_topology.nr_threads_per_core;
            }
            found_core = true;
            break;

        case TOPO_LEVEL_MODULE:
            /* Module level (Intel Hybrid architectures) */
            break;

        case TOPO_LEVEL_DIE:
            /* Multi-die package */
            if (g_topology.core_shift > 0) {
                g_topology.nr_dies_per_pkg =
                    level_cpus / (1 << g_topology.core_shift);
            }
            break;

        default:
            break;
        }

        prev_shift = level_shift;
    }

    if (!found_smt || !found_core)
        return -ENOTSUP;

    g_topology.pkg_shift = prev_shift;
    g_topology.has_smt = (g_topology.nr_threads_per_core > 1);

    return 0;
}

/* ===========================================================================
 * Topology Detection via CPUID leaf 0xB
 * ===========================================================================
 */

/**
 * topology_detect_leaf_0b - Detect topology via CPUID leaf 0xB
 *
 * Leaf 0xB provides SMT and Core level topology enumeration.
 *
 * @return 0 on success, -ENOTSUP if leaf not available
 */
static int topology_detect_leaf_0b(void)
{
    cpuid_regs_t regs;
    uint32_t subleaf;
    bool found_smt = false;
    bool found_core = false;

    cpuid(0, 0, &regs);
    if (regs.eax < 0x0B)
        return -ENOTSUP;

    /* Check that leaf 0xB is actually populated */
    cpuid(0x0B, 0, &regs);
    if (regs.ebx == 0)
        return -ENOTSUP;

    pr_debug("topology: using CPUID leaf 0xB\n");

    for (subleaf = 0; subleaf < 5; subleaf++) {
        uint32_t level_type, level_shift, level_cpus;

        cpuid(0x0B, subleaf, &regs);

        level_type  = (regs.ecx >> 8) & 0xFF;
        level_shift = regs.eax & 0x1F;
        level_cpus  = regs.ebx & 0xFFFF;

        if (level_type == TOPO_LEVEL_INVALID)
            break;

        pr_debug("topology: leaf 0xB sub=%u: type=%u shift=%u "
                 "cpus=%u x2apic=%u\n",
                 subleaf, level_type, level_shift,
                 level_cpus, regs.edx);

        switch (level_type) {
        case TOPO_LEVEL_SMT:
            g_topology.smt_shift = level_shift;
            g_topology.nr_threads_per_core = level_cpus;
            found_smt = true;
            break;

        case TOPO_LEVEL_CORE:
            g_topology.core_shift = level_shift;
            if (g_topology.nr_threads_per_core > 0) {
                g_topology.nr_cores_per_pkg =
                    level_cpus / g_topology.nr_threads_per_core;
            }
            found_core = true;
            g_topology.pkg_shift = level_shift;
            break;

        default:
            break;
        }
    }

    if (!found_smt || !found_core)
        return -ENOTSUP;

    g_topology.has_smt = (g_topology.nr_threads_per_core > 1);
    g_topology.nr_dies_per_pkg = 1;

    return 0;
}

/* ===========================================================================
 * Legacy Topology Detection (leaf 0x1 + 0x4)
 * ===========================================================================
 */

/**
 * topology_detect_legacy - Detect topology via legacy CPUID leaves
 *
 * Fallback method using leaf 0x1 (max logical processors) and
 * leaf 0x4 (max cores per package) for older CPUs.
 *
 * @return 0 on success
 */
static int topology_detect_legacy(void)
{
    cpuid_regs_t regs;
    uint32_t max_logical = 1;
    uint32_t max_cores = 1;

    pr_debug("topology: using legacy CPUID detection\n");

    /* Leaf 0x1: EBX[23:16] = max logical processors per package */
    cpuid(1, 0, &regs);
    if (regs.edx & CPUID_01_EDX_HTT) {
        max_logical = (regs.ebx >> 16) & 0xFF;
        if (max_logical == 0)
            max_logical = 1;
    }

    /* Leaf 0x4 subleaf 0: EAX[31:26]+1 = max cores per package (Intel) */
    cpuid(0, 0, &regs);
    if (regs.eax >= 4) {
        cpuid(4, 0, &regs);
        if ((regs.eax & 0x1F) != 0) {
            max_cores = ((regs.eax >> 26) & 0x3F) + 1;
        }
    }

    /* AMD: leaf 0x80000008 ECX[7:0]+1 = number of threads */
    cpuid(0x80000000, 0, &regs);
    if (regs.eax >= 0x80000008) {
        cpuid(0x80000008, 0, &regs);
        uint32_t nc = (regs.ecx & 0xFF) + 1;
        if (nc > max_cores)
            max_cores = nc;
    }

    if (max_cores > 0) {
        g_topology.nr_threads_per_core = max_logical / max_cores;
    }
    if (g_topology.nr_threads_per_core == 0)
        g_topology.nr_threads_per_core = 1;

    g_topology.nr_cores_per_pkg = max_cores;
    g_topology.nr_dies_per_pkg  = 1;

    g_topology.smt_shift  = count_bits_needed(g_topology.nr_threads_per_core);
    g_topology.core_shift = count_bits_needed(max_logical);
    g_topology.pkg_shift  = g_topology.core_shift;

    g_topology.has_smt = (g_topology.nr_threads_per_core > 1);

    pr_debug("topology: legacy: %u cores, %u threads/core\n",
             max_cores, g_topology.nr_threads_per_core);

    return 0;
}

/* ===========================================================================
 * Cache Topology Detection
 * ===========================================================================
 */

/**
 * topology_detect_cache_intel - Detect cache topology via CPUID leaf 0x4
 *
 * Intel deterministic cache parameters.  Each subleaf describes one
 * cache level until cache type == 0 (null).
 */
static void topology_detect_cache_intel(void)
{
    cpuid_regs_t regs;
    uint32_t subleaf;

    cpuid(0, 0, &regs);
    if (regs.eax < 4)
        return;

    g_topology.nr_caches = 0;

    for (subleaf = 0; subleaf < MAX_CACHE_LEVELS; subleaf++) {
        cache_info_t *cache;
        uint32_t cache_type;
        uint32_t ways, partitions, line_size, sets;
        uint32_t shared_by;

        cpuid(4, subleaf, &regs);
        cache_type = regs.eax & 0x1F;

        if (cache_type == CACHE_TYPE_NULL)
            break;

        cache = &g_topology.caches[g_topology.nr_caches];

        cache->type       = cache_type;
        cache->level      = (regs.eax >> 5) & 0x7;
        cache->self_init  = !!(regs.eax & BIT(8));
        cache->inclusive   = !!(regs.edx & BIT(1));

        ways       = ((regs.ebx >> 22) & 0x3FF) + 1;
        partitions = ((regs.ebx >> 12) & 0x3FF) + 1;
        line_size  = (regs.ebx & 0xFFF) + 1;
        sets       = regs.ecx + 1;

        cache->ways       = ways;
        cache->partitions = partitions;
        cache->line_size  = line_size;
        cache->sets       = sets;
        cache->size_kb    = (ways * partitions * line_size * sets) / 1024;

        /* Threads sharing this cache: EAX[25:14]+1 */
        shared_by = ((regs.eax >> 14) & 0xFFF) + 1;
        cache->shared_by  = shared_by;
        cache->valid       = true;

        g_topology.nr_caches++;

        pr_debug("topology: L%u %s cache: %u KB, %u-way, "
                 "%u-byte line, shared by %u threads\n",
                 cache->level,
                 cache_type == CACHE_TYPE_DATA    ? "Data" :
                 cache_type == CACHE_TYPE_INSTR   ? "Instruction" :
                 cache_type == CACHE_TYPE_UNIFIED ? "Unified" : "?",
                 cache->size_kb, cache->ways,
                 cache->line_size, cache->shared_by);
    }
}

/**
 * topology_detect_cache_amd - Detect cache topology for AMD CPUs
 *
 * Uses extended CPUID leaf 0x8000001D (similar to Intel leaf 0x4)
 * or falls back to leaves 0x80000005/6 for basic cache info.
 */
static void topology_detect_cache_amd(void)
{
    cpuid_regs_t regs;
    uint32_t subleaf;

    cpuid(0x80000000, 0, &regs);

    /* Try extended deterministic cache info (0x8000001D) */
    if (regs.eax >= 0x8000001D) {
        g_topology.nr_caches = 0;

        for (subleaf = 0; subleaf < MAX_CACHE_LEVELS; subleaf++) {
            cache_info_t *cache;
            uint32_t cache_type;
            uint32_t ways, partitions, line_size, sets;

            cpuid(0x8000001D, subleaf, &regs);
            cache_type = regs.eax & 0x1F;

            if (cache_type == CACHE_TYPE_NULL)
                break;

            cache = &g_topology.caches[g_topology.nr_caches];

            cache->type       = cache_type;
            cache->level      = (regs.eax >> 5) & 0x7;
            cache->self_init  = !!(regs.eax & BIT(8));
            cache->inclusive   = !!(regs.edx & BIT(1));

            ways       = ((regs.ebx >> 22) & 0x3FF) + 1;
            partitions = ((regs.ebx >> 12) & 0x3FF) + 1;
            line_size  = (regs.ebx & 0xFFF) + 1;
            sets       = regs.ecx + 1;

            cache->ways       = ways;
            cache->partitions = partitions;
            cache->line_size  = line_size;
            cache->sets       = sets;
            cache->size_kb    = (ways * partitions * line_size * sets) / 1024;
            cache->shared_by  = ((regs.eax >> 14) & 0xFFF) + 1;
            cache->valid       = true;

            g_topology.nr_caches++;
        }
        return;
    }

    /* Fallback: basic L1/L2/L3 info from extended leaves */
    g_topology.nr_caches = 0;

    if (regs.eax >= 0x80000005) {
        cache_info_t *l1d = &g_topology.caches[g_topology.nr_caches];

        cpuid(0x80000005, 0, &regs);

        /* L1 data cache: ECX */
        l1d->level     = 1;
        l1d->type      = CACHE_TYPE_DATA;
        l1d->size_kb   = (regs.ecx >> 24) & 0xFF;
        l1d->ways      = (regs.ecx >> 16) & 0xFF;
        l1d->line_size = regs.ecx & 0xFF;
        l1d->sets      = 0;
        l1d->shared_by = 1;
        l1d->valid     = (l1d->size_kb > 0);

        if (l1d->valid)
            g_topology.nr_caches++;
    }

    if (regs.eax >= 0x80000006) {
        cache_info_t *l2 = &g_topology.caches[g_topology.nr_caches];

        cpuid(0x80000006, 0, &regs);

        /* L2 cache: ECX */
        l2->level     = 2;
        l2->type      = CACHE_TYPE_UNIFIED;
        l2->size_kb   = (regs.ecx >> 16) & 0xFFFF;
        l2->line_size = regs.ecx & 0xFF;
        l2->ways      = (regs.ecx >> 12) & 0xF;
        l2->sets      = 0;
        l2->shared_by = 1;
        l2->valid     = (l2->size_kb > 0);

        if (l2->valid)
            g_topology.nr_caches++;

        /* L3 cache: EDX */
        if ((regs.edx >> 18) & 0x3FFF) {
            cache_info_t *l3 = &g_topology.caches[g_topology.nr_caches];

            l3->level     = 3;
            l3->type      = CACHE_TYPE_UNIFIED;
            l3->size_kb   = ((regs.edx >> 18) & 0x3FFF) * 512;
            l3->line_size = regs.edx & 0xFF;
            l3->ways      = (regs.edx >> 12) & 0xF;
            l3->sets      = 0;
            l3->shared_by = g_topology.nr_cores_per_pkg;
            l3->valid     = (l3->size_kb > 0);

            if (l3->valid)
                g_topology.nr_caches++;
        }
    }
}

/* ===========================================================================
 * APIC ID Decomposition
 * ===========================================================================
 */

/**
 * topology_assign_ids - Compute per-CPU IDs from APIC IDs
 *
 * Uses the detected shift values to decompose each CPU's APIC ID
 * into package, core, and thread components.
 */
static void topology_assign_ids(void)
{
    uint32_t i;
    uint32_t smt_mask, core_mask;
    uint32_t nr_packages = 0;
    uint32_t package_ids[MAX_PACKAGES];
    uint32_t nr_pkg_ids = 0;

    smt_mask  = (1U << g_topology.smt_shift) - 1;
    core_mask = ((1U << g_topology.core_shift) - 1) & ~smt_mask;

    memset(package_ids, 0xFF, sizeof(package_ids));

    for (i = 0; i < g_topology.nr_cpus; i++) {
        cpu_topology_t *cpu = &g_topology.cpus[i];
        uint32_t apic = cpu->apic_id;
        uint32_t pkg_id;
        uint32_t j;
        bool found;

        if (!cpu->valid)
            continue;

        cpu->thread_id  = apic & smt_mask;
        cpu->core_id    = (apic & core_mask) >> g_topology.smt_shift;
        cpu->package_id = apic >> g_topology.pkg_shift;
        cpu->die_id     = 0;  /* Default: single die */

        /* Track unique package IDs */
        pkg_id = cpu->package_id;
        found = false;
        for (j = 0; j < nr_pkg_ids; j++) {
            if (package_ids[j] == pkg_id) {
                found = true;
                break;
            }
        }
        if (!found && nr_pkg_ids < MAX_PACKAGES) {
            package_ids[nr_pkg_ids++] = pkg_id;
        }
    }

    g_topology.nr_packages = nr_pkg_ids;
    if (g_topology.nr_packages == 0)
        g_topology.nr_packages = 1;
}

/* ===========================================================================
 * NUMA Detection
 * ===========================================================================
 */

/**
 * topology_detect_numa - Detect NUMA topology
 *
 * In a complete implementation, this would parse the ACPI SRAT
 * (System Resource Affinity Table) to determine which CPUs and
 * memory ranges belong to which NUMA nodes.  For now, we assign
 * all CPUs to node 0 and detect the number of nodes from the
 * package count.
 */
static void topology_detect_numa(void)
{
    uint32_t i;

    /*
     * Simple heuristic: one NUMA node per package.
     * A real implementation would parse ACPI SRAT.
     */
    g_topology.nr_numa_nodes = g_topology.nr_packages;
    if (g_topology.nr_numa_nodes == 0)
        g_topology.nr_numa_nodes = 1;

    for (i = 0; i < g_topology.nr_cpus; i++) {
        cpu_topology_t *cpu = &g_topology.cpus[i];
        if (!cpu->valid)
            continue;

        /* Map package ID to NUMA node (1:1 by default) */
        cpu->numa_node = cpu->package_id % g_topology.nr_numa_nodes;
    }

    pr_info("topology: %u NUMA node(s) detected\n",
            g_topology.nr_numa_nodes);
}

/* ===========================================================================
 * Public API - Detection
 * ===========================================================================
 */

/**
 * topology_detect - Detect the full CPU topology of the system
 * @nr_cpus:  Number of logical CPUs discovered by SMP init
 * @apic_ids: Array of APIC IDs for each logical CPU
 *
 * @return 0 on success, negative errno on failure
 */
int topology_detect(uint32_t nr_cpus, const uint32_t *apic_ids)
{
    cpuid_regs_t regs;
    int ret;
    uint32_t i;
    cpu_vendor_t vendor;

    if (g_topology.detected) {
        pr_warn("topology: already detected\n");
        return 0;
    }

    if (nr_cpus == 0 || nr_cpus > MAX_CPUS)
        return -EINVAL;

    pr_info("topology: detecting CPU topology for %u CPUs...\n", nr_cpus);

    memset(&g_topology, 0, sizeof(g_topology));
    g_topology.nr_cpus = nr_cpus;

    /* Initialize per-CPU topology entries */
    for (i = 0; i < nr_cpus; i++) {
        g_topology.cpus[i].cpu_id  = i;
        g_topology.cpus[i].apic_id = apic_ids ? apic_ids[i] : i;
        g_topology.cpus[i].valid   = true;
    }

    /* Set defaults */
    g_topology.nr_threads_per_core = 1;
    g_topology.nr_cores_per_pkg    = 1;
    g_topology.nr_dies_per_pkg     = 1;
    g_topology.nr_packages         = 1;

    /* Detect vendor */
    cpuid(0, 0, &regs);
    if (regs.ebx == 0x756E6547)
        vendor = CPU_VENDOR_INTEL;
    else if (regs.ebx == 0x68747541)
        vendor = CPU_VENDOR_AMD;
    else
        vendor = CPU_VENDOR_OTHER;

    /* Try topology detection in order of preference */
    ret = topology_detect_leaf_1f();
    if (ret < 0) {
        ret = topology_detect_leaf_0b();
    }
    if (ret < 0) {
        ret = topology_detect_legacy();
    }

    /* Decompose APIC IDs into package/core/thread */
    topology_assign_ids();

    /* Detect cache topology */
    if (vendor == CPU_VENDOR_INTEL) {
        topology_detect_cache_intel();
    } else if (vendor == CPU_VENDOR_AMD) {
        topology_detect_cache_amd();
    }

    /* Detect NUMA topology */
    topology_detect_numa();

    g_topology.detected = true;

    pr_info("topology: %u packages, %u cores/pkg, %u threads/core, "
            "SMT=%s\n",
            g_topology.nr_packages,
            g_topology.nr_cores_per_pkg,
            g_topology.nr_threads_per_core,
            g_topology.has_smt ? "yes" : "no");

    return 0;
}

/* ===========================================================================
 * Public API - Query Functions
 * ===========================================================================
 */

/**
 * topology_get - Get the global topology structure
 */
const topology_t *topology_get(void)
{
    return &g_topology;
}

/**
 * topology_get_cpu - Get topology info for a specific logical CPU
 * @cpu_id: Logical CPU ID
 *
 * @return Per-CPU topology, or NULL if invalid
 */
const cpu_topology_t *topology_get_cpu(uint32_t cpu_id)
{
    if (cpu_id >= g_topology.nr_cpus)
        return NULL;
    if (!g_topology.cpus[cpu_id].valid)
        return NULL;
    return &g_topology.cpus[cpu_id];
}

/**
 * topology_get_siblings - Find SMT sibling CPUs of a given CPU
 * @cpu_id:    Logical CPU ID to find siblings for
 * @siblings:  Output array for sibling CPU IDs
 * @max_count: Maximum entries in siblings array
 *
 * @return Number of siblings found (including cpu_id itself)
 */
int topology_get_siblings(uint32_t cpu_id, uint32_t *siblings,
                          uint32_t max_count)
{
    const cpu_topology_t *target;
    uint32_t count = 0;
    uint32_t i;

    if (!g_topology.detected || cpu_id >= g_topology.nr_cpus)
        return -EINVAL;

    target = &g_topology.cpus[cpu_id];
    if (!target->valid)
        return -EINVAL;

    for (i = 0; i < g_topology.nr_cpus && count < max_count; i++) {
        const cpu_topology_t *cpu = &g_topology.cpus[i];

        if (!cpu->valid)
            continue;

        /* Siblings share the same package and core */
        if (cpu->package_id == target->package_id &&
            cpu->core_id == target->core_id) {
            siblings[count++] = i;
        }
    }

    return (int)count;
}

/**
 * topology_get_package_cpus - Find all CPUs in a package
 * @package_id: Package (socket) ID
 * @cpus:       Output array for CPU IDs
 * @max_count:  Maximum entries in cpus array
 *
 * @return Number of CPUs found in the package
 */
int topology_get_package_cpus(uint32_t package_id, uint32_t *cpus,
                              uint32_t max_count)
{
    uint32_t count = 0;
    uint32_t i;

    if (!g_topology.detected)
        return -EINVAL;

    for (i = 0; i < g_topology.nr_cpus && count < max_count; i++) {
        const cpu_topology_t *cpu = &g_topology.cpus[i];

        if (cpu->valid && cpu->package_id == package_id) {
            cpus[count++] = i;
        }
    }

    return (int)count;
}

/**
 * topology_get_numa_node - Get the NUMA node for a CPU
 * @cpu_id: Logical CPU ID
 *
 * @return NUMA node ID, or UINT32_MAX on error
 */
uint32_t topology_get_numa_node(uint32_t cpu_id)
{
    if (cpu_id >= g_topology.nr_cpus ||
        !g_topology.cpus[cpu_id].valid)
        return UINT32_MAX;

    return g_topology.cpus[cpu_id].numa_node;
}

/**
 * topology_get_cache_info - Get cache information for a cache level
 * @level: Cache level (1, 2, or 3)
 *
 * @return Pointer to cache_info_t, or NULL if not detected
 */
const cache_info_t *topology_get_cache_info(uint32_t level)
{
    uint32_t i;

    for (i = 0; i < g_topology.nr_caches; i++) {
        if (g_topology.caches[i].valid &&
            g_topology.caches[i].level == level)
            return &g_topology.caches[i];
    }

    return NULL;
}

/* ===========================================================================
 * Public API - Debug
 * ===========================================================================
 */

/**
 * topology_dump - Print detected topology for debugging
 */
void topology_dump(void)
{
    uint32_t i;

    if (!g_topology.detected) {
        pr_info("topology: not yet detected\n");
        return;
    }

    pr_info("=== CPU Topology ===\n");
    pr_info("  Total CPUs: %u\n", g_topology.nr_cpus);
    pr_info("  Packages: %u\n", g_topology.nr_packages);
    pr_info("  Cores/pkg: %u\n", g_topology.nr_cores_per_pkg);
    pr_info("  Threads/core: %u\n", g_topology.nr_threads_per_core);
    pr_info("  Dies/pkg: %u\n", g_topology.nr_dies_per_pkg);
    pr_info("  NUMA nodes: %u\n", g_topology.nr_numa_nodes);
    pr_info("  SMT: %s\n", g_topology.has_smt ? "yes" : "no");
    pr_info("  Shifts: smt=%u core=%u pkg=%u\n",
            g_topology.smt_shift, g_topology.core_shift,
            g_topology.pkg_shift);

    pr_info("  Per-CPU:\n");
    for (i = 0; i < g_topology.nr_cpus; i++) {
        const cpu_topology_t *cpu = &g_topology.cpus[i];
        if (!cpu->valid)
            continue;
        pr_info("    CPU %u: apic=%u pkg=%u core=%u thread=%u "
                "numa=%u\n",
                cpu->cpu_id, cpu->apic_id, cpu->package_id,
                cpu->core_id, cpu->thread_id, cpu->numa_node);
    }

    pr_info("  Caches:\n");
    for (i = 0; i < g_topology.nr_caches; i++) {
        const cache_info_t *c = &g_topology.caches[i];
        if (!c->valid)
            continue;
        pr_info("    L%u %s: %u KB, %u-way, %u-byte line, "
                "shared by %u\n",
                c->level,
                c->type == CACHE_TYPE_DATA    ? "Data" :
                c->type == CACHE_TYPE_INSTR   ? "Instr" :
                c->type == CACHE_TYPE_UNIFIED ? "Unified" : "?",
                c->size_kb, c->ways, c->line_size, c->shared_by);
    }

    pr_info("=== End Topology ===\n");
}
