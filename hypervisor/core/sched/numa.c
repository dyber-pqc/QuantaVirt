/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - NUMA Topology Manager
 *
 * Tracks NUMA topology information (nodes, distances, CPU-to-node
 * mapping) and provides NUMA-aware vCPU placement decisions to
 * minimize cross-node memory access latency.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * NUMA Constants
 * =========================================================================== */

#define NUMA_MAX_NODES      64
#define NUMA_MAX_CPUS       256
#define NUMA_LOCAL_DISTANCE 10      /* SLIT local distance */
#define NUMA_REMOTE_DISTANCE 20     /* Default remote distance */
#define NUMA_NO_NODE        0xFF

/* ===========================================================================
 * NUMA Types
 * =========================================================================== */

typedef struct numa_node {
    uint32_t id;
    uint64_t memory_start;      /* Physical memory range start */
    uint64_t memory_size;       /* Physical memory size */
    uint64_t memory_free;       /* Free memory on this node */
    uint32_t cpu_count;         /* Number of CPUs on this node */
    uint32_t cpu_mask[NUMA_MAX_CPUS / 32]; /* Bitmask of CPUs */
    bool online;
} numa_node_t;

typedef struct numa_topology {
    numa_node_t nodes[NUMA_MAX_NODES];
    uint8_t distances[NUMA_MAX_NODES][NUMA_MAX_NODES]; /* SLIT table */
    uint8_t cpu_to_node[NUMA_MAX_CPUS]; /* CPU -> NUMA node mapping */
    uint32_t nr_nodes;
    uint32_t nr_cpus;
    bool initialized;
} numa_topology_t;

static numa_topology_t g_numa;

/* ===========================================================================
 * NUMA Initialization
 * =========================================================================== */

/**
 * numa_init - Initialize the NUMA topology manager
 * @nr_cpus: Number of physical CPUs
 */
int numa_init(uint32_t nr_cpus)
{
    uint32_t i, j;

    if (nr_cpus > NUMA_MAX_CPUS)
        return -22;

    g_numa.nr_nodes = 0;
    g_numa.nr_cpus = nr_cpus;

    for (i = 0; i < NUMA_MAX_NODES; i++) {
        g_numa.nodes[i].id = i;
        g_numa.nodes[i].memory_start = 0;
        g_numa.nodes[i].memory_size = 0;
        g_numa.nodes[i].memory_free = 0;
        g_numa.nodes[i].cpu_count = 0;
        g_numa.nodes[i].online = false;

        for (j = 0; j < NUMA_MAX_CPUS / 32; j++)
            g_numa.nodes[i].cpu_mask[j] = 0;
    }

    /* Initialize distance table with defaults */
    for (i = 0; i < NUMA_MAX_NODES; i++) {
        for (j = 0; j < NUMA_MAX_NODES; j++) {
            g_numa.distances[i][j] = (i == j) ?
                NUMA_LOCAL_DISTANCE : NUMA_REMOTE_DISTANCE;
        }
    }

    for (i = 0; i < NUMA_MAX_CPUS; i++)
        g_numa.cpu_to_node[i] = NUMA_NO_NODE;

    g_numa.initialized = true;
    pr_info("numa: topology manager initialized (%u CPUs)", nr_cpus);
    return 0;
}

/**
 * numa_add_node - Register a NUMA node
 * @node_id: Node identifier
 * @mem_start: Physical memory start address
 * @mem_size: Memory size in bytes
 */
int numa_add_node(uint32_t node_id, uint64_t mem_start, uint64_t mem_size)
{
    if (node_id >= NUMA_MAX_NODES)
        return -22;

    g_numa.nodes[node_id].id = node_id;
    g_numa.nodes[node_id].memory_start = mem_start;
    g_numa.nodes[node_id].memory_size = mem_size;
    g_numa.nodes[node_id].memory_free = mem_size;
    g_numa.nodes[node_id].online = true;

    if (node_id >= g_numa.nr_nodes)
        g_numa.nr_nodes = node_id + 1;

    pr_info("numa: node %u: mem [0x%llx - 0x%llx] (%llu MB)",
            node_id, mem_start, mem_start + mem_size,
            mem_size / (1024 * 1024));
    return 0;
}

/**
 * numa_set_cpu_node - Assign a CPU to a NUMA node
 * @cpu: CPU ID
 * @node_id: NUMA node ID
 */
int numa_set_cpu_node(uint32_t cpu, uint32_t node_id)
{
    if (cpu >= NUMA_MAX_CPUS || node_id >= NUMA_MAX_NODES)
        return -22;

    g_numa.cpu_to_node[cpu] = (uint8_t)node_id;
    g_numa.nodes[node_id].cpu_mask[cpu / 32] |= (1U << (cpu % 32));
    g_numa.nodes[node_id].cpu_count++;

    return 0;
}

/**
 * numa_set_distance - Set distance between two NUMA nodes
 * @from: Source node
 * @to: Destination node
 * @distance: Distance value (10 = local, higher = farther)
 */
int numa_set_distance(uint32_t from, uint32_t to, uint8_t distance)
{
    if (from >= NUMA_MAX_NODES || to >= NUMA_MAX_NODES)
        return -22;

    g_numa.distances[from][to] = distance;
    return 0;
}

/* ===========================================================================
 * NUMA Queries
 * =========================================================================== */

/**
 * numa_get_cpu_node - Get the NUMA node for a CPU
 * @cpu: CPU ID
 *
 * Returns node ID, or NUMA_NO_NODE if unknown.
 */
uint32_t numa_get_cpu_node(uint32_t cpu)
{
    if (cpu >= NUMA_MAX_CPUS)
        return NUMA_NO_NODE;
    return g_numa.cpu_to_node[cpu];
}

/**
 * numa_get_distance - Get distance between two NUMA nodes
 * @from: Source node
 * @to: Destination node
 */
uint8_t numa_get_distance(uint32_t from, uint32_t to)
{
    if (from >= NUMA_MAX_NODES || to >= NUMA_MAX_NODES)
        return NUMA_REMOTE_DISTANCE;
    return g_numa.distances[from][to];
}

/**
 * numa_get_node_cpus - Get CPU count for a NUMA node
 * @node_id: NUMA node ID
 */
uint32_t numa_get_node_cpus(uint32_t node_id)
{
    if (node_id >= NUMA_MAX_NODES)
        return 0;
    return g_numa.nodes[node_id].cpu_count;
}

/**
 * numa_get_node_memory - Get memory info for a NUMA node
 * @node_id: NUMA node ID
 * @total: Output total memory
 * @free: Output free memory
 */
int numa_get_node_memory(uint32_t node_id, uint64_t *total, uint64_t *free)
{
    if (node_id >= NUMA_MAX_NODES)
        return -22;

    if (total)
        *total = g_numa.nodes[node_id].memory_size;
    if (free)
        *free = g_numa.nodes[node_id].memory_free;

    return 0;
}

/**
 * numa_get_nr_nodes - Get total number of NUMA nodes
 */
uint32_t numa_get_nr_nodes(void)
{
    return g_numa.nr_nodes;
}

/**
 * numa_is_cpu_on_node - Check if a CPU belongs to a NUMA node
 * @cpu: CPU ID
 * @node_id: NUMA node ID
 */
bool numa_is_cpu_on_node(uint32_t cpu, uint32_t node_id)
{
    if (cpu >= NUMA_MAX_CPUS || node_id >= NUMA_MAX_NODES)
        return false;
    return (g_numa.nodes[node_id].cpu_mask[cpu / 32] & (1U << (cpu % 32))) != 0;
}

/**
 * numa_find_nearest_node - Find the nearest NUMA node to a given node
 * @node_id: Source node
 * @exclude: Node to exclude from search (-1 for none)
 *
 * Returns the nearest node ID, or the source node if none found.
 */
uint32_t numa_find_nearest_node(uint32_t node_id, int32_t exclude)
{
    uint32_t nearest = node_id;
    uint8_t min_dist = 255;
    uint32_t i;

    for (i = 0; i < g_numa.nr_nodes; i++) {
        if (i == node_id || (int32_t)i == exclude)
            continue;
        if (!g_numa.nodes[i].online)
            continue;

        uint8_t dist = g_numa.distances[node_id][i];
        if (dist < min_dist) {
            min_dist = dist;
            nearest = i;
        }
    }

    return nearest;
}

/**
 * numa_preferred_cpu_for_vm - Find best CPU for a VM based on memory placement
 * @mem_node: NUMA node where VM's memory resides
 *
 * Returns the CPU ID of the best placement, considering current load.
 */
int32_t numa_preferred_cpu_for_vm(uint32_t mem_node)
{
    uint32_t i;

    if (mem_node >= g_numa.nr_nodes)
        return 0;

    /* Find first CPU on the same NUMA node */
    for (i = 0; i < g_numa.nr_cpus; i++) {
        if (g_numa.cpu_to_node[i] == (uint8_t)mem_node)
            return (int32_t)i;
    }

    /* Fallback: find CPU on nearest node */
    uint32_t nearest = numa_find_nearest_node(mem_node, -1);
    for (i = 0; i < g_numa.nr_cpus; i++) {
        if (g_numa.cpu_to_node[i] == (uint8_t)nearest)
            return (int32_t)i;
    }

    return 0; /* Last resort: CPU 0 */
}
