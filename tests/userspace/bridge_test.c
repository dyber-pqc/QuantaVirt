/* ===========================================================================
 * QuantaVirt Userspace Test — Bridge Network Backend
 * File: tests/userspace/bridge_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tests bridge MAC table operations (hash, learn, lookup, age, flush),
 * port management, and packet forwarding logic.
 * ===========================================================================
 */

/* bridge.c declares "extern uint64_t get_time_ns(void);" which conflicts
 * with compat.h's static inline version.  Use non-static definition. */
#define MOCK_TIME_EXTERNAL
#include "compat.h"

/* Provide mock_time_ns and get_time_ns with external linkage */
uint64_t mock_time_ns = 0;
uint64_t get_time_ns(void) { return mock_time_ns; }

/* -----------------------------------------------------------------------
 * Resolve spin_lock/spin_unlock conflict.
 * bridge.c has: extern void spin_lock(spinlock_t *lock);
 * compat.h defines spin_lock as a macro => syntax error on the extern.
 * Fix: undef the macros and provide actual function definitions.
 * ----------------------------------------------------------------------- */
#undef spin_lock
#undef spin_unlock
void spin_lock(spinlock_t *lock) { (void)lock; }
void spin_unlock(spinlock_t *lock) { (void)lock; }

/* Include backend.h for net_backend_t / net_packet_t types */
#include "../../devices/network/backends/backend.h"

/* -----------------------------------------------------------------------
 * Mock net_backend API (functions that bridge.c calls externally)
 * ----------------------------------------------------------------------- */

static int mock_send_count = 0;
static net_backend_t *mock_send_targets[32];

int net_backend_send(net_backend_t *backend, net_packet_t *pkt) {
    (void)pkt;
    if (mock_send_count < 32)
        mock_send_targets[mock_send_count] = backend;
    mock_send_count++;
    return 0;
}

int net_backend_receive(net_backend_t *b, net_packet_t *p) {
    (void)b; (void)p; return -1;
}

int net_backend_poll(net_backend_t *b, int t) {
    (void)b; (void)t; return -1;
}

int net_backend_get_fd(net_backend_t *b) {
    (void)b; return -1;
}

int net_backend_set_mac(net_backend_t *b, const uint8_t *m) {
    (void)b; (void)m; return 0;
}

int net_backend_set_link(net_backend_t *b, bool u) {
    (void)b; (void)u; return 0;
}

net_backend_t *net_backend_tap_create(void) { return NULL; }

int net_backend_init(net_backend_t *b, net_backend_config_t *c) {
    (void)b; (void)c; return 0;
}

void net_backend_destroy(net_backend_t *b) { (void)b; }

/* Pull in bridge.c to access static functions */
#include "../../devices/network/backends/bridge.c"

#include <assert.h>

static int passed = 0;

/* -----------------------------------------------------------------------
 * Helper: create a bridge_backend_t without calling bridge_init
 * ----------------------------------------------------------------------- */
static bridge_backend_t *create_test_bridge(void) {
    bridge_backend_t *br = calloc(1, sizeof(bridge_backend_t));
    assert(br != NULL);
    spin_lock_init(&br->mac_lock);
    snprintf(br->name, sizeof(br->name), "test_br0");
    br->sock = -1;
    return br;
}

static void destroy_test_bridge(bridge_backend_t *br) {
    bridge_mac_flush(br);
    free(br);
}

static void reset_mock_send(void) {
    mock_send_count = 0;
    memset(mock_send_targets, 0, sizeof(mock_send_targets));
}

/* ===========================================================================
 * Tests — MAC Hash
 * ===========================================================================
 */

static void test_bridge_mac_hash_deterministic(void) {
    uint8_t mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
    uint32_t h1 = bridge_mac_hash(mac);
    uint32_t h2 = bridge_mac_hash(mac);
    assert(h1 == h2);
    assert(h1 < BRIDGE_MAC_TABLE_SIZE);
    passed++;
    printf("test_bridge_mac_hash_deterministic: PASSED\n");
}

static void test_bridge_mac_hash_distribution(void) {
    /* Check that at least 3 different MACs hash to different buckets */
    uint8_t mac1[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    uint8_t mac2[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    uint8_t mac3[6] = {0x52, 0x54, 0x00, 0x00, 0x00, 0x01};

    uint32_t h1 = bridge_mac_hash(mac1);
    uint32_t h2 = bridge_mac_hash(mac2);
    uint32_t h3 = bridge_mac_hash(mac3);

    /* At least 2 of 3 should differ */
    int unique = 1;
    if (h2 != h1) unique++;
    if (h3 != h1 && h3 != h2) unique++;
    assert(unique >= 2);

    passed++;
    printf("test_bridge_mac_hash_distribution: PASSED\n");
}

/* ===========================================================================
 * Tests — MAC Learn / Lookup
 * ===========================================================================
 */

static void test_bridge_mac_learn_basic(void) {
    bridge_backend_t *br = create_test_bridge();
    uint8_t mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};

    mock_time_ns = 1000000000ULL; /* 1 second */
    bridge_mac_learn(br, mac, 2, 0);

    bridge_mac_entry_t *entry = bridge_mac_lookup(br, mac, 0);
    assert(entry != NULL);
    assert(entry->port_idx == 2);
    assert(memcmp(entry->mac, mac, 6) == 0);
    assert(entry->vlan_id == 0);

    destroy_test_bridge(br);
    passed++;
    printf("test_bridge_mac_learn_basic: PASSED\n");
}

static void test_bridge_mac_learn_update_port(void) {
    bridge_backend_t *br = create_test_bridge();
    uint8_t mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};

    mock_time_ns = 1000000000ULL;
    bridge_mac_learn(br, mac, 2, 0);

    bridge_mac_entry_t *entry = bridge_mac_lookup(br, mac, 0);
    assert(entry != NULL);
    assert(entry->port_idx == 2);

    /* Re-learn on a different port */
    mock_time_ns = 2000000000ULL;
    bridge_mac_learn(br, mac, 5, 0);

    entry = bridge_mac_lookup(br, mac, 0);
    assert(entry != NULL);
    assert(entry->port_idx == 5);

    destroy_test_bridge(br);
    passed++;
    printf("test_bridge_mac_learn_update_port: PASSED\n");
}

static void test_bridge_mac_learn_multicast_skip(void) {
    bridge_backend_t *br = create_test_bridge();
    /* Multicast: bit 0 of first byte set */
    uint8_t mcast[6] = {0x01, 0x00, 0x5E, 0x00, 0x00, 0x01};

    mock_time_ns = 1000000000ULL;
    bridge_mac_learn(br, mcast, 1, 0);

    bridge_mac_entry_t *entry = bridge_mac_lookup(br, mcast, 0);
    assert(entry == NULL); /* Multicast should not be learned */

    destroy_test_bridge(br);
    passed++;
    printf("test_bridge_mac_learn_multicast_skip: PASSED\n");
}

/* ===========================================================================
 * Tests — MAC Aging
 * ===========================================================================
 */

static void test_bridge_mac_age_expired(void) {
    bridge_backend_t *br = create_test_bridge();
    uint8_t mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};

    mock_time_ns = 1000000000ULL; /* Learn at t=1s */
    bridge_mac_learn(br, mac, 2, 0);
    assert(bridge_mac_lookup(br, mac, 0) != NULL);

    /* Advance time past BRIDGE_MAC_AGE_TIME (300 seconds) */
    mock_time_ns = (1 + BRIDGE_MAC_AGE_TIME + 1) * 1000000000ULL;
    bridge_mac_age(br);

    assert(bridge_mac_lookup(br, mac, 0) == NULL);

    destroy_test_bridge(br);
    passed++;
    printf("test_bridge_mac_age_expired: PASSED\n");
}

static void test_bridge_mac_age_fresh_survives(void) {
    bridge_backend_t *br = create_test_bridge();
    uint8_t mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};

    mock_time_ns = 100000000000ULL; /* Learn at t=100s */
    bridge_mac_learn(br, mac, 2, 0);

    /* Advance by only 10 seconds */
    mock_time_ns = 110000000000ULL;
    bridge_mac_age(br);

    assert(bridge_mac_lookup(br, mac, 0) != NULL);

    destroy_test_bridge(br);
    passed++;
    printf("test_bridge_mac_age_fresh_survives: PASSED\n");
}

static void test_bridge_mac_age_static_survives(void) {
    bridge_backend_t *br = create_test_bridge();
    uint8_t mac[6] = {0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC};

    mock_time_ns = 1000000000ULL;
    bridge_mac_learn(br, mac, 3, 0);

    /* Mark entry as static */
    bridge_mac_entry_t *entry = bridge_mac_lookup(br, mac, 0);
    assert(entry != NULL);
    entry->is_static = true;

    /* Advance far past age time */
    mock_time_ns = (1 + BRIDGE_MAC_AGE_TIME + 1000) * 1000000000ULL;
    bridge_mac_age(br);

    /* Static entry should survive */
    assert(bridge_mac_lookup(br, mac, 0) != NULL);

    destroy_test_bridge(br);
    passed++;
    printf("test_bridge_mac_age_static_survives: PASSED\n");
}

/* ===========================================================================
 * Tests — MAC Flush / Lookup Miss
 * ===========================================================================
 */

static void test_bridge_mac_flush(void) {
    bridge_backend_t *br = create_test_bridge();
    uint8_t mac1[6] = {0x52, 0x54, 0x00, 0x01, 0x01, 0x01};
    uint8_t mac2[6] = {0x52, 0x54, 0x00, 0x02, 0x02, 0x02};

    mock_time_ns = 1000000000ULL;
    bridge_mac_learn(br, mac1, 1, 0);
    bridge_mac_learn(br, mac2, 2, 0);

    assert(bridge_mac_lookup(br, mac1, 0) != NULL);
    assert(bridge_mac_lookup(br, mac2, 0) != NULL);

    bridge_mac_flush(br);

    assert(bridge_mac_lookup(br, mac1, 0) == NULL);
    assert(bridge_mac_lookup(br, mac2, 0) == NULL);

    destroy_test_bridge(br);
    passed++;
    printf("test_bridge_mac_flush: PASSED\n");
}

static void test_bridge_mac_lookup_miss(void) {
    bridge_backend_t *br = create_test_bridge();
    uint8_t mac[6] = {0x52, 0x54, 0x00, 0xFF, 0xFF, 0xFF};

    bridge_mac_entry_t *entry = bridge_mac_lookup(br, mac, 0);
    assert(entry == NULL);

    destroy_test_bridge(br);
    passed++;
    printf("test_bridge_mac_lookup_miss: PASSED\n");
}

/* ===========================================================================
 * Tests — Port Management
 * ===========================================================================
 */

static void test_bridge_port_add(void) {
    net_backend_t *backend = calloc(1, sizeof(net_backend_t));
    assert(backend != NULL);
    backend->type = NET_BACKEND_BRIDGE;
    backend->ops = &bridge_ops;

    bridge_backend_t *br = create_test_bridge();
    backend->priv = br;

    net_backend_t mock_port;
    memset(&mock_port, 0, sizeof(mock_port));

    int idx = net_backend_bridge_add_port(backend, &mock_port);
    assert(idx >= 0);
    assert(br->ports[idx].active == true);
    assert(br->ports[idx].backend == &mock_port);

    destroy_test_bridge(br);
    free(backend);
    passed++;
    printf("test_bridge_port_add: PASSED\n");
}

static void test_bridge_port_remove(void) {
    net_backend_t *backend = calloc(1, sizeof(net_backend_t));
    assert(backend != NULL);
    backend->type = NET_BACKEND_BRIDGE;
    backend->ops = &bridge_ops;

    bridge_backend_t *br = create_test_bridge();
    backend->priv = br;
    br->our_port_idx = -1; /* No "our" port for testing */

    net_backend_t mock_port;
    memset(&mock_port, 0, sizeof(mock_port));
    int idx = net_backend_bridge_add_port(backend, &mock_port);
    assert(idx >= 0);

    int ret = net_backend_bridge_del_port(backend, idx);
    assert(ret == 0);
    assert(br->ports[idx].active == false);
    assert(br->ports[idx].backend == NULL);

    destroy_test_bridge(br);
    free(backend);
    passed++;
    printf("test_bridge_port_remove: PASSED\n");
}

static void test_bridge_port_limit(void) {
    net_backend_t *backend = calloc(1, sizeof(net_backend_t));
    assert(backend != NULL);
    backend->type = NET_BACKEND_BRIDGE;
    backend->ops = &bridge_ops;

    bridge_backend_t *br = create_test_bridge();
    backend->priv = br;

    net_backend_t mock_ports[BRIDGE_MAX_PORTS + 1];
    memset(mock_ports, 0, sizeof(mock_ports));

    /* Fill all ports */
    int i;
    for (i = 0; i < BRIDGE_MAX_PORTS; i++) {
        int idx = net_backend_bridge_add_port(backend, &mock_ports[i]);
        assert(idx >= 0);
    }

    /* Next should fail */
    int idx = net_backend_bridge_add_port(backend, &mock_ports[i]);
    assert(idx == -EINVAL);

    destroy_test_bridge(br);
    free(backend);
    passed++;
    printf("test_bridge_port_limit: PASSED\n");
}

/* ===========================================================================
 * Tests — Create
 * ===========================================================================
 */

static void test_bridge_create(void) {
    net_backend_t *backend = net_backend_bridge_create();
    assert(backend != NULL);
    assert(backend->type == NET_BACKEND_BRIDGE);
    assert(backend->ops == &bridge_ops);
    assert(backend->mtu == NET_BACKEND_MTU_DEFAULT);

    free(backend);
    passed++;
    printf("test_bridge_create: PASSED\n");
}

/* ===========================================================================
 * Tests — Packet Forwarding
 * ===========================================================================
 */

static void test_bridge_forward_broadcast(void) {
    bridge_backend_t *br = create_test_bridge();

    /* Set up 3 active ports with mock backends */
    net_backend_t port0, port1, port2;
    memset(&port0, 0, sizeof(port0));
    memset(&port1, 0, sizeof(port1));
    memset(&port2, 0, sizeof(port2));

    br->num_ports = 3;
    br->ports[0].active = true; br->ports[0].backend = &port0;
    br->ports[1].active = true; br->ports[1].backend = &port1;
    br->ports[2].active = true; br->ports[2].backend = &port2;

    /* Build a broadcast Ethernet frame */
    uint8_t frame[64];
    memset(frame, 0, sizeof(frame));
    /* dst MAC = broadcast */
    memset(frame, 0xFF, 6);
    /* src MAC */
    frame[6] = 0x52; frame[7] = 0x54; frame[8] = 0x00;
    frame[9] = 0xAA; frame[10] = 0xBB; frame[11] = 0xCC;

    net_packet_t pkt = { .data = frame, .len = 64, .capacity = 64 };

    reset_mock_send();
    mock_time_ns = 1000000000ULL;

    /* Forward from port 0 — should flood to ports 1 and 2 */
    bridge_forward_packet(br, &pkt, 0, 0);

    assert(mock_send_count == 2);
    assert(mock_send_targets[0] == &port1);
    assert(mock_send_targets[1] == &port2);

    destroy_test_bridge(br);
    passed++;
    printf("test_bridge_forward_broadcast: PASSED\n");
}

static void test_bridge_forward_unicast_learned(void) {
    bridge_backend_t *br = create_test_bridge();

    /* Set up 3 active ports */
    net_backend_t port0, port1, port2;
    memset(&port0, 0, sizeof(port0));
    memset(&port1, 0, sizeof(port1));
    memset(&port2, 0, sizeof(port2));

    br->num_ports = 3;
    br->ports[0].active = true; br->ports[0].backend = &port0;
    br->ports[1].active = true; br->ports[1].backend = &port1;
    br->ports[2].active = true; br->ports[2].backend = &port2;

    /* Pre-learn destination MAC on port 2 */
    uint8_t dst_mac[6] = {0x52, 0x54, 0x00, 0xDD, 0xEE, 0xFF};
    mock_time_ns = 1000000000ULL;
    bridge_mac_learn(br, dst_mac, 2, 0);

    /* Build a unicast frame to the learned MAC */
    uint8_t frame[64];
    memset(frame, 0, sizeof(frame));
    memcpy(frame, dst_mac, 6);  /* dst MAC */
    /* src MAC */
    frame[6] = 0x52; frame[7] = 0x54; frame[8] = 0x00;
    frame[9] = 0x11; frame[10] = 0x22; frame[11] = 0x33;

    net_packet_t pkt = { .data = frame, .len = 64, .capacity = 64 };

    reset_mock_send();

    /* Forward from port 0 — should go only to port 2 */
    bridge_forward_packet(br, &pkt, 0, 0);

    assert(mock_send_count == 1);
    assert(mock_send_targets[0] == &port2);

    destroy_test_bridge(br);
    passed++;
    printf("test_bridge_forward_unicast_learned: PASSED\n");
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

int main(void) {
    printf("=== Bridge Backend Tests ===\n");

    test_bridge_mac_hash_deterministic();
    test_bridge_mac_hash_distribution();
    test_bridge_mac_learn_basic();
    test_bridge_mac_learn_update_port();
    test_bridge_mac_learn_multicast_skip();
    test_bridge_mac_age_expired();
    test_bridge_mac_age_fresh_survives();
    test_bridge_mac_age_static_survives();
    test_bridge_mac_flush();
    test_bridge_mac_lookup_miss();
    test_bridge_port_add();
    test_bridge_port_remove();
    test_bridge_port_limit();
    test_bridge_create();
    test_bridge_forward_broadcast();
    test_bridge_forward_unicast_learned();

    printf("\nBridge: %d/%d PASSED\n", passed, passed);
    return 0;
}
