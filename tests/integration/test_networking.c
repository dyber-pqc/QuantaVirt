/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Networking Integration Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Tests for virtual switch creation, NIC attach/detach,
 * packet routing, and network isolation between VMs.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants
 * =========================================================================
 */

#define MAX_VSWITCHES       4
#define MAX_PORTS_PER_SW    8
#define MAX_VNICS           16
#define MAC_ADDR_LEN        6
#define MAX_PKT_SIZE        1518
#define MAX_PKT_QUEUE       8

/* =========================================================================
 * Mock Structures
 * =========================================================================
 */

typedef struct {
    unsigned char mac[MAC_ADDR_LEN];
    int vswitch_id;
    int port_id;
    int active;
    unsigned char rx_queue[MAX_PKT_QUEUE][MAX_PKT_SIZE];
    int rx_sizes[MAX_PKT_QUEUE];
    int rx_count;
} mock_vnic_t;

typedef struct {
    int active;
    int vnic_id;  /* -1 if unattached */
} mock_port_t;

typedef struct {
    int active;
    char name[32];
    mock_port_t ports[MAX_PORTS_PER_SW];
    int port_count;
} mock_vswitch_t;

static mock_vswitch_t g_vswitches[MAX_VSWITCHES];
static mock_vnic_t g_vnics[MAX_VNICS];
static int g_vnic_count = 0;

/* =========================================================================
 * Mock Functions
 * =========================================================================
 */

static void net_reset(void) {
    memset(g_vswitches, 0, sizeof(g_vswitches));
    memset(g_vnics, 0, sizeof(g_vnics));
    g_vnic_count = 0;
}

static int vswitch_create(const char *name) {
    for (int i = 0; i < MAX_VSWITCHES; i++) {
        if (!g_vswitches[i].active) {
            memset(&g_vswitches[i], 0, sizeof(mock_vswitch_t));
            g_vswitches[i].active = 1;
            strncpy(g_vswitches[i].name, name, 31);
            for (int j = 0; j < MAX_PORTS_PER_SW; j++)
                g_vswitches[i].ports[j].vnic_id = -1;
            return i;
        }
    }
    return -1;
}

static int vswitch_delete(int sw_id) {
    if (sw_id < 0 || sw_id >= MAX_VSWITCHES || !g_vswitches[sw_id].active)
        return -1;
    /* Detach all NICs first */
    for (int j = 0; j < MAX_PORTS_PER_SW; j++) {
        int vid = g_vswitches[sw_id].ports[j].vnic_id;
        if (vid >= 0 && vid < MAX_VNICS) {
            g_vnics[vid].vswitch_id = -1;
            g_vnics[vid].port_id = -1;
        }
    }
    memset(&g_vswitches[sw_id], 0, sizeof(mock_vswitch_t));
    return 0;
}

static int vnic_create(const unsigned char *mac) {
    if (g_vnic_count >= MAX_VNICS) return -1;
    int idx = g_vnic_count++;
    memset(&g_vnics[idx], 0, sizeof(mock_vnic_t));
    memcpy(g_vnics[idx].mac, mac, MAC_ADDR_LEN);
    g_vnics[idx].active = 1;
    g_vnics[idx].vswitch_id = -1;
    g_vnics[idx].port_id = -1;
    return idx;
}

static int vnic_attach(int vnic_id, int sw_id) {
    if (vnic_id < 0 || vnic_id >= MAX_VNICS || !g_vnics[vnic_id].active)
        return -1;
    if (sw_id < 0 || sw_id >= MAX_VSWITCHES || !g_vswitches[sw_id].active)
        return -1;
    if (g_vnics[vnic_id].vswitch_id >= 0) return -1; /* Already attached */
    /* Find free port */
    for (int j = 0; j < MAX_PORTS_PER_SW; j++) {
        if (g_vswitches[sw_id].ports[j].vnic_id < 0) {
            g_vswitches[sw_id].ports[j].vnic_id = vnic_id;
            g_vswitches[sw_id].ports[j].active = 1;
            g_vswitches[sw_id].port_count++;
            g_vnics[vnic_id].vswitch_id = sw_id;
            g_vnics[vnic_id].port_id = j;
            return 0;
        }
    }
    return -1; /* No free ports */
}

static int vnic_detach(int vnic_id) {
    if (vnic_id < 0 || vnic_id >= MAX_VNICS || !g_vnics[vnic_id].active)
        return -1;
    int sw_id = g_vnics[vnic_id].vswitch_id;
    int port_id = g_vnics[vnic_id].port_id;
    if (sw_id < 0) return -1;
    g_vswitches[sw_id].ports[port_id].vnic_id = -1;
    g_vswitches[sw_id].ports[port_id].active = 0;
    g_vswitches[sw_id].port_count--;
    g_vnics[vnic_id].vswitch_id = -1;
    g_vnics[vnic_id].port_id = -1;
    return 0;
}

static int vswitch_send(int sw_id, int src_vnic, const unsigned char *pkt,
                        int pkt_len) {
    if (sw_id < 0 || sw_id >= MAX_VSWITCHES || !g_vswitches[sw_id].active)
        return -1;
    if (pkt_len <= 0 || pkt_len > MAX_PKT_SIZE) return -1;
    /* Deliver to all other ports on the same switch */
    int delivered = 0;
    for (int j = 0; j < MAX_PORTS_PER_SW; j++) {
        int vid = g_vswitches[sw_id].ports[j].vnic_id;
        if (vid >= 0 && vid != src_vnic && g_vnics[vid].active) {
            if (g_vnics[vid].rx_count < MAX_PKT_QUEUE) {
                int idx = g_vnics[vid].rx_count;
                memcpy(g_vnics[vid].rx_queue[idx], pkt, (size_t)pkt_len);
                g_vnics[vid].rx_sizes[idx] = pkt_len;
                g_vnics[vid].rx_count++;
                delivered++;
            }
        }
    }
    return delivered;
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_vswitch_create_delete(void) {
    net_reset();
    int sw = vswitch_create("br0");
    assert(sw >= 0);
    assert(g_vswitches[sw].active == 1);
    assert(strcmp(g_vswitches[sw].name, "br0") == 0);
    assert(vswitch_delete(sw) == 0);
    assert(g_vswitches[sw].active == 0);
    printf("  test_vswitch_create_delete: PASSED\n");
}

static void test_vnic_create_attach_detach(void) {
    net_reset();
    unsigned char mac[MAC_ADDR_LEN] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
    int sw = vswitch_create("br0");
    int nic = vnic_create(mac);
    assert(sw >= 0 && nic >= 0);

    assert(vnic_attach(nic, sw) == 0);
    assert(g_vnics[nic].vswitch_id == sw);
    assert(g_vswitches[sw].port_count == 1);

    assert(vnic_detach(nic) == 0);
    assert(g_vnics[nic].vswitch_id == -1);
    assert(g_vswitches[sw].port_count == 0);
    printf("  test_vnic_create_attach_detach: PASSED\n");
}

static void test_packet_routing(void) {
    net_reset();
    unsigned char mac1[MAC_ADDR_LEN] = {0x52, 0x54, 0x00, 0x00, 0x00, 0x01};
    unsigned char mac2[MAC_ADDR_LEN] = {0x52, 0x54, 0x00, 0x00, 0x00, 0x02};
    int sw = vswitch_create("br0");
    int nic1 = vnic_create(mac1);
    int nic2 = vnic_create(mac2);
    assert(vnic_attach(nic1, sw) == 0);
    assert(vnic_attach(nic2, sw) == 0);

    unsigned char pkt[64];
    memset(pkt, 0xAA, 64);
    assert(vswitch_send(sw, nic1, pkt, 64) == 1);
    assert(g_vnics[nic2].rx_count == 1);
    assert(g_vnics[nic2].rx_sizes[0] == 64);
    assert(g_vnics[nic2].rx_queue[0][0] == 0xAA);
    /* Sender should not receive own packet */
    assert(g_vnics[nic1].rx_count == 0);
    printf("  test_packet_routing: PASSED\n");
}

static void test_broadcast_to_multiple(void) {
    net_reset();
    int sw = vswitch_create("br0");
    unsigned char mac[MAC_ADDR_LEN] = {0x52, 0x54, 0x00, 0x00, 0x00, 0x00};
    int nics[4];
    for (int i = 0; i < 4; i++) {
        mac[5] = (unsigned char)(i + 1);
        nics[i] = vnic_create(mac);
        assert(vnic_attach(nics[i], sw) == 0);
    }

    unsigned char pkt[32];
    memset(pkt, 0xBB, 32);
    assert(vswitch_send(sw, nics[0], pkt, 32) == 3);
    for (int i = 1; i < 4; i++)
        assert(g_vnics[nics[i]].rx_count == 1);
    assert(g_vnics[nics[0]].rx_count == 0);
    printf("  test_broadcast_to_multiple: PASSED\n");
}

static void test_network_isolation(void) {
    net_reset();
    int sw1 = vswitch_create("br0");
    int sw2 = vswitch_create("br1");
    unsigned char mac1[MAC_ADDR_LEN] = {0x52, 0x54, 0x00, 0x01, 0x00, 0x01};
    unsigned char mac2[MAC_ADDR_LEN] = {0x52, 0x54, 0x00, 0x02, 0x00, 0x01};
    int nic1 = vnic_create(mac1);
    int nic2 = vnic_create(mac2);
    assert(vnic_attach(nic1, sw1) == 0);
    assert(vnic_attach(nic2, sw2) == 0);

    unsigned char pkt[32];
    memset(pkt, 0xCC, 32);
    /* Send on sw1 - nic2 is on sw2 so should NOT receive */
    assert(vswitch_send(sw1, nic1, pkt, 32) == 0);
    assert(g_vnics[nic2].rx_count == 0);
    printf("  test_network_isolation: PASSED\n");
}

static void test_double_attach_fails(void) {
    net_reset();
    int sw = vswitch_create("br0");
    unsigned char mac[MAC_ADDR_LEN] = {0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC};
    int nic = vnic_create(mac);
    assert(vnic_attach(nic, sw) == 0);
    /* Double attach should fail */
    assert(vnic_attach(nic, sw) == -1);
    printf("  test_double_attach_fails: PASSED\n");
}

static void test_detach_unattached_fails(void) {
    net_reset();
    unsigned char mac[MAC_ADDR_LEN] = {0x52, 0x54, 0x00, 0xDD, 0xEE, 0xFF};
    int nic = vnic_create(mac);
    assert(vnic_detach(nic) == -1);
    printf("  test_detach_unattached_fails: PASSED\n");
}

static void test_port_limit(void) {
    net_reset();
    int sw = vswitch_create("br0");
    unsigned char mac[MAC_ADDR_LEN] = {0x52, 0x54, 0x00, 0x00, 0x00, 0x00};
    for (int i = 0; i < MAX_PORTS_PER_SW; i++) {
        mac[5] = (unsigned char)(i + 1);
        int nic = vnic_create(mac);
        assert(vnic_attach(nic, sw) == 0);
    }
    /* Next attach should fail - no free ports */
    mac[5] = (unsigned char)(MAX_PORTS_PER_SW + 1);
    int extra = vnic_create(mac);
    assert(vnic_attach(extra, sw) == -1);
    printf("  test_port_limit: PASSED\n");
}

static void test_delete_switch_detaches_nics(void) {
    net_reset();
    int sw = vswitch_create("br0");
    unsigned char mac[MAC_ADDR_LEN] = {0x52, 0x54, 0x00, 0x11, 0x22, 0x33};
    int nic = vnic_create(mac);
    assert(vnic_attach(nic, sw) == 0);
    assert(g_vnics[nic].vswitch_id == sw);
    assert(vswitch_delete(sw) == 0);
    assert(g_vnics[nic].vswitch_id == -1);
    printf("  test_delete_switch_detaches_nics: PASSED\n");
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== Networking Integration Tests ===\n");

    test_vswitch_create_delete();
    test_vnic_create_attach_detach();
    test_packet_routing();
    test_broadcast_to_multiple();
    test_network_isolation();
    test_double_attach_fails();
    test_detach_unattached_fails();
    test_port_limit();
    test_delete_switch_detaches_nics();

    printf("=== All 9 Networking tests PASSED ===\n");
    return 0;
}
