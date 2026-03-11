/* ===========================================================================
 * QuantaVirt Userspace Test — VirtIO Network Device
 * File: tests/userspace/virtio_net_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tests VirtIO-net device lifecycle, feature negotiation, config space,
 * MAC/VLAN filtering, link status, queue setup, and RX filter logic.
 * ===========================================================================
 */

#include "compat.h"

/* Include backend.h for net_backend_t / net_packet_t types */
#include "../../devices/network/backends/backend.h"

/* -----------------------------------------------------------------------
 * Stubs for external functions that virtio_net.c references
 * ----------------------------------------------------------------------- */

/* get_random_bytes — fill with deterministic bytes for reproducible MAC */
int get_random_bytes(void *buf, size_t len) {
    uint8_t *p = buf;
    for (size_t i = 0; i < len; i++)
        p[i] = (uint8_t)(0x42 + i);
    return 0;
}

/* net_backend_send — mock for TX path */
static int mock_send_count = 0;
int net_backend_send(net_backend_t *backend, net_packet_t *pkt) {
    (void)backend; (void)pkt;
    mock_send_count++;
    return 0;
}

/* Pull in virtio_net.c for static function access */
#include "../../devices/network/virtio_net.c"

#include <assert.h>

static int passed = 0;

/* -----------------------------------------------------------------------
 * Mock guest memory for virtqueue operations
 * ----------------------------------------------------------------------- */
#define GUEST_MEM_SIZE (2 * 1024 * 1024)
static uint8_t guest_mem[GUEST_MEM_SIZE];

static int mock_mem_read(void *opaque, uint64_t addr, void *buf, size_t len) {
    (void)opaque;
    if (addr + len > GUEST_MEM_SIZE) return -1;
    memcpy(buf, guest_mem + addr, len);
    return 0;
}

static int mock_mem_write(void *opaque, uint64_t addr, const void *buf,
                          size_t len) {
    (void)opaque;
    if (addr + len > GUEST_MEM_SIZE) return -1;
    memcpy(guest_mem + addr, buf, len);
    return 0;
}

static int mock_irq_count = 0;
static void mock_irq_cb(void *opaque, int queue, int level) {
    (void)opaque; (void)queue; (void)level;
    mock_irq_count++;
}

/* ===========================================================================
 * Tests — Create / Destroy
 * ===========================================================================
 */

static void test_virtio_net_create_destroy(void) {
    virtio_net_state_t *s = virtio_net_create(1);
    assert(s != NULL);

    /* Check defaults */
    assert(s->queue_pairs == 1);
    assert(s->num_queues == 3); /* 1 RX + 1 TX + 1 ctrl */
    assert(s->config.status & VIRTIO_NET_S_LINK_UP);
    assert(s->config.mtu == 1500);
    assert(s->config.speed == 10000);
    assert(s->config.duplex == 1);
    assert(s->tx_buf != NULL);
    assert(s->rx_buf != NULL);
    assert(s->mrg_rxbuf == true);

    /* MAC should start with 52:54:00 (OUI) */
    assert(s->mac[0] == 0x52);
    assert(s->mac[1] == 0x54);
    assert(s->mac[2] == 0x00);

    virtio_net_destroy(s);
    passed++;
    printf("test_virtio_net_create_destroy: PASSED\n");
}

/* ===========================================================================
 * Tests — Feature Negotiation
 * ===========================================================================
 */

static void test_virtio_net_features(void) {
    virtio_net_state_t *s = virtio_net_create(1);
    assert(s != NULL);

    uint64_t features = virtio_net_get_features(s);
    /* Should have default features */
    assert(features & VIRTIO_NET_F_MAC);
    assert(features & VIRTIO_NET_F_STATUS);
    assert(features & VIRTIO_NET_F_CTRL_VQ);
    assert(features & VIRTIO_NET_F_MRG_RXBUF);
    assert(features & VIRTIO_F_VERSION_1);

    /* Negotiate a subset */
    uint64_t acked = VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS |
                     VIRTIO_F_VERSION_1;
    virtio_net_set_features(s, acked);
    assert(s->features_acked == acked);

    /* Set status to FEATURES_OK — should update mrg_rxbuf */
    virtio_net_set_status(s, VIRTIO_STATUS_FEATURES_OK);
    assert(s->mrg_rxbuf == false); /* We didn't ack MRG_RXBUF */
    assert(s->hdr_len == 10);      /* Without mrg_rxbuf, hdr_len = 10 */

    virtio_net_destroy(s);
    passed++;
    printf("test_virtio_net_features: PASSED\n");
}

/* ===========================================================================
 * Tests — MAC / Config
 * ===========================================================================
 */

static void test_virtio_net_mac_config(void) {
    virtio_net_state_t *s = virtio_net_create(1);
    assert(s != NULL);

    /* Read MAC from config space */
    uint8_t mac[6];
    for (int i = 0; i < 6; i++)
        mac[i] = virtio_net_read_config(s, i);
    assert(memcmp(mac, s->mac, 6) == 0);

    /* Write MAC through config space (first 6 bytes writable) */
    uint8_t new_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    for (int i = 0; i < 6; i++)
        virtio_net_write_config(s, i, new_mac[i]);

    for (int i = 0; i < 6; i++)
        assert(virtio_net_read_config(s, i) == new_mac[i]);
    assert(memcmp(s->mac, new_mac, 6) == 0);

    /* Read beyond config returns 0 */
    assert(virtio_net_read_config(s, 255) == 0);

    virtio_net_destroy(s);
    passed++;
    printf("test_virtio_net_mac_config: PASSED\n");
}

/* ===========================================================================
 * Tests — Link Status
 * ===========================================================================
 */

static void test_virtio_net_link_status(void) {
    virtio_net_state_t *s = virtio_net_create(1);
    assert(s != NULL);

    /* Default is link up */
    assert(s->config.status & VIRTIO_NET_S_LINK_UP);
    uint32_t gen0 = s->generation;

    /* Bring link down */
    virtio_net_set_link_status(s, false);
    assert(!(s->config.status & VIRTIO_NET_S_LINK_UP));
    assert(s->generation == gen0 + 1);

    /* Bring link up */
    virtio_net_set_link_status(s, true);
    assert(s->config.status & VIRTIO_NET_S_LINK_UP);
    assert(s->generation == gen0 + 2);

    virtio_net_destroy(s);
    passed++;
    printf("test_virtio_net_link_status: PASSED\n");
}

/* ===========================================================================
 * Tests — Queue Setup
 * ===========================================================================
 */

static void test_virtio_net_queue_setup(void) {
    virtio_net_state_t *s = virtio_net_create(1);
    assert(s != NULL);

    /* Set up RX queue */
    virtio_net_set_queue(s, VIRTIO_NET_RX_QUEUE, 256,
                         0x10000, 0x11000, 0x12000);
    assert(s->vqs[VIRTIO_NET_RX_QUEUE].num == 256);
    assert(s->vqs[VIRTIO_NET_RX_QUEUE].desc_addr == 0x10000);
    assert(s->vqs[VIRTIO_NET_RX_QUEUE].avail_addr == 0x11000);
    assert(s->vqs[VIRTIO_NET_RX_QUEUE].used_addr == 0x12000);
    assert(s->vqs[VIRTIO_NET_RX_QUEUE].enabled == true);

    /* Invalid queue index should be ignored — use volatile to prevent
     * GCC from statically analyzing the constant as an array index */
    volatile int bad_queue = 100;
    virtio_net_set_queue(s, bad_queue, 256, 0x10000, 0x11000, 0x12000);
    /* No crash = success */

    /* Reset should clear queues */
    virtio_net_reset(s);
    assert(s->vqs[VIRTIO_NET_RX_QUEUE].enabled == false);
    assert(s->vqs[VIRTIO_NET_RX_QUEUE].num == 0);
    assert(s->status == 0);

    virtio_net_destroy(s);
    passed++;
    printf("test_virtio_net_queue_setup: PASSED\n");
}

/* ===========================================================================
 * Tests — RX Filter
 * ===========================================================================
 */

static void test_virtio_net_rx_filter(void) {
    virtio_net_state_t *s = virtio_net_create(1);
    assert(s != NULL);

    /* Build a test packet with our MAC as destination */
    uint8_t pkt_to_us[64];
    memset(pkt_to_us, 0, sizeof(pkt_to_us));
    memcpy(pkt_to_us, s->mac, 6); /* dst = our MAC */

    /* Without promisc, packet to our MAC passes */
    assert(virtio_net_rx_filter(s, pkt_to_us) == true);

    /* Packet to a different unicast MAC should fail */
    uint8_t pkt_other[64];
    memset(pkt_other, 0, sizeof(pkt_other));
    pkt_other[0] = 0xDE; pkt_other[1] = 0xAD; pkt_other[2] = 0xBE;
    pkt_other[3] = 0xEF; pkt_other[4] = 0x00; pkt_other[5] = 0x01;
    assert(virtio_net_rx_filter(s, pkt_other) == false);

    /* Broadcast always passes */
    uint8_t pkt_bcast[64];
    memset(pkt_bcast, 0xFF, 6);
    assert(virtio_net_rx_filter(s, pkt_bcast) == true);

    /* Multicast without allmulti should fail */
    uint8_t pkt_mcast[64];
    memset(pkt_mcast, 0, sizeof(pkt_mcast));
    pkt_mcast[0] = 0x01; pkt_mcast[1] = 0x00; pkt_mcast[2] = 0x5E;
    assert(virtio_net_rx_filter(s, pkt_mcast) == false);

    /* Enable promisc — everything passes */
    s->promisc = true;
    assert(virtio_net_rx_filter(s, pkt_other) == true);
    assert(virtio_net_rx_filter(s, pkt_mcast) == true);

    /* Disable promisc, enable allmulti */
    s->promisc = false;
    s->allmulti = true;
    assert(virtio_net_rx_filter(s, pkt_mcast) == true);
    assert(virtio_net_rx_filter(s, pkt_other) == false);

    virtio_net_destroy(s);
    passed++;
    printf("test_virtio_net_rx_filter: PASSED\n");
}

/* ===========================================================================
 * Tests — VLAN Control
 * ===========================================================================
 */

static void test_virtio_net_vlan_ctrl(void) {
    virtio_net_state_t *s = virtio_net_create(1);
    assert(s != NULL);

    /* VLAN table starts empty */
    assert(s->vlan_table[0] == 0);

    /* Add VLAN 100 */
    uint8_t status = VIRTIO_NET_ERR;
    uint16_t vid = 100;
    virtio_net_ctrl_vlan(s, VIRTIO_NET_CTRL_VLAN_ADD,
                          (uint8_t *)&vid, sizeof(vid), &status);
    assert(status == VIRTIO_NET_OK);
    assert(s->vlan_table[100 / 8] & (1 << (100 % 8)));

    /* Delete VLAN 100 */
    status = VIRTIO_NET_ERR;
    virtio_net_ctrl_vlan(s, VIRTIO_NET_CTRL_VLAN_DEL,
                          (uint8_t *)&vid, sizeof(vid), &status);
    assert(status == VIRTIO_NET_OK);
    assert(!(s->vlan_table[100 / 8] & (1 << (100 % 8))));

    /* Invalid VID (>= 4096) should fail */
    vid = 4096;
    status = VIRTIO_NET_ERR;
    virtio_net_ctrl_vlan(s, VIRTIO_NET_CTRL_VLAN_ADD,
                          (uint8_t *)&vid, sizeof(vid), &status);
    assert(status == VIRTIO_NET_ERR);

    /* Too-short data should fail */
    status = VIRTIO_NET_ERR;
    virtio_net_ctrl_vlan(s, VIRTIO_NET_CTRL_VLAN_ADD,
                          (uint8_t *)&vid, 1, &status);
    assert(status == VIRTIO_NET_ERR);

    virtio_net_destroy(s);
    passed++;
    printf("test_virtio_net_vlan_ctrl: PASSED\n");
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

int main(void) {
    printf("=== VirtIO-net Tests ===\n");

    test_virtio_net_create_destroy();
    test_virtio_net_features();
    test_virtio_net_mac_config();
    test_virtio_net_link_status();
    test_virtio_net_queue_setup();
    test_virtio_net_rx_filter();
    test_virtio_net_vlan_ctrl();

    printf("\nVirtIO-net: %d/%d PASSED\n", passed, passed);
    return 0;
}
