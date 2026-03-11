/* ===========================================================================
 * QuantaVirt Userspace Test — NAT Network Backend
 * File: tests/userspace/nat_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tests NAT helper functions (IP parsing, checksum), connection tracking,
 * DHCP lease allocation, port forwarding rules, and guest queue operations.
 * ===========================================================================
 */

/* nat.c declares "extern uint64_t get_time_ns(void);" */
#define MOCK_TIME_EXTERNAL
#include "compat.h"

/* Provide mock_time_ns and get_time_ns with external linkage */
uint64_t mock_time_ns = 0;
uint64_t get_time_ns(void) { return mock_time_ns; }

/* Resolve spin_lock/spin_unlock extern conflict */
#undef spin_lock
#undef spin_unlock
void spin_lock(spinlock_t *lock) { (void)lock; }
void spin_unlock(spinlock_t *lock) { (void)lock; }

/* Include backend.h for type definitions */
#include "../../devices/network/backends/backend.h"

/* Pull in nat.c for static function access */
#include "../../devices/network/backends/nat.c"

#include <assert.h>

static int passed = 0;

/* -----------------------------------------------------------------------
 * Helper: create a nat_backend_t without calling nat_init
 * (avoids ICMP raw socket which needs CAP_NET_RAW)
 * ----------------------------------------------------------------------- */
static nat_backend_t *create_test_nat(void) {
    nat_backend_t *nat = calloc(1, sizeof(nat_backend_t));
    assert(nat != NULL);
    spin_lock_init(&nat->conn_lock);
    spin_lock_init(&nat->dhcp_lock);
    spin_lock_init(&nat->queue_lock);

    nat->network    = ip_from_string(NAT_DEFAULT_NETWORK);
    nat->netmask    = ip_from_string(NAT_DEFAULT_NETMASK);
    nat->gateway    = ip_from_string(NAT_DEFAULT_GATEWAY);
    nat->dns        = ip_from_string(NAT_DEFAULT_DNS);
    nat->dhcp_start = ip_from_string(NAT_DEFAULT_DHCP_START);
    nat->dhcp_end   = nat->dhcp_start + 100;
    nat->next_port  = NAT_PORT_MIN;
    nat->icmp_sock  = -1;

    return nat;
}

static void destroy_test_nat(nat_backend_t *nat) {
    /* Free connections */
    for (int i = 0; i < NAT_CONN_TABLE_SIZE; i++) {
        nat_conn_t *conn = nat->conn_table[i];
        while (conn) {
            nat_conn_t *next = conn->next;
            free(conn);
            conn = next;
        }
    }
    /* Free leases */
    dhcp_lease_t *lease = nat->leases;
    while (lease) {
        dhcp_lease_t *next = lease->next;
        free(lease);
        lease = next;
    }
    /* Free forwards */
    nat_forward_t *fwd = nat->forwards;
    while (fwd) {
        nat_forward_t *next = fwd->next;
        free(fwd);
        fwd = next;
    }
    free(nat);
}

/* ===========================================================================
 * Tests — IP Parsing
 * ===========================================================================
 */

static void test_nat_ip_from_string_valid(void) {
    uint32_t ip = ip_from_string("10.0.2.15");
    assert(ip == ((10 << 24) | (0 << 16) | (2 << 8) | 15));

    ip = ip_from_string("192.168.1.1");
    assert(ip == ((192U << 24) | (168U << 16) | (1U << 8) | 1U));

    ip = ip_from_string("255.255.255.0");
    assert(ip == ((255U << 24) | (255U << 16) | (255U << 8) | 0U));

    passed++;
    printf("test_nat_ip_from_string_valid: PASSED\n");
}

static void test_nat_ip_from_string_invalid(void) {
    uint32_t ip = ip_from_string("not_an_ip");
    assert(ip == 0);

    ip = ip_from_string("");
    assert(ip == 0);

    passed++;
    printf("test_nat_ip_from_string_invalid: PASSED\n");
}

/* ===========================================================================
 * Tests — Checksum
 * ===========================================================================
 */

static void test_nat_checksum(void) {
    /* Simple test: checksum of all zeros should be 0xFFFF */
    uint8_t zeros[20];
    memset(zeros, 0, sizeof(zeros));
    uint16_t csum = checksum(zeros, sizeof(zeros));
    assert(csum == 0xFFFF);

    /* Checksum of 0xFFFF repeated should fold to 0x0000 */
    uint16_t ones[10];
    memset(ones, 0xFF, sizeof(ones));
    csum = checksum(ones, sizeof(ones));
    assert(csum == 0x0000);

    /* Odd-length data */
    uint8_t odd[3] = {0x01, 0x02, 0x03};
    csum = checksum(odd, 3);
    /* Sum = 0x0201 + 0x0003 = 0x0204, ~0x0204 = 0xFDFB */
    assert(csum == 0xFDFB);

    passed++;
    printf("test_nat_checksum: PASSED\n");
}

/* ===========================================================================
 * Tests — Connection Hash
 * ===========================================================================
 */

static void test_nat_conn_hash(void) {
    /* Deterministic */
    uint32_t h1 = conn_hash(IPPROTO_TCP, 0x0A000201, 12345);
    uint32_t h2 = conn_hash(IPPROTO_TCP, 0x0A000201, 12345);
    assert(h1 == h2);
    assert(h1 < NAT_CONN_TABLE_SIZE);

    /* Different protocol → likely different hash */
    uint32_t h3 = conn_hash(IPPROTO_UDP, 0x0A000201, 12345);
    /* May collide but usually won't */
    (void)h3;

    passed++;
    printf("test_nat_conn_hash: PASSED\n");
}

/* ===========================================================================
 * Tests — Connection Tracking
 * ===========================================================================
 */

static void test_nat_conn_create(void) {
    nat_backend_t *nat = create_test_nat();
    mock_time_ns = 1000000000ULL;

    nat_conn_t *conn = nat_conn_create(nat, IPPROTO_TCP,
                                        0x0A00020F, 12345,
                                        0x08080808, 80);
    assert(conn != NULL);
    assert(conn->protocol == IPPROTO_TCP);
    assert(conn->guest_ip == 0x0A00020F);
    assert(conn->guest_port == 12345);
    assert(conn->remote_ip == 0x08080808);
    assert(conn->remote_port == 80);
    assert(conn->host_port >= NAT_PORT_MIN);
    assert(conn->socket_fd == -1);
    assert(conn->timeout == NAT_CONN_TIMEOUT_TCP);

    destroy_test_nat(nat);
    passed++;
    printf("test_nat_conn_create: PASSED\n");
}

static void test_nat_conn_lookup(void) {
    nat_backend_t *nat = create_test_nat();
    mock_time_ns = 1000000000ULL;

    /* Create a connection */
    nat_conn_create(nat, IPPROTO_TCP, 0x0A00020F, 12345, 0x08080808, 80);

    /* Look it up */
    nat_conn_t *found = nat_conn_lookup(nat, IPPROTO_TCP,
                                         0x0A00020F, 12345,
                                         0x08080808, 80);
    assert(found != NULL);
    assert(found->guest_port == 12345);

    /* Lookup non-existent */
    found = nat_conn_lookup(nat, IPPROTO_TCP, 0x0A00020F, 9999,
                             0x08080808, 80);
    assert(found == NULL);

    destroy_test_nat(nat);
    passed++;
    printf("test_nat_conn_lookup: PASSED\n");
}

static void test_nat_conn_timeout_cleanup(void) {
    nat_backend_t *nat = create_test_nat();
    mock_time_ns = 1000000000ULL; /* t=1s */

    /* Create a TCP connection */
    nat_conn_create(nat, IPPROTO_TCP, 0x0A00020F, 12345, 0x08080808, 80);
    assert(nat_conn_lookup(nat, IPPROTO_TCP, 0x0A00020F, 12345,
                            0x08080808, 80) != NULL);

    /* Advance time past TCP timeout (7200 seconds) */
    mock_time_ns = (uint64_t)(1 + NAT_CONN_TIMEOUT_TCP + 1) * 1000000000ULL;
    nat_conn_cleanup(nat);

    /* Connection should be gone */
    assert(nat_conn_lookup(nat, IPPROTO_TCP, 0x0A00020F, 12345,
                            0x08080808, 80) == NULL);

    destroy_test_nat(nat);
    passed++;
    printf("test_nat_conn_timeout_cleanup: PASSED\n");
}

/* ===========================================================================
 * Tests — Port Allocation
 * ===========================================================================
 */

static void test_nat_port_allocation(void) {
    nat_backend_t *nat = create_test_nat();
    mock_time_ns = 1000000000ULL;

    /* Create two connections — ports should increment */
    nat_conn_t *c1 = nat_conn_create(nat, IPPROTO_TCP,
                                      0x0A00020F, 1000, 0x08080808, 80);
    nat_conn_t *c2 = nat_conn_create(nat, IPPROTO_TCP,
                                      0x0A00020F, 1001, 0x08080808, 80);

    assert(c1 != NULL && c2 != NULL);
    assert(c2->host_port == c1->host_port + 1);

    destroy_test_nat(nat);
    passed++;
    printf("test_nat_port_allocation: PASSED\n");
}

static void test_nat_port_wrap(void) {
    nat_backend_t *nat = create_test_nat();

    /* Set port near the end */
    nat->next_port = NAT_PORT_MAX - 1;
    mock_time_ns = 1000000000ULL;

    nat_conn_t *c1 = nat_conn_create(nat, IPPROTO_UDP,
                                      0x0A00020F, 2000, 0x01010101, 53);
    assert(c1 != NULL);
    assert(c1->host_port == NAT_PORT_MAX - 1);

    /* After c1: next_port was post-incremented to NAT_PORT_MAX (65535),
     * then the >= check wraps it to NAT_PORT_MIN.
     * So c2 gets NAT_PORT_MIN. */
    nat_conn_t *c2 = nat_conn_create(nat, IPPROTO_UDP,
                                      0x0A00020F, 2001, 0x01010101, 53);
    assert(c2 != NULL);
    assert(c2->host_port == NAT_PORT_MIN);
    assert(nat->next_port == NAT_PORT_MIN + 1);

    destroy_test_nat(nat);
    passed++;
    printf("test_nat_port_wrap: PASSED\n");
}

/* ===========================================================================
 * Tests — DHCP
 * ===========================================================================
 */

static void test_nat_dhcp_allocate(void) {
    nat_backend_t *nat = create_test_nat();
    mock_time_ns = 1000000000ULL;

    uint8_t mac1[6] = {0x52, 0x54, 0x00, 0x01, 0x01, 0x01};
    uint8_t mac2[6] = {0x52, 0x54, 0x00, 0x02, 0x02, 0x02};

    uint32_t ip1 = dhcp_allocate_ip(nat, mac1);
    uint32_t ip2 = dhcp_allocate_ip(nat, mac2);

    assert(ip1 != 0);
    assert(ip2 != 0);
    assert(ip1 != ip2);
    assert(ip1 == nat->dhcp_start); /* First allocation gets start IP */
    assert(ip2 == nat->dhcp_start + 1);

    destroy_test_nat(nat);
    passed++;
    printf("test_nat_dhcp_allocate: PASSED\n");
}

static void test_nat_dhcp_renew(void) {
    nat_backend_t *nat = create_test_nat();
    mock_time_ns = 1000000000ULL;

    uint8_t mac[6] = {0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC};

    uint32_t ip1 = dhcp_allocate_ip(nat, mac);
    assert(ip1 != 0);

    /* Same MAC should get same IP (renewal) */
    mock_time_ns = 2000000000ULL;
    uint32_t ip2 = dhcp_allocate_ip(nat, mac);
    assert(ip2 == ip1);

    destroy_test_nat(nat);
    passed++;
    printf("test_nat_dhcp_renew: PASSED\n");
}

/* ===========================================================================
 * Tests — Forward Rules
 * ===========================================================================
 */

static void test_nat_forward_rule(void) {
    net_backend_t *backend = calloc(1, sizeof(net_backend_t));
    assert(backend != NULL);

    nat_backend_t *nat = create_test_nat();
    backend->priv = nat;

    int ret = net_backend_nat_add_forward(backend, IPPROTO_TCP,
                                           8080, 0x0A00020F, 80);
    assert(ret == 0);
    assert(nat->forwards != NULL);
    assert(nat->forwards->protocol == IPPROTO_TCP);
    assert(nat->forwards->host_port == 8080);
    assert(nat->forwards->guest_ip == 0x0A00020F);
    assert(nat->forwards->guest_port == 80);

    /* Add another rule */
    ret = net_backend_nat_add_forward(backend, IPPROTO_TCP,
                                       2222, 0x0A00020F, 22);
    assert(ret == 0);
    /* Most recent is at head of list */
    assert(nat->forwards->host_port == 2222);
    assert(nat->forwards->next->host_port == 8080);

    destroy_test_nat(nat);
    free(backend);
    passed++;
    printf("test_nat_forward_rule: PASSED\n");
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

int main(void) {
    printf("=== NAT Backend Tests ===\n");

    test_nat_ip_from_string_valid();
    test_nat_ip_from_string_invalid();
    test_nat_checksum();
    test_nat_conn_hash();
    test_nat_conn_create();
    test_nat_conn_lookup();
    test_nat_conn_timeout_cleanup();
    test_nat_port_allocation();
    test_nat_port_wrap();
    test_nat_dhcp_allocate();
    test_nat_dhcp_renew();
    test_nat_forward_rule();

    printf("\nNAT: %d/%d PASSED\n", passed, passed);
    return 0;
}
