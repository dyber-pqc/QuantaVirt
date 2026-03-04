/* ===========================================================================
 * QuantaVirt Hypervisor - Virtual Networking API
 * File: management/api/network_api.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define NET_MAX_SWITCHES            32
#define NET_MAX_PORTS_PER_SWITCH    64
#define NET_MAX_PORT_FORWARDS       256
#define NET_SWITCH_NAME_MAX         64
#define NET_MAC_LEN                 18
#define NET_MAX_VLANS               4094

/* ===========================================================================
 * Types
 * ===========================================================================
 */

typedef enum {
    NET_PORT_TYPE_VM = 0,
    NET_PORT_TYPE_UPLINK,
    NET_PORT_TYPE_INTERNAL
} net_port_type_t;

typedef struct {
    int                 id;
    uint32_t            vm_id;
    char                mac[NET_MAC_LEN];
    net_port_type_t     type;
    int                 vlan_id;
    uint64_t            rate_limit_kbps;
    uint64_t            rx_bytes;
    uint64_t            tx_bytes;
    uint64_t            rx_packets;
    uint64_t            tx_packets;
    int                 active;
} net_port_t;

typedef struct {
    int             id;
    char            name[NET_SWITCH_NAME_MAX];
    net_port_t      ports[NET_MAX_PORTS_PER_SWITCH];
    int             port_count;
    int             next_port_id;
    int             stp_enabled;
    int             promiscuous;
    int             mtu;
    time_t          created_at;
    int             active;
} net_switch_t;

typedef enum {
    PORT_FWD_TCP = 0,
    PORT_FWD_UDP
} port_fwd_proto_t;

typedef struct {
    int                 id;
    uint32_t            vm_id;
    port_fwd_proto_t    protocol;
    uint16_t            host_port;
    uint16_t            guest_port;
    char                host_ip[64];
    int                 active;
} port_forward_t;

typedef struct {
    int                     initialized;
    net_switch_t            switches[NET_MAX_SWITCHES];
    int                     switch_count;
    int                     next_switch_id;
    port_forward_t          forwards[NET_MAX_PORT_FORWARDS];
    int                     forward_count;
    int                     next_forward_id;
    pthread_mutex_t         lock;
    uint64_t                ops_count;
} network_api_ctx_t;

/* JSON types from json_config.c */
typedef struct json_value json_value_t;

extern json_value_t *json_parse(const char *input, char *error_buf,
                                int error_buf_size);
extern void          json_value_free(json_value_t *v);
extern const char   *json_get_string(const json_value_t *obj, const char *key,
                                     const char *def);
extern int           json_get_int(const json_value_t *obj, const char *key,
                                  int def);
extern int           json_get_bool(const json_value_t *obj, const char *key,
                                   int def);
extern json_value_t *json_create_object(void);
extern json_value_t *json_create_array(void);
extern int           json_object_set_string(json_value_t *obj, const char *key,
                                            const char *val);
extern int           json_object_set_int(json_value_t *obj, const char *key,
                                         int val);
extern int           json_object_set_bool(json_value_t *obj, const char *key,
                                          int val);
extern int           json_object_set_number(json_value_t *obj, const char *key,
                                            double val);
extern int           json_object_set(json_value_t *obj, const char *key,
                                     json_value_t *val);
extern int           json_array_append(json_value_t *arr, json_value_t *val);
extern char         *json_serialize(const json_value_t *v, int pretty);

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static network_api_ctx_t *g_net_api = NULL;

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int network_api_init(void)
{
    if (g_net_api) {
        return -EINVAL;
    }

    g_net_api = calloc(1, sizeof(network_api_ctx_t));
    if (!g_net_api) {
        return -ENOMEM;
    }

    g_net_api->next_switch_id = 1;
    g_net_api->next_forward_id = 1;

    if (pthread_mutex_init(&g_net_api->lock, NULL) != 0) {
        free(g_net_api);
        g_net_api = NULL;
        return -ENOMEM;
    }

    g_net_api->initialized = 1;

    printf("[NET_API] Network API initialized\n");
    return 0;
}

void network_api_shutdown(void)
{
    if (!g_net_api) {
        return;
    }

    pthread_mutex_destroy(&g_net_api->lock);

    printf("[NET_API] Network API shut down (ops=%lu)\n",
           (unsigned long)g_net_api->ops_count);

    free(g_net_api);
    g_net_api = NULL;
}

int network_api_create_switch(const char *json_request, char **response)
{
    json_value_t *req;
    json_value_t *result;
    net_switch_t *sw;
    char error_buf[256];
    const char *name;

    if (!g_net_api || !json_request || !response) {
        return -EINVAL;
    }

    req = json_parse(json_request, error_buf, sizeof(error_buf));
    if (!req) {
        *response = strdup("{\"error\": \"invalid_request\"}\n");
        return -EINVAL;
    }

    name = json_get_string(req, "name", "");
    if (!name || name[0] == '\0') {
        json_value_free(req);
        *response = strdup("{\"error\": \"missing_name\"}\n");
        return -EINVAL;
    }

    pthread_mutex_lock(&g_net_api->lock);

    if (g_net_api->switch_count >= NET_MAX_SWITCHES) {
        pthread_mutex_unlock(&g_net_api->lock);
        json_value_free(req);
        *response = strdup("{\"error\": \"max_switches_reached\"}\n");
        return -ENOMEM;
    }

    sw = &g_net_api->switches[g_net_api->switch_count];
    memset(sw, 0, sizeof(net_switch_t));
    sw->id = g_net_api->next_switch_id++;
    strncpy(sw->name, name, NET_SWITCH_NAME_MAX - 1);
    sw->next_port_id = 1;
    sw->stp_enabled = json_get_bool(req, "stp_enabled", 0);
    sw->mtu = json_get_int(req, "mtu", 1500);
    sw->created_at = time(NULL);
    sw->active = 1;

    g_net_api->switch_count++;
    g_net_api->ops_count++;

    pthread_mutex_unlock(&g_net_api->lock);

    json_value_free(req);

    result = json_create_object();
    json_object_set_int(result, "id", sw->id);
    json_object_set_string(result, "name", sw->name);
    json_object_set_int(result, "mtu", sw->mtu);
    json_object_set_bool(result, "stp_enabled", sw->stp_enabled);
    json_object_set_string(result, "status", "created");

    *response = json_serialize(result, 1);
    json_value_free(result);

    printf("[NET_API] Created virtual switch: id=%d, name=%s\n",
           sw->id, sw->name);
    return 0;
}

int network_api_destroy_switch(int switch_id, char **response)
{
    int i;

    if (!g_net_api || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_net_api->lock);

    for (i = 0; i < g_net_api->switch_count; i++) {
        if (g_net_api->switches[i].id == switch_id &&
            g_net_api->switches[i].active) {
            /* Check for active ports */
            if (g_net_api->switches[i].port_count > 0) {
                int j, active_ports = 0;
                for (j = 0; j < g_net_api->switches[i].port_count; j++) {
                    if (g_net_api->switches[i].ports[j].active) {
                        active_ports++;
                    }
                }
                if (active_ports > 0) {
                    pthread_mutex_unlock(&g_net_api->lock);
                    *response = strdup("{\"error\": \"ports_attached\", "
                                      "\"message\": \"detach all ports "
                                      "before destroying\"}\n");
                    return -EBUSY;
                }
            }

            g_net_api->switches[i].active = 0;
            g_net_api->ops_count++;

            pthread_mutex_unlock(&g_net_api->lock);

            printf("[NET_API] Destroyed switch: id=%d\n", switch_id);
            *response = strdup("{\"status\": \"destroyed\"}\n");
            return 0;
        }
    }

    pthread_mutex_unlock(&g_net_api->lock);
    *response = strdup("{\"error\": \"not_found\"}\n");
    return -ENOENT;
}

int network_api_attach_port(int switch_id, uint32_t vm_id,
                            const char *mac, int vlan_id,
                            char **response)
{
    int i;
    net_switch_t *sw = NULL;
    net_port_t *port;
    json_value_t *result;

    if (!g_net_api || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_net_api->lock);

    for (i = 0; i < g_net_api->switch_count; i++) {
        if (g_net_api->switches[i].id == switch_id &&
            g_net_api->switches[i].active) {
            sw = &g_net_api->switches[i];
            break;
        }
    }

    if (!sw) {
        pthread_mutex_unlock(&g_net_api->lock);
        *response = strdup("{\"error\": \"switch_not_found\"}\n");
        return -ENOENT;
    }

    if (sw->port_count >= NET_MAX_PORTS_PER_SWITCH) {
        pthread_mutex_unlock(&g_net_api->lock);
        *response = strdup("{\"error\": \"max_ports_reached\"}\n");
        return -ENOMEM;
    }

    port = &sw->ports[sw->port_count];
    memset(port, 0, sizeof(net_port_t));
    port->id = sw->next_port_id++;
    port->vm_id = vm_id;
    port->type = NET_PORT_TYPE_VM;
    port->vlan_id = (vlan_id >= 0 && vlan_id <= NET_MAX_VLANS) ? vlan_id : 0;
    if (mac && mac[0]) {
        strncpy(port->mac, mac, NET_MAC_LEN - 1);
    } else {
        snprintf(port->mac, NET_MAC_LEN, "52:54:00:%02x:%02x:%02x",
                 (unsigned)(rand() & 0xFF),
                 (unsigned)(rand() & 0xFF),
                 (unsigned)(rand() & 0xFF));
    }
    port->active = 1;

    sw->port_count++;
    g_net_api->ops_count++;

    pthread_mutex_unlock(&g_net_api->lock);

    result = json_create_object();
    json_object_set_int(result, "port_id", port->id);
    json_object_set_int(result, "switch_id", switch_id);
    json_object_set_int(result, "vm_id", (int)vm_id);
    json_object_set_string(result, "mac", port->mac);
    json_object_set_int(result, "vlan_id", port->vlan_id);
    json_object_set_string(result, "status", "attached");

    *response = json_serialize(result, 1);
    json_value_free(result);

    printf("[NET_API] Attached port: switch=%d, vm=%u, mac=%s\n",
           switch_id, vm_id, port->mac);
    return 0;
}

int network_api_detach_port(int switch_id, int port_id, char **response)
{
    int i, j;
    net_switch_t *sw = NULL;

    if (!g_net_api || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_net_api->lock);

    for (i = 0; i < g_net_api->switch_count; i++) {
        if (g_net_api->switches[i].id == switch_id &&
            g_net_api->switches[i].active) {
            sw = &g_net_api->switches[i];
            break;
        }
    }

    if (!sw) {
        pthread_mutex_unlock(&g_net_api->lock);
        *response = strdup("{\"error\": \"switch_not_found\"}\n");
        return -ENOENT;
    }

    for (j = 0; j < sw->port_count; j++) {
        if (sw->ports[j].id == port_id && sw->ports[j].active) {
            sw->ports[j].active = 0;
            g_net_api->ops_count++;
            pthread_mutex_unlock(&g_net_api->lock);

            printf("[NET_API] Detached port: switch=%d, port=%d\n",
                   switch_id, port_id);
            *response = strdup("{\"status\": \"detached\"}\n");
            return 0;
        }
    }

    pthread_mutex_unlock(&g_net_api->lock);
    *response = strdup("{\"error\": \"port_not_found\"}\n");
    return -ENOENT;
}

int network_api_add_port_forward(uint32_t vm_id, const char *protocol,
                                 uint16_t host_port, uint16_t guest_port,
                                 const char *host_ip, char **response)
{
    port_forward_t *fwd;
    json_value_t *result;

    if (!g_net_api || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_net_api->lock);

    if (g_net_api->forward_count >= NET_MAX_PORT_FORWARDS) {
        pthread_mutex_unlock(&g_net_api->lock);
        *response = strdup("{\"error\": \"max_forwards_reached\"}\n");
        return -ENOMEM;
    }

    fwd = &g_net_api->forwards[g_net_api->forward_count];
    memset(fwd, 0, sizeof(port_forward_t));
    fwd->id = g_net_api->next_forward_id++;
    fwd->vm_id = vm_id;
    fwd->protocol = (protocol && strcasecmp(protocol, "udp") == 0)
                    ? PORT_FWD_UDP : PORT_FWD_TCP;
    fwd->host_port = host_port;
    fwd->guest_port = guest_port;
    strncpy(fwd->host_ip,
            host_ip ? host_ip : "0.0.0.0",
            sizeof(fwd->host_ip) - 1);
    fwd->active = 1;

    g_net_api->forward_count++;
    g_net_api->ops_count++;

    pthread_mutex_unlock(&g_net_api->lock);

    result = json_create_object();
    json_object_set_int(result, "id", fwd->id);
    json_object_set_int(result, "vm_id", (int)vm_id);
    json_object_set_string(result, "protocol",
                           fwd->protocol == PORT_FWD_TCP ? "tcp" : "udp");
    json_object_set_int(result, "host_port", host_port);
    json_object_set_int(result, "guest_port", guest_port);
    json_object_set_string(result, "host_ip", fwd->host_ip);
    json_object_set_string(result, "status", "active");

    *response = json_serialize(result, 1);
    json_value_free(result);

    printf("[NET_API] Added port forward: vm=%u, %s %s:%d -> :%d\n",
           vm_id, fwd->protocol == PORT_FWD_TCP ? "tcp" : "udp",
           fwd->host_ip, host_port, guest_port);
    return 0;
}

int network_api_set_bandwidth(int switch_id, int port_id,
                              uint64_t rate_limit_kbps, char **response)
{
    int i, j;
    net_switch_t *sw = NULL;

    if (!g_net_api || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_net_api->lock);

    for (i = 0; i < g_net_api->switch_count; i++) {
        if (g_net_api->switches[i].id == switch_id &&
            g_net_api->switches[i].active) {
            sw = &g_net_api->switches[i];
            break;
        }
    }

    if (!sw) {
        pthread_mutex_unlock(&g_net_api->lock);
        *response = strdup("{\"error\": \"switch_not_found\"}\n");
        return -ENOENT;
    }

    for (j = 0; j < sw->port_count; j++) {
        if (sw->ports[j].id == port_id && sw->ports[j].active) {
            sw->ports[j].rate_limit_kbps = rate_limit_kbps;
            pthread_mutex_unlock(&g_net_api->lock);

            printf("[NET_API] Set bandwidth: switch=%d, port=%d, "
                   "rate=%lu kbps\n",
                   switch_id, port_id,
                   (unsigned long)rate_limit_kbps);
            *response = strdup("{\"status\": \"bandwidth_set\"}\n");
            return 0;
        }
    }

    pthread_mutex_unlock(&g_net_api->lock);
    *response = strdup("{\"error\": \"port_not_found\"}\n");
    return -ENOENT;
}

int network_api_list_switches(char **response)
{
    json_value_t *root;
    json_value_t *arr;
    int i;

    if (!g_net_api || !response) {
        return -EINVAL;
    }

    root = json_create_object();
    arr = json_create_array();

    pthread_mutex_lock(&g_net_api->lock);

    for (i = 0; i < g_net_api->switch_count; i++) {
        net_switch_t *sw = &g_net_api->switches[i];
        if (!sw->active) {
            continue;
        }

        json_value_t *obj = json_create_object();
        json_object_set_int(obj, "id", sw->id);
        json_object_set_string(obj, "name", sw->name);
        json_object_set_int(obj, "port_count", sw->port_count);
        json_object_set_int(obj, "mtu", sw->mtu);
        json_object_set_bool(obj, "stp_enabled", sw->stp_enabled);
        json_object_set_number(obj, "created_at", (double)sw->created_at);
        json_array_append(arr, obj);
    }

    pthread_mutex_unlock(&g_net_api->lock);

    json_object_set(root, "switches", arr);

    *response = json_serialize(root, 1);
    json_value_free(root);

    return 0;
}
