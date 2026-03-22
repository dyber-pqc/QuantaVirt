/* ===========================================================================
 * QuantaVirt Hypervisor - VM State Serialization for Migration
 * File: migration/vm_state_serialize.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * TLV-based serialization of VM state for live migration. The format is:
 *
 *   [vm_state_header_t]
 *   [section_header_t][payload]
 *   [section_header_t][payload]
 *   ...
 *   [section_header_t type=END]
 *
 * Sections are self-describing, allowing forward-compatible deserialization.
 * The checksum in the header covers all section data (not the header itself).
 */

#include "vm_state_serialize.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

/* ===========================================================================
 * CRC32 (ISO 3309 polynomial)
 * ===========================================================================
 */

static uint32_t crc32_table[256];
static int crc32_initialized = 0;

static void crc32_init_table(void)
{
    uint32_t poly = 0xEDB88320;
    int i, j;

    for (i = 0; i < 256; i++) {
        uint32_t crc = (uint32_t)i;
        for (j = 0; j < 8; j++) {
            crc = (crc >> 1) ^ ((crc & 1) ? poly : 0);
        }
        crc32_table[i] = crc;
    }
    crc32_initialized = 1;
}

static uint32_t crc32_compute(const uint8_t *data, uint32_t len)
{
    uint32_t crc = 0xFFFFFFFF;
    uint32_t i;

    if (!crc32_initialized) {
        crc32_init_table();
    }

    for (i = 0; i < len; i++) {
        crc = crc32_table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    }

    return crc ^ 0xFFFFFFFF;
}

/* ===========================================================================
 * Buffer Management
 * ===========================================================================
 */

int vm_state_buffer_init(vm_state_buffer_t *buf, uint32_t initial_capacity)
{
    if (!buf) {
        return -EINVAL;
    }

    buf->data = calloc(1, initial_capacity);
    if (!buf->data) {
        return -ENOMEM;
    }

    buf->len = 0;
    buf->capacity = initial_capacity;
    return 0;
}

void vm_state_buffer_free(vm_state_buffer_t *buf)
{
    if (buf) {
        free(buf->data);
        memset(buf, 0, sizeof(vm_state_buffer_t));
    }
}

static int buffer_ensure(vm_state_buffer_t *buf, uint32_t needed)
{
    if (buf->len + needed <= buf->capacity) {
        return 0;
    }

    uint32_t new_cap = buf->capacity;
    while (new_cap < buf->len + needed) {
        new_cap *= 2;
    }

    uint8_t *new_data = realloc(buf->data, new_cap);
    if (!new_data) {
        return -ENOMEM;
    }

    buf->data = new_data;
    buf->capacity = new_cap;
    return 0;
}

static int buffer_append(vm_state_buffer_t *buf, const void *data,
                         uint32_t len)
{
    int ret = buffer_ensure(buf, len);
    if (ret < 0) {
        return ret;
    }

    memcpy(buf->data + buf->len, data, len);
    buf->len += len;
    return 0;
}

/* ===========================================================================
 * Serialization
 * ===========================================================================
 */

int vm_serialize_state(vm_state_buffer_t *buf, uint32_t num_vcpus,
                       uint32_t arch)
{
    vm_state_header_t header;

    if (!buf) {
        return -EINVAL;
    }

    /* Reserve space for the header (will be finalized later) */
    memset(&header, 0, sizeof(header));
    header.magic = VM_STATE_MAGIC;
    header.version = VM_STATE_VERSION;
    header.num_vcpus = num_vcpus;
    header.arch = arch;

    return buffer_append(buf, &header, sizeof(header));
}

int vm_state_add_section(vm_state_buffer_t *buf, uint16_t type,
                         uint16_t vcpu_id, const void *data, uint32_t len)
{
    vm_state_section_header_t section;
    int ret;

    if (!buf) {
        return -EINVAL;
    }

    section.type = type;
    section.vcpu_id = vcpu_id;
    section.length = len;

    ret = buffer_append(buf, &section, sizeof(section));
    if (ret < 0) {
        return ret;
    }

    if (len > 0 && data) {
        ret = buffer_append(buf, data, len);
        if (ret < 0) {
            return ret;
        }
    }

    return 0;
}

int vm_state_add_vcpu_regs(vm_state_buffer_t *buf, uint16_t vcpu_id,
                           const vm_state_gp_regs_t *regs)
{
    return vm_state_add_section(buf, VM_STATE_SECTION_VCPU_REGS,
                                vcpu_id, regs, sizeof(vm_state_gp_regs_t));
}

int vm_state_add_vcpu_sregs(vm_state_buffer_t *buf, uint16_t vcpu_id,
                            const vm_state_sys_regs_t *sregs)
{
    return vm_state_add_section(buf, VM_STATE_SECTION_VCPU_SREGS,
                                vcpu_id, sregs, sizeof(vm_state_sys_regs_t));
}

int vm_state_add_memory_map(vm_state_buffer_t *buf,
                            const vm_state_mem_region_t *regions,
                            uint32_t num_regions)
{
    return vm_state_add_section(buf, VM_STATE_SECTION_MEMORY_MAP,
                                0, regions,
                                num_regions * sizeof(vm_state_mem_region_t));
}

int vm_state_finalize(vm_state_buffer_t *buf)
{
    vm_state_header_t *header;
    uint32_t checksum;
    uint32_t section_count = 0;
    uint32_t offset;

    if (!buf || buf->len < sizeof(vm_state_header_t)) {
        return -EINVAL;
    }

    /* Add end section marker */
    vm_state_section_header_t end_section = {
        .type = VM_STATE_SECTION_END,
        .vcpu_id = 0,
        .length = 0
    };
    int ret = buffer_append(buf, &end_section, sizeof(end_section));
    if (ret < 0) {
        return ret;
    }

    /* Count sections */
    offset = sizeof(vm_state_header_t);
    while (offset + sizeof(vm_state_section_header_t) <= buf->len) {
        vm_state_section_header_t *sh =
            (vm_state_section_header_t *)(buf->data + offset);
        if (sh->type == VM_STATE_SECTION_END) {
            break;
        }
        section_count++;
        offset += sizeof(vm_state_section_header_t) + sh->length;
    }

    /* Compute checksum over all section data (after header) */
    checksum = crc32_compute(buf->data + sizeof(vm_state_header_t),
                             buf->len - sizeof(vm_state_header_t));

    /* Update header */
    header = (vm_state_header_t *)buf->data;
    header->total_size = buf->len;
    header->num_sections = section_count;
    header->checksum = checksum;

    printf("[MIGRATION] State serialized: %u sections, %u bytes, "
           "CRC32=0x%08X\n", section_count, buf->len, checksum);

    return 0;
}

/* ===========================================================================
 * Deserialization
 * ===========================================================================
 */

int vm_state_parse_header(const uint8_t *data, uint32_t len,
                          vm_state_header_t *header)
{
    if (!data || !header || len < sizeof(vm_state_header_t)) {
        return -EINVAL;
    }

    memcpy(header, data, sizeof(vm_state_header_t));

    if (header->magic != VM_STATE_MAGIC) {
        printf("[MIGRATION] Invalid state magic: 0x%08X (expected 0x%08X)\n",
               header->magic, VM_STATE_MAGIC);
        return -EPROTO;
    }

    if (header->version != VM_STATE_VERSION) {
        printf("[MIGRATION] Unsupported state version: %u (expected %u)\n",
               header->version, VM_STATE_VERSION);
        return -EPROTONOSUPPORT;
    }

    return 0;
}

int vm_state_next_section(const uint8_t *data, uint32_t len,
                          uint32_t *offset,
                          vm_state_section_header_t *section,
                          const uint8_t **payload)
{
    if (!data || !offset || !section) {
        return -EINVAL;
    }

    /* First call: skip header */
    if (*offset == 0) {
        *offset = sizeof(vm_state_header_t);
    }

    if (*offset + sizeof(vm_state_section_header_t) > len) {
        return -ENODATA;    /* No more sections */
    }

    memcpy(section, data + *offset, sizeof(vm_state_section_header_t));
    *offset += sizeof(vm_state_section_header_t);

    if (section->type == VM_STATE_SECTION_END) {
        return 0;   /* End marker — done */
    }

    if (*offset + section->length > len) {
        return -EPROTO;     /* Truncated section */
    }

    if (payload) {
        *payload = data + *offset;
    }
    *offset += section->length;

    return 1;   /* Section available */
}

int vm_state_validate(const uint8_t *data, uint32_t len)
{
    vm_state_header_t header;
    uint32_t computed_crc;
    int ret;

    ret = vm_state_parse_header(data, len, &header);
    if (ret < 0) {
        return ret;
    }

    if (header.total_size > len) {
        return -EPROTO;
    }

    computed_crc = crc32_compute(data + sizeof(vm_state_header_t),
                                 (uint32_t)header.total_size -
                                 sizeof(vm_state_header_t));

    if (computed_crc != header.checksum) {
        printf("[MIGRATION] Checksum mismatch: computed=0x%08X "
               "expected=0x%08X\n", computed_crc, header.checksum);
        return -EIO;
    }

    return 0;   /* Valid */
}
