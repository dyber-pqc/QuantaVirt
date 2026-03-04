/* ===========================================================================
 * QuantaVirt Hypervisor - Device Model Header
 * File: hypervisor/include/quantavirt/device.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Device model type definitions and forward declarations.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_DEVICE_H
#define QUANTAVIRT_DEVICE_H

#include <quantavirt/types.h>
#include <quantavirt/spinlock.h>

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

struct vm;
struct device_model;
struct device;
struct pio_region;
struct mmio_region;

/* ===========================================================================
 * I/O Callback Function Types
 * ===========================================================================
 */

/* Port I/O (PIO) callback function types */
typedef uint32_t (*pio_read_fn)(void *opaque, uint16_t offset, int size);
typedef void (*pio_write_fn)(void *opaque, uint16_t offset, uint32_t val, int size);

/* Memory-Mapped I/O (MMIO) callback function types */
typedef uint64_t (*mmio_read_fn)(void *opaque, uint64_t offset, int size);
typedef void (*mmio_write_fn)(void *opaque, uint64_t offset, uint64_t val, int size);

/* ===========================================================================
 * Device Types
 * ===========================================================================
 */

typedef enum {
    DEVICE_TYPE_NONE = 0,
    DEVICE_TYPE_PCI,
    DEVICE_TYPE_ISA,
    DEVICE_TYPE_USB,
    DEVICE_TYPE_VIRTIO,
    DEVICE_TYPE_PLATFORM,
} device_type_t;

/* ===========================================================================
 * Device State
 * ===========================================================================
 */

typedef enum {
    DEVICE_STATE_UNINITIALIZED = 0,
    DEVICE_STATE_INITIALIZED,
    DEVICE_STATE_RUNNING,
    DEVICE_STATE_SUSPENDED,
    DEVICE_STATE_ERROR,
} device_state_t;

/* ===========================================================================
 * Device Operations
 * ===========================================================================
 */

typedef struct device_ops {
    int     (*init)(struct device *dev);
    void    (*reset)(struct device *dev);
    void    (*destroy)(struct device *dev);
    void    (*shutdown)(struct device *dev);
    int     (*suspend)(struct device *dev);
    int     (*resume)(struct device *dev);
    int     (*save_state)(struct device *dev, void *buf, size_t *len);
    int     (*load_state)(struct device *dev, const void *buf, size_t len);
} device_ops_t;

/* ===========================================================================
 * Device Structure
 * ===========================================================================
 */

typedef struct device {
    const char              *name;
    device_type_t           type;
    device_state_t          state;
    const device_ops_t      *ops;
    void                    *priv;          /* Device-specific data */
} device_t;

#endif /* QUANTAVIRT_DEVICE_H */
