/* ===========================================================================
 * QuantaVirt Hypervisor - xHCI (USB 3.0) Host Controller
 * File: devices/bus/usb/xhci.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * xHCI (Extensible Host Controller Interface) emulation for USB 3.0 support.
 *
 * xHCI Architecture:
 *   - Capability Registers: Read-only controller capabilities
 *   - Operational Registers: Runtime control/status
 *   - Runtime Registers: Per-interrupter status
 *   - Doorbell Registers: Transfer initiation
 *   - Device Context: Per-device state
 *   - Transfer Rings: Circular buffers of TRBs
 *
 * Key Features:
 *   - Unified support for USB 1.x, 2.0, and 3.0 devices
 *   - Multiple interrupters for MSI-X support
 *   - Streams for high-performance bulk transfers
 *   - 64-bit addressing support
 *
 * TRB (Transfer Request Block) Types:
 *   - Normal: Bulk/Interrupt data transfer
 *   - Setup/Data/Status: Control transfer stages
 *   - Link: Chain ring segments
 *   - Event: Completion notifications
 *   - Command: Host-to-controller commands
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/pci.h>
#include <quantavirt/usb.h>

/* Forward declarations for USB core functions (defined in usb_core.c) */
extern void usb_device_reset(usb_device_t *dev);
extern int usb_handle_control(usb_device_t *dev, usb_setup_packet_t *setup,
                              uint8_t *data, int *len);
extern usb_endpoint_t *usb_device_find_endpoint(usb_device_t *dev, uint8_t addr);
extern usb_bus_t *usb_bus_create(struct vm *vm, int num_ports);
extern void usb_bus_destroy(usb_bus_t *bus);

/* ===========================================================================
 * xHCI Constants
 * ===========================================================================
 */

/* PCI IDs */
#define XHCI_PCI_VENDOR_ID      0x1033  /* Renesas/NEC */
#define XHCI_PCI_DEVICE_ID      0x0194
#define XHCI_PCI_CLASS          0x0C    /* Serial Bus */
#define XHCI_PCI_SUBCLASS       0x03    /* USB */
#define XHCI_PCI_PROG_IF        0x30    /* xHCI */

/* Register space sizes */
#define XHCI_CAP_LENGTH         0x20
#define XHCI_OPER_LENGTH        0x400
#define XHCI_PORT_LENGTH        0x10
#define XHCI_RUNTIME_LENGTH     0x20
#define XHCI_DOORBELL_LENGTH    0x04

/* Maximum limits */
#define XHCI_MAX_SLOTS          64      /* Maximum device slots */
#define XHCI_MAX_PORTS          15      /* Maximum root hub ports */
#define XHCI_MAX_INTRS          8       /* Maximum interrupters */
#define XHCI_MAX_ENDPOINTS      31      /* Endpoints per device (EP0 + 30) */

/* Capability Register Offsets */
#define XHCI_CAP_CAPLENGTH      0x00    /* Capability Length */
#define XHCI_CAP_HCIVERSION     0x02    /* Interface Version */
#define XHCI_CAP_HCSPARAMS1     0x04    /* Structural Parameters 1 */
#define XHCI_CAP_HCSPARAMS2     0x08    /* Structural Parameters 2 */
#define XHCI_CAP_HCSPARAMS3     0x0C    /* Structural Parameters 3 */
#define XHCI_CAP_HCCPARAMS1     0x10    /* Capability Parameters 1 */
#define XHCI_CAP_DBOFF          0x14    /* Doorbell Offset */
#define XHCI_CAP_RTSOFF         0x18    /* Runtime Registers Offset */
#define XHCI_CAP_HCCPARAMS2     0x1C    /* Capability Parameters 2 */

/* Operational Register Offsets (from oper_base) */
#define XHCI_OPER_USBCMD        0x00    /* USB Command */
#define XHCI_OPER_USBSTS        0x04    /* USB Status */
#define XHCI_OPER_PAGESIZE      0x08    /* Page Size */
#define XHCI_OPER_DNCTRL        0x14    /* Device Notification Control */
#define XHCI_OPER_CRCR          0x18    /* Command Ring Control */
#define XHCI_OPER_DCBAAP        0x30    /* Device Context Base Address Array Pointer */
#define XHCI_OPER_CONFIG        0x38    /* Configure */

/* Port Register Offsets (from port_base, per port) */
#define XHCI_PORT_PORTSC        0x00    /* Port Status and Control */
#define XHCI_PORT_PORTPMSC      0x04    /* Port Power Management Status/Control */
#define XHCI_PORT_PORTLI        0x08    /* Port Link Info */
#define XHCI_PORT_PORTHLPMC     0x0C    /* Port Hardware LPM Control */

/* Runtime Register Offsets (from runtime_base) */
#define XHCI_RT_MFINDEX         0x00    /* Microframe Index */
#define XHCI_RT_IR0             0x20    /* Interrupter Register Set 0 */

/* Interrupter Register Offsets */
#define XHCI_IR_IMAN            0x00    /* Interrupter Management */
#define XHCI_IR_IMOD            0x04    /* Interrupter Moderation */
#define XHCI_IR_ERSTSZ          0x08    /* Event Ring Segment Table Size */
#define XHCI_IR_ERSTBA          0x10    /* Event Ring Segment Table Base Address */
#define XHCI_IR_ERDP            0x18    /* Event Ring Dequeue Pointer */

/* USBCMD bits */
#define XHCI_CMD_RUN            (1 << 0)    /* Run/Stop */
#define XHCI_CMD_HCRST          (1 << 1)    /* Host Controller Reset */
#define XHCI_CMD_INTE           (1 << 2)    /* Interrupter Enable */
#define XHCI_CMD_HSEE           (1 << 3)    /* Host System Error Enable */
#define XHCI_CMD_LHCRST         (1 << 7)    /* Light HC Reset */
#define XHCI_CMD_CSS            (1 << 8)    /* Controller Save State */
#define XHCI_CMD_CRS            (1 << 9)    /* Controller Restore State */
#define XHCI_CMD_EWE            (1 << 10)   /* Enable Wrap Event */

/* USBSTS bits */
#define XHCI_STS_HCH            (1 << 0)    /* HC Halted */
#define XHCI_STS_HSE            (1 << 2)    /* Host System Error */
#define XHCI_STS_EINT           (1 << 3)    /* Event Interrupt */
#define XHCI_STS_PCD            (1 << 4)    /* Port Change Detect */
#define XHCI_STS_SSS            (1 << 8)    /* Save State Status */
#define XHCI_STS_RSS            (1 << 9)    /* Restore State Status */
#define XHCI_STS_SRE            (1 << 10)   /* Save/Restore Error */
#define XHCI_STS_CNR            (1 << 11)   /* Controller Not Ready */
#define XHCI_STS_HCE            (1 << 12)   /* Host Controller Error */

/* PORTSC bits */
#define XHCI_PORTSC_CCS         (1 << 0)    /* Current Connect Status */
#define XHCI_PORTSC_PED         (1 << 1)    /* Port Enabled/Disabled */
#define XHCI_PORTSC_OCA         (1 << 3)    /* Over-current Active */
#define XHCI_PORTSC_PR          (1 << 4)    /* Port Reset */
#define XHCI_PORTSC_PLS_MASK    (0xF << 5)  /* Port Link State */
#define XHCI_PORTSC_PP          (1 << 9)    /* Port Power */
#define XHCI_PORTSC_SPEED_MASK  (0xF << 10) /* Port Speed */
#define XHCI_PORTSC_PIC_MASK    (3 << 14)   /* Port Indicator Control */
#define XHCI_PORTSC_LWS         (1 << 16)   /* Link State Write Strobe */
#define XHCI_PORTSC_CSC         (1 << 17)   /* Connect Status Change */
#define XHCI_PORTSC_PEC         (1 << 18)   /* Port Enabled Change */
#define XHCI_PORTSC_WRC         (1 << 19)   /* Warm Port Reset Change */
#define XHCI_PORTSC_OCC         (1 << 20)   /* Over-current Change */
#define XHCI_PORTSC_PRC         (1 << 21)   /* Port Reset Change */
#define XHCI_PORTSC_PLC         (1 << 22)   /* Port Link State Change */
#define XHCI_PORTSC_CEC         (1 << 23)   /* Port Config Error Change */
#define XHCI_PORTSC_WCE         (1 << 25)   /* Wake on Connect Enable */
#define XHCI_PORTSC_WDE         (1 << 26)   /* Wake on Disconnect Enable */
#define XHCI_PORTSC_WOE         (1 << 27)   /* Wake on Over-current Enable */
#define XHCI_PORTSC_DR          (1 << 30)   /* Device Removable */
#define XHCI_PORTSC_WPR         (1 << 31)   /* Warm Port Reset */

/* Port Link States */
#define XHCI_PLS_U0             0           /* USB 3: Link On */
#define XHCI_PLS_U1             1           /* USB 3: Standby 1 */
#define XHCI_PLS_U2             2           /* USB 3: Standby 2 */
#define XHCI_PLS_U3             3           /* Suspended */
#define XHCI_PLS_DISABLED       4           /* Disabled */
#define XHCI_PLS_RXDETECT       5           /* RxDetect */
#define XHCI_PLS_INACTIVE       6           /* Inactive */
#define XHCI_PLS_POLLING        7           /* Polling */
#define XHCI_PLS_RECOVERY       8           /* Recovery */
#define XHCI_PLS_HOTRESET       9           /* Hot Reset */
#define XHCI_PLS_COMPLIANCE     10          /* Compliance Mode */
#define XHCI_PLS_LOOPBACK       11          /* Test Loopback */
#define XHCI_PLS_RESUME         15          /* Resume */

/* Port Speeds */
#define XHCI_SPEED_FULL         1           /* Full Speed (12 Mbps) */
#define XHCI_SPEED_LOW          2           /* Low Speed (1.5 Mbps) */
#define XHCI_SPEED_HIGH         3           /* High Speed (480 Mbps) */
#define XHCI_SPEED_SUPER        4           /* Super Speed (5 Gbps) */
#define XHCI_SPEED_SUPER_PLUS   5           /* Super Speed+ (10+ Gbps) */

/* TRB Types */
#define TRB_TYPE_NORMAL         1
#define TRB_TYPE_SETUP          2
#define TRB_TYPE_DATA           3
#define TRB_TYPE_STATUS         4
#define TRB_TYPE_ISOCH          5
#define TRB_TYPE_LINK           6
#define TRB_TYPE_EVENT_DATA     7
#define TRB_TYPE_NOOP           8
#define TRB_TYPE_ENABLE_SLOT    9
#define TRB_TYPE_DISABLE_SLOT   10
#define TRB_TYPE_ADDRESS_DEV    11
#define TRB_TYPE_CONFIG_EP      12
#define TRB_TYPE_EVAL_CTX       13
#define TRB_TYPE_RESET_EP       14
#define TRB_TYPE_STOP_EP        15
#define TRB_TYPE_SET_TR_DEQUEUE 16
#define TRB_TYPE_RESET_DEV      17
#define TRB_TYPE_FORCE_EVENT    18
#define TRB_TYPE_NEGOTIATE_BW   19
#define TRB_TYPE_SET_LAT_TOL    20
#define TRB_TYPE_GET_PORT_BW    21
#define TRB_TYPE_FORCE_HEADER   22
#define TRB_TYPE_NOOP_CMD       23

/* Event TRB Types */
#define TRB_TYPE_TRANSFER       32
#define TRB_TYPE_CMD_COMPLETION 33
#define TRB_TYPE_PORT_STATUS    34
#define TRB_TYPE_BW_REQUEST     35
#define TRB_TYPE_DOORBELL       36
#define TRB_TYPE_HOST_CTRL      37
#define TRB_TYPE_DEV_NOTIFY     38
#define TRB_TYPE_MFINDEX_WRAP   39

/* TRB Completion Codes */
#define TRB_CC_INVALID          0
#define TRB_CC_SUCCESS          1
#define TRB_CC_DATA_BUF_ERR     2
#define TRB_CC_BABBLE           3
#define TRB_CC_USB_TRANS_ERR    4
#define TRB_CC_TRB_ERROR        5
#define TRB_CC_STALL            6
#define TRB_CC_RESOURCE_ERR     7
#define TRB_CC_BANDWIDTH_ERR    8
#define TRB_CC_NO_SLOTS         9
#define TRB_CC_INVALID_STREAM   10
#define TRB_CC_SLOT_NOT_ENABLED 11
#define TRB_CC_EP_NOT_ENABLED   12
#define TRB_CC_SHORT_PACKET     13
#define TRB_CC_RING_UNDERRUN    14
#define TRB_CC_RING_OVERRUN     15
#define TRB_CC_VF_EVENT_FULL    16
#define TRB_CC_PARAMETER_ERR    17
#define TRB_CC_BW_OVERRUN       18
#define TRB_CC_CTX_STATE_ERR    19
#define TRB_CC_NO_PING_RESP     20
#define TRB_CC_EVENT_RING_FULL  21
#define TRB_CC_INCOMP_DEV       22
#define TRB_CC_MISSED_SERVICE   23
#define TRB_CC_CMD_RING_STOPPED 24
#define TRB_CC_CMD_ABORTED      25
#define TRB_CC_STOPPED          26
#define TRB_CC_STOPPED_LENGTH   27
#define TRB_CC_STOPPED_SHORT    28
#define TRB_CC_MAX_EXIT_LAT     29
#define TRB_CC_ISOCH_BUF_OVER   31
#define TRB_CC_EVENT_LOST       32
#define TRB_CC_UNDEFINED_ERR    33
#define TRB_CC_INVALID_STREAM_ID 34
#define TRB_CC_SEC_BW_ERR       35
#define TRB_CC_SPLIT_TRANS_ERR  36

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Transfer Request Block (TRB) */
typedef struct xhci_trb {
    uint64_t    parameter;
    uint32_t    status;
    uint32_t    control;
} __attribute__((packed)) xhci_trb_t;

/* TRB field macros */
#define TRB_TYPE(trb)           (((trb)->control >> 10) & 0x3F)
#define TRB_CYCLE(trb)          ((trb)->control & 1)
#define TRB_SET_TYPE(type)      ((type) << 10)
#define TRB_SET_SLOT(slot)      ((slot) << 24)
#define TRB_SET_EP(ep)          ((ep) << 16)
#define TRB_SLOT(trb)           (((trb)->control >> 24) & 0xFF)
#define TRB_EP(trb)             (((trb)->control >> 16) & 0x1F)

/* Event Ring Segment Table Entry */
typedef struct xhci_erst_entry {
    uint64_t    addr;
    uint32_t    size;
    uint32_t    reserved;
} __attribute__((packed)) xhci_erst_entry_t;

/* Slot Context */
typedef struct xhci_slot_ctx {
    uint32_t    info1;
    uint32_t    info2;
    uint32_t    tt_info;
    uint32_t    state;
    uint32_t    reserved[4];
} __attribute__((packed)) xhci_slot_ctx_t;

/* Endpoint Context */
typedef struct xhci_ep_ctx {
    uint32_t    info1;
    uint32_t    info2;
    uint64_t    tr_dequeue;
    uint32_t    tx_info;
    uint32_t    reserved[3];
} __attribute__((packed)) xhci_ep_ctx_t;

/* Input Control Context */
typedef struct xhci_input_ctrl_ctx {
    uint32_t    drop_flags;
    uint32_t    add_flags;
    uint32_t    reserved[6];
} __attribute__((packed)) xhci_input_ctrl_ctx_t;

/* ===========================================================================
 * xHCI Slot State
 * ===========================================================================
 */

typedef struct xhci_slot {
    bool            enabled;
    bool            addressed;
    usb_device_t    *udev;
    
    /* Device Context */
    uint64_t        ctx_addr;           /* Device context address */
    xhci_slot_ctx_t slot_ctx;
    xhci_ep_ctx_t   ep_ctx[31];
    
    /* Endpoint state */
    struct {
        bool        enabled;
        uint64_t    ring_addr;          /* Transfer ring address */
        uint64_t    ring_dequeue;       /* Dequeue pointer */
        bool        ring_ccs;           /* Consumer cycle state */
        uint8_t     state;              /* EP_STATE_* */
    } eps[31];
    
} xhci_slot_t;

/* ===========================================================================
 * xHCI Interrupter State
 * ===========================================================================
 */

typedef struct xhci_interrupter {
    /* Registers */
    uint32_t        iman;               /* Interrupter Management */
    uint32_t        imod;               /* Interrupter Moderation */
    uint32_t        erstsz;             /* Event Ring Segment Table Size */
    uint64_t        erstba;             /* Event Ring Segment Table Base */
    uint64_t        erdp;               /* Event Ring Dequeue Pointer */
    
    /* Event ring state */
    uint64_t        er_addr;            /* Current segment address */
    uint32_t        er_size;            /* Current segment size */
    uint32_t        er_index;           /* Position in segment */
    bool            er_ccs;             /* Producer cycle state */
    uint32_t        er_seg;             /* Current segment index */
    
    /* MSI-X vector */
    int             vector;
    
} xhci_interrupter_t;

/* ===========================================================================
 * xHCI Controller State
 * ===========================================================================
 */

typedef struct xhci_state {
    /* PCI device */
    pci_device_t    *pci_dev;
    
    /* USB bus */
    usb_bus_t       *bus;
    
    /* Configuration */
    uint32_t        num_slots;
    int             num_ports;
    int             num_intrs;
    
    /* Register space layout */
    uint32_t        cap_length;
    uint32_t        oper_offset;
    uint32_t        runtime_offset;
    uint32_t        doorbell_offset;
    uint32_t        port_offset;
    
    /* Capability registers (read-only) */
    uint32_t        hcsparams1;
    uint32_t        hcsparams2;
    uint32_t        hcsparams3;
    uint32_t        hccparams1;
    uint32_t        hccparams2;
    
    /* Operational registers */
    uint32_t        usbcmd;
    uint32_t        usbsts;
    uint32_t        pagesize;
    uint32_t        dnctrl;
    uint64_t        crcr;
    uint64_t        dcbaap;
    uint32_t        config;
    
    /* Port registers */
    uint32_t        portsc[XHCI_MAX_PORTS];
    uint32_t        portpmsc[XHCI_MAX_PORTS];
    uint32_t        portli[XHCI_MAX_PORTS];
    
    /* Runtime registers */
    uint32_t        mfindex;
    xhci_interrupter_t intrs[XHCI_MAX_INTRS];
    
    /* Command ring */
    uint64_t        cmd_ring_addr;
    uint64_t        cmd_ring_dequeue;
    bool            cmd_ring_ccs;       /* Consumer cycle state */
    bool            cmd_ring_running;
    
    /* Slots */
    xhci_slot_t     slots[XHCI_MAX_SLOTS + 1];
    
    /* State */
    bool            running;
    bool            halted;
    
    /* Timer for microframe index */
    void            *mfindex_timer;
    
    /* Statistics */
    uint64_t        commands;
    uint64_t        transfers;
    uint64_t        events;
    
} xhci_state_t;

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

static void xhci_port_write(xhci_state_t *xhci, int port, int reg, uint32_t val);
static void xhci_init_event_ring(xhci_state_t *xhci, int intr);
static void xhci_process_transfer_ring(xhci_state_t *xhci, int slot, int ep);
static void xhci_process_transfer(xhci_state_t *xhci, int slot, int ep,
                                   xhci_trb_t *trb, uint64_t addr);
void xhci_reset(xhci_state_t *xhci);

/* ===========================================================================
 * Register Access Helpers
 * ===========================================================================
 */

static inline uint32_t xhci_port_offset(xhci_state_t *xhci, int port)
{
    return xhci->port_offset + (port * XHCI_PORT_LENGTH);
}

static inline uint32_t xhci_intr_offset(xhci_state_t *xhci, int intr)
{
    return xhci->runtime_offset + XHCI_RT_IR0 + (intr * 0x20);
}

/* ===========================================================================
 * Event Ring Management
 * ===========================================================================
 */

/**
 * Write event TRB to event ring
 */
static int xhci_write_event(xhci_state_t *xhci, int intr, xhci_trb_t *event)
{
    xhci_interrupter_t *ir = &xhci->intrs[intr];
    xhci_trb_t *trb;
    uint64_t addr;
    
    if (!ir->erstsz || !ir->erstba) {
        return -EINVAL;
    }
    
    /* Get current position */
    addr = ir->er_addr + (ir->er_index * sizeof(xhci_trb_t));
    
    /* Set cycle bit */
    event->control = (event->control & ~1) | (ir->er_ccs ? 1 : 0);
    
    /* Write TRB to guest memory */
    /* TODO: Proper guest memory access */
    trb = (xhci_trb_t *)(uintptr_t)addr;
    *trb = *event;
    
    xhci->events++;
    
    /* Advance position */
    ir->er_index++;
    if (ir->er_index >= ir->er_size) {
        /* Move to next segment or wrap */
        ir->er_index = 0;
        ir->er_seg++;
        
        if (ir->er_seg >= ir->erstsz) {
            /* Wrap to first segment, toggle cycle */
            ir->er_seg = 0;
            ir->er_ccs = !ir->er_ccs;
        }
        
        /* Read next segment address */
        xhci_erst_entry_t *erst = (xhci_erst_entry_t *)(uintptr_t)ir->erstba;
        ir->er_addr = erst[ir->er_seg].addr;
        ir->er_size = erst[ir->er_seg].size;
    }
    
    /* Set interrupt pending */
    xhci->usbsts |= XHCI_STS_EINT;
    ir->iman |= (1 << 0);  /* IP bit */
    
    /* Deliver interrupt if enabled */
    if ((xhci->usbcmd & XHCI_CMD_INTE) && (ir->iman & (1 << 1))) {
        /* TODO: Deliver MSI/MSI-X interrupt */
        if (xhci->pci_dev->msix && xhci->pci_dev->msix->enabled) {
            pci_msix_deliver(xhci->pci_dev, ir->vector);
        } else if (xhci->pci_dev->msi && xhci->pci_dev->msi->enabled) {
            pci_msi_deliver(xhci->pci_dev, 0);
        }
    }
    
    return 0;
}

/**
 * Post command completion event
 */
static void xhci_event_cmd_complete(xhci_state_t *xhci, uint64_t trb_addr,
                                    uint32_t slot, uint8_t code)
{
    xhci_trb_t event = {0};
    
    event.parameter = trb_addr;
    event.status = (code << 24);
    event.control = TRB_SET_TYPE(TRB_TYPE_CMD_COMPLETION) | TRB_SET_SLOT(slot);
    
    xhci_write_event(xhci, 0, &event);
}

/**
 * Post transfer event
 */
static void xhci_event_transfer(xhci_state_t *xhci, uint64_t trb_addr,
                                uint32_t slot, uint32_t ep,
                                uint32_t length, uint8_t code)
{
    xhci_trb_t event = {0};
    
    event.parameter = trb_addr;
    event.status = (code << 24) | length;
    event.control = TRB_SET_TYPE(TRB_TYPE_TRANSFER) | 
                    TRB_SET_SLOT(slot) | TRB_SET_EP(ep);
    
    xhci_write_event(xhci, 0, &event);
}

/**
 * Post port status change event
 */
static void xhci_event_port_status(xhci_state_t *xhci, int port)
{
    xhci_trb_t event = {0};
    
    event.parameter = ((uint64_t)port << 24);
    event.status = (TRB_CC_SUCCESS << 24);
    event.control = TRB_SET_TYPE(TRB_TYPE_PORT_STATUS);
    
    xhci_write_event(xhci, 0, &event);
}

/* ===========================================================================
 * Command Processing
 * ===========================================================================
 */

/**
 * Process Enable Slot command
 */
static void xhci_cmd_enable_slot(xhci_state_t *xhci, xhci_trb_t *trb,
                                 uint64_t trb_addr)
{
    int slot;
    
    /* Find free slot */
    for (slot = 1; slot <= (int)xhci->num_slots; slot++) {
        if (!xhci->slots[slot].enabled) {
            break;
        }
    }
    
    if (slot > (int)xhci->num_slots) {
        xhci_event_cmd_complete(xhci, trb_addr, 0, TRB_CC_NO_SLOTS);
        return;
    }
    
    xhci->slots[slot].enabled = true;
    pr_debug("xhci: Enabled slot %d\n", slot);
    
    xhci_event_cmd_complete(xhci, trb_addr, slot, TRB_CC_SUCCESS);
}

/**
 * Process Disable Slot command
 */
static void xhci_cmd_disable_slot(xhci_state_t *xhci, xhci_trb_t *trb,
                                  uint64_t trb_addr)
{
    int slot = TRB_SLOT(trb);
    
    if (slot < 1 || slot > (int)xhci->num_slots || !xhci->slots[slot].enabled) {
        xhci_event_cmd_complete(xhci, trb_addr, slot, TRB_CC_SLOT_NOT_ENABLED);
        return;
    }
    
    /* Disable slot */
    xhci->slots[slot].enabled = false;
    xhci->slots[slot].addressed = false;
    
    pr_debug("xhci: Disabled slot %d\n", slot);
    
    xhci_event_cmd_complete(xhci, trb_addr, slot, TRB_CC_SUCCESS);
}

/**
 * Process Address Device command
 */
static void xhci_cmd_address_device(xhci_state_t *xhci, xhci_trb_t *trb,
                                    uint64_t trb_addr)
{
    int slot = TRB_SLOT(trb);
    uint64_t input_ctx = trb->parameter;
    xhci_slot_t *xs;
    
    if (slot < 1 || slot > (int)xhci->num_slots || !xhci->slots[slot].enabled) {
        xhci_event_cmd_complete(xhci, trb_addr, slot, TRB_CC_SLOT_NOT_ENABLED);
        return;
    }
    
    xs = &xhci->slots[slot];
    
    /* Read input context from guest memory */
    /* TODO: Proper guest memory access */
    xhci_input_ctrl_ctx_t *input_ctrl = (xhci_input_ctrl_ctx_t *)(uintptr_t)input_ctx;
    xhci_slot_ctx_t *input_slot = (xhci_slot_ctx_t *)(uintptr_t)(input_ctx + 0x20);
    xhci_ep_ctx_t *input_ep0 = (xhci_ep_ctx_t *)(uintptr_t)(input_ctx + 0x40);
    
    /* Copy slot context */
    xs->slot_ctx = *input_slot;
    
    /* Copy EP0 context */
    xs->ep_ctx[0] = *input_ep0;
    xs->eps[0].enabled = true;
    xs->eps[0].ring_addr = input_ep0->tr_dequeue & ~0xF;
    xs->eps[0].ring_dequeue = xs->eps[0].ring_addr;
    xs->eps[0].ring_ccs = input_ep0->tr_dequeue & 1;
    
    xs->addressed = true;
    
    /* Update output device context */
    if (xs->ctx_addr) {
        /* Write updated context to guest memory */
        xhci_slot_ctx_t *output_slot = (xhci_slot_ctx_t *)(uintptr_t)xs->ctx_addr;
        *output_slot = xs->slot_ctx;
        output_slot->state = (output_slot->state & ~0x1F) | 2;  /* Addressed state */
    }
    
    pr_debug("xhci: Addressed device in slot %d\n", slot);
    
    xhci_event_cmd_complete(xhci, trb_addr, slot, TRB_CC_SUCCESS);
}

/**
 * Process Configure Endpoint command
 */
static void xhci_cmd_config_ep(xhci_state_t *xhci, xhci_trb_t *trb,
                               uint64_t trb_addr)
{
    int slot = TRB_SLOT(trb);
    uint64_t input_ctx = trb->parameter;
    xhci_slot_t *xs;
    
    if (slot < 1 || slot > (int)xhci->num_slots || !xhci->slots[slot].enabled) {
        xhci_event_cmd_complete(xhci, trb_addr, slot, TRB_CC_SLOT_NOT_ENABLED);
        return;
    }
    
    xs = &xhci->slots[slot];
    
    /* Read input control context */
    xhci_input_ctrl_ctx_t *input_ctrl = (xhci_input_ctrl_ctx_t *)(uintptr_t)input_ctx;
    
    /* Process add/drop flags for each endpoint */
    for (int ep = 1; ep <= 30; ep++) {
        if (input_ctrl->drop_flags & (1 << (ep + 1))) {
            xs->eps[ep].enabled = false;
        }
        
        if (input_ctrl->add_flags & (1 << (ep + 1))) {
            xhci_ep_ctx_t *ep_ctx = (xhci_ep_ctx_t *)(uintptr_t)
                                    (input_ctx + 0x20 + (ep + 1) * 0x20);
            
            xs->ep_ctx[ep] = *ep_ctx;
            xs->eps[ep].enabled = true;
            xs->eps[ep].ring_addr = ep_ctx->tr_dequeue & ~0xF;
            xs->eps[ep].ring_dequeue = xs->eps[ep].ring_addr;
            xs->eps[ep].ring_ccs = ep_ctx->tr_dequeue & 1;
        }
    }
    
    pr_debug("xhci: Configured endpoints for slot %d\n", slot);
    
    xhci_event_cmd_complete(xhci, trb_addr, slot, TRB_CC_SUCCESS);
}

/**
 * Process Reset Endpoint command
 */
static void xhci_cmd_reset_ep(xhci_state_t *xhci, xhci_trb_t *trb,
                              uint64_t trb_addr)
{
    int slot = TRB_SLOT(trb);
    int ep = TRB_EP(trb);
    
    if (slot < 1 || slot > (int)xhci->num_slots || !xhci->slots[slot].enabled) {
        xhci_event_cmd_complete(xhci, trb_addr, slot, TRB_CC_SLOT_NOT_ENABLED);
        return;
    }
    
    if (ep >= 31 || !xhci->slots[slot].eps[ep].enabled) {
        xhci_event_cmd_complete(xhci, trb_addr, slot, TRB_CC_EP_NOT_ENABLED);
        return;
    }
    
    /* Reset endpoint state */
    xhci->slots[slot].eps[ep].state = 0;  /* Running */
    
    pr_debug("xhci: Reset endpoint %d on slot %d\n", ep, slot);
    
    xhci_event_cmd_complete(xhci, trb_addr, slot, TRB_CC_SUCCESS);
}

/**
 * Process a single command TRB
 */
static void xhci_process_command(xhci_state_t *xhci, xhci_trb_t *trb,
                                 uint64_t trb_addr)
{
    int type = TRB_TYPE(trb);
    
    xhci->commands++;
    
    switch (type) {
    case TRB_TYPE_ENABLE_SLOT:
        xhci_cmd_enable_slot(xhci, trb, trb_addr);
        break;
        
    case TRB_TYPE_DISABLE_SLOT:
        xhci_cmd_disable_slot(xhci, trb, trb_addr);
        break;
        
    case TRB_TYPE_ADDRESS_DEV:
        xhci_cmd_address_device(xhci, trb, trb_addr);
        break;
        
    case TRB_TYPE_CONFIG_EP:
        xhci_cmd_config_ep(xhci, trb, trb_addr);
        break;
        
    case TRB_TYPE_RESET_EP:
        xhci_cmd_reset_ep(xhci, trb, trb_addr);
        break;
        
    case TRB_TYPE_NOOP_CMD:
        xhci_event_cmd_complete(xhci, trb_addr, 0, TRB_CC_SUCCESS);
        break;
        
    default:
        pr_warn("xhci: Unknown command type %d\n", type);
        xhci_event_cmd_complete(xhci, trb_addr, 0, TRB_CC_TRB_ERROR);
        break;
    }
}

/**
 * Process command ring
 */
static void xhci_run_command_ring(xhci_state_t *xhci)
{
    xhci_trb_t *trb;
    uint64_t addr;
    int count = 0;
    
    if (!xhci->cmd_ring_running || !xhci->cmd_ring_addr) {
        return;
    }
    
    while (count++ < 256) {  /* Limit iterations */
        addr = xhci->cmd_ring_dequeue;
        
        /* Read TRB from guest memory */
        trb = (xhci_trb_t *)(uintptr_t)addr;
        
        /* Check cycle bit */
        if (TRB_CYCLE(trb) != xhci->cmd_ring_ccs) {
            break;  /* Ring is empty */
        }
        
        /* Handle Link TRB */
        if (TRB_TYPE(trb) == TRB_TYPE_LINK) {
            xhci->cmd_ring_dequeue = trb->parameter & ~0xF;
            if (trb->control & (1 << 1)) {  /* Toggle Cycle */
                xhci->cmd_ring_ccs = !xhci->cmd_ring_ccs;
            }
            continue;
        }
        
        /* Process command */
        xhci_process_command(xhci, trb, addr);
        
        /* Advance dequeue pointer */
        xhci->cmd_ring_dequeue += sizeof(xhci_trb_t);
    }
}

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

/**
 * Read capability register
 */
static uint32_t xhci_cap_read(xhci_state_t *xhci, uint32_t offset)
{
    switch (offset) {
    case XHCI_CAP_CAPLENGTH:
        return xhci->cap_length | (0x0100 << 16);  /* Version 1.0 */
        
    case XHCI_CAP_HCSPARAMS1:
        return xhci->hcsparams1;
        
    case XHCI_CAP_HCSPARAMS2:
        return xhci->hcsparams2;
        
    case XHCI_CAP_HCSPARAMS3:
        return xhci->hcsparams3;
        
    case XHCI_CAP_HCCPARAMS1:
        return xhci->hccparams1;
        
    case XHCI_CAP_DBOFF:
        return xhci->doorbell_offset;
        
    case XHCI_CAP_RTSOFF:
        return xhci->runtime_offset;
        
    case XHCI_CAP_HCCPARAMS2:
        return xhci->hccparams2;
        
    default:
        return 0;
    }
}

/**
 * Read operational register
 */
static uint32_t xhci_oper_read(xhci_state_t *xhci, uint32_t offset)
{
    switch (offset) {
    case XHCI_OPER_USBCMD:
        return xhci->usbcmd;
        
    case XHCI_OPER_USBSTS:
        return xhci->usbsts;
        
    case XHCI_OPER_PAGESIZE:
        return xhci->pagesize;
        
    case XHCI_OPER_DNCTRL:
        return xhci->dnctrl;
        
    case XHCI_OPER_CRCR:
        return xhci->crcr & 0xFFFFFFFF;
        
    case XHCI_OPER_CRCR + 4:
        return xhci->crcr >> 32;
        
    case XHCI_OPER_DCBAAP:
        return xhci->dcbaap & 0xFFFFFFFF;
        
    case XHCI_OPER_DCBAAP + 4:
        return xhci->dcbaap >> 32;
        
    case XHCI_OPER_CONFIG:
        return xhci->config;
        
    default:
        /* Check for port registers */
        if (offset >= 0x400) {
            int port = (offset - 0x400) / XHCI_PORT_LENGTH;
            int reg = (offset - 0x400) % XHCI_PORT_LENGTH;
            
            if (port < xhci->num_ports) {
                switch (reg) {
                case XHCI_PORT_PORTSC:
                    return xhci->portsc[port];
                case XHCI_PORT_PORTPMSC:
                    return xhci->portpmsc[port];
                case XHCI_PORT_PORTLI:
                    return xhci->portli[port];
                }
            }
        }
        return 0;
    }
}

/**
 * Write operational register
 */
static void xhci_oper_write(xhci_state_t *xhci, uint32_t offset, uint32_t val)
{
    switch (offset) {
    case XHCI_OPER_USBCMD:
        /* Handle Run/Stop */
        if ((val & XHCI_CMD_RUN) && !(xhci->usbcmd & XHCI_CMD_RUN)) {
            xhci->running = true;
            xhci->halted = false;
            xhci->usbsts &= ~XHCI_STS_HCH;
            pr_debug("xhci: Started\n");
        } else if (!(val & XHCI_CMD_RUN) && (xhci->usbcmd & XHCI_CMD_RUN)) {
            xhci->running = false;
            xhci->halted = true;
            xhci->usbsts |= XHCI_STS_HCH;
            pr_debug("xhci: Stopped\n");
        }
        
        /* Handle Host Controller Reset */
        if (val & XHCI_CMD_HCRST) {
            xhci_reset(xhci);
            return;
        }
        
        xhci->usbcmd = val & ~XHCI_CMD_HCRST;
        break;
        
    case XHCI_OPER_USBSTS:
        /* Write-1-to-clear bits */
        xhci->usbsts &= ~(val & (XHCI_STS_HSE | XHCI_STS_EINT | XHCI_STS_PCD |
                                  XHCI_STS_SRE));
        break;
        
    case XHCI_OPER_DNCTRL:
        xhci->dnctrl = val;
        break;
        
    case XHCI_OPER_CRCR:
        xhci->crcr = (xhci->crcr & 0xFFFFFFFF00000000ULL) | val;
        xhci->cmd_ring_addr = xhci->crcr & ~0x3F;
        xhci->cmd_ring_dequeue = xhci->cmd_ring_addr;
        xhci->cmd_ring_ccs = xhci->crcr & 1;
        xhci->cmd_ring_running = true;
        break;
        
    case XHCI_OPER_CRCR + 4:
        xhci->crcr = (xhci->crcr & 0xFFFFFFFF) | ((uint64_t)val << 32);
        xhci->cmd_ring_addr = xhci->crcr & ~0x3F;
        break;
        
    case XHCI_OPER_DCBAAP:
        xhci->dcbaap = (xhci->dcbaap & 0xFFFFFFFF00000000ULL) | val;
        break;
        
    case XHCI_OPER_DCBAAP + 4:
        xhci->dcbaap = (xhci->dcbaap & 0xFFFFFFFF) | ((uint64_t)val << 32);
        break;
        
    case XHCI_OPER_CONFIG:
        xhci->config = val & 0xFF;
        break;
        
    default:
        /* Check for port registers */
        if (offset >= 0x400) {
            int port = (offset - 0x400) / XHCI_PORT_LENGTH;
            int reg = (offset - 0x400) % XHCI_PORT_LENGTH;
            
            if (port < xhci->num_ports) {
                xhci_port_write(xhci, port, reg, val);
            }
        }
        break;
    }
}

/**
 * Write port register
 */
static void xhci_port_write(xhci_state_t *xhci, int port, int reg, uint32_t val)
{
    uint32_t old_portsc = xhci->portsc[port];
    
    switch (reg) {
    case XHCI_PORT_PORTSC:
        /* Write-1-to-clear bits */
        xhci->portsc[port] &= ~(val & (XHCI_PORTSC_CSC | XHCI_PORTSC_PEC |
                                        XHCI_PORTSC_WRC | XHCI_PORTSC_OCC |
                                        XHCI_PORTSC_PRC | XHCI_PORTSC_PLC |
                                        XHCI_PORTSC_CEC));
        
        /* Port Enabled - write 1 to disable */
        if (val & XHCI_PORTSC_PED) {
            xhci->portsc[port] &= ~XHCI_PORTSC_PED;
        }
        
        /* Port Power */
        if (val & XHCI_PORTSC_PP) {
            xhci->portsc[port] |= XHCI_PORTSC_PP;
        } else {
            xhci->portsc[port] &= ~XHCI_PORTSC_PP;
        }
        
        /* Port Reset */
        if ((val & XHCI_PORTSC_PR) && (xhci->portsc[port] & XHCI_PORTSC_CCS)) {
            /* Start port reset */
            xhci->portsc[port] |= XHCI_PORTSC_PR;
            
            /* Complete reset immediately */
            xhci->portsc[port] &= ~XHCI_PORTSC_PR;
            xhci->portsc[port] |= XHCI_PORTSC_PED | XHCI_PORTSC_PRC;
            
            /* Reset USB device */
            if (xhci->bus->ports[port].device) {
                usb_device_reset(xhci->bus->ports[port].device);
            }
            
            /* Post port status change event */
            xhci_event_port_status(xhci, port + 1);
        }
        
        /* Link State Write */
        if (val & XHCI_PORTSC_LWS) {
            uint32_t pls = (val & XHCI_PORTSC_PLS_MASK) >> 5;
            xhci->portsc[port] = (xhci->portsc[port] & ~XHCI_PORTSC_PLS_MASK) |
                                 (pls << 5);
        }
        break;
        
    case XHCI_PORT_PORTPMSC:
        xhci->portpmsc[port] = val;
        break;
    }
}

/**
 * Read runtime register
 */
static uint32_t xhci_runtime_read(xhci_state_t *xhci, uint32_t offset)
{
    if (offset == 0) {
        return xhci->mfindex;
    }
    
    /* Interrupter registers */
    if (offset >= XHCI_RT_IR0) {
        int intr = (offset - XHCI_RT_IR0) / 0x20;
        int reg = (offset - XHCI_RT_IR0) % 0x20;
        
        if (intr < xhci->num_intrs) {
            xhci_interrupter_t *ir = &xhci->intrs[intr];
            
            switch (reg) {
            case XHCI_IR_IMAN:
                return ir->iman;
            case XHCI_IR_IMOD:
                return ir->imod;
            case XHCI_IR_ERSTSZ:
                return ir->erstsz;
            case XHCI_IR_ERSTBA:
                return ir->erstba & 0xFFFFFFFF;
            case XHCI_IR_ERSTBA + 4:
                return ir->erstba >> 32;
            case XHCI_IR_ERDP:
                return ir->erdp & 0xFFFFFFFF;
            case XHCI_IR_ERDP + 4:
                return ir->erdp >> 32;
            }
        }
    }
    
    return 0;
}

/**
 * Write runtime register
 */
static void xhci_runtime_write(xhci_state_t *xhci, uint32_t offset, uint32_t val)
{
    if (offset >= XHCI_RT_IR0) {
        int intr = (offset - XHCI_RT_IR0) / 0x20;
        int reg = (offset - XHCI_RT_IR0) % 0x20;
        
        if (intr < xhci->num_intrs) {
            xhci_interrupter_t *ir = &xhci->intrs[intr];
            
            switch (reg) {
            case XHCI_IR_IMAN:
                /* Clear IP bit if written as 1 */
                if (val & 1) {
                    ir->iman &= ~1;
                }
                ir->iman = (ir->iman & 1) | (val & ~1);
                break;
                
            case XHCI_IR_IMOD:
                ir->imod = val;
                break;
                
            case XHCI_IR_ERSTSZ:
                ir->erstsz = val & 0xFFFF;
                break;
                
            case XHCI_IR_ERSTBA:
                ir->erstba = (ir->erstba & 0xFFFFFFFF00000000ULL) | (val & ~0x3F);
                xhci_init_event_ring(xhci, intr);
                break;
                
            case XHCI_IR_ERSTBA + 4:
                ir->erstba = (ir->erstba & 0xFFFFFFFF) | ((uint64_t)val << 32);
                break;
                
            case XHCI_IR_ERDP:
                ir->erdp = (ir->erdp & 0xFFFFFFFF00000000ULL) | (val & ~0xF);
                /* Clear EHB if written */
                if (val & (1 << 3)) {
                    ir->erdp &= ~(1 << 3);
                }
                break;
                
            case XHCI_IR_ERDP + 4:
                ir->erdp = (ir->erdp & 0xFFFFFFFF) | ((uint64_t)val << 32);
                break;
            }
        }
    }
}

/**
 * Initialize event ring for interrupter
 */
static void xhci_init_event_ring(xhci_state_t *xhci, int intr)
{
    xhci_interrupter_t *ir = &xhci->intrs[intr];
    
    if (!ir->erstsz || !ir->erstba) {
        return;
    }
    
    /* Read first segment */
    xhci_erst_entry_t *erst = (xhci_erst_entry_t *)(uintptr_t)ir->erstba;
    
    ir->er_addr = erst[0].addr;
    ir->er_size = erst[0].size;
    ir->er_index = 0;
    ir->er_seg = 0;
    ir->er_ccs = true;
    
    pr_debug("xhci: Initialized event ring %d: addr=0x%lx size=%d\n",
             intr, ir->er_addr, ir->er_size);
}

/**
 * Handle doorbell write
 */
static void xhci_doorbell_write(xhci_state_t *xhci, uint32_t slot, uint32_t val)
{
    if (slot == 0) {
        /* Host controller doorbell - run command ring */
        xhci_run_command_ring(xhci);
    } else if (slot <= xhci->num_slots && xhci->slots[slot].enabled) {
        /* Device slot doorbell - process transfer ring */
        int ep = val & 0xFF;
        
        if (ep < 31 && xhci->slots[slot].eps[ep].enabled) {
            xhci_process_transfer_ring(xhci, slot, ep);
        }
    }
}

/**
 * Process transfer ring for an endpoint
 */
static void xhci_process_transfer_ring(xhci_state_t *xhci, int slot, int ep)
{
    xhci_slot_t *xs = &xhci->slots[slot];
    xhci_trb_t *trb;
    uint64_t addr;
    int count = 0;
    
    while (count++ < 256) {
        addr = xs->eps[ep].ring_dequeue;
        
        /* Read TRB */
        trb = (xhci_trb_t *)(uintptr_t)addr;
        
        /* Check cycle bit */
        if (TRB_CYCLE(trb) != xs->eps[ep].ring_ccs) {
            break;
        }
        
        /* Handle Link TRB */
        if (TRB_TYPE(trb) == TRB_TYPE_LINK) {
            xs->eps[ep].ring_dequeue = trb->parameter & ~0xF;
            if (trb->control & (1 << 1)) {
                xs->eps[ep].ring_ccs = !xs->eps[ep].ring_ccs;
            }
            continue;
        }
        
        /* Process transfer TRB */
        xhci_process_transfer(xhci, slot, ep, trb, addr);
        
        xhci->transfers++;
        
        /* Advance dequeue */
        xs->eps[ep].ring_dequeue += sizeof(xhci_trb_t);
    }
}

/**
 * Process a single transfer TRB
 */
static void xhci_process_transfer(xhci_state_t *xhci, int slot, int ep,
                                  xhci_trb_t *trb, uint64_t trb_addr)
{
    xhci_slot_t *xs = &xhci->slots[slot];
    usb_device_t *udev = xs->udev;
    int type = TRB_TYPE(trb);
    int length = 0;
    int cc = TRB_CC_SUCCESS;
    
    if (!udev) {
        cc = TRB_CC_USB_TRANS_ERR;
        goto complete;
    }
    
    switch (type) {
    case TRB_TYPE_SETUP:
        /* Control transfer setup stage */
        memcpy(&udev->setup, (void *)(uintptr_t)trb->parameter, 8);
        udev->setup_state = 1;
        udev->setup_len = 0;
        break;
        
    case TRB_TYPE_DATA:
        /* Control transfer data stage */
        if (udev->setup_state == 1) {
            uint64_t buf_addr = trb->parameter;
            int buf_len = trb->status & 0x1FFFF;
            bool dir_in = (trb->control >> 16) & 1;
            
            if (dir_in) {
                /* IN data - device to host */
                length = buf_len;
                usb_handle_control(udev, &udev->setup, 
                                   (uint8_t *)(uintptr_t)buf_addr, &length);
            } else {
                /* OUT data - host to device */
                memcpy(udev->setup_buf, (void *)(uintptr_t)buf_addr, buf_len);
                udev->setup_len = buf_len;
            }
            udev->setup_state = 2;
        }
        break;
        
    case TRB_TYPE_STATUS:
        /* Control transfer status stage */
        if (udev->setup_state >= 1) {
            if (udev->setup_state == 1) {
                /* No data stage - handle request now */
                length = 0;
                int ret = usb_handle_control(udev, &udev->setup, 
                                             udev->setup_buf, &length);
                if (ret == USB_RET_STALL) {
                    cc = TRB_CC_STALL;
                }
            }
            udev->setup_state = 0;
        }
        break;
        
    case TRB_TYPE_NORMAL:
        /* Bulk/Interrupt transfer */
        {
            uint64_t buf_addr = trb->parameter;
            int buf_len = trb->status & 0x1FFFF;
            bool dir_in = (ep & 1);  /* Odd EPs are IN */
            
            usb_endpoint_t *usb_ep = usb_device_find_endpoint(udev, 
                dir_in ? (ep/2 | 0x80) : (ep/2));
            
            if (usb_ep && udev->ops && udev->ops->handle_data) {
                int ret = udev->ops->handle_data(udev, usb_ep,
                    (uint8_t *)(uintptr_t)buf_addr, buf_len, dir_in);
                if (ret < 0) {
                    cc = TRB_CC_STALL;
                } else {
                    length = ret;
                }
            } else {
                cc = TRB_CC_EP_NOT_ENABLED;
            }
        }
        break;
        
    default:
        cc = TRB_CC_TRB_ERROR;
        break;
    }
    
complete:
    /* Post completion event if IOC bit set */
    if (trb->control & (1 << 5)) {
        xhci_event_transfer(xhci, trb_addr, slot, ep, length, cc);
    }
}

/* ===========================================================================
 * MMIO Handler
 * ===========================================================================
 */

/**
 * Handle MMIO read
 */
static uint64_t xhci_mmio_read(pci_device_t *pci_dev, int bar,
                               uint64_t offset, int size)
{
    xhci_state_t *xhci = (xhci_state_t *)pci_dev->priv;
    uint32_t val = 0;
    
    if (offset < xhci->oper_offset) {
        /* Capability registers */
        val = xhci_cap_read(xhci, offset);
    } else if (offset < xhci->runtime_offset) {
        /* Operational registers */
        val = xhci_oper_read(xhci, offset - xhci->oper_offset);
    } else if (offset < xhci->doorbell_offset) {
        /* Runtime registers */
        val = xhci_runtime_read(xhci, offset - xhci->runtime_offset);
    } else {
        /* Doorbell registers - reads return 0 */
        val = 0;
    }
    
    return val;
}

/**
 * Handle MMIO write
 */
static void xhci_mmio_write(pci_device_t *pci_dev, int bar,
                            uint64_t offset, uint64_t val, int size)
{
    xhci_state_t *xhci = (xhci_state_t *)pci_dev->priv;
    
    if (offset < xhci->oper_offset) {
        /* Capability registers - read only */
    } else if (offset < xhci->runtime_offset) {
        /* Operational registers */
        xhci_oper_write(xhci, offset - xhci->oper_offset, val);
    } else if (offset < xhci->doorbell_offset) {
        /* Runtime registers */
        xhci_runtime_write(xhci, offset - xhci->runtime_offset, val);
    } else {
        /* Doorbell registers */
        int slot = (offset - xhci->doorbell_offset) / XHCI_DOORBELL_LENGTH;
        xhci_doorbell_write(xhci, slot, val);
    }
}

/* ===========================================================================
 * xHCI Reset and Initialization
 * ===========================================================================
 */

/**
 * Reset xHCI controller
 */
void xhci_reset(xhci_state_t *xhci)
{
    int i;
    
    pr_info("xhci: Controller reset\n");
    
    /* Reset operational registers */
    xhci->usbcmd = 0;
    xhci->usbsts = XHCI_STS_HCH;  /* Halted */
    xhci->dnctrl = 0;
    xhci->crcr = 0;
    xhci->dcbaap = 0;
    xhci->config = 0;
    
    xhci->running = false;
    xhci->halted = true;
    xhci->cmd_ring_running = false;
    
    /* Reset ports */
    for (i = 0; i < xhci->num_ports; i++) {
        xhci->portsc[i] = XHCI_PORTSC_PP;  /* Power only */
        xhci->portpmsc[i] = 0;
        xhci->portli[i] = 0;
        
        /* Check for connected device */
        if (xhci->bus->ports[i].device) {
            xhci->portsc[i] |= XHCI_PORTSC_CCS;
            
            /* Set speed */
            switch (xhci->bus->ports[i].device->speed) {
            case USB_SPEED_LOW:
                xhci->portsc[i] |= (XHCI_SPEED_LOW << 10);
                break;
            case USB_SPEED_FULL:
                xhci->portsc[i] |= (XHCI_SPEED_FULL << 10);
                break;
            case USB_SPEED_HIGH:
                xhci->portsc[i] |= (XHCI_SPEED_HIGH << 10);
                break;
            case USB_SPEED_SUPER:
                xhci->portsc[i] |= (XHCI_SPEED_SUPER << 10);
                break;
            }
        }
    }
    
    /* Reset interrupters */
    for (i = 0; i < xhci->num_intrs; i++) {
        memset(&xhci->intrs[i], 0, sizeof(xhci_interrupter_t));
    }
    
    /* Reset slots */
    for (i = 0; i <= (int)xhci->num_slots; i++) {
        memset(&xhci->slots[i], 0, sizeof(xhci_slot_t));
    }
    
    /* Reset microframe index */
    xhci->mfindex = 0;
}

/* ===========================================================================
 * PCI Device Operations
 * ===========================================================================
 */

static int xhci_pci_init(pci_device_t *dev);
static void xhci_pci_reset(pci_device_t *dev);
static void xhci_pci_destroy(pci_device_t *dev);

static const pci_device_ops_t xhci_pci_ops = {
    .init = xhci_pci_init,
    .reset = xhci_pci_reset,
    .destroy = xhci_pci_destroy,
    .bar_read = xhci_mmio_read,
    .bar_write = xhci_mmio_write,
};

static int xhci_pci_init(pci_device_t *dev)
{
    return 0;
}

static void xhci_pci_reset(pci_device_t *dev)
{
    xhci_state_t *xhci = (xhci_state_t *)dev->priv;
    if (xhci) {
        xhci_reset(xhci);
    }
}

static void xhci_pci_destroy(pci_device_t *dev)
{
    xhci_state_t *xhci = (xhci_state_t *)dev->priv;
    
    if (xhci) {
        if (xhci->bus) {
            usb_bus_destroy(xhci->bus);
        }
        kfree(xhci);
        dev->priv = NULL;
    }
}

/* ===========================================================================
 * USB Bus Callbacks
 * ===========================================================================
 */

static void xhci_port_status_changed(void *hc, int port)
{
    xhci_state_t *xhci = (xhci_state_t *)hc;
    
    if (port < 1 || port > xhci->num_ports) {
        return;
    }
    
    /* Update PORTSC and post event */
    xhci->usbsts |= XHCI_STS_PCD;
    xhci_event_port_status(xhci, port);
}

static void xhci_device_attached(void *hc, usb_device_t *dev)
{
    xhci_state_t *xhci = (xhci_state_t *)hc;
    int port;
    
    if (!dev->port) {
        return;
    }
    
    port = dev->port->index - 1;
    
    /* Update PORTSC */
    xhci->portsc[port] |= XHCI_PORTSC_CCS | XHCI_PORTSC_CSC;
    
    /* Set speed */
    xhci->portsc[port] &= ~XHCI_PORTSC_SPEED_MASK;
    switch (dev->speed) {
    case USB_SPEED_LOW:
        xhci->portsc[port] |= (XHCI_SPEED_LOW << 10);
        break;
    case USB_SPEED_FULL:
        xhci->portsc[port] |= (XHCI_SPEED_FULL << 10);
        break;
    case USB_SPEED_HIGH:
        xhci->portsc[port] |= (XHCI_SPEED_HIGH << 10);
        break;
    case USB_SPEED_SUPER:
        xhci->portsc[port] |= (XHCI_SPEED_SUPER << 10);
        break;
    }
}

static void xhci_device_detached(void *hc, usb_device_t *dev)
{
    xhci_state_t *xhci = (xhci_state_t *)hc;
    int port;
    
    if (!dev->port) {
        return;
    }
    
    port = dev->port->index - 1;
    
    /* Update PORTSC */
    xhci->portsc[port] &= ~(XHCI_PORTSC_CCS | XHCI_PORTSC_PED);
    xhci->portsc[port] |= XHCI_PORTSC_CSC;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Create xHCI controller
 */
pci_device_t *xhci_create(int num_ports)
{
    xhci_state_t *xhci;
    pci_device_t *pci_dev;
    uint32_t bar_size;
    
    if (num_ports < 1) {
        num_ports = 4;
    }
    if (num_ports > XHCI_MAX_PORTS) {
        num_ports = XHCI_MAX_PORTS;
    }
    
    xhci = kzalloc(sizeof(xhci_state_t), GFP_KERNEL);
    if (!xhci) {
        return NULL;
    }
    
    /* Create USB bus */
    xhci->bus = usb_bus_create(NULL, num_ports);
    if (!xhci->bus) {
        kfree(xhci);
        return NULL;
    }
    
    xhci->bus->hc = xhci;
    xhci->bus->hc_type = "xhci";
    xhci->bus->port_status_changed = xhci_port_status_changed;
    xhci->bus->device_attached = xhci_device_attached;
    xhci->bus->device_detached = xhci_device_detached;
    
    /* Configuration */
    xhci->num_slots = XHCI_MAX_SLOTS;
    xhci->num_ports = num_ports;
    xhci->num_intrs = XHCI_MAX_INTRS;
    
    /* Register layout */
    xhci->cap_length = 0x20;
    xhci->oper_offset = 0x20;
    xhci->runtime_offset = 0x440;
    xhci->doorbell_offset = 0x480;
    xhci->port_offset = 0x420;
    
    /* Calculate BAR size (round up to power of 2) */
    bar_size = xhci->doorbell_offset + (xhci->num_slots + 1) * 4;
    bar_size = 1 << (32 - __builtin_clz(bar_size - 1));
    if (bar_size < 0x1000) {
        bar_size = 0x1000;
    }
    
    /* Capability parameters */
    xhci->hcsparams1 = (xhci->num_ports << 24) |    /* Max ports */
                       (xhci->num_intrs << 8) |      /* Max interrupters */
                       xhci->num_slots;              /* Max slots */
    
    xhci->hcsparams2 = (4 << 0) |                    /* IST = 4 microframes */
                       (0 << 4) |                    /* ERST Max = 0 (no limit) */
                       (0 << 8) |                    /* Max scratchpad hi */
                       (1 << 26) |                   /* Scratchpad restore */
                       (0 << 27);                    /* Max scratchpad lo */
    
    xhci->hcsparams3 = (0 << 0) |                    /* U1 device exit latency */
                       (0 << 16);                    /* U2 device exit latency */
    
    xhci->hccparams1 = (1 << 0) |                    /* 64-bit addressing */
                       (0 << 1) |                    /* BW negotiation */
                       (0 << 2) |                    /* Context size (32 bytes) */
                       (0 << 3) |                    /* Port power control */
                       (1 << 4) |                    /* Port indicators */
                       (0 << 5) |                    /* Light HC reset */
                       (0 << 6) |                    /* Latency tolerance */
                       (0 << 7) |                    /* Secondary SID */
                       (0 << 8) |                    /* Parse all event data */
                       (0 << 9) |                    /* Short packet */
                       (0 << 10) |                   /* Stopped EDTLA */
                       (0 << 11) |                   /* Contiguous frame ID */
                       (0 << 12) |                   /* Max PSA size */
                       (0x20 << 16);                 /* xECP offset */
    
    xhci->hccparams2 = 0;
    xhci->pagesize = 1;                              /* 4KB pages */
    
    /* Create PCI device */
    pci_dev = pci_device_alloc("xhci", XHCI_PCI_VENDOR_ID, XHCI_PCI_DEVICE_ID,
                               XHCI_PCI_CLASS, XHCI_PCI_SUBCLASS, &xhci_pci_ops);
    if (!pci_dev) {
        usb_bus_destroy(xhci->bus);
        kfree(xhci);
        return NULL;
    }
    
    pci_dev->prog_if = XHCI_PCI_PROG_IF;
    pci_dev->priv = xhci;
    xhci->pci_dev = pci_dev;
    
    /* Setup BAR0 for MMIO */
    pci_bar_setup_mem(pci_dev, 0, bar_size, true, false);
    
    /* Add MSI-X capability */
    pci_add_msix_capability(pci_dev, xhci->num_intrs, 0, 0x2000, 0, 0x3000);
    
    /* Initial reset */
    xhci_reset(xhci);
    
    pr_info("xhci: Created xHCI controller with %d ports, %d slots\n",
            num_ports, xhci->num_slots);
    
    return pci_dev;
}

/**
 * Get USB bus from xHCI controller
 */
usb_bus_t *xhci_get_bus(pci_device_t *pci_dev)
{
    xhci_state_t *xhci;
    
    if (!pci_dev || !pci_dev->priv) {
        return NULL;
    }
    
    xhci = (xhci_state_t *)pci_dev->priv;
    return xhci->bus;
}

/**
 * Dump xHCI state
 */
void xhci_dump(pci_device_t *pci_dev)
{
    xhci_state_t *xhci;
    int i;
    
    if (!pci_dev || !pci_dev->priv) {
        return;
    }
    
    xhci = (xhci_state_t *)pci_dev->priv;
    
    pr_info("xHCI Controller State:\n");
    pr_info("  Running: %s  Halted: %s\n",
            xhci->running ? "yes" : "no",
            xhci->halted ? "yes" : "no");
    pr_info("  USBCMD: 0x%08x  USBSTS: 0x%08x\n",
            xhci->usbcmd, xhci->usbsts);
    pr_info("  DCBAAP: 0x%016lx  CRCR: 0x%016lx\n",
            xhci->dcbaap, xhci->crcr);
    pr_info("  Commands: %lu  Transfers: %lu  Events: %lu\n",
            xhci->commands, xhci->transfers, xhci->events);
    
    pr_info("  Ports:\n");
    for (i = 0; i < xhci->num_ports; i++) {
        pr_info("    Port %d: PORTSC=0x%08x\n", i + 1, xhci->portsc[i]);
    }
    
    pr_info("  Slots:\n");
    for (i = 1; i <= (int)xhci->num_slots; i++) {
        if (xhci->slots[i].enabled) {
            pr_info("    Slot %d: enabled=%d addressed=%d\n",
                    i, xhci->slots[i].enabled, xhci->slots[i].addressed);
        }
    }
}
