/* ===========================================================================
 * QuantaVirt Hypervisor - IDE/ATA Controller Emulation
 * File: devices/storage/ide.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * IDE/ATA controller emulation for legacy PATA/IDE disk and CD-ROM devices.
 *
 * Features:
 *   - Dual-channel IDE controller (primary/secondary)
 *   - Two drives per channel (master/slave)
 *   - PIO data transfer modes (PIO 0-4)
 *   - DMA data transfer (single-word and multi-word)
 *   - ATA command set: IDENTIFY, READ, WRITE, FLUSH
 *   - ATAPI command set: IDENTIFY PACKET, PACKET (CD-ROM)
 *   - SCSI CDB: READ_10, READ_TOC, READ_CAPACITY, INQUIRY, etc.
 *   - 28-bit and 48-bit LBA addressing
 *   - Bus Master DMA (BMDMA) support
 *   - Standard ISA I/O port interface
 * ===========================================================================
 */

#include "backends/backend.h"
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/pci.h>
#include <quantavirt/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* PCI Configuration */
#define IDE_PCI_VENDOR 0x8086  /* Intel */
#define IDE_PCI_DEVICE 0x7010  /* PIIX3 IDE */
#define IDE_PCI_CLASS  0x010180 /* IDE controller, ISA compat, both channels */

/* Channel definitions */
#define IDE_NUM_CHANNELS 2
#define IDE_DRIVES_PER_CHANNEL 2
#define IDE_MAX_DRIVES (IDE_NUM_CHANNELS * IDE_DRIVES_PER_CHANNEL)

/* Channel indices */
#define IDE_PRIMARY   0
#define IDE_SECONDARY 1

/* Drive select */
#define IDE_MASTER 0
#define IDE_SLAVE  1

/* Standard I/O ports */
#define IDE_PRIMARY_BASE     0x1F0
#define IDE_PRIMARY_CTRL     0x3F6
#define IDE_SECONDARY_BASE   0x170
#define IDE_SECONDARY_CTRL   0x376

/* Command block registers (offsets from base) */
#define IDE_REG_DATA        0x00 /* Data (R/W) */
#define IDE_REG_ERROR       0x01 /* Error (R) / Features (W) */
#define IDE_REG_FEATURES    0x01 /* Features (W) */
#define IDE_REG_SECTOR_CNT  0x02 /* Sector Count (R/W) */
#define IDE_REG_LBA_LOW     0x03 /* LBA Low / Sector Number (R/W) */
#define IDE_REG_LBA_MID     0x04 /* LBA Mid / Cylinder Low (R/W) */
#define IDE_REG_LBA_HIGH    0x05 /* LBA High / Cylinder High (R/W) */
#define IDE_REG_DEVICE      0x06 /* Device/Head (R/W) */
#define IDE_REG_STATUS      0x07 /* Status (R) / Command (W) */
#define IDE_REG_COMMAND     0x07 /* Command (W) */

/* Control block register (offset from ctrl base) */
#define IDE_REG_ALT_STATUS  0x00 /* Alternate Status (R) / Device Control (W) */
#define IDE_REG_DEV_CTRL    0x00 /* Device Control (W) */

/* Bus Master DMA registers (offsets from BMDMA base) */
#define IDE_BMDMA_CMD       0x00 /* Command (R/W) */
#define IDE_BMDMA_STATUS    0x02 /* Status (R/W) */
#define IDE_BMDMA_PRDT_ADDR 0x04 /* PRD Table Address (R/W) */

/* Status register bits */
#define IDE_STATUS_BSY  (1 << 7) /* Busy */
#define IDE_STATUS_DRDY (1 << 6) /* Device Ready */
#define IDE_STATUS_DF   (1 << 5) /* Device Fault */
#define IDE_STATUS_DSC  (1 << 4) /* Device Seek Complete */
#define IDE_STATUS_DRQ  (1 << 3) /* Data Request */
#define IDE_STATUS_CORR (1 << 2) /* Corrected Data */
#define IDE_STATUS_IDX  (1 << 1) /* Index */
#define IDE_STATUS_ERR  (1 << 0) /* Error */

/* Error register bits */
#define IDE_ERROR_BBK   (1 << 7) /* Bad Block */
#define IDE_ERROR_UNC   (1 << 6) /* Uncorrectable Data */
#define IDE_ERROR_MC    (1 << 5) /* Media Changed */
#define IDE_ERROR_IDNF  (1 << 4) /* ID Not Found */
#define IDE_ERROR_MCR   (1 << 3) /* Media Change Request */
#define IDE_ERROR_ABRT  (1 << 2) /* Aborted Command */
#define IDE_ERROR_TK0NF (1 << 1) /* Track 0 Not Found */
#define IDE_ERROR_AMNF  (1 << 0) /* Address Mark Not Found */

/* Device/Head register bits */
#define IDE_DEV_LBA     (1 << 6) /* LBA mode */
#define IDE_DEV_DEV     (1 << 4) /* Device select (0=master, 1=slave) */
#define IDE_DEV_HEAD_MASK 0x0F   /* Head number (CHS) */
#define IDE_DEV_LBA_MASK  0x0F   /* LBA bits 24-27 */

/* Device Control register bits */
#define IDE_CTRL_SRST (1 << 2) /* Software Reset */
#define IDE_CTRL_NIEN (1 << 1) /* Interrupt Disable */

/* Bus Master DMA command register bits */
#define IDE_BMDMA_CMD_START    (1 << 0) /* Start/Stop */
#define IDE_BMDMA_CMD_WRITE    (1 << 3) /* Direction (0=read, 1=write) */

/* Bus Master DMA status register bits */
#define IDE_BMDMA_STATUS_ACTIVE  (1 << 0) /* Active */
#define IDE_BMDMA_STATUS_ERR     (1 << 1) /* Error */
#define IDE_BMDMA_STATUS_IRQ     (1 << 2) /* Interrupt */
#define IDE_BMDMA_STATUS_DMA0    (1 << 5) /* Drive 0 DMA capable */
#define IDE_BMDMA_STATUS_DMA1    (1 << 6) /* Drive 1 DMA capable */
#define IDE_BMDMA_STATUS_SIMPLEX (1 << 7) /* Simplex mode only */

/* ATA Commands */
#define ATA_CMD_NOP             0x00
#define ATA_CMD_DEVICE_RESET    0x08
#define ATA_CMD_READ_SECTORS    0x20 /* PIO 28-bit */
#define ATA_CMD_READ_SECTORS_EXT 0x24 /* PIO 48-bit */
#define ATA_CMD_READ_DMA        0xC8 /* DMA 28-bit */
#define ATA_CMD_READ_DMA_EXT    0x25 /* DMA 48-bit */
#define ATA_CMD_WRITE_SECTORS   0x30 /* PIO 28-bit */
#define ATA_CMD_WRITE_SECTORS_EXT 0x34 /* PIO 48-bit */
#define ATA_CMD_WRITE_DMA       0xCA /* DMA 28-bit */
#define ATA_CMD_WRITE_DMA_EXT   0x35 /* DMA 48-bit */
#define ATA_CMD_READ_VERIFY     0x40 /* Verify 28-bit */
#define ATA_CMD_READ_VERIFY_EXT 0x42 /* Verify 48-bit */
#define ATA_CMD_SEEK            0x70
#define ATA_CMD_EXECUTE_DIAG    0x90
#define ATA_CMD_INIT_DEV_PARAMS 0x91
#define ATA_CMD_SET_MULTIPLE    0xC6
#define ATA_CMD_READ_MULTIPLE   0xC4 /* PIO multiple 28-bit */
#define ATA_CMD_WRITE_MULTIPLE  0xC5 /* PIO multiple 28-bit */
#define ATA_CMD_FLUSH_CACHE     0xE7 /* Flush 28-bit */
#define ATA_CMD_FLUSH_CACHE_EXT 0xEA /* Flush 48-bit */
#define ATA_CMD_IDENTIFY        0xEC
#define ATA_CMD_SET_FEATURES    0xEF
#define ATA_CMD_STANDBY_IMM     0xE0
#define ATA_CMD_IDLE_IMM        0xE1
#define ATA_CMD_STANDBY         0xE2
#define ATA_CMD_IDLE            0xE3
#define ATA_CMD_CHECK_POWER     0xE5

/* ATAPI Commands */
#define ATA_CMD_IDENTIFY_PACKET 0xA1  /* ATAPI Identify */
#define ATA_CMD_PACKET          0xA0  /* ATAPI Packet Command */

/* ATAPI SCSI commands (in CDB) */
#define SCSI_CMD_TEST_UNIT_READY  0x00
#define SCSI_CMD_REQUEST_SENSE    0x03
#define SCSI_CMD_INQUIRY          0x12
#define SCSI_CMD_READ_CAPACITY    0x25
#define SCSI_CMD_READ_10          0x28
#define SCSI_CMD_READ_TOC         0x43
#define SCSI_CMD_GET_CONFIGURATION 0x46
#define SCSI_CMD_MODE_SENSE       0x5A

/* CD-ROM sector size */
#define CDROM_SECTOR_SIZE 2048

/* ATAPI transfer buffer — holds up to 32 CD-ROM sectors for READ_10 */
#define ATAPI_MAX_TRANSFER (CDROM_SECTOR_SIZE * 32)

/* Sector size */
#define IDE_SECTOR_SIZE 512

/* Maximum sectors per PIO transfer */
#define IDE_MAX_MULT_SECTORS 16

/* DMA Physical Region Descriptor */
typedef struct ide_prd {
    uint32_t addr;  /* Physical address */
    uint16_t count; /* Byte count (0 = 64KB) */
    uint16_t flags; /* Bit 15 = EOT (end of table) */
} __attribute__((packed)) ide_prd_t;

#define IDE_PRD_EOT (1 << 15)

/* PIO transfer buffer size */
#define IDE_PIO_BUF_SIZE (IDE_SECTOR_SIZE * IDE_MAX_MULT_SECTORS)

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* IDE drive state */
typedef struct ide_drive {
    /* Drive identity */
    bool present;
    int drive_num; /* 0=master, 1=slave */

    /* Identify data (512 bytes / 256 words) */
    uint16_t identify[256];

    /* Backend */
    blk_backend_t *backend;
    uint64_t total_sectors;

    /* Geometry (CHS) */
    uint16_t cylinders;
    uint8_t heads;
    uint8_t sectors_per_track;

    /* Multiple mode sector count */
    uint8_t mult_sectors;

    /* ATAPI/CD-ROM */
    bool is_atapi;              /* true for CD-ROM, false for HDD */
    uint8_t sense_key;          /* Last sense key */
    uint8_t asc;                /* Additional sense code */

    /* Statistics */
    uint64_t read_ops;
    uint64_t write_ops;
    uint64_t flush_ops;

} ide_drive_t;

/* IDE channel state */
typedef struct ide_channel {
    /* Channel identification */
    int channel_num; /* 0=primary, 1=secondary */
    uint16_t iobase; /* Command block I/O base */
    uint16_t ctlbase; /* Control block I/O base */

    /* Drives on this channel */
    ide_drive_t drives[IDE_DRIVES_PER_CHANNEL];
    int selected_drive; /* Currently selected drive (0 or 1) */

    /* ATA task file registers */
    uint8_t error;        /* Error (R) */
    uint8_t features;     /* Features (W) */
    uint8_t sector_count; /* Sector Count */
    uint8_t lba_low;      /* LBA Low */
    uint8_t lba_mid;      /* LBA Mid */
    uint8_t lba_high;     /* LBA High */
    uint8_t device;       /* Device/Head */
    uint8_t status;       /* Status */
    uint8_t command;      /* Last command */

    /* HOB (High Order Byte) registers for 48-bit LBA */
    uint8_t hob_sector_count;
    uint8_t hob_lba_low;
    uint8_t hob_lba_mid;
    uint8_t hob_lba_high;
    bool hob_latch; /* Toggles on each write to select HOB */

    /* Device control */
    uint8_t dev_ctrl;

    /* PIO data transfer state */
    uint8_t pio_buf[IDE_PIO_BUF_SIZE];
    int pio_buf_size;   /* Total valid bytes in buffer */
    int pio_buf_offset; /* Current read/write offset */
    bool pio_direction; /* 0=read (device->host), 1=write (host->device) */

    /* DMA state */
    bool dma_active;
    uint64_t dma_lba;     /* LBA for DMA transfer */
    uint32_t dma_sectors; /* Sectors remaining */
    bool dma_write;       /* DMA direction */

    /* Bus Master DMA registers */
    uint8_t bmdma_cmd;
    uint8_t bmdma_status;
    uint32_t bmdma_prdt_addr;

    /* ATAPI packet state */
    uint8_t packet_buf[12];      /* ATAPI command packet (CDB) */
    int packet_buf_offset;       /* Bytes received into packet_buf */
    bool awaiting_packet;        /* Waiting for 12-byte CDB from data port */

    /* ATAPI data transfer buffer (larger than PIO for CD-ROM sectors) */
    uint8_t *atapi_buf;          /* Dynamically allocated or NULL */
    int atapi_buf_size;          /* Total valid bytes */
    int atapi_buf_offset;        /* Current read offset */
    bool atapi_transfer_active;  /* ATAPI data transfer in progress */

    /* Pending interrupt */
    bool irq_pending;

} ide_channel_t;

/* IDE controller state */
typedef struct ide_state {
    /* PCI device */
    pci_device_t *pci_dev;

    /* Channels */
    ide_channel_t channels[IDE_NUM_CHANNELS];

    /* Interrupt callback */
    void (*irq_cb)(void *opaque, int channel, int level);
    void *irq_opaque;

    /* Memory access callbacks (for DMA) */
    int (*mem_read)(void *opaque, uint64_t addr, void *buf, size_t len);
    int (*mem_write)(void *opaque, uint64_t addr, const void *buf, size_t len);
    void *mem_opaque;

    /* Bus Master DMA base address */
    uint16_t bmdma_base;

} ide_state_t;

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

/* Forward declaration for ATAPI packet processing (called from PIO write) */
static void ide_atapi_process_packet(ide_state_t *s, ide_channel_t *ch);

static ide_drive_t *ide_get_selected_drive(ide_channel_t *ch) {
    return &ch->drives[ch->selected_drive];
}

static void ide_raise_irq(ide_state_t *s, ide_channel_t *ch) {
    if (!(ch->dev_ctrl & IDE_CTRL_NIEN)) {
        ch->irq_pending = true;
        ch->bmdma_status |= IDE_BMDMA_STATUS_IRQ;
        if (s->irq_cb) {
            s->irq_cb(s->irq_opaque, ch->channel_num, 1);
        }
    }
}

static void ide_lower_irq(ide_state_t *s, ide_channel_t *ch) {
    if (ch->irq_pending) {
        ch->irq_pending = false;
        if (s->irq_cb) {
            s->irq_cb(s->irq_opaque, ch->channel_num, 0);
        }
    }
}

static void ide_set_error(ide_channel_t *ch, uint8_t error) {
    ch->error = error;
    ch->status = IDE_STATUS_DRDY | IDE_STATUS_ERR;
}

static void ide_set_ready(ide_channel_t *ch) {
    ch->status = IDE_STATUS_DRDY | IDE_STATUS_DSC;
    ch->error = 0;
}

static uint64_t ide_get_lba28(ide_channel_t *ch) {
    return (uint64_t)(ch->device & IDE_DEV_LBA_MASK) << 24 |
           (uint64_t)ch->lba_high << 16 |
           (uint64_t)ch->lba_mid << 8 |
           (uint64_t)ch->lba_low;
}

static uint32_t ide_get_sector_count28(ide_channel_t *ch) {
    return ch->sector_count == 0 ? 256 : ch->sector_count;
}

static uint64_t ide_get_lba48(ide_channel_t *ch) {
    return (uint64_t)ch->hob_lba_high << 40 |
           (uint64_t)ch->hob_lba_mid << 32 |
           (uint64_t)ch->hob_lba_low << 24 |
           (uint64_t)ch->lba_high << 16 |
           (uint64_t)ch->lba_mid << 8 |
           (uint64_t)ch->lba_low;
}

static uint32_t ide_get_sector_count48(ide_channel_t *ch) {
    uint32_t count = (ch->hob_sector_count << 8) | ch->sector_count;
    return count == 0 ? 65536 : count;
}

/* ===========================================================================
 * Identify Device
 * ===========================================================================
 */

static void ide_build_identify(ide_drive_t *drive) {
    uint16_t *p = drive->identify;
    uint64_t sectors = drive->total_sectors;

    memset(p, 0, 512);

    /* Word 0: General configuration */
    p[0] = 0x0040; /* Fixed drive, hard-sectored */

    /* Word 1: Number of cylinders */
    p[1] = drive->cylinders;

    /* Word 3: Number of heads */
    p[3] = drive->heads;

    /* Word 6: Sectors per track */
    p[6] = drive->sectors_per_track;

    /* Words 10-19: Serial number (20 ASCII bytes) */
    memcpy(&p[10], "QV00000001          ", 20);

    /* Word 22: Obsolete */
    p[22] = 4; /* ECC bytes */

    /* Words 23-26: Firmware revision (8 ASCII bytes) */
    memcpy(&p[23], "1.0     ", 8);

    /* Words 27-46: Model number (40 ASCII bytes) */
    memcpy(&p[27], "QuantaVirt IDE Disk                     ", 40);

    /* Word 47: Max sectors per READ/WRITE MULTIPLE */
    p[47] = 0x8000 | IDE_MAX_MULT_SECTORS;

    /* Word 49: Capabilities */
    p[49] = (1 << 9) | /* LBA supported */
            (1 << 8);  /* DMA supported */

    /* Word 50: Capabilities */
    p[50] = 0x4000;

    /* Word 51: PIO timing */
    p[51] = 0x0200; /* PIO mode 2 */

    /* Word 53: Fields validity */
    p[53] = 0x0007; /* Words 54-58, 64-70, 88 valid */

    /* Words 54-56: Current CHS values */
    p[54] = drive->cylinders;
    p[55] = drive->heads;
    p[56] = drive->sectors_per_track;

    /* Words 57-58: Current capacity in sectors (CHS) */
    uint32_t chs_capacity = drive->cylinders * drive->heads *
                            drive->sectors_per_track;
    p[57] = chs_capacity & 0xFFFF;
    p[58] = (chs_capacity >> 16) & 0xFFFF;

    /* Word 59: Multiple sector setting */
    if (drive->mult_sectors) {
        p[59] = 0x0100 | drive->mult_sectors;
    }

    /* Words 60-61: Total addressable sectors (28-bit LBA) */
    uint32_t sectors28 = sectors > 0x0FFFFFFF ? 0x0FFFFFFF : (uint32_t)sectors;
    p[60] = sectors28 & 0xFFFF;
    p[61] = (sectors28 >> 16) & 0xFFFF;

    /* Word 63: Multiword DMA modes */
    p[63] = 0x0007; /* MDMA 0-2 supported */

    /* Word 64: Advanced PIO modes supported */
    p[64] = 0x0003; /* PIO modes 3-4 */

    /* Word 65: Minimum MDMA transfer time */
    p[65] = 120;

    /* Word 66: Recommended MDMA transfer time */
    p[66] = 120;

    /* Word 67: Minimum PIO transfer time (no IORDY) */
    p[67] = 240;

    /* Word 68: Minimum PIO transfer time (IORDY) */
    p[68] = 120;

    /* Word 80: ATA/ATAPI version */
    p[80] = 0x00F0; /* ATA-4 through ATA-7 */

    /* Word 81: Minor version */
    p[81] = 0x0019;

    /* Word 82: Command set supported (1) */
    p[82] = (1 << 14) | /* NOP supported */
            (1 << 5)  | /* Write cache */
            (1 << 0);   /* SMART */

    /* Word 83: Command set supported (2) */
    p[83] = (1 << 14) | /* Must be set */
            (1 << 13) | /* Flush cache ext */
            (1 << 12) | /* Flush cache */
            (1 << 10);  /* 48-bit LBA */

    /* Word 84: Command set supported (3) */
    p[84] = (1 << 14);

    /* Word 85: Command set enabled (1) */
    p[85] = p[82];

    /* Word 86: Command set enabled (2) */
    p[86] = p[83];

    /* Word 87: Command set enabled (3) */
    p[87] = (1 << 14);

    /* Word 88: Ultra DMA modes */
    p[88] = 0x007F; /* UDMA 0-6 supported */

    /* Words 100-103: Total addressable sectors (48-bit LBA) */
    p[100] = sectors & 0xFFFF;
    p[101] = (sectors >> 16) & 0xFFFF;
    p[102] = (sectors >> 32) & 0xFFFF;
    p[103] = (sectors >> 48) & 0xFFFF;
}

/* ===========================================================================
 * PIO Data Transfer
 * ===========================================================================
 */

static void ide_pio_start_read(ide_state_t *s, ide_channel_t *ch,
                               const void *data, int size) {
    if (size > IDE_PIO_BUF_SIZE) {
        size = IDE_PIO_BUF_SIZE;
    }
    memcpy(ch->pio_buf, data, size);
    ch->pio_buf_size = size;
    ch->pio_buf_offset = 0;
    ch->pio_direction = false; /* device -> host */
    ch->status = IDE_STATUS_DRDY | IDE_STATUS_DSC | IDE_STATUS_DRQ;
    ide_raise_irq(s, ch);
}

static void ide_pio_start_write(ide_state_t *s, ide_channel_t *ch, int size) {
    if (size > IDE_PIO_BUF_SIZE) {
        size = IDE_PIO_BUF_SIZE;
    }
    ch->pio_buf_size = size;
    ch->pio_buf_offset = 0;
    ch->pio_direction = true; /* host -> device */
    ch->status = IDE_STATUS_DRDY | IDE_STATUS_DSC | IDE_STATUS_DRQ;
    /* No IRQ for initial write setup; IRQ after data written */
}

static uint16_t ide_pio_read_data(ide_state_t *s, ide_channel_t *ch) {
    uint16_t val = 0;

    /* ATAPI data transfer — read from atapi_buf */
    if (ch->atapi_transfer_active && ch->atapi_buf) {
        if (ch->atapi_buf_offset + 1 < ch->atapi_buf_size) {
            val = ch->atapi_buf[ch->atapi_buf_offset] |
                  (ch->atapi_buf[ch->atapi_buf_offset + 1] << 8);
            ch->atapi_buf_offset += 2;
        }

        if (ch->atapi_buf_offset >= ch->atapi_buf_size) {
            ch->atapi_transfer_active = false;
            ch->status &= ~IDE_STATUS_DRQ;
            ide_set_ready(ch);
            ide_raise_irq(s, ch);
        }
        return val;
    }

    /* Standard PIO read */
    if (ch->pio_buf_offset + 1 < ch->pio_buf_size) {
        val = ch->pio_buf[ch->pio_buf_offset] |
              (ch->pio_buf[ch->pio_buf_offset + 1] << 8);
        ch->pio_buf_offset += 2;
    }

    /* Check if transfer complete */
    if (ch->pio_buf_offset >= ch->pio_buf_size) {
        ch->status &= ~IDE_STATUS_DRQ;
        ide_set_ready(ch);
    }

    return val;
}

static void ide_pio_write_data(ide_state_t *s, ide_channel_t *ch,
                               uint16_t val) {
    /* ATAPI: intercept 12-byte CDB reception */
    if (ch->awaiting_packet) {
        if (ch->packet_buf_offset < 12) {
            ch->packet_buf[ch->packet_buf_offset] = val & 0xFF;
            if (ch->packet_buf_offset + 1 < 12) {
                ch->packet_buf[ch->packet_buf_offset + 1] = (val >> 8) & 0xFF;
            }
            ch->packet_buf_offset += 2;
        }

        /* All 12 bytes received (6 x 16-bit writes) */
        if (ch->packet_buf_offset >= 12) {
            ch->awaiting_packet = false;
            ch->status &= ~IDE_STATUS_DRQ;
            ch->status |= IDE_STATUS_BSY;
            ide_atapi_process_packet(s, ch);
        }
        return;
    }

    if (ch->pio_buf_offset + 1 < ch->pio_buf_size) {
        ch->pio_buf[ch->pio_buf_offset] = val & 0xFF;
        ch->pio_buf[ch->pio_buf_offset + 1] = (val >> 8) & 0xFF;
        ch->pio_buf_offset += 2;
    }

    /* Check if buffer is full */
    if (ch->pio_buf_offset >= ch->pio_buf_size) {
        /* Write data to backend */
        ide_drive_t *drive = ide_get_selected_drive(ch);
        if (drive->present && drive->backend) {
            uint64_t lba;

            /* Determine LBA from current command */
            switch (ch->command) {
            case ATA_CMD_WRITE_SECTORS_EXT:
            case ATA_CMD_WRITE_DMA_EXT:
                lba = ide_get_lba48(ch);
                break;
            default:
                lba = ide_get_lba28(ch);
                break;
            }

            uint64_t offset = lba * IDE_SECTOR_SIZE;
            blk_write(drive->backend, offset, ch->pio_buf, ch->pio_buf_size);
            drive->write_ops++;
        }

        ch->status &= ~IDE_STATUS_DRQ;
        ide_set_ready(ch);
        ide_raise_irq(s, ch);
    }
}

/* ===========================================================================
 * DMA Transfer
 * ===========================================================================
 */

static void ide_dma_execute(ide_state_t *s, ide_channel_t *ch) {
    ide_drive_t *drive = ide_get_selected_drive(ch);

    if (!drive->present || !drive->backend) {
        ch->bmdma_status |= IDE_BMDMA_STATUS_ERR;
        ch->bmdma_status &= ~IDE_BMDMA_STATUS_ACTIVE;
        ch->bmdma_cmd &= ~IDE_BMDMA_CMD_START;
        ide_set_error(ch, IDE_ERROR_ABRT);
        ide_raise_irq(s, ch);
        return;
    }

    uint64_t offset = ch->dma_lba * IDE_SECTOR_SIZE;
    uint32_t total_bytes = ch->dma_sectors * IDE_SECTOR_SIZE;
    uint32_t bytes_done = 0;
    uint32_t prdt_addr = ch->bmdma_prdt_addr;
    bool eot = false;

    while (bytes_done < total_bytes && !eot) {
        /* Read PRD entry */
        ide_prd_t prd;
        s->mem_read(s->mem_opaque, prdt_addr, &prd, sizeof(prd));

        uint32_t prd_addr_phys = prd.addr;
        uint32_t prd_count = prd.count;
        if (prd_count == 0) {
            prd_count = 65536; /* 0 means 64KB */
        }
        eot = (prd.flags & IDE_PRD_EOT) != 0;

        /* Limit to remaining bytes */
        if (prd_count > total_bytes - bytes_done) {
            prd_count = total_bytes - bytes_done;
        }

        if (ch->dma_write) {
            /* Write: read from guest memory, write to disk */
            uint8_t *buf = kmalloc(prd_count, GFP_KERNEL);
            if (!buf) {
                ch->bmdma_status |= IDE_BMDMA_STATUS_ERR;
                break;
            }
            s->mem_read(s->mem_opaque, prd_addr_phys, buf, prd_count);
            blk_write(drive->backend, offset + bytes_done, buf, prd_count);
            kfree(buf);
            drive->write_ops++;
        } else {
            /* Read: read from disk, write to guest memory */
            uint8_t *buf = kmalloc(prd_count, GFP_KERNEL);
            if (!buf) {
                ch->bmdma_status |= IDE_BMDMA_STATUS_ERR;
                break;
            }
            blk_read(drive->backend, offset + bytes_done, buf, prd_count);
            s->mem_write(s->mem_opaque, prd_addr_phys, buf, prd_count);
            kfree(buf);
            drive->read_ops++;
        }

        bytes_done += prd_count;
        prdt_addr += sizeof(ide_prd_t);
    }

    /* Complete DMA */
    ch->dma_active = false;
    ch->bmdma_status &= ~IDE_BMDMA_STATUS_ACTIVE;
    ch->bmdma_cmd &= ~IDE_BMDMA_CMD_START;

    if (ch->bmdma_status & IDE_BMDMA_STATUS_ERR) {
        ide_set_error(ch, IDE_ERROR_UNC);
    } else {
        ide_set_ready(ch);
    }

    ide_raise_irq(s, ch);
}

/* ===========================================================================
 * ATA Command Processing
 * ===========================================================================
 */

static void ide_cmd_identify(ide_state_t *s, ide_channel_t *ch) {
    ide_drive_t *drive = ide_get_selected_drive(ch);

    if (!drive->present) {
        ide_set_error(ch, IDE_ERROR_ABRT);
        return;
    }

    ide_build_identify(drive);
    ide_pio_start_read(s, ch, drive->identify, 512);
}

static void ide_cmd_read_pio(ide_state_t *s, ide_channel_t *ch, bool ext) {
    ide_drive_t *drive = ide_get_selected_drive(ch);

    if (!drive->present || !drive->backend) {
        ide_set_error(ch, IDE_ERROR_ABRT);
        ide_raise_irq(s, ch);
        return;
    }

    uint64_t lba;
    uint32_t count;

    if (ext) {
        lba = ide_get_lba48(ch);
        count = ide_get_sector_count48(ch);
    } else {
        lba = ide_get_lba28(ch);
        count = ide_get_sector_count28(ch);
    }

    if (lba + count > drive->total_sectors) {
        ide_set_error(ch, IDE_ERROR_IDNF);
        ide_raise_irq(s, ch);
        return;
    }

    /* Read first sector (or multiple sectors) into PIO buffer */
    uint32_t sectors_to_read = 1;
    if (ch->command == ATA_CMD_READ_MULTIPLE && drive->mult_sectors > 0) {
        sectors_to_read = drive->mult_sectors;
        if (sectors_to_read > count) {
            sectors_to_read = count;
        }
    }

    uint32_t bytes = sectors_to_read * IDE_SECTOR_SIZE;
    uint64_t offset = lba * IDE_SECTOR_SIZE;

    ssize_t ret = blk_read(drive->backend, offset, ch->pio_buf, bytes);
    if (ret < 0) {
        ide_set_error(ch, IDE_ERROR_UNC);
        ide_raise_irq(s, ch);
        return;
    }

    drive->read_ops++;
    ide_pio_start_read(s, ch, ch->pio_buf, bytes);
}

static void ide_cmd_write_pio(ide_state_t *s, ide_channel_t *ch, bool ext) {
    ide_drive_t *drive = ide_get_selected_drive(ch);

    if (!drive->present || !drive->backend) {
        ide_set_error(ch, IDE_ERROR_ABRT);
        ide_raise_irq(s, ch);
        return;
    }

    if (blk_is_read_only(drive->backend)) {
        ide_set_error(ch, IDE_ERROR_ABRT);
        ide_raise_irq(s, ch);
        return;
    }

    uint64_t lba;
    uint32_t count;

    if (ext) {
        lba = ide_get_lba48(ch);
        count = ide_get_sector_count48(ch);
    } else {
        lba = ide_get_lba28(ch);
        count = ide_get_sector_count28(ch);
    }

    if (lba + count > drive->total_sectors) {
        ide_set_error(ch, IDE_ERROR_IDNF);
        ide_raise_irq(s, ch);
        return;
    }

    /* Set up PIO write for first sector */
    uint32_t sectors_to_write = 1;
    if (ch->command == ATA_CMD_WRITE_MULTIPLE && drive->mult_sectors > 0) {
        sectors_to_write = drive->mult_sectors;
        if (sectors_to_write > count) {
            sectors_to_write = count;
        }
    }

    uint32_t bytes = sectors_to_write * IDE_SECTOR_SIZE;
    ide_pio_start_write(s, ch, bytes);
}

static void ide_cmd_read_dma(ide_state_t *s, ide_channel_t *ch, bool ext) {
    ide_drive_t *drive = ide_get_selected_drive(ch);

    if (!drive->present || !drive->backend) {
        ide_set_error(ch, IDE_ERROR_ABRT);
        ide_raise_irq(s, ch);
        return;
    }

    uint64_t lba;
    uint32_t count;

    if (ext) {
        lba = ide_get_lba48(ch);
        count = ide_get_sector_count48(ch);
    } else {
        lba = ide_get_lba28(ch);
        count = ide_get_sector_count28(ch);
    }

    if (lba + count > drive->total_sectors) {
        ide_set_error(ch, IDE_ERROR_IDNF);
        ide_raise_irq(s, ch);
        return;
    }

    /* Set up DMA transfer (will execute when BMDMA START is set) */
    ch->dma_active = true;
    ch->dma_lba = lba;
    ch->dma_sectors = count;
    ch->dma_write = false;
    ch->status = IDE_STATUS_BSY;

    /* If BMDMA is already started, execute immediately */
    if (ch->bmdma_cmd & IDE_BMDMA_CMD_START) {
        ide_dma_execute(s, ch);
    }
}

static void ide_cmd_write_dma(ide_state_t *s, ide_channel_t *ch, bool ext) {
    ide_drive_t *drive = ide_get_selected_drive(ch);

    if (!drive->present || !drive->backend) {
        ide_set_error(ch, IDE_ERROR_ABRT);
        ide_raise_irq(s, ch);
        return;
    }

    if (blk_is_read_only(drive->backend)) {
        ide_set_error(ch, IDE_ERROR_ABRT);
        ide_raise_irq(s, ch);
        return;
    }

    uint64_t lba;
    uint32_t count;

    if (ext) {
        lba = ide_get_lba48(ch);
        count = ide_get_sector_count48(ch);
    } else {
        lba = ide_get_lba28(ch);
        count = ide_get_sector_count28(ch);
    }

    if (lba + count > drive->total_sectors) {
        ide_set_error(ch, IDE_ERROR_IDNF);
        ide_raise_irq(s, ch);
        return;
    }

    /* Set up DMA transfer */
    ch->dma_active = true;
    ch->dma_lba = lba;
    ch->dma_sectors = count;
    ch->dma_write = true;
    ch->status = IDE_STATUS_BSY;

    /* If BMDMA is already started, execute immediately */
    if (ch->bmdma_cmd & IDE_BMDMA_CMD_START) {
        ide_dma_execute(s, ch);
    }
}

static void ide_cmd_flush(ide_state_t *s, ide_channel_t *ch) {
    ide_drive_t *drive = ide_get_selected_drive(ch);

    if (!drive->present || !drive->backend) {
        ide_set_error(ch, IDE_ERROR_ABRT);
        ide_raise_irq(s, ch);
        return;
    }

    blk_flush(drive->backend);
    drive->flush_ops++;

    ide_set_ready(ch);
    ide_raise_irq(s, ch);
}

static void ide_cmd_set_features(ide_state_t *s, ide_channel_t *ch) {
    uint8_t subcommand = ch->features;

    switch (subcommand) {
    case 0x02: /* Enable write cache */
    case 0x82: /* Disable write cache */
    case 0x03: /* Set transfer mode */
    case 0xAA: /* Enable read look-ahead */
    case 0x55: /* Disable read look-ahead */
        ide_set_ready(ch);
        break;
    default:
        ide_set_error(ch, IDE_ERROR_ABRT);
        break;
    }

    ide_raise_irq(s, ch);
}

static void ide_cmd_set_multiple(ide_state_t *s, ide_channel_t *ch) {
    ide_drive_t *drive = ide_get_selected_drive(ch);

    if (!drive->present) {
        ide_set_error(ch, IDE_ERROR_ABRT);
        ide_raise_irq(s, ch);
        return;
    }

    uint8_t count = ch->sector_count;

    if (count == 0 || count > IDE_MAX_MULT_SECTORS ||
        (count & (count - 1)) != 0) {
        /* Must be a power of 2 and <= max */
        ide_set_error(ch, IDE_ERROR_ABRT);
    } else {
        drive->mult_sectors = count;
        ide_set_ready(ch);
    }

    ide_raise_irq(s, ch);
}

static void ide_cmd_init_dev_params(ide_state_t *s, ide_channel_t *ch) {
    ide_drive_t *drive = ide_get_selected_drive(ch);

    if (!drive->present) {
        ide_set_error(ch, IDE_ERROR_ABRT);
        ide_raise_irq(s, ch);
        return;
    }

    drive->heads = (ch->device & IDE_DEV_HEAD_MASK) + 1;
    drive->sectors_per_track = ch->sector_count;

    if (drive->heads > 0 && drive->sectors_per_track > 0) {
        drive->cylinders = drive->total_sectors /
                           (drive->heads * drive->sectors_per_track);
    }

    ide_set_ready(ch);
    ide_raise_irq(s, ch);
}

static void ide_cmd_execute_diag(ide_state_t *s, ide_channel_t *ch) {
    /* Diagnostic pass (0x01 = no error) */
    ch->error = 0x01;
    ide_set_ready(ch);

    /* Set signature based on device type */
    ch->sector_count = 0x01;
    ch->lba_low = 0x01;

    ide_drive_t *diag_drive = ide_get_selected_drive(ch);
    if (diag_drive->present && diag_drive->is_atapi) {
        ch->lba_mid = 0x14;   /* ATAPI signature */
        ch->lba_high = 0xEB;
    } else {
        ch->lba_mid = 0x00;   /* ATA signature */
        ch->lba_high = 0x00;
    }
}

/* ===========================================================================
 * ATAPI (CD-ROM) Command Processing
 * ===========================================================================
 */

static void ide_atapi_set_error(ide_channel_t *ch, ide_drive_t *drive,
                                 uint8_t sense_key, uint8_t asc) {
    drive->sense_key = sense_key;
    drive->asc = asc;
    ch->error = (sense_key << 4) | IDE_ERROR_ABRT;
    ch->status = IDE_STATUS_DRDY | IDE_STATUS_ERR;
}

static void ide_atapi_start_transfer(ide_state_t *s, ide_channel_t *ch,
                                      const void *data, int size) {
    /* Allocate ATAPI buffer if needed */
    if (!ch->atapi_buf) {
        ch->atapi_buf = kmalloc(ATAPI_MAX_TRANSFER, GFP_KERNEL);
        if (!ch->atapi_buf) {
            ide_set_error(ch, IDE_ERROR_ABRT);
            return;
        }
    }
    int xfer = size;
    if (xfer > ATAPI_MAX_TRANSFER)
        xfer = ATAPI_MAX_TRANSFER;
    memcpy(ch->atapi_buf, data, xfer);
    ch->atapi_buf_size = xfer;
    ch->atapi_buf_offset = 0;
    ch->atapi_transfer_active = true;

    /* Set byte count in LBA_MID/LBA_HIGH (transfer size) */
    ch->lba_mid = xfer & 0xFF;
    ch->lba_high = (xfer >> 8) & 0xFF;

    /* Set DRQ, clear BSY */
    ch->status = IDE_STATUS_DRDY | IDE_STATUS_DSC | IDE_STATUS_DRQ;
    ch->error = 0;
    ide_raise_irq(s, ch);
}

static void ide_atapi_cmd_no_data(ide_state_t *s, ide_channel_t *ch) {
    ch->atapi_transfer_active = false;
    ch->status = IDE_STATUS_DRDY | IDE_STATUS_DSC;
    ch->error = 0;
    ide_raise_irq(s, ch);
}

static void ide_build_identify_packet(ide_drive_t *drive) {
    uint16_t *p = drive->identify;

    memset(p, 0, 512);

    /* Word 0: General configuration — ATAPI device */
    p[0] = (1 << 15) |  /* ATA device: 0, ATAPI: 1 */
           (1 << 14) |  /* Removable media */
           (0x05 << 8) | /* Command packet set: CD-ROM (0x05) */
           (1 << 5) |   /* DRQ within 50us of PACKET */
           0x01;         /* 12-byte command packet */

    /* Words 10-19: Serial number (20 ASCII bytes, swapped) */
    memcpy(&p[10], "QV-CDROM-001        ", 20);

    /* Words 23-26: Firmware revision (8 ASCII bytes) */
    memcpy(&p[23], "1.0     ", 8);

    /* Words 27-46: Model number (40 ASCII bytes) */
    memcpy(&p[27], "QuantaVirt ATAPI DVD-ROM                ", 40);

    /* Word 49: Capabilities */
    p[49] = (1 << 9) |  /* LBA supported */
            (1 << 8);   /* DMA supported */

    /* Word 53: Fields validity */
    p[53] = 0x0006;      /* Words 64-70, 88 valid */

    /* Word 63: Multiword DMA modes */
    p[63] = 0x0007;

    /* Word 64: PIO modes supported */
    p[64] = 0x0003;      /* PIO 3, PIO 4 */

    /* Word 65-68: Timing */
    p[65] = 120;
    p[66] = 120;
    p[67] = 240;
    p[68] = 120;

    /* Word 80: ATA/ATAPI version */
    p[80] = 0x00F0;      /* ATA/ATAPI-4 through 7 */

    /* Word 82: Command set supported */
    p[82] = (1 << 14) | (1 << 4); /* NOP, removable media */

    /* Word 83: Command set supported (2) */
    p[83] = (1 << 14);

    /* Word 84: Command set supported (3) */
    p[84] = (1 << 14);

    /* Word 85-87: Command set enabled */
    p[85] = p[82];
    p[86] = p[83];
    p[87] = (1 << 14);
}

static void ide_cmd_identify_packet(ide_state_t *s, ide_channel_t *ch) {
    ide_drive_t *drive = ide_get_selected_drive(ch);

    if (!drive->present || !drive->is_atapi) {
        ide_set_error(ch, IDE_ERROR_ABRT);
        return;
    }

    ide_build_identify_packet(drive);
    ide_pio_start_read(s, ch, drive->identify, 512);
}

static void ide_atapi_process_packet(ide_state_t *s, ide_channel_t *ch) {
    ide_drive_t *drive = ide_get_selected_drive(ch);
    uint8_t *cdb = ch->packet_buf;
    uint8_t scsi_cmd = cdb[0];

    if (!drive->present || !drive->backend) {
        ide_atapi_set_error(ch, drive, 0x02, 0x3A); /* NOT READY, medium not present */
        ide_raise_irq(s, ch);
        return;
    }

    switch (scsi_cmd) {
    case SCSI_CMD_TEST_UNIT_READY: {
        /* Unit is ready — just succeed */
        drive->sense_key = 0;
        drive->asc = 0;
        ide_atapi_cmd_no_data(s, ch);
        break;
    }

    case SCSI_CMD_REQUEST_SENSE: {
        uint8_t alloc_len = cdb[4];
        uint8_t sense[18];
        memset(sense, 0, sizeof(sense));
        sense[0] = 0x70;               /* Current errors, fixed format */
        sense[2] = drive->sense_key;    /* Sense key */
        sense[7] = 10;                  /* Additional sense length */
        sense[12] = drive->asc;         /* ASC */
        sense[13] = 0;                  /* ASCQ */
        int len = alloc_len < 18 ? alloc_len : 18;
        ide_atapi_start_transfer(s, ch, sense, len);
        break;
    }

    case SCSI_CMD_INQUIRY: {
        uint8_t alloc_len = cdb[4];
        uint8_t inq[36];
        memset(inq, 0, sizeof(inq));
        inq[0] = 0x05;                 /* Peripheral device type: CD-ROM */
        inq[1] = 0x80;                 /* Removable media */
        inq[2] = 0x05;                 /* SPC-3 version */
        inq[3] = 0x32;                 /* Response data format: SPC-3 */
        inq[4] = 31;                   /* Additional length */
        /* Vendor (bytes 8-15) */
        memcpy(&inq[8],  "Dyber   ", 8);
        /* Product (bytes 16-31) */
        memcpy(&inq[16], "QV ATAPI DVD-ROM", 16);
        /* Revision (bytes 32-35) */
        memcpy(&inq[32], "1.0 ", 4);
        int len = alloc_len < 36 ? alloc_len : 36;
        ide_atapi_start_transfer(s, ch, inq, len);
        break;
    }

    case SCSI_CMD_READ_CAPACITY: {
        uint8_t buf[8];
        uint32_t last_lba = (drive->total_sectors > 0)
                            ? (uint32_t)(drive->total_sectors - 1) : 0;
        /* Big-endian LBA of last block */
        buf[0] = (last_lba >> 24) & 0xFF;
        buf[1] = (last_lba >> 16) & 0xFF;
        buf[2] = (last_lba >> 8) & 0xFF;
        buf[3] = last_lba & 0xFF;
        /* Big-endian block size */
        buf[4] = (CDROM_SECTOR_SIZE >> 24) & 0xFF;
        buf[5] = (CDROM_SECTOR_SIZE >> 16) & 0xFF;
        buf[6] = (CDROM_SECTOR_SIZE >> 8) & 0xFF;
        buf[7] = CDROM_SECTOR_SIZE & 0xFF;
        ide_atapi_start_transfer(s, ch, buf, 8);
        break;
    }

    case SCSI_CMD_READ_10: {
        /* LBA from CDB bytes 2-5 (big-endian) */
        uint32_t lba = ((uint32_t)cdb[2] << 24) |
                       ((uint32_t)cdb[3] << 16) |
                       ((uint32_t)cdb[4] << 8) |
                       (uint32_t)cdb[5];
        /* Transfer length from CDB bytes 7-8 (big-endian) */
        uint16_t count = ((uint16_t)cdb[7] << 8) | (uint16_t)cdb[8];

        if (count == 0) {
            /* No data to transfer */
            ide_atapi_cmd_no_data(s, ch);
            break;
        }

        if (lba + count > drive->total_sectors) {
            ide_atapi_set_error(ch, drive, 0x05, 0x21); /* ILLEGAL REQUEST, LBA out of range */
            ide_raise_irq(s, ch);
            break;
        }

        /* Limit to buffer capacity */
        uint32_t max_sectors = ATAPI_MAX_TRANSFER / CDROM_SECTOR_SIZE;
        if (count > max_sectors)
            count = (uint16_t)max_sectors;

        uint32_t bytes = count * CDROM_SECTOR_SIZE;
        uint64_t offset = (uint64_t)lba * CDROM_SECTOR_SIZE;

        /* Allocate ATAPI buffer if needed */
        if (!ch->atapi_buf) {
            ch->atapi_buf = kmalloc(ATAPI_MAX_TRANSFER, GFP_KERNEL);
            if (!ch->atapi_buf) {
                ide_atapi_set_error(ch, drive, 0x03, 0x00); /* MEDIUM ERROR */
                ide_raise_irq(s, ch);
                break;
            }
        }

        ssize_t ret = blk_read(drive->backend, offset, ch->atapi_buf, bytes);
        if (ret < 0) {
            ide_atapi_set_error(ch, drive, 0x03, 0x11); /* MEDIUM ERROR, read error */
            ide_raise_irq(s, ch);
            break;
        }

        drive->read_ops++;
        ch->atapi_buf_size = bytes;
        ch->atapi_buf_offset = 0;
        ch->atapi_transfer_active = true;

        /* Set byte count */
        ch->lba_mid = bytes & 0xFF;
        ch->lba_high = (bytes >> 8) & 0xFF;

        ch->status = IDE_STATUS_DRDY | IDE_STATUS_DSC | IDE_STATUS_DRQ;
        ch->error = 0;
        ide_raise_irq(s, ch);
        break;
    }

    case SCSI_CMD_READ_TOC: {
        /* Return a minimal TOC with one data track */
        uint8_t toc[20];
        memset(toc, 0, sizeof(toc));
        uint32_t last_lba = (drive->total_sectors > 0)
                            ? (uint32_t)(drive->total_sectors - 1) : 0;

        /* TOC header: length (excluding 2-byte header) */
        toc[0] = 0;              /* TOC data length MSB */
        toc[1] = 18;             /* TOC data length LSB */
        toc[2] = 1;              /* First track */
        toc[3] = 1;              /* Last track */

        /* Track 1 descriptor */
        toc[4] = 0;              /* Reserved */
        toc[5] = 0x14;           /* ADR=1, CONTROL=4 (data track) */
        toc[6] = 1;              /* Track number */
        toc[7] = 0;              /* Reserved */
        /* Track 1 start LBA = 0 (big-endian) */
        toc[8] = 0; toc[9] = 0; toc[10] = 0; toc[11] = 0;

        /* Lead-out (track 0xAA) */
        toc[12] = 0;             /* Reserved */
        toc[13] = 0x14;          /* ADR=1, CONTROL=4 */
        toc[14] = 0xAA;          /* Lead-out track */
        toc[15] = 0;             /* Reserved */
        /* Lead-out start LBA (big-endian) */
        toc[16] = (last_lba >> 24) & 0xFF;
        toc[17] = (last_lba >> 16) & 0xFF;
        toc[18] = (last_lba >> 8) & 0xFF;
        toc[19] = last_lba & 0xFF;

        uint16_t alloc_len = ((uint16_t)cdb[7] << 8) | (uint16_t)cdb[8];
        int len = alloc_len < 20 ? alloc_len : 20;
        ide_atapi_start_transfer(s, ch, toc, len);
        break;
    }

    case SCSI_CMD_GET_CONFIGURATION: {
        /* Return minimal feature header with CD-ROM profile (0x0008) */
        uint8_t buf[16];
        memset(buf, 0, sizeof(buf));
        /* Feature header */
        buf[0] = 0; buf[1] = 0; buf[2] = 0; buf[3] = 12; /* data length */
        buf[6] = 0x00; buf[7] = 0x08;  /* Current profile: CD-ROM */
        /* Profile list feature (0x0000) */
        buf[8] = 0x00; buf[9] = 0x00;  /* Feature code: Profile List */
        buf[10] = 0x03;                 /* Version=0, Persistent=1, Current=1 */
        buf[11] = 4;                    /* Additional length */
        buf[12] = 0x00; buf[13] = 0x08; /* Profile: CD-ROM */
        buf[14] = 0x01;                 /* Current profile */
        buf[15] = 0;

        uint16_t alloc_len = ((uint16_t)cdb[7] << 8) | (uint16_t)cdb[8];
        int len = alloc_len < 16 ? alloc_len : 16;
        ide_atapi_start_transfer(s, ch, buf, len);
        break;
    }

    case SCSI_CMD_MODE_SENSE: {
        /* Return minimal mode parameter header */
        uint8_t buf[8];
        memset(buf, 0, sizeof(buf));
        buf[0] = 0;     /* Mode data length MSB */
        buf[1] = 6;     /* Mode data length LSB */
        buf[2] = 0;     /* Medium type */
        buf[3] = 0;     /* Device-specific parameter */
        buf[6] = 0;     /* Block descriptor length MSB */
        buf[7] = 0;     /* Block descriptor length LSB */

        uint16_t alloc_len = ((uint16_t)cdb[7] << 8) | (uint16_t)cdb[8];
        int len = alloc_len < 8 ? alloc_len : 8;
        ide_atapi_start_transfer(s, ch, buf, len);
        break;
    }

    default:
        pr_warn("ide: ATAPI unknown SCSI command 0x%02x\n", scsi_cmd);
        ide_atapi_set_error(ch, drive, 0x05, 0x20); /* ILLEGAL REQUEST, invalid command */
        ide_raise_irq(s, ch);
        break;
    }
}

static void ide_cmd_packet(ide_state_t *s, ide_channel_t *ch) {
    ide_drive_t *drive = ide_get_selected_drive(ch);

    if (!drive->present || !drive->is_atapi) {
        ide_set_error(ch, IDE_ERROR_ABRT);
        return;
    }

    /* Set up to receive 12-byte CDB via data port writes */
    ch->awaiting_packet = true;
    ch->packet_buf_offset = 0;
    memset(ch->packet_buf, 0, 12);

    /* Signal DRQ — guest should now write 12 bytes (6 x 16-bit words) */
    ch->status = IDE_STATUS_DRDY | IDE_STATUS_DSC | IDE_STATUS_DRQ;
    ch->error = 0;
    /* Per ATA/ATAPI spec, no IRQ on initial DRQ for PACKET command
     * (CoD=1, IO=0 in sector count register) */
}

static void ide_process_command(ide_state_t *s, ide_channel_t *ch,
                                uint8_t cmd) {
    ch->command = cmd;
    ch->error = 0;

    ide_drive_t *drive = ide_get_selected_drive(ch);
    if (!drive->present && cmd != ATA_CMD_EXECUTE_DIAG) {
        /* No drive present: no response (float bus) */
        ch->status = 0x00;
        return;
    }

    switch (cmd) {
    case ATA_CMD_IDENTIFY:
        /* ATAPI devices must use IDENTIFY PACKET (0xA1), not 0xEC */
        if (drive->is_atapi) {
            ide_set_error(ch, IDE_ERROR_ABRT);
            /* Set ATAPI signature so host knows to try 0xA1 */
            ch->lba_mid = 0x14;
            ch->lba_high = 0xEB;
            ide_raise_irq(s, ch);
        } else {
            ide_cmd_identify(s, ch);
        }
        break;

    case ATA_CMD_IDENTIFY_PACKET:
        ide_cmd_identify_packet(s, ch);
        break;

    case ATA_CMD_PACKET:
        ide_cmd_packet(s, ch);
        break;

    case ATA_CMD_READ_SECTORS:
        ide_cmd_read_pio(s, ch, false);
        break;

    case ATA_CMD_READ_SECTORS_EXT:
        ide_cmd_read_pio(s, ch, true);
        break;

    case ATA_CMD_READ_MULTIPLE:
        ide_cmd_read_pio(s, ch, false);
        break;

    case ATA_CMD_WRITE_SECTORS:
        ide_cmd_write_pio(s, ch, false);
        break;

    case ATA_CMD_WRITE_SECTORS_EXT:
        ide_cmd_write_pio(s, ch, true);
        break;

    case ATA_CMD_WRITE_MULTIPLE:
        ide_cmd_write_pio(s, ch, false);
        break;

    case ATA_CMD_READ_DMA:
        ide_cmd_read_dma(s, ch, false);
        break;

    case ATA_CMD_READ_DMA_EXT:
        ide_cmd_read_dma(s, ch, true);
        break;

    case ATA_CMD_WRITE_DMA:
        ide_cmd_write_dma(s, ch, false);
        break;

    case ATA_CMD_WRITE_DMA_EXT:
        ide_cmd_write_dma(s, ch, true);
        break;

    case ATA_CMD_FLUSH_CACHE:
    case ATA_CMD_FLUSH_CACHE_EXT:
        ide_cmd_flush(s, ch);
        break;

    case ATA_CMD_SET_FEATURES:
        ide_cmd_set_features(s, ch);
        break;

    case ATA_CMD_SET_MULTIPLE:
        ide_cmd_set_multiple(s, ch);
        break;

    case ATA_CMD_INIT_DEV_PARAMS:
        ide_cmd_init_dev_params(s, ch);
        break;

    case ATA_CMD_EXECUTE_DIAG:
        ide_cmd_execute_diag(s, ch);
        break;

    case ATA_CMD_READ_VERIFY:
    case ATA_CMD_READ_VERIFY_EXT:
    case ATA_CMD_SEEK:
    case ATA_CMD_NOP:
    case ATA_CMD_STANDBY_IMM:
    case ATA_CMD_IDLE_IMM:
    case ATA_CMD_STANDBY:
    case ATA_CMD_IDLE:
        /* Commands that just succeed */
        ide_set_ready(ch);
        ide_raise_irq(s, ch);
        break;

    case ATA_CMD_CHECK_POWER:
        /* Return active/idle mode */
        ch->sector_count = 0xFF; /* Active or idle */
        ide_set_ready(ch);
        ide_raise_irq(s, ch);
        break;

    case ATA_CMD_DEVICE_RESET:
        ch->error = 0x01;
        ch->sector_count = 0x01;
        ch->lba_low = 0x01;
        ch->device = 0x00;
        if (drive->is_atapi) {
            ch->lba_mid = 0x14;
            ch->lba_high = 0xEB;
        } else {
            ch->lba_mid = 0x00;
            ch->lba_high = 0x00;
        }
        ide_set_ready(ch);
        break;

    default:
        pr_warn("ide: Unknown command 0x%02x on channel %d\n",
                cmd, ch->channel_num);
        ide_set_error(ch, IDE_ERROR_ABRT);
        ide_raise_irq(s, ch);
        break;
    }
}

/* ===========================================================================
 * Software Reset
 * ===========================================================================
 */

static void ide_software_reset(ide_state_t *s, ide_channel_t *ch) {
    /* Reset both drives on the channel */
    ch->status = IDE_STATUS_BSY;
    ch->error = 0x01; /* Diagnostic pass */
    ch->selected_drive = 0;

    /* Set device signature based on type */
    ch->sector_count = 0x01;
    ch->lba_low = 0x01;
    ch->device = 0x00;

    /* Check if the selected drive is ATAPI — set signature accordingly */
    ide_drive_t *sel_drive = ide_get_selected_drive(ch);
    if (sel_drive->present && sel_drive->is_atapi) {
        ch->lba_mid = 0x14;   /* ATAPI signature */
        ch->lba_high = 0xEB;
    } else {
        ch->lba_mid = 0x00;   /* ATA signature */
        ch->lba_high = 0x00;
    }

    /* Cancel any pending DMA */
    ch->dma_active = false;
    ch->pio_buf_offset = 0;
    ch->pio_buf_size = 0;

    /* Cancel any pending ATAPI state */
    ch->awaiting_packet = false;
    ch->atapi_transfer_active = false;
    ch->atapi_buf_offset = 0;
    ch->atapi_buf_size = 0;

    /* HOB reset */
    ch->hob_latch = false;
    ch->hob_sector_count = 0;
    ch->hob_lba_low = 0;
    ch->hob_lba_mid = 0;
    ch->hob_lba_high = 0;

    /* After reset, become ready */
    ide_set_ready(ch);

    pr_info("ide: Software reset on channel %d\n", ch->channel_num);
}

/* ===========================================================================
 * I/O Port Access
 * ===========================================================================
 */

uint8_t ide_ioport_read(void *opaque, uint16_t port) {
    ide_state_t *s = opaque;
    ide_channel_t *ch;
    uint8_t val = 0xFF;

    /* Determine which channel */
    if (port >= IDE_PRIMARY_BASE && port < IDE_PRIMARY_BASE + 8) {
        ch = &s->channels[IDE_PRIMARY];
        port -= IDE_PRIMARY_BASE;
    } else if (port >= IDE_SECONDARY_BASE && port < IDE_SECONDARY_BASE + 8) {
        ch = &s->channels[IDE_SECONDARY];
        port -= IDE_SECONDARY_BASE;
    } else if (port == IDE_PRIMARY_CTRL) {
        ch = &s->channels[IDE_PRIMARY];
        /* Read Alternate Status (same as Status but no IRQ clear) */
        return ch->status;
    } else if (port == IDE_SECONDARY_CTRL) {
        ch = &s->channels[IDE_SECONDARY];
        return ch->status;
    } else {
        return 0xFF;
    }

    ide_drive_t *drive = ide_get_selected_drive(ch);
    if (!drive->present && port != IDE_REG_STATUS) {
        return 0x00; /* Float bus for missing drive */
    }

    switch (port) {
    case IDE_REG_DATA:
        /* 8-bit read from data register (low byte of 16-bit) */
        val = ide_pio_read_data(s, ch) & 0xFF;
        break;

    case IDE_REG_ERROR:
        val = ch->error;
        break;

    case IDE_REG_SECTOR_CNT:
        if (ch->hob_latch) {
            val = ch->hob_sector_count;
        } else {
            val = ch->sector_count;
        }
        break;

    case IDE_REG_LBA_LOW:
        if (ch->hob_latch) {
            val = ch->hob_lba_low;
        } else {
            val = ch->lba_low;
        }
        break;

    case IDE_REG_LBA_MID:
        if (ch->hob_latch) {
            val = ch->hob_lba_mid;
        } else {
            val = ch->lba_mid;
        }
        break;

    case IDE_REG_LBA_HIGH:
        if (ch->hob_latch) {
            val = ch->hob_lba_high;
        } else {
            val = ch->lba_high;
        }
        break;

    case IDE_REG_DEVICE:
        val = ch->device;
        break;

    case IDE_REG_STATUS:
        val = ch->status;
        /* Reading status clears pending interrupt */
        ide_lower_irq(s, ch);
        break;
    }

    return val;
}

uint16_t ide_data_read16(void *opaque, uint16_t port) {
    ide_state_t *s = opaque;
    ide_channel_t *ch;

    if (port == IDE_PRIMARY_BASE) {
        ch = &s->channels[IDE_PRIMARY];
    } else if (port == IDE_SECONDARY_BASE) {
        ch = &s->channels[IDE_SECONDARY];
    } else {
        return 0xFFFF;
    }

    return ide_pio_read_data(s, ch);
}

void ide_ioport_write(void *opaque, uint16_t port, uint8_t val) {
    ide_state_t *s = opaque;
    ide_channel_t *ch;

    /* Determine which channel */
    if (port >= IDE_PRIMARY_BASE && port < IDE_PRIMARY_BASE + 8) {
        ch = &s->channels[IDE_PRIMARY];
        port -= IDE_PRIMARY_BASE;
    } else if (port >= IDE_SECONDARY_BASE && port < IDE_SECONDARY_BASE + 8) {
        ch = &s->channels[IDE_SECONDARY];
        port -= IDE_SECONDARY_BASE;
    } else if (port == IDE_PRIMARY_CTRL) {
        ch = &s->channels[IDE_PRIMARY];
        goto write_ctrl;
    } else if (port == IDE_SECONDARY_CTRL) {
        ch = &s->channels[IDE_SECONDARY];
        goto write_ctrl;
    } else {
        return;
    }

    switch (port) {
    case IDE_REG_DATA:
        ide_pio_write_data(s, ch, val);
        break;

    case IDE_REG_FEATURES:
        ch->features = val;
        break;

    case IDE_REG_SECTOR_CNT:
        ch->hob_sector_count = ch->sector_count;
        ch->sector_count = val;
        break;

    case IDE_REG_LBA_LOW:
        ch->hob_lba_low = ch->lba_low;
        ch->lba_low = val;
        break;

    case IDE_REG_LBA_MID:
        ch->hob_lba_mid = ch->lba_mid;
        ch->lba_mid = val;
        break;

    case IDE_REG_LBA_HIGH:
        ch->hob_lba_high = ch->lba_high;
        ch->lba_high = val;
        break;

    case IDE_REG_DEVICE:
        ch->device = val;
        ch->selected_drive = (val & IDE_DEV_DEV) ? IDE_SLAVE : IDE_MASTER;
        break;

    case IDE_REG_COMMAND:
        ide_process_command(s, ch, val);
        break;
    }

    return;

write_ctrl:
    /* Handle Device Control register write */
    if ((val & IDE_CTRL_SRST) && !(ch->dev_ctrl & IDE_CTRL_SRST)) {
        /* Rising edge of SRST: begin software reset */
        ch->status = IDE_STATUS_BSY;
    } else if (!(val & IDE_CTRL_SRST) && (ch->dev_ctrl & IDE_CTRL_SRST)) {
        /* Falling edge of SRST: complete software reset */
        ide_software_reset(s, ch);
    }
    /* HOB bit: bit 7 controls reading of HOB registers */
    ch->hob_latch = (val & 0x80) != 0;
    ch->dev_ctrl = val;
}

void ide_data_write16(void *opaque, uint16_t port, uint16_t val) {
    ide_state_t *s = opaque;
    ide_channel_t *ch;

    if (port == IDE_PRIMARY_BASE) {
        ch = &s->channels[IDE_PRIMARY];
    } else if (port == IDE_SECONDARY_BASE) {
        ch = &s->channels[IDE_SECONDARY];
    } else {
        return;
    }

    ide_pio_write_data(s, ch, val);
}

/* ===========================================================================
 * Bus Master DMA I/O
 * ===========================================================================
 */

uint8_t ide_bmdma_read(void *opaque, uint16_t port) {
    ide_state_t *s = opaque;
    uint16_t offset = port - s->bmdma_base;
    int ch_idx = (offset >= 8) ? IDE_SECONDARY : IDE_PRIMARY;
    ide_channel_t *ch = &s->channels[ch_idx];
    uint8_t reg = offset & 0x07;

    switch (reg) {
    case IDE_BMDMA_CMD:
        return ch->bmdma_cmd;
    case IDE_BMDMA_STATUS:
        return ch->bmdma_status;
    case IDE_BMDMA_PRDT_ADDR:
        return ch->bmdma_prdt_addr & 0xFF;
    case IDE_BMDMA_PRDT_ADDR + 1:
        return (ch->bmdma_prdt_addr >> 8) & 0xFF;
    case IDE_BMDMA_PRDT_ADDR + 2:
        return (ch->bmdma_prdt_addr >> 16) & 0xFF;
    case IDE_BMDMA_PRDT_ADDR + 3:
        return (ch->bmdma_prdt_addr >> 24) & 0xFF;
    default:
        return 0xFF;
    }
}

void ide_bmdma_write(void *opaque, uint16_t port, uint8_t val) {
    ide_state_t *s = opaque;
    uint16_t offset = port - s->bmdma_base;
    int ch_idx = (offset >= 8) ? IDE_SECONDARY : IDE_PRIMARY;
    ide_channel_t *ch = &s->channels[ch_idx];
    uint8_t reg = offset & 0x07;

    switch (reg) {
    case IDE_BMDMA_CMD:
        if ((val & IDE_BMDMA_CMD_START) &&
            !(ch->bmdma_cmd & IDE_BMDMA_CMD_START)) {
            /* Start DMA */
            ch->bmdma_cmd = val;
            ch->bmdma_status |= IDE_BMDMA_STATUS_ACTIVE;
            if (ch->dma_active) {
                ide_dma_execute(s, ch);
            }
        } else if (!(val & IDE_BMDMA_CMD_START)) {
            /* Stop DMA */
            ch->bmdma_cmd = val & ~IDE_BMDMA_CMD_START;
            ch->bmdma_status &= ~IDE_BMDMA_STATUS_ACTIVE;
        } else {
            ch->bmdma_cmd = val;
        }
        break;

    case IDE_BMDMA_STATUS:
        /* Bits 1-2 are write-1-to-clear; bits 5-6 are writable */
        ch->bmdma_status = (ch->bmdma_status & ~(val & 0x06)) |
                           (val & 0x60);
        break;

    case IDE_BMDMA_PRDT_ADDR:
        ch->bmdma_prdt_addr = (ch->bmdma_prdt_addr & 0xFFFFFF00) |
                              (val & 0xFC); /* Aligned to 4 bytes */
        break;
    case IDE_BMDMA_PRDT_ADDR + 1:
        ch->bmdma_prdt_addr = (ch->bmdma_prdt_addr & 0xFFFF00FF) |
                              ((uint32_t)val << 8);
        break;
    case IDE_BMDMA_PRDT_ADDR + 2:
        ch->bmdma_prdt_addr = (ch->bmdma_prdt_addr & 0xFF00FFFF) |
                              ((uint32_t)val << 16);
        break;
    case IDE_BMDMA_PRDT_ADDR + 3:
        ch->bmdma_prdt_addr = (ch->bmdma_prdt_addr & 0x00FFFFFF) |
                              ((uint32_t)val << 24);
        break;
    }
}

uint32_t ide_bmdma_read32(void *opaque, uint16_t port) {
    ide_state_t *s = opaque;
    uint16_t offset = port - s->bmdma_base;
    int ch_idx = (offset >= 8) ? IDE_SECONDARY : IDE_PRIMARY;
    ide_channel_t *ch = &s->channels[ch_idx];
    uint8_t reg = offset & 0x07;

    if (reg == IDE_BMDMA_PRDT_ADDR) {
        return ch->bmdma_prdt_addr;
    }

    return 0xFFFFFFFF;
}

void ide_bmdma_write32(void *opaque, uint16_t port, uint32_t val) {
    ide_state_t *s = opaque;
    uint16_t offset = port - s->bmdma_base;
    int ch_idx = (offset >= 8) ? IDE_SECONDARY : IDE_PRIMARY;
    ide_channel_t *ch = &s->channels[ch_idx];
    uint8_t reg = offset & 0x07;

    if (reg == IDE_BMDMA_PRDT_ADDR) {
        ch->bmdma_prdt_addr = val & 0xFFFFFFFC; /* 4-byte aligned */
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

ide_state_t *ide_create(void) {
    ide_state_t *s;

    s = kzalloc(sizeof(ide_state_t), GFP_KERNEL);
    if (!s)
        return NULL;

    /* Initialize primary channel */
    ide_channel_t *pri = &s->channels[IDE_PRIMARY];
    pri->channel_num = IDE_PRIMARY;
    pri->iobase = IDE_PRIMARY_BASE;
    pri->ctlbase = IDE_PRIMARY_CTRL;
    pri->status = 0x00; /* No drive present initially */
    pri->device = 0xA0; /* Default: LBA, master */
    pri->bmdma_status = IDE_BMDMA_STATUS_DMA0 | IDE_BMDMA_STATUS_DMA1;

    /* Initialize secondary channel */
    ide_channel_t *sec = &s->channels[IDE_SECONDARY];
    sec->channel_num = IDE_SECONDARY;
    sec->iobase = IDE_SECONDARY_BASE;
    sec->ctlbase = IDE_SECONDARY_CTRL;
    sec->status = 0x00;
    sec->device = 0xA0;
    sec->bmdma_status = IDE_BMDMA_STATUS_DMA0 | IDE_BMDMA_STATUS_DMA1;

    /* Default BMDMA base */
    s->bmdma_base = 0xC000;

    pr_info("ide: Created IDE controller (primary=0x%x, secondary=0x%x)\n",
            IDE_PRIMARY_BASE, IDE_SECONDARY_BASE);

    return s;
}

void ide_destroy(ide_state_t *s) {
    if (!s)
        return;

    for (int ch = 0; ch < IDE_NUM_CHANNELS; ch++) {
        /* Free ATAPI transfer buffer */
        if (s->channels[ch].atapi_buf) {
            kfree(s->channels[ch].atapi_buf);
            s->channels[ch].atapi_buf = NULL;
        }
        for (int drv = 0; drv < IDE_DRIVES_PER_CHANNEL; drv++) {
            ide_drive_t *d = &s->channels[ch].drives[drv];
            if (d->present) {
                pr_info("ide: Drive %d/%d%s stats: reads=%lu writes=%lu "
                        "flushes=%lu\n",
                        ch, drv, d->is_atapi ? " (CD-ROM)" : "",
                        d->read_ops, d->write_ops, d->flush_ops);
            }
        }
    }

    pr_info("ide: Destroyed IDE controller\n");
    kfree(s);
}

int ide_attach_drive(ide_state_t *s, int channel, int drive_num,
                     blk_backend_t *backend) {
    if (!s || !backend)
        return -EINVAL;
    if (channel < 0 || channel >= IDE_NUM_CHANNELS)
        return -EINVAL;
    if (drive_num < 0 || drive_num >= IDE_DRIVES_PER_CHANNEL)
        return -EINVAL;

    ide_channel_t *ch = &s->channels[channel];
    ide_drive_t *drive = &ch->drives[drive_num];

    if (drive->present) {
        return -EEXIST;
    }

    drive->present = true;
    drive->drive_num = drive_num;
    drive->backend = backend;
    drive->total_sectors = blk_get_size(backend) / IDE_SECTOR_SIZE;
    drive->mult_sectors = 0; /* Disabled initially */

    /* Set default geometry */
    blk_geometry_t geom;
    if (blk_get_geometry(backend, &geom) == 0 && geom.cylinders > 0) {
        drive->cylinders = geom.cylinders;
        drive->heads = geom.heads;
        drive->sectors_per_track = geom.sectors;
    } else {
        /* Compute a reasonable CHS geometry */
        if (drive->total_sectors <= 16514064) {
            /* Small disk: standard geometry */
            drive->heads = 16;
            drive->sectors_per_track = 63;
            drive->cylinders = drive->total_sectors /
                               (drive->heads * drive->sectors_per_track);
            if (drive->cylinders > 16383)
                drive->cylinders = 16383;
        } else {
            /* Large disk: max CHS */
            drive->cylinders = 16383;
            drive->heads = 16;
            drive->sectors_per_track = 63;
        }
    }

    /* Build identify data */
    ide_build_identify(drive);

    /* Set channel status to ready */
    if (ch->selected_drive == drive_num) {
        ch->status = IDE_STATUS_DRDY | IDE_STATUS_DSC;
    }

    pr_info("ide: Attached drive %d/%d (sectors=%lu, CHS=%u/%u/%u)\n",
            channel, drive_num, drive->total_sectors,
            drive->cylinders, drive->heads, drive->sectors_per_track);

    return 0;
}

void ide_set_irq_callback(ide_state_t *s, void (*cb)(void *, int, int),
                          void *opaque) {
    s->irq_cb = cb;
    s->irq_opaque = opaque;
}

void ide_set_memory_callbacks(
    ide_state_t *s, int (*read)(void *, uint64_t, void *, size_t),
    int (*write)(void *, uint64_t, const void *, size_t), void *opaque) {
    s->mem_read = read;
    s->mem_write = write;
    s->mem_opaque = opaque;
}

void ide_set_bmdma_base(ide_state_t *s, uint16_t base) {
    s->bmdma_base = base;
    pr_info("ide: BMDMA base set to 0x%x\n", base);
}

int ide_get_stats(ide_state_t *s, int channel, int drive_num,
                  uint64_t *reads, uint64_t *writes, uint64_t *flushes) {
    if (!s)
        return -EINVAL;
    if (channel < 0 || channel >= IDE_NUM_CHANNELS)
        return -EINVAL;
    if (drive_num < 0 || drive_num >= IDE_DRIVES_PER_CHANNEL)
        return -EINVAL;

    ide_drive_t *drive = &s->channels[channel].drives[drive_num];
    if (!drive->present)
        return -ENODEV;

    if (reads)
        *reads = drive->read_ops;
    if (writes)
        *writes = drive->write_ops;
    if (flushes)
        *flushes = drive->flush_ops;

    return 0;
}

void ide_reset(ide_state_t *s) {
    if (!s)
        return;

    for (int i = 0; i < IDE_NUM_CHANNELS; i++) {
        ide_software_reset(s, &s->channels[i]);
    }

    pr_info("ide: Controller reset\n");
}

int ide_attach_cdrom(ide_state_t *s, int channel, int drive_num,
                     blk_backend_t *backend) {
    if (!s || !backend)
        return -EINVAL;
    if (channel < 0 || channel >= IDE_NUM_CHANNELS)
        return -EINVAL;
    if (drive_num < 0 || drive_num >= IDE_DRIVES_PER_CHANNEL)
        return -EINVAL;

    ide_channel_t *ch = &s->channels[channel];
    ide_drive_t *drive = &ch->drives[drive_num];

    if (drive->present) {
        return -EEXIST;
    }

    drive->present = true;
    drive->drive_num = drive_num;
    drive->backend = backend;
    drive->is_atapi = true;
    drive->total_sectors = blk_get_size(backend) / CDROM_SECTOR_SIZE;
    drive->mult_sectors = 0;
    drive->sense_key = 0;
    drive->asc = 0;

    /* No CHS geometry for CD-ROM */
    drive->cylinders = 0;
    drive->heads = 0;
    drive->sectors_per_track = 0;

    /* Build ATAPI identify data */
    ide_build_identify_packet(drive);

    /* Set ATAPI signature in channel registers */
    if (ch->selected_drive == drive_num) {
        ch->status = IDE_STATUS_DRDY | IDE_STATUS_DSC;
        ch->lba_mid = 0x14;
        ch->lba_high = 0xEB;
    }

    pr_info("ide: Attached CD-ROM %d/%d (sectors=%lu, size=%lu MB)\n",
            channel, drive_num, drive->total_sectors,
            (drive->total_sectors * CDROM_SECTOR_SIZE) / (1024 * 1024));

    return 0;
}
