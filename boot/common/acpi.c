/* ===========================================================================
 * QuantaVirt Hypervisor - ACPI Support Implementation
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ACPI table parsing for hardware discovery.
 * ===========================================================================
 */

#include <boot/acpi.h>
#include <boot/print.h>
#include <boot/string.h>
#include <boot/memory.h>

/* ===========================================================================
 * Static Data
 * ===========================================================================
 */

/* Parsed ACPI information */
static acpi_info_t acpi_info;
static bool acpi_initialized = false;

/* ===========================================================================
 * Internal Helper Functions
 * ===========================================================================
 */

/**
 * Verify checksum of a memory region
 */
bool acpi_verify_checksum(const void *table, size_t length)
{
    const uint8_t *bytes = (const uint8_t *)table;
    uint8_t sum = 0;
    
    for (size_t i = 0; i < length; i++) {
        sum += bytes[i];
    }
    
    return sum == 0;
}

/* Use standard memory functions from memory.h */

/**
 * Search for RSDP in a memory range
 */
static acpi_rsdp_t *find_rsdp_in_range(uint64_t start, uint64_t end)
{
    /* RSDP must be 16-byte aligned */
    start = (start + 15) & ~15ULL;
    
    for (uint64_t addr = start; addr < end; addr += 16) {
        acpi_rsdp_t *rsdp = (acpi_rsdp_t *)addr;
        
        /* Check signature */
        if (memcmp(rsdp->signature, ACPI_SIG_RSDP, 8) != 0) {
            continue;
        }
        
        /* Verify v1 checksum (first 20 bytes) */
        if (!acpi_verify_checksum(rsdp, 20)) {
            continue;
        }
        
        /* If ACPI 2.0+, verify extended checksum */
        if (rsdp->revision >= 2) {
            if (!acpi_verify_checksum(rsdp, rsdp->length)) {
                continue;
            }
        }
        
        return rsdp;
    }
    
    return NULL;
}

/**
 * Find RSDP (Root System Description Pointer)
 */
static acpi_rsdp_t *find_rsdp(uint64_t hint)
{
    acpi_rsdp_t *rsdp = NULL;
    
    /* If we have a hint (e.g., from Multiboot2), try it first */
    if (hint != 0) {
        rsdp = (acpi_rsdp_t *)hint;
        
        /* Verify the hint */
        if (memcmp(rsdp->signature, ACPI_SIG_RSDP, 8) == 0 &&
            acpi_verify_checksum(rsdp, 20)) {
            kprintf("[ACPI] Found RSDP at hint address 0x%llx\n", hint);
            return rsdp;
        }
    }
    
    /* Search EBDA (Extended BIOS Data Area) - first 1KB */
    /* EBDA pointer is at 0x40E - use volatile to prevent optimization issues */
    /* Use asm to hide the address from the compiler's static analysis */
    uint16_t ebda_seg;
    {
        volatile uint16_t *ebda_ptr;
        uintptr_t addr = 0x40E;
        /* Use inline asm to prevent compiler from seeing through the address */
        __asm__ __volatile__("" : "=r"(addr) : "0"(addr));
        ebda_ptr = (volatile uint16_t *)addr;
        ebda_seg = *ebda_ptr;
    }
    uint64_t ebda_addr = (uint64_t)ebda_seg << 4;
    
    if (ebda_addr >= 0x80000 && ebda_addr < 0xA0000) {
        rsdp = find_rsdp_in_range(ebda_addr, ebda_addr + 1024);
        if (rsdp) {
            kprintf("[ACPI] Found RSDP in EBDA at 0x%llx\n", (uint64_t)rsdp);
            return rsdp;
        }
    }
    
    /* Search BIOS ROM area: 0xE0000 - 0xFFFFF */
    rsdp = find_rsdp_in_range(ACPI_RSDP_BIOS_START, ACPI_RSDP_BIOS_END);
    if (rsdp) {
        kprintf("[ACPI] Found RSDP in BIOS ROM at 0x%llx\n", (uint64_t)rsdp);
        return rsdp;
    }
    
    return NULL;
}

/**
 * Parse MADT table
 */
static int parse_madt(const acpi_madt_t *madt)
{
    if (!madt) {
        return -1;
    }
    
    kprintf("[ACPI] Parsing MADT (Local APIC: 0x%08x, Flags: 0x%08x)\n",
            madt->local_apic_addr, madt->flags);
    
    /* Store local APIC address */
    acpi_info.local_apic_addr = madt->local_apic_addr;
    acpi_info.pcat_compat = (madt->flags & ACPI_MADT_PCAT_COMPAT) != 0;
    
    /* Parse entries */
    const uint8_t *ptr = (const uint8_t *)(madt + 1);
    const uint8_t *end = (const uint8_t *)madt + madt->header.length;
    
    while (ptr < end) {
        const acpi_madt_entry_header_t *entry = (const acpi_madt_entry_header_t *)ptr;
        
        if (entry->length < 2 || ptr + entry->length > end) {
            break;
        }
        
        switch (entry->type) {
        case ACPI_MADT_LOCAL_APIC: {
            const acpi_madt_local_apic_t *lapic = (const acpi_madt_local_apic_t *)entry;
            
            if (acpi_info.cpu_count < ACPI_MAX_CPUS) {
                acpi_cpu_info_t *cpu = &acpi_info.cpus[acpi_info.cpu_count];
                cpu->apic_id = lapic->apic_id;
                cpu->acpi_processor_id = lapic->acpi_processor_id;
                cpu->acpi_uid = lapic->acpi_processor_id;  /* Same for legacy entries */
                cpu->enabled = (lapic->flags & ACPI_MADT_LAPIC_ENABLED) != 0;
                cpu->is_x2apic = false;
                acpi_info.cpu_count++;
                
                kprintf("[ACPI]   CPU %u: APIC ID %u, %s\n",
                        acpi_info.cpu_count - 1,
                        cpu->apic_id,
                        cpu->enabled ? "enabled" : "disabled");
            }
            break;
        }
        
        case ACPI_MADT_IO_APIC: {
            const acpi_madt_io_apic_t *ioapic = (const acpi_madt_io_apic_t *)entry;
            
            if (acpi_info.ioapic_count < ACPI_MAX_IOAPICS) {
                acpi_ioapic_info_t *info = &acpi_info.ioapics[acpi_info.ioapic_count];
                info->id = ioapic->io_apic_id;
                info->address = ioapic->io_apic_addr;
                info->gsi_base = ioapic->gsi_base;
                acpi_info.ioapic_count++;
                
                kprintf("[ACPI]   I/O APIC %u: ID %u, Addr 0x%08x, GSI base %u\n",
                        acpi_info.ioapic_count - 1,
                        info->id,
                        (uint32_t)info->address,
                        info->gsi_base);
            }
            break;
        }
        
        case ACPI_MADT_INT_SRC_OVERRIDE: {
            const acpi_madt_int_override_t *ovr = (const acpi_madt_int_override_t *)entry;
            
            if (acpi_info.int_override_count < ACPI_MAX_INT_OVERRIDES) {
                acpi_int_override_t *info = &acpi_info.int_overrides[acpi_info.int_override_count];
                info->source = ovr->source;
                info->gsi = ovr->gsi;
                info->flags = ovr->flags;
                acpi_info.int_override_count++;
                
                kprintf("[ACPI]   IRQ Override: IRQ %u -> GSI %u (flags 0x%04x)\n",
                        info->source, info->gsi, info->flags);
            }
            break;
        }
        
        case ACPI_MADT_LOCAL_APIC_NMI: {
            const acpi_madt_lapic_nmi_t *nmi = (const acpi_madt_lapic_nmi_t *)entry;
            kprintf("[ACPI]   Local APIC NMI: Processor %u, LINT%u\n",
                    nmi->acpi_processor_id, nmi->lint);
            break;
        }
        
        case ACPI_MADT_LOCAL_APIC_ADDR: {
            const acpi_madt_lapic_addr_override_t *ovr = 
                (const acpi_madt_lapic_addr_override_t *)entry;
            acpi_info.local_apic_addr = ovr->local_apic_addr;
            kprintf("[ACPI]   Local APIC Address Override: 0x%016llx\n",
                    acpi_info.local_apic_addr);
            break;
        }
        
        case ACPI_MADT_LOCAL_X2APIC: {
            const acpi_madt_local_x2apic_t *x2apic = (const acpi_madt_local_x2apic_t *)entry;
            
            if (acpi_info.cpu_count < ACPI_MAX_CPUS) {
                acpi_cpu_info_t *cpu = &acpi_info.cpus[acpi_info.cpu_count];
                cpu->apic_id = x2apic->x2apic_id;
                cpu->acpi_processor_id = 0xFF;  /* Not used for x2APIC */
                cpu->acpi_uid = x2apic->acpi_uid;
                cpu->enabled = (x2apic->flags & ACPI_MADT_LAPIC_ENABLED) != 0;
                cpu->is_x2apic = true;
                acpi_info.cpu_count++;
                
                kprintf("[ACPI]   x2APIC CPU %u: x2APIC ID %u, UID %u, %s\n",
                        acpi_info.cpu_count - 1,
                        cpu->apic_id,
                        cpu->acpi_uid,
                        cpu->enabled ? "enabled" : "disabled");
            }
            break;
        }
        
        default:
            /* Unknown entry type - skip */
            break;
        }
        
        ptr += entry->length;
    }
    
    return 0;
}

/**
 * Parse FADT table
 */
static int parse_fadt(const acpi_fadt_t *fadt)
{
    if (!fadt) {
        return -1;
    }
    
    kprintf("[ACPI] Parsing FADT (Rev %u)\n", fadt->header.revision);
    
    acpi_info.fadt_flags = fadt->flags;
    acpi_info.iapc_boot_flags = fadt->iapc_boot_arch;
    acpi_info.sci_interrupt = fadt->sci_interrupt;
    acpi_info.hw_reduced = (fadt->flags & ACPI_FADT_HW_REDUCED_ACPI) != 0;
    
    kprintf("[ACPI]   SCI Interrupt: %u\n", fadt->sci_interrupt);
    kprintf("[ACPI]   Flags: 0x%08x\n", fadt->flags);
    kprintf("[ACPI]   IA-PC Boot Flags: 0x%04x\n", fadt->iapc_boot_arch);
    
    if (acpi_info.hw_reduced) {
        kprintf("[ACPI]   Hardware-reduced ACPI mode\n");
    }
    
    if (fadt->iapc_boot_arch & ACPI_IAPC_LEGACY_DEVICES) {
        kprintf("[ACPI]   Legacy devices present\n");
    }
    
    if (fadt->iapc_boot_arch & ACPI_IAPC_8042) {
        kprintf("[ACPI]   8042 keyboard controller present\n");
    }
    
    return 0;
}

/**
 * Parse MCFG table
 */
static int parse_mcfg(const acpi_mcfg_t *mcfg)
{
    if (!mcfg) {
        return -1;
    }
    
    kprintf("[ACPI] Parsing MCFG\n");
    
    /* Calculate number of entries */
    size_t entries_size = mcfg->header.length - sizeof(acpi_mcfg_t);
    size_t num_entries = entries_size / sizeof(acpi_mcfg_entry_t);
    
    const acpi_mcfg_entry_t *entries = (const acpi_mcfg_entry_t *)(mcfg + 1);
    
    for (size_t i = 0; i < num_entries && acpi_info.pcie_config_count < ACPI_MAX_MCFG_ENTRIES; i++) {
        acpi_pcie_config_t *config = &acpi_info.pcie_configs[acpi_info.pcie_config_count];
        config->base_address = entries[i].base_address;
        config->segment = entries[i].pci_segment;
        config->start_bus = entries[i].start_bus;
        config->end_bus = entries[i].end_bus;
        acpi_info.pcie_config_count++;
        
        kprintf("[ACPI]   PCIe Segment %u: Base 0x%016llx, Buses %u-%u\n",
                config->segment,
                config->base_address,
                config->start_bus,
                config->end_bus);
    }
    
    return 0;
}

/**
 * Parse HPET table
 */
static int parse_hpet(const acpi_hpet_t *hpet)
{
    if (!hpet) {
        return -1;
    }
    
    kprintf("[ACPI] Parsing HPET\n");
    
    acpi_info.hpet_present = true;
    
    /* Extract address from Generic Address Structure */
    /* GAS format: addr_space_id(1), bit_width(1), bit_offset(1), access_size(1), address(8) */
    acpi_info.hpet_address = *(uint64_t *)(hpet->base_address + 4);
    
    kprintf("[ACPI]   HPET Address: 0x%016llx\n", acpi_info.hpet_address);
    kprintf("[ACPI]   HPET Number: %u\n", hpet->hpet_number);
    kprintf("[ACPI]   Minimum Tick: %u\n", hpet->minimum_tick);
    
    return 0;
}

/**
 * Parse DMAR table (Intel VT-d)
 */
static int parse_dmar(const acpi_dmar_t *dmar)
{
    if (!dmar) {
        return -1;
    }
    
    kprintf("[ACPI] Parsing DMAR (Intel VT-d)\n");
    
    acpi_info.dmar_present = true;
    acpi_info.host_addr_width = dmar->host_address_width + 1;
    acpi_info.interrupt_remap = (dmar->flags & ACPI_DMAR_INTR_REMAP) != 0;
    
    kprintf("[ACPI]   Host Address Width: %u bits\n", acpi_info.host_addr_width);
    kprintf("[ACPI]   Interrupt Remapping: %s\n",
            acpi_info.interrupt_remap ? "supported" : "not supported");
    
    if (dmar->flags & ACPI_DMAR_X2APIC_OPT_OUT) {
        kprintf("[ACPI]   x2APIC opt-out requested\n");
    }
    
    return 0;
}

/**
 * Parse tables from RSDT/XSDT
 */
static int parse_tables(bool use_xsdt)
{
    uint32_t num_entries;
    (void)num_entries;  /* Mark as potentially unused */
    
    if (use_xsdt) {
        acpi_xsdt_t *xsdt = (acpi_xsdt_t *)acpi_info.xsdt_addr;
        if (!xsdt || !acpi_verify_checksum(xsdt, xsdt->header.length)) {
            kprintf("[ACPI] Invalid XSDT\n");
            return -1;
        }
        
        num_entries = (xsdt->header.length - sizeof(acpi_header_t)) / 8;
        kprintf("[ACPI] XSDT contains %u entries\n", num_entries);
        
        for (uint32_t i = 0; i < num_entries; i++) {
            uint64_t addr = xsdt->entries[i];
            acpi_header_t *header = (acpi_header_t *)addr;
            
            char sig[5] = {0};
            memcpy(sig, header->signature, 4);
            
            kprintf("[ACPI]   Table: %.4s at 0x%016llx (len %u)\n",
                    sig, addr, header->length);
            
            /* Parse known tables */
            if (memcmp(header->signature, ACPI_SIG_MADT, 4) == 0) {
                acpi_info.madt_addr = addr;
                parse_madt((acpi_madt_t *)addr);
            } else if (memcmp(header->signature, ACPI_SIG_FADT, 4) == 0) {
                acpi_info.fadt_addr = addr;
                parse_fadt((acpi_fadt_t *)addr);
            } else if (memcmp(header->signature, ACPI_SIG_MCFG, 4) == 0) {
                acpi_info.mcfg_addr = addr;
                parse_mcfg((acpi_mcfg_t *)addr);
            } else if (memcmp(header->signature, ACPI_SIG_HPET, 4) == 0) {
                acpi_info.hpet_addr = addr;
                parse_hpet((acpi_hpet_t *)addr);
            } else if (memcmp(header->signature, ACPI_SIG_DMAR, 4) == 0) {
                acpi_info.dmar_addr = addr;
                parse_dmar((acpi_dmar_t *)addr);
            }
        }
    } else {
        acpi_rsdt_t *rsdt = (acpi_rsdt_t *)acpi_info.rsdt_addr;
        if (!rsdt || !acpi_verify_checksum(rsdt, rsdt->header.length)) {
            kprintf("[ACPI] Invalid RSDT\n");
            return -1;
        }
        
        num_entries = (rsdt->header.length - sizeof(acpi_header_t)) / 4;
        kprintf("[ACPI] RSDT contains %u entries\n", num_entries);
        
        for (uint32_t i = 0; i < num_entries; i++) {
            uint64_t addr = rsdt->entries[i];
            acpi_header_t *header = (acpi_header_t *)addr;
            
            char sig[5] = {0};
            memcpy(sig, header->signature, 4);
            
            kprintf("[ACPI]   Table: %.4s at 0x%08x (len %u)\n",
                    sig, (uint32_t)addr, header->length);
            
            /* Parse known tables */
            if (memcmp(header->signature, ACPI_SIG_MADT, 4) == 0) {
                acpi_info.madt_addr = addr;
                parse_madt((acpi_madt_t *)addr);
            } else if (memcmp(header->signature, ACPI_SIG_FADT, 4) == 0) {
                acpi_info.fadt_addr = addr;
                parse_fadt((acpi_fadt_t *)addr);
            } else if (memcmp(header->signature, ACPI_SIG_MCFG, 4) == 0) {
                acpi_info.mcfg_addr = addr;
                parse_mcfg((acpi_mcfg_t *)addr);
            } else if (memcmp(header->signature, ACPI_SIG_HPET, 4) == 0) {
                acpi_info.hpet_addr = addr;
                parse_hpet((acpi_hpet_t *)addr);
            } else if (memcmp(header->signature, ACPI_SIG_DMAR, 4) == 0) {
                acpi_info.dmar_addr = addr;
                parse_dmar((acpi_dmar_t *)addr);
            }
        }
    }
    
    return 0;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Initialize ACPI subsystem
 */
int acpi_init(uint64_t rsdp_hint)
{
    if (acpi_initialized) {
        return 0;
    }
    
    kprintf("\n[ACPI] Initializing ACPI subsystem...\n");
    
    /* Clear info structure */
    memset(&acpi_info, 0, sizeof(acpi_info));
    
    /* Find RSDP */
    acpi_rsdp_t *rsdp = find_rsdp(rsdp_hint);
    if (!rsdp) {
        kprintf("[ACPI] ERROR: RSDP not found!\n");
        return -1;
    }
    
    acpi_info.rsdp_addr = (uint64_t)rsdp;
    acpi_info.revision = rsdp->revision;
    
    /* Copy OEM ID */
    memcpy(acpi_info.oem_id, rsdp->oem_id, 6);
    acpi_info.oem_id[6] = '\0';
    
    kprintf("[ACPI] RSDP found at 0x%016llx\n", acpi_info.rsdp_addr);
    kprintf("[ACPI]   Revision: %u (%s)\n", 
            rsdp->revision,
            rsdp->revision >= 2 ? "ACPI 2.0+" : "ACPI 1.0");
    kprintf("[ACPI]   OEM ID: %s\n", acpi_info.oem_id);
    
    /* Get RSDT/XSDT addresses */
    acpi_info.rsdt_addr = rsdp->rsdt_address;
    kprintf("[ACPI]   RSDT Address: 0x%08x\n", (uint32_t)acpi_info.rsdt_addr);
    
    bool use_xsdt = false;
    if (rsdp->revision >= 2 && rsdp->xsdt_address != 0) {
        acpi_info.xsdt_addr = rsdp->xsdt_address;
        kprintf("[ACPI]   XSDT Address: 0x%016llx\n", acpi_info.xsdt_addr);
        use_xsdt = true;
    }
    
    /* Parse RSDT/XSDT and all tables */
    int ret = parse_tables(use_xsdt);
    if (ret != 0) {
        kprintf("[ACPI] ERROR: Failed to parse ACPI tables\n");
        return ret;
    }
    
    acpi_initialized = true;
    kprintf("[ACPI] ACPI initialization complete\n");
    
    return 0;
}

/**
 * Get parsed ACPI information
 */
const acpi_info_t *acpi_get_info(void)
{
    if (!acpi_initialized) {
        return NULL;
    }
    return &acpi_info;
}

/**
 * Find an ACPI table by signature
 */
uint64_t acpi_find_table(const char *signature)
{
    if (!acpi_initialized) {
        return 0;
    }
    
    /* Check common cached tables first */
    if (memcmp(signature, ACPI_SIG_MADT, 4) == 0) {
        return acpi_info.madt_addr;
    }
    if (memcmp(signature, ACPI_SIG_FADT, 4) == 0) {
        return acpi_info.fadt_addr;
    }
    if (memcmp(signature, ACPI_SIG_MCFG, 4) == 0) {
        return acpi_info.mcfg_addr;
    }
    if (memcmp(signature, ACPI_SIG_HPET, 4) == 0) {
        return acpi_info.hpet_addr;
    }
    if (memcmp(signature, ACPI_SIG_DMAR, 4) == 0) {
        return acpi_info.dmar_addr;
    }
    
    /* Search XSDT/RSDT */
    bool use_xsdt = (acpi_info.xsdt_addr != 0);
    
    if (use_xsdt) {
        acpi_xsdt_t *xsdt = (acpi_xsdt_t *)acpi_info.xsdt_addr;
        uint32_t num_entries = (xsdt->header.length - sizeof(acpi_header_t)) / 8;
        
        for (uint32_t i = 0; i < num_entries; i++) {
            acpi_header_t *header = (acpi_header_t *)xsdt->entries[i];
            if (memcmp(header->signature, signature, 4) == 0) {
                return xsdt->entries[i];
            }
        }
    } else {
        acpi_rsdt_t *rsdt = (acpi_rsdt_t *)acpi_info.rsdt_addr;
        uint32_t num_entries = (rsdt->header.length - sizeof(acpi_header_t)) / 4;
        
        for (uint32_t i = 0; i < num_entries; i++) {
            acpi_header_t *header = (acpi_header_t *)(uint64_t)rsdt->entries[i];
            if (memcmp(header->signature, signature, 4) == 0) {
                return rsdt->entries[i];
            }
        }
    }
    
    return 0;
}

/**
 * Get CPU information by index
 */
const acpi_cpu_info_t *acpi_get_cpu(uint32_t index)
{
    if (!acpi_initialized || index >= acpi_info.cpu_count) {
        return NULL;
    }
    return &acpi_info.cpus[index];
}

/**
 * Get I/O APIC information by index
 */
const acpi_ioapic_info_t *acpi_get_ioapic(uint32_t index)
{
    if (!acpi_initialized || index >= acpi_info.ioapic_count) {
        return NULL;
    }
    return &acpi_info.ioapics[index];
}

/**
 * Get PCIe configuration space by index
 */
const acpi_pcie_config_t *acpi_get_pcie_config(uint32_t index)
{
    if (!acpi_initialized || index >= acpi_info.pcie_config_count) {
        return NULL;
    }
    return &acpi_info.pcie_configs[index];
}

/**
 * Get GSI for an ISA IRQ
 */
uint32_t acpi_get_gsi_for_irq(uint8_t irq, uint16_t *flags)
{
    if (!acpi_initialized) {
        /* No override, return IRQ as GSI */
        if (flags) *flags = 0;
        return irq;
    }
    
    /* Check for interrupt source overrides */
    for (uint32_t i = 0; i < acpi_info.int_override_count; i++) {
        if (acpi_info.int_overrides[i].source == irq) {
            if (flags) {
                *flags = acpi_info.int_overrides[i].flags;
            }
            return acpi_info.int_overrides[i].gsi;
        }
    }
    
    /* No override, return IRQ as GSI */
    if (flags) *flags = 0;
    return irq;
}

/**
 * Print ACPI information summary
 */
void acpi_dump_info(void)
{
    if (!acpi_initialized) {
        kprintf("[ACPI] Not initialized\n");
        return;
    }
    
    kprintf("\n=== ACPI Information Summary ===\n");
    kprintf("\nSystem Information:\n");
    kprintf("  ACPI Revision:     %u (%s)\n", 
            acpi_info.revision,
            acpi_info.revision >= 2 ? "ACPI 2.0+" : "ACPI 1.0");
    kprintf("  OEM ID:            %s\n", acpi_info.oem_id);
    kprintf("  HW-Reduced ACPI:   %s\n", acpi_info.hw_reduced ? "Yes" : "No");
    
    kprintf("\nInterrupt Controller:\n");
    kprintf("  Local APIC:        0x%016llx\n", acpi_info.local_apic_addr);
    kprintf("  8259 PICs:         %s\n", acpi_info.pcat_compat ? "Present" : "Not present");
    kprintf("  I/O APICs:         %u\n", acpi_info.ioapic_count);
    kprintf("  IRQ Overrides:     %u\n", acpi_info.int_override_count);
    
    kprintf("\nProcessors:\n");
    kprintf("  Total CPUs:        %u\n", acpi_info.cpu_count);
    
    uint32_t enabled_cpus = 0;
    for (uint32_t i = 0; i < acpi_info.cpu_count; i++) {
        if (acpi_info.cpus[i].enabled) {
            enabled_cpus++;
        }
    }
    kprintf("  Enabled CPUs:      %u\n", enabled_cpus);
    
    if (acpi_info.pcie_config_count > 0) {
        kprintf("\nPCIe Configuration:\n");
        for (uint32_t i = 0; i < acpi_info.pcie_config_count; i++) {
            kprintf("  Segment %u:         0x%016llx (buses %u-%u)\n",
                    acpi_info.pcie_configs[i].segment,
                    acpi_info.pcie_configs[i].base_address,
                    acpi_info.pcie_configs[i].start_bus,
                    acpi_info.pcie_configs[i].end_bus);
        }
    }
    
    kprintf("\nTimer:\n");
    kprintf("  HPET:              %s\n", acpi_info.hpet_present ? "Present" : "Not found");
    if (acpi_info.hpet_present) {
        kprintf("  HPET Address:      0x%016llx\n", acpi_info.hpet_address);
    }
    
    kprintf("\nIOMMU:\n");
    kprintf("  Intel VT-d (DMAR): %s\n", acpi_info.dmar_present ? "Present" : "Not found");
    if (acpi_info.dmar_present) {
        kprintf("  Host Addr Width:   %u bits\n", acpi_info.host_addr_width);
        kprintf("  Interrupt Remap:   %s\n", 
                acpi_info.interrupt_remap ? "Supported" : "Not supported");
    }
}

/**
 * Print detailed ACPI table information
 */
void acpi_dump_tables(void)
{
    if (!acpi_initialized) {
        kprintf("[ACPI] Not initialized\n");
        return;
    }
    
    kprintf("\n=== ACPI Table Addresses ===\n");
    kprintf("  RSDP:              0x%016llx\n", acpi_info.rsdp_addr);
    kprintf("  RSDT:              0x%016llx\n", acpi_info.rsdt_addr);
    
    if (acpi_info.xsdt_addr) {
        kprintf("  XSDT:              0x%016llx\n", acpi_info.xsdt_addr);
    }
    
    if (acpi_info.fadt_addr) {
        kprintf("  FADT:              0x%016llx\n", acpi_info.fadt_addr);
    }
    
    if (acpi_info.madt_addr) {
        kprintf("  MADT:              0x%016llx\n", acpi_info.madt_addr);
    }
    
    if (acpi_info.mcfg_addr) {
        kprintf("  MCFG:              0x%016llx\n", acpi_info.mcfg_addr);
    }
    
    if (acpi_info.hpet_addr) {
        kprintf("  HPET:              0x%016llx\n", acpi_info.hpet_addr);
    }
    
    if (acpi_info.dmar_addr) {
        kprintf("  DMAR:              0x%016llx\n", acpi_info.dmar_addr);
    }
    
    /* Dump all CPUs */
    kprintf("\n=== CPU Details ===\n");
    for (uint32_t i = 0; i < acpi_info.cpu_count; i++) {
        const acpi_cpu_info_t *cpu = &acpi_info.cpus[i];
        kprintf("  CPU %2u: APIC ID %3u, UID %3u, %s%s\n",
                i,
                cpu->apic_id,
                cpu->acpi_uid,
                cpu->enabled ? "enabled" : "disabled",
                cpu->is_x2apic ? " (x2APIC)" : "");
    }
    
    /* Dump I/O APICs */
    if (acpi_info.ioapic_count > 0) {
        kprintf("\n=== I/O APIC Details ===\n");
        for (uint32_t i = 0; i < acpi_info.ioapic_count; i++) {
            const acpi_ioapic_info_t *ioapic = &acpi_info.ioapics[i];
            kprintf("  I/O APIC %u: ID %u, Address 0x%08x, GSI base %u\n",
                    i, ioapic->id, (uint32_t)ioapic->address, ioapic->gsi_base);
        }
    }
    
    /* Dump IRQ overrides */
    if (acpi_info.int_override_count > 0) {
        kprintf("\n=== IRQ Override Details ===\n");
        for (uint32_t i = 0; i < acpi_info.int_override_count; i++) {
            const acpi_int_override_t *ovr = &acpi_info.int_overrides[i];
            
            const char *polarity = "conforming";
            if ((ovr->flags & ACPI_MADT_POLARITY_MASK) == ACPI_MADT_POLARITY_HIGH) {
                polarity = "active-high";
            } else if ((ovr->flags & ACPI_MADT_POLARITY_MASK) == ACPI_MADT_POLARITY_LOW) {
                polarity = "active-low";
            }
            
            const char *trigger = "conforming";
            if ((ovr->flags & ACPI_MADT_TRIGGER_MASK) == ACPI_MADT_TRIGGER_EDGE) {
                trigger = "edge";
            } else if ((ovr->flags & ACPI_MADT_TRIGGER_MASK) == ACPI_MADT_TRIGGER_LEVEL) {
                trigger = "level";
            }
            
            kprintf("  IRQ %2u -> GSI %2u (%s, %s)\n",
                    ovr->source, ovr->gsi, polarity, trigger);
        }
    }
}
