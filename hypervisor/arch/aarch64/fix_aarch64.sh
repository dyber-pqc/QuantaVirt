#!/bin/bash
# ===========================================================================
# QuantaVirt AArch64 - Compilation Fix Script
# Run from: /mnt/d/quantavirt/quantavirt/hypervisor/arch/aarch64/
# ===========================================================================

echo "Fixing AArch64 compilation issues..."

# ===========================================================================
# Fix 1: el2/el2_exit.c - unused variables
# ===========================================================================
echo "[1/9] Fixing el2/el2_exit.c..."

# Add __attribute__((unused)) to ec_names
sed -i 's/static const char \*ec_names\[\] = {/static const char *ec_names[] __attribute__((unused)) = {/' el2/el2_exit.c 2>/dev/null || true

# Check if (void)arg1 already exists
if ! grep -q "(void)arg1" el2/el2_exit.c; then
    sed -i '/uint64_t arg3 = vcpu->gp.x\[3\];/a\    (void)arg1; (void)arg2; (void)arg3;  /* Suppress unused */' el2/el2_exit.c
fi

# Check if (void)is_write already exists  
if ! grep -q "(void)is_write" el2/el2_exit.c; then
    sed -i '/int isv = (iss & ESR_DABT_ISV)/a\    (void)is_write; (void)isv;  /* Suppress unused */' el2/el2_exit.c
fi

# ===========================================================================
# Fix 2: el2/el2_init.c - size_t and unused variables
# ===========================================================================
echo "[2/9] Fixing el2/el2_init.c..."

sed -i 's/for (size_t i = 0;/for (uint32_t i = 0;/' el2/el2_init.c 2>/dev/null || true

# Fix vcpu_reset - only if not already fixed
if grep -q "return vcpu_init(vcpu, vmid);" el2/el2_init.c; then
    sed -i 's/return vcpu_init(vcpu, vmid);/int ret = vcpu_init(vcpu, vmid); vcpu->vttbr_el2 = vttbr; vcpu->vtcr_el2 = vtcr; return ret;/' el2/el2_init.c
fi

# ===========================================================================
# Fix 3: el2/el2_entry.S - assembly errors
# ===========================================================================
echo "[3/9] Fixing el2/el2_entry.S..."

sed -i 's/ldp     x0, x0, \[sp\], #16/ldp     x0, x1, [sp], #16/' el2/el2_entry.S 2>/dev/null || true
sed -i 's/stp     w1, w2, \[x0, #512\]/str     w1, [x0, #512]\n    str     w2, [x0, #516]/' el2/el2_entry.S 2>/dev/null || true
sed -i 's/ldp     w1, w2, \[x0, #512\]/ldr     w1, [x0, #512]\n    ldr     w2, [x0, #516]/' el2/el2_entry.S 2>/dev/null || true

# ===========================================================================
# Fix 4: gic/gic.h - add ICC_SRE_EL2 definition  
# ===========================================================================
echo "[4/9] Fixing gic/gic.h..."

if ! grep -q "ICC_SRE_EL2" gic/gic.h; then
    sed -i '/ICH_AP0R0_EL2/i #define ICC_SRE_EL2             "S3_4_C12_C9_5"' gic/gic.h
fi

# ===========================================================================
# Fix 5: smmu/smmu.h - add size_t and NULL typedef
# ===========================================================================
echo "[5/9] Fixing smmu/smmu.h..."

if ! grep -q "_SIZE_T_DEFINED" smmu/smmu.h; then
    cat smmu/smmu.h | sed '/#include <stdbool.h>/a\
\
/* Freestanding type definitions */\
#ifndef _SIZE_T_DEFINED\
#define _SIZE_T_DEFINED\
typedef unsigned long size_t;\
#endif\
\
#ifndef NULL\
#define NULL ((void *)0)\
#endif' > smmu/smmu.h.tmp && mv smmu/smmu.h.tmp smmu/smmu.h
fi

# ===========================================================================
# Fix 6: gic/vgic.c - add types and extern declarations
# ===========================================================================
echo "[6/9] Fixing gic/vgic.c..."

if ! grep -q "_SIZE_T_DEFINED" gic/vgic.c; then
    cat gic/vgic.c | sed '/#include "gic.h"/a\
\
/* Freestanding type definitions */\
#ifndef NULL\
#define NULL ((void *)0)\
#endif\
\
#ifndef _SIZE_T_DEFINED\
#define _SIZE_T_DEFINED\
typedef unsigned long size_t;\
#endif\
\
/* External GIC hardware functions */\
extern uint32_t gic_get_num_lrs(void);\
extern uint32_t gic_get_num_pri_bits(void);\
extern void gic_write_lr(uint32_t lr, uint64_t val);\
extern uint64_t gic_read_lr(uint32_t lr);' > gic/vgic.c.tmp && mv gic/vgic.c.tmp gic/vgic.c
fi

# ===========================================================================
# Fix 7: smmu/smmu.c - add NULL definition  
# ===========================================================================
echo "[7/9] Fixing smmu/smmu.c..."

if ! grep -q "define NULL" smmu/smmu.c; then
    cat smmu/smmu.c | sed '/#include "smmu.h"/a\
\
/* Freestanding NULL definition */\
#ifndef NULL\
#define NULL ((void *)0)\
#endif' > smmu/smmu.c.tmp && mv smmu/smmu.c.tmp smmu/smmu.c
fi

# ===========================================================================
# Fix 8: stage2/stage2.c - add types
# ===========================================================================
echo "[8/9] Fixing stage2/stage2.c..."

if ! grep -q "_SIZE_T_DEFINED" stage2/stage2.c; then
    cat stage2/stage2.c | sed '/#include "stage2.h"/a\
\
/* Freestanding type definitions */\
#ifndef NULL\
#define NULL ((void *)0)\
#endif\
\
#ifndef _SIZE_T_DEFINED\
#define _SIZE_T_DEFINED\
typedef unsigned long size_t;\
#endif' > stage2/stage2.c.tmp && mv stage2/stage2.c.tmp stage2/stage2.c
fi

# ===========================================================================
# Fix 9: Makefile - add include paths
# ===========================================================================
echo "[9/9] Fixing Makefile..."

if ! grep -q 'I\$(SRCDIR)/el2' Makefile; then
    sed -i '/CFLAGS += -I.*include.*include/a CFLAGS += -I$(SRCDIR)/el2 -I$(SRCDIR)/gic -I$(SRCDIR)/smmu -I$(SRCDIR)/stage2' Makefile
fi

# ===========================================================================
# Done
# ===========================================================================
echo ""
echo "=========================================="
echo "All fixes applied!"
echo "=========================================="
echo ""
echo "Now run:"
echo "  make clean && make"
echo ""