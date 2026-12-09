/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
 *
 * VFIO DMA isolation check, run inside the passthrough test VM
 * (scripts/testing/passthrough-vm-test.sh) on a device the agent handed to
 * vfio-pci:
 *
 *   vfio_dma_test GROUP PCI_ADDRESS [HOST_GROUP]
 *
 * Opens the IOMMU group the way QEMU does, attaches it to a type1 IOMMU
 * container, maps a DMA window, checks the IOMMU refuses an overlapping
 * mapping, reads the device's config space through VFIO, and unmaps. With
 * HOST_GROUP (a group still owned by a host driver) it also checks that
 * group cannot be opened for userspace DMA. Prints "VFIO_DMA_TEST: PASS".
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <linux/vfio.h>

#define IOVA   0x100000ULL
#define WINDOW (1ULL << 20)

static int failures;

static void check(int ok, const char *what)
{
    printf("VFIO_DMA_TEST: %s: %s\n", ok ? "ok" : "FAILED", what);
    if (!ok)
        failures++;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s GROUP PCI_ADDRESS [HOST_GROUP]\n", argv[0]);
        return 2;
    }
    char path[64];

    int container = open("/dev/vfio/vfio", O_RDWR);
    check(container >= 0, "open /dev/vfio/vfio");
    if (container < 0)
        return 1;
    check(ioctl(container, VFIO_GET_API_VERSION) == VFIO_API_VERSION, "VFIO API version");
    int type = VFIO_TYPE1v2_IOMMU;
    if (ioctl(container, VFIO_CHECK_EXTENSION, type) != 1)
        type = VFIO_TYPE1_IOMMU;
    check(ioctl(container, VFIO_CHECK_EXTENSION, type) == 1, "type1 IOMMU backend");

    snprintf(path, sizeof(path), "/dev/vfio/%s", argv[1]);
    int group = open(path, O_RDWR);
    check(group >= 0, "open the device's IOMMU group");
    if (group < 0)
        return 1;

    struct vfio_group_status st = { .argsz = sizeof(st) };
    check(ioctl(group, VFIO_GROUP_GET_STATUS, &st) == 0 &&
          (st.flags & VFIO_GROUP_FLAGS_VIABLE),
          "group is viable (every device in it is owned by vfio)");
    check(ioctl(group, VFIO_GROUP_SET_CONTAINER, &container) == 0, "attach group to container");
    check(ioctl(container, VFIO_SET_IOMMU, type) == 0, "enable the IOMMU for the container");

    void *buf = mmap(NULL, WINDOW, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(buf != MAP_FAILED, "allocate DMA buffer");
    memset(buf, 0x5a, WINDOW);

    struct vfio_iommu_type1_dma_map map = {
        .argsz = sizeof(map),
        .flags = VFIO_DMA_MAP_FLAG_READ | VFIO_DMA_MAP_FLAG_WRITE,
        .vaddr = (uintptr_t)buf,
        .iova = IOVA,
        .size = WINDOW,
    };
    check(ioctl(container, VFIO_IOMMU_MAP_DMA, &map) == 0, "map a 1 MiB DMA window at IOVA 0x100000");
    errno = 0;
    check(ioctl(container, VFIO_IOMMU_MAP_DMA, &map) != 0 && errno == EEXIST,
          "IOMMU refuses an overlapping mapping");

    int dev = ioctl(group, VFIO_GROUP_GET_DEVICE_FD, argv[2]);
    check(dev >= 0, "get the device through its group");
    if (dev >= 0) {
        struct vfio_region_info reg = { .argsz = sizeof(reg),
                                        .index = VFIO_PCI_CONFIG_REGION_INDEX };
        uint16_t vendor = 0;
        int ok = ioctl(dev, VFIO_DEVICE_GET_REGION_INFO, &reg) == 0 &&
                 pread(dev, &vendor, 2, (off_t)reg.offset) == 2;
        printf("VFIO_DMA_TEST: config space vendor 0x%04x\n", vendor);
        check(ok && vendor == 0x8086, "read the device's config space through VFIO");
        close(dev);
    }

    struct vfio_iommu_type1_dma_unmap unmap = {
        .argsz = sizeof(unmap), .iova = IOVA, .size = WINDOW,
    };
    check(ioctl(container, VFIO_IOMMU_UNMAP_DMA, &unmap) == 0 && unmap.size == WINDOW,
          "unmap the DMA window");

    if (argc > 3) {
        snprintf(path, sizeof(path), "/dev/vfio/%s", argv[3]);
        int host = open(path, O_RDWR);
        check(host < 0, "a group still owned by a host driver cannot be opened for DMA");
        if (host >= 0)
            close(host);
    }

    close(group);
    close(container);
    printf("VFIO_DMA_TEST: %s\n", failures ? "FAIL" : "PASS");
    return failures ? 1 : 0;
}
