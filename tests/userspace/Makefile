# ===========================================================================
# QuantaVirt Userspace Test Harness
# File: tests/userspace/Makefile
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
# Builds standalone Linux test binaries that exercise QuantaVirt C modules
# in userspace (real file I/O, real sockets, etc.)
# ===========================================================================

CC       = gcc
CFLAGS   = -Wall -Wextra -g -O2 -Wno-unused-function -Wno-unused-parameter
ROOT     = ../..
INCLUDES = -I. \
           -I$(ROOT)/devices/storage/backends \
           -I$(ROOT)/hypervisor/include \
           -I$(ROOT)/boot/include \
           -I$(ROOT)/pqc/include \
           -I$(ROOT)/include \
           -I$(ROOT)/management \
           -I$(ROOT)/management/api \
           -I$(ROOT)/migration \
           -I$(ROOT)/migration/include

# Suppress warnings from kernel-originated code
CFLAGS  += -Wno-unused-result

# -----------------------------------------------------------------------
# Targets
# -----------------------------------------------------------------------

all: qcow2_test rest_api_test tcp_transport_test nvme_test ahci_test scsi_test \
     compression_test precopy_test postcopy_test migration_core_test rdma_test \
     quac100_test bridge_test nat_test virtio_net_test grpc_server_test \
     storage_api_test

qcow2_test: qcow2_test.c $(ROOT)/devices/storage/backends/qcow2.c compat.h
	$(CC) $(CFLAGS) $(INCLUDES) \
		-include compat.h \
		-o $@ qcow2_test.c $(ROOT)/devices/storage/backends/qcow2.c

# rest_api_test #includes rest_server.c directly (exposes static functions)
rest_api_test: rest_api_test.c $(ROOT)/management/api/rest_server.c
	$(CC) $(CFLAGS) $(INCLUDES) \
		-o $@ rest_api_test.c -lpthread

# tcp_transport_test #includes tcp.c directly (exposes static functions)
# Uses compat.h via -include for kernel API mapping
tcp_transport_test: tcp_transport_test.c $(ROOT)/migration/transport/tcp.c compat.h
	$(CC) $(CFLAGS) $(INCLUDES) \
		-o $@ tcp_transport_test.c

# nvme_test #includes nvme.c directly (exposes static functions)
nvme_test: nvme_test.c $(ROOT)/devices/storage/nvme.c mock_blk_backend.h compat.h
	$(CC) $(CFLAGS) $(INCLUDES) \
		-I$(ROOT)/devices/storage \
		-o $@ nvme_test.c

# ahci_test #includes ahci.c directly (exposes static functions)
ahci_test: ahci_test.c $(ROOT)/devices/storage/ahci.c mock_blk_backend.h compat.h
	$(CC) $(CFLAGS) $(INCLUDES) \
		-I$(ROOT)/devices/storage \
		-o $@ ahci_test.c

# scsi_test #includes scsi.c directly (exposes static functions)
scsi_test: scsi_test.c $(ROOT)/devices/storage/scsi.c mock_blk_backend.h compat.h
	$(CC) $(CFLAGS) $(INCLUDES) \
		-I$(ROOT)/devices/storage \
		-o $@ scsi_test.c

# compression_test #includes compression.c directly
compression_test: compression_test.c $(ROOT)/migration/compression.c compat.h
	$(CC) $(CFLAGS) $(INCLUDES) \
		-o $@ compression_test.c

# precopy_test #includes precopy.c directly
precopy_test: precopy_test.c $(ROOT)/migration/precopy.c compat.h
	$(CC) $(CFLAGS) $(INCLUDES) \
		-o $@ precopy_test.c

# postcopy_test #includes postcopy.c directly
postcopy_test: postcopy_test.c $(ROOT)/migration/postcopy.c compat.h
	$(CC) $(CFLAGS) $(INCLUDES) \
		-o $@ postcopy_test.c

# migration_core_test #includes migration_core.c directly
migration_core_test: migration_core_test.c $(ROOT)/migration/migration_core.c compat.h
	$(CC) $(CFLAGS) $(INCLUDES) \
		-o $@ migration_core_test.c

# rdma_test #includes rdma.c directly
rdma_test: rdma_test.c $(ROOT)/migration/transport/rdma.c compat.h
	$(CC) $(CFLAGS) $(INCLUDES) \
		-o $@ rdma_test.c

# quac100_test #includes QUAC100 driver modules directly via emulator
quac100_test: quac100_test.c quac100_emulator.h compat.h \
              $(ROOT)/pqc/quac100/quac100_core.h \
              $(ROOT)/pqc/quac100/quac100_dma.c \
              $(ROOT)/pqc/quac100/quac100_mmio.c \
              $(ROOT)/pqc/quac100/quac100_mlkem.c \
              $(ROOT)/pqc/quac100/quac100_mldsa.c
	$(CC) $(CFLAGS) $(INCLUDES) \
		-I$(ROOT)/pqc/quac100 \
		-o $@ quac100_test.c

# bridge_test #includes bridge.c directly (exposes static functions)
bridge_test: bridge_test.c $(ROOT)/devices/network/backends/bridge.c \
             $(ROOT)/devices/network/backends/backend.h compat.h
	$(CC) $(CFLAGS) $(INCLUDES) \
		-I$(ROOT)/devices/network \
		-o $@ bridge_test.c

# nat_test #includes nat.c directly (exposes static functions)
nat_test: nat_test.c $(ROOT)/devices/network/backends/nat.c \
          $(ROOT)/devices/network/backends/backend.h compat.h
	$(CC) $(CFLAGS) $(INCLUDES) \
		-I$(ROOT)/devices/network \
		-o $@ nat_test.c

# virtio_net_test #includes virtio_net.c directly (exposes static functions)
virtio_net_test: virtio_net_test.c $(ROOT)/devices/network/virtio_net.c \
                 $(ROOT)/devices/network/backends/backend.h compat.h
	$(CC) $(CFLAGS) $(INCLUDES) \
		-I$(ROOT)/devices/network \
		-o $@ virtio_net_test.c

# grpc_server_test #includes grpc_server.c directly (exposes static functions)
grpc_server_test: grpc_server_test.c $(ROOT)/management/api/grpc_server.c
	$(CC) $(CFLAGS) $(INCLUDES) \
		-o $@ grpc_server_test.c -lpthread

# storage_api_test #includes storage_api.c directly (exposes static functions)
storage_api_test: storage_api_test.c $(ROOT)/management/api/storage_api.c
	$(CC) $(CFLAGS) $(INCLUDES) -Wno-free-nonheap-object \
		-o $@ storage_api_test.c -lpthread

test: all
	@echo "=== Running QCOW2 test ==="
	./qcow2_test
	@echo ""
	@echo "=== Running REST API test ==="
	./rest_api_test
	@echo ""
	@echo "=== Running TCP Transport test ==="
	./tcp_transport_test
	@echo ""
	@echo "=== Running NVMe test ==="
	./nvme_test
	@echo ""
	@echo "=== Running AHCI test ==="
	./ahci_test
	@echo ""
	@echo "=== Running SCSI test ==="
	./scsi_test
	@echo ""
	@echo "=== Running Compression test ==="
	./compression_test
	@echo ""
	@echo "=== Running Precopy test ==="
	./precopy_test
	@echo ""
	@echo "=== Running Postcopy test ==="
	./postcopy_test
	@echo ""
	@echo "=== Running Migration Core test ==="
	./migration_core_test
	@echo ""
	@echo "=== Running RDMA test ==="
	./rdma_test
	@echo ""
	@echo "=== Running QUAC100 test ==="
	./quac100_test
	@echo ""
	@echo "=== Running Bridge test ==="
	./bridge_test
	@echo ""
	@echo "=== Running NAT test ==="
	./nat_test
	@echo ""
	@echo "=== Running VirtIO-net test ==="
	./virtio_net_test
	@echo ""
	@echo "=== Running gRPC Server test ==="
	./grpc_server_test
	@echo ""
	@echo "=== Running Storage API test ==="
	./storage_api_test
	@echo ""

clean:
	rm -f qcow2_test rest_api_test tcp_transport_test nvme_test ahci_test scsi_test \
	      compression_test precopy_test postcopy_test migration_core_test rdma_test \
	      quac100_test bridge_test nat_test virtio_net_test grpc_server_test \
	      storage_api_test

.PHONY: all test clean
