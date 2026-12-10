# Live Migration Specification

## Overview

QuantaVirt supports live migration of running VMs between hosts with minimal
downtime. All migration traffic is encrypted using PQC-secured tunnels. Both
precopy and postcopy strategies are supported.

## Migration Protocol State Machine

```
  +--------+    initiate    +------------+    PQC handshake    +-----------+
  | Idle   |--------------->| Handshake  |-------------------->| Precopy   |
  +--------+                +------------+                     +-----------+
                                  |                                  |
                             fail |                       converged  |
                                  v                                  v
                            +----------+                      +-----------+
                            | Failed   |                      | Stop-Copy |
                            +----------+                      +-----------+
                                  ^                                  |
                             fail |                        complete  |
                                  |                                  v
                            +----------+     resume          +-----------+
                            | Rollback |<--------------------|  Resume   |
                            +----------+                     +-----------+
                                                                   |
                                                           success |
                                                                   v
                                                            +-----------+
                                                            | Completed |
                                                            +-----------+
```

**States**:
- **Idle**: No migration in progress.
- **Handshake**: PQC key exchange and capability negotiation.
- **Precopy**: Iterative dirty page transfer while VM continues running.
- **Stop-Copy**: VM paused; final state and remaining pages transferred.
- **Resume**: Destination host starts the VM.
- **Completed**: Migration finished; source VM resources released.
- **Failed**: Unrecoverable error; source VM continues running.
- **Rollback**: Error during stop-copy or resume; revert to source.

## Wire Format

All migration messages use a binary framing protocol over the PQC tunnel.

### Frame Header

```
  0                   1                   2                   3
  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |    Version    |     Type      |           Flags               |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |                        Sequence Number                        |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |                        Payload Length                          |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |                     Payload (variable)                        |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field           | Size    | Description                              |
|-----------------|---------|------------------------------------------|
| Version         | 1 byte  | Protocol version (current: 0x01)         |
| Type            | 1 byte  | Message type code                        |
| Flags           | 2 bytes | Control flags (compressed, encrypted)    |
| Sequence Number | 4 bytes | Monotonically increasing sequence        |
| Payload Length  | 4 bytes | Length of payload in bytes                |
| Payload         | variable| Type-specific payload data               |

### Message Types

| Code | Type              | Direction      | Description                  |
|------|-------------------|----------------|------------------------------|
| 0x01 | HELLO             | Src -> Dst     | Version and capability       |
| 0x02 | HELLO_ACK         | Dst -> Src     | Accepted capabilities        |
| 0x03 | KEM_PUBKEY        | Dst -> Src     | ML-KEM public key            |
| 0x04 | KEM_CIPHERTEXT    | Src -> Dst     | ML-KEM encapsulated secret   |
| 0x05 | TUNNEL_READY      | Dst -> Src     | Encrypted tunnel established |
| 0x10 | VM_CONFIG         | Src -> Dst     | VM configuration             |
| 0x11 | VCPU_STATE        | Src -> Dst     | VCPU register state          |
| 0x12 | DEVICE_STATE      | Src -> Dst     | Device model state           |
| 0x20 | PAGE_BATCH        | Src -> Dst     | Batch of memory pages        |
| 0x21 | PAGE_ACK          | Dst -> Src     | Acknowledge received pages   |
| 0x22 | DIRTY_BITMAP      | Src -> Dst     | Dirty page bitmap            |
| 0x30 | STOP_COPY_BEGIN   | Src -> Dst     | Entering stop-and-copy phase |
| 0x31 | STOP_COPY_DONE    | Src -> Dst     | All state transferred        |
| 0x32 | RESUME_ACK        | Dst -> Src     | VM resumed on destination    |
| 0xF0 | ERROR             | Either         | Error message                |
| 0xFF | ABORT             | Either         | Abort migration              |

## PQC Handshake Sequence

```
  Source Host                                    Destination Host
      |                                                |
      |  HELLO (version, capabilities)                 |
      |----------------------------------------------->|
      |                                                |
      |  HELLO_ACK (accepted capabilities)             |
      |<-----------------------------------------------|
      |                                                |
      |  KEM_PUBKEY (ML-KEM-768 public key)            |
      |<-----------------------------------------------|
      |                                                |
      |  [encapsulate: shared_secret, ciphertext]      |
      |                                                |
      |  KEM_CIPHERTEXT (ciphertext)                   |
      |----------------------------------------------->|
      |                                                |
      |  [decapsulate: recover shared_secret]          |
      |                                                |
      |  TUNNEL_READY                                  |
      |<-----------------------------------------------|
      |                                                |
      |  === AES-256-GCM encrypted tunnel ===          |
```

The shared secret from ML-KEM is used to derive AES-256-GCM keys for the
data tunnel. Key derivation uses HKDF-SHA256 with context strings for
separate encryption and authentication keys.

## Page Transfer Format

### PAGE_BATCH Payload

| Field          | Size      | Description                            |
|----------------|-----------|----------------------------------------|
| batch_id       | 4 bytes   | Batch identifier                       |
| page_count     | 4 bytes   | Number of pages in this batch          |
| pages[]        | variable  | Array of page entries                  |

### Page Entry

| Field          | Size      | Description                            |
|----------------|-----------|----------------------------------------|
| gpa            | 8 bytes   | Guest physical address                 |
| flags          | 2 bytes   | Compressed, zero-page, large-page      |
| data_length    | 4 bytes   | Compressed data length (0 for zero)    |
| data           | variable  | Page data (omitted for zero pages)     |

## Compression

Page data is compressed before transfer to reduce bandwidth requirements.

| Algorithm | Compression Ratio | Speed        | Used When             |
|-----------|-------------------|--------------|-----------------------|
| LZ4       | ~2.5x typical     | 4+ GiB/s     | Default               |
| Zstd      | ~3.5x typical     | 1.5 GiB/s    | Slow networks         |
| None      | 1.0x              | Wire speed   | Fast local networks   |

Zero pages (pages filled entirely with zeros) are detected and transmitted
as a flag bit without any data payload.

## Downtime Budget

The downtime budget controls the maximum acceptable VM pause time during the
stop-and-copy phase.

| Parameter           | Default    | Range           | Description           |
|---------------------|------------|-----------------|-----------------------|
| max_downtime_ms     | 300        | 10--30000       | Maximum pause time    |
| convergence_threshold| 50 MiB   | 1 MiB--1 GiB   | Dirty rate to trigger stop |
| max_iterations      | 30         | 1--100          | Max precopy rounds    |
| bandwidth_limit     | 0 (auto)   | 0--100 Gbps    | Migration bandwidth   |

### Convergence Algorithm

1. Transfer all guest memory in the first precopy iteration.
2. Track dirty pages during transfer.
3. Re-send dirty pages in the next iteration.
4. If the dirty page rate drops below `convergence_threshold`, enter
   stop-and-copy.
5. If `max_iterations` is reached without convergence, either:
   - Enter stop-and-copy (may exceed downtime budget).
   - Switch to postcopy mode (if enabled).
   - Abort the migration.

## Postcopy Migration

When enabled, postcopy transfers the VM to the destination with minimal
initial state, then fetches pages on demand as the guest accesses them.

```
  Source                           Destination
    |  minimal state transfer        |
    |------------------------------->|
    |                                | resume VM
    |                                |
    |  page fault (GPA 0x1000)       |
    |<-------------------------------|
    |  page data (GPA 0x1000)        |
    |------------------------------->|
    |                                | resolve fault
```

**Tradeoffs**:
- Lower total downtime than precopy for write-heavy workloads.
- Guest may experience page fault latency after migration.
- Source host must remain available until all pages are transferred.

## Error Recovery

| Error Condition               | Recovery Action                        |
|-------------------------------|----------------------------------------|
| Network timeout               | Retry with exponential backoff (3x)   |
| PQC handshake failure         | Abort, log error, VM continues on src |
| Destination out of memory     | Abort, VM continues on source         |
| Destination VM resume failure | Rollback: restart VM on source        |
| Source crash during stop-copy | Destination discards state; VM lost   |
| Integrity check failure       | Abort, re-initiate from scratch       |

## Host-Agent (QEMU) Migration Transport

VMs run by the host agent (`tools/quantavirt-agent`) under the system QEMU
use QEMU's own migration stream, carried between agents by a post-quantum
TLS tunnel (`tools/quantavirt-agent/src/migration.rs`). QEMU never migrates
over the network directly:

```
source host                                        destination host
QEMU --migrate unix:<vm_dir>/migrate-out.sock--> agent
          agent ==TLS 1.3, X25519MLKEM768, mutual cert pinning==> agent
                     agent --> unix:<vm_dir>/migrate-in.sock QEMU (-incoming)
```

- **Key exchange**: only the hybrid `X25519MLKEM768` group (ML-KEM-768 +
  X25519) is offered and accepted, over TLS 1.3 only. A peer that cannot do
  it fails the handshake; there is no classical fallback. Both agents check
  the negotiated group again after the handshake and log it.
- **Authentication**: both agents present their agent certificate (the one
  that serves the agent API, `[tls]`), and each pins the other's SHA-256
  fingerprint. `[migration] trusted_peers` optionally restricts which
  fingerprints an agent will accept at all.
- **No plaintext path**: the former `dest_uri` field (`tcp:host:port`) is
  refused, and the agent only gives QEMU local migration URIs
  (`unix:` sockets; on hosts without Unix sockets, `tcp:127.0.0.1:<port>`).

Sequence (driven by QuantaCenter):

1. `GET  /api/v1/migration/identity` on the source agent returns its
   `cert_sha256`.
2. Register the VM on the destination agent (`POST /api/v1/vms`, same
   configuration, shared storage), then
   `POST /api/v1/vms/:id/migrate/incoming {"source_cert_sha256": ...}`.
   The destination starts QEMU with `-incoming`, listens on a port from
   `[migration] port_min..=port_max` (default 49152-49215), and returns
   `{"port", "cert_sha256", "kex_group", "expires_in_secs"}`. If no
   authenticated source connects within `incoming_timeout_secs` (default
   120), it stops the waiting QEMU.
3. `POST /api/v1/vms/:id/migrate {"dest_host", "dest_port",
   "dest_cert_sha256"}` on the source agent. The source completes the
   handshake and waits for the destination's confirmation (sent only after
   it has verified the source certificate and attached its QEMU) before it
   issues QMP `migrate` to its local socket. Connections that fail
   authentication do not cancel the destination's wait.
4. Poll `GET /api/v1/vms/:id/migrate/status` on the source until
   `completed`, then stop the source VM.

Agent configuration:

```toml
[migration]
listen_host = "0.0.0.0"       # destination listener address
port_min = 49152              # open this range between hosts
port_max = 49215
incoming_timeout_secs = 120
connect_timeout_secs = 15
trusted_peers = []            # optional allow-list of peer agent fingerprints
```

## Further Reading

- [PQC Architecture](../architecture/pqc.md)
- [Memory Architecture](../architecture/memory.md)
- [VM Specification](vm_spec.md)
