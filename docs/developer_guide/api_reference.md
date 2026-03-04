# API Reference

## Overview

QuantaVirt exposes three management interfaces:

| Interface     | Protocol       | Port    | Use Case                           |
|---------------|----------------|---------|------------------------------------|
| REST API      | HTTP/JSON      | 8443    | General management, integrations   |
| gRPC API      | Protocol Buffers| 8444   | High-performance automation        |
| Unix socket   | JSON-RPC       | N/A     | Local management on the host       |

All network APIs require TLS with post-quantum key exchange (ML-KEM). The
Unix socket API is available only to processes running on the hypervisor host.

## Authentication

### API Token Authentication

All requests must include a bearer token in the `Authorization` header:

```
Authorization: Bearer <api-token>
```

Tokens are created via `quantavirt system token create` and are signed with
ML-DSA-44. Each token has an associated RBAC role (admin, operator, viewer,
auditor).

### Token Lifecycle

| Endpoint                  | Method | Description                      |
|---------------------------|--------|----------------------------------|
| `/v1/auth/tokens`         | POST   | Create a new API token           |
| `/v1/auth/tokens`         | GET    | List active tokens               |
| `/v1/auth/tokens/{id}`    | DELETE | Revoke a token                   |

## REST API Endpoints

### Virtual Machines

| Endpoint                        | Method | Description                    |
|---------------------------------|--------|--------------------------------|
| `/v1/vms`                       | GET    | List all VMs                   |
| `/v1/vms`                       | POST   | Create a new VM                |
| `/v1/vms/{id}`                  | GET    | Get VM details                 |
| `/v1/vms/{id}`                  | PUT    | Update VM configuration        |
| `/v1/vms/{id}`                  | DELETE | Destroy a VM                   |
| `/v1/vms/{id}/start`            | POST   | Start a VM                     |
| `/v1/vms/{id}/stop`             | POST   | Stop a VM                      |
| `/v1/vms/{id}/pause`            | POST   | Pause a VM                     |
| `/v1/vms/{id}/resume`           | POST   | Resume a paused VM             |
| `/v1/vms/{id}/migrate`          | POST   | Initiate live migration        |
| `/v1/vms/{id}/snapshot`         | POST   | Create a snapshot              |
| `/v1/vms/{id}/console`          | GET    | WebSocket console connection   |

#### Create VM -- Request

```http
POST /v1/vms HTTP/1.1
Content-Type: application/json
Authorization: Bearer <token>

{
  "name": "web-server-01",
  "vcpus": 4,
  "memory_mib": 8192,
  "cpu_topology": {
    "sockets": 1,
    "cores": 4,
    "threads": 1
  },
  "disks": [
    {
      "path": "/var/lib/quantavirt/images/ubuntu-22.04.qcow2",
      "format": "qcow2",
      "readonly": false
    }
  ],
  "network": {
    "type": "bridge",
    "bridge": "qvbr0",
    "mac": "52:54:00:12:34:56"
  },
  "pqc": {
    "algorithm": "ML-KEM-768",
    "encryption": true
  }
}
```

#### Create VM -- Response

```http
HTTP/1.1 201 Created
Content-Type: application/json

{
  "id": "vm-a1b2c3d4",
  "name": "web-server-01",
  "state": "created",
  "vcpus": 4,
  "memory_mib": 8192,
  "created_at": "2025-03-15T10:30:00Z"
}
```

#### List VMs -- Response

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "vms": [
    {
      "id": "vm-a1b2c3d4",
      "name": "web-server-01",
      "state": "running",
      "vcpus": 4,
      "memory_mib": 8192
    }
  ],
  "total": 1
}
```

### Crypto Operations

| Endpoint                        | Method | Description                    |
|---------------------------------|--------|--------------------------------|
| `/v1/crypto/status`             | GET    | QUAC100 and PQC engine status  |
| `/v1/crypto/keys`               | GET    | List managed keys              |
| `/v1/crypto/keys`               | POST   | Generate a new key             |
| `/v1/crypto/keys/{id}`          | DELETE | Destroy a key                  |
| `/v1/crypto/keys/{id}/rotate`   | POST   | Rotate a key                   |
| `/v1/crypto/benchmark`          | POST   | Run crypto benchmark           |

#### Crypto Status -- Response

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "quac100": {
    "present": true,
    "firmware_version": "2.1.0",
    "keys_stored": 12,
    "keys_capacity": 256,
    "temperature_c": 42
  },
  "algorithms": {
    "ml_kem": ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"],
    "ml_dsa": ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
    "slh_dsa": ["SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-256s"]
  },
  "qrng_available": true
}
```

### Metrics

| Endpoint                        | Method | Description                    |
|---------------------------------|--------|--------------------------------|
| `/v1/metrics`                   | GET    | Prometheus-format metrics      |
| `/v1/health`                    | GET    | Health check                   |

#### Health Check -- Response

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "status": "healthy",
  "uptime_seconds": 86400,
  "vm_count": 5,
  "quac100_status": "online",
  "version": "1.0.0"
}
```

## gRPC Service Definitions

```protobuf
syntax = "proto3";
package quantavirt.v1;

service VmService {
  rpc CreateVm(CreateVmRequest) returns (VmInfo);
  rpc GetVm(GetVmRequest) returns (VmInfo);
  rpc ListVms(ListVmsRequest) returns (ListVmsResponse);
  rpc StartVm(VmActionRequest) returns (VmInfo);
  rpc StopVm(VmActionRequest) returns (VmInfo);
  rpc PauseVm(VmActionRequest) returns (VmInfo);
  rpc ResumeVm(VmActionRequest) returns (VmInfo);
  rpc DestroyVm(VmActionRequest) returns (Empty);
  rpc MigrateVm(MigrateVmRequest) returns (stream MigrationProgress);
}

service CryptoService {
  rpc GetStatus(Empty) returns (CryptoStatus);
  rpc GenerateKey(GenerateKeyRequest) returns (KeyInfo);
  rpc RotateKey(RotateKeyRequest) returns (KeyInfo);
  rpc DestroyKey(DestroyKeyRequest) returns (Empty);
}

service MetricsService {
  rpc GetMetrics(Empty) returns (MetricsResponse);
  rpc StreamMetrics(StreamRequest) returns (stream MetricsResponse);
}
```

## Unix Socket Protocol

The Unix socket API uses JSON-RPC 2.0 over `/var/run/quantavirt/qv.sock`.

### Example Request

```json
{
  "jsonrpc": "2.0",
  "method": "vm.list",
  "params": {},
  "id": 1
}
```

### Example Response

```json
{
  "jsonrpc": "2.0",
  "result": {
    "vms": [
      {"id": "vm-a1b2c3d4", "name": "web-server-01", "state": "running"}
    ]
  },
  "id": 1
}
```

## Error Codes

| Code | Name                    | HTTP Status | Description                    |
|------|-------------------------|-------------|--------------------------------|
| 1001 | ERR_VM_NOT_FOUND        | 404         | VM does not exist              |
| 1002 | ERR_VM_ALREADY_RUNNING  | 409         | VM is already in running state |
| 1003 | ERR_VM_NOT_RUNNING      | 409         | VM is not running              |
| 1004 | ERR_INVALID_CONFIG      | 400         | VM configuration is invalid    |
| 2001 | ERR_AUTH_REQUIRED       | 401         | No authentication provided     |
| 2002 | ERR_AUTH_INVALID        | 401         | Token is invalid or expired    |
| 2003 | ERR_FORBIDDEN           | 403         | Insufficient RBAC permissions  |
| 3001 | ERR_CRYPTO_FAILURE      | 500         | PQC operation failed           |
| 3002 | ERR_QUAC100_OFFLINE     | 503         | QUAC100 not available          |
| 4001 | ERR_MIGRATION_FAILED    | 500         | Live migration failed          |
| 4002 | ERR_MIGRATION_IN_PROG   | 409         | Migration already in progress  |
| 5001 | ERR_RESOURCE_EXHAUSTED  | 507         | Insufficient host resources    |

### Error Response Format

```json
{
  "error": {
    "code": 1001,
    "name": "ERR_VM_NOT_FOUND",
    "message": "VM with id 'vm-xyz' does not exist"
  }
}
```

## Further Reading

- [CLI Reference](../user_guide/cli_reference.md)
- [VM Specification](../specifications/vm_spec.md)
- [Security Architecture](../architecture/security.md)
