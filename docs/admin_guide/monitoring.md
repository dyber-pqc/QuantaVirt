# Monitoring Guide

## Overview

QuantaVirt exposes metrics in Prometheus exposition format and provides health
check endpoints for integration with monitoring infrastructure.

## Prometheus Setup

### Metrics Endpoint

QuantaVirt exposes metrics at `https://<host>:8443/v1/metrics` in Prometheus
text format. Add the following to your `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: 'quantavirt'
    scheme: https
    tls_config:
      insecure_skip_verify: false
      ca_file: /etc/prometheus/quantavirt-ca.pem
    bearer_token_file: /etc/prometheus/quantavirt-token
    static_configs:
      - targets:
        - 'hypervisor-01:8443'
        - 'hypervisor-02:8443'
    scrape_interval: 15s
```

## Available Metrics

### Host Metrics

| Metric Name                          | Type    | Description                    |
|--------------------------------------|---------|--------------------------------|
| `qv_host_cpu_usage_percent`          | Gauge   | Host CPU utilization           |
| `qv_host_memory_total_bytes`         | Gauge   | Total host RAM                 |
| `qv_host_memory_used_bytes`          | Gauge   | Used host RAM                  |
| `qv_host_memory_free_bytes`          | Gauge   | Free host RAM                  |
| `qv_host_uptime_seconds`            | Counter | Host uptime                    |
| `qv_host_vm_count`                  | Gauge   | Number of VMs                  |

### VM Metrics

| Metric Name                          | Type    | Labels            | Description         |
|--------------------------------------|---------|--------------------|---------------------|
| `qv_vm_cpu_usage_percent`           | Gauge   | vm_id, vm_name     | Per-VM CPU usage    |
| `qv_vm_memory_used_bytes`           | Gauge   | vm_id, vm_name     | Per-VM memory usage |
| `qv_vm_vcpu_count`                  | Gauge   | vm_id, vm_name     | VCPUs allocated     |
| `qv_vm_disk_read_bytes_total`       | Counter | vm_id, disk_id     | Disk bytes read     |
| `qv_vm_disk_write_bytes_total`      | Counter | vm_id, disk_id     | Disk bytes written  |
| `qv_vm_net_rx_bytes_total`          | Counter | vm_id, iface       | Network RX bytes    |
| `qv_vm_net_tx_bytes_total`          | Counter | vm_id, iface       | Network TX bytes    |
| `qv_vm_exits_total`                 | Counter | vm_id, reason      | VM exit count       |

### PQC / Crypto Metrics

| Metric Name                          | Type    | Description                    |
|--------------------------------------|---------|--------------------------------|
| `qv_crypto_ops_total`               | Counter | Total crypto operations        |
| `qv_crypto_ops_duration_seconds`     | Histogram| Operation latency             |
| `qv_crypto_key_rotations_total`     | Counter | Key rotation count             |
| `qv_quac100_temperature_celsius`    | Gauge   | QUAC100 temperature            |
| `qv_quac100_keys_stored`            | Gauge   | Keys in QUAC100 key store      |
| `qv_qrng_entropy_bytes_total`       | Counter | QRNG entropy generated         |

### Migration Metrics

| Metric Name                          | Type    | Description                    |
|--------------------------------------|---------|--------------------------------|
| `qv_migration_total`                | Counter | Total migrations attempted     |
| `qv_migration_success_total`        | Counter | Successful migrations          |
| `qv_migration_failed_total`         | Counter | Failed migrations              |
| `qv_migration_duration_seconds`     | Histogram| Migration duration            |
| `qv_migration_downtime_seconds`     | Histogram| VM downtime during migration  |
| `qv_migration_pages_transferred`    | Counter | Pages transferred              |

## Grafana Dashboard

A pre-built Grafana dashboard is provided at `contrib/grafana/quantavirt.json`.

Import it via:
1. Open Grafana and navigate to Dashboards > Import.
2. Upload the JSON file or paste its contents.
3. Select your Prometheus data source.

The dashboard includes panels for:
- Host resource utilization overview
- Per-VM CPU, memory, and I/O charts
- PQC operation throughput and latency
- QUAC100 hardware health
- Live migration activity

## Alert Rules

Example Prometheus alert rules (`contrib/prometheus/alerts.yml`):

```yaml
groups:
  - name: quantavirt
    rules:
      - alert: QuantaVirtHostHighCPU
        expr: qv_host_cpu_usage_percent > 90
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "High CPU usage on {{ $labels.instance }}"

      - alert: QuantaVirtQuac100Overheating
        expr: qv_quac100_temperature_celsius > 80
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "QUAC100 temperature critical on {{ $labels.instance }}"

      - alert: QuantaVirtMigrationFailure
        expr: rate(qv_migration_failed_total[5m]) > 0
        labels:
          severity: warning
        annotations:
          summary: "Migration failures detected on {{ $labels.instance }}"
```

## Health Check Endpoints

| Endpoint         | Method | Description                                  |
|------------------|--------|----------------------------------------------|
| `/v1/health`     | GET    | Overall system health (returns 200 or 503)   |
| `/v1/health/live`| GET    | Liveness probe (process is running)          |
| `/v1/health/ready`| GET   | Readiness probe (accepting VM operations)    |

## Log Aggregation

QuantaVirt logs are written to `/var/log/quantavirt/quantavirt.log` in
structured JSON format. Forward them to your log aggregation system:

**Filebeat example** (`/etc/filebeat/conf.d/quantavirt.yml`):
```yaml
- type: log
  paths:
    - /var/log/quantavirt/*.log
  json.keys_under_root: true
  json.add_error_key: true
  fields:
    service: quantavirt
```

**journald**: If running via systemd, logs are also available via:
```bash
journalctl -u quantavirt -f
```

## Further Reading

- [Troubleshooting](troubleshooting.md)
- [Deployment](deployment.md)
- [API Reference](../developer_guide/api_reference.md)
