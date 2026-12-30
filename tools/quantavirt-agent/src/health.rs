// ===========================================================================
// QuantaVirt Host Agent — Health & System Info
// File: tools/quantavirt-agent/src/health.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Provides health endpoints consumed by the QuantaCenter poller.
// The poller hits GET /api/v1/system/health and expects:
//   { vcpus_total, vcpus_used, memory_mb, memory_used, pqc_capable, version }

use axum::{extract::State, Json};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::metrics;
use crate::offload::blocking;
use crate::state::AgentState;

/// Response returned on GET /health (simple liveness check).
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct HealthResponse {
    pub status: String,
    pub uptime_secs: u64,
    pub version: String,
    pub node_name: String,
}

/// Response returned on GET /api/v1/system/health (resource reporting).
/// Must match QuantaCenter's `HostHealthResponse` struct in poller.rs.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SystemHealthResponse {
    pub vcpus_total: i64,
    pub vcpus_used: i64,
    pub memory_mb: i64,
    pub memory_used: i64,
    pub pqc_capable: bool,
    pub version: Option<String>,
    pub vms_running: i64,
    /// Aggregate CPU usage of all running VMs (percentage).
    pub vms_cpu_percent: f64,
    /// Aggregate resident memory of all running VM processes (bytes).
    pub vms_memory_bytes: u64,
    /// The QEMU this host runs VMs with and whether it is the QuantaVirt
    /// build (sealed boot images, enforced post-quantum TLS). Optional, so
    /// pollers that do not know the field ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qemu: Option<QemuHealth>,
}

/// The `qemu` part of the system health report.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct QemuHealth {
    pub binary: String,
    /// `qemu-system-x86_64 -version`, first line.
    pub version: String,
    pub quantavirt_build: bool,
    pub pq_tls: bool,
    /// VMs start with `sealed-boot-images=on` and sealed firmware.
    pub sealed_boot_images: bool,
    /// QEMU has `secret_mlkem` objects (encrypted disks can start).
    pub secret_mlkem: bool,
    /// QEMU has the `tpm-crb` device (VMs can have a TPM 2.0).
    #[serde(default)]
    pub tpm: bool,
    /// SHA-256 of the host's ML-KEM-768 disk key, if it is loaded.
    pub disk_key_fingerprint: Option<String>,
}

/// GET /health — Simple liveness probe.
pub async fn health_check(State(state): State<Arc<AgentState>>) -> Json<HealthResponse> {
    let uptime = state.started_at.elapsed().as_secs();
    Json(HealthResponse {
        status: "ok".to_string(),
        uptime_secs: uptime,
        version: env!("CARGO_PKG_VERSION").to_string(),
        node_name: state.node_name.clone(),
    })
}

/// GET /api/v1/system/health — Resource report for QuantaCenter poller.
/// Includes VM allocation data from the controller.
pub async fn system_health(State(state): State<Arc<AgentState>>) -> Json<SystemHealthResponse> {
    let (sys, (vms_cpu, vms_mem), qemu) = blocking(|| {
        (
            metrics::collect_system_info_with_vms(&state.config.system, &state.vm_controller),
            // Per-VM resource usage of the running VMs, added up
            state.vm_controller.aggregate_resource_usage(),
            state.vm_controller.vm_manager.qemu_health(),
        )
    });

    Json(SystemHealthResponse {
        vcpus_total: sys.vcpus_total,
        vcpus_used: sys.vcpus_used,
        memory_mb: sys.memory_mb,
        memory_used: sys.memory_used,
        pqc_capable: state.pqc_capable,
        version: Some(env!("CARGO_PKG_VERSION").to_string()),
        vms_running: sys.vms_running,
        vms_cpu_percent: vms_cpu,
        vms_memory_bytes: vms_mem,
        qemu: Some(qemu),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_system_health_serializes() {
        let resp = SystemHealthResponse {
            vcpus_total: 16,
            vcpus_used: 4,
            memory_mb: 65536,
            memory_used: 16384,
            pqc_capable: true,
            version: Some("0.1.0".to_string()),
            vms_running: 3,
            vms_cpu_percent: 25.5,
            vms_memory_bytes: 4294967296,
            qemu: Some(QemuHealth {
                binary: "/opt/quantavirt/qemu/bin/qemu-system-x86_64".to_string(),
                version: "QEMU emulator version 11.1.4 (quantavirt-581f804)".to_string(),
                quantavirt_build: true,
                pq_tls: true,
                sealed_boot_images: true,
                secret_mlkem: true,
                tpm: true,
                disk_key_fingerprint: None,
            }),
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"vcpus_total\":16"));
        assert!(json.contains("\"pqc_capable\":true"));
        assert!(json.contains("\"vms_running\":3"));
        assert!(json.contains("\"vms_cpu_percent\":25.5"));
        assert!(json.contains("\"vms_memory_bytes\":4294967296"));
        assert!(json.contains("\"quantavirt_build\":true"));
        assert!(json.contains("\"sealed_boot_images\":true"));
    }

    #[test]
    fn test_system_health_deserializes() {
        let json = r#"{
            "vcpus_total": 8,
            "vcpus_used": 2,
            "memory_mb": 32768,
            "memory_used": 8192,
            "pqc_capable": false,
            "version": "0.1.0",
            "vms_running": 1,
            "vms_cpu_percent": 10.0,
            "vms_memory_bytes": 1073741824
        }"#;
        let resp: SystemHealthResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.vcpus_total, 8);
        assert_eq!(resp.memory_mb, 32768);
        assert!(!resp.pqc_capable);
        assert_eq!(resp.vms_cpu_percent, 10.0);
        assert_eq!(resp.vms_memory_bytes, 1073741824);
        // Reports from agents without the field still parse.
        assert_eq!(resp.qemu, None);
    }

    #[test]
    fn test_health_response_serializes() {
        let resp = HealthResponse {
            status: "ok".to_string(),
            uptime_secs: 120,
            version: "0.1.0".to_string(),
            node_name: "node-01".to_string(),
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"status\":\"ok\""));
        assert!(json.contains("\"node_name\":\"node-01\""));
    }
}
