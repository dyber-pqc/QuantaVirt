// ===========================================================================
// QuantaCenter VM Database Operations
// File: tools/quantacenter/src/db/vms.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vm {
    pub id: String,
    pub name: String,
    pub host_id: Option<String>,
    pub state: String,
    pub vcpus: i64,
    pub memory_mb: i64,
    pub pqc_enabled: bool,
    pub created_at: String,
    pub started_at: Option<String>,
    pub iso_path: Option<String>,
    pub disk_size_gb: Option<i64>,
    /// PCI address for GPU passthrough via VFIO.
    pub gpu_device: Option<String>,
    /// Cloud-init hostname for automatic guest provisioning.
    pub cloud_init_hostname: Option<String>,
    /// Cloud-init SSH public keys (JSON-encoded array stored in DB).
    pub cloud_init_ssh_keys: Option<Vec<String>>,
    /// Project (tenant) that owns this VM — used for authorization scoping.
    pub project_id: Option<String>,
    /// The VM's disk is a qcow2 with LUKS encryption, its passphrase in the
    /// vault (`disk_key_secret_id`).
    pub encrypted_disk: bool,
    /// Vault secret holding the disk passphrase.
    pub disk_key_secret_id: Option<String>,
    /// User-mode networking port forwards, kept when the VM moves.
    #[serde(default)]
    pub port_forwards: Option<Vec<PortForwardRequest>>,
    /// Times HA restarted this VM after its host failed.
    #[serde(default)]
    pub ha_restarts: i64,
    /// TPM 2.0 mode: `None` (no TPM), `"simulator"` or `"passthrough"`.
    #[serde(default)]
    pub tpm_mode: Option<String>,
    /// Host TPM device for `"passthrough"` (e.g. `/dev/tpm0`); `None` otherwise.
    #[serde(default)]
    pub tpm_device: Option<String>,
}

impl Vm {
    /// Why this VM can only run on the host it is on, if so. A TPM's state is
    /// on that host, sealed to its key (or in its TPM chip): elsewhere the VM
    /// would start with an empty TPM, and removing it from its host would
    /// delete the real one.
    pub fn bound_to_host(&self) -> Option<&'static str> {
        (self.tpm_mode.is_some() && self.host_id.is_some())
            .then_some("the VM has a TPM, whose state is on its host")
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct CreateVm {
    pub name: String,
    pub vcpus: i64,
    pub memory_mb: i64,
    #[serde(default)]
    pub pqc_enabled: bool,
    pub host_id: Option<String>,
    pub iso_path: Option<String>,
    pub disk_size_gb: Option<i64>,
    pub boot_order: Option<String>,
    /// PCI address for GPU passthrough via VFIO (e.g., "0000:01:00.0").
    pub gpu_device: Option<String>,
    /// Cloud-init hostname for automatic guest provisioning.
    pub cloud_init_hostname: Option<String>,
    /// Cloud-init SSH public keys to inject.
    pub cloud_init_ssh_keys: Option<Vec<String>>,
    /// Port forwarding rules for user-mode networking.
    #[serde(default)]
    pub port_forwards: Option<Vec<PortForwardRequest>>,
    /// Give the VM an encrypted disk (needs `disk_size_gb` and an unsealed
    /// vault): QuantaCenter generates its passphrase, keeps it in the vault
    /// and wraps it to each host's ML-KEM-768 key when the VM runs there.
    #[serde(default)]
    pub encrypted_disk: bool,
    /// Give the VM a TPM 2.0: `"simulator"` (a software TPM the host agent
    /// runs, state sealed to the host key) or `"passthrough"` (a host TPM
    /// device in `tpm_device`). `None`: no TPM.
    #[serde(default)]
    pub tpm_mode: Option<String>,
    /// Host TPM device for passthrough (e.g. `/dev/tpm0`).
    #[serde(default)]
    pub tpm_device: Option<String>,
}

/// A port forwarding request from the API.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PortForwardRequest {
    pub protocol: String,
    pub host_port: u16,
    pub guest_port: u16,
}

fn map_vm(row: &tokio_postgres::Row) -> Vm {
    let vcpus: i32 = row.get(4);
    let memory_mb: i32 = row.get(5);
    let disk_size_gb: Option<i32> = row.get(10);
    let gpu_device: Option<String> = row.get(11);
    let cloud_init_hostname: Option<String> = row.get(12);
    let cloud_init_ssh_keys_json: Option<String> = row.get(13);
    let cloud_init_ssh_keys: Option<Vec<String>> =
        cloud_init_ssh_keys_json.and_then(|s| serde_json::from_str(&s).ok());
    let disk_key_secret_id: Option<String> = row.get(15);
    let port_forwards: Option<Vec<PortForwardRequest>> = row
        .get::<_, Option<String>>(16)
        .and_then(|s| serde_json::from_str(&s).ok());
    let ha_restarts: i32 = row.get(17);
    let tpm_mode: Option<String> = row.get(18);
    let tpm_device: Option<String> = row.get(19);
    Vm {
        id: row.get(0),
        name: row.get(1),
        host_id: row.get(2),
        state: row.get(3),
        vcpus: vcpus as i64,
        memory_mb: memory_mb as i64,
        pqc_enabled: row.get(6),
        created_at: row.get(7),
        started_at: row.get(8),
        iso_path: row.get(9),
        disk_size_gb: disk_size_gb.map(|v| v as i64),
        gpu_device,
        cloud_init_hostname,
        cloud_init_ssh_keys,
        project_id: row.get(14),
        encrypted_disk: disk_key_secret_id.is_some(),
        disk_key_secret_id,
        port_forwards,
        ha_restarts: ha_restarts as i64,
        tpm_mode,
        tpm_device,
    }
}

const VM_COLS: &str = "id, name, host_id, state, vcpus, memory_mb, \
    pqc_enabled, created_at, started_at, iso_path, disk_size_gb, \
    gpu_device, cloud_init_hostname, cloud_init_ssh_keys, project_id, \
    disk_key_secret_id, port_forwards, ha_restarts, tpm_mode, tpm_device";

impl Database {
    pub async fn insert_vm(&self, id: &str, host_id: Option<&str>, req: &CreateVm) -> Result<Vm> {
        let client = self.pool.get().await?;
        let vcpus_i32 = req.vcpus as i32;
        let memory_i32 = req.memory_mb as i32;
        let disk_size_i32: Option<i32> = req.disk_size_gb.map(|v| v as i32);
        let ssh_keys_json: Option<String> = req
            .cloud_init_ssh_keys
            .as_ref()
            .map(|keys| serde_json::to_string(keys).unwrap_or_default());
        let port_forwards_json: Option<String> = req
            .port_forwards
            .as_ref()
            .filter(|p| !p.is_empty())
            .map(|p| serde_json::to_string(p).unwrap_or_default());
        client
            .execute(
                "INSERT INTO vms (id, name, host_id, vcpus, memory_mb, pqc_enabled, iso_path, \
                 disk_size_gb, gpu_device, cloud_init_hostname, cloud_init_ssh_keys, \
                 port_forwards, tpm_mode, tpm_device) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
                &[
                    &id,
                    &req.name.as_str(),
                    &host_id,
                    &vcpus_i32,
                    &memory_i32,
                    &req.pqc_enabled,
                    &req.iso_path,
                    &disk_size_i32,
                    &req.gpu_device,
                    &req.cloud_init_hostname,
                    &ssh_keys_json,
                    &port_forwards_json,
                    &req.tpm_mode,
                    &req.tpm_device,
                ],
            )
            .await?;
        self.get_vm(id).await
    }

    /// Record the vault secret holding the VM's disk passphrase.
    pub async fn set_vm_disk_key_secret(&self, id: &str, secret_id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        let n = client
            .execute(
                "UPDATE vms SET disk_key_secret_id = $2 WHERE id = $1",
                &[&id, &secret_id],
            )
            .await?;
        anyhow::ensure!(n == 1, "VM {id} not found");
        Ok(())
    }

    /// The VM whose disk passphrase is this vault secret, if any.
    pub async fn vm_with_disk_key_secret(&self, secret_id: &str) -> Result<Option<String>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id FROM vms WHERE disk_key_secret_id = $1",
                &[&secret_id],
            )
            .await?;
        Ok(row.map(|r| r.get(0)))
    }

    pub async fn get_vm(&self, id: &str) -> Result<Vm> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                &format!("SELECT {} FROM vms WHERE id = $1", VM_COLS),
                &[&id],
            )
            .await?;
        Ok(map_vm(&row))
    }

    pub async fn list_vms(&self) -> Result<Vec<Vm>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(&format!("SELECT {} FROM vms ORDER BY name", VM_COLS), &[])
            .await?;
        Ok(rows.iter().map(map_vm).collect())
    }

    pub async fn list_vms_paged(
        &self,
        page: &super::pagination::PaginationParams,
    ) -> Result<super::pagination::PaginatedResponse<Vm>> {
        let client = self.pool.get().await?;
        let total: i64 = client
            .query_one("SELECT COUNT(*) FROM vms", &[])
            .await?
            .get(0);
        let limit = page.limit();
        let offset = page.offset();
        let rows = client
            .query(
                &format!(
                    "SELECT {} FROM vms ORDER BY name LIMIT $1 OFFSET $2",
                    VM_COLS
                ),
                &[&limit, &offset],
            )
            .await?;
        Ok(super::pagination::PaginatedResponse::new(
            rows.iter().map(map_vm).collect(),
            total,
            page,
        ))
    }

    pub async fn list_vms_on_host(&self, host_id: &str) -> Result<Vec<Vm>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {} FROM vms WHERE host_id = $1 ORDER BY name",
                    VM_COLS
                ),
                &[&host_id],
            )
            .await?;
        Ok(rows.iter().map(map_vm).collect())
    }

    pub async fn update_vm_state(&self, id: &str, state: &str) -> Result<()> {
        let client = self.pool.get().await?;
        if state == "running" {
            let now = chrono::Utc::now().to_rfc3339();
            client
                .execute(
                    "UPDATE vms SET state = $1, started_at = $2 WHERE id = $3",
                    &[&state, &now.as_str(), &id],
                )
                .await?;
        } else {
            client
                .execute("UPDATE vms SET state = $1 WHERE id = $2", &[&state, &id])
                .await?;
        }
        Ok(())
    }

    /// HA restart claim: move the VM from `from_host` to `to_host` and mark
    /// it `ha_pending` (until its new host's agent runs it), only if it is
    /// still on `from_host` in one of `states`.
    /// Exactly one caller wins; returns whether this one did.
    pub async fn claim_vm_restart(
        &self,
        id: &str,
        from_host: &str,
        to_host: &str,
        states: &[&str],
    ) -> Result<bool> {
        let client = self.pool.get().await?;
        let states: Vec<String> = states.iter().map(|s| s.to_string()).collect();
        let n = client
            .execute(
                "UPDATE vms SET host_id = $1, state = 'ha_pending', ha_restarts = ha_restarts + 1 \
                 WHERE id = $2 AND host_id = $3 AND state = ANY($4)",
                &[&to_host, &id, &from_host, &states],
            )
            .await?;
        Ok(n == 1)
    }

    /// Change a VM's state only if it is `from` on `host_id`.
    pub async fn cas_vm_state(
        &self,
        id: &str,
        host_id: &str,
        from: &str,
        to: &str,
    ) -> Result<bool> {
        let client = self.pool.get().await?;
        let n = client
            .execute(
                "UPDATE vms SET state = $1 WHERE id = $2 AND host_id = $3 AND state = $4",
                &[&to, &id, &host_id, &from],
            )
            .await?;
        Ok(n == 1)
    }

    /// Move a VM to `to_host` only if it is `state` on `from_host`.
    pub async fn cas_vm_host(
        &self,
        id: &str,
        from_host: &str,
        state: &str,
        to_host: &str,
    ) -> Result<bool> {
        let client = self.pool.get().await?;
        let n = client
            .execute(
                "UPDATE vms SET host_id = $1 WHERE id = $2 AND host_id = $3 AND state = $4",
                &[&to_host, &id, &from_host, &state],
            )
            .await?;
        Ok(n == 1)
    }

    /// A migration moved the VM: assign it to `to_host` if it is `from_host`'s
    /// (or `to_host`'s already).
    pub async fn move_vm(&self, id: &str, from_host: &str, to_host: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let n = client
            .execute(
                "UPDATE vms SET host_id = $1 WHERE id = $2 AND host_id IN ($1, $3)",
                &[&to_host, &id, &from_host],
            )
            .await?;
        Ok(n == 1)
    }

    pub async fn update_vm_host(&self, id: &str, host_id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE vms SET host_id = $1 WHERE id = $2",
                &[&host_id, &id],
            )
            .await?;
        Ok(())
    }

    pub async fn delete_vm(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM vms WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    pub async fn count_vms(&self) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client.query_one("SELECT COUNT(*) FROM vms", &[]).await?;
        Ok(row.get(0))
    }

    pub async fn count_vms_by_state(&self, state: &str) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one("SELECT COUNT(*) FROM vms WHERE state = $1", &[&state])
            .await?;
        Ok(row.get(0))
    }
}
