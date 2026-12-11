// ===========================================================================
// QuantaCenter: encrypted VM disks
// File: tools/quantacenter/src/api/disk_keys.rs
// Copyright (c) 2026 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// A VM created with "encrypted_disk": true gets a random passphrase, kept in
// the vault (secret "vm-disk-key/<vm id>", disk_key_secret_id on the VM).
// Whenever QuantaCenter registers the VM on a host (start, migration
// destination) it fetches that host's ML-KEM-768 disk key from the agent
// (GET /api/v1/host/disk-key, over the agent's X25519MLKEM768 TLS), seals
// the passphrase to it with the VM id as context, and sends the result as
// "wrapped_disk_key". The agent hands it to QuantaVirt QEMU's secret_mlkem
// object; no host ever stores the passphrase in clear, and a wrapped
// passphrase opens on that host, for that VM, only.
//
// The vault value must never change while the VM exists: the LUKS header
// holds a key slot for this passphrase. vault.rs refuses rotating or
// deleting it, and reading it needs operator rights on the VM.
// ===========================================================================

use super::AppState;
use crate::db::hosts::Host;
use crate::db::vms::Vm;
use crate::db::Database;
use base64::Engine;
use serde::Deserialize;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// Vault secret name of a VM's disk passphrase.
pub(crate) fn secret_name(vm_id: &str) -> String {
    format!("vm-disk-key/{vm_id}")
}

/// A new passphrase: 32 random bytes, base64 (what QEMU's LUKS layer gets).
fn new_passphrase() -> zeroize::Zeroizing<String> {
    use rand::RngCore;
    let mut raw = zeroize::Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut raw[..]);
    zeroize::Zeroizing::new(B64.encode(&raw[..]))
}

/// Generate the VM's disk passphrase, store it in the vault and link it to
/// the VM. Returns the secret's id. `created_by` is a user id.
pub(crate) async fn create_passphrase(
    db: &Database,
    vault_key: Option<&[u8; 32]>,
    vm_id: &str,
    project_id: Option<&str>,
    created_by: Option<&str>,
) -> Result<String, String> {
    let key =
        vault_key.ok_or("the vault is sealed; an encrypted disk keeps its passphrase there")?;
    let secret_id = uuid::Uuid::new_v4().to_string();
    let pass = new_passphrase();
    let blob = crate::api::vault::encrypt_value(key, &secret_id, 1, pass.as_bytes())
        .map_err(|_| "cannot encrypt the disk passphrase".to_string())?;
    db.insert_secret(
        &secret_id,
        &secret_name(vm_id),
        &format!(
            "LUKS passphrase of VM {vm_id}'s disk. Managed by QuantaCenter: \
                 it cannot be rotated or deleted while the VM exists."
        ),
        project_id,
        &blob,
        created_by,
    )
    .await
    .map_err(|e| format!("cannot store the disk passphrase: {e}"))?;
    db.set_vm_disk_key_secret(vm_id, &secret_id)
        .await
        .map_err(|e| format!("cannot link the disk passphrase to the VM: {e}"))?;
    Ok(secret_id)
}

/// The unsealed vault's key.
pub(crate) fn vault_key(state: &AppState) -> Option<&[u8; 32]> {
    state.vault_key.as_deref()
}

/// `GET /api/v1/host/disk-key` on an agent.
#[derive(Debug, Deserialize)]
struct HostDiskKey {
    algorithm: String,
    public_key: String,
    fingerprint: String,
}

/// Check the agent's answer and return the public key.
fn parse_host_key(key: &HostDiskKey) -> Result<Vec<u8>, String> {
    if key.algorithm != "ML-KEM-768" {
        return Err(format!(
            "the host's disk key is {}, not ML-KEM-768",
            key.algorithm
        ));
    }
    let pk = B64
        .decode(key.public_key.trim())
        .map_err(|_| "the host's disk key is not base64".to_string())?;
    quantavirt_secret_wrap::check_public_key(&pk)
        .map_err(|e| format!("the host's disk key is not valid: {e}"))?;
    let fp = quantavirt_secret_wrap::fingerprint(&pk);
    if !fp.eq_ignore_ascii_case(key.fingerprint.trim()) {
        return Err(format!(
            "the host reports fingerprint {} for a key whose SHA-256 is {fp}",
            key.fingerprint
        ));
    }
    Ok(pk)
}

/// Fetch a host's disk key.
async fn host_public_key(state: &AppState, host: &Host) -> Result<(Vec<u8>, String), String> {
    let url = format!("{}/api/v1/host/disk-key", host.address);
    let resp = state
        .agent_http
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("cannot reach host {}: {e}", host.name))?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND
        || status == reqwest::StatusCode::SERVICE_UNAVAILABLE
    {
        return Err(format!(
            "host {} has no disk key (HTTP {status}): it needs a QuantaVirt agent with \
             encrypted disk support",
            host.name
        ));
    }
    if !status.is_success() {
        return Err(format!(
            "host {}: GET /api/v1/host/disk-key: HTTP {status}",
            host.name
        ));
    }
    let key: HostDiskKey = resp
        .json()
        .await
        .map_err(|e| format!("host {}: bad disk key answer: {e}", host.name))?;
    let pk = parse_host_key(&key)?;
    let fp = quantavirt_secret_wrap::fingerprint(&pk);
    Ok((pk, fp))
}

/// Read the VM's passphrase from the vault.
async fn passphrase(
    db: &Database,
    vault_key: Option<&[u8; 32]>,
    secret_id: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let key = vault_key.ok_or("the vault is sealed; it holds the VM's disk passphrase")?;
    let (version, blob) = db
        .get_current_version_encrypted(secret_id)
        .await
        .map_err(|e| format!("vault: {e}"))?
        .ok_or("the VM's disk passphrase is missing from the vault")?;
    crate::api::vault::decrypt_value(key, secret_id, version, &blob)
        .map(zeroize::Zeroizing::new)
        .map_err(|_| "cannot decrypt the VM's disk passphrase".to_string())
}

/// The VM's disk passphrase sealed to this host, for the agent's
/// `wrapped_disk_key`; `None` for a VM without an encrypted disk.
pub(crate) async fn wrap_for_host(
    state: &AppState,
    vm: &Vm,
    host: &Host,
) -> Result<Option<String>, String> {
    let Some(secret_id) = vm.disk_key_secret_id.as_deref() else {
        return Ok(None);
    };
    let pass = passphrase(&state.db, vault_key(state), secret_id).await?;
    let (pk, fp) = host_public_key(state, host).await?;
    let blob = quantavirt_secret_wrap::wrap(&pk, &vm.id, &pass)
        .map_err(|e| format!("cannot wrap the disk passphrase: {e}"))?;
    tracing::info!(
        "VM {}: disk passphrase wrapped to host {} (ML-KEM-768 key sha256 {fp})",
        vm.id,
        host.name
    );
    let _ = state
        .db
        .insert_event(
            "vm",
            &vm.id,
            "disk_key_wrapped",
            Some(&format!("host={}, host_key_sha256={fp}", host.name)),
        )
        .await;
    Ok(Some(B64.encode(blob)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use quantavirt_secret_wrap::HostKey;

    fn answer(key: &HostKey) -> HostDiskKey {
        HostDiskKey {
            algorithm: "ML-KEM-768".into(),
            public_key: B64.encode(key.public_key()),
            fingerprint: key.fingerprint(),
        }
    }

    #[test]
    fn host_key_answer_is_checked() {
        let key = HostKey::generate();
        let pk = parse_host_key(&answer(&key)).unwrap();
        assert_eq!(pk, key.public_key());

        // What the agent unwraps is what QuantaCenter wrapped, for this VM only.
        let pass = new_passphrase();
        assert_eq!(B64.decode(pass.as_bytes()).unwrap().len(), 32);
        let blob = quantavirt_secret_wrap::wrap(&pk, "vm-1", pass.as_bytes()).unwrap();
        assert_eq!(&key.unwrap("vm-1", &blob).unwrap()[..], pass.as_bytes());
        assert!(key.unwrap("vm-2", &blob).is_err());

        let mut a = answer(&key);
        a.algorithm = "X25519".into();
        assert!(parse_host_key(&a).is_err());
        let mut a = answer(&key);
        a.fingerprint = HostKey::generate().fingerprint();
        assert!(parse_host_key(&a).is_err());
        let mut a = answer(&key);
        a.public_key = B64.encode([0u8; 32]);
        assert!(parse_host_key(&a).is_err());
        assert_ne!(*new_passphrase(), *new_passphrase());
        assert_eq!(secret_name("abc"), "vm-disk-key/abc");
    }

    /// The passphrase's life in the database (needs the test Postgres).
    #[tokio::test]
    async fn passphrase_lives_with_its_vm() {
        let db = Database::connect_test().await.unwrap();
        let vault = [7u8; 32];
        let req = crate::db::vms::CreateVm {
            name: "enc".into(),
            vcpus: 1,
            memory_mb: 512,
            disk_size_gb: Some(1),
            encrypted_disk: true,
            ..Default::default()
        };
        db.insert_vm("vm-enc", None, &req).await.unwrap();
        assert!(!db.get_vm("vm-enc").await.unwrap().encrypted_disk);

        assert!(create_passphrase(&db, None, "vm-enc", None, None)
            .await
            .is_err());
        let sid = create_passphrase(&db, Some(&vault), "vm-enc", None, None)
            .await
            .unwrap();
        let vm = db.get_vm("vm-enc").await.unwrap();
        assert!(vm.encrypted_disk);
        assert_eq!(vm.disk_key_secret_id.as_deref(), Some(sid.as_str()));
        assert_eq!(
            db.vm_with_disk_key_secret(&sid).await.unwrap().as_deref(),
            Some("vm-enc")
        );
        assert_eq!(
            db.get_secret(&sid).await.unwrap().name,
            "vm-disk-key/vm-enc"
        );

        // Stored sealed under the vault key, bound to the secret id.
        let pass = passphrase(&db, Some(&vault), &sid).await.unwrap();
        assert_eq!(B64.decode(&pass[..]).unwrap().len(), 32);
        assert!(passphrase(&db, Some(&[8u8; 32]), &sid).await.is_err());
        assert!(passphrase(&db, None, &sid).await.is_err());

        // Wrapped to a host, it opens there for this VM.
        let host = HostKey::generate();
        let blob = quantavirt_secret_wrap::wrap(&host.public_key(), &vm.id, &pass).unwrap();
        assert_eq!(&host.unwrap("vm-enc", &blob).unwrap()[..], &pass[..]);

        // The database refuses deleting the passphrase of an existing VM.
        assert!(db.delete_secret(&sid).await.is_err());
        assert!(db.delete_vm("vm-enc").await.unwrap());
        assert_eq!(db.vm_with_disk_key_secret(&sid).await.unwrap(), None);
        assert!(db.delete_secret(&sid).await.unwrap());
    }
}
