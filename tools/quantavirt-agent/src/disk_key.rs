// ===========================================================================
// QuantaVirt Host Agent — Disk Encryption Key
// File: tools/quantavirt-agent/src/disk_key.rs
// Copyright (c) 2026 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Each host has one ML-KEM-768 key for disk encryption: a 64-byte seed
// (`[storage] disk_key_file`, default /var/lib/quantavirt/keys/
// disk-mlkem768.seed, mode 0600), created on first start. Its public key
// is published at GET /api/v1/host/disk-key. Whoever manages a VM's disk
// passphrase (QuantaCenter, or `quantavirt-keytool wrap-secret`) seals it
// to that public key with the VM's UUID as context; the agent never sees
// the passphrase. At VM start the agent hands QEMU the seed through a pipe
// and the wrapped passphrase as a file, and QuantaVirt QEMU's
// `secret_mlkem` object opens it for the LUKS layer of the qcow2 disk.

use std::io::Write;
use std::path::Path;

use quantavirt_secret_wrap::{HostKey, SEED_LEN};

/// Load the host's disk key from `path`, or create it there if the file
/// does not exist. Refuses a key file that others can read.
pub fn load_or_create(path: &Path) -> Result<HostKey, String> {
    match std::fs::read(path) {
        Ok(seed) => {
            check_private(path)?;
            HostKey::from_seed(&seed).map_err(|e| format!("disk key {}: {}", path.display(), e))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => create(path),
        Err(e) => Err(format!("cannot read disk key {}: {}", path.display(), e)),
    }
}

fn create(path: &Path) -> Result<HostKey, String> {
    if let Some(dir) = path.parent() {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(dir)
            .map_err(|e| format!("cannot create {}: {}", dir.display(), e))?;
    }
    let key = HostKey::generate();
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("cannot create disk key {}: {}", path.display(), e))?;
    f.write_all(key.seed())
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("cannot write disk key {}: {}", path.display(), e))?;
    tracing::info!(
        "Created the host's ML-KEM-768 disk key {} (public key sha256 {})",
        path.display(),
        key.fingerprint()
    );
    Ok(key)
}

#[cfg(unix)]
fn check_private(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .map_err(|e| format!("cannot stat disk key {}: {}", path.display(), e))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "disk key {} is accessible to group or others (mode {:o}); chmod 600 it",
            path.display(),
            mode & 0o777
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(_path: &Path) -> Result<(), String> {
    Ok(())
}

/// The JSON served at GET /api/v1/host/disk-key.
#[derive(Debug, serde::Serialize)]
pub struct DiskKeyInfo {
    /// Always "ML-KEM-768".
    pub algorithm: &'static str,
    /// The wrapped-secret format QEMU opens with this key.
    pub format: &'static str,
    /// Base64 (standard, padded) of the 1184-byte public key.
    pub public_key: String,
    /// Lowercase hex SHA-256 of the public key.
    pub fingerprint: String,
}

impl DiskKeyInfo {
    pub fn of(key: &HostKey) -> Self {
        use base64::Engine;
        DiskKeyInfo {
            algorithm: "ML-KEM-768",
            format: "QVSM v1 (HPKE base mode, ML-KEM-768, HKDF-SHA256, AES-256-GCM)",
            public_key: base64::engine::general_purpose::STANDARD.encode(key.public_key()),
            fingerprint: key.fingerprint(),
        }
    }
}

const _: () = assert!(SEED_LEN == 64);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn created_once_then_loaded() {
        let dir = std::env::temp_dir().join(format!("qv-disk-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("keys").join("disk-mlkem768.seed");

        let k1 = load_or_create(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap().len(), SEED_LEN);
        let k2 = load_or_create(&path).unwrap();
        assert_eq!(k1.public_key(), k2.public_key());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_or_create(&path).unwrap_err().contains("chmod 600"));
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        std::fs::write(&path, [0u8; 32]).unwrap();
        assert!(load_or_create(&path).unwrap_err().contains("64 bytes"));

        let info = DiskKeyInfo::of(&k1);
        assert_eq!(info.fingerprint, k1.fingerprint());
        assert_eq!(info.public_key.len(), 1184_usize.div_ceil(3) * 4);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
