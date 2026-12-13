// ===========================================================================
// QuantaVirt Host Agent — Disk restore endpoint
// File: tools/quantavirt-agent/src/backup/restore.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
//   PUT /api/v1/vms/:id/disks/:disk/restore
//       body: the raw disk image (Content-Length = its size)
//       X-QuantaVirt-Content-SHA256: hex SHA-256 of the body
//
// Replaces a stopped VM's disk with the image in the body. QuantaCenter
// sends it after rebuilding the disk from a QuantaProtect backup chain.
//
// The VM must be stopped and stays unstartable until the restore ends
// (VmController::begin_disk_restore). The image is written to a new file
// next to the disk, never into the disk itself: a short, corrupt or
// mismatched body leaves the old disk untouched. Only once every byte has
// arrived, the SHA-256 matches and QEMU has flushed and closed the new
// image does it replace the disk (rename, then fsync of the directory).
//
// The new file is created in the disk's format. For an encrypted disk it
// is LUKS-encrypted with the VM's own passphrase (the same secret_mlkem
// objects the VM starts with), and the data is written through a helper
// QEMU's NBD export of it, so plaintext never touches the host's disks.
// Unencrypted disks take the same path; all-zero chunks are skipped, so
// the new image stays sparse.
//
// Changed-block tracking is marked invalid before the swap (the disk jumps
// in time behind the bitmaps' back), so the next backup is a full one.

use super::*;
use axum::http::HeaderMap;
use sha2::{Digest, Sha256};

/// Request header: hex SHA-256 of the image in the body.
pub const SHA256_HEADER: &str = "x-quantavirt-content-sha256";

/// Size of the NBD writes (and of the zero check).
pub(super) const WRITE_CHUNK: usize = 4 << 20;
const RESTORE_NODE: &str = "qv-rs-dst";
const RESTORE_EXPORT_ID: &str = "qv-rs-export";
const RESTORE_EXPORT_NAME: &str = "qv-rs";

#[derive(Debug, Serialize)]
pub struct RestoreReport {
    pub vm_id: String,
    pub disk: String,
    /// Virtual size of the restored disk.
    pub size: u64,
    /// Bytes written (all-zero chunks are skipped).
    pub bytes_written: u64,
    pub sha256: String,
    pub encrypted: bool,
}

fn bad_request(message: impl Into<String>) -> BackupError {
    BackupError::new(StatusCode::BAD_REQUEST, message)
}

/// The image size from Content-Length: required, non-zero, whole sectors.
pub fn image_size(headers: &HeaderMap) -> Result<u64, String> {
    let size = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .ok_or("Content-Length (the image size) is required")?;
    if size == 0 || size % 512 != 0 {
        return Err(format!(
            "image size {} is not a positive multiple of 512 bytes",
            size
        ));
    }
    Ok(size)
}

/// The expected SHA-256 from its header: required, 64 hex digits.
pub fn expected_sha256(headers: &HeaderMap) -> Result<[u8; 32], String> {
    let v = headers
        .get(SHA256_HEADER)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| format!("{} is required", SHA256_HEADER))?;
    let v = v.trim();
    let mut out = [0u8; 32];
    if v.len() != 64 {
        return Err(format!("{} must be 64 hex digits", SHA256_HEADER));
    }
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&v[2 * i..2 * i + 2], 16)
            .map_err(|_| format!("{} must be 64 hex digits", SHA256_HEADER))?;
    }
    Ok(out)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// The temporary file the new image is written to: beside the disk, so the
/// final rename stays on one filesystem.
pub fn part_path(disk: &Path) -> PathBuf {
    let name = disk
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "disk".into());
    disk.with_file_name(format!(".{}.restore-part", name))
}

/// `qemu-img create` options for the new image, after the subcommand (the
/// key objects of an encrypted disk come first, added by the caller).
pub fn create_args(format: ImageFormat, file: &Path, size: u64, encrypted: bool) -> Vec<String> {
    let mut args = vec!["-q".to_string()];
    args.extend(["-f".to_string(), format.qemu_driver().to_string()]);
    if encrypted {
        args.push("-o".into());
        args.push(format!(
            "encrypt.format=luks,encrypt.key-secret={}",
            crate::vm_launcher::DISK_KEY_SECRET_ID
        ));
    }
    args.push(path_str(file));
    args.push(size.to_string());
    args
}

/// PUT /api/v1/vms/:id/disks/:disk/restore
pub async fn disk_restore(
    State(state): State<Arc<AgentState>>,
    UrlPath((vm_id, disk)): UrlPath<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<RestoreReport>, BackupError> {
    if !cfg!(unix) {
        return Err(BackupError::new(
            StatusCode::NOT_IMPLEMENTED,
            "disk restores need Unix sockets to reach QEMU; supported on Linux only",
        ));
    }
    let size = image_size(&headers).map_err(bad_request)?;
    let expected = expected_sha256(&headers).map_err(bad_request)?;
    // Resolve once to validate the names before claiming the VM.
    DiskTarget::resolve_with(&state, &vm_id, &disk, false)?;
    let _claim = state
        .vm_controller
        .begin_disk_restore(&vm_id)
        .map_err(BackupError::conflict)?;
    // Now that the VM cannot start: its current state.
    let t = DiskTarget::resolve_with(&state, &vm_id, &disk, false)?;
    if t.running_qmp.is_some() {
        return Err(BackupError::conflict(format!(
            "VM {} is running; stop it before restoring its disk",
            vm_id
        )));
    }
    let encrypted = t.key_source()?.is_some();
    if encrypted && t.format != ImageFormat::Qcow2 {
        return Err(BackupError::conflict("an encrypted disk must be qcow2"));
    }

    // No backup read of this VM may run meanwhile.
    let slot = state.backups.slot(&vm_id);
    let mut g = lock_idle(&slot, &vm_id).await?;
    if let Some(p) = g.pending.take() {
        p.cp.close().await;
    }
    tracing::info!(
        vm_id = vm_id.as_str(),
        size,
        encrypted,
        "restoring disk {}",
        t.path.display()
    );
    let part = part_path(&t.path);
    let result = write_and_swap(&t, &part, size, &expected, body).await;
    drop(g);
    let bytes_written = result.inspect_err(|e| {
        tracing::warn!(vm_id = vm_id.as_str(), "disk restore failed: {}", e.message);
    })?;
    tracing::info!(
        vm_id = vm_id.as_str(),
        bytes_written,
        "disk restored; changed-block tracking restarts with a full backup"
    );
    Ok(Json(RestoreReport {
        vm_id,
        disk,
        size,
        bytes_written,
        sha256: hex(&expected),
        encrypted,
    }))
}

/// Write the body into a new image at `part`, check it, and put it in place
/// of the disk. Returns the bytes written. On error the disk is untouched
/// and `part` is removed.
pub(super) async fn write_and_swap(
    t: &DiskTarget,
    part: &Path,
    size: u64,
    expected: &[u8; 32],
    body: Body,
) -> Result<u64, BackupError> {
    let result = write_and_swap_inner(t, part, size, expected, body).await;
    if result.is_err() {
        let _ = std::fs::remove_file(part);
    }
    result
}

async fn write_and_swap_inner(
    t: &DiskTarget,
    part: &Path,
    size: u64,
    expected: &[u8; 32],
    body: Body,
) -> Result<u64, BackupError> {
    let _ = std::fs::remove_file(part);
    create_image(t, part, size).await?;

    let (mut child, sock) = spawn_helper(t).await?;
    let written = async {
        let mut q = qmp_connect(&sock).await?;
        q.execute(
            "blockdev-add",
            Some(image_node(t, RESTORE_NODE, part, true)?),
        )
        .await?;
        let nbd_sock = t.vm_dir.join(NBD_SOCKET);
        let _ = std::fs::remove_file(&nbd_sock);
        q.execute(
            "nbd-server-start",
            Some(json!({ "addr": { "type": "unix", "data": { "path": path_str(&nbd_sock) } } })),
        )
        .await?;
        q.execute(
            "block-export-add",
            Some(json!({
                "type": "nbd",
                "id": RESTORE_EXPORT_ID,
                "node-name": RESTORE_NODE,
                "name": RESTORE_EXPORT_NAME,
                "writable": true,
            })),
        )
        .await?;
        let s = connect_socket(&nbd_sock).await?;
        let mut c = nbd::NbdClient::connect(s, RESTORE_EXPORT_NAME, None).await?;
        if c.size() != size {
            return Err(BackupError::internal(format!(
                "new image is {} bytes, expected {}",
                c.size(),
                size
            )));
        }
        let written = copy_in(&mut c, size, expected, body).await?;
        c.flush().await?;
        c.disconnect().await;
        // quit closes (and flushes) every block node before QEMU exits.
        let _ = q.execute("quit", None).await;
        Ok::<u64, BackupError>(written)
    }
    .await;
    let cleanup = |t: &DiskTarget| {
        let _ = std::fs::remove_file(t.vm_dir.join(NBD_SOCKET));
        let _ = std::fs::remove_file(&sock);
        let _ = std::fs::remove_file(t.vm_dir.join(HELPER_PID));
    };
    let written = match written {
        Ok(w) => w,
        Err(e) => {
            let _ = child.kill().await;
            cleanup(t);
            return Err(e);
        }
    };
    let exited = tokio::time::timeout(Duration::from_secs(30), child.wait()).await;
    match exited {
        Ok(Ok(status)) if status.success() => {}
        Ok(Ok(status)) => {
            cleanup(t);
            return Err(BackupError::internal(format!(
                "restore helper QEMU exited with {}",
                status
            )));
        }
        _ => {
            let _ = child.kill().await;
            cleanup(t);
            return Err(BackupError::internal(
                "restore helper QEMU did not exit after writing the image",
            ));
        }
    }
    cleanup(t);

    // The disk jumps back in time behind the bitmaps' back: the next backup
    // must be a full one. Fail closed before anything is replaced.
    cbt::mark_invalid(&t.vm_dir).map_err(BackupError::internal)?;
    swap_in(part, &t.path)?;
    Ok(written)
}

/// Create the empty new image (encrypted with the VM's passphrase when the
/// disk is).
async fn create_image(t: &DiskTarget, part: &Path, size: u64) -> Result<(), BackupError> {
    let key = t.key_source()?;
    let mut cmd = tokio::process::Command::new(&t.qemu_img);
    // qemu-img takes --object only after the subcommand.
    cmd.arg("create");
    #[cfg(target_os = "linux")]
    let _key_args = match key {
        Some(k) => {
            let args = k.open().map_err(BackupError::internal)?;
            args.apply(cmd.as_std_mut(), "--object");
            Some(args)
        }
        None => None,
    };
    #[cfg(not(target_os = "linux"))]
    if key.is_some() {
        return Err(BackupError::new(
            StatusCode::NOT_IMPLEMENTED,
            "encrypted disks need Linux",
        ));
    }
    let out = cmd
        .args(create_args(t.format, part, size, key.is_some()))
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .map_err(|e| BackupError::internal(format!("running {}: {}", t.qemu_img, e)))?;
    if !out.status.success() {
        return Err(BackupError::internal(format!(
            "qemu-img create failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

/// Stream the body into the export: exactly `size` bytes whose SHA-256 is
/// `expected`, or an error (and the caller discards the new image).
async fn copy_in(
    c: &mut nbd::NbdClient<Sock>,
    size: u64,
    expected: &[u8; 32],
    body: Body,
) -> Result<u64, BackupError> {
    let mut stream = body.into_data_stream();
    let mut hasher = Sha256::new();
    let mut buf: Vec<u8> = Vec::with_capacity(WRITE_CHUNK);
    let mut received = 0u64;
    let mut flushed = 0u64;
    let mut written = 0u64;
    loop {
        let next =
            std::future::poll_fn(|cx| futures_core::Stream::poll_next(Pin::new(&mut stream), cx))
                .await;
        let chunk = match next {
            Some(Ok(b)) => b,
            Some(Err(e)) => return Err(bad_request(format!("reading the image: {}", e))),
            None => break,
        };
        received += chunk.len() as u64;
        if received > size {
            return Err(bad_request(format!(
                "the body is longer than Content-Length ({} bytes)",
                size
            )));
        }
        hasher.update(&chunk);
        let mut rest: &[u8] = &chunk;
        while !rest.is_empty() {
            let take = rest.len().min(WRITE_CHUNK - buf.len());
            buf.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if buf.len() == WRITE_CHUNK {
                written += write_chunk(c, flushed, &buf).await?;
                flushed += buf.len() as u64;
                buf.clear();
            }
        }
    }
    if !buf.is_empty() {
        written += write_chunk(c, flushed, &buf).await?;
    }
    if received != size {
        return Err(bad_request(format!(
            "the image ended after {} of {} bytes",
            received, size
        )));
    }
    let actual: [u8; 32] = hasher.finalize().into();
    if &actual != expected {
        return Err(bad_request(format!(
            "image SHA-256 is {}, not {}: refusing to restore it",
            hex(&actual),
            hex(expected)
        )));
    }
    Ok(written)
}

/// Write one chunk unless it is all zeroes (a fresh image reads as zeroes).
async fn write_chunk(
    c: &mut nbd::NbdClient<Sock>,
    offset: u64,
    data: &[u8],
) -> Result<u64, BackupError> {
    if data.iter().all(|b| *b == 0) {
        return Ok(0);
    }
    c.write(offset, data).await?;
    Ok(data.len() as u64)
}

/// Make `part` durable and atomically put it in place of `disk`.
fn swap_in(part: &Path, disk: &Path) -> Result<(), BackupError> {
    std::fs::File::open(part).and_then(|f| f.sync_all())?;
    std::fs::rename(part, disk).map_err(|e| {
        BackupError::internal(format!(
            "replacing {} with the restored image: {}",
            disk.display(),
            e
        ))
    })?;
    if let Some(dir) = disk.parent() {
        // The rename itself must survive a crash.
        let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(len: Option<&str>, sha: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(l) = len {
            h.insert(header::CONTENT_LENGTH, HeaderValue::from_str(l).unwrap());
        }
        if let Some(s) = sha {
            h.insert(SHA256_HEADER, HeaderValue::from_str(s).unwrap());
        }
        h
    }

    #[test]
    fn size_and_checksum_are_required_and_checked() {
        assert_eq!(image_size(&headers(Some("1048576"), None)), Ok(1 << 20));
        for bad in [None, Some("0"), Some("1000"), Some("-512"), Some("x")] {
            assert!(image_size(&headers(bad, None)).is_err(), "{bad:?}");
        }
        let sum = Sha256::digest(b"disk");
        let hexed = hex(&sum);
        assert_eq!(
            expected_sha256(&headers(None, Some(&hexed))).unwrap(),
            <[u8; 32]>::from(sum)
        );
        let upper = hexed.to_uppercase();
        assert!(expected_sha256(&headers(None, Some(&upper))).is_ok());
        for bad in [None, Some(&hexed[..62]), Some("zz")] {
            assert!(expected_sha256(&headers(None, bad)).is_err(), "{bad:?}");
        }
        let mut odd = hexed.clone();
        odd.replace_range(..1, "g");
        assert!(expected_sha256(&headers(None, Some(&odd))).is_err());
    }

    #[test]
    fn new_image_is_beside_the_disk_and_encrypted_like_it() {
        let disk = Path::new("/var/lib/quantavirt/vms/v1/disk0.qcow2");
        assert_eq!(
            part_path(disk),
            Path::new("/var/lib/quantavirt/vms/v1/.disk0.qcow2.restore-part")
        );
        assert_eq!(
            create_args(ImageFormat::Qcow2, Path::new("/d/p"), 4096, true),
            [
                "-q",
                "-f",
                "qcow2",
                "-o",
                "encrypt.format=luks,encrypt.key-secret=qv-disk0-key",
                "/d/p",
                "4096"
            ]
        );
        assert_eq!(
            create_args(ImageFormat::Raw, Path::new("/d/p"), 512, false),
            ["-q", "-f", "raw", "/d/p", "512"]
        );
    }
}
