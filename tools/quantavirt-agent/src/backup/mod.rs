// ===========================================================================
// QuantaVirt Host Agent — Disk read and changed-block-tracking endpoints
// File: tools/quantavirt-agent/src/backup/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Serves VM disks to QuantaCenter's backup scheduler (and to third-party
// backup tools through QuantaCenter's Track A proxy):
//
//   GET /api/v1/vms/:id/cbt/bitmap               checkpoint + dirty bitmap (disk0)
//   GET /api/v1/vms/:id/disks/:disk/cbt/bitmap   same, naming the disk
//   GET /api/v1/vms/:id/disks/:disk/read         raw disk image (streamed)
//   GET /api/v1/vms/:id/disks                    the VM's disks
//   PUT /api/v1/vms/:id/disks/:disk/restore      replace a stopped VM's disk
//                                                (restore.rs)
//
// Point-in-time consistency
// -------------------------
// A disk is never read as a file while the guest writes it. Every read is
// served from a *checkpoint*, a frozen view created through QMP:
//
// * Running VM: image fleecing. A temporary qcow2 overlay (in the VM
//   directory) is added with the live disk node as its backing file, and a
//   `blockdev-backup sync=none` job from the disk to the overlay starts in
//   the same QMP `transaction` as the bitmap rotation. From that instant
//   QEMU copies the old content of any block the guest overwrites into the
//   overlay before the write lands (copy-before-write), so reading the
//   overlay node returns the disk exactly as it was at the checkpoint while
//   the guest keeps running. The overlay only grows by what the guest
//   rewrites during the read.
// * Stopped VM: a short-lived helper `qemu-system-x86_64 -machine none`
//   opens the image (taking QEMU's image lock, so the VM cannot be started
//   on it meanwhile) and does the same, minus the fleecing. That also
//   converts qcow2 to a raw byte stream and lets the persistent bitmaps be
//   managed with the same QMP commands as for a running VM.
//
// The frozen node is exported read-only over QEMU's NBD server on a Unix
// socket in the VM directory; the agent reads it with its own NBD client
// (nbd.rs), and dirty bitmaps the same way (NBD block status with the
// `qemu:dirty-bitmap:<name>` metadata context: QMP cannot return a
// bitmap's bits).
//
// The bitmap and the data come from the SAME checkpoint: `cbt/bitmap`
// creates the checkpoint and leaves it open, and the next whole-disk
// `read` streams that checkpoint and then releases it. So the dirty blocks
// and the image describe one instant; a block written after the checkpoint
// is in neither and goes into the next generation's bitmap. A checkpoint
// that is not read within CHECKPOINT_TTL is released. A read without a
// pending checkpoint gets its own (consistent, but not tied to a bitmap);
// the response says which generation it belongs to in
// `X-QuantaVirt-CBT-Generation` (absent when none).
//
// Cleanup: every QMP object the checkpoint creates (overlay node, job, NBD
// server and export, old bitmap, helper QEMU) is recorded as it is created
// and undone when the checkpoint closes, on success and on every error
// path; temporary files are deleted. Objects left by an agent that died
// mid-backup carry fixed names and are removed before the next checkpoint
// of that VM.
//
// Changed block tracking: see cbt.rs (persistent `qv-cbt-<generation>`
// bitmaps in the qcow2 image, rotated by every checkpoint; no
// acknowledgement endpoint is needed).
//
// Streaming: the read handler returns as soon as the checkpoint exists; a
// task reads the export in READ_CHUNK pieces into a small bounded channel
// that backs the HTTP body, so at most a few chunks are buffered however
// large the disk is. Content-Length is set, so a read cut short (VM killed,
// NBD error) is a detectable truncated body, never a short "success".
//
// Only Linux (Unix sockets) is supported; elsewhere the endpoints answer
// 501. Ceph RBD disks are not supported yet (501).

#![cfg_attr(not(unix), allow(dead_code))]

pub mod cbt;
pub mod nbd;
pub mod qmp;
pub mod restore;

use axum::{
    body::{Body, Bytes},
    extract::{Path as UrlPath, Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use cbt::{Baseline, BitmapInfo, CbtBitmapResponse, DirtyMap, BLOCK_SIZE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex};

use crate::offload::blocking;
use crate::state::AgentState;
use crate::vm_launcher::{disk_format, qemu_opt_escape, validate_vm_id};
use qmp::{Qmp, QmpError};

/// A checkpoint created by `cbt/bitmap` is released if no read starts
/// within this time.
pub const CHECKPOINT_TTL: Duration = Duration::from_secs(600);
/// Name of a VM's (single) disk on the agent API.
pub const DISK0: &str = "disk0";

const READ_CHUNK: u32 = 4 << 20;
const STATUS_CHUNK: u64 = 1 << 30;
const STREAM_DEPTH: usize = 4;
const MAX_DISK_NAME: usize = 64;

const FLEECE_NODE: &str = "qv-bk-fleece";
const FLEECE_JOB: &str = "qv-bk-fleece-job";
const HELPER_NODE: &str = "qv-bk-src";
const EXPORT_ID: &str = "qv-bk-export";
const EXPORT_NAME: &str = "qv-bk";
const FLEECE_FILE: &str = "backup-fleece.qcow2";
/// QOM id of the secret holding the fleecing overlay's throwaway key.
const FLEECE_SECRET: &str = "qv-bk-fleece-key";
/// The key, briefly on disk (mode 0600) while qemu-img creates the overlay.
const FLEECE_KEY_FILE: &str = "backup-fleece.key";
const NBD_SOCKET: &str = "backup-nbd.sock";
const HELPER_QMP: &str = "backup-qmp.sock";
const HELPER_PID: &str = "backup-helper.pid";
const HELPER_NAME: &str = "qv-backup-helper";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct BackupError {
    pub status: StatusCode,
    pub message: String,
}

impl BackupError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
    fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, message)
    }
    fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }
}

impl From<QmpError> for BackupError {
    fn from(e: QmpError) -> Self {
        match &e {
            // Image locked by another QEMU (VM started outside the agent,
            // or a backup helper of another agent).
            QmpError::Command { desc, .. } if desc.contains("lock") => {
                Self::conflict(e.to_string())
            }
            _ => Self::internal(e.to_string()),
        }
    }
}

impl From<std::io::Error> for BackupError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::Unsupported {
            Self::new(StatusCode::NOT_IMPLEMENTED, e.to_string())
        } else {
            Self::internal(e.to_string())
        }
    }
}

impl IntoResponse for BackupError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

// ---------------------------------------------------------------------------
// Request validation and disk resolution
// ---------------------------------------------------------------------------

/// Disk names on the API are plain identifiers. They are only ever compared
/// with the names of the VM's configured disk, never joined onto a path,
/// but anything that looks like a path is refused outright.
pub fn validate_disk_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= MAX_DISK_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid disk name {:?}: 1-{} letters, digits, '-' or '_'",
            name, MAX_DISK_NAME
        ))
    }
}

/// True if `name` designates the VM disk at `path`: `disk0`, or the image
/// file's name without extension.
pub fn disk_name_matches(name: &str, path: &Path) -> bool {
    name == DISK0 || path.file_stem().and_then(|s| s.to_str()) == Some(name)
}

/// `offset`/`length` query parameters against a disk of `size` bytes.
/// Both absent: the whole disk.
pub fn parse_range(
    offset: Option<u64>,
    length: Option<u64>,
    size: u64,
) -> Result<(u64, u64), String> {
    let offset = offset.unwrap_or(0);
    if offset > size {
        return Err(format!(
            "offset {} is past the end of the disk ({} bytes)",
            offset, size
        ));
    }
    let length = length.unwrap_or(size - offset);
    match offset.checked_add(length) {
        Some(end) if end <= size => Ok((offset, length)),
        _ => Err(format!(
            "range {}+{} is past the end of the disk ({} bytes)",
            offset, length, size
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageFormat {
    Qcow2,
    Raw,
}

impl ImageFormat {
    fn qemu_driver(self) -> &'static str {
        match self {
            ImageFormat::Qcow2 => "qcow2",
            ImageFormat::Raw => "raw",
        }
    }
}

/// A VM disk to checkpoint.
#[derive(Debug, Clone)]
pub struct DiskTarget {
    pub vm_id: String,
    pub path: PathBuf,
    pub format: ImageFormat,
    pub vm_dir: PathBuf,
    /// QMP socket of the VM's QEMU; `None` when the VM is stopped.
    pub running_qmp: Option<PathBuf>,
    pub qemu_binary: String,
    pub qemu_img: String,
    /// Start helper QEMUs with `-sandbox` (as VMs are; see vm_launcher).
    pub sandbox: bool,
    /// LUKS-encrypted disk: how a helper QEMU opens it (an error when this
    /// host cannot). A running VM's own QEMU already has it open.
    pub encryption: Option<Result<crate::vm_launcher::DiskKeySource, String>>,
}

impl DiskTarget {
    /// The key source of an encrypted disk, for a helper process.
    fn key_source(&self) -> Result<Option<&crate::vm_launcher::DiskKeySource>, BackupError> {
        match &self.encryption {
            None => Ok(None),
            Some(Ok(k)) => Ok(Some(k)),
            Some(Err(e)) => Err(BackupError::conflict(format!(
                "VM {}'s disk is encrypted and cannot be opened here: {}",
                self.vm_id, e
            ))),
        }
    }
}

impl DiskTarget {
    pub fn resolve(state: &AgentState, vm_id: &str, disk: &str) -> Result<Self, BackupError> {
        Self::resolve_with(state, vm_id, disk, true)
    }

    /// As [`resolve`](Self::resolve); with `must_exist` false the image
    /// file may be missing (a restore creates it).
    pub fn resolve_with(
        state: &AgentState,
        vm_id: &str,
        disk: &str,
        must_exist: bool,
    ) -> Result<Self, BackupError> {
        validate_vm_id(vm_id).map_err(|e| BackupError::new(StatusCode::BAD_REQUEST, e))?;
        validate_disk_name(disk).map_err(|e| BackupError::new(StatusCode::BAD_REQUEST, e))?;
        let info = blocking(|| state.vm_controller.disk_info(vm_id))
            .map_err(|e| BackupError::new(StatusCode::NOT_FOUND, e))?;
        if info.ceph {
            return Err(BackupError::new(
                StatusCode::NOT_IMPLEMENTED,
                "disk reads and CBT are not supported for Ceph RBD disks yet",
            ));
        }
        let path = info.path.ok_or_else(|| {
            BackupError::new(StatusCode::NOT_FOUND, format!("VM {} has no disk", vm_id))
        })?;
        if !disk_name_matches(disk, &path) {
            return Err(BackupError::new(
                StatusCode::NOT_FOUND,
                format!(
                    "VM {} has no disk {:?} (its disk is {:?})",
                    vm_id, disk, DISK0
                ),
            ));
        }
        if must_exist && !path.is_file() {
            return Err(BackupError::new(
                StatusCode::NOT_FOUND,
                format!(
                    "disk image {} of VM {} does not exist (it is created when the VM first starts)",
                    path.display(),
                    vm_id
                ),
            ));
        }
        let format = match disk_format(&path.to_string_lossy()) {
            "qcow2" => ImageFormat::Qcow2,
            _ => ImageFormat::Raw,
        };
        Ok(Self {
            vm_id: vm_id.to_string(),
            path,
            format,
            vm_dir: info.vm_dir,
            running_qmp: info.running_qmp,
            qemu_binary: info.qemu_binary,
            qemu_img: info.qemu_img,
            sandbox: info.sandbox,
            encryption: info.encryption,
        })
    }
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

#[cfg(unix)]
type Sock = tokio::net::UnixStream;
#[cfg(not(unix))]
type Sock = tokio::io::DuplexStream;

async fn connect_socket(path: &Path) -> std::io::Result<Sock> {
    #[cfg(unix)]
    {
        tokio::net::UnixStream::connect(path).await
    }
    #[cfg(not(unix))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!(
                "disk backup needs Unix sockets to reach QEMU ({}); supported on Linux only",
                path.display()
            ),
        ))
    }
}

async fn qmp_connect(path: &Path) -> Result<Qmp<Sock>, BackupError> {
    let s = tokio::time::timeout(qmp::QMP_TIMEOUT, connect_socket(path))
        .await
        .map_err(|_| {
            BackupError::internal(format!("QMP connect to {} timed out", path.display()))
        })??;
    Ok(Qmp::handshake(s, qmp::QMP_TIMEOUT).await?)
}

fn now_micros() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

fn path_str(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

// ---------------------------------------------------------------------------
// QMP helpers
// ---------------------------------------------------------------------------

/// The image file of a `query-block` entry. A drive opened with options
/// a plain filename cannot express (an encrypted disk's `encrypt.*`) is
/// reported as `json:{..., "file": {"driver": "file", "filename": ...}}`.
fn inserted_file(e: &Value) -> Option<String> {
    let file = e.pointer("/inserted/file")?.as_str()?;
    match file.strip_prefix("json:") {
        None => Some(file.to_string()),
        Some(spec) => serde_json::from_str::<Value>(spec)
            .ok()?
            .pointer("/file/filename")?
            .as_str()
            .map(String::from),
    }
}

/// Node name of the VM's disk in a running QEMU (`query-block`): the entry
/// whose file is the disk image, else the only non-removable drive.
pub fn find_disk_node_in(blocks: &Value, disk: &Path) -> Option<String> {
    let entries = blocks.as_array()?;
    let node = |e: &Value| {
        e.pointer("/inserted/node-name")
            .and_then(|v| v.as_str())
            .map(String::from)
    };
    let want = path_str(disk);
    if let Some(e) = entries
        .iter()
        .find(|e| inserted_file(e).as_deref() == Some(want.as_str()))
    {
        return node(e);
    }
    let fixed: Vec<&Value> = entries
        .iter()
        .filter(|e| e.get("inserted").is_some() && e.get("removable") == Some(&Value::Bool(false)))
        .collect();
    match fixed.as_slice() {
        [only] => node(only),
        _ => None,
    }
}

/// Whether `node` (`query-named-block-nodes`) decrypts an encrypted image.
/// Reads through it return plaintext, so whatever QEMU copies out of it
/// (the fleecing overlay) must be encrypted too.
pub fn node_encrypted_in(nodes: &Value, node: &str) -> bool {
    nodes
        .as_array()
        .and_then(|a| {
            a.iter()
                .find(|n| n.get("node-name").and_then(|v| v.as_str()) == Some(node))
        })
        .map(|e| {
            e.get("encrypted") == Some(&Value::Bool(true))
                || e.pointer("/image/encrypted") == Some(&Value::Bool(true))
        })
        .unwrap_or(false)
}

/// Virtual size and dirty bitmaps of `node` (`query-named-block-nodes`).
pub fn node_state_in(nodes: &Value, node: &str) -> Option<(u64, Vec<BitmapInfo>)> {
    let entry = nodes
        .as_array()?
        .iter()
        .find(|n| n.get("node-name").and_then(|v| v.as_str()) == Some(node))?;
    let size = entry.pointer("/image/virtual-size")?.as_u64()?;
    let bitmaps = entry
        .get("dirty-bitmaps")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .ok()?
        .unwrap_or_default();
    Some((size, bitmaps))
}

async fn find_disk_node(q: &mut Qmp<Sock>, disk: &Path) -> Result<String, BackupError> {
    let blocks = q.execute("query-block", None).await?;
    find_disk_node_in(&blocks, disk).ok_or_else(|| {
        BackupError::internal(format!("the VM's QEMU has no drive for {}", disk.display()))
    })
}

async fn node_state(q: &mut Qmp<Sock>, node: &str) -> Result<(u64, Vec<BitmapInfo>), BackupError> {
    node_state_and_encryption(q, node)
        .await
        .map(|(s, b, _)| (s, b))
}

/// Size, bitmaps and whether the node decrypts (see `node_encrypted_in`).
async fn node_state_and_encryption(
    q: &mut Qmp<Sock>,
    node: &str,
) -> Result<(u64, Vec<BitmapInfo>, bool), BackupError> {
    let nodes = q.execute("query-named-block-nodes", None).await?;
    let (size, bitmaps) = node_state_in(&nodes, node)
        .ok_or_else(|| BackupError::internal(format!("block node {} not found in QEMU", node)))?;
    Ok((size, bitmaps, node_encrypted_in(&nodes, node)))
}

/// Poll `query` until no entry has `key == value` (or ~10 s pass).
async fn wait_gone(q: &mut Qmp<Sock>, query: &str, key: &str, value: &str) {
    for _ in 0..50 {
        match q.execute(query, None).await {
            Ok(Value::Array(items))
                if items
                    .iter()
                    .any(|i| i.get(key).and_then(|v| v.as_str()) == Some(value)) =>
            {
                tokio::time::sleep(Duration::from_millis(200)).await
            }
            _ => return,
        }
    }
    tracing::warn!("{} {} still present after 10 s", query, value);
}

/// The QMP transaction of a checkpoint.
pub fn checkpoint_actions(
    node: &str,
    disable: Option<&str>,
    add: Option<&str>,
    fleece_target: Option<&str>,
) -> Vec<Value> {
    let mut actions = Vec::new();
    if let Some(name) = disable {
        actions.push(json!({
            "type": "block-dirty-bitmap-disable",
            "data": { "node": node, "name": name }
        }));
    }
    if let Some(name) = add {
        actions.push(json!({
            "type": "block-dirty-bitmap-add",
            "data": { "node": node, "name": name, "persistent": true, "granularity": BLOCK_SIZE }
        }));
    }
    if let Some(target) = fleece_target {
        actions.push(json!({
            "type": "blockdev-backup",
            "data": { "job-id": FLEECE_JOB, "device": node, "target": target, "sync": "none" }
        }));
    }
    actions
}

// ---------------------------------------------------------------------------
// Checkpoints
// ---------------------------------------------------------------------------

/// A frozen, NBD-exported view of one disk, plus everything that has to be
/// undone to release it.
pub struct Checkpoint {
    target: DiskTarget,
    qmp_socket: PathBuf,
    /// Node holding the disk and its bitmaps.
    node: String,
    helper: Option<tokio::process::Child>,
    helper_node: bool,
    fleece_file: Option<PathBuf>,
    fleece_node: bool,
    /// The overlay's key secret was added to QEMU (encrypted disks).
    fleece_secret: bool,
    job: bool,
    nbd_server: bool,
    export: bool,
    /// Bitmap frozen by the rotation; removed on close.
    drop_bitmap: Option<String>,
    /// Virtual disk size.
    pub size: u64,
}

/// What a rotating checkpoint reports.
pub struct Report {
    pub baseline: Baseline,
    pub map: DirtyMap,
}

impl Checkpoint {
    /// Create a checkpoint of `t`. With `rotate`, also rotate the CBT
    /// bitmap and return the dirty blocks since the previous checkpoint.
    pub async fn open(t: &DiskTarget, rotate: bool) -> Result<(Self, Option<Report>), BackupError> {
        if !cfg!(unix) {
            return Err(BackupError::new(
                StatusCode::NOT_IMPLEMENTED,
                "disk reads and CBT need Unix sockets to reach QEMU; supported on Linux only",
            ));
        }
        let mut cp = Checkpoint {
            target: t.clone(),
            qmp_socket: PathBuf::new(),
            node: String::new(),
            helper: None,
            helper_node: false,
            fleece_file: None,
            fleece_node: false,
            fleece_secret: false,
            job: false,
            nbd_server: false,
            export: false,
            drop_bitmap: None,
            size: 0,
        };
        match cp.setup(rotate).await {
            Ok(report) => Ok((cp, report)),
            Err(e) => {
                tracing::warn!(vm_id = t.vm_id.as_str(), "checkpoint failed: {}", e.message);
                cp.close().await;
                Err(e)
            }
        }
    }

    async fn setup(&mut self, rotate: bool) -> Result<Option<Report>, BackupError> {
        let t = self.target.clone();
        let mut q = match &t.running_qmp {
            Some(sock) => {
                self.qmp_socket = sock.clone();
                let mut q = qmp_connect(sock).await?;
                clear_leftovers(&mut q, &t).await;
                self.node = find_disk_node(&mut q, &t.path).await?;
                q
            }
            None => {
                let (child, sock) = spawn_helper(&t).await?;
                self.helper = Some(child);
                self.qmp_socket = sock;
                let mut q = qmp_connect(&self.qmp_socket).await?;
                q.execute(
                    "blockdev-add",
                    Some(image_node(&t, HELPER_NODE, &t.path, true)?),
                )
                .await?;
                self.helper_node = true;
                self.node = HELPER_NODE.to_string();
                q
            }
        };

        let (size, bitmaps, encrypted) = node_state_and_encryption(&mut q, &self.node).await?;
        self.size = size;

        let plan = if rotate && t.format == ImageFormat::Qcow2 {
            let invalid = cbt::invalid_marker(&t.vm_dir).exists();
            let p = cbt::plan_rotation(&bitmaps, invalid, now_micros());
            for name in &p.remove_first {
                if let Err(e) = q
                    .execute(
                        "block-dirty-bitmap-remove",
                        Some(json!({ "node": self.node, "name": name })),
                    )
                    .await
                {
                    tracing::warn!(
                        vm_id = t.vm_id.as_str(),
                        "removing stale bitmap {}: {}",
                        name,
                        e
                    );
                }
            }
            Some(p)
        } else {
            None
        };

        // Running VM: temporary overlay for copy-before-write fleecing. It
        // receives the old content of blocks the guest rewrites, read
        // through the disk node: plaintext, for an encrypted disk. So that
        // overlay is LUKS-encrypted too, with a throwaway key that lives
        // only in this QEMU and dies with the overlay.
        let fleece = if self.helper.is_none() {
            let file = t.vm_dir.join(FLEECE_FILE);
            let _ = std::fs::remove_file(&file);
            self.fleece_file = Some(file.clone());
            let key = if encrypted { Some(fleece_key()?) } else { None };
            create_fleece_image(
                &t.qemu_img,
                &t.vm_dir,
                &file,
                size,
                key.as_ref().map(|k| k.as_str()),
            )
            .await?;
            let mut overlay = json!({
                "driver": "qcow2",
                "node-name": FLEECE_NODE,
                "file": { "driver": "file", "filename": path_str(&file) },
                "backing": self.node,
            });
            if let Some(key) = &key {
                q.execute(
                    "object-add",
                    Some(json!({
                        "qom-type": "secret",
                        "id": FLEECE_SECRET,
                        "data": key.as_str(),
                        "format": "raw",
                    })),
                )
                .await?;
                self.fleece_secret = true;
                overlay["encrypt"] = json!({ "format": "luks", "key-secret": FLEECE_SECRET });
            }
            q.execute("blockdev-add", Some(overlay)).await?;
            self.fleece_node = true;
            Some(FLEECE_NODE)
        } else {
            None
        };

        let actions = checkpoint_actions(
            &self.node,
            plan.as_ref().and_then(|p| p.disable.as_deref()),
            plan.as_ref().map(|p| p.add.as_str()),
            fleece,
        );
        if !actions.is_empty() {
            // Atomic: the old bitmap stops, the new one starts and the
            // fleecing point is set at the same instant.
            q.execute("transaction", Some(json!({ "actions": actions })))
                .await?;
            self.job = fleece.is_some();
            if let Some(p) = &plan {
                if let Baseline::Tracked { name, .. } = &p.baseline {
                    self.drop_bitmap = Some(name.clone());
                }
                // A rollback marker is consumed by the fresh chain just started.
                let _ = std::fs::remove_file(cbt::invalid_marker(&t.vm_dir));
            }
        }

        let sock = t.vm_dir.join(NBD_SOCKET);
        let _ = std::fs::remove_file(&sock);
        q.execute(
            "nbd-server-start",
            Some(json!({ "addr": { "type": "unix", "data": { "path": path_str(&sock) } } })),
        )
        .await?;
        self.nbd_server = true;
        let mut export = json!({
            "type": "nbd",
            "id": EXPORT_ID,
            "node-name": fleece.unwrap_or(&self.node),
            "name": EXPORT_NAME,
            "writable": false,
        });
        if let Some(name) = &self.drop_bitmap {
            // Disabled by the transaction, as QEMU requires for a
            // read-only export; found through the overlay's backing link.
            export["bitmaps"] = json!([name]);
        }
        q.execute("block-export-add", Some(export)).await?;
        self.export = true;
        drop(q);

        let Some(plan) = plan else { return Ok(None) };
        let map = match &plan.baseline {
            Baseline::Tracked { name, .. } => self.read_dirty_map(name).await?,
            Baseline::Untracked { .. } => DirtyMap::all_dirty(size, BLOCK_SIZE),
        };
        Ok(Some(Report {
            baseline: plan.baseline,
            map,
        }))
    }

    async fn nbd(&self, meta: Option<&str>) -> Result<nbd::NbdClient<Sock>, BackupError> {
        let s = connect_socket(&self.target.vm_dir.join(NBD_SOCKET)).await?;
        let c = nbd::NbdClient::connect(s, EXPORT_NAME, meta).await?;
        if c.size() != self.size {
            return Err(BackupError::internal(format!(
                "NBD export is {} bytes, disk is {}",
                c.size(),
                self.size
            )));
        }
        Ok(c)
    }

    async fn read_dirty_map(&self, bitmap: &str) -> Result<DirtyMap, BackupError> {
        let ctx = format!("qemu:dirty-bitmap:{}", bitmap);
        let mut c = self.nbd(Some(&ctx)).await?;
        let mut map = DirtyMap::new(self.size, BLOCK_SIZE);
        let mut off = 0u64;
        while off < self.size {
            let len = (self.size - off).min(STATUS_CHUNK) as u32;
            for e in c.block_status(off, len).await? {
                let elen = (e.length as u64).min(self.size - off);
                if e.flags & nbd::STATE_DIRTY != 0 {
                    map.mark_range(off, elen);
                }
                off += elen;
                if off >= self.size {
                    break;
                }
            }
        }
        c.disconnect().await;
        Ok(map)
    }

    /// Stream `[offset, offset + length)` into `tx`.
    async fn copy_out(
        &self,
        offset: u64,
        length: u64,
        tx: &mpsc::Sender<Result<Bytes, std::io::Error>>,
    ) -> Result<(), BackupError> {
        let mut c = self.nbd(None).await?;
        let end = offset + length;
        let mut pos = offset;
        while pos < end {
            let n = (end - pos).min(READ_CHUNK as u64) as u32;
            let data = c.read(pos, n).await?;
            if tx.send(Ok(Bytes::from(data))).await.is_err() {
                return Err(BackupError::internal("client went away"));
            }
            pos += n as u64;
        }
        c.disconnect().await;
        Ok(())
    }

    /// Release everything the checkpoint created. Best effort, idempotent.
    pub async fn close(mut self) {
        let vm = self.target.vm_id.clone();
        let mut q = if self.qmp_socket.as_os_str().is_empty() {
            None
        } else {
            match qmp_connect(&self.qmp_socket).await {
                Ok(q) => Some(q),
                Err(e) => {
                    // A stopped/killed VM takes its block graph with it.
                    tracing::warn!(vm_id = vm.as_str(), "checkpoint cleanup: {}", e.message);
                    None
                }
            }
        };
        if let Some(q) = q.as_mut() {
            if self.export {
                let _ = q
                    .execute(
                        "block-export-del",
                        Some(json!({ "id": EXPORT_ID, "mode": "hard" })),
                    )
                    .await;
                wait_gone(q, "query-block-exports", "id", EXPORT_ID).await;
            }
            if self.nbd_server {
                let _ = q.execute("nbd-server-stop", None).await;
            }
            if self.job {
                let _ = q
                    .execute(
                        "block-job-cancel",
                        Some(json!({ "device": FLEECE_JOB, "force": true })),
                    )
                    .await;
                wait_gone(q, "query-block-jobs", "device", FLEECE_JOB).await;
            }
            if self.fleece_node {
                if let Err(e) = q
                    .execute("blockdev-del", Some(json!({ "node-name": FLEECE_NODE })))
                    .await
                {
                    tracing::warn!(vm_id = vm.as_str(), "removing fleecing node: {}", e);
                }
            }
            if self.fleece_secret {
                let _ = q
                    .execute("object-del", Some(json!({ "id": FLEECE_SECRET })))
                    .await;
            }
            if let Some(name) = &self.drop_bitmap {
                if let Err(e) = q
                    .execute(
                        "block-dirty-bitmap-remove",
                        Some(json!({ "node": self.node, "name": name })),
                    )
                    .await
                {
                    // Harmless: a disabled stale bitmap is removed by the
                    // next checkpoint.
                    tracing::warn!(vm_id = vm.as_str(), "removing bitmap {}: {}", name, e);
                }
            }
            if self.helper.is_some() {
                if self.helper_node {
                    // Closing the node writes the persistent bitmaps back.
                    if let Err(e) = q
                        .execute("blockdev-del", Some(json!({ "node-name": HELPER_NODE })))
                        .await
                    {
                        tracing::warn!(vm_id = vm.as_str(), "closing disk in helper: {}", e);
                    }
                }
                let _ = q.execute("quit", None).await;
            }
        }
        drop(q);
        if let Some(mut child) = self.helper.take() {
            match tokio::time::timeout(Duration::from_secs(10), child.wait()).await {
                Ok(_) => {}
                Err(_) => {
                    tracing::warn!(
                        vm_id = vm.as_str(),
                        "backup helper did not exit; killing it"
                    );
                    let _ = child.kill().await;
                }
            }
            let _ = std::fs::remove_file(self.target.vm_dir.join(HELPER_QMP));
            let _ = std::fs::remove_file(self.target.vm_dir.join(HELPER_PID));
        }
        if let Some(f) = &self.fleece_file {
            let _ = std::fs::remove_file(f);
        }
        let _ = std::fs::remove_file(self.target.vm_dir.join(FLEECE_KEY_FILE));
        let _ = std::fs::remove_file(self.target.vm_dir.join(NBD_SOCKET));
    }
}

/// Remove fleecing objects a previous agent left in a running VM.
async fn clear_leftovers(q: &mut Qmp<Sock>, t: &DiskTarget) {
    let _ = q
        .execute(
            "block-export-del",
            Some(json!({ "id": EXPORT_ID, "mode": "hard" })),
        )
        .await;
    wait_gone(q, "query-block-exports", "id", EXPORT_ID).await;
    let _ = q.execute("nbd-server-stop", None).await;
    if q.execute(
        "block-job-cancel",
        Some(json!({ "device": FLEECE_JOB, "force": true })),
    )
    .await
    .is_ok()
    {
        tracing::warn!(
            vm_id = t.vm_id.as_str(),
            "cancelled a leftover fleecing job"
        );
        wait_gone(q, "query-block-jobs", "device", FLEECE_JOB).await;
    }
    let _ = q
        .execute("blockdev-del", Some(json!({ "node-name": FLEECE_NODE })))
        .await;
    let _ = q
        .execute("object-del", Some(json!({ "id": FLEECE_SECRET })))
        .await;
    let _ = std::fs::remove_file(t.vm_dir.join(FLEECE_FILE));
    let _ = std::fs::remove_file(t.vm_dir.join(FLEECE_KEY_FILE));
}

/// A throwaway passphrase for an encrypted disk's fleecing overlay: 32
/// random bytes as base64 text, used as is (LUKS passphrases must be UTF-8).
fn fleece_key() -> Result<zeroize::Zeroizing<String>, BackupError> {
    use base64::Engine;
    let mut raw = zeroize::Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(&mut raw[..])
        .map_err(|_| BackupError::internal("no randomness for the overlay key"))?;
    Ok(zeroize::Zeroizing::new(
        base64::engine::general_purpose::STANDARD.encode(&raw[..]),
    ))
}

/// `qemu-img create` arguments for the fleecing overlay; with `key_file`,
/// a qcow2 with LUKS encryption whose key qemu-img reads from that file.
/// The key is random, so a long key derivation buys nothing: iter-time is
/// kept short.
pub fn fleece_create_args(file: &Path, size: u64, key_file: Option<&Path>) -> Vec<String> {
    let mut args: Vec<String> = vec!["create".into(), "-q".into()];
    if let Some(k) = key_file {
        args.push("--object".into());
        args.push(format!(
            "secret,id={},file={},format=raw",
            FLEECE_SECRET,
            path_str(k).replace(',', ",,")
        ));
    }
    args.extend(["-f".into(), "qcow2".into()]);
    if key_file.is_some() {
        args.push("-o".into());
        args.push(format!(
            "encrypt.format=luks,encrypt.key-secret={},encrypt.iter-time=10",
            FLEECE_SECRET
        ));
    }
    args.push(path_str(file));
    args.push(size.to_string());
    args
}

/// Write `key` to `path`, readable by the agent only.
fn write_key_file(path: &Path, key: &str) -> std::io::Result<()> {
    use std::io::Write;
    let _ = std::fs::remove_file(path);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(key.as_bytes())
}

async fn create_fleece_image(
    qemu_img: &str,
    vm_dir: &Path,
    file: &Path,
    size: u64,
    key: Option<&str>,
) -> Result<(), BackupError> {
    let key_file = vm_dir.join(FLEECE_KEY_FILE);
    if let Some(k) = key {
        write_key_file(&key_file, k)
            .map_err(|e| BackupError::internal(format!("writing the overlay key: {}", e)))?;
    }
    let args = fleece_create_args(file, size, key.map(|_| key_file.as_path()));
    let out = tokio::process::Command::new(qemu_img)
        .args(&args)
        .output()
        .await;
    if key.is_some() {
        let _ = std::fs::remove_file(&key_file);
    }
    let out = out.map_err(|e| BackupError::internal(format!("running {}: {}", qemu_img, e)))?;
    if !out.status.success() {
        return Err(BackupError::internal(format!(
            "qemu-img create {}: {}",
            file.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

/// Kill a helper QEMU a crashed agent left behind (it would hold the image
/// lock forever). Only a process whose command line is our helper's.
fn kill_stale_helper(vm_dir: &Path) {
    let pidfile = vm_dir.join(HELPER_PID);
    let Ok(pid) = std::fs::read_to_string(&pidfile) else {
        return;
    };
    let Ok(pid) = pid.trim().parse::<u32>() else {
        return;
    };
    if let Ok(cmdline) = std::fs::read(format!("/proc/{}/cmdline", pid)) {
        let cmdline = String::from_utf8_lossy(&cmdline);
        if cmdline.contains(HELPER_NAME) && cmdline.contains(&*pidfile.to_string_lossy()) {
            tracing::warn!("killing stale backup helper (PID {})", pid);
            let _ = std::process::Command::new("kill")
                .args(["-9", &pid.to_string()])
                .status();
        }
    }
    let _ = std::fs::remove_file(&pidfile);
}

/// `blockdev-add` arguments opening the image `file` of `t` (encrypted
/// with the VM's passphrase when `t`'s disk is) as `node`.
fn image_node(
    t: &DiskTarget,
    node: &str,
    file: &Path,
    writable: bool,
) -> Result<Value, BackupError> {
    let mut args = json!({
        "driver": t.format.qemu_driver(),
        "node-name": node,
        "read-only": !writable,
        "file": { "driver": "file", "filename": path_str(file) }
    });
    if t.key_source()?.is_some() {
        args["encrypt"] = json!({
            "format": "luks",
            "key-secret": crate::vm_launcher::DISK_KEY_SECRET_ID,
        });
    }
    Ok(args)
}

/// Start a `-machine none` QEMU that only hosts the block layer.
async fn spawn_helper(t: &DiskTarget) -> Result<(tokio::process::Child, PathBuf), BackupError> {
    // An encrypted disk: the helper gets the passphrase objects the VM's
    // own QEMU would (secret DISK_KEY_SECRET_ID).
    #[cfg(target_os = "linux")]
    let key = t
        .key_source()?
        .map(|k| k.open())
        .transpose()
        .map_err(BackupError::internal)?;
    #[cfg(not(target_os = "linux"))]
    if t.key_source()?.is_some() {
        return Err(BackupError::new(
            StatusCode::NOT_IMPLEMENTED,
            "encrypted disks need Linux",
        ));
    }
    kill_stale_helper(&t.vm_dir);
    let sock = t.vm_dir.join(HELPER_QMP);
    let pidfile = t.vm_dir.join(HELPER_PID);
    let _ = std::fs::remove_file(&sock);
    let mut cmd = tokio::process::Command::new(&t.qemu_binary);
    if t.sandbox {
        // The helper only hosts the block layer and an NBD export on a Unix
        // socket: it never needs to spawn, change privileges or set limits.
        cmd.arg("-sandbox").arg(crate::vm_launcher::SANDBOX_OPTS);
    }
    #[cfg(target_os = "linux")]
    if let Some(key) = &key {
        key.apply(cmd.as_std_mut(), "-object");
    }
    let mut child = cmd
        .args([
            "-machine",
            "none",
            "-nodefaults",
            "-no-user-config",
            "-display",
            "none",
            "-name",
            HELPER_NAME,
        ])
        .arg("-qmp")
        .arg(format!(
            "unix:{},server=on,wait=off",
            qemu_opt_escape(&path_str(&sock))
        ))
        .arg("-pidfile")
        .arg(&pidfile)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| BackupError::internal(format!("starting {}: {}", t.qemu_binary, e)))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if connect_socket(&sock).await.is_ok() {
            return Ok((child, sock));
        }
        if let Ok(Some(status)) = child.try_wait() {
            let mut err = String::new();
            if let Some(mut e) = child.stderr.take() {
                use tokio::io::AsyncReadExt;
                let _ = e.read_to_string(&mut err).await;
            }
            return Err(BackupError::internal(format!(
                "backup helper QEMU exited ({}): {}",
                status,
                err.trim()
            )));
        }
        if Instant::now() > deadline {
            let _ = child.kill().await;
            return Err(BackupError::internal(
                "backup helper QEMU did not open its monitor",
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ---------------------------------------------------------------------------
// Per-VM sessions
// ---------------------------------------------------------------------------

struct Pending {
    id: u64,
    generation: Option<u64>,
    cp: Checkpoint,
    expires: Instant,
}

#[derive(Default)]
struct Slot {
    pending: Option<Pending>,
    reading: bool,
}

/// Open checkpoints, one slot per VM. All checkpoint work on a VM happens
/// under its slot lock, so two backups of one VM never interleave.
#[derive(Default)]
pub struct BackupManager {
    slots: std::sync::Mutex<HashMap<String, Arc<Mutex<Slot>>>>,
    next_id: AtomicU64,
}

impl BackupManager {
    pub fn new() -> Self {
        Self::default()
    }

    fn slot(&self, vm_id: &str) -> Arc<Mutex<Slot>> {
        let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        slots.entry(vm_id.to_string()).or_default().clone()
    }

    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed) + 1
    }
}

/// Lock a VM's slot once no read is streaming from it. A read whose last
/// byte was just sent is still releasing its checkpoint, so wait a little
/// before answering 409.
async fn lock_idle<'a>(
    slot: &'a Mutex<Slot>,
    vm_id: &str,
) -> Result<tokio::sync::MutexGuard<'a, Slot>, BackupError> {
    for _ in 0..100 {
        let g = slot.lock().await;
        if !g.reading {
            return Ok(g);
        }
        drop(g);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(BackupError::conflict(format!(
        "a disk read of VM {} is in progress",
        vm_id
    )))
}

fn spawn_expiry(slot: Arc<Mutex<Slot>>, id: u64) {
    tokio::spawn(async move {
        tokio::time::sleep(CHECKPOINT_TTL).await;
        let mut g = slot.lock().await;
        if g.pending
            .as_ref()
            .is_some_and(|p| p.id == id && p.expires <= Instant::now())
        {
            let p = g.pending.take().expect("checked");
            tracing::info!(
                vm_id = p.cp.target.vm_id.as_str(),
                "backup checkpoint expired unread; releasing it"
            );
            p.cp.close().await;
        }
    });
}

/// Body stream fed by the read task.
struct ChannelStream(mpsc::Receiver<Result<Bytes, std::io::Error>>);

impl futures_core::Stream for ChannelStream {
    type Item = Result<Bytes, std::io::Error>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// GET /api/v1/vms/:id/cbt/bitmap — checkpoint of the VM's disk (disk0).
pub async fn vm_cbt_bitmap(
    State(state): State<Arc<AgentState>>,
    UrlPath(vm_id): UrlPath<String>,
) -> Result<Json<CbtBitmapResponse>, BackupError> {
    take_bitmap(state, vm_id, DISK0.to_string()).await
}

/// GET /api/v1/vms/:id/disks/:disk/cbt/bitmap
pub async fn disk_cbt_bitmap(
    State(state): State<Arc<AgentState>>,
    UrlPath((vm_id, disk)): UrlPath<(String, String)>,
) -> Result<Json<CbtBitmapResponse>, BackupError> {
    take_bitmap(state, vm_id, disk).await
}

async fn take_bitmap(
    state: Arc<AgentState>,
    vm_id: String,
    disk: String,
) -> Result<Json<CbtBitmapResponse>, BackupError> {
    let t = DiskTarget::resolve(&state, &vm_id, &disk)?;
    if t.format != ImageFormat::Qcow2 {
        return Err(BackupError::conflict(format!(
            "changed-block tracking needs a qcow2 disk; {} is raw (take full backups)",
            t.path.display()
        )));
    }
    let slot = state.backups.slot(&vm_id);
    let mut g = lock_idle(&slot, &vm_id).await?;
    if let Some(old) = g.pending.take() {
        tracing::info!(
            vm_id = vm_id.as_str(),
            "replacing an unread backup checkpoint"
        );
        old.cp.close().await;
    }
    let (cp, report) = Checkpoint::open(&t, true).await?;
    let Some(report) = report else {
        cp.close().await;
        return Err(BackupError::internal("checkpoint produced no bitmap"));
    };
    let generation = report.baseline.generation();
    let tracked = matches!(report.baseline, Baseline::Tracked { .. });
    let resp = CbtBitmapResponse::new(
        generation,
        &report.map,
        DISK0,
        cp.size,
        tracked,
        CHECKPOINT_TTL.as_secs(),
    );
    let id = state.backups.next_id();
    g.pending = Some(Pending {
        id,
        generation: Some(generation),
        cp,
        expires: Instant::now() + CHECKPOINT_TTL,
    });
    drop(g);
    spawn_expiry(slot, id);
    tracing::info!(
        vm_id = vm_id.as_str(),
        generation,
        tracked,
        dirty_blocks = resp.dirty_blocks,
        total_blocks = resp.total_blocks,
        "backup checkpoint taken"
    );
    Ok(Json(resp))
}

#[derive(Debug, Deserialize)]
pub struct ReadQuery {
    pub offset: Option<u64>,
    pub length: Option<u64>,
}

/// Response header: CBT generation of the checkpoint a read was served from.
pub const GENERATION_HEADER: &str = "x-quantavirt-cbt-generation";
/// Response header: virtual size of the disk.
pub const DISK_SIZE_HEADER: &str = "x-quantavirt-disk-size";

/// GET /api/v1/vms/:id/disks/:disk/read[?offset=&length=] — the disk as a
/// raw image. A whole-disk read consumes the pending checkpoint; a ranged
/// read uses it and leaves it for further ranged reads.
pub async fn disk_read(
    State(state): State<Arc<AgentState>>,
    UrlPath((vm_id, disk)): UrlPath<(String, String)>,
    Query(query): Query<ReadQuery>,
) -> Result<Response, BackupError> {
    let t = DiskTarget::resolve(&state, &vm_id, &disk)?;
    let whole = query.offset.is_none() && query.length.is_none();
    let slot = state.backups.slot(&vm_id);
    let mut g = lock_idle(&slot, &vm_id).await?;
    let (cp, generation, id, from_pending) = match g.pending.take() {
        Some(p) => {
            if let Err(e) = parse_range(query.offset, query.length, p.cp.size) {
                g.pending = Some(p);
                return Err(BackupError::new(StatusCode::BAD_REQUEST, e));
            }
            (p.cp, p.generation, p.id, true)
        }
        None => {
            let (cp, _) = Checkpoint::open(&t, false).await?;
            (cp, None, state.backups.next_id(), false)
        }
    };
    let (offset, length) = match parse_range(query.offset, query.length, cp.size) {
        Ok(r) => r,
        Err(e) => {
            cp.close().await;
            return Err(BackupError::new(StatusCode::BAD_REQUEST, e));
        }
    };
    let size = cp.size;
    let keep = from_pending && !whole;
    g.reading = true;
    drop(g);

    let (tx, rx) = mpsc::channel(STREAM_DEPTH);
    let task_slot = slot.clone();
    tokio::spawn(async move {
        let result = cp.copy_out(offset, length, &tx).await;
        if let Err(e) = &result {
            tracing::warn!(
                vm_id = cp.target.vm_id.as_str(),
                "disk read failed: {}",
                e.message
            );
            let _ = tx.send(Err(std::io::Error::other(e.message.clone()))).await;
        }
        drop(tx);
        let mut g = task_slot.lock().await;
        g.reading = false;
        if keep && result.is_ok() && g.pending.is_none() {
            g.pending = Some(Pending {
                id,
                generation,
                cp,
                expires: Instant::now() + CHECKPOINT_TTL,
            });
            drop(g);
            spawn_expiry(task_slot, id);
        } else {
            // Released under the slot lock: the next checkpoint of this VM
            // reuses the same QEMU object names.
            cp.close().await;
        }
    });

    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, length)
        .header(DISK_SIZE_HEADER, size);
    if let Some(g) = generation {
        resp = resp.header(GENERATION_HEADER, g);
    }
    resp.body(Body::from_stream(ChannelStream(rx)))
        .map_err(|e| BackupError::internal(e.to_string()))
}

#[derive(Debug, Serialize)]
pub struct DiskEntry {
    pub name: &'static str,
    pub path: String,
    pub format: ImageFormat,
    pub exists: bool,
    /// Changed-block tracking is available (qcow2).
    pub cbt: bool,
}

/// GET /api/v1/vms/:id/disks — the disk names the read/bitmap routes accept.
pub async fn list_disks(
    State(state): State<Arc<AgentState>>,
    UrlPath(vm_id): UrlPath<String>,
) -> Result<Json<Vec<DiskEntry>>, BackupError> {
    validate_vm_id(&vm_id).map_err(|e| BackupError::new(StatusCode::BAD_REQUEST, e))?;
    let info = blocking(|| state.vm_controller.disk_info(&vm_id))
        .map_err(|e| BackupError::new(StatusCode::NOT_FOUND, e))?;
    Ok(Json(
        info.path
            .map(|p| {
                let format = if disk_format(&p.to_string_lossy()) == "qcow2" {
                    ImageFormat::Qcow2
                } else {
                    ImageFormat::Raw
                };
                DiskEntry {
                    name: DISK0,
                    path: path_str(&p),
                    format,
                    exists: p.is_file(),
                    cbt: format == ImageFormat::Qcow2,
                }
            })
            .into_iter()
            .collect(),
    ))
}

/// After a VM starts: make sure its qcow2 disk has a recording persistent
/// bitmap (creates one when missing, or when the state was invalidated by
/// a rollback). Best effort; a missing bitmap only means the next backup is
/// a full.
pub async fn ensure_tracking(state: Arc<AgentState>, vm_id: String) {
    let Ok(t) = DiskTarget::resolve(&state, &vm_id, DISK0) else {
        return;
    };
    if t.format != ImageFormat::Qcow2 {
        return;
    }
    let Some(sock) = t.running_qmp.clone() else {
        return;
    };
    let slot = state.backups.slot(&vm_id);
    let g = slot.lock().await;
    if g.reading || g.pending.is_some() {
        return;
    }
    if let Err(e) = ensure_on(&t, &sock).await {
        tracing::warn!(
            vm_id = vm_id.as_str(),
            "could not enable changed-block tracking: {}",
            e.message
        );
    }
    drop(g);
}

async fn ensure_on(t: &DiskTarget, sock: &Path) -> Result<(), BackupError> {
    let mut q = qmp_connect(sock).await?;
    let node = find_disk_node(&mut q, &t.path).await?;
    let (_, bitmaps) = node_state(&mut q, &node).await?;
    let invalid = cbt::invalid_marker(&t.vm_dir).exists();
    if let Some((remove, add)) = cbt::plan_ensure(&bitmaps, invalid, now_micros()) {
        for name in remove {
            let _ = q
                .execute(
                    "block-dirty-bitmap-remove",
                    Some(json!({ "node": node, "name": name })),
                )
                .await;
        }
        q.execute(
            "block-dirty-bitmap-add",
            Some(
                json!({ "node": node, "name": add, "persistent": true, "granularity": BLOCK_SIZE }),
            ),
        )
        .await?;
        let _ = std::fs::remove_file(cbt::invalid_marker(&t.vm_dir));
        tracing::info!(
            vm_id = t.vm_id.as_str(),
            bitmap = add.as_str(),
            "changed-block tracking enabled"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;
