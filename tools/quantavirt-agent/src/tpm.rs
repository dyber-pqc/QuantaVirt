// ===========================================================================
// QuantaVirt Host Agent — Per-VM TPM 2.0 (QuantaTPM Path A)
// File: tools/quantavirt-agent/src/tpm.rs
// Copyright (c) 2026 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Each VM may have a TPM 2.0 device. It comes one of two ways:
//
//  * Simulator — a software TPM the agent runs for the VM (swtpm-compatible:
//    QuantaTPM's `quantatpm-sim`, or `swtpm`). The emulator keeps its state
//    (NVRAM, PCRs, persistent keys) in a directory in the VM's runtime
//    directory and talks to QEMU over a Unix control socket. QEMU attaches
//    it with `-tpmdev emulator` + `-device tpm-crb`.
//
//  * Passthrough — a host TPM device (e.g. /dev/tpm0) handed to the one
//    guest. QEMU attaches it with `-tpmdev passthrough` + `-device tpm-crb`.
//    The state lives in the hardware, so it is never sealed and the VM
//    cannot be migrated.
//
// A simulator's state is sealed at rest to the host's ML-KEM-768 key (the
// same key disk passphrases use, see disk_key.rs) with
// `quantavirt_secret_wrap`, context "<uuid>/tpm". It is unsealed into the
// state directory when the VM starts and resealed when it stops, so on disk
// the state is readable only on this host. The emulator and the Unix control
// socket are Linux-only.

use serde::{Deserialize, Serialize};
use std::path::Path;

use quantavirt_secret_wrap::HostKey;

/// Subdirectory of a VM's runtime directory that holds a simulator's state.
pub const STATE_DIR: &str = "tpm";
/// The emulator's control socket, in the VM's runtime directory.
pub const SOCKET_FILE: &str = "swtpm-sock";
/// The emulator's PID file, in the VM's runtime directory.
pub const PID_FILE: &str = "swtpm.pid";
/// The sealed state blob, in the VM's runtime directory.
pub const SEALED_FILE: &str = "tpm-state.qvsm";

/// QEMU chardev id for the emulator control socket.
pub const CHARDEV_ID: &str = "chrtpm";
/// QEMU tpmdev id.
pub const TPMDEV_ID: &str = "tpm0";

/// Environment variable that overrides which TPM emulator the agent runs.
pub const SIMULATOR_ENV: &str = "QUANTAVIRT_TPM_SIMULATOR";

const MAX_DEVICE_LEN: usize = 4096;
/// Magic at the start of a packed state directory (before it is sealed).
const ARCHIVE_MAGIC: &[u8; 8] = b"QVTPMDR1";

/// How a VM gets its TPM 2.0 device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TpmMode {
    /// A software TPM the agent runs; its state is kept (sealed) on the host.
    Simulator,
    /// A host TPM device passed through to the guest.
    Passthrough,
}

/// A VM's TPM 2.0 configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmConfig {
    /// Simulator (software) or passthrough (a host TPM device).
    pub mode: TpmMode,
    /// Passthrough only: the host TPM character device, e.g. `/dev/tpm0`.
    /// Ignored for the simulator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
}

impl TpmConfig {
    /// A simulator-backed TPM.
    #[cfg(test)]
    pub fn simulator() -> Self {
        TpmConfig {
            mode: TpmMode::Simulator,
            device: None,
        }
    }

    /// Reject a configuration that could inject QEMU options or point a
    /// passthrough at something that is not a host TPM device.
    pub fn validate(&self) -> Result<(), String> {
        match self.mode {
            TpmMode::Simulator => Ok(()),
            TpmMode::Passthrough => {
                // Check the raw value: a trailing newline or other control
                // character must be rejected, not trimmed away.
                let dev = self
                    .device
                    .as_deref()
                    .filter(|d| !d.trim().is_empty())
                    .ok_or_else(|| {
                        "TPM passthrough needs a host TPM device (e.g. /dev/tpm0)".to_string()
                    })?;
                if dev.len() > MAX_DEVICE_LEN
                    || dev.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err(format!("invalid TPM device {:?}", dev));
                }
                // A passthrough device is a host character device; keep it in
                // /dev so a request cannot point QEMU at an arbitrary file.
                if !dev.starts_with("/dev/") {
                    return Err(format!(
                        "invalid TPM device {:?}: must be a host TPM device under /dev",
                        dev
                    ));
                }
                if dev.contains("..") {
                    return Err(format!("invalid TPM device {:?}", dev));
                }
                Ok(())
            }
        }
    }

    /// The host TPM device of a passthrough configuration (trimmed).
    pub fn passthrough_device(&self) -> Option<&str> {
        match self.mode {
            TpmMode::Passthrough => self.device.as_deref().map(str::trim),
            TpmMode::Simulator => None,
        }
    }
}

/// QEMU arguments for a simulator TPM: a chardev connected to the emulator's
/// control socket, the emulator tpmdev, and a TPM CRB device (x86_64).
pub fn emulator_qemu_args(socket: &Path) -> Vec<String> {
    let esc = crate::vm_launcher::qemu_opt_escape(&socket.display().to_string());
    vec![
        "-chardev".to_string(),
        format!("socket,id={},path={}", CHARDEV_ID, esc),
        "-tpmdev".to_string(),
        format!("emulator,id={},chardev={}", TPMDEV_ID, CHARDEV_ID),
        "-device".to_string(),
        format!("tpm-crb,tpmdev={}", TPMDEV_ID),
    ]
}

/// QEMU arguments for a passthrough TPM: the host device and a TPM CRB
/// device. `device` must already have passed [`TpmConfig::validate`].
pub fn passthrough_qemu_args(device: &str) -> Vec<String> {
    let esc = crate::vm_launcher::qemu_opt_escape(device.trim());
    vec![
        "-tpmdev".to_string(),
        format!("passthrough,id={},path={}", TPMDEV_ID, esc),
        "-device".to_string(),
        format!("tpm-crb,tpmdev={}", TPMDEV_ID),
    ]
}

/// The emulator the agent runs: `$QUANTAVIRT_TPM_SIMULATOR` if set, else
/// `quantatpm-sim`, else `swtpm`, each resolved on PATH. `None` if none is
/// installed.
pub fn find_simulator() -> Option<String> {
    if let Some(configured) = std::env::var_os(SIMULATOR_ENV) {
        let s = configured.to_string_lossy().trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    for name in ["quantatpm-sim", "swtpm"] {
        if which(name).is_some() {
            return Some(name.to_string());
        }
    }
    None
}

/// Resolve a program on PATH (`which`/`where`), returning its path.
fn which(name: &str) -> Option<String> {
    let cmd = if cfg!(target_os = "windows") {
        "where"
    } else {
        "which"
    };
    let out = std::process::Command::new(cmd).arg(name).output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
}

/// The emulator command line (swtpm-compatible) that serves `state_dir` on
/// the control socket `socket`, daemonizing and writing `pid_file`.
pub fn simulator_args(state_dir: &Path, socket: &Path, pid_file: &Path) -> Vec<String> {
    vec![
        "socket".to_string(),
        "--tpm2".to_string(),
        "--tpmstate".to_string(),
        format!("dir={}", state_dir.display()),
        "--ctrl".to_string(),
        format!("type=unixio,path={}", socket.display()),
        "--pid".to_string(),
        format!("file={}", pid_file.display()),
        "--daemon".to_string(),
    ]
}

/// The sealing context for a VM's TPM state (`<uuid>/tpm`).
pub fn seal_context(uuid: &str) -> String {
    format!("{}/tpm", uuid)
}

// ---------------------------------------------------------------------------
// State sealing (QuantaTPM Path A §3.3)
// ---------------------------------------------------------------------------

/// Seal the simulator's state directory to `host_key` and remove the
/// plaintext. A missing directory seals nothing. If sealing fails (e.g. the
/// state is improbably large), the plaintext is left in place so state is
/// never lost — the caller logs the error.
pub fn seal_state(
    host_key: &HostKey,
    state_dir: &Path,
    sealed_file: &Path,
    context: &str,
) -> Result<(), String> {
    if !state_dir.is_dir() {
        return Ok(());
    }
    let packed = pack_dir(state_dir)?;
    let blob = quantavirt_secret_wrap::wrap(&host_key.public_key(), context, &packed)
        .map_err(|e| format!("cannot seal TPM state: {}", e))?;
    write_private(sealed_file, &blob)?;
    // Only now that the sealed blob is safely written, drop the plaintext.
    std::fs::remove_dir_all(state_dir).map_err(|e| {
        format!(
            "cannot remove plaintext TPM state {}: {}",
            state_dir.display(),
            e
        )
    })?;
    Ok(())
}

/// Unseal the simulator's state into `state_dir` (created if needed). A
/// missing sealed file restores nothing (a fresh TPM). The sealed file is
/// kept; the next [`seal_state`] overwrites it.
pub fn unseal_state(
    host_key: &HostKey,
    sealed_file: &Path,
    state_dir: &Path,
    context: &str,
) -> Result<(), String> {
    if !sealed_file.exists() {
        return Ok(());
    }
    let blob = std::fs::read(sealed_file).map_err(|e| {
        format!(
            "cannot read sealed TPM state {}: {}",
            sealed_file.display(),
            e
        )
    })?;
    let packed = host_key
        .unwrap(context, &blob)
        .map_err(|e| format!("cannot unseal TPM state {}: {}", sealed_file.display(), e))?;
    // unpack_dir creates state_dir.
    unpack_dir(&packed, state_dir)
}

/// Create a directory (and parents) private to the owner.
fn create_private_dir(dir: &Path) -> Result<(), String> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
        .map_err(|e| format!("cannot create {}: {}", dir.display(), e))
}

/// Write `data` to `path`, owner-only, replacing any existing file.
fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("cannot write {}: {}", path.display(), e))?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("cannot write {}: {}", path.display(), e))
}

/// Pack a flat directory of files into one buffer:
///
/// ```text
/// magic "QVTPMDR1" | u32 count | repeat( u16 name_len | name | u64 len | bytes )
/// ```
///
/// Only regular files directly in `dir` are packed, sorted by name so the
/// result is deterministic. Subdirectories are ignored — swtpm keeps its
/// state as flat files.
fn pack_dir(dir: &Path) -> Result<Vec<u8>, String> {
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read TPM state {}: {}", dir.display(), e))?
    {
        let entry = entry.map_err(|e| format!("cannot read TPM state entry: {}", e))?;
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|n| format!("TPM state file name {:?} is not valid UTF-8", n))?;
        if name.len() > u16::MAX as usize {
            return Err(format!("TPM state file name {:?} is too long", name));
        }
        let data = std::fs::read(entry.path())
            .map_err(|e| format!("cannot read TPM state file {:?}: {}", name, e))?;
        entries.push((name, data));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = Vec::new();
    out.extend_from_slice(ARCHIVE_MAGIC);
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (name, data) in entries {
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(data.len() as u64).to_be_bytes());
        out.extend_from_slice(&data);
    }
    Ok(out)
}

/// Reverse of [`pack_dir`]. Rejects a file name that is empty, contains a
/// path separator or `..`, or a control character, so an unsealed archive
/// cannot be made to write outside `dir`.
fn unpack_dir(buf: &[u8], dir: &Path) -> Result<(), String> {
    if buf.len() < ARCHIVE_MAGIC.len() || &buf[..ARCHIVE_MAGIC.len()] != ARCHIVE_MAGIC {
        return Err("not a packed TPM state".to_string());
    }
    create_private_dir(dir)?;
    let mut r = Reader::new(&buf[ARCHIVE_MAGIC.len()..]);
    let count = u32::from_be_bytes(r.take(4)?.try_into().unwrap());
    for _ in 0..count {
        let name_len = u16::from_be_bytes(r.take(2)?.try_into().unwrap()) as usize;
        let name = std::str::from_utf8(r.take(name_len)?)
            .map_err(|_| "TPM state file name is not valid UTF-8".to_string())?
            .to_string();
        let data_len = u64::from_be_bytes(r.take(8)?.try_into().unwrap()) as usize;
        let data = r.take(data_len)?;
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name == ".."
            || name == "."
            || name.chars().any(|c| c.is_control())
        {
            return Err(format!("unsafe TPM state file name {:?}", name));
        }
        write_private(&dir.join(&name), data)?;
    }
    if !r.is_empty() {
        return Err("trailing bytes in packed TPM state".to_string());
    }
    Ok(())
}

/// A cursor over a byte slice that refuses to read past the end.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| "packed TPM state is truncated".to_string())?;
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
    fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_serializes_lowercase() {
        assert_eq!(
            serde_json::to_string(&TpmMode::Simulator).unwrap(),
            "\"simulator\""
        );
        assert_eq!(
            serde_json::to_string(&TpmMode::Passthrough).unwrap(),
            "\"passthrough\""
        );
        let c: TpmConfig = serde_json::from_str(r#"{"mode":"simulator"}"#).unwrap();
        assert_eq!(c, TpmConfig::simulator());
        let c: TpmConfig =
            serde_json::from_str(r#"{"mode":"passthrough","device":"/dev/tpm0"}"#).unwrap();
        assert_eq!(c.mode, TpmMode::Passthrough);
        assert_eq!(c.passthrough_device(), Some("/dev/tpm0"));
    }

    #[test]
    fn validate_passthrough_device() {
        assert!(TpmConfig::simulator().validate().is_ok());
        let ok = TpmConfig {
            mode: TpmMode::Passthrough,
            device: Some("/dev/tpm0".to_string()),
        };
        assert!(ok.validate().is_ok());
        for bad in [
            None,
            Some("".to_string()),
            Some("tpm0".to_string()),
            Some("/etc/passwd".to_string()),
            Some("/dev/../etc/shadow".to_string()),
            Some("/dev/tpm0\n".to_string()),
        ] {
            let c = TpmConfig {
                mode: TpmMode::Passthrough,
                device: bad.clone(),
            };
            assert!(c.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn qemu_args_are_wired_to_a_crb_device() {
        let args = emulator_qemu_args(Path::new("/run/qv/a,b/swtpm-sock"));
        assert_eq!(args[0], "-chardev");
        // The comma in the path is escaped so it cannot start a sub-option.
        assert_eq!(args[1], "socket,id=chrtpm,path=/run/qv/a,,b/swtpm-sock");
        assert_eq!(args[2], "-tpmdev");
        assert_eq!(args[3], "emulator,id=tpm0,chardev=chrtpm");
        assert_eq!(args[4], "-device");
        assert_eq!(args[5], "tpm-crb,tpmdev=tpm0");

        let args = passthrough_qemu_args("/dev/tpm0");
        assert_eq!(args[0], "-tpmdev");
        assert_eq!(args[1], "passthrough,id=tpm0,path=/dev/tpm0");
        assert_eq!(args[3], "tpm-crb,tpmdev=tpm0");
    }

    #[test]
    fn simulator_args_serve_the_state_dir() {
        let args = simulator_args(
            Path::new("/run/qv/vm1/tpm"),
            Path::new("/run/qv/vm1/swtpm-sock"),
            Path::new("/run/qv/vm1/swtpm.pid"),
        );
        assert_eq!(args[0], "socket");
        assert!(args.contains(&"--tpm2".to_string()));
        assert!(args.contains(&"dir=/run/qv/vm1/tpm".to_string()));
        assert!(args.contains(&"type=unixio,path=/run/qv/vm1/swtpm-sock".to_string()));
        assert!(args.contains(&"file=/run/qv/vm1/swtpm.pid".to_string()));
        assert!(args.contains(&"--daemon".to_string()));
    }

    #[test]
    fn pack_unpack_roundtrip() {
        let dir = std::env::temp_dir().join(format!("qv-tpm-pack-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("tpm2-00.permall"), b"persistent state").unwrap();
        std::fs::write(dir.join("tpm2-00.volatilestate"), vec![7u8; 1000]).unwrap();
        std::fs::create_dir(dir.join("ignored-subdir")).unwrap();

        let packed = pack_dir(&dir).unwrap();

        let out = dir.join("restored");
        unpack_dir(&packed, &out).unwrap();
        assert_eq!(
            std::fs::read(out.join("tpm2-00.permall")).unwrap(),
            b"persistent state"
        );
        assert_eq!(
            std::fs::read(out.join("tpm2-00.volatilestate")).unwrap(),
            vec![7u8; 1000]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unpack_rejects_traversal_and_truncation() {
        // Hand-build an archive with a malicious name "../escape".
        let mut buf = Vec::new();
        buf.extend_from_slice(ARCHIVE_MAGIC);
        buf.extend_from_slice(&1u32.to_be_bytes());
        let name = "../escape";
        buf.extend_from_slice(&(name.len() as u16).to_be_bytes());
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(&3u64.to_be_bytes());
        buf.extend_from_slice(b"xxx");
        let dir = std::env::temp_dir().join(format!("qv-tpm-evil-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(unpack_dir(&buf, &dir).unwrap_err().contains("unsafe"));

        // A truncated archive is refused, not read past its end.
        assert!(unpack_dir(&buf[..buf.len() - 1], &dir)
            .unwrap_err()
            .contains("truncated"));
        assert!(unpack_dir(b"nope", &dir)
            .unwrap_err()
            .contains("not a packed"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn seal_unseal_roundtrip_and_tamper() {
        let host_key = HostKey::generate();
        let ctx = seal_context("vm-1");
        let dir = std::env::temp_dir().join(format!("qv-tpm-seal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = dir.join("tpm");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join("tpm2-00.permall"), b"nvram+pcrs+keys").unwrap();
        let sealed = dir.join(SEALED_FILE);

        // Sealing writes the blob and removes the plaintext.
        seal_state(&host_key, &state, &sealed, &ctx).unwrap();
        assert!(sealed.exists());
        assert!(!state.exists());
        // The blob is the QEMU-readable QVSM format.
        assert!(quantavirt_secret_wrap::check(&std::fs::read(&sealed).unwrap()).is_ok());

        // Unsealing restores the exact bytes.
        unseal_state(&host_key, &sealed, &state, &ctx).unwrap();
        assert_eq!(
            std::fs::read(state.join("tpm2-00.permall")).unwrap(),
            b"nvram+pcrs+keys"
        );

        // A different host key cannot open it, nor can the wrong context.
        let other = HostKey::generate();
        assert!(unseal_state(&other, &sealed, &dir.join("x"), &ctx).is_err());
        assert!(unseal_state(&host_key, &sealed, &dir.join("y"), "vm-1/wrong").is_err());

        // Sealing a missing directory is a no-op (a fresh TPM).
        let missing = dir.join("none");
        let sealed2 = dir.join("none.qvsm");
        seal_state(&host_key, &missing, &sealed2, &ctx).unwrap();
        assert!(!sealed2.exists());
        // Unsealing a missing blob restores nothing.
        unseal_state(&host_key, &sealed2, &missing, &ctx).unwrap();
        assert!(!missing.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
