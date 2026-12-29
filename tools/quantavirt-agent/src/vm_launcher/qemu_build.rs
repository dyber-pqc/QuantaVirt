// ===========================================================================
// QuantaVirt Host Agent — QEMU build detection and sealed boot images
// File: tools/quantavirt-agent/src/vm_launcher/qemu_build.rs
// Copyright (c) 2026 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// QuantaVirt ships its own QEMU build (https://github.com/dyber-pqc/qemu,
// installed in /opt/quantavirt/qemu). The agent prefers it, probes what the
// QEMU it runs can do, and with that build hands firmware to QEMU as sealed
// memfds:
//
//  * the agent reads the image once, hashes those bytes and copies them into
//    a memfd sealed against writing, growing and shrinking, so nobody (not
//    even the agent) can change them afterwards;
//  * QEMU gets a read-only descriptor to it (`-add-fd`, `-bios /dev/fdset/N`)
//    and runs with `-machine ...,sealed-boot-images=on`, which refuses every
//    boot image that is neither a sealed memfd nor part of QEMU's own
//    firmware directory (a `bios-256k.bin` planted in QEMU's working
//    directory included);
//  * once QEMU is up, `query-boot-images` must report the agent's SHA-256
//    for each sealed image, or the VM is stopped.

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Where the QuantaVirt QEMU package installs its binaries.
pub const QUANTAVIRT_QEMU_BIN_DIR: &str = "/opt/quantavirt/qemu/bin";

/// What the QEMU binary the agent runs supports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct QemuCaps {
    /// First line of `qemu-system-x86_64 -version`.
    pub version: String,
    /// `tls-creds-*` objects have `require-pq-kex` (hybrid ML-KEM TLS
    /// enforced by QEMU itself).
    pub pq_tls: bool,
    /// Machines have `sealed-boot-images` and QMP has `query-boot-images`.
    pub sealed_boot_images: bool,
    /// `secret_mlkem` objects: secrets sealed to the host's ML-KEM-768 key
    /// (QuantaVirt QEMU 11.1.4-2 and later).
    pub secret_mlkem: bool,
    /// The `tpm-crb` device is available (QEMU built with `--enable-tpm`):
    /// VMs can have a TPM 2.0 device.
    pub tpm: bool,
}

impl QemuCaps {
    /// Capabilities from the output of `-version`,
    /// `-object tls-creds-x509,help`, `-machine q35,help`,
    /// `-object secret_mlkem,help` and `-device help`.
    pub fn parse(
        version: &str,
        tls_help: &str,
        machine_help: &str,
        mlkem_help: &str,
        device_help: &str,
    ) -> Self {
        let has_prop = |help: &str, prop: &str| {
            help.lines().any(|l| {
                l.trim_start()
                    .strip_prefix(prop)
                    .is_some_and(|rest| rest.starts_with('='))
            })
        };
        // `-device help` lists devices as `name "tpm-crb", bus TPM` (grouped
        // under category headers); match the quoted device name.
        let has_device = |help: &str, name: &str| {
            let quoted = format!("\"{}\"", name);
            help.lines()
                .any(|l| l.trim_start().starts_with("name ") && l.contains(&quoted))
        };
        QemuCaps {
            version: version.lines().next().unwrap_or("").trim().to_string(),
            pq_tls: has_prop(tls_help, "require-pq-kex"),
            sealed_boot_images: has_prop(machine_help, "sealed-boot-images"),
            secret_mlkem: has_prop(mlkem_help, "key-secret"),
            tpm: has_device(device_help, "tpm-crb"),
        }
    }

    /// Ask `binary` what it supports. A binary that cannot be run supports
    /// nothing.
    pub fn probe(binary: &str) -> Self {
        let run = |args: &[&str]| -> String {
            match Command::new(binary).args(args).output() {
                Ok(out) => {
                    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
                    s.push_str(&String::from_utf8_lossy(&out.stderr));
                    s
                }
                Err(_) => String::new(),
            }
        };
        Self::parse(
            &run(&["-version"]),
            &run(&["-object", "tls-creds-x509,help"]),
            &run(&["-machine", "q35,help"]),
            &run(&["-object", "secret_mlkem,help"]),
            &run(&["-device", "help"]),
        )
    }

    /// The QuantaVirt QEMU build (both fork features present).
    pub fn is_quantavirt_build(&self) -> bool {
        self.pq_tls && self.sealed_boot_images
    }
}

/// The QEMU binary to run: the one configured in `[qemu] binary`, else the
/// QuantaVirt build if it is installed, else `None` (search PATH).
pub fn preferred_binary(configured: Option<&str>) -> Option<String> {
    if let Some(b) = configured.map(str::trim).filter(|b| !b.is_empty()) {
        return Some(b.to_string());
    }
    if cfg!(unix) {
        let fork = Path::new(QUANTAVIRT_QEMU_BIN_DIR).join("qemu-system-x86_64");
        if fork.is_file() {
            return Some(fork.display().to_string());
        }
    }
    None
}

/// The UEFI firmware that comes with a QuantaVirt QEMU package: the files
/// that make up the image, in order, or `None` if `binary` has none next to
/// it (`../share/qemu`, where QEMU itself looks).
///
/// The package has the image in two parts, the empty variable store and the
/// code. `-bios` needs both: QEMU refuses the code alone (its size is no
/// multiple of 64 KiB). Together they are 4 MiB, like the OVMF.fd of current
/// distributions, so a VM can migrate between a host with this firmware and
/// one with the distribution's: QEMU only takes a VM whose firmware has the
/// same size.
pub fn bundled_uefi(binary: &str) -> Option<Vec<PathBuf>> {
    // QEMU finds its data directory from its resolved path, too.
    let bin = std::fs::canonicalize(binary).ok()?;
    let data = bin.parent()?.parent()?.join("share/qemu");
    // EDK II's x86_64 build uses the i386 variable store.
    let parts = vec![
        data.join("edk2-i386-vars.fd"),
        data.join("edk2-x86_64-code.fd"),
    ];
    parts.iter().all(|p| p.is_file()).then_some(parts)
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

/// A boot image copied into a sealed memfd, ready to hand to QEMU.
#[derive(Debug)]
pub struct SealedImage {
    /// The files the bytes were read from.
    pub source: Vec<PathBuf>,
    pub size: u64,
    /// SHA-256 of the sealed bytes.
    pub sha256: String,
    /// Read-only descriptor to the sealed memfd (close-on-exec until
    /// `inherit_fds` clears it in the child).
    #[cfg(target_os = "linux")]
    file: std::fs::File,
}

#[cfg(target_os = "linux")]
impl SealedImage {
    /// Read `parts` once and seal their bytes, one after the other, into a
    /// memfd.
    pub fn seal(parts: &[PathBuf]) -> Result<Self, String> {
        use std::io::Write;
        use std::os::fd::{AsRawFd, FromRawFd};

        let mut data = Vec::new();
        for path in parts {
            let part = std::fs::read(path)
                .map_err(|e| format!("cannot read boot image {}: {}", path.display(), e))?;
            data.extend_from_slice(&part);
        }
        let sha256 = sha256_hex(&data);

        let name = b"quantavirt-boot-image\0";
        // SAFETY: name is NUL-terminated; the flags are valid.
        let fd = unsafe {
            libc::memfd_create(
                name.as_ptr() as *const libc::c_char,
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        if fd < 0 {
            return Err(format!(
                "memfd_create failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: fd is a fresh descriptor we own.
        let mut memfd = unsafe { std::fs::File::from_raw_fd(fd) };
        memfd
            .write_all(&data)
            .map_err(|e| format!("cannot copy boot image into memfd: {}", e))?;
        let seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        // SAFETY: plain fcntl on a descriptor we own.
        if unsafe { libc::fcntl(memfd.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
            return Err(format!(
                "cannot seal boot image memfd: {}",
                std::io::Error::last_os_error()
            ));
        }
        // QEMU opens boot images read-only, and an fdset only hands out a
        // descriptor whose access mode matches: reopen the memfd read-only.
        let file = std::fs::File::open(format!("/proc/self/fd/{}", memfd.as_raw_fd()))
            .map_err(|e| format!("cannot reopen sealed memfd read-only: {}", e))?;
        drop(memfd);

        Ok(SealedImage {
            source: parts.to_vec(),
            size: data.len() as u64,
            sha256,
            file,
        })
    }

    /// The descriptor QEMU inherits.
    pub fn raw_fd(&self) -> i32 {
        use std::os::fd::AsRawFd;
        self.file.as_raw_fd()
    }

    /// Whether the descriptor carries all the write seals.
    pub fn is_sealed(&self) -> bool {
        // SAFETY: plain fcntl on a descriptor we own.
        let seals = unsafe { libc::fcntl(self.raw_fd(), libc::F_GET_SEALS) };
        let need = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW;
        seals >= 0 && seals & need == need
    }
}

/// Let the QEMU child inherit these descriptors (they stay close-on-exec in
/// the agent, so no other child gets them). Only async-signal-safe calls run
/// between fork and exec.
#[cfg(target_os = "linux")]
pub fn inherit_fds(cmd: &mut Command, fds: Vec<i32>) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure only calls fcntl, which is async-signal-safe, and
    // does not allocate.
    unsafe {
        cmd.pre_exec(move || {
            for &fd in &fds {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

/// A secret QEMU reads once through `/proc/self/fd/N`: the bytes are
/// written into a pipe whose write end is closed before QEMU starts, so
/// once QEMU has read them nothing is left to read. Used for the host's
/// disk key, which must never be a file QEMU could open again.
#[cfg(target_os = "linux")]
pub struct SecretPipe {
    read: std::os::fd::OwnedFd,
}

#[cfg(target_os = "linux")]
impl SecretPipe {
    /// A pipe holding `data` (at most 4 KiB, well inside a pipe's buffer,
    /// so writing cannot block).
    pub fn new(data: &[u8]) -> Result<Self, String> {
        use std::io::Write;
        use std::os::fd::{FromRawFd, OwnedFd};

        if data.len() > 4096 {
            return Err("secret too large for a pipe".to_string());
        }
        let mut fds = [0i32; 2];
        // SAFETY: fds has room for the two descriptors pipe2 returns.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
            return Err(format!("pipe2 failed: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: both descriptors are fresh and owned here.
        let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let mut write = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        write
            .write_all(data)
            .map_err(|e| format!("cannot write secret into pipe: {}", e))?;
        drop(write);
        Ok(SecretPipe { read })
    }

    /// The descriptor QEMU inherits.
    pub fn raw_fd(&self) -> i32 {
        use std::os::fd::AsRawFd;
        self.read.as_raw_fd()
    }

    /// The path QEMU opens: `/proc/self/fd/N` in the child.
    pub fn path(&self) -> String {
        format!("/proc/self/fd/{}", self.raw_fd())
    }
}

/// The `-add-fd` arguments for sealed images, and the `/dev/fdset/N` name
/// QEMU knows each one by (fdset `first_set + i`).
pub fn add_fd_args(fds: &[i32], first_set: u32) -> (Vec<String>, Vec<String>) {
    let mut args = Vec::new();
    let mut names = Vec::new();
    for (i, fd) in fds.iter().enumerate() {
        let set = first_set + i as u32;
        args.push("-add-fd".to_string());
        args.push(format!("fd={},set={}", fd, set));
        names.push(format!("/dev/fdset/{}", set));
    }
    (args, names)
}

/// One entry of QMP `query-boot-images`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedImage {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub sealed: bool,
    pub qemu_data_dir: bool,
}

/// Check QEMU's `query-boot-images` reply: every image the agent sealed
/// (`expected`: fdset name and SHA-256) was loaded with exactly those bytes,
/// and nothing was loaded from anywhere but a sealed memfd or QEMU's own
/// firmware directory. Returns what QEMU loaded.
pub fn check_boot_images(
    reply: &Value,
    expected: &[(String, String)],
) -> Result<Vec<LoadedImage>, String> {
    if let Some(err) = reply.get("error") {
        return Err(format!("query-boot-images failed: {}", err));
    }
    let list = reply
        .get("return")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("unexpected query-boot-images reply: {}", reply))?;
    let mut loaded = Vec::new();
    for item in list {
        let s = |k: &str| {
            item.get(k)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let b = |k: &str| item.get(k).and_then(Value::as_bool).unwrap_or(false);
        loaded.push(LoadedImage {
            path: s("path"),
            size: item.get("size").and_then(Value::as_u64).unwrap_or(0),
            sha256: s("sha256"),
            sealed: b("sealed"),
            qemu_data_dir: b("qemu-data-dir"),
        });
    }
    for img in &loaded {
        if !img.sealed && !img.qemu_data_dir {
            return Err(format!(
                "QEMU loaded boot image {} (sha256 {}) that is neither sealed nor QEMU's own",
                img.path, img.sha256
            ));
        }
    }
    for (path, sha) in expected {
        let found: Vec<&LoadedImage> = loaded.iter().filter(|i| &i.path == path).collect();
        if found.is_empty() {
            return Err(format!("QEMU did not report loading {}", path));
        }
        for img in found {
            if !img.sealed || &img.sha256 != sha {
                return Err(format!(
                    "boot image {} mismatch: QEMU loaded sha256 {} (sealed: {}), \
                     the agent sealed {}",
                    path, img.sha256, img.sealed, sha
                ));
            }
        }
    }
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TLS_HELP: &str = "tls-creds-x509 options:\n  \
        dir=<string>\n  endpoint=<QCryptoTLSCredsEndpoint> - ...\n  \
        require-pq-kex=<bool>  - Require a hybrid post-quantum key exchange\n";
    const MACHINE_HELP: &str = "pc-q35-11.1-machine options:\n  \
        acpi=<OnOffAuto>\n  sealed-boot-images=<bool> - Set on to load ...\n";
    const MLKEM_HELP: &str = "secret_mlkem options:\n  context=<string>\n  \
        key-secret=<string>    - ID of the secret holding the 64-byte ML-KEM-768 private key\n";
    const DEVICE_HELP: &str = "Storage devices:\n  name \"virtio-blk-pci\", bus PCI\n\
        TPM devices:\n  name \"tpm-crb\"\n  name \"tpm-tis\"\n";

    #[test]
    fn parse_detects_the_quantavirt_build() {
        let caps = QemuCaps::parse(
            "QEMU emulator version 11.1.4 (quantavirt-6fb3bc3a1b2c)\nCopyright",
            TLS_HELP,
            MACHINE_HELP,
            MLKEM_HELP,
            DEVICE_HELP,
        );
        assert!(caps.secret_mlkem);
        assert!(caps.tpm);
        assert_eq!(
            caps.version,
            "QEMU emulator version 11.1.4 (quantavirt-6fb3bc3a1b2c)"
        );
        assert!(caps.pq_tls && caps.sealed_boot_images && caps.is_quantavirt_build());
    }

    #[test]
    fn parse_upstream_qemu_has_neither_feature() {
        let caps = QemuCaps::parse(
            "QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1)",
            "tls-creds-x509 options:\n  dir=<string>\n  priority=<string>\n",
            "pc-q35-8.2-machine options:\n  acpi=<OnOffAuto>\n  suppress-vmdesc=<bool>\n",
            "qemu-system-x86_64: -object secret_mlkem,help: invalid object type: secret_mlkem\n",
            // QEMU built without --enable-tpm lists no tpm-crb device.
            "Storage devices:\n  name \"virtio-blk-pci\", bus PCI\n",
        );
        assert!(!caps.pq_tls && !caps.sealed_boot_images && !caps.is_quantavirt_build());
        assert!(!caps.secret_mlkem);
        assert!(!caps.tpm);
        // Mentioning a name in a description is not having the property.
        let caps = QemuCaps::parse("", "  priority=<string> - not require-pq-kex\n", "", "", "");
        assert!(!caps.pq_tls);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn secret_pipe_is_read_once() {
        let pipe = SecretPipe::new(b"seed bytes").unwrap();
        // What QEMU does: open /proc/self/fd/N and read to EOF.
        assert_eq!(std::fs::read(pipe.path()).unwrap(), b"seed bytes");
        assert_eq!(std::fs::read(pipe.path()).unwrap(), b"");
        assert!(SecretPipe::new(&[0u8; 8192]).is_err());
    }

    #[test]
    fn probe_of_a_missing_binary_supports_nothing() {
        let caps = QemuCaps::probe("/nonexistent/qemu-system-x86_64");
        assert_eq!(caps, QemuCaps::default());
    }

    #[test]
    fn configured_binary_wins() {
        assert_eq!(
            preferred_binary(Some(" /usr/local/bin/qemu-system-x86_64 ")).as_deref(),
            Some("/usr/local/bin/qemu-system-x86_64")
        );
        // Empty means "not configured".
        assert_eq!(preferred_binary(Some("  ")), preferred_binary(None));
    }

    #[test]
    fn add_fd_args_number_fdsets() {
        let (args, names) = add_fd_args(&[7, 9], 1);
        assert_eq!(args, ["-add-fd", "fd=7,set=1", "-add-fd", "fd=9,set=2"]);
        assert_eq!(names, ["/dev/fdset/1", "/dev/fdset/2"]);
    }

    fn reply(images: Value) -> Value {
        json!({ "return": images })
    }

    #[test]
    fn check_accepts_matching_sealed_image_and_qemu_firmware() {
        let r = reply(json!([
            { "path": "/dev/fdset/1", "size": 4, "sha256": "aa", "sealed": true,
              "qemu-data-dir": false },
            { "path": "/opt/quantavirt/qemu/share/qemu/kvmvapic.bin", "size": 9216,
              "sha256": "bb", "sealed": false, "qemu-data-dir": true }
        ]));
        let loaded = check_boot_images(&r, &[("/dev/fdset/1".into(), "aa".into())]).unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(check_boot_images(&r, &[]).is_ok());
    }

    #[test]
    fn check_refuses_wrong_hash_missing_image_and_stray_files() {
        let sealed = json!({ "path": "/dev/fdset/1", "size": 4, "sha256": "aa",
                             "sealed": true, "qemu-data-dir": false });
        let exp = [("/dev/fdset/1".to_string(), "ab".to_string())];
        assert!(check_boot_images(&reply(json!([sealed.clone()])), &exp)
            .unwrap_err()
            .contains("mismatch"));
        assert!(check_boot_images(&reply(json!([])), &exp)
            .unwrap_err()
            .contains("did not report"));
        let stray = json!({ "path": "bios-256k.bin", "size": 4, "sha256": "cc",
                            "sealed": false, "qemu-data-dir": false });
        assert!(check_boot_images(&reply(json!([sealed, stray])), &[])
            .unwrap_err()
            .contains("neither sealed"));
        assert!(
            check_boot_images(&json!({ "error": { "class": "CommandNotFound" } }), &[]).is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sealed_image_cannot_change() {
        use std::io::{Read, Seek, SeekFrom, Write};

        let dir = std::env::temp_dir().join(format!("qv-seal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fw.bin");
        std::fs::write(&path, b"verified firmware").unwrap();

        let img = SealedImage::seal(std::slice::from_ref(&path)).unwrap();
        assert_eq!(img.size, 17);
        assert_eq!(img.sha256, sha256_hex(b"verified firmware"));
        assert!(img.is_sealed());

        // Changing the source afterwards does not change what QEMU gets.
        std::fs::write(&path, b"tampered firmware").unwrap();
        let mut f = std::fs::File::open(format!("/proc/self/fd/{}", img.raw_fd())).unwrap();
        let mut got = Vec::new();
        f.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"verified firmware");

        // And the memfd itself refuses writes, even opened read-write.
        let rw = std::fs::OpenOptions::new()
            .write(true)
            .open(format!("/proc/self/fd/{}", img.raw_fd()));
        if let Ok(mut rw) = rw {
            rw.seek(SeekFrom::Start(0)).unwrap();
            assert!(rw.write_all(b"X").is_err());
        }
        // The read-only descriptor is close-on-exec in the agent.
        // SAFETY: fcntl on a descriptor owned by img.
        let flags = unsafe { libc::fcntl(img.raw_fd(), libc::F_GETFD) };
        assert!(flags & libc::FD_CLOEXEC != 0);

        // Several files become one image, in order.
        let vars = dir.join("vars.bin");
        std::fs::write(&vars, b"vars+").unwrap();
        let img = SealedImage::seal(&[vars, path]).unwrap();
        assert_eq!(img.sha256, sha256_hex(b"vars+tampered firmware"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn bundled_uefi_needs_both_files() {
        let dir = std::env::temp_dir().join(format!("qv-uefi-{}", std::process::id()));
        let data = dir.join("share/qemu");
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let bin = dir.join("bin/qemu-system-x86_64");
        std::fs::write(&bin, b"").unwrap();
        let bin = bin.display().to_string();

        assert_eq!(bundled_uefi(&bin), None);
        std::fs::write(data.join("edk2-x86_64-code.fd"), b"code").unwrap();
        assert_eq!(bundled_uefi(&bin), None);
        std::fs::write(data.join("edk2-i386-vars.fd"), b"vars").unwrap();
        let names: Vec<_> = bundled_uefi(&bin)
            .unwrap()
            .iter()
            .map(|p| p.file_name().unwrap().to_owned())
            .collect();
        assert_eq!(names, ["edk2-i386-vars.fd", "edk2-x86_64-code.fd"]);

        // A name found through PATH says nothing about where it is.
        assert_eq!(bundled_uefi("qemu-system-x86_64-not-here"), None);
        std::fs::remove_dir_all(&dir).ok();
    }
}
