// ===========================================================================
// QuantaVirt Host Agent — Host Path Confinement
// File: tools/quantavirt-agent/src/host_paths.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// SECURITY: the agent runs as root (or SYSTEM) and API requests carry host
// paths: a VM's disk and CD-ROM image, a backup destination, a restore
// source. Handed to QEMU or to a file copy unchecked, they read and write
// any file on the host (attach /etc/shadow as a CD-ROM and read it from the
// guest, "back up" a disk over /etc/passwd).
//
// `confine` accepts a path only if, after resolving it, it lies strictly
// inside one of the configured directories ([storage] in the agent config,
// plus a VM's own directory for its disks):
//
//   * it must be absolute; relative paths would depend on the agent's
//     working directory;
//   * `..` components are refused outright (before the filesystem is
//     touched), so the check never depends on how `..` interacts with
//     symlinks;
//   * the longest existing prefix is canonicalized (every symlink resolved)
//     and the not-yet-existing rest appended, so a symlink inside an allowed
//     directory that points outside it is caught, also for files that do
//     not exist yet (a backup destination);
//   * a dangling symlink is refused (its target could be created later);
//   * the allowed directories are resolved the same way, so a directory that
//     is itself a symlink (e.g. /var/lib/quantavirt -> /data) still works.
//
// The resolved path is returned and is what the caller must use, so the file
// QEMU or the copy opens is the one that was checked. Someone who can write
// into an allowed directory could still swap a component for a symlink after
// the check; the allowed directories must therefore be writable only by
// root/the operator. Paths are checked again right before each use (VM
// start, backup, restore).

use std::io;
use std::path::{Component, Path, PathBuf};

/// Longest path accepted from a request.
pub const MAX_PATH_LEN: usize = 4096;

/// Resolve `requested` and require it to lie strictly inside one of `roots`.
/// `field` names the request field in error messages. Returns the resolved
/// path to use instead of `requested`.
pub fn confine(field: &str, requested: &str, roots: &[PathBuf]) -> Result<PathBuf, String> {
    if requested.is_empty()
        || requested.len() > MAX_PATH_LEN
        || requested.chars().any(|c| c.is_control())
    {
        return Err(format!("invalid {}", field));
    }
    let path = Path::new(requested);
    if !path.is_absolute() {
        return Err(format!(
            "{} {:?} must be an absolute path inside {}",
            field,
            requested,
            describe(roots)
        ));
    }
    for c in path.components() {
        match c {
            Component::ParentDir => {
                return Err(format!("{} {:?} must not contain '..'", field, requested));
            }
            // Windows device namespace (\\.\PhysicalDrive0, \\.\pipe\x).
            Component::Prefix(p) if matches!(p.kind(), std::path::Prefix::DeviceNS(_)) => {
                return Err(format!(
                    "{} {:?}: device paths are not allowed",
                    field, requested
                ));
            }
            _ => {}
        }
    }
    let resolved = resolve(path)
        .map_err(|e| format!("{} {:?} cannot be resolved: {}", field, requested, e))?;
    let inside = roots
        .iter()
        .filter_map(|root| resolve(root).ok())
        .any(|root| resolved != root && resolved.starts_with(&root));
    if inside {
        Ok(strip_verbatim(resolved))
    } else {
        Err(format!(
            "{} {:?} is outside the allowed directories ({}); add its directory to \
             the agent's [storage] configuration to allow it",
            field,
            requested,
            describe(roots)
        ))
    }
}

fn describe(roots: &[PathBuf]) -> String {
    if roots.is_empty() {
        return "none configured".to_string();
    }
    roots
        .iter()
        .map(|r| r.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Canonicalize the longest existing prefix of `path` and append the rest.
/// `path` must be absolute and free of `..` (checked by the caller for
/// requests; roots come from the configuration).
fn resolve(path: &Path) -> io::Result<PathBuf> {
    let mut existing = path.to_path_buf();
    let mut tail = Vec::new();
    loop {
        match std::fs::canonicalize(&existing) {
            Ok(mut out) => {
                for name in tail.iter().rev() {
                    out.push(name);
                }
                return Ok(out);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Missing, or a symlink whose target is missing: a dangling
                // link could later be made to point anywhere.
                if std::fs::symlink_metadata(&existing).is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{} is a dangling symbolic link", existing.display()),
                    ));
                }
                let Some(name) = existing.file_name().map(|n| n.to_owned()) else {
                    return Err(e);
                };
                tail.push(name);
                if !existing.pop() {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// `canonicalize` returns `\\?\C:\...` on Windows; QEMU and most tools want
/// the plain form. Both sides of the containment check use the verbatim
/// form, so stripping it afterwards does not change what was checked.
#[cfg(windows)]
fn strip_verbatim(p: PathBuf) -> PathBuf {
    let Some(s) = p.to_str() else {
        return p;
    };
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{}", rest))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p
    }
}

#[cfg(not(windows))]
fn strip_verbatim(p: PathBuf) -> PathBuf {
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// A fresh directory with `allowed/` and `outside/` in it.
    fn sandbox(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
        static N: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir().join(format!(
            "qv-paths-{}-{}-{}",
            tag,
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&base);
        let allowed = base.join("allowed");
        let outside = base.join("outside");
        std::fs::create_dir_all(allowed.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(allowed.join("disk.qcow2"), b"x").unwrap();
        std::fs::write(outside.join("secret"), b"x").unwrap();
        (base, allowed, outside)
    }

    fn s(p: &Path) -> String {
        p.display().to_string()
    }

    #[test]
    fn allowed_paths_resolve_inside_the_root() {
        let (base, allowed, _) = sandbox("ok");
        let roots = vec![allowed.clone()];
        let got = confine("disk_path", &s(&allowed.join("disk.qcow2")), &roots).unwrap();
        assert!(got.ends_with("disk.qcow2"), "{}", got.display());
        assert!(got.is_file());
        // Not existing yet (a backup destination), also in a new subdirectory.
        let got = confine("path", &s(&allowed.join("new").join("b.qcow2")), &roots).unwrap();
        assert!(got.ends_with(Path::new("new").join("b.qcow2")));
        // `.` components are harmless.
        assert!(confine(
            "disk_path",
            &s(&allowed.join(".").join("sub").join("x.iso")),
            &roots
        )
        .is_ok());
        // A root that does not exist yet still works for paths below it.
        let later = base.join("later");
        assert!(confine("path", &s(&later.join("a").join("b")), &[later]).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn paths_outside_traversal_and_relative_are_refused() {
        let (base, allowed, outside) = sandbox("bad");
        let roots = vec![allowed.clone()];
        for bad in [
            s(&outside.join("secret")),
            // Traversal, existing or not.
            s(&allowed.join("..").join("outside").join("secret")),
            s(&allowed.join("sub").join("..").join("..").join("x")),
            s(&allowed.join("..")),
            // The root itself is a directory, not a file inside it.
            s(&allowed),
            // A sibling whose name merely starts with the root's.
            format!("{}-evil{}x", s(&allowed), std::path::MAIN_SEPARATOR),
            // Relative paths.
            "disk.qcow2".to_string(),
            "allowed/disk.qcow2".to_string(),
            String::new(),
            format!("{}\n", s(&allowed.join("disk.qcow2"))),
        ] {
            assert!(confine("disk_path", &bad, &roots).is_err(), "{bad:?}");
        }
        // No roots: nothing is allowed.
        assert!(confine("disk_path", &s(&allowed.join("disk.qcow2")), &[]).is_err());
        let err = confine("cdrom_path", &s(&outside.join("secret")), &roots).unwrap_err();
        assert!(err.contains("outside the allowed directories"), "{err}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn unix_system_files_and_symlink_escapes_are_refused() {
        use std::os::unix::fs::symlink;
        let (base, allowed, outside) = sandbox("link");
        let roots = vec![allowed.clone()];
        for bad in [
            "/etc/shadow",
            "/etc/passwd",
            "/dev/sda",
            "/proc/self/environ",
        ] {
            assert!(confine("cdrom_path", bad, &roots).is_err(), "{bad}");
        }
        // A file symlink pointing outside.
        symlink(outside.join("secret"), allowed.join("evil.iso")).unwrap();
        assert!(confine("cdrom_path", &s(&allowed.join("evil.iso")), &roots).is_err());
        symlink("/etc/shadow", allowed.join("shadow.iso")).unwrap();
        assert!(confine("cdrom_path", &s(&allowed.join("shadow.iso")), &roots).is_err());
        // A directory symlink pointing outside, with a file that does not
        // exist yet below it (backup destination).
        symlink(&outside, allowed.join("out")).unwrap();
        assert!(confine("path", &s(&allowed.join("out").join("new.qcow2")), &roots).is_err());
        assert!(confine("path", &s(&allowed.join("out").join("secret")), &roots).is_err());
        // A dangling symlink: its target could be created later.
        symlink(outside.join("later"), allowed.join("dangling.iso")).unwrap();
        assert!(confine("cdrom_path", &s(&allowed.join("dangling.iso")), &roots).is_err());
        // A symlink that stays inside is fine and resolves to its target.
        symlink(allowed.join("disk.qcow2"), allowed.join("alias.qcow2")).unwrap();
        let got = confine("disk_path", &s(&allowed.join("alias.qcow2")), &roots).unwrap();
        assert_eq!(
            got,
            std::fs::canonicalize(allowed.join("disk.qcow2")).unwrap()
        );
        // A root that is itself a symlink still works.
        symlink(&allowed, base.join("root-link")).unwrap();
        assert!(confine(
            "disk_path",
            &s(&allowed.join("disk.qcow2")),
            &[base.join("root-link")]
        )
        .is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn windows_paths() {
        let (base, allowed, outside) = sandbox("win");
        let roots = vec![allowed.clone()];
        for bad in [
            r"C:\Windows\System32\config\SAM",
            r"\\.\PhysicalDrive0",
            r"\\.\C:",
            r"\Windows\win.ini",
            r"C:Windows\win.ini",
            r"..\outside\secret",
        ] {
            assert!(confine("cdrom_path", bad, &roots).is_err(), "{bad}");
        }
        // Forward slashes and different case name the same file.
        let fwd = s(&allowed.join("disk.qcow2")).replace('\\', "/");
        let got = confine("disk_path", &fwd, &roots).unwrap();
        assert!(
            !got.to_string_lossy().starts_with(r"\\?\"),
            "{}",
            got.display()
        );
        assert!(got.is_file());
        let upper = s(&allowed.join("disk.qcow2")).to_uppercase();
        assert!(confine("disk_path", &upper, &roots).is_ok(), "{upper}");
        // Traversal with Windows separators.
        let trav = format!(r"{}\..\outside\secret", s(&allowed));
        assert!(confine("disk_path", &trav, &roots).is_err());
        // Symlink escape, where the account may create symlinks.
        if std::os::windows::fs::symlink_file(outside.join("secret"), allowed.join("evil.iso"))
            .is_ok()
        {
            assert!(confine("cdrom_path", &s(&allowed.join("evil.iso")), &roots).is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
