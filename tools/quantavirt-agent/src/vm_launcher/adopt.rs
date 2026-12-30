// ===========================================================================
// QuantaVirt Host Agent — VMs that outlive the agent
// File: tools/quantavirt-agent/src/vm_launcher/adopt.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// QEMU does not need the agent: when the agent stops, crashes or is
// upgraded, its VMs run on. An agent that starts takes them back.
//
// For that, each VM directory holds a record (run.json) of the VM as it was
// started. It is written before QEMU starts and removed when the VM is
// stopped on purpose, so at start-up:
//
//   record, QEMU runs     the VM is taken back as it is;
//   record, no QEMU       the VM ended while no agent watched. It is taken
//                         back as stopped, and its TPM state is sealed;
//   no record, QEMU runs  a QEMU from an agent older than the record. Nobody
//                         could manage it, so it is stopped.
//
// Whether a VM ended by itself or was lost: QEMU removes its PID file when it
// exits in an orderly way (the guest powered off). A PID file that is still
// there means that QEMU crashed or was killed; a record from before the last
// boot, that the host went down under it. QuantaCenter restarts lost HA VMs.

use super::*;

/// The record, in the VM's directory.
const RECORD_FILE: &str = "run.json";

/// A VM as it was started.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct RunRecord {
    pub config: VmConfig,
    pub started_at: String,
    /// The boot of the host it was started in.
    pub boot_id: String,
    /// Started to receive a live migration.
    #[serde(default)]
    pub incoming: bool,
    /// QEMU's PID, once known. It is also in the PID file, which QEMU writes.
    #[serde(default)]
    pub pid: Option<u32>,
}

pub(super) fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

impl RunRecord {
    /// Write the record, whole or not at all. It can hold cloud-init data,
    /// so only the owner may read it.
    pub fn save(&self, vm_dir: &Path) -> Result<(), String> {
        use std::io::Write;
        let path = vm_dir.join(RECORD_FILE);
        let tmp = vm_dir.join("run.tmp");
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(&tmp)
            .and_then(|mut f| f.write_all(&json).and_then(|()| f.sync_all()))
            .and_then(|()| std::fs::rename(&tmp, &path))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    /// The record of the VM directory `vm_dir`, if there is one.
    pub fn load(vm_dir: &Path) -> Result<Option<Self>, String> {
        let path = vm_dir.join(RECORD_FILE);
        match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn remove(vm_dir: &Path) {
        let _ = std::fs::remove_file(vm_dir.join(RECORD_FILE));
    }
}

/// Whether `pid` is a QEMU process running VM `vm_id` (so a recycled PID is
/// never taken for it).
#[cfg(target_os = "linux")]
pub fn is_vm_qemu(pid: u32, vm_id: &str) -> bool {
    let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let args: Vec<String> = raw
        .split(|b| *b == 0)
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    let is_qemu = args.first().is_some_and(|a| {
        a.rsplit('/')
            .next()
            .unwrap_or("")
            .starts_with("qemu-system")
    });
    let dir = format!("/{vm_id}/");
    is_qemu && args.iter().any(|a| a.contains(&dir))
}

fn pid_in(path: &Path) -> Option<u32> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Whether a VM whose QEMU is gone was lost, rather than shut down.
pub(super) fn was_lost(pid_file: &Path, started_in_boot: &str) -> bool {
    pid_file.exists() || started_in_boot != boot_id()
}

impl VmManager {
    /// Take back the VMs an earlier agent left. Call once, before anything
    /// else uses the manager. Returns them all, running or not.
    #[cfg(target_os = "linux")]
    pub fn adopt(&self) -> Vec<VmStatus> {
        let Ok(dirs) = std::fs::read_dir(&self.base_dir) else {
            return vec![];
        };
        let mut found = Vec::new();
        for dir in dirs.flatten() {
            let id = dir.file_name().to_string_lossy().into_owned();
            if validate_vm_id(&id).is_err() || !dir.path().is_dir() {
                continue;
            }
            if let Some(status) = self.adopt_one(&id, dir.path()) {
                found.push(status);
            }
        }
        found
    }

    #[cfg(not(target_os = "linux"))]
    pub fn adopt(&self) -> Vec<VmStatus> {
        vec![]
    }

    #[cfg(target_os = "linux")]
    fn adopt_one(&self, id: &str, vm_dir: PathBuf) -> Option<VmStatus> {
        let monitor_socket = vm_dir.join("qmp.sock");
        let pid_file = vm_dir.join("qemu.pid");
        let record = match RunRecord::load(&vm_dir) {
            Ok(r) => r.filter(|r| r.config.uuid == id && r.config.validate().is_ok()),
            Err(e) => {
                tracing::error!("VM {id}: its record cannot be read: {e}");
                None
            }
        };
        let pid = record
            .as_ref()
            .and_then(|r| r.pid)
            .into_iter()
            .chain(pid_in(&pid_file))
            .find(|p| is_vm_qemu(*p, id));
        let Some(record) = record else {
            if let Some(pid) = pid {
                tracing::error!(
                    "VM {id}: QEMU (PID {pid}) runs without a record of its configuration \
                     (started by an older agent?); stopping it"
                );
                Self::end_process(pid, id);
                Self::cleanup_vm_runtime(&monitor_socket, &pid_file);
            }
            return None;
        };

        let mut vm = VmProcess {
            child: None,
            pid,
            state: VmProcessState::Running,
            started_at: Some(record.started_at.clone()),
            error: None,
            lost: false,
            boot_id: record.boot_id.clone(),
            monitor_socket,
            pid_file,
            tpm_sim_pid: pid_in(&vm_dir.join(tpm::PID_FILE))
                .filter(|p| tpm::emulator_running(*p, &vm_dir.join(tpm::SOCKET_FILE))),
            vm_dir,
            config: record.config.clone(),
        };
        match pid {
            Some(pid) => tracing::info!(
                "VM {id} ({}) runs on: taken back from an earlier agent (PID {pid}, VNC :{})",
                vm.config.name,
                vm.config.vnc_port.saturating_sub(5900)
            ),
            None => {
                self.ended(&mut vm);
                tracing::warn!(
                    "VM {id} ({}) ended while the agent was not running: {}",
                    vm.config.name,
                    vm.error.as_deref().unwrap_or("it shut down")
                );
            }
        }
        let status = Self::to_status(id, &vm);
        self.vms
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_string(), vm);
        Some(status)
    }

    /// Record that a VM's QEMU is gone without the agent having stopped it.
    /// The run record and the PID file stay: an agent that restarts now must
    /// come to the same result.
    pub(super) fn ended(&self, vm: &mut VmProcess) {
        vm.lost = was_lost(&vm.pid_file, &vm.boot_id);
        vm.error = vm
            .lost
            .then(|| "QEMU crashed, was killed, or went down with the host".to_string());
        vm.state = VmProcessState::Stopped;
        vm.pid = None;
        vm.child = None;
        vm.started_at = None;
        self.teardown_tpm(vm);
    }

    /// End a QEMU that is not the agent's child: ask, then kill.
    #[cfg(target_os = "linux")]
    pub(super) fn end_process(pid: u32, id: &str) {
        for (signal, wait) in [(libc::SIGTERM, 5), (libc::SIGKILL, 5)] {
            // SAFETY: plain kill(2) on a PID that was just checked.
            unsafe {
                libc::kill(pid as libc::pid_t, signal);
            }
            let deadline = Instant::now() + Duration::from_secs(wait);
            while Instant::now() < deadline {
                if !Self::still_exiting(pid, id) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        tracing::error!("VM {id}: QEMU (PID {pid}) survives SIGKILL");
    }

    /// The running VMs that were started to receive a live migration. Call
    /// right after `adopt`, before new migrations can begin.
    pub fn started_for_migration(&self) -> Vec<String> {
        let vms = self.vms.lock().unwrap_or_else(|e| e.into_inner());
        vms.iter()
            .filter(|(_, vm)| vm.state == VmProcessState::Running)
            .filter(|(_, vm)| {
                RunRecord::load(&vm.vm_dir).is_ok_and(|r| r.is_some_and(|r| r.incoming))
            })
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Stop those of the VMs `ids` that still wait for their live migration:
    /// the agent carries the stream, so it broke off with the earlier agent.
    /// The guest runs on at the source.
    pub fn drop_broken_migrations(&self, ids: Vec<String>) {
        if ids.is_empty() {
            return;
        }
        // One that had received everything gets the time to start its guest.
        std::thread::sleep(Duration::from_secs(3));
        for id in ids {
            let socket = self.base_dir.join(&id).join("qmp.sock");
            let status = Self::qmp_send(&socket, &serde_json::json!({ "execute": "query-status" }));
            match status {
                Ok(r) if r["return"]["status"] == "inmigrate" => {
                    tracing::warn!(
                        "VM {id}: its incoming migration broke off with the earlier agent; \
                         stopping the QEMU that waited for it"
                    );
                    if let Err(e) = self.stop_vm(&id) {
                        tracing::error!("VM {id}: {e}");
                    }
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("VM {id}: state after an incoming migration: {e}"),
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let d = std::env::temp_dir().join(format!(
            "qv-adopt-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn record(id: &str) -> RunRecord {
        RunRecord {
            config: VmConfig {
                name: format!("name-{id}"),
                uuid: id.into(),
                vnc_port: 5907,
                ..VmConfig::default()
            },
            started_at: "2026-01-01T00:00:00+00:00".into(),
            boot_id: boot_id(),
            incoming: false,
            pid: None,
        }
    }

    /// A process that looks like the QEMU of VM `id`.
    fn fake_qemu(base: &Path, id: &str) -> Child {
        use std::os::unix::process::CommandExt;
        let log = base.join(id).join("log");
        std::fs::write(&log, "").unwrap();
        let child = Command::new("tail")
            .arg0("qemu-system-x86_64")
            .arg("-f")
            .arg(&log)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        while !is_vm_qemu(child.id(), id) {
            std::thread::sleep(Duration::from_millis(5));
        }
        child
    }

    #[test]
    fn running_vms_are_taken_back() {
        let base = dir();
        std::fs::create_dir_all(base.join("vm-a")).unwrap();
        let mut qemu = fake_qemu(&base, "vm-a");
        record("vm-a").save(&base.join("vm-a")).unwrap();
        std::fs::write(base.join("vm-a/qemu.pid"), format!("{}\n", qemu.id())).unwrap();

        let m = VmManager::new_with_dir(base.clone());
        let found = m.adopt();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].state, VmProcessState::Running);
        assert_eq!(found[0].pid, Some(qemu.id()));
        assert_eq!(found[0].vnc_port, 5907);
        assert_eq!(found[0].name, "name-vm-a");
        // It cannot be registered over, which would lose track of it.
        let again = m.create_vm(record("vm-a").config);
        assert!(again.unwrap_err().contains("running"));

        // Killed: noticed, and told apart from a shutdown.
        qemu.kill().unwrap();
        qemu.wait().unwrap();
        let st = m.get_vm_status("vm-a").unwrap();
        assert_eq!(st.state, VmProcessState::Stopped);
        assert!(st.lost, "{:?}", st.error);
        // The next agent sees the same.
        let st = &VmManager::new_with_dir(base.clone()).adopt()[0];
        assert!(st.state == VmProcessState::Stopped && st.lost);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn vms_started_for_a_migration_are_known() {
        let base = dir();
        for (id, incoming) in [("vm-g", true), ("vm-h", false)] {
            std::fs::create_dir_all(base.join(id)).unwrap();
            let mut r = record(id);
            r.incoming = incoming;
            r.save(&base.join(id)).unwrap();
        }
        let mut qemus = [fake_qemu(&base, "vm-g"), fake_qemu(&base, "vm-h")];
        for (q, id) in qemus.iter().zip(["vm-g", "vm-h"]) {
            std::fs::write(base.join(id).join("qemu.pid"), q.id().to_string()).unwrap();
        }
        let m = VmManager::new_with_dir(base.clone());
        assert_eq!(m.adopt().len(), 2);
        assert_eq!(m.started_for_migration(), ["vm-g"]);
        for q in &mut qemus {
            q.kill().unwrap();
            q.wait().unwrap();
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_reused_pid_is_not_the_vm() {
        let base = dir();
        std::fs::create_dir_all(base.join("vm-b")).unwrap();
        let mut r = record("vm-b");
        r.pid = Some(std::process::id());
        r.save(&base.join("vm-b")).unwrap();
        std::fs::write(base.join("vm-b/qemu.pid"), std::process::id().to_string()).unwrap();
        let st = &VmManager::new_with_dir(base.clone()).adopt()[0];
        assert!(st.state == VmProcessState::Stopped && st.lost);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_shutdown_is_no_loss_but_a_reboot_is() {
        let base = dir();
        std::fs::create_dir_all(base.join("vm-c")).unwrap();
        std::fs::create_dir_all(base.join("vm-d")).unwrap();
        record("vm-c").save(&base.join("vm-c")).unwrap();
        let mut r = record("vm-d");
        r.boot_id = "an-earlier-boot".into();
        r.save(&base.join("vm-d")).unwrap();
        let found = VmManager::new_with_dir(base.clone()).adopt();
        let lost = |id: &str| found.iter().find(|s| s.id == id).unwrap().lost;
        assert!(!lost("vm-c"), "QEMU removed its PID file");
        assert!(lost("vm-d"), "the host went down");
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_qemu_without_a_record_is_stopped() {
        let base = dir();
        std::fs::create_dir_all(base.join("vm-e")).unwrap();
        std::fs::create_dir_all(base.join("vm-f")).unwrap();
        let qemu = fake_qemu(&base, "vm-e");
        let pid = qemu.id();
        // Reap it, as init would.
        let reaper = std::thread::spawn(move || {
            let mut q = qemu;
            q.wait()
        });
        std::fs::write(base.join("vm-e/qemu.pid"), pid.to_string()).unwrap();
        assert!(VmManager::new_with_dir(base.clone()).adopt().is_empty());
        assert!(!is_vm_qemu(pid, "vm-e"));
        reaper.join().unwrap().unwrap();
        std::fs::remove_dir_all(base).unwrap();
    }
}
