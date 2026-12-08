//! Host compatibility report: can this machine run QuantaVirt VMs, how well,
//! and which GPUs / accelerator cards can guests use?

use serde::Serialize;
use std::fs;

use super::passthrough::{self, PassthroughAssessment};
use super::pci::{self, DeviceKind};
use super::HostPaths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Info,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CpuInfo {
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub logical_cpus: usize,
    /// `vmx` (Intel VT-x) or `svm` (AMD-V).
    pub virtualization: Option<&'static str>,
    /// Second-level address translation (EPT / NPT).
    pub slat: bool,
    pub aes_ni: bool,
    pub avx2: bool,
    pub avx512: bool,
    pub sha_ni: bool,
    /// 1 GiB pages (needed for gigantic hugepages).
    pub pdpe1gb: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MemoryInfo {
    pub total_mb: u64,
    pub available_mb: u64,
    pub hugepages_total: u64,
    pub hugepages_free: u64,
    pub hugepage_size_kb: u64,
    pub numa_nodes: usize,
    /// `Some(true)` when an EDAC memory controller is registered.
    pub ecc: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostReport {
    pub status: Status,
    pub checks: Vec<Check>,
    pub cpu: CpuInfo,
    pub memory: MemoryInfo,
    pub kvm: bool,
    pub iommu_groups: usize,
    pub gpus: Vec<PassthroughAssessment>,
    pub accelerators: Vec<PassthroughAssessment>,
}

fn kv_lines(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.lines().filter_map(|l| {
        let (k, v) = l.split_once(':')?;
        Some((k.trim(), v.trim()))
    })
}

pub fn read_cpu(paths: &HostPaths) -> CpuInfo {
    let text = fs::read_to_string(paths.proc_.join("cpuinfo")).unwrap_or_default();
    let mut cpu = CpuInfo::default();
    let mut flags: Vec<&str> = Vec::new();
    for (k, v) in kv_lines(&text) {
        match k {
            "processor" => cpu.logical_cpus += 1,
            "vendor_id" if cpu.vendor.is_none() => cpu.vendor = Some(v.to_string()),
            "model name" if cpu.model.is_none() => cpu.model = Some(v.to_string()),
            "flags" if flags.is_empty() => flags = v.split_whitespace().collect(),
            _ => {}
        }
    }
    let has = |f: &str| flags.contains(&f);
    cpu.virtualization = if has("vmx") {
        Some("vmx")
    } else if has("svm") {
        Some("svm")
    } else {
        None
    };
    cpu.slat = has("ept") || has("npt");
    cpu.aes_ni = has("aes");
    cpu.avx2 = has("avx2");
    cpu.avx512 = has("avx512f");
    cpu.sha_ni = has("sha_ni");
    cpu.pdpe1gb = has("pdpe1gb");
    cpu
}

pub fn read_memory(paths: &HostPaths) -> MemoryInfo {
    let text = fs::read_to_string(paths.proc_.join("meminfo")).unwrap_or_default();
    let mut m = MemoryInfo::default();
    let num = |v: &str| {
        v.split_whitespace()
            .next()
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or(0)
    };
    for (k, v) in kv_lines(&text) {
        match k {
            "MemTotal" => m.total_mb = num(v) / 1024,
            "MemAvailable" => m.available_mb = num(v) / 1024,
            "HugePages_Total" => m.hugepages_total = num(v),
            "HugePages_Free" => m.hugepages_free = num(v),
            "Hugepagesize" => m.hugepage_size_kb = num(v),
            _ => {}
        }
    }
    m.numa_nodes = fs::read_dir(paths.sys.join("devices/system/node"))
        .map(|rd| {
            rd.flatten()
                .filter(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    n.len() > 4
                        && n.starts_with("node")
                        && n[4..].bytes().all(|c| c.is_ascii_digit())
                })
                .count()
        })
        .unwrap_or(0);
    m.ecc = fs::read_dir(paths.sys.join("devices/system/edac/mc"))
        .ok()
        .map(|rd| {
            rd.flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with("mc"))
        })
        .filter(|present| *present);
    m
}

fn check(name: &'static str, status: Status, detail: impl Into<String>) -> Check {
    Check {
        name,
        status,
        detail: detail.into(),
    }
}

/// Build the full report for the host rooted at `paths`.
pub fn host_report(paths: &HostPaths) -> HostReport {
    let cpu = read_cpu(paths);
    let memory = read_memory(paths);
    let kvm = paths.dev.join("kvm").exists();
    let iommu_groups = fs::read_dir(paths.sys.join("kernel/iommu_groups"))
        .map(|rd| rd.count())
        .unwrap_or(0);
    let devices = pci::scan(paths);
    let assess_all = |pred: fn(DeviceKind) -> bool| -> Vec<PassthroughAssessment> {
        devices
            .iter()
            .filter(|d| pred(d.kind))
            .filter_map(|d| passthrough::assess(&d.address, &devices).ok())
            .collect()
    };
    let gpus = assess_all(DeviceKind::is_gpu);
    let accelerators = assess_all(DeviceKind::is_accelerator);

    let mut checks = Vec::new();

    // Without procfs this is not a Linux host (or /proc is not mounted):
    // say so instead of reporting every individual check as missing.
    if !paths.proc_.join("cpuinfo").exists() {
        checks.push(check(
            "platform",
            Status::Fail,
            "no /proc/cpuinfo: the hardware report and KVM/VFIO need a Linux host",
        ));
        return HostReport {
            status: Status::Fail,
            checks,
            cpu,
            memory,
            kvm,
            iommu_groups,
            gpus,
            accelerators,
        };
    }

    // CPU
    match cpu.virtualization {
        Some(v) => checks.push(check(
            "cpu-virtualization",
            Status::Pass,
            format!(
                "hardware virtualization available ({})",
                if v == "vmx" { "Intel VT-x" } else { "AMD-V" }
            ),
        )),
        None => checks.push(check(
            "cpu-virtualization",
            Status::Fail,
            "no VT-x/AMD-V: enable virtualization in firmware (or the CPU lacks it)",
        )),
    }
    if cpu.virtualization.is_some() {
        checks.push(if cpu.slat {
            check(
                "cpu-slat",
                Status::Pass,
                "EPT/NPT second-level paging available",
            )
        } else {
            check(
                "cpu-slat",
                Status::Warn,
                "no EPT/NPT: guest memory virtualization will be slow",
            )
        });
    }
    checks.push(if cpu.aes_ni && cpu.avx2 {
        check(
            "cpu-crypto",
            Status::Pass,
            "AES-NI and AVX2 for fast PQC and disk/network encryption",
        )
    } else {
        check(
            "cpu-crypto",
            Status::Warn,
            "missing AES-NI or AVX2: software PQC and encryption will be slow",
        )
    });

    // KVM
    checks.push(if kvm {
        check("kvm", Status::Pass, "/dev/kvm present")
    } else {
        check(
            "kvm",
            Status::Fail,
            "/dev/kvm missing: load kvm_intel/kvm_amd (VMs would fall back to emulation)",
        )
    });

    // RAM
    let gib = memory.total_mb / 1024;
    checks.push(if memory.total_mb == 0 {
        check("memory", Status::Warn, "could not read /proc/meminfo")
    } else if memory.total_mb < 4096 {
        check(
            "memory",
            Status::Warn,
            format!(
                "{} MiB RAM: too little for more than a test VM",
                memory.total_mb
            ),
        )
    } else {
        check(
            "memory",
            Status::Pass,
            format!("{} GiB RAM, {} MiB available", gib, memory.available_mb),
        )
    });
    checks.push(if memory.hugepages_total > 0 {
        check(
            "hugepages",
            Status::Pass,
            format!(
                "{} x {} KiB hugepages reserved ({} free)",
                memory.hugepages_total, memory.hugepage_size_kb, memory.hugepages_free
            ),
        )
    } else {
        check(
            "hugepages",
            Status::Info,
            "no hugepages reserved: large VMs run faster with vm.nr_hugepages set",
        )
    });
    checks.push(match memory.ecc {
        Some(true) => check("ecc", Status::Pass, "ECC memory controller (EDAC) present"),
        _ => check(
            "ecc",
            Status::Info,
            "ECC not detected (no EDAC controller): recommended for production hosts",
        ),
    });
    if memory.numa_nodes > 1 {
        checks.push(check(
            "numa",
            Status::Info,
            format!(
                "{} NUMA nodes: pin VMs and their GPUs/accelerators to the same node",
                memory.numa_nodes
            ),
        ));
    }

    // IOMMU / devices
    checks.push(if iommu_groups > 0 {
        check("iommu", Status::Pass, format!("IOMMU on ({} groups): device passthrough possible", iommu_groups))
    } else {
        check(
            "iommu",
            Status::Warn,
            "IOMMU off: no GPU/accelerator passthrough (enable VT-d/AMD-Vi, boot with intel_iommu=on or amd_iommu=on)",
        )
    });
    for (label, list) in [("gpu", &gpus), ("accelerator", &accelerators)] {
        for a in list {
            let status = match a.verdict {
                passthrough::Verdict::Ready => Status::Pass,
                passthrough::Verdict::ReadyWithWarnings => Status::Warn,
                // A host without passthrough-able cards is still a fine host.
                passthrough::Verdict::Blocked => Status::Info,
            };
            let name: &'static str = if label == "gpu" {
                "gpu-passthrough"
            } else {
                "accelerator-passthrough"
            };
            let why = a
                .findings
                .iter()
                .filter(|f| f.severity >= passthrough::Severity::Warning)
                .map(|f| f.code)
                .collect::<Vec<_>>();
            checks.push(check(
                name,
                status,
                format!(
                    "{} {} {:04x}:{:04x} ({:?}): {:?}{}",
                    a.address,
                    a.vendor,
                    a.vendor_id,
                    a.device_id,
                    a.kind,
                    a.verdict,
                    if why.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", why.join(", "))
                    }
                ),
            ));
        }
    }

    let status = checks
        .iter()
        .map(|c| c.status)
        .max()
        .unwrap_or(Status::Pass);
    HostReport {
        status,
        checks,
        cpu,
        memory,
        kvm,
        iommu_groups,
        gpus,
        accelerators,
    }
}

impl HostReport {
    /// Human-readable rendering for `quantavirt-agent --hw-report`.
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        s.push_str("QuantaVirt host compatibility report\n");
        s.push_str("====================================\n");
        if let Some(ref m) = self.cpu.model {
            s.push_str(&format!(
                "CPU:    {} ({} threads)\n",
                m, self.cpu.logical_cpus
            ));
        }
        s.push_str(&format!(
            "Memory: {} MiB total, {} NUMA node(s)\n\n",
            self.memory.total_mb,
            self.memory.numa_nodes.max(1)
        ));
        for c in &self.checks {
            let tag = match c.status {
                Status::Pass => "PASS",
                Status::Info => "INFO",
                Status::Warn => "WARN",
                Status::Fail => "FAIL",
            };
            s.push_str(&format!("[{}] {:<24} {}\n", tag, c.name, c.detail));
        }
        for a in self.gpus.iter().chain(self.accelerators.iter()) {
            s.push_str(&format!(
                "\n{} — {:?} ({:?})\n",
                a.address, a.kind, a.verdict
            ));
            for f in &a.findings {
                s.push_str(&format!("    {:?} {}: {}\n", f.severity, f.code, f.message));
            }
        }
        s.push_str(&format!("\nOverall: {:?}\n", self.status));
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hw::fixture::{FakeDev, FakeHost};

    const CPUINFO_INTEL: &str = "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) Gold 6430\nflags\t\t: fpu vme sse2 vmx ept aes avx2 avx512f sha_ni pdpe1gb x2apic\n\nprocessor\t: 1\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) Gold 6430\nflags\t\t: fpu vme sse2 vmx ept aes avx2 avx512f sha_ni pdpe1gb x2apic\n";
    const MEMINFO_256G: &str = "MemTotal:       263840000 kB\nMemFree:        200000000 kB\nMemAvailable:   250000000 kB\nHugePages_Total:     512\nHugePages_Free:      500\nHugepagesize:       2048 kB\n";

    fn server() -> FakeHost {
        let h = FakeHost::new();
        h.write("proc/cpuinfo", CPUINFO_INTEL);
        h.write("proc/meminfo", MEMINFO_256G);
        h.write("dev/kvm", "");
        h.write("sys/devices/system/node/node0/meminfo", "");
        h.write("sys/devices/system/node/node1/meminfo", "");
        h.write("sys/devices/system/node/possible", "0-1");
        h.write("sys/devices/system/edac/mc/mc0/size_mb", "131072");
        h.add(FakeDev {
            addr: "0000:17:00.0",
            vendor: 0x10de,
            device: 0x2330,
            class: 0x030200,
            driver: Some("nvidia"),
            group: Some(40),
            numa: Some(0),
            reset: Some("flr bus"),
            ..Default::default()
        });
        h.add(FakeDev {
            addr: "0000:3d:00.0",
            vendor: 0x8086,
            device: 0x4940,
            class: 0x0b4000,
            driver: Some("4xxx"),
            group: Some(41),
            sriov: Some((16, 0)),
            reset: Some("flr"),
            ..Default::default()
        });
        h.add(FakeDev {
            addr: "0000:81:00.0",
            vendor: 0x1de5,
            device: 0x0100,
            class: 0x108000,
            group: Some(42),
            numa: Some(1),
            reset: Some("flr"),
            ..Default::default()
        });
        h.add(FakeDev {
            addr: "0000:02:00.0",
            vendor: 0x1a03,
            device: 0x2000,
            class: 0x030000,
            driver: Some("ast"),
            group: Some(3),
            boot_vga: true,
            ..Default::default()
        });
        h.add(FakeDev {
            addr: "0000:00:1f.6",
            vendor: 0x8086,
            device: 0x15b9,
            class: 0x020000,
            driver: Some("e1000e"),
            group: Some(5),
            ..Default::default()
        });
        h
    }

    #[test]
    fn gpu_server_report() {
        let h = server();
        let r = host_report(&h.paths());
        assert_eq!(r.cpu.virtualization, Some("vmx"));
        assert!(r.cpu.slat && r.cpu.aes_ni && r.cpu.avx512 && r.cpu.pdpe1gb);
        assert_eq!(r.cpu.logical_cpus, 2);
        assert_eq!(r.memory.total_mb, 263840000 / 1024);
        assert_eq!(r.memory.hugepages_total, 512);
        assert_eq!(r.memory.numa_nodes, 2);
        assert_eq!(r.memory.ecc, Some(true));
        assert!(r.kvm);
        assert_eq!(r.iommu_groups, 5);
        assert_eq!(r.gpus.len(), 2); // H100 + BMC VGA
        assert_eq!(r.accelerators.len(), 2); // QAT + QUAC100
        let h100 = r.gpus.iter().find(|g| g.address == "0000:17:00.0").unwrap();
        assert_eq!(h100.verdict, passthrough::Verdict::Ready);
        let bmc = r.gpus.iter().find(|g| g.address == "0000:02:00.0").unwrap();
        assert_eq!(bmc.verdict, passthrough::Verdict::ReadyWithWarnings); // boot VGA
        assert!(r.checks.iter().any(|c| c.name == "numa"));
        assert_eq!(r.status, Status::Warn); // only the BMC console warning
        let text = r.to_text();
        assert!(text.contains("PASS") && text.contains("0000:81:00.0"));
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["accelerators"][1]["kind"]["detail"], "quac100");
    }

    #[test]
    fn laptop_without_virtualization_fails() {
        let h = FakeHost::new();
        h.write(
            "proc/cpuinfo",
            "processor : 0\nvendor_id : AuthenticAMD\nflags : fpu sse2 aes\n",
        );
        h.write(
            "proc/meminfo",
            "MemTotal: 3000000 kB\nMemAvailable: 1000000 kB\n",
        );
        let r = host_report(&h.paths());
        let get = |n: &str| r.checks.iter().find(|c| c.name == n).unwrap().status;
        assert_eq!(get("cpu-virtualization"), Status::Fail);
        assert_eq!(get("kvm"), Status::Fail);
        assert_eq!(get("memory"), Status::Warn);
        assert_eq!(get("iommu"), Status::Warn);
        assert_eq!(get("cpu-crypto"), Status::Warn);
        assert_eq!(r.status, Status::Fail);
        assert!(r.gpus.is_empty() && r.accelerators.is_empty());
    }

    #[test]
    fn blocked_cards_are_info_not_host_failures() {
        let h = server();
        // IOMMU group shared with the NIC: GPU is blocked, host is still OK.
        h.add(FakeDev {
            addr: "0000:65:00.0",
            vendor: 0x1002,
            device: 0x74a1,
            class: 0x038000,
            driver: Some("amdgpu"),
            group: Some(5),
            reset: Some("flr"),
            ..Default::default()
        });
        let r = host_report(&h.paths());
        let mi = r.gpus.iter().find(|g| g.address == "0000:65:00.0").unwrap();
        assert_eq!(mi.verdict, passthrough::Verdict::Blocked);
        assert_ne!(r.status, Status::Fail);
    }

    #[test]
    fn empty_root_does_not_panic() {
        let h = FakeHost::new();
        let r = host_report(&h.paths());
        assert_eq!(r.status, Status::Fail);
        assert!(r.to_text().contains("Overall"));
    }
}
