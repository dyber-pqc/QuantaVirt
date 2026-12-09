//! PCI passthrough (VFIO) readiness for GPUs and accelerator cards, and the
//! host-side binding to `vfio-pci`.
//!
//! VFIO hands a guest a whole IOMMU group, so a device can only be passed
//! through if every other endpoint in its group is also given to vfio (or has
//! no driver). Getting this wrong either fails at VM start or, worse, yanks a
//! device the host is using. [`assess`] checks that up front, and
//! [`bind_to_vfio`] only touches the target and its sibling functions (e.g. a
//! GPU's HDMI audio), never every device that happens to share a vendor:device
//! ID, which the old `new_id` approach did.

use serde::Serialize;
use std::fs;

use super::pci::{self, AcceleratorKind, DeviceKind, GpuVendor, PciDevice};
use super::HostPaths;

/// Drivers that leave an IOMMU group usable by VFIO.
const VFIO_SAFE_DRIVERS: &[&str] = &["vfio-pci", "pci-stub"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Blocker,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity,
    /// Stable machine-readable code (`no-iommu`, `group-not-viable`, …).
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Ready,
    ReadyWithWarnings,
    Blocked,
}

#[derive(Debug, Clone, Serialize)]
pub struct PassthroughAssessment {
    pub address: String,
    pub kind: DeviceKind,
    pub vendor: &'static str,
    pub vendor_id: u16,
    pub device_id: u16,
    pub driver: Option<String>,
    pub iommu_group: Option<u32>,
    pub numa_node: Option<i32>,
    /// Other functions of the same card that must go to the same guest.
    pub companions: Vec<String>,
    /// Every other device in the IOMMU group.
    pub group_members: Vec<String>,
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
}

impl PassthroughAssessment {
    pub fn blockers(&self) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Blocker)
            .collect()
    }
}

fn finding(severity: Severity, code: &'static str, message: impl Into<String>) -> Finding {
    Finding {
        severity,
        code,
        message: message.into(),
    }
}

/// Decide whether `address` can be passed through, and what else must go
/// with it, given the host's full device list.
pub fn assess(address: &str, devices: &[PciDevice]) -> Result<PassthroughAssessment, String> {
    let address = pci::canonical_address(address)?;
    let dev = devices
        .iter()
        .find(|d| d.address == address)
        .ok_or_else(|| format!("PCI device {} not found on this host", address))?;
    let mut findings = Vec::new();

    let companions: Vec<&PciDevice> = devices
        .iter()
        .filter(|d| d.address != dev.address && d.slot() == dev.slot())
        .filter(|d| d.kind != DeviceKind::Bridge)
        // SR-IOV VFs often share a slot (e.g. 01:10.0 and 01:10.2) but each
        // is assigned on its own: a VF is never a companion and never has
        // any, or giving one tenant a VF would hand it its neighbours too.
        .filter(|d| d.physfn.is_none() && dev.physfn.is_none())
        .collect();

    let group_members: Vec<&PciDevice> = match dev.iommu_group {
        Some(g) => devices
            .iter()
            .filter(|d| d.address != dev.address && d.iommu_group == Some(g))
            .collect(),
        None => Vec::new(),
    };

    // --- IOMMU -----------------------------------------------------------
    match dev.iommu_group {
        None => findings.push(finding(
            Severity::Blocker,
            "no-iommu",
            "device has no IOMMU group: enable VT-d/AMD-Vi in firmware and boot with \
             intel_iommu=on or amd_iommu=on (iommu=pt recommended)",
        )),
        Some(g) => {
            for m in &group_members {
                let companion = companions.iter().any(|c| c.address == m.address);
                let bridge = m.kind == DeviceKind::Bridge;
                let safe = m
                    .driver
                    .as_deref()
                    .is_none_or(|d| VFIO_SAFE_DRIVERS.contains(&d) || d == "pcieport");
                if companion || bridge || safe {
                    continue;
                }
                findings.push(finding(
                    Severity::Blocker,
                    "group-not-viable",
                    format!(
                        "IOMMU group {} also contains {} ({} {:04x}:{:04x}, driver {}), which the \
                         host is using; move the card to another slot, or enable ACS in firmware",
                        g,
                        m.address,
                        m.vendor_name(),
                        m.vendor_id,
                        m.device_id,
                        m.driver.as_deref().unwrap_or("none"),
                    ),
                ));
            }
        }
    }

    // --- Device type -------------------------------------------------------
    match dev.kind {
        DeviceKind::Bridge => findings.push(finding(
            Severity::Blocker,
            "bridge",
            "PCI bridges cannot be passed through; pick the device behind it",
        )),
        DeviceKind::Gpu(vendor) => {
            if dev.boot_vga {
                findings.push(finding(
                    Severity::Warning,
                    "boot-vga",
                    "this GPU drives the host console; the host loses its display, and the \
                     guest may need a clean VBIOS ROM (romfile=) or video=efifb:off",
                ));
            }
            if vendor == GpuVendor::Amd {
                if let Some(ref rm) = dev.reset_methods {
                    if !rm.iter().any(|m| m == "flr") {
                        findings.push(finding(
                            Severity::Warning,
                            "amd-reset",
                            "AMD GPU without function-level reset: it may not reinitialise \
                             after a guest reboot (consider the vendor-reset module)",
                        ));
                    }
                }
            }
            if dev.kind == DeviceKind::Gpu(GpuVendor::Intel) && dev.mdev_types.is_empty() {
                findings.push(finding(
                    Severity::Info,
                    "igpu",
                    "integrated GPU: full passthrough needs IGD legacy mode; SR-IOV/GVT-g \
                     sharing is usually the better fit",
                ));
            }
        }
        DeviceKind::Accelerator(AcceleratorKind::Quac100) => findings.push(finding(
            Severity::Info,
            "quac100",
            "QUAC100 PQC accelerator: the guest needs the quac100 driver; while passed \
             through, the host's own PQC offload falls back to software",
        )),
        DeviceKind::Accelerator(AcceleratorKind::Fpga) => findings.push(finding(
            Severity::Info,
            "fpga",
            "FPGA card: loading a different bitstream can change its PCI IDs and BARs; \
             program it before starting the VM",
        )),
        DeviceKind::Accelerator(AcceleratorKind::CryptoOffload) if dev.physfn.is_none() => {
            if dev.sriov_total_vfs.unwrap_or(0) > 0 {
                findings.push(finding(
                    Severity::Info,
                    "prefer-vf",
                    "crypto offload engines are usually shared by enabling SR-IOV and \
                     passing virtual functions to guests",
                ));
            }
        }
        _ => {}
    }

    // --- Reset / SR-IOV / mediated devices -----------------------------------
    if let Some(ref rm) = dev.reset_methods {
        if rm.is_empty() {
            findings.push(finding(
                Severity::Warning,
                "no-reset",
                "the kernel has no reset method for this device; state can leak between \
                 guests and it may fail to come back after a VM stops",
            ));
        }
    }
    if dev.sriov_num_vfs.unwrap_or(0) > 0 {
        findings.push(finding(
            Severity::Blocker,
            "sriov-pf-active",
            format!(
                "{} SR-IOV virtual functions are enabled; passing the physical function \
                 would pull them out from under their users (pass a VF instead)",
                dev.sriov_num_vfs.unwrap_or(0)
            ),
        ));
    } else if dev.sriov_total_vfs.unwrap_or(0) > 0 {
        findings.push(finding(
            Severity::Info,
            "sriov-capable",
            format!(
                "supports SR-IOV: can be shared as up to {} virtual functions",
                dev.sriov_total_vfs.unwrap_or(0)
            ),
        ));
    }
    if let Some(ref pf) = dev.physfn {
        findings.push(finding(
            Severity::Info,
            "sriov-vf",
            format!("SR-IOV virtual function of {}", pf),
        ));
    }
    if !dev.mdev_types.is_empty() {
        findings.push(finding(
            Severity::Info,
            "mdev-capable",
            format!(
                "supports mediated devices (vGPU/SIOV) for sharing between guests: {}",
                dev.mdev_types.join(", ")
            ),
        ));
    }
    match dev.driver.as_deref() {
        Some("vfio-pci") => findings.push(finding(
            Severity::Info,
            "already-bound",
            "already bound to vfio-pci",
        )),
        Some(drv) => findings.push(finding(
            Severity::Info,
            "will-unbind",
            format!("host driver {} will be unbound when the VM starts", drv),
        )),
        None => {}
    }
    if !companions.is_empty() {
        findings.push(finding(
            Severity::Info,
            "companions",
            format!(
                "also passes through {} (same card)",
                companions
                    .iter()
                    .map(|c| c.address.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    }

    let worst = findings.iter().map(|f| f.severity).max();
    let verdict = match worst {
        Some(Severity::Blocker) => Verdict::Blocked,
        Some(Severity::Warning) => Verdict::ReadyWithWarnings,
        _ => Verdict::Ready,
    };

    Ok(PassthroughAssessment {
        address: dev.address.clone(),
        kind: dev.kind,
        vendor: dev.vendor_name(),
        vendor_id: dev.vendor_id,
        device_id: dev.device_id,
        driver: dev.driver.clone(),
        iommu_group: dev.iommu_group,
        numa_node: dev.numa_node,
        companions: companions.iter().map(|c| c.address.clone()).collect(),
        group_members: group_members.iter().map(|m| m.address.clone()).collect(),
        verdict,
        findings,
    })
}

/// QEMU `-device` values for a passed-through card (target first).
pub fn qemu_device_args(a: &PassthroughAssessment) -> Vec<String> {
    let mut v = Vec::with_capacity(1 + a.companions.len());
    if a.companions.is_empty() {
        v.push(format!("vfio-pci,host={}", a.address));
    } else {
        v.push(format!("vfio-pci,host={},multifunction=on", a.address));
    }
    v.extend(a.companions.iter().map(|c| format!("vfio-pci,host={}", c)));
    v
}

/// Hand `address` (and its sibling functions) to `vfio-pci`.
///
/// Uses the per-device `driver_override` mechanism, so only these exact
/// functions change hands. Refuses devices whose assessment is `Blocked`
/// (no IOMMU, non-viable group, active SR-IOV PF, bridge). Returns the
/// assessment so callers can build QEMU arguments from it.
pub fn bind_to_vfio(paths: &HostPaths, address: &str) -> Result<PassthroughAssessment, String> {
    let devices = pci::scan(paths);
    let a = assess(address, &devices)?;
    if a.verdict == Verdict::Blocked {
        return Err(format!(
            "{} cannot be passed through: {}",
            a.address,
            a.blockers()
                .iter()
                .map(|f| f.message.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }

    let targets = std::iter::once(&a.address).chain(a.companions.iter());
    for addr in targets {
        let dev = devices.iter().find(|d| &d.address == addr);
        if dev.and_then(|d| d.driver.as_deref()) == Some("vfio-pci") {
            continue;
        }
        let dir = paths.pci_device(addr);
        fs::write(dir.join("driver_override"), "vfio-pci")
            .map_err(|e| format!("{}: cannot set driver_override: {}", addr, e))?;
        if let Some(drv) = dev.and_then(|d| d.driver.as_deref()) {
            let unbind = paths.pci_drivers().join(drv).join("unbind");
            fs::write(&unbind, addr.as_bytes())
                .map_err(|e| format!("{}: cannot unbind from {}: {}", addr, drv, e))?;
        }
        fs::write(paths.sys.join("bus/pci/drivers_probe"), addr.as_bytes())
            .map_err(|e| format!("{}: cannot probe vfio-pci: {}", addr, e))?;
        tracing::info!("PCI {} handed to vfio-pci", addr);
    }
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hw::fixture::{FakeDev, FakeHost};

    fn codes(a: &PassthroughAssessment) -> Vec<&'static str> {
        a.findings.iter().map(|f| f.code).collect()
    }

    /// Workstation: NVIDIA GPU + its HDMI audio in their own group, host
    /// display on the iGPU.
    fn nvidia_workstation() -> FakeHost {
        let h = FakeHost::new();
        h.add(FakeDev {
            addr: "0000:00:02.0",
            vendor: 0x8086,
            device: 0xa780,
            class: 0x030000,
            driver: Some("i915"),
            group: Some(0),
            boot_vga: true,
            ..Default::default()
        });
        h.add(FakeDev {
            addr: "0000:00:01.0",
            vendor: 0x8086,
            device: 0x460d,
            class: 0x060400,
            driver: Some("pcieport"),
            group: Some(1),
            ..Default::default()
        });
        h.add(FakeDev {
            addr: "0000:01:00.0",
            vendor: 0x10de,
            device: 0x2684,
            class: 0x030000,
            driver: Some("nvidia"),
            group: Some(1),
            reset: Some("flr bus"),
            numa: Some(0),
            ..Default::default()
        });
        h.add(FakeDev {
            addr: "0000:01:00.1",
            vendor: 0x10de,
            device: 0x22ba,
            class: 0x040300,
            driver: Some("snd_hda_intel"),
            group: Some(1),
            ..Default::default()
        });
        h
    }

    #[test]
    fn nvidia_gpu_with_audio_is_ready() {
        let h = nvidia_workstation();
        let a = assess("0000:01:00.0", &pci::scan(&h.paths())).unwrap();
        assert_eq!(a.verdict, Verdict::Ready, "{:?}", a.findings);
        assert_eq!(a.kind, DeviceKind::Gpu(GpuVendor::Nvidia));
        assert_eq!(a.companions, vec!["0000:01:00.1"]);
        assert!(codes(&a).contains(&"will-unbind"));
        assert_eq!(
            qemu_device_args(&a),
            vec![
                "vfio-pci,host=0000:01:00.0,multifunction=on",
                "vfio-pci,host=0000:01:00.1"
            ]
        );
    }

    #[test]
    fn bind_uses_driver_override_for_target_and_companion_only() {
        let h = nvidia_workstation();
        // A second identical GPU the host keeps: must NOT be touched.
        h.add(FakeDev {
            addr: "0000:02:00.0",
            vendor: 0x10de,
            device: 0x2684,
            class: 0x030000,
            driver: Some("nvidia"),
            group: Some(2),
            ..Default::default()
        });

        let a = bind_to_vfio(&h.paths(), "0000:01:00.0").unwrap();
        assert_eq!(a.companions.len(), 1);
        let ovr = |addr: &str| h.dev_file(addr, "driver_override").unwrap();
        assert_eq!(ovr("0000:01:00.0"), "vfio-pci");
        assert_eq!(ovr("0000:01:00.1"), "vfio-pci");
        assert_eq!(
            ovr("0000:02:00.0").trim(),
            "(null)",
            "unrelated GPU was rebound"
        );
        assert_eq!(
            h.read("sys/bus/pci/drivers/snd_hda_intel/unbind").unwrap(),
            "0000:01:00.1"
        );
        // new_id (binds every device with that ID) is never used.
        assert_eq!(h.read("sys/bus/pci/drivers/vfio-pci/new_id").unwrap(), "");
    }

    #[test]
    fn already_bound_devices_are_left_alone() {
        let h = nvidia_workstation();
        h.bind("0000:01:00.0", "vfio-pci");
        h.bind("0000:01:00.1", "vfio-pci");
        let a = bind_to_vfio(&h.paths(), "0000:01:00.0").unwrap();
        assert!(codes(&a).contains(&"already-bound"));
        assert_eq!(h.read("sys/bus/pci/drivers_probe").unwrap(), "");
    }

    #[test]
    fn no_iommu_blocks_and_binding_refuses() {
        let h = FakeHost::new();
        h.add(FakeDev {
            addr: "0000:01:00.0",
            vendor: 0x1002,
            device: 0x744c,
            class: 0x030000,
            driver: Some("amdgpu"),
            ..Default::default()
        });
        let a = assess("0000:01:00.0", &pci::scan(&h.paths())).unwrap();
        assert_eq!(a.verdict, Verdict::Blocked);
        assert!(codes(&a).contains(&"no-iommu"));
        let err = bind_to_vfio(&h.paths(), "0000:01:00.0").unwrap_err();
        assert!(err.contains("IOMMU"), "{}", err);
        assert_eq!(
            h.dev_file("0000:01:00.0", "driver_override")
                .unwrap()
                .trim(),
            "(null)"
        );
    }

    #[test]
    fn shared_group_with_host_device_blocks() {
        let h = FakeHost::new();
        // GPU behind a chipset port that shares a group with the SATA controller.
        h.add(FakeDev {
            addr: "0000:03:00.0",
            vendor: 0x10de,
            device: 0x1b80,
            class: 0x030000,
            driver: Some("nouveau"),
            group: Some(9),
            ..Default::default()
        });
        h.add(FakeDev {
            addr: "0000:00:17.0",
            vendor: 0x8086,
            device: 0xa352,
            class: 0x010601,
            driver: Some("ahci"),
            group: Some(9),
            ..Default::default()
        });
        let a = assess("0000:03:00.0", &pci::scan(&h.paths())).unwrap();
        assert_eq!(a.verdict, Verdict::Blocked);
        let f = a.blockers()[0];
        assert_eq!(f.code, "group-not-viable");
        assert!(f.message.contains("0000:00:17.0") && f.message.contains("ahci"));
        assert!(bind_to_vfio(&h.paths(), "0000:03:00.0").is_err());

        // Same group but the other device has no driver: viable.
        let h2 = FakeHost::new();
        h2.add(FakeDev {
            addr: "0000:03:00.0",
            vendor: 0x10de,
            device: 0x1b80,
            class: 0x030000,
            group: Some(9),
            ..Default::default()
        });
        h2.add(FakeDev {
            addr: "0000:04:00.0",
            vendor: 0x1b21,
            device: 0x2142,
            class: 0x0c0330,
            group: Some(9),
            ..Default::default()
        });
        let a2 = assess("0000:03:00.0", &pci::scan(&h2.paths())).unwrap();
        assert_ne!(a2.verdict, Verdict::Blocked, "{:?}", a2.findings);
    }

    #[test]
    fn boot_vga_and_amd_reset_warn() {
        let h = FakeHost::new();
        h.add(FakeDev {
            addr: "0000:0a:00.0",
            vendor: 0x1002,
            device: 0x67df,
            class: 0x030000,
            driver: Some("amdgpu"),
            group: Some(3),
            boot_vga: true,
            reset: Some("bus"),
            ..Default::default()
        });
        let a = assess("0000:0a:00.0", &pci::scan(&h.paths())).unwrap();
        assert_eq!(a.verdict, Verdict::ReadyWithWarnings);
        let c = codes(&a);
        assert!(
            c.contains(&"boot-vga") && c.contains(&"amd-reset"),
            "{:?}",
            c
        );
    }

    #[test]
    fn no_reset_method_warns() {
        let h = FakeHost::new();
        h.add(FakeDev {
            addr: "0000:05:00.0",
            vendor: 0x1da3,
            device: 0x1020,
            class: 0x120000,
            group: Some(4),
            reset: Some(""),
            ..Default::default()
        });
        let a = assess("0000:05:00.0", &pci::scan(&h.paths())).unwrap();
        assert_eq!(
            a.kind,
            DeviceKind::Accelerator(AcceleratorKind::AiProcessing)
        );
        assert!(codes(&a).contains(&"no-reset"));
        assert_eq!(a.verdict, Verdict::ReadyWithWarnings);
    }

    #[test]
    fn sriov_pf_with_vfs_blocks_but_vf_is_fine() {
        let h = FakeHost::new();
        h.add(FakeDev {
            addr: "0000:3d:00.0",
            vendor: 0x8086,
            device: 0x4940,
            class: 0x0b4000,
            driver: Some("4xxx"),
            group: Some(20),
            sriov: Some((16, 4)),
            ..Default::default()
        });
        h.add(FakeDev {
            addr: "0000:3d:00.1",
            vendor: 0x8086,
            device: 0x4941,
            class: 0x0b4000,
            driver: Some("4xxxvf"),
            group: Some(21),
            physfn: Some("0000:3d:00.0"),
            ..Default::default()
        });
        let devs = pci::scan(&h.paths());
        let pf = assess("0000:3d:00.0", &devs).unwrap();
        assert_eq!(
            pf.kind,
            DeviceKind::Accelerator(AcceleratorKind::CryptoOffload)
        );
        assert_eq!(pf.verdict, Verdict::Blocked);
        assert!(codes(&pf).contains(&"sriov-pf-active"));
        let vf = assess("0000:3d:00.1", &devs).unwrap();
        assert_ne!(vf.verdict, Verdict::Blocked, "{:?}", vf.findings);
        assert!(codes(&vf).contains(&"sriov-vf"));
    }

    #[test]
    fn vfs_sharing_a_slot_are_assigned_separately() {
        let h = FakeHost::new();
        h.add(FakeDev {
            addr: "0000:01:00.0",
            vendor: 0x8086,
            device: 0x10c9,
            class: 0x020000,
            driver: Some("igb"),
            group: Some(3),
            sriov: Some((7, 2)),
            ..Default::default()
        });
        for (addr, group) in [("0000:01:10.0", 4), ("0000:01:10.2", 5)] {
            h.add(FakeDev {
                addr,
                vendor: 0x8086,
                device: 0x10ca,
                class: 0x020000,
                driver: Some("igbvf"),
                group: Some(group),
                physfn: Some("0000:01:00.0"),
                ..Default::default()
            });
        }
        let a = bind_to_vfio(&h.paths(), "0000:01:10.0").unwrap();
        assert!(a.companions.is_empty(), "{:?}", a.companions);
        assert_eq!(qemu_device_args(&a), vec!["vfio-pci,host=0000:01:10.0"]);
        let ovr = |addr: &str| h.dev_file(addr, "driver_override").unwrap_or_default();
        assert_eq!(ovr("0000:01:10.0"), "vfio-pci");
        assert_ne!(
            ovr("0000:01:10.2"),
            "vfio-pci",
            "the other tenant's VF was taken"
        );
    }

    #[test]
    fn quac100_fpga_and_vgpu_notes() {
        let h = FakeHost::new();
        h.add(FakeDev {
            addr: "0000:81:00.0",
            vendor: 0x1de5,
            device: 0x0100,
            class: 0x108000,
            group: Some(30),
            reset: Some("flr"),
            ..Default::default()
        });
        h.add(FakeDev {
            addr: "0000:82:00.0",
            vendor: 0x10ee,
            device: 0x5020,
            class: 0x058000,
            driver: Some("xclmgmt"),
            group: Some(31),
            ..Default::default()
        });
        h.add(FakeDev {
            addr: "0000:83:00.0",
            vendor: 0x10de,
            device: 0x20b5,
            class: 0x030200,
            driver: Some("nvidia"),
            group: Some(32),
            mdev: &["nvidia-700", "nvidia-701"],
            sriov: Some((16, 0)),
            ..Default::default()
        });
        let devs = pci::scan(&h.paths());
        assert!(codes(&assess("0000:81:00.0", &devs).unwrap()).contains(&"quac100"));
        assert!(codes(&assess("0000:82:00.0", &devs).unwrap()).contains(&"fpga"));
        let a100 = assess("0000:83:00.0", &devs).unwrap();
        let c = codes(&a100);
        assert!(
            c.contains(&"mdev-capable") && c.contains(&"sriov-capable"),
            "{:?}",
            c
        );
        assert_eq!(a100.verdict, Verdict::Ready);
    }

    #[test]
    fn bridges_and_unknown_or_malformed_addresses_rejected() {
        let h = nvidia_workstation();
        let devs = pci::scan(&h.paths());
        assert_eq!(
            assess("0000:00:01.0", &devs).unwrap().verdict,
            Verdict::Blocked
        );
        assert!(assess("0000:09:00.0", &devs).is_err());
        assert!(assess("0000:01:00.0/../../x", &devs).is_err());
        assert!(bind_to_vfio(&h.paths(), "../../../../etc/passwd").is_err());
    }
}
