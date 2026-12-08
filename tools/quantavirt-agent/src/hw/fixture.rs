//! Fake sysfs/procfs trees for hardware tests.
//!
//! Real sysfs uses symlinks for `driver`, `iommu_group` and `physfn`; the
//! fixtures write the link target's name into a plain file instead (see
//! `pci::link_name`), so the tests also run where symlinks need privileges.

use std::fs;
use std::path::{Path, PathBuf};

use super::HostPaths;

pub(crate) struct FakeHost {
    pub root: PathBuf,
}

#[derive(Default)]
pub(crate) struct FakeDev {
    pub addr: &'static str,
    pub vendor: u16,
    pub device: u16,
    pub class: u32,
    pub driver: Option<&'static str>,
    pub group: Option<u32>,
    pub numa: Option<i32>,
    pub boot_vga: bool,
    pub reset: Option<&'static str>,
    pub sriov: Option<(u32, u32)>,
    pub physfn: Option<&'static str>,
    pub mdev: &'static [&'static str],
}

impl FakeHost {
    pub fn new() -> Self {
        let root = std::env::temp_dir().join(format!("qv-hw-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    pub fn paths(&self) -> HostPaths {
        HostPaths::under(&self.root)
    }

    pub fn write(&self, rel: &str, content: &str) {
        let p = self.root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    pub fn read(&self, rel: &str) -> Option<String> {
        fs::read_to_string(self.root.join(rel)).ok()
    }

    pub fn exists(&self, rel: &str) -> bool {
        self.root.join(rel).exists()
    }

    pub fn dev_dir(&self, addr: &str) -> PathBuf {
        self.paths().pci_device(addr)
    }

    /// Contents of one attribute file of a device.
    pub fn dev_file(&self, addr: &str, name: &str) -> Option<String> {
        fs::read_to_string(self.dev_dir(addr).join(name)).ok()
    }

    pub fn add(&self, d: FakeDev) {
        let dir = self.dev_dir(d.addr);
        fs::create_dir_all(&dir).unwrap();
        let w = |name: &str, v: String| fs::write(dir.join(name), v + "\n").unwrap();
        w("vendor", format!("0x{:04x}", d.vendor));
        w("device", format!("0x{:04x}", d.device));
        w("class", format!("0x{:06x}", d.class));
        w("numa_node", d.numa.unwrap_or(-1).to_string());
        w("driver_override", "(null)".to_string());
        if let Some(drv) = d.driver {
            w("driver", drv.to_string());
            self.write(&format!("sys/bus/pci/drivers/{}/unbind", drv), "");
        }
        if let Some(g) = d.group {
            w("iommu_group", g.to_string());
            fs::create_dir_all(self.root.join(format!("sys/kernel/iommu_groups/{}", g))).unwrap();
        }
        if d.boot_vga {
            w("boot_vga", "1".to_string());
        } else if (d.class >> 16) == 0x03 {
            w("boot_vga", "0".to_string());
        }
        if let Some(r) = d.reset {
            w("reset_method", r.to_string());
        }
        if let Some((total, num)) = d.sriov {
            w("sriov_totalvfs", total.to_string());
            w("sriov_numvfs", num.to_string());
        }
        if let Some(pf) = d.physfn {
            w("physfn", pf.to_string());
        }
        for t in d.mdev {
            fs::create_dir_all(dir.join("mdev_supported_types").join(t)).unwrap();
        }
        self.write("sys/bus/pci/drivers/vfio-pci/new_id", "");
        self.write("sys/bus/pci/drivers_probe", "");
    }

    /// Simulate the kernel binding a device to a driver (after drivers_probe).
    pub fn bind(&self, addr: &str, driver: &str) {
        fs::write(self.dev_dir(addr).join("driver"), format!("{}\n", driver)).unwrap();
    }

    #[allow(dead_code)]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl Drop for FakeHost {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
