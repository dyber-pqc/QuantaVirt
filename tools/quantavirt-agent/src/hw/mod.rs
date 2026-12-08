//! Host hardware discovery and compatibility checks.
//!
//! Answers "can this host run QuantaVirt VMs well, and which GPUs and
//! accelerator cards can be handed to a guest?" It covers CPU
//! virtualization, KVM, IOMMU, RAM, hugepages, NUMA, ECC, GPUs (NVIDIA, AMD,
//! Intel, others) and accelerators (the QUAC100 PQC card, crypto offload such
//! as Intel QAT, FPGAs, AI/NPU processing accelerators, co-processors).
//!
//! Everything reads Linux sysfs/procfs through a [`HostPaths`] root rather
//! than hard-coded paths, so the same code runs on the live host and against
//! fixture trees in the tests, which simulate hosts we do not have in CI
//! (multi-GPU workstations, QAT servers, FPGA cards, broken IOMMU groups…).

pub mod compat;
pub mod passthrough;
pub mod pci;

#[cfg(test)]
pub(crate) mod fixture;

use std::path::{Path, PathBuf};

/// Where to find the kernel's views of the hardware.
#[derive(Debug, Clone)]
pub struct HostPaths {
    /// sysfs mount (normally `/sys`).
    pub sys: PathBuf,
    /// procfs mount (normally `/proc`).
    pub proc_: PathBuf,
    /// devtmpfs mount (normally `/dev`).
    pub dev: PathBuf,
}

impl HostPaths {
    /// The running system.
    pub fn system() -> Self {
        Self::under(Path::new("/"))
    }

    /// A tree laid out like `/` (used for fixtures and `--hw-root`).
    pub fn under(root: &Path) -> Self {
        Self {
            sys: root.join("sys"),
            proc_: root.join("proc"),
            dev: root.join("dev"),
        }
    }

    /// `/sys/bus/pci/devices`
    pub fn pci_devices(&self) -> PathBuf {
        self.sys.join("bus/pci/devices")
    }

    /// sysfs directory of one PCI function (`/sys/bus/pci/devices/<addr>`).
    pub fn pci_device(&self, address: &str) -> PathBuf {
        self.pci_devices().join(fs_name(address))
    }

    /// `/sys/bus/pci/drivers`
    pub fn pci_drivers(&self) -> PathBuf {
        self.sys.join("bus/pci/drivers")
    }
}

/// File name used for a PCI address. Windows cannot have `:` in file names,
/// so fixture trees in Windows test builds store `0000_01_00.0` instead;
/// everywhere else (including every real sysfs) this is the identity.
#[cfg(all(test, windows))]
pub(crate) fn fs_name(address: &str) -> String {
    address.replace(':', "_")
}
#[cfg(not(all(test, windows)))]
pub(crate) fn fs_name(address: &str) -> String {
    address.to_string()
}

/// Inverse of [`fs_name`].
#[cfg(all(test, windows))]
pub(crate) fn from_fs_name(name: &str) -> String {
    name.replace('_', ":")
}
#[cfg(not(all(test, windows)))]
pub(crate) fn from_fs_name(name: &str) -> String {
    name.to_string()
}
