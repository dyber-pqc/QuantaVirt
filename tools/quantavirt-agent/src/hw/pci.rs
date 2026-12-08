//! PCI device inventory from sysfs, with GPU / accelerator classification.

use serde::Serialize;
use std::fs;
use std::path::Path;

use super::HostPaths;

/// QUAC100 post-quantum crypto accelerator (Dyber, Inc.).
pub const QUAC100_VENDOR: u16 = 0x1de5;
pub const QUAC100_DEVICE: u16 = 0x0100;

const VENDOR_NVIDIA: u16 = 0x10de;
const VENDOR_AMD_ATI: u16 = 0x1002;
const VENDOR_INTEL: u16 = 0x8086;
const VENDOR_XILINX: u16 = 0x10ee;
const VENDOR_ALTERA: u16 = 0x1172;
const VENDOR_HABANA: u16 = 0x1da3;

/// Intel QuickAssist (QAT) physical and virtual functions across generations
/// (DH895x, C62x, C3xxx, 4xxx/401xx/402xx, 420xx).
const INTEL_QAT_DEVICES: &[u16] = &[
    0x0435, 0x0443, 0x37c8, 0x37c9, 0x19e2, 0x19e3, 0x6f54, 0x6f55, 0x18a0, 0x18a1, 0x4940, 0x4941,
    0x4942, 0x4943, 0x4944, 0x4945, 0x4946, 0x4947,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuVendor {
    Nvidia,
    Amd,
    Intel,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AcceleratorKind {
    /// Dyber QUAC100 post-quantum crypto card.
    Quac100,
    /// Crypto / compression offload (Intel QAT, PCI "encryption controller").
    CryptoOffload,
    /// FPGA card (Xilinx/AMD, Altera/Intel).
    Fpga,
    /// PCI class 0x12 "processing accelerator" (NPUs, AI training/inference).
    AiProcessing,
    /// PCI class 0x0b40 co-processor.
    Coprocessor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "type", content = "detail")]
pub enum DeviceKind {
    Gpu(GpuVendor),
    /// HDMI/DP audio function that ships on the same card as a GPU.
    GpuAudio,
    Accelerator(AcceleratorKind),
    Network,
    Storage,
    Usb,
    Bridge,
    Other,
}

impl DeviceKind {
    pub fn is_gpu(self) -> bool {
        matches!(self, DeviceKind::Gpu(_))
    }
    pub fn is_accelerator(self) -> bool {
        matches!(self, DeviceKind::Accelerator(_))
    }
}

/// One PCI function as the host kernel sees it.
#[derive(Debug, Clone, Serialize)]
pub struct PciDevice {
    /// Canonical address, `dddd:bb:ss.f` (lowercase hex).
    pub address: String,
    pub vendor_id: u16,
    pub device_id: u16,
    /// 24-bit class code (class << 16 | subclass << 8 | prog-if).
    pub class: u32,
    pub kind: DeviceKind,
    /// Bound host driver, if any.
    pub driver: Option<String>,
    /// IOMMU group; `None` means the IOMMU is off (no passthrough possible).
    pub iommu_group: Option<u32>,
    pub numa_node: Option<i32>,
    /// This GPU drives the host's boot console.
    pub boot_vga: bool,
    /// Reset methods the kernel can use (`None`: kernel too old to say).
    pub reset_methods: Option<Vec<String>>,
    pub sriov_total_vfs: Option<u32>,
    pub sriov_num_vfs: Option<u32>,
    /// For an SR-IOV virtual function: its physical function.
    pub physfn: Option<String>,
    /// Mediated device (vGPU / SIOV) types the device offers.
    pub mdev_types: Vec<String>,
}

impl PciDevice {
    /// `dddd:bb:ss` — functions sharing this are one physical card slot.
    pub fn slot(&self) -> &str {
        self.address
            .rsplit_once('.')
            .map(|(s, _)| s)
            .unwrap_or(&self.address)
    }
    pub fn function(&self) -> u8 {
        self.address
            .rsplit_once('.')
            .and_then(|(_, f)| f.parse().ok())
            .unwrap_or(0)
    }
    pub fn base_class(&self) -> u8 {
        (self.class >> 16) as u8
    }
    pub fn vendor_name(&self) -> &'static str {
        match self.vendor_id {
            VENDOR_NVIDIA => "NVIDIA",
            VENDOR_AMD_ATI => "AMD",
            VENDOR_INTEL => "Intel",
            VENDOR_XILINX => "Xilinx/AMD",
            VENDOR_ALTERA => "Altera/Intel",
            VENDOR_HABANA => "Habana",
            QUAC100_VENDOR => "Dyber",
            0x15b3 => "Mellanox/NVIDIA",
            0x1af4 => "Red Hat (virtio)",
            0x1b36 => "Red Hat (QEMU)",
            0x1234 => "QEMU",
            _ => "unknown vendor",
        }
    }
}

/// Parse a strict `DDDD:BB:SS.F` PCI address (hex) into its parts.
pub fn parse_address(addr: &str) -> Result<(u16, u8, u8, u8), String> {
    let bad = || format!("invalid PCI address {:?}: expected DDDD:BB:SS.F", addr);
    let b = addr.as_bytes();
    if b.len() != 12 || b[4] != b':' || b[7] != b':' || b[10] != b'.' {
        return Err(bad());
    }
    let hex = |s: &str| {
        if s.bytes().all(|c| c.is_ascii_hexdigit()) {
            u32::from_str_radix(s, 16).map_err(|_| bad())
        } else {
            Err(bad())
        }
    };
    let domain = hex(&addr[0..4])? as u16;
    let bus = hex(&addr[5..7])? as u8;
    let slot = hex(&addr[8..10])?;
    let func = hex(&addr[11..12])?;
    if slot > 0x1f || func > 7 {
        return Err(bad());
    }
    Ok((domain, bus, slot as u8, func as u8))
}

/// Canonical lowercase form of a valid address.
pub fn canonical_address(addr: &str) -> Result<String, String> {
    let (d, b, s, f) = parse_address(addr)?;
    Ok(format!("{:04x}:{:02x}:{:02x}.{:x}", d, b, s, f))
}

/// Classify a function by vendor/device/class.
pub fn classify(vendor: u16, device: u16, class: u32, function: u8) -> DeviceKind {
    let base = (class >> 16) as u8;
    let sub = (class >> 8) as u8;

    if vendor == QUAC100_VENDOR && device == QUAC100_DEVICE {
        return DeviceKind::Accelerator(AcceleratorKind::Quac100);
    }
    if vendor == VENDOR_INTEL && INTEL_QAT_DEVICES.contains(&device) {
        return DeviceKind::Accelerator(AcceleratorKind::CryptoOffload);
    }
    match (base, sub) {
        (0x03, _) => {
            return DeviceKind::Gpu(match vendor {
                VENDOR_NVIDIA => GpuVendor::Nvidia,
                VENDOR_AMD_ATI => GpuVendor::Amd,
                VENDOR_INTEL => GpuVendor::Intel,
                _ => GpuVendor::Other,
            })
        }
        // HD-audio on a discrete GPU card (always a non-zero function).
        (0x04, 0x03) if function != 0 && matches!(vendor, VENDOR_NVIDIA | VENDOR_AMD_ATI) => {
            return DeviceKind::GpuAudio
        }
        (0x06, _) => return DeviceKind::Bridge,
        _ => {}
    }
    if matches!(vendor, VENDOR_XILINX | VENDOR_ALTERA) {
        return DeviceKind::Accelerator(AcceleratorKind::Fpga);
    }
    match (base, sub) {
        (0x12, _) => DeviceKind::Accelerator(AcceleratorKind::AiProcessing),
        (0x0b, 0x40) => DeviceKind::Accelerator(AcceleratorKind::Coprocessor),
        (0x10, _) => DeviceKind::Accelerator(AcceleratorKind::CryptoOffload),
        (0x02, _) => DeviceKind::Network,
        (0x01, _) => DeviceKind::Storage,
        (0x0c, 0x03) => DeviceKind::Usb,
        _ => DeviceKind::Other,
    }
}

/// Name of a sysfs symlink's target (`driver`, `iommu_group`, `physfn`).
/// Fixture trees store that name in a plain file instead of a symlink.
pub(crate) fn link_name(path: &Path) -> Option<String> {
    if let Ok(target) = fs::read_link(path) {
        return target.file_name().map(|s| s.to_string_lossy().into_owned());
    }
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_trim(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn read_hex(path: &Path) -> Option<u32> {
    let s = read_trim(path)?;
    u32::from_str_radix(s.trim_start_matches("0x"), 16).ok()
}

fn read_dec<T: std::str::FromStr>(path: &Path) -> Option<T> {
    read_trim(path)?.parse().ok()
}

/// Read one device directory.
pub fn read_device(dir: &Path) -> Option<PciDevice> {
    let name = super::from_fs_name(&dir.file_name()?.to_string_lossy());
    let address = canonical_address(&name).ok()?;
    let vendor_id = read_hex(&dir.join("vendor"))? as u16;
    let device_id = read_hex(&dir.join("device"))? as u16;
    let class = read_hex(&dir.join("class")).unwrap_or(0);
    let function = parse_address(&address).map(|(_, _, _, f)| f).unwrap_or(0);

    let mdev_types = fs::read_dir(dir.join("mdev_supported_types"))
        .map(|rd| {
            let mut v: Vec<String> = rd
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        })
        .unwrap_or_default();

    Some(PciDevice {
        kind: classify(vendor_id, device_id, class, function),
        address,
        vendor_id,
        device_id,
        class,
        driver: link_name(&dir.join("driver")),
        iommu_group: link_name(&dir.join("iommu_group")).and_then(|g| g.parse().ok()),
        numa_node: read_dec::<i32>(&dir.join("numa_node")).filter(|n| *n >= 0),
        boot_vga: read_trim(&dir.join("boot_vga")).as_deref() == Some("1"),
        reset_methods: read_trim(&dir.join("reset_method"))
            .map(|s| s.split_whitespace().map(str::to_string).collect()),
        sriov_total_vfs: read_dec(&dir.join("sriov_totalvfs")),
        sriov_num_vfs: read_dec(&dir.join("sriov_numvfs")),
        physfn: link_name(&dir.join("physfn")),
        mdev_types,
    })
}

/// All PCI functions on the host, sorted by address. Empty if sysfs is
/// unavailable (non-Linux hosts).
pub fn scan(paths: &HostPaths) -> Vec<PciDevice> {
    let mut devs: Vec<PciDevice> = fs::read_dir(paths.pci_devices())
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| read_device(&e.path()))
                .collect()
        })
        .unwrap_or_default();
    devs.sort_by(|a, b| a.address.cmp(&b.address));
    devs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hw::fixture::{FakeDev, FakeHost};

    #[test]
    fn parse_address_strict() {
        assert_eq!(parse_address("0000:01:00.0").unwrap(), (0, 1, 0, 0));
        assert_eq!(
            parse_address("abcd:FF:1f.7").unwrap(),
            (0xabcd, 0xff, 0x1f, 7)
        );
        for bad in [
            "",
            "01:00.0",
            "0000:01:00.8",
            "0000:01:20.0",
            "0000:01:00.0,x",
            "0000:01:00.0 ",
            "0000/01:00.0",
            "../../../etc",
            "0000:01:0g.0",
            "+000:01:00.0",
        ] {
            assert!(parse_address(bad).is_err(), "{:?} accepted", bad);
        }
        assert_eq!(canonical_address("0000:0A:00.1").unwrap(), "0000:0a:00.1");
    }

    #[test]
    fn classify_gpus_and_accelerators() {
        use AcceleratorKind::*;
        assert_eq!(
            classify(0x10de, 0x2684, 0x030000, 0),
            DeviceKind::Gpu(GpuVendor::Nvidia)
        );
        assert_eq!(
            classify(0x10de, 0x20b5, 0x030200, 0),
            DeviceKind::Gpu(GpuVendor::Nvidia)
        ); // 3D ctrl (A100)
        assert_eq!(
            classify(0x1002, 0x744c, 0x030000, 0),
            DeviceKind::Gpu(GpuVendor::Amd)
        );
        assert_eq!(
            classify(0x1002, 0x740f, 0x038000, 0),
            DeviceKind::Gpu(GpuVendor::Amd)
        ); // MI210
        assert_eq!(
            classify(0x8086, 0xa780, 0x030000, 0),
            DeviceKind::Gpu(GpuVendor::Intel)
        );
        assert_eq!(
            classify(0x1a03, 0x2000, 0x030000, 0),
            DeviceKind::Gpu(GpuVendor::Other)
        ); // ASPEED BMC
        assert_eq!(classify(0x10de, 0x22ba, 0x040300, 1), DeviceKind::GpuAudio);
        assert_eq!(classify(0x8086, 0x7a50, 0x040300, 3), DeviceKind::Other); // chipset audio
        assert_eq!(
            classify(QUAC100_VENDOR, QUAC100_DEVICE, 0x108000, 0),
            DeviceKind::Accelerator(Quac100)
        );
        assert_eq!(
            classify(0x8086, 0x4940, 0x0b4000, 0),
            DeviceKind::Accelerator(CryptoOffload)
        ); // QAT 4xxx
        assert_eq!(
            classify(0x8086, 0x37c9, 0x0b4000, 1),
            DeviceKind::Accelerator(CryptoOffload)
        ); // QAT VF
        assert_eq!(
            classify(0x10ee, 0x5020, 0x058000, 0),
            DeviceKind::Accelerator(Fpga)
        ); // Alveo
        assert_eq!(
            classify(0x1172, 0x0000, 0x120000, 0),
            DeviceKind::Accelerator(Fpga)
        );
        assert_eq!(
            classify(0x1da3, 0x1020, 0x120000, 0),
            DeviceKind::Accelerator(AiProcessing)
        ); // Gaudi2
        assert_eq!(
            classify(0x1e52, 0x0001, 0x0b4000, 0),
            DeviceKind::Accelerator(Coprocessor)
        );
        assert_eq!(
            classify(0x1234, 0x0001, 0x108000, 0),
            DeviceKind::Accelerator(CryptoOffload)
        );
        assert_eq!(classify(0x15b3, 0x101d, 0x020000, 0), DeviceKind::Network);
        assert_eq!(classify(0x8086, 0x1901, 0x060400, 0), DeviceKind::Bridge);
    }

    #[test]
    fn scan_reads_sysfs_attributes() {
        let host = FakeHost::new();
        host.add(FakeDev {
            addr: "0000:01:00.0",
            vendor: 0x10de,
            device: 0x2684,
            class: 0x030000,
            driver: Some("nvidia"),
            group: Some(14),
            numa: Some(1),
            boot_vga: true,
            reset: Some("flr bus"),
            mdev: &["nvidia-550", "nvidia-551"],
            ..FakeDev::default()
        });
        host.add(FakeDev {
            addr: "0000:00:02.0",
            vendor: 0x8086,
            device: 0xa780,
            class: 0x030000,
            ..FakeDev::default()
        });
        let devs = scan(&host.paths());
        assert_eq!(devs.len(), 2);
        assert_eq!(devs[0].address, "0000:00:02.0"); // sorted
        let gpu = &devs[1];
        assert_eq!(gpu.kind, DeviceKind::Gpu(GpuVendor::Nvidia));
        assert_eq!(gpu.driver.as_deref(), Some("nvidia"));
        assert_eq!(gpu.iommu_group, Some(14));
        assert_eq!(gpu.numa_node, Some(1));
        assert!(gpu.boot_vga);
        assert_eq!(
            gpu.reset_methods.as_deref(),
            Some(&["flr".to_string(), "bus".to_string()][..])
        );
        assert_eq!(gpu.mdev_types, vec!["nvidia-550", "nvidia-551"]);
        assert_eq!(gpu.slot(), "0000:01:00");
        assert_eq!(devs[0].iommu_group, None);
        assert_eq!(devs[0].driver, None);
    }

    #[test]
    fn scan_without_sysfs_is_empty() {
        let host = FakeHost::new();
        assert!(scan(&host.paths()).is_empty());
    }
}
