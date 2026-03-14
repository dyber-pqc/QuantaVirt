// ===========================================================================
// QuantaVirt Host Agent — NVMe-oF Target
// File: tools/quantavirt-agent/src/san/nvmeof_target.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// NVMe over Fabrics (NVMe-oF) target for high-performance SAN volume
// presentation. Implements NVMe-oF/TCP transport (NVMe/TCP, port 4420)
// as the high-performance alternative to iSCSI.

use std::collections::HashMap;
use std::sync::Mutex;

/// NVMe-oF transport type.
#[derive(Debug, Clone, PartialEq)]
pub enum NvmeofTransport {
    /// NVMe over TCP (RFC 9460)
    Tcp,
    /// NVMe over RDMA (RoCE v2)
    Rdma,
}

/// NVMe Admin command opcodes.
#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum AdminOpcode {
    Identify = 0x06,
    GetLogPage = 0x02,
    SetFeatures = 0x09,
    GetFeatures = 0x0A,
    AsyncEventRequest = 0x0C,
    KeepAlive = 0x18,
    FabricConnect = 0x7F,
}

/// NVMe I/O command opcodes.
#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum IoOpcode {
    Read = 0x02,
    Write = 0x01,
    Flush = 0x00,
    WriteZeroes = 0x08,
    DatasetManagement = 0x09,
}

/// NVMe-oF subsystem qualified name (NQN).
const SUBSYS_NQN_PREFIX: &str = "nqn.2024-01.org.dyber.quantasan";

/// NVMe-oF controller state.
#[derive(Debug, Clone, PartialEq)]
pub enum ControllerState {
    /// No connection
    Disconnected,
    /// Fabric connect in progress
    Connecting,
    /// Admin queue established, I/O ready
    Live,
    /// Controller shutting down
    ShuttingDown,
}

/// NVMe namespace representing a SAN volume.
#[derive(Debug, Clone)]
pub struct NvmeNamespace {
    /// Namespace ID (1-based)
    pub nsid: u32,
    /// Volume ID this namespace maps to
    pub volume_id: String,
    /// Namespace size in logical blocks
    pub size_blocks: u64,
    /// Logical block size (default: 4096)
    pub block_size: u32,
    /// Namespace is active and visible to host
    pub active: bool,
}

impl NvmeNamespace {
    /// Create a new namespace for a SAN volume.
    pub fn new(nsid: u32, volume_id: &str, size_bytes: u64, block_size: u32) -> Self {
        Self {
            nsid,
            volume_id: volume_id.to_string(),
            size_blocks: size_bytes / block_size as u64,
            block_size,
            active: true,
        }
    }

    /// Total size in bytes.
    pub fn size_bytes(&self) -> u64 {
        self.size_blocks * self.block_size as u64
    }
}

/// NVMe-oF controller (one per host connection).
#[derive(Debug, Clone)]
pub struct NvmeofController {
    /// Controller ID
    pub cntlid: u16,
    /// Connected host NQN
    pub host_nqn: String,
    /// Controller state
    pub state: ControllerState,
    /// Admin queue depth
    pub admin_qsize: u16,
    /// I/O queue depth
    pub io_qsize: u16,
    /// Number of I/O queues
    pub num_io_queues: u16,
    /// Keep-alive timeout (ms)
    pub keep_alive_ms: u32,
    /// Commands completed
    pub commands_completed: u64,
}

/// NVMe-oF subsystem managing namespaces and controllers.
#[derive(Debug, Clone)]
pub struct NvmeofSubsystem {
    /// Subsystem NQN
    pub nqn: String,
    /// Namespaces
    pub namespaces: Vec<NvmeNamespace>,
    /// Allow any host to connect
    pub allow_any_host: bool,
    /// Allowed host NQNs (when allow_any_host is false)
    pub allowed_hosts: Vec<String>,
}

impl NvmeofSubsystem {
    /// Create a subsystem with the standard NQN prefix.
    pub fn new(suffix: &str) -> Self {
        Self {
            nqn: format!("{}:{}", SUBSYS_NQN_PREFIX, suffix),
            namespaces: Vec::new(),
            allow_any_host: false,
            allowed_hosts: Vec::new(),
        }
    }

    /// Add a namespace.
    pub fn add_namespace(&mut self, ns: NvmeNamespace) {
        self.namespaces.push(ns);
    }

    /// Remove a namespace by NSID.
    pub fn remove_namespace(&mut self, nsid: u32) -> bool {
        let before = self.namespaces.len();
        self.namespaces.retain(|ns| ns.nsid != nsid);
        self.namespaces.len() < before
    }

    /// Check if a host NQN is allowed to connect.
    pub fn is_host_allowed(&self, host_nqn: &str) -> bool {
        self.allow_any_host || self.allowed_hosts.iter().any(|h| h == host_nqn)
    }
}

/// NVMe-oF target manager — manages subsystems, controllers, and listeners.
pub struct NvmeofTargetManager {
    /// TCP listen port (default: 4420)
    pub port: u16,
    /// Transport type
    pub transport: NvmeofTransport,
    /// Subsystems keyed by NQN
    subsystems: Mutex<HashMap<String, NvmeofSubsystem>>,
    /// Active controllers keyed by cntlid
    controllers: Mutex<HashMap<u16, NvmeofController>>,
    /// Next controller ID
    next_cntlid: Mutex<u16>,
}

impl NvmeofTargetManager {
    /// Create a new NVMe-oF target manager.
    pub fn new(port: u16, transport: NvmeofTransport) -> Self {
        Self {
            port,
            transport,
            subsystems: Mutex::new(HashMap::new()),
            controllers: Mutex::new(HashMap::new()),
            next_cntlid: Mutex::new(1),
        }
    }

    /// Create with default TCP settings (port 4420).
    pub fn tcp_default() -> Self {
        Self::new(4420, NvmeofTransport::Tcp)
    }

    /// Add a subsystem.
    pub fn add_subsystem(&self, subsys: NvmeofSubsystem) {
        let nqn = subsys.nqn.clone();
        let mut subsystems = self.subsystems.lock().unwrap();
        subsystems.insert(nqn, subsys);
    }

    /// Remove a subsystem (fails if active controllers exist).
    pub fn remove_subsystem(&self, nqn: &str) -> Result<(), String> {
        let controllers = self.controllers.lock().unwrap();
        let has_active = controllers
            .values()
            .any(|c| c.state == ControllerState::Live);
        drop(controllers);

        if has_active {
            return Err("Cannot remove subsystem with active controllers".to_string());
        }

        let mut subsystems = self.subsystems.lock().unwrap();
        subsystems.remove(nqn);
        Ok(())
    }

    /// Handle a Fabric Connect request.
    pub fn connect(
        &self,
        host_nqn: &str,
        subsys_nqn: &str,
    ) -> Result<u16, String> {
        let subsystems = self.subsystems.lock().unwrap();
        let subsys = subsystems
            .get(subsys_nqn)
            .ok_or_else(|| format!("Unknown subsystem: {}", subsys_nqn))?;

        if !subsys.is_host_allowed(host_nqn) {
            return Err(format!("Host {} not allowed", host_nqn));
        }
        drop(subsystems);

        let mut next_id = self.next_cntlid.lock().unwrap();
        let cntlid = *next_id;
        *next_id += 1;
        drop(next_id);

        let controller = NvmeofController {
            cntlid,
            host_nqn: host_nqn.to_string(),
            state: ControllerState::Live,
            admin_qsize: 32,
            io_qsize: 128,
            num_io_queues: 4,
            keep_alive_ms: 120_000,
            commands_completed: 0,
        };

        let mut controllers = self.controllers.lock().unwrap();
        controllers.insert(cntlid, controller);

        Ok(cntlid)
    }

    /// Disconnect a controller.
    pub fn disconnect(&self, cntlid: u16) -> Result<(), String> {
        let mut controllers = self.controllers.lock().unwrap();
        if let Some(ctrl) = controllers.get_mut(&cntlid) {
            ctrl.state = ControllerState::Disconnected;
            controllers.remove(&cntlid);
            Ok(())
        } else {
            Err(format!("Unknown controller: {}", cntlid))
        }
    }

    /// List subsystem NQNs (discovery).
    pub fn discovery(&self) -> Vec<String> {
        let subsystems = self.subsystems.lock().unwrap();
        subsystems.keys().cloned().collect()
    }

    /// Get active controller count.
    pub fn active_controllers(&self) -> usize {
        let controllers = self.controllers.lock().unwrap();
        controllers
            .values()
            .filter(|c| c.state == ControllerState::Live)
            .count()
    }

    /// Get subsystem count.
    pub fn subsystem_count(&self) -> usize {
        let subsystems = self.subsystems.lock().unwrap();
        subsystems.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_creation() {
        let ns = NvmeNamespace::new(1, "vol-001", 1024 * 1024 * 1024, 4096); // 1GB
        assert_eq!(ns.nsid, 1);
        assert_eq!(ns.size_blocks, 262144); // 1GB / 4096
        assert_eq!(ns.size_bytes(), 1024 * 1024 * 1024);
        assert!(ns.active);
    }

    #[test]
    fn subsystem_nqn_format() {
        let subsys = NvmeofSubsystem::new("pool-default:vol-data");
        assert!(subsys.nqn.starts_with("nqn.2024-01.org.dyber.quantasan:"));
        assert!(subsys.nqn.contains("pool-default:vol-data"));
    }

    #[test]
    fn subsystem_host_access() {
        let mut subsys = NvmeofSubsystem::new("test");
        assert!(!subsys.is_host_allowed("host-1"));

        subsys.allowed_hosts.push("host-1".to_string());
        assert!(subsys.is_host_allowed("host-1"));
        assert!(!subsys.is_host_allowed("host-2"));

        subsys.allow_any_host = true;
        assert!(subsys.is_host_allowed("any-host"));
    }

    #[test]
    fn subsystem_namespace_management() {
        let mut subsys = NvmeofSubsystem::new("test");
        subsys.add_namespace(NvmeNamespace::new(1, "vol-1", 1_000_000, 4096));
        subsys.add_namespace(NvmeNamespace::new(2, "vol-2", 2_000_000, 4096));
        assert_eq!(subsys.namespaces.len(), 2);

        assert!(subsys.remove_namespace(1));
        assert_eq!(subsys.namespaces.len(), 1);
        assert_eq!(subsys.namespaces[0].nsid, 2);

        assert!(!subsys.remove_namespace(99)); // non-existent
    }

    #[test]
    fn target_connect_disconnect() {
        let mgr = NvmeofTargetManager::tcp_default();
        assert_eq!(mgr.port, 4420);

        let mut subsys = NvmeofSubsystem::new("test-subsys");
        subsys.allow_any_host = true;
        subsys.add_namespace(NvmeNamespace::new(1, "vol-1", 1_000_000, 4096));
        mgr.add_subsystem(subsys);

        assert_eq!(mgr.subsystem_count(), 1);

        // Connect
        let cntlid = mgr.connect("host-nqn-1", &format!("{}:test-subsys", SUBSYS_NQN_PREFIX)).unwrap();
        assert_eq!(mgr.active_controllers(), 1);

        // Disconnect
        mgr.disconnect(cntlid).unwrap();
        assert_eq!(mgr.active_controllers(), 0);
    }

    #[test]
    fn target_rejects_unauthorized_host() {
        let mgr = NvmeofTargetManager::tcp_default();
        let subsys = NvmeofSubsystem::new("restricted");
        mgr.add_subsystem(subsys);

        let result = mgr.connect("host-1", &format!("{}:restricted", SUBSYS_NQN_PREFIX));
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("not allowed"));
    }

    #[test]
    fn target_discovery() {
        let mgr = NvmeofTargetManager::tcp_default();
        mgr.add_subsystem(NvmeofSubsystem::new("sub1"));
        mgr.add_subsystem(NvmeofSubsystem::new("sub2"));

        let discovered = mgr.discovery();
        assert_eq!(discovered.len(), 2);
    }

    #[test]
    fn target_remove_subsystem() {
        let mgr = NvmeofTargetManager::tcp_default();
        let nqn = format!("{}:removable", SUBSYS_NQN_PREFIX);
        mgr.add_subsystem(NvmeofSubsystem::new("removable"));

        assert_eq!(mgr.subsystem_count(), 1);
        mgr.remove_subsystem(&nqn).unwrap();
        assert_eq!(mgr.subsystem_count(), 0);
    }
}
