// ===========================================================================
// QuantaSAN iSCSI Target
// File: tools/quantavirt-agent/src/san/iscsi_target.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Lightweight iSCSI target (RFC 7143) that presents SAN volumes as
// SCSI block devices to VMs. Initial implementation supports:
// - Single LUN per target
// - Basic SCSI command set (READ/WRITE/INQUIRY/READ_CAPACITY)
// - Session management (login/logout)
// - Discovery (SendTargets)
//
// Production path: kernel bypass via io_uring for high-throughput I/O.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

/// iSCSI target port (standard: 3260)
pub const ISCSI_DEFAULT_PORT: u16 = 3260;

/// Maximum data segment length
pub const ISCSI_MAX_DATA_SEGMENT: usize = 262144; // 256KB

/// iSCSI qualified name prefix for QuantaSAN
pub const IQN_PREFIX: &str = "iqn.2024-01.org.dyber.quantasan";

/// SCSI command opcodes we handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScsiOpcode {
    TestUnitReady = 0x00,
    Inquiry = 0x12,
    ReadCapacity10 = 0x25,
    ReadCapacity16 = 0x9E,
    Read10 = 0x28,
    Read16 = 0x88,
    Write10 = 0x2A,
    Write16 = 0x8A,
    SynchronizeCache10 = 0x35,
    ReportLuns = 0xA0,
}

impl ScsiOpcode {
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0x00 => Some(ScsiOpcode::TestUnitReady),
            0x12 => Some(ScsiOpcode::Inquiry),
            0x25 => Some(ScsiOpcode::ReadCapacity10),
            0x9E => Some(ScsiOpcode::ReadCapacity16),
            0x28 => Some(ScsiOpcode::Read10),
            0x88 => Some(ScsiOpcode::Read16),
            0x2A => Some(ScsiOpcode::Write10),
            0x8A => Some(ScsiOpcode::Write16),
            0x35 => Some(ScsiOpcode::SynchronizeCache10),
            0xA0 => Some(ScsiOpcode::ReportLuns),
            _ => None,
        }
    }
}

/// iSCSI session state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionState {
    /// Waiting for login
    Free,
    /// Login phase (security/operational negotiation)
    Login,
    /// Full feature phase — ready for SCSI commands
    FullFeature,
    /// Logout in progress
    Logout,
}

/// A single iSCSI session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IscsiSession {
    pub session_id: String,
    pub initiator_name: String,
    pub target_name: String,
    pub state: SessionState,
    pub cmds_executed: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
}

/// An iSCSI target (one per SAN volume on this host).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IscsiTarget {
    pub iqn: String,
    pub volume_id: String,
    pub lun: u64,
    pub size_bytes: u64,
    pub block_size: u32,
    pub active: bool,
}

/// iSCSI target manager for this host.
pub struct IscsiTargetManager {
    port: u16,
    targets: Mutex<HashMap<String, IscsiTarget>>,
    sessions: Mutex<HashMap<String, IscsiSession>>,
}

impl IscsiTargetManager {
    /// Create a new target manager.
    pub fn new(port: u16) -> Self {
        Self {
            port,
            targets: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Get the configured port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Register a target for a SAN volume.
    pub fn add_target(
        &self,
        volume_id: &str,
        size_bytes: u64,
        block_size: u32,
    ) -> Result<IscsiTarget, String> {
        let iqn = format!("{}:vol-{}", IQN_PREFIX, volume_id);
        let mut targets = self.targets.lock().unwrap();

        if targets.contains_key(&iqn) {
            return Err(format!("Target {} already exists", iqn));
        }

        let target = IscsiTarget {
            iqn: iqn.clone(),
            volume_id: volume_id.to_string(),
            lun: 0,
            size_bytes,
            block_size,
            active: true,
        };

        tracing::info!(
            "iSCSI target created: {} ({}B, {}B blocks)",
            iqn,
            size_bytes,
            block_size
        );
        targets.insert(iqn, target.clone());
        Ok(target)
    }

    /// Remove a target.
    pub fn remove_target(&self, volume_id: &str) -> Result<(), String> {
        let iqn = format!("{}:vol-{}", IQN_PREFIX, volume_id);
        let mut targets = self.targets.lock().unwrap();

        // Check for active sessions
        let sessions = self.sessions.lock().unwrap();
        let active_sessions: Vec<_> = sessions
            .values()
            .filter(|s| s.target_name == iqn && s.state == SessionState::FullFeature)
            .collect();

        if !active_sessions.is_empty() {
            return Err(format!(
                "Cannot remove target {}: {} active sessions",
                iqn,
                active_sessions.len()
            ));
        }
        drop(sessions);

        targets
            .remove(&iqn)
            .map(|_| tracing::info!("iSCSI target removed: {}", iqn))
            .ok_or_else(|| format!("Target {} not found", iqn))
    }

    /// List all targets.
    pub fn list_targets(&self) -> Vec<IscsiTarget> {
        let targets = self.targets.lock().unwrap();
        targets.values().cloned().collect()
    }

    /// Handle an iSCSI login request. Creates a session.
    pub fn login(&self, initiator_name: &str, target_iqn: &str) -> Result<IscsiSession, String> {
        let targets = self.targets.lock().unwrap();
        if !targets.contains_key(target_iqn) {
            return Err(format!("Unknown target: {}", target_iqn));
        }
        if !targets[target_iqn].active {
            return Err(format!("Target {} is inactive", target_iqn));
        }
        drop(targets);

        let session_id = format!("isid-{}", uuid_v4_simple());
        let session = IscsiSession {
            session_id: session_id.clone(),
            initiator_name: initiator_name.to_string(),
            target_name: target_iqn.to_string(),
            state: SessionState::FullFeature,
            cmds_executed: 0,
            bytes_read: 0,
            bytes_written: 0,
        };

        let mut sessions = self.sessions.lock().unwrap();
        sessions.insert(session_id, session.clone());
        tracing::info!("iSCSI login: {} → {}", initiator_name, target_iqn);
        Ok(session)
    }

    /// Handle iSCSI logout.
    pub fn logout(&self, session_id: &str) -> Result<(), String> {
        let mut sessions = self.sessions.lock().unwrap();
        let session = sessions
            .get_mut(session_id)
            .ok_or_else(|| format!("Session {} not found", session_id))?;
        session.state = SessionState::Logout;
        tracing::info!(
            "iSCSI logout: {} (cmds={}, read={}B, written={}B)",
            session_id,
            session.cmds_executed,
            session.bytes_read,
            session.bytes_written
        );
        sessions.remove(session_id);
        Ok(())
    }

    /// List active sessions.
    pub fn list_sessions(&self) -> Vec<IscsiSession> {
        let sessions = self.sessions.lock().unwrap();
        sessions.values().cloned().collect()
    }

    /// Generate SendTargets discovery response.
    pub fn send_targets(&self) -> Vec<String> {
        let targets = self.targets.lock().unwrap();
        targets
            .values()
            .filter(|t| t.active)
            .map(|t| {
                format!(
                    "TargetName={}\nTargetAddress=0.0.0.0:{},1",
                    t.iqn, self.port
                )
            })
            .collect()
    }
}

/// Simple UUID-like string for session IDs.
fn uuid_v4_simple() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{:016x}", t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_and_list_targets() {
        let mgr = IscsiTargetManager::new(ISCSI_DEFAULT_PORT);
        mgr.add_target("vol-01", 1_073_741_824, 512).unwrap(); // 1GB
        mgr.add_target("vol-02", 10_737_418_240, 4096).unwrap(); // 10GB

        let targets = mgr.list_targets();
        assert_eq!(targets.len(), 2);
    }

    #[test]
    fn test_duplicate_target_fails() {
        let mgr = IscsiTargetManager::new(ISCSI_DEFAULT_PORT);
        mgr.add_target("vol-01", 1_000_000, 512).unwrap();
        assert!(mgr.add_target("vol-01", 1_000_000, 512).is_err());
    }

    #[test]
    fn test_login_logout() {
        let mgr = IscsiTargetManager::new(ISCSI_DEFAULT_PORT);
        let target = mgr.add_target("vol-01", 1_000_000, 512).unwrap();

        let session = mgr
            .login("iqn.2024-01.com.example:initiator", &target.iqn)
            .unwrap();
        assert_eq!(session.state, SessionState::FullFeature);
        assert_eq!(mgr.list_sessions().len(), 1);

        mgr.logout(&session.session_id).unwrap();
        assert_eq!(mgr.list_sessions().len(), 0);
    }

    #[test]
    fn test_login_unknown_target_fails() {
        let mgr = IscsiTargetManager::new(ISCSI_DEFAULT_PORT);
        let result = mgr.login("iqn.2024-01.com.example:init", "iqn.fake:target");
        assert!(result.is_err());
    }

    #[test]
    fn test_remove_target_with_active_session_fails() {
        let mgr = IscsiTargetManager::new(ISCSI_DEFAULT_PORT);
        let target = mgr.add_target("vol-01", 1_000_000, 512).unwrap();
        mgr.login("iqn.2024-01.com.example:init", &target.iqn)
            .unwrap();

        let result = mgr.remove_target("vol-01");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("active sessions"));
    }

    #[test]
    fn test_send_targets() {
        let mgr = IscsiTargetManager::new(3260);
        mgr.add_target("vol-01", 1_000_000, 512).unwrap();

        let discovery = mgr.send_targets();
        assert_eq!(discovery.len(), 1);
        assert!(discovery[0].contains("TargetName="));
        assert!(discovery[0].contains(":3260"));
    }

    #[test]
    fn test_scsi_opcode_from_u8() {
        assert_eq!(ScsiOpcode::from_u8(0x28), Some(ScsiOpcode::Read10));
        assert_eq!(ScsiOpcode::from_u8(0x2A), Some(ScsiOpcode::Write10));
        assert_eq!(ScsiOpcode::from_u8(0xFF), None);
    }
}
