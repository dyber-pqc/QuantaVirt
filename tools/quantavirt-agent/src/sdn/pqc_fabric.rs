// ===========================================================================
// QuantaNet PQC Fabric — Encrypted Overlay Tunnels
// File: tools/quantavirt-agent/src/sdn/pqc_fabric.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Post-quantum encrypted tunnel mesh between hosts. Extends the pattern
// from devices/network/backends/pqc_tunnel.c:
// - ML-KEM-768 key encapsulation for session setup
// - AES-256-GCM for data plane encryption
// - Key rotation every 1M packets (or configurable interval)
// - Per-tunnel session state tracking
// - QUAC100 hardware acceleration when available

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

/// Key rotation interval in packets.
pub const KEY_ROTATION_PACKETS: u64 = 1_000_000;

/// PQC tunnel session state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TunnelState {
    /// Session not established
    Disconnected,
    /// ML-KEM key exchange in progress
    Handshaking,
    /// Session active, encrypted traffic flowing
    Established,
    /// Key rotation in progress (traffic still flows with old key)
    Rekeying,
    /// Session failed
    Failed,
}

/// PQC KEM algorithm selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PqcKem {
    /// ML-KEM-768 (NIST Level 3, default)
    MlKem768,
    /// ML-KEM-1024 (NIST Level 5)
    MlKem1024,
}

/// PQC tunnel session between two hosts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelSession {
    pub session_id: String,
    pub local_host: String,
    pub remote_host: String,
    pub remote_ip: String,
    pub state: TunnelState,
    pub kem: PqcKem,
    /// Packets encrypted in current key epoch
    pub packets_in_epoch: u64,
    /// Total packets sent
    pub total_packets: u64,
    /// Total bytes encrypted
    pub total_bytes: u64,
    /// Number of key rotations performed
    pub key_rotations: u64,
}

/// PQC fabric managing encrypted tunnel mesh.
pub struct PqcFabric {
    local_host: String,
    kem: PqcKem,
    sessions: Mutex<HashMap<String, TunnelSession>>,
    key_rotation_interval: u64,
}

impl PqcFabric {
    /// Create a new PQC fabric for this host.
    pub fn new(local_host: &str, kem: PqcKem) -> Self {
        Self {
            local_host: local_host.to_string(),
            kem,
            sessions: Mutex::new(HashMap::new()),
            key_rotation_interval: KEY_ROTATION_PACKETS,
        }
    }

    /// Set custom key rotation interval.
    pub fn set_key_rotation_interval(&mut self, packets: u64) {
        self.key_rotation_interval = packets;
    }

    /// Initiate a tunnel to a remote host.
    pub fn connect(&self, remote_host: &str, remote_ip: &str) -> String {
        let session_id = format!("{}-to-{}", self.local_host, remote_host);
        let session = TunnelSession {
            session_id: session_id.clone(),
            local_host: self.local_host.clone(),
            remote_host: remote_host.to_string(),
            remote_ip: remote_ip.to_string(),
            state: TunnelState::Handshaking,
            kem: self.kem,
            packets_in_epoch: 0,
            total_packets: 0,
            total_bytes: 0,
            key_rotations: 0,
        };

        let mut sessions = self.sessions.lock().unwrap();
        sessions.insert(session_id.clone(), session);
        tracing::info!(
            "PQC tunnel handshake initiated: {} → {}",
            self.local_host,
            remote_host
        );
        session_id
    }

    /// Complete handshake (called after ML-KEM exchange succeeds).
    pub fn handshake_complete(&self, session_id: &str) -> Result<(), String> {
        let mut sessions = self.sessions.lock().unwrap();
        let session = sessions
            .get_mut(session_id)
            .ok_or_else(|| format!("Session '{}' not found", session_id))?;

        if session.state != TunnelState::Handshaking {
            return Err(format!("Session '{}' not in handshaking state", session_id));
        }

        session.state = TunnelState::Established;
        tracing::info!("PQC tunnel established: {} ({:?})", session_id, session.kem);
        Ok(())
    }

    /// Record an encrypted packet sent through a tunnel.
    /// Triggers key rotation when the threshold is reached.
    pub fn record_packet(&self, session_id: &str, bytes: u64) -> Result<bool, String> {
        let mut sessions = self.sessions.lock().unwrap();
        let session = sessions
            .get_mut(session_id)
            .ok_or_else(|| format!("Session '{}' not found", session_id))?;

        if session.state != TunnelState::Established && session.state != TunnelState::Rekeying {
            return Err(format!("Session '{}' not established", session_id));
        }

        session.packets_in_epoch += 1;
        session.total_packets += 1;
        session.total_bytes += bytes;

        // Check if key rotation is needed
        if session.packets_in_epoch >= self.key_rotation_interval {
            session.state = TunnelState::Rekeying;
            tracing::info!(
                "PQC tunnel key rotation triggered: {} (epoch {} packets)",
                session_id,
                session.packets_in_epoch
            );
            return Ok(true); // Needs rekey
        }
        Ok(false)
    }

    /// Complete key rotation.
    pub fn rekey_complete(&self, session_id: &str) -> Result<(), String> {
        let mut sessions = self.sessions.lock().unwrap();
        let session = sessions
            .get_mut(session_id)
            .ok_or_else(|| format!("Session '{}' not found", session_id))?;

        session.state = TunnelState::Established;
        session.packets_in_epoch = 0;
        session.key_rotations += 1;
        tracing::info!(
            "PQC tunnel rekeyed: {} (rotation #{})",
            session_id,
            session.key_rotations
        );
        Ok(())
    }

    /// Disconnect a tunnel.
    pub fn disconnect(&self, session_id: &str) -> Result<(), String> {
        let mut sessions = self.sessions.lock().unwrap();
        let session = sessions
            .get_mut(session_id)
            .ok_or_else(|| format!("Session '{}' not found", session_id))?;
        session.state = TunnelState::Disconnected;
        tracing::info!("PQC tunnel disconnected: {}", session_id);
        Ok(())
    }

    /// Get a session's status.
    pub fn get_session(&self, session_id: &str) -> Option<TunnelSession> {
        let sessions = self.sessions.lock().unwrap();
        sessions.get(session_id).cloned()
    }

    /// List all tunnel sessions.
    pub fn list_sessions(&self) -> Vec<TunnelSession> {
        let sessions = self.sessions.lock().unwrap();
        sessions.values().cloned().collect()
    }

    /// Get count of established tunnels.
    pub fn established_count(&self) -> usize {
        let sessions = self.sessions.lock().unwrap();
        sessions
            .values()
            .filter(|s| s.state == TunnelState::Established || s.state == TunnelState::Rekeying)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_connect_and_handshake() {
        let fabric = PqcFabric::new("host-1", PqcKem::MlKem768);
        let sid = fabric.connect("host-2", "10.0.0.2");

        let session = fabric.get_session(&sid).unwrap();
        assert_eq!(session.state, TunnelState::Handshaking);

        fabric.handshake_complete(&sid).unwrap();
        let session = fabric.get_session(&sid).unwrap();
        assert_eq!(session.state, TunnelState::Established);
        assert_eq!(fabric.established_count(), 1);
    }

    #[test]
    fn test_key_rotation() {
        let mut fabric = PqcFabric::new("host-1", PqcKem::MlKem768);
        fabric.set_key_rotation_interval(3); // Rotate every 3 packets

        let sid = fabric.connect("host-2", "10.0.0.2");
        fabric.handshake_complete(&sid).unwrap();

        assert_eq!(fabric.record_packet(&sid, 100).unwrap(), false);
        assert_eq!(fabric.record_packet(&sid, 100).unwrap(), false);
        assert_eq!(fabric.record_packet(&sid, 100).unwrap(), true); // Triggers rekey

        let session = fabric.get_session(&sid).unwrap();
        assert_eq!(session.state, TunnelState::Rekeying);

        fabric.rekey_complete(&sid).unwrap();
        let session = fabric.get_session(&sid).unwrap();
        assert_eq!(session.state, TunnelState::Established);
        assert_eq!(session.key_rotations, 1);
        assert_eq!(session.packets_in_epoch, 0); // Reset
    }

    #[test]
    fn test_disconnect() {
        let fabric = PqcFabric::new("host-1", PqcKem::MlKem768);
        let sid = fabric.connect("host-2", "10.0.0.2");
        fabric.handshake_complete(&sid).unwrap();

        fabric.disconnect(&sid).unwrap();
        let session = fabric.get_session(&sid).unwrap();
        assert_eq!(session.state, TunnelState::Disconnected);
        assert_eq!(fabric.established_count(), 0);
    }

    #[test]
    fn test_multiple_tunnels() {
        let fabric = PqcFabric::new("host-1", PqcKem::MlKem1024);

        let s1 = fabric.connect("host-2", "10.0.0.2");
        let s2 = fabric.connect("host-3", "10.0.0.3");
        fabric.handshake_complete(&s1).unwrap();
        fabric.handshake_complete(&s2).unwrap();

        assert_eq!(fabric.established_count(), 2);
        assert_eq!(fabric.list_sessions().len(), 2);
    }
}
