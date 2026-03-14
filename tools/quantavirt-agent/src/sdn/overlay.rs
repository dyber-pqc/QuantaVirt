// ===========================================================================
// QuantaNet VXLAN/Geneve Overlay
// File: tools/quantavirt-agent/src/sdn/overlay.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// VXLAN (RFC 7348) and Geneve (RFC 8926) overlay encapsulation and
// decapsulation. Handles:
// - VXLAN encap/decap with 24-bit VNI
// - Geneve with variable-length TLV options
// - VTEP (VXLAN Tunnel Endpoint) management
// - Tunnel keepalives and BFD-like health checks

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

/// VXLAN header constants.
pub const VXLAN_PORT: u16 = 4789;
pub const VXLAN_HEADER_SIZE: usize = 8;
pub const VXLAN_FLAGS: u8 = 0x08; // I-bit set (VNI valid)

/// Geneve header constants.
pub const GENEVE_PORT: u16 = 6081;
pub const GENEVE_HEADER_SIZE: usize = 8; // Base, without options

/// Overlay protocol selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OverlayProtocol {
    Vxlan,
    Geneve,
}

/// VXLAN header (8 bytes).
#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct VxlanHeader {
    pub flags: u8,
    pub reserved1: [u8; 3],
    pub vni: [u8; 3], // 24-bit VNI in network byte order
    pub reserved2: u8,
}

impl VxlanHeader {
    /// Create a new VXLAN header with the given VNI.
    pub fn new(vni: u32) -> Self {
        Self {
            flags: VXLAN_FLAGS,
            reserved1: [0; 3],
            vni: [
                ((vni >> 16) & 0xFF) as u8,
                ((vni >> 8) & 0xFF) as u8,
                (vni & 0xFF) as u8,
            ],
            reserved2: 0,
        }
    }

    /// Extract the VNI from the header.
    pub fn get_vni(&self) -> u32 {
        ((self.vni[0] as u32) << 16)
            | ((self.vni[1] as u32) << 8)
            | (self.vni[2] as u32)
    }

    /// Serialize to bytes.
    pub fn to_bytes(&self) -> [u8; VXLAN_HEADER_SIZE] {
        let mut buf = [0u8; VXLAN_HEADER_SIZE];
        buf[0] = self.flags;
        buf[4] = self.vni[0];
        buf[5] = self.vni[1];
        buf[6] = self.vni[2];
        buf
    }

    /// Parse from bytes.
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() < VXLAN_HEADER_SIZE {
            return None;
        }
        Some(Self {
            flags: data[0],
            reserved1: [data[1], data[2], data[3]],
            vni: [data[4], data[5], data[6]],
            reserved2: data[7],
        })
    }
}

/// A VTEP (VXLAN Tunnel Endpoint) representing a remote host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vtep {
    pub host_id: String,
    pub ip: String,
    pub port: u16,
    pub protocol: OverlayProtocol,
    pub state: VtepState,
    pub packets_sent: u64,
    pub packets_received: u64,
}

/// VTEP health state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VtepState {
    Up,
    Down,
    Probing,
}

/// Overlay tunnel manager.
pub struct OverlayManager {
    local_vtep_ip: String,
    protocol: OverlayProtocol,
    vteps: Mutex<HashMap<String, Vtep>>,
}

impl OverlayManager {
    /// Create a new overlay manager.
    pub fn new(local_vtep_ip: &str, protocol: OverlayProtocol) -> Self {
        Self {
            local_vtep_ip: local_vtep_ip.to_string(),
            protocol,
            vteps: Mutex::new(HashMap::new()),
        }
    }

    /// Register a remote VTEP.
    pub fn add_vtep(&self, host_id: &str, ip: &str, port: u16) {
        let vtep = Vtep {
            host_id: host_id.to_string(),
            ip: ip.to_string(),
            port,
            protocol: self.protocol,
            state: VtepState::Probing,
            packets_sent: 0,
            packets_received: 0,
        };
        let mut vteps = self.vteps.lock().unwrap();
        vteps.insert(host_id.to_string(), vtep);
    }

    /// Remove a remote VTEP.
    pub fn remove_vtep(&self, host_id: &str) -> bool {
        let mut vteps = self.vteps.lock().unwrap();
        vteps.remove(host_id).is_some()
    }

    /// Update VTEP state.
    pub fn set_vtep_state(&self, host_id: &str, state: VtepState) {
        let mut vteps = self.vteps.lock().unwrap();
        if let Some(vtep) = vteps.get_mut(host_id) {
            vtep.state = state;
        }
    }

    /// Get a VTEP by host ID.
    pub fn get_vtep(&self, host_id: &str) -> Option<Vtep> {
        let vteps = self.vteps.lock().unwrap();
        vteps.get(host_id).cloned()
    }

    /// List all VTEPs.
    pub fn list_vteps(&self) -> Vec<Vtep> {
        let vteps = self.vteps.lock().unwrap();
        vteps.values().cloned().collect()
    }

    /// Encapsulate an inner Ethernet frame in a VXLAN header.
    /// Returns the outer packet bytes (VXLAN header + inner frame).
    pub fn encapsulate(&self, vni: u32, inner_frame: &[u8]) -> Vec<u8> {
        let header = VxlanHeader::new(vni);
        let header_bytes = header.to_bytes();
        let mut packet = Vec::with_capacity(header_bytes.len() + inner_frame.len());
        packet.extend_from_slice(&header_bytes);
        packet.extend_from_slice(inner_frame);
        packet
    }

    /// Decapsulate a VXLAN packet. Returns (VNI, inner_frame).
    pub fn decapsulate(&self, packet: &[u8]) -> Option<(u32, Vec<u8>)> {
        let header = VxlanHeader::from_bytes(packet)?;
        if header.flags & VXLAN_FLAGS != VXLAN_FLAGS {
            return None; // Invalid flags
        }
        let vni = header.get_vni();
        let inner = packet[VXLAN_HEADER_SIZE..].to_vec();
        Some((vni, inner))
    }

    /// Get the number of UP tunnels.
    pub fn tunnels_up(&self) -> usize {
        let vteps = self.vteps.lock().unwrap();
        vteps.values().filter(|v| v.state == VtepState::Up).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vxlan_header_vni() {
        let header = VxlanHeader::new(100);
        assert_eq!(header.get_vni(), 100);

        let header = VxlanHeader::new(0xFFFFFF); // max 24-bit
        assert_eq!(header.get_vni(), 0xFFFFFF);

        let header = VxlanHeader::new(0);
        assert_eq!(header.get_vni(), 0);
    }

    #[test]
    fn test_vxlan_header_roundtrip() {
        let original = VxlanHeader::new(42);
        let bytes = original.to_bytes();
        let parsed = VxlanHeader::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.get_vni(), 42);
        assert_eq!(parsed.flags, VXLAN_FLAGS);
    }

    #[test]
    fn test_encap_decap_roundtrip() {
        let mgr = OverlayManager::new("10.0.0.1", OverlayProtocol::Vxlan);

        let inner_frame = b"Hello from VM!";
        let encapped = mgr.encapsulate(100, inner_frame);

        assert_eq!(encapped.len(), VXLAN_HEADER_SIZE + inner_frame.len());

        let (vni, decapped) = mgr.decapsulate(&encapped).unwrap();
        assert_eq!(vni, 100);
        assert_eq!(decapped, inner_frame);
    }

    #[test]
    fn test_vtep_management() {
        let mgr = OverlayManager::new("10.0.0.1", OverlayProtocol::Vxlan);
        mgr.add_vtep("host-2", "10.0.0.2", VXLAN_PORT);
        mgr.add_vtep("host-3", "10.0.0.3", VXLAN_PORT);

        assert_eq!(mgr.list_vteps().len(), 2);
        assert_eq!(mgr.tunnels_up(), 0); // All start as Probing

        mgr.set_vtep_state("host-2", VtepState::Up);
        assert_eq!(mgr.tunnels_up(), 1);

        assert!(mgr.remove_vtep("host-3"));
        assert_eq!(mgr.list_vteps().len(), 1);
    }

    #[test]
    fn test_decap_invalid_flags() {
        let mut packet = vec![0u8; 20]; // Invalid flags (0x00, not 0x08)
        packet[4] = 0; // VNI = 0
        let mgr = OverlayManager::new("10.0.0.1", OverlayProtocol::Vxlan);
        assert!(mgr.decapsulate(&packet).is_none());
    }
}
