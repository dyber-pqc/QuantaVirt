// ===========================================================================
// QuantaVirt Host Agent — Geneve Protocol (RFC 8926)
// File: tools/quantavirt-agent/src/sdn/geneve.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Generic Network Virtualization Encapsulation (Geneve) — the next-generation
// overlay protocol replacing VXLAN. Supports variable-length TLV options for
// extensible metadata (security tags, telemetry, PQC tunnel IDs).

use std::collections::HashMap;
use std::sync::Mutex;

/// Geneve protocol version (current: 0).
pub const GENEVE_VERSION: u8 = 0;

/// Geneve fixed header size (8 bytes).
pub const GENEVE_HEADER_SIZE: usize = 8;

/// Geneve UDP port (IANA assigned: 6081).
pub const GENEVE_UDP_PORT: u16 = 6081;

/// Maximum options length (63 x 4 = 252 bytes).
pub const MAX_OPTIONS_LEN: usize = 252;

/// Well-known Geneve option classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OptionClass {
    /// Linux kernel networking
    Linux = 0x0100,
    /// Open vSwitch extensions
    Ovs = 0x0102,
    /// QuantaVirt PQC extensions
    QuantaVirt = 0xFE01,
}

impl OptionClass {
    pub fn from_u16(val: u16) -> Self {
        match val {
            0x0100 => OptionClass::Linux,
            0x0102 => OptionClass::Ovs,
            _ => OptionClass::QuantaVirt,
        }
    }
}

/// Geneve TLV option types for QuantaVirt.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum QvOptionType {
    /// PQC tunnel session ID (4 bytes)
    PqcTunnelId = 0x01,
    /// Security group tag (4 bytes)
    SecurityTag = 0x02,
    /// Flow telemetry timestamp (8 bytes)
    Telemetry = 0x03,
    /// Encryption key rotation epoch (4 bytes)
    KeyEpoch = 0x04,
}

/// A single Geneve TLV option.
#[derive(Debug, Clone)]
pub struct GeneveOption {
    /// Option class (vendor)
    pub class: u16,
    /// Option type within class
    pub opt_type: u8,
    /// Critical flag — if true, drop packet if option not understood
    pub critical: bool,
    /// Option data (length must be multiple of 4)
    pub data: Vec<u8>,
}

impl GeneveOption {
    /// Create a new Geneve option.
    pub fn new(class: u16, opt_type: u8, critical: bool, data: Vec<u8>) -> Self {
        // Data must be padded to 4-byte boundary
        let mut padded = data;
        while !padded.len().is_multiple_of(4) {
            padded.push(0);
        }
        Self {
            class,
            opt_type,
            critical,
            data: padded,
        }
    }

    /// Create a QuantaVirt PQC tunnel ID option.
    pub fn pqc_tunnel_id(tunnel_id: u32) -> Self {
        Self::new(
            OptionClass::QuantaVirt as u16,
            QvOptionType::PqcTunnelId as u8,
            false,
            tunnel_id.to_be_bytes().to_vec(),
        )
    }

    /// Create a security group tag option.
    pub fn security_tag(tag: u32) -> Self {
        Self::new(
            OptionClass::QuantaVirt as u16,
            QvOptionType::SecurityTag as u8,
            true, // Critical — must be understood for security enforcement
            tag.to_be_bytes().to_vec(),
        )
    }

    /// Create a key rotation epoch option.
    pub fn key_epoch(epoch: u32) -> Self {
        Self::new(
            OptionClass::QuantaVirt as u16,
            QvOptionType::KeyEpoch as u8,
            false,
            epoch.to_be_bytes().to_vec(),
        )
    }

    /// Total wire length of this option (4-byte header + data).
    pub fn wire_length(&self) -> usize {
        4 + self.data.len()
    }
}

/// Geneve header (fixed portion + options).
#[derive(Debug, Clone)]
pub struct GeneveHeader {
    /// Protocol version (must be 0)
    pub version: u8,
    /// Options length in 4-byte units
    pub opt_len: u8,
    /// OAM (Operations and Management) flag
    pub oam: bool,
    /// Critical options present flag
    pub critical: bool,
    /// Protocol type of inner payload (0x6558 = Ethernet)
    pub protocol_type: u16,
    /// Virtual Network Identifier (24-bit)
    pub vni: u32,
    /// TLV options
    pub options: Vec<GeneveOption>,
}

impl GeneveHeader {
    /// Create a basic Geneve header for Ethernet payload.
    pub fn new(vni: u32) -> Self {
        assert!(vni <= 0x00FF_FFFF, "VNI must be 24-bit");
        Self {
            version: GENEVE_VERSION,
            opt_len: 0,
            oam: false,
            critical: false,
            protocol_type: 0x6558, // Transparent Ethernet Bridging
            vni,
            options: Vec::new(),
        }
    }

    /// Add an option to the header.
    pub fn add_option(&mut self, opt: GeneveOption) {
        if opt.critical {
            self.critical = true;
        }
        self.options.push(opt);
        self.recalculate_opt_len();
    }

    /// Recalculate options length field.
    fn recalculate_opt_len(&mut self) {
        let total_bytes: usize = self.options.iter().map(|o| o.wire_length()).sum();
        self.opt_len = (total_bytes / 4) as u8;
    }

    /// Total header size including options.
    pub fn total_size(&self) -> usize {
        GENEVE_HEADER_SIZE + (self.opt_len as usize * 4)
    }

    /// Encode the header to bytes.
    pub fn encode(&self) -> Vec<u8> {
        let total = self.total_size();
        let mut buf = Vec::with_capacity(total);

        // Byte 0: version (2 bits) | opt_len (6 bits)
        buf.push((self.version << 6) | (self.opt_len & 0x3F));

        // Byte 1: flags — O (OAM) | C (Critical) | Reserved (6 bits)
        let mut flags = 0u8;
        if self.oam {
            flags |= 0x80;
        }
        if self.critical {
            flags |= 0x40;
        }
        buf.push(flags);

        // Bytes 2-3: Protocol Type
        buf.extend_from_slice(&self.protocol_type.to_be_bytes());

        // Bytes 4-6: VNI (24 bits)
        buf.push(((self.vni >> 16) & 0xFF) as u8);
        buf.push(((self.vni >> 8) & 0xFF) as u8);
        buf.push((self.vni & 0xFF) as u8);

        // Byte 7: Reserved
        buf.push(0);

        // Options
        for opt in &self.options {
            // Option header: class (16) | type (8) | flags+length (8)
            buf.extend_from_slice(&opt.class.to_be_bytes());
            buf.push(opt.opt_type);
            let len_and_flags = ((opt.data.len() / 4) as u8) & 0x1F;
            let flags_byte = if opt.critical {
                0x80 | len_and_flags
            } else {
                len_and_flags
            };
            buf.push(flags_byte);
            buf.extend_from_slice(&opt.data);
        }

        buf
    }

    /// Decode a Geneve header from bytes.
    pub fn decode(data: &[u8]) -> Result<(Self, usize), String> {
        if data.len() < GENEVE_HEADER_SIZE {
            return Err("Buffer too small for Geneve header".to_string());
        }

        let version = (data[0] >> 6) & 0x03;
        if version != GENEVE_VERSION {
            return Err(format!("Unsupported Geneve version: {}", version));
        }

        let opt_len = data[0] & 0x3F;
        let oam = (data[1] & 0x80) != 0;
        let critical = (data[1] & 0x40) != 0;
        let protocol_type = u16::from_be_bytes([data[2], data[3]]);
        let vni = ((data[4] as u32) << 16) | ((data[5] as u32) << 8) | (data[6] as u32);

        let total_size = GENEVE_HEADER_SIZE + (opt_len as usize * 4);
        if data.len() < total_size {
            return Err("Buffer too small for Geneve options".to_string());
        }

        // Parse options
        let mut options = Vec::new();
        let mut offset = GENEVE_HEADER_SIZE;
        while offset + 4 <= total_size {
            let class = u16::from_be_bytes([data[offset], data[offset + 1]]);
            let opt_type = data[offset + 2];
            let flags_and_len = data[offset + 3];
            let opt_critical = (flags_and_len & 0x80) != 0;
            let opt_data_len = ((flags_and_len & 0x1F) as usize) * 4;

            if offset + 4 + opt_data_len > total_size {
                break;
            }

            let opt_data = data[offset + 4..offset + 4 + opt_data_len].to_vec();
            options.push(GeneveOption {
                class,
                opt_type,
                critical: opt_critical,
                data: opt_data,
            });

            offset += 4 + opt_data_len;
        }

        Ok((
            Self {
                version,
                opt_len,
                oam,
                critical,
                protocol_type,
                vni,
                options,
            },
            total_size,
        ))
    }
}

/// Geneve tunnel endpoint (GTEP) managing encap/decap for overlay networks.
pub struct GeneveTunnel {
    /// Local VTEP IP address
    local_ip: String,
    /// Remote VTEP IP address
    remote_ip: String,
    /// VNI for this tunnel
    vni: u32,
    /// PQC tunnel ID (if PQC encryption enabled)
    pqc_tunnel_id: Option<u32>,
    /// Security group tag to insert
    security_tag: Option<u32>,
    /// Packets encapsulated
    encap_count: Mutex<u64>,
    /// Packets decapsulated
    decap_count: Mutex<u64>,
}

impl GeneveTunnel {
    /// Create a new Geneve tunnel.
    pub fn new(local_ip: &str, remote_ip: &str, vni: u32) -> Self {
        Self {
            local_ip: local_ip.to_string(),
            remote_ip: remote_ip.to_string(),
            vni,
            pqc_tunnel_id: None,
            security_tag: None,
            encap_count: Mutex::new(0),
            decap_count: Mutex::new(0),
        }
    }

    /// Set PQC tunnel ID for this tunnel.
    pub fn set_pqc_tunnel_id(&mut self, id: u32) {
        self.pqc_tunnel_id = Some(id);
    }

    /// Set security group tag.
    pub fn set_security_tag(&mut self, tag: u32) {
        self.security_tag = Some(tag);
    }

    /// Encapsulate an inner Ethernet frame with Geneve header.
    pub fn encapsulate(&self, inner_frame: &[u8]) -> Vec<u8> {
        let mut header = GeneveHeader::new(self.vni);

        // Add QuantaVirt options
        if let Some(tunnel_id) = self.pqc_tunnel_id {
            header.add_option(GeneveOption::pqc_tunnel_id(tunnel_id));
        }
        if let Some(tag) = self.security_tag {
            header.add_option(GeneveOption::security_tag(tag));
        }

        let encoded_header = header.encode();
        let mut packet = Vec::with_capacity(encoded_header.len() + inner_frame.len());
        packet.extend_from_slice(&encoded_header);
        packet.extend_from_slice(inner_frame);

        *self.encap_count.lock().unwrap() += 1;
        packet
    }

    /// Decapsulate a Geneve-encapsulated packet.
    pub fn decapsulate(&self, packet: &[u8]) -> Result<(GeneveHeader, Vec<u8>), String> {
        let (header, header_size) = GeneveHeader::decode(packet)?;

        if header.vni != self.vni {
            return Err(format!(
                "VNI mismatch: expected {}, got {}",
                self.vni, header.vni
            ));
        }

        let inner_frame = packet[header_size..].to_vec();
        *self.decap_count.lock().unwrap() += 1;
        Ok((header, inner_frame))
    }

    /// Get encap/decap statistics.
    pub fn stats(&self) -> (u64, u64) {
        let encap = *self.encap_count.lock().unwrap();
        let decap = *self.decap_count.lock().unwrap();
        (encap, decap)
    }
}

/// Geneve tunnel manager for the SDN agent.
pub struct GeneveManager {
    /// Active tunnels keyed by "local_ip:remote_ip:vni"
    tunnels: Mutex<HashMap<String, GeneveTunnel>>,
}

impl GeneveManager {
    /// Create a new Geneve tunnel manager.
    pub fn new() -> Self {
        Self {
            tunnels: Mutex::new(HashMap::new()),
        }
    }

    /// Add a tunnel.
    pub fn add_tunnel(&self, tunnel: GeneveTunnel) -> String {
        let key = format!("{}:{}:{}", tunnel.local_ip, tunnel.remote_ip, tunnel.vni);
        let k = key.clone();
        let mut tunnels = self.tunnels.lock().unwrap();
        tunnels.insert(key, tunnel);
        k
    }

    /// Remove a tunnel.
    pub fn remove_tunnel(&self, key: &str) -> bool {
        let mut tunnels = self.tunnels.lock().unwrap();
        tunnels.remove(key).is_some()
    }

    /// Get tunnel count.
    pub fn tunnel_count(&self) -> usize {
        let tunnels = self.tunnels.lock().unwrap();
        tunnels.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_basic_encode_decode() {
        let header = GeneveHeader::new(12345);
        let encoded = header.encode();
        assert_eq!(encoded.len(), GENEVE_HEADER_SIZE); // No options

        let (decoded, size) = GeneveHeader::decode(&encoded).unwrap();
        assert_eq!(size, GENEVE_HEADER_SIZE);
        assert_eq!(decoded.vni, 12345);
        assert_eq!(decoded.protocol_type, 0x6558);
        assert!(!decoded.oam);
        assert!(!decoded.critical);
    }

    #[test]
    fn header_with_options() {
        let mut header = GeneveHeader::new(100);
        header.add_option(GeneveOption::pqc_tunnel_id(42));
        header.add_option(GeneveOption::security_tag(1001));

        let encoded = header.encode();
        assert!(encoded.len() > GENEVE_HEADER_SIZE);
        assert!(header.critical); // security_tag is critical

        let (decoded, _size) = GeneveHeader::decode(&encoded).unwrap();
        assert_eq!(decoded.vni, 100);
        assert_eq!(decoded.options.len(), 2);
        assert!(decoded.critical);
    }

    #[test]
    fn option_padding() {
        // Data not a multiple of 4 — should be padded
        let opt = GeneveOption::new(0, 0, false, vec![1, 2, 3]);
        assert_eq!(opt.data.len(), 4); // Padded to 4
    }

    #[test]
    fn tunnel_encap_decap() {
        let tunnel = GeneveTunnel::new("10.0.0.1", "10.0.0.2", 5000);
        let inner = b"Hello, Geneve overlay network!";

        let packet = tunnel.encapsulate(inner);
        assert!(packet.len() > inner.len());

        let (header, recovered) = tunnel.decapsulate(&packet).unwrap();
        assert_eq!(header.vni, 5000);
        assert_eq!(recovered, inner);

        let (encap, decap) = tunnel.stats();
        assert_eq!(encap, 1);
        assert_eq!(decap, 1);
    }

    #[test]
    fn tunnel_with_pqc_options() {
        let mut tunnel = GeneveTunnel::new("10.0.0.1", "10.0.0.2", 100);
        tunnel.set_pqc_tunnel_id(42);
        tunnel.set_security_tag(1001);

        let inner = b"PQC encrypted overlay packet";
        let packet = tunnel.encapsulate(inner);

        let (header, recovered) = tunnel.decapsulate(&packet).unwrap();
        assert_eq!(header.options.len(), 2);
        assert_eq!(recovered, inner.to_vec());
    }

    #[test]
    fn tunnel_vni_mismatch_rejected() {
        let tunnel1 = GeneveTunnel::new("10.0.0.1", "10.0.0.2", 100);
        let tunnel2 = GeneveTunnel::new("10.0.0.1", "10.0.0.2", 200);

        let packet = tunnel1.encapsulate(b"test");
        let result = tunnel2.decapsulate(&packet);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("VNI mismatch"));
    }

    #[test]
    fn geneve_manager() {
        let mgr = GeneveManager::new();
        assert_eq!(mgr.tunnel_count(), 0);

        let key = mgr.add_tunnel(GeneveTunnel::new("10.0.0.1", "10.0.0.2", 100));
        assert_eq!(mgr.tunnel_count(), 1);

        mgr.add_tunnel(GeneveTunnel::new("10.0.0.1", "10.0.0.3", 200));
        assert_eq!(mgr.tunnel_count(), 2);

        assert!(mgr.remove_tunnel(&key));
        assert_eq!(mgr.tunnel_count(), 1);

        assert!(!mgr.remove_tunnel("nonexistent"));
    }

    #[test]
    fn decode_invalid_data() {
        // Too small
        assert!(GeneveHeader::decode(&[0, 0, 0]).is_err());

        // Wrong version
        let mut buf = vec![0u8; 8];
        buf[0] = 0x80; // Version 2 — unsupported
        assert!(GeneveHeader::decode(&buf).is_err());
    }
}
