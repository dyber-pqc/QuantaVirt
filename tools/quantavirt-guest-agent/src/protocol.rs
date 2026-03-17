// ===========================================================================
// QuantaVirt Guest Agent — Wire Protocol
// File: tools/quantavirt-guest-agent/src/protocol.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Length-prefixed JSON protocol over VirtIO Console Port 1.
//
// Frame format:
// +--------+--------+------------------+
// | Length  | Type   | JSON Payload     |
// | 4 bytes | 2 bytes| variable         |
// +--------+--------+------------------+
//
// Length is the total frame size including the 6-byte header.
// Type identifies the message kind (see MessageType).

use serde::{Deserialize, Serialize};

/// Message types for the guest agent protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum MessageType {
    // Heartbeat
    PingRequest = 0x0001,
    HeartbeatResponse = 0x0002,
    // Shutdown
    ShutdownRequest = 0x0010,
    ShutdownAck = 0x0011,
    // Time sync
    TimeSyncRequest = 0x0020,
    TimeSyncResponse = 0x0021,
    // Guest info
    GuestInfoRequest = 0x0030,
    GuestInfoResponse = 0x0031,
    // File transfer
    FileTransferStart = 0x0040,
    FileTransferData = 0x0041,
    // Exec
    ExecRequest = 0x0050,
    ExecResponse = 0x0051,
    // Freeze/Thaw
    FreezeRequest = 0x0060,
    FreezeAck = 0x0061,
    ThawRequest = 0x0062,
    ThawAck = 0x0063,
}

impl MessageType {
    pub fn from_u16(val: u16) -> Option<Self> {
        match val {
            0x0001 => Some(Self::PingRequest),
            0x0002 => Some(Self::HeartbeatResponse),
            0x0010 => Some(Self::ShutdownRequest),
            0x0011 => Some(Self::ShutdownAck),
            0x0020 => Some(Self::TimeSyncRequest),
            0x0021 => Some(Self::TimeSyncResponse),
            0x0030 => Some(Self::GuestInfoRequest),
            0x0031 => Some(Self::GuestInfoResponse),
            0x0040 => Some(Self::FileTransferStart),
            0x0041 => Some(Self::FileTransferData),
            0x0050 => Some(Self::ExecRequest),
            0x0051 => Some(Self::ExecResponse),
            0x0060 => Some(Self::FreezeRequest),
            0x0061 => Some(Self::FreezeAck),
            0x0062 => Some(Self::ThawRequest),
            0x0063 => Some(Self::ThawAck),
            _ => None,
        }
    }
}

/// Header for wire protocol frames.
pub const HEADER_SIZE: usize = 6; // 4 bytes length + 2 bytes type

/// Encode a message into a wire frame.
pub fn encode_frame(msg_type: MessageType, payload: &[u8]) -> Vec<u8> {
    let total_len = (HEADER_SIZE + payload.len()) as u32;
    let mut frame = Vec::with_capacity(total_len as usize);

    // Length (4 bytes, big-endian)
    frame.extend_from_slice(&total_len.to_be_bytes());
    // Type (2 bytes, big-endian)
    frame.extend_from_slice(&(msg_type as u16).to_be_bytes());
    // Payload
    frame.extend_from_slice(payload);

    frame
}

/// Decode a wire frame header. Returns (total_length, message_type).
pub fn decode_header(header: &[u8; HEADER_SIZE]) -> Option<(u32, MessageType)> {
    let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let type_val = u16::from_be_bytes([header[4], header[5]]);
    let msg_type = MessageType::from_u16(type_val)?;
    Some((length, msg_type))
}

/// Encode a JSON-serializable payload into a typed frame.
pub fn encode_json_frame<T: Serialize>(
    msg_type: MessageType,
    payload: &T,
) -> anyhow::Result<Vec<u8>> {
    let json = serde_json::to_vec(payload)?;
    Ok(encode_frame(msg_type, &json))
}

/// Decode a JSON payload from raw bytes.
pub fn decode_json_payload<T: for<'de> Deserialize<'de>>(payload: &[u8]) -> anyhow::Result<T> {
    Ok(serde_json::from_slice(payload)?)
}

// --- Common message payloads ---

/// Shutdown request from host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShutdownPayload {
    pub mode: String, // "graceful", "force", "reboot"
}

/// Time sync request from host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeSyncPayload {
    pub host_timestamp_ms: i64,
}

/// Exec request from host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecPayload {
    pub command: String,
    pub args: Vec<String>,
    pub timeout_secs: Option<u64>,
}

/// Exec response to host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResultPayload {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// File transfer start from host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileTransferPayload {
    pub path: String,
    pub direction: String, // "push" (host→guest) or "pull" (guest→host)
    pub size_bytes: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_decode_header() {
        let payload = b"hello";
        let frame = encode_frame(MessageType::PingRequest, payload);

        assert_eq!(frame.len(), HEADER_SIZE + payload.len());

        let mut header = [0u8; HEADER_SIZE];
        header.copy_from_slice(&frame[..HEADER_SIZE]);
        let (length, msg_type) = decode_header(&header).unwrap();

        assert_eq!(length as usize, frame.len());
        assert_eq!(msg_type, MessageType::PingRequest);
    }

    #[test]
    fn test_encode_decode_json() {
        let payload = ShutdownPayload {
            mode: "graceful".into(),
        };
        let frame = encode_json_frame(MessageType::ShutdownRequest, &payload).unwrap();

        // Extract payload bytes
        let json_bytes = &frame[HEADER_SIZE..];
        let decoded: ShutdownPayload = decode_json_payload(json_bytes).unwrap();
        assert_eq!(decoded.mode, "graceful");
    }

    #[test]
    fn test_message_type_roundtrip() {
        for type_val in [0x0001u16, 0x0010, 0x0020, 0x0030, 0x0050, 0x0060, 0x0062] {
            let msg_type = MessageType::from_u16(type_val).unwrap();
            assert_eq!(msg_type as u16, type_val);
        }
    }

    #[test]
    fn test_unknown_message_type() {
        assert!(MessageType::from_u16(0xFFFF).is_none());
        assert!(MessageType::from_u16(0x0000).is_none());
    }
}
