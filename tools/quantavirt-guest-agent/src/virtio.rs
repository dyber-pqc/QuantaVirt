// ===========================================================================
// QuantaVirt Guest Agent — VirtIO Console Transport
// File: tools/quantavirt-guest-agent/src/virtio.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// VirtIO console port transport layer. Reads and writes length-prefixed
// protocol frames over the VirtIO console device (/dev/vport*p*).
// Falls back to stdin/stdout when the device is unavailable (testing mode).

#![allow(dead_code)]

use crate::protocol::{self, MessageType, HEADER_SIZE};
use anyhow::{Context, Result};
use std::io::{Read, Write};

/// Maximum frame size: 4 MB (prevents unbounded allocation from corrupt headers).
const MAX_FRAME_SIZE: u32 = 4 * 1024 * 1024;

/// Reconnection back-off: start at 1s, cap at 30s.
const RECONNECT_INITIAL_MS: u64 = 1000;
const RECONNECT_MAX_MS: u64 = 30_000;

/// A received protocol frame with its decoded type and raw JSON payload.
pub struct Frame {
    pub msg_type: MessageType,
    pub payload: Vec<u8>,
}

/// Transport abstraction over a VirtIO console port.
///
/// Wraps either a real device file or stdin/stdout for testing. Handles
/// reconnection when the device resets (common during live-migration).
pub struct VirtioTransport {
    device_path: String,
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
    is_device: bool,
}

impl VirtioTransport {
    /// Open the VirtIO console device at `path`. If the device does not exist,
    /// fall back to stdin/stdout and log a warning.
    pub fn open(path: &str) -> Result<Self> {
        match Self::open_device(path) {
            Ok(transport) => {
                tracing::info!("VirtIO transport opened: {}", path);
                Ok(transport)
            }
            Err(e) => {
                tracing::warn!(
                    "VirtIO device {} unavailable ({}), falling back to stdio",
                    path,
                    e
                );
                Ok(Self::stdio_fallback(path))
            }
        }
    }

    /// Try to open the real device file for read+write.
    fn open_device(path: &str) -> Result<Self> {
        // Open for read+write (VirtIO console ports are bidirectional).
        let reader = std::fs::OpenOptions::new()
            .read(true)
            .open(path)
            .with_context(|| format!("failed to open {} for reading", path))?;
        let writer = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .with_context(|| format!("failed to open {} for writing", path))?;

        Ok(Self {
            device_path: path.to_string(),
            reader: Box::new(reader),
            writer: Box::new(writer),
            is_device: true,
        })
    }

    /// Fallback transport that uses stdin for reading and stdout for writing.
    fn stdio_fallback(path: &str) -> Self {
        Self {
            device_path: path.to_string(),
            reader: Box::new(std::io::stdin()),
            writer: Box::new(std::io::stdout()),
            is_device: false,
        }
    }

    /// Read exactly one protocol frame from the transport.
    ///
    /// Returns `Ok(None)` on clean EOF (device closed / host disconnected).
    pub fn read_frame(&mut self) -> Result<Option<Frame>> {
        // Read the 6-byte header.
        let mut header_buf = [0u8; HEADER_SIZE];
        if !read_exact_or_eof(&mut self.reader, &mut header_buf)? {
            return Ok(None); // EOF
        }

        let (total_len, msg_type) = protocol::decode_header(&header_buf)
            .context("invalid frame header (unknown message type)")?;

        if total_len < HEADER_SIZE as u32 || total_len > MAX_FRAME_SIZE {
            anyhow::bail!(
                "invalid frame length {} (min {}, max {})",
                total_len,
                HEADER_SIZE,
                MAX_FRAME_SIZE
            );
        }

        // Read the payload (total_len minus the header we already consumed).
        let payload_len = (total_len as usize) - HEADER_SIZE;
        let mut payload = vec![0u8; payload_len];
        self.reader
            .read_exact(&mut payload)
            .context("failed to read frame payload")?;

        Ok(Some(Frame { msg_type, payload }))
    }

    /// Write a pre-encoded frame to the transport and flush.
    pub fn write_frame(&mut self, frame: &[u8]) -> Result<()> {
        self.writer
            .write_all(frame)
            .context("failed to write frame")?;
        self.writer.flush().context("failed to flush transport")?;
        Ok(())
    }

    /// Attempt to reconnect to the VirtIO device after a reset or error.
    ///
    /// Uses exponential back-off. Returns `true` if reconnection succeeded.
    pub fn reconnect(&mut self) -> bool {
        if !self.is_device {
            return false; // stdio fallback cannot reconnect
        }

        tracing::info!("Attempting to reconnect to {}", self.device_path);
        let mut delay_ms = RECONNECT_INITIAL_MS;

        for attempt in 1..=10 {
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));

            match Self::open_device(&self.device_path) {
                Ok(new_transport) => {
                    tracing::info!(
                        "Reconnected to {} on attempt {}",
                        self.device_path,
                        attempt
                    );
                    self.reader = new_transport.reader;
                    self.writer = new_transport.writer;
                    return true;
                }
                Err(e) => {
                    tracing::debug!("Reconnect attempt {} failed: {}", attempt, e);
                    delay_ms = (delay_ms * 2).min(RECONNECT_MAX_MS);
                }
            }
        }

        tracing::error!(
            "Failed to reconnect to {} after 10 attempts",
            self.device_path
        );
        false
    }

    /// Whether this transport is backed by a real device (vs. stdio fallback).
    pub fn is_device(&self) -> bool {
        self.is_device
    }
}

/// Read exactly `buf.len()` bytes, returning `false` on immediate EOF
/// (zero bytes available) and `Err` on partial read / IO error.
fn read_exact_or_eof(reader: &mut dyn Read, buf: &mut [u8]) -> Result<bool> {
    let mut pos = 0;
    while pos < buf.len() {
        match reader.read(&mut buf[pos..]) {
            Ok(0) => {
                if pos == 0 {
                    return Ok(false); // clean EOF before any data
                }
                anyhow::bail!("unexpected EOF after {} of {} bytes", pos, buf.len());
            }
            Ok(n) => pos += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{encode_frame, MessageType};

    #[test]
    fn test_read_frame_roundtrip() {
        let payload = b"{\"mode\":\"graceful\"}";
        let wire = encode_frame(MessageType::ShutdownRequest, payload);

        // Wrap wire bytes in a Cursor so VirtioTransport can read from it.
        let cursor = std::io::Cursor::new(wire.clone());
        let mut transport = VirtioTransport {
            device_path: "/dev/null".into(),
            reader: Box::new(cursor),
            writer: Box::new(std::io::sink()),
            is_device: false,
        };

        let frame = transport.read_frame().unwrap().expect("expected a frame");
        assert_eq!(frame.msg_type, MessageType::ShutdownRequest);
        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn test_read_frame_eof() {
        let cursor = std::io::Cursor::new(Vec::<u8>::new());
        let mut transport = VirtioTransport {
            device_path: "/dev/null".into(),
            reader: Box::new(cursor),
            writer: Box::new(std::io::sink()),
            is_device: false,
        };

        let result = transport.read_frame().unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_write_frame() {
        let mut buf = Vec::new();
        let frame = encode_frame(MessageType::HeartbeatResponse, b"{}");

        // We need a writer we can inspect, use a Vec<u8> through a wrapper.
        {
            let mut transport = VirtioTransport {
                device_path: "/dev/null".into(),
                reader: Box::new(std::io::empty()),
                writer: Box::new(&mut buf as &mut dyn Write),
                is_device: false,
            };
            transport.write_frame(&frame).unwrap();
        }

        assert_eq!(buf, frame);
    }
}
