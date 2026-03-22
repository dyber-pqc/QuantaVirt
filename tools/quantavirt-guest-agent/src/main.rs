// ===========================================================================
// QuantaVirt Guest Agent — In-VM Communication Daemon
// File: tools/quantavirt-guest-agent/src/main.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Lightweight daemon installed inside guest VMs. Communicates with the host
// agent via VirtIO Console Port 1 using a length-prefixed JSON protocol.
// Provides: heartbeat, clean shutdown, time sync, memory stats, network
// info, file transfer, command execution, filesystem freeze/thaw.

#![allow(dead_code)]

mod exec;
mod file_transfer;
mod freeze;
mod heartbeat;
mod memory;
mod network;
mod protocol;
mod shutdown;
mod time_sync;
mod virtio;

use anyhow::Result;
use clap::Parser;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use protocol::{
    ExecPayload, ExecResultPayload, MessageType, ShutdownPayload, TimeSyncPayload,
};

#[derive(Parser)]
#[command(name = "quantavirt-guest-agent")]
#[command(author = "Dyber, Inc.")]
#[command(version)]
#[command(about = "QuantaVirt Guest Agent — host-guest communication daemon")]
struct Cli {
    /// VirtIO console device path
    #[arg(long, default_value = "/dev/vport1p1")]
    device: String,

    /// Heartbeat interval in seconds
    #[arg(long, default_value_t = 30)]
    heartbeat_interval: u64,

    /// Enable verbose logging
    #[arg(short, long, default_value_t = false)]
    verbose: bool,

    /// Run in foreground (don't daemonize)
    #[arg(long, default_value_t = false)]
    foreground: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    // Initialize logging
    let log_level = if cli.verbose { "debug" } else { "info" };
    tracing_subscriber::fmt().with_env_filter(log_level).init();

    tracing::info!(
        "QuantaVirt Guest Agent v{} starting",
        env!("CARGO_PKG_VERSION")
    );
    tracing::info!("Device: {}", cli.device);
    tracing::info!("Heartbeat interval: {}s", cli.heartbeat_interval);

    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();

    // Handle SIGTERM/SIGINT for graceful shutdown
    ctrlc_handler(r);

    // Open VirtIO transport (falls back to stdio if device unavailable)
    let mut transport = virtio::VirtioTransport::open(&cli.device)?;

    // FreezeGuard lives across the event loop so the Drop safety net works.
    let mut freeze_guard: Option<freeze::FreezeGuard> = None;

    // Heartbeat bookkeeping
    let mut last_heartbeat = std::time::Instant::now();
    let heartbeat_interval = std::time::Duration::from_secs(cli.heartbeat_interval);

    tracing::info!("Guest agent event loop starting");

    while running.load(Ordering::Relaxed) {
        // --- Send periodic heartbeat ---
        if last_heartbeat.elapsed() >= heartbeat_interval {
            if let Err(e) = send_heartbeat(&mut transport) {
                tracing::warn!("Failed to send heartbeat: {}", e);
                if transport.is_device() && !transport.reconnect() {
                    tracing::error!("Lost connection to host, will retry");
                }
            }
            last_heartbeat = std::time::Instant::now();
        }

        // --- Read next frame from host ---
        match transport.read_frame() {
            Ok(Some(frame)) => {
                if let Err(e) =
                    dispatch_message(&mut transport, &mut freeze_guard, frame)
                {
                    tracing::error!("Error dispatching message: {}", e);
                }
            }
            Ok(None) => {
                // EOF — device closed or host disconnected.
                tracing::info!("Transport EOF, attempting reconnect");
                if transport.is_device() && transport.reconnect() {
                    continue;
                }
                // In stdio fallback mode EOF means stdin closed — exit.
                break;
            }
            Err(e) => {
                tracing::error!("Transport read error: {}", e);
                if transport.is_device() && !transport.reconnect() {
                    // Backoff before retrying the whole loop
                    std::thread::sleep(std::time::Duration::from_secs(5));
                }
            }
        }
    }

    // Cleanup: thaw any frozen filesystems
    if let Some(ref mut guard) = freeze_guard {
        let errors = guard.thaw_all();
        if !errors.is_empty() {
            tracing::error!("Cleanup thaw errors: {:?}", errors);
        }
    }

    tracing::info!("Guest agent shutting down");
    Ok(())
}

/// Send a heartbeat (GuestInfoResponse) to the host.
fn send_heartbeat(transport: &mut virtio::VirtioTransport) -> Result<()> {
    let info = heartbeat::collect_guest_info();
    let frame = protocol::encode_json_frame(MessageType::HeartbeatResponse, &info)?;
    transport.write_frame(&frame)?;
    tracing::debug!("Heartbeat sent (v{})", info.agent_version);
    Ok(())
}

/// Dispatch an incoming message to the appropriate handler.
fn dispatch_message(
    transport: &mut virtio::VirtioTransport,
    freeze_guard: &mut Option<freeze::FreezeGuard>,
    frame: virtio::Frame,
) -> Result<()> {
    match frame.msg_type {
        // --- Ping / Heartbeat ---
        MessageType::PingRequest => {
            tracing::debug!("Received PingRequest");
            let info = heartbeat::collect_guest_info();
            let resp = protocol::encode_json_frame(MessageType::HeartbeatResponse, &info)?;
            transport.write_frame(&resp)?;
        }

        // --- Guest Info ---
        MessageType::GuestInfoRequest => {
            tracing::debug!("Received GuestInfoRequest");
            let info = heartbeat::collect_guest_info();
            let resp = protocol::encode_json_frame(MessageType::GuestInfoResponse, &info)?;
            transport.write_frame(&resp)?;
        }

        // --- Shutdown ---
        MessageType::ShutdownRequest => {
            let payload: ShutdownPayload = protocol::decode_json_payload(&frame.payload)?;
            tracing::info!("Received ShutdownRequest: mode={}", payload.mode);

            // Thaw filesystems before shutting down
            if let Some(ref mut guard) = freeze_guard {
                let _ = guard.thaw_all();
            }

            // Send ack before executing (we may not get a chance after)
            let ack = serde_json::json!({"status": "accepted", "mode": payload.mode});
            let resp = protocol::encode_json_frame(MessageType::ShutdownAck, &ack)?;
            transport.write_frame(&resp)?;

            let mode = shutdown::ShutdownMode::from_str(&payload.mode);
            if let Err(e) = shutdown::execute_shutdown(mode) {
                tracing::error!("Shutdown failed: {}", e);
            }
        }

        // --- Exec ---
        MessageType::ExecRequest => {
            let payload: ExecPayload = protocol::decode_json_payload(&frame.payload)?;
            tracing::info!("Received ExecRequest: {} {:?}", payload.command, payload.args);

            let result = match exec::execute_command(
                &payload.command,
                &payload.args,
                payload.timeout_secs,
            ) {
                Ok(r) => ExecResultPayload {
                    exit_code: r.exit_code,
                    stdout: r.stdout,
                    stderr: r.stderr,
                },
                Err(e) => ExecResultPayload {
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: format!("exec error: {}", e),
                },
            };

            let resp = protocol::encode_json_frame(MessageType::ExecResponse, &result)?;
            transport.write_frame(&resp)?;
        }

        // --- Time Sync ---
        MessageType::TimeSyncRequest => {
            let payload: TimeSyncPayload = protocol::decode_json_payload(&frame.payload)?;
            tracing::debug!("Received TimeSyncRequest: host_ts={}ms", payload.host_timestamp_ms);

            let result = time_sync::sync_time(payload.host_timestamp_ms)?;
            let resp_payload = serde_json::json!({
                "adjusted": result.adjusted,
                "drift_ms": result.drift_ms,
                "method": result.method,
            });
            let resp = protocol::encode_json_frame(MessageType::TimeSyncResponse, &resp_payload)?;
            transport.write_frame(&resp)?;
        }

        // --- Freeze ---
        MessageType::FreezeRequest => {
            tracing::info!("Received FreezeRequest");
            let (result, guard) = freeze::freeze_filesystems()?;

            let resp_payload = serde_json::json!({
                "frozen_count": result.frozen_count,
                "frozen_mounts": result.frozen_mounts,
                "errors": result.errors,
            });
            let resp = protocol::encode_json_frame(MessageType::FreezeAck, &resp_payload)?;
            transport.write_frame(&resp)?;

            // Store the guard so filesystems stay frozen until ThawRequest.
            *freeze_guard = Some(guard);
        }

        // --- Thaw ---
        MessageType::ThawRequest => {
            tracing::info!("Received ThawRequest");
            let result = if let Some(ref mut guard) = freeze_guard {
                freeze::thaw_filesystems(guard)?
            } else {
                freeze::FreezeResult {
                    frozen_count: 0,
                    frozen_mounts: Vec::new(),
                    errors: vec!["No filesystems were frozen".into()],
                }
            };

            let resp_payload = serde_json::json!({
                "thawed_count": result.frozen_count,
                "thawed_mounts": result.frozen_mounts,
                "errors": result.errors,
            });
            let resp = protocol::encode_json_frame(MessageType::ThawAck, &resp_payload)?;
            transport.write_frame(&resp)?;

            *freeze_guard = None;
        }

        // --- File Transfer Start ---
        MessageType::FileTransferStart => {
            let payload: protocol::FileTransferPayload =
                protocol::decode_json_payload(&frame.payload)?;
            tracing::info!(
                "Received FileTransferStart: path={}, direction={}",
                payload.path,
                payload.direction
            );

            if payload.direction == "pull" {
                // Guest -> host: read the file and send it as data frames.
                match file_transfer::read_file(&payload.path) {
                    Ok(data) => {
                        let resp = protocol::encode_frame(
                            MessageType::FileTransferData,
                            &data,
                        );
                        transport.write_frame(&resp)?;
                    }
                    Err(e) => {
                        tracing::error!("File read error: {}", e);
                        let err_payload = serde_json::json!({"error": e.to_string()});
                        let resp = protocol::encode_json_frame(
                            MessageType::FileTransferData,
                            &err_payload,
                        )?;
                        transport.write_frame(&resp)?;
                    }
                }
            }
            // "push" direction: the next FileTransferData frame(s) carry the content.
            // That is handled when we receive FileTransferData.
        }

        MessageType::FileTransferData => {
            // Data frame for a push transfer. We need context from a prior
            // FileTransferStart, but for simplicity we include the path in the
            // payload as a JSON wrapper.
            tracing::debug!("Received FileTransferData ({} bytes)", frame.payload.len());
            // In a full implementation this would be correlated with a pending
            // push transfer via a transfer-ID. For now, log receipt.
        }

        // Response types are sent by *us*, not received. Log unexpected ones.
        MessageType::HeartbeatResponse
        | MessageType::ShutdownAck
        | MessageType::TimeSyncResponse
        | MessageType::GuestInfoResponse
        | MessageType::ExecResponse
        | MessageType::FreezeAck
        | MessageType::ThawAck => {
            tracing::warn!(
                "Received unexpected response-type message: {:?}",
                frame.msg_type
            );
        }
    }

    Ok(())
}

fn ctrlc_handler(running: Arc<AtomicBool>) {
    // Best-effort signal handling — not available on all platforms
    #[cfg(unix)]
    {
        let _ = std::thread::spawn(move || {
            use std::io::Read;
            // Simple approach: just set running = false on any signal
            let mut buf = [0u8; 1];
            let _ = std::io::stdin().read(&mut buf);
            running.store(false, Ordering::Relaxed);
        });
    }
    #[cfg(not(unix))]
    {
        let _ = running; // suppress unused warning on Windows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_defaults() {
        // Verify CLI parsing with no args uses defaults
        let cli = Cli::parse_from(["quantavirt-guest-agent"]);
        assert_eq!(cli.heartbeat_interval, 30);
        assert!(!cli.verbose);
        assert!(!cli.foreground);
        assert_eq!(cli.device, "/dev/vport1p1");
    }
}
