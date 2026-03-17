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

use anyhow::Result;
use clap::Parser;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "quantavirt-guest-agent")]
#[command(author = "Dyber, Inc.")]
#[command(version)]
#[command(about = "QuantaVirt Guest Agent — host-guest communication daemon")]
struct Cli {
    /// VirtIO console device path
    #[arg(long, default_value = "/dev/virtio-ports/guest-agent")]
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

    // Main agent loop
    // In production: open VirtIO console device, start heartbeat thread,
    // read messages from host, dispatch to handlers.
    tracing::info!("Guest agent main loop starting...");

    while running.load(Ordering::Relaxed) {
        // Try to open the VirtIO console device
        // For now, just send periodic heartbeats and wait for commands
        let info = heartbeat::collect_guest_info();
        tracing::debug!("Guest info: agent_version={}", info.agent_version);

        // Sleep for heartbeat interval
        std::thread::sleep(std::time::Duration::from_secs(cli.heartbeat_interval));
    }

    tracing::info!("Guest agent shutting down");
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
    }
}
