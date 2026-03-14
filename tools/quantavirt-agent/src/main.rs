// ===========================================================================
// QuantaVirt Host Agent — Per-Node Management Daemon
// File: tools/quantavirt-agent/src/main.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Lightweight daemon running on each QuantaVirt node. Provides:
// - Health endpoint for QuantaCenter poller (GET /api/v1/system/health)
// - Heartbeat sender to QuantaCenter (POST /api/v1/hosts/heartbeat)
// - System metrics collection (CPU, memory, disk, network)
// - VM lifecycle control (start/stop via local hypervisor) — Phase 3B Step 2
//
// This is the prerequisite (3B.0) for all Phase 3B enterprise features:
// HA, DRS, Observability, Image Registry, Automation, and Site Recovery.

#![allow(dead_code)]

mod api;
mod config;
mod controller;
mod guest;
mod health;
mod heartbeat;
mod metrics;
mod san;
mod sdn;
mod state;
mod tls;

use anyhow::Result;
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "quantavirt-agent")]
#[command(author = "Dyber, Inc.")]
#[command(version)]
#[command(about = "QuantaVirt Host Agent — per-node daemon for QuantaCenter orchestration")]
struct Cli {
    /// Path to configuration file
    #[arg(short, long, default_value = "quantavirt-agent.toml")]
    config: PathBuf,

    /// Override listen port
    #[arg(short, long)]
    port: Option<u16>,

    /// Override node name (default: hostname)
    #[arg(short, long)]
    name: Option<String>,

    /// Disable TLS (development only)
    #[arg(long, default_value_t = false)]
    no_tls: bool,

    /// Disable heartbeat sender (standalone mode)
    #[arg(long, default_value_t = false)]
    no_heartbeat: bool,

    /// Enable verbose logging
    #[arg(short, long, default_value_t = false)]
    verbose: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Initialize logging
    let log_level = if cli.verbose {
        tracing::Level::DEBUG
    } else {
        tracing::Level::INFO
    };
    tracing_subscriber::fmt()
        .with_max_level(log_level)
        .init();

    // Load config
    let mut cfg = if cli.config.exists() {
        config::Config::load(&cli.config)?
    } else {
        tracing::info!("No config file found, using defaults");
        config::Config::default_config()
    };

    if let Some(port) = cli.port {
        cfg.server.port = port;
    }
    if cli.no_tls {
        cfg.tls.enabled = false;
    }

    // Determine node name
    let node_name = cli.name
        .or_else(|| cfg.center.node_name.clone())
        .unwrap_or_else(|| {
            std::env::var("HOSTNAME")
                .or_else(|_| std::env::var("COMPUTERNAME"))
                .unwrap_or_else(|_| "unknown-host".to_string())
        });

    // Build self-address for QuantaCenter registration
    let self_address = heartbeat::build_self_address(&cfg);

    tracing::info!("Node name: {}", node_name);
    tracing::info!("Self address: {}", self_address);

    // Build app state
    let agent_state = Arc::new(state::AgentState::new(
        cfg.clone(),
        node_name,
        self_address,
    ));

    // Build router
    let app = api::router(agent_state.clone());

    let addr: SocketAddr = format!("{}:{}", cfg.server.host, cfg.server.port).parse()?;

    // Start heartbeat sender (unless disabled)
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let _heartbeat_handle = if !cli.no_heartbeat {
        tracing::info!(
            "Heartbeat sender enabled → {} (every {}s)",
            cfg.center.url,
            cfg.center.heartbeat_interval_secs
        );
        Some(heartbeat::start_heartbeat(agent_state.clone(), shutdown_rx))
    } else {
        tracing::info!("Heartbeat sender disabled (standalone mode)");
        None
    };

    if cfg.tls.enabled {
        let tls_config = tls::build_server_config(&cfg.tls)?;

        tracing::info!(
            "QuantaVirt Agent listening on https://{} (PQC-TLS 1.3, ML-KEM-768)",
            addr
        );

        let rustls_config = axum_server::tls_rustls::RustlsConfig::from_config(tls_config);
        axum_server::bind_rustls(addr, rustls_config)
            .serve(app.into_make_service())
            .await?;
    } else {
        tracing::warn!("TLS DISABLED — running in plaintext HTTP mode (dev only)");
        tracing::info!("QuantaVirt Agent listening on http://{}", addr);

        let listener = tokio::net::TcpListener::bind(addr).await?;
        axum::serve(listener, app).await?;
    }

    // Signal shutdown
    let _ = shutdown_tx.send(true);

    Ok(())
}
