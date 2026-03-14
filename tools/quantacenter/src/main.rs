// ===========================================================================
// QuantaCenter — Multi-host Orchestration Daemon
// File: tools/quantacenter/src/main.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Central management daemon for QuantaVirt hypervisor clusters.
// Provides REST API with PQC-TLS 1.3 (ML-KEM-768 hybrid key exchange),
// persistent inventory (SQLite), host health polling, VM placement,
// and migration orchestration.

#![allow(dead_code)]

mod api;
mod agent;
mod automation;
mod config;
mod db;
mod dr;
mod drs;
mod ha;
mod metrics;
mod migration;
mod registry;
mod san;
mod scheduler;
mod sdn;
mod tls;

use anyhow::Result;
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "quantacenterd")]
#[command(author = "Dyber, Inc.")]
#[command(version)]
#[command(about = "QuantaCenter — Multi-host orchestration for QuantaVirt")]
struct Cli {
    /// Path to configuration file
    #[arg(short, long, default_value = "quantacenter.toml")]
    config: PathBuf,

    /// Override listen port
    #[arg(short, long)]
    port: Option<u16>,

    /// Disable TLS (development only)
    #[arg(long, default_value_t = false)]
    no_tls: bool,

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

    // Open database
    let database = db::Database::open(&cfg.database.path)?;

    // Build app state
    let state = Arc::new(api::AppState { db: database.clone() });

    // Build router
    let app = api::router(state);

    let addr: SocketAddr = format!("{}:{}", cfg.server.host, cfg.server.port).parse()?;

    // Start background services
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let _poller = agent::start_poller(database.clone(), cfg.poller.clone(), shutdown_rx.clone());
    let _ha_monitor = ha::start_ha_monitor(database.clone(), cfg.poller.clone(), shutdown_rx.clone());
    let _metrics_collector = metrics::start_metrics_collector(database.clone(), cfg.poller.interval_secs, shutdown_rx.clone());
    let _drs_engine = drs::start_drs_engine(database.clone(), shutdown_rx);

    if cfg.tls.enabled {
        // PQC-TLS mode
        let tls_config = tls::build_server_config(&cfg.tls)?;

        tracing::info!(
            "QuantaCenter listening on https://{} (PQC-TLS 1.3, ML-KEM-768)",
            addr
        );

        let rustls_config = axum_server::tls_rustls::RustlsConfig::from_config(tls_config);
        axum_server::bind_rustls(addr, rustls_config)
            .serve(app.into_make_service())
            .await?;
    } else {
        tracing::warn!("TLS DISABLED — running in plaintext HTTP mode (dev only)");
        tracing::info!("QuantaCenter listening on http://{}", addr);

        let listener = tokio::net::TcpListener::bind(addr).await?;
        axum::serve(listener, app).await?;
    }

    // Signal shutdown
    let _ = shutdown_tx.send(true);

    Ok(())
}
