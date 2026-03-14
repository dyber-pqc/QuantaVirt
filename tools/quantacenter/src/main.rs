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
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::TraceLayer;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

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

    // Load config (logging format comes from config file)
    let using_defaults;
    let mut cfg = if cli.config.exists() {
        using_defaults = false;
        config::Config::load(&cli.config)?
    } else {
        using_defaults = true;
        config::Config::default_config()
    };

    // Initialize structured logging — must happen before any tracing calls
    let log_level = if cli.verbose { "debug" } else { "info" };
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| {
            tracing_subscriber::EnvFilter::new(format!(
                "quantacenterd={level},quantacenter={level},tower_http={level}",
                level = log_level
            ))
        });

    let registry = tracing_subscriber::registry().with(env_filter);

    if cfg.logging.format == "json" {
        // Structured JSON output for production / log aggregation
        registry
            .with(tracing_subscriber::fmt::layer().json().with_target(true))
            .init();
    } else {
        // Human-readable output for development
        registry
            .with(tracing_subscriber::fmt::layer().with_target(true))
            .init();
    }

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        log_format = cfg.logging.format.as_str(),
        "QuantaCenter starting"
    );
    if using_defaults {
        tracing::info!("No config file found, using defaults");
    }

    if let Some(port) = cli.port {
        cfg.server.port = port;
    }
    if cli.no_tls {
        cfg.tls.enabled = false;
    }

    // Auto-generate JWT secret if not configured (required for auth enforcement)
    if cfg.auth.jwt_secret.is_none() {
        let secret = uuid::Uuid::new_v4().to_string();
        tracing::info!("No jwt_secret configured — auto-generated for this session");
        cfg.auth.jwt_secret = Some(secret);
    }

    // Open database
    let database = db::Database::open(&cfg.database.path)?;

    // Bootstrap default admin user on first run
    match database.bootstrap_admin() {
        Ok(Some(password)) => {
            tracing::warn!("============================================================");
            tracing::warn!("  FIRST RUN: Default admin user created");
            tracing::warn!("  Username: admin");
            tracing::warn!("  Password: {}", password);
            tracing::warn!("  SAVE THIS PASSWORD — it will not be shown again!");
            tracing::warn!("============================================================");
        }
        Ok(None) => {} // Users already exist
        Err(e) => tracing::error!("Failed to bootstrap admin user: {}", e),
    }

    // Bootstrap default project on first run (Phase 5A)
    // Use the admin user as the project creator
    let admin_id = database
        .get_user_by_username("admin")
        .ok()
        .flatten()
        .map(|u| u.id)
        .unwrap_or_else(|| "admin".to_string());
    match database.bootstrap_default_project(&admin_id) {
        Ok(Some(_)) => tracing::info!("Default project created and existing resources assigned"),
        Ok(None) => {} // Projects already exist
        Err(e) => tracing::error!("Failed to bootstrap default project: {}", e),
    }

    // Build app state
    let rate_limiter = api::rate_limit::RateLimiter::new(cfg.rate_limit.clone());
    let state = Arc::new(api::AppState {
        db: database.clone(),
        auth_config: cfg.auth.clone(),
        rate_limit_config: cfg.rate_limit.clone(),
        rate_limiter,
    });

    // Build router with request tracing and unique request IDs
    let x_request_id = axum::http::HeaderName::from_static("x-request-id");
    let app = api::router(state)
        // Propagate request-id to response headers
        .layer(PropagateRequestIdLayer::new(x_request_id.clone()))
        // HTTP trace layer — logs method, path, status, latency
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(tower_http::trace::DefaultMakeSpan::new().level(tracing::Level::INFO))
                .on_response(tower_http::trace::DefaultOnResponse::new().level(tracing::Level::INFO)),
        )
        // Assign a UUID to every incoming request
        .layer(SetRequestIdLayer::new(x_request_id, MakeRequestUuid));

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
