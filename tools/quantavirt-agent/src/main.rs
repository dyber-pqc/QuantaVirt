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
mod backup;
mod cluster;
mod config;
mod console;
mod controller;
mod disk_key;
mod guest;
mod health;
mod heartbeat;
mod host_paths;
mod hw;
mod metrics;
mod migration;
mod offload;
mod san;
mod sdn;
mod state;
mod tls;
mod tpm;
mod vm_launcher;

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

    /// Print a host compatibility report (CPU virtualization, KVM, IOMMU,
    /// RAM, GPUs and accelerator cards) and exit. Exit code 1 on failure.
    #[arg(long, default_value_t = false)]
    hw_report: bool,

    /// With --hw-report: emit JSON instead of text.
    #[arg(long, default_value_t = false, requires = "hw_report")]
    json: bool,

    /// With --hw-report: read sysfs/procfs under this root (testing).
    #[arg(long, hide = true)]
    hw_root: Option<PathBuf>,

    /// Assess whether a PCI device (e.g. 0000:01:00.0) can be passed
    /// through to a VM: IOMMU group, sibling functions, SR-IOV state,
    /// driver. Prints JSON; exit code 2 if blocked.
    #[arg(long, value_name = "PCI_ADDRESS", conflicts_with = "hw_report")]
    passthrough_check: Option<String>,

    /// Hand a PCI device and its sibling functions to vfio-pci (what VM
    /// launch does) and print the resulting assessment as JSON.
    #[arg(long, value_name = "PCI_ADDRESS", conflicts_with_all = ["hw_report", "passthrough_check"])]
    passthrough_bind: Option<String>,

    /// Run the fence watchdog instead of the agent: kill this host's HA VMs
    /// when the cluster lease in [cluster] lease_file lapses, even if the
    /// agent has died. Run it as its own service next to the agent.
    #[arg(long, default_value_t = false)]
    fence_watchdog: bool,

    /// With --fence-watchdog: also pet this hardware watchdog device (e.g.
    /// /dev/watchdog) while the lease is valid or its VMs are dead, so the
    /// host is reset if the watchdog dies or cannot kill a fenced VM.
    #[arg(long, value_name = "DEVICE", requires = "fence_watchdog")]
    hw_watchdog: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    if let Some(addr) = cli
        .passthrough_check
        .as_ref()
        .or(cli.passthrough_bind.as_ref())
    {
        let paths = match cli.hw_root {
            Some(ref root) => hw::HostPaths::under(root),
            None => hw::HostPaths::system(),
        };
        let result = if cli.passthrough_bind.is_some() {
            hw::passthrough::bind_to_vfio(&paths, addr)
        } else {
            hw::passthrough::assess(addr, &hw::pci::scan(&paths))
        };
        match result {
            Ok(a) => {
                println!("{}", serde_json::to_string_pretty(&a)?);
                std::process::exit(if a.verdict == hw::passthrough::Verdict::Blocked {
                    2
                } else {
                    0
                });
            }
            Err(e) => {
                eprintln!("error: {}", e);
                std::process::exit(1);
            }
        }
    }

    if cli.hw_report {
        let paths = match cli.hw_root {
            Some(ref root) => hw::HostPaths::under(root),
            None => hw::HostPaths::system(),
        };
        let report = hw::compat::host_report(&paths);
        if cli.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            print!("{}", report.to_text());
        }
        std::process::exit(if report.status == hw::compat::Status::Fail {
            1
        } else {
            0
        });
    }

    // Load config (logging format comes from config)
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
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new(format!(
            "quantavirt_agent={level},tower_http={level}",
            level = log_level
        ))
    });

    let registry = tracing_subscriber::registry().with(env_filter);

    if cfg.logging.format == "json" {
        registry
            .with(tracing_subscriber::fmt::layer().json().with_target(true))
            .init();
    } else {
        registry
            .with(tracing_subscriber::fmt::layer().with_target(true))
            .init();
    }

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        log_format = cfg.logging.format.as_str(),
        "QuantaVirt Agent starting"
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

    if cli.fence_watchdog {
        return cluster::run_watchdog(&cfg.cluster.lease_file, cli.hw_watchdog.as_deref());
    }

    // Determine node name
    let node_name = cli
        .name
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

    // The agent certificate serves the API and also authenticates this agent
    // to its peers for live migration, so load it once for both.
    let cert_and_key = match tls::load_cert_and_key(&cfg.tls) {
        Ok(pair) => Some(pair),
        Err(e) if !cfg.tls.enabled => {
            tracing::warn!("No agent certificate ({:#}); live migration is disabled", e);
            None
        }
        Err(e) => return Err(e),
    };

    // Build app state
    let mut agent_state = state::AgentState::new(cfg.clone(), node_name, self_address);
    if let Some((cert_pem, key_pem)) = &cert_and_key {
        match tls::migration_identity(cert_pem, key_pem) {
            Ok(identity) => {
                tracing::info!(
                    "Live migration: hybrid PQC mutual TLS ({}), agent certificate {}",
                    quantavirt_tls::hybrid::REQUIRED_GROUP_NAME,
                    quantavirt_tls::format_fingerprint(&identity.fingerprint())
                );
                agent_state.set_identity(Arc::new(identity));
            }
            Err(e) => tracing::warn!("Live migration disabled: {:#}", e),
        }
    }
    let agent_state = Arc::new(agent_state);

    // VMs of an earlier agent run on. Take them back before anything asks
    // for VMs, and before the lease is evaluated.
    let receiving = offload::blocking(|| {
        agent_state.vm_controller.adopt();
        agent_state.vm_controller.vm_manager.started_for_migration()
    });

    // Cluster quorum lease (needs the agent certificate).
    if cfg.cluster.enabled && agent_state.migration_identity.is_some() {
        cluster::start(agent_state.clone()).await?;
    } else if cfg.cluster.enabled {
        tracing::warn!("Cluster membership disabled: this agent has no certificate");
    }

    let st = agent_state.clone();
    tokio::task::spawn_blocking(move || {
        st.vm_controller
            .vm_manager
            .drop_broken_migrations(receiving)
    });

    // Build router with request tracing and unique request IDs
    let x_request_id = axum::http::HeaderName::from_static("x-request-id");
    let app = api::router(agent_state.clone())
        .layer(PropagateRequestIdLayer::new(x_request_id.clone()))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(
                    tower_http::trace::DefaultMakeSpan::new().level(tracing::Level::INFO),
                )
                .on_response(
                    tower_http::trace::DefaultOnResponse::new().level(tracing::Level::INFO),
                ),
        )
        .layer(SetRequestIdLayer::new(x_request_id, MakeRequestUuid));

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
        let (cert_pem, key_pem) = cert_and_key
            .as_ref()
            .expect("certificate is loaded when TLS is enabled");
        let tls_config = tls::build_server_config_from_pem(cert_pem, key_pem, cfg.tls.pqc)?;

        tracing::info!(
            "QuantaVirt Agent listening on https://{} ({})",
            addr,
            cfg.tls.pqc.describe()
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
