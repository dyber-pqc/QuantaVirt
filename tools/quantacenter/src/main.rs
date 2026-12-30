// ===========================================================================
// QuantaCenter — Multi-host Orchestration Daemon
// File: tools/quantacenter/src/main.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Central management daemon for QuantaVirt hypervisor clusters.
// Provides REST API over TLS 1.3 (X25519MLKEM768 hybrid key exchange),
// persistent inventory (FortressQL — PostgreSQL 17 + PQC), host health
// polling, VM placement, and migration orchestration.

#![allow(dead_code)]

mod agent;
mod api;
mod automation;
mod backup_scheduler;
mod compliance;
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
mod services;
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
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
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

    // Connect to FortressQL database
    let database = db::Database::connect(&cfg.database).await?;

    // Bootstrap default admin user on first run. Its password goes to a file
    // only this service's user can read, never to the log (journals and log
    // files are read by more people than should hold the admin password).
    match database.count_users().await {
        Ok(0) => {
            let password = db::users::generate_initial_password();
            let path = std::path::Path::new(INITIAL_ADMIN_PASSWORD_FILE);
            let shown = std::env::current_dir()
                .map(|d| d.join(path))
                .unwrap_or_else(|_| path.to_path_buf());
            match write_secret_file(path, &password) {
                Ok(()) => match database.create_bootstrap_admin(&password).await {
                    Ok(()) => {
                        tracing::warn!(
                            "FIRST RUN: created user 'admin'; its password is in {} \
                             (readable only by this service's user). Log in, change \
                             the password, then delete the file.",
                            shown.display()
                        );
                    }
                    Err(e) => {
                        let _ = std::fs::remove_file(path);
                        tracing::error!("Failed to bootstrap admin user: {}", e);
                    }
                },
                Err(e) => tracing::error!(
                    "FIRST RUN: admin user NOT created: cannot write its password to {}: {}",
                    shown.display(),
                    e
                ),
            }
        }
        Ok(_) => {} // Users already exist
        Err(e) => tracing::error!("Failed to bootstrap admin user: {}", e),
    }

    // Bootstrap default project on first run (Phase 5A)
    // Use the admin user as the project creator
    let admin_id = database
        .get_user_by_username("admin")
        .await
        .ok()
        .flatten()
        .map(|u| u.id)
        .unwrap_or_else(|| "admin".to_string());
    match database.bootstrap_default_project(&admin_id).await {
        Ok(Some(_)) => tracing::info!("Default project created and existing resources assigned"),
        Ok(None) => {} // Projects already exist
        Err(e) => tracing::error!("Failed to bootstrap default project: {}", e),
    }

    // Bootstrap default local auth provider (Phase 7A)
    match database.bootstrap_local_provider().await {
        Ok(true) => tracing::info!("Default 'local' auth provider created"),
        Ok(false) => {} // Providers already exist
        Err(e) => tracing::error!("Failed to bootstrap local auth provider: {}", e),
    }

    // Check the audit log's hash chain in the background and log the head,
    // so the service log records what the chain was at each start.
    {
        let db = database.clone();
        tokio::spawn(async move {
            match db.verify_audit_chain().await {
                Ok(r) if r.intact => tracing::info!(
                    target: "quantacenter::audit_chain",
                    verified = r.verified_entries,
                    unchained = r.unchained_entries,
                    head_id = ?r.head_id,
                    head_hash = r.head_hash.as_deref().unwrap_or("-"),
                    "audit chain intact"
                ),
                Ok(r) => tracing::error!(
                    target: "quantacenter::audit_chain",
                    first_broken_id = ?r.first_broken_id,
                    problem = r.problem.as_deref().unwrap_or(""),
                    "AUDIT LOG TAMPERED: hash chain broken"
                ),
                Err(e) => tracing::warn!("Could not verify the audit chain: {e:#}"),
            }
        });
    }

    // Derive vault master key (Phase 7C: Secrets Vault)
    let vault_key: Option<zeroize::Zeroizing<[u8; 32]>> = {
        let passphrase = cfg
            .vault
            .master_passphrase
            .clone()
            .or_else(|| std::env::var("QUANTACENTER_VAULT_KEY").ok());
        match passphrase {
            Some(ref pass) if !pass.is_empty() => {
                if pass.len() < 12 {
                    tracing::warn!(
                        "Vault passphrase is short (<12 chars); use a high-entropy passphrase"
                    );
                }
                // Argon2id with the installation's random salt; also
                // re-encrypts secrets from before per-installation salts.
                // A wrong passphrase leaves the vault sealed (fail closed).
                match api::vault::unseal(&database, pass).await {
                    Ok(key) => {
                        tracing::info!("Vault unsealed");
                        Some(key)
                    }
                    Err(e) => {
                        tracing::error!("Vault remains SEALED: {e:#}");
                        None
                    }
                }
            }
            _ => {
                tracing::warn!(
                    "No vault passphrase configured — vault is SEALED (secrets metadata only)"
                );
                None
            }
        }
    };

    // TLS policy reported by the health/crypto API (see quantavirt_tls::pqc)
    let pqc_info = tls::configure_pqc_hybrid(cfg.tls.pqc);

    // Build app state
    let rate_limiter = api::rate_limit::RateLimiter::new(cfg.rate_limit.clone());
    let service_registry = Arc::new(services::ServiceRegistry::new());
    // Shared authenticated client for all QuantaCenter -> host-agent calls.
    let agent_http = agent::client::AgentHttp::new(&cfg.agent)?;
    agent_http.refresh_hosts(&database).await;
    let agent_token = cfg
        .agent
        .token
        .clone()
        .or_else(|| std::env::var("QUANTAVIRT_AGENT_TOKEN").ok())
        .filter(|t| !t.is_empty());
    // The backup scheduler resolves vault-held S3 credentials itself.
    let scheduler_vault_key = vault_key.clone();
    let state = Arc::new(api::AppState {
        db: database.clone(),
        auth_config: cfg.auth.clone(),
        rate_limit_config: cfg.rate_limit.clone(),
        rate_limiter,
        vault_key,
        tls_enabled: cfg.tls.enabled,
        pqc_tls_available: pqc_info.pqc_available,
        tls_kex_algorithm: pqc_info.kex_algorithm.clone(),
        service_registry: service_registry.clone(),
        agent_http: agent_http.clone(),
        agent_token,
        agent_auto_register: cfg.agent.auto_register,
        restore_jobs: Default::default(),
        migrations: Arc::new(migration::MigrationManager::new(cfg.migration.clone())),
        ha: cfg.ha.clone(),
        ha_kick: Arc::new(tokio::sync::Notify::new()),
        ha_view: Default::default(),
    });

    // Build router with request tracing and unique request IDs
    let x_request_id = axum::http::HeaderName::from_static("x-request-id");
    let app = api::router(state.clone())
        // Propagate request-id to response headers
        .layer(PropagateRequestIdLayer::new(x_request_id.clone()))
        // HTTP trace layer — logs method, path, status, latency
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(
                    tower_http::trace::DefaultMakeSpan::new().level(tracing::Level::INFO),
                )
                .on_response(
                    tower_http::trace::DefaultOnResponse::new().level(tracing::Level::INFO),
                ),
        )
        // Assign a UUID to every incoming request
        .layer(SetRequestIdLayer::new(x_request_id, MakeRequestUuid));

    let addr: SocketAddr = format!("{}:{}", cfg.server.host, cfg.server.port).parse()?;

    // Start background services and register them for health monitoring
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    service_registry.register(
        "host_poller",
        agent::start_poller(
            database.clone(),
            cfg.poller.clone(),
            agent_http.clone(),
            shutdown_rx.clone(),
        ),
    );
    state.migrations.resume(state.clone()).await;
    service_registry.register(
        "ha_monitor",
        ha::start_ha_monitor(state.clone(), shutdown_rx.clone()),
    );
    service_registry.register(
        "metrics_collector",
        metrics::start_metrics_collector(
            database.clone(),
            cfg.poller.interval_secs,
            agent_http.clone(),
            shutdown_rx.clone(),
        ),
    );
    service_registry.register(
        "drs_engine",
        drs::start_drs_engine(database.clone(), shutdown_rx.clone()),
    );
    // Phase 8B: Background compliance scanner
    service_registry.register(
        "compliance_scanner",
        compliance::start_compliance_scanner(database.clone(), None, shutdown_rx.clone()),
    );

    // QuantaProtect: protection-policy schedules, queued backup jobs and
    // retention enforcement.
    service_registry.register(
        "backup_scheduler",
        backup_scheduler::start_backup_scheduler(
            database.clone(),
            agent_http.clone(),
            cfg.backup.clone(),
            scheduler_vault_key,
            shutdown_rx.clone(),
        ),
    );

    // Phase 7B: Periodic cleanup of expired OIDC states and device grants
    let oidc_db = database.clone();
    let mut oidc_shutdown = shutdown_rx.clone();
    service_registry.register(
        "oidc_cleanup",
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(300));
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let states = oidc_db.purge_expired_oidc_states().await.unwrap_or(0);
                        let grants = oidc_db.purge_expired_device_grants().await.unwrap_or(0);
                        if states > 0 || grants > 0 {
                            tracing::debug!(
                                "OIDC cleanup: purged {} expired states, {} expired device grants",
                                states, grants
                            );
                        }
                    }
                    _ = oidc_shutdown.changed() => break,
                }
            }
        }),
    );

    if cfg.tls.enabled {
        // Auto-generate self-signed certificate if no cert files exist
        let cert_file = cfg.tls.cert_dir.join("quantacenter.crt");
        let key_file = cfg.tls.cert_dir.join("quantacenter.key");
        let has_explicit = cfg.tls.cert_path.is_some() && cfg.tls.key_path.is_some();
        if !has_explicit && (!cert_file.exists() || !key_file.exists()) {
            tracing::info!("No TLS certificates found — auto-generating self-signed certificate");
            tls::generate_self_signed_cert("localhost", &cert_file, &key_file)?;
            tracing::warn!(
                "Auto-generated self-signed TLS certificate (replace with CA-signed cert for production)"
            );
        }

        // PQC-TLS mode
        let tls_config = tls::build_server_config(&cfg.tls)?;

        tracing::info!(
            "QuantaCenter listening on https://{} ({})",
            addr,
            cfg.tls.pqc.describe()
        );

        let rustls_config = axum_server::tls_rustls::RustlsConfig::from_config(tls_config);
        axum_server::bind_rustls(addr, rustls_config)
            .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await?;
    } else {
        tracing::warn!("TLS DISABLED — running in plaintext HTTP mode (dev only)");
        tracing::info!("QuantaCenter listening on http://{}", addr);

        let listener = tokio::net::TcpListener::bind(addr).await?;
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await?;
    }

    // Signal shutdown
    let _ = shutdown_tx.send(true);

    Ok(())
}

/// First-run admin password file, relative to the working directory
/// (`/var/lib/quantavirt` under the packaged systemd unit).
const INITIAL_ADMIN_PASSWORD_FILE: &str = "initial-admin-password";

/// Write `secret` to a new file that only the current user can read.
fn write_secret_file(path: &std::path::Path, secret: &str) -> std::io::Result<()> {
    use std::io::Write;
    let _ = std::fs::remove_file(path);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    writeln!(f, "{}", secret)?;
    f.sync_all()
}
