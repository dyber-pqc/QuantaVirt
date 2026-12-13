// ===========================================================================
// QuantaCenter API Router
// File: tools/quantacenter/src/api/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

pub mod audit;
pub mod auth;
pub mod auth_providers;
pub mod authz;
pub mod backup;
pub mod console;
pub mod crypto;
pub mod disk_keys;
pub mod dr_api;
pub mod drs_api;
pub mod error;
pub mod guest_api;
pub mod ha;
pub mod hosts;
pub mod images;
pub mod login_throttle;
pub mod metrics_api;
pub mod migrations;
pub mod networks;
pub mod notifications;
pub mod oidc;
pub mod openapi;
pub mod policies;
pub mod projects;
pub mod prometheus;
pub mod protect;
pub mod rate_limit;
pub mod rbac;
pub mod san_api;
pub mod sdn_api;
pub mod snapshots;
pub mod stacks;
pub mod storage;
pub mod system;
pub mod templates;
pub mod users;
pub mod vault;
pub mod vms;
pub mod webhooks;

use crate::config::{AuthConfig, RateLimitConfig};
use crate::db::Database;
use crate::services::ServiceRegistry;
use axum::{
    middleware,
    routing::{get, post},
    Router,
};
use std::sync::Arc;

/// Shared application state passed to all handlers.
#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub auth_config: AuthConfig,
    pub rate_limit_config: RateLimitConfig,
    pub rate_limiter: rate_limit::RateLimiter,
    /// AES-256-GCM master key for the secrets vault.
    /// None = vault is sealed (no encrypt/decrypt).
    pub vault_key: Option<zeroize::Zeroizing<[u8; 32]>>,
    /// Whether TLS is enabled (reported in health check).
    pub tls_enabled: bool,
    /// Whether PQC-hybrid key exchange (X25519MLKEM768) is available.
    pub pqc_tls_available: bool,
    /// Active TLS key exchange algorithm (e.g. "x25519_mlkem768" or "x25519").
    pub tls_kex_algorithm: String,
    /// Background service health tracker.
    pub service_registry: Arc<ServiceRegistry>,
    /// Shared, authenticated HTTP client for calling host agents.
    pub agent_http: crate::agent::client::AgentHttp,
    /// Shared token that host agents must present on heartbeats (unless the
    /// host has its own). `None` = fail closed.
    pub agent_token: Option<String>,
    /// Whether a heartbeat from an unknown host registers it
    /// (`[agent] auto_register`).
    pub agent_auto_register: bool,
    /// QuantaProtect restores started through the API (in memory).
    pub restore_jobs: protect::RestoreJobs,
    /// Live migrations: concurrency limits, cancellation (migration/).
    pub migrations: Arc<crate::migration::MigrationManager>,
    /// HA settings ([ha]) and a wake-up for the HA monitor (e.g. after a
    /// VM moved, so the agents' HA VM lists follow at once).
    pub ha: crate::config::HaSettings,
    pub ha_kick: Arc<tokio::sync::Notify>,
    /// What the HA monitor last saw (quorum, fencing), for the API.
    pub ha_view: Arc<std::sync::Mutex<crate::ha::HaView>>,
}

/// Build the full API router.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .nest("/api/v1", api_routes(state.clone()))
        // Prometheus metrics endpoint — no auth required
        .route("/metrics", get(prometheus::metrics_handler))
        // OpenAPI spec — no auth required
        .route("/api/v1/openapi.json", get(openapi::openapi_handler))
        .with_state(state)
}

fn api_routes(state: Arc<AppState>) -> Router<Arc<AppState>> {
    // -----------------------------------------------------------------------
    // Public routes — no authentication required
    // -----------------------------------------------------------------------
    let public = Router::new()
        .nest("/auth", auth::public_routes())
        // Phase 7B: OIDC SSO public endpoints (no auth required)
        .nest("/auth/oidc", oidc::public_routes())
        // Host agent heartbeat — no auth (machine-to-machine)
        .route("/hosts/heartbeat", post(hosts::receive_heartbeat_public))
        // Browser console WebSocket: authenticated by a single-use console
        // ticket (browsers cannot send an Authorization header here)
        .route("/vms/:id/console/ws", get(console::vm_console_ws));

    // -----------------------------------------------------------------------
    // RBAC Group 1: Per-handler checks (users already enforce admin/self)
    // Also includes auth protected routes (logout, whoami) and the
    // permissions endpoint.
    // -----------------------------------------------------------------------
    let user_routes = Router::new()
        .nest("/auth", auth::protected_routes())
        .route("/auth/permissions", get(rbac::get_permissions))
        .nest("/users", users::routes())
        // Phase 4C: Audit log queries (admin only, per-handler checks)
        .nest("/audit", audit::routes())
        // Phase 5A: Projects / multi-tenancy (per-handler project-level RBAC)
        .nest("/projects", projects::routes())
        // Phase 7A: Auth provider management (admin only, per-handler checks)
        .nest("/auth-providers", auth_providers::routes())
        // Phase 7B: OIDC device approval (requires auth — user approves device code)
        .nest("/auth/oidc", oidc::protected_routes());

    // -----------------------------------------------------------------------
    // RBAC Group 2: Operator+ for writes, Viewer+ for reads
    // Covers: hosts, vms, storage, networks, migrations, images, stacks,
    //         metrics/alerts, san, sdn, guest
    // -----------------------------------------------------------------------
    let operator_routes = Router::new()
        .nest("/hosts", hosts::routes())
        .nest("/vms", vms::routes())
        // VNC WebSocket console proxy
        .route("/vms/:id/console", get(console::vm_console))
        .route(
            "/vms/:id/console/ticket",
            post(console::create_console_ticket),
        )
        // Phase 6A: VM-scoped snapshot routes
        .nest("/vms/:vm_id/snapshots", snapshots::vm_routes())
        .nest("/snapshots", snapshots::routes())
        // Phase 6B: VM clone + templates
        .nest("/vms/:vm_id/clone", templates::clone_route())
        .nest("/templates", templates::routes())
        .nest("/storage", storage::routes())
        .nest("/networks", networks::routes())
        .nest("/migrations", migrations::routes())
        .nest("/images", images::routes())
        .nest("/stacks", stacks::routes())
        .nest("/metrics", metrics_api::routes())
        // Phase 3C platform services
        .nest("/san", san_api::routes())
        .nest("/sdn", sdn_api::routes())
        .nest("/guest", guest_api::routes())
        // Phase 6C: Notification channels
        .nest("/notifications", notifications::routes())
        // Phase 6E: Webhooks / Event subscriptions
        .nest("/webhooks", webhooks::routes())
        // Phase 7C: Secrets vault
        .nest("/secrets", vault::routes())
        // Track A: VADP-compatible backup integration API (CBT, snapshots, disk reads)
        .nest("/backup", backup::routes())
        // Track B: QuantaProtect native backup (targets, policies, jobs, restore)
        .nest("/protect", protect::routes())
        .layer(middleware::from_fn(rbac::operator_write_viewer_read));

    // -----------------------------------------------------------------------
    // RBAC Group 3: Admin for writes, Viewer+ for reads
    // Covers: HA, DRS, DR — cluster-critical configuration
    // -----------------------------------------------------------------------
    let admin_config_routes = Router::new()
        .nest("/ha", ha::routes())
        .nest("/drs", drs_api::routes())
        .nest("/dr", dr_api::routes())
        // Phase 8A: Policy Engine
        .nest("/policies", policies::routes())
        .layer(middleware::from_fn(rbac::admin_write_viewer_read));

    // -----------------------------------------------------------------------
    // RBAC Group 4: Read-only — any authenticated user (viewer+)
    // Covers: cluster status/health/events, crypto status
    // -----------------------------------------------------------------------
    let readonly_routes = Router::new()
        .nest("/cluster", system::routes())
        .nest("/crypto", crypto::routes());

    // -----------------------------------------------------------------------
    // Assemble: all protected routes share auth + rate-limit + audit.
    // Layer order: last applied = outermost (runs first).
    //   1. audit_middleware    (innermost — records mutations)
    //   2. rate_limit_middleware (middle — rejects excess requests)
    //   3. auth_middleware     (outermost — validates JWT/API key first)
    // -----------------------------------------------------------------------
    let protected = Router::new()
        .merge(user_routes)
        .merge(operator_routes)
        .merge(admin_config_routes)
        .merge(readonly_routes)
        // Innermost: audit recording (needs Claims from auth)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            audit::audit_middleware,
        ))
        // Middle: rate limiting (needs Claims from auth)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit::rate_limit_middleware,
        ))
        // Outermost: authentication (runs first)
        .layer(middleware::from_fn_with_state(state, auth::auth_middleware));

    Router::new().merge(public).merge(protected)
}
