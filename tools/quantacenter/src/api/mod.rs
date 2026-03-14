// ===========================================================================
// QuantaCenter API Router
// File: tools/quantacenter/src/api/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

pub mod audit;
pub mod auth;
pub mod crypto;
pub mod dr_api;
pub mod drs_api;
pub mod guest_api;
pub mod ha;
pub mod hosts;
pub mod images;
pub mod metrics_api;
pub mod migrations;
pub mod networks;
pub mod projects;
pub mod rbac;
pub mod san_api;
pub mod sdn_api;
pub mod stacks;
pub mod storage;
pub mod system;
pub mod users;
pub mod vms;

use crate::config::AuthConfig;
use crate::db::Database;
use axum::{middleware, routing::get, Router};
use std::sync::Arc;

/// Shared application state passed to all handlers.
#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub auth_config: AuthConfig,
}

/// Build the full API router.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .nest("/api/v1", api_routes(state.clone()))
        .with_state(state)
}

fn api_routes(state: Arc<AppState>) -> Router<Arc<AppState>> {
    // -----------------------------------------------------------------------
    // Public routes — no authentication required
    // -----------------------------------------------------------------------
    let public = Router::new()
        .nest("/auth", auth::public_routes());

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
        .nest("/projects", projects::routes());

    // -----------------------------------------------------------------------
    // RBAC Group 2: Operator+ for writes, Viewer+ for reads
    // Covers: hosts, vms, storage, networks, migrations, images, stacks,
    //         metrics/alerts, san, sdn, guest
    // -----------------------------------------------------------------------
    let operator_routes = Router::new()
        .nest("/hosts", hosts::routes())
        .nest("/vms", vms::routes())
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
        .layer(middleware::from_fn(rbac::operator_write_viewer_read));

    // -----------------------------------------------------------------------
    // RBAC Group 3: Admin for writes, Viewer+ for reads
    // Covers: HA, DRS, DR — cluster-critical configuration
    // -----------------------------------------------------------------------
    let admin_config_routes = Router::new()
        .nest("/ha", ha::routes())
        .nest("/drs", drs_api::routes())
        .nest("/dr", dr_api::routes())
        .layer(middleware::from_fn(rbac::admin_write_viewer_read));

    // -----------------------------------------------------------------------
    // RBAC Group 4: Read-only — any authenticated user (viewer+)
    // Covers: cluster status/health/events, crypto status
    // -----------------------------------------------------------------------
    let readonly_routes = Router::new()
        .nest("/cluster", system::routes())
        .nest("/crypto", crypto::routes());

    // -----------------------------------------------------------------------
    // Assemble: all protected routes share auth + audit middleware.
    // Layer order: last applied = outermost.
    //   1. audit_middleware  (inner — runs after auth, records mutations)
    //   2. auth_middleware   (outer — validates JWT/API key first)
    // -----------------------------------------------------------------------
    let protected = Router::new()
        .merge(user_routes)
        .merge(operator_routes)
        .merge(admin_config_routes)
        .merge(readonly_routes)
        // Inner: audit recording (needs Claims from auth)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            audit::audit_middleware,
        ))
        // Outer: authentication (runs first)
        .layer(middleware::from_fn_with_state(
            state,
            auth::auth_middleware,
        ));

    Router::new().merge(public).merge(protected)
}
