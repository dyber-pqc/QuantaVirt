// ===========================================================================
// QuantaCenter API Router
// File: tools/quantacenter/src/api/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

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
pub mod san_api;
pub mod sdn_api;
pub mod stacks;
pub mod storage;
pub mod system;
pub mod vms;

use crate::db::Database;
use axum::Router;
use std::sync::Arc;

/// Shared application state passed to all handlers.
#[derive(Clone)]
pub struct AppState {
    pub db: Database,
}

/// Build the full API router.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .nest("/api/v1", api_routes())
        .with_state(state)
}

fn api_routes() -> Router<Arc<AppState>> {
    Router::new()
        .nest("/cluster", system::routes())
        .nest("/hosts", hosts::routes())
        .nest("/vms", vms::routes())
        .nest("/storage", storage::routes())
        .nest("/networks", networks::routes())
        .nest("/crypto", crypto::routes())
        .nest("/migrations", migrations::routes())
        // Phase 3B enterprise features
        .nest("/ha", ha::routes())
        .nest("/metrics", metrics_api::routes())
        .nest("/drs", drs_api::routes())
        .nest("/images", images::routes())
        .nest("/stacks", stacks::routes())
        .nest("/dr", dr_api::routes())
        // Phase 3C platform services
        .nest("/san", san_api::routes())
        .nest("/sdn", sdn_api::routes())
        .nest("/guest", guest_api::routes())
}
