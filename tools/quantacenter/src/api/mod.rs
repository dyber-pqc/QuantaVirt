// ===========================================================================
// QuantaCenter API Router
// File: tools/quantacenter/src/api/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

pub mod auth;
pub mod crypto;
pub mod hosts;
pub mod migrations;
pub mod networks;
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
}
