// ===========================================================================
// QuantaCenter Network API (proxy to per-host)
// File: tools/quantacenter/src/api/networks.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Network management endpoints. These proxy to per-host REST APIs.
// For now, returns aggregated data from the inventory database.

use super::AppState;
use axum::{
    extract::State,
    routing::get,
    Json, Router,
};
use serde::Serialize;
use std::sync::Arc;

#[derive(Serialize)]
pub struct NetworkSummary {
    pub hosts_with_networking: i64,
    pub message: String,
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/summary", get(network_summary))
}

async fn network_summary(
    State(state): State<Arc<AppState>>,
) -> Json<NetworkSummary> {
    let hosts = state.db.list_hosts().await.unwrap_or_default();
    let online = hosts.iter().filter(|h| h.state == "online").count() as i64;
    Json(NetworkSummary {
        hosts_with_networking: online,
        message: "Network operations proxied to per-host REST API".into(),
    })
}
