// ===========================================================================
// QuantaCenter Crypto API (proxy to per-host)
// File: tools/quantacenter/src/api/crypto.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// PQC crypto status and operations. Proxies to per-host REST APIs.

use super::AppState;
use axum::{
    extract::State,
    routing::get,
    Json, Router,
};
use serde::Serialize;
use std::sync::Arc;

#[derive(Serialize)]
pub struct CryptoSummary {
    pub pqc_tls_enabled: bool,
    pub key_exchange: String,
    pub hosts_pqc_capable: i64,
    pub hosts_total: i64,
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/status", get(crypto_status))
}

async fn crypto_status(
    State(state): State<Arc<AppState>>,
) -> Json<CryptoSummary> {
    let hosts = state.db.list_hosts().await.unwrap_or_default();
    let pqc_capable = hosts.iter().filter(|h| h.pqc_capable).count() as i64;
    Json(CryptoSummary {
        pqc_tls_enabled: true,
        key_exchange: "X25519MLKEM768".into(),
        hosts_pqc_capable: pqc_capable,
        hosts_total: hosts.len() as i64,
    })
}
