// ===========================================================================
// QuantaCenter Tauri IPC Command Proxies
// File: tools/quantavirt-gui/src-tauri/src/commands.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// All commands proxy HTTP requests to QuantaCenter daemon.

use tauri::command;

static BASE_URL: &str = "http://localhost:8443";

fn client() -> reqwest::Client {
    // TLS verification stays enabled. To reach a QuantaCenter that uses a
    // self-signed certificate over HTTPS, configure the GUI to trust that
    // certificate's CA rather than disabling verification.
    reqwest::Client::builder().build().unwrap_or_default()
}

#[command]
pub async fn api_get(path: String) -> Result<serde_json::Value, String> {
    let url = format!("{}{}", BASE_URL, path);
    let resp = client()
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("Request failed: {}", e))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("HTTP {}: {}", status, body));
    }
    resp.json::<serde_json::Value>()
        .await
        .map_err(|e| format!("Parse error: {}", e))
}

#[command]
pub async fn api_post(path: String, body: Option<String>) -> Result<serde_json::Value, String> {
    let url = format!("{}{}", BASE_URL, path);
    let mut req = client().post(&url);
    if let Some(b) = body {
        req = req.header("Content-Type", "application/json").body(b);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("Request failed: {}", e))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("HTTP {}: {}", status, body));
    }
    if status == reqwest::StatusCode::NO_CONTENT {
        return Ok(serde_json::Value::Null);
    }
    resp.json::<serde_json::Value>()
        .await
        .map_err(|e| format!("Parse error: {}", e))
}

#[command]
pub async fn api_put(path: String, body: Option<String>) -> Result<serde_json::Value, String> {
    let url = format!("{}{}", BASE_URL, path);
    let mut req = client().put(&url);
    if let Some(b) = body {
        req = req.header("Content-Type", "application/json").body(b);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("Request failed: {}", e))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("HTTP {}: {}", status, body));
    }
    resp.json::<serde_json::Value>()
        .await
        .map_err(|e| format!("Parse error: {}", e))
}

#[command]
pub async fn api_delete(path: String) -> Result<serde_json::Value, String> {
    let url = format!("{}{}", BASE_URL, path);
    let resp = client()
        .delete(&url)
        .send()
        .await
        .map_err(|e| format!("Request failed: {}", e))?;
    if !resp.status().is_success() && resp.status() != reqwest::StatusCode::NO_CONTENT {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("HTTP {}: {}", status, body));
    }
    Ok(serde_json::Value::Null)
}
