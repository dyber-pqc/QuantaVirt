// ===========================================================================
// QuantaCenter VNC WebSocket Proxy
// File: tools/quantacenter/src/api/console.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Proxies a browser WebSocket connection to a QEMU VNC server running on the
// host agent. The agent starts VMs with `-vnc :N`, which listens on TCP port
// 5900+N.  This endpoint:
//
//   GET /api/v1/vms/:id/console
//
// 1. Looks up the VM in the DB to find its host_id.
// 2. Queries the host agent for the VM status to discover the VNC port.
// 3. Opens a TCP stream to {host_ip}:{vnc_port}.
// 4. Upgrades the HTTP connection to a WebSocket and bidirectionally proxies
//    bytes between the browser and the VNC server.
//
// Authentication is enforced by the auth middleware layer applied to the
// operator routes group in mod.rs.

use super::AppState;
use crate::api::auth::Claims;
use crate::api::hosts::ErrorResponse;
use axum::{
    extract::{ws, Path, State, WebSocketUpgrade},
    http::StatusCode,
    response::IntoResponse,
    Extension, Json,
};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Response from the host agent `GET /api/v1/vms/:id/status` endpoint.
#[derive(Debug, serde::Deserialize)]
struct AgentVmStatus {
    /// VNC display number (port = 5900 + display).
    #[serde(default)]
    vnc_port: Option<u16>,
    /// Fallback: VNC display number.
    #[serde(default)]
    vnc_display: Option<u16>,
}

/// JSON returned by `GET /api/v1/vms/:id/console` when the caller does NOT
/// request a WebSocket upgrade (i.e. a plain HTTP GET).  This lets the GUI
/// discover the VNC connection details without opening a proxy tunnel.
#[derive(Debug, serde::Serialize)]
pub struct ConsoleInfo {
    pub vm_id: String,
    pub vm_name: String,
    pub host: String,
    pub vnc_port: u16,
    pub websocket_url: String,
}

// -----------------------------------------------------------------------
// Handler
// -----------------------------------------------------------------------

/// `GET /api/v1/vms/:id/console`
///
/// If the request includes an `Upgrade: websocket` header the connection is
/// upgraded and bytes are proxied between the browser and the VNC TCP port.
/// Otherwise a JSON [`ConsoleInfo`] payload is returned so the GUI can show
/// connection details or construct a noVNC URL.
pub async fn vm_console(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
    ws: Option<WebSocketUpgrade>,
) -> Result<impl IntoResponse, (StatusCode, Json<ErrorResponse>)> {
    tracing::debug!("Console request for VM {}: ws_upgrade={}", id, ws.is_some());

    // SECURITY: an interactive console is full control of the VM. Require the
    // caller to be an operator in the VM's project (closes the "GET == viewer"
    // gap and cross-tenant console access).
    if let Err((sc, _)) =
        crate::api::authz::require_vm_role(&state.db, &claims, &id, "operator").await
    {
        return Err((
            sc,
            Json(ErrorResponse {
                error: "not authorized for this VM".to_string(),
            }),
        ));
    }

    // 1. Fetch the VM record.
    let vm = state.db.get_vm(&id).await.map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("VM '{}' not found", id),
            }),
        )
    })?;

    if vm.state != "running" {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: format!("VM is '{}'; must be 'running' to open console", vm.state),
            }),
        ));
    }

    // 2. Resolve the host.
    let host_id = vm.host_id.as_deref().ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "VM has no assigned host".to_string(),
            }),
        )
    })?;

    let host = state.db.get_host(host_id).await.map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Host '{}' not found", host_id),
            }),
        )
    })?;

    // 3. Query the agent for VNC port.
    tracing::debug!(
        "Querying VNC port from agent at {} for VM {}",
        host.address,
        id
    );
    let vnc_port = query_vnc_port(&host.address, &id, &state.agent_http)
        .await
        .map_err(|e| {
            tracing::warn!(
                "Failed to query VNC port for VM {} from {}: {}",
                id,
                host.address,
                e
            );
            (
                StatusCode::BAD_GATEWAY,
                Json(ErrorResponse {
                    error: format!("Failed to query VNC port from host agent: {}", e),
                }),
            )
        })?;

    // Extract host IP/hostname from the agent address (strip scheme + port).
    let host_ip = extract_host(&host.address);

    tracing::debug!(
        "VM {} VNC port resolved: {} on host {}",
        id,
        vnc_port,
        host_ip
    );

    // ----- plain HTTP: return connection info -----
    if ws.is_none() {
        let info = ConsoleInfo {
            vm_id: id.clone(),
            vm_name: vm.name.clone(),
            host: host_ip.clone(),
            vnc_port,
            websocket_url: format!("/api/v1/vms/{}/console", id),
        };
        return Ok(Json(info).into_response());
    }

    // ----- WebSocket upgrade: proxy to VNC -----
    let target = format!("{}:{}", host_ip, vnc_port);
    tracing::info!("VNC proxy: connecting TCP to {} for VM {}", target, id);
    let tcp = TcpStream::connect(&target).await.map_err(|e| {
        tracing::error!("VNC proxy: TCP connect to {} failed: {}", target, e);
        (
            StatusCode::BAD_GATEWAY,
            Json(ErrorResponse {
                error: format!("Cannot connect to VNC at {}: {}", target, e),
            }),
        )
    })?;

    tracing::info!("VNC proxy: upgrading WebSocket for VM {} -> {}", id, target);

    Ok(ws
        .unwrap()
        .on_upgrade(move |socket| proxy_loop(socket, tcp, id)))
}

// -----------------------------------------------------------------------
// WebSocket <-> TCP proxy
// -----------------------------------------------------------------------

async fn proxy_loop(mut socket: ws::WebSocket, tcp: TcpStream, vm_id: String) {
    let (mut tcp_rx, mut tcp_tx) = tokio::io::split(tcp);

    // We cannot split axum's WebSocket with futures StreamExt easily, so we
    // use a channel-based approach: one task reads TCP and sends WS messages
    // through the socket, while the main loop reads WS messages and writes
    // to TCP.

    // Shared flag to signal shutdown.
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done2 = done.clone();

    // TCP -> WS: spawn a task that reads from TCP and sends binary frames.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let tcp_reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            if done2.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            match tcp_rx.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    // Main loop: multiplex WS recv and TCP->WS channel.
    loop {
        tokio::select! {
            // Data from TCP to forward as WS binary
            tcp_data = rx.recv() => {
                match tcp_data {
                    Some(data) => {
                        if socket
                            .send(ws::Message::Binary(data))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    None => break, // TCP reader finished
                }
            }
            // Data from WS to forward to TCP
            ws_msg = socket.recv() => {
                match ws_msg {
                    Some(Ok(ws::Message::Binary(data))) => {
                        if tcp_tx.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(ws::Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {} // ignore text/ping/pong
                }
            }
        }
    }

    done.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = tcp_reader.await;
    tracing::info!("VNC proxy session ended for VM {}", vm_id);
}

// -----------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------

/// Query the host agent for VNC port information.
async fn query_vnc_port(
    host_address: &str,
    vm_id: &str,
    agent: &crate::agent::client::AgentHttp,
) -> Result<u16, String> {
    let client = agent;

    let url = format!("{}/api/v1/vms/{}/status", host_address, vm_id);
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("HTTP request failed: {}", e))?;

    if !resp.status().is_success() {
        return Err(format!("Agent returned status {}", resp.status()));
    }

    let status: AgentVmStatus = resp
        .json()
        .await
        .map_err(|e| format!("Failed to parse agent response: {}", e))?;

    if let Some(port) = status.vnc_port {
        return Ok(port);
    }
    if let Some(display) = status.vnc_display {
        return Ok(5900 + display);
    }

    // Default: assume VNC display :0 on the host.
    Ok(5900)
}

/// Extract hostname/IP from an address like `http://10.0.0.1:9090`.
fn extract_host(address: &str) -> String {
    let without_scheme = address
        .strip_prefix("https://")
        .or_else(|| address.strip_prefix("http://"))
        .unwrap_or(address);
    // Strip trailing port (:NNNN) and path.
    let host = without_scheme.split('/').next().unwrap_or(without_scheme);
    let host = if let Some(pos) = host.rfind(':') {
        // Check it's really a port (all digits after the colon).
        let after = &host[pos + 1..];
        if after.chars().all(|c| c.is_ascii_digit()) {
            &host[..pos]
        } else {
            host
        }
    } else {
        host
    };
    host.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_host() {
        assert_eq!(extract_host("http://10.0.0.1:9090"), "10.0.0.1");
        assert_eq!(extract_host("https://myhost:8443/api"), "myhost");
        assert_eq!(extract_host("10.0.0.5:9090"), "10.0.0.5");
        assert_eq!(extract_host("myhost"), "myhost");
    }
}
