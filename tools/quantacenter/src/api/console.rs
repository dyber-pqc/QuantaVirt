// ===========================================================================
// QuantaCenter VNC WebSocket Proxy
// File: tools/quantacenter/src/api/console.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Proxies a browser WebSocket connection to the VNC server of a VM on a host
// agent.  This endpoint:
//
//   GET /api/v1/vms/:id/console
//
// 1. Looks up the VM in the DB to find its host_id.
// 2. Queries the host agent for the VM status to discover the VNC port.
// 3. Opens the agent's console WebSocket, `GET /api/v1/vms/:id/console`, over
//    the agent's TLS with the agent token (the shared AgentHttp client).
// 4. Upgrades the browser's HTTP connection to a WebSocket and proxies bytes
//    between the browser and the agent.
//
// SECURITY: QEMU's VNC server has no password and no TLS, so agents bind it
// to 127.0.0.1 and serve it only through their authenticated console route.
// QuantaCenter no longer connects to {host}:{5900+N} itself, except for an
// older agent without the route (404), where it falls back to that direct
// (plaintext, unauthenticated) connection and logs a warning.
//
// Authentication is enforced by the auth middleware layer applied to the
// operator routes group in mod.rs, plus the per-VM operator check below.
//
// Browsers cannot set an Authorization header on a WebSocket, so the browser
// console uses a console ticket instead:
//
//   POST /api/v1/vms/:id/console/ticket   (authenticated, operator on the VM)
//     -> {"ticket": "...", "expires_in": 30, "websocket_path": "..."}
//   GET  /api/v1/vms/:id/console/ws?ticket=...   (WebSocket, no header)
//
// A ticket is random (244 bits), valid for 30 seconds, bound to the user and
// the VM, and usable once; only its SHA-256 is kept. The user's role on the
// VM is checked again when the ticket is redeemed.

use super::AppState;
use crate::api::auth::Claims;
use crate::api::hosts::ErrorResponse;
use axum::{
    extract::{ws, Path, Query, State, WebSocketUpgrade},
    http::StatusCode,
    response::IntoResponse,
    Extension, Json,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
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
) -> Result<axum::response::Response, (StatusCode, Json<ErrorResponse>)> {
    open_console(state, claims, id, ws).await
}

// -----------------------------------------------------------------------
// Console tickets (browser WebSocket authentication)
// -----------------------------------------------------------------------

/// How long a console ticket can be redeemed.
const TICKET_TTL: Duration = Duration::from_secs(30);
/// Outstanding tickets kept at most (expired ones are dropped first).
const MAX_TICKETS: usize = 10_000;

struct Ticket {
    claims: Claims,
    vm_id: String,
    expires: Instant,
}

/// Outstanding tickets by SHA-256 of the ticket.
struct TicketStore {
    tickets: Mutex<HashMap<String, Ticket>>,
}

static TICKETS: LazyLock<TicketStore> = LazyLock::new(TicketStore::new);

fn ticket_hash(ticket: &str) -> String {
    hex::encode(Sha256::digest(ticket.as_bytes()))
}

impl TicketStore {
    fn new() -> Self {
        Self {
            tickets: Mutex::new(HashMap::new()),
        }
    }

    /// Issue a ticket for `claims` on `vm_id`; `None` if too many are
    /// outstanding.
    fn issue(&self, claims: Claims, vm_id: &str, now: Instant) -> Option<String> {
        let ticket = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let mut map = self.tickets.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_TICKETS {
            map.retain(|_, t| t.expires > now);
            if map.len() >= MAX_TICKETS {
                return None;
            }
        }
        map.insert(
            ticket_hash(&ticket),
            Ticket {
                claims,
                vm_id: vm_id.to_string(),
                expires: now + TICKET_TTL,
            },
        );
        Some(ticket)
    }

    /// Redeem a ticket for `vm_id`: it is removed whether or not it is valid.
    fn redeem(&self, ticket: &str, vm_id: &str, now: Instant) -> Option<Claims> {
        let mut map = self.tickets.lock().unwrap_or_else(|e| e.into_inner());
        let t = map.remove(&ticket_hash(ticket))?;
        (t.vm_id == vm_id && t.expires > now).then_some(t.claims)
    }
}

#[derive(Debug, serde::Serialize)]
pub struct ConsoleTicket {
    pub ticket: String,
    pub expires_in: u64,
    pub websocket_path: String,
}

/// `POST /api/v1/vms/:id/console/ticket`: a single-use ticket for the
/// browser console WebSocket.
pub async fn create_console_ticket(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<ConsoleTicket>, (StatusCode, Json<ErrorResponse>)> {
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
    let ticket = TICKETS.issue(claims, &id, Instant::now()).ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "too many console tickets outstanding; try again shortly".to_string(),
            }),
        )
    })?;
    Ok(Json(ConsoleTicket {
        websocket_path: format!("/api/v1/vms/{}/console/ws?ticket={}", id, ticket),
        ticket,
        expires_in: TICKET_TTL.as_secs(),
    }))
}

#[derive(Debug, serde::Deserialize)]
pub struct TicketQuery {
    ticket: String,
}

/// `GET /api/v1/vms/:id/console/ws?ticket=...`: the console WebSocket for
/// browsers (no Authorization header; the ticket authenticates).
pub async fn vm_console_ws(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<TicketQuery>,
    ws: WebSocketUpgrade,
) -> Result<axum::response::Response, (StatusCode, Json<ErrorResponse>)> {
    let claims = TICKETS
        .redeem(&q.ticket, &id, Instant::now())
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "invalid, expired or already used console ticket".to_string(),
                }),
            )
        })?;
    open_console(state, claims, id, Some(ws)).await
}

/// Console info (plain GET) or the proxied console (WebSocket) for `claims`.
async fn open_console(
    state: Arc<AppState>,
    claims: Claims,
    id: String,
    ws: Option<WebSocketUpgrade>,
) -> Result<axum::response::Response, (StatusCode, Json<ErrorResponse>)> {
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
            websocket_url: format!("/api/v1/vms/{}/console/ws", id),
        };
        return Ok(Json(info).into_response());
    }

    // ----- WebSocket upgrade: proxy through the agent's console route -----
    let upstream = match open_agent_console(&state.agent_http, &host.address, &id).await {
        Ok(upgraded) => {
            tracing::info!("VNC proxy: VM {} via agent {}", id, host.address);
            Upstream::Agent(upgraded)
        }
        Err(AgentConsoleError::Unsupported) => {
            // Older agent: its VNC server still listens on all interfaces.
            let target = format!("{}:{}", host_ip, vnc_port);
            tracing::warn!(
                "VNC proxy: agent {} has no console route (older agent); connecting \
                 directly to {} in plaintext. Upgrade the agent: newer agents keep VNC \
                 on loopback and serve it only over their authenticated TLS API",
                host.address,
                target
            );
            let tcp = TcpStream::connect(&target).await.map_err(|e| {
                tracing::error!("VNC proxy: TCP connect to {} failed: {}", target, e);
                (
                    StatusCode::BAD_GATEWAY,
                    Json(ErrorResponse {
                        error: format!("Cannot connect to VNC at {}: {}", target, e),
                    }),
                )
            })?;
            Upstream::Direct(tcp)
        }
        Err(AgentConsoleError::Failed(e)) => {
            tracing::error!("VNC proxy: agent console for VM {} failed: {}", id, e);
            return Err((
                StatusCode::BAD_GATEWAY,
                Json(ErrorResponse {
                    error: format!("Cannot open the VM console on its host agent: {}", e),
                }),
            ));
        }
    };

    Ok(ws
        .unwrap()
        .on_upgrade(move |socket| proxy_loop(socket, upstream, id))
        .into_response())
}

// -----------------------------------------------------------------------
// Agent console route (WebSocket client)
// -----------------------------------------------------------------------

/// Where the browser's console bytes go.
enum Upstream {
    /// The agent's authenticated console WebSocket.
    Agent(reqwest::Upgraded),
    /// Direct TCP to QEMU's VNC port (older agents only).
    Direct(TcpStream),
}

#[derive(Debug)]
enum AgentConsoleError {
    /// The agent has no console route (it predates it).
    Unsupported,
    Failed(String),
}

/// Open `GET {agent}/api/v1/vms/{id}/console` as a WebSocket, with the
/// agent token and TLS verification of the shared agent client.
async fn open_agent_console(
    agent: &crate::agent::client::AgentHttp,
    host_address: &str,
    vm_id: &str,
) -> Result<reqwest::Upgraded, AgentConsoleError> {
    let url = format!(
        "{}/api/v1/vms/{}/console",
        host_address.trim_end_matches('/'),
        vm_id
    );
    upgrade_to_websocket(agent.get(&url)).await
}

/// Send `request` as a WebSocket handshake and return the upgraded stream.
/// The peer is authenticated by TLS and answers with the agent token, so
/// Sec-WebSocket-Accept (a cache-poisoning guard for proxies) is not
/// checked; the 101 status is.
async fn upgrade_to_websocket(
    request: reqwest::RequestBuilder,
) -> Result<reqwest::Upgraded, AgentConsoleError> {
    use reqwest::header::{CONNECTION, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_VERSION, UPGRADE};
    let resp = request
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header(SEC_WEBSOCKET_VERSION, "13")
        .header(SEC_WEBSOCKET_KEY, agent_ws::websocket_key())
        .send()
        .await
        .map_err(|e| AgentConsoleError::Failed(format!("request failed: {}", e)))?;
    let status = resp.status();
    if status == reqwest::StatusCode::SWITCHING_PROTOCOLS {
        return resp
            .upgrade()
            .await
            .map_err(|e| AgentConsoleError::Failed(format!("upgrade failed: {}", e)));
    }
    if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::METHOD_NOT_ALLOWED
    {
        // The new route answers JSON {"error": ...} for an unknown VM; an
        // agent without the route answers an empty 404.
        let body = resp.text().await.unwrap_or_default();
        if !body.contains("\"error\"") {
            return Err(AgentConsoleError::Unsupported);
        }
        return Err(AgentConsoleError::Failed(format!(
            "agent returned {}: {}",
            status, body
        )));
    }
    let body = resp.text().await.unwrap_or_default();
    Err(AgentConsoleError::Failed(format!(
        "agent returned {}: {}",
        status,
        body.trim()
    )))
}

/// Minimal RFC 6455 client framing for the QuantaCenter -> agent leg (the
/// agent is an axum/tungstenite WebSocket server). Client frames are masked;
/// server frames are not.
mod agent_ws {
    use tokio::io::{AsyncRead, AsyncReadExt};

    pub const OP_CONTINUATION: u8 = 0x0;
    pub const OP_TEXT: u8 = 0x1;
    pub const OP_BINARY: u8 = 0x2;
    pub const OP_CLOSE: u8 = 0x8;
    pub const OP_PING: u8 = 0x9;
    pub const OP_PONG: u8 = 0xA;

    /// Largest frame accepted from the agent.
    pub const MAX_FRAME: u64 = 16 << 20;

    pub struct Frame {
        pub opcode: u8,
        pub payload: Vec<u8>,
    }

    /// A random Sec-WebSocket-Key (16 random bytes, base64).
    pub fn websocket_key() -> String {
        base64(&rand::random::<[u8; 16]>())
    }

    pub fn base64(data: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b = [
                chunk[0],
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            out.push(T[(n >> 18) as usize & 63] as char);
            out.push(T[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 {
                T[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                T[n as usize & 63] as char
            } else {
                '='
            });
        }
        out
    }

    /// One final, masked client frame.
    pub fn encode(opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
        let mut f = Vec::with_capacity(payload.len() + 14);
        f.push(0x80 | (opcode & 0x0f));
        let len = payload.len();
        if len < 126 {
            f.push(0x80 | len as u8);
        } else if len <= u16::MAX as usize {
            f.push(0x80 | 126);
            f.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            f.push(0x80 | 127);
            f.extend_from_slice(&(len as u64).to_be_bytes());
        }
        f.extend_from_slice(&mask);
        f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        f
    }

    /// A masked client frame with a fresh random mask.
    pub fn client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        encode(opcode, payload, rand::random())
    }

    /// Read one frame (fragments are returned one by one; for a byte stream
    /// such as RFB their payloads are simply forwarded in order).
    pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<Frame> {
        let mut h = [0u8; 2];
        r.read_exact(&mut h).await?;
        let opcode = h[0] & 0x0f;
        let masked = h[1] & 0x80 != 0;
        let len = match h[1] & 0x7f {
            126 => {
                let mut l = [0u8; 2];
                r.read_exact(&mut l).await?;
                u64::from(u16::from_be_bytes(l))
            }
            127 => {
                let mut l = [0u8; 8];
                r.read_exact(&mut l).await?;
                u64::from_be_bytes(l)
            }
            n => u64::from(n),
        };
        if len > MAX_FRAME {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("WebSocket frame of {} bytes is too large", len),
            ));
        }
        let mut mask = [0u8; 4];
        if masked {
            r.read_exact(&mut mask).await?;
        }
        let mut payload = vec![0u8; len as usize];
        r.read_exact(&mut payload).await?;
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        Ok(Frame { opcode, payload })
    }
}

// -----------------------------------------------------------------------
// Browser WebSocket <-> agent proxy
// -----------------------------------------------------------------------

trait UpstreamIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> UpstreamIo for T {}

/// What the upstream reader hands to the main loop.
enum FromUpstream {
    Data(Vec<u8>),
    /// The agent pinged; answer with a pong carrying this payload.
    Ping(Vec<u8>),
}

async fn proxy_loop(mut socket: ws::WebSocket, upstream: Upstream, vm_id: String) {
    let framed = matches!(upstream, Upstream::Agent(_));
    let io: Box<dyn UpstreamIo> = match upstream {
        Upstream::Agent(u) => Box::new(u),
        Upstream::Direct(t) => Box::new(t),
    };
    let (mut up_rx, mut up_tx) = tokio::io::split(io);

    // We cannot split axum's WebSocket with futures StreamExt easily, so a
    // task reads the upstream and hands data to the main loop over a
    // channel, while the main loop reads browser messages and writes them
    // upstream.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<FromUpstream>(64);
    let reader = tokio::spawn(async move {
        if framed {
            loop {
                let frame = match agent_ws::read_frame(&mut up_rx).await {
                    Ok(f) => f,
                    Err(_) => break,
                };
                let msg = match frame.opcode {
                    agent_ws::OP_BINARY | agent_ws::OP_CONTINUATION | agent_ws::OP_TEXT => {
                        if frame.payload.is_empty() {
                            continue;
                        }
                        FromUpstream::Data(frame.payload)
                    }
                    agent_ws::OP_PING => FromUpstream::Ping(frame.payload),
                    agent_ws::OP_CLOSE => break,
                    _ => continue, // pong, reserved
                };
                if tx.send(msg).await.is_err() {
                    break;
                }
            }
        } else {
            let mut buf = vec![0u8; 16384];
            loop {
                match up_rx.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx
                            .send(FromUpstream::Data(buf[..n].to_vec()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
    });

    // Main loop: multiplex browser messages and upstream data.
    loop {
        tokio::select! {
            up = rx.recv() => {
                match up {
                    Some(FromUpstream::Data(data)) => {
                        if socket.send(ws::Message::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(FromUpstream::Ping(payload)) => {
                        let pong = agent_ws::client_frame(agent_ws::OP_PONG, &payload);
                        if up_tx.write_all(&pong).await.is_err() {
                            break;
                        }
                    }
                    None => break, // upstream finished
                }
            }
            ws_msg = socket.recv() => {
                match ws_msg {
                    Some(Ok(ws::Message::Binary(data))) => {
                        let res = if framed {
                            up_tx
                                .write_all(&agent_ws::client_frame(agent_ws::OP_BINARY, &data))
                                .await
                        } else {
                            up_tx.write_all(&data).await
                        };
                        if res.is_err() {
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

    if framed {
        let _ = up_tx
            .write_all(&agent_ws::client_frame(agent_ws::OP_CLOSE, &[]))
            .await;
    }
    let _ = up_tx.shutdown().await;
    reader.abort();
    let _ = socket.send(ws::Message::Close(None)).await;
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
mod ticket_tests {
    use super::*;

    fn claims(user: &str) -> Claims {
        Claims {
            sub: user.to_string(),
            username: user.to_string(),
            role: "operator".to_string(),
            exp: usize::MAX,
            iat: 0,
        }
    }

    #[test]
    fn ticket_is_single_use_and_bound_to_its_vm() {
        let store = TicketStore::new();
        let now = Instant::now();
        let t = store.issue(claims("alice"), "vm-1", now).unwrap();
        assert!(t.len() >= 64);
        // Wrong VM: refused, and the ticket is gone.
        assert!(store.redeem(&t, "vm-2", now).is_none());
        assert!(store.redeem(&t, "vm-1", now).is_none());

        let t = store.issue(claims("alice"), "vm-1", now).unwrap();
        assert_eq!(store.redeem(&t, "vm-1", now).unwrap().sub, "alice");
        assert!(store.redeem(&t, "vm-1", now).is_none(), "second use");
        assert!(store.redeem("not-a-ticket", "vm-1", now).is_none());
    }

    #[test]
    fn ticket_expires() {
        let store = TicketStore::new();
        let now = Instant::now();
        let t = store.issue(claims("bob"), "vm-1", now).unwrap();
        assert!(store.redeem(&t, "vm-1", now + TICKET_TTL).is_none());
        let t = store.issue(claims("bob"), "vm-1", now).unwrap();
        assert!(store
            .redeem(&t, "vm-1", now + TICKET_TTL - Duration::from_secs(1))
            .is_some());
    }

    #[test]
    fn tickets_are_distinct_and_only_hashes_are_stored() {
        let store = TicketStore::new();
        let now = Instant::now();
        let a = store.issue(claims("c"), "vm", now).unwrap();
        let b = store.issue(claims("c"), "vm", now).unwrap();
        assert_ne!(a, b);
        let map = store.tickets.lock().unwrap();
        assert!(!map.contains_key(&a));
        assert!(map.contains_key(&ticket_hash(&a)));
    }

    #[test]
    fn store_is_bounded_and_drops_expired_tickets_first() {
        let store = TicketStore::new();
        let now = Instant::now();
        for _ in 0..MAX_TICKETS {
            store.issue(claims("d"), "vm", now).unwrap();
        }
        assert!(store.issue(claims("d"), "vm", now).is_none());
        // Once they have expired there is room again.
        assert!(store.issue(claims("d"), "vm", now + TICKET_TTL).is_some());
    }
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

    #[test]
    fn test_base64_and_key() {
        assert_eq!(agent_ws::base64(b""), "");
        assert_eq!(agent_ws::base64(b"f"), "Zg==");
        assert_eq!(agent_ws::base64(b"fo"), "Zm8=");
        assert_eq!(agent_ws::base64(b"foo"), "Zm9v");
        assert_eq!(agent_ws::base64(b"foobar"), "Zm9vYmFy");
        // RFC 6455 sample nonce.
        assert_eq!(
            agent_ws::base64(b"the sample nonce"),
            "dGhlIHNhbXBsZSBub25jZQ=="
        );
        let k1 = agent_ws::websocket_key();
        assert_eq!(k1.len(), 24);
        assert_ne!(k1, agent_ws::websocket_key());
    }

    #[tokio::test]
    async fn test_frames_round_trip_all_lengths() {
        for len in [0usize, 5, 125, 126, 200, 65535, 65536, 70000] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let frame = agent_ws::encode(agent_ws::OP_BINARY, &payload, [1, 2, 3, 4]);
            assert_eq!(frame[0], 0x82);
            assert_ne!(frame[1] & 0x80, 0, "client frames are masked");
            if len >= 4 {
                assert_ne!(
                    &frame[frame.len() - len..],
                    &payload[..],
                    "masked on the wire"
                );
            }
            let mut r: &[u8] = &frame;
            let back = agent_ws::read_frame(&mut r).await.unwrap();
            assert_eq!(back.opcode, agent_ws::OP_BINARY);
            assert_eq!(back.payload, payload, "len {len}");
        }
        // Unmasked server frame with a 16-bit length.
        let mut server = vec![0x82, 126, 0x01, 0x00];
        server.extend(std::iter::repeat_n(7u8, 256));
        let mut r: &[u8] = &server;
        let f = agent_ws::read_frame(&mut r).await.unwrap();
        assert_eq!(f.payload, vec![7u8; 256]);
        // Oversized frames are refused before allocating.
        let huge = [0x82u8, 127, 0, 0, 0, 1, 0, 0, 0, 0];
        let mut r: &[u8] = &huge;
        assert!(agent_ws::read_frame(&mut r).await.is_err());
    }

    /// The client half against a real axum (tungstenite) WebSocket server,
    /// as on the agent: handshake through reqwest, masked frames out,
    /// server frames in, and a 404 without JSON read as "older agent".
    #[tokio::test]
    async fn test_websocket_client_against_axum() {
        use axum::{routing::get, Router};

        async fn echo(ws: WebSocketUpgrade) -> axum::response::Response {
            ws.on_upgrade(|mut socket| async move {
                let _ = socket
                    .send(ws::Message::Binary(
                        b"RFB 003.008
"
                        .to_vec(),
                    ))
                    .await;
                while let Some(Ok(msg)) = socket.recv().await {
                    if let ws::Message::Binary(d) = msg {
                        let _ = socket
                            .send(ws::Message::Binary(d.to_ascii_uppercase()))
                            .await;
                    }
                }
            })
        }
        let app = Router::new().route("/api/v1/vms/:id/console", get(echo));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = reqwest::Client::new();

        let mut up =
            upgrade_to_websocket(client.get(format!("http://{}/api/v1/vms/vm1/console", addr)))
                .await
                .unwrap();
        let f = agent_ws::read_frame(&mut up).await.unwrap();
        assert_eq!(f.opcode, agent_ws::OP_BINARY);
        assert_eq!(
            f.payload,
            b"RFB 003.008
"
        );
        let big = vec![b'a'; 70000];
        up.write_all(&agent_ws::client_frame(agent_ws::OP_BINARY, &big))
            .await
            .unwrap();
        let f = agent_ws::read_frame(&mut up).await.unwrap();
        assert_eq!(f.payload, vec![b'A'; 70000]);

        // No such route: an older agent.
        let err = upgrade_to_websocket(client.get(format!("http://{}/api/v1/vms/vm1/other", addr)))
            .await
            .unwrap_err();
        assert!(matches!(err, AgentConsoleError::Unsupported), "{err:?}");
    }
}
