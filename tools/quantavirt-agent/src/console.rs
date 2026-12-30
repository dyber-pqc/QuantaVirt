// ===========================================================================
// QuantaVirt Host Agent — Authenticated VNC Console Proxy
// File: tools/quantavirt-agent/src/console.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
//   GET /api/v1/vms/:id/console   (WebSocket upgrade, agent token required)
//
// SECURITY: QEMU's VNC server has no password and no TLS. It therefore
// listens on 127.0.0.1 (or a Unix socket in the VM's directory) only
// ([qemu] vnc_listen), and remote consoles go through this route instead:
// it sits behind `require_agent_auth` like every /api/v1 route, so it is
// reached over the agent's TLS listener with the agent token. QuantaCenter's
// console proxy (which enforces its own per-VM RBAC) connects here; the
// WebSocket carries the raw RFB byte stream in binary messages.

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, State,
    },
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::offload::blocking;
use crate::state::AgentState;
use crate::vm_launcher::VncEndpoint;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

trait VncIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> VncIo for T {}

fn error(status: StatusCode, msg: String) -> Response {
    (status, Json(serde_json::json!({ "error": msg }))).into_response()
}

/// GET /api/v1/vms/:id/console — WebSocket proxy to the VM's VNC server.
pub async fn vm_console(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    if let Err(e) = blocking(|| state.vm_controller.ensure_registered(&id)) {
        return error(StatusCode::NOT_FOUND, e);
    }
    let endpoint = match blocking(|| state.vm_controller.vm_manager.vnc_endpoint(&id)) {
        Ok(ep) => ep,
        Err(e) => return error(StatusCode::CONFLICT, e),
    };
    // Connect before upgrading, so a failure is an HTTP error the caller
    // can report rather than a WebSocket that closes at once.
    let stream = match connect(&endpoint).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("console: VM {} VNC {:?} unreachable: {}", id, endpoint, e);
            return error(
                StatusCode::BAD_GATEWAY,
                format!("cannot reach the VNC server of VM {}: {}", id, e),
            );
        }
    };
    tracing::info!("console: session opened for VM {}", id);
    ws.on_upgrade(move |socket| proxy(socket, stream, id))
}

async fn connect(endpoint: &VncEndpoint) -> std::io::Result<Box<dyn VncIo>> {
    let fut = async {
        match endpoint {
            VncEndpoint::Tcp(addr) => {
                let s = tokio::net::TcpStream::connect(addr).await?;
                let _ = s.set_nodelay(true);
                let io: Box<dyn VncIo> = Box::new(s);
                Ok::<Box<dyn VncIo>, std::io::Error>(io)
            }
            #[cfg(unix)]
            VncEndpoint::Unix(path) => {
                let io: Box<dyn VncIo> = Box::new(tokio::net::UnixStream::connect(path).await?);
                Ok(io)
            }
            #[cfg(not(unix))]
            VncEndpoint::Unix(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Unix sockets are not available on this host",
            )),
        }
    };
    tokio::time::timeout(CONNECT_TIMEOUT, fut)
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"))?
}

/// Copy bytes both ways until either side closes.
async fn proxy(mut socket: WebSocket, stream: Box<dyn VncIo>, vm_id: String) {
    let (mut vnc_rx, mut vnc_tx) = tokio::io::split(stream);
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        tokio::select! {
            n = vnc_rx.read(&mut buf) => match n {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if socket.send(Message::Binary(buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            },
            msg = socket.recv() => match msg {
                Some(Ok(Message::Binary(data))) => {
                    if vnc_tx.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                // Text is not part of the protocol; ping/pong are answered
                // by the WebSocket layer.
                Some(Ok(_)) => {}
            },
        }
    }
    let _ = socket.send(Message::Close(None)).await;
    tracing::info!("console: session closed for VM {}", vm_id);
}

#[cfg(test)]
mod tests {
    use crate::config::Config;
    use crate::controller::{RegisterVmRequest, VmController};
    use crate::state::AgentState;
    use std::sync::Arc;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const TOKEN: &str = "console-test-token";

    async fn serve(dir: &std::path::Path) -> (Arc<AgentState>, std::net::SocketAddr) {
        let state = Arc::new(AgentState {
            config: Config::default_config(),
            node_name: "test".into(),
            self_address: "https://localhost:8400".into(),
            pqc_capable: false,
            started_at: Instant::now(),
            vm_controller: VmController::new_with_dir(dir.to_path_buf()),
            guest_bridge: Arc::new(crate::guest::bridge::GuestBridge::new()),
            token: Some(TOKEN.into()),
            migration_identity: None,
            backups: crate::backup::BackupManager::new(),
            cluster: crate::cluster::Cluster::new(None, dir.join("lease")),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = crate::api::router(state.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (state, addr)
    }

    fn register(state: &AgentState, id: &str) {
        let req: RegisterVmRequest =
            serde_json::from_value(serde_json::json!({ "id": id, "name": id })).unwrap();
        state.vm_controller.register_vm(&req).unwrap();
    }

    /// Send a WebSocket handshake; return the status line and the stream.
    async fn handshake(
        addr: std::net::SocketAddr,
        vm: &str,
        token: Option<&str>,
    ) -> (String, TcpStream) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let auth = token
            .map(|t| format!("Authorization: Bearer {}\r\n", t))
            .unwrap_or_default();
        let req = format!(
            "GET /api/v1/vms/{vm}/console HTTP/1.1\r\nHost: agent\r\n{auth}\
             Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if s.read(&mut byte).await.unwrap() == 0 {
                break;
            }
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        (head.lines().next().unwrap_or("").to_string(), s)
    }

    /// Read one unmasked server frame: (opcode, payload).
    async fn read_frame(s: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut h = [0u8; 2];
        s.read_exact(&mut h).await.unwrap();
        assert_eq!(h[1] & 0x80, 0, "server frames are not masked");
        let len = match h[1] & 0x7f {
            126 => {
                let mut l = [0u8; 2];
                s.read_exact(&mut l).await.unwrap();
                u16::from_be_bytes(l) as usize
            }
            127 => {
                let mut l = [0u8; 8];
                s.read_exact(&mut l).await.unwrap();
                u64::from_be_bytes(l) as usize
            }
            n => n as usize,
        };
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await.unwrap();
        (h[0] & 0x0f, payload)
    }

    async fn write_masked_binary(s: &mut TcpStream, data: &[u8]) {
        assert!(data.len() < 126);
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut f = vec![0x82, 0x80 | data.len() as u8];
        f.extend_from_slice(&mask);
        f.extend(data.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        s.write_all(&f).await.unwrap();
    }

    #[tokio::test]
    async fn console_requires_token_and_proxies_vnc() {
        let dir = std::env::temp_dir().join(format!("qv-console-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (state, addr) = serve(&dir).await;

        // A stand-in VNC server: greets, then echoes what it gets back
        // uppercased.
        let vnc = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let vnc_port = vnc.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut c, _) = vnc.accept().await.unwrap();
            c.write_all(b"RFB 003.008\n").await.unwrap();
            let mut buf = [0u8; 64];
            let n = c.read(&mut buf).await.unwrap();
            c.write_all(&buf[..n].to_ascii_uppercase()).await.unwrap();
            let _ = c.read(&mut buf).await;
        });

        register(&state, "vm1");

        // No token, wrong token: refused before anything else.
        assert!(handshake(addr, "vm1", None).await.0.contains("401"));
        assert!(handshake(addr, "vm1", Some("nope")).await.0.contains("401"));
        // Unknown VM, stopped VM.
        assert!(handshake(addr, "nope", Some(TOKEN)).await.0.contains("404"));
        assert!(handshake(addr, "vm1", Some(TOKEN)).await.0.contains("409"));

        state
            .vm_controller
            .vm_manager
            .mark_running_for_test("vm1", vnc_port);
        let (status, mut s) = handshake(addr, "vm1", Some(TOKEN)).await;
        assert!(status.contains("101"), "{status}");
        let (op, payload) = read_frame(&mut s).await;
        assert_eq!(op, 2, "binary frame");
        assert_eq!(payload, b"RFB 003.008\n");
        write_masked_binary(&mut s, b"hello").await;
        let (op, payload) = read_frame(&mut s).await;
        assert_eq!(op, 2);
        assert_eq!(payload, b"HELLO");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
