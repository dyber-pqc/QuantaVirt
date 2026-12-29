// ===========================================================================
// VM console relay
// File: tools/quantavirt-gui/src-tauri/src/console.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// noVNC in the page speaks RFB; QuantaCenter relays RFB to the VM's host over
// a WebSocket. The webview cannot open that WebSocket itself (see
// commands.rs), so it is opened here, with the app's TLS policy and the login
// token, and the bytes go to and from the page through Tauri's IPC:
//
//   console_open(connection, path, events) -> console id
//   events: raw bytes from the VM, then one {"closed": reason}
//   console_send(raw bytes; header console-id)
//   console_close(id)
//
// Nothing listens on a local port, so no other program or web page on this
// computer can reach the console through the app.

use crate::commands::{prepare, refused, send_error, ApiError, Connection};
use futures_util::{SinkExt, StreamExt};
use reqwest::header;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tauri::ipc::{Channel, InvokeBody, InvokeResponseBody, Request};
use tauri::{command, State};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::handshake::{client::generate_key, derive_accept_key};
use tokio_tungstenite::tungstenite::protocol::{Message, Role};
use tokio_tungstenite::WebSocketStream;

/// Request header of `console_send` that names the console.
const ID_HEADER: &str = "console-id";

/// The open consoles: where to put what the page sends. Dropping a sender
/// closes its console.
#[derive(Default)]
pub struct Consoles {
    last_id: AtomicU32,
    /// Counts page loads; see `add`.
    page: AtomicU32,
    open: Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>,
}

impl Consoles {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<u32, mpsc::Sender<Vec<u8>>>> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Close every console, when the page that showed them goes away.
    pub fn close_all(&self) {
        let mut open = self.map();
        self.page.fetch_add(1, Ordering::Relaxed);
        open.clear();
    }

    /// Register a console that was asked for while `page` was shown. `None`
    /// if that page is gone by now: nobody would ever close the console.
    fn add(&self, page: u32, tx: mpsc::Sender<Vec<u8>>) -> Option<u32> {
        let mut open = self.map();
        if self.page.load(Ordering::Relaxed) != page {
            return None;
        }
        let id = self.last_id.fetch_add(1, Ordering::Relaxed) + 1;
        open.insert(id, tx);
        Some(id)
    }
}

/// Open the console WebSocket at `path` as the logged-in user.
async fn connect(
    connection: &Connection,
    path: &str,
) -> Result<WebSocketStream<reqwest::Upgraded>, ApiError> {
    let key = generate_key();
    let (base, req) = prepare(connection, reqwest::Method::GET, path)?;
    let resp = req
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_KEY, &key)
        // For the handshake; an open console has no time limit.
        .timeout(Duration::from_secs(30))
        .send()
        .await;
    let resp = match resp {
        Ok(resp) => resp,
        Err(e) => return Err(send_error(&base, connection.pin(), e).await),
    };
    if resp.status() != reqwest::StatusCode::SWITCHING_PROTOCOLS {
        return Err(refused(resp).await);
    }
    let broken = |message: String| ApiError::Connect { message };
    let accept = resp.headers().get(header::SEC_WEBSOCKET_ACCEPT);
    if accept.map(|v| v.as_bytes()) != Some(derive_accept_key(key.as_bytes()).as_bytes()) {
        return Err(broken("The server did not open a console".into()));
    }
    let stream = resp
        .upgrade()
        .await
        .map_err(|e| broken(format!("The console could not be opened: {e}")))?;
    Ok(WebSocketStream::from_raw_socket(stream, Role::Client, None).await)
}

/// Pass bytes both ways until either side ends. Returns why it ended; empty
/// if the page closed the console.
async fn relay<S>(
    ws: WebSocketStream<S>,
    mut from_page: mpsc::Receiver<Vec<u8>>,
    to_page: impl Fn(Vec<u8>) -> bool,
) -> String
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut tx, mut rx) = ws.split();
    // Two loops, so that a slow direction never blocks the other.
    let down = async {
        loop {
            match rx.next().await {
                Some(Ok(Message::Binary(data))) => {
                    if !data.is_empty() && !to_page(data) {
                        return String::new();
                    }
                }
                Some(Ok(Message::Close(frame))) => {
                    return frame
                        .map(|f| f.reason.to_string())
                        .filter(|r| !r.is_empty())
                        .unwrap_or_else(|| "The VM's display was closed".into());
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => return format!("The connection was lost: {e}"),
                None => return "The connection was closed".into(),
            }
        }
    };
    let up = async {
        while let Some(data) = from_page.recv().await {
            if let Err(e) = tx.send(Message::Binary(data)).await {
                return format!("The connection was lost: {e}");
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), tx.close()).await;
        String::new()
    };
    tokio::select! {
        reason = down => reason,
        reason = up => reason,
    }
}

#[command]
pub async fn console_open(
    app: tauri::AppHandle,
    connection: Connection,
    path: String,
    events: Channel<InvokeResponseBody>,
) -> Result<u32, ApiError> {
    use tauri::Manager;
    let consoles = app.state::<Consoles>();
    let page = consoles.page.load(Ordering::Relaxed);
    let ws = connect(&connection, &path).await?;
    let (tx, rx) = mpsc::channel(64);
    let id = consoles.add(page, tx).ok_or(ApiError::Connect {
        message: "The page was closed".into(),
    })?;
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let reason = relay(ws, rx, |data| {
            events.send(InvokeResponseBody::Raw(data)).is_ok()
        })
        .await;
        app.state::<Consoles>().map().remove(&id);
        let closed = serde_json::json!({ "closed": reason }).to_string();
        let _ = events.send(InvokeResponseBody::Json(closed));
    });
    Ok(id)
}

/// Send bytes to a console. The page waits for one call before the next, so
/// they stay in order.
#[command]
pub async fn console_send(
    request: Request<'_>,
    consoles: State<'_, Consoles>,
) -> Result<(), String> {
    let id = request
        .headers()
        .get(ID_HEADER)
        .and_then(|v| v.to_str().ok()?.parse::<u32>().ok())
        .ok_or("no console id")?;
    let InvokeBody::Raw(data) = request.body() else {
        return Err("raw bytes expected".into());
    };
    let tx = consoles.map().get(&id).cloned();
    tx.ok_or("the console is closed")?
        .send(data.clone())
        .await
        .map_err(|_| "the console is closed".to_string())
}

#[command]
pub fn console_close(id: u32, consoles: State<'_, Consoles>) {
    consoles.map().remove(&id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::tests::{center_listener, to};
    use std::sync::Arc;
    use tokio_tungstenite::tungstenite;
    use tungstenite::handshake::server::{ErrorResponse, Request as WsRequest, Response};

    const PATH: &str = "/api/v1/vms/vm1/console";

    /// A QuantaCenter whose console greets like a VNC server, then echoes,
    /// and closes when it gets "bye".
    fn center() -> (String, String) {
        center_listener(|mut tls| {
            // The certificate probe breaks the handshake off.
            let checked = |req: &WsRequest, resp: Response| {
                let auth = req.headers().get("authorization");
                if req.uri().path() == PATH && auth.is_some_and(|a| a == "Bearer tok") {
                    return Ok(resp);
                }
                let body = r#"{"error":"VM is 'stopped'"}"#;
                let mut no = ErrorResponse::new(Some(body.into()));
                no.headers_mut().insert("content-length", body.len().into());
                *no.status_mut() = tungstenite::http::StatusCode::CONFLICT;
                Err(no)
            };
            let Ok(mut ws) = tungstenite::accept_hdr(&mut tls, checked) else {
                return;
            };
            ws.send(Message::Binary(b"RFB 003.008\n".to_vec())).unwrap();
            ws.send(Message::Ping(vec![1])).unwrap();
            while let Ok(msg) = ws.read() {
                match msg {
                    Message::Binary(d) if d == b"bye" => {
                        let _ = ws.close(None);
                    }
                    Message::Binary(d) => ws.send(Message::Binary(d)).unwrap(),
                    _ => {}
                }
            }
        })
    }

    async fn run(send: Vec<Vec<u8>>, keep_open: bool) -> (Vec<u8>, String) {
        let (address, pin) = center();
        let ws = connect(&to(&address, Some(&pin), Some("tok")), PATH)
            .await
            .unwrap();
        let (tx, rx) = mpsc::channel(64);
        for d in send {
            tx.send(d).await.unwrap();
        }
        let hold = keep_open.then_some(tx);
        let got = Arc::new(Mutex::new(Vec::new()));
        let seen = got.clone();
        let reason = tokio::time::timeout(
            Duration::from_secs(20),
            relay(ws, rx, move |d| {
                seen.lock().unwrap().extend(d);
                true
            }),
        )
        .await
        .expect("the relay did not end");
        drop(hold);
        let got = got.lock().unwrap().clone();
        (got, reason)
    }

    #[tokio::test]
    async fn bytes_pass_both_ways_in_order() {
        let big = vec![7u8; 300_000];
        let (got, reason) = run(vec![b"one".to_vec(), big.clone(), b"bye".to_vec()], true).await;
        let mut want = b"RFB 003.008\none".to_vec();
        want.extend(big);
        assert!(got == want, "{} bytes, not {}", got.len(), want.len());
        assert!(!reason.is_empty());
    }

    #[tokio::test]
    async fn closing_the_console_ends_the_connection() {
        let (_, reason) = run(vec![], false).await;
        assert_eq!(reason, "");
    }

    #[test]
    fn a_new_page_closes_the_consoles_of_the_old_one() {
        let consoles = Consoles::default();
        let page = consoles.page.load(Ordering::Relaxed);
        let (tx, mut rx) = mpsc::channel(1);
        assert!(consoles.add(page, tx.clone()).is_some());
        consoles.close_all();
        // One that was still being opened then.
        assert_eq!(consoles.add(page, tx), None);
        assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
    }

    #[tokio::test]
    async fn refusal_is_reported() {
        let (address, pin) = center();
        for token in [None, Some("other")] {
            let e = connect(&to(&address, Some(&pin), token), PATH)
                .await
                .err()
                .unwrap();
            assert_eq!(
                e,
                ApiError::Http {
                    status: 409,
                    message: "VM is 'stopped'".into()
                }
            );
        }
    }

    #[tokio::test]
    async fn untrusted_certificate_is_refused() {
        let (address, pin) = center();
        match connect(&to(&address, None, Some("tok")), PATH).await.err() {
            Some(ApiError::Certificate { fingerprint, .. }) => assert_eq!(fingerprint, pin),
            other => panic!("{other:?}"),
        }
    }
}
