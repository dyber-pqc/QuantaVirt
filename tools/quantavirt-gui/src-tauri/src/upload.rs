// ===========================================================================
// ISO upload
// File: tools/quantavirt-gui/src-tauri/src/upload.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// The user picks the file in the page, which then hands it over in pieces:
//
//   upload_open(connection, name, fileName, size) -> upload id
//   upload_send(raw bytes; header session-id) -> false once QuantaCenter
//     has answered or the connection is lost, so there is no point in more
//   upload_finish(id) -> the stored image, or why it failed
//   upload_cancel(id)
//
// The page never names a path: the app can only read files the user picked.
// The pieces go straight into one request, so the file is never held in
// memory as a whole.

use crate::commands::{answer, prepare, send_error, ApiError, Connection};
use crate::sessions::{raw_bytes, Sessions};
use reqwest::multipart::{Form, Part};
use std::time::Duration;
use tauri::ipc::Request;
use tauri::{command, State};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

const PATH: &str = "/api/v1/images/upload";
/// How long the server may take no data.
const STALLED: Duration = Duration::from_secs(120);
/// How long it may take to answer once it has everything: it first writes
/// all of it to its disk.
const STORING: Duration = Duration::from_secs(900);

type Answer = Result<serde_json::Value, ApiError>;

/// An upload under way. Dropping it breaks it off, and QuantaCenter then
/// deletes what it has got.
pub struct Upload {
    pieces: Pieces,
    /// The one request, aborted when this is dropped.
    request: JoinSet<Answer>,
}

/// Where the pieces of the file go.
#[derive(Clone)]
struct Pieces {
    tx: mpsc::Sender<Vec<u8>>,
    /// Closed once the request has ended. The connection may still take
    /// data then, for nothing.
    answered: watch::Receiver<()>,
}

pub type Uploads = Sessions<Upload>;

fn lost(message: &str) -> ApiError {
    ApiError::Connect {
        message: message.into(),
    }
}

/// Start the request. Must be called in the async runtime.
fn start(
    connection: Connection,
    name: String,
    file_name: String,
    size: u64,
) -> Result<Upload, ApiError> {
    let (tx, rx) = mpsc::channel::<Vec<u8>>(1);
    let (pending, answered) = watch::channel(());
    let body = futures_util::stream::unfold(rx, |mut rx| async move {
        let piece = rx.recv().await?;
        Some((Ok::<_, std::io::Error>(piece), rx))
    });
    let file = Part::stream_with_length(reqwest::Body::wrap_stream(body), size);
    let form = Form::new()
        .text("name", name)
        .part("file", file.file_name(file_name));
    let (base, req) = prepare(&connection, reqwest::Method::POST, PATH)?;
    // Large files on slow lines take hours; a stalled upload is noticed by
    // `send` and `finish`.
    let req = req
        .timeout(Duration::from_secs(7 * 24 * 3600))
        .multipart(form);
    let mut request = JoinSet::new();
    request.spawn(async move {
        let _pending = pending;
        match req.send().await {
            Ok(resp) => answer(&base, resp).await,
            Err(e) => Err(send_error(&base, connection.pin(), e).await),
        }
    });
    Ok(Upload {
        pieces: Pieces { tx, answered },
        request,
    })
}

/// Hand over the next piece, once the one before is on its way.
async fn send(mut pieces: Pieces, piece: Vec<u8>) -> Result<bool, String> {
    tokio::select! {
        biased;
        _ = pieces.answered.changed() => Ok(false),
        sent = pieces.tx.send(piece) => Ok(sent.is_ok()),
        _ = tokio::time::sleep(STALLED) => Err("QuantaCenter stopped taking data".into()),
    }
}

/// End of the file: wait for QuantaCenter's answer.
async fn finish(upload: Upload) -> Answer {
    let Upload {
        pieces,
        mut request,
    } = upload;
    drop(pieces);
    match tokio::time::timeout(STORING, request.join_next()).await {
        Ok(Some(Ok(answer))) => answer,
        Ok(_) => Err(lost("The upload failed")),
        Err(_) => Err(lost("QuantaCenter did not confirm the upload")),
    }
}

#[command]
pub async fn upload_open(
    connection: Connection,
    name: String,
    file_name: String,
    size: u64,
    uploads: State<'_, Uploads>,
) -> Result<u32, ApiError> {
    let upload = start(connection, name, file_name, size)?;
    uploads
        .add(uploads.page(), upload)
        .ok_or_else(|| lost("The page was closed"))
}

#[command]
pub async fn upload_send(
    request: Request<'_>,
    uploads: State<'_, Uploads>,
) -> Result<bool, String> {
    let (id, piece) = raw_bytes(&request)?;
    match uploads.with(id, |u| u.pieces.clone()) {
        Some(pieces) => send(pieces, piece).await,
        None => Ok(false),
    }
}

#[command]
pub async fn upload_finish(id: u32, uploads: State<'_, Uploads>) -> Answer {
    match uploads.remove(id) {
        Some(upload) => finish(upload).await,
        None => Err(lost("The upload was cancelled")),
    }
}

#[command]
pub fn upload_cancel(id: u32, uploads: State<'_, Uploads>) {
    uploads.remove(id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::tests::{center_listener, to, Tls};
    use std::io::{Read, Write};

    const SIZE: usize = 3_000_000;

    /// Reads a request up to its end, or until the client breaks it off.
    fn read_request(tls: &mut Tls) -> (String, Vec<u8>, bool) {
        let mut got = Vec::new();
        let mut buf = vec![0; 65536];
        loop {
            let n = tls.read(&mut buf).unwrap_or(0);
            got.extend_from_slice(&buf[..n]);
            let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") else {
                if n == 0 {
                    return (String::new(), got, false);
                }
                continue;
            };
            let head = String::from_utf8_lossy(&got[..end]).to_lowercase();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .expect("no content-length")
                .parse()
                .unwrap();
            let complete = got.len() == end + 4 + length;
            if complete || n == 0 {
                return (head, got.split_off(end + 4), complete);
            }
        }
    }

    fn reply(tls: &mut Tls, status: &str, body: &str) {
        let _ = write!(
            tls,
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = tls.flush();
    }

    /// Upload `SIZE` bytes in pieces, as the page does.
    async fn upload(connection: Connection, file: &[u8]) -> Answer {
        let upload = start(connection, "My ISO".into(), "a.iso".into(), SIZE as u64)?;
        for piece in file.chunks(400_000) {
            if !send(upload.pieces.clone(), piece.to_vec()).await.unwrap() {
                break;
            }
        }
        finish(upload).await
    }

    #[tokio::test]
    async fn file_arrives_whole_with_name_and_login() {
        let (tx, rx) = std::sync::mpsc::channel();
        let (address, pin) = center_listener(move |mut tls| {
            let request = read_request(&mut tls);
            reply(&mut tls, "201 Created", r#"{"id":"i1"}"#);
            tx.send(request).unwrap();
        });
        let file: Vec<u8> = (0..SIZE).map(|i| (i % 251) as u8).collect();
        let image = upload(to(&address, Some(&pin), Some("tok")), &file).await;
        assert_eq!(image.unwrap()["id"], "i1");
        let (head, body, complete) = rx.recv().unwrap();
        assert!(complete);
        assert!(head.starts_with("post /api/v1/images/upload "), "{head}");
        assert!(head.contains("authorization: bearer tok"), "{head}");
        let text = String::from_utf8_lossy(&body[..600]);
        assert!(text.contains("name=\"name\"\r\n\r\nMy ISO\r\n"), "{text}");
        assert!(text.contains("filename=\"a.iso\""), "{text}");
        assert!(body.windows(SIZE).any(|w| w == file));
    }

    #[tokio::test]
    async fn refusal_is_reported_without_sending_all() {
        let (address, pin) = center_listener(|mut tls| {
            let _ = tls.read(&mut [0; 1000]);
            reply(&mut tls, "507 Insufficient Storage", r#"{"error":"full"}"#);
            // As QuantaCenter does, so that the answer is not lost.
            while tls.read(&mut [0; 65536]).is_ok_and(|n| n > 0) {}
        });
        let upload = start(
            to(&address, Some(&pin), None),
            "x".into(),
            "x.iso".into(),
            1 << 40,
        )
        .unwrap();
        while send(upload.pieces.clone(), vec![0; 400_000]).await.unwrap() {}
        assert_eq!(
            finish(upload).await,
            Err(ApiError::Http {
                status: 507,
                message: "full".into()
            })
        );
    }

    #[tokio::test]
    async fn cancelled_upload_is_broken_off() {
        let (tx, rx) = std::sync::mpsc::channel();
        let (address, pin) = center_listener(move |mut tls| {
            let (_, body, complete) = read_request(&mut tls);
            tx.send((body.len(), complete)).unwrap();
        });
        let upload = start(
            to(&address, Some(&pin), None),
            "x".into(),
            "x.iso".into(),
            SIZE as u64,
        )
        .unwrap();
        for _ in 0..3 {
            assert!(send(upload.pieces.clone(), vec![0; 400_000]).await.unwrap());
        }
        drop(upload);
        let (got, complete) = tokio::task::spawn_blocking(move || rx.recv().unwrap())
            .await
            .unwrap();
        assert!(!complete && got < SIZE, "{got}");
    }

    #[tokio::test]
    async fn untrusted_certificate_is_refused() {
        let (address, pin) = center_listener(|mut tls| {
            let _ = tls.read(&mut [0; 1000]);
        });
        match upload(to(&address, None, Some("tok")), &[0; SIZE]).await {
            Err(ApiError::Certificate { fingerprint, .. }) => assert_eq!(fingerprint, pin),
            other => panic!("{other:?}"),
        }
    }
}
