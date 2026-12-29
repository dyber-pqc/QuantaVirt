// ===========================================================================
// QuantaCenter Image Registry API
// File: tools/quantacenter/src/api/images.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use crate::api::hosts::ErrorResponse;
use crate::db::registry::CreateImage;
use axum::{
    extract::{multipart::MultipartError, DefaultBodyLimit, Multipart, Path, Query, State},
    http::StatusCode,
    routing::get,
    Json, Router,
};
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/// Default image storage directory (platform-specific).
fn default_image_dir() -> std::path::PathBuf {
    if cfg!(windows) {
        std::path::PathBuf::from(r"C:\ProgramData\QuantaVirt\images")
    } else {
        std::path::PathBuf::from("/var/lib/quantavirt/images")
    }
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_images).post(create_image))
        .route(
            "/upload",
            // Written to disk as it arrives, so axum's 2 MB limit for bodies
            // held in memory does not apply.
            axum::routing::post(upload_iso).layer(DefaultBodyLimit::disable()),
        )
        .route("/:id", get(get_image).delete(delete_image))
        .route("/:id/tags", axum::routing::put(update_tags))
        .route("/summary", get(summary))
}

#[derive(Deserialize)]
struct ImageFilter {
    #[serde(rename = "type")]
    image_type: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn list_images(
    State(state): State<Arc<AppState>>,
    Query(filter): Query<ImageFilter>,
) -> Json<crate::db::pagination::PaginatedResponse<crate::db::registry::Image>> {
    let page = crate::db::pagination::PaginationParams {
        limit: filter.limit,
        offset: filter.offset,
    };
    match state
        .db
        .list_images_paged(filter.image_type.as_deref(), &page)
        .await
    {
        Ok(result) => Json(result),
        Err(_) => Json(crate::db::pagination::PaginatedResponse::new(
            vec![],
            0,
            &page,
        )),
    }
}

async fn create_image(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateImage>,
) -> Result<(StatusCode, Json<crate::db::registry::Image>), (StatusCode, Json<ErrorResponse>)> {
    let id = uuid::Uuid::new_v4().to_string();
    match state.db.insert_image(&id, &req).await {
        Ok(image) => {
            let _ = state
                .db
                .insert_event(
                    "image",
                    &id,
                    "created",
                    Some(&format!("{} ({})", req.name, req.image_type)),
                )
                .await;
            Ok((StatusCode::CREATED, Json(image)))
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to create image: {}", e),
            }),
        )),
    }
}

async fn get_image(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::registry::Image>, (StatusCode, Json<ErrorResponse>)> {
    state.db.get_image(&id).await.map(Json).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Image '{}' not found", id),
            }),
        )
    })
}

async fn delete_image(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    match state.db.delete_image(&id).await {
        Ok(true) => {
            let _ = state.db.insert_event("image", &id, "deleted", None).await;
            Ok(StatusCode::NO_CONTENT)
        }
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Image '{}' not found", id),
            }),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to delete: {}", e),
            }),
        )),
    }
}

#[derive(Deserialize)]
struct UpdateTagsRequest {
    tags: String,
}

async fn update_tags(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<UpdateTagsRequest>,
) -> Result<Json<crate::db::registry::Image>, (StatusCode, Json<ErrorResponse>)> {
    state
        .db
        .update_image_tags(&id, &req.tags)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to update tags: {}", e),
                }),
            )
        })?;
    state.db.get_image(&id).await.map(Json).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Image '{}' not found", id),
            }),
        )
    })
}

/// Why an upload failed.
type UploadError = (StatusCode, String);

fn storage_error(e: std::io::Error) -> UploadError {
    if e.kind() == std::io::ErrorKind::StorageFull {
        return (
            StatusCode::INSUFFICIENT_STORAGE,
            "QuantaCenter's image storage is full".into(),
        );
    }
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("Failed to store the image: {e}"),
    )
}

fn broken_upload(e: MultipartError) -> UploadError {
    (
        e.status(),
        format!("The upload broke off: {}", e.body_text()),
    )
}

/// An uploaded file. Deleted again unless `keep` is called, also if the
/// client disconnects and the request is dropped halfway.
struct Upload {
    path: PathBuf,
    name: String,
    file_name: Option<String>,
    size: u64,
    kept: bool,
}

impl Upload {
    fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        if !self.kept {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// The part of an image's file name that comes from its display name.
fn safe_name(name: &str) -> String {
    let safe: String = name
        .chars()
        .take(100)
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' => c,
            _ => '_',
        })
        .collect();
    if safe.is_empty() {
        "image".into()
    } else {
        safe
    }
}

/// Write the upload's file to `dir`, as image `id`.
async fn store(
    dir: &std::path::Path,
    id: &str,
    form: &mut Multipart,
) -> Result<Upload, UploadError> {
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(storage_error)?;
    let mut name = None;
    let mut upload: Option<Upload> = None;
    while let Some(mut field) = form.next_field().await.map_err(broken_upload)? {
        match field.name() {
            Some("name") => name = Some(field.text().await.map_err(broken_upload)?),
            Some("file") if upload.is_none() => {
                let path = dir.join(format!(".{id}.part"));
                let file = tokio::fs::File::create(&path)
                    .await
                    .map_err(storage_error)?;
                let up = upload.insert(Upload {
                    path,
                    name: String::new(),
                    file_name: field.file_name().map(str::to_string),
                    size: 0,
                    kept: false,
                });
                let mut file = tokio::io::BufWriter::with_capacity(1 << 20, file);
                while let Some(data) = field.chunk().await.map_err(broken_upload)? {
                    file.write_all(&data).await.map_err(storage_error)?;
                    up.size += data.len() as u64;
                }
                file.flush().await.map_err(storage_error)?;
                file.get_ref().sync_all().await.map_err(storage_error)?;
            }
            _ => {}
        }
    }
    let mut upload = upload
        .filter(|u| u.size > 0)
        .ok_or((StatusCode::BAD_REQUEST, "The upload has no file".into()))?;
    upload.name = name
        .filter(|n| !n.trim().is_empty())
        .or_else(|| upload.file_name.clone())
        .unwrap_or_else(|| "unnamed.iso".into());
    // Unique, since the display name need not be.
    let path = dir.join(format!("{}_{}.iso", safe_name(&upload.name), &id[..8]));
    tokio::fs::rename(&upload.path, &path)
        .await
        .map_err(storage_error)?;
    upload.path = path;
    Ok(upload)
}

/// `store`, but if it fails while the client is still sending, keep reading
/// for a while: closing the connection at once could cost the client the
/// answer that says why.
async fn receive(
    dir: &std::path::Path,
    id: &str,
    mut form: Multipart,
) -> Result<Upload, UploadError> {
    let result = store(dir, id, &mut form).await;
    if result.is_err() {
        tokio::spawn(tokio::time::timeout(Duration::from_secs(30), async move {
            while let Ok(Some(_)) = form.next_field().await {}
        }));
    }
    result
}

/// POST /api/v1/images/upload — accepts multipart form data with an ISO file.
///
/// Expected fields:
///   - `name`: image display name (text)
///   - `file`: the ISO file (binary), of any size
///
/// Saves the file to the image directory and records it in the DB.
async fn upload_iso(
    State(state): State<Arc<AppState>>,
    form: Multipart,
) -> Result<(StatusCode, Json<crate::db::registry::Image>), (StatusCode, Json<ErrorResponse>)> {
    let id = uuid::Uuid::new_v4().to_string();
    let upload = receive(&default_image_dir(), &id, form)
        .await
        .map_err(|(status, error)| {
            tracing::warn!("ISO upload failed: {error}");
            (status, Json(ErrorResponse { error }))
        })?;

    let (name, size) = (upload.name.clone(), upload.size);
    let req = CreateImage {
        name: name.clone(),
        version: "1.0".to_string(),
        image_type: "iso".to_string(),
        format: "iso".to_string(),
        size_bytes: size as i64,
        checksum: None,
        tags: "[]".to_string(),
        file_path: Some(upload.path.to_string_lossy().to_string()),
        description: upload
            .file_name
            .as_ref()
            .map(|f| format!("Uploaded ISO: {}", f)),
    };
    let image = state.db.insert_image(&id, &req).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to record image: {}", e),
            }),
        )
    })?;
    upload.keep();
    let details = format!("{} ({} bytes)", name, size);
    let _ = state
        .db
        .insert_event("image", &id, "uploaded", Some(&details))
        .await;
    tracing::info!("ISO uploaded: {details}");
    Ok((StatusCode::CREATED, Json(image)))
}

async fn summary(State(state): State<Arc<AppState>>) -> Json<crate::registry::RegistrySummary> {
    let summary =
        crate::registry::get_summary(&state.db)
            .await
            .unwrap_or(crate::registry::RegistrySummary {
                total_images: 0,
                templates: 0,
                isos: 0,
                snapshots: 0,
                total_size_bytes: 0,
            });
    Json(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpStream;

    const ID: &str = "0123456789abcdef";

    struct Center {
        dir: PathBuf,
        address: std::net::SocketAddr,
    }

    impl Drop for Center {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
            let _ = std::fs::remove_file(&self.dir);
        }
    }

    impl Center {
        /// A server that stores uploads as `upload_iso` does.
        async fn start() -> Self {
            let dir = std::env::temp_dir().join(format!("qc-images-{}", uuid::Uuid::new_v4()));
            let to = dir.clone();
            let handler = move |form: Multipart| async move {
                receive(&to, ID, form).await.map(|up| {
                    let answer = format!("{} {}", up.name, up.size);
                    up.keep();
                    answer
                })
            };
            let app: Router = Router::new().route(
                "/",
                axum::routing::post(handler).layer(DefaultBodyLimit::disable()),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await });
            Self { dir, address }
        }

        /// Send a form of which `body` is the start or all.
        async fn send(&self, length: usize, body: &[u8]) -> TcpStream {
            let mut tcp = TcpStream::connect(self.address).await.unwrap();
            let head = format!(
                "POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {length}\r\n\
                 Content-Type: multipart/form-data; boundary=B\r\n\r\n"
            );
            tcp.write_all(head.as_bytes()).await.unwrap();
            tcp.write_all(body).await.unwrap();
            tcp
        }

        fn files(&self) -> Vec<String> {
            let Ok(dir) = std::fs::read_dir(&self.dir) else {
                return vec![];
            };
            dir.map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        }
    }

    fn form(name: &str, file: &[u8]) -> Vec<u8> {
        let mut body = format!(
            "--B\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\n{name}\r\n\
             --B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.iso\"\r\n\r\n"
        )
        .into_bytes();
        body.extend(file);
        body.extend(b"\r\n--B--\r\n");
        body
    }

    async fn answer(mut tcp: TcpStream) -> String {
        let mut answer = vec![0; 4096];
        let n = tokio::time::timeout(Duration::from_secs(10), tcp.read(&mut answer))
            .await
            .expect("no answer")
            .unwrap();
        String::from_utf8_lossy(&answer[..n]).to_string()
    }

    #[tokio::test]
    async fn large_file_is_stored() {
        let center = Center::start().await;
        let file: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();
        let body = form("My ISO, v1.0/../x", &file);
        let answer = answer(center.send(body.len(), &body).await).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.ends_with("My ISO, v1.0/../x 5000000"), "{answer}");
        assert_eq!(center.files(), ["My_ISO__v1_0____x_01234567.iso"]);
        let stored = std::fs::read(center.dir.join(&center.files()[0])).unwrap();
        assert!(stored == file);
    }

    #[tokio::test]
    async fn unnamed_image_gets_the_name_of_its_file() {
        let center = Center::start().await;
        let body = form(" ", b"data");
        let answer = answer(center.send(body.len(), &body).await).await;
        assert!(answer.ends_with("a.iso 4"), "{answer}");
    }

    #[tokio::test]
    async fn empty_file_is_refused() {
        let center = Center::start().await;
        let body = form("x", b"");
        let answer = answer(center.send(body.len(), &body).await).await;
        assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
        assert_eq!(center.files(), [""; 0]);
    }

    #[tokio::test]
    async fn broken_off_upload_leaves_nothing() {
        let center = Center::start().await;
        let body = form("x", &[1; 3_000_000]);
        let tcp = center.send(body.len(), &body[..2_000_000]).await;
        for _ in 0..100 {
            if !center.files().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(center.files(), [format!(".{ID}.part")]);
        drop(tcp);
        for _ in 0..100 {
            if center.files().is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("left over: {:?}", center.files());
    }

    #[tokio::test]
    async fn failure_is_answered_before_all_has_been_sent() {
        let center = Center::start().await;
        // Not a directory, so nothing can be stored there.
        std::fs::write(&center.dir, b"").unwrap();
        let body = form("x", &[1; 3_000_000]);
        let tcp = center.send(1 << 40, &body).await;
        let answer = answer(tcp).await;
        assert!(answer.starts_with("HTTP/1.1 500"), "{answer}");
        assert!(answer.contains("Failed to store the image"), "{answer}");
    }
}
