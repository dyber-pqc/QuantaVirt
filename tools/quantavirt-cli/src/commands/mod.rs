//! Command modules for the QuantaVirt CLI.
//!
//! Each module implements a subcommand group (vm, crypto, storage, network, system)
//! and communicates with the QuantaVirt management API. When the API is unreachable,
//! commands fall back to displaying demo data with a warning.

pub mod backup;
pub mod cluster;
pub mod crypto;
pub mod dr;
pub mod drs;
pub mod ha;
pub mod images;
pub mod migrate;
pub mod network;
pub mod stack;
pub mod storage;
pub mod system;
pub mod vm;
// Phase 3C: Platform Services
pub mod guest;
pub mod net;
pub mod protect;
pub mod san;

use crate::OutputFormat;
use colored::Colorize;
use serde::{Deserialize, Serialize};

/// Shared context passed to all command handlers.
#[allow(dead_code)]
pub struct CliContext {
    pub api_url: String,
    pub format: OutputFormat,
    pub verbose: bool,
}

/// Generic API response wrapper.
#[derive(Debug, Serialize, Deserialize)]
pub struct ApiResponse<T> {
    pub success: bool,
    pub data: Option<T>,
    pub error: Option<String>,
}

/// QuantaCenter base URL: the --api-url, or the local default when that is a
/// Unix socket.
pub fn center_url(ctx: &CliContext) -> String {
    if ctx.api_url.starts_with("unix://") {
        "https://localhost:8443".to_string()
    } else {
        ctx.api_url.clone()
    }
}

/// Call QuantaCenter's API, authenticated with the bearer token in
/// `QUANTAVIRT_TOKEN` (a QuantaCenter login JWT or API token). Fails on any
/// non-2xx answer with the server's error; never falls back to sample data.
pub async fn center_call(
    method: reqwest::Method,
    url: &str,
    body: Option<serde_json::Value>,
) -> anyhow::Result<serde_json::Value> {
    use anyhow::Context;
    let mut req = crate::tls::client(std::time::Duration::from_secs(30)).request(method, url);
    if let Ok(t) = std::env::var("QUANTAVIRT_TOKEN") {
        if !t.trim().is_empty() {
            req = req.bearer_auth(t.trim());
        }
    }
    if let Some(b) = body {
        req = req.json(&b);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("cannot reach QuantaCenter at {url}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    let value: serde_json::Value = if text.trim().is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or_else(|_| serde_json::Value::String(text.clone()))
    };
    if !status.is_success() {
        let msg = value
            .get("error")
            .and_then(|e| e.as_str())
            .map(String::from)
            .unwrap_or(text);
        anyhow::bail!("{url}: HTTP {status}: {msg}");
    }
    Ok(value)
}

/// API client that communicates with the QuantaVirt management daemon.
pub struct ApiClient {
    base_url: String,
    http: reqwest::Client,
}

impl ApiClient {
    pub fn new(api_url: &str) -> Self {
        let http = crate::tls::client(std::time::Duration::from_secs(30));

        Self {
            base_url: api_url.to_string(),
            http,
        }
    }

    /// Send a GET request to the management API.
    pub async fn get<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
    ) -> anyhow::Result<ApiResponse<T>> {
        let url = format!("{}{}", self.base_url, path);
        tracing::debug!("GET {}", url);

        let resp = self.http.get(&url).send().await?;
        let body = resp.json::<ApiResponse<T>>().await?;
        Ok(body)
    }

    /// Send a POST request with a JSON body to the management API.
    pub async fn post<B: Serialize, T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> anyhow::Result<ApiResponse<T>> {
        let url = format!("{}{}", self.base_url, path);
        tracing::debug!("POST {}", url);

        let resp = self.http.post(&url).json(body).send().await?;
        let body = resp.json::<ApiResponse<T>>().await?;
        Ok(body)
    }

    /// Send a DELETE request to the management API.
    pub async fn delete<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
    ) -> anyhow::Result<ApiResponse<T>> {
        let url = format!("{}{}", self.base_url, path);
        tracing::debug!("DELETE {}", url);

        let resp = self.http.delete(&url).send().await?;
        let body = resp.json::<ApiResponse<T>>().await?;
        Ok(body)
    }

    /// Check connectivity to the management API.
    pub async fn is_reachable(&self) -> bool {
        let url = format!("{}/api/v1/health", self.base_url);
        self.http.get(&url).send().await.is_ok()
    }
}

/// Print a warning banner when using demo/mock data.
static DEMO_MODE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Allow commands to show sample data when the API cannot be used (--demo).
pub fn set_demo_mode(on: bool) {
    DEMO_MODE.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Called where a command would fall back to sample data because the API
/// could not be reached or returned an error. Sample data must never be
/// mistaken for the real system, so without --demo this stops the command
/// with an error. Commands used to print sample data (and "success" for
/// writes) whenever a request failed, which also hid TLS certificate
/// rejections.
pub fn print_demo_warning() {
    api_fallback(None);
}

/// Like [`print_demo_warning`], with the request error that caused it.
pub fn print_demo_warning_for(err: &reqwest::Error) {
    api_fallback(Some(err));
}

fn api_fallback(err: Option<&reqwest::Error>) {
    if DEMO_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        eprintln!(
            "{}",
            "WARNING: Management API is unreachable. Displaying demo data."
                .yellow()
                .bold()
        );
        eprintln!();
        return;
    }
    eprintln!(
        "{} could not get a valid response from the QuantaVirt management API.",
        "error:".red().bold()
    );
    match err {
        Some(e) => {
            eprintln!("  {e}");
            let mut text = format!("{e} {e:?}");
            let mut source = std::error::Error::source(e);
            while let Some(s) = source {
                eprintln!("  caused by: {s}");
                text.push_str(&format!(" {s}"));
                source = s.source();
            }
            if crate::tls::looks_like_certificate_error(&text) {
                eprintln!("{}", crate::tls::CERTIFICATE_HINT);
            }
        }
        None => eprintln!(
            "  Check --api-url. If the server uses a self-signed certificate, see \
             `quantavirt tls fingerprint` and --tls-pin."
        ),
    }
    eprintln!("  (--demo shows sample data instead)");
    std::process::exit(1);
}

/// Print a success message.
pub fn print_success(msg: &str) {
    println!("{} {}", "OK".green().bold(), msg);
}

/// Print an error message.
pub fn print_error(msg: &str) {
    eprintln!("{} {}", "ERROR".red().bold(), msg);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_response_success() {
        let resp: ApiResponse<String> = ApiResponse {
            success: true,
            data: Some("hello".into()),
            error: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"success\":true"));
        assert!(json.contains("\"data\":\"hello\""));
    }

    #[test]
    fn api_response_error() {
        let resp: ApiResponse<String> = ApiResponse {
            success: false,
            data: None,
            error: Some("not found".into()),
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"success\":false"));
        assert!(json.contains("\"error\":\"not found\""));
    }

    #[test]
    fn api_response_round_trip() {
        let original: ApiResponse<Vec<u32>> = ApiResponse {
            success: true,
            data: Some(vec![1, 2, 3]),
            error: None,
        };
        let json = serde_json::to_string(&original).unwrap();
        let decoded: ApiResponse<Vec<u32>> = serde_json::from_str(&json).unwrap();
        assert!(decoded.success);
        assert_eq!(decoded.data.unwrap(), vec![1, 2, 3]);
    }

    #[test]
    fn api_client_constructs() {
        let client = ApiClient::new("http://localhost:8080");
        assert_eq!(client.base_url, "http://localhost:8080");
    }
}
