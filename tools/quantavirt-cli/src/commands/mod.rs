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

/// API client that communicates with the QuantaVirt management daemon.
pub struct ApiClient {
    base_url: String,
    http: reqwest::Client,
}

impl ApiClient {
    pub fn new(api_url: &str) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .unwrap_or_default();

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
pub fn print_demo_warning() {
    eprintln!(
        "{}",
        "WARNING: Management API is unreachable. Displaying demo data."
            .yellow()
            .bold()
    );
    eprintln!();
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
