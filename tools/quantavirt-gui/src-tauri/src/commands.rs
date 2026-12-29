// ===========================================================================
// QuantaCenter Tauri IPC Command Proxies
// File: tools/quantavirt-gui/src-tauri/src/commands.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Every request of the desktop app to QuantaCenter, the login included, is
// made here and not by the webview: QuantaCenter only accepts the hybrid
// X25519MLKEM768 key exchange by default and usually has a self-signed
// certificate, and a webview can neither be made to offer the one nor to
// pin the other. The TLS policy is the CLI's (quantavirt_tls::pqc).
//
// The page keeps the server address, the certificate the user trusted for it
// and the login token, and passes them with each request (Connection).

use quantavirt_tls::{PqcMode, ServerTrust};
use reqwest::{Method, StatusCode, Url};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::command;

/// QuantaCenter's default port, used when an address names none.
const DEFAULT_PORT: u16 = 8443;

/// Which QuantaCenter a request goes to, and as whom.
#[derive(Debug, Clone, Deserialize)]
pub struct Connection {
    /// Address as the user typed it, e.g. `https://center.example:8443`.
    server: String,
    /// SHA-256 fingerprint of the only certificate to accept. Without one,
    /// the certificate must be from a public CA.
    pin: Option<String>,
    /// Login token.
    token: Option<String>,
}

impl Connection {
    pub fn pin(&self) -> Option<&str> {
        self.pin.as_deref().filter(|p| !p.is_empty())
    }
}

/// Why a request failed, as the page receives it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApiError {
    /// The address is unusable; nothing was sent.
    Address { message: String },
    /// The server's certificate is not trusted (`changed`: it is not the one
    /// the user trusted before). Nothing was sent.
    Certificate {
        message: String,
        fingerprint: String,
        changed: bool,
    },
    /// No answer from the server.
    Connect { message: String },
    /// The server answered with an error status.
    Http { status: u16, message: String },
}

/// The base URL for an address the user typed. `center.example` means
/// `https://center.example:8443`. Plain HTTP would show the password and the
/// token to the network, so it is accepted only for this machine.
fn base_url(server: &str) -> Result<Url, String> {
    let typed = server.trim();
    if typed.is_empty() {
        return Err("Enter the address of QuantaCenter".into());
    }
    let bare = !typed.contains("://");
    let mut url = if bare {
        Url::parse(&format!("https://{typed}"))
    } else {
        Url::parse(typed)
    }
    .map_err(|e| format!("{typed:?} is not a valid address: {e}"))?;

    let Some(host) = url.host_str() else {
        return Err(format!("{typed:?} names no server"));
    };
    match url.scheme() {
        "https" => {}
        "http" => {
            let ip = host.trim_start_matches('[').trim_end_matches(']');
            let local = host == "localhost"
                || ip
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            if !local {
                return Err(format!(
                    "Refusing to send your login to {host} over plain HTTP; use https://"
                ));
            }
        }
        other => {
            return Err(format!(
                "Unsupported address scheme {other}://; use https://"
            ))
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("The address must not contain a user name or password".into());
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err("Enter only the server's address, without a path".into());
    }
    // Url drops a port equal to the scheme's default, so look at what was
    // typed: `center.example:443` keeps 443.
    if bare && url.port().is_none() && !typed.trim_end_matches('/').ends_with(":443") {
        url.set_port(Some(DEFAULT_PORT))
            .map_err(|()| format!("{typed:?} is not a valid address"))?;
    }
    Ok(url)
}

/// The URL of an API path. Only the path may come from `path`, so that it
/// cannot send the token to another server.
fn api_url(base: &Url, path: &str) -> Result<Url, String> {
    let url = path
        .starts_with("/api/")
        .then(|| base.join(path).ok())
        .flatten()
        .filter(|u| u.origin() == base.origin());
    url.ok_or_else(|| format!("{path:?} is not an API path"))
}

fn build_client(pin: Option<&str>) -> Result<reqwest::Client, String> {
    let trust = match pin {
        Some(pin) => ServerTrust::Pinned(vec![quantavirt_tls::parse_fingerprint(pin)?]),
        None => ServerTrust::Roots {
            extra: Vec::new(),
            public_roots: true,
        },
    };
    let tls = quantavirt_tls::pqc::client_config(PqcMode::Required, trust)?;
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        // The API does not redirect; following one could repeat a login
        // elsewhere.
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| e.to_string())
}

/// The client for `pin`, kept between requests for its open connections.
fn client(pin: Option<&str>) -> Result<reqwest::Client, String> {
    static LAST: Mutex<Option<(Option<String>, reqwest::Client)>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((for_pin, client)) = last.as_ref() {
        if for_pin.as_deref() == pin {
            return Ok(client.clone());
        }
    }
    let client = build_client(pin)?;
    *last = Some((pin.map(str::to_string), client.clone()));
    Ok(client)
}

/// The fingerprint of the certificate the server presents. The handshake is
/// broken off there: nothing is sent.
async fn presented_fingerprint(url: &Url) -> Option<String> {
    let seen = Arc::new(Mutex::new(None));
    let tls = quantavirt_tls::capture_client_config(seen.clone()).ok()?;
    let _ = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .timeout(Duration::from_secs(10))
        .build()
        .ok()?
        .get(url.clone())
        .send()
        .await;
    let fp = seen.lock().ok()?.take()?;
    Some(quantavirt_tls::format_fingerprint(&fp))
}

/// An error with its causes; reqwest's own text names only the URL.
fn describe(err: &reqwest::Error) -> String {
    let mut text = String::new();
    let mut cause = std::error::Error::source(err);
    while let Some(e) = cause {
        let part = e.to_string();
        if !text.contains(&part) {
            if !text.is_empty() {
                text.push_str(": ");
            }
            text.push_str(&part);
        }
        cause = e.source();
    }
    if text.is_empty() {
        err.to_string()
    } else {
        text
    }
}

pub async fn send_error(base: &Url, pin: Option<&str>, err: reqwest::Error) -> ApiError {
    let server = base.as_str().trim_end_matches('/');
    if quantavirt_tls::looks_like_certificate_error(&format!("{err:?}")) {
        if let Some(fingerprint) = presented_fingerprint(base).await {
            let changed = pin.is_some();
            let message = if changed {
                format!("The certificate of {server} is not the one you trusted before")
            } else {
                format!("The certificate of {server} is not from a known authority")
            };
            return ApiError::Certificate {
                message,
                fingerprint,
                changed,
            };
        }
    }
    ApiError::Connect {
        message: format!("Cannot reach QuantaCenter at {server}: {}", describe(&err)),
    }
}

/// QuantaCenter's error text: `{"error": "..."}`, or whatever else came.
fn error_message(status: StatusCode, body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("error")?.as_str().map(str::to_string))
        .or_else(|| {
            let text = body.trim();
            (!text.is_empty() && text.len() <= 300 && !text.starts_with('<'))
                .then(|| text.to_string())
        })
        .unwrap_or_else(|| format!("QuantaCenter answered {status}"))
}

/// The error for an answer with a status that is not a success.
pub async fn refused(resp: reqwest::Response) -> ApiError {
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    ApiError::Http {
        status: status.as_u16(),
        message: error_message(status, &body),
    }
}

/// A request to QuantaCenter with the user's login, and the address it goes
/// to (for `send_error`).
pub fn prepare(
    connection: &Connection,
    method: Method,
    path: &str,
) -> Result<(Url, reqwest::RequestBuilder), ApiError> {
    let address = |message| ApiError::Address { message };
    let base = base_url(&connection.server).map_err(address)?;
    let url = api_url(&base, path).map_err(address)?;
    let mut req = client(connection.pin())
        .map_err(address)?
        .request(method, url);
    if let Some(token) = connection.token.as_deref().filter(|t| !t.is_empty()) {
        req = req.bearer_auth(token);
    }
    Ok((base, req))
}

/// Send one API request and return the JSON answer (`null` if it is empty).
#[command]
pub async fn api_request(
    connection: Connection,
    method: String,
    path: String,
    body: Option<String>,
) -> Result<serde_json::Value, ApiError> {
    let method = Method::from_bytes(method.as_bytes()).map_err(|e| ApiError::Address {
        message: e.to_string(),
    })?;
    let (base, mut req) = prepare(&connection, method, &path)?;
    if let Some(body) = body {
        req = req.header("Content-Type", "application/json").body(body);
    }
    let resp = match req.send().await {
        Ok(resp) => resp,
        Err(e) => return Err(send_error(&base, connection.pin(), e).await),
    };

    answer(&base, resp).await
}

/// The JSON of an answer (`null` if it is empty), or the error it reports.
pub async fn answer(base: &Url, resp: reqwest::Response) -> Result<serde_json::Value, ApiError> {
    let status = resp.status();
    if !status.is_success() {
        return Err(refused(resp).await);
    }
    let text = resp.text().await.map_err(|e| ApiError::Connect {
        message: format!("The answer broke off: {}", describe(&e)),
    })?;
    if text.trim().is_empty() {
        return Ok(serde_json::Value::Null);
    }
    serde_json::from_str(&text).map_err(|_| ApiError::Http {
        status: status.as_u16(),
        message: format!(
            "{} did not answer like QuantaCenter; check the address",
            base.as_str().trim_end_matches('/')
        ),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn base(s: &str) -> String {
        base_url(s).unwrap().to_string()
    }

    #[test]
    fn addresses() {
        assert_eq!(base("center.example"), "https://center.example:8443/");
        assert_eq!(
            base(" center.example:9000/ "),
            "https://center.example:9000/"
        );
        assert_eq!(base("center.example:443"), "https://center.example/");
        assert_eq!(base("10.0.0.5"), "https://10.0.0.5:8443/");
        assert_eq!(base("[fd00::5]"), "https://[fd00::5]:8443/");
        assert_eq!(base("https://center.example"), "https://center.example/");
        assert_eq!(base("https://localhost:8443"), "https://localhost:8443/");
    }

    #[test]
    fn plain_http_only_to_this_machine() {
        for ok in [
            "http://localhost:8443",
            "http://127.0.0.1:1",
            "http://[::1]:1",
        ] {
            assert!(base_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://center.example:8443",
            "http://10.0.0.5",
            "http://localhost.evil.example",
            "http://127.0.0.1.evil.example",
        ] {
            assert!(base_url(bad).unwrap_err().contains("plain HTTP"), "{bad}");
        }
    }

    #[test]
    fn unusable_addresses() {
        for bad in [
            "",
            "ftp://center.example",
            "https://user:pw@center.example",
            "https://center.example/api",
            "https://center.example/?a=b",
            "not an address",
        ] {
            assert!(base_url(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn paths_stay_on_the_server() {
        let b = base_url("https://center.example:8443").unwrap();
        assert_eq!(
            api_url(&b, "/api/v1/hosts?limit=5").unwrap().as_str(),
            "https://center.example:8443/api/v1/hosts?limit=5"
        );
        for bad in [
            "//evil.example/api/",
            "https://evil.example/api/",
            "@evil",
            "",
        ] {
            assert!(api_url(&b, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn error_texts() {
        let s = StatusCode::BAD_GATEWAY;
        assert_eq!(error_message(s, r#"{"error":"no such VM"}"#), "no such VM");
        assert_eq!(error_message(s, "plain text"), "plain text");
        assert!(error_message(s, "<html>").contains("502"));
        assert!(error_message(s, "").contains("502"));
    }

    pub type Tls = rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream>;

    /// An HTTPS server with QuantaCenter's default TLS policy and a
    /// self-signed certificate that hands each connection to `serve`.
    /// Returns its address and fingerprint.
    pub fn center_listener(serve: impl Fn(Tls) + Send + 'static) -> (String, String) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().clone();
        let pin = quantavirt_tls::format_fingerprint(&quantavirt_tls::fingerprint_der(&der));
        let key =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let config = Arc::new(
            quantavirt_tls::pqc::server_config(PqcMode::Required, vec![der], key).unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        );
        std::thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let conn = rustls::ServerConnection::new(config.clone()).unwrap();
                serve(rustls::StreamOwned::new(conn, tcp));
            }
        });
        (address, pin)
    }

    /// A server that answers every request alike, and the requests it got.
    fn center() -> (String, String, Arc<Mutex<Vec<String>>>) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let (address, pin) = center_listener(move |mut tls| {
            let mut buf = vec![0u8; 16384];
            let Ok(n) = tls.read(&mut buf) else { return };
            let request = String::from_utf8_lossy(&buf[..n]).to_string();
            let status = if request.contains("Bearer expired") {
                "401 Unauthorized"
            } else {
                "200 OK"
            };
            seen.lock().unwrap().push(request);
            let body = r#"{"error":"Invalid or expired token"}"#;
            let _ = write!(
                tls,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            tls.conn.send_close_notify();
            let _ = tls.flush();
        });
        (address, pin, requests)
    }

    pub fn to(server: &str, pin: Option<&str>, token: Option<&str>) -> Connection {
        Connection {
            server: server.into(),
            pin: pin.map(Into::into),
            token: token.map(Into::into),
        }
    }

    async fn login(c: Connection) -> Result<serde_json::Value, ApiError> {
        let body = r#"{"password":"hunter2"}"#.to_string();
        api_request(c, "POST".into(), "/api/v1/auth/login".into(), Some(body)).await
    }

    #[tokio::test]
    async fn unknown_certificate_is_shown_and_nothing_is_sent() {
        let (address, pin, requests) = center();
        match login(to(&address, None, None)).await {
            Err(ApiError::Certificate {
                fingerprint,
                changed,
                ..
            }) => {
                assert_eq!(fingerprint, pin);
                assert!(!changed);
            }
            other => panic!("{other:?}"),
        }
        assert!(requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn changed_certificate_is_refused() {
        let (address, pin, requests) = center();
        let old = "11".repeat(32);
        match login(to(&address, Some(&old), Some("tok"))).await {
            Err(ApiError::Certificate {
                fingerprint,
                changed,
                ..
            }) => {
                assert_eq!(fingerprint, pin);
                assert!(changed);
            }
            other => panic!("{other:?}"),
        }
        assert!(requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn trusted_certificate_gets_the_request_and_the_token() {
        let (address, pin, requests) = center();
        login(to(&address, Some(&pin), None)).await.unwrap();
        let c = to(&address, Some(&pin), Some("tok123"));
        api_request(c, "GET".into(), "/api/v1/hosts".into(), None)
            .await
            .unwrap();
        let requests = requests.lock().unwrap();
        assert!(requests[0].starts_with("POST /api/v1/auth/login "));
        assert!(!requests[0].to_lowercase().contains("authorization"));
        assert!(requests[1].starts_with("GET /api/v1/hosts "));
        assert!(requests[1]
            .to_lowercase()
            .contains("authorization: bearer tok123\r\n"));
    }

    #[tokio::test]
    async fn expired_token_is_reported_as_401() {
        let (address, pin, _) = center();
        let c = to(&address, Some(&pin), Some("expired"));
        let e = api_request(c, "GET".into(), "/api/v1/hosts".into(), None)
            .await
            .unwrap_err();
        assert_eq!(
            e,
            ApiError::Http {
                status: 401,
                message: "Invalid or expired token".into()
            }
        );
    }

    #[tokio::test]
    async fn no_server() {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let c = to(&format!("https://127.0.0.1:{port}"), None, None);
        assert!(matches!(login(c).await, Err(ApiError::Connect { .. })));
    }

    #[test]
    fn errors_as_the_page_reads_them() {
        let e = ApiError::Http {
            status: 401,
            message: "x".into(),
        };
        assert_eq!(
            serde_json::to_value(e).unwrap(),
            serde_json::json!({"kind": "http", "status": 401, "message": "x"})
        );
    }
}
