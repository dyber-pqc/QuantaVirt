//! HTTPS settings shared by every CLI command.
//!
//! Certificates are verified by default. QuantaCenter usually runs with a
//! self-signed certificate, which normal verification rejects; for that, pin
//! its certificate fingerprint (`--tls-pin`, shown by `quantavirt tls
//! fingerprint` and logged by QuantaCenter at startup) or trust a CA bundle
//! (`--ca-cert`). `--insecure` turns verification off and says so on every run.
//!
//! Whatever the verification mode, connections are TLS 1.3 only with the
//! hybrid X25519MLKEM768 key exchange required (`quantavirt_tls::pqc`).

use anyhow::{anyhow, bail, Context, Result};
use quantavirt_tls::{PqcMode, ServerTrust};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

#[derive(Debug, Clone, Default)]
struct TlsOptions {
    ca_cert: Option<PathBuf>,
    pins: Vec<quantavirt_tls::Fingerprint>,
    insecure: bool,
}

static OPTIONS: OnceLock<TlsOptions> = OnceLock::new();

/// Validate and store the global TLS flags. Call once, before any request.
pub fn init(ca_cert: Option<PathBuf>, pins: &[String], insecure: bool) -> Result<()> {
    let pins = pins
        .iter()
        .filter(|p| !p.trim().is_empty())
        .map(|p| quantavirt_tls::parse_fingerprint(p).map_err(|e| anyhow!(e)))
        .collect::<Result<Vec<_>>>()?;
    if let Some(ca) = &ca_cert {
        // Fail now, not on the first request, if the bundle is unusable.
        load_ca_bundle(ca)?;
    }
    if insecure {
        eprintln!(
            "warning: TLS certificate verification is OFF (--insecure). Anyone on the \
             network can impersonate the server and read your credentials. Use \
             --tls-pin or --ca-cert instead."
        );
    }
    let _ = OPTIONS.set(TlsOptions {
        ca_cert,
        pins,
        insecure,
    });
    Ok(())
}

/// Trust the CA bundle at `path` in addition to the public roots.
fn load_ca_bundle(path: &PathBuf) -> Result<ServerTrust> {
    let pem = std::fs::read(path)
        .with_context(|| format!("cannot read CA certificate file {}", path.display()))?;
    let extra = quantavirt_tls::pqc::certs_from_pem(&pem)
        .map_err(|e| anyhow!("{}: {e}", path.display()))?;
    Ok(ServerTrust::Roots {
        extra,
        public_roots: true,
    })
}

/// A client builder configured from the global TLS flags. Every mode uses
/// TLS 1.3 with the X25519MLKEM768 hybrid key exchange required: the rustls
/// config is built here and handed to reqwest, whose own rustls setup would
/// not offer ML-KEM.
pub fn builder(timeout: Duration) -> Result<reqwest::ClientBuilder> {
    let opts = OPTIONS.get().cloned().unwrap_or_default();
    let trust = if opts.insecure {
        ServerTrust::Insecure
    } else if !opts.pins.is_empty() {
        ServerTrust::Pinned(opts.pins)
    } else if let Some(ca) = &opts.ca_cert {
        load_ca_bundle(ca)?
    } else {
        ServerTrust::Roots {
            extra: Vec::new(),
            public_roots: true,
        }
    };
    let config =
        quantavirt_tls::pqc::client_config(PqcMode::Required, trust).map_err(|e| anyhow!(e))?;
    Ok(reqwest::Client::builder()
        .timeout(timeout)
        .use_preconfigured_tls(config))
}

/// A client configured from the global TLS flags. Exits rather than fall
/// back to an unverified client if the configuration cannot be built.
pub fn client(timeout: Duration) -> reqwest::Client {
    match builder(timeout).and_then(|b| b.build().map_err(Into::into)) {
        Ok(client) => client,
        Err(e) => {
            eprintln!("error: cannot set up HTTPS: {e:#}");
            std::process::exit(2);
        }
    }
}

/// Connect to `url`, record the certificate the server presents, and close
/// the connection before any request is sent.
pub async fn fetch_fingerprint(url: &str) -> Result<quantavirt_tls::Fingerprint> {
    if !url.starts_with("https://") {
        bail!("{url} is not an https:// URL");
    }
    let seen = Arc::new(Mutex::new(None));
    let config = quantavirt_tls::capture_client_config(seen.clone()).map_err(|e| anyhow!(e))?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(config)
        .timeout(Duration::from_secs(10))
        .build()?;
    let attempt = client.get(url).send().await;
    let fp = seen.lock().ok().and_then(|mut s| s.take());
    match (fp, attempt) {
        (Some(fp), _) => Ok(fp),
        (None, Err(e)) => Err(anyhow!(e).context(format!("could not connect to {url}"))),
        (None, Ok(_)) => bail!("{url} did not present a TLS certificate"),
    }
}

/// True if an error's text (use `{:?}`, which includes the source chain)
/// looks like a failed certificate check.
pub fn looks_like_certificate_error(text: &str) -> bool {
    [
        "invalid peer certificate",
        "InvalidCertificate",
        "UnknownIssuer",
        "CaUsedAsEndEntity",
        "NotValidForName",
        "does not match the pinned fingerprint",
        "certificate verify failed",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

/// True if `err` looks like a failed certificate check.
pub fn is_certificate_error(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|e| looks_like_certificate_error(&format!("{e} {e:?}")))
}

/// Advice printed after a failed certificate check.
pub const CERTIFICATE_HINT: &str = "\
hint: the server's TLS certificate was not trusted. QuantaCenter usually runs with a
      self-signed certificate. To trust it:
        1. quantavirt tls fingerprint            (shows the certificate the server presents)
        2. compare it with the fingerprint QuantaCenter logs at startup
           (\"TLS certificate SHA-256 fingerprint: ...\")
        3. pass it with --tls-pin <FINGERPRINT> or set QUANTAVIRT_TLS_PIN
      Or trust a CA bundle with --ca-cert <FILE>.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_errors_are_recognised() {
        let e = anyhow!("invalid peer certificate: UnknownIssuer");
        assert!(is_certificate_error(&e));
        let e = anyhow!("connection refused");
        assert!(!is_certificate_error(&e));
        let e = anyhow!("invalid peer certificate: Other(OtherError(server certificate SHA-256 AA does not match the pinned fingerprint))")
            .context("request failed");
        assert!(is_certificate_error(&e));
    }

    #[test]
    fn plain_http_is_not_fingerprinted() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        assert!(rt
            .block_on(fetch_fingerprint("http://localhost:1"))
            .is_err());
    }
}
