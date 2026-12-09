//! HTTPS settings shared by every CLI command.
//!
//! Certificates are verified by default. QuantaCenter usually runs with a
//! self-signed certificate, which normal verification rejects; for that, pin
//! its certificate fingerprint (`--tls-pin`, shown by `quantavirt tls
//! fingerprint` and logged by QuantaCenter at startup) or trust a CA bundle
//! (`--ca-cert`). `--insecure` turns verification off and says so on every run.

use anyhow::{anyhow, bail, Context, Result};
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

fn load_ca_bundle(path: &PathBuf) -> Result<Vec<reqwest::Certificate>> {
    let pem = std::fs::read(path)
        .with_context(|| format!("cannot read CA certificate file {}", path.display()))?;
    let certs = reqwest::Certificate::from_pem_bundle(&pem)
        .with_context(|| format!("{} is not a PEM certificate bundle", path.display()))?;
    if certs.is_empty() {
        bail!("{} contains no certificates", path.display());
    }
    Ok(certs)
}

/// A client builder configured from the global TLS flags.
pub fn builder(timeout: Duration) -> Result<reqwest::ClientBuilder> {
    let opts = OPTIONS.get().cloned().unwrap_or_default();
    let builder = reqwest::Client::builder().timeout(timeout);

    if opts.insecure {
        return Ok(builder.danger_accept_invalid_certs(true));
    }
    if !opts.pins.is_empty() {
        let config = quantavirt_tls::pinned_client_config(opts.pins).map_err(|e| anyhow!(e))?;
        return Ok(builder.use_preconfigured_tls(config));
    }
    let mut builder = builder;
    if let Some(ca) = &opts.ca_cert {
        for cert in load_ca_bundle(ca)? {
            builder = builder.add_root_certificate(cert);
        }
    }
    Ok(builder)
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
