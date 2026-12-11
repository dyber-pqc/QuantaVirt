// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2026 Dyber, Inc.

//! `wrap-secret`: seal a secret to a host's ML-KEM-768 disk key, in the
//! format QuantaVirt QEMU's secret_mlkem object opens.

use std::io::Read;

use anyhow::{bail, Context, Result};
use base64::Engine;
use rand::RngCore;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// The public key from the agent's JSON or a bare base64 key.
pub fn parse_public_key(text: &str) -> Result<Vec<u8>> {
    let text = text.trim();
    let b64 = if text.starts_with('{') {
        let v: serde_json::Value = serde_json::from_str(text).context("public key JSON")?;
        if let Some(alg) = v.get("algorithm").and_then(|a| a.as_str()) {
            if alg != "ML-KEM-768" {
                bail!("the host key is {}, not ML-KEM-768", alg);
            }
        }
        v.get("public_key")
            .and_then(|k| k.as_str())
            .context("no \"public_key\" in the JSON")?
            .to_string()
    } else {
        text.to_string()
    };
    let pk = B64.decode(b64.trim()).context("public key is not base64")?;
    quantavirt_secret_wrap::check_public_key(&pk)?;
    Ok(pk)
}

fn read_input(path: &str) -> Result<Vec<u8>> {
    if path == "-" {
        let mut buf = Vec::new();
        std::io::stdin().read_to_end(&mut buf)?;
        Ok(buf)
    } else {
        std::fs::read(path).with_context(|| format!("cannot read {}", path))
    }
}

fn save_new_secret(path: &str, text: &str) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("cannot create {}", path))?;
    f.write_all(text.as_bytes())?;
    Ok(())
}

/// Wrap and return the base64 blob.
pub fn run(
    public_key: &str,
    context: &str,
    secret_file: Option<&str>,
    save_secret: Option<&str>,
    fingerprint: Option<&str>,
) -> Result<String> {
    let pk_text = String::from_utf8(read_input(public_key)?).context("public key file")?;
    let pk = parse_public_key(&pk_text)?;
    let fp = quantavirt_secret_wrap::fingerprint(&pk);
    if let Some(want) = fingerprint {
        if !want.trim().eq_ignore_ascii_case(&fp) {
            bail!("the public key's SHA-256 is {}, not {}", fp, want.trim());
        }
    }
    eprintln!("host disk key sha256 {}", fp);

    let secret = match (secret_file, save_secret) {
        (Some(_), Some(_)) => bail!("--secret-file and --save-secret are exclusive"),
        (Some(f), None) => read_input(f)?,
        (None, Some(out)) => {
            // 32 random bytes, used as the base64 text (what the LUKS layer
            // receives as its passphrase).
            let mut raw = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut raw);
            let text = B64.encode(raw);
            save_new_secret(out, &text)?;
            text.into_bytes()
        }
        (None, None) => bail!("give --secret-file, or --save-secret to generate one"),
    };
    let blob = quantavirt_secret_wrap::wrap(&pk, context, &secret)?;
    Ok(B64.encode(blob))
}

#[cfg(test)]
mod tests {
    use super::*;
    use quantavirt_secret_wrap::HostKey;

    #[test]
    fn wraps_for_the_agents_key() {
        let key = HostKey::generate();
        let pk_b64 = B64.encode(key.public_key());
        let json = format!(
            r#"{{"algorithm":"ML-KEM-768","format":"QVSM v1","public_key":"{}","fingerprint":"{}"}}"#,
            pk_b64,
            key.fingerprint()
        );
        let dir = std::env::temp_dir().join(format!("qv-wrap-secret-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pk_file = dir.join("pk.json");
        std::fs::write(&pk_file, &json).unwrap();
        let secret_file = dir.join("pass");
        std::fs::write(&secret_file, b"hunter2").unwrap();

        let out = run(
            pk_file.to_str().unwrap(),
            "vm-1",
            Some(secret_file.to_str().unwrap()),
            None,
            Some(&key.fingerprint().to_uppercase()),
        )
        .unwrap();
        let blob = B64.decode(out).unwrap();
        assert_eq!(&key.unwrap("vm-1", &blob).unwrap()[..], b"hunter2");

        // Generated secret, bare base64 key.
        std::fs::write(&pk_file, &pk_b64).unwrap();
        let saved = dir.join("generated");
        let out = run(
            pk_file.to_str().unwrap(),
            "vm-2",
            None,
            Some(saved.to_str().unwrap()),
            None,
        )
        .unwrap();
        let text = std::fs::read(&saved).unwrap();
        assert_eq!(B64.decode(&text).unwrap().len(), 32);
        let blob = B64.decode(out).unwrap();
        assert_eq!(&key.unwrap("vm-2", &blob).unwrap()[..], &text[..]);
        // Never overwrites a saved secret.
        assert!(run(
            pk_file.to_str().unwrap(),
            "vm-2",
            None,
            Some(saved.to_str().unwrap()),
            None
        )
        .is_err());

        // Wrong fingerprint, wrong algorithm.
        assert!(run(
            pk_file.to_str().unwrap(),
            "vm-1",
            Some(secret_file.to_str().unwrap()),
            None,
            Some("00")
        )
        .is_err());
        assert!(parse_public_key(r#"{"algorithm":"X25519","public_key":"AA=="}"#).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
