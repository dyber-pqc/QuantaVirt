// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.

//! PEM-like output formats for PQC keys and signatures.

#![allow(dead_code)]

use base64::{engine::general_purpose::STANDARD, Engine as _};

use crate::pqc_ops::Algorithm;

/// Encode raw bytes into a PEM-like block with a QuantaVirt header.
///
/// Example output:
/// ```text
/// -----BEGIN QUANTAVIRT ML-KEM-768 PUBLIC KEY-----
/// base64-encoded-data...
/// -----END QUANTAVIRT ML-KEM-768 PUBLIC KEY-----
/// ```
pub fn encode_pem(algorithm: Algorithm, key_type: KeyType, data: &[u8]) -> String {
    let label = format!("QUANTAVIRT {} {}", algorithm.name(), key_type.label());
    let b64 = STANDARD.encode(data);

    let mut out = String::new();
    out.push_str(&format!("-----BEGIN {}-----\n", label));

    // Wrap at 64 characters per line (PEM convention).
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }

    out.push_str(&format!("-----END {}-----\n", label));
    out
}

/// Decode a PEM-like block back to raw bytes.
///
/// Returns `(algorithm_name, key_type_label, raw_bytes)`.
pub fn decode_pem(pem: &str) -> anyhow::Result<(String, String, Vec<u8>)> {
    let mut algo_name = String::new();
    let mut type_label = String::new();
    let mut b64_data = String::new();
    let mut inside = false;

    for line in pem.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN QUANTAVIRT ") {
            if let Some(rest) = rest.strip_suffix("-----") {
                // Parse "ML-KEM-768 PUBLIC KEY"
                let parts: Vec<&str> = rest.splitn(2, ' ').collect();
                if parts.len() == 2 {
                    algo_name = parts[0].to_string();
                    type_label = parts[1].to_string();
                }
                inside = true;
                continue;
            }
        }
        if trimmed.starts_with("-----END ") {
            inside = false;
            continue;
        }
        if inside {
            b64_data.push_str(trimmed);
        }
    }

    if algo_name.is_empty() {
        anyhow::bail!("No valid PEM header found");
    }

    let bytes = STANDARD.decode(&b64_data)?;
    Ok((algo_name, type_label, bytes))
}

/// Type of key material for the PEM label.
#[derive(Debug, Clone, Copy)]
pub enum KeyType {
    PublicKey,
    SecretKey,
    Signature,
}

impl KeyType {
    /// Human-readable label for the PEM banner.
    pub fn label(&self) -> &'static str {
        match self {
            Self::PublicKey => "PUBLIC KEY",
            Self::SecretKey => "SECRET KEY",
            Self::Signature => "SIGNATURE",
        }
    }
}

/// Format a key fingerprint (first 32 bytes, SHA-256 of full key).
pub fn fingerprint(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(data);
    hash.iter()
        .take(16)
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .chunks(2)
        .map(|c| c.join(""))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc_ops::Algorithm;

    #[test]
    fn test_pem_roundtrip() {
        let data = vec![0x42u8; 1184];
        let pem = encode_pem(Algorithm::MlKem768, KeyType::PublicKey, &data);
        assert!(pem.contains("-----BEGIN QUANTAVIRT ML-KEM-768 PUBLIC KEY-----"));
        assert!(pem.contains("-----END QUANTAVIRT ML-KEM-768 PUBLIC KEY-----"));

        let (algo, ktype, decoded) = decode_pem(&pem).unwrap();
        assert_eq!(algo, "ML-KEM-768");
        assert_eq!(ktype, "PUBLIC KEY");
        assert_eq!(decoded, data);
    }
}
