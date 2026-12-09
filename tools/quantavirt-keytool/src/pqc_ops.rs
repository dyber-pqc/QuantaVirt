// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.

//! PQC key generation, signing, and verification.
//!
//! ML-KEM (FIPS 203) and ML-DSA (FIPS 204) are the PQCA mlkem-native and
//! mldsa-native libraries vendored in `third_party/pqca`, the same code the
//! hypervisor uses, compiled by `build.rs`. Randomness comes from the OS
//! (`pqc/rng/pqc_randombytes.c`: getrandom / BCryptGenRandom).
//! - ML-KEM-768:  pk=1184, sk=2400
//! - ML-KEM-1024: pk=1568, sk=3168
//! - ML-DSA-65:   pk=1952, sk=4032, sig=3309
//! - ML-DSA-87:   pk=2592, sk=4896, sig=4627

#![allow(dead_code)]

use anyhow::{bail, Result};

/// Supported PQC algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    MlKem768,
    MlKem1024,
    MlDsa65,
    MlDsa87,
}

impl Algorithm {
    /// Parse an algorithm name from a user-supplied string.
    pub fn from_str_name(s: &str) -> Result<Self> {
        match s.to_lowercase().replace(['-', '_'], "").as_str() {
            "mlkem768" => Ok(Self::MlKem768),
            "mlkem1024" => Ok(Self::MlKem1024),
            "mldsa65" => Ok(Self::MlDsa65),
            "mldsa87" => Ok(Self::MlDsa87),
            _ => bail!(
                "Unknown algorithm '{}'. Supported: ml-kem-768, ml-kem-1024, ml-dsa-65, ml-dsa-87",
                s
            ),
        }
    }

    /// Canonical display name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Public key size in bytes.
    pub fn public_key_size(&self) -> usize {
        match self {
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Secret key size in bytes.
    pub fn secret_key_size(&self) -> usize {
        match self {
            Self::MlKem768 => 2400,
            Self::MlKem1024 => 3168,
            Self::MlDsa65 => 4032,
            Self::MlDsa87 => 4896,
        }
    }

    /// Signature size in bytes (only for signing algorithms).
    pub fn signature_size(&self) -> Option<usize> {
        match self {
            Self::MlKem768 | Self::MlKem1024 => None,
            Self::MlDsa65 => Some(3309),
            Self::MlDsa87 => Some(4627),
        }
    }

    /// Whether this algorithm supports signing.
    pub fn is_signing(&self) -> bool {
        matches!(self, Self::MlDsa65 | Self::MlDsa87)
    }

    /// Whether this algorithm is a KEM.
    pub fn is_kem(&self) -> bool {
        matches!(self, Self::MlKem768 | Self::MlKem1024)
    }
}

/// A generated key pair.
pub struct KeyPair {
    pub algorithm: Algorithm,
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

/// A detached signature.
pub struct Signature {
    pub algorithm: Algorithm,
    pub bytes: Vec<u8>,
}

// The vendored libraries' entry points (namespace prefixes qv_mlkem /
// qv_mldsa, pqc/algorithms/*/qv_*_config.h). All return 0 on success.
mod ffi {
    extern "C" {
        pub fn qv_mlkem768_keypair(pk: *mut u8, sk: *mut u8) -> i32;
        pub fn qv_mlkem1024_keypair(pk: *mut u8, sk: *mut u8) -> i32;
        pub fn qv_mldsa65_keypair(pk: *mut u8, sk: *mut u8) -> i32;
        pub fn qv_mldsa87_keypair(pk: *mut u8, sk: *mut u8) -> i32;
        pub fn qv_mldsa65_signature(
            sig: *mut u8,
            m: *const u8,
            mlen: usize,
            ctx: *const u8,
            ctxlen: usize,
            sk: *const u8,
        ) -> i32;
        pub fn qv_mldsa87_signature(
            sig: *mut u8,
            m: *const u8,
            mlen: usize,
            ctx: *const u8,
            ctxlen: usize,
            sk: *const u8,
        ) -> i32;
        pub fn qv_mldsa65_verify(
            sig: *const u8,
            m: *const u8,
            mlen: usize,
            ctx: *const u8,
            ctxlen: usize,
            pk: *const u8,
        ) -> i32;
        pub fn qv_mldsa87_verify(
            sig: *const u8,
            m: *const u8,
            mlen: usize,
            ctx: *const u8,
            ctxlen: usize,
            pk: *const u8,
        ) -> i32;
    }
}

/// Generate a new PQC key pair (FIPS 203 ML-KEM.KeyGen / FIPS 204
/// ML-DSA.KeyGen, with the keygen pairwise consistency test).
pub fn generate_keypair(algorithm: Algorithm) -> Result<KeyPair> {
    let mut public_key = vec![0u8; algorithm.public_key_size()];
    let mut secret_key = vec![0u8; algorithm.secret_key_size()];
    let (pk, sk) = (public_key.as_mut_ptr(), secret_key.as_mut_ptr());

    // SAFETY: the buffers have exactly the sizes the library writes.
    let rc = unsafe {
        match algorithm {
            Algorithm::MlKem768 => ffi::qv_mlkem768_keypair(pk, sk),
            Algorithm::MlKem1024 => ffi::qv_mlkem1024_keypair(pk, sk),
            Algorithm::MlDsa65 => ffi::qv_mldsa65_keypair(pk, sk),
            Algorithm::MlDsa87 => ffi::qv_mldsa87_keypair(pk, sk),
        }
    };
    if rc != 0 {
        bail!("{} key generation failed ({})", algorithm.name(), rc);
    }

    Ok(KeyPair {
        algorithm,
        public_key,
        secret_key,
    })
}

/// Sign a message (FIPS 204 ML-DSA.Sign, hedged, empty context).
pub fn sign(algorithm: Algorithm, secret_key: &[u8], message: &[u8]) -> Result<Signature> {
    if !algorithm.is_signing() {
        bail!(
            "{} is a KEM algorithm and does not support signing",
            algorithm.name()
        );
    }
    if secret_key.len() != algorithm.secret_key_size() {
        bail!(
            "Invalid secret key size: expected {} bytes, got {}",
            algorithm.secret_key_size(),
            secret_key.len()
        );
    }

    let sig_size = algorithm
        .signature_size()
        .expect("signing algorithms always have a signature size");
    let mut sig = vec![0u8; sig_size];
    let ctx: [u8; 0] = [];

    // SAFETY: sig has the algorithm's fixed signature size; secret_key was
    // checked above; message and ctx are valid for their lengths.
    let rc = unsafe {
        match algorithm {
            Algorithm::MlDsa65 => ffi::qv_mldsa65_signature(
                sig.as_mut_ptr(),
                message.as_ptr(),
                message.len(),
                ctx.as_ptr(),
                0,
                secret_key.as_ptr(),
            ),
            Algorithm::MlDsa87 => ffi::qv_mldsa87_signature(
                sig.as_mut_ptr(),
                message.as_ptr(),
                message.len(),
                ctx.as_ptr(),
                0,
                secret_key.as_ptr(),
            ),
            _ => unreachable!(),
        }
    };
    if rc != 0 {
        bail!("{} signing failed ({})", algorithm.name(), rc);
    }

    Ok(Signature {
        algorithm,
        bytes: sig,
    })
}

/// Verify a signature (FIPS 204 ML-DSA.Verify, empty context). Needs only
/// the public key.
pub fn verify(
    algorithm: Algorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool> {
    if !algorithm.is_signing() {
        bail!(
            "{} is a KEM algorithm and does not support verification",
            algorithm.name()
        );
    }
    if public_key.len() != algorithm.public_key_size() {
        bail!(
            "Invalid public key size: expected {} bytes, got {}",
            algorithm.public_key_size(),
            public_key.len()
        );
    }
    if Some(signature.len()) != algorithm.signature_size() {
        return Ok(false);
    }
    let ctx: [u8; 0] = [];

    // SAFETY: lengths checked above; all pointers are valid for their lengths.
    let rc = unsafe {
        match algorithm {
            Algorithm::MlDsa65 => ffi::qv_mldsa65_verify(
                signature.as_ptr(),
                message.as_ptr(),
                message.len(),
                ctx.as_ptr(),
                0,
                public_key.as_ptr(),
            ),
            Algorithm::MlDsa87 => ffi::qv_mldsa87_verify(
                signature.as_ptr(),
                message.as_ptr(),
                message.len(),
                ctx.as_ptr(),
                0,
                public_key.as_ptr(),
            ),
            _ => unreachable!(),
        }
    };
    Ok(rc == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keygen_sizes() {
        for alg in [
            Algorithm::MlKem768,
            Algorithm::MlKem1024,
            Algorithm::MlDsa65,
            Algorithm::MlDsa87,
        ] {
            let kp = generate_keypair(alg).unwrap();
            assert_eq!(kp.public_key.len(), alg.public_key_size());
            assert_eq!(kp.secret_key.len(), alg.secret_key_size());
        }
    }

    #[test]
    fn test_sign_verify() {
        for alg in [Algorithm::MlDsa65, Algorithm::MlDsa87] {
            let kp = generate_keypair(alg).unwrap();
            let msg = b"hello quantavirt";
            let sig = sign(alg, &kp.secret_key, msg).unwrap();
            assert_eq!(Some(sig.bytes.len()), alg.signature_size());

            // Verification needs only the public key.
            assert!(verify(alg, &kp.public_key, msg, &sig.bytes).unwrap());
            assert!(!verify(alg, &kp.public_key, b"wrong", &sig.bytes).unwrap());

            let mut bad = sig.bytes.clone();
            bad[10] ^= 1;
            assert!(!verify(alg, &kp.public_key, msg, &bad).unwrap());

            let other = generate_keypair(alg).unwrap();
            assert!(!verify(alg, &other.public_key, msg, &sig.bytes).unwrap());
        }
    }
}
