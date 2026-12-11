// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2026 Dyber, Inc.

//! Secrets sealed to a host's ML-KEM-768 key.
//!
//! QuantaVirt QEMU's `secret_mlkem` object (fork roadmap item 5, see
//! `docs/system/secrets.rst` in dyber-pqc/qemu) opens a secret, such as a
//! LUKS passphrase, that was sealed to the host's ML-KEM-768 public key.
//! This crate produces that wrapped form ([`wrap`]), holds a host's key
//! ([`HostKey`]), and opens wrapped secrets in Rust as well
//! ([`HostKey::unwrap`]), for tests and for re-wrapping.
//!
//! The format, version 1 (integers big-endian):
//!
//! | offset | length | contents                                    |
//! |--------|--------|---------------------------------------------|
//! | 0      | 4      | `QVSM`                                      |
//! | 4      | 1      | version, 1                                  |
//! | 5      | 2      | KEM id 0x0041 (ML-KEM-768)                  |
//! | 7      | 2      | KDF id 0x0001 (HKDF-SHA256)                 |
//! | 9      | 2      | AEAD id 0x0002 (AES-256-GCM)                |
//! | 11     | 1088   | HPKE encapsulation (ML-KEM-768 ciphertext)  |
//! | 1099   | rest   | sealed secret, then the 16-byte tag         |
//!
//! Single-shot HPKE (RFC 9180) in base mode with the ML-KEM-768 KEM of
//! draft-ietf-hpke-pq (private key = the 64-byte FIPS 203 seed `d || z`).
//! The HPKE `info` is `"QuantaVirt secret_mlkem v1" || 0x00 || context` and
//! the AAD is the 11-byte header, so a secret only opens with the same
//! context, normally the VM's UUID.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768, B32};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// Length of a host private key: the FIPS 203 seed `d || z`.
pub const SEED_LEN: usize = 64;
/// Length of an ML-KEM-768 public (encapsulation) key.
pub const PUBLIC_KEY_LEN: usize = 1184;
/// Length of an ML-KEM-768 encapsulation (ciphertext).
pub const ENC_LEN: usize = 1088;
/// Length of the wrapped-secret header.
pub const HEADER_LEN: usize = 11;
/// Length of the AES-GCM tag.
pub const TAG_LEN: usize = 16;
/// Largest secret [`wrap`] accepts. QEMU has no limit of its own; this
/// keeps API payloads bounded.
pub const MAX_SECRET_LEN: usize = 64 * 1024;

/// The `info` prefix that binds the format and version.
pub const INFO_LABEL: &str = "QuantaVirt secret_mlkem v1";

const KEM_ML_KEM_768: u16 = 0x0041;
const KDF_HKDF_SHA256: u16 = 0x0001;
const AEAD_AES_128_GCM: u16 = 0x0001;
const AEAD_AES_256_GCM: u16 = 0x0002;
const NONCE_LEN: usize = 12;
const HASH_LEN: usize = 32;

/// The 11-byte header every version 1 blob starts with.
pub const HEADER: [u8; HEADER_LEN] = [
    b'Q',
    b'V',
    b'S',
    b'M',
    1,
    (KEM_ML_KEM_768 >> 8) as u8,
    KEM_ML_KEM_768 as u8,
    (KDF_HKDF_SHA256 >> 8) as u8,
    KDF_HKDF_SHA256 as u8,
    (AEAD_AES_256_GCM >> 8) as u8,
    AEAD_AES_256_GCM as u8,
];

/// Why wrapping or unwrapping failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("ML-KEM-768 private key must be {SEED_LEN} bytes (seed d || z), not {0}")]
    SeedLength(usize),
    #[error("ML-KEM-768 public key must be {PUBLIC_KEY_LEN} bytes, not {0}")]
    PublicKeyLength(usize),
    #[error("ML-KEM-768 public key is not validly encoded")]
    PublicKeyEncoding,
    #[error("the context must not contain a NUL byte")]
    ContextNul,
    #[error("the secret must be 1 to {MAX_SECRET_LEN} bytes, not {0}")]
    SecretLength(usize),
    #[error("not a QuantaVirt wrapped secret")]
    NotWrapped,
    #[error("unsupported wrapped-secret version or algorithms (only version 1 with ML-KEM-768, HKDF-SHA256, AES-256-GCM)")]
    Unsupported,
    #[error("wrapped secret is truncated")]
    Truncated,
    #[error("cannot unwrap: wrong host key or context, or the data was modified")]
    Open,
    #[error("ML-KEM-768 operation failed")]
    Kem,
}

// ---------------------------------------------------------------------------
// HPKE key schedule (RFC 9180 section 5.1, base mode, HKDF-SHA256)
// ---------------------------------------------------------------------------

fn suite_id(aead_id: u16) -> [u8; 10] {
    let mut s = [0u8; 10];
    s[..4].copy_from_slice(b"HPKE");
    s[4..6].copy_from_slice(&KEM_ML_KEM_768.to_be_bytes());
    s[6..8].copy_from_slice(&KDF_HKDF_SHA256.to_be_bytes());
    s[8..10].copy_from_slice(&aead_id.to_be_bytes());
    s
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// LabeledExtract(salt, label, ikm). An empty salt is HashLen zero bytes,
/// which HMAC treats the same as an empty key.
fn labeled_extract(aead_id: u16, salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; HASH_LEN] {
    hmac(salt, &[b"HPKE-v1", &suite_id(aead_id), label, ikm])
}

/// LabeledExpand(prk, label, info, L) for L <= 255 * HashLen.
fn labeled_expand(
    aead_id: u16,
    prk: &[u8; HASH_LEN],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) {
    let l = (out.len() as u16).to_be_bytes();
    let suite = suite_id(aead_id);
    let mut t: Vec<u8> = Vec::new();
    for (i, chunk) in out.chunks_mut(HASH_LEN).enumerate() {
        let counter = [(i + 1) as u8];
        let block = hmac(prk, &[&t, &l, b"HPKE-v1", &suite, label, info, &counter]);
        chunk.copy_from_slice(&block[..chunk.len()]);
        t.zeroize();
        t = block.to_vec();
    }
    t.zeroize();
}

/// The AEAD key and base nonce for `shared_secret` and `info`.
fn key_schedule(
    aead_id: u16,
    shared_secret: &[u8],
    info: &[u8],
) -> (Zeroizing<Vec<u8>>, [u8; NONCE_LEN]) {
    let key_len = match aead_id {
        AEAD_AES_128_GCM => 16,
        _ => 32,
    };
    let psk_id_hash = labeled_extract(aead_id, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(aead_id, b"", b"info_hash", info);
    let mut ctx = [0u8; 1 + 2 * HASH_LEN];
    ctx[0] = 0x00; // mode_base
    ctx[1..1 + HASH_LEN].copy_from_slice(&psk_id_hash);
    ctx[1 + HASH_LEN..].copy_from_slice(&info_hash);

    let mut secret = labeled_extract(aead_id, shared_secret, b"secret", b"");
    let mut key = Zeroizing::new(vec![0u8; key_len]);
    let mut nonce = [0u8; NONCE_LEN];
    labeled_expand(aead_id, &secret, b"key", &ctx, &mut key);
    labeled_expand(aead_id, &secret, b"base_nonce", &ctx, &mut nonce);
    secret.zeroize();
    (key, nonce)
}

fn aead_seal(aead_id: u16, key: &[u8], nonce: &[u8; NONCE_LEN], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let payload = Payload { msg: pt, aad };
    let n = Nonce::from_slice(nonce);
    match aead_id {
        AEAD_AES_128_GCM => Aes128Gcm::new_from_slice(key)
            .expect("16-byte key")
            .encrypt(n, payload),
        _ => Aes256Gcm::new_from_slice(key)
            .expect("32-byte key")
            .encrypt(n, payload),
    }
    .expect("AES-GCM encryption of a bounded message cannot fail")
}

fn aead_open(
    aead_id: u16,
    key: &[u8],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let payload = Payload { msg: ct, aad };
    let n = Nonce::from_slice(nonce);
    match aead_id {
        AEAD_AES_128_GCM => Aes128Gcm::new_from_slice(key)
            .expect("16-byte key")
            .decrypt(n, payload),
        _ => Aes256Gcm::new_from_slice(key)
            .expect("32-byte key")
            .decrypt(n, payload),
    }
    .map(Zeroizing::new)
    .map_err(|_| Error::Open)
}

/// `info = "QuantaVirt secret_mlkem v1" || 0x00 || context`
fn info_for(context: &str) -> Result<Vec<u8>, Error> {
    if context.as_bytes().contains(&0) {
        return Err(Error::ContextNul);
    }
    let mut info = Vec::with_capacity(INFO_LABEL.len() + 1 + context.len());
    info.extend_from_slice(INFO_LABEL.as_bytes());
    info.push(0);
    info.extend_from_slice(context.as_bytes());
    Ok(info)
}

// ---------------------------------------------------------------------------
// ML-KEM-768
// ---------------------------------------------------------------------------

type DecapKey = <MlKem768 as KemCore>::DecapsulationKey;

/// Move a KEM shared secret into memory that is cleared on drop, and
/// clear where it was.
fn take_secret(mut ss: ml_kem::SharedKey<MlKem768>) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&ss[..]);
    ss.as_mut_slice().zeroize();
    out
}
type EncapKey = <MlKem768 as KemCore>::EncapsulationKey;

fn encap_key(public_key: &[u8]) -> Result<EncapKey, Error> {
    let enc = ml_kem::Encoded::<EncapKey>::try_from(public_key)
        .map_err(|_| Error::PublicKeyLength(public_key.len()))?;
    let ek = EncapKey::from_bytes(&enc);
    // FIPS 203 section 7.2 modulus check: every coefficient must decode
    // below q, which holds exactly when re-encoding gives the same bytes.
    if ek.as_bytes().as_slice() != public_key {
        return Err(Error::PublicKeyEncoding);
    }
    Ok(ek)
}

/// A host's ML-KEM-768 key, kept as the 64-byte seed `d || z` (the form
/// QEMU's `secret_mlkem` reads through its `key-secret`).
pub struct HostKey {
    seed: Zeroizing<[u8; SEED_LEN]>,
    dk: DecapKey,
    ek: EncapKey,
}

impl HostKey {
    /// A new key from the operating system's random number generator.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        OsRng.fill_bytes(&mut seed[..]);
        Self::from_seed(&seed[..]).expect("64-byte seed")
    }

    /// The key for a stored seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, Error> {
        if seed.len() != SEED_LEN {
            return Err(Error::SeedLength(seed.len()));
        }
        let mut s = Zeroizing::new([0u8; SEED_LEN]);
        s.copy_from_slice(seed);
        let d = B32::try_from(&s[..32]).expect("32 bytes");
        let z = B32::try_from(&s[32..]).expect("32 bytes");
        let (dk, ek) = MlKem768::generate_deterministic(&d, &z);
        Ok(HostKey { seed: s, dk, ek })
    }

    /// The seed `d || z`: the private key. Keep it secret.
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The ML-KEM-768 public key ([`PUBLIC_KEY_LEN`] bytes).
    pub fn public_key(&self) -> Vec<u8> {
        self.ek.as_bytes().to_vec()
    }

    /// Lowercase hex SHA-256 of the public key.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.public_key())
    }

    /// Open a secret wrapped to this key for `context`.
    pub fn unwrap(&self, context: &str, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        check(blob)?;
        let info = info_for(context)?;
        let (hdr, rest) = blob.split_at(HEADER_LEN);
        let (enc, ct) = rest.split_at(ENC_LEN);
        let ct_enc = ml_kem::Ciphertext::<MlKem768>::try_from(enc).map_err(|_| Error::Truncated)?;
        // Implicit rejection: a wrong key gives a pseudorandom secret and
        // the AEAD refuses.
        let ss = take_secret(self.dk.decapsulate(&ct_enc).map_err(|_| Error::Kem)?);
        let (key, nonce) = key_schedule(AEAD_AES_256_GCM, &ss[..], &info);
        aead_open(AEAD_AES_256_GCM, &key, &nonce, hdr, ct)
    }
}

impl std::fmt::Debug for HostKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostKey")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

/// Lowercase hex SHA-256 of a public key.
pub fn fingerprint(public_key: &[u8]) -> String {
    Sha256::digest(public_key)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

/// Check that `public_key` is a usable ML-KEM-768 public key.
pub fn check_public_key(public_key: &[u8]) -> Result<(), Error> {
    encap_key(public_key).map(|_| ())
}

/// Seal `secret` to `public_key` for `context`, in the version 1 format.
pub fn wrap(public_key: &[u8], context: &str, secret: &[u8]) -> Result<Vec<u8>, Error> {
    if secret.is_empty() || secret.len() > MAX_SECRET_LEN {
        return Err(Error::SecretLength(secret.len()));
    }
    let info = info_for(context)?;
    let ek = encap_key(public_key)?;
    let (enc, ss) = ek.encapsulate(&mut OsRng).map_err(|_| Error::Kem)?;
    let ss = take_secret(ss);
    let (key, nonce) = key_schedule(AEAD_AES_256_GCM, &ss[..], &info);
    let ct = aead_seal(AEAD_AES_256_GCM, &key, &nonce, &HEADER, secret);

    let mut blob = Vec::with_capacity(HEADER_LEN + ENC_LEN + ct.len());
    blob.extend_from_slice(&HEADER);
    blob.extend_from_slice(enc.as_slice());
    blob.extend_from_slice(&ct);
    Ok(blob)
}

/// Check the header and length of a wrapped secret without opening it
/// (what QEMU checks before it decapsulates).
pub fn check(blob: &[u8]) -> Result<(), Error> {
    if blob.len() < 4 || &blob[..4] != b"QVSM" {
        return Err(Error::NotWrapped);
    }
    if blob.len() < HEADER_LEN || blob[..HEADER_LEN] != HEADER {
        return Err(Error::Unsupported);
    }
    if blob.len() < HEADER_LEN + ENC_LEN + TAG_LEN + 1 {
        return Err(Error::Truncated);
    }
    if blob.len() > HEADER_LEN + ENC_LEN + MAX_SECRET_LEN + TAG_LEN {
        return Err(Error::SecretLength(blob.len() - HEADER_LEN - ENC_LEN - TAG_LEN));
    }
    Ok(())
}

#[doc(hidden)]
pub mod hpke_test {
    //! The raw key schedule and AEAD, for checking against HPKE test
    //! vectors (which use AES-128-GCM). Not for use outside tests.
    pub const AEAD_AES_128_GCM: u16 = super::AEAD_AES_128_GCM;
    pub const AEAD_AES_256_GCM: u16 = super::AEAD_AES_256_GCM;

    pub fn key_schedule(aead_id: u16, shared_secret: &[u8], info: &[u8]) -> (Vec<u8>, [u8; 12]) {
        let (k, n) = super::key_schedule(aead_id, shared_secret, info);
        (k.to_vec(), n)
    }

    pub fn seal(aead_id: u16, key: &[u8], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
        super::aead_seal(aead_id, key, nonce, aad, pt)
    }

    pub fn decap(seed: &[u8], enc: &[u8]) -> Vec<u8> {
        use ml_kem::kem::Decapsulate;
        let key = super::HostKey::from_seed(seed).unwrap();
        let ct = ml_kem::Ciphertext::<ml_kem::MlKem768>::try_from(enc).unwrap();
        key.dk.decapsulate(&ct).unwrap().to_vec()
    }
}
