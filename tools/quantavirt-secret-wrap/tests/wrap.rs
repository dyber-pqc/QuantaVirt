// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2026 Dyber, Inc.

mod kat;

use quantavirt_secret_wrap::{
    check, check_public_key, hpke_test, wrap, Error, HostKey, ENC_LEN, HEADER, HEADER_LEN,
    PUBLIC_KEY_LEN, SEED_LEN, TAG_LEN,
};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The draft-ietf-hpke-pq-05 A.2 vector, piece by piece: key from the
/// seed, decapsulation, key schedule, AES-128-GCM.
#[test]
fn hpke_pq_test_vector() {
    let sk = hex(kat::KAT_SKRM);
    let key = HostKey::from_seed(&sk).unwrap();
    assert_eq!(key.public_key(), hex(kat::KAT_PKRM));

    let ss = hpke_test::decap(&sk, &hex(kat::KAT_ENC));
    assert_eq!(ss, hex(kat::KAT_SHARED_SECRET));

    let (k, nonce) = hpke_test::key_schedule(hpke_test::AEAD_AES_128_GCM, &ss, &hex(kat::KAT_INFO));
    assert_eq!(k, hex(kat::KAT_KEY));
    assert_eq!(nonce.to_vec(), hex(kat::KAT_BASE_NONCE));

    let ct = hpke_test::seal(
        hpke_test::AEAD_AES_128_GCM,
        &k,
        &nonce,
        &hex(kat::KAT_ENC0_AAD),
        &hex(kat::KAT_ENC0_PT),
    );
    assert_eq!(ct, hex(kat::KAT_ENC0_CT));
}

#[test]
fn round_trip() {
    let key = HostKey::generate();
    let pk = key.public_key();
    assert_eq!(pk.len(), PUBLIC_KEY_LEN);
    check_public_key(&pk).unwrap();

    let blob = wrap(&pk, "vm-0001", b"disk passphrase").unwrap();
    assert_eq!(&blob[..HEADER_LEN], &HEADER);
    assert_eq!(&blob[..11], b"QVSM\x01\x00\x41\x00\x01\x00\x02");
    assert_eq!(blob.len(), HEADER_LEN + ENC_LEN + 15 + TAG_LEN);
    check(&blob).unwrap();
    assert_eq!(
        &key.unwrap("vm-0001", &blob).unwrap()[..],
        b"disk passphrase"
    );

    // The same key again from its seed.
    let again = HostKey::from_seed(key.seed()).unwrap();
    assert_eq!(again.public_key(), pk);
    assert_eq!(again.fingerprint(), key.fingerprint());
    assert_eq!(
        &again.unwrap("vm-0001", &blob).unwrap()[..],
        b"disk passphrase"
    );

    // Every wrap encapsulates afresh.
    assert_ne!(wrap(&pk, "vm-0001", b"disk passphrase").unwrap(), blob);
}

#[test]
fn refusals() {
    let key = HostKey::generate();
    let other = HostKey::generate();
    let pk = key.public_key();
    let blob = wrap(&pk, "vm-0001", b"secret").unwrap();

    assert_eq!(other.unwrap("vm-0001", &blob), Err(Error::Open));
    assert_eq!(key.unwrap("vm-0002", &blob), Err(Error::Open));
    assert_eq!(key.unwrap("", &blob), Err(Error::Open));

    for i in [
        0,
        4,
        6,
        10,
        HEADER_LEN,
        HEADER_LEN + ENC_LEN,
        blob.len() - 1,
    ] {
        let mut bad = blob.clone();
        bad[i] ^= 1;
        assert!(key.unwrap("vm-0001", &bad).is_err(), "byte {} changed", i);
    }
    let mut aes128 = blob.clone();
    aes128[10] = 1;
    assert_eq!(check(&aes128), Err(Error::Unsupported));
    assert_eq!(check(b"LUKS\xba\xbe"), Err(Error::NotWrapped));
    assert_eq!(
        check(&blob[..HEADER_LEN + ENC_LEN + TAG_LEN]),
        Err(Error::Truncated)
    );

    assert_eq!(wrap(&pk, "a\0b", b"x"), Err(Error::ContextNul));
    assert_eq!(wrap(&pk, "vm", b""), Err(Error::SecretLength(0)));
    assert_eq!(
        wrap(&pk[1..], "vm", b"x"),
        Err(Error::PublicKeyLength(PUBLIC_KEY_LEN - 1))
    );
    // A coefficient >= q (12 bits all ones) is not a valid encoding.
    let mut bad_pk = pk.clone();
    bad_pk[0] = 0xff;
    bad_pk[1] |= 0x0f;
    assert_eq!(wrap(&bad_pk, "vm", b"x"), Err(Error::PublicKeyEncoding));

    assert_eq!(
        HostKey::from_seed(&[0u8; 32]).unwrap_err(),
        Error::SeedLength(32)
    );
    assert_eq!(SEED_LEN, 64);
}
