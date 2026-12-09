// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::symmetric::{Argon2Params, MAX_ADDRESS, SymmetricKind, VERSION, associated_data, inspect, open, seal, seal_with};
use crate::tests::{CREATED, rng};
use crate::{Error, MAX_KEY_BYTES, make_key};

/// The cheapest parameters allowed, so the tests run quickly.
const CHEAP: Argon2Params = Argon2Params { memory_kib: 19 * 1024, passes: 2, lanes: 1 };
const ADDRESS: &str = "kit@example.org";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn round_trip() {
    let lock = seal(&mut rng(200), SymmetricKind::Password, ADDRESS, b"correct horse", CHEAP, b"the key").unwrap();
    assert_eq!(lock[0], VERSION);
    assert_eq!(inspect(&lock).unwrap().kind, SymmetricKind::Password);
    assert_eq!(inspect(&lock).unwrap().params, CHEAP);
    assert_eq!(open(&lock, SymmetricKind::Password, ADDRESS, b"correct horse").unwrap().as_slice(), b"the key");
}

/// Fixed secret, salt, nonce and parameters: the lock's bytes must not change.
#[test]
fn known_answer() {
    let salt_nonce: [u8; 28] = std::array::from_fn(|i| i as u8);
    let lock = seal_with(SymmetricKind::RecoveryPhrase, ADDRESS, b"phrase", CHEAP, &salt_nonce, b"locked key").unwrap();
    assert_eq!(hex(&lock[..30]), "010200004c000000000200000001000102030405060708090a0b0c0d0e0f");
    assert_eq!(hex(&lock[30..42]), "101112131415161718191a1b");
    assert_eq!(hex(&lock[42..]), KAT);
    assert_eq!(open(&lock, SymmetricKind::RecoveryPhrase, ADDRESS, b"phrase").unwrap().as_slice(), b"locked key");
}

const KAT: &str = "a5167073a626907ae91a5968ce3543aabccc8665235f9f22df99";

#[test]
fn the_wrong_secret_address_or_kind_fails() {
    let lock = seal(&mut rng(201), SymmetricKind::AppPassword, ADDRESS, b"s3cret", CHEAP, b"key").unwrap();
    assert_eq!(open(&lock, SymmetricKind::AppPassword, ADDRESS, b"s3cret!").unwrap_err(), Error::LockOpen);
    assert_eq!(open(&lock, SymmetricKind::AppPassword, "maya@example.org", b"s3cret").unwrap_err(), Error::LockOpen);
    assert_eq!(open(&lock, SymmetricKind::Password, ADDRESS, b"s3cret").unwrap_err(), Error::LockMismatch);
}

#[test]
fn every_header_field_is_bound() {
    let lock = seal(&mut rng(202), SymmetricKind::Password, ADDRESS, b"pw", CHEAP, b"key").unwrap();
    // The kind, as another kind the opener expects.
    let mut kind = lock.clone();
    kind[1] = SymmetricKind::Invite.code();
    assert_eq!(open(&kind, SymmetricKind::Invite, ADDRESS, b"pw").unwrap_err(), Error::LockOpen);
    // Each Argon2id parameter, the salt and the nonce.
    for at in [5, 9, 13, 14, 29, 30, 41] {
        let mut changed = lock.clone();
        changed[at] ^= 1;
        assert!(open(&changed, SymmetricKind::Password, ADDRESS, b"pw").is_err(), "byte {at}");
    }
    let mut body = lock.clone();
    let last = body.len() - 1;
    body[last] ^= 1;
    assert_eq!(open(&body, SymmetricKind::Password, ADDRESS, b"pw").unwrap_err(), Error::LockOpen);
}

#[test]
fn unknown_and_older_versions_are_refused() {
    let lock = seal(&mut rng(203), SymmetricKind::Password, ADDRESS, b"pw", CHEAP, b"key").unwrap();
    for version in [0u8, 2, 255] {
        let mut changed = lock.clone();
        changed[0] = version;
        assert_eq!(inspect(&changed).unwrap_err(), Error::LockVersion(version));
        assert_eq!(open(&changed, SymmetricKind::Password, ADDRESS, b"pw").unwrap_err(), Error::LockVersion(version));
    }
    let mut kind = lock.clone();
    kind[1] = 99;
    assert!(matches!(inspect(&kind).unwrap_err(), Error::LockFormat(_)));
    assert!(matches!(inspect(&lock[..50]).unwrap_err(), Error::LockFormat(_)));
}

#[test]
fn argon2_parameters_out_of_range_are_refused() {
    for params in [
        Argon2Params { memory_kib: 1024, ..CHEAP },
        Argon2Params { passes: 1, ..CHEAP },
        Argon2Params { lanes: 0, ..CHEAP },
        Argon2Params { memory_kib: u32::MAX, ..CHEAP },
        Argon2Params { memory_kib: 256 * 1024 + 1, ..CHEAP },
        Argon2Params { passes: 1000, ..CHEAP },
    ] {
        assert_eq!(seal(&mut rng(204), SymmetricKind::Password, ADDRESS, b"pw", params, b"k").unwrap_err(), Error::Argon2Params);
    }
    let lock = seal(&mut rng(205), SymmetricKind::Password, ADDRESS, b"pw", CHEAP, b"key").unwrap();
    let mut huge = lock.clone();
    huge[2..6].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(inspect(&huge).unwrap_err(), Error::Argon2Params);
    assert_eq!(Argon2Params::RECOMMENDED.check(), Ok(()));
}

#[test]
fn the_longest_fields_fit_and_more_is_refused() {
    let key = make_key(&mut rng(206), CREATED).unwrap();
    let secret = key.to_bytes().unwrap();
    let address = "a".repeat(MAX_ADDRESS);
    let lock = seal(&mut rng(207), SymmetricKind::Invite, &address, b"x", CHEAP, &secret).unwrap();
    assert!(lock.len() < MAX_KEY_BYTES, "{}", lock.len());
    assert!(lock.len() < 11_000, "{}", lock.len());
    assert_eq!(seal(&mut rng(208), SymmetricKind::Invite, &format!("{address}a"), b"x", CHEAP, b"k").unwrap_err(), Error::Address);
    assert_eq!(seal(&mut rng(208), SymmetricKind::Invite, "", b"x", CHEAP, b"k").unwrap_err(), Error::Address);
    assert_eq!(seal(&mut rng(209), SymmetricKind::Invite, ADDRESS, b"x", CHEAP, &vec![0; MAX_KEY_BYTES]).unwrap_err(), Error::TooLarge);
    assert_eq!(inspect(&vec![1; MAX_KEY_BYTES + 1]).unwrap_err(), Error::TooLarge);
}

#[test]
fn associated_data_is_label_header_and_address() {
    let lock = seal(&mut rng(210), SymmetricKind::PasskeyPrf, ADDRESS, b"prf", CHEAP, b"key").unwrap();
    let aad = associated_data(&lock, ADDRESS).unwrap();
    assert_eq!(&aad[..22], b"MailCraft key lock v1\0");
    assert_eq!(&aad[22..64], &lock[..42]);
    assert_eq!(&aad[64..66], &(ADDRESS.len() as u16).to_be_bytes());
    assert_eq!(&aad[66..], ADDRESS.as_bytes());
}

#[test]
fn hostile_locks_never_panic() {
    let lock = seal(&mut rng(211), SymmetricKind::Password, ADDRESS, b"pw", CHEAP, b"key").unwrap();
    for cut in 0..lock.len() {
        let _ = inspect(&lock[..cut]);
    }
}
