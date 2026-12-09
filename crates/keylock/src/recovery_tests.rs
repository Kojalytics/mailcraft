// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use sha2::{Digest, Sha512};

use crate::Error;
use crate::recovery::{DummyVerifiers, MAX_DUMMIES, SIGNATURE_LEN, VERIFIER_LEN, Verifier, derive};

const SEED: [u8; 32] = [0x42; 32];
const CHALLENGE: &[u8] = b"MailCraft recovery: kit@example.org at mail.example.org, 2026-12-01T00:00:00Z, nonce 0123456789abcdef";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn sign_and_verify() {
    let key = derive(&SEED).unwrap();
    let verifier = key.verifier();
    let bytes = verifier.to_bytes();
    assert_eq!(bytes.len(), VERIFIER_LEN);
    let stored = Verifier::from_bytes(&bytes).unwrap();
    let signature = key.sign(CHALLENGE).unwrap();
    assert_eq!(signature.len(), SIGNATURE_LEN);
    assert_eq!(stored.verify(CHALLENGE, &signature), Ok(()));
}

/// The derivation is fixed: the same seed gives the same verifier and the same signature.
#[test]
fn known_answer() {
    let key = derive(&SEED).unwrap();
    let verifier = key.verifier().to_bytes();
    assert_eq!(hex(&verifier[..32]), ED25519_PUBLIC);
    assert_eq!(hex(&Sha512::digest(&verifier[32..])[..16]), ML_DSA_PUBLIC_DIGEST);
    assert_eq!(hex(&Sha512::digest(key.sign(CHALLENGE).unwrap())[..16]), SIGNATURE_DIGEST);
}

/// Worked out independently of this crate: HKDF-SHA-512 (RFC 5869) and Ed25519 (RFC 8032 §5.1.5) in a
/// few lines of Python over its standard library.
const ED25519_PUBLIC: &str = "77c1cb46cb2990b91a27e93ed07c8adb1e86569f0e56cd19a59cd5bc212793f5";
const ML_DSA_PUBLIC_DIGEST: &str = "38c7e50cc233dc18a2590d3e112db5a7";
const SIGNATURE_DIGEST: &str = "857ae56a8fa54cc9c70200b92a1c6dd5";

#[test]
fn either_half_alone_is_refused() {
    let key = derive(&SEED).unwrap();
    let other = derive(&[0x43; 32]).unwrap();
    let verifier = key.verifier();
    let good = key.sign(CHALLENGE).unwrap();
    let bad = other.sign(CHALLENGE).unwrap();
    // Ed25519 right, ML-DSA from another key.
    let mut ed_only = good[..64].to_vec();
    ed_only.extend_from_slice(&bad[64..]);
    assert_eq!(verifier.verify(CHALLENGE, &ed_only), Err(Error::VerifierSignature));
    // ML-DSA right, Ed25519 from another key.
    let mut ml_only = bad[..64].to_vec();
    ml_only.extend_from_slice(&good[64..]);
    assert_eq!(verifier.verify(CHALLENGE, &ml_only), Err(Error::VerifierSignature));
    // Each half with a flipped byte.
    for at in [0, 63, 64, 2000, SIGNATURE_LEN - 1] {
        let mut changed = good.clone();
        changed[at] ^= 1;
        assert!(verifier.verify(CHALLENGE, &changed).is_err(), "byte {at}");
    }
}

#[test]
fn a_changed_challenge_is_refused() {
    let key = derive(&SEED).unwrap();
    let signature = key.sign(CHALLENGE).unwrap();
    let wrong_address = String::from_utf8(CHALLENGE.to_vec()).unwrap().replace("kit@", "maya@");
    let wrong_host = String::from_utf8(CHALLENGE.to_vec()).unwrap().replace("mail.example.org", "mail.example.net");
    for challenge in [wrong_address.as_bytes(), wrong_host.as_bytes(), b"".as_slice()] {
        assert_eq!(key.verifier().verify(challenge, &signature), Err(Error::VerifierSignature));
    }
}

#[test]
fn the_dummies_are_fixed_stable_per_address_and_shaped_like_a_real_one() {
    let secret = [9u8; 32];
    let set = DummyVerifiers::new(&secret, 8).unwrap();
    let again = DummyVerifiers::new(&secret, 8).unwrap();
    assert_eq!(set.pick("nobody@example.org"), again.pick("nobody@example.org"));
    assert_eq!(set.pick("nobody@example.org"), set.pick("nobody@example.org"));
    // Spread over the set: 64 addresses land on more than one of 8.
    let picked: std::collections::HashSet<Vec<u8>> = (0..64).map(|i| set.pick(&format!("n{i}@example.org")).to_vec()).collect();
    assert!(picked.len() > 1 && picked.len() <= 8, "{}", picked.len());
    let one = Verifier::from_bytes(set.pick("nobody@example.org")).unwrap();
    assert_eq!(set.pick("nobody@example.org").len(), VERIFIER_LEN);
    assert_eq!(one.verify(CHALLENGE, &derive(&SEED).unwrap().sign(CHALLENGE).unwrap()), Err(Error::VerifierSignature));
    // Another server secret, another set.
    assert_ne!(DummyVerifiers::new(&[10u8; 32], 1).unwrap().pick("x"), DummyVerifiers::new(&secret, 1).unwrap().pick("x"));
    assert_eq!(DummyVerifiers::new(&[9u8; 16], 8).unwrap_err(), Error::VerifierFormat);
    assert_eq!(DummyVerifiers::new(&secret, 0).unwrap_err(), Error::VerifierFormat);
    assert_eq!(DummyVerifiers::new(&secret, MAX_DUMMIES + 1).unwrap_err(), Error::VerifierFormat);
}

#[test]
fn malformed_input_is_refused() {
    assert_eq!(derive(&[1; 31]).unwrap_err(), Error::VerifierFormat);
    assert_eq!(Verifier::from_bytes(&[0; VERIFIER_LEN - 1]).unwrap_err(), Error::VerifierFormat);
    let key = derive(&SEED).unwrap();
    let signature = key.sign(CHALLENGE).unwrap();
    assert_eq!(key.verifier().verify(CHALLENGE, &signature[1..]), Err(Error::VerifierFormat));
    assert_eq!(key.verifier().verify(CHALLENGE, &[0; SIGNATURE_LEN]), Err(Error::VerifierSignature));
    for at in (0..VERIFIER_LEN).step_by(97) {
        let mut bytes = key.verifier().to_bytes();
        bytes[at] ^= 0xff;
        if let Ok(v) = Verifier::from_bytes(&bytes) {
            assert!(v.verify(CHALLENGE, &signature).is_err());
        }
    }
}
