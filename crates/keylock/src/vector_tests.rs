// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! RFC 9980 Appendix A.3 (ML-DSA-65+Ed25519 with ML-KEM-768+X25519), run here and not only in
//! rPGP's own tests: the key, the message and the detached signature as the RFC prints them.

use pgp::composed::{Deserializable, DetachedSignature, Message, SignedPublicKey, SignedSecretKey};
use pgp::types::{KeyDetails, Password};

use crate::tests::rng;
use crate::{Fingerprint, KeyRefusal, check_message_headers, check_public_key};

const SK: &str = include_str!("../testdata/rfc9980-a3-sk.asc");
const PK: &str = include_str!("../testdata/rfc9980-a3-pk.asc");
const MESSAGE: &str = include_str!("../testdata/rfc9980-a3-message.asc");
const SIGNATURE: &str = include_str!("../testdata/rfc9980-a3-signature.asc");
const PRIMARY: &str = "a3e2e14b6a493ff930fb27321f125e9a6880338be9fb7da3ae065ea65793242f";
const SUBKEY: &str = "7dae8fbce23022607167af72a002e774e0ca379a2d7ae072384e1e8fde3265e4";

#[test]
fn a_3_1_secret_key() {
    let (key, _) = SignedSecretKey::from_string(SK).unwrap();
    assert_eq!(key.primary_key.fingerprint().to_string(), PRIMARY);
    assert_eq!(key.secret_subkeys.len(), 1);
    assert_eq!(key.secret_subkeys[0].key.fingerprint().to_string(), SUBKEY);
    key.verify_bindings().unwrap();
}

#[test]
fn a_3_2_public_key() {
    let (key, _) = SignedPublicKey::from_string(PK).unwrap();
    assert_eq!(key.primary_key.fingerprint().to_string(), PRIMARY);
    key.verify_bindings().unwrap();
}

#[test]
fn a_3_3_message_decrypts_and_verifies() {
    let (sk, _) = SignedSecretKey::from_string(SK).unwrap();
    let (pk, _) = SignedPublicKey::from_string(PK).unwrap();
    let (message, _) = Message::from_string(MESSAGE).unwrap();
    let mut message = message.decrypt(&Password::empty(), &sk).unwrap();
    assert_eq!(message.as_data_string().unwrap(), "Testing\n");
    message.verify(&pk).unwrap();
}

#[test]
fn a_3_4_detached_signature() {
    let (pk, _) = SignedPublicKey::from_string(PK).unwrap();
    let (sig, _) = DetachedSignature::from_string(SIGNATURE).unwrap();
    sig.verify(&pk, b"Testing\n").unwrap();
    assert!(sig.verify(&pk, b"Testing!").is_err());
}

/// The RFC's message is a v6 PKESK to the sample subkey and SEIPD v2: the header check reads it.
#[test]
fn a_3_3_message_headers() {
    let bytes = dearmour(MESSAGE);
    let subkey = Fingerprint::from_hex(SUBKEY).unwrap();
    assert_eq!(check_message_headers(&bytes, &[subkey]), Ok(()));
    let primary = Fingerprint::from_hex(PRIMARY).unwrap();
    assert_eq!(check_message_headers(&bytes, &[primary]), Err(crate::MessageRefusal::UnknownRecipient));
}

/// The RFC's key is not `p1` as this crate makes it: its self-signatures use SHA3-256, and `p1`
/// takes 384-bit hashes and up; the refusal says so.
#[test]
fn a_3_2_public_key_against_p1() {
    let bytes = dearmour(PK);
    assert_eq!(check_public_key(&bytes, None, &mut rng(1)).unwrap_err(), KeyRefusal::SignatureAlgorithm);
}

pub(crate) fn dearmour(text: &str) -> Vec<u8> {
    let mut out = vec![];
    let mut reader = pgp::armor::Dearmor::new(text.as_bytes());
    std::io::Read::read_to_end(&mut reader, &mut out).unwrap();
    out
}
