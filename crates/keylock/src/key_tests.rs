// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedSecretKey, SubkeyParamsBuilder};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::SubpacketData;
use pgp::ser::Serialize;
use pgp::types::{Duration, KeyVersion};

use crate::key::{Shape, build};
use crate::packets::tag;
use crate::tests::{CREATED, rng, split};
use crate::{Fingerprint, KeyRefusal, MAX_KEY_BYTES, check_public_key, check_secret_key, make_key};

fn public_bytes(key: &SignedSecretKey) -> Vec<u8> {
    key.to_public_key().to_bytes().unwrap()
}

fn shaped(seed: u64, change: impl FnOnce(&mut Shape)) -> SignedSecretKey {
    let mut shape = Shape::p1();
    change(&mut shape);
    build(&mut rng(seed), CREATED, &shape).unwrap()
}

#[test]
fn a_made_key_passes_both_checks() {
    let mut r = rng(1);
    let key = make_key(&mut r, CREATED).unwrap();
    let public = key.public().to_bytes().unwrap();
    let secret = key.to_bytes().unwrap();
    let fp = key.public().fingerprint();
    let checked = check_public_key(&public, Some(&fp), &mut r).unwrap();
    assert_eq!(checked.fingerprint(), fp);
    assert_eq!(checked.encryption_fingerprint(), key.public().encryption_fingerprint());
    assert_eq!(checked.profile(), crate::Profile::P1);
    let again = check_secret_key(&secret, Some(&fp), &mut r).unwrap();
    assert_eq!(again.public().fingerprint(), fp);
    // The sizes measured for the profile: about 10.1 KB public and 10.3 KB secret.
    assert!((9_000..11_000).contains(&public.len()), "{}", public.len());
    assert!((9_000..11_000).contains(&secret.len()), "{}", secret.len());
    // v6, SHA-512 self-signatures, no User ID.
    let packets = split(&public);
    assert_eq!(packets.iter().filter(|p| p.0 == tag::USER_ID).count(), 0);
    for (t, body, _) in &packets {
        if *t == tag::SIGNATURE {
            assert_eq!((body[0], body[2], body[3]), (6, 30, 10));
        }
    }
}

#[test]
fn a_user_id_is_allowed_in_a_public_key_but_not_a_locked_one() {
    let key = shaped(2, |s| s.user_id = Some("someone@example.org".into()));
    let public = public_bytes(&key);
    check_public_key(&public, None, &mut rng(3)).unwrap();
    assert_eq!(check_secret_key(&key.to_bytes().unwrap(), None, &mut rng(3)).unwrap_err(), KeyRefusal::UserId);
}

#[test]
fn a_v4_key_is_refused() {
    let key = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V4)
        .key_type(KeyType::Ed25519)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("v4@example.org".into())
        .subkey(SubkeyParamsBuilder::default().version(KeyVersion::V4).key_type(KeyType::X25519).can_encrypt(EncryptionCaps::All).build().unwrap())
        .build()
        .unwrap()
        .generate(rng(4))
        .unwrap();
    assert_eq!(check_public_key(&public_bytes(&key), None, &mut rng(5)).unwrap_err(), KeyRefusal::NotV6);
    // With a signature broken too: still refused by its version, so nothing was verified.
    let mut broken = public_bytes(&key);
    let last = split(&broken).into_iter().rfind(|p| p.0 == tag::SIGNATURE).unwrap().2;
    broken[last.end - 1] ^= 0x01;
    assert_eq!(check_public_key(&broken, None, &mut rng(5)).unwrap_err(), KeyRefusal::NotV6);
}

#[test]
fn a_librepgp_v5_key_is_refused_by_its_version() {
    let key = make_key(&mut rng(6), CREATED).unwrap();
    let mut bytes = key.public().to_bytes().unwrap();
    let first = split(&bytes)[0].2.clone();
    // The version octet is the first byte of the first packet's body (after a 3-byte header here).
    let header = first.end - first.start - split(&bytes)[0].1.len();
    bytes[first.start + header] = 5;
    assert_eq!(check_public_key(&bytes, None, &mut rng(7)).unwrap_err(), KeyRefusal::NotV6);
}

#[test]
fn a_classical_v6_key_is_refused() {
    let key = shaped(8, |s| {
        s.primary = KeyType::Ed25519;
        s.subkeys = vec![KeyType::X25519];
    });
    assert_eq!(check_public_key(&public_bytes(&key), None, &mut rng(9)).unwrap_err(), KeyRefusal::PrimaryAlgorithm);
}

#[test]
fn a_classical_subkey_is_refused() {
    let key = shaped(10, |s| s.subkeys = vec![KeyType::X25519]);
    assert_eq!(check_public_key(&public_bytes(&key), None, &mut rng(11)).unwrap_err(), KeyRefusal::SubkeyAlgorithm);
}

#[test]
fn a_second_subkey_or_none_is_refused() {
    let key = shaped(12, |s| s.subkeys = vec![KeyType::MlKem768X25519, KeyType::MlKem768X25519]);
    assert_eq!(check_public_key(&public_bytes(&key), None, &mut rng(13)).unwrap_err(), KeyRefusal::SubkeyCount);
    let key = shaped(14, |s| s.subkeys = vec![]);
    assert_eq!(check_public_key(&public_bytes(&key), None, &mut rng(15)).unwrap_err(), KeyRefusal::SubkeyCount);
}

#[test]
fn a_weak_hash_is_refused_before_anything_is_verified() {
    let key = shaped(16, |s| s.hash = HashAlgorithm::Sha256);
    assert_eq!(check_public_key(&public_bytes(&key), None, &mut rng(17)).unwrap_err(), KeyRefusal::SignatureAlgorithm);
}

#[test]
fn an_expiring_key_or_subkey_is_refused() {
    let key = shaped(18, |s| s.direct_extra = vec![SubpacketData::KeyExpirationTime(Duration::from_secs(86_400))]);
    assert_eq!(check_public_key(&public_bytes(&key), None, &mut rng(19)).unwrap_err(), KeyRefusal::Expires);
    let key = shaped(20, |s| s.binding_extra = vec![SubpacketData::KeyExpirationTime(Duration::from_secs(86_400))]);
    assert_eq!(check_public_key(&public_bytes(&key), None, &mut rng(21)).unwrap_err(), KeyRefusal::Expires);
    let key = shaped(22, |s| s.direct_extra = vec![SubpacketData::SignatureExpirationTime(Duration::from_secs(86_400))]);
    assert_eq!(check_public_key(&public_bytes(&key), None, &mut rng(23)).unwrap_err(), KeyRefusal::Expires);
}

#[test]
fn a_revoked_key_or_subkey_is_refused() {
    let key = shaped(24, |s| s.revoke_key = true);
    assert_eq!(check_public_key(&public_bytes(&key), None, &mut rng(25)).unwrap_err(), KeyRefusal::Revoked);
    let key = shaped(26, |s| s.revoke_subkey = true);
    assert_eq!(check_public_key(&public_bytes(&key), None, &mut rng(27)).unwrap_err(), KeyRefusal::Revoked);
}

#[test]
fn a_bad_binding_or_self_signature_is_refused() {
    let key = make_key(&mut rng(28), CREATED).unwrap();
    let bytes = key.public().to_bytes().unwrap();
    let packets = split(&bytes);
    let sigs: Vec<_> = packets.iter().filter(|p| p.0 == tag::SIGNATURE).map(|p| p.2.clone()).collect();
    assert_eq!(sigs.len(), 2);
    for range in sigs {
        // A byte of the signature's Ed25519 half (64 bytes before ML-DSA's 3,309), then one of its
        // ML-DSA half (in z, clear of the hints at its end).
        for back in [3309 + 10, 1000] {
            let mut changed = bytes.clone();
            changed[range.end - back] ^= 0x01;
            assert_eq!(check_public_key(&changed, None, &mut rng(29)).unwrap_err(), KeyRefusal::BadSignature, "{back}");
        }
    }
}

#[test]
fn the_expected_fingerprint_must_match() {
    let key = make_key(&mut rng(30), CREATED).unwrap();
    let other = Fingerprint([7; 32]);
    let bytes = key.public().to_bytes().unwrap();
    assert_eq!(check_public_key(&bytes, Some(&other), &mut rng(31)).unwrap_err(), KeyRefusal::WrongFingerprint);
}

#[test]
fn a_secret_key_is_not_a_public_one_and_the_other_way() {
    let key = make_key(&mut rng(32), CREATED).unwrap();
    let secret = key.to_bytes().unwrap();
    let public = key.public().to_bytes().unwrap();
    assert_eq!(check_public_key(&secret, None, &mut rng(33)).unwrap_err(), KeyRefusal::WrongKind);
    assert_eq!(check_secret_key(&public, None, &mut rng(33)).unwrap_err(), KeyRefusal::WrongKind);
}

#[test]
fn a_protected_secret_key_is_refused() {
    let key = make_key(&mut rng(34), CREATED).unwrap();
    let mut bytes = key.to_bytes().unwrap().to_vec();
    let (_, body, range) = split(&bytes)[0].clone();
    let header = range.len() - body.len();
    let len = u32::from_be_bytes([body[6], body[7], body[8], body[9]]) as usize;
    bytes[range.start + header + 10 + len] = 253;
    assert_eq!(check_secret_key(&bytes, None, &mut rng(35)).unwrap_err(), KeyRefusal::Protected);
}

#[test]
fn another_key_s_secret_subkey_is_found_out() {
    // A secret key whose subkey's secret half is another key's: the trial decryption fails.
    let a = make_key(&mut rng(36), CREATED).unwrap();
    let b = make_key(&mut rng(37), CREATED).unwrap();
    let a_bytes = a.to_bytes().unwrap();
    let b_bytes = b.to_bytes().unwrap();
    let (a_sub, b_sub) = (
        split(&a_bytes).into_iter().find(|p| p.0 == tag::SECRET_SUBKEY).unwrap(),
        split(&b_bytes).into_iter().find(|p| p.0 == tag::SECRET_SUBKEY).unwrap(),
    );
    // Same public half (a's), b's secret seeds: the last 96 bytes are the X25519 and ML-KEM seeds.
    let mut mixed = a_bytes.to_vec();
    let n = 96;
    mixed[a_sub.2.end - n..a_sub.2.end].copy_from_slice(&b_bytes[b_sub.2.end - n..b_sub.2.end]);
    assert_eq!(check_secret_key(&mixed, None, &mut rng(38)).unwrap_err(), KeyRefusal::TrialEncryption);
}

#[test]
fn another_key_s_secret_primary_is_found_out() {
    // The same with the primary key: its secret half (Ed25519's 32 bytes and ML-DSA's 32-byte
    // seed, at the packet's end) is another key's. Deriving the public key again finds it.
    let a = make_key(&mut rng(43), CREATED).unwrap();
    let b = make_key(&mut rng(44), CREATED).unwrap();
    let a_bytes = a.to_bytes().unwrap();
    let b_bytes = b.to_bytes().unwrap();
    let (a_primary, b_primary) = (split(&a_bytes)[0].2.clone(), split(&b_bytes)[0].2.clone());
    // Both halves, then each alone: Ed25519's (64..32 bytes from the end), ML-DSA's (the last 32).
    for (from, to) in [(64, 0), (64, 32), (32, 0)] {
        let mut mixed = a_bytes.to_vec();
        mixed[a_primary.end - from..a_primary.end - to].copy_from_slice(&b_bytes[b_primary.end - from..b_primary.end - to]);
        assert_eq!(check_secret_key(&mixed, None, &mut rng(45)).unwrap_err(), KeyRefusal::PrimaryMismatch, "{from}..{to}");
    }
}

#[test]
fn framing_and_size_are_checked() {
    let key = make_key(&mut rng(39), CREATED).unwrap();
    let bytes = key.public().to_bytes().unwrap();
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(matches!(check_public_key(&trailing, None, &mut rng(40)).unwrap_err(), KeyRefusal::Framing(_)));
    let mut legacy = bytes.clone();
    legacy[0] = 0x99;
    assert!(matches!(check_public_key(&legacy, None, &mut rng(40)).unwrap_err(), KeyRefusal::Framing(_)));
    assert_eq!(check_public_key(&vec![0xc6; MAX_KEY_BYTES + 1], None, &mut rng(40)).unwrap_err(), KeyRefusal::TooLarge);
    assert!(check_public_key(&[], None, &mut rng(40)).is_err());
    // A packet a p1 key doesn't have (a padding packet) is refused.
    let mut padded = bytes.clone();
    padded.extend_from_slice(&crate::tests::packet(tag::PADDING, &[0; 8]));
    assert_eq!(check_public_key(&padded, None, &mut rng(40)).unwrap_err(), KeyRefusal::UnexpectedPacket);
}

#[test]
fn hostile_bytes_never_panic() {
    let key = make_key(&mut rng(41), CREATED).unwrap();
    let public = key.public().to_bytes().unwrap();
    let secret = key.to_bytes().unwrap().to_vec();
    for bytes in [&public, &secret] {
        for cut in (0..bytes.len()).step_by(211) {
            let _ = check_public_key(&bytes[..cut], None, &mut rng(42));
            let _ = check_secret_key(&bytes[..cut], None, &mut rng(42));
        }
        for at in (0..bytes.len()).step_by(389) {
            let mut changed = bytes.to_vec();
            changed[at] ^= 0xa5;
            let _ = check_public_key(&changed, None, &mut rng(42));
            let _ = check_secret_key(&changed, None, &mut rng(42));
        }
    }
}
