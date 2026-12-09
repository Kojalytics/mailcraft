// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use pgp::composed::{DetachedSignature, SubpacketConfig};
use pgp::packet::{Subpacket, SubpacketData};
use pgp::types::{KeyDetails, Password, Timestamp};

use crate::public_lock::{Expected, PublicKind, VERSION, bound_bytes, inspect, open, seal};
use crate::tests::{CREATED, rng};
use crate::{Error, Fingerprint, MAX_KEY_BYTES, MessageRefusal, PublicKey, SecretKey, check_public_key, check_secret_key, make_key};

const MAILBOX: &str = "kit@example.org";

struct Three {
    locked: SecretKey,
    recipient: SecretKey,
    signer: SecretKey,
}

fn three(seed: u64) -> Three {
    let mut r = rng(seed);
    Three { locked: make_key(&mut r, CREATED).unwrap(), recipient: make_key(&mut r, CREATED).unwrap(), signer: make_key(&mut r, CREATED).unwrap() }
}

fn expected(t: &Three, generation: u32) -> Expected<'static> {
    Expected { kind: PublicKind::Device, mailbox: MAILBOX, generation: Some(generation), locked: t.locked.public().fingerprint() }
}

/// A lock of `head` and `message` with a good signature by `t.signer` over them.
fn signed(t: &Three, head: &[u8], message: &[u8]) -> Vec<u8> {
    let bound = bound_bytes(head, message);
    let hashed = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(CREATED))).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(t.signer.key.primary_key.fingerprint())).unwrap(),
    ];
    let sig = DetachedSignature::sign_binary_data_with_subpackets(
        rng(314),
        &t.signer.key.primary_key,
        &Password::empty(),
        pgp::crypto::hash::HashAlgorithm::Sha512,
        bound.as_slice(),
        SubpacketConfig::UserDefined { hashed, unhashed: vec![] },
    )
    .unwrap();
    let sig = pgp::ser::Serialize::to_bytes(&sig).unwrap();
    let mut lock = head.to_vec();
    lock.extend_from_slice(&(message.len() as u32).to_be_bytes());
    lock.extend_from_slice(message);
    lock.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    lock.extend_from_slice(&sig);
    lock
}

fn roster(signer: &SecretKey) -> impl Fn(&Fingerprint) -> Option<PublicKey> + '_ {
    move |fp| (*fp == signer.public().fingerprint()).then(|| signer.public().clone())
}

fn sealed(t: &Three, seed: u64) -> Vec<u8> {
    seal(&mut rng(seed), PublicKind::Device, MAILBOX, 3, &t.locked, t.recipient.public(), &t.signer, CREATED).unwrap()
}

/// Where the fields end and the message's length begins: version, "p1", kind, mailbox,
/// generation, recipient.
fn head_len(mailbox: &str) -> usize {
    1 + 1 + 2 + 1 + 2 + mailbox.len() + 4 + 32
}

#[test]
fn round_trip() {
    let t = three(300);
    let lock = sealed(&t, 301);
    let fields = inspect(&lock).unwrap();
    assert_eq!(fields.kind, PublicKind::Device);
    assert_eq!(fields.mailbox, MAILBOX);
    assert_eq!(fields.generation, 3);
    assert_eq!(fields.recipient, t.recipient.public().fingerprint());
    let opened = open(&lock, expected(&t, 3), &t.recipient, roster(&t.signer), &mut rng(302)).unwrap();
    assert_eq!(opened.key.public().fingerprint(), t.locked.public().fingerprint());
    assert_eq!(opened.generation, 3);
    assert_eq!(opened.signer, t.signer.public().fingerprint());
    let any_generation = Expected { generation: None, ..expected(&t, 3) };
    open(&lock, any_generation, &t.recipient, roster(&t.signer), &mut rng(302)).unwrap();
}

#[test]
fn a_signer_not_on_the_roster_is_refused() {
    let t = three(303);
    let lock = sealed(&t, 304);
    let nobody = |_: &Fingerprint| None;
    assert_eq!(open(&lock, expected(&t, 3), &t.recipient, nobody, &mut rng(305)).unwrap_err(), Error::LockSigner);
    // The roster gives a different key for that fingerprint.
    let wrong = |_: &Fingerprint| Some(t.recipient.public().clone());
    assert_eq!(open(&lock, expected(&t, 3), &t.recipient, wrong, &mut rng(305)).unwrap_err(), Error::LockSigner);
}

#[test]
fn a_lock_for_something_else_is_refused() {
    let t = three(306);
    let lock = sealed(&t, 307);
    let r = &mut rng(308);
    let mut other = expected(&t, 3);
    other.kind = PublicKind::Member;
    assert_eq!(open(&lock, other, &t.recipient, roster(&t.signer), r).unwrap_err(), Error::LockMismatch);
    let mut other = expected(&t, 3);
    other.mailbox = "maya@example.org";
    assert_eq!(open(&lock, other, &t.recipient, roster(&t.signer), r).unwrap_err(), Error::LockMismatch);
    assert_eq!(open(&lock, expected(&t, 4), &t.recipient, roster(&t.signer), r).unwrap_err(), Error::LockMismatch);
    assert_eq!(open(&lock, expected(&t, 3), &t.signer, roster(&t.signer), r).unwrap_err(), Error::LockMismatch);
    // Properly signed, but holding another key than the one expected for the generation.
    let other_key = Expected { locked: t.signer.public().fingerprint(), ..expected(&t, 3) };
    assert_eq!(open(&lock, other_key, &t.recipient, roster(&t.signer), r).unwrap_err(), Error::LockMismatch);
}

/// The recipient field is signed: a lock re-addressed to the signer, and opened by it, fails at
/// the signature.
#[test]
fn the_recipient_field_is_signed() {
    let t = three(327);
    let lock = sealed(&t, 328);
    let at = head_len(MAILBOX) - 32;
    let mut readdressed = lock.clone();
    readdressed[at..at + 32].copy_from_slice(&t.signer.public().fingerprint().0);
    let r = &mut rng(329);
    assert_eq!(open(&readdressed, expected(&t, 3), &t.signer, roster(&t.signer), r).unwrap_err(), Error::LockSignature);
}

/// A signed lock whose message is to the recipient and someone else, or to the recipient twice, is
/// refused.
#[test]
fn a_message_to_more_than_the_recipient_is_refused() {
    let t = three(330);
    let lock = sealed(&t, 331);
    let head = &lock[..head_len(MAILBOX)];
    let plain = t.locked.to_bytes().unwrap();
    let message = crate::encrypt(&mut rng(332), &[t.recipient.public(), t.signer.public()], plain.to_vec()).unwrap();
    let two = signed(&t, head, &message);
    let r = &mut rng(333);
    assert_eq!(open(&two, expected(&t, 3), &t.recipient, roster(&t.signer), r).unwrap_err(), Error::Message(MessageRefusal::UnknownRecipient));
    let message = crate::encrypt(&mut rng(334), &[t.recipient.public(), t.recipient.public()], plain.to_vec()).unwrap();
    let twice = signed(&t, head, &message);
    assert_eq!(
        open(&twice, expected(&t, 3), &t.recipient, roster(&t.signer), r).unwrap_err(),
        Error::LockFormat("a message to more than the recipient")
    );
}

/// Each bound field changed, and opened as what it now says: the signature no longer verifies.
#[test]
fn changing_any_bound_field_breaks_the_signature() {
    let t = three(309);
    let lock = sealed(&t, 310);
    let r = &mut rng(311);
    let kind_at = 4;
    let mut kind = lock.clone();
    kind[kind_at] = PublicKind::Member.code();
    let as_member = Expected { kind: PublicKind::Member, ..expected(&t, 3) };
    assert_eq!(open(&kind, as_member, &t.recipient, roster(&t.signer), r).unwrap_err(), Error::LockSignature);

    let mailbox_at = kind_at + 3;
    let mut mailbox = lock.clone();
    mailbox[mailbox_at] = b'b'; // "bit@example.org"
    let as_bit = Expected { mailbox: "bit@example.org", ..expected(&t, 3) };
    assert_eq!(open(&mailbox, as_bit, &t.recipient, roster(&t.signer), r).unwrap_err(), Error::LockSignature);

    let generation_at = mailbox_at + MAILBOX.len();
    let mut generation = lock.clone();
    generation[generation_at + 3] = 4;
    assert_eq!(open(&generation, expected(&t, 4), &t.recipient, roster(&t.signer), r).unwrap_err(), Error::LockSignature);

    // The message: one byte of its ciphertext.
    let mut message = lock.clone();
    message[head_len(MAILBOX) + 4 + 200] ^= 1;
    assert_eq!(open(&message, expected(&t, 3), &t.recipient, roster(&t.signer), r).unwrap_err(), Error::LockSignature);

    // The signature itself.
    let mut signature = lock.clone();
    let last = signature.len() - 1;
    signature[last] ^= 1;
    assert_eq!(open(&signature, expected(&t, 3), &t.recipient, roster(&t.signer), r).unwrap_err(), Error::LockSignature);

    // The profile id and the recipient are checked against what the opener knows first.
    let mut recipient = lock.clone();
    recipient[generation_at + 4] ^= 1;
    assert_eq!(open(&recipient, expected(&t, 3), &t.recipient, roster(&t.signer), r).unwrap_err(), Error::LockMismatch);
}

/// A lock whose message is not OpenPGP at all, but correctly signed: opening gets as far as the
/// message only after the signature verifies. With a bad signature it never gets there.
#[test]
fn the_signature_is_verified_before_the_message_is_read() {
    let t = three(312);
    let lock = sealed(&t, 313);
    let head = &lock[..head_len(MAILBOX)];
    let garbage = vec![0x55u8; 64];
    let mut forged = signed(&t, head, &garbage);
    // Signed: the message is read, and refused as a message.
    assert!(matches!(open(&forged, expected(&t, 3), &t.recipient, roster(&t.signer), &mut rng(315)).unwrap_err(), Error::Message(_)));
    // The same with its signature broken: refused at the signature.
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert_eq!(open(&forged, expected(&t, 3), &t.recipient, roster(&t.signer), &mut rng(315)).unwrap_err(), Error::LockSignature);
}

#[test]
fn unknown_and_older_versions_and_profiles_are_refused() {
    let t = three(316);
    let lock = sealed(&t, 317);
    for version in [0u8, 2] {
        let mut changed = lock.clone();
        changed[0] = version;
        assert_eq!(inspect(&changed).unwrap_err(), Error::LockVersion(version));
        assert_eq!(open(&changed, expected(&t, 3), &t.recipient, roster(&t.signer), &mut rng(318)).unwrap_err(), Error::LockVersion(version));
    }
    assert_eq!(lock[0], VERSION);
    let mut p2 = lock.clone();
    p2[3] = b'2';
    assert_eq!(inspect(&p2).unwrap_err(), Error::LockProfile);
    let mut trailing = lock.clone();
    trailing.push(0);
    assert!(matches!(inspect(&trailing).unwrap_err(), Error::LockFormat(_)));
}

#[test]
fn the_longest_fields_fit_under_the_cap() {
    let t = three(319);
    let mailbox = "m".repeat(crate::symmetric::MAX_ADDRESS);
    let lock = seal(&mut rng(320), PublicKind::OlderGeneration, &mailbox, u32::MAX, &t.locked, t.recipient.public(), &t.signer, u32::MAX).unwrap();
    // About 15.3 KB measured for `p1` with 264 bytes of fields; this has the longest mailbox.
    assert!(lock.len() < MAX_KEY_BYTES, "{}", lock.len());
    assert!((14_000..17_000).contains(&lock.len()), "{}", lock.len());
    let as_older =
        Expected { kind: PublicKind::OlderGeneration, mailbox: &mailbox, generation: Some(u32::MAX), locked: t.locked.public().fingerprint() };
    open(&lock, as_older, &t.recipient, roster(&t.signer), &mut rng(321)).unwrap();
    assert_eq!(inspect(&vec![1u8; MAX_KEY_BYTES + 1]).unwrap_err(), Error::TooLarge);
}

/// A lock made once and kept (`testdata/`): it must keep opening, to the same key.
#[test]
fn known_answer() {
    let lock = include_bytes!("../testdata/lock-v1.bin");
    let recipient = check_secret_key(include_bytes!("../testdata/lock-v1-recipient.key"), None, &mut rng(322)).unwrap();
    let signer = check_public_key(include_bytes!("../testdata/lock-v1-signer.pub"), None, &mut rng(322)).unwrap();
    let roster = |fp: &Fingerprint| (*fp == signer.fingerprint()).then(|| signer.clone());
    let as_device =
        Expected { kind: PublicKind::Device, mailbox: MAILBOX, generation: Some(3), locked: Fingerprint::from_hex(LOCKED_FINGERPRINT).unwrap() };
    let opened = open(lock, as_device, &recipient, roster, &mut rng(323)).unwrap();
    assert_eq!(opened.key.public().fingerprint().to_hex(), LOCKED_FINGERPRINT);
}

const LOCKED_FINGERPRINT: &str = "8a7ab1bab19419b49cd2503423e16ea16deb512d12a6bb4a14b7169571df8c6d";

/// Writes the fixtures `known_answer` reads, once: `cargo test -p mailcraft-keylock -- --ignored
/// write_fixtures` with MAILCRAFT_KEYLOCK_WRITE_FIXTURES set.
#[test]
#[ignore]
fn write_fixtures() {
    if std::env::var_os("MAILCRAFT_KEYLOCK_WRITE_FIXTURES").is_none() {
        return;
    }
    let t = three(399);
    let lock = sealed(&t, 398);
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
    std::fs::write(dir.join("lock-v1.bin"), lock).unwrap();
    std::fs::write(dir.join("lock-v1-recipient.key"), t.recipient.to_bytes().unwrap().as_slice()).unwrap();
    std::fs::write(dir.join("lock-v1-signer.pub"), t.signer.public().to_bytes().unwrap()).unwrap();
    println!("locked key {}", t.locked.public().fingerprint());
}

/// Writes the fuzz target's seed files (`fuzz/seeds/keylock/`) from the fixtures:
/// `cargo test -p mailcraft-keylock -- --ignored write_fuzz_seeds`.
#[test]
#[ignore]
fn write_fuzz_seeds() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/keylock");
    std::fs::create_dir_all(&dir).unwrap();
    let recipient = include_bytes!("../testdata/lock-v1-recipient.key");
    std::fs::write(dir.join("lock-v1.bin"), include_bytes!("../testdata/lock-v1.bin")).unwrap();
    std::fs::write(dir.join("recipient.key"), recipient).unwrap();
    std::fs::write(dir.join("signer.pub"), include_bytes!("../testdata/lock-v1-signer.pub")).unwrap();
    let recipient = check_secret_key(recipient, None, &mut rng(340)).unwrap();
    std::fs::write(dir.join("message.bin"), crate::encrypt(&mut rng(341), &[recipient.public()], &b"seed"[..]).unwrap()).unwrap();
    let symmetric = crate::symmetric::seal(
        &mut rng(342),
        crate::symmetric::SymmetricKind::Password,
        MAILBOX,
        b"pw",
        crate::symmetric::Argon2Params { memory_kib: 19 * 1024, passes: 2, lanes: 1 },
        &recipient,
    )
    .unwrap();
    std::fs::write(dir.join("symmetric.bin"), symmetric).unwrap();
    // The recovery verifier of the seed the fuzz target uses, then a signature by it.
    let key = crate::recovery::derive(&[0x42; 32]).unwrap();
    let signature = key.sign(b"challenge").unwrap();
    std::fs::write(dir.join("recovery-signature.bin"), &signature).unwrap();
    let mut both = key.verifier().to_bytes();
    both.extend_from_slice(&signature);
    std::fs::write(dir.join("recovery-verifier-and-signature.bin"), both).unwrap();
}

#[test]
fn hostile_locks_never_panic() {
    let t = three(324);
    let lock = sealed(&t, 325);
    for cut in (0..lock.len()).step_by(101) {
        let _ = inspect(&lock[..cut]);
        let _ = open(&lock[..cut], expected(&t, 3), &t.recipient, roster(&t.signer), &mut rng(326));
    }
    for at in (0..lock.len()).step_by(257) {
        let mut changed = lock.clone();
        changed[at] ^= 0x81;
        assert!(open(&changed, expected(&t, 3), &t.recipient, roster(&t.signer), &mut rng(326)).is_err(), "byte {at}");
    }
}
