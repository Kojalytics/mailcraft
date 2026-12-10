// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::packets::tag;
use crate::tests::{key, packet, rng, split};
use crate::{Error, Fingerprint, MessageRefusal, check_message_headers, decrypt, encrypt};

/// A message to one fresh key: (key, message bytes, the PKESK's range, the PKESK body).
fn one() -> (crate::SecretKey, Vec<u8>, std::ops::Range<usize>, Vec<u8>) {
    let mut r = rng(100);
    let key = key(0);
    let message = encrypt(&mut r, &[key.public()], &b"Hello, p1"[..]).unwrap();
    let (t, body, range) = split(&message)[0].clone();
    assert_eq!(t, tag::PKESK);
    (key, message, range, body)
}

fn with_pkesk(message: &[u8], range: &std::ops::Range<usize>, body: &[u8]) -> Vec<u8> {
    let mut out = packet(tag::PKESK, body);
    out.extend_from_slice(&message[range.end..]);
    out
}

#[test]
fn round_trip_and_header_check() {
    let (key, message, _, _) = one();
    let sub = key.public().encryption_fingerprint();
    assert_eq!(check_message_headers(&message, &[sub]), Ok(()));
    assert_eq!(decrypt(&key, &message, 1024).unwrap().as_slice(), b"Hello, p1");
    let packets = split(&message);
    assert_eq!(packets.len(), 2);
    assert_eq!(packets[1].0, tag::SEIPD);
    assert_eq!(&packets[1].1[..3], &[2, 9, 2]); // SEIPD v2, AES-256, OCB
}

#[test]
fn to_two_generations() {
    let mut r = rng(101);
    let (a, b) = (key(0), key(1));
    let message = encrypt(&mut r, &[a.public(), b.public()], &b"both"[..]).unwrap();
    let subs = [a.public().encryption_fingerprint(), b.public().encryption_fingerprint()];
    assert_eq!(check_message_headers(&message, &subs), Ok(()));
    assert_eq!(check_message_headers(&message, &subs[..1]), Err(MessageRefusal::UnknownRecipient));
    assert_eq!(decrypt(&b, &message, 64).unwrap().as_slice(), b"both");
}

/// No more recipients are written than are read.
#[test]
fn at_most_64_recipients() {
    let k = crate::tests::key(0);
    let mut r = rng(104);
    let many = vec![k.public(); crate::MAX_RECIPIENTS + 1];
    assert!(matches!(encrypt(&mut r, &many, &b"x"[..]), Err(Error::Write(_))));
    let message = encrypt(&mut r, &many[1..], &b"x"[..]).unwrap();
    assert_eq!(check_message_headers(&message, &[k.public().encryption_fingerprint()]), Ok(()));
}

#[test]
fn another_key_is_refused() {
    let (key, message, _, _) = one();
    assert_eq!(check_message_headers(&message, &[Fingerprint([1; 32])]), Err(MessageRefusal::UnknownRecipient));
    let other = crate::tests::key(1);
    assert_eq!(decrypt(&other, &message, 64), Err(Error::Message(MessageRefusal::UnknownRecipient)));
    assert_eq!(decrypt(&key, &message, 3), Err(Error::TooLarge));
}

#[test]
fn every_refusal_in_the_header_check() {
    let (key, message, range, body) = one();
    let sub = [key.public().encryption_fingerprint()];
    let check = |m: &[u8]| check_message_headers(m, &sub);

    let mut v3 = body.clone();
    v3[0] = 3;
    assert_eq!(check(&with_pkesk(&message, &range, &v3)), Err(MessageRefusal::PkeskVersion));

    // An anonymous recipient: size 0, no key version or fingerprint.
    let mut anon = vec![6, 0];
    anon.extend_from_slice(&body[35..]);
    assert_eq!(check(&with_pkesk(&message, &range, &anon)), Err(MessageRefusal::AnonymousRecipient));

    // A v4 recipient (a 20-byte fingerprint).
    let mut v4 = vec![6, 21, 4];
    v4.extend_from_slice(&[0; 20]);
    v4.extend_from_slice(&body[35..]);
    assert_eq!(check(&with_pkesk(&message, &range, &v4)), Err(MessageRefusal::UnknownRecipient));

    // Any algorithm but ML-KEM-1024+X448 (36): X25519, X448, ML-KEM-768+X25519.
    assert_eq!(body[35], 36);
    for alg in [25, 26, 35] {
        let mut other = body.clone();
        other[35] = alg;
        assert_eq!(check(&with_pkesk(&message, &range, &other)), Err(MessageRefusal::PkeskAlgorithm), "{alg}");
    }

    let mut skesk = packet(tag::SKESK, &[6, 0, 9, 2]);
    skesk.extend_from_slice(&message);
    assert_eq!(check(&skesk), Err(MessageRefusal::Skesk));

    let mut padded = packet(tag::PADDING, &[0; 16]);
    padded.extend_from_slice(&message);
    assert_eq!(check(&padded), Err(MessageRefusal::PaddingOrMarker));
    let mut marked = message[..range.end].to_vec();
    marked.extend_from_slice(&packet(tag::MARKER, b"PGP"));
    marked.extend_from_slice(&message[range.end..]);
    assert_eq!(check(&marked), Err(MessageRefusal::PaddingOrMarker));

    let mut trailing = message.clone();
    trailing.extend_from_slice(&packet(tag::PADDING, &[0; 16]));
    assert_eq!(check(&trailing), Err(MessageRefusal::Trailing));
    let mut second = message.clone();
    second.extend_from_slice(&message[range.end..]);
    assert_eq!(check(&second), Err(MessageRefusal::Trailing));
    let mut byte = message.clone();
    byte.push(0);
    assert_eq!(check(&byte), Err(MessageRefusal::Trailing));

    // SEIPD v1, and the obsolete Symmetrically Encrypted Data packet.
    let mut v1 = message[..range.end].to_vec();
    v1.extend_from_slice(&packet(tag::SEIPD, &[1, 0, 0, 0]));
    assert_eq!(check(&v1), Err(MessageRefusal::NotSeipdV2));
    let mut sed = message[..range.end].to_vec();
    sed.extend_from_slice(&packet(9, &[0; 32]));
    assert_eq!(check(&sed), Err(MessageRefusal::NotSeipdV2));
    let mut gcm = message[..range.end].to_vec();
    gcm.extend_from_slice(&packet(tag::SEIPD, &[2, 9, 3, 6]));
    assert_eq!(check(&gcm), Err(MessageRefusal::Cipher));
    let mut chunk = message[..range.end].to_vec();
    chunk.extend_from_slice(&packet(tag::SEIPD, &[2, 9, 2, 17]));
    assert_eq!(check(&chunk), Err(MessageRefusal::ChunkSize));
    let mut short = message[..range.end].to_vec();
    short.extend_from_slice(&packet(tag::SEIPD, &[2, 9, 2]));
    assert!(matches!(check(&short), Err(MessageRefusal::Framing(_))));

    assert_eq!(check(&message[range.end..]), Err(MessageRefusal::NoSessionKey));
    assert_eq!(check(&message[..range.end]), Err(MessageRefusal::NoData));
    assert_eq!(check(&[]), Err(MessageRefusal::NoSessionKey));
    let mut literal = message[..range.end].to_vec();
    literal.extend_from_slice(&packet(11, b"b\0\0\0\0\0hi"));
    assert_eq!(check(&literal), Err(MessageRefusal::UnexpectedPacket));

    let mut legacy = message.clone();
    legacy[0] = 0x84;
    assert!(matches!(check(&legacy), Err(MessageRefusal::Framing(_))));
    assert!(matches!(check(&message[..message.len() - 1]), Err(MessageRefusal::Framing(_))));
}

#[test]
fn partial_lengths_only_in_the_data_packet() {
    let (key, message, range, body) = one();
    let sub = [key.public().encryption_fingerprint()];
    // A PKESK in partial lengths (a first part of 512 bytes, then the rest).
    let mut partial = vec![0xc0 | tag::PKESK, 0xe9];
    partial.extend_from_slice(&body[..512]);
    let rest = &body[512..];
    partial.push(0xff);
    partial.extend_from_slice(&u32::try_from(rest.len()).unwrap().to_be_bytes());
    partial.extend_from_slice(rest);
    partial.extend_from_slice(&message[range.end..]);
    assert!(matches!(check_message_headers(&partial, &sub), Err(MessageRefusal::Framing(_))));
    // The data packet in partial lengths (parts of 1024 and 512 bytes, then the rest), as a
    // streaming writer makes it: the check walks the parts, and rPGP still decrypts it.
    let mut r = rng(103);
    let big = encrypt(&mut r, &[key.public()], vec![7u8; 3_000]).unwrap();
    let packets = split(&big);
    let (pkesk, data) = (&packets[0], &packets[1].1);
    let mut streamed = big[pkesk.2.clone()].to_vec();
    streamed.push(0xc0 | tag::SEIPD);
    streamed.push(0xea); // 2^10
    streamed.extend_from_slice(&data[..1024]);
    streamed.push(0xe9); // 2^9
    streamed.extend_from_slice(&data[1024..1536]);
    let rest = &data[1536..];
    streamed.push(0xff);
    streamed.extend_from_slice(&u32::try_from(rest.len()).unwrap().to_be_bytes());
    streamed.extend_from_slice(rest);
    assert_eq!(check_message_headers(&streamed, &sub), Ok(()));
    assert_eq!(decrypt(&key, &streamed, 3_000).unwrap().len(), 3_000);
    let mut more = streamed.clone();
    more.push(0);
    assert_eq!(check_message_headers(&more, &sub), Err(MessageRefusal::Trailing));
    // A first part under 512 bytes is refused (RFC 9580 §4.2.1.4).
    let mut small = big[pkesk.2.clone()].to_vec();
    small.push(0xc0 | tag::SEIPD);
    small.push(0xe8); // 2^8
    small.extend_from_slice(&data[..256]);
    small.push(0xff);
    small.extend_from_slice(&u32::try_from(data.len() - 256).unwrap().to_be_bytes());
    small.extend_from_slice(&data[256..]);
    assert!(matches!(check_message_headers(&small, &sub), Err(MessageRefusal::Framing(_))));
}

#[test]
fn hostile_bytes_never_panic() {
    let (key, message, _, _) = one();
    let sub = [key.public().encryption_fingerprint()];
    for cut in 0..message.len() {
        let _ = check_message_headers(&message[..cut], &sub);
    }
    for at in (0..message.len()).step_by(7) {
        let mut changed = message.clone();
        changed[at] ^= 0x5a;
        let _ = check_message_headers(&changed, &sub);
        let _ = decrypt(&key, &changed, 1024);
    }
}
