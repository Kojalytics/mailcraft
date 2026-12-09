// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Helpers shared by the tests.

use rand::SeedableRng;
use rand::rngs::StdRng;

use crate::packets::Reader;

/// A seeded source of random numbers, so that a failure repeats.
pub(crate) fn rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

/// 2026-12-01T00:00:00Z.
pub(crate) const CREATED: u32 = 1_796_083_200;

/// One packet, OpenPGP format, with a five-octet length.
pub(crate) fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xc0 | tag, 0xff];
    out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Each packet's tag, body and the range of bytes it takes, header and all (bodies in partial
/// lengths: the first part only).
pub(crate) fn split(bytes: &[u8]) -> Vec<(u8, Vec<u8>, std::ops::Range<usize>)> {
    let mut reader = Reader::new(bytes, |t| t == crate::packets::tag::SEIPD);
    let mut out = vec![];
    loop {
        let start = reader.position();
        let Some(p) = reader.next_packet() else { break };
        let p = p.unwrap();
        out.push((p.tag, p.content.to_vec(), start..reader.position()));
    }
    out
}

#[test]
fn fingerprints_read_and_write_hex() {
    let fp = crate::Fingerprint(std::array::from_fn(|i| i as u8 * 7));
    assert_eq!(crate::Fingerprint::from_hex(&fp.to_hex()), Some(fp));
    assert_eq!(crate::Fingerprint::from_hex(&fp.to_hex().to_uppercase()), Some(fp));
    assert_eq!(crate::Fingerprint::from_hex("00"), None);
    assert_eq!(crate::Fingerprint::from_hex(&"g".repeat(64)), None);
    assert_eq!(crate::Profile::from_id("p1"), Some(crate::Profile::P1));
    assert_eq!(crate::Profile::from_id("p2"), None);
}
