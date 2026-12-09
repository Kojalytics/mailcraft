// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MailCraft's post-quantum mailbox keys (#2336): one OpenPGP key profile, messages to it, the
//! two Key Lock formats and the hybrid recovery verifier. No I/O and no clock of its own (the
//! caller hands in the time and the random numbers), so it builds for the browser too.
//!
//! - **Profile `p1`** ([`Profile`], [`PROFILES`]): an OpenPGP v6 key (RFC 9580) whose primary
//!   key is ML-DSA-65+Ed25519 (RFC 9980, algorithm 30) and whose one encryption subkey is
//!   ML-KEM-768+X25519 (algorithm 35), with no expiry. [`make_key`] makes one; [`check_public_key`]
//!   refuses anything else, reading the version and algorithm of every packet from its header
//!   before any signature is verified.
//! - **Messages** ([`encrypt`], [`decrypt`], [`check_message_headers`]): v6 PKESK to the subkey and
//!   SEIPD v2 with AES-256-OCB. The header check says whether a message is exactly that, to given
//!   subkeys, without decrypting it.
//! - **Symmetric Key Lock, format v1** ([`symmetric`]): Argon2id and AES-256-GCM, with the
//!   format version, the key's profile, the lock kind and the address in the associated data;
//!   opening checks the key it holds is the one expected.
//! - **Public-key Key Lock, format v1** ([`public_lock`]): an OpenPGP message to the recipient's
//!   subkey and a detached signature by the locking key over the bound fields; opening verifies
//!   the signature, against a signer the caller accepts, before anything is decrypted, and checks
//!   the key it holds is the one expected.
//! - **Recovery verifier** ([`recovery`]): ML-DSA-65 (FIPS 204) and Ed25519 key pairs derived by
//!   HKDF-SHA-512 from a seed; both signatures must verify. A fixed set of stand-ins answers for
//!   addresses without one.
//!
//! The OpenPGP cryptography is rPGP's (`pgp`, MIT OR Apache-2.0, with its `pqc` feature). rPGP
//! 0.21.1 verifies the ML-DSA half of a composite signature with `ml-dsa` 0.0.4, which accepts some
//! malleable signatures (GHSA-5x2r-hc65-25f9). The Ed25519 half must verify too, so that gives no
//! forgery, but until rPGP moves to `ml-dsa` 0.1 the post-quantum half of an OpenPGP signature is
//! not relied on: the key check refuses by version and algorithm before it verifies anything, and
//! the recovery verifier calls `ml-dsa` 0.1 directly. Take rPGP's release that moves to `ml-dsa`
//! 0.1 as soon as it is out.
//!
//! Everything from outside is hostile: nothing here panics on any bytes, sizes are capped and work
//! is linear in the input. A panic inside rPGP is caught and becomes a refusal where panics
//! unwind; where they abort (the browser build, wasm32) catching does nothing and such a panic
//! ends the program, so there the fuzzing of the native build is the only defence.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

mod error;
mod key;
mod message;
mod packets;
mod profile;
pub mod public_lock;
pub mod recovery;
pub mod symmetric;

#[cfg(test)]
mod key_tests;
#[cfg(test)]
mod message_tests;
#[cfg(test)]
mod packets_tests;
#[cfg(test)]
mod public_lock_tests;
#[cfg(test)]
mod recovery_tests;
#[cfg(test)]
mod symmetric_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vector_tests;

pub use bytes::Bytes;
pub use error::{Error, KeyRefusal, MessageRefusal};
pub use key::{PublicKey, SecretKey, check_public_key, check_secret_key, make_key};
pub use message::{check_message_headers, decrypt, encrypt};
pub use profile::{PROFILES, Profile};

/// The largest Mailbox Key upload, public or secret, and the largest stored Key Lock, in decoded
/// bytes. A `p1` public-key lock is about 15 KB and a `p2` one about 21 KB, so 16 KiB is too close.
pub const MAX_KEY_BYTES: usize = 32 * 1024;

/// A v6 OpenPGP fingerprint (RFC 9580 §5.5.4.3): SHA-256 over the key's packet, 32 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint(pub [u8; 32]);

impl Fingerprint {
    /// Lower-case hexadecimal, as OpenPGP tools show a v6 fingerprint.
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for b in self.0 {
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        out
    }

    /// Reads 64 hexadecimal digits (either case); anything else is `None`.
    pub fn from_hex(text: &str) -> Option<Fingerprint> {
        let bytes = text.as_bytes();
        if bytes.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, [hi, lo]) in bytes.as_chunks::<2>().0.iter().enumerate() {
            *out.get_mut(i)? = (hex_value(*hi)? << 4) | hex_value(*lo)?;
        }
        Some(Fingerprint(out))
    }

    fn from_pgp(fp: &pgp::types::Fingerprint) -> Option<Fingerprint> {
        <[u8; 32]>::try_from(fp.as_bytes()).ok().map(Fingerprint)
    }
}

impl std::fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Fingerprint({})", self.to_hex())
    }
}

impl std::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Runs `f`, giving `None` instead of letting a panic out of it: rPGP is a large library reading
/// hostile bytes, and a panic in it must not take the program down. Where panics abort (the
/// browser build) this is only a function call.
pub(crate) fn guard<T>(f: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).ok()
}
