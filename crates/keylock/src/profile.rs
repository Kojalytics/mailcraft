// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The key profiles: what a mailbox key is made of. `p1` is the only one; a later profile comes
//! as a new key generation, and keys of an older one stay readable.

/// A key profile. Its id is stored with every key and every Key Lock, and is among a public-key
/// lock's signed fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    /// OpenPGP v6; primary ML-DSA-65+Ed25519 (RFC 9980, algorithm 30), which certifies and signs;
    /// one encryption subkey ML-KEM-768+X25519 (algorithm 35); no expiry; messages are v6 PKESK and
    /// SEIPD v2 with AES-256-OCB.
    P1,
}

/// Every profile this version knows, the current one last. A key or lock whose profile is not here
/// is refused.
pub const PROFILES: &[Profile] = &[Profile::P1];

impl Profile {
    /// The profile a new key is made to.
    pub const CURRENT: Profile = Profile::P1;

    /// The id stored with keys and locks: `"p1"`.
    pub fn id(self) -> &'static str {
        match self {
            Profile::P1 => "p1",
        }
    }

    /// The profile with this id, if it is in [`PROFILES`].
    pub fn from_id(id: &str) -> Option<Profile> {
        PROFILES.iter().copied().find(|p| p.id() == id)
    }
}

/// RFC 9580 §9.1 and RFC 9980 algorithm ids, and the other numbers of the profile.
pub(crate) mod ids {
    /// ML-DSA-65+Ed25519 (RFC 9980 §5).
    pub const ML_DSA65_ED25519: u8 = 30;
    /// ML-KEM-768+X25519 (RFC 9980 §4).
    pub const ML_KEM768_X25519: u8 = 35;
    /// AES-256 (RFC 9580 §9.3).
    pub const AES256: u8 = 9;
    /// OCB (RFC 9580 §9.6).
    pub const OCB: u8 = 2;
    /// The hashes a `p1` signature may use: digests of 384 bits or more (RFC 9580 §9.5:
    /// SHA-384, SHA-512, SHA3-512). RFC 9980 §5.3.1 asks for 256 at least.
    pub const HASHES: &[u8] = &[9, 10, 14];
}
