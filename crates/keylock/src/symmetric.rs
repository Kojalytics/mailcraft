// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Symmetric Key Locks, format version 1: a secret (a password, a Recovery phrase or file, an app
//! password, a passkey's PRF output, an invite secret) locks a key with Argon2id (RFC 9106) and
//! AES-256-GCM. The format version, the lock kind and the address are in the associated data, as
//! are the Argon2id parameters and salt, so none of them can be changed without the lock failing.
//!
//! ```text
//! offset  size  field
//!      0     1  format version (1)
//!      1     1  lock kind (SymmetricKind)
//!      2     4  Argon2id memory, KiB (big-endian)
//!      6     4  Argon2id passes
//!     10     4  Argon2id lanes
//!     14    16  salt
//!     30    12  AES-256-GCM nonce
//!     42     -  ciphertext, then the 16-byte tag
//! ```
//!
//! Associated data: `"MailCraft key lock v1\0"`, the 42 header bytes, the address's length as two
//! bytes big-endian, the address. A server that stores locks reads the header with [`inspect`] and
//! never the secret.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::MAX_KEY_BYTES;
use crate::error::Error;

/// The only format version written and read.
pub const VERSION: u8 = 1;
const HEADER: usize = 42;
const TAG: usize = 16;
const LABEL: &[u8] = b"MailCraft key lock v1\0";
/// The longest address a lock is made for, in bytes.
pub const MAX_ADDRESS: usize = 320;

/// What a symmetric lock is opened with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SymmetricKind {
    Password,
    RecoveryPhrase,
    RecoveryFile,
    AppPassword,
    PasskeyPrf,
    Invite,
}

impl SymmetricKind {
    /// The byte stored in the lock.
    pub fn code(self) -> u8 {
        match self {
            SymmetricKind::Password => 1,
            SymmetricKind::RecoveryPhrase => 2,
            SymmetricKind::RecoveryFile => 3,
            SymmetricKind::AppPassword => 4,
            SymmetricKind::PasskeyPrf => 5,
            SymmetricKind::Invite => 6,
        }
    }

    /// The kind stored as `code`, if it is one.
    pub fn from_code(code: u8) -> Option<SymmetricKind> {
        Some(match code {
            1 => SymmetricKind::Password,
            2 => SymmetricKind::RecoveryPhrase,
            3 => SymmetricKind::RecoveryFile,
            4 => SymmetricKind::AppPassword,
            5 => SymmetricKind::PasskeyPrf,
            6 => SymmetricKind::Invite,
            _ => return None,
        })
    }
}

/// Argon2id's cost parameters (RFC 9106 §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory, KiB.
    pub memory_kib: u32,
    /// Passes.
    pub passes: u32,
    /// Lanes.
    pub lanes: u32,
}

impl Argon2Params {
    /// RFC 9106 §4's second recommended option: 64 MiB, 3 passes, 4 lanes.
    pub const RECOMMENDED: Argon2Params = Argon2Params { memory_kib: 64 * 1024, passes: 3, lanes: 4 };

    /// In range: at least 19 MiB and 2 passes, so a lock is never cheap to guess at; at most
    /// 256 MiB (four times the recommended), 16 passes and 16 lanes, so a hostile lock can neither
    /// run a phone out of memory nor make opening it take forever.
    pub fn check(self) -> Result<(), Error> {
        let ok = (19 * 1024..=256 * 1024).contains(&self.memory_kib) && (2..=16).contains(&self.passes) && (1..=16).contains(&self.lanes);
        if ok { Ok(()) } else { Err(Error::Argon2Params) }
    }
}

/// What a lock's header says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub kind: SymmetricKind,
    pub params: Argon2Params,
}

/// Locks `plaintext` (one generation's secret key) under `secret`, for `address`.
pub fn seal<R: RngCore + CryptoRng>(
    rng: &mut R,
    kind: SymmetricKind,
    address: &str,
    secret: &[u8],
    params: Argon2Params,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut salt_nonce = [0u8; 28];
    rng.fill_bytes(&mut salt_nonce);
    seal_with(kind, address, secret, params, &salt_nonce, plaintext)
}

/// [`seal`] with the salt (16 bytes) and nonce (12 bytes) given: for known-answer tests.
pub(crate) fn seal_with(
    kind: SymmetricKind,
    address: &str,
    secret: &[u8],
    params: Argon2Params,
    salt_nonce: &[u8; 28],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    params.check()?;
    check_address(address)?;
    if HEADER + plaintext.len() + TAG > MAX_KEY_BYTES {
        return Err(Error::TooLarge);
    }
    let mut lock = Vec::with_capacity(HEADER + plaintext.len() + TAG);
    lock.push(VERSION);
    lock.push(kind.code());
    lock.extend_from_slice(&params.memory_kib.to_be_bytes());
    lock.extend_from_slice(&params.passes.to_be_bytes());
    lock.extend_from_slice(&params.lanes.to_be_bytes());
    lock.extend_from_slice(salt_nonce);
    let key = derive(secret, &lock, params)?;
    let aad = associated_data(&lock, address)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_slice()).map_err(|_| Error::LockOpen)?;
    let nonce = lock.get(30..HEADER).ok_or(Error::LockFormat("short"))?;
    let sealed = cipher.encrypt(Nonce::from_slice(nonce), Payload { msg: plaintext, aad: &aad }).map_err(|_| Error::Write("AES-256-GCM".into()))?;
    lock.extend_from_slice(&sealed);
    Ok(lock)
}

/// Opens a lock of the `kind` expected, for `address`, with `secret`.
pub fn open(lock: &[u8], kind: SymmetricKind, address: &str, secret: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let header = inspect(lock)?;
    if header.kind != kind {
        return Err(Error::LockMismatch);
    }
    let aad = associated_data(lock, address)?;
    let key = derive(secret, lock, header.params)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_slice()).map_err(|_| Error::LockOpen)?;
    let nonce = lock.get(30..HEADER).ok_or(Error::LockFormat("short"))?;
    let body = lock.get(HEADER..).ok_or(Error::LockFormat("short"))?;
    cipher.decrypt(Nonce::from_slice(nonce), Payload { msg: body, aad: &aad }).map(Zeroizing::new).map_err(|_| Error::LockOpen)
}

/// Reads and checks a lock's header without its secret: the format version (only 1), a known
/// kind, Argon2id parameters in range, and a size within the cap. What a server does on upload.
pub fn inspect(lock: &[u8]) -> Result<Header, Error> {
    if lock.len() > MAX_KEY_BYTES {
        return Err(Error::TooLarge);
    }
    let version = *lock.first().ok_or(Error::LockFormat("empty"))?;
    if version != VERSION {
        return Err(Error::LockVersion(version));
    }
    if lock.len() < HEADER + TAG {
        return Err(Error::LockFormat("shorter than its header and tag"));
    }
    let kind = lock.get(1).copied().and_then(SymmetricKind::from_code).ok_or(Error::LockFormat("an unknown kind"))?;
    let word = |at: usize| -> Result<u32, Error> {
        lock.get(at..at + 4).and_then(|b| <[u8; 4]>::try_from(b).ok()).map(u32::from_be_bytes).ok_or(Error::LockFormat("short"))
    };
    let params = Argon2Params { memory_kib: word(2)?, passes: word(6)?, lanes: word(10)? };
    params.check()?;
    Ok(Header { kind, params })
}

/// The associated data of a lock for `address`: the label, the lock's 42 header bytes, the
/// address's length and the address.
pub fn associated_data(lock: &[u8], address: &str) -> Result<Vec<u8>, Error> {
    check_address(address)?;
    let header = lock.get(..HEADER).ok_or(Error::LockFormat("shorter than its header"))?;
    let len = u16::try_from(address.len()).map_err(|_| Error::Address)?;
    let mut aad = Vec::with_capacity(LABEL.len() + HEADER + 2 + address.len());
    aad.extend_from_slice(LABEL);
    aad.extend_from_slice(header);
    aad.extend_from_slice(&len.to_be_bytes());
    aad.extend_from_slice(address.as_bytes());
    Ok(aad)
}

pub(crate) fn check_address(address: &str) -> Result<(), Error> {
    if address.is_empty() || address.len() > MAX_ADDRESS {
        return Err(Error::Address);
    }
    Ok(())
}

/// Argon2id over `secret` with the lock's salt (bytes 14..30) to a 32-byte AES-256 key.
fn derive(secret: &[u8], lock: &[u8], params: Argon2Params) -> Result<Zeroizing<[u8; 32]>, Error> {
    let salt = lock.get(14..30).ok_or(Error::LockFormat("short"))?;
    let argon_params = argon2::Params::new(params.memory_kib, params.passes, params.lanes, Some(32)).map_err(|_| Error::Argon2Params)?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, argon_params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon.hash_password_into(secret, salt, key.as_mut_slice()).map_err(|_| Error::Argon2Params)?;
    Ok(key)
}
