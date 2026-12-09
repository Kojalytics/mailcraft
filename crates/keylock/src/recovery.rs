// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The recovery verifier: how a Recovery phrase or file proves itself without the server ever
//! holding it. From the seed the phrase or file gives (the output of its Argon2id), HKDF-SHA-512
//! (RFC 5869) derives two 32-byte seeds, each with its own label:
//!
//! - `"MailCraft recovery verifier v1 Ed25519"`: an Ed25519 key (RFC 8032), the seed as its
//!   secret key;
//! - `"MailCraft recovery verifier v1 ML-DSA-65"`: an ML-DSA-65 key (FIPS 204), the seed as ξ of
//!   ML-DSA.KeyGen_internal.
//!
//! HKDF's salt is empty and its input is the whole seed. The verifier ([`Verifier`]) is the two
//! public keys, Ed25519's 32 bytes then ML-DSA-65's 1,952; a signature is Ed25519's 64 bytes then
//! ML-DSA-65's 3,309, made deterministically with the context string
//! `"MailCraft recovery verifier v1"`. Both halves must verify. ML-DSA is the `ml-dsa` crate at 0.1,
//! which refuses the malleable signatures 0.0.4 accepted.

use ed25519_dalek::Signer;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey};
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::error::Error;

const LABEL_ED25519: &[u8] = b"MailCraft recovery verifier v1 Ed25519";
const LABEL_ML_DSA: &[u8] = b"MailCraft recovery verifier v1 ML-DSA-65";
const LABEL_DUMMY: &[u8] = b"MailCraft recovery verifier v1 dummy";
const CONTEXT: &[u8] = b"MailCraft recovery verifier v1";

/// The shortest seed taken, in bytes.
pub const MIN_SEED: usize = 32;
/// A verifier's length: Ed25519's public key, then ML-DSA-65's.
pub const VERIFIER_LEN: usize = 32 + 1952;
/// A signature's length: Ed25519's, then ML-DSA-65's.
pub const SIGNATURE_LEN: usize = 64 + 3309;

/// The two secret keys, derived from a seed; they never leave the device that has the phrase.
pub struct VerifierKey {
    ed25519: ed25519_dalek::SigningKey,
    ml_dsa: SigningKey<MlDsa65>,
}

impl std::fmt::Debug for VerifierKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifierKey(..)")
    }
}

/// The two public keys, which the server stores.
#[derive(Clone, PartialEq)]
pub struct Verifier {
    ed25519: ed25519_dalek::VerifyingKey,
    ml_dsa: VerifyingKey<MlDsa65>,
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Verifier(..)")
    }
}

/// Derives the verifier's key pairs from `seed` (at least 32 bytes).
pub fn derive(seed: &[u8]) -> Result<VerifierKey, Error> {
    if seed.len() < MIN_SEED {
        return Err(Error::VerifierFormat);
    }
    let hk = Hkdf::<Sha512>::new(None, seed);
    let mut ed = Zeroizing::new([0u8; 32]);
    let mut ml = Zeroizing::new([0u8; 32]);
    hk.expand(LABEL_ED25519, ed.as_mut_slice()).map_err(|_| Error::VerifierFormat)?;
    hk.expand(LABEL_ML_DSA, ml.as_mut_slice()).map_err(|_| Error::VerifierFormat)?;
    Ok(VerifierKey { ed25519: ed25519_dalek::SigningKey::from_bytes(&ed), ml_dsa: SigningKey::<MlDsa65>::from_seed(&(*ml).into()) })
}

/// Stand-in verifiers for addresses that have no Recovery phrase, so that an answer doesn't tell
/// whether an address exists. The set is made once, when the server starts ([`DummyVerifiers::new`]);
/// [`DummyVerifiers::pick`] gives an address the same one every time, by HMAC-SHA-512, and makes
/// no key. The caller must make the unknown address's path otherwise the same as a known one's:
/// the address normalised the same way (case and the rest) before both the lookup and `pick`, the
/// same lookups, then [`Verifier::from_bytes`] and [`Verifier::verify`] on the bytes picked, as on
/// the bytes stored. It may call `pick` on every request, known address or not, so that the HMAC
/// costs the same either way.
pub struct DummyVerifiers {
    pick_key: Zeroizing<[u8; 64]>,
    set: Vec<Vec<u8>>,
}

impl std::fmt::Debug for DummyVerifiers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DummyVerifiers({})", self.set.len())
    }
}

/// The most stand-in verifiers a set holds (each takes one key generation to make).
pub const MAX_DUMMIES: usize = 1024;

impl DummyVerifiers {
    /// Makes `count` stand-in verifiers (1 to [`MAX_DUMMIES`]) from `server_secret`, a secret only
    /// the server knows (at least 32 bytes). The same secret and count give the same set.
    pub fn new(server_secret: &[u8], count: usize) -> Result<DummyVerifiers, Error> {
        if server_secret.len() < MIN_SEED || !(1..=MAX_DUMMIES).contains(&count) {
            return Err(Error::VerifierFormat);
        }
        let hk = Hkdf::<Sha512>::new(Some(LABEL_DUMMY), server_secret);
        let mut pick_key = Zeroizing::new([0u8; 64]);
        hk.expand(b"pick", pick_key.as_mut_slice()).map_err(|_| Error::VerifierFormat)?;
        let mut set = Vec::with_capacity(count);
        for i in 0..count {
            let mut seed = Zeroizing::new([0u8; 64]);
            let index = u32::try_from(i).map_err(|_| Error::VerifierFormat)?.to_be_bytes();
            hk.expand_multi_info(&[b"verifier ", &index], seed.as_mut_slice()).map_err(|_| Error::VerifierFormat)?;
            set.push(derive(seed.as_slice())?.verifier().to_bytes());
        }
        Ok(DummyVerifiers { pick_key, set })
    }

    /// The stored form of the stand-in verifier for `address`: [`VERIFIER_LEN`] bytes, the same
    /// each time for that address.
    pub fn pick(&self, address: &str) -> &[u8] {
        let Ok(mut mac) = Hmac::<Sha512>::new_from_slice(self.pick_key.as_slice()) else { return &[] };
        mac.update(address.as_bytes());
        let tag = mac.finalize().into_bytes();
        let first = tag.as_slice().first_chunk::<8>().copied().unwrap_or_default();
        // lean: a 64-bit value modulo at most 1024 is biased by under 2^-53; unseen.
        let len = u64::try_from(self.set.len()).unwrap_or(1).max(1);
        let index = usize::try_from(u64::from_be_bytes(first) % len).unwrap_or(0);
        self.set.get(index).map_or(&[], Vec::as_slice)
    }
}

impl VerifierKey {
    /// The public half, for the server.
    pub fn verifier(&self) -> Verifier {
        Verifier { ed25519: self.ed25519.verifying_key(), ml_dsa: self.ml_dsa.expanded_key().verifying_key() }
    }

    /// Signs `challenge` with both keys: [`SIGNATURE_LEN`] bytes.
    pub fn sign(&self, challenge: &[u8]) -> Result<Vec<u8>, Error> {
        let ed = self.ed25519.sign(challenge);
        let ml = self.ml_dsa.expanded_key().sign_deterministic(challenge, CONTEXT).map_err(|_| Error::VerifierFormat)?;
        let mut out = Vec::with_capacity(SIGNATURE_LEN);
        out.extend_from_slice(&ed.to_bytes());
        out.extend_from_slice(ml.encode().as_slice());
        Ok(out)
    }
}

impl Verifier {
    /// The stored form: [`VERIFIER_LEN`] bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(VERIFIER_LEN);
        out.extend_from_slice(self.ed25519.as_bytes());
        out.extend_from_slice(self.ml_dsa.encode().as_slice());
        out
    }

    /// Reads the stored form.
    pub fn from_bytes(bytes: &[u8]) -> Result<Verifier, Error> {
        if bytes.len() != VERIFIER_LEN {
            return Err(Error::VerifierFormat);
        }
        let (ed, ml) = bytes.split_at(32);
        let ed = <[u8; 32]>::try_from(ed).map_err(|_| Error::VerifierFormat)?;
        let ed25519 = ed25519_dalek::VerifyingKey::from_bytes(&ed).map_err(|_| Error::VerifierFormat)?;
        let ml = EncodedVerifyingKey::<MlDsa65>::try_from(ml).map_err(|_| Error::VerifierFormat)?;
        Ok(Verifier { ed25519, ml_dsa: VerifyingKey::<MlDsa65>::decode(&ml) })
    }

    /// Checks a signature over `challenge`: both halves must verify.
    pub fn verify(&self, challenge: &[u8], signature: &[u8]) -> Result<(), Error> {
        if signature.len() != SIGNATURE_LEN {
            return Err(Error::VerifierFormat);
        }
        let (ed, ml) = signature.split_at(64);
        let ed = ed25519_dalek::Signature::from_slice(ed).map_err(|_| Error::VerifierFormat)?;
        let ml = EncodedSignature::<MlDsa65>::try_from(ml).map_err(|_| Error::VerifierFormat)?;
        let ed_ok = self.ed25519.verify_strict(challenge, &ed).is_ok();
        let ml_ok = Signature::<MlDsa65>::decode(&ml).is_some_and(|s| self.ml_dsa.verify_with_context(challenge, CONTEXT, &s));
        if ed_ok && ml_ok { Ok(()) } else { Err(Error::VerifierSignature) }
    }
}
