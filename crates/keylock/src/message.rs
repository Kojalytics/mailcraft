// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Messages to `p1` keys: a v6 PKESK to each recipient's ML-KEM-1024+X448 subkey (RFC 9980
//! algorithm 36), then one SEIPD v2 packet with AES-256-OCB (RFC 9580 §5.1.2, §5.13.2; RFC 9980
//! §4.3.1), and nothing else. The session key's protection is ML-KEM-1024's: the X448 half of the
//! composite is counted as worth nothing.

use std::io::Read;

use bytes::Bytes;

use pgp::composed::{Message, MessageBuilder};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::Password;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::error::{Error, MessageRefusal};
use crate::key::{PublicKey, SecretKey};
use crate::packets::{Reader, tag};
use crate::profile::ids;
use crate::{Fingerprint, Limits, guard};

/// The most PKESKs a message may have, written or read.
pub const MAX_RECIPIENTS: usize = 64;

/// Encrypts `plaintext` to every key in `recipients` (1 to [`MAX_RECIPIENTS`]), as binary OpenPGP (no armour): v6 PKESKs and
/// SEIPD v2, AES-256-OCB, the plaintext in one literal data packet, uncompressed.
///
/// rPGP reads the plaintext from the [`Bytes`] as it is given, without a copy of it. A `Vec`
/// turned into `Bytes` is freed unwiped; for a secret, hand in `Bytes::from_owner` of a
/// `Zeroizing` buffer, which is wiped when the last reference is dropped.
pub fn encrypt<R: RngCore + CryptoRng>(rng: &mut R, recipients: &[&PublicKey], plaintext: impl Into<Bytes>) -> Result<Vec<u8>, Error> {
    let w = |e: pgp::errors::Error| Error::Write(e.to_string());
    if recipients.is_empty() {
        return Err(Error::Write("no recipients".into()));
    }
    // What `decrypt` and the header check read.
    if recipients.len() > MAX_RECIPIENTS {
        return Err(Error::Write("more than 64 recipients".into()));
    }
    // lean: what remains unwiped is inside rPGP: the chunks of plaintext it reads into its own
    // buffers to encrypt them. Upgrade path: rPGP wiping those, or a builder that takes a
    // `Zeroizing` buffer, if it adds one.
    let mut builder =
        MessageBuilder::from_bytes("", plaintext.into()).seipd_v2(&mut *rng, SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb, ChunkSize::default());
    for key in recipients {
        let subkey = key.key.public_subkeys.first().ok_or_else(|| Error::Write("no subkey".into()))?;
        builder.encrypt_to_key(&mut *rng, subkey).map_err(w)?;
    }
    builder.to_vec(&mut *rng).map_err(w)
}

/// Checks a message by its packet headers only, never decrypting it: one or more v6 PKESKs, each
/// to one of `subkeys` (the ML-KEM subkeys of the mailbox's own generations) and ML-KEM-1024+X448,
/// then exactly one SEIPD v2 packet with AES-256-OCB, and nothing after it. A PKESK with an
/// anonymous recipient, a SKESK, a padding or marker packet, a second data packet or trailing bytes
/// are refused. One pass over the bytes.
pub fn check_message_headers(bytes: &[u8], subkeys: &[Fingerprint]) -> Result<(), MessageRefusal> {
    scan(bytes, Some(subkeys)).map(|_| ())
}

/// Decrypts a message to `key`, giving the literal data, at most `max_len` bytes, wiped when
/// dropped. The message must pass the same header check first, except that its other PKESKs may
/// name any v6 subkey (it may be to other mailboxes too); one of them must be to this key.
pub fn decrypt(key: &SecretKey, bytes: &[u8], max_len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let ours = scan(bytes, None)?;
    if !ours.contains(&key.public().encryption_fingerprint()) {
        return Err(MessageRefusal::UnknownRecipient.into());
    }
    let out = guard(|| -> Result<Zeroizing<Vec<u8>>, Error> {
        let message = Message::from_bytes(bytes).map_err(|_| Error::Decrypt)?;
        let mut message = message.decrypt(&Password::empty(), &key.key).map_err(|_| Error::Decrypt)?;
        if !message.is_literal() {
            return Err(Error::NotLiteral);
        }
        let cap = u64::try_from(max_len).unwrap_or(u64::MAX).saturating_add(1);
        // Room for anything up to a key's size at once, so that reading a locked key never moves
        // it and leaves an unwiped copy behind. lean: a longer message may still be moved as it
        // grows, and rPGP's own buffers aren't wiped; only keys are held to this here.
        let mut out = Zeroizing::new(Vec::with_capacity(max_len.min(Limits::largest().key_bytes).saturating_add(1)));
        (&mut message).take(cap).read_to_end(&mut out).map_err(|_| Error::Decrypt)?;
        if out.len() > max_len {
            return Err(Error::TooLarge);
        }
        Ok(out)
    });
    out.ok_or(Error::Decrypt)?
}

/// The header walk. With `subkeys`, every PKESK must name one of them; without, any v6 subkey.
/// Gives the recipients named.
pub(crate) fn scan(bytes: &[u8], subkeys: Option<&[Fingerprint]>) -> Result<Vec<Fingerprint>, MessageRefusal> {
    let mut reader = Reader::new(bytes, |t| t == tag::SEIPD);
    let mut recipients = Vec::new();
    let mut data = false;
    loop {
        if data && !reader.at_end() {
            return Err(MessageRefusal::Trailing);
        }
        let Some(packet) = reader.next_packet() else { break };
        let packet = packet.map_err(MessageRefusal::Framing)?;
        match packet.tag {
            tag::PKESK => recipients.push(pkesk(packet.content, subkeys)?),
            tag::SKESK => return Err(MessageRefusal::Skesk),
            tag::PADDING | tag::MARKER => return Err(MessageRefusal::PaddingOrMarker),
            tag::SEIPD => {
                if recipients.is_empty() {
                    return Err(MessageRefusal::NoSessionKey);
                }
                if packet.content.first() != Some(&2) {
                    return Err(MessageRefusal::NotSeipdV2);
                }
                if packet.content.get(1) != Some(&ids::AES256) || packet.content.get(2) != Some(&ids::OCB) {
                    return Err(MessageRefusal::Cipher);
                }
                // The chunk size octet: 2^(c+6) bytes, c at most 16 (RFC 9580 §5.13.2).
                match packet.content.get(3) {
                    Some(c) if *c <= 16 => {}
                    Some(_) => return Err(MessageRefusal::ChunkSize),
                    None => return Err(MessageRefusal::Framing("a short encrypted data packet")),
                }
                data = true;
            }
            // Symmetrically Encrypted Data (RFC 9580 §5.7): the obsolete data packet.
            9 => return Err(MessageRefusal::NotSeipdV2),
            _ => return Err(MessageRefusal::UnexpectedPacket),
        }
        if recipients.len() > MAX_RECIPIENTS {
            return Err(MessageRefusal::UnexpectedPacket);
        }
    }
    if !data {
        return Err(if recipients.is_empty() { MessageRefusal::NoSessionKey } else { MessageRefusal::NoData });
    }
    Ok(recipients)
}

/// A v6 PKESK (RFC 9580 §5.1.2): version 6, the size of the key version and fingerprint (0 for an
/// anonymous recipient), the key version (6) and its 32-byte fingerprint, then the algorithm.
fn pkesk(body: &[u8], subkeys: Option<&[Fingerprint]>) -> Result<Fingerprint, MessageRefusal> {
    let short = MessageRefusal::Framing("a short session key packet");
    if body.first().ok_or(short.clone())? != &6 {
        return Err(MessageRefusal::PkeskVersion);
    }
    match body.get(1) {
        None => return Err(short),
        Some(0) => return Err(MessageRefusal::AnonymousRecipient),
        Some(33) => {}
        Some(_) => return Err(MessageRefusal::UnknownRecipient),
    }
    if body.get(2) != Some(&6) {
        return Err(MessageRefusal::UnknownRecipient);
    }
    let fingerprint = body.get(3..35).and_then(|f| <[u8; 32]>::try_from(f).ok()).map(Fingerprint).ok_or(short.clone())?;
    if body.get(35).ok_or(short)? != &ids::ML_KEM1024_X448 {
        return Err(MessageRefusal::PkeskAlgorithm);
    }
    if subkeys.is_some_and(|s| !s.contains(&fingerprint)) {
        return Err(MessageRefusal::UnknownRecipient);
    }
    Ok(fingerprint)
}
