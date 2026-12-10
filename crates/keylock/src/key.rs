// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! `p1` keys: making one, and the strict check of a public or secret key against the profile.
//!
//! The check runs in this order, and stops at the first refusal:
//! 1. the size and the framing, and every packet's header, read here (`packets`): version 6, the
//!    primary SLH-DSA-SHAKE-256s (34), exactly one ML-KEM-1024+X448 subkey (36), every signature
//!    v6 by algorithm 34 over SHA3-512, no packet a `p1` key doesn't have. Any other algorithm
//!    (ML-DSA's 30 and 31, ML-KEM-768+X25519's 35, anything classical) is refused here, so nothing
//!    is verified before this passes;
//! 2. rPGP parses it, and writing it back must give the same bytes, so that nothing it skipped
//!    or mended goes unnoticed;
//! 3. no revocation, no expiry, the key flags, then the self-signatures and the subkey binding
//!    verify;
//! 4. the fingerprint the caller expects, and a trial encryption to the subkey. For a secret key,
//!    the trial message is decrypted again with it, and the primary key's SLH-DSA public key is
//!    derived again from its secret seeds (FIPS 205 `slh_keygen_internal`) and compared: rPGP
//!    doesn't check that a key's secret half belongs to its public one, so these two prove it. No
//!    signature is made.
//!
//! Everything after step 1 runs inside one `guard`, so a panic in rPGP on any of it is a refusal.

use pgp::composed::{Deserializable, KeyType, SignedKeyDetails, SignedPublicKey, SignedSecretKey, SignedSecretSubKey};
use pgp::crypto::aead::AeadAlgorithm;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::PacketTrait;
use pgp::packet::{KeyFlags, PubKeyInner, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, KeyVersion, Password, PlainSecretParams, PublicParams, SecretParams, Timestamp};
use rand_core::{CryptoRng, RngCore};
use slh_dsa::{Shake256s, SigningKey as SlhSigningKey};
use zeroize::Zeroizing;

use crate::error::{Error, KeyRefusal};
use crate::packets::{self, Reader, tag};
use crate::profile::{Profile, ids};
use crate::{Fingerprint, guard};

/// The hash every `p1` signature uses: SHA3-512.
pub(crate) const SIGNATURE_HASH: HashAlgorithm = HashAlgorithm::Sha3_512;

/// A public `p1` key that passed [`check_public_key`] (or was made here).
#[derive(Clone, Debug)]
pub struct PublicKey {
    pub(crate) key: SignedPublicKey,
    fingerprint: Fingerprint,
    subkey: Fingerprint,
}

/// A secret `p1` key: made by [`make_key`], or one that passed [`check_secret_key`]. Its secret
/// halves are held unprotected in memory; `Debug` shows only the fingerprint.
#[derive(Clone)]
pub struct SecretKey {
    pub(crate) key: SignedSecretKey,
    public: PublicKey,
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretKey({})", self.public.fingerprint)
    }
}

impl PublicKey {
    /// The primary key's fingerprint: the key's identity.
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    /// The encryption subkey's fingerprint: the recipient named in a v6 PKESK.
    pub fn encryption_fingerprint(&self) -> Fingerprint {
        self.subkey
    }

    /// The key's profile.
    pub fn profile(&self) -> Profile {
        Profile::P1
    }

    /// The transferable public key, unarmoured (RFC 9580 §10.1).
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        self.key.to_bytes().map_err(|e| Error::Write(e.to_string()))
    }

    fn from_signed(key: SignedPublicKey) -> Result<PublicKey, KeyRefusal> {
        let fingerprint = Fingerprint::from_pgp(&key.primary_key.fingerprint()).ok_or(KeyRefusal::NotV6)?;
        let sub = key.public_subkeys.first().ok_or(KeyRefusal::SubkeyCount)?;
        let subkey = Fingerprint::from_pgp(&sub.key.fingerprint()).ok_or(KeyRefusal::NotV6)?;
        Ok(PublicKey { key, fingerprint, subkey })
    }
}

impl SecretKey {
    /// The public half.
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The transferable secret key, unarmoured and unprotected (RFC 9580 §10.2): the primary and
    /// subkey secret-key packets, the direct-key signature and the subkey binding. This is what a
    /// Key Lock holds; it never leaves the device any other way.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.key.to_bytes().map(Zeroizing::new).map_err(|e| Error::Write(e.to_string()))
    }
}

/// Makes a `p1` key: an OpenPGP v6 key, SLH-DSA-SHAKE-256s primary that certifies and signs, one
/// ML-KEM-1024+X448 subkey for encryption, no expiry and no User ID, created at `created`
/// (seconds since 1970). Its two self-signatures use SHA3-512 and say it takes SEIPD v2 with
/// AES-256-OCB only. Each SLH-DSA-SHAKE-256s signature takes a while (about a second natively,
/// longer in the browser).
pub fn make_key<R: RngCore + CryptoRng>(rng: &mut R, created: u32) -> Result<SecretKey, Error> {
    let key = build(rng, created, &Shape::p1())?;
    let public = PublicKey::from_signed(key.to_public_key())?;
    Ok(SecretKey { key, public })
}

/// What [`build`] makes: `p1` by default; the tests change it to make keys the check refuses.
pub(crate) struct Shape {
    pub primary: KeyType,
    pub subkeys: Vec<KeyType>,
    pub hash: HashAlgorithm,
    pub direct_extra: Vec<SubpacketData>,
    pub binding_extra: Vec<SubpacketData>,
    pub user_id: Option<String>,
    pub revoke_key: bool,
    pub revoke_subkey: bool,
}

impl Shape {
    pub(crate) fn p1() -> Shape {
        Shape {
            primary: KeyType::SlhDsaShake256s,
            subkeys: vec![KeyType::MlKem1024X448],
            hash: SIGNATURE_HASH,
            direct_extra: vec![],
            binding_extra: vec![],
            user_id: None,
            revoke_key: false,
            revoke_subkey: false,
        }
    }
}

/// Makes a v6 key of `shape`: rPGP makes the key material, and the packets and signatures are
/// put together here, with the shape's hash and the caller's time (rPGP's own builder signs with
/// SHA3-256 and reads the clock).
pub(crate) fn build<R: RngCore + CryptoRng>(rng: &mut R, created: u32, shape: &Shape) -> Result<SignedSecretKey, Error> {
    let w = |e: pgp::errors::Error| Error::Write(e.to_string());
    let at = Timestamp::from_secs(created);
    let (public, secret) = shape.primary.generate(&mut *rng).map_err(w)?;
    let inner = PubKeyInner::new(KeyVersion::V6, shape.primary.to_alg(), at, None, public).map_err(w)?;
    let primary = pgp::packet::SecretKey::new(pgp::packet::PublicKey::from_inner(inner).map_err(w)?, secret).map_err(w)?;
    let mut made_subkeys = vec![];
    for sub in &shape.subkeys {
        let (public, secret) = sub.generate(&mut *rng).map_err(w)?;
        let inner = PubKeyInner::new(KeyVersion::V6, sub.to_alg(), at, None, public).map_err(w)?;
        made_subkeys.push(pgp::packet::SecretSubkey::new(pgp::packet::PublicSubkey::from_inner(inner).map_err(w)?, secret).map_err(w)?);
    }
    let regular = |d: SubpacketData| Subpacket::regular(d).map_err(w);
    let config = |rng: &mut R, typ: SignatureType, hashed: Vec<SubpacketData>| -> Result<SignatureConfig, Error> {
        let mut c = SignatureConfig::v6(&mut *rng, typ, primary.algorithm(), shape.hash).map_err(w)?;
        let mut all = vec![regular(SubpacketData::SignatureCreationTime(at))?, regular(SubpacketData::IssuerFingerprint(primary.fingerprint()))?];
        for d in hashed {
            all.push(regular(d)?);
        }
        c.hashed_subpackets = all;
        Ok(c)
    };

    let mut flags = KeyFlags::default();
    flags.set_certify(true);
    flags.set_sign(true);
    let mut features = pgp::packet::Features::default();
    features.set_seipd_v2(true);
    let mut hashed = vec![
        SubpacketData::KeyFlags(flags),
        SubpacketData::Features(features),
        SubpacketData::PreferredSymmetricAlgorithms(vec![SymmetricKeyAlgorithm::AES256].into()),
        SubpacketData::PreferredHashAlgorithms(vec![HashAlgorithm::Sha3_512].into()),
        SubpacketData::PreferredAeadAlgorithms(vec![(SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb)].into()),
    ];
    hashed.extend(shape.direct_extra.iter().cloned());
    let direct = config(rng, SignatureType::Key, hashed)?.sign_key(&primary, &Password::empty(), primary.public_key()).map_err(w)?;
    let mut revocations = vec![];
    if shape.revoke_key {
        revocations.push(config(rng, SignatureType::KeyRevocation, vec![])?.sign_key(&primary, &Password::empty(), primary.public_key()).map_err(w)?);
    }
    let mut users = vec![];
    if let Some(id) = &shape.user_id {
        let id = pgp::packet::UserId::from_str(Default::default(), id).map_err(w)?;
        let sig = config(rng, SignatureType::CertPositive, vec![])?
            .sign_certification(&primary, primary.public_key(), &Password::empty(), id.tag(), &id)
            .map_err(w)?;
        users.push(id.into_signed(sig));
    }

    let mut subkeys = vec![];
    for sub in made_subkeys {
        let mut sub_flags = KeyFlags::default();
        sub_flags.set_encrypt_comms(true);
        sub_flags.set_encrypt_storage(true);
        let mut hashed = vec![SubpacketData::KeyFlags(sub_flags)];
        hashed.extend(shape.binding_extra.iter().cloned());
        let mut sigs = vec![
            config(rng, SignatureType::SubkeyBinding, hashed)?
                .sign_subkey_binding(&primary, primary.public_key(), &Password::empty(), sub.public_key())
                .map_err(w)?,
        ];
        if shape.revoke_subkey {
            sigs.push(
                config(rng, SignatureType::SubkeyRevocation, vec![])?
                    .sign_subkey_binding(&primary, primary.public_key(), &Password::empty(), sub.public_key())
                    .map_err(w)?,
            );
        }
        subkeys.push(SignedSecretSubKey::new(sub, sigs));
    }
    let details = SignedKeyDetails::new(revocations, vec![direct], users, vec![]);
    Ok(SignedSecretKey::new(primary, details, vec![], subkeys))
}

/// Checks that `bytes` is exactly a `p1` public key (a transferable public key, unarmoured) and,
/// when `expected` is given, that it has that fingerprint. A User ID is allowed; nothing else that
/// a `p1` key doesn't have is. `rng` is for the trial encryption.
pub fn check_public_key<R: RngCore + CryptoRng>(bytes: &[u8], expected: Option<&Fingerprint>, rng: &mut R) -> Result<PublicKey, KeyRefusal> {
    prescan(bytes, Kind::Public)?;
    guard(|| {
        let key = SignedPublicKey::from_bytes(bytes).map_err(|_| KeyRefusal::Unreadable)?;
        same_bytes(&key, bytes)?;
        let subkey = key.public_subkeys.first().ok_or(KeyRefusal::SubkeyCount)?;
        check_details(&key.details, &subkey.signatures)?;
        key.verify_bindings().map_err(|_| KeyRefusal::BadSignature)?;
        let public = PublicKey::from_signed(key)?;
        if expected.is_some_and(|e| *e != public.fingerprint) {
            return Err(KeyRefusal::WrongFingerprint);
        }
        crate::message::encrypt(rng, &[&public], TRIAL).map_err(|_| KeyRefusal::TrialEncryption)?;
        Ok(public)
    })
    .ok_or(KeyRefusal::Unreadable)?
}

/// Checks that `bytes` is exactly an unprotected `p1` secret key with no User ID, as a Key Lock
/// holds one, and, when `expected` is given, that it has that fingerprint. The secret halves are
/// proven by a trial encryption to the subkey and decryption with it, and by deriving the primary
/// key's public halves from its secret seeds again.
pub fn check_secret_key<R: RngCore + CryptoRng>(bytes: &[u8], expected: Option<&Fingerprint>, rng: &mut R) -> Result<SecretKey, KeyRefusal> {
    prescan(bytes, Kind::Secret)?;
    guard(|| {
        let key = SignedSecretKey::from_bytes(bytes).map_err(|_| KeyRefusal::Unreadable)?;
        same_bytes(&key, bytes)?;
        let subkey = key.secret_subkeys.first().ok_or(KeyRefusal::SubkeyCount)?;
        check_details(&key.details, &subkey.signatures)?;
        key.verify_bindings().map_err(|_| KeyRefusal::BadSignature)?;
        let public = PublicKey::from_signed(key.to_public_key())?;
        if expected.is_some_and(|e| *e != public.fingerprint) {
            return Err(KeyRefusal::WrongFingerprint);
        }
        let secret = SecretKey { key, public };
        let trial = crate::message::encrypt(rng, &[secret.public()], TRIAL).map_err(|_| KeyRefusal::TrialEncryption)?;
        match crate::message::decrypt(&secret, &trial, TRIAL.len()) {
            Ok(plain) if plain.as_slice() == TRIAL => {}
            _ => return Err(KeyRefusal::TrialEncryption),
        }
        if !primary_secret_matches(&secret.key) {
            return Err(KeyRefusal::PrimaryMismatch);
        }
        Ok(secret)
    })
    .ok_or(KeyRefusal::Unreadable)?
}

const TRIAL: &[u8] = b"p1 trial";

/// Whether the primary key's secret seeds give its public key: the SLH-DSA-SHAKE-256s secret key
/// is `SK.seed || SK.prf || PK.seed || PK.root` (FIPS 205 §9.1), and FIPS 205's
/// `slh_keygen_internal` on the three seeds must give back both the `PK.root` the secret key holds
/// and the public key the key packet carries. No signature is made.
pub(crate) fn primary_secret_matches(key: &SignedSecretKey) -> bool {
    let (SecretParams::Plain(PlainSecretParams::SlhDsaShake256s(secret)), PublicParams::SlhDsaShake256s(public)) =
        (key.primary_key.secret_params(), key.primary_key.public_params())
    else {
        return false;
    };
    let bytes = Zeroizing::new(secret.to_bytes());
    slh_public_from_secret(&bytes).is_some_and(|derived| {
        let public = public.key.to_bytes();
        derived.as_slice() == public.as_slice() && bytes.get(64..) == Some(public.as_slice())
    })
}

/// The SLH-DSA-SHAKE-256s public key (`PK.seed || PK.root`, 64 bytes) that FIPS 205's
/// `slh_keygen_internal` makes from the seeds at the front of a 128-byte secret key.
pub(crate) fn slh_public_from_secret(secret: &[u8; 128]) -> Option<[u8; 64]> {
    let (sk_seed, rest) = secret.split_first_chunk::<32>()?;
    let (sk_prf, rest) = rest.split_first_chunk::<32>()?;
    let (pk_seed, _) = rest.split_first_chunk::<32>()?;
    let key = SlhSigningKey::<Shake256s>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
    <[u8; 64]>::try_from(key.as_ref().to_bytes().as_slice()).ok()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Public,
    Secret,
}

/// Step 1: framing and packet headers, before rPGP reads anything.
fn prescan(bytes: &[u8], kind: Kind) -> Result<(), KeyRefusal> {
    if bytes.len() > Profile::P1.limits().key_bytes {
        return Err(KeyRefusal::TooLarge);
    }
    let (primary_tag, subkey_tag, other_primary, other_subkey) = match kind {
        Kind::Public => (tag::PUBLIC_KEY, tag::PUBLIC_SUBKEY, tag::SECRET_KEY, tag::SECRET_SUBKEY),
        Kind::Secret => (tag::SECRET_KEY, tag::SECRET_SUBKEY, tag::PUBLIC_KEY, tag::PUBLIC_SUBKEY),
    };
    let mut reader = Reader::new(bytes, |_| false);
    let mut first = true;
    let mut subkeys = 0usize;
    let mut packets = 0usize;
    while let Some(packet) = reader.next_packet() {
        let packet = packet.map_err(KeyRefusal::Framing)?;
        packets = packets.saturating_add(1);
        if packets > 64 {
            return Err(KeyRefusal::UnexpectedPacket);
        }
        if first {
            first = false;
            if packet.tag == other_primary {
                return Err(KeyRefusal::WrongKind);
            }
            if packet.tag != primary_tag {
                return Err(KeyRefusal::Framing("the first packet is not a primary key"));
            }
            key_packet(packet.content, kind, ids::SLH_DSA_SHAKE256S, KeyRefusal::PrimaryAlgorithm)?;
            continue;
        }
        match packet.tag {
            t if t == subkey_tag => {
                subkeys = subkeys.saturating_add(1);
                if subkeys > 1 {
                    return Err(KeyRefusal::SubkeyCount);
                }
                key_packet(packet.content, kind, ids::ML_KEM1024_X448, KeyRefusal::SubkeyAlgorithm)?;
            }
            tag::SIGNATURE => {
                let (version, _, alg, hash) = packets::signature_header(packet.content).ok_or(KeyRefusal::Framing("a short signature"))?;
                if version != 6 || alg != ids::SLH_DSA_SHAKE256S || hash != ids::SHA3_512 {
                    return Err(KeyRefusal::SignatureAlgorithm);
                }
            }
            tag::USER_ID if kind == Kind::Public => {}
            tag::USER_ID => return Err(KeyRefusal::UserId),
            t if t == other_primary || t == other_subkey => return Err(KeyRefusal::WrongKind),
            _ => return Err(KeyRefusal::UnexpectedPacket),
        }
    }
    if first {
        return Err(KeyRefusal::Framing("no packets"));
    }
    if subkeys != 1 {
        return Err(KeyRefusal::SubkeyCount);
    }
    Ok(())
}

/// A v6 key packet's version and algorithm, and for a secret key that its secret half is held
/// unprotected (S2K usage octet 0, RFC 9580 §5.5.3).
fn key_packet(body: &[u8], kind: Kind, algorithm: u8, wrong: KeyRefusal) -> Result<(), KeyRefusal> {
    let (version, alg) = packets::key_version_and_algorithm(body).ok_or(KeyRefusal::Framing("a short key packet"))?;
    if version != 6 {
        return Err(KeyRefusal::NotV6);
    }
    if alg != algorithm {
        return Err(wrong);
    }
    if kind == Kind::Secret {
        // version 1, created 4, algorithm 1, then a four-octet length of the public key material.
        let len = body.get(6..10).and_then(|l| <[u8; 4]>::try_from(l).ok()).ok_or(KeyRefusal::Framing("a short key packet"))?;
        let len = u32::from_be_bytes(len);
        let at = usize::try_from(len).ok().and_then(|l| l.checked_add(10)).ok_or(KeyRefusal::Framing("a key length overflows"))?;
        match body.get(at) {
            Some(0) => {}
            Some(_) => return Err(KeyRefusal::Protected),
            None => return Err(KeyRefusal::Framing("a secret key packet without its secret")),
        }
    }
    Ok(())
}

/// Step 2: rPGP must have read exactly what was sent. The copy written back is wiped, as it holds
/// a secret key's secret halves when it is one.
fn same_bytes(key: &impl Serialize, bytes: &[u8]) -> Result<(), KeyRefusal> {
    let mut again = Zeroizing::new(Vec::with_capacity(bytes.len()));
    match key.to_writer(&mut *again) {
        Ok(()) if again.as_slice() == bytes => Ok(()),
        _ => Err(KeyRefusal::Unreadable),
    }
}

/// Step 3, before any signature is verified: revocations, expiry and key flags.
fn check_details(details: &SignedKeyDetails, subkey_signatures: &[Signature]) -> Result<(), KeyRefusal> {
    if !details.revocation_signatures.is_empty() {
        return Err(KeyRefusal::Revoked);
    }
    if !details.user_attributes.is_empty() {
        return Err(KeyRefusal::UnexpectedPacket);
    }
    if details.direct_signatures.is_empty() {
        return Err(KeyRefusal::NoDirectSignature);
    }
    for sig in &details.direct_signatures {
        if sig.typ() != Some(SignatureType::Key) {
            return Err(KeyRefusal::UnexpectedPacket);
        }
        no_expiry(sig)?;
        let flags = sig.key_flags();
        if !(flags.certify() && flags.sign()) {
            return Err(KeyRefusal::NotForSigning);
        }
    }
    for user in &details.users {
        for sig in &user.signatures {
            match sig.typ() {
                Some(SignatureType::CertRevocation) => return Err(KeyRefusal::Revoked),
                Some(SignatureType::CertGeneric | SignatureType::CertPersona | SignatureType::CertCasual | SignatureType::CertPositive) => {
                    no_expiry(sig)?
                }
                _ => return Err(KeyRefusal::UnexpectedPacket),
            }
        }
    }
    if subkey_signatures.is_empty() {
        return Err(KeyRefusal::BadSignature);
    }
    for sig in subkey_signatures {
        match sig.typ() {
            Some(SignatureType::SubkeyRevocation) => return Err(KeyRefusal::Revoked),
            Some(SignatureType::SubkeyBinding) => {}
            _ => return Err(KeyRefusal::UnexpectedPacket),
        }
        no_expiry(sig)?;
        let flags = sig.key_flags();
        if !(flags.encrypt_comms() || flags.encrypt_storage()) {
            return Err(KeyRefusal::NotForEncryption);
        }
    }
    Ok(())
}

/// No key expiration and no signature expiration (a zero duration means none, RFC 9580 §5.2.3.13):
/// every such hashed subpacket is looked at, not only the first.
fn no_expiry(sig: &Signature) -> Result<(), KeyRefusal> {
    let config = sig.config().ok_or(KeyRefusal::Unreadable)?;
    for p in &config.hashed_subpackets {
        if let SubpacketData::KeyExpirationTime(d) | SubpacketData::SignatureExpirationTime(d) = &p.data
            && d.as_secs() != 0
        {
            return Err(KeyRefusal::Expires);
        }
    }
    Ok(())
}
