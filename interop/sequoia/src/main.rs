// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Sequoia reads what `crates/keylock/examples/interop.rs make <dir>` wrote, and writes a message
//! back (#2336): the `p1` key (an SLH-DSA-SHAKE-256s primary, algorithm 34, and an ML-KEM-1024+X448
//! subkey, algorithm 36, its two self-signatures over SHA3-512), valid under Sequoia's standard
//! policy; keylock's message, decrypted; the public-key lock, its SLH-DSA signature over the bound
//! fields verified with the signer's certificate, then the key in it decrypted and read; and
//! `from-sequoia.msg`, a message to the key. Exits non-zero, saying why, at the first thing that
//! doesn't hold.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};
use openpgp::cert::prelude::*;
use openpgp::crypto::SessionKey;
use openpgp::packet::{PKESK, SKESK};
use openpgp::parse::Parse;
use openpgp::parse::stream::{
    DecryptionHelper, DecryptorBuilder, DetachedVerifierBuilder, MessageLayer, MessageStructure, VerificationHelper,
};
use openpgp::policy::StandardPolicy;
use openpgp::serialize::stream::{Encryptor, LiteralWriter, Message};
use openpgp::types::{HashAlgorithm, PublicKeyAlgorithm, SymmetricAlgorithm};
use openpgp::KeyHandle;
use sequoia_openpgp as openpgp;

fn main() -> Result<()> {
    let dir = std::env::args().nth(1).context("usage: keylock-interop-sequoia <dir>")?;
    let dir = Path::new(&dir);
    let read = |name: &str| std::fs::read(dir.join(name)).with_context(|| format!("reading {name}"));
    let policy = StandardPolicy::new();

    let cert = Cert::from_bytes(&read("key.pub")?).context("Sequoia reads the public key")?;
    cert.with_policy(&policy, None).context("the public key is valid to Sequoia")?;
    p1_algorithms(&cert)?;
    let tsk = Cert::from_bytes(&read("key.sec")?).context("Sequoia reads the secret key")?;
    if tsk.fingerprint() != cert.fingerprint() || !tsk.is_tsk() {
        bail!("the secret key is not the public key's");
    }
    println!("Sequoia reads the p1 key {}", cert.fingerprint());

    if decrypt(&policy, &tsk, &read("to-sequoia.msg")?)? != b"from keylock" {
        bail!("Sequoia decrypted something else");
    }
    println!("Sequoia decrypts keylock's v6 PKESK and SEIPD v2 message");

    let lock = read("lock.bin")?;
    let (bound, inner, signature) = lock_parts(&lock)?;
    let signer = Cert::from_bytes(&read("signer.pub")?)?;
    p1_algorithms(&signer)?;
    let sig = openpgp::Packet::from_bytes(signature).context("Sequoia reads the lock's signature")?;
    match sig {
        openpgp::Packet::Signature(s) if s.pk_algo() == PublicKeyAlgorithm::SLHDSA256s && s.hash_algo() == HashAlgorithm::SHA3_512 => {}
        other => bail!("the lock's signature is not SLH-DSA-SHAKE-256s over SHA3-512: {other:?}"),
    }
    let helper = Helper { certs: vec![signer], tsk: None, policy: &policy };
    let mut verifier = DetachedVerifierBuilder::from_bytes(signature)?.with_policy(&policy, None, helper)?;
    verifier.verify_bytes(&bound).context("Sequoia verifies the lock's signature")?;
    let opened = Cert::from_bytes(&decrypt(&policy, &tsk, inner)?).context("Sequoia reads the locked key")?;
    let locked = Cert::from_bytes(&read("locked.pub")?)?;
    if opened.fingerprint() != locked.fingerprint() || !opened.is_tsk() {
        bail!("the locked key is not the one locked");
    }
    println!("Sequoia verifies the public-key lock and reads the secret key in it");

    let mut sink = vec![];
    {
        let recipients = cert.keys().with_policy(&policy, None).supported().alive().revoked(false).for_storage_encryption();
        let out = Encryptor::for_recipients(Message::new(&mut sink), recipients).build()?;
        let mut out = LiteralWriter::new(out).build()?;
        out.write_all(b"from Sequoia")?;
        out.finalize()?;
    }
    std::fs::write(dir.join("from-sequoia.msg"), sink)?;
    println!("Sequoia wrote a message to the p1 key");
    Ok(())
}

/// The lock's bound fields (what its signature covers), its message and its signature, read by
/// the layout `crates/keylock/src/public_lock.rs` documents.
fn lock_parts(lock: &[u8]) -> Result<(Vec<u8>, &[u8], &[u8])> {
    let at = |i: usize| lock.get(i).copied().context("the lock is short");
    let profile_len = usize::from(at(1)?);
    let mailbox_len = usize::from(u16::from_be_bytes([at(3 + profile_len)?, at(4 + profile_len)?]));
    let head = 1 + 1 + profile_len + 1 + 2 + mailbox_len + 4 + 32;
    let message_len = u32::from_be_bytes(lock.get(head..head + 4).context("short")?.try_into()?) as usize;
    let message = lock.get(head + 4..head + 4 + message_len).context("short")?;
    let signature = lock.get(head + 4 + message_len + 2..).context("short")?;
    let mut hash = HashAlgorithm::SHA3_512.context()?.for_digest();
    hash.update(message);
    let mut bound = b"MailCraft public-key lock v1\0".to_vec();
    bound.extend_from_slice(&lock[..head]);
    bound.extend_from_slice(&hash.into_digest()?);
    Ok((bound, message, signature))
}

/// The key is `p1`'s by its algorithms: an SLH-DSA-SHAKE-256s primary, one ML-KEM-1024+X448
/// subkey, and every self-signature SLH-DSA-SHAKE-256s over SHA3-512.
fn p1_algorithms(cert: &Cert) -> Result<()> {
    if cert.primary_key().key().pk_algo() != PublicKeyAlgorithm::SLHDSA256s {
        bail!("the primary key is {}, not SLH-DSA-SHAKE-256s", cert.primary_key().key().pk_algo());
    }
    let subkeys: Vec<_> = cert.keys().subkeys().map(|k| k.key().pk_algo()).collect();
    if subkeys != [PublicKeyAlgorithm::MLKEM1024_X448] {
        bail!("the subkeys are {subkeys:?}, not one ML-KEM-1024+X448");
    }
    let sigs = cert.primary_key().self_signatures().chain(cert.keys().subkeys().flat_map(|k| k.self_signatures()));
    for sig in sigs {
        if sig.pk_algo() != PublicKeyAlgorithm::SLHDSA256s || sig.hash_algo() != HashAlgorithm::SHA3_512 {
            bail!("a self-signature is {} over {}", sig.pk_algo(), sig.hash_algo());
        }
    }
    Ok(())
}

fn decrypt(policy: &StandardPolicy, tsk: &Cert, message: &[u8]) -> Result<Vec<u8>> {
    let helper = Helper { certs: vec![], tsk: Some(tsk.clone()), policy };
    let mut decryptor = DecryptorBuilder::from_bytes(message)?.with_policy(policy, None, helper)?;
    let mut out = vec![];
    std::io::copy(&mut decryptor, &mut out)?;
    Ok(out)
}

struct Helper<'a> {
    certs: Vec<Cert>,
    tsk: Option<Cert>,
    policy: &'a StandardPolicy<'a>,
}

impl VerificationHelper for Helper<'_> {
    fn get_certs(&mut self, _ids: &[KeyHandle]) -> openpgp::Result<Vec<Cert>> {
        Ok(self.certs.clone())
    }

    fn check(&mut self, structure: MessageStructure) -> openpgp::Result<()> {
        for layer in structure {
            if let MessageLayer::SignatureGroup { results } = layer {
                if !results.iter().any(|r| r.is_ok()) {
                    return Err(anyhow::anyhow!("no good signature: {results:?}"));
                }
            }
        }
        Ok(())
    }
}

impl DecryptionHelper for Helper<'_> {
    fn decrypt(
        &mut self,
        pkesks: &[PKESK],
        _skesks: &[SKESK],
        sym_algo: Option<SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
    ) -> openpgp::Result<Option<Cert>> {
        let tsk = self.tsk.as_ref().ok_or_else(|| anyhow::anyhow!("no key"))?;
        for key in tsk.keys().with_policy(self.policy, None).secret().for_storage_encryption() {
            let mut pair = key.key().clone().into_keypair()?;
            for pkesk in pkesks {
                if let Some((algo, sk)) = pkesk.decrypt(&mut pair, sym_algo) {
                    if decrypt(algo, &sk) {
                        return Ok(None);
                    }
                }
            }
        }
        Err(anyhow::anyhow!("no PKESK decrypts"))
    }
}
