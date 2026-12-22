// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! What a provider asks for before a mail program may sign in reaches the owner in their language.

use super::*;
use mailcraft_model::provider::{by_domain, google, microsoft};

/// Every provider the presets know by their own domain, and the two sign-in presets.
fn presets() -> Vec<mailcraft_model::provider::Preset> {
    let domains = [
        "gmail.com",
        "googlemail.com",
        "icloud.com",
        "me.com",
        "fastmail.com",
        "aol.com",
        "zoho.com",
        "gmx.com",
        "gmx.de",
        "gmx.net",
        "web.de",
        "t-online.de",
        "mail.com",
        "yahoo.com",
        "yahoo.de",
        "ymail.com",
        "outlook.com",
        "hotmail.de",
    ];
    let mut all: Vec<_> = domains.iter().filter_map(|d| by_domain(d)).collect();
    all.extend([google(true), google(false), microsoft(true), microsoft(false)]);
    all
}

#[test]
fn every_provider_note_is_marked_for_translation() {
    for preset in presets() {
        assert!(
            preset.note.is_empty() || PROVIDER_NOTES.contains(&preset.note),
            "{}'s note is missing from PROVIDER_NOTES: {}",
            preset.service,
            preset.note
        );
    }
}

#[test]
fn web_de_and_t_online_are_known_without_a_lookup() {
    let web = by_domain("web.de").unwrap();
    assert_eq!((web.incoming.host.as_str(), web.incoming.port), ("imap.web.de", 993));
    assert_eq!((web.outgoing.host.as_str(), web.outgoing.port, web.outgoing.security), ("smtp.web.de", 587, Security::StartTls));
    assert!(web.note.contains("allow POP3 and IMAP access"));

    let telekom = by_domain("T-Online.de").unwrap();
    assert_eq!((telekom.incoming.host.as_str(), telekom.incoming.port), ("secureimap.t-online.de", 993));
    assert_eq!((telekom.outgoing.host.as_str(), telekom.outgoing.port, telekom.outgoing.security), ("securesmtp.t-online.de", 465, Security::Tls));
    assert!(telekom.note.contains("e-mail password"));
}

#[test]
fn providers_that_want_an_app_password_say_where_to_make_it() {
    assert!(by_domain("aol.com").unwrap().note.contains("login.aol.com"));
    assert!(by_domain("yahoo.de").unwrap().note.contains("Generate app password"));
    assert!(by_domain("icloud.com").unwrap().note.contains("account.apple.com"));
    assert!(by_domain("gmx.de").unwrap().note.contains("allow POP3 and IMAP access"));
}
