// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Post-quantum mailbox keys (#2336): the same bytes read as a message whose headers are checked,
//! as a public and a secret key checked against the `p1` profile, and as both kinds of Key Lock.
#![no_main]

use mailcraft_keylock::{Fingerprint, check_message_headers, check_public_key, check_secret_key, public_lock, symmetric};

/// Counts up: the trial encryption of a key that passes needs random numbers, not good ones.
struct Counter(u64);

impl rand_core::RngCore for Counter {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        self.0
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            *b = self.next_u64() as u8;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for Counter {}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    // A recipient the fuzzer can name: 32 zero bytes, and 32 bytes of 0x01.
    let _ = check_message_headers(data, &[Fingerprint([0; 32]), Fingerprint([1; 32])]);
    let _ = check_public_key(data, None, &mut Counter(1));
    let _ = check_secret_key(data, None, &mut Counter(2));
    let _ = public_lock::inspect(data);
    let _ = symmetric::inspect(data);
});
