// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! What a device reads from another before either is known to be a member,
//! and from a relay: the members' opening exchange, an inviter's last
//! answer to a joiner, a relay's messages, each refused or the one form of
//! that message; and a relay's code, refused or one that reads back alike.
#![no_main]

use libfuzzer_sys::fuzz_target;
use osm_vault_peer::fuzzing;

fuzz_target!(|data: &[u8]| {
    fuzzing::messages(data);
    if let Ok(text) = std::str::from_utf8(data) {
        fuzzing::relay_code(text);
    }
});
