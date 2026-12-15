// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! What a device reads from another device, from a relay, or from a
//! relay's code, in the forms only this crate names: for the fuzz targets
//! (`fuzz/fuzz_targets/member_messages.rs`).

use serde::{de::DeserializeOwned, Serialize};

use crate::{
    members::{Open, OpenReply},
    relay::{FromRelay, ToRelay},
    transport::PairingReply,
    wire::{decode_body, encode_frame},
    RelayCode,
};

/// A body is refused, or is the one form of a message, sent as exactly
/// those bytes.
fn one_form<T: Serialize + DeserializeOwned>(body: &[u8]) {
    if let Ok(message) = decode_body::<T>(body) {
        assert_eq!(&encode_frame(&message).unwrap()[4..], body);
    }
}

/// `body` read as each message of the members' opening exchange, of an
/// inviter's last answer to a joiner, and of a device's exchange with a
/// relay.
pub fn messages(body: &[u8]) {
    one_form::<Open>(body);
    one_form::<OpenReply>(body);
    one_form::<PairingReply>(body);
    one_form::<ToRelay>(body);
    one_form::<FromRelay>(body);
}

/// `text` read as a relay's code: refused, or a code whose text reads back
/// as the same code.
pub fn relay_code(text: &str) {
    if let Ok(code) = RelayCode::decode(text) {
        let again = code.encode().unwrap();
        let reread = RelayCode::decode(&again).unwrap();
        assert_eq!(*reread.encode().unwrap(), *again);
    }
}
