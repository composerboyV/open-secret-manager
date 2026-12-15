// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! What a member sends on the control-plane channel, and what it answers:
//! JSON that is refused, or a message that writes back as JSON that reads
//! as the same message.
#![no_main]

use libfuzzer_sys::fuzz_target;
use osm_vault_membership::{ControlReply, ControlRpc};
use serde::{de::DeserializeOwned, Serialize};

fn reads_back<T: Serialize + DeserializeOwned>(data: &[u8]) {
    if let Ok(message) = serde_json::from_slice::<T>(data) {
        let written = serde_json::to_vec(&message).unwrap();
        let again: T = serde_json::from_slice(&written).unwrap();
        assert_eq!(serde_json::to_vec(&again).unwrap(), written);
    }
}

fuzz_target!(|data: &[u8]| {
    reads_back::<ControlRpc>(data);
    reads_back::<ControlReply>(data);
});
