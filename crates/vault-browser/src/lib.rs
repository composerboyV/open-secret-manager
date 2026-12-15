// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! The desktop session's end of filling a login, or a card, into a browser
//! page, and of a page's request for a passkey (Phase 18, stop 6).
//!
//! The native messaging host brings a request to the session's socket. The
//! [`Desk`] holds it, one at a time, until the owner decides: the app shows
//! the page's origin and the logins stored for exactly that origin, and the
//! owner picks one or turns the request down. Only then, and only if the
//! vault is still in the unlock the owner chose under, does a user name and
//! password leave the vault, once, as the answer to that one request.
//!
//! The request ends without a login if the owner denies it, does not decide
//! in time, or if the connection that brought it closes, which is how the
//! extension withdraws a request when its page goes away.

mod broker;
mod desk;
mod listen;

#[cfg(test)]
mod tests;

pub use desk::{
    CardChoices, Choices, Config, Desk, HoldsPasskey, IdentityChoices, PasskeyChoices, Refused,
    SaveChoices, SignUpChoices,
};
pub use listen::{bind, serve, serve_remote, Bound};
