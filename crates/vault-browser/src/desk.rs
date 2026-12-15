// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

use osm_browser_link::{
    Caller, CardField, CardFrame, CardReply, CardValues, Ceremony, Failure, FillReply,
    IdentityField, IdentityReply, IdentityValues, Origin, PasskeyReply, PasskeyRequest, Refusal,
    Response, SaveReply, SignupReply,
};
use osm_vault_core::{
    card, identity,
    passkey::{self, FoundPasskey, Registering, Signing, UserVerification},
    ItemKind, ItemSummary, UnlockSession, Vault,
};
use tokio::sync::{oneshot, watch};

use crate::broker::{Asked, Broker};

/// Maximum silent `no_passkey` fast fallbacks allowed per origin within
/// [`NO_PASSKEY_WINDOW`] before consulting the vault is suppressed.
const NO_PASSKEY_LIMIT: usize = 3;
const NO_PASSKEY_WINDOW: Duration = Duration::from_secs(60);
const MAX_NO_PASSKEY_ORIGINS: usize = 256;

/// The time limits of a request.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// How long the owner has to decide, unlocking included.
    pub decide_within: Duration,
    /// How often the extension is told that the owner has not decided yet.
    pub remind_every: Duration,
    /// How long a connection has to send its request, and to take an
    /// answer.
    pub exchange_within: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            decide_within: Duration::from_secs(120),
            remind_every: Duration::from_secs(20),
            exchange_within: Duration::from_secs(5),
        }
    }
}

/// What the owner is asked to decide.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choices {
    pub request_id: String,
    /// The origin of the page that would be filled.
    pub origin: String,
    /// The kind of browser the request came from.
    pub browser: &'static str,
    /// For a Track 1 remote paired browser over `osm-relay`: the owner-chosen
    /// label recorded when the browser was paired. `None` for local native-host
    /// requests.
    pub browser_label: Option<String>,
    /// How long the owner still has.
    pub seconds_left: u64,
    /// The unlock the logins were listed under. `None` while the vault is
    /// locked or there is none: the owner has to unlock it to choose.
    pub session: Option<UnlockSession>,
    /// The logins stored for exactly that origin. Empty while locked, and
    /// for a card's request.
    pub logins: Vec<ItemSummary>,
    /// For a card's request: what it asks of a card.
    pub card: Option<CardChoices>,
    /// For an identity's request: which non-secret fields it asks for.
    pub identity: Option<IdentityChoices>,
    /// For a passkey's request: what the page asks.
    pub passkey: Option<PasskeyChoices>,
    /// For a sign-up or change-password form: the new-password field hints.
    pub sign_up: Option<SignUpChoices>,
    /// For a save-login request: non-secret summary (username and password
    /// length). The captured password stays strictly inside `Desk` until saved.
    pub save: Option<SaveChoices>,
}

/// Hints from a browser sign-up or change-password form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignUpChoices {
    /// Smallest positive `maxlength` declared by the new-password fields (0 = unset).
    pub max_length: u32,
    /// True when the form also has a current-password field.
    pub has_current_password: bool,
}

/// Non-secret summary of a captured login the owner may save or update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaveChoices {
    pub username: String,
    pub password_len: usize,
}

/// What a page's request for a passkey asks, and what may answer it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyChoices {
    pub ceremony: Ceremony,
    /// The site the passkey is for, as the page named it and the app
    /// checked it against the page's origin.
    pub rp_id: String,
    /// For a new passkey: the site's name for itself, as it gave it, and
    /// the account it is for.
    pub rp_name: String,
    pub user_name: String,
    pub user_display_name: String,
    /// Whether the owner is to be verified, as the site asked.
    pub verification: UserVerification,
    /// To sign in: the passkeys the vault holds for the site, of those it
    /// takes. Empty while locked.
    pub passkeys: Vec<FoundPasskey>,
    /// For a new passkey: the logins of the site it may go on instead of a
    /// new login. Empty while locked.
    pub logins: Vec<ItemSummary>,
}

/// Says, for a page's sign-in, whether the vault holds a passkey for the
/// site (the RP ID) of those it takes (the credential IDs it names, if
/// any): `Some(false)` when the vault is unlocked and holds none, `None`
/// when that cannot be told now.
pub type HoldsPasskey = dyn Fn(&str, &[Vec<u8>]) -> Option<bool> + Send + Sync;

/// What a card's request asks, and what may answer it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardChoices {
    /// The documents to be filled, each with its origin and fields: the
    /// page itself, and frames in it of the same origin or another.
    pub frames: Vec<CardFrame>,
    /// Every card the vault holds, which any page may be given, but those
    /// two devices changed at once. Empty while locked.
    pub cards: Vec<ItemSummary>,
}

/// What an identity's request asks, and what may answer it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityChoices {
    /// Non-secret contact and address fields requested by the page.
    pub fields: Vec<IdentityField>,
    /// Every non-conflicted identity the vault holds. Empty while locked.
    pub identities: Vec<ItemSummary>,
}

/// Why the owner's choice released nothing.
#[derive(Debug)]
pub enum Refused {
    /// The request is not waiting any more: it was withdrawn, ran out of
    /// time, or was decided already.
    NotPending,
    /// The vault is locked, or was locked since the owner was shown the
    /// logins. The request keeps waiting.
    Locked,
    /// The chosen item is not a login for the page's origin, or, for a
    /// card's request, not a card that may be filled. The request keeps
    /// waiting.
    NotForThisPage,
    /// The site requires the owner to be verified, and the owner was not.
    /// The request keeps waiting.
    NotVerified,
    /// The vault holds a passkey the site says it has for the account: the
    /// page is told so, and the request is over.
    Exists,
    /// The vault could not be read. The request keeps waiting.
    Vault(osm_vault_core::Error),
}

/// A connection's end of its request: what it is told when the request is
/// decided.
type Answer = oneshot::Sender<Response>;

struct State {
    broker: Broker,
    /// The connection that brought the waiting request.
    answer: Option<(u64, String, Answer)>,
    /// Recent `no_passkey` fast-fallback timestamps per origin.
    no_passkey_hits: HashMap<String, VecDeque<Instant>>,
}

impl State {
    fn prune_no_passkey(&mut self, origin: &str, now: Instant) {
        if let Some(hits) = self.no_passkey_hits.get_mut(origin) {
            while hits
                .front()
                .is_some_and(|at| now.saturating_duration_since(*at) >= NO_PASSKEY_WINDOW)
            {
                hits.pop_front();
            }
            if hits.is_empty() {
                self.no_passkey_hits.remove(origin);
            }
        }
    }

    fn is_no_passkey_limited(&mut self, origin: &str, now: Instant) -> bool {
        self.prune_no_passkey(origin, now);
        self.no_passkey_hits
            .get(origin)
            .is_some_and(|hits| hits.len() >= NO_PASSKEY_LIMIT)
    }

    fn record_no_passkey(&mut self, origin: &str, now: Instant) {
        self.prune_no_passkey(origin, now);
        if !self.no_passkey_hits.contains_key(origin)
            && self.no_passkey_hits.len() >= MAX_NO_PASSKEY_ORIGINS
        {
            self.no_passkey_hits.retain(|_, hits| {
                hits.back()
                    .is_some_and(|at| now.saturating_duration_since(*at) < NO_PASSKEY_WINDOW)
            });
            if self.no_passkey_hits.len() >= MAX_NO_PASSKEY_ORIGINS {
                if let Some(key) = self.no_passkey_hits.keys().next().cloned() {
                    self.no_passkey_hits.remove(&key);
                }
            }
        }
        self.no_passkey_hits
            .entry(origin.to_owned())
            .or_default()
            .push_back(now);
    }
}

/// Where a request from the browser waits for the owner.
pub struct Desk {
    pub(crate) config: Config,
    state: Mutex<State>,
    /// Counts every change to what is waiting.
    changed: watch::Sender<u64>,
    /// Answers a page's sign-in at once when the vault holds no passkey it
    /// takes (see [`Desk::answer_sign_ins_with`]).
    holds: Mutex<Option<Box<HoldsPasskey>>>,
    /// Whether `save_request` v3 is supported by this desk's UI.
    accept_save: AtomicBool,
}

impl Desk {
    pub fn new(config: Config) -> Arc<Self> {
        Arc::new(Self {
            config,
            state: Mutex::new(State {
                broker: Broker::new(config.decide_within),
                answer: None,
                no_passkey_hits: HashMap::new(),
            }),
            changed: watch::Sender::new(0),
            holds: Mutex::new(None),
            accept_save: AtomicBool::new(true),
        })
    }

    /// Marks this desk as not yet supporting browser `save_request` v3 prompts,
    /// causing incoming save requests to be refused cleanly with
    /// [`Refusal::UnsupportedMessage`].
    pub fn reject_save_requests(&self) {
        self.accept_save.store(false, Ordering::Relaxed);
    }

    /// From now on, a page's sign-in that the vault holds no passkey for,
    /// as `holds` tells, is answered at once with `no_passkey`, before the
    /// owner is asked anything, so the browser's own passkeys answer it
    /// without this app coming forward.
    pub fn answer_sign_ins_with(&self, holds: Box<HoldsPasskey>) {
        *self
            .holds
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(holds);
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // Nothing is left half-done by a panic while it is held.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn announce(&self) {
        self.changed.send_modify(|count| *count += 1);
    }

    /// Changes whenever a request arrives, ends, or is decided.
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// What the owner is asked now, if anything. With an unlocked vault it
    /// lists the logins for the page's origin; a locked or missing vault
    /// shows the request without them.
    pub fn choices(&self, vault: Option<&Vault>) -> osm_vault_core::Result<Option<Choices>> {
        let now = Instant::now();
        let state = self.state();
        let Some(pending) = state.broker.pending(now) else {
            return Ok(None);
        };
        let session = vault.and_then(Vault::unlock_session);
        let unlocked = vault.filter(|_| session.is_some());
        let (logins, card, identity, sign_up, save) = match (&pending.asked, unlocked) {
            (Asked::Login(_), Some(vault)) => (
                vault.logins_for_origin(&pending.origin)?,
                None,
                None,
                None,
                None,
            ),
            (Asked::Login(_), None) => (Vec::new(), None, None, None, None),
            (Asked::Signup(request), Some(vault)) => (
                vault.logins_for_origin(&pending.origin)?,
                None,
                None,
                Some(SignUpChoices {
                    max_length: request.max_length,
                    has_current_password: request.has_current_password,
                }),
                None,
            ),
            (Asked::Signup(request), None) => (
                Vec::new(),
                None,
                None,
                Some(SignUpChoices {
                    max_length: request.max_length,
                    has_current_password: request.has_current_password,
                }),
                None,
            ),
            (Asked::Save(request), Some(vault)) => (
                vault.logins_for_origin(&pending.origin)?,
                None,
                None,
                None,
                Some(SaveChoices {
                    username: request.username.clone(),
                    password_len: request.password.chars().count(),
                }),
            ),
            (Asked::Save(request), None) => (
                Vec::new(),
                None,
                None,
                None,
                Some(SaveChoices {
                    username: request.username.clone(),
                    password_len: request.password.chars().count(),
                }),
            ),
            (Asked::Passkey(..), _) => (Vec::new(), None, None, None, None),
            (Asked::Card(request), vault) => {
                let cards = match vault {
                    Some(vault) => vault
                        .list()?
                        .into_iter()
                        .filter(|item| item.kind == ItemKind::Card && !item.conflict)
                        .collect(),
                    None => Vec::new(),
                };
                let frames = request.frames.clone();
                (
                    Vec::new(),
                    Some(CardChoices { frames, cards }),
                    None,
                    None,
                    None,
                )
            }
            (Asked::Identity(request), vault) => {
                let identities = match vault {
                    Some(vault) => vault
                        .list()?
                        .into_iter()
                        .filter(|item| item.kind == ItemKind::Identity && !item.conflict)
                        .collect(),
                    None => Vec::new(),
                };
                let fields = request.fields.clone();
                (
                    Vec::new(),
                    None,
                    Some(IdentityChoices { fields, identities }),
                    None,
                    None,
                )
            }
        };
        let passkey = match &pending.asked {
            Asked::Passkey(ceremony, request) => {
                passkey_choices(*ceremony, request, &pending.origin, unlocked)?
            }
            _ => None,
        };
        Ok(Some(Choices {
            request_id: pending.asked.request_id().to_owned(),
            origin: pending.origin.to_string(),
            browser: pending.caller.browser(),
            browser_label: pending.browser_label.clone(),
            seconds_left: pending.deadline.saturating_duration_since(now).as_secs(),
            session,
            logins,
            card,
            identity,
            passkey,
            sign_up,
            save,
        }))
    }

    /// The owner chose the browser's own passkeys for the waiting passkey's
    /// request: the page asks the browser instead. Says whether it was
    /// waiting.
    pub fn use_browser(&self, request_id: &str) -> bool {
        let mut state = self.state();
        let now = Instant::now();
        let from_page = state.broker.pending(now).is_some_and(|pending| {
            pending.asked.request_id() == request_id && pending.asked.started_by_page()
        });
        if !from_page {
            return false;
        }
        let Some(pending) = state.broker.take(request_id, now) else {
            return false;
        };
        let _ = self.answer(
            state,
            pending.ticket,
            Response::refusal(request_id, Refusal::UseBrowser),
        );
        true
    }

    /// Metadata binding the waiting passkey request: monotonic ticket,
    /// ceremony, page origin, and validated RP ID. Used across asynchronous
    /// owner-verification prompts (e.g. Touch ID) so a swapped or replayed
    /// request cannot consume the approval.
    pub fn pending_passkey(&self, request_id: &str) -> Option<(u64, Ceremony, String, String)> {
        let now = Instant::now();
        let state = self.state();
        let pending = state
            .broker
            .pending(now)
            .filter(|pending| pending.asked.request_id() == request_id)?;
        let Asked::Passkey(ceremony, request) = &pending.asked else {
            return None;
        };
        let rp_id = match ceremony {
            Ceremony::Create => {
                Registering::from_options(&request.options, Some(&pending.origin))
                    .ok()?
                    .rp_id
            }
            Ceremony::Get => {
                Signing::from_options(&request.options, Some(&pending.origin))
                    .ok()?
                    .rp_id
            }
        };
        Some((pending.ticket, *ceremony, pending.origin.to_string(), rp_id))
    }

    /// Whether the request identified by `ticket` is still waiting.
    pub fn is_pending_ticket(&self, ticket: u64) -> bool {
        self.state()
            .broker
            .pending(Instant::now())
            .is_some_and(|pending| pending.ticket == ticket)
    }

    /// The waiting passkey's request of `ceremony` with this ID, if it is
    /// one, and the page's origin. When `expected_ticket` and
    /// `expected_origin` are given, both must match the waiting request.
    fn waiting_passkey(
        &self,
        state: &State,
        request_id: &str,
        wanted: Ceremony,
        expected_ticket: Option<u64>,
        expected_origin: Option<&str>,
        now: Instant,
    ) -> Result<(PasskeyRequest, Origin), Refused> {
        let pending = state
            .broker
            .pending(now)
            .filter(|pending| {
                pending.asked.request_id() == request_id
                    && expected_ticket.is_none_or(|ticket| pending.ticket == ticket)
                    && expected_origin.is_none_or(|origin| pending.origin.to_string() == origin)
            })
            .ok_or(Refused::NotPending)?;
        match &pending.asked {
            Asked::Passkey(ceremony, request) if *ceremony == wanted => {
                Ok((request.clone(), pending.origin.clone()))
            }
            _ => Err(Refused::NotForThisPage),
        }
    }

    /// The owner chose to save the passkey the waiting request asks for:
    /// on the login `into`, or else on a new login for the site. `verified`
    /// says the owner was verified for this request just now. If the vault
    /// is still in the unlock `session`, the passkey is made and saved, and
    /// what the page's call returns is sent as the answer. A site that has
    /// one of the vault's passkeys for the account, as it says, is told so
    /// instead, and the request is over ([`Refused::Exists`]).
    pub fn approve_passkey_create(
        &self,
        request_id: &str,
        session: UnlockSession,
        vault: &mut Vault,
        into: Option<&str>,
        verified: bool,
    ) -> Result<(), Refused> {
        self.approve_passkey_create_inner(
            request_id, None, None, None, session, vault, into, verified,
        )
    }

    /// As [`Desk::approve_passkey_create`], additionally verifying that the
    /// waiting request still has the exact `ticket`, `expected_origin`, and
    /// `expected_rp_id` inspected before an async verification prompt.
    #[allow(clippy::too_many_arguments)]
    pub fn approve_passkey_create_bound(
        &self,
        ticket: u64,
        request_id: &str,
        expected_origin: &str,
        expected_rp_id: &str,
        session: UnlockSession,
        vault: &mut Vault,
        into: Option<&str>,
        verified: bool,
    ) -> Result<(), Refused> {
        self.approve_passkey_create_inner(
            request_id,
            Some(ticket),
            Some(expected_origin),
            Some(expected_rp_id),
            session,
            vault,
            into,
            verified,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn approve_passkey_create_inner(
        &self,
        request_id: &str,
        expected_ticket: Option<u64>,
        expected_origin: Option<&str>,
        expected_rp_id: Option<&str>,
        session: UnlockSession,
        vault: &mut Vault,
        into: Option<&str>,
        verified: bool,
    ) -> Result<(), Refused> {
        if vault.unlock_session() != Some(session) {
            return Err(Refused::Locked);
        }
        let now = Instant::now();
        let state = self.state();
        let (request, origin) = self.waiting_passkey(
            &state,
            request_id,
            Ceremony::Create,
            expected_ticket,
            expected_origin,
            now,
        )?;
        let registering = Registering::from_options(&request.options, Some(&origin))
            .map_err(|_| Refused::NotPending)?;
        if expected_rp_id.is_some_and(|rp_id| registering.rp_id != rp_id) {
            return Err(Refused::NotPending);
        }
        if registering.user_verification == UserVerification::Required && !verified {
            return Err(Refused::NotVerified);
        }
        // Asked only now that the owner chose to save, so that a site learns
        // nothing of the vault before.
        if vault
            .holds_passkey(&registering.rp_id, &registering.exclude)
            .map_err(vault_refused)?
        {
            let mut state = state;
            let pending = state
                .broker
                .take(request_id, now)
                .ok_or(Refused::NotPending)?;
            self.answer(
                state,
                pending.ticket,
                Response::refusal(request_id, Refusal::PasskeyExists),
            )?;
            return Err(Refused::Exists);
        }
        let into_revision = match into {
            Some(id) => {
                let found = vault.get(id).map_err(vault_refused)?;
                let matches_rp = Origin::of_url(&found.item.url).is_some_and(|login_origin| {
                    passkey::rp_id_allowed(&registering.rp_id, &login_origin)
                });
                if found.item.kind != ItemKind::Login || found.conflict || !matches_rp {
                    return Err(Refused::NotForThisPage);
                }
                Some(found.revision)
            }
            None => None,
        };
        let created = registering
            .create(verified, unix_now())
            .map_err(Refused::Vault)?;
        let client_data = passkey::client_data(
            passkey::Ceremony::Create,
            &registering.challenge,
            &origin.to_string(),
        );
        let credential = created.registration.response_json(&client_data);
        // Saved before it is sent: a passkey the site has is one the vault
        // has.
        match (into, into_revision) {
            (Some(id), Some(revision)) => {
                vault
                    .add_passkey(id, &revision, created.passkey)
                    .map_err(vault_refused)?;
            }
            _ => {
                vault
                    .save_passkey_as_login(created.passkey, &registering.rp_id)
                    .map_err(vault_refused)?;
            }
        }
        self.send_passkey(state, request_id, &request, credential, now)
    }

    /// The owner chose the passkey `credential_id` of the login `item_id`
    /// for the waiting sign-in. `verified` as for
    /// [`Desk::approve_passkey_create`]. If the vault is still in the
    /// unlock `session` and the passkey is one the site takes, what the
    /// page's call returns is sent as the answer.
    pub fn approve_passkey_get(
        &self,
        request_id: &str,
        session: UnlockSession,
        vault: &Vault,
        item_id: &str,
        credential_id: &str,
        verified: bool,
    ) -> Result<(), Refused> {
        self.approve_passkey_get_inner(
            request_id,
            None,
            None,
            None,
            session,
            vault,
            item_id,
            credential_id,
            verified,
        )
    }

    /// As [`Desk::approve_passkey_get`], additionally verifying `ticket`,
    /// `expected_origin`, and `expected_rp_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn approve_passkey_get_bound(
        &self,
        ticket: u64,
        request_id: &str,
        expected_origin: &str,
        expected_rp_id: &str,
        session: UnlockSession,
        vault: &Vault,
        item_id: &str,
        credential_id: &str,
        verified: bool,
    ) -> Result<(), Refused> {
        self.approve_passkey_get_inner(
            request_id,
            Some(ticket),
            Some(expected_origin),
            Some(expected_rp_id),
            session,
            vault,
            item_id,
            credential_id,
            verified,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn approve_passkey_get_inner(
        &self,
        request_id: &str,
        expected_ticket: Option<u64>,
        expected_origin: Option<&str>,
        expected_rp_id: Option<&str>,
        session: UnlockSession,
        vault: &Vault,
        item_id: &str,
        credential_id: &str,
        verified: bool,
    ) -> Result<(), Refused> {
        if vault.unlock_session() != Some(session) {
            return Err(Refused::Locked);
        }
        let now = Instant::now();
        let state = self.state();
        let (request, origin) = self.waiting_passkey(
            &state,
            request_id,
            Ceremony::Get,
            expected_ticket,
            expected_origin,
            now,
        )?;
        let signing = Signing::from_options(&request.options, Some(&origin))
            .map_err(|_| Refused::NotPending)?;
        if expected_rp_id.is_some_and(|rp_id| signing.rp_id != rp_id) {
            return Err(Refused::NotPending);
        }
        if signing.user_verification == UserVerification::Required && !verified {
            return Err(Refused::NotVerified);
        }
        // The vault decides whether the site takes it, whatever the owner
        // was shown.
        let taken = vault
            .passkeys_for(&signing.rp_id, &signing.allowed)
            .map_err(vault_refused)?
            .iter()
            .any(|found| found.item_id == item_id && found.passkey.credential_id == credential_id);
        if !taken {
            return Err(Refused::NotForThisPage);
        }
        let client_data = passkey::client_data(
            passkey::Ceremony::Get,
            &signing.challenge,
            &origin.to_string(),
        );
        let assertion = vault
            .sign_with_passkey(
                item_id,
                credential_id,
                &signing.rp_id,
                &passkey::client_data_hash(&client_data),
                signing.user_verification,
                verified,
                unix_now(),
            )
            .map_err(vault_refused)?;
        let credential = assertion.response_json(&client_data);
        self.send_passkey(state, request_id, &request, credential, now)
    }

    /// Ends the waiting passkey's request with `credential`, as the answer.
    fn send_passkey(
        &self,
        mut state: MutexGuard<'_, State>,
        request_id: &str,
        request: &PasskeyRequest,
        credential: String,
        now: Instant,
    ) -> Result<(), Refused> {
        let pending = state
            .broker
            .take(request_id, now)
            .ok_or(Refused::NotPending)?;
        let reply = Response::PasskeyReply(PasskeyReply {
            request_id: request.request_id.clone(),
            tab_id: request.tab_id,
            origin: request.origin.clone(),
            credential,
        });
        self.answer(state, pending.ticket, reply)
    }

    /// The owner turned the request down. Says whether it was waiting.
    pub fn deny(&self, request_id: &str) -> bool {
        let mut state = self.state();
        let Some(pending) = state.broker.take(request_id, Instant::now()) else {
            return false;
        };
        if let Some((ticket, _, answer)) = state.answer.take() {
            if ticket == pending.ticket {
                let _ = answer.send(Response::refusal(request_id, Refusal::Denied));
            }
        }
        drop(state);
        self.announce();
        true
    }

    /// The owner chose a login for the waiting request. `session` is the
    /// unlock the choices were listed under. If the vault is still in that
    /// unlock and the login is one for the page's origin, its user name and
    /// password are sent as the answer, and the request is over.
    pub fn approve(
        &self,
        request_id: &str,
        item_id: &str,
        session: UnlockSession,
        vault: &Vault,
    ) -> Result<(), Refused> {
        // A lock ends what the owner chose under it, even if the vault has
        // been unlocked again since.
        if vault.unlock_session() != Some(session) {
            return Err(Refused::Locked);
        }
        let now = Instant::now();
        let mut state = self.state();
        let origin = state
            .broker
            .pending(now)
            .filter(|pending| pending.asked.request_id() == request_id)
            .map(|pending| match pending.asked {
                Asked::Login(_) | Asked::Signup(_) => Ok(pending.origin.clone()),
                Asked::Save(_) | Asked::Card(_) | Asked::Identity(_) | Asked::Passkey(..) => {
                    Err(Refused::NotForThisPage)
                }
            })
            .ok_or(Refused::NotPending)??;
        // The vault decides whether the item is a login for this origin,
        // whatever the owner was shown.
        let credentials = vault
            .credentials_for_origin(item_id, &origin)
            .map_err(|error| match error {
                osm_vault_core::Error::Locked => Refused::Locked,
                osm_vault_core::Error::OriginMismatch | osm_vault_core::Error::NotFound => {
                    Refused::NotForThisPage
                }
                other => Refused::Vault(other),
            })?;
        let pending = state
            .broker
            .take(request_id, now)
            .ok_or(Refused::NotPending)?;
        let reply = login_reply(
            &pending.asked,
            credentials.username.clone(),
            credentials.password.clone(),
            false,
        )
        .ok_or(Refused::NotPending)?;
        self.answer(state, pending.ticket, reply)
    }

    /// The owner explicitly chose a login whose stored address does not match
    /// the page's exact origin (e.g., a subdomain or another site), after
    /// seeing the mismatch warning in the desktop app. Only `ItemKind::Login`
    /// items are allowed, and only while the vault remains in `session`.
    pub fn approve_other(
        &self,
        request_id: &str,
        item_id: &str,
        session: UnlockSession,
        vault: &Vault,
    ) -> Result<(), Refused> {
        if vault.unlock_session() != Some(session) {
            return Err(Refused::Locked);
        }
        let now = Instant::now();
        let mut state = self.state();
        let is_login = state
            .broker
            .pending(now)
            .filter(|pending| pending.asked.request_id() == request_id)
            .map(|pending| matches!(pending.asked, Asked::Login(_) | Asked::Signup(_)))
            .ok_or(Refused::NotPending)?;
        if !is_login {
            return Err(Refused::NotForThisPage);
        }
        let found = vault.get(item_id).map_err(|error| match error {
            osm_vault_core::Error::Locked => Refused::Locked,
            osm_vault_core::Error::NotFound => Refused::NotForThisPage,
            other => Refused::Vault(other),
        })?;
        if found.item.kind != ItemKind::Login {
            return Err(Refused::NotForThisPage);
        }
        let pending = state
            .broker
            .take(request_id, now)
            .ok_or(Refused::NotPending)?;
        let reply = login_reply(
            &pending.asked,
            found.item.username.clone(),
            found.item.password.clone(),
            false,
        )
        .ok_or(Refused::NotPending)?;
        self.answer(state, pending.ticket, reply)
    }

    /// The owner created a brand-new login for the waiting page's exact
    /// origin in the desktop app. The login is persisted to `vault` before its
    /// credentials are sent to the page, and only while `vault` remains in
    /// `session`. Returns the newly created item's ID.
    pub fn approve_new_login(
        &self,
        request_id: &str,
        session: UnlockSession,
        vault: &mut Vault,
        title: &str,
        username: &str,
        password: &str,
    ) -> Result<String, Refused> {
        if vault.unlock_session() != Some(session) {
            return Err(Refused::Locked);
        }
        let now = Instant::now();
        let mut state = self.state();
        let origin = state
            .broker
            .pending(now)
            .filter(|pending| pending.asked.request_id() == request_id)
            .map(|pending| match pending.asked {
                Asked::Login(_) | Asked::Signup(_) => Ok(pending.origin.clone()),
                Asked::Save(_) | Asked::Card(_) | Asked::Identity(_) | Asked::Passkey(..) => {
                    Err(Refused::NotForThisPage)
                }
            })
            .ok_or(Refused::NotPending)??;
        let mut item = osm_vault_core::Item::new(title.trim());
        item.username = username.to_owned();
        item.password = password.to_owned();
        item.url = origin.to_string();
        let id = item.id.clone();
        vault.put(item).map_err(|error| match error {
            osm_vault_core::Error::Locked => Refused::Locked,
            other => Refused::Vault(other),
        })?;
        let pending = state
            .broker
            .take(request_id, now)
            .ok_or(Refused::NotPending)?;
        let reply = login_reply(
            &pending.asked,
            username.to_owned(),
            password.to_owned(),
            true,
        )
        .ok_or(Refused::NotPending)?;
        self.answer(state, pending.ticket, reply)?;
        Ok(id)
    }

    /// The owner generated a new strong password for an existing login saved
    /// for the waiting page's exact origin (such as on a change-password
    /// form). Only that login's password is updated (preserving prior versions
    /// in history) before the new password is sent to the page.
    pub fn approve_update_password(
        &self,
        request_id: &str,
        item_id: &str,
        session: UnlockSession,
        vault: &mut Vault,
        password: &str,
    ) -> Result<(), Refused> {
        if vault.unlock_session() != Some(session) {
            return Err(Refused::Locked);
        }
        if password.is_empty() {
            return Err(Refused::NotForThisPage);
        }
        let now = Instant::now();
        let mut state = self.state();
        let origin = state
            .broker
            .pending(now)
            .filter(|pending| pending.asked.request_id() == request_id)
            .map(|pending| match pending.asked {
                Asked::Login(_) | Asked::Signup(_) => Ok(pending.origin.clone()),
                Asked::Save(_) | Asked::Card(_) | Asked::Identity(_) | Asked::Passkey(..) => {
                    Err(Refused::NotForThisPage)
                }
            })
            .ok_or(Refused::NotPending)??;
        let found = vault.get(item_id).map_err(|error| match error {
            osm_vault_core::Error::Locked => Refused::Locked,
            osm_vault_core::Error::NotFound => Refused::NotForThisPage,
            other => Refused::Vault(other),
        })?;
        if found.item.kind != ItemKind::Login
            || found.conflict
            || Origin::of_url(&found.item.url).as_ref() != Some(&origin)
        {
            return Err(Refused::NotForThisPage);
        }
        let username = found.item.username.clone();
        let mut updated = found.item;
        updated.password = password.to_owned();
        vault
            .update(updated, &found.revision)
            .map_err(|error| match error {
                osm_vault_core::Error::Locked => Refused::Locked,
                other => Refused::Vault(other),
            })?;
        let pending = state
            .broker
            .take(request_id, now)
            .ok_or(Refused::NotPending)?;
        let reply = login_reply(&pending.asked, username, password.to_owned(), true)
            .ok_or(Refused::NotPending)?;
        self.answer(state, pending.ticket, reply)
    }

    /// The owner chose to save a captured browser login (`save_request` v3) as
    /// a new login item for the waiting page's exact origin. The password is
    /// read straight from the pending `SaveRequest` inside `Desk` and never
    /// crosses back from the UI. Returns the newly created item's ID.
    pub fn approve_save_new(
        &self,
        request_id: &str,
        session: UnlockSession,
        vault: &mut Vault,
        title: &str,
        username: &str,
    ) -> Result<String, Refused> {
        if vault.unlock_session() != Some(session) {
            return Err(Refused::Locked);
        }
        let now = Instant::now();
        let mut state = self.state();
        let (origin, tab_id, origin_str, password) = state
            .broker
            .pending(now)
            .filter(|pending| pending.asked.request_id() == request_id)
            .map(|pending| match &pending.asked {
                Asked::Save(save) => Ok((
                    pending.origin.clone(),
                    save.tab_id,
                    save.origin.clone(),
                    zeroize::Zeroizing::new(save.password.clone()),
                )),
                Asked::Login(_)
                | Asked::Signup(_)
                | Asked::Card(_)
                | Asked::Identity(_)
                | Asked::Passkey(..) => Err(Refused::NotForThisPage),
            })
            .ok_or(Refused::NotPending)??;
        let title_trimmed = title.trim();
        let effective_title = if title_trimmed.is_empty() {
            origin.host()
        } else {
            title_trimmed
        };
        let mut item = osm_vault_core::Item::new(effective_title);
        item.username = username.trim().to_owned();
        item.password = (*password).clone();
        item.url = origin.to_string();
        let id = item.id.clone();
        vault.put(item).map_err(|error| match error {
            osm_vault_core::Error::Locked => Refused::Locked,
            other => Refused::Vault(other),
        })?;
        let pending = state
            .broker
            .take(request_id, now)
            .ok_or(Refused::NotPending)?;
        let reply = Response::SaveReply(SaveReply {
            request_id: request_id.to_owned(),
            tab_id,
            origin: origin_str,
            updated: false,
        });
        self.answer(state, pending.ticket, reply)?;
        Ok(id)
    }

    /// The owner chose to update an existing login for the waiting page's
    /// exact origin with the captured password from a `save_request` v3.
    /// Prior passwords remain in item history.
    pub fn approve_save_update(
        &self,
        request_id: &str,
        item_id: &str,
        session: UnlockSession,
        vault: &mut Vault,
    ) -> Result<(), Refused> {
        if vault.unlock_session() != Some(session) {
            return Err(Refused::Locked);
        }
        let now = Instant::now();
        let mut state = self.state();
        let (origin, tab_id, origin_str, password) = state
            .broker
            .pending(now)
            .filter(|pending| pending.asked.request_id() == request_id)
            .map(|pending| match &pending.asked {
                Asked::Save(save) => Ok((
                    pending.origin.clone(),
                    save.tab_id,
                    save.origin.clone(),
                    zeroize::Zeroizing::new(save.password.clone()),
                )),
                Asked::Login(_)
                | Asked::Signup(_)
                | Asked::Card(_)
                | Asked::Identity(_)
                | Asked::Passkey(..) => Err(Refused::NotForThisPage),
            })
            .ok_or(Refused::NotPending)??;
        let found = vault.get(item_id).map_err(|error| match error {
            osm_vault_core::Error::Locked => Refused::Locked,
            osm_vault_core::Error::NotFound => Refused::NotForThisPage,
            other => Refused::Vault(other),
        })?;
        if found.item.kind != ItemKind::Login
            || found.conflict
            || Origin::of_url(&found.item.url).as_ref() != Some(&origin)
        {
            return Err(Refused::NotForThisPage);
        }
        let mut updated = found.item;
        updated.password = (*password).clone();
        vault
            .update(updated, &found.revision)
            .map_err(|error| match error {
                osm_vault_core::Error::Locked => Refused::Locked,
                other => Refused::Vault(other),
            })?;
        let pending = state
            .broker
            .take(request_id, now)
            .ok_or(Refused::NotPending)?;
        let reply = Response::SaveReply(SaveReply {
            request_id: request_id.to_owned(),
            tab_id,
            origin: origin_str,
            updated: true,
        });
        self.answer(state, pending.ticket, reply)
    }

    /// The owner chose a card for the waiting card's request, under
    /// `session`. If the vault is still in that unlock and the item is a
    /// card no two devices changed at once, its fields go as the answer:
    /// only those some document of the request asks for. The request is
    /// then over.
    pub fn approve_card(
        &self,
        request_id: &str,
        item_id: &str,
        session: UnlockSession,
        vault: &Vault,
    ) -> Result<(), Refused> {
        if vault.unlock_session() != Some(session) {
            return Err(Refused::Locked);
        }
        let now = Instant::now();
        let mut state = self.state();
        let asks = state
            .broker
            .pending(now)
            .filter(|pending| pending.asked.request_id() == request_id)
            .map(|pending| match &pending.asked {
                Asked::Card(request) => Ok(move |field| request.asks(field)),
                Asked::Login(_)
                | Asked::Signup(_)
                | Asked::Save(_)
                | Asked::Identity(_)
                | Asked::Passkey(..) => Err(Refused::NotForThisPage),
            })
            .ok_or(Refused::NotPending)??;
        let found = vault.get(item_id).map_err(|error| match error {
            osm_vault_core::Error::Locked => Refused::Locked,
            osm_vault_core::Error::NotFound => Refused::NotForThisPage,
            other => Refused::Vault(other),
        })?;
        if found.item.kind != ItemKind::Card || found.conflict {
            return Err(Refused::NotForThisPage);
        }
        let field = |name: &str, wanted: bool| {
            wanted
                .then(|| found.item.custom_fields.get(name).cloned())
                .flatten()
                .unwrap_or_default()
        };
        let month = asks(CardField::ExpiryMonth) || asks(CardField::Expiry);
        let year = asks(CardField::ExpiryYear) || asks(CardField::Expiry);
        let mut number = field(card::NUMBER, asks(CardField::Number));
        let card = CardValues {
            cardholder: field(card::CARDHOLDER, asks(CardField::Cardholder)),
            number: number.chars().filter(char::is_ascii_digit).collect(),
            expiry_month: field(card::EXPIRY_MONTH, month),
            expiry_year: field(card::EXPIRY_YEAR, year),
            security_code: field(card::SECURITY_CODE, asks(CardField::SecurityCode)),
        };
        zeroize::Zeroize::zeroize(&mut number);
        let pending = state
            .broker
            .take(request_id, now)
            .ok_or(Refused::NotPending)?;
        let Asked::Card(request) = &pending.asked else {
            return Err(Refused::NotPending);
        };
        let reply = Response::CardReply(CardReply {
            request_id: request.request_id.clone(),
            tab_id: request.tab_id,
            top_origin: request.top_origin.clone(),
            frames: request.frames.clone(),
            card,
        });
        self.answer(state, pending.ticket, reply)
    }

    /// The owner chose an identity for the waiting identity request, under
    /// `session`. Only the non-secret contact and address fields requested by
    /// the page are released; government ID numbers (SSN, passport, license)
    /// are never sent.
    pub fn approve_identity(
        &self,
        request_id: &str,
        item_id: &str,
        session: UnlockSession,
        vault: &Vault,
    ) -> Result<(), Refused> {
        if vault.unlock_session() != Some(session) {
            return Err(Refused::Locked);
        }
        let now = Instant::now();
        let mut state = self.state();
        let asks = state
            .broker
            .pending(now)
            .filter(|pending| pending.asked.request_id() == request_id)
            .map(|pending| match &pending.asked {
                Asked::Identity(request) => Ok(move |field| request.asks(field)),
                Asked::Login(_)
                | Asked::Signup(_)
                | Asked::Save(_)
                | Asked::Card(_)
                | Asked::Passkey(..) => Err(Refused::NotForThisPage),
            })
            .ok_or(Refused::NotPending)??;
        let found = vault.get(item_id).map_err(|error| match error {
            osm_vault_core::Error::Locked => Refused::Locked,
            osm_vault_core::Error::NotFound => Refused::NotForThisPage,
            other => Refused::Vault(other),
        })?;
        if found.item.kind != ItemKind::Identity || found.conflict {
            return Err(Refused::NotForThisPage);
        }
        let field = |name: &str, wanted: bool| {
            wanted
                .then(|| found.item.custom_fields.get(name).cloned())
                .flatten()
                .unwrap_or_default()
        };
        let values = IdentityValues {
            full_name: asks(IdentityField::FullName)
                .then(|| identity::full_name(&found.item))
                .flatten()
                .unwrap_or_default(),
            title_prefix: field(identity::TITLE, asks(IdentityField::TitlePrefix)),
            first_name: field(identity::FIRST_NAME, asks(IdentityField::FirstName)),
            middle_name: field(identity::MIDDLE_NAME, asks(IdentityField::MiddleName)),
            last_name: field(identity::LAST_NAME, asks(IdentityField::LastName)),
            company: field(identity::COMPANY, asks(IdentityField::Company)),
            email: field(identity::EMAIL, asks(IdentityField::Email)),
            phone: field(identity::PHONE, asks(IdentityField::Phone)),
            address1: field(identity::ADDRESS_1, asks(IdentityField::Address1)),
            address2: field(identity::ADDRESS_2, asks(IdentityField::Address2)),
            address3: field(identity::ADDRESS_3, asks(IdentityField::Address3)),
            city: field(identity::CITY, asks(IdentityField::City)),
            state: field(identity::STATE, asks(IdentityField::State)),
            postal_code: field(identity::POSTAL_CODE, asks(IdentityField::PostalCode)),
            country: field(identity::COUNTRY, asks(IdentityField::Country)),
        };
        let pending = state
            .broker
            .take(request_id, now)
            .ok_or(Refused::NotPending)?;
        let Asked::Identity(request) = &pending.asked else {
            return Err(Refused::NotPending);
        };
        let reply = Response::IdentityReply(Box::new(IdentityReply {
            request_id: request.request_id.clone(),
            tab_id: request.tab_id,
            frame_id: request.frame_id,
            document_id: request.document_id.clone(),
            origin: request.origin.clone(),
            fields: request.fields.clone(),
            identity: values,
        }));
        self.answer(state, pending.ticket, reply)
    }

    /// Sends the owner's decision to the connection that brought request
    /// `ticket`. Sent while the state is held, so that a connection ending
    /// its request at this instant either finds the answer or prevents it.
    fn answer(
        &self,
        mut state: MutexGuard<'_, State>,
        ticket: u64,
        reply: Response,
    ) -> Result<(), Refused> {
        let sent = match state.answer.take() {
            // If the connection is gone the reply is dropped here, unsent.
            Some((waiting, _, answer)) if waiting == ticket => answer.send(reply).is_ok(),
            _ => false,
        };
        drop(state);
        self.announce();
        sent.then_some(()).ok_or(Refused::NotPending)
    }

    /// Takes a request from a connection. Returns the ticket that names it,
    /// when its time is up, and where its answer will arrive.
    pub(crate) fn submit(
        &self,
        caller: Caller,
        browser_label: Option<String>,
        asked: Asked,
    ) -> Result<(u64, Instant, oneshot::Receiver<Response>), Failure> {
        let request_id = asked.request_id().to_owned();
        if !caller.is_allowed() {
            return Err(Failure::new(&request_id, Refusal::ExtensionNotAllowed));
        }
        if matches!(asked, Asked::Save(_)) && !self.accept_save.load(Ordering::Relaxed) {
            return Err(Failure::new(&request_id, Refusal::UnsupportedMessage));
        }
        let origin = match asked.check() {
            Ok(origin) => origin,
            Err(Refusal::InvalidMessage) => return Err(Failure::unnamed(Refusal::InvalidMessage)),
            Err(code) => return Err(Failure::new(&request_id, code)),
        };
        let now = Instant::now();
        // Enforce replay and busy checks before consulting the vault so an
        // untrusted caller cannot probe passkey presence without a fresh,
        // allowed, non-busy request.
        let discoverable_rp_id = {
            let mut state = self.state();
            if state.broker.has_seen(&request_id) {
                return Err(Failure::new(&request_id, Refusal::Replayed));
            }
            if asked.started_by_page() && state.broker.pending(now).is_some() {
                return Err(Failure::new(&request_id, Refusal::Busy));
            }
            // Only discoverable sign-ins (empty `allowCredentials`) may
            // short-circuit to the browser. Never pass `allowCredentials` to
            // `holds`, preventing batch credential-ID membership probing.
            asked
                .sign_in()
                .filter(|signing| signing.allowed.is_empty())
                .map(|signing| {
                    let origin_str = origin.to_string();
                    let rp_key = format!("rp:{}", signing.rp_id);
                    let limited = state.is_no_passkey_limited(&origin_str, now)
                        || state.is_no_passkey_limited(&rp_key, now);
                    if limited {
                        state.broker.remember(&request_id);
                    }
                    (signing.rp_id, origin_str, rp_key, limited)
                })
        };
        if let Some((rp_id, origin_str, rp_key, limited)) = discoverable_rp_id {
            if limited {
                return Err(Failure::new(&request_id, Refusal::NoPasskey));
            }
            let holds_none = {
                let holds = self
                    .holds
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                holds
                    .as_ref()
                    .is_some_and(|holds| holds(&rp_id, &[]) == Some(false))
            };
            if holds_none {
                let mut state = self.state();
                let recorded_at = Instant::now();
                state.record_no_passkey(&origin_str, recorded_at);
                state.record_no_passkey(&rp_key, recorded_at);
                state.broker.remember(&request_id);
                return Err(Failure::new(&request_id, Refusal::NoPasskey));
            }
        }
        let now = Instant::now();
        let mut state = self.state();
        // Re-check replay under the lock before preempting a pending page
        // request so a racing duplicate ID cannot evict an honest request.
        if state.broker.has_seen(&request_id) {
            return Err(Failure::new(&request_id, Refusal::Replayed));
        }
        // A fill the owner starts takes the place of a request a page
        // started, which the page's browser then answers itself.
        let from_page = state
            .broker
            .pending(now)
            .filter(|pending| pending.asked.started_by_page() && !asked.started_by_page())
            .map(|pending| pending.ticket);
        if let Some(ticket) = from_page {
            state.broker.withdraw(ticket);
            if let Some((waiting, page, answer)) = state.answer.take() {
                if waiting == ticket {
                    let _ = answer.send(Response::refusal(&page, Refusal::Busy));
                } else {
                    state.answer = Some((waiting, page, answer));
                }
            }
        }
        let (ticket, deadline) =
            match state
                .broker
                .submit_with_label(caller, browser_label, asked, now)
            {
                Ok(pending) => (pending.ticket, pending.deadline),
                Err(code) => {
                    drop(state);
                    if from_page.is_some() {
                        self.announce();
                    }
                    // An ID that is not a plain one is not repeated back.
                    return Err(match code {
                        Refusal::InvalidMessage => Failure::unnamed(Refusal::InvalidMessage),
                        code => Failure::new(&request_id, code),
                    });
                }
            };
        let (answer, answered) = oneshot::channel();
        // A request whose time ran out just now may not have been told yet.
        if let Some((_, expired, answer)) = state.answer.replace((ticket, request_id, answer)) {
            let _ = answer.send(Response::refusal(&expired, Refusal::Expired));
        }
        drop(state);
        self.announce();
        Ok((ticket, deadline, answered))
    }

    /// Ends a request without a decision: its connection closed or its time
    /// ran out.
    pub(crate) fn withdraw(&self, ticket: u64) {
        let mut state = self.state();
        let waiting = state.broker.withdraw(ticket);
        if state
            .answer
            .as_ref()
            .is_some_and(|(waiting, _, _)| *waiting == ticket)
        {
            state.answer = None;
        }
        drop(state);
        if waiting {
            self.announce();
        }
    }
}

/// What a passkey's request asks, read from the site's options; with the
/// vault's passkeys or logins for it while `vault` is unlocked.
fn passkey_choices(
    ceremony: Ceremony,
    request: &PasskeyRequest,
    origin: &Origin,
    vault: Option<&Vault>,
) -> osm_vault_core::Result<Option<PasskeyChoices>> {
    Ok(match ceremony {
        Ceremony::Create => {
            let Ok(asked) = Registering::from_options(&request.options, Some(origin)) else {
                return Ok(None);
            };
            let logins = match vault {
                Some(vault) => vault.logins_for_site(&asked.rp_id)?,
                None => Vec::new(),
            };
            Some(PasskeyChoices {
                ceremony,
                verification: asked.user_verification,
                rp_name: asked.rp_name.clone(),
                user_name: asked.user_name.clone(),
                user_display_name: asked.user_display_name.clone(),
                rp_id: asked.rp_id.clone(),
                passkeys: Vec::new(),
                logins,
            })
        }
        Ceremony::Get => {
            let Ok(asked) = Signing::from_options(&request.options, Some(origin)) else {
                return Ok(None);
            };
            let passkeys = match vault {
                Some(vault) => vault.passkeys_for(&asked.rp_id, &asked.allowed)?,
                None => Vec::new(),
            };
            Some(PasskeyChoices {
                ceremony,
                verification: asked.user_verification,
                rp_id: asked.rp_id,
                rp_name: String::new(),
                user_name: String::new(),
                user_display_name: String::new(),
                passkeys,
                logins: Vec::new(),
            })
        }
    })
}

/// A vault's refusal, as the owner's choice is refused.
fn vault_refused(error: osm_vault_core::Error) -> Refused {
    match error {
        osm_vault_core::Error::Locked => Refused::Locked,
        osm_vault_core::Error::UserVerificationRequired => Refused::NotVerified,
        osm_vault_core::Error::NotFound
        | osm_vault_core::Error::OriginMismatch
        | osm_vault_core::Error::Unresolved => Refused::NotForThisPage,
        other => Refused::Vault(other),
    }
}

/// Builds the reply for a waiting login or sign-up request. When `new_password`
/// is true on a sign-up request, returns `SignupReply` so the extension fills
/// the form's new-password fields (and confirmation); otherwise returns
/// `FillReply` (targeting the standard/current-password field).
fn login_reply(
    asked: &Asked,
    username: String,
    password: String,
    new_password: bool,
) -> Option<Response> {
    match asked {
        Asked::Login(request) => Some(Response::FillReply(FillReply {
            request_id: request.request_id.clone(),
            tab_id: request.tab_id,
            frame_id: request.frame_id,
            document_id: request.document_id.clone(),
            origin: request.origin.clone(),
            username,
            password,
        })),
        Asked::Signup(request) if new_password => Some(Response::SignupReply(SignupReply {
            request_id: request.request_id.clone(),
            tab_id: request.tab_id,
            frame_id: request.frame_id,
            document_id: request.document_id.clone(),
            origin: request.origin.clone(),
            username,
            password,
        })),
        Asked::Signup(request) => Some(Response::FillReply(FillReply {
            request_id: request.request_id.clone(),
            tab_id: request.tab_id,
            frame_id: request.frame_id,
            document_id: request.document_id.clone(),
            origin: request.origin.clone(),
            username,
            password,
        })),
        Asked::Save(_) | Asked::Card(_) | Asked::Identity(_) | Asked::Passkey(..) => None,
    }
}

/// The time, in seconds since 1970, for a passkey's date and counter.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}
