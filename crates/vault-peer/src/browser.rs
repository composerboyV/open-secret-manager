// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Track 1 remote browser pairing and fill transport (`b'B'` channel).
//!
//! Paired thin browser extensions are stored in their own SQLite database
//! (`browsers.sqlite3`) and authenticated by their own TLS `PinPolicy`,
//! completely isolated from `peers.sqlite3` and the vault's Raft membership
//! control plane (`ControlNode`). A paired browser is never a vault member and
//! never receives epoch keys or revision history.

use std::{
    collections::HashMap,
    future::Future,
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use osm_peer_tls::{
    browser_pair_sas_code, is_valid_browser_label, is_valid_relay_ws_url, BrowserKind,
    BrowserLinkCode, BrowserPairChallenge, BrowserPairDecision, BrowserPairHello,
    BROWSER_PAIR_VERSION, MAX_BROWSER_LINK_TTL_SECS, MAX_BROWSER_PAIR_FRAME_BYTES,
};
use rusqlite::{params, Connection, TransactionBehavior};
use tokio::{
    io::AsyncWriteExt,
    net::TcpStream,
    sync::{mpsc, Mutex as AsyncMutex, Semaphore},
    task::JoinSet,
};
use tokio_rustls::{server::TlsStream, TlsAcceptor};
use zeroize::Zeroizing;

use crate::{
    peers::{pin_of, restrict_permissions},
    transport::{
        handshake_error, read_frame_within, server_config, with_timeout, write_frame, ClientPolicy,
        PinPolicy, HANDSHAKE_TIMEOUT,
    },
    Error, MemberEndpoint, RelayCode, Result,
};

/// File format version for `browsers.sqlite3`.
const BROWSER_STORE_VERSION: u32 = 1;
/// Maximum simultaneously paired thin browser extensions per device.
pub const MAX_PAIRED_BROWSERS: usize = 16;
/// Concurrent pre-auth browser pairing handshakes accepted while a link code is open.
const MAX_BROWSER_PAIR_IN_FLIGHT: usize = 4;
/// Maximum SAS challenges emitted by a single browser link code.
const MAX_BROWSER_PAIR_CHALLENGES: usize = 8;
/// Concurrent pre-auth and active paired browser fill streams (`b'B' || 0x16`).
const MAX_BROWSER_FILL_PREAUTH: usize = 8;
const MAX_BROWSER_FILL_ACTIVE: usize = 8;

/// A thin browser extension paired with this device for remote fill approvals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedBrowser {
    /// SHA-256 of the browser's self-signed Ed25519 TLS certificate.
    pub transport_pin: [u8; 32],
    /// Owner-visible name (e.g. `"Work Chrome"`).
    pub label: String,
    pub browser_kind: BrowserKind,
    /// Unix timestamp (seconds) when the owner confirmed pairing.
    pub paired_at: u64,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn same_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

/// Persistent SQLite store (`browsers.sqlite3`) holding paired thin browsers,
/// physically isolated from `peers.sqlite3` and `control.sqlite3`.
pub struct BrowserPeerStore {
    connection: Connection,
}

impl BrowserPeerStore {
    /// Opens or creates `browsers.sqlite3` with owner-only (`0o600`) permissions.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let connection = Connection::open(path)?;
        restrict_permissions(path)?;
        Self::from_connection(connection)
    }

    /// Opens an in-memory browser peer store for tests.
    pub fn open_in_memory() -> Result<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(mut connection: Connection) -> Result<Self> {
        let found = osm_vault_sync::check_store_version(&connection, BROWSER_STORE_VERSION)?;
        connection.execute_batch(
            "PRAGMA secure_delete = ON;
             PRAGMA journal_mode = DELETE;
             PRAGMA synchronous = FULL;",
        )?;
        {
            let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let found = osm_vault_sync::check_store_version(&tx, BROWSER_STORE_VERSION)?.max(found);
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS paired_browsers (
                     transport_pin BLOB PRIMARY KEY CHECK(length(transport_pin) = 32),
                     label TEXT NOT NULL CHECK(length(label) BETWEEN 1 AND 64),
                     browser_kind TEXT NOT NULL CHECK(browser_kind IN ('chromium', 'firefox')),
                     paired_at INTEGER NOT NULL
                 ) STRICT;",
            )?;
            if found < BROWSER_STORE_VERSION {
                osm_vault_sync::set_store_version(&tx, BROWSER_STORE_VERSION)?;
            }
            tx.commit()?;
        }
        Ok(Self { connection })
    }

    pub fn list(&self) -> Result<Vec<PairedBrowser>> {
        let mut stmt = self.connection.prepare(
            "SELECT transport_pin, label, browser_kind, paired_at
             FROM paired_browsers
             ORDER BY paired_at ASC, label ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let pin_vec: Vec<u8> = row.get(0)?;
            let label: String = row.get(1)?;
            let kind_str: String = row.get(2)?;
            let paired_at: i64 = row.get(3)?;
            Ok((pin_vec, label, kind_str, paired_at))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (pin_vec, label, kind_str, paired_at) = row?;
            let transport_pin: [u8; 32] = pin_vec
                .try_into()
                .map_err(|_| Error::Transport("corrupt browser pin in store"))?;
            let browser_kind = BrowserKind::parse(&kind_str)
                .ok_or(Error::Transport("corrupt browser kind in store"))?;
            out.push(PairedBrowser {
                transport_pin,
                label,
                browser_kind,
                paired_at: paired_at.max(0) as u64,
            });
        }
        Ok(out)
    }

    pub fn add(&mut self, browser: &PairedBrowser) -> Result<()> {
        if !is_valid_browser_label(&browser.label) {
            return Err(Error::ProtocolViolation);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM paired_browsers WHERE transport_pin = ?1)",
            params![browser.transport_pin.as_slice()],
            |row| row.get(0),
        )?;
        if !existing {
            let count: i64 =
                tx.query_row("SELECT COUNT(*) FROM paired_browsers", [], |row| row.get(0))?;
            if count as usize >= MAX_PAIRED_BROWSERS {
                return Err(Error::Transport("too many paired browsers"));
            }
        }
        tx.execute(
            "INSERT INTO paired_browsers (transport_pin, label, browser_kind, paired_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(transport_pin) DO UPDATE SET
               label = excluded.label,
               browser_kind = excluded.browser_kind,
               paired_at = excluded.paired_at",
            params![
                browser.transport_pin.as_slice(),
                browser.label,
                browser.browser_kind.as_str(),
                browser.paired_at as i64,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn remove(&mut self, transport_pin: &[u8; 32]) -> Result<bool> {
        let deleted = self.connection.execute(
            "DELETE FROM paired_browsers WHERE transport_pin = ?1",
            params![transport_pin.as_slice()],
        )?;
        Ok(deleted > 0)
    }
}

#[derive(Debug)]
struct BrowserPinPolicy {
    live: Arc<RwLock<HashMap<[u8; 32], PairedBrowser>>>,
}

impl PinPolicy for BrowserPinPolicy {
    fn accepts(&self, pin: &[u8; 32]) -> bool {
        self.live
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(pin)
    }
}

/// Thread-safe handle combining [`BrowserPeerStore`] durability with a live
/// in-memory pin map evaluated directly by the `b'B'` TLS 1.3 acceptor.
#[derive(Clone)]
pub struct BrowserRegistry {
    store: Arc<Mutex<BrowserPeerStore>>,
    live: Arc<RwLock<HashMap<[u8; 32], PairedBrowser>>>,
}

impl BrowserRegistry {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_store(BrowserPeerStore::open(path)?)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::from_store(BrowserPeerStore::open_in_memory()?)
    }

    fn from_store(store: BrowserPeerStore) -> Result<Self> {
        let initial: HashMap<[u8; 32], PairedBrowser> = store
            .list()?
            .into_iter()
            .map(|b| (b.transport_pin, b))
            .collect();
        Ok(Self {
            store: Arc::new(Mutex::new(store)),
            live: Arc::new(RwLock::new(initial)),
        })
    }

    pub fn list(&self) -> Vec<PairedBrowser> {
        let mut items: Vec<PairedBrowser> = self
            .live
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect();
        items.sort_by(|a, b| a.paired_at.cmp(&b.paired_at).then(a.label.cmp(&b.label)));
        items
    }

    pub fn get(&self, pin: &[u8; 32]) -> Option<PairedBrowser> {
        self.live
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(pin)
            .cloned()
    }

    /// Persists `browser` to SQLite first, then activates its pin immediately.
    pub fn add(&self, browser: PairedBrowser) -> Result<()> {
        let mut store = self
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        store.add(&browser)?;
        self.live
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(browser.transport_pin, browser);
        Ok(())
    }

    /// Removes `transport_pin` from SQLite and immediately revokes TLS access.
    pub fn remove(&self, transport_pin: &[u8; 32]) -> Result<bool> {
        let mut store = self
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let removed = store.remove(transport_pin)?;
        self.live
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(transport_pin);
        Ok(removed)
    }

    fn pin_policy(&self) -> Arc<dyn PinPolicy> {
        Arc::new(BrowserPinPolicy {
            live: self.live.clone(),
        })
    }
}

/// Active Track 1 browser pairing window on a device (`b'B' || b'P'`).
///
/// Dropping the listener immediately unregisters its sink from the
/// [`MemberEndpoint`], so subsequent `b'B' || b'P'` connections are dropped
/// before TLS starts.
pub struct BrowserPairingListener {
    endpoint: MemberEndpoint,
    sink: mpsc::Sender<TcpStream>,
    incoming: AsyncMutex<mpsc::Receiver<TcpStream>>,
    in_flight: AsyncMutex<JoinSet<Result<IncomingBrowserPair>>>,
    acceptor: TlsAcceptor,
    device_pin: [u8; 32],
    device_label: String,
    pair_token: Zeroizing<[u8; 32]>,
    expires_at: u64,
    link_code: Zeroizing<String>,
    challenges_issued: Arc<AtomicUsize>,
}

impl Drop for BrowserPairingListener {
    fn drop(&mut self) {
        self.endpoint.clear_browser_pairing_sink(&self.sink);
    }
}

/// A browser extension waiting for the owner to compare the 6-digit SAS code
/// and confirm pairing on this device.
pub struct IncomingBrowserPair {
    browser_pin: [u8; 32],
    browser_kind: BrowserKind,
    label: String,
    sas: String,
    expires_at: u64,
    stream: TlsStream<TcpStream>,
}

impl BrowserPairingListener {
    /// Opens a 5-minute pairing window on `endpoint` using the device's
    /// configured relay and `relay_ws_url`.
    pub fn start(
        endpoint: &MemberEndpoint,
        relay_code: &RelayCode,
        relay_ws_url: &str,
        device_label: &str,
    ) -> Result<Self> {
        if !is_valid_relay_ws_url(relay_ws_url) || !is_valid_browser_label(device_label) {
            return Err(Error::ProtocolViolation);
        }
        let identity = endpoint.transport_identity();
        let device_pin = identity.pin();
        let mut pair_token = Zeroizing::new([0u8; 32]);
        getrandom::fill(pair_token.as_mut()).map_err(|_| Error::Transport("no randomness"))?;
        let expires_at = now_unix().saturating_add(MAX_BROWSER_LINK_TTL_SECS);
        let code = BrowserLinkCode::new(
            device_pin,
            *pair_token,
            relay_ws_url.to_owned(),
            relay_code.pin(),
            *relay_code.token(),
            expires_at,
        )
        .map_err(|_| Error::ProtocolViolation)?;
        let link_code = code.encode().map_err(|_| Error::ProtocolViolation)?;
        let acceptor = TlsAcceptor::from(server_config(&identity, ClientPolicy::AnyForPairing)?);
        let (sink, incoming) = mpsc::channel(8);
        endpoint.set_browser_pairing_sink(Some(sink.clone()));
        Ok(Self {
            endpoint: endpoint.clone(),
            sink,
            incoming: AsyncMutex::new(incoming),
            in_flight: AsyncMutex::new(JoinSet::new()),
            acceptor,
            device_pin,
            device_label: device_label.to_owned(),
            pair_token,
            expires_at,
            link_code,
            challenges_issued: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// The `OSM-BROWSER1-...` link code to display or copy to the browser.
    pub fn link_code(&self) -> &str {
        &self.link_code
    }

    /// Unix timestamp (seconds) when this pairing window expires.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Waits for a valid browser extension carrying this window's `pair_token`
    /// and returns it with the 6-digit SAS code for owner confirmation.
    pub async fn next_request(&self) -> Result<IncomingBrowserPair> {
        let mut incoming = self.incoming.lock().await;
        let mut in_flight = self.in_flight.lock().await;
        loop {
            let now = now_unix();
            if now >= self.expires_at {
                in_flight.abort_all();
                return Err(Error::Timeout);
            }
            let remaining = Duration::from_secs(self.expires_at - now);
            let deadline = tokio::time::Instant::now() + remaining;

            let can_accept = in_flight.len() < MAX_BROWSER_PAIR_IN_FLIGHT;
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {
                    in_flight.abort_all();
                    return Err(Error::Timeout);
                }
                maybe_tcp = incoming.recv(), if can_accept => {
                    let Some(tcp) = maybe_tcp else {
                        return Err(Error::ConnectionClosed);
                    };
                    let acceptor = self.acceptor.clone();
                    let device_pin = self.device_pin;
                    let device_label = self.device_label.clone();
                    let pair_token = self.pair_token.clone();
                    let expires_at = self.expires_at;
                    let challenges = self.challenges_issued.clone();
                    in_flight.spawn(async move {
                        accept_browser_pair(
                            tcp,
                            acceptor,
                            device_pin,
                            device_label,
                            pair_token,
                            expires_at,
                            challenges,
                        )
                        .await
                    });
                }
                Some(joined) = in_flight.join_next(), if !in_flight.is_empty() => {
                    if let Ok(Ok(pair)) = joined {
                        return Ok(pair);
                    }
                    // Invalid tokens, malformed frames, or timed-out probes
                    // are quietly discarded while waiting for the real browser.
                }
            }
        }
    }
}

async fn accept_browser_pair(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    device_pin: [u8; 32],
    device_label: String,
    pair_token: Zeroizing<[u8; 32]>,
    expires_at: u64,
    challenges_issued: Arc<AtomicUsize>,
) -> Result<IncomingBrowserPair> {
    let mut stream = with_timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await?
        .map_err(handshake_error)?;
    let browser_pin = pin_of(
        stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or(Error::Handshake)?,
    );
    let hello: BrowserPairHello = with_timeout(
        HANDSHAKE_TIMEOUT,
        read_frame_within(&mut stream, MAX_BROWSER_PAIR_FRAME_BYTES),
    )
    .await??;
    if hello.version != BROWSER_PAIR_VERSION
        || !is_valid_browser_label(&hello.label)
        || now_unix() >= expires_at
        || !same_32(&hello.pair_token, &pair_token)
    {
        let _ = stream.shutdown().await;
        return Err(Error::NotConfirmed);
    }
    if challenges_issued.fetch_add(1, Ordering::SeqCst) >= MAX_BROWSER_PAIR_CHALLENGES {
        let _ = stream.shutdown().await;
        return Err(Error::NotConfirmed);
    }
    let mut device_nonce = [0u8; 32];
    getrandom::fill(&mut device_nonce).map_err(|_| Error::Transport("no randomness"))?;
    let challenge = BrowserPairChallenge {
        version: BROWSER_PAIR_VERSION,
        device_nonce,
        device_label,
    };
    with_timeout(HANDSHAKE_TIMEOUT, write_frame(&mut stream, &challenge)).await??;
    let _ = with_timeout(HANDSHAKE_TIMEOUT, stream.flush()).await;
    let sas = browser_pair_sas_code(
        &device_pin,
        &browser_pin,
        &pair_token,
        &device_nonce,
        &hello.browser_nonce,
    );
    Ok(IncomingBrowserPair {
        browser_pin,
        browser_kind: hello.browser_kind,
        label: hello.label.clone(),
        sas,
        expires_at,
        stream,
    })
}

impl IncomingBrowserPair {
    pub fn browser_pin(&self) -> [u8; 32] {
        self.browser_pin
    }

    pub fn browser_kind(&self) -> BrowserKind {
        self.browser_kind
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    /// 6-digit SAS code the owner compares against the browser extension.
    pub fn sas(&self) -> &str {
        &self.sas
    }

    /// Records the browser in `registry` (`browsers.sqlite3`) and notifies the
    /// browser that pairing succeeded.
    pub async fn approve(mut self, registry: &BrowserRegistry) -> Result<PairedBrowser> {
        let now = now_unix();
        if now >= self.expires_at {
            let _ = self.decline().await;
            return Err(Error::Timeout);
        }
        let paired = PairedBrowser {
            transport_pin: self.browser_pin,
            label: self.label.clone(),
            browser_kind: self.browser_kind,
            paired_at: now,
        };
        registry.add(paired.clone())?;
        with_timeout(
            HANDSHAKE_TIMEOUT,
            write_frame(&mut self.stream, &BrowserPairDecision::Approved),
        )
        .await??;
        let _ = with_timeout(Duration::from_secs(2), self.stream.shutdown()).await;
        Ok(paired)
    }

    /// Rejects the pairing attempt and notifies the browser cleanly.
    pub async fn decline(mut self) -> Result<()> {
        let _ = with_timeout(
            HANDSHAKE_TIMEOUT,
            write_frame(&mut self.stream, &BrowserPairDecision::Declined),
        )
        .await;
        let _ = with_timeout(Duration::from_secs(2), self.stream.shutdown()).await;
        Ok(())
    }
}

struct BrowserFillSinkGuard {
    endpoint: MemberEndpoint,
    sink: mpsc::Sender<TcpStream>,
}

impl Drop for BrowserFillSinkGuard {
    fn drop(&mut self) {
        self.endpoint.clear_browser_fill_sink(&self.sink);
    }
}

/// Serves paired Track 1 browser fill connections arriving on `b'B' || 0x16`
/// through `endpoint`'s relay, strictly pinned to `registry` (`browsers.sqlite3`).
///
/// Runs until the task is dropped or cancelled; dropping cleanly unregisters
/// the `b'B'` fill sink on `endpoint`.
pub async fn serve_browser_fills<F, Fut>(
    endpoint: MemberEndpoint,
    registry: BrowserRegistry,
    handler: F,
) -> Result<()>
where
    F: Fn(TlsStream<TcpStream>, PairedBrowser) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let identity = endpoint.transport_identity();
    let acceptor = TlsAcceptor::from(server_config(
        &identity,
        ClientPolicy::Members(registry.pin_policy()),
    )?);
    let (sink, mut incoming) = mpsc::channel::<TcpStream>(16);
    endpoint.set_browser_fill_sink(Some(sink.clone()));
    let _guard = BrowserFillSinkGuard {
        endpoint: endpoint.clone(),
        sink,
    };
    let handler = Arc::new(handler);
    let preauth = Arc::new(Semaphore::new(MAX_BROWSER_FILL_PREAUTH));
    let active = Arc::new(Semaphore::new(MAX_BROWSER_FILL_ACTIVE));
    let mut connections = JoinSet::new();

    while let Some(tcp) = incoming.recv().await {
        while connections.try_join_next().is_some() {}
        let Ok(preauth_permit) = preauth.clone().try_acquire_owned() else {
            continue;
        };
        let acceptor = acceptor.clone();
        let registry = registry.clone();
        let handler = handler.clone();
        let active = active.clone();
        connections.spawn(async move {
            let accepted = with_timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await;
            drop(preauth_permit);
            let Ok(Ok(stream)) = accepted else {
                return;
            };
            let Some(cert) = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first())
            else {
                return;
            };
            let browser_pin = pin_of(cert);
            // Re-check registry in case the browser was revoked mid-handshake.
            let Some(paired) = registry.get(&browser_pin) else {
                return;
            };
            let Ok(_active_permit) = active.try_acquire_owned() else {
                return;
            };
            handler(stream, paired).await;
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_peer_store_persists_enforces_cap_and_revokes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("browsers.sqlite3");
        let reg = BrowserRegistry::open(&path).unwrap();
        assert!(reg.list().is_empty());

        let policy = reg.pin_policy();
        let pin = [0x42; 32];
        assert!(!policy.accepts(&pin));

        let browser = PairedBrowser {
            transport_pin: pin,
            label: "Work Chrome".to_owned(),
            browser_kind: BrowserKind::Chromium,
            paired_at: 1_765_000_000,
        };
        reg.add(browser.clone()).unwrap();
        assert!(policy.accepts(&pin));
        assert_eq!(reg.list(), vec![browser.clone()]);

        // Reopen from disk and confirm persistence.
        drop(reg);
        let reopened = BrowserRegistry::open(&path).unwrap();
        assert_eq!(reopened.get(&pin), Some(browser));

        // Enforce MAX_PAIRED_BROWSERS cap.
        for i in 1..MAX_PAIRED_BROWSERS {
            reopened
                .add(PairedBrowser {
                    transport_pin: [i as u8; 32],
                    label: format!("Browser {i}"),
                    browser_kind: BrowserKind::Firefox,
                    paired_at: 1_765_000_000 + i as u64,
                })
                .unwrap();
        }
        assert!(reopened
            .add(PairedBrowser {
                transport_pin: [0xff; 32],
                label: "Too Many".to_owned(),
                browser_kind: BrowserKind::Chromium,
                paired_at: 1_765_000_999,
            })
            .is_err());

        // Revoking removes from both disk and live TLS pin policy immediately.
        let policy2 = reopened.pin_policy();
        assert!(policy2.accepts(&pin));
        assert!(reopened.remove(&pin).unwrap());
        assert!(!policy2.accepts(&pin));
        assert_eq!(reopened.get(&pin), None);
    }
}
