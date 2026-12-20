use nostr::event::{Event, UnsignedEvent};
use nostr::key::{Keys, PublicKey};
use nostr::types::RelayUrl;

use crate::signers::event_contract::check_request;
use crate::signers::prepare;
use crate::types::{DEFAULT_BUNKER_PERMS, NostrAuthError};

/// An established NIP-46 remote signing session.
///
/// One WebSocket carries the handshake and every later request. Every relay in the URI is kept.
/// Pairing and a later reconnect try them in order until one works. Restoring a saved session asks
/// them all at once and the first answer wins. The relay that worked moves to the front of
/// [`BunkerSession::bunker_uri`]. There is no failover while a socket stays open, because retrying
/// a `sign_event` elsewhere risks signing twice.
///
/// `Clone` is shallow: every clone shares one connection, so clones from repeated reads of a
/// reactive `Signal<AuthResult>` refer to one physical socket, not independent snapshots.
/// Concurrent reconnects across clones share one attempt.
///
/// The connection closes when the last clone drops, and when a [`crate::context::NostrAuthProvider`]
/// logs out or replaces this session. Closing by the provider is final for every clone: see
/// [`NostrAuthError::BunkerSessionClosed`].
#[derive(Clone)]
#[cfg_attr(
    feature = "ssr",
    expect(dead_code, reason = "these fields are read only by the browser build")
)]
pub struct BunkerSession {
    /// The authenticated user's public key.
    pub public_key: PublicKey,
    /// This session's `bunker://` URI without its secret, working relay first. Informational: the
    /// stored session is built from the session's own signer key and relays, not from this field.
    pub bunker_uri: String,
    timeout_secs: u32,
    /// Sent only by the pairing `connect`.
    perms: String,
    client_keys: Keys,
    remote_pubkey: PublicKey,
    /// Relays to try, working relay first.
    relays: Vec<RelayUrl>,
    #[cfg(not(feature = "ssr"))]
    conn: send_wrapper::SendWrapper<std::rc::Rc<imp::Connection>>,
}

impl BunkerSession {
    /// Establish a NIP-46 connection from a `bunker://` URI (fresh login).
    ///
    /// Generates a new ephemeral local pairing keypair for this session.
    ///
    /// A URI may list up to five relays after duplicates are removed. If the signer sends an
    /// approval link, a mounted [`crate::modal::NostrAuthModal`] shows it, also while `open` is
    /// false, and that request waits one extra 300 s. A login with `n` relays can take up to
    /// `(2n+1) * timeout_secs + 600` seconds. For a direct call, a modal unmounted during that wait
    /// does not shorten it. A lost socket ends a wait, including one for approval, which then needs
    /// a retry, as soon as the browser reports the close. A relay's close frame with TCP held open
    /// can wait for the browser's grace period or a new request, bounded by the request's deadline.
    /// `NostrAuthModal` cancels its login by dropping this future when the user leaves it, or when a
    /// logout or session removal cancels it under the provider's modal. That closes the socket and
    /// clears the approval link. A signer may already have consumed a one-time secret, so a retry
    /// can need a new URI.
    ///
    /// # Errors
    ///
    /// Returns an error when called with SSR features, when connection fails,
    /// or when given a `nostrconnect://` URI (client-initiated pairing is not
    /// yet supported). Returns [`NostrAuthError::BunkerAuthRequired`] when the signer asks for
    /// approval and no modal is mounted to show the link when the timeout fires. A relay that
    /// refuses the connection request is [`NostrAuthError::BunkerRelayRefused`].
    pub async fn connect(uri: &str, timeout_secs: u32) -> Result<Self, NostrAuthError> {
        Self::connect_with_perms(uri, timeout_secs, DEFAULT_BUNKER_PERMS).await
    }

    /// [`BunkerSession::connect`] requesting `perms` from the signer, the comma-separated NIP-46
    /// permission list of [`crate::types::NostrAuthConfig::bunker_perms`].
    ///
    /// # Errors
    ///
    /// The same as [`BunkerSession::connect`].
    pub async fn connect_with_perms(
        uri: &str,
        timeout_secs: u32,
        perms: &str,
    ) -> Result<Self, NostrAuthError> {
        imp::connect(uri, timeout_secs, perms).await
    }

    /// Reconnect a previously-authorized session without the bunker's original pairing secret.
    ///
    /// `client_secret_hex` is the hex secret of the *local* NIP-46 pairing keypair generated
    /// by the original [`BunkerSession::connect`] call — never the user's Nostr identity key,
    /// never the bunker's one-time secret. Per NIP-46, that secret is single-use and the remote
    /// signer is expected to already recognize this client's public key from the original
    /// pairing, so only `get_public_key` is sent. Behaviour on a revoked client varies by signer:
    /// one that answers `get_public_key` to anyone restores it as authenticated, and it fails at
    /// the first signature. A signer that refuses makes this call fail, and the caller should fall
    /// back to prompting the user to reconnect from scratch.
    pub(crate) async fn reconnect(
        uri_without_secret: &str,
        timeout_secs: u32,
        client_secret_hex: &str,
    ) -> Result<Self, NostrAuthError> {
        imp::reconnect(uri_without_secret, timeout_secs, client_secret_hex).await
    }

    /// Persisted so [`BunkerSession::reconnect`] can restore the client the bunker already
    /// authorized. This is not the user's Nostr secret key, but it is a live credential.
    pub(crate) fn client_secret_hex(&self) -> String {
        self.client_keys.secret_key().to_secret_hex()
    }

    #[cfg_attr(
        feature = "ssr",
        expect(clippy::missing_const_for_fn, reason = "only the server stub is const")
    )]
    pub(crate) fn close(&self) {
        imp::close(self);
    }

    /// Send a NIP-46 `sign_event` request to the remote signer.
    ///
    /// Reuses the persistent WebSocket if it is open; reconnects automatically if not, unless the
    /// session was closed.
    ///
    /// A lost socket ends the request with [`NostrAuthError::BunkerConnectionFailed`], including
    /// one waiting for approval, which then needs a retry, as soon as the browser reports the
    /// close. A relay's close frame with TCP held open can wait for the browser's grace period or a
    /// new request, bounded by the request's deadline. A pending request with no
    /// approval link can fail the same way once another request on the socket has timed out and a
    /// new one arrives, because the new one reconnects.
    ///
    /// # Errors
    ///
    /// Returns an error when called with SSR features or when signing fails. Returns
    /// [`NostrAuthError::BunkerAuthRequired`] when the signer asks for approval and no modal is
    /// mounted to show the link, and [`NostrAuthError::BunkerSessionClosed`] once the session was
    /// closed. A relay that refuses the request is [`NostrAuthError::BunkerRelayRefused`]. The
    /// request and the returned event follow the contract on
    /// [`crate::AuthResult::sign_event`]: a returned event from another key is
    /// [`NostrAuthError::SignerKeyMismatch`], and any other refusal is
    /// [`NostrAuthError::SigningFailed`] or [`NostrAuthError::Serialization`]. A request too large to
    /// send, or whose answer would be, is [`NostrAuthError::SigningFailed`] before anything is sent.
    pub async fn sign_event(&self, event_json: &str) -> Result<String, NostrAuthError> {
        let unsigned = prepare(event_json, self.public_key)?;
        self.sign(unsigned).await.map(|event| event.as_json())
    }

    pub(crate) async fn sign(&self, unsigned: UnsignedEvent) -> Result<Event, NostrAuthError> {
        let request = check_request(unsigned, self.public_key)?;
        imp::sign(self, request).await
    }

    /// NIP-44 encrypt via the remote signer (NIP-46 `nip44_encrypt` method).
    ///
    /// A lost socket ends the request the same way as on [`sign_event`](Self::sign_event).
    ///
    /// Before the first call on a session that has not signed anything, the signer is asked to sign
    /// a short check event that is never published; a signer that cannot sign it fails the call
    /// with `EncryptionFailed`.
    ///
    /// # Errors
    ///
    /// [`NostrAuthError::InvalidPublicKey`] when `peer` is not on the curve, before anything is sent
    /// and also on a closed session. [`NostrAuthError::EncryptionFailed`] when the signer refuses or
    /// answers with something malformed; a refusal's text is the signer's, sanitized and capped.
    /// [`NostrAuthError::BunkerSessionClosed`] once closed, for a valid peer.
    /// [`NostrAuthError::BunkerAuthRequired`] when the signer asks for approval and no modal is
    /// mounted to show the link, [`NostrAuthError::BunkerRelayRefused`] when the relay refuses the
    /// request, and [`NostrAuthError::BunkerTimeout`] or [`NostrAuthError::BunkerConnectionFailed`]
    /// for a transport failure. A request too large to send, or whose answer would be, is
    /// [`NostrAuthError::EncryptionFailed`] before anything is sent. With SSR features a valid `peer`
    /// gets [`NostrAuthError::EncryptionUnavailable`].
    pub async fn nip44_encrypt(
        &self,
        peer: &PublicKey,
        plaintext: &str,
    ) -> Result<String, NostrAuthError> {
        super::check_on_curve(peer)?;
        imp::nip44_encrypt(self, peer, plaintext).await
    }

    /// NIP-44 decrypt via the remote signer (NIP-46 `nip44_decrypt` method).
    ///
    /// A lost socket ends the request the same way as on [`sign_event`](Self::sign_event).
    ///
    /// Before the first call on a session that has not signed anything, the signer is asked to sign
    /// a short check event that is never published; a signer that cannot sign it fails the call
    /// with `EncryptionFailed`.
    ///
    /// # Errors
    ///
    /// The same as [`nip44_encrypt`](Self::nip44_encrypt).
    pub async fn nip44_decrypt(
        &self,
        peer: &PublicKey,
        ciphertext: &str,
    ) -> Result<String, NostrAuthError> {
        super::check_on_curve(peer)?;
        imp::nip44_decrypt(self, peer, ciphertext).await
    }
}

impl BunkerSession {
    /// Built from the private fields, so a reassigned `bunker_uri` cannot persist a secret.
    #[cfg_attr(
        feature = "ssr",
        expect(clippy::missing_const_for_fn, reason = "only the server stub is const")
    )]
    pub(crate) fn uri_to_persist(&self) -> Option<String> {
        imp::uri_to_persist(self)
    }
}

/// The approval link on show, if any. A tracked read, so modal closures react.
#[cfg_attr(
    feature = "ssr",
    expect(clippy::missing_const_for_fn, reason = "only the server stub is const")
)]
pub fn current_auth_url() -> Option<String> {
    imp::current_auth_url()
}

/// The host of an approval link, as the user should read it (punycode for an IDN).
#[cfg_attr(
    feature = "ssr",
    expect(clippy::missing_const_for_fn, reason = "only the server stub is const")
)]
pub fn auth_url_host(url: &str) -> Option<String> {
    imp::auth_url_host(url)
}

/// Stop showing the current approval link. Its request continues until its deadline.
#[cfg_attr(
    feature = "ssr",
    expect(clippy::missing_const_for_fn, reason = "only the server stub is const")
)]
pub fn dismiss_auth_prompt() {
    imp::dismiss_auth_prompt();
}

/// Read without tracking.
#[cfg_attr(
    feature = "ssr",
    expect(clippy::missing_const_for_fn, reason = "only the server stub is const")
)]
pub fn current_auth_prompt_id() -> Option<String> {
    imp::current_auth_prompt_id()
}

/// Stop showing one approval link, whatever else is on show. Its request continues until its deadline.
#[cfg_attr(
    feature = "ssr",
    expect(clippy::missing_const_for_fn, reason = "only the server stub is const")
)]
pub fn dismiss_auth_prompt_id(id: &str) {
    imp::dismiss_auth_prompt_id(id);
}

#[cfg_attr(
    feature = "ssr",
    expect(clippy::missing_const_for_fn, reason = "only the server stub is const")
)]
pub fn register_auth_presenter() {
    imp::register_auth_presenter();
}

#[cfg_attr(
    feature = "ssr",
    expect(clippy::missing_const_for_fn, reason = "only the server stub is const")
)]
pub fn unregister_auth_presenter() {
    imp::unregister_auth_presenter();
}

#[cfg(not(feature = "ssr"))]
mod imp {
    use core::cell::{Cell, RefCell};
    use core::fmt::Write;
    use js_sys::{Array, Promise};
    use leptos::prelude::{ArcRwSignal, Read, Update, WithUntracked};
    use nostr::event::{Event, Kind, Tag, UnsignedEvent};
    use nostr::key::{Keys, PublicKey, SecretKey};
    use nostr::nips::nip46::{NostrConnectMethod, NostrConnectRequest, ResponseResult};
    use nostr::types::RelayUrl;
    use send_wrapper::SendWrapper;
    use std::rc::Rc;
    use wasm_bindgen::prelude::*;
    use wasm_bindgen_futures::JsFuture;

    use super::BunkerSession;
    use crate::signers::browser::{
        RpcTimer, js_err_msg, make_rpc_promise, now_timestamp, random_bytes,
    };
    use crate::signers::event_contract::checked;
    use crate::signers::nip46_protocol::{
        AUTH_URL_TIMEOUT_SECS, AttemptLog, BunkerTarget, DeadlineAction, Effect, Handshake,
        HttpsUrl, Inflight, MAX_FRAME_CHARS, Overlay, Peer, PromptList, RECONNECT_CANCELLED,
        ReconnectGate, ReconnectOutcome, ReconnectWaker, RpcFailure, connect_request,
        connect_result, event_frame, message_too_large, needs_connect, nip44_result,
        parse_bunker_uri, persisted_uri, public_key_result, request_event, request_message,
        rotate_to_front, signed_event_result, subscribe_frame,
    };
    use crate::types::NostrAuthError;

    thread_local! {
        /// Global because challenges often arrive at `sign_event` and at restore, with the modal
        /// closed, and threading a handle there would change public signatures. A tab is one
        /// thread and one user.
        static PROMPTS: ArcRwSignal<PromptList> = ArcRwSignal::new(PromptList::default());
        static PRESENTERS: Cell<u32> = const { Cell::new(0) };
    }

    pub(super) fn current_auth_url() -> Option<String> {
        PROMPTS.with(|prompts| prompts.read().current().map(str::to_owned))
    }

    pub(super) fn auth_url_host(url: &str) -> Option<String> {
        crate::signers::nip46_protocol::auth_url_host(url)
    }

    pub(super) fn uri_to_persist(session: &BunkerSession) -> Option<String> {
        persisted_uri(&session.remote_pubkey, &session.relays).ok()
    }

    pub(super) fn dismiss_auth_prompt() {
        debug!("nip46: current approval link dismissed");
        PROMPTS.with(|prompts| prompts.update(PromptList::remove_current));
    }

    pub(super) fn current_auth_prompt_id() -> Option<String> {
        PROMPTS.with(|prompts| prompts.with_untracked(|list| list.current_id().map(str::to_owned)))
    }

    pub(super) fn dismiss_auth_prompt_id(id: &str) {
        remove_prompt(id);
    }

    pub(super) fn register_auth_presenter() {
        PRESENTERS.with(|count| count.set(count.get().saturating_add(1)));
        trace!(
            presenters = PRESENTERS.with(Cell::get),
            "nip46: approval presenter registered"
        );
    }

    pub(super) fn unregister_auth_presenter() {
        PRESENTERS.with(|count| count.set(count.get().saturating_sub(1)));
        trace!(
            presenters = PRESENTERS.with(Cell::get),
            "nip46: approval presenter unregistered"
        );
    }

    fn presenter_mounted() -> bool {
        PRESENTERS.with(Cell::get) > 0
    }

    pub(super) fn show_prompt(id: String, url: HttpsUrl) {
        PROMPTS.with(|prompts| prompts.update(|list| list.upsert(id, url)));
    }

    fn remove_prompt(id: &str) {
        PROMPTS.with(|prompts| {
            if prompts.with_untracked(|list| list.has(id)) {
                debug!("nip46: approval link removed");
                prompts.update(|list| {
                    list.remove(id);
                });
            }
        });
    }

    type Outcome = Result<ResponseResult, RpcFailure>;

    /// Wakes a waiting call. The typed outcome goes through the slot, so the promise is only a
    /// wake-up and no error text has to survive a trip through JS.
    pub(super) struct Waker<T> {
        slot: Rc<RefCell<Option<T>>>,
        resolve: js_sys::Function,
    }

    impl<T> Waker<T> {
        fn wake(self, outcome: T) {
            *self.slot.borrow_mut() = Some(outcome);
            let _ = self.resolve.call0(&JsValue::UNDEFINED);
        }
    }

    impl ReconnectWaker for Waker<ReconnectOutcome> {
        fn wake(self, outcome: ReconnectOutcome) {
            Self::wake(self, outcome);
        }
    }

    fn wake_pair<T>() -> (Promise, Rc<RefCell<Option<T>>>, Waker<T>) {
        let slot = Rc::new(RefCell::new(None));
        let (woken, resolve, _) = make_rpc_promise();
        let waker = Waker {
            slot: Rc::clone(&slot),
            resolve,
        };
        (woken, slot, waker)
    }

    pub(super) type RpcWaker = Waker<Outcome>;

    pub(super) type InflightSlot = Rc<RefCell<Inflight<RpcWaker>>>;

    /// A socket's event closures, owned here because the socket only borrows them.
    #[expect(dead_code, reason = "held to keep the closures alive, never read")]
    pub(super) struct SocketHandlers {
        on_message: Closure<dyn FnMut(web_sys::MessageEvent)>,
        on_close: Closure<dyn FnMut(web_sys::Event)>,
    }

    /// One relay of a restore racing several. Its first failure is final.
    #[derive(Default)]
    struct RaceRelay {
        sent: bool,
        failure: Option<RpcFailure>,
        asked_auth: bool,
        /// The signer's approval link came through this relay. `Inflight` tracks it per request,
        /// but trying relays in order would have seen it only on the relay that carried it.
        auth_url: bool,
    }

    /// Shared by the handlers of a restore racing several relays. It holds no socket handler:
    /// the sockets own the closures that hold it.
    struct RaceSignals {
        /// In `BunkerSession::relays` order.
        relays: RefCell<Vec<RaceRelay>>,
        winner: Cell<Option<usize>>,
        settled: Cell<bool>,
    }

    impl RaceSignals {
        fn new(relays: usize) -> Self {
            Self {
                relays: RefCell::new(
                    core::iter::repeat_with(RaceRelay::default)
                        .take(relays)
                        .collect(),
                ),
                winner: Cell::new(None),
                settled: Cell::new(false),
            }
        }

        const fn is_over(&self) -> bool {
            self.settled.get() || self.winner.get().is_some()
        }

        fn relay_failed(
            &self,
            inflight: &RefCell<Inflight<RpcWaker>>,
            index: usize,
            failure: impl FnOnce(&RaceRelay) -> RpcFailure,
        ) {
            if self.is_over() {
                return;
            }
            {
                let mut relays = self.relays.borrow_mut();
                let Some(relay) = relays.get_mut(index) else {
                    return;
                };
                if relay.failure.is_some() {
                    return;
                }
                relay.failure = Some(failure(relay));
            }
            if let Some(failure) = self.verdict() {
                debug!("nip46: no relay left that could change the restore's outcome");
                self.settled.set(true);
                run_effects(inflight.borrow_mut().fail_pending(failure), None);
            }
        }

        /// What trying the relays in order would have ended with, once that no longer depends on
        /// a relay still pending. An answer from any relay wins before this.
        fn verdict(&self) -> Option<RpcFailure> {
            let mut relays = self.relays.borrow_mut();
            let stop = relays.iter().position(|relay| {
                relay
                    .failure
                    .as_ref()
                    .is_none_or(|failure| !failure.advances_to_next_relay())
            });
            if stop
                .and_then(|i| relays.get(i))
                .is_some_and(|relay| relay.failure.is_none())
            {
                return None;
            }
            let mut log = AttemptLog::default();
            for relay in relays.iter_mut() {
                if let Some(stop) = log.record(relay.failure.take()?) {
                    return Some(stop);
                }
            }
            Some(log.finish())
        }

        /// Every pending relay fails as its own deadline would have failed it.
        fn time_out(&self, deadline: RpcFailure) -> RpcFailure {
            self.settled.set(true);
            for relay in self
                .relays
                .borrow_mut()
                .iter_mut()
                .filter(|relay| relay.failure.is_none())
            {
                relay.failure = Some(
                    if relay.auth_url && matches!(deadline, RpcFailure::AuthRequired) {
                        RpcFailure::AuthRequired
                    } else {
                        RpcFailure::Timeout {
                            signer_answered: relay.auth_url,
                            relay_asked_auth: relay.asked_auth,
                        }
                    },
                );
            }
            self.verdict().unwrap_or(deadline)
        }
    }

    /// One racing socket's view of the race.
    struct RaceSocket {
        signals: Rc<RaceSignals>,
        index: usize,
    }

    pub(super) type ConnectLock = Rc<ReconnectGate<Waker<ReconnectOutcome>>>;

    /// A socket handler must not capture this: the socket would keep it alive through the closure
    /// it owns, and its last-owner cleanup would never run.
    #[derive(Default)]
    pub(super) struct Connection {
        ws: RefCell<Option<web_sys::WebSocket>>,
        /// Replacing them on reconnect drops the previous closures' `client_keys` clones instead
        /// of leaking them.
        handlers: RefCell<Option<SocketHandlers>>,
        inflight: InflightSlot,
        connect_lock: ConnectLock,
        /// Set by the first `sign_event` that passes `checked_event`; never cleared.
        proven: Cell<bool>,
        proof_lock: ConnectLock,
        /// Set once by `close`, and never cleared.
        pub(super) closed: Cell<bool>,
        /// The attempts being opened. They are not in `ws` and have no request entries, so
        /// `close` reaches them only through this. `OpeningGuard` removes an entry when its
        /// open ends or its future is dropped.
        opening: RefCell<Vec<OpeningSocket>>,
    }

    struct OpeningSocket {
        ws: web_sys::WebSocket,
        wake: js_sys::Function,
    }

    fn closed_error() -> NostrAuthError {
        RpcFailure::SessionClosed.into_connect_error()
    }

    impl Connection {
        /// Must stay free of signal access: `Drop` can run while `set_auth` holds its write guard.
        /// The failure pass goes before `retire_socket`, so waiters get the closed error rather
        /// than a lost socket. Handlers stay alive until `Connection` drops; every socket's hooks
        /// are already cleared by then.
        pub(super) fn close(&self) {
            debug!("nip46: session closed");
            self.closed.set(true);
            let effects = self.inflight.borrow_mut().fail_session_closed();
            run_effects(effects, None);
            let current = self.ws.borrow().clone();
            if let Some(ws) = current {
                self.retire_socket(&ws, false);
            }
            let opening = core::mem::take(&mut *self.opening.borrow_mut());
            for OpeningSocket { ws, wake } in opening {
                close_socket(&ws);
                let _ = wake.call0(&JsValue::UNDEFINED);
            }
        }

        /// Stop using `ws` and fail what is in flight on it. A relay's close frame leaves a socket
        /// `CLOSING` with no close event yet, and closing it here clears `onclose`, so its entries
        /// must fail now or they wait out their deadlines.
        fn retire_socket(&self, ws: &web_sys::WebSocket, replaced: bool) {
            debug!(replaced, "nip46: relay socket retired");
            let current = self.ws.borrow().as_ref() == Some(ws);
            if current {
                *self.ws.borrow_mut() = None;
            }
            close_socket(ws);
            let effects = if replaced {
                self.inflight.borrow_mut().fail_socket_replaced()
            } else {
                self.inflight.borrow_mut().fail_socket_lost()
            };
            run_effects(effects, None);
        }
    }

    impl Drop for Connection {
        fn drop(&mut self) {
            self.close();
        }
    }

    /// Removes a request from `Inflight` on every exit from `send_on`, including a dropped future,
    /// which runs no exit code.
    pub(super) struct RequestGuard<W> {
        inflight: Rc<RefCell<Inflight<W>>>,
        id: String,
    }

    impl<W> RequestGuard<W> {
        pub(super) const fn new(inflight: Rc<RefCell<Inflight<W>>>, id: String) -> Self {
            Self { inflight, id }
        }
    }

    impl<W> Drop for RequestGuard<W> {
        fn drop(&mut self) {
            self.inflight.borrow_mut().remove(&self.id);
            remove_prompt(&self.id);
        }
    }

    /// Removes a socket from `Connection::opening` on every exit from `open_socket`, including a
    /// dropped future.
    struct OpeningGuard {
        conn: Rc<Connection>,
        ws: web_sys::WebSocket,
    }

    impl Drop for OpeningGuard {
        fn drop(&mut self) {
            self.conn
                .opening
                .borrow_mut()
                .retain(|opening| opening.ws != self.ws);
        }
    }

    /// Owns a socket being opened or handshaked. It is not in `BunkerSession::ws` yet, so nothing
    /// else could close it if the caller drops the future.
    struct AttemptGuard {
        ws: web_sys::WebSocket,
        armed: bool,
    }

    impl AttemptGuard {
        fn disarm(mut self) -> web_sys::WebSocket {
            self.armed = false;
            self.ws.clone()
        }
    }

    impl Drop for AttemptGuard {
        fn drop(&mut self) {
            if self.armed {
                close_socket(&self.ws);
            }
        }
    }

    /// The single socket cleanup. Handlers go first, because the closures they point at can be
    /// freed while the socket is still closing.
    ///
    /// No close event reaches anyone after this, so the caller must have failed, or be about to
    /// fail, what is in flight on this socket.
    fn close_socket(ws: &web_sys::WebSocket) {
        ws.set_onmessage(None);
        ws.set_onopen(None);
        ws.set_onerror(None);
        ws.set_onclose(None);
        let _ = ws.close();
    }

    fn run_effects(effects: Vec<Effect<RpcWaker>>, ws: Option<&web_sys::WebSocket>) {
        for effect in effects {
            match effect {
                Effect::Settle { waker, outcome } => {
                    trace!(
                        ok = outcome.is_ok(),
                        failure = outcome.as_ref().err().map(RpcFailure::kind),
                        "nip46: request settled"
                    );
                    waker.wake(outcome);
                }
                Effect::Prompt { request_id, url } => {
                    debug!(
                        host = super::auth_url_host(url.as_str()),
                        "nip46: approval link shown"
                    );
                    show_prompt(request_id, url);
                }
                Effect::CloseSocket | Effect::DropRelay { .. } => {
                    if let Some(ws) = ws {
                        debug!("nip46: closing the relay socket");
                        close_socket(ws);
                    }
                }
            }
        }
    }

    fn page_overlay() -> Overlay {
        // `web_sys` panics off wasm, where native tests reach restore.
        if !cfg!(target_arch = "wasm32") {
            return Overlay::None;
        }
        web_sys::window()
            .and_then(|w| w.location().hostname().ok())
            .map_or(Overlay::None, |host| Overlay::of_hostname(&host))
    }

    pub(super) async fn connect(
        uri: &str,
        timeout_secs: u32,
        perms: &str,
    ) -> Result<BunkerSession, NostrAuthError> {
        let target = parse_bunker_uri(uri, page_overlay());
        #[cfg(feature = "tracing")]
        if let Err(e) = &target {
            debug!(error = %e, "nip46: the bunker URI was refused");
        }
        let target = target?;
        debug!(
            relays = target.relays.len(),
            timeout_secs, "nip46: pairing started"
        );
        let handshake = Handshake::Pair {
            secret: target.secret.clone(),
        };
        BunkerSession::connect_with_keys(target, timeout_secs, perms, Keys::generate(), handshake)
            .await
    }

    pub(super) fn close(session: &BunkerSession) {
        session.conn.close();
    }

    pub(super) async fn reconnect(
        uri_without_secret: &str,
        timeout_secs: u32,
        client_secret_hex: &str,
    ) -> Result<BunkerSession, NostrAuthError> {
        let secret_key = SecretKey::from_hex(client_secret_hex).map_err(|e| {
            debug!("nip46: the stored session key is unreadable");
            NostrAuthError::BunkerConnectionFailed(e.to_string())
        })?;
        let target = parse_bunker_uri(uri_without_secret, page_overlay());
        #[cfg(feature = "tracing")]
        if let Err(e) = &target {
            debug!(error = %e, "nip46: the stored bunker URI was refused");
        }
        let target = target?;
        debug!(
            relays = target.relays.len(),
            timeout_secs, "nip46: reconnect started"
        );
        BunkerSession::connect_with_keys(
            target,
            timeout_secs,
            "",
            Keys::new(secret_key),
            Handshake::Restore,
        )
        .await
    }

    pub(super) async fn sign(
        session: &BunkerSession,
        request: UnsignedEvent,
    ) -> Result<Event, NostrAuthError> {
        debug!(kind = request.kind.as_u16(), "nip46: sign request");
        let returned = session
            .send_rpc(&NostrConnectRequest::SignEvent(request.clone()))
            .await
            .and_then(signed_event_result)
            .map_err(RpcFailure::into_signing_error)?;
        let checked = checked(&request, session.public_key, returned).inspect_err(|_| {
            debug!(
                kind = request.kind.as_u16(),
                "nip46: the signed event was refused"
            );
        })?;
        session.conn.proven.set(true);
        debug!(kind = request.kind.as_u16(), "nip46: signed event verified");
        Ok(checked)
    }

    /// The browser's own message quotes the URL, which can carry credentials.
    const RELAY_URL_REFUSED: &str = "the browser refused this relay URL";

    const PROOF_KIND: u16 = 29_421;
    const PROOF_FAILED: &str = "the remote signer did not prove it holds this account's key";

    /// One attempt shared by concurrent callers. `ready` is the fast path and is rechecked on every
    /// pass, so a caller whose leader was cancelled leads itself or takes what another attempt
    /// left, however many leaders in a row are cancelled. `adopt` reads the result a successful
    /// leader left behind. A `wait_secs` bounds a follower's wait.
    async fn single_flight<T, Fut>(
        gate: &ConnectLock,
        closed: &Cell<bool>,
        wait_secs: Option<u32>,
        ready: impl Fn() -> Option<T>,
        adopt: impl Fn() -> Result<T, NostrAuthError>,
        lead: impl Fn() -> Fut,
    ) -> Result<T, NostrAuthError>
    where
        Fut: Future<Output = Result<T, NostrAuthError>>,
    {
        loop {
            if closed.get() {
                return Err(closed_error());
            }
            if let Some(value) = ready() {
                return Ok(value);
            }
            let (woken, slot, waker) = wake_pair();
            if let Some(attempt) = gate.join(waker) {
                trace!("nip46: leading a shared attempt");
                let result = lead().await;
                attempt.finish(result.as_ref().map(|_| ()).map_err(Clone::clone));
                return result;
            }
            trace!("nip46: following a shared attempt");
            if let Some(secs) = wait_secs {
                let timer = RpcTimer::start(secs);
                let _ = JsFuture::from(Promise::race(&Array::of2(&woken, timer.fired()))).await;
            } else {
                let _ = JsFuture::from(woken).await;
            }
            let outcome = slot.borrow_mut().take();
            if closed.get() {
                return Err(closed_error());
            }
            match outcome {
                None => {
                    debug!("nip46: a follower gave up waiting for the shared attempt");
                    return Err(NostrAuthError::BunkerTimeout);
                }
                Some(Err(NostrAuthError::BunkerConnectionFailed(m)))
                    if m == RECONNECT_CANCELLED =>
                {
                    trace!("nip46: the leader was cancelled; retaking the lead");
                }
                Some(Err(e)) => return Err(e),
                Some(Ok(())) => return adopt(),
            }
        }
    }

    /// A public key is public, so `get_public_key` proves nothing; NIP-44 waits for a checked
    /// signature. Concurrent callers share one challenge, so a signer that prompts per request asks
    /// once.
    async fn ensure_proven(session: &BunkerSession) -> Result<(), NostrAuthError> {
        trace!(proven = session.conn.proven.get(), "nip46: proof check");
        single_flight(
            &session.conn.proof_lock,
            &session.conn.closed,
            None,
            || session.conn.proven.get().then_some(()),
            || Ok(()),
            || prove(session),
        )
        .await
    }

    async fn prove(session: &BunkerSession) -> Result<(), NostrAuthError> {
        debug!("nip46: asking the signer to prove it holds the key");
        let challenge = UnsignedEvent::new(
            session.public_key,
            now_timestamp(),
            Kind::Custom(PROOF_KIND),
            [Tag::custom("challenge", [hex_of(&random_bytes(32))])],
            "leptos-nostr-auth: confirm this signer holds the key",
        );
        let outcome = match sign(session, challenge).await {
            Ok(_) => Ok(()),
            Err(NostrAuthError::SigningFailed(why)) => Err(NostrAuthError::EncryptionFailed(
                format!("{PROOF_FAILED}: {why}"),
            )),
            Err(NostrAuthError::SignerKeyMismatch) => {
                Err(NostrAuthError::EncryptionFailed(PROOF_FAILED.into()))
            }
            Err(other) => Err(other),
        };
        debug!(proven = outcome.is_ok(), "nip46: proof finished");
        outcome
    }

    /// The same size check `send_on` applies, run first so no proof is asked for a refused call.
    fn refuse_oversize(
        session: &BunkerSession,
        request: &NostrConnectRequest,
    ) -> Result<(), RpcFailure> {
        let message = request_message(generate_request_id(), request, &session.perms);
        if message_too_large(&message) {
            debug!(method = %request.method(), "nip46: request too large; nothing sent");
            Err(RpcFailure::TooLarge)
        } else {
            Ok(())
        }
    }

    pub(super) async fn nip44_encrypt(
        session: &BunkerSession,
        peer: &PublicKey,
        plaintext: &str,
    ) -> Result<String, NostrAuthError> {
        debug!("nip46: nip44 encrypt request");
        refuse_oversize(
            session,
            &NostrConnectRequest::Nip44Encrypt {
                public_key: *peer,
                text: plaintext.to_owned(),
            },
        )
        .map_err(RpcFailure::into_encryption_error)?;
        ensure_proven(session).await?;
        let request = NostrConnectRequest::Nip44Encrypt {
            public_key: *peer,
            text: plaintext.to_owned(),
        };
        session
            .send_rpc(&request)
            .await
            .and_then(nip44_result)
            .map_err(RpcFailure::into_encryption_error)
    }

    pub(super) async fn nip44_decrypt(
        session: &BunkerSession,
        peer: &PublicKey,
        ciphertext: &str,
    ) -> Result<String, NostrAuthError> {
        debug!("nip46: nip44 decrypt request");
        refuse_oversize(
            session,
            &NostrConnectRequest::Nip44Decrypt {
                public_key: *peer,
                ciphertext: ciphertext.to_owned(),
            },
        )
        .map_err(RpcFailure::into_encryption_error)?;
        ensure_proven(session).await?;
        let request = NostrConnectRequest::Nip44Decrypt {
            public_key: *peer,
            ciphertext: ciphertext.to_owned(),
        };
        session
            .send_rpc(&request)
            .await
            .and_then(nip44_result)
            .map_err(RpcFailure::into_encryption_error)
    }

    impl BunkerSession {
        async fn connect_with_keys(
            target: BunkerTarget,
            timeout_secs: u32,
            perms: &str,
            client_keys: Keys,
            handshake: Handshake,
        ) -> Result<Self, NostrAuthError> {
            let BunkerTarget {
                remote,
                mut relays,
                secret: _,
            } = target;
            // `public_key` is the remote signer's only until `get_public_key` answers. This value
            // never leaves this function.
            let transport = Self {
                public_key: remote,
                bunker_uri: String::new(),
                timeout_secs,
                perms: perms.to_owned(),
                client_keys,
                remote_pubkey: remote,
                relays: relays.clone(),
                conn: SendWrapper::new(Rc::default()),
            };
            if matches!(handshake, Handshake::Restore) {
                let (public_key, relay, ws) = transport
                    .restore_on_all()
                    .await
                    .map_err(RpcFailure::into_connect_error)?;
                debug!(
                    relay = super::auth_url_host(relay.as_str()),
                    pubkey = %public_key,
                    "nip46: restore finished"
                );
                *transport.conn.ws.borrow_mut() = Some(ws);
                rotate_to_front(&mut relays, &relay);
                let bunker_uri = persisted_uri(&remote, &relays)?;
                return Ok(Self {
                    public_key,
                    bunker_uri,
                    relays,
                    ..transport
                });
            }
            let mut paired = false;
            let mut failures = AttemptLog::default();
            for relay in &transport.relays {
                match transport.handshake_on(relay, &handshake, &mut paired).await {
                    Ok((public_key, ws)) => {
                        debug!(
                            relay = super::auth_url_host(relay.as_str()),
                            pubkey = %public_key,
                            "nip46: handshake finished"
                        );
                        *transport.conn.ws.borrow_mut() = Some(ws);
                        rotate_to_front(&mut relays, relay);
                        let bunker_uri = persisted_uri(&remote, &relays)?;
                        return Ok(Self {
                            public_key,
                            bunker_uri,
                            relays,
                            ..transport
                        });
                    }
                    Err(failure) => {
                        debug!(
                            relay = super::auth_url_host(relay.as_str()),
                            failure = failure.kind(),
                            "nip46: handshake failed on a relay"
                        );
                        if let Some(stop) = failures.record(failure) {
                            debug!("nip46: not trying another relay");
                            return Err(stop.into_connect_error());
                        }
                        #[cfg(feature = "tracing")]
                        if transport
                            .relays
                            .last()
                            .is_some_and(|last| !core::ptr::eq(last, relay))
                        {
                            warn!("nip46: trying the next relay");
                        }
                    }
                }
            }
            debug!("nip46: every relay failed");
            Err(failures.finish().into_connect_error())
        }

        /// Its socket closes on any exit but success.
        async fn handshake_on(
            &self,
            relay: &RelayUrl,
            handshake: &Handshake,
            paired: &mut bool,
        ) -> Result<(PublicKey, web_sys::WebSocket), RpcFailure> {
            let attempt = self.open_relay(relay).await.map_err(RpcFailure::Socket)?;
            if needs_connect(handshake, *paired) {
                debug!("nip46: sending connect");
                let request = connect_request(handshake, self.remote_pubkey);
                let secret = match handshake {
                    Handshake::Pair { secret } => secret.as_deref(),
                    Handshake::Restore => None,
                };
                connect_result(self.send_on(&attempt.ws, &request).await?, secret)?;
                *paired = true;
            }
            debug!("nip46: asking for the signer's public key");
            let public_key = public_key_result(
                self.send_on(&attempt.ws, &NostrConnectRequest::GetPublicKey)
                    .await?,
            )?;
            Ok((public_key, attempt.disarm()))
        }

        /// Concurrent callers share one reconnect, because a socket each would orphan all but one
        /// in-flight RPC until timeout.
        /// A follower waits as long as the leader can take: one open per relay.
        async fn ensure_ws(&self) -> Result<web_sys::WebSocket, NostrAuthError> {
            let rounds = u32::try_from(self.relays.len()).unwrap_or(u32::MAX);
            let wait_secs = self.timeout_secs.saturating_mul(rounds).saturating_add(1);
            single_flight(
                &self.conn.connect_lock,
                &self.conn.closed,
                Some(wait_secs),
                || {
                    let ws = self.conn.ws.borrow().clone()?;
                    (ws.ready_state() == web_sys::WebSocket::OPEN
                        && !self.conn.inflight.borrow().must_reconnect())
                    .then_some(ws)
                },
                || {
                    self.conn.ws.borrow().as_ref().cloned().ok_or_else(|| {
                        NostrAuthError::BunkerConnectionFailed("reconnect failed".into())
                    })
                },
                || self.do_reconnect(),
            )
            .await
        }

        /// Only called from `ensure_ws`, which serializes concurrent callers.
        async fn do_reconnect(&self) -> Result<web_sys::WebSocket, NostrAuthError> {
            let old_ws = self.conn.ws.borrow().clone();
            debug!(had_socket = old_ws.is_some(), "nip46: reconnecting");
            if let Some(old_ws) = old_ws {
                self.conn
                    .retire_socket(&old_ws, old_ws.ready_state() == web_sys::WebSocket::OPEN);
            }
            let mut last = NostrAuthError::BunkerConnectionFailed("no relay to try".into());
            for relay in &self.relays {
                let opened = self.open_relay(relay).await;
                if self.conn.closed.get() {
                    return Err(closed_error());
                }
                match opened {
                    Ok(attempt) => {
                        debug!(
                            relay = super::auth_url_host(relay.as_str()),
                            "nip46: reconnected"
                        );
                        let ws = attempt.disarm();
                        *self.conn.ws.borrow_mut() = Some(ws.clone());
                        return Ok(ws);
                    }
                    Err(e) => {
                        warn!(
                            relay = super::auth_url_host(relay.as_str()),
                            error = %e,
                            "nip46: reconnect failed on a relay"
                        );
                        last = e;
                    }
                }
            }
            Err(last)
        }

        async fn open_relay(&self, relay: &RelayUrl) -> Result<AttemptGuard, NostrAuthError> {
            self.conn.inflight.borrow_mut().reset_socket();
            self.open_socket(relay, |ws| self.install_handlers(ws))
                .await
        }

        /// Opens and subscribes. `install` runs on the new socket before anything can arrive.
        #[expect(
            clippy::map_err_ignore,
            reason = "the error text quotes the relay URL, which can carry credentials"
        )]
        async fn open_socket(
            &self,
            relay: &RelayUrl,
            install: impl FnOnce(&web_sys::WebSocket),
        ) -> Result<AttemptGuard, NostrAuthError> {
            debug!(
                relay = super::auth_url_host(relay.as_str()),
                timeout_secs = self.timeout_secs,
                "nip46: opening a relay socket"
            );
            let ws = web_sys::WebSocket::new(relay.as_str()).map_err(|_| {
                debug!("nip46: the browser refused the relay URL");
                NostrAuthError::BunkerConnectionFailed(RELAY_URL_REFUSED.into())
            })?;
            let attempt = AttemptGuard {
                ws: ws.clone(),
                armed: true,
            };
            ws.set_binary_type(web_sys::BinaryType::Arraybuffer);
            install(&ws);

            let (open_promise, open_resolve, open_reject) = make_rpc_promise();
            let open_wake = open_resolve.clone();
            let on_open = Closure::<dyn FnMut(_)>::new(move |_: web_sys::Event| {
                let _ = open_resolve.call1(&JsValue::UNDEFINED, &JsValue::UNDEFINED);
            });
            let on_error_open = Closure::<dyn FnMut(_)>::new(move |_: web_sys::Event| {
                let _ = open_reject.call1(
                    &JsValue::UNDEFINED,
                    &JsValue::from_str("WebSocket error during connection"),
                );
            });
            self.conn.opening.borrow_mut().push(OpeningSocket {
                ws: ws.clone(),
                wake: open_wake,
            });
            let _opening = OpeningGuard {
                conn: Rc::clone(&self.conn),
                ws: ws.clone(),
            };
            ws.set_onopen(Some(on_open.as_ref().unchecked_ref()));
            ws.set_onerror(Some(on_error_open.as_ref().unchecked_ref()));

            let opened = {
                let timer = RpcTimer::start(self.timeout_secs);
                let race = Promise::race(&Array::of2(&open_promise, timer.fired()));
                JsFuture::from(race).await
            };

            ws.set_onopen(None);
            ws.set_onerror(None);

            if let Err(e) = opened {
                debug!("nip46: the relay socket errored while opening");
                return Err(NostrAuthError::BunkerConnectionFailed(js_err_msg(&e)));
            }
            if ws.ready_state() != web_sys::WebSocket::OPEN {
                debug!("nip46: the relay socket did not open in time");
                return Err(NostrAuthError::BunkerTimeout);
            }
            debug!("nip46: relay socket open; subscribing");

            ws.send_with_str(&subscribe_frame(self.client_keys.public_key()))
                .map_err(|e| NostrAuthError::BunkerConnectionFailed(js_err_msg(&e)))?;
            Ok(attempt)
        }

        /// `race` is set while restoring on every relay at once: the socket that carries the first
        /// settling frame becomes the winner, and a refusal only drops its own relay.
        fn on_message_closure(
            &self,
            race: Option<RaceSocket>,
        ) -> Closure<dyn FnMut(web_sys::MessageEvent)> {
            let inflight = Rc::clone(&self.conn.inflight);
            let peer = Peer {
                client: self.client_keys.clone(),
                remote: self.remote_pubkey,
            };
            Closure::<dyn FnMut(_)>::new(move |e: web_sys::MessageEvent| {
                let raw = e.data();
                let Some(text) = raw.dyn_ref::<js_sys::JsString>() else {
                    trace!("nip46: dropped a non-text frame");
                    return;
                };
                if text.length() as usize > MAX_FRAME_CHARS {
                    debug!(len = text.length(), "nip46: dropped an oversize frame");
                    return;
                }
                let Some(data) = text.as_string() else {
                    trace!("nip46: dropped an unreadable frame");
                    return;
                };
                let target = e
                    .target()
                    .and_then(|t| t.dyn_into::<web_sys::WebSocket>().ok());
                let Some(RaceSocket { signals, index }) = &race else {
                    let effects = inflight.borrow_mut().on_frame(&data, &peer);
                    run_effects(effects, target.as_ref());
                    return;
                };
                let (effects, asked_auth, carried_url) =
                    inflight.borrow_mut().on_race_frame(&data, &peer);
                if let Some(relay) = signals.relays.borrow_mut().get_mut(*index) {
                    relay.asked_auth |= asked_auth;
                    relay.auth_url |= carried_url;
                }
                if !signals.is_over()
                    && effects
                        .iter()
                        .any(|effect| matches!(effect, Effect::Settle { .. }))
                {
                    signals.winner.set(Some(*index));
                }
                let effects = effects
                    .into_iter()
                    .map(|effect| match effect {
                        Effect::DropRelay { reason } => {
                            signals.relay_failed(&inflight, *index, |relay| RpcFailure::Relay {
                                reason,
                                signer_answered: relay.auth_url,
                            });
                            Effect::CloseSocket
                        }
                        other => other,
                    })
                    .collect();
                run_effects(effects, target.as_ref());
            })
        }

        fn install_handlers(&self, ws: &web_sys::WebSocket) {
            let on_message = self.on_message_closure(None);
            let inflight = Rc::clone(&self.conn.inflight);
            let on_close = Closure::<dyn FnMut(_)>::new(move |_: web_sys::Event| {
                debug!("nip46: relay socket closed");
                let effects = inflight.borrow_mut().fail_socket_lost();
                run_effects(effects, None);
            });
            ws.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
            ws.set_onclose(Some(on_close.as_ref().unchecked_ref()));
            *self.conn.handlers.borrow_mut() = Some(SocketHandlers {
                on_message,
                on_close,
            });
        }

        /// A restore is one idempotent `get_public_key`, so the one signed request goes to every
        /// relay at once and the first answer wins. It keeps one request id, so a duplicate answer
        /// is ignored, and a dead or refusing relay delays nobody. A failure ends the restore only
        /// as trying the relays in order would have, so it waits on earlier relays still pending.
        /// The winning socket is returned open; the others close.
        ///
        /// Opening takes up to `timeout_secs`, and the answer timer starts once every relay has
        /// opened or failed, so each relay gets `timeout_secs` from its own send. An answer
        /// arriving earlier wins at once. The wait is at most twice `timeout_secs`, plus any
        /// approval wait.
        async fn restore_on_all(
            &self,
        ) -> Result<(PublicKey, RelayUrl, web_sys::WebSocket), RpcFailure> {
            let request = NostrConnectRequest::GetPublicKey;
            let id = generate_request_id();
            let message = request_message(id.clone(), &request, &self.perms);
            let event = request_event(
                &self.client_keys,
                self.remote_pubkey,
                &message,
                now_timestamp(),
            )?;
            let frame = event_frame(&event);

            let (woken, slot, waker): (_, _, RpcWaker) = wake_pair();
            {
                let mut inflight = self.conn.inflight.borrow_mut();
                inflight.reset_socket();
                inflight.insert(id.clone(), request.method(), event.id, waker);
            }
            let _guard = RequestGuard::new(Rc::clone(&self.conn.inflight), id.clone());

            let signals = Rc::new(RaceSignals::new(self.relays.len()));
            let sockets = RefCell::new(Vec::new());
            let handlers = RefCell::new(Vec::new());
            let opens = Box::pin(futures::future::join_all(
                self.relays.iter().enumerate().map(|(index, relay)| {
                    self.race_relay(index, relay, &frame, &signals, &sockets, &handlers)
                }),
            ));
            let early = Box::pin(async {
                let _ = JsFuture::from(woken.clone()).await;
            });
            let _ = futures::future::select(early, opens).await;
            let outcome = self
                .await_outcome(request.method(), &id, &woken, &slot)
                .await;
            match outcome.and_then(public_key_result) {
                Ok(public_key) => {
                    let won = signals.winner.get().and_then(|index| {
                        let (_, attempt) = sockets
                            .into_inner()
                            .into_iter()
                            .find(|(sent_on, _)| *sent_on == index)?;
                        let asked_auth = signals
                            .relays
                            .borrow()
                            .get(index)
                            .is_some_and(|relay| relay.asked_auth);
                        Some((self.relays.get(index)?.clone(), attempt, asked_auth))
                    });
                    let Some((relay, attempt, asked_auth)) = won else {
                        return Err(RpcFailure::Socket(NostrAuthError::BunkerConnectionFailed(
                            "no relay answered".into(),
                        )));
                    };
                    let ws = attempt.disarm();
                    self.conn
                        .inflight
                        .borrow_mut()
                        .set_auth_requested(asked_auth);
                    self.install_handlers(&ws);
                    Ok((public_key, relay, ws))
                }
                Err(failure) if signals.is_over() => Err(failure),
                Err(deadline @ (RpcFailure::Timeout { .. } | RpcFailure::AuthRequired)) => {
                    Err(signals.time_out(deadline))
                }
                Err(failure) => Err(failure),
            }
        }

        async fn race_relay(
            &self,
            index: usize,
            relay: &RelayUrl,
            frame: &str,
            signals: &Rc<RaceSignals>,
            sockets: &RefCell<Vec<(usize, AttemptGuard)>>,
            handlers: &RefCell<Vec<SocketHandlers>>,
        ) {
            let inflight = &self.conn.inflight;
            let opened = self
                .open_socket(relay, |ws| {
                    let on_message = self.on_message_closure(Some(RaceSocket {
                        signals: Rc::clone(signals),
                        index,
                    }));
                    let inflight = Rc::clone(inflight);
                    let signals = Rc::clone(signals);
                    let on_close = Closure::<dyn FnMut(_)>::new(move |_: web_sys::Event| {
                        debug!("nip46: relay socket closed");
                        // Before the send, the open's own error is this relay's failure.
                        if signals
                            .relays
                            .borrow()
                            .get(index)
                            .is_some_and(|relay| relay.sent)
                        {
                            signals.relay_failed(&inflight, index, |relay| {
                                RpcFailure::SocketLost {
                                    signer_answered: relay.auth_url,
                                    replaced: false,
                                }
                            });
                        }
                    });
                    ws.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
                    ws.set_onclose(Some(on_close.as_ref().unchecked_ref()));
                    handlers.borrow_mut().push(SocketHandlers {
                        on_message,
                        on_close,
                    });
                })
                .await;
            let failure = match opened {
                Ok(attempt) => match attempt.ws.send_with_str(frame) {
                    Ok(()) => {
                        debug!(
                            relay = super::auth_url_host(relay.as_str()),
                            "nip46: restore request sent"
                        );
                        if let Some(state) = signals.relays.borrow_mut().get_mut(index) {
                            state.sent = true;
                        }
                        sockets.borrow_mut().push((index, attempt));
                        return;
                    }
                    Err(e) => {
                        debug!("nip46: the socket refused the frame");
                        NostrAuthError::BunkerConnectionFailed(js_err_msg(&e))
                    }
                },
                Err(e) => e,
            };
            debug!(
                relay = super::auth_url_host(relay.as_str()),
                "nip46: restore failed on a relay"
            );
            signals.relay_failed(inflight, index, |_| RpcFailure::Socket(failure));
        }

        async fn send_rpc(&self, request: &NostrConnectRequest) -> Outcome {
            let ws = self.ensure_ws().await.map_err(RpcFailure::Socket)?;
            let result = self.send_on(&ws, request).await;
            let current = self.conn.ws.borrow().as_ref() == Some(&ws);
            if !current {
                return result;
            }
            let tear_down = self
                .conn
                .inflight
                .borrow_mut()
                .note_settled(result.as_ref().err());
            if tear_down {
                self.conn.retire_socket(&ws, false);
            }
            result
        }

        /// The one RPC body. Takes the socket so a handshake cannot finish on a different relay
        /// from the one it opened, and cannot reach `ensure_ws`.
        async fn send_on(&self, ws: &web_sys::WebSocket, request: &NostrConnectRequest) -> Outcome {
            if ws.ready_state() != web_sys::WebSocket::OPEN {
                debug!("nip46: the relay socket is not open");
                return Err(RpcFailure::Socket(NostrAuthError::BunkerConnectionFailed(
                    "relay socket is not open".into(),
                )));
            }
            let id = generate_request_id();
            let message = request_message(id.clone(), request, &self.perms);
            let event = request_event(
                &self.client_keys,
                self.remote_pubkey,
                &message,
                now_timestamp(),
            );
            #[cfg(feature = "tracing")]
            if let Err(failure) = &event {
                debug!(
                    method = %request.method(),
                    failure = failure.kind(),
                    "nip46: request could not be built"
                );
            }
            let event = event?;

            let (woken, slot, waker): (_, _, RpcWaker) = wake_pair();
            self.conn
                .inflight
                .borrow_mut()
                .insert(id.clone(), request.method(), event.id, waker);
            let _guard = RequestGuard::new(Rc::clone(&self.conn.inflight), id.clone());

            debug!(method = %request.method(), "nip46: request sent");
            ws.send_with_str(&event_frame(&event)).map_err(|e| {
                debug!("nip46: the socket refused the frame");
                RpcFailure::Socket(NostrAuthError::BunkerConnectionFailed(js_err_msg(&e)))
            })?;

            self.await_outcome(request.method(), &id, &woken, &slot)
                .await
        }

        async fn await_outcome(
            &self,
            #[cfg_attr(
                not(feature = "tracing"),
                expect(unused_variables, reason = "only the log lines read it")
            )]
            method: NostrConnectMethod,
            id: &str,
            woken: &Promise,
            slot: &RefCell<Option<Outcome>>,
        ) -> Outcome {
            #[cfg(feature = "tracing")]
            let started = js_sys::Date::now();
            let mut wait_secs = self.timeout_secs;
            loop {
                let timer = RpcTimer::start(wait_secs);
                let race = Promise::race(&Array::of2(woken, timer.fired()));
                let _ = JsFuture::from(race).await;
                if let Some(outcome) = slot.borrow_mut().take() {
                    debug!(
                        method = %method,
                        elapsed_ms = js_sys::Date::now() - started,
                        ok = outcome.is_ok(),
                        failure = outcome.as_ref().err().map(RpcFailure::kind),
                        "nip46: request answered"
                    );
                    return outcome;
                }
                let mut inflight = self.conn.inflight.borrow_mut();
                let action = PROMPTS.with(|prompts| {
                    prompts
                        .with_untracked(|list| inflight.on_deadline(id, presenter_mounted(), list))
                });
                match action {
                    DeadlineAction::Extend => {
                        debug!(
                            method = %method,
                            extra_secs = AUTH_URL_TIMEOUT_SECS,
                            "nip46: waiting for the user to approve"
                        );
                        wait_secs = AUTH_URL_TIMEOUT_SECS;
                    }
                    DeadlineAction::Timeout { signer_answered } => {
                        debug!(
                            method = %method,
                            elapsed_ms = js_sys::Date::now() - started,
                            signer_answered,
                            "nip46: request timed out"
                        );
                        return Err(inflight.timeout_failure(signer_answered));
                    }
                    DeadlineAction::AuthRequired => {
                        debug!(
                            method = %method,
                            "nip46: approval needed and no modal is mounted"
                        );
                        return Err(RpcFailure::AuthRequired);
                    }
                }
            }
        }
    }

    fn hex_of(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        })
    }

    fn generate_request_id() -> String {
        random_bytes(8).iter().fold(String::new(), |mut acc, b| {
            let _ = write!(acc, "{b:02X}");
            acc
        })
    }

    #[cfg(all(test, target_arch = "wasm32"))]
    #[expect(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        reason = "tests assert by unwrapping and indexing"
    )]
    mod ws_tests {
        use super::*;
        use crate::signers::test_ws;
        use nostr::event::FinalizeEvent as _;
        use wasm_bindgen_test::wasm_bindgen_test;

        fn session_on(relays: &[&str]) -> BunkerSession {
            let client_keys = Keys::generate();
            BunkerSession {
                public_key: client_keys.public_key(),
                bunker_uri: String::new(),
                timeout_secs: 1,
                perms: String::new(),
                remote_pubkey: Keys::generate().public_key(),
                client_keys,
                relays: relays.iter().map(|r| RelayUrl::parse(r).unwrap()).collect(),
                conn: SendWrapper::new(Rc::default()),
            }
        }

        #[wasm_bindgen_test]
        async fn follower_outlives_a_slow_first_relay() {
            test_ws::install();
            let s = session_on(&["wss://hang.example", "wss://ok.example"]);
            let (lead, follow) = futures::future::join(s.ensure_ws(), s.ensure_ws()).await;
            assert!(lead.is_ok(), "leader failed: {:?}", lead.err());
            assert!(follow.is_ok(), "follower failed: {:?}", follow.err());
        }

        #[wasm_bindgen_test]
        async fn refused_relay_url_is_never_quoted() {
            test_ws::install();
            js_sys::eval("globalThis.WebSocket = class { constructor(url) { throw new SyntaxError(`The URL '${url}' is invalid.`); } };").unwrap();
            let uri = format!(
                "bunker://{}?relay=wss%3A%2F%2Fu%3Atok%40r.example",
                Keys::generate().public_key().to_hex()
            );
            let err = BunkerSession::connect(&uri, 1).await.err().unwrap();
            test_ws::install();
            assert!(!format!("{err:?}").contains("tok"), "{err:?}");
        }

        #[wasm_bindgen_test]
        async fn oversize_request_fails_at_once_and_sends_nothing() {
            test_ws::install();
            let s = session_on(&["wss://ok.example"]);
            s.ensure_ws().await.unwrap();
            let ws = test_ws::sockets().get(0);
            test_ws::take_sent(&ws);
            let event = format!(
                r#"{{"kind":1,"content":"{}","tags":[],"created_at":1700000000}}"#,
                "a".repeat(70_000)
            );
            let err = s.sign_event(&event).await.unwrap_err();
            assert!(
                matches!(&err, NostrAuthError::SigningFailed(t) if t.contains("too large")),
                "{err:?}"
            );
            assert!(test_ws::take_sent(&ws).is_empty(), "a frame was sent");
        }

        async fn unproven_session_with_a_socket() -> (BunkerSession, JsValue) {
            test_ws::install();
            let s = session_on(&["wss://ok.example"]);
            s.ensure_ws().await.unwrap();
            let ws = test_ws::sockets().get(0);
            test_ws::take_sent(&ws);
            (s, ws)
        }

        #[wasm_bindgen_test]
        async fn oversize_nip44_encrypt_is_refused_before_the_proof_prompt() {
            let (s, ws) = unproven_session_with_a_socket().await;
            let peer = Keys::generate().public_key();
            let err = nip44_encrypt(&s, &peer, &"a".repeat(40_961))
                .await
                .unwrap_err();
            assert!(
                matches!(&err, NostrAuthError::EncryptionFailed(t) if t.contains("too large")),
                "{err:?}"
            );
            assert!(test_ws::take_sent(&ws).is_empty(), "a frame was sent");
        }

        #[wasm_bindgen_test]
        async fn oversize_nip44_decrypt_is_refused_before_the_proof_prompt() {
            let (s, ws) = unproven_session_with_a_socket().await;
            let other = Keys::generate();
            let ciphertext = nostr::nips::nip44::encrypt(
                other.secret_key(),
                &s.remote_pubkey,
                "a".repeat(40_961),
                nostr::nips::nip44::Version::V2,
            )
            .unwrap();
            let err = nip44_decrypt(&s, &other.public_key(), &ciphertext)
                .await
                .unwrap_err();
            assert!(
                matches!(&err, NostrAuthError::EncryptionFailed(t) if t.contains("too large")),
                "{err:?}"
            );
            assert!(test_ws::take_sent(&ws).is_empty(), "a frame was sent");
        }

        fn answer_frame(remote: &Keys, client: &Keys, request_frame: &str) -> String {
            signer_frame(
                remote,
                client,
                request_frame,
                |id| serde_json::json!({"id": id, "result": remote.public_key().to_hex()}),
            )
        }

        fn signer_frame(
            remote: &Keys,
            client: &Keys,
            request_frame: &str,
            body: impl FnOnce(&str) -> serde_json::Value,
        ) -> String {
            let Ok(nostr::message::ClientMessage::Event(request)) =
                nostr::message::ClientMessage::from_json(request_frame)
            else {
                unreachable!();
            };
            let plain = nostr::nips::nip44::decrypt(
                remote.secret_key(),
                &request.pubkey,
                request.content.as_str(),
            )
            .unwrap();
            let nostr::nips::nip46::NostrConnectMessage::Request { id, .. } =
                nostr::nips::nip46::NostrConnectMessage::from_json(plain).unwrap()
            else {
                unreachable!();
            };
            let answer = body(&id);
            let content = nostr::nips::nip44::encrypt(
                remote.secret_key(),
                &client.public_key(),
                answer.to_string(),
                nostr::nips::nip44::Version::V2,
            )
            .unwrap();
            let response = nostr::event::UnsignedEvent::new(
                remote.public_key(),
                now_timestamp(),
                nostr::event::Kind::NostrConnect,
                [nostr::event::Tag::public_key(client.public_key())],
                content,
            )
            .finalize(remote)
            .unwrap();
            nostr::message::RelayMessage::event(
                nostr::message::SubscriptionId::new("nip46-persistent"),
                response,
            )
            .as_json()
        }

        fn restore_uri(remote: &Keys, relays: &[&str]) -> String {
            let query = relays
                .iter()
                .map(|r| format!("relay=wss%3A%2F%2F{r}.example"))
                .collect::<Vec<_>>()
                .join("&");
            format!("bunker://{}?{query}", remote.public_key().to_hex())
        }

        fn socket_state(index: u32) -> f64 {
            js_sys::Reflect::get(&test_ws::sockets().get(index), &"readyState".into())
                .unwrap()
                .as_f64()
                .unwrap()
        }

        /// Polls `restore` until `want` request frames went out, returning `(socket, frame)` pairs.
        async fn sent_requests(
            restore: &mut core::pin::Pin<
                Box<impl core::future::Future<Output = Result<BunkerSession, NostrAuthError>>>,
            >,
            want: usize,
        ) -> Vec<(u32, String)> {
            use futures::future::{Either, select};
            let mut frames = Vec::new();
            while frames.len() < want {
                let Either::Right(_) = select(&mut *restore, Box::pin(test_ws::tick(1))).await
                else {
                    unreachable!("restore settled with no signer answering");
                };
                for (i, ws) in (0u32..).zip(test_ws::sockets().iter()) {
                    frames.extend(
                        test_ws::take_sent(&ws)
                            .into_iter()
                            .filter(|f| f.starts_with("[\"EVENT\""))
                            .map(|f| (i, f)),
                    );
                }
            }
            frames
        }

        #[wasm_bindgen_test]
        async fn restore_asks_every_relay_with_one_request_and_a_dead_relay_delays_nobody() {
            test_ws::install();
            let remote = Keys::generate();
            let client = Keys::generate();
            let uri = restore_uri(&remote, &["hang", "ok", "ok2"]);
            let secret_hex = client.secret_key().to_secret_hex();
            let mut restore = Box::pin(BunkerSession::reconnect(&uri, 30, &secret_hex));
            let frames = sent_requests(&mut restore, 2).await;
            let [(_, first), (winner, second)] = frames.as_slice() else {
                unreachable!("one request per live relay");
            };
            assert_eq!(first, second, "every relay gets the same request");
            test_ws::deliver(
                &test_ws::sockets().get(*winner),
                &answer_frame(&remote, &client, first),
            );
            let session = restore.await.unwrap();
            assert_eq!(session.public_key, remote.public_key());
            assert!(session.relays[0].as_str().contains("ok2"), "winner first");
            for i in 0..3 {
                let expected = if i == *winner { 1.0 } else { 3.0 };
                let state = socket_state(i);
                assert!(
                    (state - expected).abs() < f64::EPSILON,
                    "socket {i}: {state}"
                );
            }
        }

        #[wasm_bindgen_test]
        async fn restore_survives_a_relay_that_errors_and_moves_the_winner_first() {
            test_ws::install();
            let remote = Keys::generate();
            let client = Keys::generate();
            let uri = restore_uri(&remote, &["fail", "ok"]);
            let secret_hex = client.secret_key().to_secret_hex();
            let mut restore = Box::pin(BunkerSession::reconnect(&uri, 30, &secret_hex));
            let frames = sent_requests(&mut restore, 1).await;
            let [(winner, request)] = frames.as_slice() else {
                unreachable!("one live relay");
            };
            test_ws::deliver(
                &test_ws::sockets().get(*winner),
                &answer_frame(&remote, &client, request),
            );
            let session = restore.await.unwrap();
            assert!(session.relays[0].as_str().contains("ok.example"));
        }

        #[wasm_bindgen_test]
        async fn a_losing_relays_late_answer_is_ignored() {
            test_ws::install();
            let remote = Keys::generate();
            let client = Keys::generate();
            let uri = restore_uri(&remote, &["ok", "ok2"]);
            let secret_hex = client.secret_key().to_secret_hex();
            let mut restore = Box::pin(BunkerSession::reconnect(&uri, 30, &secret_hex));
            let frames = sent_requests(&mut restore, 2).await;
            let [(first, request), (second, _)] = frames.as_slice() else {
                unreachable!("one request per relay");
            };
            let answer = answer_frame(&remote, &client, request);
            test_ws::deliver(&test_ws::sockets().get(*second), &answer);
            test_ws::deliver(&test_ws::sockets().get(*first), &answer);
            let session = restore.await.unwrap();
            assert!(
                session.relays[0].as_str().contains("ok2"),
                "first answer wins"
            );
        }

        #[wasm_bindgen_test]
        async fn a_relay_refusing_the_subscription_does_not_end_the_restore() {
            test_ws::install();
            let remote = Keys::generate();
            let client = Keys::generate();
            let uri = restore_uri(&remote, &["ok", "ok2"]);
            let secret_hex = client.secret_key().to_secret_hex();
            let mut restore = Box::pin(BunkerSession::reconnect(&uri, 30, &secret_hex));
            let frames = sent_requests(&mut restore, 2).await;
            let [(refuser, request), (answerer, _)] = frames.as_slice() else {
                unreachable!("one request per relay");
            };
            let closed = nostr::message::RelayMessage::closed(
                nostr::message::SubscriptionId::new("nip46-persistent"),
                "auth-required: sign in",
            )
            .as_json();
            test_ws::deliver(&test_ws::sockets().get(*refuser), &closed);
            test_ws::deliver(
                &test_ws::sockets().get(*answerer),
                &answer_frame(&remote, &client, request),
            );
            let session = restore.await.unwrap();
            assert!(session.relays[0].as_str().contains("ok2"), "answerer first");
        }

        #[wasm_bindgen_test]
        async fn restore_reports_the_relay_refusal_when_every_relay_refuses() {
            test_ws::install();
            let remote = Keys::generate();
            let client = Keys::generate();
            let uri = restore_uri(&remote, &["ok", "ok2"]);
            let secret_hex = client.secret_key().to_secret_hex();
            let mut restore = Box::pin(BunkerSession::reconnect(&uri, 30, &secret_hex));
            let frames = sent_requests(&mut restore, 2).await;
            let closed = nostr::message::RelayMessage::closed(
                nostr::message::SubscriptionId::new("nip46-persistent"),
                "auth-required: sign in",
            )
            .as_json();
            for (socket, _) in &frames {
                test_ws::deliver(&test_ws::sockets().get(*socket), &closed);
            }
            let err = restore.await.err().unwrap();
            assert!(
                matches!(err, NostrAuthError::BunkerConnectionFailed(_)),
                "{err:?}"
            );
        }

        #[wasm_bindgen_test]
        async fn restore_reports_a_plain_refusal_when_every_relay_refuses() {
            test_ws::install();
            let remote = Keys::generate();
            let client = Keys::generate();
            let uri = restore_uri(&remote, &["ok", "ok2"]);
            let secret_hex = client.secret_key().to_secret_hex();
            let mut restore = Box::pin(BunkerSession::reconnect(&uri, 30, &secret_hex));
            let frames = sent_requests(&mut restore, 2).await;
            let closed = nostr::message::RelayMessage::closed(
                nostr::message::SubscriptionId::new("nip46-persistent"),
                "blocked: no",
            )
            .as_json();
            for (socket, _) in &frames {
                test_ws::deliver(&test_ws::sockets().get(*socket), &closed);
            }
            let err = restore.await.err().unwrap();
            assert!(
                matches!(&err, NostrAuthError::BunkerRelayRefused { reason } if reason.contains("blocked: no")),
                "{err:?}"
            );
        }

        #[wasm_bindgen_test]
        async fn restore_times_out_when_the_last_relay_never_asked_for_auth() {
            test_ws::install();
            let client = Keys::generate();
            let uri = restore_uri(&Keys::generate(), &["ok", "ok2"]);
            let secret_hex = client.secret_key().to_secret_hex();
            let mut restore = Box::pin(BunkerSession::reconnect(&uri, 1, &secret_hex));
            let frames = sent_requests(&mut restore, 2).await;
            let (first, _) = frames[0];
            test_ws::deliver(
                &test_ws::sockets().get(first),
                &nostr::message::RelayMessage::auth("c").as_json(),
            );
            let err = restore.await.err().unwrap();
            assert!(matches!(err, NostrAuthError::BunkerTimeout), "{err:?}");
        }

        #[wasm_bindgen_test]
        async fn restore_times_out_when_every_relay_opens_and_none_answers() {
            test_ws::install();
            let client = Keys::generate();
            let uri = restore_uri(&Keys::generate(), &["ok", "ok2"]);
            let secret_hex = client.secret_key().to_secret_hex();
            let err = BunkerSession::reconnect(&uri, 1, &secret_hex)
                .await
                .err()
                .unwrap();
            assert!(matches!(err, NostrAuthError::BunkerTimeout), "{err:?}");
        }

        #[wasm_bindgen_test]
        async fn restore_fails_when_every_relay_fails() {
            test_ws::install();
            let remote = Keys::generate();
            let client = Keys::generate();
            let uri = restore_uri(&remote, &["fail", "fail2"]);
            let secret_hex = client.secret_key().to_secret_hex();
            let err = BunkerSession::reconnect(&uri, 30, &secret_hex)
                .await
                .err()
                .unwrap();
            assert!(
                matches!(err, NostrAuthError::BunkerConnectionFailed(_)),
                "{err:?}"
            );
        }

        fn approval_frame(remote: &Keys, client: &Keys, request_frame: &str) -> String {
            signer_frame(
                remote,
                client,
                request_frame,
                |id| serde_json::json!({"id": id, "result": "auth_url", "error": "https://signer.example/approve"}),
            )
        }

        fn closed_frame(reason: &str) -> String {
            nostr::message::RelayMessage::closed(
                nostr::message::SubscriptionId::new("nip46-persistent"),
                reason,
            )
            .as_json()
        }

        async fn assert_pending(
            restore: &mut core::pin::Pin<
                Box<impl core::future::Future<Output = Result<BunkerSession, NostrAuthError>>>,
            >,
        ) {
            use futures::future::{Either, select};
            let Either::Right(_) = select(&mut *restore, Box::pin(test_ws::tick(20))).await else {
                unreachable!("restore settled early");
            };
        }

        #[wasm_bindgen_test]
        async fn a_losing_relay_dropping_after_another_relays_approval_link_keeps_the_restore() {
            for closed in [false, true] {
                test_ws::install();
                let remote = Keys::generate();
                let client = Keys::generate();
                let uri = restore_uri(&remote, &["ok", "ok2"]);
                let secret_hex = client.secret_key().to_secret_hex();
                let mut restore = Box::pin(BunkerSession::reconnect(&uri, 30, &secret_hex));
                let frames = sent_requests(&mut restore, 2).await;
                let request = &frames[0].1;
                let sockets = test_ws::sockets();
                test_ws::deliver(&sockets.get(1), &approval_frame(&remote, &client, request));
                if closed {
                    test_ws::deliver(&sockets.get(0), &closed_frame("blocked: no"));
                } else {
                    test_ws::remote_close(&sockets.get(0));
                }
                assert_pending(&mut restore).await;
                test_ws::deliver(&sockets.get(1), &answer_frame(&remote, &client, request));
                let session = restore.await.unwrap();
                assert!(session.relays[0].as_str().contains("ok2"));
            }
        }

        #[wasm_bindgen_test]
        async fn a_silent_relay_before_a_failing_one_reports_the_failure_like_trying_in_order() {
            test_ws::install();
            let client = Keys::generate();
            let uri = restore_uri(&Keys::generate(), &["ok", "fail"]);
            let secret_hex = client.secret_key().to_secret_hex();
            let err = BunkerSession::reconnect(&uri, 1, &secret_hex)
                .await
                .err()
                .unwrap();
            assert!(
                matches!(&err, NostrAuthError::BunkerConnectionFailed(text) if !text.contains("NIP-42")),
                "{err:?}"
            );
        }

        #[wasm_bindgen_test]
        async fn the_last_relays_refusal_is_reported_in_either_arrival_order() {
            for order in [[0, 1], [1, 0]] {
                test_ws::install();
                let client = Keys::generate();
                let uri = restore_uri(&Keys::generate(), &["ok", "ok2"]);
                let secret_hex = client.secret_key().to_secret_hex();
                let mut restore = Box::pin(BunkerSession::reconnect(&uri, 30, &secret_hex));
                sent_requests(&mut restore, 2).await;
                let reasons = ["auth-required: sign in", "blocked: no"];
                for i in order {
                    test_ws::deliver(
                        &test_ws::sockets().get(i),
                        &closed_frame(reasons[i as usize]),
                    );
                }
                let err = restore.await.err().unwrap();
                assert!(
                    matches!(&err, NostrAuthError::BunkerRelayRefused { reason } if reason.contains("blocked: no")),
                    "{order:?}: {err:?}"
                );
            }
        }

        #[wasm_bindgen_test]
        async fn a_later_relays_fatal_failure_waits_for_an_earlier_relay_that_answers() {
            test_ws::install();
            let remote = Keys::generate();
            let client = Keys::generate();
            let uri = restore_uri(&remote, &["ok", "ok2"]);
            let secret_hex = client.secret_key().to_secret_hex();
            let mut restore = Box::pin(BunkerSession::reconnect(&uri, 30, &secret_hex));
            let frames = sent_requests(&mut restore, 2).await;
            let request = &frames[0].1;
            let sockets = test_ws::sockets();
            test_ws::deliver(&sockets.get(1), &approval_frame(&remote, &client, request));
            test_ws::deliver(&sockets.get(1), &closed_frame("blocked: no"));
            assert_pending(&mut restore).await;
            test_ws::deliver(&sockets.get(0), &answer_frame(&remote, &client, request));
            let session = restore.await.unwrap();
            assert!(session.relays[0].as_str().contains("ok.example"));
        }

        #[wasm_bindgen_test]
        async fn a_later_relays_fatal_failure_settles_once_the_earlier_relays_fail() {
            test_ws::install();
            let remote = Keys::generate();
            let client = Keys::generate();
            let uri = restore_uri(&remote, &["ok", "ok2", "ok3"]);
            let secret_hex = client.secret_key().to_secret_hex();
            let mut restore = Box::pin(BunkerSession::reconnect(&uri, 30, &secret_hex));
            let frames = sent_requests(&mut restore, 3).await;
            let request = &frames[0].1;
            let sockets = test_ws::sockets();
            test_ws::deliver(&sockets.get(1), &approval_frame(&remote, &client, request));
            test_ws::deliver(&sockets.get(1), &closed_frame("blocked: fatal"));
            test_ws::deliver(&sockets.get(0), &closed_frame("blocked: first"));
            let err = {
                use futures::future::{Either, select};
                match select(restore, Box::pin(test_ws::tick(20))).await {
                    Either::Left((result, _)) => result.err().unwrap(),
                    Either::Right(_) => unreachable!("restore did not settle early"),
                }
            };
            assert!(
                matches!(&err, NostrAuthError::BunkerRelayRefused { reason } if reason.contains("blocked: fatal")),
                "{err:?}"
            );
        }

        #[wasm_bindgen_test]
        async fn pairing_sends_the_configured_perms() {
            use futures::future::{Either, select};
            test_ws::install();
            let remote = Keys::generate();
            let uri = format!(
                "bunker://{}?relay=wss%3A%2F%2Fok.example",
                remote.public_key().to_hex()
            );
            let mut pairing = Box::pin(BunkerSession::connect_with_perms(&uri, 1, "sign_event:1"));
            let mut sent = Vec::new();
            let frame = loop {
                let Either::Right(_) = select(&mut pairing, Box::pin(test_ws::tick(1))).await
                else {
                    unreachable!("pairing settled with no signer answering");
                };
                if let Some(ws) = test_ws::sockets().iter().next() {
                    sent.extend(test_ws::take_sent(&ws));
                }
                if let Some(frame) = sent.iter().find(|f| f.starts_with("[\"EVENT\"")) {
                    break frame.clone();
                }
            };
            let Ok(nostr::message::ClientMessage::Event(event)) =
                nostr::message::ClientMessage::from_json(frame)
            else {
                unreachable!();
            };
            let plain = nostr::nips::nip44::decrypt(
                remote.secret_key(),
                &event.pubkey,
                event.content.as_str(),
            )
            .unwrap();
            let nostr::nips::nip46::NostrConnectMessage::Request { params, .. } =
                nostr::nips::nip46::NostrConnectMessage::from_json(plain).unwrap()
            else {
                unreachable!();
            };
            assert_eq!(params.get(2).map(String::as_str), Some("sign_event:1"));
        }

        #[wasm_bindgen_test]
        async fn follower_survives_a_cancelled_leader() {
            use futures::FutureExt as _;
            test_ws::install();
            let s = session_on(&["wss://ok.example"]);
            let mut lead = Box::pin(s.ensure_ws());
            let mut follow = Box::pin(s.ensure_ws());
            assert!((&mut lead).now_or_never().is_none());
            assert!((&mut follow).now_or_never().is_none());
            drop(lead);
            assert!(
                follow.await.is_ok(),
                "follower failed after its leader was dropped"
            );
        }

        async fn follow_three_cancelled_leaders<F, Fut>(
            s: &Rc<BunkerSession>,
            call: F,
        ) -> futures::channel::oneshot::Receiver<Result<(), NostrAuthError>>
        where
            F: Fn(Rc<BunkerSession>) -> Fut,
            Fut: Future<Output = Result<(), NostrAuthError>> + 'static,
        {
            use futures::FutureExt as _;
            let mut leader = Box::pin(call(Rc::clone(s)));
            assert!((&mut leader).now_or_never().is_none());
            let mut follower = Box::pin(call(Rc::clone(s)));
            assert!((&mut follower).now_or_never().is_none());
            let (tx, rx) = futures::channel::oneshot::channel();
            wasm_bindgen_futures::spawn_local(async move {
                let _ = tx.send(follower.await);
            });
            for _ in 0..2 {
                drop(leader);
                leader = Box::pin(call(Rc::clone(s)));
                assert!((&mut leader).now_or_never().is_none());
                test_ws::tick(0).await;
            }
            drop(leader);
            rx
        }

        #[wasm_bindgen_test]
        async fn ws_follower_leads_after_repeated_cancelled_leaders() {
            test_ws::install();
            let s = Rc::new(session_on(&["wss://ok.example"]));
            let rx =
                follow_three_cancelled_leaders(
                    &s,
                    |s| async move { s.ensure_ws().await.map(|_| ()) },
                )
                .await;
            let outcome = rx.await.unwrap();
            assert!(outcome.is_ok(), "follower gave up: {outcome:?}");
        }

        #[wasm_bindgen_test]
        async fn proof_follower_rechecks_proven_after_repeated_cancelled_leaders() {
            test_ws::install();
            let s = Rc::new(session_on(&["wss://ok.example"]));
            let rx = follow_three_cancelled_leaders(&s, |s| async move { ensure_proven(&s).await })
                .await;
            s.conn.proven.set(true);
            let outcome = rx.await.unwrap();
            assert!(outcome.is_ok(), "follower gave up: {outcome:?}");
        }
    }
}

#[cfg(feature = "ssr")]
mod imp {
    use nostr::event::{Event, UnsignedEvent};
    use nostr::key::PublicKey;

    use super::BunkerSession;
    use crate::signers::NOT_ON_SERVER;
    use crate::types::NostrAuthError;

    pub(super) async fn connect(
        _uri: &str,
        _timeout_secs: u32,
        _perms: &str,
    ) -> Result<BunkerSession, NostrAuthError> {
        Err(NostrAuthError::BunkerConnectionFailed(NOT_ON_SERVER.into()))
    }

    pub(super) async fn reconnect(
        _uri_without_secret: &str,
        _timeout_secs: u32,
        _client_secret_hex: &str,
    ) -> Result<BunkerSession, NostrAuthError> {
        Err(NostrAuthError::BunkerConnectionFailed(NOT_ON_SERVER.into()))
    }

    pub(super) async fn sign(
        _session: &BunkerSession,
        _request: UnsignedEvent,
    ) -> Result<Event, NostrAuthError> {
        Err(NostrAuthError::SigningFailed(NOT_ON_SERVER.into()))
    }

    pub(super) async fn nip44_encrypt(
        _session: &BunkerSession,
        _peer: &PublicKey,
        _plaintext: &str,
    ) -> Result<String, NostrAuthError> {
        Err(NostrAuthError::EncryptionUnavailable)
    }

    pub(super) async fn nip44_decrypt(
        _session: &BunkerSession,
        _peer: &PublicKey,
        _ciphertext: &str,
    ) -> Result<String, NostrAuthError> {
        Err(NostrAuthError::EncryptionUnavailable)
    }

    pub(super) const fn close(_session: &BunkerSession) {}

    /// No state may cross requests.
    pub(super) const fn current_auth_url() -> Option<String> {
        None
    }

    pub(super) const fn auth_url_host(_url: &str) -> Option<String> {
        None
    }

    pub(super) const fn uri_to_persist(_session: &BunkerSession) -> Option<String> {
        None
    }

    pub(super) const fn dismiss_auth_prompt() {}

    pub(super) const fn current_auth_prompt_id() -> Option<String> {
        None
    }

    pub(super) const fn dismiss_auth_prompt_id(_id: &str) {}

    pub(super) const fn register_auth_presenter() {}

    pub(super) const fn unregister_auth_presenter() {}
}

#[cfg(test)]
#[cfg(not(feature = "ssr"))]
#[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
mod tests {
    use super::*;
    use crate::signers::nip46_protocol::{Inflight, parse_auth_url};
    use core::cell::RefCell;
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    use nostr::event::EventId;
    use nostr::nips::nip46::NostrConnectMethod;
    use std::rc::Rc;

    fn session() -> BunkerSession {
        let client_keys = Keys::generate();
        BunkerSession {
            public_key: client_keys.public_key(),
            bunker_uri: String::new(),
            timeout_secs: 1,
            perms: String::new(),
            remote_pubkey: client_keys.public_key(),
            client_keys,
            relays: Vec::new(),
            conn: send_wrapper::SendWrapper::new(Rc::default()),
        }
    }

    #[test]
    fn clones_share_one_connection() {
        let a = session();
        let b = a.clone();
        assert!(Rc::ptr_eq(&a.conn, &b.conn));
        drop(b);
        assert!(!a.conn.closed.get());
    }

    // Reaching `web_sys` would panic natively, so this also pins the check's place at the top.
    #[test]
    fn closed_session_refuses_before_any_socket() {
        let s = session();
        s.conn.close();
        let event = r#"{"kind":1,"content":"x","tags":[],"created_at":1700000000}"#;
        let polled = pin!(s.sign_event(event)).poll(&mut Context::from_waker(Waker::noop()));
        assert!(matches!(
            polled,
            Poll::Ready(Err(NostrAuthError::BunkerSessionClosed))
        ));
    }

    #[test]
    fn closed_session_through_traits() {
        use crate::signers::signer_traits::tests::{ready, unsigned};
        use core::error::Error as _;
        use nostr::event::{AsyncSignEvent, FinalizeEventAsync};
        use nostr::key::AsyncGetPublicKey;
        let s = session();
        let pk = s.public_key;
        s.conn.close();
        let auth = crate::types::AuthResult::Bunker(Box::new(s));
        let direct = ready(auth.sign_event_async(unsigned(pk)));
        assert!(matches!(direct, Err(NostrAuthError::BunkerSessionClosed)));
        let wrapped = ready(unsigned(pk).finalize_async(&auth)).unwrap_err();
        let source = wrapped
            .source()
            .and_then(|e| e.downcast_ref::<NostrAuthError>());
        assert!(matches!(source, Some(NostrAuthError::BunkerSessionClosed)));
        #[cfg(not(target_arch = "wasm32"))]
        {
            use nostr::event::{EventBuilder, Kind};
            let built =
                ready(EventBuilder::new(Kind::TextNote, "hi").finalize_async(&auth)).unwrap_err();
            let source = built
                .source()
                .and_then(|e| e.downcast_ref::<NostrAuthError>());
            assert!(matches!(source, Some(NostrAuthError::BunkerSessionClosed)));
        }
        assert_eq!(ready(auth.get_public_key_async()).unwrap(), pk);
    }

    #[test]
    fn closed_session_nip44() {
        use crate::signers::signer_traits::tests::{off_curve, ready};
        use nostr::nips::nip44::AsyncNip44;
        let s = session();
        let peer = Keys::generate().public_key();
        let bad = off_curve();
        let auth = crate::types::AuthResult::Bunker(Box::new(s.clone()));
        let closed = |got: Result<String, NostrAuthError>| {
            assert!(matches!(got, Err(NostrAuthError::BunkerSessionClosed)));
        };
        let invalid = |got: Result<String, NostrAuthError>| {
            assert!(matches!(got, Err(NostrAuthError::InvalidPublicKey(_))));
        };
        invalid(ready(auth.nip44_encrypt(&bad, "x")));
        invalid(ready(auth.nip44_decrypt(&bad, "x")));
        s.conn.close();
        invalid(ready(auth.nip44_encrypt(&bad, "x")));
        invalid(ready(auth.nip44_decrypt(&bad, "x")));
        invalid(ready(s.nip44_encrypt(&bad, "x")));
        invalid(ready(s.nip44_decrypt(&bad, "x")));
        closed(ready(auth.nip44_encrypt(&peer, "x")));
        closed(ready(auth.nip44_decrypt(&peer, "x")));
        closed(ready(auth.nip44_encrypt_async(&peer, "x")));
        closed(ready(auth.nip44_decrypt_async(&peer, "x")));
        #[cfg(not(target_arch = "wasm32"))]
        {
            use core::error::Error as _;
            use nostr::event::FinalizeEvent;
            use nostr::nips::nip59::{GiftWrapBuilder, UnwrappedGift};
            let sender = Keys::generate();
            let wrap = GiftWrapBuilder::new(
                s.public_key,
                crate::signers::signer_traits::tests::unsigned(sender.public_key()),
            )
            .finalize(&sender)
            .unwrap();
            let err = ready(UnwrappedGift::from_gift_wrap_async(&auth, &wrap)).unwrap_err();
            assert_eq!(err.kind(), nostr::error::ErrorKind::Crypto);
            let source = err
                .source()
                .and_then(|e| e.downcast_ref::<NostrAuthError>());
            assert!(matches!(source, Some(NostrAuthError::BunkerSessionClosed)));
        }
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen_test::wasm_bindgen_test]
    async fn closed_session_through_trait_on_wasm() {
        use crate::signers::signer_traits::tests::unsigned;
        use nostr::event::AsyncSignEvent;
        use nostr::nips::nip44::AsyncNip44;
        let s = session();
        let pk = s.public_key;
        s.conn.close();
        let auth = crate::types::AuthResult::Bunker(Box::new(s));
        let r = auth.sign_event_async(unsigned(pk)).await;
        assert!(matches!(r, Err(NostrAuthError::BunkerSessionClosed)));
        let enc = auth.nip44_encrypt_async(&pk, "x").await;
        assert!(matches!(enc, Err(NostrAuthError::BunkerSessionClosed)));
        let dec = auth.nip44_decrypt_async(&pk, "x").await;
        assert!(matches!(dec, Err(NostrAuthError::BunkerSessionClosed)));
    }

    #[test]
    fn persisted_uri_never_carries_a_secret() {
        let mut s = session();
        s.relays = vec![RelayUrl::parse("wss://r.example").unwrap()];
        s.bunker_uri = format!(
            "bunker://{}?relay=wss%3A%2F%2Fr.example&secret=s3",
            s.remote_pubkey.to_hex()
        );
        let Some(crate::types::PersistedSession::Bunker { uri: stored, .. }) =
            crate::types::AuthResult::Bunker(Box::new(s)).to_persisted_session()
        else {
            unreachable!("a bunker session persists as a bunker");
        };
        assert!(!stored.contains("secret"), "{stored}");
    }

    #[test]
    fn debug_redacts_bunker() {
        let mut s = session();
        s.bunker_uri = "bunker://abc?relay=wss%3A%2F%2Frelay.example&secret=TOPSECRET".to_owned();
        let pk = s.public_key.to_hex();
        let auth = crate::types::AuthResult::Bunker(Box::new(s));
        assert_eq!(
            format!("{auth:?}"),
            format!("Bunker {{ public_key: PublicKey({pk}) }}")
        );
        assert_eq!(
            format!("{auth:#?}"),
            format!("Bunker {{\n    public_key: PublicKey({pk}),\n}}")
        );
    }

    #[test]
    fn guard_drop_removes_entry_and_prompt() {
        let inflight = Rc::new(RefCell::new(Inflight::<()>::default()));
        inflight.borrow_mut().insert(
            "a".to_owned(),
            NostrConnectMethod::SignEvent,
            EventId::from_byte_array([1; 32]),
            (),
        );
        let guard = imp::RequestGuard::new(Rc::clone(&inflight), "a".to_owned());
        imp::show_prompt(
            "a".to_owned(),
            parse_auth_url("https://s.example/a").unwrap(),
        );
        assert!(inflight.borrow().contains("a"));
        assert_eq!(current_auth_url().as_deref(), Some("https://s.example/a"));
        drop(guard);
        assert!(!inflight.borrow().contains("a"));
        assert_eq!(current_auth_url(), None);
    }

    #[test]
    fn dismissing_by_id_leaves_the_others() {
        imp::show_prompt(
            "a".to_owned(),
            parse_auth_url("https://s.example/a").unwrap(),
        );
        imp::show_prompt(
            "b".to_owned(),
            parse_auth_url("https://s.example/b").unwrap(),
        );
        assert_eq!(current_auth_prompt_id().as_deref(), Some("b"));
        dismiss_auth_prompt_id("b");
        dismiss_auth_prompt_id("b");
        assert_eq!(current_auth_url().as_deref(), Some("https://s.example/a"));
        dismiss_auth_prompt_id("a");
        assert_eq!(current_auth_prompt_id(), None);
    }
}

#[cfg(test)]
#[cfg(feature = "ssr")]
pub(super) mod server_tests {
    use super::super::server_tests::{ready, text};
    use super::*;
    use crate::signers::signer_traits::tests::{UNAVAILABLE, off_curve};

    pub(in crate::signers) fn bunker() -> BunkerSession {
        let client_keys = Keys::generate();
        BunkerSession {
            public_key: client_keys.public_key(),
            bunker_uri: String::new(),
            timeout_secs: 1,
            perms: String::new(),
            remote_pubkey: client_keys.public_key(),
            client_keys,
            relays: Vec::new(),
        }
    }

    #[test]
    fn nip46_server_stubs() {
        let s = bunker();
        assert_eq!(
            text(ready(BunkerSession::connect("bunker://x", 1))),
            "Bunker connection failed: not available on server"
        );
        assert_eq!(
            text(ready(s.sign(
                crate::signers::signer_traits::tests::unsigned(s.public_key)
            ))),
            "Signing failed: not available on server"
        );
        let peer = Keys::generate().public_key();
        let bad = off_curve();
        assert_eq!(text(ready(s.nip44_encrypt(&peer, "b"))), UNAVAILABLE);
        assert_eq!(text(ready(s.nip44_decrypt(&peer, "b"))), UNAVAILABLE);
        let enc = ready(s.nip44_encrypt(&bad, "b"));
        assert!(matches!(enc, Err(NostrAuthError::InvalidPublicKey(_))));
        let dec = ready(s.nip44_decrypt(&bad, "b"));
        assert!(matches!(dec, Err(NostrAuthError::InvalidPublicKey(_))));
        let auth = crate::types::AuthResult::Bunker(Box::new(s));
        assert_eq!(text(ready(auth.nip44_encrypt(&peer, "b"))), UNAVAILABLE);
        assert_eq!(text(ready(auth.nip44_decrypt(&peer, "b"))), UNAVAILABLE);
    }

    #[test]
    fn close_does_nothing_on_server() {
        let s = bunker();
        s.close();
        let auth = crate::types::AuthResult::Bunker(Box::new(s));
        auth.close_session();
        assert_eq!(
            text(ready(auth.sign(
                crate::signers::signer_traits::tests::unsigned(auth.public_key())
            ))),
            "Signing failed: not available on server"
        );
        let peer = Keys::generate().public_key();
        assert_eq!(text(ready(auth.nip44_encrypt(&peer, "b"))), UNAVAILABLE);
        assert_eq!(text(ready(auth.nip44_decrypt(&peer, "b"))), UNAVAILABLE);
    }

    #[test]
    fn bunker_reports_server_stub_through_trait() {
        use crate::signers::signer_traits::tests::{ready, unsigned};
        use nostr::event::AsyncSignEvent;
        let s = bunker();
        let pk = s.public_key;
        s.close();
        let auth = crate::types::AuthResult::Bunker(Box::new(s));
        assert_eq!(
            text(ready(auth.sign_event_async(unsigned(pk)))),
            "Signing failed: not available on server"
        );
    }

    #[test]
    fn prompt_facades_do_nothing_on_server() {
        register_auth_presenter();
        dismiss_auth_prompt();
        dismiss_auth_prompt_id("a");
        assert_eq!(current_auth_prompt_id(), None);
        unregister_auth_presenter();
        assert_eq!(current_auth_url(), None);
    }
}
