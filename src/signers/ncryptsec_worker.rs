use super::raw_key::RawKeySession;
use crate::types::NostrAuthError;

impl RawKeySession {
    /// Decrypt a NIP-49 `ncryptsec1...` string in a dedicated web worker, so scrypt does not freeze
    /// the page and its memory is freed with the worker.
    ///
    /// Without a URL this decrypts on the main thread like [`RawKeySession::from_ncryptsec`], after
    /// yielding for a paint. With one it never does. Dropping the future terminates the worker.
    ///
    /// # Errors
    ///
    /// The same errors as [`RawKeySession::from_ncryptsec`], plus
    /// [`NostrAuthError::NcryptsecWorkerFailed`] and [`NostrAuthError::NcryptsecDecryptAborted`].
    pub(crate) async fn from_ncryptsec_off_thread(
        ncryptsec: &str,
        password: &str,
        worker_url: Option<&str>,
    ) -> Result<Self, NostrAuthError> {
        imp::from_ncryptsec_off_thread(ncryptsec, password, worker_url)
            .await
            .map(|session| session.with_ncryptsec(ncryptsec))
    }
}

/// Run the ncryptsec worker. Call it once, from the worker bin's `main` (Trunk) or after `init(...)`
/// in a module worker (cargo-leptos, through the JS name `leptosNostrAuthNcryptsecWorker`).
///
/// It does nothing outside a dedicated worker, and nothing under `ssr`.
#[cfg_attr(
    feature = "hydrate",
    wasm_bindgen::prelude::wasm_bindgen(js_name = "leptosNostrAuthNcryptsecWorker")
)]
#[cfg_attr(
    feature = "ssr",
    expect(clippy::missing_const_for_fn, reason = "only the server stub is const")
)]
pub fn run_ncryptsec_worker() {
    imp::run_worker();
}

#[cfg(not(feature = "ssr"))]
mod imp {
    use core::cell::{Cell, RefCell};
    use std::rc::Rc;

    use js_sys::{Array, Promise, Uint8Array};
    use nostr::key::SecretKey;
    use wasm_bindgen::prelude::*;
    use wasm_bindgen_futures::JsFuture;
    use web_sys::{DedicatedWorkerGlobalScope, MessageEvent, Worker, WorkerOptions, WorkerType};
    use zeroize::Zeroizing;

    use crate::signers::browser::{RpcTimer, make_rpc_promise};
    use crate::signers::raw_key::{RawKeySession, decrypt_payload, parse_ncryptsec};
    use crate::signers::sanitize_remote_text;
    use crate::types::NostrAuthError;

    const VERSION: u32 = 1;
    const READY: &str = "leptos-nostr-auth/ncryptsec-worker";
    /// Long enough to fetch and compile the worker over a slow link such as Tor: a worker terminated
    /// while it loads starts the next attempt from nothing.
    const READY_TIMEOUT_SECS: u32 = 60;
    const REPLY_BASE_SECS: u32 = 60;
    const KEY_LEN: u32 = 32;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Status {
        Key,
        WrongPassword,
        Invalid,
    }

    impl Status {
        const fn tag(self) -> &'static str {
            match self {
                Self::Key => "key",
                Self::WrongPassword => "wrong-password",
                Self::Invalid => "invalid",
            }
        }

        fn from_tag(tag: &str) -> Option<Self> {
            [Self::Key, Self::WrongPassword, Self::Invalid]
                .into_iter()
                .find(|status| status.tag() == tag)
        }
    }

    /// Only a stale or foreign script can send anything but the current ready message.
    fn check_ready(tag: Option<&str>, version_matches: bool) -> Result<(), NostrAuthError> {
        if tag == Some(READY) && version_matches {
            Ok(())
        } else {
            Err(NostrAuthError::NcryptsecWorkerFailed)
        }
    }

    /// `Ok` means the body holds the key.
    fn check_reply(
        status: Option<&str>,
        key_len: Option<u32>,
        text: Option<String>,
    ) -> Result<(), NostrAuthError> {
        match (status.and_then(Status::from_tag), text) {
            (Some(Status::Key), _) if key_len == Some(KEY_LEN) => Ok(()),
            (Some(Status::WrongPassword), _) => Err(NostrAuthError::WrongPassword),
            (Some(Status::Invalid), Some(text)) => Err(NostrAuthError::InvalidNcryptsec(
                sanitize_remote_text(&text),
            )),
            _ => Err(NostrAuthError::NcryptsecDecryptAborted),
        }
    }

    /// `decrypt_payload` returns only `WrongPassword` and `InvalidNcryptsec`.
    fn reply_status(error: &NostrAuthError) -> (Status, Option<String>) {
        match error {
            NostrAuthError::WrongPassword => (Status::WrongPassword, None),
            NostrAuthError::InvalidNcryptsec(text) => (Status::Invalid, Some(text.clone())),
            other => (Status::Invalid, Some(other.to_string())),
        }
    }

    fn read_ready(data: &JsValue) -> Result<(), NostrAuthError> {
        if !Array::is_array(data) {
            return Err(NostrAuthError::NcryptsecWorkerFailed);
        }
        let data: &Array = data.unchecked_ref();
        check_ready(data.get(0).as_string().as_deref(), data.get(1) == VERSION)
    }

    fn read_reply(data: &JsValue) -> Result<SecretKey, NostrAuthError> {
        if !Array::is_array(data) {
            return Err(NostrAuthError::NcryptsecDecryptAborted);
        }
        let data: &Array = data.unchecked_ref();
        let status = data.get(0).as_string();
        let body_value = data.get(1);
        let body = body_value.dyn_ref::<Uint8Array>();
        let mut key = Zeroizing::new([0_u8; 32]);
        let body_len = body.map(|body| {
            let len = body.length();
            if len == KEY_LEN {
                body.copy_to(key.as_mut_slice());
            }
            body.fill(0, 0, len);
            len
        });
        check_reply(status.as_deref(), body_len, body_value.as_string())?;
        SecretKey::from_slice(key.as_slice())
            .ok()
            .ok_or(NostrAuthError::NcryptsecDecryptAborted)
    }

    enum WorkerEvent {
        Message(JsValue),
        Error,
    }

    #[derive(Default)]
    struct Inbox {
        event: Option<WorkerEvent>,
        wake: Option<js_sys::Function>,
    }

    /// Dropping it terminates the worker, which frees all its memory, scrypt scratch included.
    struct WorkerGuard {
        worker: Worker,
        inbox: Rc<RefCell<Inbox>>,
        _on_message: Closure<dyn FnMut(MessageEvent)>,
        _on_error: Closure<dyn FnMut(web_sys::Event)>,
    }

    fn deliver(inbox: &RefCell<Inbox>, event: WorkerEvent) {
        let wake = {
            let mut inbox = inbox.borrow_mut();
            if inbox.event.is_none() {
                inbox.event = Some(event);
            }
            inbox.wake.take()
        };
        if let Some(wake) = wake {
            let _ = wake.call0(&JsValue::UNDEFINED);
        }
    }

    impl WorkerGuard {
        fn new(worker: Worker) -> Self {
            let inbox = Rc::new(RefCell::new(Inbox::default()));
            let on_message = {
                let inbox = Rc::clone(&inbox);
                Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
                    deliver(&inbox, WorkerEvent::Message(event.data()));
                })
            };
            let on_error = {
                let inbox = Rc::clone(&inbox);
                Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
                    deliver(&inbox, WorkerEvent::Error);
                })
            };
            worker.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
            worker.set_onerror(Some(on_error.as_ref().unchecked_ref()));
            // A reply that cannot be deserialized fires only `messageerror`.
            worker.set_onmessageerror(Some(on_error.as_ref().unchecked_ref()));
            Self {
                worker,
                inbox,
                _on_message: on_message,
                _on_error: on_error,
            }
        }

        /// `None` means the timer fired.
        async fn next(&self, timeout_secs: u32) -> Option<WorkerEvent> {
            // Safe because the ready-phase future runs on through the post and into the reply wait
            // within one microtask checkpoint, so no worker event can slip in between.
            self.inbox.borrow_mut().event = None;
            let (woken, resolve, _) = make_rpc_promise();
            self.inbox.borrow_mut().wake = Some(resolve);
            let timer = RpcTimer::start(timeout_secs);
            let race = Promise::race(&Array::of2(&woken, timer.fired()));
            let _ = JsFuture::from(race).await;
            self.inbox.borrow_mut().event.take()
        }
    }

    impl Drop for WorkerGuard {
        fn drop(&mut self) {
            self.worker.set_onmessage(None);
            self.worker.set_onerror(None);
            self.worker.set_onmessageerror(None);
            self.worker.terminate();
            let wake = self.inbox.borrow_mut().wake.take();
            if let Some(wake) = wake {
                // `JsFuture` frees its callbacks only when its promise settles, so a cancelled
                // future would leak them if this did not settle it.
                let _ = wake.call0(&JsValue::UNDEFINED);
            }
        }
    }

    /// Give the browser a chance to paint before scrypt blocks the thread: two frames, or a 200 ms timer
    /// that browsers may throttle in a background tab. Best effort, no paint is guaranteed. A frame
    /// slower than the timer also starts scrypt before the paint.
    async fn yield_for_paint() {
        // rAF never fires in a hidden tab, so a backgrounded login would otherwise stall until refocus.
        const PAINT_WAIT_MS: u32 = 200;
        let Some(window) = web_sys::window() else {
            return;
        };
        let (promise, resolve, _) = make_rpc_promise();
        let second_frame = Closure::once(move || {
            let _ = resolve.call0(&JsValue::UNDEFINED);
        });
        let frame = Rc::new(Cell::new(None));
        let _cancel = CancelFrame {
            window: window.clone(),
            frame: Rc::clone(&frame),
        };
        let first_frame = {
            let window = window.clone();
            let frame = Rc::clone(&frame);
            let second = second_frame
                .as_ref()
                .unchecked_ref::<js_sys::Function>()
                .clone();
            Closure::once(move || frame.set(window.request_animation_frame(&second).ok()))
        };
        frame.set(
            window
                .request_animation_frame(first_frame.as_ref().unchecked_ref())
                .ok(),
        );
        let timer = RpcTimer::start_ms(PAINT_WAIT_MS);
        let _ = JsFuture::from(Promise::race(&Array::of2(&promise, timer.fired()))).await;
    }

    /// A frame callback left pending after its closure drops would throw when it fires.
    struct CancelFrame {
        window: web_sys::Window,
        frame: Rc<Cell<Option<i32>>>,
    }

    impl Drop for CancelFrame {
        fn drop(&mut self) {
            if let Some(id) = self.frame.take() {
                let _ = self.window.cancel_animation_frame(id);
            }
        }
    }

    fn spawn(url: &str) -> Option<Worker> {
        let options = WorkerOptions::new();
        options.set_type(WorkerType::Module);
        Worker::new_with_options(url, &options).ok()
    }

    pub(super) async fn from_ncryptsec_off_thread(
        ncryptsec: &str,
        password: &str,
        worker_url: Option<&str>,
    ) -> Result<RawKeySession, NostrAuthError> {
        let encrypted = parse_ncryptsec(ncryptsec)?;
        #[cfg(feature = "tracing")]
        let started = js_sys::Date::now();
        let Some(url) = worker_url else {
            debug!("ncryptsec: no worker configured; decrypting on the main thread");
            yield_for_paint().await;
            let result = RawKeySession::decrypt_bare(ncryptsec, password);
            debug!(
                decrypted = result.is_ok(),
                elapsed_ms = js_sys::Date::now() - started,
                "ncryptsec: main-thread decrypt finished"
            );
            return result;
        };
        let worker = spawn(url).ok_or_else(|| {
            debug!("ncryptsec: the worker could not start");
            NostrAuthError::NcryptsecWorkerFailed
        })?;
        debug!("ncryptsec: worker started");
        let guard = WorkerGuard::new(worker);
        match guard.next(READY_TIMEOUT_SECS).await {
            Some(WorkerEvent::Message(data)) => read_ready(&data).inspect_err(|_| {
                debug!("ncryptsec: the worker's ready message was refused");
            })?,
            Some(WorkerEvent::Error) => {
                debug!("ncryptsec: the worker errored before it was ready");
                return Err(NostrAuthError::NcryptsecWorkerFailed);
            }
            None => {
                debug!("ncryptsec: the worker was not ready in time");
                return Err(NostrAuthError::NcryptsecWorkerFailed);
            }
        }
        trace!("ncryptsec: worker ready");

        let payload = Uint8Array::from(encrypted.as_vec().as_slice());
        let password_bytes = Uint8Array::from(password.as_bytes());
        let posted = guard.worker.post_message_with_transfer(
            &Array::of2(&payload, &password_bytes),
            &Array::of2(&payload.buffer(), &password_bytes.buffer()),
        );
        if posted.is_err() {
            debug!("ncryptsec: posting to the worker failed");
            payload.fill(0, 0, payload.length());
            password_bytes.fill(0, 0, password_bytes.length());
            return Err(NostrAuthError::NcryptsecDecryptAborted);
        }

        let reply = await_reply(&guard, reply_timeout_secs(encrypted.log_n())).await;
        debug!(
            decrypted = reply.is_ok(),
            elapsed_ms = js_sys::Date::now() - started,
            "ncryptsec: worker decrypt finished"
        );
        Ok(RawKeySession::from_secret_key(reply?))
    }

    /// Scrypt on a slow device scales with `log_n`; this only has to end a worker that died without an `error` event.
    fn reply_timeout_secs(log_n: u8) -> u32 {
        REPLY_BASE_SECS.saturating_mul(1 << log_n.saturating_sub(16).min(16))
    }

    async fn await_reply(
        guard: &WorkerGuard,
        timeout_secs: u32,
    ) -> Result<SecretKey, NostrAuthError> {
        if let Some(WorkerEvent::Message(data)) = guard.next(timeout_secs).await {
            return read_reply(&data);
        }
        debug!(timeout_secs, "ncryptsec: the worker gave no reply");
        Err(NostrAuthError::NcryptsecDecryptAborted)
    }

    pub(super) fn run_worker() {
        let Ok(scope) = js_sys::global().dyn_into::<DedicatedWorkerGlobalScope>() else {
            return;
        };
        let reply_scope = scope.clone();
        let on_request = Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            let reply = handle_request(&event.data());
            if let Ok(key) = reply.get(1).dyn_into::<Uint8Array>() {
                let transfer = Array::of1(&key.buffer());
                if reply_scope
                    .post_message_with_transfer(&reply, &transfer)
                    .is_err()
                {
                    key.fill(0, 0, key.length());
                }
            } else {
                let _ = reply_scope.post_message(&reply);
            }
        });
        scope.set_onmessage(Some(on_request.as_ref().unchecked_ref()));
        // The worker serves a single decrypt and is then terminated, so the handler is never freed.
        let _ = on_request.into_js_value();
        let _ = scope.post_message(&Array::of2(&READY.into(), &VERSION.into()));
    }

    fn handle_request(request: &JsValue) -> Array {
        let items = request.dyn_ref::<Array>();
        let take = |index: u32| -> Zeroizing<Vec<u8>> {
            let view = items.and_then(|items| items.get(index).dyn_into::<Uint8Array>().ok());
            view.map_or_else(
                || Zeroizing::new(Vec::new()),
                |view| {
                    let bytes = Zeroizing::new(view.to_vec());
                    view.fill(0, 0, view.length());
                    bytes
                },
            )
        };
        let payload = take(0);
        let password = take(1);
        let password = core::str::from_utf8(&password).unwrap_or("");
        match decrypt_payload(&payload, password) {
            // Not `to_secret_bytes`, which leaves an unwiped copy. Dropping the key erases ours.
            Ok(key) => Array::of2(
                &Status::Key.tag().into(),
                &Uint8Array::from(key.as_secret_bytes()),
            ),
            Err(error) => {
                let (status, text) = reply_status(&error);
                text.map_or_else(
                    || Array::of1(&status.tag().into()),
                    |text| Array::of2(&status.tag().into(), &text.into()),
                )
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn status_tags_round_trip() {
            for status in [Status::Key, Status::WrongPassword, Status::Invalid] {
                assert_eq!(Status::from_tag(status.tag()), Some(status));
            }
            for error in [
                NostrAuthError::WrongPassword,
                NostrAuthError::InvalidNcryptsec("x".to_owned()),
            ] {
                let (status, text) = reply_status(&error);
                let got = check_reply(Some(status.tag()), None, text).map_err(|e| format!("{e:?}"));
                assert_eq!(got, Err(format!("{error:?}")));
            }
        }

        #[test]
        fn version_mismatch_is_a_worker_failure() {
            for (tag, matches) in [(Some(READY), false), (Some("other"), true), (None, false)] {
                assert!(matches!(
                    check_ready(tag, matches),
                    Err(NostrAuthError::NcryptsecWorkerFailed)
                ));
            }
            assert!(check_ready(Some(READY), true).is_ok());
        }

        #[test]
        fn malformed_reply_aborts() {
            let key = Some("key");
            for (status, len, text) in [
                (key, Some(31), None),
                (key, None, None),
                (Some("invalid"), None, None),
                (Some("bogus"), Some(32), Some("t".to_owned())),
                (None, Some(32), None),
            ] {
                assert!(matches!(
                    check_reply(status, len, text),
                    Err(NostrAuthError::NcryptsecDecryptAborted)
                ));
            }
            assert!(check_reply(key, Some(32), None).is_ok());
        }

        #[test]
        fn reply_timeout_doubles_per_log_n_above_16() {
            assert_eq!(reply_timeout_secs(10), REPLY_BASE_SECS);
            assert_eq!(reply_timeout_secs(16), REPLY_BASE_SECS);
            assert_eq!(reply_timeout_secs(18), 4 * REPLY_BASE_SECS);
        }
    }

    #[cfg(all(test, target_arch = "wasm32"))]
    #[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
    mod wasm_tests {
        use super::*;
        use crate::signers::ncryptsec_worker::tests::{
            CRYPTSEC, CRYPTSEC_PUBKEY, cheap_key, cheap_key_bech32, cheap_pubkey, over_cap_key,
        };
        use js_sys::Reflect;
        use nostr::nips::nip19::FromBech32 as _;
        use wasm_bindgen_test::wasm_bindgen_test;

        const PAGE: &str = "globalThis.window = globalThis; \
            globalThis.Window = class { static [Symbol.hasInstance]() { return true; } }; \
            globalThis.__raf = []; globalThis.__cancelled = []; \
            globalThis.requestAnimationFrame = (cb) => globalThis.__raf.push(cb); \
            globalThis.cancelAnimationFrame = (id) => globalThis.__cancelled.push(id);";

        fn zeroed(array: &Uint8Array) -> bool {
            array.to_vec().iter().all(|byte| *byte == 0)
        }

        fn eval(code: &str) -> JsValue {
            js_sys::eval(code).unwrap()
        }

        #[wasm_bindgen_test]
        async fn a_silent_worker_aborts_after_the_reply_timeout() {
            use futures::future::{Either, select};
            crate::signers::test_ws::install();
            let worker: Worker = eval("({ terminate() {} })").unchecked_into();
            let guard = WorkerGuard::new(worker);
            let wait = Box::pin(await_reply(&guard, 1));
            let cap = Box::pin(crate::signers::test_ws::tick(2500));
            let outcome = match select(wait, cap).await {
                Either::Left((outcome, _)) => Some(outcome),
                Either::Right(_) => None,
            };
            assert!(
                matches!(outcome, Some(Err(NostrAuthError::NcryptsecDecryptAborted))),
                "the reply wait is unbounded or wrong: {outcome:?}"
            );
        }

        #[wasm_bindgen_test]
        async fn paint_wait_cancels_the_frame_when_the_timer_wins() {
            eval(PAGE);
            yield_for_paint().await;
            let cancelled = eval("globalThis.__cancelled.join()");
            assert_eq!(cancelled.as_string().unwrap(), "1");
        }

        #[wasm_bindgen_test]
        fn handler_returns_spec_key_and_wipes_inputs() {
            let bytes = nostr::nips::nip49::EncryptedSecretKey::from_bech32(CRYPTSEC)
                .unwrap()
                .as_vec();
            let p = Uint8Array::from(bytes.as_slice());
            let w = Uint8Array::from(&b"nostr"[..]);
            let key = read_reply(&handle_request(&Array::of2(&p, &w))).unwrap();
            let session = RawKeySession::from_secret_key(key);
            assert_eq!(session.public_key.to_hex(), CRYPTSEC_PUBKEY);
            assert!(zeroed(&p) && zeroed(&w));
        }

        #[wasm_bindgen_test]
        fn handler_wrong_password() {
            let p = Uint8Array::from(cheap_key().as_slice());
            let w = Uint8Array::from(&b"wrong"[..]);
            let reply = handle_request(&Array::of2(&p, &w));
            assert!(matches!(
                read_reply(&reply),
                Err(NostrAuthError::WrongPassword)
            ));
        }

        #[wasm_bindgen_test]
        fn read_reply_maps_malformed_and_wipes() {
            let short = eval("[\"key\", new Uint8Array(31).fill(7)]");
            assert!(matches!(
                read_reply(&short),
                Err(NostrAuthError::NcryptsecDecryptAborted)
            ));
            let body = Reflect::get_u32(&short, 1).unwrap();
            assert!(zeroed(&body.unchecked_into()));
            for code in ["[\"invalid\", 5]", "\"x\"", "[\"bogus\"]"] {
                assert!(matches!(
                    read_reply(&eval(code)),
                    Err(NostrAuthError::NcryptsecDecryptAborted)
                ));
            }
            for code in [format!("[\"{READY}\", 2]"), "[\"other\", 1]".to_owned()] {
                assert!(matches!(
                    read_ready(&eval(&code)),
                    Err(NostrAuthError::NcryptsecWorkerFailed)
                ));
            }
            assert!(read_ready(&eval(&format!("[\"{READY}\", 1]"))).is_ok());
        }

        #[wasm_bindgen_test]
        async fn no_url_decrypts_on_the_main_thread() {
            eval(PAGE);
            let key = cheap_key_bech32();
            let session = RawKeySession::from_ncryptsec_off_thread(&key, "pw", None)
                .await
                .unwrap();
            assert_eq!(session.public_key.to_hex(), cheap_pubkey());
            assert_eq!(session.ncryptsec(), Some(key.as_str()));
        }

        #[wasm_bindgen_test]
        async fn a_worker_that_cannot_start_never_decrypts_on_the_main_thread() {
            eval(
                "globalThis.__nw = 0; globalThis.Worker = function () { globalThis.__nw++; throw new Error('no'); }",
            );
            let over = from_ncryptsec_off_thread(&over_cap_key(), "pw", Some("/w.js")).await;
            let after_over = eval("globalThis.__nw").as_f64();
            let key = cheap_key_bech32();
            let cheap = RawKeySession::from_ncryptsec_off_thread(&key, "pw", Some("/w.js")).await;
            let after_cheap = eval("globalThis.__nw").as_f64();
            eval("delete globalThis.Worker; delete globalThis.__nw");
            assert!(matches!(over, Err(NostrAuthError::InvalidNcryptsec(_))));
            assert_eq!(after_over, Some(0.0));
            assert!(matches!(cheap, Err(NostrAuthError::NcryptsecWorkerFailed)));
            assert_eq!(after_cheap, Some(1.0));
        }

        #[wasm_bindgen_test]
        fn run_worker_outside_worker_is_noop() {
            super::super::super::run_ncryptsec_worker();
        }
    }
}

#[cfg(feature = "ssr")]
mod imp {
    use crate::signers::raw_key::RawKeySession;
    use crate::types::NostrAuthError;

    pub(super) async fn from_ncryptsec_off_thread(
        ncryptsec: &str,
        password: &str,
        _worker_url: Option<&str>,
    ) -> Result<RawKeySession, NostrAuthError> {
        RawKeySession::decrypt_bare(ncryptsec, password)
    }

    pub(super) const fn run_worker() {}
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
mod tests {
    use super::*;
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    use nostr::key::SecretKey;
    use nostr::nips::nip19::ToBech32 as _;
    use nostr::nips::nip49::{EncryptedSecretKey, KeySecurity};

    #[cfg(any(feature = "ssr", target_arch = "wasm32"))]
    pub(super) const CRYPTSEC: &str = "ncryptsec1qgg9947rlpvqu76pj5ecreduf9jxhselq2nae2kghhvd5g7dgjtcxfqtd67p9m0w57lspw8gsq6yphnm8623nsl8xn9j4jdzz84zm3frztj3z7s35vpzmqf6ksu8r89qk5z2zxfmu5gv8th8wclt0h4p";
    #[cfg(any(feature = "ssr", target_arch = "wasm32"))]
    pub(super) const CRYPTSEC_PUBKEY: &str =
        "672a31bfc59d3f04548ec9b7daeeba2f61814e8ccc40448045007f5479f693a3";

    fn cheap_secret() -> SecretKey {
        SecretKey::from_hex(&"11".repeat(32)).unwrap()
    }

    pub(super) fn cheap_key() -> Vec<u8> {
        EncryptedSecretKey::new(&cheap_secret(), "pw", 4, KeySecurity::Unknown)
            .unwrap()
            .as_vec()
    }

    #[cfg(target_arch = "wasm32")]
    pub(super) fn cheap_key_bech32() -> String {
        EncryptedSecretKey::from_slice(&cheap_key())
            .unwrap()
            .to_bech32()
            .unwrap()
    }

    #[cfg(target_arch = "wasm32")]
    pub(super) fn cheap_pubkey() -> String {
        nostr::key::Keys::new(cheap_secret()).public_key().to_hex()
    }

    pub(super) fn over_cap_key() -> String {
        let mut bytes = cheap_key();
        *bytes.get_mut(1).unwrap() = EncryptedSecretKey::MAX_LOG_N + 1;
        EncryptedSecretKey::from_slice(&bytes)
            .unwrap()
            .to_bech32()
            .unwrap()
    }

    fn poll_once<F: Future>(fut: F) -> Poll<F::Output> {
        pin!(fut).poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn cap_checked_before_any_worker() {
        for key in [over_cap_key().as_str(), "not-an-ncryptsec"] {
            let polled = poll_once(RawKeySession::from_ncryptsec_off_thread(
                key,
                "nostr",
                Some("/w.js"),
            ));
            assert!(matches!(
                polled,
                Poll::Ready(Err(NostrAuthError::InvalidNcryptsec(_)))
            ));
        }
    }

    #[test]
    fn aborted_error_text() {
        assert_eq!(
            NostrAuthError::NcryptsecDecryptAborted.to_string(),
            "Decrypting stopped before it finished, most likely for lack of memory. Close other tabs and try again, or use another login method."
        );
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn server_decrypts_synchronously() {
        use crate::signers::server_tests::ready;
        let session = ready(RawKeySession::from_ncryptsec_off_thread(
            CRYPTSEC,
            "nostr",
            Some("/w.js"),
        ))
        .unwrap();
        assert_eq!(session.public_key.to_hex(), CRYPTSEC_PUBKEY);
        assert_eq!(session.ncryptsec(), Some(CRYPTSEC));
    }
}
