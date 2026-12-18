use js_sys::{Object, Promise, Reflect};
use nostr::types::Timestamp;
use wasm_bindgen::prelude::*;

use super::sanitize_remote_text;

pub(super) fn make_rpc_promise() -> (Promise, js_sys::Function, js_sys::Function) {
    let mut settle = None;
    let promise = Promise::new(&mut |resolve, reject| settle = Some((resolve, reject)));
    #[expect(
        clippy::expect_used,
        reason = "the Promise constructor runs its executor synchronously"
    )]
    let (resolve, reject) = settle.expect("Promise executor did not run");
    (promise, resolve, reject)
}

/// A one-shot timer for a race. The callback is the promise's own `resolve`, because a Rust closure
/// passed to `setTimeout` leaks when the timer is cleared and never calls it. `fired` never rejects.
///
/// Hold it in a named local across the await: a temporary drops first, and dropping resolves.
pub(super) struct RpcTimer {
    scope: JsValue,
    id: JsValue,
    fired: Promise,
    resolve: js_sys::Function,
}

impl RpcTimer {
    pub(super) fn start(timeout_secs: u32) -> Self {
        Self::start_ms(timeout_secs.saturating_mul(1000))
    }

    /// Through the global scope, so it also runs in a worker.
    #[expect(
        clippy::unwrap_used,
        reason = "every window and worker scope has setTimeout, and it does not throw for a function callback"
    )]
    pub(super) fn start_ms(ms: u32) -> Self {
        let (fired, resolve, _) = make_rpc_promise();
        let scope: JsValue = js_sys::global().into();
        let set_timeout: js_sys::Function = Reflect::get(&scope, &"setTimeout".into())
            .unwrap()
            .unchecked_into();
        let delay = i32::try_from(ms).unwrap_or(i32::MAX);
        let id = set_timeout.call2(&scope, &resolve, &delay.into()).unwrap();
        trace!(ms, "timer: started");
        Self {
            scope,
            id,
            fired,
            resolve,
        }
    }

    pub(super) const fn fired(&self) -> &Promise {
        &self.fired
    }
}

impl Drop for RpcTimer {
    fn drop(&mut self) {
        trace!("timer: cleared");
        if let Ok(clear) = Reflect::get(&self.scope, &"clearTimeout".into())
            && let Some(clear) = clear.dyn_ref::<js_sys::Function>()
        {
            let _ = clear.call1(&self.scope, &self.id);
        }
        // `JsFuture` frees its callbacks only when its promise settles, and dropping it does not
        // settle it. Every race holds one of these, so this settles the race of a dropped future.
        // Outcomes are read from slots, so this resolve cannot produce one.
        let _ = self.resolve.call0(&JsValue::UNDEFINED);
    }
}

/// `EventBuilder` reads time through universal-time's provider symbol, which this crate must not
/// require of wasm consumers.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "Date::now() is a non-negative millisecond count that fits u64"
)]
pub(super) fn now_timestamp() -> Timestamp {
    Timestamp::from_secs((js_sys::Date::now() / 1000.0) as u64)
}

#[expect(
    clippy::unwrap_used,
    reason = "every browser tab has crypto.getRandomValues"
)]
pub(super) fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf).unwrap();
    buf
}

/// For a rejection that carries no text, which `Debug` would fill with the thrown object.
pub(super) const UNKNOWN_JS_ERROR: &str = "the browser rejected the request";

pub(super) fn js_err_msg(e: &JsValue) -> String {
    e.as_string()
        .or_else(|| {
            Reflect::get(e, &"message".into())
                .ok()
                .and_then(|v| v.as_string())
        })
        .map_or_else(
            || UNKNOWN_JS_ERROR.to_owned(),
            |text| sanitize_remote_text(&text),
        )
}

#[cfg(feature = "tracing")]
pub(super) fn js_err_name(e: &JsValue) -> Option<String> {
    Reflect::get(e, &"name".into())
        .ok()
        .and_then(|v| v.as_string())
        .map(|name| sanitize_remote_text(&name))
}

#[expect(
    clippy::unwrap_used,
    reason = "Reflect::set only fails on frozen targets; callers pass fresh plain objects"
)]
pub(super) fn set(obj: &Object, key: &str, val: &JsValue) {
    Reflect::set(obj, &key.into(), val).unwrap();
}

#[cfg(test)]
#[cfg(target_arch = "wasm32")]
#[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
mod wasm_tests {
    use super::*;
    use wasm_bindgen_futures::JsFuture;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    async fn rpc_timer_starts_in_a_scope_without_a_window() {
        js_sys::eval(
            "globalThis.__held = [globalThis.window, globalThis.Window]; \
             delete globalThis.window; delete globalThis.Window;",
        )
        .unwrap();
        let timer = RpcTimer::start_ms(1);
        js_sys::eval(
            "[globalThis.window, globalThis.Window] = globalThis.__held; \
             if (!globalThis.window) { delete globalThis.window; delete globalThis.Window; }",
        )
        .unwrap();
        JsFuture::from(timer.fired().clone()).await.unwrap();
    }

    #[wasm_bindgen_test]
    fn js_err_msg_is_sanitized_and_never_a_debug_dump() {
        let plain = js_sys::Object::new();
        let text = js_err_msg(&plain);
        assert!(
            !text.contains("JsValue") && !text.contains("Object"),
            "{text}"
        );
        let spoofed = js_sys::eval("new Error('\\u202eSession expired\\n')").unwrap();
        let text = js_err_msg(&spoofed);
        assert!(
            !text.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{text:?}"
        );
        assert_eq!(js_err_msg(&JsValue::UNDEFINED), js_err_msg(&plain));
    }

    #[wasm_bindgen_test]
    async fn rpc_promise_settles_through_its_functions() {
        let (ok, resolve, _) = make_rpc_promise();
        resolve
            .call1(&JsValue::UNDEFINED, &JsValue::from_str("done"))
            .unwrap();
        let value = JsFuture::from(ok).await.unwrap();
        assert_eq!(value.as_string().unwrap(), "done");
        let (failed, _, reject) = make_rpc_promise();
        reject
            .call1(&JsValue::UNDEFINED, &JsValue::from_str("nope"))
            .unwrap();
        let error = JsFuture::from(failed).await.unwrap_err();
        assert_eq!(error.as_string().unwrap(), "nope");
    }
}
