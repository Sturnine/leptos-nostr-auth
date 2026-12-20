use nostr::event::{Event, UnsignedEvent};
use nostr::key::{Keys, PublicKey};

use crate::types::NostrAuthError;

/// An active passkey session. The secret key is in-memory only; derived anew on each login.
///
/// On drop, nostr overwrites this session's copy with `non_secure_erase`: best effort, not
/// `zeroize`. The derivation's hash digest and hash state are not wiped, and NIP-44 calls leave
/// derived keys and plaintext unwiped.
///
/// A same-origin script can hook `navigator.credentials.get` and read the PRF output before this
/// crate does, so the key is only as safe as the page and as every origin that shares the RP ID.
/// Other software using the same salt on the same RP ID derives the same key, and there is no
/// backup if the passkey is lost.
///
/// A synced passkey gives the same key on every device that uses the same RP ID. Whether a passkey
/// syncs is up to its provider.
#[derive(Clone)]
pub struct PasskeySession {
    /// The authenticated user's public key.
    pub public_key: PublicKey,
    keys: Keys,
    /// `credential.rawId` as raw bytes, not base64url, which is also what `authenticate` takes.
    pub credential_id: Vec<u8>,
}

impl PasskeySession {
    /// Create a brand-new Nostr identity backed by a passkey.
    ///
    /// The ceremony starts at first poll, so spawning this from a click does not run it inside the
    /// click. `rp_id` goes to the browser as given.
    ///
    /// When the authenticator reports PRF as enabled with no output, this follows up with a `get`
    /// for the new credential. If that fails the credential still exists, and the error says to use
    /// it rather than create another.
    ///
    /// Dropping the future takes the browser's prompt down, where the browser honours it. To keep
    /// the prompt through a timeout or `select!`, keep polling the same future, or spawn it. A
    /// credential may already exist after a dropped `create`.
    ///
    /// # Errors
    ///
    /// Returns an error if the passkey creation fails.
    pub async fn create(rp_id: &str, rp_name: &str) -> Result<Self, NostrAuthError> {
        imp::begin_create(rp_id, rp_name)?.finish().await
    }

    /// Authenticate with an existing passkey under `rp_id`, which goes to the browser as given.
    ///
    /// The ceremony starts at first poll, so spawning this from a click does not run it inside the
    /// click.
    /// The same passkey + same PRF salt always produces the same Nostr key (deterministic).
    ///
    /// `Some(credential_id)` restricts the prompt to that credential. `None` is a discoverable
    /// login: the browser offers every passkey for the RP ID.
    ///
    /// Dropping the future takes the browser's prompt down, where the browser honours it. To keep
    /// the prompt through a timeout or `select!`, keep polling the same future, or spawn it.
    ///
    /// # Errors
    ///
    /// Returns an error when called with SSR features or when passkey authentication fails.
    pub async fn authenticate(
        rp_id: &str,
        credential_id: Option<Vec<u8>>,
    ) -> Result<Self, NostrAuthError> {
        imp::begin_authenticate(rp_id, credential_id.as_deref())?
            .finish()
            .await
    }

    /// Start a `get` now, so that it runs inside the caller's click handler.
    pub(crate) fn begin_authenticate(
        rp_id: &str,
        credential_id: Option<&[u8]>,
    ) -> Result<PendingPasskey, NostrAuthError> {
        imp::begin_authenticate(rp_id, credential_id)
    }

    /// Start a `create` now, so that it runs inside the caller's click handler.
    pub(crate) fn begin_create(
        rp_id: &str,
        rp_name: &str,
    ) -> Result<PendingPasskey, NostrAuthError> {
        imp::begin_create(rp_id, rp_name)
    }

    /// Sign a Nostr event using the in-memory derived key.
    ///
    /// # Errors
    ///
    /// Returns an error if signing fails.
    pub fn sign_event(&self, event_json: &str) -> Result<String, NostrAuthError> {
        let unsigned = super::prepare(event_json, self.keys.public_key())?;
        self.sign(unsigned).map(|event| event.as_json())
    }

    pub(crate) fn sign(&self, unsigned: UnsignedEvent) -> Result<Event, NostrAuthError> {
        super::sign_with_keys(&self.keys, unsigned)
    }

    /// NIP-44 v2 encrypt with the in-memory key.
    ///
    /// # Errors
    ///
    /// [`NostrAuthError::InvalidPublicKey`] when `peer` is not on the curve, and
    /// [`NostrAuthError::EncryptionFailed`] when encryption fails.
    pub fn nip44_encrypt(
        &self,
        peer: &PublicKey,
        plaintext: &str,
    ) -> Result<String, NostrAuthError> {
        super::encrypt_with_keys(&self.keys, peer, plaintext)
    }

    /// NIP-44 decrypt with the in-memory key.
    ///
    /// # Errors
    ///
    /// [`NostrAuthError::InvalidPublicKey`] when `peer` is not on the curve, and
    /// [`NostrAuthError::EncryptionFailed`] when decryption fails.
    pub fn nip44_decrypt(
        &self,
        peer: &PublicKey,
        ciphertext: &str,
    ) -> Result<String, NostrAuthError> {
        super::decrypt_with_keys(&self.keys, peer, ciphertext)
    }

    #[cfg(test)]
    pub(crate) fn for_tests(keys: Keys, credential_id: Vec<u8>) -> Self {
        Self {
            public_key: keys.public_key(),
            keys,
            credential_id,
        }
    }
}

pub use imp::Pending as PendingPasskey;

#[cfg(not(feature = "ssr"))]
mod imp {
    use base64::Engine as _;
    use js_sys::{Array, Object, Reflect, Uint8Array};
    use nostr::key::{Keys, SecretKey};
    use wasm_bindgen::prelude::*;
    use wasm_bindgen_futures::JsFuture;
    use zeroize::Zeroizing;

    use super::PasskeySession;
    #[cfg(feature = "tracing")]
    use crate::signers::browser::js_err_name;
    use crate::signers::browser::{js_err_msg, random_bytes, set};
    use crate::types::NostrAuthError;

    /// The raw UTF-8 bytes of `"nostr-key-v1"`, not hashed here: the WebAuthn client hashes them with
    /// its own context. Changing them changes every user's identity.
    pub(super) const PRF_SALT: &[u8] = b"nostr-key-v1";

    struct AbortOnDrop(web_sys::AbortController);

    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    /// Set a new controller's signal on the outer options object, not on `publicKey`.
    fn abort_guard(options: &Object) -> Result<AbortOnDrop, NostrAuthError> {
        let controller = web_sys::AbortController::new().map_err(|e| {
            debug!("passkey: no AbortController");
            NostrAuthError::PasskeyFailed(js_err_msg(&e))
        })?;
        set(options, "signal", &controller.signal());
        Ok(AbortOnDrop(controller))
    }

    /// The promise is converted when the ceremony starts. An attempt aborted before its first poll
    /// would otherwise leave a rejection with no handler.
    pub struct Pending {
        credential: JsFuture,
        /// The RP ID for a `create`'s follow-up. `None` on a `get`.
        create_rp_id: Option<String>,
        /// Must outlive the await on `credential`. A partial move of that field keeps it alive.
        _abort: AbortOnDrop,
    }

    impl Pending {
        pub async fn finish(self) -> Result<PasskeySession, NostrAuthError> {
            debug!(
                creating = self.create_rp_id.is_some(),
                "passkey: waiting for the ceremony"
            );
            let credential = await_credential(self.credential).await?;
            let Some(rp_id) = self.create_rp_id else {
                return derive_from_credential(&credential);
            };
            let created = async {
                match prf_outcome(&credential)? {
                    PrfOutcome::Output(prf_bytes) => session_from_prf(&credential, &prf_bytes),
                    PrfOutcome::EnabledWithoutOutput => {
                        debug!("passkey: PRF enabled without output; following up with get");
                        let raw_id = credential_id_of(&credential)?;
                        follow_up_get(&rp_id, &raw_id).await
                    }
                    PrfOutcome::Unavailable => {
                        debug!("passkey: PRF unavailable after create");
                        Err(NostrAuthError::PasskeyNotSupported)
                    }
                }
            };
            created.await.map_err(follow_up_error)
        }
    }

    async fn follow_up_get(rp_id: &str, raw_id: &[u8]) -> Result<PasskeySession, NostrAuthError> {
        let pending = begin_authenticate(rp_id, Some(raw_id))?;
        let credential = await_credential(pending.credential).await?;
        derive_from_credential(&credential)
    }

    /// The credential now exists, so a failed follow-up must not invite another `create`.
    fn follow_up_error(error: NostrAuthError) -> NostrAuthError {
        debug!(error = %error, "passkey: follow-up after create failed");
        let inner = match error {
            NostrAuthError::PasskeyNotSupported => return error,
            NostrAuthError::PasskeyFailed(inner) => inner,
            other => other.to_string(),
        };
        NostrAuthError::PasskeyFailed(format!(
            "passkey created, but its key could not be read: {inner}. Use the existing passkey instead of creating another"
        ))
    }

    async fn await_credential(credential: JsFuture) -> Result<JsValue, NostrAuthError> {
        credential.await.map_err(|e| {
            let message = js_err_msg(&e);
            debug!(name = js_err_name(&e), %message, "passkey: ceremony failed");
            NostrAuthError::PasskeyFailed(message)
        })
    }

    fn credentials_container() -> Result<web_sys::CredentialsContainer, NostrAuthError> {
        let window = web_sys::window()
            .ok_or_else(|| NostrAuthError::PasskeyFailed("no window object".into()))?;
        let navigator = window.navigator();
        let present = |scope: &JsValue, name: &str| {
            Reflect::get(scope, &name.into()).is_ok_and(|v| !v.is_undefined() && !v.is_null())
        };
        if !present(&navigator, "credentials") || !present(&js_sys::global(), "PublicKeyCredential")
        {
            debug!("passkey: WebAuthn is not available");
            return Err(NostrAuthError::PasskeyNotSupported);
        }
        Ok(navigator.credentials())
    }

    pub(super) fn begin_create(rp_id: &str, rp_name: &str) -> Result<Pending, NostrAuthError> {
        debug!(rp_id, "passkey: starting create");
        let credentials = credentials_container()?;

        // Not linked to the Nostr key: WebAuthn bookkeeping only.
        let user_id = random_bytes(16);
        let user_id_u8 = Uint8Array::from(user_id.as_slice());

        let options = Object::new();
        let pk_opts = Object::new();

        let rp = Object::new();
        set(&rp, "id", &rp_id.into());
        set(&rp, "name", &rp_name.into());
        set(&pk_opts, "rp", &rp);

        let user = Object::new();
        set(&user, "id", &user_id_u8);
        set(&user, "name", &"nostr".into());
        set(&user, "displayName", &"Nostr Identity".into());
        set(&pk_opts, "user", &user);

        let challenge = Uint8Array::from(random_bytes(32).as_slice());
        set(&pk_opts, "challenge", &challenge);

        let param = Object::new();
        set(&param, "type", &"public-key".into());
        set(&param, "alg", &(-7_i32).into());
        let params = Array::of1(&param);
        set(&pk_opts, "pubKeyCredParams", &params);

        let auth_sel = Object::new();
        set(&auth_sel, "residentKey", &"required".into());
        set(&auth_sel, "userVerification", &"required".into());
        set(&pk_opts, "authenticatorSelection", &auth_sel);

        let extensions = Object::new();
        let prf = Object::new();
        let prf_eval = Object::new();
        let salt_u8 = Uint8Array::from(PRF_SALT);
        set(&prf_eval, "first", &salt_u8);
        set(&prf, "eval", &prf_eval);
        set(&extensions, "prf", &prf);
        set(&pk_opts, "extensions", &extensions);

        set(&options, "publicKey", &pk_opts);
        let abort = abort_guard(&options)?;

        let promise = credentials
            .create_with_options(&options.unchecked_into())
            .map_err(|e| {
                debug!("passkey: the browser refused create");
                NostrAuthError::PasskeyFailed(js_err_msg(&e))
            })?;

        Ok(Pending {
            credential: JsFuture::from(promise),
            create_rp_id: Some(rp_id.to_owned()),
            _abort: abort,
        })
    }

    pub(super) fn begin_authenticate(
        rp_id: &str,
        credential_id: Option<&[u8]>,
    ) -> Result<Pending, NostrAuthError> {
        debug!(
            rp_id,
            restricted = credential_id.is_some(),
            "passkey: starting get"
        );
        let credentials = credentials_container()?;

        let options = Object::new();
        let pk_opts = Object::new();

        let challenge = Uint8Array::from(random_bytes(32).as_slice());
        set(&pk_opts, "challenge", &challenge);
        set(&pk_opts, "rpId", &rp_id.into());
        set(&pk_opts, "userVerification", &"required".into());

        let extensions = Object::new();
        let prf = Object::new();

        let prf_eval = Object::new();
        let salt_u8 = Uint8Array::from(PRF_SALT);
        set(&prf_eval, "first", &salt_u8);
        set(&prf, "eval", &prf_eval);

        if let Some(credential_id) = credential_id {
            let cred_descriptor = Object::new();
            set(&cred_descriptor, "type", &"public-key".into());
            let cred_id_u8 = Uint8Array::from(credential_id);
            set(&cred_descriptor, "id", &cred_id_u8);
            let allow_creds = Array::of1(&cred_descriptor);
            set(&pk_opts, "allowCredentials", &allow_creds);

            let cred_id_b64 =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(credential_id);
            let eval_by_cred = Object::new();
            let prf_eval_ebc = Object::new();
            let salt_u8_ebc = Uint8Array::from(PRF_SALT);
            set(&prf_eval_ebc, "first", &salt_u8_ebc);
            set(&eval_by_cred, &cred_id_b64, &prf_eval_ebc);
            set(&prf, "evalByCredential", &eval_by_cred);
        }

        set(&extensions, "prf", &prf);
        set(&pk_opts, "extensions", &extensions);

        set(&options, "publicKey", &pk_opts);
        let abort = abort_guard(&options)?;

        let promise = credentials
            .get_with_options(&options.unchecked_into())
            .map_err(|e| {
                debug!("passkey: the browser refused get");
                NostrAuthError::PasskeyFailed(js_err_msg(&e))
            })?;

        Ok(Pending {
            credential: JsFuture::from(promise),
            create_rp_id: None,
            _abort: abort,
        })
    }

    #[cfg_attr(test, derive(Debug, PartialEq, Eq))]
    enum PrfOutcome {
        /// `prf.results` is present, with `first` as these bytes, wiped on drop.
        Output(Zeroizing<Vec<u8>>),
        /// `prf.enabled` is true and there are no results, as `create` is allowed to return.
        EnabledWithoutOutput,
        Unavailable,
    }

    fn prf_outcome(credential: &JsValue) -> Result<PrfOutcome, NostrAuthError> {
        let Some(results_fn) = Reflect::get(credential, &"getClientExtensionResults".into())
            .ok()
            .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
        else {
            debug!("passkey: the credential has no extension results");
            return Err(NostrAuthError::PasskeyNotSupported);
        };
        let extensions = results_fn.call0(credential).map_err(|e| {
            debug!("passkey: reading the extension results failed");
            NostrAuthError::PasskeyFailed(format!(
                "getClientExtensionResults failed: {}",
                js_err_msg(&e)
            ))
        })?;

        let Ok(prf) = Reflect::get(&extensions, &"prf".into()) else {
            debug!("passkey: no PRF extension result");
            return Ok(PrfOutcome::Unavailable);
        };
        let Ok(results) = Reflect::get(&prf, &"results".into()) else {
            debug!("passkey: no PRF results");
            return Ok(PrfOutcome::Unavailable);
        };

        let without_output = || {
            if Reflect::get(&prf, &"enabled".into()).is_ok_and(|v| v.as_bool() == Some(true)) {
                PrfOutcome::EnabledWithoutOutput
            } else {
                PrfOutcome::Unavailable
            }
        };

        if results.is_undefined() || results.is_null() {
            return Ok(without_output());
        }

        let first = Reflect::get(&results, &"first".into()).map_err(|e| {
            debug!("passkey: reading the PRF output failed");
            NostrAuthError::PasskeyFailed(format!("no PRF first output: {}", js_err_msg(&e)))
        })?;

        Ok(take_secret_bytes(&first).map_or_else(without_output, PrfOutcome::Output))
    }

    /// Tags, not `instanceof`, which fails for buffers from another realm. The tag check gates
    /// `new Uint8Array(value)`, which coerces anything else (a number `n` becomes `n` zero bytes).
    fn byte_window(value: &JsValue) -> Option<Uint8Array> {
        let to_string: js_sys::Function = Reflect::get(
            &Object::get_prototype_of(&Object::new()),
            &"toString".into(),
        )
        .ok()?
        .dyn_into()
        .ok()?;
        let tag = to_string.call0(value).ok()?.as_string()?;
        let byte_view = js_sys::ArrayBuffer::is_view(value)
            && matches!(
                tag.as_str(),
                "[object Uint8Array]" | "[object Int8Array]" | "[object Uint8ClampedArray]"
            );
        if tag == "[object ArrayBuffer]" {
            Some(Uint8Array::new(value))
        } else if byte_view {
            let view: &Uint8Array = value.unchecked_ref();
            Some(Uint8Array::new_with_byte_offset_and_length(
                &view.buffer(),
                view.byte_offset(),
                view.byte_length(),
            ))
        } else {
            None
        }
    }

    fn buffer_bytes(value: &JsValue) -> Option<Vec<u8>> {
        byte_window(value).map(|window| window.to_vec())
    }

    /// Zeroes the browser's own copy, which may be what `getClientExtensionResults` returns again.
    fn take_secret_bytes(value: &JsValue) -> Option<Zeroizing<Vec<u8>>> {
        let window = byte_window(value)?;
        let bytes = Zeroizing::new(window.to_vec());
        window.fill(0, 0, window.length());
        Some(bytes)
    }

    fn credential_id_of(credential: &JsValue) -> Result<Vec<u8>, NostrAuthError> {
        let raw_id = Reflect::get(credential, &"rawId".into()).map_err(|e| {
            debug!("passkey: the credential has no rawId");
            NostrAuthError::PasskeyFailed(format!("no rawId: {}", js_err_msg(&e)))
        })?;
        buffer_bytes(&raw_id)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| NostrAuthError::PasskeyFailed("no rawId".into()))
    }

    fn derive_from_credential(credential: &JsValue) -> Result<PasskeySession, NostrAuthError> {
        let PrfOutcome::Output(prf_bytes) = prf_outcome(credential)? else {
            debug!("passkey: PRF output missing after get");
            return Err(NostrAuthError::PasskeyNotSupported);
        };
        session_from_prf(credential, &prf_bytes)
    }

    fn session_from_prf(
        credential: &JsValue,
        prf_bytes: &[u8],
    ) -> Result<PasskeySession, NostrAuthError> {
        let credential_id = credential_id_of(credential)?;
        let keys = keys_from_prf_output(prf_bytes)?;
        let public_key = keys.public_key();
        debug!(pubkey = %public_key, "passkey: PRF output accepted; session derived");

        Ok(PasskeySession {
            public_key,
            keys,
            credential_id,
        })
    }

    /// PRF output (32 bytes) → SHA-256 → secp256k1 private key. Changing this changes every user's
    /// identity.
    pub(super) fn keys_from_prf_output(prf_bytes: &[u8]) -> Result<Keys, NostrAuthError> {
        if prf_bytes.len() != 32 {
            debug!("passkey: PRF output has the wrong length");
            return Err(NostrAuthError::PasskeyFailed(format!(
                "PRF output must be 32 bytes, got {}",
                prf_bytes.len()
            )));
        }

        let digest = sha256_bytes(prf_bytes);

        let secret_key = SecretKey::from_slice(&digest).map_err(|e| {
            debug!("passkey: the derived key is invalid");
            NostrAuthError::PasskeyFailed(e.to_string())
        })?;

        Ok(Keys::new(secret_key))
    }

    pub(super) fn sha256_bytes(input: &[u8]) -> [u8; 32] {
        use bitcoin_hashes::sha256;
        sha256::Hash::hash(input).to_byte_array()
    }

    #[cfg(all(test, target_arch = "wasm32"))]
    #[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
    mod wasm_tests {
        use super::*;
        use wasm_bindgen_test::wasm_bindgen_test;

        fn credential(extensions: &str) -> JsValue {
            let source = format!(
                "({{ rawId: new Uint8Array([251, 255, 191]).buffer, getClientExtensionResults() {{ return {extensions}; }} }})"
            );
            js_sys::eval(&source).unwrap()
        }

        const OUTPUT_0_TO_31: &str =
            "{ prf: { results: { first: Uint8Array.from({ length: 32 }, (_, i) => i).buffer } } }";

        #[wasm_bindgen_test]
        async fn failed_create_says_the_passkey_exists() {
            let fake = credential("{ prf: { results: { first: new Uint8Array(5).buffer } } }");
            let pending = Pending {
                credential: JsFuture::from(js_sys::Promise::resolve(&fake)),
                create_rp_id: Some("example.com".into()),
                _abort: AbortOnDrop(web_sys::AbortController::new().unwrap()),
            };
            let Err(NostrAuthError::PasskeyFailed(text)) = pending.finish().await else {
                unreachable!("expected PasskeyFailed");
            };
            assert!(text.contains("passkey created"), "{text}");
        }

        #[wasm_bindgen_test]
        fn sync_ceremony_throw_is_not_a_debug_dump() {
            js_sys::eval(
                "globalThis.__nav = globalThis.navigator; globalThis.window = globalThis; globalThis.PublicKeyCredential = class {}; \
                 globalThis.Window = class { static [Symbol.hasInstance]() { return true; } }; \
                 Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { credentials: { \
                   create() { throw new TypeError('boom'); }, get() { throw new TypeError('boom'); } } } });",
            )
            .unwrap();
            let results = [
                begin_create("example.com", "Example").map(|_| ()),
                begin_authenticate("example.com", None).map(|_| ()),
            ];
            js_sys::eval("Object.defineProperty(globalThis, 'navigator', { configurable: true, value: globalThis.__nav });").unwrap();
            for got in results {
                let Err(NostrAuthError::PasskeyFailed(text)) = got else {
                    unreachable!("expected PasskeyFailed");
                };
                assert!(!text.contains("JsValue"), "{text}");
            }
        }

        #[wasm_bindgen_test]
        fn missing_extension_results_method_is_not_supported() {
            let err = prf_outcome(&js_sys::eval("({ rawId: new ArrayBuffer(3) })").unwrap());
            assert!(
                matches!(err, Err(NostrAuthError::PasskeyNotSupported)),
                "{err:?}"
            );
        }

        #[wasm_bindgen_test]
        fn missing_credentials_container_is_not_supported() {
            js_sys::eval(
                "globalThis.__nav = globalThis.navigator; globalThis.window = globalThis; \
                 globalThis.Window = class { static [Symbol.hasInstance]() { return true; } }; \
                 Object.defineProperty(globalThis, 'navigator', { configurable: true, value: {} });",
            )
            .unwrap();
            let results = [
                begin_create("example.com", "Example").map(|_| ()),
                begin_authenticate("example.com", None).map(|_| ()),
            ];
            js_sys::eval("Object.defineProperty(globalThis, 'navigator', { configurable: true, value: globalThis.__nav });").unwrap();
            for got in results {
                assert!(
                    matches!(got, Err(NostrAuthError::PasskeyNotSupported)),
                    "{got:?}"
                );
            }
        }

        #[wasm_bindgen_test]
        fn missing_raw_id_is_rejected() {
            let fake = js_sys::eval(&format!(
                "({{ getClientExtensionResults() {{ return {OUTPUT_0_TO_31}; }} }})"
            ))
            .unwrap();
            let got = derive_from_credential(&fake).map(|s| s.credential_id);
            assert!(got.is_err(), "missing rawId gave credential id {got:?}");
        }

        #[wasm_bindgen_test]
        fn non_buffer_prf_output_is_rejected() {
            for first in [
                "32",
                "[1, 2, 3]",
                "new Uint16Array(32)",
                "new DataView(new ArrayBuffer(32))",
                "({ [Symbol.toStringTag]: 'ArrayBuffer' })",
            ] {
                let session = derive_from_credential(&credential(&format!(
                    "{{ prf: {{ results: {{ first: {first} }} }} }}"
                )));
                assert!(session.is_err(), "{first} became a key");
            }
        }

        fn one_shot_credential(first: &str) -> JsValue {
            js_sys::eval(&format!(
                "(() => {{ const first = {first}; const cred = {{ reads: 0, first, \
                 rawId: new Uint8Array([251, 255, 191]).buffer, \
                 getClientExtensionResults() {{ cred.reads += 1; return {{ prf: {{ results: {{ first }} }} }}; }} }}; return cred; }})()"
            ))
            .unwrap()
        }

        fn view_is_zero(credential: &JsValue) -> bool {
            let first = Reflect::get(credential, &"first".into()).unwrap();
            Uint8Array::new(&first).to_vec().iter().all(|b| *b == 0)
        }

        #[wasm_bindgen_test]
        fn prf_output_is_wiped_from_the_browser_buffer_after_the_copy() {
            for first in [
                "Uint8Array.from({ length: 32 }, (_, i) => i + 1).buffer",
                "Uint8Array.from({ length: 32 }, (_, i) => i + 1)",
                "new Uint8Array(Uint8Array.from({ length: 40 }, (_, i) => i + 1).buffer, 4, 32)",
            ] {
                let fake = one_shot_credential(first);
                let PrfOutcome::Output(bytes) = prf_outcome(&fake).unwrap() else {
                    unreachable!("{first} gave no output");
                };
                assert_eq!(bytes.len(), 32, "{first}");
                assert!(bytes.iter().any(|b| *b != 0), "{first}");
                assert!(view_is_zero(&fake), "{first} was not wiped");
            }
        }

        #[wasm_bindgen_test]
        async fn create_reads_the_extension_results_once() {
            let fake = one_shot_credential("Uint8Array.from({ length: 32 }, (_, i) => i).buffer");
            let pending = Pending {
                credential: JsFuture::from(js_sys::Promise::resolve(&fake)),
                create_rp_id: Some("example.com".into()),
                _abort: AbortOnDrop(web_sys::AbortController::new().unwrap()),
            };
            let session = pending.finish().await.unwrap();
            let expected = derive_from_credential(&credential(OUTPUT_0_TO_31)).unwrap();
            assert_eq!(session.public_key, expected.public_key);
            let reads = Reflect::get(&fake, &"reads".into()).unwrap().as_f64();
            assert_eq!(reads, Some(1.0));
        }

        #[wasm_bindgen_test]
        fn byte_buffers_from_any_realm_derive_the_same_key() {
            let local = derive_from_credential(&credential(OUTPUT_0_TO_31)).unwrap();
            for first in [
                "Uint8Array.from({ length: 32 }, (_, i) => i)",
                "new Int8Array(Uint8Array.from({ length: 32 }, (_, i) => i).buffer)",
                "new Uint8Array(Uint8Array.from({ length: 40 }, (_, i) => i - 4).buffer, 4, 32)",
                "new (process.getBuiltinModule('vm').runInNewContext('Uint8Array'))(Array.from({ length: 32 }, (_, i) => i)).buffer",
                "new (process.getBuiltinModule('vm').runInNewContext('Uint8Array'))(Array.from({ length: 32 }, (_, i) => i))",
            ] {
                let got = derive_from_credential(&credential(&format!(
                    "{{ prf: {{ results: {{ first: {first} }} }} }}"
                )))
                .unwrap();
                assert_eq!(got.public_key, local.public_key, "{first}");
            }
        }

        #[wasm_bindgen_test]
        fn raw_id_must_be_a_byte_buffer() {
            let with_raw_id = |raw_id: &str| {
                js_sys::eval(&format!(
                    "({{ rawId: {raw_id}, getClientExtensionResults() {{ return {OUTPUT_0_TO_31}; }} }})"
                ))
                .unwrap()
            };
            let got = derive_from_credential(&with_raw_id("'3'")).map(|s| s.credential_id);
            assert!(got.is_err(), "a string rawId became {got:?}");
            let foreign = with_raw_id(
                "new (process.getBuiltinModule('vm').runInNewContext('Uint8Array'))([251, 255, 191]).buffer",
            );
            assert_eq!(
                derive_from_credential(&foreign).unwrap().credential_id,
                vec![251, 255, 191]
            );
        }

        #[wasm_bindgen_test]
        fn derive_from_fake_credential() {
            let session = derive_from_credential(&credential(OUTPUT_0_TO_31)).unwrap();
            assert_eq!(
                session.public_key.to_hex(),
                "f8d6557dfcca8c44b8b9d16d33e3faa77e05286f992067a5453441f8b13d582e"
            );
            assert_eq!(session.credential_id, [0xfb, 0xff, 0xbf]);
        }

        #[wasm_bindgen_test]
        fn prf_output_buffer_is_wiped() {
            use crate::signers::memory_probe::matches;
            let fake = credential(
                "{ prf: { results: { first: Uint8Array.from({ length: 64 }, () => 1 + Math.floor(Math.random() * 255)).buffer } } }",
            );
            let PrfOutcome::Output(output) = prf_outcome(&fake).unwrap() else {
                unreachable!("the fake holds an output");
            };
            let expected = output.to_vec();
            let addr = output.as_ptr().addr();
            assert_eq!(matches(addr, &expected), expected.len());
            drop(output);
            assert!(matches(addr, &expected) <= 4);
        }

        #[wasm_bindgen_test]
        fn abort_guard_sets_outer_signal_and_aborts_on_drop() {
            let options = Object::new();
            let guard = abort_guard(&options).unwrap();
            let signal: web_sys::AbortSignal = Reflect::get(&options, &"signal".into())
                .unwrap()
                .unchecked_into();
            assert!(!signal.aborted());
            drop(guard);
            assert!(signal.aborted());
        }

        #[wasm_bindgen_test]
        fn prf_outcome_table() {
            let expected: Vec<u8> = (0..32).collect();
            for (extensions, want) in [
                (OUTPUT_0_TO_31, PrfOutcome::Output(Zeroizing::new(expected))),
                ("{ prf: { results: {} } }", PrfOutcome::Unavailable),
                (
                    "{ prf: { enabled: true } }",
                    PrfOutcome::EnabledWithoutOutput,
                ),
                ("{ prf: { enabled: false } }", PrfOutcome::Unavailable),
                ("{ prf: {} }", PrfOutcome::Unavailable),
                ("{}", PrfOutcome::Unavailable),
            ] {
                assert_eq!(prf_outcome(&credential(extensions)).unwrap(), want);
            }
        }
    }
}

#[cfg(feature = "ssr")]
mod imp {
    use super::PasskeySession;
    use crate::signers::NOT_ON_SERVER;
    use crate::types::NostrAuthError;

    pub struct Pending;

    impl Pending {
        #[expect(
            clippy::unused_async,
            reason = "matches the browser signature, which awaits"
        )]
        pub async fn finish(self) -> Result<PasskeySession, NostrAuthError> {
            Err(NostrAuthError::PasskeyFailed(NOT_ON_SERVER.into()))
        }
    }

    pub(super) fn begin_create(_rp_id: &str, _rp_name: &str) -> Result<Pending, NostrAuthError> {
        Err(NostrAuthError::PasskeyFailed(NOT_ON_SERVER.into()))
    }

    pub(super) fn begin_authenticate(
        _rp_id: &str,
        _credential_id: Option<&[u8]>,
    ) -> Result<Pending, NostrAuthError> {
        Err(NostrAuthError::PasskeyFailed(NOT_ON_SERVER.into()))
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
mod tests {
    use super::*;
    use crate::types::AuthResult;
    use nostr::event::Event;

    #[test]
    fn passkey_signs_rejects_malformed_json_and_names_method() {
        let keys = Keys::generate();
        let s = PasskeySession {
            public_key: keys.public_key(),
            keys,
            credential_id: vec![1, 2, 3],
        };
        assert!(matches!(
            s.sign_event("{"),
            Err(NostrAuthError::Serialization(_))
        ));
        let unsigned = format!(
            r#"{{"pubkey":"{}","created_at":1700000000,"kind":1,"tags":[],"content":"hi"}}"#,
            s.public_key.to_hex()
        );
        let signed = s.sign_event(&unsigned).unwrap();
        Event::from_json(signed).unwrap().verify().unwrap();
        assert_eq!(AuthResult::Passkey(s).method_name(), "Passkey");
    }

    #[cfg(not(feature = "ssr"))]
    #[test]
    fn sha256_abc_vector() {
        let d = super::imp::sha256_bytes(b"abc");
        let hex = bitcoin_hashes::sha256::Hash::from_byte_array(d).to_string();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[cfg(not(feature = "ssr"))]
    #[test]
    fn prf_salt_bytes() {
        assert_eq!(
            super::imp::PRF_SALT,
            [
                0x6e, 0x6f, 0x73, 0x74, 0x72, 0x2d, 0x6b, 0x65, 0x79, 0x2d, 0x76, 0x31
            ]
        );
    }

    // Both vectors were computed outside the crate: output -> SHA-256 -> secp256k1 secret.
    #[cfg(not(feature = "ssr"))]
    #[test]
    fn prf_derivation_vector() {
        let input: Vec<u8> = (0..32).collect();
        let keys = super::imp::keys_from_prf_output(&input).unwrap();
        assert_eq!(
            keys.secret_key().to_secret_hex(),
            "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd"
        );
        assert_eq!(
            keys.public_key().to_hex(),
            "f8d6557dfcca8c44b8b9d16d33e3faa77e05286f992067a5453441f8b13d582e"
        );
    }

    #[cfg(not(feature = "ssr"))]
    #[test]
    fn nip44_uses_the_derived_key() {
        let input: Vec<u8> = (0..32).collect();
        let keys = super::imp::keys_from_prf_output(&input).unwrap();
        assert_eq!(
            keys.public_key().to_hex(),
            "f8d6557dfcca8c44b8b9d16d33e3faa77e05286f992067a5453441f8b13d582e"
        );
        let s = PasskeySession::for_tests(keys, vec![1]);
        let peer = Keys::generate();
        let ct = s.nip44_encrypt(&peer.public_key(), "hi").unwrap();
        let opened = nostr::nips::nip44::decrypt(peer.secret_key(), &s.public_key, &ct).unwrap();
        assert_eq!(opened, "hi");
    }

    #[cfg(not(feature = "ssr"))]
    #[test]
    fn prf_vector_sevens() {
        let keys = super::imp::keys_from_prf_output(&[7; 32]).unwrap();
        assert_eq!(
            keys.public_key().to_hex(),
            "5bf96bc947e9439cc6ab833bcd0e2dd8c155fdea32a6f787b70a5209206ed105"
        );
    }

    #[cfg(not(feature = "ssr"))]
    #[test]
    fn prf_output_wrong_length() {
        for len in [31, 33] {
            assert!(matches!(
                super::imp::keys_from_prf_output(&vec![7; len]),
                Err(NostrAuthError::PasskeyFailed(_))
            ));
        }
    }
}

#[cfg(test)]
#[cfg(feature = "ssr")]
mod server_tests {
    use super::super::server_tests::{ready, text};
    use super::*;

    #[test]
    fn passkey_server_stubs() {
        let want = "Passkey operation failed: not available on server";
        assert_eq!(text(ready(PasskeySession::create("rp", "name"))), want);
        assert_eq!(text(ready(PasskeySession::authenticate("rp", None))), want);
    }
}
