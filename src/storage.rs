use std::sync::Arc;

use nostr::key::PublicKey;
use zeroize::Zeroizing;

use crate::signers::{
    BunkerSession, Nip07Handle, PasskeySession, PendingPasskey, RawKeySession, ReadOnlyHandle,
    parse_ncryptsec, public_key_from_hex,
};
use crate::types::{
    AuthResult, LockedSession, LoginMethod, NostrAuthError, PersistedMethod, PersistedSession,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestorePlan {
    Nothing,
    /// The stored method left `allowed_methods`. No prompt, no network, session kept.
    NotAllowed,
    Restore,
    /// A stored passkey, which restores only from the login click. No prompt, session kept.
    AwaitClick,
    /// A stored ncryptsec, which restores only with its password. No prompt, session kept.
    AwaitPassword,
}

pub fn restore_plan(
    persist: bool,
    stored: Option<&PersistedSession>,
    allowed: &[LoginMethod],
) -> RestorePlan {
    match stored {
        Some(session) if persist => {
            if !allowed.contains(&session.method.login_method()) {
                RestorePlan::NotAllowed
            } else if session.method == PersistedMethod::Passkey {
                RestorePlan::AwaitClick
            } else if session.method == PersistedMethod::Ncryptsec {
                RestorePlan::AwaitPassword
            } else {
                RestorePlan::Restore
            }
        }
        _ => RestorePlan::Nothing,
    }
}

/// Server HTML cannot know storage, so a hydrated first render must start false.
pub fn initial_restoring(hydrating: bool, plan: RestorePlan) -> bool {
    !hydrating && plan == RestorePlan::Restore
}

pub enum LoginStorageAction {
    Keep,
    Overwrite {
        session: PersistedSession,
        /// Another identity is stored, and a failed write would let it return on reload.
        clear_on_failure: bool,
    },
    Clear,
}

/// Keys compare parsed, so an unparseable stored key counts as a different identity.
pub fn login_storage_action(
    persist: bool,
    stored: Option<&PersistedSession>,
    next_public_key: &PublicKey,
    next_persisted: Option<PersistedSession>,
) -> LoginStorageAction {
    if !persist {
        return LoginStorageAction::Keep;
    }
    let other_identity_stored = stored.is_some_and(|session| {
        PublicKey::from_hex(&session.public_key_hex).ok().as_ref() != Some(next_public_key)
    });
    match next_persisted {
        Some(session) => LoginStorageAction::Overwrite {
            session,
            clear_on_failure: other_identity_stored,
        },
        None if other_identity_stored => LoginStorageAction::Clear,
        None => LoginStorageAction::Keep,
    }
}

fn local_storage() -> Option<web_sys::Storage> {
    if cfg!(feature = "ssr") {
        return None;
    }
    web_sys::window()?.local_storage().ok()?
}

/// Undecodable JSON reads as nothing stored.
pub fn read_session(key: &str) -> Option<PersistedSession> {
    let Some(storage) = local_storage() else {
        trace!(storage_key = key, "read: localStorage unavailable");
        return None;
    };
    let Some(json) = storage.get_item(key).ok().flatten().map(Zeroizing::new) else {
        trace!(storage_key = key, "read: nothing stored");
        return None;
    };
    let session = serde_json::from_str(&json).ok();
    if session.is_some() {
        trace!(storage_key = key, "read: stored session found");
    } else {
        warn!(storage_key = key, "read: stored value cannot be decoded");
    }
    session
}

/// Whether the write succeeded. A failed one leaves what was stored.
pub fn write_session(key: &str, session: &PersistedSession) -> bool {
    let Ok(json) = serde_json::to_string(session).map(Zeroizing::new) else {
        warn!(storage_key = key, "write: session cannot be encoded");
        return false;
    };
    let written = local_storage().is_some_and(|storage| storage.set_item(key, &json).is_ok());
    debug!(storage_key = key, written, "write: stored session");
    written
}

pub fn remove_session(key: &str) {
    if let Some(storage) = local_storage() {
        if storage.remove_item(key).is_err() {
            warn!(storage_key = key, "remove: storage refused");
        } else {
            debug!(storage_key = key, "remove: stored session");
        }
    } else {
        debug!(storage_key = key, "remove: localStorage unavailable");
    }
}

pub fn is_logout_storage_event(
    persist: bool,
    is_local_area: bool,
    event_key: Option<&str>,
    new_value: Option<&str>,
    storage_key: &str,
) -> bool {
    if !persist || !is_local_area {
        return false;
    }
    // `key == None` must not consult the stored session, which the caller has already refetched.
    event_key.is_none_or(|key| key == storage_key && new_value.is_none())
}

pub fn passkey_restore_target(
    session: &PersistedSession,
) -> Result<(PublicKey, Vec<u8>), NostrAuthError> {
    let stored_pk = public_key_from_hex(&session.public_key_hex)?;
    let cred_id_b64 = session.passkey_credential_id.as_deref().ok_or_else(|| {
        debug!("restore: no passkey credential ID stored");
        NostrAuthError::PasskeyFailed("no credential ID stored".into())
    })?;
    let cred_id = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        cred_id_b64,
    )
    .map_err(|e| {
        debug!("restore: the stored passkey credential ID cannot be decoded");
        NostrAuthError::PasskeyFailed(e.to_string())
    })?;
    if cred_id.is_empty() {
        debug!("restore: the stored passkey credential ID is empty");
        return Err(NostrAuthError::PasskeyFailed(
            "no credential ID stored".into(),
        ));
    }
    Ok((stored_pk, cred_id))
}

/// The stored key and ncryptsec, after the checks that need no password and no scrypt.
pub fn ncryptsec_restore_target(
    session: &PersistedSession,
) -> Result<(PublicKey, &str), NostrAuthError> {
    let stored_pk = public_key_from_hex(&session.public_key_hex)?;
    let ncryptsec = session
        .ncryptsec
        .as_deref()
        .filter(|_| session.method == PersistedMethod::Ncryptsec)
        .ok_or_else(|| {
            debug!("restore: no ncryptsec stored");
            NostrAuthError::InvalidNcryptsec("no ncryptsec stored".into())
        })?;
    parse_ncryptsec(ncryptsec)
        .inspect_err(|_| debug!("restore: the stored ncryptsec is invalid"))?;
    Ok((stored_pk, ncryptsec))
}

/// Refuses a key other than the stored one, so unlock never signs in as a key it did not show. A
/// store rewritten in both fields still opens: the shown key is what localStorage claims.
pub fn check_unlocked(
    expected: &PublicKey,
    session: RawKeySession,
) -> Result<RawKeySession, NostrAuthError> {
    if session.public_key == *expected {
        Ok(session)
    } else {
        debug!("unlock: the key opened differs from the stored one");
        Err(NostrAuthError::InvalidNcryptsec(
            "it opens a different key than the one saved with it".into(),
        ))
    }
}

/// A stored ncryptsec session's key (hex) and ncryptsec: all the unlock step copies out of storage.
pub type NcryptsecId = (String, Arc<str>);

pub fn is_ncryptsec_of(session: &PersistedSession, (key_hex, ncryptsec): &NcryptsecId) -> bool {
    session.method == PersistedMethod::Ncryptsec
        && session.public_key_hex == *key_hex
        && session.ncryptsec.as_deref() == Some(&**ncryptsec)
}

/// The saved session `show_login` will unlock, or `None`. `refused` is a stored value the unlock
/// step proved can never open.
pub fn locked_session_of(
    persist: bool,
    stored: Option<&PersistedSession>,
    refused: Option<&NcryptsecId>,
    allowed: &[LoginMethod],
) -> Option<LockedSession> {
    let s = stored?;
    if refused.is_some_and(|id| is_ncryptsec_of(s, id)) {
        return None;
    }
    match restore_plan(persist, Some(s), allowed) {
        RestorePlan::AwaitClick | RestorePlan::AwaitPassword => awaited_session(s).ok(),
        _ => None,
    }
}

/// A passkey or ncryptsec session that waits for the user, validated: the one rule behind
/// `locked_session` and the load-time `restore_error`.
pub fn awaited_session(session: &PersistedSession) -> Result<LockedSession, NostrAuthError> {
    let public_key = match session.method {
        PersistedMethod::Ncryptsec => ncryptsec_restore_target(session)?.0,
        _ => passkey_restore_target(session)?.0,
    };
    Ok(LockedSession {
        public_key,
        method: session.method.login_method(),
    })
}

pub struct PendingRestore {
    pending: PendingPasskey,
    stored_pk: PublicKey,
}

impl PendingRestore {
    pub async fn finish(self) -> Result<AuthResult, NostrAuthError> {
        let session = self.pending.finish().await?;
        if session.public_key != self.stored_pk {
            debug!("restore: the passkey holds another key than the stored one");
            return Err(NostrAuthError::SignerKeyMismatch);
        }
        Ok(AuthResult::Passkey(session))
    }
}

/// Start a passkey restore now, so that its `get` runs inside the caller's click handler.
pub fn begin_passkey_restore(
    session: &PersistedSession,
    rp_id: &str,
) -> Result<PendingRestore, NostrAuthError> {
    let (stored_pk, cred_id) = passkey_restore_target(session)?;
    let pending = PasskeySession::begin_authenticate(rp_id, Some(&cred_id))?;
    Ok(PendingRestore { pending, stored_pk })
}

/// How long a restore waits for the extension's getPublicKey: long enough to unlock it or answer
/// its prompt. Public docs and the README quote it as "30 s".
pub const EXTENSION_RESTORE_TIMEOUT_MS: u32 = 30_000;

/// A passkey fails closed, never prompting (see [`begin_passkey_restore`]), and an ncryptsec never
/// decrypts. The extension's answer is bounded by [`EXTENSION_RESTORE_TIMEOUT_MS`]; a timeout is
/// `ExtensionTimeout`, and the caller keeps the session as for any failure. An extension that has
/// not injected `window.nostr` yet is waited for within that bound, then `ExtensionNotFound`.
pub async fn restore_session(
    session: &PersistedSession,
    bunker_timeout_secs: u32,
) -> Result<AuthResult, NostrAuthError> {
    restore_session_within(session, bunker_timeout_secs, EXTENSION_RESTORE_TIMEOUT_MS).await
}

async fn restore_session_within(
    session: &PersistedSession,
    bunker_timeout_secs: u32,
    extension_timeout_ms: u32,
) -> Result<AuthResult, NostrAuthError> {
    let stored_pk = public_key_from_hex(&session.public_key_hex)?;

    match session.method {
        PersistedMethod::Extension => {
            let handle = Nip07Handle::get_public_key_within(extension_timeout_ms).await?;
            if handle.public_key != stored_pk {
                debug!("restore: the extension holds another key than the stored one");
                return Err(NostrAuthError::SignerKeyMismatch);
            }
            Ok(AuthResult::Extension(handle))
        }
        PersistedMethod::Bunker => {
            let uri = session
                .bunker_uri
                .as_deref()
                .ok_or_else(|| NostrAuthError::InvalidBunkerUri("no URI stored".into()))?;
            let client_secret_hex = session
                .bunker_client_secret_hex
                .as_deref()
                .ok_or_else(|| NostrAuthError::InvalidBunkerUri("no session key stored".into()))?;
            let session =
                BunkerSession::reconnect(uri, bunker_timeout_secs, client_secret_hex).await?;
            if session.public_key != stored_pk {
                debug!("restore: the bunker holds another key than the stored one");
                return Err(NostrAuthError::SignerKeyMismatch);
            }
            Ok(AuthResult::Bunker(Box::new(session)))
        }
        PersistedMethod::Passkey => {
            // Reached only by a plan bug. A prompt here would have no user gesture.
            passkey_restore_target(session)?;
            Err(NostrAuthError::PasskeyFailed(
                "a passkey restores only from the login click".into(),
            ))
        }
        PersistedMethod::Ncryptsec => {
            ncryptsec_restore_target(session)?;
            Err(NostrAuthError::InvalidNcryptsec(
                "an ncryptsec restores only with its password".into(),
            ))
        }
        PersistedMethod::ReadOnly => Ok(AuthResult::ReadOnly(ReadOnlyHandle {
            public_key: stored_pk,
        })),
    }
}

/// Whether a finished restore signs the user in. A click that ends otherwise must show the modal.
pub fn restore_lands(
    stored: Option<&PersistedSession>,
    result: &Result<AuthResult, NostrAuthError>,
) -> bool {
    result
        .as_ref()
        .is_ok_and(|restored| restore_is_current(stored, restored))
}

/// Another tab can store a different identity while a restore runs.
pub fn restore_is_current(stored: Option<&PersistedSession>, restored: &AuthResult) -> bool {
    stored.is_some_and(|s| {
        public_key_from_hex(&s.public_key_hex).is_ok_and(|pk| pk == restored.public_key())
            && restored.login_method() == s.method.login_method()
    })
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests assert by unwrapping and panicking"
)]
pub mod tests {
    use super::*;
    use core::future::Future;
    use core::pin::pin;
    use core::sync::atomic::{AtomicBool, Ordering};
    use core::task::{Context, Poll, Waker};
    use futures::future::{AbortHandle, Abortable};
    use std::sync::Arc;

    const USER: &str = "82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2";
    const OTHER: &str = "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";
    const OFF_CURVE: &str = "eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34";

    pub fn first_poll<F: Future>(fut: F) -> Option<F::Output> {
        match pin!(fut).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(out) => Some(out),
            Poll::Pending => None,
        }
    }

    fn session(pk: &str, method: PersistedMethod) -> PersistedSession {
        PersistedSession {
            public_key_hex: pk.to_owned(),
            method,
            bunker_uri: None,
            bunker_client_secret_hex: None,
            passkey_credential_id: None,
            ncryptsec: None,
        }
    }

    fn user_key() -> PublicKey {
        PublicKey::from_hex(USER).unwrap()
    }

    fn action(
        persist: bool,
        stored: Option<&PersistedSession>,
        next: Option<PersistedSession>,
    ) -> LoginStorageAction {
        login_storage_action(persist, stored, &user_key(), next)
    }

    fn restore_err(s: &PersistedSession) -> NostrAuthError {
        match first_poll(restore_session(s, 1)) {
            Some(Err(e)) => e,
            Some(Ok(_)) => panic!("restored"),
            None => panic!("went to the network or a prompt"),
        }
    }

    const METHODS: [PersistedMethod; 5] = [
        PersistedMethod::Extension,
        PersistedMethod::Bunker,
        PersistedMethod::Passkey,
        PersistedMethod::ReadOnly,
        PersistedMethod::Ncryptsec,
    ];

    #[test]
    fn never_restorable_bad_pubkey_each_method() {
        for method in METHODS {
            assert!(matches!(
                restore_err(&session("zz", method)),
                NostrAuthError::InvalidPublicKey(_)
            ));
        }
    }

    #[test]
    fn never_restorable_off_curve_each_method() {
        for method in METHODS {
            assert!(matches!(
                restore_err(&session(OFF_CURVE, method)),
                NostrAuthError::InvalidPublicKey(_)
            ));
        }
    }

    #[test]
    fn never_restorable_missing_uri() {
        let s = PersistedSession {
            bunker_client_secret_hex: Some("44".repeat(32)),
            ..session(USER, PersistedMethod::Bunker)
        };
        assert!(matches!(
            restore_err(&s),
            NostrAuthError::InvalidBunkerUri(_)
        ));
    }

    #[test]
    fn never_restorable_missing_secret() {
        let s = PersistedSession {
            bunker_uri: Some(format!("bunker://{OTHER}?relay=wss%3A%2F%2Fr.example")),
            ..session(USER, PersistedMethod::Bunker)
        };
        assert!(matches!(
            restore_err(&s),
            NostrAuthError::InvalidBunkerUri(_)
        ));
    }

    #[test]
    fn never_restorable_missing_credential() {
        assert!(matches!(
            restore_err(&session(USER, PersistedMethod::Passkey)),
            NostrAuthError::PasskeyFailed(_)
        ));
    }

    #[test]
    fn never_restorable_bad_base64() {
        let s = PersistedSession {
            passkey_credential_id: Some("!!!".to_owned()),
            ..session(USER, PersistedMethod::Passkey)
        };
        assert!(matches!(restore_err(&s), NostrAuthError::PasskeyFailed(_)));
    }

    #[cfg(not(feature = "ssr"))]
    #[test]
    fn never_restorable_bad_client_secret() {
        let s = PersistedSession {
            bunker_uri: Some(format!("bunker://{OTHER}?relay=wss%3A%2F%2Fr.example")),
            bunker_client_secret_hex: Some("zz".to_owned()),
            ..session(USER, PersistedMethod::Bunker)
        };
        assert!(matches!(
            restore_err(&s),
            NostrAuthError::BunkerConnectionFailed(_)
        ));
    }

    #[cfg(not(feature = "ssr"))]
    #[test]
    fn never_restorable_bad_uri() {
        let s = PersistedSession {
            bunker_uri: Some("notauri".to_owned()),
            bunker_client_secret_hex: Some("44".repeat(32)),
            ..session(USER, PersistedMethod::Bunker)
        };
        assert!(matches!(
            restore_err(&s),
            NostrAuthError::InvalidBunkerUri(_)
        ));
    }

    #[cfg(not(feature = "ssr"))]
    #[test]
    fn restore_error_text_quotes_no_stored_secret() {
        const SENTINEL: &str = "SENTINELSECRET";
        let cases = [
            (
                Some(format!("bunker://{OTHER}?relay=wss%3A%2F%2Fr.example")),
                Some(SENTINEL.to_owned()),
            ),
            (Some(format!("bunker://{SENTINEL}")), Some("44".repeat(32))),
            (None, Some(SENTINEL.to_owned())),
        ];
        for (bunker_uri, bunker_client_secret_hex) in cases {
            let s = PersistedSession {
                bunker_uri,
                bunker_client_secret_hex,
                ..session(USER, PersistedMethod::Bunker)
            };
            let e = restore_err(&s);
            assert!(!e.to_string().contains(SENTINEL));
            assert!(!format!("{e:?}").contains(SENTINEL));
        }
    }

    fn passkey_session(pk: &str, id: Option<&str>) -> PersistedSession {
        PersistedSession {
            passkey_credential_id: id.map(str::to_owned),
            ..session(pk, PersistedMethod::Passkey)
        }
    }

    #[test]
    fn passkey_target_bad_key() {
        assert!(matches!(
            passkey_restore_target(&passkey_session("zz", Some("AAEC"))),
            Err(NostrAuthError::InvalidPublicKey(_))
        ));
    }

    #[test]
    fn passkey_target_off_curve() {
        assert!(matches!(
            passkey_restore_target(&passkey_session(OFF_CURVE, Some("AAEC"))),
            Err(NostrAuthError::InvalidPublicKey(_))
        ));
    }

    #[test]
    fn passkey_target_missing_id() {
        assert!(matches!(
            passkey_restore_target(&passkey_session(USER, None)),
            Err(NostrAuthError::PasskeyFailed(_))
        ));
    }

    #[test]
    fn passkey_target_empty_id() {
        assert!(matches!(
            passkey_restore_target(&passkey_session(USER, Some(""))),
            Err(NostrAuthError::PasskeyFailed(_))
        ));
    }

    #[test]
    fn passkey_target_bad_base64() {
        assert!(matches!(
            passkey_restore_target(&passkey_session(USER, Some("!!!"))),
            Err(NostrAuthError::PasskeyFailed(_))
        ));
    }

    #[test]
    fn passkey_target_decodes_base64url() {
        let (pk, id) = passkey_restore_target(&passkey_session(USER, Some("-_-_"))).unwrap();
        assert_eq!(pk, user_key());
        assert_eq!(id, [0xfb, 0xff, 0xbf]);
    }

    // A browser call would panic on the default native run, so its kill counts only there.
    #[test]
    fn restore_session_never_prompts_for_passkey() {
        let e = restore_err(&passkey_session(USER, Some("AAEC")));
        assert!(e.to_string().contains("login click"));
    }

    const CRYPTSEC: &str = "ncryptsec1qgg9947rlpvqu76pj5ecreduf9jxhselq2nae2kghhvd5g7dgjtcxfqtd67p9m0w57lspw8gsq6yphnm8623nsl8xn9j4jdzz84zm3frztj3z7s35vpzmqf6ksu8r89qk5z2zxfmu5gv8th8wclt0h4p";
    const CRYPTSEC_PUBKEY: &str =
        "672a31bfc59d3f04548ec9b7daeeba2f61814e8ccc40448045007f5479f693a3";

    fn ncryptsec_session(pk: &str, ncryptsec: Option<&str>) -> PersistedSession {
        PersistedSession {
            ncryptsec: ncryptsec.map(str::to_owned),
            ..session(pk, PersistedMethod::Ncryptsec)
        }
    }

    #[test]
    fn ncryptsec_target_rejects_unopenable_stored_data() {
        use nostr::nips::nip19::{FromBech32, ToBech32};
        use nostr::nips::nip49::EncryptedSecretKey;
        let mut bytes = EncryptedSecretKey::from_bech32(CRYPTSEC).unwrap().as_vec();
        *bytes.get_mut(1).unwrap() = EncryptedSecretKey::MAX_LOG_N + 1;
        let over = EncryptedSecretKey::from_slice(&bytes)
            .unwrap()
            .to_bech32()
            .unwrap();
        for bad in [
            ncryptsec_session("zz", Some(CRYPTSEC)),
            ncryptsec_session(OFF_CURVE, Some(CRYPTSEC)),
            ncryptsec_session(USER, None),
            ncryptsec_session(USER, Some("not-an-ncryptsec")),
            ncryptsec_session(USER, Some(&over)),
        ] {
            assert!(ncryptsec_restore_target(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn ncryptsec_target_returns_key_and_string() {
        let stored = ncryptsec_session(CRYPTSEC_PUBKEY, Some(CRYPTSEC));
        let (pk, nc) = ncryptsec_restore_target(&stored).unwrap();
        assert_eq!(pk.to_hex(), CRYPTSEC_PUBKEY);
        assert_eq!(nc, CRYPTSEC);
    }

    #[test]
    fn restore_session_never_decrypts_ncryptsec() {
        let e = restore_err(&ncryptsec_session(CRYPTSEC_PUBKEY, Some(CRYPTSEC)));
        assert!(e.to_string().contains("with its password"));
    }

    #[test]
    fn unlock_refuses_another_key() {
        let opened = || RawKeySession::from_ncryptsec(CRYPTSEC, "nostr").unwrap();
        let other = PublicKey::from_hex(OTHER).unwrap();
        assert!(matches!(
            check_unlocked(&other, opened()),
            Err(NostrAuthError::InvalidNcryptsec(m)) if m.contains("different key")
        ));
        let own = PublicKey::from_hex(CRYPTSEC_PUBKEY).unwrap();
        assert!(check_unlocked(&own, opened()).is_ok());
    }

    fn id_of(s: &PersistedSession) -> NcryptsecId {
        (
            s.public_key_hex.clone(),
            Arc::from(s.ncryptsec.as_deref().unwrap_or_default()),
        )
    }

    #[test]
    fn locked_session_of_table() {
        let all = LoginMethod::all();
        let nc = ncryptsec_session(CRYPTSEC_PUBKEY, Some(CRYPTSEC));
        let locked = |s: &PersistedSession, refused: Option<&PersistedSession>| {
            let refused = refused.map(id_of);
            locked_session_of(true, Some(s), refused.as_ref(), &all)
                .map(|l| (l.public_key.to_hex(), l.method))
        };
        assert_eq!(
            locked(&nc, None),
            Some((CRYPTSEC_PUBKEY.to_owned(), LoginMethod::Ncryptsec))
        );
        assert_eq!(locked(&nc, Some(&nc)), None);
        let other_key = ncryptsec_session(USER, Some(CRYPTSEC));
        let other_string = PersistedSession {
            ncryptsec: Some(format!("{CRYPTSEC}x")),
            ..nc.clone()
        };
        assert!(locked(&nc, Some(&other_key)).is_some());
        assert!(locked(&nc, Some(&other_string)).is_some());
        let passkey = passkey_session(USER, Some("AAEC"));
        assert_eq!(
            locked(&passkey, None),
            Some((USER.to_owned(), LoginMethod::Passkey))
        );
        assert_eq!(
            locked(&session(USER, PersistedMethod::ReadOnly), None),
            None
        );
        assert_eq!(
            locked(&session(USER, PersistedMethod::Extension), None),
            None
        );
        assert_eq!(locked(&ncryptsec_session(USER, None), None), None);
        let without: Vec<_> = all
            .iter()
            .filter(|m| **m != LoginMethod::Ncryptsec)
            .cloned()
            .collect();
        assert!(locked_session_of(true, Some(&nc), None, &without).is_none());
        assert!(locked_session_of(false, Some(&nc), None, &all).is_none());
        assert!(locked_session_of(true, None, None, &all).is_none());
    }

    #[test]
    fn undecodable_json_is_an_error() {
        assert!(serde_json::from_str::<PersistedSession>("not json{").is_err());
    }

    #[test]
    fn restore_is_current_matches_stored_identity_and_method() {
        let read_only = |pk: &str| {
            AuthResult::ReadOnly(ReadOnlyHandle {
                public_key: PublicKey::from_hex(pk).unwrap(),
            })
        };
        let restored = read_only(USER);
        let cases = [
            (Some(session(USER, PersistedMethod::ReadOnly)), true),
            (Some(session(OTHER, PersistedMethod::ReadOnly)), false),
            (Some(session(USER, PersistedMethod::Extension)), false),
            (Some(session("zz", PersistedMethod::ReadOnly)), false),
            (None, false),
        ];
        for (stored, want) in cases {
            assert_eq!(restore_is_current(stored.as_ref(), &restored), want);
        }
        let unlocked =
            AuthResult::Ncryptsec(RawKeySession::from_ncryptsec(CRYPTSEC, "nostr").unwrap());
        let cases = [
            (ncryptsec_session(CRYPTSEC_PUBKEY, Some(CRYPTSEC)), true),
            (ncryptsec_session(USER, Some(CRYPTSEC)), false),
            (session(CRYPTSEC_PUBKEY, PersistedMethod::ReadOnly), false),
        ];
        for (stored, want) in cases {
            assert_eq!(restore_is_current(Some(&stored), &unlocked), want);
        }
    }

    #[test]
    fn dropped_restore_does_not_land() {
        let read_only = || {
            AuthResult::ReadOnly(ReadOnlyHandle {
                public_key: PublicKey::from_hex(USER).unwrap(),
            })
        };
        let stored = session(USER, PersistedMethod::ReadOnly);
        let other = session(OTHER, PersistedMethod::ReadOnly);
        assert!(restore_lands(Some(&stored), &Ok(read_only())));
        assert!(!restore_lands(Some(&other), &Ok(read_only())));
        assert!(!restore_lands(None, &Ok(read_only())));
        assert!(!restore_lands(
            Some(&stored),
            &Err(NostrAuthError::ExtensionNotFound)
        ));
    }

    #[test]
    fn persistable_login_overwrites() {
        let next = session(USER, PersistedMethod::ReadOnly);
        let cases = [
            (None, false),
            (Some(session(USER, PersistedMethod::Extension)), false),
            (Some(session(OTHER, PersistedMethod::Extension)), true),
            (Some(session("zz", PersistedMethod::Extension)), true),
        ];
        for (stored, want) in cases {
            match action(true, stored.as_ref(), Some(next.clone())) {
                LoginStorageAction::Overwrite {
                    session,
                    clear_on_failure,
                } => {
                    assert_eq!(session, next);
                    assert_eq!(clear_on_failure, want);
                }
                _ => panic!("not an overwrite"),
            }
        }
    }

    #[test]
    fn nonpersistable_same_key_keeps() {
        let stored = session(USER, PersistedMethod::Extension);
        assert!(matches!(
            action(true, Some(&stored), None),
            LoginStorageAction::Keep
        ));
    }

    #[test]
    fn nonpersistable_uppercase_hex_is_same() {
        let stored = session(&USER.to_uppercase(), PersistedMethod::Extension);
        assert!(matches!(
            action(true, Some(&stored), None),
            LoginStorageAction::Keep
        ));
    }

    #[test]
    fn nonpersistable_different_clears() {
        let stored = session(OTHER, PersistedMethod::Extension);
        assert!(matches!(
            action(true, Some(&stored), None),
            LoginStorageAction::Clear
        ));
    }

    #[test]
    fn nonpersistable_unparseable_is_different() {
        let stored = session("zz", PersistedMethod::Extension);
        assert!(matches!(
            action(true, Some(&stored), None),
            LoginStorageAction::Clear
        ));
    }

    #[test]
    fn nothing_stored_keeps() {
        assert!(matches!(action(true, None, None), LoginStorageAction::Keep));
    }

    #[test]
    fn persist_off_never_writes() {
        let stored = session(OTHER, PersistedMethod::Extension);
        let next = session(USER, PersistedMethod::ReadOnly);
        for (s, n) in [
            (Some(&stored), Some(next.clone())),
            (Some(&stored), None),
            (None, Some(next)),
            (None, Some(ncryptsec_session(USER, Some(CRYPTSEC)))),
        ] {
            assert!(matches!(action(false, s, n), LoginStorageAction::Keep));
        }
    }

    #[test]
    fn removed_method_is_not_allowed() {
        for method in METHODS {
            let s = session(USER, method.clone());
            let without: Vec<_> = LoginMethod::all()
                .into_iter()
                .filter(|m| *m != method.login_method())
                .collect();
            assert_eq!(
                restore_plan(true, Some(&s), &without),
                RestorePlan::NotAllowed
            );
            let want = match method {
                PersistedMethod::Passkey => RestorePlan::AwaitClick,
                PersistedMethod::Ncryptsec => RestorePlan::AwaitPassword,
                _ => RestorePlan::Restore,
            };
            assert_eq!(restore_plan(true, Some(&s), &LoginMethod::all()), want);
        }
    }

    #[test]
    fn persist_off_plan_is_nothing() {
        let s = session(USER, PersistedMethod::Bunker);
        assert_eq!(
            restore_plan(false, Some(&s), &LoginMethod::all()),
            RestorePlan::Nothing
        );
        assert_eq!(
            restore_plan(true, None, &LoginMethod::all()),
            RestorePlan::Nothing
        );
    }

    #[test]
    fn initial_restoring_table() {
        for (hydrating, plan, want) in [
            (false, RestorePlan::Restore, true),
            (false, RestorePlan::NotAllowed, false),
            (false, RestorePlan::Nothing, false),
            (true, RestorePlan::Restore, false),
            (true, RestorePlan::NotAllowed, false),
            (true, RestorePlan::Nothing, false),
            (false, RestorePlan::AwaitClick, false),
            (true, RestorePlan::AwaitClick, false),
            (false, RestorePlan::AwaitPassword, false),
            (true, RestorePlan::AwaitPassword, false),
        ] {
            assert_eq!(initial_restoring(hydrating, plan), want);
        }
    }

    #[test]
    fn logout_event_table() {
        const K: &str = "key";
        let on = |key, value| is_logout_storage_event(true, true, key, value, K);
        assert!(on(Some(K), None));
        assert!(on(None, None));
        assert!(!on(Some("other"), None));
        assert!(!on(Some(K), Some("value")));
        assert!(!is_logout_storage_event(false, true, Some(K), None, K));
        assert!(!is_logout_storage_event(false, true, None, None, K));
        assert!(!is_logout_storage_event(true, false, Some(K), None, K));
        assert!(!is_logout_storage_event(true, false, None, None, K));
    }

    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn aborted_restore_never_lands() {
        let dropped = Arc::new(AtomicBool::new(false));
        let flag = DropFlag(Arc::clone(&dropped));
        let (handle, registration) = AbortHandle::new_pair();
        let mut fut = Box::pin(Abortable::new(
            async move {
                let _flag = flag;
                futures::future::pending::<u8>().await
            },
            registration,
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        handle.abort();
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
        drop(fut);
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn abort_before_first_poll_never_starts() {
        let started = Arc::new(AtomicBool::new(false));
        let inner = Arc::clone(&started);
        let (handle, registration) = AbortHandle::new_pair();
        let fut = Abortable::new(
            async move {
                inner.store(true, Ordering::SeqCst);
            },
            registration,
        );
        handle.abort();
        assert!(matches!(first_poll(fut), Some(Err(_))));
        assert!(!started.load(Ordering::SeqCst));
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
#[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
mod wasm_tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    const USER: &str = "82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2";
    const OTHER: &str = "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";

    fn extension_session() -> PersistedSession {
        PersistedSession {
            public_key_hex: USER.to_owned(),
            method: PersistedMethod::Extension,
            bunker_uri: None,
            bunker_client_secret_hex: None,
            passkey_credential_id: None,
            ncryptsec: None,
        }
    }

    fn shim(pk: &str) {
        crate::signers::test_ws::install();
        js_sys::eval(&format!(
            "globalThis.window = {{ nostr: {{ getPublicKey: function () {{ return Promise.resolve('{pk}'); }} }} }};"
        ))
        .unwrap();
    }

    #[wasm_bindgen_test]
    async fn extension_other_key_is_a_mismatch() {
        shim(OTHER);
        assert!(matches!(
            restore_session(&extension_session(), 1).await,
            Err(NostrAuthError::SignerKeyMismatch)
        ));
    }

    #[wasm_bindgen_test]
    async fn extension_off_curve_on_restore_is_invalid() {
        shim("eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34");
        let got = restore_session(&extension_session(), 1).await.map(|_| ());
        assert!(
            matches!(
                &got,
                Err(NostrAuthError::InvalidPublicKey(m))
                    if m == "the extension returned an invalid public key"
            ),
            "{got:?}"
        );
    }

    #[wasm_bindgen_test]
    async fn extension_non_string_on_restore_is_rejected() {
        crate::signers::test_ws::install();
        js_sys::eval(
            "globalThis.window = { nostr: { getPublicKey: function () { return Promise.resolve(null); } } };",
        )
        .unwrap();
        let got = restore_session(&extension_session(), 1).await.map(|_| ());
        assert!(
            matches!(
                &got,
                Err(NostrAuthError::ExtensionRejected(m)) if m == "expected string pubkey"
            ),
            "{got:?}"
        );
    }

    #[wasm_bindgen_test]
    async fn extension_matching_key_restores() {
        shim(USER);
        assert!(matches!(
            restore_session(&extension_session(), 1).await,
            Ok(AuthResult::Extension(_))
        ));
    }

    #[wasm_bindgen_test]
    async fn extension_that_never_answers_times_out() {
        crate::signers::test_ws::install();
        js_sys::eval(
            "globalThis.__n = { gpk: 0 }; globalThis.window = { nostr: { getPublicKey: () => { globalThis.__n.gpk += 1; return new Promise(() => {}); } } };",
        )
        .unwrap();
        assert!(matches!(
            restore_session_within(&extension_session(), 1, 50).await,
            Err(NostrAuthError::ExtensionTimeout)
        ));
        assert_eq!(
            js_sys::eval("globalThis.__n.gpk").unwrap().as_f64(),
            Some(1.0)
        );
    }

    #[wasm_bindgen_test]
    async fn late_answer_after_deadline_is_discarded() {
        // A late answer to the dropped future is harmless; it cannot log in because a restore lands once.
        crate::signers::test_ws::install();
        js_sys::eval(&format!(
            "globalThis.window = {{ nostr: {{ getPublicKey: () => new Promise((r) => {{ globalThis.__answer = () => r('{USER}'); }}) }} }};"
        ))
        .unwrap();
        assert!(matches!(
            restore_session_within(&extension_session(), 1, 30).await,
            Err(NostrAuthError::ExtensionTimeout)
        ));
        js_sys::eval("globalThis.__answer()").unwrap();
        crate::signers::test_ws::tick(20).await;
    }

    #[wasm_bindgen_test]
    async fn answer_before_deadline_restores() {
        crate::signers::test_ws::install();
        js_sys::eval(&format!(
            "globalThis.window = {{ nostr: {{ getPublicKey: () => new Promise((r) => setTimeout(() => r('{USER}'), 10)) }} }};"
        ))
        .unwrap();
        assert!(matches!(
            restore_session_within(&extension_session(), 1, 200).await,
            Ok(AuthResult::Extension(_))
        ));
    }

    #[wasm_bindgen_test]
    async fn extension_injected_after_mount_restores() {
        crate::signers::test_ws::install();
        js_sys::eval(&format!(
            "delete globalThis.window.nostr; setTimeout(() => {{ globalThis.window.nostr = {{ getPublicKey: async () => '{USER}' }}; }}, 40);"
        ))
        .unwrap();
        assert!(matches!(
            restore_session_within(&extension_session(), 1, 2000).await,
            Ok(AuthResult::Extension(_))
        ));
    }

    #[wasm_bindgen_test]
    async fn extension_absent_is_not_found() {
        crate::signers::test_ws::install();
        js_sys::eval("delete globalThis.window;").unwrap();
        assert!(matches!(
            restore_session_within(&extension_session(), 1, 150).await,
            Err(NostrAuthError::ExtensionNotFound)
        ));
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
#[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
mod tampered_bunker {
    use super::*;
    use crate::signers::test_ws;
    use core::cell::RefCell;
    use nostr::event::{Event, FinalizeEvent as _, Kind, Tag, Tags, UnsignedEvent};
    use nostr::key::Keys;
    use nostr::message::{ClientMessage, RelayMessage, SubscriptionId};
    use nostr::nips::nip44;
    use nostr::nips::nip46::{NostrConnectMessage, NostrConnectMethod};
    use nostr::types::Timestamp;
    use std::rc::Rc;
    use wasm_bindgen_test::wasm_bindgen_test;

    // BIP-340's not-on-curve vector, which `from_hex` accepts.
    const OFF_CURVE: &str = "eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34";
    const VICTIM: &str = "82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2";

    type Log = Rc<RefCell<Vec<NostrConnectMethod>>>;

    type Forgery = fn(&Keys, UnsignedEvent) -> String;

    enum Answers {
        /// Every result is the victim's public key, without holding the victim's key.
        VictimKeyOnly,
        Holds(Keys),
        /// Holds the key but answers `sign_event` with whatever the function returns.
        Forges(Keys, Forgery),
    }

    impl Answers {
        fn result(&self, method: NostrConnectMethod, params: &[String]) -> String {
            let (Self::Holds(user) | Self::Forges(user, _)) = self else {
                return VICTIM.to_owned();
            };
            let param = |i: usize| params.get(i).unwrap();
            match method {
                NostrConnectMethod::SignEvent => {
                    let request = UnsignedEvent::from_json(param(0)).unwrap();
                    match self {
                        Self::Forges(_, forge) => forge(user, request),
                        _ => request.finalize(user).unwrap().as_json(),
                    }
                }
                NostrConnectMethod::Nip44Encrypt => nip44::encrypt(
                    user.secret_key(),
                    &PublicKey::from_hex(param(0)).unwrap(),
                    param(1),
                    nip44::Version::V2,
                )
                .unwrap(),
                _ => user.public_key().to_hex(),
            }
        }
    }

    async fn fake_signer(remote: Keys, client: PublicKey, answers: Answers, methods: Log) {
        loop {
            test_ws::tick(10).await;
            for ws in test_ws::sockets().iter() {
                for frame in test_ws::take_sent(&ws) {
                    let Ok(ClientMessage::Event(event)) = ClientMessage::from_json(&frame) else {
                        continue;
                    };
                    let plain =
                        nip44::decrypt(remote.secret_key(), &event.pubkey, &event.content).unwrap();
                    let NostrConnectMessage::Request { id, method, params } =
                        NostrConnectMessage::from_json(&plain).unwrap()
                    else {
                        continue;
                    };
                    let result = answers.result(method, &params);
                    methods.borrow_mut().push(method);
                    let reply = serde_json::json!({ "id": id, "result": result }).to_string();
                    let content =
                        nip44::encrypt(remote.secret_key(), &client, reply, nip44::Version::V2)
                            .unwrap();
                    let answer = UnsignedEvent::new(
                        remote.public_key(),
                        Timestamp::from_secs(1_700_000_000),
                        Kind::NostrConnect,
                        [Tag::public_key(client)],
                        content,
                    )
                    .finalize(&remote)
                    .unwrap();
                    let msg = RelayMessage::event(SubscriptionId::new("nip46-persistent"), answer)
                        .as_json();
                    test_ws::deliver(&ws, &msg);
                }
            }
        }
    }

    fn stored(user_hex: &str, remote: &Keys, client: &Keys) -> PersistedSession {
        PersistedSession {
            public_key_hex: user_hex.to_owned(),
            method: PersistedMethod::Bunker,
            bunker_uri: Some(format!(
                "bunker://{}?relay=wss%3A%2F%2Fsigner.example",
                remote.public_key().to_hex()
            )),
            bunker_client_secret_hex: Some(client.secret_key().to_secret_hex()),
            passkey_credential_id: None,
            ncryptsec: None,
        }
    }

    fn bunker(result: Result<AuthResult, NostrAuthError>) -> BunkerSession {
        match result {
            Ok(AuthResult::Bunker(session)) => *session,
            Ok(_) => unreachable!("restored another method"),
            Err(e) => unreachable!("restore failed: {e}"),
        }
    }

    #[wasm_bindgen_test]
    async fn unproven_bunker_never_receives_nip44_plaintext() {
        test_ws::install();
        let attacker = Keys::generate();
        let client = Keys::generate();
        let stored = stored(VICTIM, &attacker, &client);
        let methods = Log::default();
        let signer = fake_signer(
            attacker,
            client.public_key(),
            Answers::VictimKeyOnly,
            Rc::clone(&methods),
        );
        let body = async {
            if let Ok(session) = restore_session(&stored, 2).await {
                let peer = Keys::generate().public_key();
                let got = session.nip44_encrypt(&peer, "meet at nine").await;
                assert!(
                    got.is_err(),
                    "encrypted through a signer without the key: {got:?}"
                );
            }
        };
        futures::pin_mut!(signer, body);
        futures::future::select(body, signer).await;
        assert!(
            !methods.borrow().contains(&NostrConnectMethod::Nip44Encrypt),
            "plaintext reached a signer that never proved the key: {:?}",
            methods.borrow()
        );
    }

    #[wasm_bindgen_test]
    async fn proof_runs_once_then_nip44_goes_through() {
        test_ws::install();
        let remote = Keys::generate();
        let client = Keys::generate();
        let victim = Keys::generate();
        let stored = stored(&victim.public_key().to_hex(), &remote, &client);
        let methods = Log::default();
        let signer = fake_signer(
            remote,
            client.public_key(),
            Answers::Holds(victim),
            Rc::clone(&methods),
        );
        let body = async {
            let session = bunker(restore_session(&stored, 2).await);
            let peer = Keys::generate().public_key();
            let got = session.nip44_encrypt(&peer, "a").await;
            assert!(got.is_ok(), "{got:?}");
            assert_eq!(
                *methods.borrow(),
                [
                    NostrConnectMethod::GetPublicKey,
                    NostrConnectMethod::SignEvent,
                    NostrConnectMethod::Nip44Encrypt
                ]
            );
            let again = session.nip44_encrypt(&peer, "b").await;
            assert!(again.is_ok(), "{again:?}");
            assert_eq!(
                methods.borrow().get(3..),
                Some(&[NostrConnectMethod::Nip44Encrypt][..])
            );
        };
        futures::pin_mut!(signer, body);
        futures::future::select(body, signer).await;
    }

    #[wasm_bindgen_test]
    async fn concurrent_nip44_calls_share_one_proof() {
        test_ws::install();
        let remote = Keys::generate();
        let client = Keys::generate();
        let victim = Keys::generate();
        let stored = stored(&victim.public_key().to_hex(), &remote, &client);
        let methods = Log::default();
        let signer = fake_signer(
            remote,
            client.public_key(),
            Answers::Holds(victim),
            Rc::clone(&methods),
        );
        let body = async {
            let session = bunker(restore_session(&stored, 2).await);
            let peer = Keys::generate().public_key();
            let (a, b) = futures::future::join(
                session.nip44_encrypt(&peer, "a"),
                session.nip44_encrypt(&peer, "b"),
            )
            .await;
            assert!(a.is_ok() && b.is_ok(), "{a:?} {b:?}");
            let signs = methods
                .borrow()
                .iter()
                .filter(|m| **m == NostrConnectMethod::SignEvent)
                .count();
            assert_eq!(
                signs,
                1,
                "one challenge per session: {:?}",
                methods.borrow()
            );
        };
        futures::pin_mut!(signer, body);
        futures::future::select(body, signer).await;
    }

    fn changed(
        user: &Keys,
        request: UnsignedEvent,
        change: impl FnOnce(&mut UnsignedEvent),
    ) -> String {
        let mut event = request;
        change(&mut event);
        event.finalize(user).unwrap().as_json()
    }

    async fn forged_reply(forge: Forgery) -> NostrAuthError {
        test_ws::install();
        let remote = Keys::generate();
        let client = Keys::generate();
        let user = Keys::generate();
        let stored = stored(&user.public_key().to_hex(), &remote, &client);
        let signer = fake_signer(
            remote,
            client.public_key(),
            Answers::Forges(user, forge),
            Log::default(),
        );
        let body = async {
            let session = bunker(restore_session(&stored, 2).await);
            let event = r#"{"kind":1,"content":"hi","tags":[["t","a"]],"created_at":1700000000}"#;
            session.sign_event(event).await.unwrap_err()
        };
        futures::pin_mut!(signer, body);
        match futures::future::select(body, signer).await {
            futures::future::Either::Left((err, _)) => err,
            futures::future::Either::Right(((), _)) => unreachable!("the signer never returns"),
        }
    }

    #[wasm_bindgen_test]
    async fn bunker_reply_signed_by_another_key_is_a_key_mismatch() {
        let err = forged_reply(|_, request| {
            let other = Keys::generate();
            changed(&other, request, |e| e.pubkey = other.public_key())
        })
        .await;
        assert!(matches!(err, NostrAuthError::SignerKeyMismatch), "{err:?}");
    }

    #[wasm_bindgen_test]
    async fn bunker_reply_with_a_changed_field_is_refused() {
        let cases: [(Forgery, &str); 4] = [
            (|u, r| changed(u, r, |e| e.kind = Kind::Metadata), "kind"),
            (
                |u, r| changed(u, r, |e| e.tags = Tags::from_list(vec![Tag::hashtag("b")])),
                "tags",
            ),
            (
                |u, r| changed(u, r, |e| "other".clone_into(&mut e.content)),
                "content",
            ),
            (
                |u, r| changed(u, r, |e| e.created_at = Timestamp::from_secs(1_700_000_001)),
                "created_at",
            ),
        ];
        for (forge, field) in cases {
            let err = forged_reply(forge).await;
            assert_eq!(
                err.to_string(),
                format!("Signing failed: signer changed the event {field}")
            );
        }
    }

    fn with_field(event_json: &str, field: &str, value: &str) -> String {
        let mut event: serde_json::Value = serde_json::from_str(event_json).unwrap();
        event
            .as_object_mut()
            .unwrap()
            .insert(field.to_owned(), value.into());
        event.to_string()
    }

    #[wasm_bindgen_test]
    async fn bunker_reply_with_a_bad_signature_is_refused() {
        let err = forged_reply(|user, request| {
            let genuine = request.clone().finalize(user).unwrap();
            let other = changed(user, request, |e| "other".clone_into(&mut e.content));
            let other_sig = Event::from_json(&other).unwrap().sig.to_string();
            with_field(&genuine.as_json(), "sig", &other_sig)
        })
        .await;
        assert_eq!(
            err.to_string(),
            "Signing failed: signer returned an invalid signature"
        );
    }

    // The RPC layer rejects non-event JSON before `checked_event` sees it.
    #[wasm_bindgen_test]
    async fn bunker_reply_that_is_not_an_event_is_refused() {
        let err = forged_reply(|_, _| "not an event".to_owned()).await;
        assert_eq!(
            err.to_string(),
            "Signing failed: remote signer sent an unexpected result"
        );
    }

    #[wasm_bindgen_test]
    async fn bunker_reply_with_an_off_curve_key_is_an_invalid_event() {
        let err = forged_reply(|user, request| {
            with_field(
                &request.finalize(user).unwrap().as_json(),
                "pubkey",
                OFF_CURVE,
            )
        })
        .await;
        assert_eq!(
            err.to_string(),
            "Signing failed: signer returned an invalid event"
        );
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
#[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
mod session_storage {
    use super::*;
    use crate::signers::ReadOnlyHandle;
    use wasm_bindgen_test::wasm_bindgen_test;

    const KEY: &str = "k";

    fn read_only(pk: &str) -> PersistedSession {
        AuthResult::ReadOnly(ReadOnlyHandle {
            public_key: PublicKey::from_hex(pk).unwrap(),
        })
        .to_persisted_session()
        .unwrap()
    }

    #[wasm_bindgen_test]
    fn a_refused_write_is_reported_and_keeps_what_was_stored() {
        crate::signers::test_ws::install();
        js_sys::eval(
            "globalThis.__items = new Map(); globalThis.__full = false;
            Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: {
              getItem: (k) => __items.has(k) ? __items.get(k) : null,
              setItem: (k, v) => { if (__full) throw new Error('quota'); __items.set(k, String(v)); },
              removeItem: (k) => { __items.delete(k); },
            } });",
        )
        .unwrap();
        let first = read_only("82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2");
        let second = read_only("4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa");
        let before = read_session(KEY);
        let written = write_session(KEY, &first);
        js_sys::eval("__full = true").unwrap();
        let refused = !write_session(KEY, &second);
        let kept = read_session(KEY);
        remove_session(KEY);
        let removed = read_session(KEY);
        js_sys::eval("__items.set('k', 'not json{')").unwrap();
        let undecodable = read_session(KEY);
        js_sys::eval(
            "delete globalThis.localStorage; delete globalThis.__items; delete globalThis.__full;",
        )
        .unwrap();
        let unavailable = !write_session(KEY, &first);
        assert_eq!(before, None);
        assert!(written && refused && unavailable);
        assert_eq!(kept, Some(first));
        assert_eq!(removed, None);
        assert_eq!(undecodable, None);
    }
}
