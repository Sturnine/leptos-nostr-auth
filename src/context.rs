#![expect(
    clippy::exhaustive_structs,
    reason = "#[component] generates the exported props struct, which cannot take attributes"
)]
#![expect(
    clippy::empty_enums,
    reason = "#[component] derives TypedBuilder, which emits uninhabited marker enums beside the props"
)]
use core::cell::RefCell;
use std::rc::Rc;

use futures::future::{AbortHandle, Abortable};
use leptos::context::Provider;
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_use_event_listener::use_event_listener;
use leptos_use_window::use_window;

use crate::modal::{Attempt, NostrAuthModal, ProviderLink};
use crate::platform::{effective_rp_id, page_has_been_active, prompt_allowed};
use crate::signers::RawKeySession;
use crate::storage::{
    LoginStorageAction, Restorable, RestorePlan, awaited_session, begin_passkey_restore,
    check_unlocked, initial_restoring, is_logout_storage_event, is_stored_ncryptsec, load_session,
    locked_session_of, login_storage_action, ncryptsec_restore_target, read_session,
    remove_session, restore_lands, restore_plan, restore_session, write_session,
};
use crate::types::{
    AuthResult, LockedSession, NostrAuthConfig, NostrAuthError, PersistedSession, npub_or_hex,
};

/// Reactive auth context — available anywhere inside [`NostrAuthProvider`].
///
/// Access via [`use_nostr_auth()`] or [`try_use_nostr_auth()`].
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct NostrAuthContext {
    /// Current auth result; `None` when not logged in.
    ///
    /// `.get()` clones the session, including any in-memory key. `.with` avoids the copy.
    pub auth: Signal<Option<AuthResult>>,
    /// The authenticated user's public key.
    pub public_key: Signal<Option<nostr::key::PublicKey>>,
    /// The authenticated user's npub, or hex if bech32 encoding fails.
    pub npub: Signal<Option<String>>,
    /// `true` when a user is logged in. This is not proof of identity: a read-only session is a
    /// pasted npub, and a script on the page can read or change this, so a server must verify a
    /// signature instead.
    pub is_authenticated: Signal<bool>,
    /// `true` while a persisted session is being restored: from localStorage on mount, or for a
    /// passkey, from the login click.
    ///
    /// False on the first hydrated render, because server HTML cannot know storage, and false at
    /// load for a stored passkey or ncryptsec, which restore only from the login click or with
    /// their password. A bunker restore asks every relay at once: opening takes up to
    /// `bunker_timeout_secs`, then the signer gets as long again to answer, or minutes while it
    /// asks for approval. An extension restore gives up after 30 s with `ExtensionTimeout`. Do not
    /// hide the login button behind it. A login, a logout or a logout in another tab ends it at
    /// once.
    pub is_restoring: Signal<bool>,
    /// `true` when localStorage holds a decodable session, restored or not, whether or not
    /// `persist_session` is on. Use it with `is_authenticated` to offer a "forget saved session"
    /// control that calls `forget_saved_session`.
    ///
    /// False on the first hydrated render.
    pub has_saved_session: Signal<bool>,
    /// The saved passkey or ncryptsec that `show_login` unlocks, and whose key it is. `Some` only
    /// when nobody is logged in, no restore is running, and the method is allowed and can open.
    /// A stored value that can never open, found at load, reads `None` and is reported in
    /// `restore_error`: offer "Forget". A key that does not match its ncryptsec shows only once
    /// the unlock decrypts it: `restore_error` says why, the modal moves to the full step, and it
    /// stays `Some`. A failed passkey click keeps it `Some`. As `has_saved_session`, `None` on the
    /// first hydrated render.
    pub locked_session: Signal<Option<LockedSession>>,
    /// Why the stored session did not restore. It is kept and retried on the next load, or for a
    /// passkey, on the next login click, except after `SavedSessionUnreadable`, which means it was
    /// deleted. `None` for a passkey or ncryptsec awaiting its click or password, since nothing
    /// has failed; stored data of either that can never open is reported at load. Cleared by a
    /// login, a logout, a logout in another tab or a new attempt.
    ///
    /// Treat the text as untrusted display text: it can carry words from an extension or a relay.
    pub restore_error: Signal<Option<NostrAuthError>>,
    /// Open the login modal, or restore a stored passkey. With a stored ncryptsec the modal opens
    /// on a password-only unlock step for that key.
    ///
    /// Call `show_login` from a user gesture, such as a click handler, with nothing deferred before
    /// it, so that restoring a passkey takes one tap. Before the user's first interaction with the
    /// page, or in a browser that does not report user activation, it opens the login modal and
    /// never prompts. After that the crate does not check that the call is in a gesture: a call
    /// from a timer or Effect can prompt where the browser allows it. A failed or cancelled prompt
    /// keeps the session and opens the modal. While a prompt or restore is running, or when logged
    /// in, it only opens the modal.
    pub show_login: Callback<()>,
    /// Log out: clears auth state, removes the localStorage session and closes a bunker session
    /// for good, including for clones kept elsewhere. It also closes the login modal and cancels a
    /// login in it.
    pub logout: Callback<()>,
    /// Install a session you built yourself, for a host with its own login UI: from
    /// [`PasskeySession::create`](crate::PasskeySession::create), a `bunker://` connect, an
    /// extension, or any other [`AuthResult`].
    ///
    /// It does what a login in the modal does: ends a restore in flight, saves the session under
    /// [`NostrAuthConfig::storage_key`] by the rules in [`NostrAuthProvider`], replaces and closes
    /// the previous session, and closes the modal. `run` panics once the provider is gone, so use
    /// `try_run` from code that can outlive it.
    pub login: Callback<AuthResult>,
    /// Delete the saved session and nothing else: the user stays logged in, a login in the modal
    /// continues and the modal stays open.
    ///
    /// A reload then starts logged out, and other tabs log out through their `storage` event. A
    /// restore in flight finds nothing stored and is dropped, ending `is_restoring`, and
    /// `restore_error` is cleared. Use [`logout`](Self::logout) to end the session too.
    pub forget_saved_session: Callback<()>,
    /// Try the saved session again now instead of at the next load: for a "Retry" beside a
    /// `restore_error` such as a bunker timeout.
    ///
    /// It does nothing while logged in or while a restore runs. A saved bunker or extension
    /// restores again, clearing `restore_error` first. A saved passkey or ncryptsec still waits for
    /// `show_login`, and the error that says it can never open comes back at once.
    pub retry_restore: Callback<()>,
    /// `true` while [`unlock`](Self::unlock) decrypts. The modal's own unlock step does not set it.
    pub is_unlocking: Signal<bool>,
    /// `true` when the last login was a passkey made by "Create new Nostr identity" in the modal,
    /// not a restore of an existing one: the moment to offer a first-run step such as a profile or
    /// a key backup.
    ///
    /// Any other login, including `login` and `unlock`, a logout and a logout in another tab reset
    /// it to `false`. A reload does too, so act on it when it turns `true`. A passkey you create
    /// yourself and pass to `login` is not flagged.
    pub created_identity: Signal<bool>,
    unlock_link: UnlockLink,
}

#[derive(Clone, Copy)]
struct UnlockLink {
    cfg: StoredValue<NostrAuthConfig>,
    saved: ReadSignal<Option<PersistedSession>>,
    attempt: Attempt,
    set_unlocking: WriteSignal<bool>,
    // Not `login`: that cancels the unlock this call is running inside.
    install: Callback<AuthResult>,
    report: Callback<NostrAuthError>,
}

struct ClearOnDrop(WriteSignal<bool>);

impl Drop for ClearOnDrop {
    fn drop(&mut self) {
        let _ = self.0.try_set(false);
    }
}

impl NostrAuthContext {
    /// Unlock the saved ncryptsec with its password and log in, for a host's own unlock form.
    /// `locked_session` is `Some` when there is one to unlock.
    ///
    /// The decrypt takes up to a minute, off the main thread when
    /// [`NostrAuthConfig::ncryptsec_worker_url`] is set. Zeroize the password yourself afterwards.
    ///
    /// # Errors
    /// - [`NostrAuthError::UnlockInProgress`] while another `unlock` runs.
    /// - [`NostrAuthError::RestoreMethodNotAllowed`] when `allowed_methods` lacks the encrypted key.
    /// - [`NostrAuthError::InvalidNcryptsec`] when no usable ncryptsec is saved, or the saved value
    ///   cannot be opened by any password. For the second case `restore_error` is set too, as in the
    ///   modal.
    /// - [`NostrAuthError::WrongPassword`] for a wrong password. The saved session is kept.
    /// - [`NostrAuthError::UnlockCancelled`] when a logout, a login, `forget_saved_session` or another
    ///   tab's removal of the saved session ended it first. Unmounting the provider ends it too.
    /// - A worker error such as [`NostrAuthError::NcryptsecWorkerFailed`].
    pub async fn unlock(&self, password: &str) -> Result<(), NostrAuthError> {
        let UnlockLink {
            cfg,
            saved,
            attempt,
            set_unlocking,
            install,
            report,
        } = self.unlock_link;
        if self.is_unlocking.get_untracked() {
            return Err(NostrAuthError::UnlockInProgress);
        }
        let (public_key, ncryptsec, worker_url) = {
            let plan = saved.with_untracked(|s| {
                cfg.with_value(|c| restore_plan(c.persist_session, s.as_ref(), &c.allowed_methods))
            });
            if plan == RestorePlan::NotAllowed {
                return Err(NostrAuthError::RestoreMethodNotAllowed);
            }
            let (public_key, ncryptsec) = saved.with_untracked(|s| {
                let s = s.as_ref().filter(|_| plan == RestorePlan::AwaitPassword);
                let s = s.ok_or_else(|| {
                    NostrAuthError::InvalidNcryptsec("no ncryptsec stored".into())
                })?;
                ncryptsec_restore_target(s).map(|(key, nc)| (key, nc.to_owned()))
            })?;
            (
                public_key,
                ncryptsec,
                cfg.with_value(|c| c.ncryptsec_worker_url.clone()),
            )
        };

        set_unlocking.set(true);
        let _clear = ClearOnDrop(set_unlocking);
        let outcome = Rc::new(RefCell::new(None));
        let slot = Rc::clone(&outcome);
        attempt
            .wrap(async move {
                let opened = RawKeySession::from_ncryptsec_off_thread(
                    &ncryptsec,
                    password,
                    worker_url.as_deref(),
                )
                .await
                .and_then(|session| check_unlocked(&public_key, session));
                let result = match opened {
                    Ok(session) => {
                        install.run(AuthResult::Ncryptsec(session));
                        Ok(())
                    }
                    Err(e) => {
                        if matches!(e, NostrAuthError::InvalidNcryptsec(_))
                            && saved.with_untracked(|s| {
                                is_stored_ncryptsec(s.as_ref(), &public_key, &ncryptsec)
                            })
                        {
                            report.run(e.clone());
                        }
                        Err(e)
                    }
                };
                *slot.borrow_mut() = Some(result);
            })
            .await;
        outcome
            .borrow_mut()
            .take()
            .unwrap_or(Err(NostrAuthError::UnlockCancelled))
    }
}

fn replace_auth(
    auth: ReadSignal<Option<AuthResult>>,
    set_auth: WriteSignal<Option<AuthResult>>,
    next: Option<AuthResult>,
) {
    // `with_untracked` would panic on a disposed signal, where `set` below does not.
    let _ = auth.try_with_untracked(|old| {
        if let Some(old) = old {
            old.close_session();
        }
    });
    set_auth.set(next);
}

/// Retrieve the Nostr auth context.
///
/// # Panics
/// Panics if called outside a [`NostrAuthProvider`] tree.
/// For a non-panicking variant, use [`try_use_nostr_auth()`].
pub fn use_nostr_auth() -> NostrAuthContext {
    #[expect(
        clippy::expect_used,
        reason = "intentional: panics when called outside NostrAuthProvider"
    )]
    use_context::<NostrAuthContext>()
        .expect("`use_nostr_auth` must be called inside a `<NostrAuthProvider>` component")
}

/// Retrieve the Nostr auth context without panicking.
///
/// Returns `None` if called outside a [`NostrAuthProvider`] tree.
pub fn try_use_nostr_auth() -> Option<NostrAuthContext> {
    use_context::<NostrAuthContext>()
}

/// Wraps your application root to provide reactive Nostr authentication state.
///
/// Automatically attempts to restore a cached session from localStorage on mount, except a stored
/// passkey, which restores only from [`NostrAuthContext::show_login`] and never prompts on load, and
/// a stored ncryptsec, which needs its password and is asked for it by `show_login`.
/// Renders [`NostrAuthModal`] internally so you don't need to add it yourself.
///
/// # Session restore
///
/// A login is saved under [`NostrAuthConfig::storage_key`] unless it is a raw nsec login, and never
/// with a decrypted key: an ncryptsec login saves the ncryptsec, which is useless without the
/// password. A failed or cancelled prompt never clears the stored session:
///
/// | Case | Stored session | Result |
/// |---|---|---|
/// | `logout`, logged in or not | Deleted | Logged out. An open modal closes, a login in it is cancelled and typed input is discarded |
/// | Stored passkey at page load | Kept | Logged out, no prompt. `restore_error` stays `None` unless the stored data can never restore. The login click restores it |
/// | Stored ncryptsec at page load | Kept | Logged out, no prompt and no decrypting. `restore_error` stays `None` unless the stored data can never open. `show_login` opens a password-only unlock step |
/// | Wrong password at unlock | Kept | The step shows the error and stays |
/// | Unlock finds the saved ncryptsec can never open (it is invalid, or opens another key than the stored one) | Kept | Switches to the full ncryptsec step; `restore_error` says why and `locked_session` stays `Some`. A reload or another unlock decrypts it again to find out |
/// | Failed or cancelled restore, any method | Kept | Logged out, retried on the next load (once per load, never retried on a timer), or for a passkey on the next login click, whose failure also opens the modal |
/// | Another key on restore, any method | Kept | The other key is never adopted. `restore_error` is `SignerKeyMismatch`; switching the signer back restores it |
/// | Extension returns an invalid key string on restore | Kept | `restore_error` is `InvalidPublicKey`; restores once the extension returns the stored key |
/// | Extension does not answer within 30 s on restore | Kept | Logged out; `restore_error` is `ExtensionTimeout`. A later answer is discarded; retried on the next load |
/// | Stored passkey or ncryptsec that can never restore (bad base64, an unparseable ncryptsec) | Kept | Logged out, no prompt or network call; `restore_error` says why |
/// | Stored method not in `allowed_methods` | Kept | Logged out, no prompt or network call; `restore_error` is `RestoreMethodNotAllowed` |
/// | Stored value cannot be decoded at page load (bad hex, a key off the curve, missing fields) | Deleted, or kept if `persist_session` is off | Logged out; `restore_error` is `SavedSessionUnreadable`, or `None` if `persist_session` is off |
/// | New login, persistable method | Overwritten | |
/// | New login, not persistable, same public key | Kept | A reload restores the stored login |
/// | New login, not persistable, different public key | Cleared | A reload is logged out instead of returning the old identity |
/// | New login whose write fails (quota), different public key | Cleared | The same |
/// | New login whose write fails, same public key | Kept | A reload restores the same identity |
/// | Login or logout during a restore | As above | The restore is cancelled, its result discarded, and `is_restoring` ends at once |
/// | Failed or cancelled login in the modal | Untouched | A restore in flight continues |
///
/// Per method, restore re-asks the extension for its key; sends `get_public_key` with the stored pairing key to
/// every stored bunker relay at once; or, for a passkey, runs
/// `navigator.credentials.get` from the login click. Each must return the stored key. A read-only
/// session restores from the stored key, which must be on the curve. A bunker's matching key does
/// not prove that the signer holds it, and a signer that answers `get_public_key` to a revoked
/// client restores as logged in, then fails at the first signature. Restore never resends the
/// bunker's one-time secret.
///
/// A bunker approval link during restore keeps `is_restoring` true while it waits. A cancelled
/// restore clears that link at once and closes its socket, and takes a passkey prompt down where
/// the browser honours it. An extension prompt stays until answered, and its result is discarded,
/// as it is after the 30 s restore deadline. A restore that lands while this provider's modal shows
/// its method list closes the modal. On a login step the modal stays open: closing it keeps the
/// restored session, and finishing the login replaces it like any new login.
///
/// # Other tabs
///
/// Any removal of the stored session logs out other tabs, through the browser's `storage` event,
/// and drops their in-memory keys, with no reason signal. A bunker session there closes for good.
/// Removals include another tab's `logout`, its login as a different identity with a method that
/// cannot persist, and its quota-failure clear. Limits:
///
/// - A removal cancels a login running in this tab's modal and closes the modal, with no reason
///   shown. A bunker login's one-time secret may be spent, so a retry can need a new URI. With no
///   login running the modal stays open with what was typed, and submitting it is a new login.
/// - A persistable login elsewhere leaves this tab logged in. A non-persistable login elsewhere logs
///   this tab out only when it replaces a stored session of another identity, even if this tab
///   holds the new login's identity.
/// - With nothing stored, removing it fires no `storage` event, so a logout in another tab does not
///   reach this one, which keeps its in-memory keys.
/// - `localStorage.clear()` in another tab logs this tab out whenever the browser fires a `storage`
///   event for it, even if nothing of ours was stored, because the event does not say what was
///   removed. An in-memory ncryptsec or nsec login ends too. Use `removeItem` for your own keys.
///   Chromium fires no event when the origin's storage was already empty.
/// - Undecodable bytes under our key count the same: removing them logs this tab out. Loading a
///   page with `persist_session` on removes them, so while tabs run different versions of this
///   crate, a page that cannot read another version's session deletes it, logging other tabs out.
/// - A restore still running when another tab stores a different identity is dropped.
/// - A page restored from the back/forward cache gets no `storage` event for a logout that happened
///   meanwhile.
/// - `restore_error` can go stale if another tab logs in persistably while this tab stays logged
///   out.
/// - A persistable login in another tab during a held passkey prompt does not cancel the prompt.
///   A login's result lands here while the other identity is stored. A restore's result is dropped,
///   and the login click opens the modal.
///
/// # Example
/// ```rust,no_run
/// use leptos::prelude::*;
/// use leptos_nostr_auth::NostrAuthProvider;
///
/// #[component]
/// fn App() -> impl IntoView {
///     view! {
///         <NostrAuthProvider>
///             <p>"Your app"</p>
///         </NostrAuthProvider>
///     }
/// }
/// # fn main() {}
/// ```
#[expect(
    clippy::too_many_lines,
    reason = "one reactive setup; splitting it would only pass its signals around"
)]
#[component]
pub fn NostrAuthProvider(
    /// Optional configuration (default: [`NostrAuthConfig::default`]: every method but `RawNsec`,
    /// persistence on).
    #[prop(optional)]
    config: Option<NostrAuthConfig>,
    /// Shows the saved key on the password-only unlock step in place of its npub: a display name or
    /// a shortened key.
    #[prop(optional, into)]
    format_key: Option<Callback<nostr::key::PublicKey, String>>,
    children: Children,
) -> impl IntoView {
    let config = config.unwrap_or_default();
    debug!(
        storage_key = %config.storage_key,
        persist_session = config.persist_session,
        allowed_methods = config.allowed_methods.len(),
        bunker_timeout_secs = config.bunker_timeout_secs,
        ncryptsec_worker = config.ncryptsec_worker_url.is_some(),
        "auth provider mounted"
    );
    let cfg = StoredValue::new(config);

    let (auth, set_auth) = signal(None::<AuthResult>);
    let (show_modal, set_show_modal) = signal(false);

    let (loaded, unreadable) = cfg.with_value(|c| {
        if c.persist_session {
            load_session(&c.storage_key)
        } else {
            (read_session(&c.storage_key), false)
        }
    });
    let unreadable = StoredValue::new(unreadable);
    let (stored_session, set_stored_session) = signal(loaded);
    let delete_stored_session = move || {
        cfg.with_value(|c| remove_session(&c.storage_key));
        set_stored_session.set(None);
    };

    let hydrating = Owner::current_shared_context().is_some_and(|sc| sc.during_hydration());
    let plan_for = move |session: Option<&PersistedSession>| {
        cfg.with_value(|c| restore_plan(c.persist_session, session, &c.allowed_methods))
    };
    let setup_plan = stored_session.with_untracked(|s| plan_for(s.as_ref()));
    let (restoring, set_restoring) = signal(initial_restoring(hydrating, &setup_plan));
    let (settled, set_settled) = signal(!hydrating);
    let (restore_error, set_restore_error) = signal(None::<NostrAuthError>);

    let attempt = Attempt::new();
    let unlock_attempt = Attempt::new();
    let created = StoredValue::new(false);
    let (created_identity, set_created_identity) = signal(false);
    let (unlocking, set_unlocking) = signal(false);
    let restore_handle = StoredValue::new(None::<AbortHandle>);

    let abort_restore = move || {
        restore_handle.with_value(|handle| {
            if let Some(handle) = handle {
                handle.abort();
            }
        });
    };

    on_cleanup(move || {
        #[cfg(feature = "tracing")]
        if restoring.get_untracked() && restore_handle.with_value(Option::is_some) {
            debug!("aborting the running restore");
        }
        abort_restore();
        attempt.cancel();
        unlock_attempt.cancel();
    });

    let cancel_restore = move || {
        #[cfg(feature = "tracing")]
        if restoring.get_untracked() {
            debug!("cancelling the running restore");
        }
        abort_restore();
        unreadable.set_value(false);
        set_restoring.set(false);
        set_restore_error.set(None);
    };

    let _ = use_event_listener(use_window(), leptos::ev::storage, move |ev| {
        let key = ev.key();
        if cfg.with_value(|c| key.as_ref().is_none_or(|key| *key == c.storage_key)) {
            let fetched = cfg.with_value(|c| read_session(&c.storage_key));
            if stored_session.with_untracked(|stored| *stored != fetched) {
                set_stored_session.set(fetched);
            }
        }
        let local = web_sys::window().and_then(|w| w.local_storage().ok().flatten());
        let is_local_area = local.is_some() && ev.storage_area() == local;
        let logged_out = cfg.with_value(|c| {
            is_logout_storage_event(
                c.persist_session,
                is_local_area,
                key.as_deref(),
                ev.new_value().as_deref(),
                &c.storage_key,
            )
        });
        if logged_out {
            debug!("another tab removed the stored session; logging out");
            if attempt.cancel() {
                set_show_modal.set(false);
            }
            unlock_attempt.cancel();
            set_created_identity.set(false);
            cancel_restore();
            replace_auth(auth, set_auth, None);
        }
    });

    let land_restore = move |result: Result<AuthResult, NostrAuthError>| {
        let stored = cfg.with_value(|c| read_session(&c.storage_key));
        let landed = restore_lands(stored.as_ref(), &result);
        match result {
            Ok(result) => {
                debug!(
                    method = result.method_name(),
                    pubkey = %result.public_key(),
                    landed,
                    "restore finished"
                );
                if landed {
                    replace_auth(auth, set_auth, Some(result));
                } else {
                    result.close_session();
                }
                set_restore_error.set(None);
            }
            Err(e) => {
                debug!(error = %e, "restore failed");
                set_restore_error.set(Some(e));
            }
        }
        set_restoring.set(false);
        landed
    };

    // Reads storage afresh, because a logout during the consumer's first render runs before this.
    // get_untracked() avoids re-running when a login saves the session.
    let start_restore = move || {
        let session = stored_session.get_untracked();
        match (plan_for(session.as_ref()), session) {
            (RestorePlan::Restore, Some(session)) => {
                // Unreachable: `restore_plan` returns `Restore` only for restorable methods.
                let Some(restorable) = Restorable::from_persisted(session) else {
                    return;
                };
                let timeout = cfg.with_value(|c| c.bunker_timeout_secs);
                debug!(
                    method = restorable.login_method().name(),
                    "restoring the stored session"
                );
                let (handle, registration) = AbortHandle::new_pair();
                restore_handle.set_value(Some(handle));
                set_restoring.set(true);
                spawn_local(async move {
                    if let Ok(result) =
                        Abortable::new(restore_session(&restorable, timeout), registration).await
                    {
                        land_restore(result);
                    }
                });
            }
            (RestorePlan::AwaitClick | RestorePlan::AwaitPassword, Some(session)) => {
                debug!(
                    method = session.login_method().name(),
                    "stored session waits for the login click or password"
                );
                if let Err(e) = awaited_session(&session) {
                    debug!(error = %e, "stored session can never restore");
                    set_restore_error.set(Some(e));
                }
            }
            (RestorePlan::NotAllowed, _) => {
                debug!("stored method is not in allowed_methods");
                set_restore_error.set(Some(NostrAuthError::RestoreMethodNotAllowed));
            }
            _ => debug!("no stored session to restore"),
        }
    };

    Effect::new(move |_| {
        set_settled.set(true);
        // Set here, not at setup, so the first hydrated render matches the server's. A login or
        // logout during that render has already cleared it.
        if unreadable.get_value() {
            set_restore_error.set(Some(NostrAuthError::SavedSessionUnreadable));
        }
        start_restore();
    });

    let retry_restore = Callback::new(move |(): ()| {
        if restoring.get_untracked() || auth.with_untracked(Option::is_some) {
            return;
        }
        debug!("retrying the restore");
        set_restore_error.set(None);
        start_restore();
    });

    let public_key = Signal::derive(move || auth.with(|a| a.as_ref().map(AuthResult::public_key)));

    let npub =
        Signal::derive(move || auth.with(|a| a.as_ref().map(|a| npub_or_hex(&a.public_key()))));

    let is_authenticated = Signal::derive(move || auth.with(Option::is_some));

    let show_login = Callback::new(move |(): ()| {
        let may_prompt = !show_modal.get_untracked()
            && !restoring.get_untracked()
            && auth.with_untracked(Option::is_none)
            && prompt_allowed(page_has_been_active());
        let session = stored_session.with_untracked(|s| {
            s.as_ref()
                .filter(|session| may_prompt && plan_for(Some(*session)) == RestorePlan::AwaitClick)
                .cloned()
        });
        let Some(session) = session else {
            debug!(may_prompt, "show_login opens the login modal");
            set_show_modal.set(true);
            return;
        };

        // `get` goes first: Safari counts it as user-initiated only inside the click's own stack.
        let begun = cfg
            .with_value(|c| begin_passkey_restore(&session, &effective_rp_id(c.rp_id.as_deref())));
        match begun {
            Ok(pending) => {
                debug!("show_login restores the stored passkey");
                let (handle, registration) = AbortHandle::new_pair();
                restore_handle.set_value(Some(handle));
                set_restore_error.set(None);
                set_restoring.set(true);
                spawn_local(async move {
                    if let Ok(result) = Abortable::new(pending.finish(), registration).await
                        && !land_restore(result)
                    {
                        debug!("passkey restore did not land; opening the login modal");
                        set_show_modal.set(true);
                    }
                });
            }
            Err(e) => {
                land_restore(Err(e));
                debug!("passkey restore could not start; opening the login modal");
                set_show_modal.set(true);
            }
        }
    });

    let has_saved_session =
        Signal::derive(move || settled.get() && stored_session.with(Option::is_some));

    let locked_session: Signal<Option<LockedSession>> = Memo::new(move |_| {
        if !settled.get() || restoring.get() || auth.with(Option::is_some) {
            return None;
        }
        // `.with`: a clone would copy a bunker's pairing key.
        stored_session.with(|s| {
            cfg.with_value(|c| locked_session_of(c.persist_session, s.as_ref(), &c.allowed_methods))
        })
    })
    .into();

    let forget_saved_session = Callback::new(move |(): ()| {
        debug!("forgetting the saved session");
        unlock_attempt.cancel();
        delete_stored_session();
        cancel_restore();
    });

    let logout = Callback::new(move |(): ()| {
        debug!("logout");
        attempt.cancel();
        unlock_attempt.cancel();
        set_created_identity.set(false);
        set_show_modal.set(false);
        cancel_restore();
        delete_stored_session();
        replace_auth(auth, set_auth, None);
    });

    let install = Callback::new(move |result: AuthResult| {
        debug!(
            method = result.method_name(),
            pubkey = %result.public_key(),
            "login completed"
        );
        set_created_identity.set(false);
        cancel_restore();
        let next = result.to_persisted_session();
        let stored = cfg.with_value(|c| read_session(&c.storage_key));
        let persist = cfg.with_value(|c| c.persist_session);
        let action = login_storage_action(persist, stored.as_ref(), &result.public_key(), next);
        match action {
            LoginStorageAction::Keep => {
                debug!("keeping the stored session: not persistable here, or persistence is off");
            }
            LoginStorageAction::Overwrite {
                session,
                clear_on_failure,
            } => {
                if cfg.with_value(|c| write_session(&c.storage_key, &session)) {
                    set_stored_session.set(Some(session));
                } else if clear_on_failure {
                    warn!("saving the session failed; removing the stored one");
                    delete_stored_session();
                } else {
                    warn!("saving the session failed; keeping the stored one");
                }
            }
            LoginStorageAction::Clear => {
                debug!("removing the stored session: it belongs to another identity");
                delete_stored_session();
            }
        }
        replace_auth(auth, set_auth, Some(result));
        set_show_modal.set(false);
    });

    let login = Callback::new(move |result: AuthResult| {
        unlock_attempt.cancel();
        install.run(result);
    });

    let modal_login = Callback::new(move |result: AuthResult| {
        let new_identity = created.try_update_value(core::mem::take).unwrap_or(false);
        login.run(result);
        set_created_identity.set(new_identity);
    });

    let report_error = Callback::new(move |error: NostrAuthError| {
        set_restore_error.set(Some(error));
    });

    provide_context(NostrAuthContext {
        auth: auth.into(),
        public_key,
        npub,
        is_authenticated,
        is_restoring: restoring.into(),
        has_saved_session,
        locked_session,
        restore_error: restore_error.into(),
        show_login,
        logout,
        login,
        forget_saved_session,
        retry_restore,
        is_unlocking: unlocking.into(),
        created_identity: created_identity.into(),
        unlock_link: UnlockLink {
            cfg,
            saved: stored_session,
            attempt: unlock_attempt,
            set_unlocking,
            install,
            report: report_error,
        },
    });

    let on_close_callback = Callback::new(move |(): ()| {
        debug!("login modal closed");
        set_show_modal.set(false);
    });

    let link = ProviderLink {
        attempt,
        is_authenticated,
        locked: locked_session,
        saved: stored_session.into(),
        report_error,
        created,
    };

    view! {
        {children()}

        <Provider value=link>
            <NostrAuthModal
                open=Signal::from(show_modal)
                on_auth=modal_login
                on_close=on_close_callback
                config=cfg.get_value()
                format_key=format_key.unwrap_or_else(|| Callback::new(|key| npub_or_hex(&key)))
            />
        </Provider>
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
mod tests {
    use super::*;
    use crate::types::LoginMethod;

    const USER: &str = "82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2";
    const EXTENSION_JSON: &str = r#"{"Extension":{"public_key":"82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2"}}"#;
    const READ_ONLY_JSON: &str = r#"{"ReadOnly":{"public_key":"82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2"}}"#;
    const BUNKER_JSON: &str = r#"{"Bunker":{"public_key":"82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2","uri":"bunker://bb?relay=wss%3A%2F%2Frelay.example","client_secret_hex":"cc"}}"#;
    const PASSKEY_JSON: &str = r#"{"Passkey":{"public_key":"82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2","credential_id":"AAEC"}}"#;
    const NCRYPTSEC_JSON: &str = r#"{"Ncryptsec":{"public_key":"82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2","ncryptsec":"ncryptsec1xx"}}"#;

    fn public_key() -> nostr::key::PublicKey {
        nostr::key::PublicKey::from_hex(USER).unwrap()
    }

    fn sessions() -> [(PersistedSession, &'static str); 5] {
        let public_key = public_key();
        [
            (PersistedSession::Extension { public_key }, EXTENSION_JSON),
            (
                PersistedSession::Bunker {
                    public_key,
                    uri: "bunker://bb?relay=wss%3A%2F%2Frelay.example".to_owned(),
                    client_secret_hex: "cc".to_owned(),
                },
                BUNKER_JSON,
            ),
            (
                PersistedSession::Passkey {
                    public_key,
                    credential_id: "AAEC".to_owned(),
                },
                PASSKEY_JSON,
            ),
            (PersistedSession::ReadOnly { public_key }, READ_ONLY_JSON),
            (
                PersistedSession::Ncryptsec {
                    public_key,
                    ncryptsec: "ncryptsec1xx".to_owned(),
                },
                NCRYPTSEC_JSON,
            ),
        ]
    }

    #[test]
    fn persisted_session_json_format() {
        for (session, json) in sessions() {
            assert_eq!(serde_json::to_string(&session).unwrap(), json);
        }
    }

    #[test]
    fn baseline_session_restores() {
        let dec = serde_json::from_str::<PersistedSession>(READ_ONLY_JSON).unwrap();
        assert_eq!(
            restore_plan(true, Some(&dec), &LoginMethod::all()),
            RestorePlan::Restore
        );
        let restorable = Restorable::from_persisted(dec).unwrap();
        assert_eq!(
            restorable,
            Restorable::ReadOnly {
                public_key: public_key()
            }
        );
        let restored = crate::storage::tests::first_poll(restore_session(&restorable, 1));
        assert!(matches!(restored, Some(Ok(AuthResult::ReadOnly(_)))));
    }

    #[test]
    fn persisted_session_decodes_stored_literal() {
        for (session, json) in sessions() {
            assert_eq!(
                serde_json::from_str::<PersistedSession>(json).unwrap(),
                session
            );
        }
    }
}

#[cfg(test)]
#[cfg(feature = "ssr")]
#[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
mod headless {
    use super::*;
    use crate::signers::ReadOnlyHandle;

    const USER: &str = "82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2";

    #[component]
    fn Probe(out: StoredValue<Option<NostrAuthContext>>) -> impl IntoView {
        out.set_value(Some(use_nostr_auth()));
    }

    fn mounted() -> (Owner, NostrAuthContext) {
        let owner = Owner::new();
        let ctx = owner.with(|| {
            let out = StoredValue::new(None);
            let _ = view! { <NostrAuthProvider><Probe out=out /></NostrAuthProvider> };
            out.get_value().unwrap()
        });
        (owner, ctx)
    }

    fn read_only() -> AuthResult {
        AuthResult::ReadOnly(ReadOnlyHandle {
            public_key: nostr::key::PublicKey::from_hex(USER).unwrap(),
        })
    }

    #[test]
    fn forget_saved_session_keeps_the_login() {
        let (owner, ctx) = mounted();
        owner.with(|| {
            ctx.login.run(read_only());
            ctx.forget_saved_session.run(());
            assert!(ctx.is_authenticated.get_untracked());
            assert!(!ctx.has_saved_session.get_untracked());
        });
    }

    #[test]
    fn retry_restore_is_a_no_op_when_logged_in() {
        let (owner, ctx) = mounted();
        owner.with(|| {
            ctx.login.run(read_only());
            ctx.retry_restore.run(());
            assert!(ctx.is_authenticated.get_untracked());
            assert!(!ctx.is_restoring.get_untracked());
        });
    }

    #[test]
    fn unlock_without_a_saved_ncryptsec_fails_at_once() {
        let (owner, ctx) = mounted();
        owner.with(|| {
            let done = crate::storage::tests::first_poll(ctx.unlock("pw"));
            assert!(matches!(
                done,
                Some(Err(NostrAuthError::InvalidNcryptsec(_)))
            ));
            assert!(!ctx.is_unlocking.get_untracked());
        });
    }

    #[test]
    fn a_headless_login_is_not_a_created_identity() {
        let (owner, ctx) = mounted();
        owner.with(|| {
            ctx.login.run(read_only());
            assert!(!ctx.created_identity.get_untracked());
        });
    }

    #[test]
    fn login_installs_the_session_and_logout_removes_it() {
        let (owner, ctx) = mounted();
        owner.with(|| {
            assert!(!ctx.is_authenticated.get_untracked());
            ctx.login.run(read_only());
            assert!(ctx.is_authenticated.get_untracked());
            assert_eq!(ctx.public_key.get_untracked().unwrap().to_hex(), USER);
            ctx.logout.run(());
            assert!(!ctx.is_authenticated.get_untracked());
        });
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
#[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
mod stale_restore {
    use super::*;
    use crate::signers::test_ws::tick;
    use wasm_bindgen::JsCast as _;
    use wasm_bindgen_test::wasm_bindgen_test;

    const USER: &str = "82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2";
    const OTHER: &str = "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";

    fn stored(pk: &str) -> String {
        serde_json::to_string(&PersistedSession::Extension {
            public_key: nostr::key::PublicKey::from_hex(pk).unwrap(),
        })
        .unwrap()
    }

    #[component]
    fn Probe(out: StoredValue<Option<NostrAuthContext>>) -> impl IntoView {
        out.set_value(Some(use_nostr_auth()));
    }

    /// Fakes the DOM and a localStorage holding `value`, and starts leptos's executor.
    fn fake_page(key: &str, value: &str) {
        crate::signers::test_ws::install();
        js_sys::eval(&format!(
            "globalThis.window = globalThis;
            const node = () => new Proxy(function () {{}}, {{
              get: (_, p) => (p === 'then' ? undefined : p === Symbol.toPrimitive ? () => '' : node()),
              set: () => true,
              apply: () => node(),
            }});
            globalThis.document = node();
            globalThis.__mountPoint = node();
            globalThis.Window = class {{ static [Symbol.hasInstance]() {{ return true; }} }};
            const bus = new EventTarget();
            globalThis.addEventListener = bus.addEventListener.bind(bus);
            globalThis.removeEventListener = bus.removeEventListener.bind(bus);
            globalThis.dispatchEvent = bus.dispatchEvent.bind(bus);
            globalThis.__items = new Map([[{key:?}, {value:?}]]);
            const items = globalThis.__items;
            Object.defineProperty(globalThis, 'localStorage', {{ configurable: true, value: {{
              getItem: (k) => items.has(k) ? items.get(k) : null,
              setItem: (k, v) => {{ items.set(k, String(v)); }},
              removeItem: (k) => {{ items.delete(k); }},
            }} }});
            globalThis.nostr = {{ getPublicKey: () => new Promise((r) => {{ globalThis.__answer = () => r({USER:?}); }}) }};",
        ))
        .unwrap();
        // Mounting nothing is the public way to start leptos's wasm executor.
        let mount_point = js_sys::eval("globalThis.__mountPoint").unwrap();
        leptos::mount::mount_to(mount_point.unchecked_into(), || ()).forget();
    }

    #[component]
    fn LogoutProbe(out: StoredValue<Option<NostrAuthContext>>) -> impl IntoView {
        let ctx = use_nostr_auth();
        ctx.logout.run(());
        out.set_value(Some(ctx));
    }

    const UNREADABLE: &str = r#"{"method":"Bunker","client_secret_hex":"00"}"#;

    /// Loads `UNREADABLE` and returns (error, has a saved session, value still stored).
    async fn load_unreadable(
        persist_session: bool,
        logout_at_once: bool,
    ) -> (Option<NostrAuthError>, bool, bool) {
        let config = NostrAuthConfig {
            persist_session,
            ..NostrAuthConfig::default()
        };
        fake_page(&config.storage_key, UNREADABLE);
        let owner = Owner::new();
        let out = owner.with(|| StoredValue::new(None));
        let view = owner.with(|| {
            view! {
                <NostrAuthProvider config=config>
                    {if logout_at_once {
                        view! { <LogoutProbe out=out /> }.into_any()
                    } else {
                        view! { <Probe out=out /> }.into_any()
                    }}
                </NostrAuthProvider>
            }
        });
        let ctx = out.get_value().unwrap();
        tick(20).await;
        let seen = (
            ctx.restore_error.get_untracked(),
            ctx.has_saved_session.get_untracked(),
            js_sys::eval("__items.size > 0").unwrap().is_truthy(),
        );
        js_sys::eval("delete globalThis.localStorage; delete globalThis.document;").unwrap();
        drop(view);
        drop(owner);
        seen
    }

    #[wasm_bindgen_test]
    async fn an_unreadable_saved_session_is_deleted_and_reported() {
        let seen = load_unreadable(true, false).await;
        assert!(
            matches!(
                seen,
                (Some(NostrAuthError::SavedSessionUnreadable), false, false)
            ),
            "{seen:?}"
        );
    }

    #[wasm_bindgen_test]
    async fn without_persistence_an_unreadable_saved_session_is_left_alone() {
        let seen = load_unreadable(false, false).await;
        assert!(matches!(seen, (None, false, true)), "{seen:?}");
    }

    #[wasm_bindgen_test]
    async fn a_logout_during_the_first_render_hides_the_unreadable_session_error() {
        let seen = load_unreadable(true, true).await;
        assert!(matches!(seen, (None, false, false)), "{seen:?}");
    }

    #[wasm_bindgen_test]
    async fn restore_landing_after_another_tab_stored_is_dropped() {
        let key = NostrAuthConfig::default().storage_key;
        fake_page(&key, &stored(USER));

        let owner = Owner::new();
        let out = owner.with(|| StoredValue::new(None));
        let view =
            owner.with(|| view! { <NostrAuthProvider><Probe out=out /></NostrAuthProvider> });
        let ctx = out.get_value().unwrap();
        tick(20).await;
        assert!(ctx.is_restoring.get_untracked(), "restore did not start");

        js_sys::eval(&format!(
            "localStorage.setItem({key:?}, {other:?});
            const e = new Event('storage');
            Object.defineProperties(e, {{ key: {{ value: {key:?} }}, newValue: {{ value: {other:?} }}, storageArea: {{ value: localStorage }} }});
            dispatchEvent(e);",
            other = stored(OTHER),
        ))
        .unwrap();
        tick(20).await;
        js_sys::eval("globalThis.__answer()").unwrap();
        tick(20).await;

        let landed = ctx
            .auth
            .with_untracked(|a| a.as_ref().map(AuthResult::public_key));
        let settled = (
            ctx.is_restoring.get_untracked(),
            ctx.restore_error.get_untracked(),
        );
        js_sys::eval(
            "delete globalThis.nostr; delete globalThis.localStorage; delete globalThis.document;",
        )
        .unwrap();
        drop(view);
        drop(owner);
        assert_eq!(landed, None, "a stale restore logged this tab in");
        assert!(matches!(settled, (false, None)), "{settled:?}");
    }
}
