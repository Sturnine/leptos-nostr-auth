#![expect(
    clippy::exhaustive_structs,
    reason = "#[component] generates the props structs, which cannot take attributes"
)]
#![expect(
    clippy::empty_enums,
    reason = "#[component] derives TypedBuilder, which emits uninhabited marker enums beside the props"
)]
use futures::future::{AbortHandle, Abortable};
use leptos::html::Input;
use leptos::portal::Portal;
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos::wasm_bindgen::JsCast;
use leptos_use_event_listener::use_event_listener;
use leptos_use_window::use_window;
use nostr::key::PublicKey;
use zeroize::Zeroizing;

use crate::platform::{Os, Platform, effective_rp_id, passkey_option_visible, prf_capability};
use crate::signers::{
    BunkerSession, Nip07Handle, PasskeySession, PendingPasskey, RawKeySession, ReadOnlyHandle,
    auth_url_host, current_auth_prompt_id, current_auth_url, dismiss_auth_prompt,
    dismiss_auth_prompt_id, register_auth_presenter, unregister_auth_presenter,
};
use std::sync::Arc;

use crate::storage::{check_unlocked, is_stored_ncryptsec, ncryptsec_restore_target};
use crate::types::{
    AuthResult, LockedSession, LoginMethod, NostrAuthConfig, NostrAuthError, NostrAuthStrings,
    PersistedSession,
};

#[derive(Clone, Debug, PartialEq)]
enum ModalStep {
    MethodSelect,
    Extension,
    Bunker,
    Passkey,
    ReadOnly,
    Ncryptsec,
    NcryptsecUnlock,
    #[cfg(feature = "insecure_nsec_input")]
    RawNsecWarn,
    #[cfg(feature = "insecure_nsec_input")]
    RawNsec,
}

impl ModalStep {
    fn title(&self, t: &NostrAuthStrings) -> String {
        match self {
            Self::MethodSelect => &t.title_method_select,
            Self::Extension => &t.title_extension,
            Self::Bunker => &t.title_bunker,
            Self::Passkey => &t.title_passkey,
            Self::ReadOnly => &t.title_read_only,
            Self::Ncryptsec => &t.title_ncryptsec,
            Self::NcryptsecUnlock => &t.title_unlock,
            #[cfg(feature = "insecure_nsec_input")]
            Self::RawNsecWarn | Self::RawNsec => &t.title_secret_key,
        }
        .as_ref()
        .to_owned()
    }
}

/// The modal's wording, shared with every step through context.
#[derive(Clone, Copy)]
struct Text(StoredValue<NostrAuthStrings>);

impl Text {
    fn with<R>(self, f: impl FnOnce(&NostrAuthStrings) -> R) -> R {
        self.0.with_value(f)
    }
}

/// Steps rendered without the modal around them get the English defaults.
fn text() -> Text {
    use_context::<Text>().unwrap_or_else(|| Text(StoredValue::new(NostrAuthStrings::default())))
}

macro_rules! txt {
    ($text:expr, $field:ident) => {
        $text.with(|t| (*t.$field).to_owned())
    };
}

#[derive(Clone, PartialEq)]
enum PasskeySubStep {
    Choose,
    Loading,
}

/// The login in flight. Dropping its future is what closes a bunker socket and clears its approval
/// link.
#[derive(Clone, Copy)]
pub(crate) struct Attempt(StoredValue<Option<AbortHandle>>);

impl Attempt {
    pub(crate) fn new() -> Self {
        Self(StoredValue::new(None))
    }

    /// Reports whether a login was running. A failed login counts as ended.
    pub(crate) fn cancel(self) -> bool {
        let handle = self.0.try_update_value(Option::take).flatten();
        let running = handle.map(|handle| handle.abort()).is_some();
        if running {
            debug!("running login cancelled");
        }
        running
    }

    pub(crate) fn wrap(self, body: impl Future<Output = ()>) -> impl Future<Output = ()> {
        let (handle, registration) = AbortHandle::new_pair();
        let _ = self.0.try_set_value(Some(handle));
        async move {
            // An aborted body must not clear: `cancel` took its handle, and the stored one may be
            // a newer attempt's.
            if Abortable::new(body, registration).await.is_ok() {
                let _ = self.0.try_set_value(None);
            }
        }
    }

    fn spawn(self, body: impl Future<Output = ()> + 'static) {
        spawn_local(self.wrap(body));
    }
}

/// Links the provider to the modal it renders. A consumer's own modal never sees this.
#[derive(Clone, Copy)]
pub(crate) struct ProviderLink {
    /// The provider's modal's login in flight, cancelled synchronously on logout and removal.
    pub(crate) attempt: Attempt,
    pub(crate) is_authenticated: Signal<bool>,
    pub(crate) locked: Signal<Option<LockedSession>>,
    pub(crate) saved: Signal<Option<PersistedSession>>,
    /// Shows an unlock failure that sends the person to the full step.
    pub(crate) report_error: Callback<NostrAuthError>,
    /// Set just before `on_auth` runs for a passkey the person just created.
    pub(crate) created: StoredValue<bool>,
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum EscapeAction {
    Close,
    DismissPrompt,
    Nothing,
}

const fn escape_action(
    composing: bool,
    key_code: u32,
    open: bool,
    prompt_showing: bool,
) -> EscapeAction {
    match (composing || key_code == 229, open, prompt_showing) {
        (false, true, _) => EscapeAction::Close,
        (false, false, true) => EscapeAction::DismissPrompt,
        (true, _, _) | (false, false, false) => EscapeAction::Nothing,
    }
}

/// Every mounted modal hears one Escape, and the first fixes the prompt it dismisses so the rest
/// cannot take the next one.
fn escape_prompt<E: PartialEq>(
    last: &mut Option<(E, Option<String>)>,
    event: E,
    current: impl FnOnce() -> Option<String>,
) -> Option<String> {
    if let Some((seen, id)) = last
        && *seen == event
    {
        return id.clone();
    }
    let id = current();
    *last = Some((event, id.clone()));
    id
}

thread_local! {
    static ESCAPE_PROMPT: core::cell::RefCell<Option<(web_sys::KeyboardEvent, Option<String>)>> =
        const { core::cell::RefCell::new(None) };
}

/// A press that began on the panel and ended on the backdrop clicks their common ancestor, the backdrop.
const fn backdrop_closes(pressed_on_backdrop: bool, clicked_on_backdrop: bool) -> bool {
    pressed_on_backdrop && clicked_on_backdrop
}

/// Enter that confirms an IME candidate must not submit. Safari reports that Enter with
/// `isComposing` false and `keyCode` 229.
fn enter_submits(key: &str, composing: bool, key_code: u32) -> bool {
    !(composing || key_code == 229) && key == "Enter"
}

fn has_more_options(methods: &[LoginMethod]) -> bool {
    methods.iter().any(|method| match method {
        LoginMethod::ReadOnly | LoginMethod::Ncryptsec => true,
        #[cfg(feature = "insecure_nsec_input")]
        LoginMethod::RawNsec => true,
        LoginMethod::Extension | LoginMethod::Bunker | LoginMethod::Passkey => false,
    })
}

fn unlock_step(locked: Option<&LockedSession>) -> Option<ModalStep> {
    locked
        .filter(|locked| locked.method == LoginMethod::Ncryptsec)
        .map(|_| ModalStep::NcryptsecUnlock)
}

fn to_method_list(
    attempt: Attempt,
    set_step: WriteSignal<ModalStep>,
    set_error: WriteSignal<Option<String>>,
) {
    attempt.cancel();
    set_step.set(ModalStep::MethodSelect);
    set_error.set(None);
}

/// A secret field is read only on submit, so wasm memory never holds it while it is typed.
fn typed(input: NodeRef<Input>) -> Zeroizing<String> {
    let input = input.try_get_untracked().flatten();
    Zeroizing::new(input.map(|input| input.value()).unwrap_or_default())
}

fn empty(input: NodeRef<Input>) {
    if let Some(input) = input.try_get_untracked().flatten() {
        input.set_value("");
    }
}

fn take_value(field: &web_sys::HtmlInputElement) -> Zeroizing<String> {
    let value = Zeroizing::new(field.value());
    field.set_value("");
    value
}

fn take_typed(input: NodeRef<Input>) -> Zeroizing<String> {
    let field = input.try_get_untracked().flatten();
    field.map(|field| take_value(&field)).unwrap_or_default()
}

fn deliver(
    attempt: Attempt,
    set_step: WriteSignal<ModalStep>,
    set_error: WriteSignal<Option<String>>,
    on_auth: Callback<AuthResult>,
    result: AuthResult,
) {
    to_method_list(attempt, set_step, set_error);
    // `run` panics on a disposed callback. Dropping the value closes the session.
    let _ = on_auth.try_run(result);
}

/// The Nostr login modal widget.
///
/// Can be used standalone (you manage the `open` signal) or via [`NostrAuthProvider`].
///
/// # Example
/// ```rust,no_run
/// use leptos::prelude::*;
/// use leptos_nostr_auth::{AuthResult, NostrAuthModal};
///
/// #[component]
/// fn App() -> impl IntoView {
///     let (show, set_show) = signal(false);
///     view! {
///         <button on:click=move |_| set_show.set(true)>"Login"</button>
///         <NostrAuthModal
///             open=show
///             on_auth=move |result: AuthResult| {
///                 let _ = result.public_key();
///                 set_show.set(false);
///             }
///             on_close=move |()| set_show.set(false)
///         />
///     }
/// }
/// # fn main() {}
/// ```
///
/// # Typed secrets
///
/// A secret field is read only on submit, into a buffer that is wiped with `zeroize` when the login
/// attempt ends. That is the submitted copy and nothing else. The DOM value stays until the JS
/// collector reuses it, and nothing here can reach copies inside `nostr`. Emptying a field does not undo
/// a paste, so a secret pasted in the wrong field should be treated as exposed.
///
/// The secret key and read-only inputs empty on every submit. The password inputs do too, except
/// on a submit refused for an empty ncryptsec field, which keeps it. The unlock step never holds the
/// saved ncryptsec in a field. A bunker URI stays after a
/// failed login, in clear text with any secret, until the user leaves the step, unless it is
/// [`NostrAuthError::InvalidBunkerUri`], which empties it. An ncryptsec string stays after
/// [`NostrAuthError::WrongPassword`], [`NostrAuthError::NcryptsecWorkerFailed`] and
/// [`NostrAuthError::NcryptsecDecryptAborted`], and empties on [`NostrAuthError::InvalidNcryptsec`].
#[expect(
    clippy::too_many_lines,
    reason = "one component body wires every login step"
)]
#[component]
pub fn NostrAuthModal(
    /// Reactive signal controlling modal visibility.
    #[prop(into)]
    open: Signal<bool>,
    /// Called with the `AuthResult` after successful login.
    #[prop(into)]
    on_auth: Callback<AuthResult>,
    /// Fired by the close button, backdrop click and Escape, not by a parent closing `open`.
    #[prop(optional, into)]
    on_close: Option<Callback<()>>,
    /// Library configuration.
    #[prop(optional)]
    config: Option<NostrAuthConfig>,
    /// Shows the saved key on the unlock step, in place of its npub: a display name or a shortened
    /// key.
    #[prop(optional, into)]
    format_key: Option<Callback<PublicKey, String>>,
) -> impl IntoView {
    let config = StoredValue::new(config.unwrap_or_default());
    let t = Text(StoredValue::new(config.with_value(|c| c.strings.clone())));
    provide_context(t);

    register_auth_presenter();
    on_cleanup(unregister_auth_presenter);

    // The server renders every method, and this Effect narrows the list after hydration.
    let (platform, set_platform) = signal(Platform::server_default());
    Effect::new(move |previous: Option<()>| {
        // Read first: `previous.is_none() || open.get()` would never subscribe on the first run.
        let is_open = open.get();
        if !is_open && previous.is_some() {
            return;
        }
        let detected = Platform::detect();
        // `&=`: setting it true here would flash a passkey button the check below then hides.
        set_platform.update(|platform| {
            platform.os = detected.os;
            platform.has_nostr_extension = detected.has_nostr_extension;
            platform.supports_webauthn &= detected.supports_webauthn;
        });
        spawn_local(async move {
            let visible =
                passkey_option_visible(detected.supports_webauthn, prf_capability().await);
            set_platform.update(|platform| platform.supports_webauthn = visible);
        });
    });

    let (step, set_step) = signal(ModalStep::MethodSelect);
    let (error, set_error) = signal(Option::<String>::None);

    let link = use_context::<ProviderLink>();
    let attempt = link.map_or_else(Attempt::new, |link| link.attempt);
    let locked = link.map_or_else(|| Signal::stored(None), |link| link.locked);
    let saved = link.map_or_else(|| Signal::stored(None), |link| link.saved);
    let report = link.map_or_else(|| Callback::new(|_| {}), |link| link.report_error);
    on_cleanup(move || {
        attempt.cancel();
    });

    let to_list = move || to_method_list(attempt, set_step, set_error);
    let back = Callback::new(move |(): ()| to_list());
    let on_auth = Callback::new(move |result: AuthResult| {
        deliver(attempt, set_step, set_error, on_auth, result);
    });

    let close = move || {
        to_list();
        if let Some(cb) = on_close {
            cb.run(());
        }
    };

    // The step for the next open is chosen while closed, so the first frame is already right. It
    // reads `locked` only then: a change while open must not move the user.
    Effect::new(move |_| {
        if !open.get() {
            to_list();
            let step = locked.with(|locked| unlock_step(locked.as_ref()));
            set_step.set(step.unwrap_or(ModalStep::MethodSelect));
        }
    });

    if let Some(link) = link {
        Effect::watch(
            move || link.is_authenticated.get(),
            // On a step the user chose a path and may have typed a secret, so a restore must not
            // take that away. The list implies no login is running. `authed` matters because a
            // removal in another tab sets auth to `None` under an idle modal.
            move |&authed, _, _| {
                if authed && step.get_untracked() == ModalStep::MethodSelect {
                    close();
                }
            },
            false,
        );
    }

    #[cfg(feature = "tracing")]
    {
        Effect::watch(
            move || step.get(),
            |step, _, _| debug!(step = ?step, "modal step changed"),
            false,
        );
    }

    let _ = use_event_listener(use_window(), leptos::ev::keydown, {
        move |e| {
            if e.key() == "Escape" && config.get_value().close_on_escape {
                match escape_action(
                    e.is_composing(),
                    e.key_code(),
                    open.get_untracked(),
                    untrack(current_auth_url).is_some(),
                ) {
                    EscapeAction::Close => close(),
                    EscapeAction::DismissPrompt => {
                        let id = ESCAPE_PROMPT.with_borrow_mut(|last| {
                            escape_prompt(last, e.clone(), current_auth_prompt_id)
                        });
                        if let Some(id) = id {
                            dismiss_auth_prompt_id(&id);
                        }
                    }
                    EscapeAction::Nothing => {}
                }
            }
        }
    });

    view! {
        <Portal>
            <Show when=move || open.get()>
                <ModalDialog
                    label=txt!(t, title_method_select)
                    labelled_by=MODAL_TITLE_ID
                    on_backdrop=move |()| {
                        if config.get_value().close_on_backdrop_click {
                            close();
                        }
                    }
                >
                        <ModalHeader
                            step=step
                            on_back=back
                            on_close=close
                        />

                        <div data-nostr-modal-body="">
                            {move || match step.get() {
                                ModalStep::MethodSelect => view! {
                                    <StepMethodSelect
                                        platform=platform
                                        config=config.get_value()
                                        set_step=set_step
                                        locked=locked
                                    />
                                }.into_any(),
                                ModalStep::Extension => view! {
                                    <StepExtension
                                        attempt=attempt
                                        on_auth=on_auth
                                        set_error=set_error
                                        on_back=back
                                    />
                                }.into_any(),
                                ModalStep::Bunker => view! {
                                    <StepBunker
                                        attempt=attempt
                                        on_auth=on_auth
                                        set_error=set_error
                                        platform=platform
                                        config=config.get_value()
                                    />
                                }.into_any(),
                                ModalStep::Passkey => view! {
                                    <StepPasskey
                                        attempt=attempt
                                        on_auth=on_auth
                                        set_error=set_error
                                        config=config.get_value()
                                    />
                                }.into_any(),
                                ModalStep::ReadOnly => view! {
                                    <StepReadOnly
                                        on_auth=on_auth
                                        set_error=set_error
                                    />
                                }.into_any(),
                                ModalStep::Ncryptsec => view! {
                                    <StepNcryptsec
                                        attempt=attempt
                                        on_auth=on_auth
                                        set_error=set_error
                                        config=config.get_value()
                                    />
                                }.into_any(),
                                ModalStep::NcryptsecUnlock => view! {
                                    <StepNcryptsecUnlock
                                        attempt=attempt
                                        on_auth=on_auth
                                        set_error=set_error
                                        set_step=set_step
                                        saved=saved
                                        locked=locked
                                        report=report
                                        format_key=format_key
                                        config=config.get_value()
                                    />
                                }.into_any(),
                                #[cfg(feature = "insecure_nsec_input")]
                                ModalStep::RawNsecWarn => view! {
                                    <StepRawNsecWarn set_step=set_step />
                                }.into_any(),
                                #[cfg(feature = "insecure_nsec_input")]
                                ModalStep::RawNsec => view! {
                                    <StepRawNsec on_auth=on_auth set_error=set_error />
                                }.into_any(),
                            }}
                        </div>

                        <AuthUrlPrompt />

                        <Show when=move || error.get().is_some()>
                            <div
                                role="alert"
                                data-nostr-error=""
                            >
                                {move || error.get().unwrap_or_default()}
                            </div>
                        </Show>
                </ModalDialog>
            </Show>
            // Approval links arrive at signing and restore too, while the modal is closed
            <Show when=move || !open.get() && current_auth_url().is_some()>
                <ModalDialog
                    label=txt!(t, approval_dialog_label)
                    on_backdrop=move |()| {
                        if config.get_value().close_on_backdrop_click {
                            dismiss_auth_prompt();
                        }
                    }
                >
                        <AuthUrlPrompt />
                        <button
                            aria-label=txt!(t, dismiss_label)
                            data-nostr-close=""
                            on:click=move |_| dismiss_auth_prompt()
                        >
                            {txt!(t, dismiss)}
                        </button>
                </ModalDialog>
            </Show>
        </Portal>
    }
}

const MODAL_TITLE_ID: &str = "nostr-auth-modal-title";

/// A native modal `<dialog>`: the page behind is inert, Tab stays inside, and focus returns to the
/// opener on unmount. The dialog is the full-viewport backdrop, so a click that lands on itself is
/// a click outside the box.
#[component]
fn ModalDialog(
    #[prop(into)] label: String,
    #[prop(optional)] labelled_by: Option<&'static str>,
    #[prop(into)] on_backdrop: Callback<()>,
    children: Children,
) -> impl IntoView {
    let dialog = NodeRef::<leptos::html::Dialog>::new();
    let opener = StoredValue::new_local(None::<web_sys::HtmlElement>);
    dialog.on_load(move |dialog| {
        opener.set_value(
            document()
                .active_element()
                .and_then(|active| active.dyn_into().ok()),
        );
        // Server-rendered markup arrives open, and `showModal` throws on an open dialog.
        if dialog.open() {
            dialog.close();
        }
        let _ = dialog.show_modal();
    });
    let unmounting = StoredValue::new_local(false);
    let last_focused = StoredValue::new_local(None::<web_sys::HtmlElement>);
    on_cleanup(move || {
        unmounting.try_set_value(true);
        // Focus is a no-op while the modal dialog still makes the page inert.
        if let Some(dialog) = dialog.get_untracked() {
            dialog.close();
        }
        if let Some(opener) = opener.try_update_value(Option::take).flatten()
            && opener.is_connected()
        {
            let _ = opener.focus();
        }
    });

    let pressed_on_backdrop = StoredValue::new(false);
    view! {
        <dialog
            node_ref=dialog
            aria-label=labelled_by.is_none().then_some(label)
            aria-labelledby=labelled_by
            data-nostr-backdrop=""
            on:pointerdown=move |e| {
                pressed_on_backdrop.set_value(e.target() == e.current_target());
            }
            on:click=move |e| {
                let pressed = pressed_on_backdrop.get_value();
                pressed_on_backdrop.set_value(false);
                if backdrop_closes(pressed, e.target() == e.current_target()) {
                    on_backdrop.run(());
                }
            }
            // The page closes it, and Escape's own close would leave a mounted dialog closed.
            on:cancel=|e: leptos::ev::Event| e.prevent_default()
            on:focusin=move |e| {
                last_focused.set_value(e.target().and_then(|t| t.dyn_into().ok()));
            }
            on:close=move |_| {
                if !unmounting.get_value()
                    && let Some(dialog) = dialog.get_untracked()
                    && dialog.is_connected()
                    && !dialog.open()
                {
                    let last = last_focused.get_value();
                    let _ = dialog.show_modal();
                    if let Some(last) = last
                        && last.is_connected()
                    {
                        let _ = last.focus();
                    }
                }
            }
        >
            <div data-nostr-modal="" on:click=|e| e.stop_propagation()>
                {children()}
            </div>
        </dialog>
    }
}

/// Rendering follows a signal write on the next tick, so focus waits for it.
fn focus_after_render(selector: &'static str) {
    set_timeout(
        move || {
            if let Some(el) = document()
                .query_selector(selector)
                .ok()
                .flatten()
                .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok())
            {
                let _ = el.focus();
            }
        },
        core::time::Duration::ZERO,
    );
}

/// A hostile signer can time its link to land under the user's next click.
const AUTH_LINK_ARM_MS: f64 = 500.0;

fn approval_click_armed(shown_at_ms: f64, now_ms: f64) -> bool {
    now_ms - shown_at_ms >= AUTH_LINK_ARM_MS
}

/// A link without `href` cannot be opened by a middle click or a context-menu choice.
fn approval_href(armed: bool, url: &str) -> Option<String> {
    armed.then(|| url.to_owned())
}

fn arm_if_current(generation: StoredValue<u32>, mine: u32, set_armed: WriteSignal<bool>) {
    if generation.try_get_value() == Some(mine) {
        set_armed.try_set(true);
    }
}

/// The signer's approval link. A click link, never a popup, with the full URL as its text, because
/// a hostile signer can send a phishing link.
#[component]
fn AuthUrlPrompt() -> impl IntoView {
    let t = text();
    let shown_at = StoredValue::new(f64::INFINITY);
    let (armed, set_armed) = signal(false);
    let generation = StoredValue::new(0_u32);
    Effect::new(move |_| {
        if current_auth_url().is_some() {
            shown_at.set_value(js_sys::Date::now());
            set_armed.set(false);
            generation.update_value(|g| *g = g.wrapping_add(1));
            let mine = generation.get_value();
            set_timeout(
                move || arm_if_current(generation, mine, set_armed),
                core::time::Duration::from_secs_f64(AUTH_LINK_ARM_MS / 1000.0),
            );
        }
    });
    view! {
        {move || current_auth_url().map(|url| {
            let host = auth_url_host(&url);
            let shown = url.clone();
            view! {
                <div data-nostr-auth-prompt="">
                    <p>{txt!(t, approval_prompt)}</p>
                    {host.map(|host| view! { <p>{txt!(t, approval_at)} <strong>{host}</strong></p> })}
                    <a
                        href=move || approval_href(armed.get(), &shown)
                        on:click=move |e| {
                            if !approval_click_armed(shown_at.get_value(), js_sys::Date::now()) {
                                e.prevent_default();
                            }
                        }
                        target="_blank"
                        rel="noopener noreferrer"
                        data-nostr-auth-url=""
                    >
                        {url}
                    </a>
                </div>
            }
        })}
    }
}

#[component]
fn ModalHeader(
    step: ReadSignal<ModalStep>,
    on_back: Callback<()>,
    on_close: impl Fn() + 'static,
) -> impl IntoView {
    let t = text();
    let show_back = move || step.get() != ModalStep::MethodSelect;

    view! {
        <div
            data-nostr-modal-header=""
        >
            <div>
                <Show when=show_back>
                    <button
                        aria-label=txt!(t, back_label)
                        data-nostr-back=""
                        on:click=move |_| on_back.run(())
                    >
                        <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                            <path d="M19 12H5M12 5l-7 7 7 7"/>
                        </svg>
                    </button>
                </Show>
                <h2
                    id=MODAL_TITLE_ID
                    data-nostr-modal-title=""
                >
                    {move || t.with(|t| step.get().title(t))}
                </h2>
            </div>
            <button
                aria-label=txt!(t, close_label)
                data-nostr-close=""
                on:click=move |_| on_close()
            >
                <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M18 6L6 18M6 6l12 12"/>
                </svg>
            </button>
        </div>
    }
}

#[component]
fn StepMethodSelect(
    platform: ReadSignal<Platform>,
    config: NostrAuthConfig,
    set_step: WriteSignal<ModalStep>,
    locked: Signal<Option<LockedSession>>,
) -> impl IntoView {
    let t = text();
    let methods = config.allowed_methods;
    let has = |m: &LoginMethod| methods.contains(m);

    let passkey_allowed = has(&LoginMethod::Passkey);
    let extension_allowed = has(&LoginMethod::Extension);
    let show_bunker = has(&LoginMethod::Bunker);
    let show_readonly = has(&LoginMethod::ReadOnly);
    let show_ncryptsec = has(&LoginMethod::Ncryptsec);
    let show_more = has_more_options(&methods);
    #[cfg(feature = "insecure_nsec_input")]
    let advanced = has(&LoginMethod::RawNsec).then(|| {
        view! {
            <details data-nostr-advanced="">
                <summary>
                    {txt!(t, advanced)}
                </summary>
                <div>
                    <MethodButton
                        icon=icon_warning
                        title=txt!(t, method_secret_key)
                        subtitle=txt!(t, subtitle_secret_key)
                        on_click=move || set_step.set(ModalStep::RawNsecWarn)
                    />
                </div>
            </details>
        }
    });
    #[cfg(not(feature = "insecure_nsec_input"))]
    let advanced = ();

    let show_passkey = move || platform.get().supports_webauthn && passkey_allowed;

    view! {
        <div data-nostr-methods="">

            <Show when=move || matches!(platform.get().os, Os::Apple) && show_passkey()>
                <MethodButton
                    icon=icon_passkey
                    title=txt!(t, method_passkey)
                    subtitle=txt!(t, subtitle_passkey_apple)
                    badge=Some(txt!(t, recommended))
                    on_click=move || set_step.set(ModalStep::Passkey)
                />
            </Show>

            <Show when=move || platform.get().has_nostr_extension && extension_allowed>
                <MethodButton
                    icon=icon_extension
                    title=txt!(t, method_extension)
                    subtitle=txt!(t, subtitle_extension)
                    badge=Signal::derive(move || {
                        (!matches!(platform.get().os, Os::Apple)).then(|| txt!(t, recommended))
                    })
                    on_click=move || set_step.set(ModalStep::Extension)
                />
            </Show>

            <Show when=move || show_bunker>
                <MethodButton
                    icon=icon_bunker
                    title=txt!(t, method_bunker)
                    subtitle=txt!(t, subtitle_bunker)
                    on_click=move || set_step.set(ModalStep::Bunker)
                />
            </Show>

            <Show when=move || !matches!(platform.get().os, Os::Apple) && show_passkey()>
                <MethodButton
                    icon=icon_passkey
                    title=txt!(t, method_passkey)
                    subtitle=txt!(t, subtitle_passkey_other)
                    on_click=move || set_step.set(ModalStep::Passkey)
                />
            </Show>

            <Show when=move || show_more>
                <div data-nostr-divider="">
                    {txt!(t, more_options)}
                </div>
            </Show>

            <Show when=move || show_ncryptsec>
                <MethodButton
                    icon=icon_ncryptsec
                    title=txt!(t, method_ncryptsec)
                    subtitle=txt!(t, subtitle_ncryptsec)
                    on_click=move || {
                        set_step.set(
                            locked
                                .with_untracked(|locked| unlock_step(locked.as_ref()))
                                .unwrap_or(ModalStep::Ncryptsec),
                        );
                    }
                />
            </Show>

            <Show when=move || show_readonly>
                <MethodButton
                    icon=icon_read_only
                    title=txt!(t, method_read_only)
                    subtitle=txt!(t, subtitle_read_only)
                    on_click=move || set_step.set(ModalStep::ReadOnly)
                />
            </Show>

            {advanced}
        </div>
    }
}

#[component]
fn MethodButton(
    icon: impl IntoView + 'static,
    title: String,
    subtitle: String,
    #[prop(optional, into)] badge: MaybeProp<String>,
    on_click: impl Fn() + 'static,
) -> impl IntoView {
    let label = text().with(|t| t.login_with.replace("{method}", &title));
    view! {
        <button
            data-nostr-method=""
            aria-label=label
            on:click=move |_| on_click()
        >
            <span data-nostr-method-icon="">
                {icon}
            </span>
            <span>
                <span
                    data-nostr-method-title=""
                >
                    {title}
                    {move || badge.get().map(|b| view! {
                        <span
                            data-nostr-badge=""
                        >
                            {b}
                        </span>
                    })}
                </span>
                <span
                    data-nostr-method-subtitle=""
                >
                    {subtitle}
                </span>
            </span>
            <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M9 18l6-6-6-6"/>
            </svg>
        </button>
    }
}

fn icon_extension() -> impl IntoView {
    view! { <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M9 3H5a2 2 0 0 0-2 2v4m6-6h10a2 2 0 0 1 2 2v4M9 3v18m0 0h10a2 2 0 0 0 2-2V9M9 21H5a2 2 0 0 1-2-2V9m0 0h18"/></svg> }
}
fn icon_passkey() -> impl IntoView {
    view! { <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg> }
}
fn icon_bunker() -> impl IntoView {
    view! { <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M12 2a4 4 0 0 1 4 4v5H8V6a4 4 0 0 1 4-4z"/><circle cx="12" cy="16" r="1" fill="currentColor"/></svg> }
}
fn icon_read_only() -> impl IntoView {
    view! { <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg> }
}
fn icon_ncryptsec() -> impl IntoView {
    view! { <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> }
}
#[cfg(feature = "insecure_nsec_input")]
fn icon_warning() -> impl IntoView {
    view! { <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg> }
}

#[component]
fn StepExtension(
    attempt: Attempt,
    on_auth: Callback<AuthResult>,
    set_error: WriteSignal<Option<String>>,
    on_back: Callback<()>,
) -> impl IntoView {
    let t = text();
    let (loading, set_loading) = signal(false);

    let login = move || {
        set_error.set(None);
        set_loading.set(true);
        debug!("extension login submitted");
        attempt.spawn(async move {
            match Nip07Handle::get_public_key().await {
                Ok(handle) => {
                    set_loading.set(false);
                    on_auth.run(AuthResult::Extension(handle));
                }
                Err(e) => {
                    debug!(error = %e, "extension login failed");
                    set_error.set(Some(e.to_string()));
                    set_loading.set(false);
                }
            }
        });
    };

    Effect::new(move |_| login());

    view! {
        <div data-nostr-step="extension" data-nostr-busy=move || loading.get().then_some("")>
            <Show when=move || loading.get()>
                <span aria-hidden="true" data-nostr-spinner="" />
            </Show>
            <Status text=move || loading.get().then(|| txt!(t, waiting_extension)) />
            <Show
                when=move || loading.get()
                fallback=move || view! {
                    <button on:click=move |_| login()>{txt!(t, try_again)}</button>
                    <button on:click=move |_| on_back.run(())>{txt!(t, choose_another_method)}</button>
                }
            >
                <button
                    data-nostr-cancel=""
                    on:click=move |_| {
                        on_back.run(());
                        focus_after_render("[data-nostr-method]");
                    }
                >
                    {txt!(t, cancel)}
                </button>
            </Show>
        </div>
    }
}

#[component]
fn StepBunker(
    attempt: Attempt,
    on_auth: Callback<AuthResult>,
    set_error: WriteSignal<Option<String>>,
    platform: ReadSignal<Platform>,
    config: NostrAuthConfig,
) -> impl IntoView {
    let t = text();
    let uri = NodeRef::<Input>::new();
    let (loading, set_loading) = signal(false);
    let timeout = config.bunker_timeout_secs;
    let perms = StoredValue::new(config.bunker_perms);

    let connect = move || {
        if loading.get_untracked() {
            return;
        }
        let uri_val = Zeroizing::new(typed(uri).trim().to_owned());
        if uri_val.is_empty() {
            set_error.set(Some(txt!(t, bunker_empty_error)));
            return;
        }
        set_error.set(None);
        set_loading.set(true);
        let perms = perms.get_value();
        debug!(timeout_secs = timeout, "bunker login submitted");
        attempt.spawn(async move {
            match BunkerSession::connect_with_perms(&uri_val, timeout, &perms).await {
                Ok(session) => {
                    set_loading.set(false);
                    on_auth.run(AuthResult::Bunker(Box::new(session)));
                }
                Err(e) => {
                    debug!(error = %e, "bunker login failed");
                    // Nothing was sent and a retry cannot succeed, and this may be a pasted nsec.
                    if matches!(e, NostrAuthError::InvalidBunkerUri(_)) {
                        empty(uri);
                    }
                    set_error.set(Some(e.to_string()));
                    set_loading.set(false);
                }
            }
        });
    };

    view! {
        <div data-nostr-step="bunker" data-nostr-busy=move || loading.get().then_some("")>
            <p>
                {txt!(t, bunker_intro_before)}
                <code>
                    "bunker://"
                </code>
                {txt!(t, bunker_intro_after)}
            </p>

            <div
                data-nostr-tip=""
            >
                {txt!(t, bunker_tip)}
            </div>

            <Show when=move || matches!(platform.get().os, Os::Android)>
                <div
                    data-nostr-tip=""
                >
                    {txt!(t, amber_tip)}
                </div>
            </Show>

            <input
                type="text"
                placeholder=txt!(t, bunker_placeholder)
                autocomplete="off"
                spellcheck="false"
                data-nostr-input="bunker-uri"
                aria-label=txt!(t, bunker_input_label)
                node_ref=uri
                on:keydown={
                    move |e: web_sys::KeyboardEvent| {
                        if enter_submits(&e.key(), e.is_composing(), e.key_code()) { connect(); }
                    }
                }
            />

            <SubmitButton
                loading=loading.into()
                idle=txt!(t, connect)
                busy=txt!(t, connecting)
                on_click=connect
            />
            <Show when=move || loading.get()>
                <button
                    data-nostr-cancel=""
                    on:click=move |_| {
                        attempt.cancel();
                        set_loading.set(false);
                        focus_after_render("[data-nostr-input=\"bunker-uri\"]");
                    }
                >
                    {txt!(t, cancel)}
                </button>
            </Show>
        </div>
    }
}

#[component]
fn StepPasskey(
    attempt: Attempt,
    on_auth: Callback<AuthResult>,
    set_error: WriteSignal<Option<String>>,
    config: NostrAuthConfig,
) -> impl IntoView {
    let t = text();
    let (sub_step, set_sub_step) = signal(PasskeySubStep::Choose);
    let rp_id = StoredValue::new(config.rp_id);
    let rp_name = StoredValue::new(config.rp_name);
    let created = use_context::<ProviderLink>().map(|link| link.created);

    let (orphan, set_orphan) = signal(false);

    let await_ceremony =
        move |begun: Result<PendingPasskey, NostrAuthError>, creating: bool| match begun {
            Ok(pending) => {
                debug!(creating, "passkey ceremony submitted");
                set_sub_step.set(PasskeySubStep::Loading);
                set_error.set(None);
                set_orphan.set(false);
                attempt.spawn(async move {
                    match pending.finish().await {
                        Ok(session) => {
                            if let Some(created) = created {
                                created.set_value(creating);
                            }
                            on_auth.run(AuthResult::Passkey(session));
                        }
                        Err(e) => {
                            debug!(error = %e, creating, "passkey ceremony failed");
                            set_orphan
                                .set(creating && matches!(e, NostrAuthError::PasskeyNotSupported));
                            set_error.set(Some(e.to_string()));
                            set_sub_step.set(PasskeySubStep::Choose);
                        }
                    }
                });
            }
            Err(e) => {
                debug!(error = %e, creating, "passkey ceremony could not start");
                set_error.set(Some(e.to_string()));
            }
        };

    view! {
        <div
            data-nostr-step="passkey"
            data-nostr-busy=move || (sub_step.get() == PasskeySubStep::Loading).then_some("")
        >
            <Show when=move || orphan.get()>
                <div data-nostr-info="">
                    {txt!(t, passkey_orphan)}
                </div>
            </Show>
            <Status
                text=move || {
                    (sub_step.get() == PasskeySubStep::Loading)
                        .then(|| txt!(t, passkey_waiting))
                }
            />
            <Show when=move || sub_step.get() == PasskeySubStep::Choose fallback=move || view! {
                <span aria-hidden="true" data-nostr-spinner="" />
                <button
                    data-nostr-cancel=""
                    on:click=move |_| {
                        attempt.cancel();
                        set_sub_step.set(PasskeySubStep::Choose);
                        focus_after_render("[data-nostr-step=\"passkey\"] button");
                    }
                >
                    {txt!(t, cancel)}
                </button>
            }>
                <p>
                    {txt!(t, passkey_intro)}
                </p>

                <button
                    on:click=move |_| {
                        let rp = rp_id.with_value(|rp_id| effective_rp_id(rp_id.as_deref()));
                        let begun = rp_name
                            .with_value(|rp_name| PasskeySession::begin_create(&rp, rp_name));
                        await_ceremony(begun, true);
                    }
                >
                    {txt!(t, passkey_create)}
                </button>

                <button
                    on:click=move |_| {
                        let rp = rp_id.with_value(|rp_id| effective_rp_id(rp_id.as_deref()));
                        await_ceremony(PasskeySession::begin_authenticate(&rp, None), false);
                    }
                >
                    {txt!(t, passkey_restore)}
                </button>
            </Show>
        </div>
    }
}

#[component]
fn StepReadOnly(
    on_auth: Callback<AuthResult>,
    set_error: WriteSignal<Option<String>>,
) -> impl IntoView {
    let t = text();
    let input = NodeRef::<Input>::new();

    let submit = move || {
        let val = take_typed(input);
        match val.parse::<ReadOnlyHandle>() {
            Ok(handle) => on_auth.run(AuthResult::ReadOnly(handle)),
            Err(e) => {
                debug!(error = %e, "read-only login rejected");
                set_error.set(Some(e.to_string()));
            }
        }
    };

    view! {
        <div data-nostr-step="readonly">
            <div
                data-nostr-info=""
            >
                {txt!(t, read_only_info)}
            </div>

            <div
                data-nostr-warning=""
            >
                {txt!(t, read_only_warning)}
            </div>

            <input
                type="text"
                placeholder=txt!(t, read_only_placeholder)
                autocomplete="off"
                spellcheck="false"
                data-nostr-input="pubkey"
                aria-label=txt!(t, read_only_input_label)
                node_ref=input
                on:keydown=move |e: web_sys::KeyboardEvent| {
                    if enter_submits(&e.key(), e.is_composing(), e.key_code()) { submit(); }
                }
            />

            <button
                on:click=move |_| submit()
            >
                {txt!(t, read_only_submit)}
            </button>
        </div>
    }
}

// No password can open this value, and until it parses it may be a pasted nsec.
const fn clears_ncryptsec(e: &NostrAuthError) -> bool {
    matches!(e, NostrAuthError::InvalidNcryptsec(_))
}

/// A live region that stays mounted, so a screen reader announces text that appears in it.
#[component]
fn Status(#[prop(into)] text: Signal<Option<String>>) -> impl IntoView {
    view! {
        <p aria-live="polite" data-nostr-status="">
            {move || text.get()}
        </p>
    }
}

#[component]
fn SubmitButton(
    loading: Signal<bool>,
    #[prop(into)] idle: String,
    #[prop(into)] busy: String,
    on_click: impl Fn() + 'static,
) -> impl IntoView {
    view! {
        <button
            aria-busy=move || loading.get().then_some("true")
            on:click=move |_| on_click()
        >
            <Show when=move || loading.get()>
                <span aria-hidden="true" data-nostr-spinner="" />
            </Show>
            {idle}
        </button>
        <Status text=move || loading.get().then(|| busy.clone()) />
    }
}

#[component]
fn PasswordInput(password: NodeRef<Input>, on_submit: impl Fn() + 'static) -> impl IntoView {
    let t = text();
    view! {
        <input
            type="password"
            placeholder=txt!(t, password_placeholder)
            autocomplete="current-password"
            spellcheck="false"
            data-nostr-input="ncryptsec-password"
            aria-label=txt!(t, password_input_label)
            node_ref=password
            on:keydown=move |e: web_sys::KeyboardEvent| {
                if enter_submits(&e.key(), e.is_composing(), e.key_code()) { on_submit(); }
            }
        />
    }
}

/// What both ncryptsec steps share. It owns the loading signal, so build it in the component body.
#[derive(Clone, Copy)]
struct DecryptForm {
    attempt: Attempt,
    on_auth: Callback<AuthResult>,
    set_error: WriteSignal<Option<String>>,
    worker_url: StoredValue<Option<String>>,
    password: NodeRef<Input>,
    loading: ReadSignal<bool>,
    set_loading: WriteSignal<bool>,
    text: Text,
}

impl DecryptForm {
    fn new(
        attempt: Attempt,
        on_auth: Callback<AuthResult>,
        set_error: WriteSignal<Option<String>>,
        config: NostrAuthConfig,
    ) -> Self {
        let (loading, set_loading) = signal(false);
        Self {
            attempt,
            on_auth,
            set_error,
            worker_url: StoredValue::new(config.ncryptsec_worker_url),
            password: NodeRef::new(),
            loading,
            set_loading,
            text: text(),
        }
    }

    /// With `expected`, a key that belongs to someone else is refused. `on_error` runs before the
    /// error is shown.
    fn submit(
        self,
        ncryptsec: impl AsRef<str> + 'static,
        expected: Option<PublicKey>,
        on_error: impl FnOnce(&NostrAuthError) + 'static,
    ) {
        let Self {
            attempt,
            on_auth,
            set_error,
            worker_url,
            password,
            set_loading,
            text,
            ..
        } = self;
        let password = take_typed(password);
        if password.is_empty() {
            set_error.set(Some(txt!(text, password_empty_error)));
            return;
        }
        set_error.set(None);
        set_loading.set(true);
        let url = worker_url.get_value();
        debug!(
            expected_key = expected.is_some(),
            worker_url = url.is_some(),
            "ncryptsec unlock submitted"
        );
        attempt.spawn(async move {
            let opened = RawKeySession::from_ncryptsec_off_thread(
                ncryptsec.as_ref(),
                &password,
                url.as_deref(),
            )
            .await
            .and_then(|session| match expected {
                Some(expected) => check_unlocked(&expected, session),
                None => Ok(session),
            });
            match opened {
                Ok(session) => {
                    set_loading.set(false);
                    on_auth.run(AuthResult::Ncryptsec(session));
                }
                Err(e) => {
                    debug!(error = %e, "ncryptsec unlock failed");
                    on_error(&e);
                    set_error.set(Some(e.to_string()));
                    set_loading.set(false);
                }
            }
        });
    }
}

#[component]
fn StepNcryptsec(
    attempt: Attempt,
    on_auth: Callback<AuthResult>,
    set_error: WriteSignal<Option<String>>,
    config: NostrAuthConfig,
) -> impl IntoView {
    let t = text();
    let ncryptsec = NodeRef::<Input>::new();
    let form = DecryptForm::new(attempt, on_auth, set_error, config);

    let decrypt = move || {
        if form.loading.get_untracked() {
            return;
        }
        let nc = Zeroizing::new(typed(ncryptsec).trim().to_owned());
        if nc.is_empty() {
            set_error.set(Some(txt!(t, ncryptsec_empty_error)));
            return;
        }
        form.submit(nc, None, move |e| {
            if clears_ncryptsec(e) {
                empty(ncryptsec);
            }
        });
    };

    view! {
        <div data-nostr-step="ncryptsec" data-nostr-busy=move || form.loading.get().then_some("")>
            <p>
                {txt!(t, ncryptsec_intro_before)}
                <code>
                    "ncryptsec1..."
                </code>
                {txt!(t, ncryptsec_intro_after)}
            </p>

            <input
                type="text"
                placeholder=txt!(t, ncryptsec_placeholder)
                autocomplete="off"
                spellcheck="false"
                data-nostr-input="ncryptsec"
                aria-label=txt!(t, ncryptsec_input_label)
                node_ref=ncryptsec
            />

            <PasswordInput
                password=form.password
                on_submit=decrypt
            />

            <SubmitButton
                loading=form.loading.into()
                idle=txt!(t, decrypt)
                busy=txt!(t, unlocking)
                on_click=decrypt
            />
        </div>
    }
}

#[component]
fn StepNcryptsecUnlock(
    attempt: Attempt,
    on_auth: Callback<AuthResult>,
    set_error: WriteSignal<Option<String>>,
    set_step: WriteSignal<ModalStep>,
    saved: Signal<Option<PersistedSession>>,
    locked: Signal<Option<LockedSession>>,
    report: Callback<NostrAuthError>,
    format_key: Option<Callback<PublicKey, String>>,
    config: NostrAuthConfig,
) -> impl IntoView {
    let t = text();
    let form = DecryptForm::new(attempt, on_auth, set_error, config);
    let who = move || {
        locked.with(|locked| {
            let locked = locked.as_ref()?;
            Some(format_key.map_or_else(|| locked.npub(), |format| format.run(locked.public_key)))
        })
    };

    let to_full_step = move |message: Option<&str>| {
        attempt.cancel();
        empty(form.password);
        set_step.set(ModalStep::Ncryptsec);
        set_error.set(message.map(str::to_owned));
    };

    let unlock = move || {
        if form.loading.get_untracked() {
            return;
        }
        // Another tab may have logged out or stored someone else since this step opened.
        let target = saved.with_untracked(|saved| {
            let saved = saved.as_ref()?;
            let (public_key, ncryptsec) = ncryptsec_restore_target(saved).ok()?;
            Some((public_key, Arc::<str>::from(ncryptsec)))
        });
        let Some((public_key, ncryptsec)) = target else {
            to_full_step(Some(&txt!(t, saved_key_changed)));
            return;
        };
        let submitted = Arc::clone(&ncryptsec);
        form.submit(ncryptsec, Some(public_key), move |e| {
            if clears_ncryptsec(e) {
                if saved.with_untracked(|saved| {
                    is_stored_ncryptsec(saved.as_ref(), &public_key, &submitted)
                }) {
                    let _ = report.try_run(e.clone());
                    to_full_step(Some(&e.to_string()));
                } else {
                    to_full_step(Some(&txt!(t, saved_key_changed)));
                }
            }
        });
    };

    view! {
        <div data-nostr-step="ncryptsec-unlock" data-nostr-busy=move || form.loading.get().then_some("")>
            <p>
                {move || who().map_or_else(
                    || txt!(t, unlock_prompt_anonymous).into_any(),
                    |npub| view! {
                        {txt!(t, unlock_prompt_before)}
                        <code>{npub}</code>
                        {txt!(t, unlock_prompt_after)}
                    }.into_any(),
                )}
            </p>

            <PasswordInput
                password=form.password
                on_submit=unlock
            />

            <SubmitButton
                loading=form.loading.into()
                idle=txt!(t, unlock)
                busy=txt!(t, unlocking)
                on_click=unlock
            />

            <button
                data-nostr-switch-key=""
                on:click=move |_| to_full_step(None)
            >
                {txt!(t, use_different_key)}
            </button>
        </div>
    }
}

#[cfg(feature = "insecure_nsec_input")]
#[component]
fn StepRawNsecWarn(set_step: WriteSignal<ModalStep>) -> impl IntoView {
    let t = text();
    view! {
        <div data-nostr-step="nsec-warn">
            <div
                role="alert"
                data-nostr-warning=""
            >
                <p>
                    {txt!(t, nsec_warn_heading)}
                </p>
                <ul>
                    <li>{txt!(t, nsec_risk_script)}</li>
                    <li>{txt!(t, nsec_risk_clipboard)}</li>
                    <li>{txt!(t, nsec_risk_alternative)}</li>
                </ul>
            </div>
            <p>
                {txt!(t, nsec_warn_proceed)}
            </p>
            <button
                on:click=move |_| set_step.set(ModalStep::RawNsec)
            >
                {txt!(t, nsec_continue)}
            </button>
        </div>
    }
}

#[cfg(feature = "insecure_nsec_input")]
#[component]
fn StepRawNsec(
    on_auth: Callback<AuthResult>,
    set_error: WriteSignal<Option<String>>,
) -> impl IntoView {
    let t = text();
    let nsec = NodeRef::<Input>::new();

    let import = move || {
        let val = take_typed(nsec);
        match RawKeySession::from_nsec_or_hex(&val) {
            Ok(session) => on_auth.run(AuthResult::RawNsec(session)),
            Err(e) => {
                debug!(error = %e, "secret key import rejected");
                set_error.set(Some(e.to_string()));
            }
        }
    };

    view! {
        <div data-nostr-step="nsec">
            <input
                type="password"
                autocomplete="off"
                spellcheck="false"
                placeholder=txt!(t, nsec_placeholder)
                data-nostr-input="nsec"
                aria-label=txt!(t, nsec_input_label)
                node_ref=nsec
                on:keydown=move |e: web_sys::KeyboardEvent| {
                    if enter_submits(&e.key(), e.is_composing(), e.key_code()) { import(); }
                }
            />
            <button
                on:click=move |_| import()
            >
                {txt!(t, nsec_import)}
            </button>
        </div>
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
mod tests {
    use super::*;
    use crate::storage::tests::first_poll;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    const BUSY_COPY: &str = "Unlocking your key, this can take up to a minute";

    const USER: &str = "82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2";

    fn read_only() -> AuthResult {
        AuthResult::ReadOnly(ReadOnlyHandle {
            public_key: nostr::key::PublicKey::from_hex(USER).unwrap(),
        })
    }

    #[test]
    fn attempt_cancel_before_poll_skips_body() {
        let attempt = Attempt::new();
        let ran = Arc::new(AtomicBool::new(false));
        let captured = Arc::new(());
        let (flag, held) = (Arc::clone(&ran), Arc::clone(&captured));
        let wrapped = attempt.wrap(async move {
            drop(held);
            flag.store(true, Ordering::SeqCst);
        });
        assert!(attempt.cancel());
        assert_eq!(first_poll(wrapped), Some(()));
        assert!(!ran.load(Ordering::SeqCst));
        assert_eq!(Arc::strong_count(&captured), 1);
    }

    #[test]
    fn attempt_runs_uncancelled_body() {
        let attempt = Attempt::new();
        let ran = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&ran);
        let wrapped = attempt.wrap(async move { flag.store(true, Ordering::SeqCst) });
        assert_eq!(first_poll(wrapped), Some(()));
        assert!(ran.load(Ordering::SeqCst));
    }

    #[test]
    fn attempt_cancel_reports_running() {
        let attempt = Attempt::new();
        assert!(!attempt.cancel());
        let unfinished = attempt.wrap(core::future::ready(()));
        assert!(attempt.cancel());
        assert!(!attempt.cancel());
        drop(unfinished);
        let finished = attempt.wrap(core::future::ready(()));
        assert_eq!(first_poll(finished), Some(()));
        assert!(!attempt.cancel());
    }

    #[test]
    fn attempt_cancel_keeps_newer_handle() {
        let attempt = Attempt::new();
        let older = attempt.wrap(core::future::ready(()));
        assert!(attempt.cancel());
        let newer = attempt.wrap(core::future::ready(()));
        assert_eq!(first_poll(older), Some(()));
        assert!(attempt.cancel());
        drop(newer);
    }

    #[test]
    fn deliver_resets_then_forwards() {
        let owner = Owner::new();
        owner.with(|| {
            let (step, set_step) = signal(ModalStep::Bunker);
            let (error, set_error) = signal(Some("old".to_owned()));
            let calls = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&calls);
            let on_auth = Callback::new(move |result: AuthResult| {
                assert_eq!(result.public_key().to_hex(), USER);
                counter.fetch_add(1, Ordering::SeqCst);
            });
            let attempt = Attempt::new();
            let running = attempt.wrap(core::future::ready(()));
            deliver(attempt, set_step, set_error, on_auth, read_only());
            assert_eq!(step.get_untracked(), ModalStep::MethodSelect);
            assert_eq!(error.get_untracked(), None);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(!attempt.cancel());
            drop(running);
        });
    }

    #[test]
    fn unlock_step_only_for_a_locked_ncryptsec() {
        let key = nostr::key::Keys::generate().public_key();
        let locked = |method| LockedSession {
            public_key: key,
            method,
        };
        assert!(unlock_step(None).is_none());
        assert!(unlock_step(Some(&locked(LoginMethod::Passkey))).is_none());
        assert_eq!(
            unlock_step(Some(&locked(LoginMethod::Ncryptsec))),
            Some(ModalStep::NcryptsecUnlock)
        );
    }

    #[test]
    fn escape_action_table() {
        assert_eq!(escape_action(false, 0, true, false), EscapeAction::Close);
        assert_eq!(escape_action(false, 0, true, true), EscapeAction::Close);
        assert_eq!(
            escape_action(false, 0, false, true),
            EscapeAction::DismissPrompt
        );
        assert_eq!(escape_action(false, 0, false, false), EscapeAction::Nothing);
    }

    #[test]
    fn backdrop_closes_only_when_the_press_started_there() {
        assert!(backdrop_closes(true, true));
        assert!(!backdrop_closes(false, true));
        assert!(!backdrop_closes(true, false));
    }

    #[test]
    fn ime_composition_keys_do_nothing() {
        assert_eq!(escape_action(true, 0, true, false), EscapeAction::Nothing);
        assert_eq!(escape_action(true, 0, false, true), EscapeAction::Nothing);
        assert!(enter_submits("Enter", false, 0));
        assert!(!enter_submits("Enter", true, 0));
        assert!(!enter_submits("a", false, 0));
        assert_eq!(
            escape_action(false, 229, true, false),
            EscapeAction::Nothing
        );
        assert!(!enter_submits("Enter", false, 229));
    }

    #[test]
    fn one_escape_dismisses_one_prompt() {
        let mut last = None;
        let first = escape_prompt(&mut last, 5_u32, || Some("a".to_owned()));
        let second = escape_prompt(&mut last, 5_u32, || Some("b".to_owned()));
        assert_eq!(first.as_deref(), Some("a"));
        assert_eq!(second.as_deref(), Some("a"));
        let next = escape_prompt(&mut last, 6_u32, || Some("b".to_owned()));
        assert_eq!(next.as_deref(), Some("b"));
    }

    #[test]
    fn arming_after_the_prompt_unmounts_does_not_panic() {
        let owner = Owner::new();
        let (generation, set_armed, armed) = owner.with(|| {
            let (armed, set_armed) = signal(false);
            (StoredValue::new(1_u32), set_armed, armed)
        });
        owner.with(|| arm_if_current(generation, 1, set_armed));
        assert!(armed.get_untracked());
        drop(owner);
        arm_if_current(generation, 1, set_armed);
    }

    #[test]
    fn approval_link_has_no_href_until_armed() {
        assert_eq!(approval_href(false, "https://s.example/a"), None);
        assert_eq!(
            approval_href(true, "https://s.example/a").as_deref(),
            Some("https://s.example/a")
        );
    }

    #[test]
    fn approval_click_armed_table() {
        assert!(!approval_click_armed(0.0, 499.0));
        assert!(approval_click_armed(0.0, 500.0));
        assert!(!approval_click_armed(f64::INFINITY, 1e12));
    }

    #[test]
    fn has_more_options_table() {
        use LoginMethod::{Bunker, Extension, Ncryptsec, Passkey, ReadOnly};
        assert!(!has_more_options(&[]));
        assert!(!has_more_options(&[Extension, Bunker, Passkey]));
        assert!(has_more_options(&[Extension, ReadOnly]));
        assert!(has_more_options(&[Ncryptsec]));
    }

    #[cfg(feature = "insecure_nsec_input")]
    #[test]
    fn has_more_options_raw_nsec() {
        assert!(has_more_options(&[LoginMethod::RawNsec]));
    }

    #[cfg(all(feature = "ssr", feature = "insecure_nsec_input"))]
    #[test]
    fn raw_nsec_needs_listing_in_allowed_methods() {
        assert!(!LoginMethod::all().contains(&LoginMethod::RawNsec));
        let owner = Owner::new();
        let html = owner.with(|| {
            let (platform, _) = signal(Platform {
                os: Os::Other,
                has_nostr_extension: false,
                supports_webauthn: true,
            });
            let (_, set_step) = signal(ModalStep::MethodSelect);
            view! { <StepMethodSelect platform=platform config=NostrAuthConfig::default() set_step=set_step locked=Signal::stored(None) /> }
                .to_html()
        });
        assert!(!html.contains("Secret Key"), "{html}");
        let mut listed = LoginMethod::all();
        listed.push(LoginMethod::RawNsec);
        assert!(method_list_html(Os::Other, listed).contains("Secret Key"));
    }

    #[cfg(feature = "ssr")]
    fn method_list_html(os: Os, allowed_methods: Vec<LoginMethod>) -> String {
        let owner = Owner::new();
        owner.with(|| {
            let (platform, _) = signal(Platform {
                os,
                has_nostr_extension: false,
                supports_webauthn: true,
            });
            let (_, set_step) = signal(ModalStep::MethodSelect);
            let config = NostrAuthConfig {
                allowed_methods,
                ..NostrAuthConfig::default()
            };
            view! { <StepMethodSelect platform=platform config=config set_step=set_step locked=Signal::stored(None) /> }
                .to_html()
        })
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn all_lists_methods_in_the_order_the_modal_shows_them() {
        let owner = Owner::new();
        let mut reversed = LoginMethod::all();
        reversed.reverse();
        let html = owner.with(|| {
            let (platform, _) = signal(Platform {
                os: Os::Other,
                has_nostr_extension: true,
                supports_webauthn: true,
            });
            let (_, set_step) = signal(ModalStep::MethodSelect);
            let config = NostrAuthConfig {
                allowed_methods: reversed,
                ..NostrAuthConfig::default()
            };
            view! { <StepMethodSelect platform=platform config=config set_step=set_step locked=Signal::stored(None) /> }
                .to_html()
        });
        let positions: Vec<_> = LoginMethod::all()
            .into_iter()
            .map(|m| html.find(&format!("Login with {}", m.name())))
            .collect();
        assert!(positions.iter().all(Option::is_some), "{positions:?}");
        assert!(positions.is_sorted(), "{positions:?}");
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn method_list_divider_html() {
        use LoginMethod::{Bunker, ReadOnly};
        assert!(!method_list_html(Os::Other, vec![Bunker]).contains("data-nostr-divider"));
        assert!(method_list_html(Os::Other, vec![Bunker, ReadOnly]).contains("data-nostr-divider"));
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn method_list_no_amber_on_android() {
        let html = method_list_html(Os::Android, vec![LoginMethod::Bunker]);
        assert!(!html.contains("Login with Amber"));
        assert_eq!(html.matches("Login with Nostr Connect").count(), 1);
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn method_list_apple_subtitle() {
        let html = method_list_html(Os::Apple, vec![LoginMethod::Passkey]);
        assert!(html.contains("Face ID"));
        assert!(!html.contains("iCloud"));
    }

    #[cfg(feature = "ssr")]
    fn in_owner(
        view: impl FnOnce(WriteSignal<Option<String>>, Callback<AuthResult>) -> String,
    ) -> String {
        let owner = Owner::new();
        owner.with(|| {
            let (_, set_error) = signal(None::<String>);
            view(set_error, Callback::new(|_: AuthResult| {}))
        })
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn dialog_is_a_labelled_native_dialog_around_the_panel() {
        let html = in_owner(|_, _| {
            view! {
                <ModalDialog label="Connect to Nostr" labelled_by="t" on_backdrop=|()| {}>
                    "inside"
                </ModalDialog>
            }
            .to_html()
        });
        assert!(html.starts_with("<dialog"), "{html}");
        assert!(html.contains(r#"aria-labelledby="t""#), "{html}");
        assert!(!html.contains("aria-label="), "{html}");
        assert!(html.contains("data-nostr-backdrop"), "{html}");
        assert!(html.contains("data-nostr-modal"), "{html}");
        assert!(!html.contains("aria-modal"), "{html}");
        assert!(html.contains("inside"), "{html}");
    }

    #[cfg(feature = "ssr")]
    fn bunker_html() -> String {
        in_owner(|set_error, on_auth| {
            let (platform, _) = signal(Platform {
                os: Os::Other,
                has_nostr_extension: false,
                supports_webauthn: true,
            });
            view! {
                <StepBunker
                    attempt=Attempt::new()
                    on_auth=on_auth
                    set_error=set_error
                    platform=platform
                    config=NostrAuthConfig::default()
                />
            }
            .to_html()
        })
    }

    #[test]
    fn ncryptsec_field_clears_only_on_invalid() {
        assert!(clears_ncryptsec(&NostrAuthError::InvalidNcryptsec(
            String::new()
        )));
        assert!(!clears_ncryptsec(&NostrAuthError::WrongPassword));
        assert!(!clears_ncryptsec(&NostrAuthError::NcryptsecDecryptAborted));
        let other = nostr::key::Keys::generate().public_key();
        let opened = RawKeySession::for_tests(nostr::key::Keys::generate());
        let Err(mismatch) = check_unlocked(&other, opened) else {
            unreachable!("another key opened");
        };
        assert!(clears_ncryptsec(&mismatch));
    }

    #[cfg(feature = "ssr")]
    fn ncryptsec_html() -> String {
        in_owner(|set_error, on_auth| {
            view! { <StepNcryptsec attempt=Attempt::new() on_auth=on_auth set_error=set_error config=NostrAuthConfig::default() /> }
                .to_html()
        })
    }

    #[cfg(feature = "ssr")]
    const CRYPTSEC: &str = "ncryptsec1qgg9947rlpvqu76pj5ecreduf9jxhselq2nae2kghhvd5g7dgjtcxfqtd67p9m0w57lspw8gsq6yphnm8623nsl8xn9j4jdzz84zm3frztj3z7s35vpzmqf6ksu8r89qk5z2zxfmu5gv8th8wclt0h4p";

    #[cfg(feature = "ssr")]
    fn unlock_html(
        saved: Option<PersistedSession>,
        locked: Option<LockedSession>,
        format_key: Option<Callback<PublicKey, String>>,
    ) -> String {
        in_owner(|set_error, on_auth| {
            let (_, set_step) = signal(ModalStep::NcryptsecUnlock);
            view! {
                <StepNcryptsecUnlock
                    attempt=Attempt::new()
                    on_auth=on_auth
                    set_error=set_error
                    set_step=set_step
                    saved=Signal::stored(saved)
                    locked=Signal::stored(locked)
                    report=Callback::new(|_| {})
                    format_key=format_key
                    config=NostrAuthConfig::default()
                />
            }
            .to_html()
        })
    }

    #[cfg(feature = "ssr")]
    fn locked_ncryptsec() -> LockedSession {
        let saved = saved_ncryptsec();
        LockedSession {
            public_key: *saved.public_key(),
            method: LoginMethod::Ncryptsec,
        }
    }

    #[cfg(feature = "ssr")]
    fn saved_ncryptsec() -> PersistedSession {
        let auth = AuthResult::Ncryptsec(RawKeySession::from_ncryptsec(CRYPTSEC, "nostr").unwrap());
        auth.to_persisted_session().unwrap()
    }

    #[cfg(feature = "ssr")]
    fn read_only_html() -> String {
        in_owner(|set_error, on_auth| {
            view! { <StepReadOnly on_auth=on_auth set_error=set_error /> }.to_html()
        })
    }

    #[cfg(feature = "ssr")]
    fn assert_inputs_autocomplete(html: &str, autocomplete: &[&str]) {
        let tags: Vec<&str> = html
            .split("<input")
            .skip(1)
            .filter_map(|rest| rest.split('>').next())
            .collect();
        assert_eq!(tags.len(), autocomplete.len(), "{html}");
        for (tag, want) in tags.into_iter().zip(autocomplete) {
            assert!(tag.contains(&format!(r#"autocomplete="{want}""#)), "{tag}");
            assert!(tag.contains(r#"spellcheck="false""#), "{tag}");
            assert!(!tag.contains("onpaste"), "{tag}");
            if *want == "current-password" {
                assert!(tag.contains(r#"type="password""#), "{tag}");
            }
        }
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn secret_inputs_opt_out_of_autofill() {
        assert_inputs_autocomplete(&bunker_html(), &["off"]);
        assert_inputs_autocomplete(&ncryptsec_html(), &["off", "current-password"]);
        assert_inputs_autocomplete(
            &unlock_html(Some(saved_ncryptsec()), Some(locked_ncryptsec()), None),
            &["current-password"],
        );
        assert_inputs_autocomplete(&read_only_html(), &["off"]);
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn unlock_step_html() {
        let saved = saved_ncryptsec();
        let npub = locked_ncryptsec().npub();
        let html = unlock_html(Some(saved), Some(locked_ncryptsec()), None);
        assert!(
            html.contains(r#"data-nostr-step="ncryptsec-unlock""#),
            "{html}"
        );
        assert!(html.contains(&npub), "{html}");
        assert!(html.contains("Unlock"), "{html}");
        assert!(html.contains("Use a different key"), "{html}");
        assert!(!html.contains("data-nostr-busy"), "{html}");
        assert!(!html.contains(CRYPTSEC), "{html}");
        let gone = unlock_html(Some(saved_ncryptsec()), None, None);
        assert!(
            gone.contains("Enter the password for your saved key."),
            "{gone}"
        );
        assert!(!gone.contains("<code"), "{gone}");
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn host_strings_replace_every_step_wording() {
        let strings = NostrAuthStrings {
            login_with: "Sign in via {method}".into(),
            method_bunker: "Signer app".into(),
            unlock: "Open".into(),
            cancel: "Stop".into(),
            unlocking: "Working".into(),
            ..NostrAuthStrings::default()
        };
        let render = |view: &dyn Fn() -> String| {
            Owner::new().with(|| {
                provide_context(Text(StoredValue::new(strings.clone())));
                view()
            })
        };
        let list = render(&|| {
            let (platform, _) = signal(Platform::server_default());
            let (_, set_step) = signal(ModalStep::MethodSelect);
            view! {
                <StepMethodSelect
                    platform=platform
                    config=NostrAuthConfig::default()
                    set_step=set_step
                    locked=Signal::stored(None)
                />
            }
            .to_html()
        });
        assert!(list.contains("Sign in via Signer app"), "{list}");
        assert!(!list.contains("Login with"), "{list}");
        let unlock = render(&|| {
            view! {
                <StepNcryptsecUnlock
                    attempt=Attempt::new()
                    on_auth=Callback::new(|_: AuthResult| {})
                    set_error=signal(None::<String>).1
                    set_step=signal(ModalStep::NcryptsecUnlock).1
                    saved=Signal::stored(Some(saved_ncryptsec()))
                    locked=Signal::stored(Some(locked_ncryptsec()))
                    report=Callback::new(|_| {})
                    format_key=None
                    config=NostrAuthConfig::default()
                />
            }
            .to_html()
        });
        assert!(unlock.contains("Open</button>"), "{unlock}");
        assert!(!unlock.contains("Unlock<"), "{unlock}");
    }

    #[test]
    fn default_strings_are_the_shipped_english() {
        let t = NostrAuthStrings::default();
        assert_eq!(t.title_method_select, "Connect to Nostr");
        assert_eq!(t.cancel, "Cancel");
        assert_eq!(t.unlocking, BUSY_COPY);
        assert_eq!(NostrAuthConfig::default().strings, t);
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn unlock_step_shows_the_formatted_key() {
        let shown = unlock_html(
            Some(saved_ncryptsec()),
            Some(locked_ncryptsec()),
            Some(Callback::new(|_: PublicKey| "Alice".to_owned())),
        );
        assert!(shown.contains("Alice"), "{shown}");
        assert!(!shown.contains(&locked_ncryptsec().npub()), "{shown}");
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn submit_button_busy_html() {
        let render = |loading: bool| {
            Owner::new().with(|| {
                view! { <SubmitButton loading=Signal::stored(loading) idle="Go" busy=BUSY_COPY on_click=|| {} /> }
                    .to_html()
            })
        };
        let busy = render(true);
        assert!(busy.contains(r#"aria-busy="true""#), "{busy}");
        assert!(!busy.contains("disabled"), "{busy}");
        assert!(busy.contains("data-nostr-spinner"), "{busy}");
        assert!(busy.contains("Go</button>"), "{busy}");
        assert!(
            busy.contains(&format!(r#"data-nostr-status="">{BUSY_COPY}</p>"#)),
            "{busy}"
        );
        let idle = render(false);
        assert!(idle.contains("Go") && !idle.contains("aria-busy"), "{idle}");
        assert!(
            idle.contains(r#"aria-live="polite""#) && idle.contains("data-nostr-status"),
            "{idle}"
        );
        assert!(
            !idle.contains("data-nostr-spinner") && !idle.contains(BUSY_COPY),
            "{idle}"
        );
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn steps_expose_busy_only_while_waiting() {
        assert!(!ncryptsec_html().contains("data-nostr-busy"));
        assert!(!bunker_html().contains("data-nostr-busy"));
        let waiting = Owner::new().with(|| {
            let (_, set_error) = signal(None::<String>);
            view! {
                <StepExtension
                    attempt=Attempt::new()
                    on_auth=Callback::new(|_: AuthResult| {})
                    set_error=set_error
                    on_back=Callback::new(|(): ()| {})
                />
            }
            .to_html()
        });
        assert!(!waiting.contains("data-nostr-busy"), "{waiting}");
        assert!(waiting.contains("data-nostr-status"), "{waiting}");
        assert!(!bunker_html().contains("data-nostr-cancel"));
    }

    #[cfg(all(feature = "ssr", feature = "insecure_nsec_input"))]
    #[test]
    fn nsec_input_opts_out_of_autofill() {
        let html = in_owner(|set_error, on_auth| {
            view! { <StepRawNsec on_auth=on_auth set_error=set_error /> }.to_html()
        });
        assert_inputs_autocomplete(&html, &["off"]);
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn readonly_step_warns_against_secret_keys() {
        let html = read_only_html();
        assert!(html.contains("data-nostr-warning"), "{html}");
        assert!(
            html.contains(
                "Never paste a secret key here. Only a public key belongs in this field. Anything rejected is cleared from this field."
            ),
            "{html}"
        );
        assert!(!html.contains("About half"), "{html}");
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn bunker_step_warns_about_one_time_secret() {
        let html = bunker_html();
        assert!(html.contains("data-nostr-tip"), "{html}");
        assert!(
            html.contains(
                "A bunker URI can hold a one-time secret, so keep it off shared screens. If a retry fails, the secret may be used up: get a new URI from your signer."
            ),
            "{html}"
        );
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn ncryptsec_step_says_rejected_values_clear() {
        let html = ncryptsec_html();
        assert!(
            html.contains("A value no password can open is cleared from this field."),
            "{html}"
        );
    }

    #[test]
    fn deliver_survives_disposed_callback() {
        let owner = Owner::new();
        owner.with(|| {
            let (_, set_step) = signal(ModalStep::Bunker);
            let (_, set_error) = signal(None::<String>);
            let callback_owner = Owner::new();
            let on_auth = callback_owner.with(|| Callback::new(|_: AuthResult| {}));
            callback_owner.cleanup();
            deliver(Attempt::new(), set_step, set_error, on_auth, read_only());
        });
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod wasm_tests {
    use super::*;
    use crate::signers::memory_probe::{matches, sentinel};
    use wasm_bindgen_test::wasm_bindgen_test;

    #[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
    #[wasm_bindgen_test]
    fn distinct_keydown_events_each_dismiss_one_prompt() {
        use wasm_bindgen::JsCast as _;
        let keydown = || -> web_sys::KeyboardEvent {
            js_sys::eval("new Event('keydown')")
                .unwrap()
                .unchecked_into()
        };
        let (a, b) = (keydown(), keydown());
        let mut last = None;
        let first = escape_prompt(&mut last, a.clone(), || Some("a".to_owned()));
        let again = escape_prompt(&mut last, a, || Some("b".to_owned()));
        let second = escape_prompt(&mut last, b, || Some("b".to_owned()));
        assert_eq!(first.as_deref(), Some("a"));
        assert_eq!(again.as_deref(), Some("a"));
        assert_eq!(second.as_deref(), Some("b"));
    }

    #[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
    #[wasm_bindgen_test]
    fn take_value_empties_the_field_and_wipes_on_drop() {
        use wasm_bindgen::JsCast as _;
        let secret = sentinel();
        let field: web_sys::HtmlInputElement =
            js_sys::eval("({ value: '' })").unwrap().unchecked_into();
        field.set_value(&secret);
        let expected = secret.into_bytes();
        let taken = take_value(&field);
        let addr = taken.as_ptr().addr();
        assert_eq!(matches(addr, &expected), expected.len());
        assert_eq!(field.value(), "");
        drop(taken);
        assert!(matches(addr, &expected) <= 4);
    }

    #[wasm_bindgen_test]
    fn dropped_string_keeps_bytes_control() {
        let value = core::hint::black_box(sentinel());
        let expected = value.clone().into_bytes();
        let addr = value.as_ptr().addr();
        assert_eq!(matches(addr, &expected), expected.len());
        drop(core::hint::black_box(value));
        assert!(matches(addr, &expected) >= 48);
    }
}
