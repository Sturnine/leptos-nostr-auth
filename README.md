# leptos-nostr-auth

A headless Nostr login modal for [Leptos](https://leptos.dev) 0.8. It ships the markup and
`data-nostr-*` styling hooks, with no CSS.

| Method | Shown when (and listed in `allowed_methods`) | Signs | Restored on reload |
|---|---|---|---|
| Browser Extension (NIP-07) | `window.nostr` exists, checked each time the modal opens | Yes | Yes, asks the extension for its key again |
| Nostr Connect / bunker (NIP-46) | Always. Paste a `bunker://` URI; `nostrconnect://` is not supported | Yes | Yes, through the stored relays |
| Passkey (WebAuthn PRF) | WebAuthn exists and PRF is not reported unsupported. Listed first on macOS and iOS | Yes | Yes, from the next login click only |
| Read-only (npub) | Always | No | Yes |
| Encrypted key (NIP-49 `ncryptsec`) | Always | Yes | Asks for the password only, from the next `show_login` |
| Raw `nsec` paste | Only with the `insecure_nsec_input` feature and `LoginMethod::RawNsec` in `allowed_methods` | Yes | No |

## Install

Rust 1.89 or later. Enable one render mode:

| Feature | Use for |
|---|---|
| `csr` | Client-side apps (Trunk) |
| `hydrate` | The browser build of an SSR app |
| `ssr` | The server build of an SSR app. Every browser call returns an error there, and restore runs only in the browser after hydration |
| `insecure_nsec_input` | Optional raw `nsec`/hex key paste. See [Raw nsec paste](#raw-nsec-paste) |
| `tracing` | Emits `tracing` events for each auth step. See [Debugging](#debugging) |

```toml
[dependencies]
leptos = { version = "0.8", features = ["csr"] }
leptos-nostr-auth = { version = "0.3", features = ["csr"] }
js-sys = "0.3" # only for the timestamp in the signing example
```

For cargo-leptos, forward the features from your app's own:

```toml
[features]
hydrate = ["leptos-nostr-auth/hydrate"] # plus leptos/hydrate etc.
ssr = ["leptos-nostr-auth/ssr"]         # plus leptos/ssr etc.
```

## Quick start

```rust,no_run
use leptos::prelude::*;
use leptos_nostr_auth::{AuthResult, NostrAuthProvider, use_nostr_auth};

fn main() {
    leptos::mount::mount_to_body(|| view! { <NostrAuthProvider><Home /></NostrAuthProvider> });
}

#[component]
fn Home() -> impl IntoView {
    let auth = use_nostr_auth();
    view! {
        // Beside the login button, never instead of it: a restore can take a while
        <Show when=move || auth.is_restoring.get()>
            <p aria-live="polite">"Restoring session…"</p>
        </Show>
        <Show
            when=move || auth.is_authenticated.get()
            fallback=move || view! {
                <button on:click=move |_| auth.show_login.run(())>"Log in with Nostr"</button>
                // A kept session needs a way out, and may be one the user can unlock
                <Show when=move || auth.has_saved_session.get()>
                    {move || auth.locked_session.get().map(|locked| {
                        let who = locked.npub();
                        view! {
                            <button on:click=move |_| auth.show_login.run(())>{format!("Unlock {who}")}</button>
                        }
                    })}
                    <p>{move || auth.restore_error.get().map(|e| format!("Not restored: {e}"))}</p>
                    <button on:click=move |_| auth.forget_saved_session.run(())>"Forget saved session"</button>
                </Show>
            }
        >
            <p>"Logged in as " {move || auth.npub.get()}</p>
            <p>"via " {move || auth.auth.with(|a| a.as_ref().map_or("", AuthResult::method_name))}</p>
            <button on:click=move |_| auth.logout.run(())>"Log out"</button>
        </Show>
    }
}
```

`NostrAuthProvider` mounts the modal, restores a saved session and provides `NostrAuthContext`
(`use_nostr_auth()`, which panics outside the provider, or `try_use_nostr_auth()`):

| Field | Meaning |
|---|---|
| `auth` | `Signal<Option<AuthResult>>`, the session. Read it with `.with`: `.get()` clones it, key included |
| `public_key`, `npub` | The logged-in key, typed and as an `npub` string |
| `is_authenticated` | A session is present. Not proof of identity, see [Security limits](#security-limits) |
| `is_restoring` | A saved session is being restored |
| `has_saved_session` | localStorage holds a session, restored or not |
| `locked_session` | A saved passkey or ncryptsec that `show_login` unlocks, with its key and method. `None` if its stored value can never open (see `restore_error`) |
| `restore_error` | Why the saved session did not restore. Untrusted display text |
| `show_login` | Opens the modal, or restores a saved passkey. With a saved ncryptsec it opens a password-only unlock step. Call it from a click handler |
| `logout` | Logs out, deletes the saved session, closes the modal and ends a bunker session for good |
| `forget_saved_session` | Deletes only the saved session: no logout, and the modal is untouched. For a "Forget saved session" button that must not end the current login |
| `retry_restore` | Tries the saved session again now, for a "Retry" beside `restore_error`. Does nothing while logged in or restoring. A saved passkey or ncryptsec still waits for `show_login` |
| `is_unlocking` | `true` while `unlock` decrypts |
| `created_identity` | `true` when the last login was a passkey made by "Create new Nostr identity", not a restore. Offer first-run steps, such as a profile or a key backup, when it turns `true` |
| `login` | `Callback<AuthResult>`: installs a session you built with the public signer types, saves it and closes the modal, as a login in the modal does. See [Your own login UI](#your-own-login-ui) |

The full contracts are on [docs.rs](https://docs.rs/leptos-nostr-auth).

## Your own login UI

An app with its own dialog or design system can skip the modal. Build the session with a signer
type, such as `PasskeySession::create`, and hand it to `login`:

```rust,no_run
use leptos::{prelude::*, task::spawn_local};
use leptos_nostr_auth::{AuthResult, PasskeySession, use_nostr_auth};

#[component]
fn MyLogin() -> impl IntoView {
    let auth = use_nostr_auth();
    view! {
        <button on:click=move |_| {
            spawn_local(async move {
                if let Ok(session) = PasskeySession::authenticate("example.com", None).await {
                    auth.login.run(AuthResult::Passkey(session));
                }
            });
        }>"Sign in"</button>
    }
}
```

To unlock a saved ncryptsec from your own form, call `auth.unlock(&password).await` while
`locked_session` is `Some`. It returns `Result<(), NostrAuthError>` and signs in on success. A
`WrongPassword` keeps the saved session, so the user can try again, and `is_unlocking` is true
while it decrypts. A logout, a login or `forget_saved_session` during the decrypt ends it with
`UnlockCancelled`.

`login` ends a restore in flight, saves the session by the same rules as the modal (see
[Session restore](#session-restore)) and replaces the previous session.

## Using the session

`AuthResult` implements `nostr`'s `AsyncSignEvent`, `AsyncGetPublicKey` and `AsyncNip44`, so it
works with `finalize_async` and the NIP-17/NIP-59 helpers. The crate re-exports `nostr` 0.45 as
`leptos_nostr_auth::nostr`.

```rust,no_run
use leptos::{prelude::*, task::spawn_local};
use leptos_nostr_auth::nostr::event::{FinalizeEventAsync, Kind, UnsignedEvent};
use leptos_nostr_auth::nostr::types::Timestamp;
use leptos_nostr_auth::{AuthResult, use_nostr_auth};

#[component]
fn PostButton() -> impl IntoView {
    let auth = use_nostr_auth();
    let post = move |_| {
        let Some(session) = auth.auth.get_untracked().filter(AuthResult::can_sign) else {
            return;
        };
        spawn_local(async move {
            let now = Timestamp::from_secs((js_sys::Date::now() / 1000.0) as u64);
            let unsigned = UnsignedEvent::new(session.public_key(), now, Kind::TextNote, [], "Hello");
            match unsigned.finalize_async(&session).await {
                Ok(event) => { /* publish `event` */ }
                Err(e) => leptos::logging::warn!("{e}"),
            }
        });
    };
    view! { <button on:click=post>"Post"</button> }
}
```

- `sign_event(&json)` is the same with JSON in and out. The request needs `kind`, `tags`, `content`
  and `created_at`. A missing `pubkey` is filled in, and a different one is refused.
- Events from an extension or bunker are verified. Another key is `SignerKeyMismatch`, usually an
  account switch in the extension, reported after its own signing prompt. The session stays logged
  in, so switching back makes it work again. Any other altered or invalid event is `SigningFailed`.
- `nip44_encrypt(&peer, text)` and `nip44_decrypt(&peer, ciphertext)` work on every method except
  read-only (`EncryptionUnavailable`). Limit the size of untrusted ciphertext: one near NIP-44's
  maximum can need gigabytes of memory to decrypt.
- Errors are `NostrAuthError`. Match the variant, not the text. Through `finalize_async` the
  original error is the source of `nostr::error::Error`. With `core::error::Error` in scope:
  `err.source().and_then(|s| s.downcast_ref::<NostrAuthError>())`.
- `BunkerRelayRefused { reason }` has a fixed message. `reason` is the relay's own text, untrusted:
  show it only as labelled detail.
- `BunkerSessionClosed` means logout or a new login ended that session. Retrying cannot succeed,
  so read the current one from `auth` again rather than keeping a session across logins.

On `wasm32-unknown-unknown`, `UnsignedEvent::new` needs nothing more. `EventBuilder`, and every
`nostr` helper that builds through it (NIP-98 `HttpData::to_authorization`, gift-wrap builders),
calls `Timestamp::now`, which needs a time provider in your binary. Without one, rustc 1.99 fails
at link time (`a time provider is required`), and `custom_created_at` does not avoid it. Other
toolchains may link and trap at runtime. Add `universal-time = "0.3"` and `js-sys`, then:

```rust,ignore
use core::time::Duration;
use universal_time::{Instant, MonotonicClock, SystemTime, WallClock, define_time_provider};

struct BrowserClock;
impl WallClock for BrowserClock {
    fn system_time(&self) -> SystemTime {
        SystemTime::from_unix_duration(Duration::from_millis(js_sys::Date::now() as u64))
    }
}
impl MonotonicClock for BrowserClock {
    fn instant(&self) -> Instant {
        Instant::from_ticks(Duration::from_millis(js_sys::Date::now() as u64))
    }
}
define_time_provider!(BrowserClock);
```

## Configuration

```rust
# use leptos::prelude::*;
use leptos_nostr_auth::{NostrAuthConfig, NostrAuthProvider};

# #[component] fn App() -> impl IntoView {
let config = NostrAuthConfig { rp_name: "My App".to_owned(), ..Default::default() };
view! { <NostrAuthProvider config=config>"…"</NostrAuthProvider> }
# }
```

The defaults suit most apps.

| Field | Default | Notes |
|---|---|---|
| `persist_session` | `true` | With `false` nothing is saved or restored, and other tabs are ignored. `logout` still deletes a saved session |
| `storage_key` | `"leptos_nostr_auth_session"` | localStorage key |
| `allowed_methods` | `LoginMethod::all()` | Methods shown; the modal fixes their order. `all()` never includes `RawNsec`. A saved session of a removed method is kept but not restored (`RestoreMethodNotAllowed`) |
| `close_on_backdrop_click`, `close_on_escape` | `true` | |
| `bunker_timeout_secs` | `30` | Per relay and per step, not per call. A restore asks all relays at once: opening takes up to this long, then the signer gets as long again to answer |
| `rp_id` | `None`: the page's hostname, or `localhost` | Leave it unset. See [Passkeys](#passkeys) |
| `rp_name` | `"Nostr App"` | Shown in the passkey prompt |
| `ncryptsec_worker_url` | `None` | Worker script for `ncryptsec` decryption. See [Decrypting `ncryptsec` off the main thread](#decrypting-ncryptsec-off-the-main-thread) |
| `bunker_perms` | `"sign_event,get_public_key,nip44_encrypt,nip44_decrypt"` | NIP-46 permissions asked of the signer when pairing. Drop the two `nip44_*` entries if you never call NIP-44, so a stolen pairing key cannot decrypt. `BunkerSession::connect_with_perms` takes the same list |
| `strings` | `NostrAuthStrings::default()` | The modal's wording, in English. See [Wording](#wording) |

`NostrAuthModal` also works without the provider. You own `open`, and it returns to its method
list after a login:

```rust,no_run
# use leptos::prelude::*;
use leptos_nostr_auth::{AuthResult, NostrAuthModal};

# #[component] fn App() -> impl IntoView {
let (open, set_open) = signal(false);
view! {
    <button on:click=move |_| set_open.set(true)>"Log in"</button>
    <NostrAuthModal
        open=open
        on_auth=move |result: AuthResult| {
            let _key = result.public_key();
            set_open.set(false);
        }
        on_close=move |()| set_open.set(false)
    />
}
# }
```

Closing the modal (close button, Escape, backdrop, Back, `open` going false, unmount) cancels a
login in it. A late result never reaches `on_auth`.

### Wording

`NostrAuthStrings` holds every visible string: titles, method names and subtitles, step sentences,
tips, placeholders, accessible labels, button labels, the busy text and the messages the modal
writes itself. Replace any of them, for plain words or another language:

```rust
use leptos_nostr_auth::{NostrAuthConfig, NostrAuthStrings};

let config = NostrAuthConfig {
    strings: NostrAuthStrings {
        method_bunker: "Signer app".to_owned(),
        subtitle_bunker: "Paste the link from your signer app".to_owned(),
        login_with: "Sign in with {method}".to_owned(),
        ..Default::default()
    },
    ..Default::default()
};
```

`login_with` takes `{method}`. A sentence that wraps a `<code>` is split in two (`bunker_intro_before`
and `bunker_intro_after`), so a language that puts the word elsewhere can move the text between
them. Errors that come from `NostrAuthError` keep their own text. Match the error to word it
yourself.

## Passkeys

The key is derived from the passkey: the WebAuthn PRF output for the fixed salt `"nostr-key-v1"`,
hashed with SHA-256. Only the credential id is saved. Any authenticator with PRF can be used:
platform, security key or another device.

- **No backup.** Losing the passkey loses the identity. A synced passkey gives the same key on
  every device. Any software using the same salt and RP ID derives the same key.
- **Keep the default `rp_id`.** Every origin allowed to use the RP ID can derive the key after one
  normal prompt. A parent domain such as `myapp.com` therefore gives the key to every host under
  it. Set one only if you control and trust all of them. The RP ID must be the host or a
  registrable suffix of it.
- **Changing `rp_id` strands existing passkeys.** Credentials made under the old value, including
  the hostname default, stop working. Changing it back recovers them.
- **Restoring takes a click.** A saved passkey never prompts on page load. `show_login` prompts
  instead, but only after the user has interacted with the page, and only in browsers that
  report user activation. Otherwise it opens the modal. Call it directly from a click handler:
  the crate does not check for a gesture, so a call from a timer or Effect can prompt where the
  browser allows it. A failed or cancelled prompt keeps the session and opens the modal.
- In development open `http://localhost`, not `127.0.0.1`. WebAuthn refuses an IP address as an
  RP ID (`SecurityError`).

## Bunkers (NIP-46)

- A `bunker://` URI may list up to five relays, which must be `wss://`. `ws://` is accepted only on
  localhost, and for a `.onion` or `.i2p` relay when the page itself is served from the same
  overlay (a saved one is refused again on a clearnet origin). A URI's one-time secret may be spent
  after a failed or cancelled try, so a retry can need a new URI.
- A signer that asks for approval with an `auth_url` gets a link in the modal (never a popup). It
  shows even while the modal is closed. Mount exactly one modal (the provider already has one):
  each mounted modal shows the same link. With none mounted the request fails at its timeout with
  `BunkerAuthRequired`. With a link, a request
  waits an extra 300 s. The longest call bounds are on `bunker_timeout_secs` on docs.rs.
- A bunker request over 65,535 bytes, or one whose answer would be (a `sign_event` within 1 KiB of
  that), fails at once and is not sent, and so does a `nip44_encrypt` or `nip44_decrypt` of a
  message over 40,960 bytes: longer NIP-44 messages need its extended length prefix, which older
  signers cannot read. A dismissed approval link ends its wait at the deadline with
  `BunkerAuthRequired`.
- The first NIP-44 call on a session that has not signed yet first asks the signer to sign an
  unpublished check event. Some signers ask the user to approve it.
- A saved bunker session keeps its pairing key (not the Nostr key) in localStorage, in clear. It
  is a live credential: anyone who reads it can use the signer from anywhere until the client is
  revoked in the signer app. `logout` deletes it but does not revoke it.

## Decrypting `ncryptsec` off the main thread

Without a worker, scrypt runs on the main thread. The page freezes for the whole decrypt, and wasm
memory grows for good (64 MiB at `log_n = 16`, 256 MiB at 18). In a worker the page keeps painting,
and the memory is freed when the worker is terminated after each decrypt.

```rust
# use leptos_nostr_auth::NostrAuthConfig;
let config = NostrAuthConfig {
    ncryptsec_worker_url: Some("/nostr-auth-worker_loader.js".to_owned()),
    ..Default::default()
};
```

`ncryptsec_worker_url` defaults to `None`: the app then decrypts on the main thread exactly as
before. Nothing is tried by default. The URL needs:

- An absolute same-origin path, including any public URL prefix.
- Module workers: Chrome 80, Safari 15, Firefox 114 or later. In older browsers `ncryptsec` cannot
  be decrypted once the URL is set.
- CSP: `script-src 'self'` covers a same-origin worker. A page CSP that sets `worker-src` or
  `child-src` explicitly must include `'self'` there. A CSP sent on the worker script's own
  response must allow what the page needs to load its wasm: `'wasm-unsafe-eval'`, plus
  `connect-src` or `default-src` `'self'`.

The worker script depends on your build tool.

### Trunk

Add a bin that runs the worker. Cargo finds `src/bin/*.rs` unless `autobins = false`:

```rust,no_run
// src/bin/nostr-auth-worker.rs
fn main() {
    leptos_nostr_auth::run_ncryptsec_worker();
}
```

Add both links to `index.html`. With two bins in the package, the app link needs `data-bin` too:

```html
<link data-trunk rel="rust" data-bin="my-app" />
<link data-trunk rel="rust" data-bin="nostr-auth-worker" data-type="worker" data-bindgen-target="web" data-loader-shim />
```

Trunk emits three files: `nostr-auth-worker_loader.js` (about 55 bytes), `nostr-auth-worker.js`
(glue, about 23 KB) and `nostr-auth-worker_bg.wasm` (about 283 KB, about 170 KB gzipped, with the
[release profile](#release-profile)). The URL is `/nostr-auth-worker_loader.js`.

**Serve the three `nostr-auth-worker*` files with `Cache-Control: no-cache`.** Trunk does not
content-hash worker files, so their names stay the same across deploys and a browser could keep
stale copies. Glue and wasm from different builds fail to load: the user waits out the 60 s
timeout, then gets an error. An old protocol fails the version check. `no-cache` makes the
browser revalidate on each load, a cheap 304 when nothing changed.

### cargo-leptos

cargo-leptos has no worker support. A 3-line module in `public/nostr-auth-worker.js` loads the
app's own hydrate bundle and calls the crate's export. The URL is `/nostr-auth-worker.js`:

```js
import init, { leptosNostrAuthNcryptsecWorker } from "/pkg/my-app.js";
await init({ module_or_path: "/pkg/my-app.wasm" });
leptosNostrAuthNcryptsecWorker();
```

cargo-leptos names the wasm `<output-name>.wasm`, not wasm-bindgen's default `<name>_bg.wasm`. A
bare `init()` 404s, fires no worker event, and every decrypt waits out the 60 s timeout and
then fails. The paths sit under `site-pkg-dir` (default `pkg`), and `my-app` is the cargo-leptos
output name (default: the project `name`).

It needs these in `Cargo.toml` (or `[[workspace.metadata.leptos]]`). Leave `LEPTOS_HASH_FILES`
unset, because it overrides the setting:

```toml
[package.metadata.leptos]
assets-dir = "public"
hash-files = false
```

Each decrypt fetches the whole app wasm (usually from cache) and compiles it again in the worker.
That starts slower and uses more memory than Trunk's small worker. `init()` runs no app code unless
your crate or a dependency defines `#[wasm_bindgen(start)]`: Leptos' `hydrate()` is called by the
page's inline script.

Unhashed `/pkg` files need the same `Cache-Control: no-cache` treatment: `/pkg/*` and
`/nostr-auth-worker.js`.

### `NcryptsecWorkerFailed`

With a URL configured, `ncryptsec` is never decrypted on the main thread. A worker that does not
start ends the attempt before the password is sent, and the modal shows "Couldn't start the decrypt
worker. Retry" and keeps the `ncryptsec` field. The causes:

- the `Worker` constructor throws (an unsupported browser, or a bad or cross-origin URL);
- an `error` event before the worker is ready (a 404, or a syntax error);
- no ready message within 60 s. A wasm load failure inside a worker fires no event, so this case
  costs the user 60 s;
- a protocol version mismatch (a stale cached worker; see `Cache-Control` above).

### `NcryptsecDecryptAborted`

This happens only with `ncryptsec_worker_url` set, when the worker died after the request was sent
(an `error` event mid-decrypt, usually out of memory at `log_n` 17 to 18) or sent a malformed
reply.

There is no main-thread retry: the same allocation on the main thread would abort the whole app,
and would grow the page's memory for good. The modal shows "Decrypting stopped before it finished,
most likely for lack of memory. Close other tabs and try again, or use another login method." and
keeps the `ncryptsec` field. Users can close tabs and retry, or use another method. Key owners can
re-encrypt with a lower `log_n`. Match the variant, not the text.

Closing the modal, Back, logout or unmount terminates the worker, which stops scrypt and frees its
memory.

## Session restore

A successful login is saved to localStorage, except raw `nsec` logins. A decrypted key is never
saved. The provider restores a saved session on load. A passkey and an encrypted key wait for the
next `show_login`: the passkey for one tap, the encrypted key for its password.

What is saved per method, besides the public key:

| Method | Saved |
|---|---|
| Extension | Nothing more. It is asked for its key again |
| Bunker | The secret-stripped `bunker://` URI and the NIP-46 pairing key |
| Passkey | The credential ID |
| Read-only | Nothing more |
| Encrypted key | The `ncryptsec1...` string. It is useless without the password, which is never saved |
| Raw `nsec` | Nothing: not saved at all |

- **A failed restore keeps the session.** The user is logged out, `restore_error` says why, and
  restore is tried again on the next load. Only `logout`, `forget_saved_session` or a login as a
  different identity removes it. So show a "forget saved session" button when `has_saved_session` is true and
  `is_authenticated` is false, as in the quick start.
- **Offer "Unlock" when `locked_session` is `Some`.** Call `show_login` from it, as in the quick
  start, and keep "Forget saved session" beside it in every case. A saved ncryptsec otherwise
  leaves a logged-out page after every reload. A wrong password keeps it. A stored value no
  password can open is reported in `restore_error` at load, and `locked_session` reads `None`. A
  key that does not match its ncryptsec only shows when the unlock decrypts it: then
  `restore_error` says why, the modal moves to the full ncryptsec step, and `locked_session` stays
  `Some`. A login or a logout removes it.
- **Never hide the login button behind `is_restoring`.** A bunker restore asks every relay at
  once: opening takes up to `bunker_timeout_secs`, then the signer gets as long again to answer,
  or minutes when it asks for approval. An extension restore gives up after 30 s with
  `ExtensionTimeout`, or with `ExtensionNotFound` if `window.nostr` never appears. A login or
  logout ends it at once. It is false on the first hydrated render.
- An extension that asks permission on every call prompts on every load until the user forgets
  the session.
- **A login replaces the saved session, even for the same key.** Someone with a saved extension
  session who logs in once with their ncryptsec is asked for the password on every reload until
  they log in with the extension again.
- Removing the saved session in one tab logs out the others.

The full rules, per case and across tabs, are on `NostrAuthProvider` on docs.rs.

## Styling

Every element has a `data-nostr-*` attribute:

```css
[data-nostr-backdrop]        { /* the <dialog>: size it to the viewport, see below */ }
[data-nostr-modal]           { /* dialog box */ }
[data-nostr-modal-header]    { /* header row */ }
[data-nostr-modal-title]     { /* "Connect to Nostr" */ }
[data-nostr-modal-body]      { /* content */ }
[data-nostr-methods]         { /* method list */ }
[data-nostr-method]          { /* method button */ }
[data-nostr-method-icon]     { /* its icon */ }
[data-nostr-method-title]    { /* its name */ }
[data-nostr-method-subtitle] { /* its description */ }
[data-nostr-badge]           { /* "Recommended" */ }
[data-nostr-divider]         { /* "More options" */ }
[data-nostr-advanced]        { /* "Advanced" disclosure */ }
[data-nostr-step]            { /* a login step; the value names it: extension, bunker, passkey,
                                 readonly, ncryptsec, ncryptsec-unlock, nsec-warn, nsec */ }
[data-nostr-busy]            { /* on a step while it waits for a signer, a ceremony or a decrypt */ }
button[aria-busy="true"]    { /* the button that started the work, still labelled and enabled */ }
[data-nostr-switch-key]      { /* "Use a different key" on the unlock step */ }
[data-nostr-tip]             { /* tip */ }
[data-nostr-info]            { /* note */ }
[data-nostr-warning]         { /* security warning */ }
[data-nostr-error]           { /* error message */ }
[data-nostr-input]           { /* text input */ }
[data-nostr-spinner]         { /* spinner, aria-hidden */ }
[data-nostr-status]          { /* live region with the busy text; empty when idle */ }
[data-nostr-cancel]          { /* Cancel on the extension, passkey and bunker waiting steps */ }
[data-nostr-back]            { /* back button */ }
[data-nostr-close]           { /* close button */ }
[data-nostr-auth-prompt]     { /* signer approval prompt, shown even with the modal closed */ }
[data-nostr-auth-url]        { /* its link */ }
```

The backdrop is a native modal `<dialog>` opened with `showModal()`. The page behind it is inert,
Tab stays inside, and focus returns to the element that had it when the modal opens. The browser
gives a `<dialog>` a box of its own (`margin`, `border`, `max-width`, `max-height`), so size it
yourself:

```css
[data-nostr-backdrop] {
    position: fixed; inset: 0;
    width: 100%; height: 100%; max-width: none; max-height: none;
    margin: 0; border: 0; padding: 1rem;
}
```

A click that lands on the `<dialog>` itself, outside `[data-nostr-modal]`, counts as a backdrop
click. Escape is handled by the crate, so `close_on_escape: false` keeps the modal open.

While a step works, its button keeps its label and gets `aria-busy="true"`. It is not `disabled`,
and a second click does nothing. The busy sentence is in a separate `[data-nostr-status]`
element with `aria-live="polite"`, which is empty when idle. The extension, passkey and bunker
waiting steps have a Cancel button, `[data-nostr-cancel]`. Cancel on the extension step returns to
the method list; on the others it stops the attempt and stays on the step.

The unlock step shows the saved key as an npub. To show a name or a shortened key instead, pass
`format_key` to `NostrAuthProvider` or `NostrAuthModal`:

```rust,no_run
# use leptos::prelude::*;
use leptos_nostr_auth::NostrAuthProvider;

# #[component] fn App() -> impl IntoView {
view! {
    <NostrAuthProvider format_key=|key: nostr::key::PublicKey| {
        let hex = key.to_hex();
        format!("{}…{}", &hex[..6], &hex[hex.len() - 4..])
    }>"…"</NostrAuthProvider>
}
# }
```

## Raw nsec paste

```toml
leptos-nostr-auth = { version = "0.3", features = ["csr", "insecure_nsec_input"] }
```

The feature alone shows nothing: add `LoginMethod::RawNsec` to `allowed_methods` too. The user
then gets an "Advanced → Secret Key" option behind a warning. Any XSS on the page can steal a
pasted key. Prefer an extension or a bunker, which keep the key out of the page.

## Security limits

- **Serve a strict Content-Security-Policy.** The SSR example sends one.
- **`is_authenticated` is not proof of identity.** A read-only login is any pasted `npub`, and a
  script on the page can change what the page believes. A server must check a signed challenge.
- **A saved ncryptsec can be guessed offline.** Anyone who can read localStorage (a script on the
  page, a malicious extension, a disk read) gets the encrypted key and can try passwords at
  scrypt's cost, which a weak password does not survive. Tell users to choose a strong password,
  or set `persist_session: false` to save nothing.
- **A password manager may save the ncryptsec password for this site.** Then the saved ncryptsec
  and its password sit on the same device, and anyone who can use that password manager there needs
  nothing else.
- **Passkey, encrypted-key and raw `nsec` sessions hold the secret key in wasm memory.** A script
  on the page can read it, or read the PRF output by hooking `navigator.credentials.get`.
  Extension and bunker sessions keep the key out, but a script can still ask them to sign or
  decrypt. `auth.get()` copies the key: use `auth.with`.
- **Every origin allowed to use the passkey RP ID can derive the key.** With the default that is
  this host only.
- **A stored bunker session can be redirected.** A script that writes localStorage once can point
  it at its own signer, which then receives NIP-44 plaintext, until logout. It can also swap in
  another identity, so show the logged-in `npub` where users write private messages. Signing still
  fails there, because signatures are checked.

### What is wiped, and what is not

Wiped: the copies the modal reads from its secret fields on submit (nothing is read while typing), the `ncryptsec` copy an encrypted-key session keeps for
saving, the passkey PRF bytes, and the key inside `Keys` on
drop (`nostr`'s best-effort `non_secure_erase`). With the `ncryptsec` worker, the password, the
encrypted payload and the decrypted key cross to and from the worker only as transferred byte
buffers. The worker zero-fills the inputs it receives, the main thread zero-fills the returned
key, and the outgoing buffers are detached by the transfer (zero-filled only if posting fails).

Not wiped: browser strings (the input's DOM value, the credential's
`ArrayBuffer`), the passkey hash state, scrypt's buffers (one allows cheap
password guessing from a memory read), the worker's memory (scrypt's buffers and its key copies:
released when the worker is terminated, not wiped), copies the compiler made, the bunker one-time
secret inside `nostr`'s parser, the bunker pairing key's hex strings and localStorage copy, NIP-44
keys and plaintext on key sessions, and every clone you hold.

Clearing a field does not undo a paste: treat a secret pasted into the wrong field as exposed.
Logout ends use of a key; it does not prove memory is clean.

## Debugging

Enable the `tracing` feature, usually only in development, to get an event for each auth step:

```toml
leptos-nostr-auth = { version = "0.5", features = ["csr", "tracing"] }
```

Events use targets under `leptos_nostr_auth` (the module paths), at `trace` for per-frame detail,
`debug` for steps and `warn` for recovered failures. The crate never writes to the console, so
install a subscriber that does, such as [`tracing-web`](https://crates.io/crates/tracing-web) in the
browser, and filter on those targets.

Without the feature nothing is compiled in. To strip the events from a release build while keeping
the feature on, enable `tracing`'s `release_max_level_off`. It is global: it strips every crate's
events in the app, not just this crate's.

Secrets are never logged: not keys, passwords, bunker secrets, NIP-46 payloads, event content or
passkey data. Events carry public keys, relay hosts, event kinds, method names, durations, the
storage key and `rp_id`, and error messages, including sanitized signer and extension text. Events
emitted inside the ncryptsec web worker reach only a subscriber installed in that worker.

## Release profile

Cargo reads `[profile.*]` only from your workspace root. For a small wasm bundle:

```toml
[profile.release]
opt-level     = "z"
lto           = true
codegen-units = 1
panic         = "abort"
```

With cargo-leptos, put these in a wasm-only profile (`[profile.wasm-release]` with
`inherits = "release"`, selected by `lib-profile-release = "wasm-release"`), so `panic = "abort"`
does not reach the server. Do not set `strip = "symbols"`: Trunk's wasm-opt then fails on
bulk-memory instructions.

- `opt-level = "z"` roughly doubles `ncryptsec` decrypt time (about 0.5 s in Chromium), in a
  worker too.
- Without the worker, scrypt blocks the main thread for that time, and wasm memory grows for good,
  by 64 MiB at `log_n = 16` and 256 MiB at 18. On a low-memory phone that can abort the app.
- With `ncryptsec_worker_url` set (see
  [Decrypting `ncryptsec` off the main thread](#decrypting-ncryptsec-off-the-main-thread)), neither
  happens.

## Examples

Run inside `nix develop`, then open `http://localhost:3000`:

| Example | Shows | Run |
|---|---|---|
| [`basic-csr`](https://github.com/Sturnine/leptos-nostr-auth/tree/main/examples/basic-csr) | CSR with Trunk, signing | `cd examples/basic-csr && trunk serve` |
| [`with-axum-ssr`](https://github.com/Sturnine/leptos-nostr-auth/tree/main/examples/with-axum-ssr) | SSR and hydration with cargo-leptos and Axum, a strict CSP | `cd examples/with-axum-ssr && cargo leptos serve` |

## Upgrading from 0.4

- `NostrAuthConfig` gained `strings`, so struct literals that list every field need
  `..Default::default()`. The default is the English the modal always showed.
- Busy buttons are no longer `disabled`: they keep their label, carry `aria-busy="true"`, and the
  busy text is in a `[data-nostr-status]` element beside them. A spinner is `aria-hidden` with no
  `aria-label`, so a selector such as `span[aria-label]` no longer matches it; use
  `[data-nostr-spinner]`. A `:disabled` style for these buttons now needs `[aria-busy="true"]`.
- The modal's backdrop is now a `<dialog data-nostr-backdrop>` and `[data-nostr-modal]` is a plain
  `div` inside it, without `role="dialog"` or `aria-modal`; the `<dialog>` carries the label. A
  stylesheet that sized the old backdrop `div` needs the resets under [Styling](#styling), and a
  selector such as `div[data-nostr-backdrop]` or `[role="dialog"]` no longer matches.
- With `ncryptsec_worker_url` set, a worker that does not start is now
  `NostrAuthError::NcryptsecWorkerFailed` instead of a decrypt on the main thread. Check that the
  URL serves the worker (see [`NcryptsecWorkerFailed`](#ncryptsecworkerfailed)).
- The crate never writes to the console. Errors are returned, and a failed restore is in
  `restore_error` as before. To see each step, see [Debugging](#debugging).
- Sessions saved by 0.4 use the old JSON shape and now read as nothing stored, so users sign in
  again once after upgrading. A 0.4 record, which can hold a bunker pairing key or an ncryptsec,
  stays in localStorage, unread and with no Forget button, until the next login that saves a
  session, or a logout.
- `PersistedSession` is now an enum with one variant per login method, and `PersistedMethod` is
  removed.
- A saved session is read from storage when a login or a restore lands, not from a copy made at
  mount, so two providers sharing a storage key no longer act on a stale value. The stored record
  is no longer rewritten on load.

## Upgrading from 0.3

What breaks:

- `NostrAuthConfig` gained `bunker_perms`, so struct literals that list every field need
  `..Default::default()`. The default requests the same permissions as before.
- A relay that refuses a bunker request is now `BunkerRelayRefused { reason }`, not
  `BunkerConnectionFailed`. Match it, and treat `reason` as untrusted relay text.
- Read-only sign-in refuses a 64-character hex key, which 0.3 accepted. Paste an `npub` or
  `nprofile` (`HexPublicKey`).
- `LoginMethod::all()` lists `Ncryptsec` before `ReadOnly`. The modal fixes the order it shows, so
  `allowed_methods` only picks which methods appear.
- A bunker request over the size limits now fails at once and is not sent (see
  [Bunkers](#bunkers-nip-46)).

## Upgrading from 0.1

The changes most apps hit:

- Rust 1.89 or later. Keys are `nostr` 0.45 types, from `leptos_nostr_auth::nostr`.
- `PasskeySession::authenticate(rp_id, credential_id)` takes `rp_id` first. `nip44_*` on
  `Nip07Handle` and `BunkerSession` take `&PublicKey`, not hex.
- `NostrAuthModal`'s `on_auth` and `on_close` take closures. A `Callback::new(|x| …)` there now
  needs its type written: `|x: AuthResult|`, `|(): ()|`.
- A failed restore keeps the saved session. Add the forget button and stop hiding login behind
  `is_restoring`.
- Logout or a new login ends a bunker session for good, including clones you kept
  (`BunkerSessionClosed`).
- Raw `nsec` paste also needs `LoginMethod::RawNsec` in `allowed_methods`.
- Bunker `ws://` relays are refused except on localhost and, on a `.onion` or `.i2p` page, relays of that
  same overlay, and `ncryptsec` keys with `log_n` above 18
  are refused (`InvalidNcryptsec`): "this key's scrypt cost (log_n 19) is above the supported
  maximum of 18; re-encrypt it with a lower log_n".
- `NostrAuthConfig` gained `ncryptsec_worker_url`, so struct literals that list every field need
  `..Default::default()`. Until you set up the worker, `ncryptsec` decryption stays on the main
  thread (see
  [Decrypting `ncryptsec` off the main thread](#decrypting-ncryptsec-off-the-main-thread)).
- On wasm, `EventBuilder` needs a time provider (see [Using the session](#using-the-session)).
- CSS: `data-nostr-icon-amber` (with the Amber button) and `[data-nostr-restoring]` (with the
  built-in restore indicator) are gone. Style the new `[data-nostr-auth-prompt]`.

The full list, with breaking changes marked, is in
[CHANGELOG.md](https://github.com/Sturnine/leptos-nostr-auth/blob/main/CHANGELOG.md).

## Development

`nix develop` (or `direnv allow`) gives the toolchain from `rust-toolchain.toml`.
`nix flake check` runs clippy, docs, tests (native, `ssr`, wasm, and these README snippets), the
example builds, the MSRV check, `cargo audit` and formatting. `nix fmt` formats.
