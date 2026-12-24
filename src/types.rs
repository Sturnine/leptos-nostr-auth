use std::borrow::Cow;

use nostr::event::{Event, UnsignedEvent};
use nostr::key::PublicKey;
use nostr::nips::nip19::ToBech32;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::signers::{BunkerSession, Nip07Handle, PasskeySession, RawKeySession, ReadOnlyHandle};

/// Result of a successful authentication attempt.
#[derive(Clone)]
#[non_exhaustive]
pub enum AuthResult {
    /// NIP-07: browser extension (Alby, nos2x, Nostr KeyX, etc.)
    Extension(Nip07Handle),
    /// NIP-46: remote bunker signer (also covers Amber via NIP-46 mode)
    Bunker(Box<BunkerSession>),
    /// Passkey: WebAuthn PRF-derived secp256k1 key. A synced passkey gives the same key on every
    /// device with the same RP ID, as does any software using the same PRF salt.
    Passkey(PasskeySession),
    /// Read-only: public key only, no signing capability
    ReadOnly(ReadOnlyHandle),
    /// NIP-49: ncryptsec password-decrypted key. The decrypted key stays in memory; the ncryptsec
    /// it came from is what gets saved.
    Ncryptsec(RawKeySession),
    /// Raw nsec paste: in-memory key (only with `insecure_nsec_input` feature)
    #[cfg(feature = "insecure_nsec_input")]
    RawNsec(RawKeySession),
}

fn read_only_refusal() -> NostrAuthError {
    debug!("auth: a read-only session cannot sign");
    NostrAuthError::SigningFailed("Read-only session cannot sign events".into())
}

impl AuthResult {
    /// Returns the public key for any auth variant.
    pub fn public_key(&self) -> PublicKey {
        match self {
            Self::Extension(h) => h.public_key,
            Self::Bunker(s) => s.public_key,
            Self::Passkey(s) => s.public_key,
            Self::ReadOnly(h) => h.public_key,
            Self::Ncryptsec(s) => s.public_key,
            #[cfg(feature = "insecure_nsec_input")]
            Self::RawNsec(s) => s.public_key,
        }
    }

    /// Sign a Nostr event using whichever backend is active.
    ///
    /// All backends present a uniform async interface. Key sessions (Passkey, Ncryptsec, `RawNsec`)
    /// return without suspending.
    ///
    /// The request's `pubkey` must be the session key and an `id`, if set, must match its fields;
    /// otherwise it is refused before anything reaches a signer.
    ///
    /// An event from an extension or bunker is returned only if its `pubkey` is the session key, its
    /// `kind`, `tags` (in order), `content` and `created_at` equal the request, and its id and
    /// signature verify. The returned event is that verified event, without any extra fields the
    /// signer added. A return that is not a full event, such as an object holding only `sig`, is
    /// refused, never completed from the request.
    ///
    /// A mismatch does not log out, so a signer cannot end a session by returning a bad event, and
    /// switching the extension back to the session's account makes the same session work again. An
    /// extension that keeps the supplied `pubkey` while signing with another account fails the
    /// signature check, so it reports `SigningFailed`, not `SignerKeyMismatch`. These checks catch a
    /// switched account or a faulty or dishonest signer, not a compromised page.
    ///
    /// The account is checked on the returned event, not asked for beforehand, so an extension on
    /// another account fails with `SignerKeyMismatch` only after the user approves its prompt.
    ///
    /// # Errors
    ///
    /// Read-only sessions return an error. Also, returns an error if signing fails. A closed
    /// bunker session returns [`NostrAuthError::BunkerSessionClosed`]. A returned event from
    /// another key returns [`NostrAuthError::SignerKeyMismatch`], usually after an account switch
    /// in the extension. A missing `window.nostr` or `signEvent` returns
    /// [`NostrAuthError::ExtensionNotFound`]. Other refused requests and returns are
    /// [`NostrAuthError::SigningFailed`]. A bunker relay that refuses the request is
    /// [`NostrAuthError::BunkerRelayRefused`], and a bunker request too large to send is
    /// [`NostrAuthError::SigningFailed`]. Match the variant, not the text.
    pub async fn sign(&self, unsigned: UnsignedEvent) -> Result<Event, NostrAuthError> {
        debug!(method = self.method_name(), "auth: sign requested");
        match self {
            Self::Extension(h) => h.sign(unsigned).await,
            Self::Bunker(s) => s.sign(unsigned).await,
            Self::Passkey(s) => s.sign(unsigned),
            Self::ReadOnly(_) => Err(read_only_refusal()),
            Self::Ncryptsec(s) => s.sign(unsigned),
            #[cfg(feature = "insecure_nsec_input")]
            Self::RawNsec(s) => s.sign(unsigned),
        }
    }

    /// NIP-44 encrypt `plaintext` for `peer`, the same call on every method. Passkey, Ncryptsec and
    /// `RawNsec` use `nostr`'s NIP-44 v2 with the key in memory and finish without suspending,
    /// including on a server. Extension and Bunker ask their signer, and need the browser.
    ///
    /// # Errors
    ///
    /// - [`NostrAuthError::EncryptionUnavailable`]: a read-only session with any peer, or an
    ///   Extension or Bunker session on a server.
    /// - [`NostrAuthError::InvalidPublicKey`]: `peer` is not on the curve, on every other method and
    ///   before anything reaches a signer. From an extension it can also mean `getPublicKey`
    ///   returned a malformed or off-curve key.
    /// - [`NostrAuthError::EncryptionFailed`]: a key session's failure, including empty plaintext,
    ///   or a signer's refusal or malformed response.
    /// - [`NostrAuthError::ExtensionNotFound`], [`NostrAuthError::ExtensionRejected`] and
    ///   [`NostrAuthError::SignerKeyMismatch`]: see [`Nip07Handle::nip44_encrypt`].
    /// - [`NostrAuthError::BunkerSessionClosed`], [`NostrAuthError::BunkerTimeout`],
    ///   [`NostrAuthError::BunkerAuthRequired`], [`NostrAuthError::BunkerRelayRefused`] and
    ///   [`NostrAuthError::BunkerConnectionFailed`]: see
    ///   [`BunkerSession::nip44_encrypt`].
    pub async fn nip44_encrypt(
        &self,
        peer: &PublicKey,
        plaintext: &str,
    ) -> Result<String, NostrAuthError> {
        debug!(method = self.method_name(), "auth: nip44_encrypt requested");
        match self {
            Self::Extension(h) => h.nip44_encrypt(peer, plaintext).await,
            Self::Bunker(s) => s.nip44_encrypt(peer, plaintext).await,
            Self::Passkey(s) => s.nip44_encrypt(peer, plaintext),
            Self::ReadOnly(_) => {
                debug!("auth: a read-only session cannot encrypt");
                Err(NostrAuthError::EncryptionUnavailable)
            }
            Self::Ncryptsec(s) => s.nip44_encrypt(peer, plaintext),
            #[cfg(feature = "insecure_nsec_input")]
            Self::RawNsec(s) => s.nip44_encrypt(peer, plaintext),
        }
    }

    /// NIP-44 decrypt `ciphertext` from `peer`. See [`Self::nip44_encrypt`].
    ///
    /// # Errors
    ///
    /// The same as [`Self::nip44_encrypt`]. On a key session a wrong key or bad payload is
    /// [`NostrAuthError::EncryptionFailed`].
    ///
    /// A payload near NIP-44's size limit can need gigabytes of memory to decrypt, so bound the
    /// size of untrusted ciphertext first.
    pub async fn nip44_decrypt(
        &self,
        peer: &PublicKey,
        ciphertext: &str,
    ) -> Result<String, NostrAuthError> {
        debug!(method = self.method_name(), "auth: nip44_decrypt requested");
        match self {
            Self::Extension(h) => h.nip44_decrypt(peer, ciphertext).await,
            Self::Bunker(s) => s.nip44_decrypt(peer, ciphertext).await,
            Self::Passkey(s) => s.nip44_decrypt(peer, ciphertext),
            Self::ReadOnly(_) => {
                debug!("auth: a read-only session cannot decrypt");
                Err(NostrAuthError::EncryptionUnavailable)
            }
            Self::Ncryptsec(s) => s.nip44_decrypt(peer, ciphertext),
            #[cfg(feature = "insecure_nsec_input")]
            Self::RawNsec(s) => s.nip44_decrypt(peer, ciphertext),
        }
    }

    pub(crate) fn close_session(&self) {
        if let Self::Bunker(s) = self {
            s.close();
        }
    }

    /// Returns `true` if this session can sign events.
    ///
    /// `false` only for `ReadOnly` sessions.
    pub const fn can_sign(&self) -> bool {
        !matches!(self, Self::ReadOnly(_))
    }

    /// Human-readable name of the authentication method.
    ///
    /// Useful for display: "Logged in via Browser Extension".
    pub const fn method_name(&self) -> &'static str {
        self.login_method().name()
    }

    pub(crate) const fn login_method(&self) -> LoginMethod {
        match self {
            Self::Extension(_) => LoginMethod::Extension,
            Self::Bunker(_) => LoginMethod::Bunker,
            Self::Passkey(_) => LoginMethod::Passkey,
            Self::ReadOnly(_) => LoginMethod::ReadOnly,
            Self::Ncryptsec(_) => LoginMethod::Ncryptsec,
            #[cfg(feature = "insecure_nsec_input")]
            Self::RawNsec(_) => LoginMethod::RawNsec,
        }
    }

    /// Build a `PersistedSession` for localStorage. It never stores a decrypted key: an ncryptsec
    /// session saves the still-encrypted ncryptsec, and a session without one saves nothing.
    pub fn to_persisted_session(&self) -> Option<PersistedSession> {
        match self {
            Self::Extension(h) => Some(PersistedSession::Extension {
                public_key: h.public_key,
            }),
            Self::Bunker(s) => s.uri_to_persist().map(|uri| PersistedSession::Bunker {
                public_key: s.public_key,
                uri,
                client_secret_hex: s.client_secret_hex(),
            }),
            Self::Passkey(s) => Some(PersistedSession::Passkey {
                public_key: s.public_key,
                credential_id: base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    &s.credential_id,
                ),
            }),
            Self::ReadOnly(h) => Some(PersistedSession::ReadOnly {
                public_key: h.public_key,
            }),
            Self::Ncryptsec(s) => s.ncryptsec().map(|ncryptsec| PersistedSession::Ncryptsec {
                public_key: s.public_key,
                ncryptsec: ncryptsec.to_owned(),
            }),
            #[cfg(feature = "insecure_nsec_input")]
            Self::RawNsec(_) => None,
        }
    }
}

impl core::fmt::Debug for AuthResult {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let variant = match self {
            Self::Extension(_) => "Extension",
            Self::Bunker(_) => "Bunker",
            Self::Passkey(_) => "Passkey",
            Self::ReadOnly(_) => "ReadOnly",
            Self::Ncryptsec(_) => "Ncryptsec",
            #[cfg(feature = "insecure_nsec_input")]
            Self::RawNsec(_) => "RawNsec",
        };
        f.debug_struct(variant)
            .field("public_key", &self.public_key())
            .finish()
    }
}

/// What gets written to localStorage.
///
/// Never contains a decrypted Nostr identity key. **Does** contain a live NIP-46 pairing key
/// (`client_secret_hex`) for a bunker session, which `logout` does not revoke, and the
/// still-encrypted `ncryptsec` for an ncryptsec session, whose password can be guessed offline by
/// anyone who reads it. See "Bunkers" and "Security limits" in the README.
///
/// Every `public_key` is checked as a point on the curve when decoded, so a stored value with a missing
/// field, a field of another type, an unknown variant or an off-curve key cannot be decoded. The
/// provider deletes such a value when it loads and reports `SavedSessionUnreadable`, unless
/// `persist_session` is off.
///
/// `Debug` prints `uri`, `client_secret_hex` and `ncryptsec` as `<redacted>`. Serde output carries
/// them in full.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PersistedSession {
    /// NIP-07 browser extension.
    #[non_exhaustive]
    Extension {
        /// Authenticated public key.
        #[serde(with = "stored_key")]
        public_key: PublicKey,
    },
    /// NIP-46 remote bunker.
    #[non_exhaustive]
    Bunker {
        /// Authenticated public key.
        #[serde(with = "stored_key")]
        public_key: PublicKey,
        /// Secret-stripped `bunker://` URI (remote pubkey and relays only) for reconnection.
        uri: String,
        /// Hex secret of the local pairing keypair, used to reconnect without the bunker's
        /// one-time secret. A live credential, though never the user's Nostr identity key.
        client_secret_hex: String,
    },
    /// WebAuthn passkey. Restores only from the login click.
    #[non_exhaustive]
    Passkey {
        /// Authenticated public key.
        #[serde(with = "stored_key")]
        public_key: PublicKey,
        /// Base64url credential ID, used to call `credentials.get()`.
        credential_id: String,
    },
    /// Read-only public key.
    #[non_exhaustive]
    ReadOnly {
        /// The public key being viewed.
        #[serde(with = "stored_key")]
        public_key: PublicKey,
    },
    /// NIP-49 ncryptsec. Restores only with its password.
    #[non_exhaustive]
    Ncryptsec {
        /// Authenticated public key.
        #[serde(with = "stored_key")]
        public_key: PublicKey,
        /// The `ncryptsec1...` string. Useless without the password, which is never stored.
        ncryptsec: String,
    },
}

impl PersistedSession {
    pub(crate) const fn public_key(&self) -> &PublicKey {
        match self {
            Self::Extension { public_key }
            | Self::Bunker { public_key, .. }
            | Self::Passkey { public_key, .. }
            | Self::ReadOnly { public_key }
            | Self::Ncryptsec { public_key, .. } => public_key,
        }
    }

    pub(crate) const fn login_method(&self) -> LoginMethod {
        match self {
            Self::Extension { .. } => LoginMethod::Extension,
            Self::Bunker { .. } => LoginMethod::Bunker,
            Self::Passkey { .. } => LoginMethod::Passkey,
            Self::ReadOnly { .. } => LoginMethod::ReadOnly,
            Self::Ncryptsec { .. } => LoginMethod::Ncryptsec,
        }
    }
}

mod stored_key {
    use nostr::key::PublicKey;
    use serde::de::Error as _;
    use serde::{Deserialize as _, Deserializer, Serializer};

    use crate::signers::public_key_from_hex;

    pub(super) fn serialize<S: Serializer>(key: &PublicKey, out: S) -> Result<S::Ok, S::Error> {
        out.serialize_str(&key.to_hex())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<PublicKey, D::Error> {
        public_key_from_hex(&String::deserialize(input)?)
            .map_err(|_not_a_key| D::Error::custom("not a public key on the curve"))
    }
}

impl core::fmt::Debug for PersistedSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        const REDACTED: &str = "<redacted>";
        let mut out = f.debug_struct(match self {
            Self::Extension { .. } => "Extension",
            Self::Bunker { .. } => "Bunker",
            Self::Passkey { .. } => "Passkey",
            Self::ReadOnly { .. } => "ReadOnly",
            Self::Ncryptsec { .. } => "Ncryptsec",
        });
        out.field("public_key", &self.public_key().to_hex());
        match self {
            Self::Bunker { .. } => out
                .field("uri", &REDACTED)
                .field("client_secret_hex", &REDACTED),
            Self::Passkey { credential_id, .. } => out.field("credential_id", credential_id),
            Self::Ncryptsec { .. } => out.field("ncryptsec", &REDACTED),
            Self::Extension { .. } | Self::ReadOnly { .. } => &mut out,
        }
        .finish()
    }
}

/// A saved session that `show_login` signs in with the user's action: a passkey with one tap, an
/// ncryptsec with its password.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LockedSession {
    /// The saved key. It is not proof of identity; it is what localStorage claims.
    pub public_key: PublicKey,
    /// `Passkey` or `Ncryptsec` today; match with a `_` arm.
    pub method: LoginMethod,
}

impl LockedSession {
    /// The key as an npub, or hex if bech32 encoding fails, as `NostrAuthContext::npub`.
    pub fn npub(&self) -> String {
        npub_or_hex(&self.public_key)
    }
}

pub fn npub_or_hex(pk: &PublicKey) -> String {
    pk.to_bech32().unwrap_or_else(|_| pk.to_hex())
}

/// Which login methods to show in the modal.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoginMethod {
    /// NIP-07 browser extension.
    Extension,
    /// NIP-46 remote bunker.
    Bunker,
    /// WebAuthn passkey.
    Passkey,
    /// Read-only public key (no signing).
    ReadOnly,
    /// NIP-49 ncryptsec password-decrypted key.
    Ncryptsec,
    /// Raw nsec paste (requires `insecure_nsec_input` feature).
    #[cfg(feature = "insecure_nsec_input")]
    RawNsec,
}

impl LoginMethod {
    /// Returns the default login methods in the order the modal shows them (on Apple platforms
    /// Passkey comes first). `RawNsec` is never included: list it in `allowed_methods` yourself.
    pub fn all() -> Vec<Self> {
        vec![
            Self::Extension,
            Self::Bunker,
            Self::Passkey,
            Self::Ncryptsec,
            Self::ReadOnly,
        ]
    }

    /// Human-readable name for this login method.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Extension => "Browser Extension",
            Self::Bunker => "Nostr Connect",
            Self::Passkey => "Passkey",
            Self::ReadOnly => "Read-Only",
            Self::Ncryptsec => "Encrypted Key",
            #[cfg(feature = "insecure_nsec_input")]
            Self::RawNsec => "Secret Key",
        }
    }
}

macro_rules! strings {
    ($($name:ident = $default:literal,)* ; $($gname:ident = $gdefault:literal,)*) => {
        /// Every sentence and label the modal shows, for a host that words them itself or
        /// translates them. [`Default`] is the English the modal shipped with.
        ///
        /// Errors that come from [`NostrAuthError`] keep their own text. Match the error you
        /// receive to word it yourself.
        #[derive(Clone, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub struct NostrAuthStrings {
            $(
                #[doc = concat!("Default: \"", $default, "\"")]
                pub $name: Cow<'static, str>,
            )*
            $(
                #[cfg(feature = "insecure_nsec_input")]
                #[doc = concat!("Default: \"", $gdefault, "\"")]
                pub $gname: Cow<'static, str>,
            )*
        }

        impl NostrAuthStrings {
            /// Changes fields in place and returns the strings. The struct is `#[non_exhaustive]`,
            /// so a struct literal with `..Default::default()` does not compile outside this crate.
            #[must_use]
            pub fn with(mut self, change: impl FnOnce(&mut Self)) -> Self {
                change(&mut self);
                self
            }
        }

        impl Default for NostrAuthStrings {
            fn default() -> Self {
                Self {
                    $($name: Cow::Borrowed($default),)*
                    $(
                        #[cfg(feature = "insecure_nsec_input")]
                        $gname: Cow::Borrowed($gdefault),
                    )*
                }
            }
        }
    };
}

strings! {
    title_method_select = "Connect to Nostr",
    title_extension = "Browser Extension",
    title_bunker = "Nostr Connect",
    title_passkey = "Passkey",
    title_read_only = "Read-Only Access",
    title_ncryptsec = "Encrypted Key",
    title_unlock = "Unlock your key",
    back_label = "Back to login methods",
    close_label = "Close login modal",
    login_with = "Login with {method}",
    recommended = "Recommended",
    more_options = "More options",
    method_passkey = "Passkey",
    method_extension = "Browser Extension",
    method_bunker = "Nostr Connect",
    method_ncryptsec = "Encrypted Key",
    method_read_only = "Read-Only",
    subtitle_passkey_apple = "Face ID, Touch ID or a security key",
    subtitle_passkey_other = "Windows Hello · Android biometric",
    subtitle_extension = "Alby, nos2x, Nostr KeyX, and more",
    subtitle_bunker = "Paste a bunker:// URI from nsecBunker or Amber",
    subtitle_ncryptsec = "Decrypt an ncryptsec1... key with your password",
    subtitle_read_only = "Paste an npub — browse without posting",
    cancel = "Cancel",
    try_again = "Try again",
    choose_another_method = "Choose a different method",
    waiting_extension = "Waiting for extension approval…",
    bunker_intro_before = "Paste a ",
    bunker_intro_after = " URI from nsecBunker, Amber, or any NIP-46 signer.",
    bunker_tip = "A bunker URI can hold a one-time secret, so keep it off shared screens. If a retry fails, the secret may be used up: get a new URI from your signer.",
    amber_tip = "Using Amber? Open Amber → Settings → Enable NIP-46 Bunker → copy the URI here.",
    bunker_placeholder = "bunker://...",
    bunker_input_label = "Bunker URI",
    bunker_empty_error = "Please paste a bunker:// URI.",
    connect = "Connect",
    connecting = "Connecting…",
    passkey_orphan = "A passkey may have been saved anyway. Remove the 'nostr' passkey from your password manager or device before trying again.",
    passkey_waiting = "Complete the biometric prompt…",
    passkey_intro = "Your Nostr identity is derived from your passkey using a deterministic algorithm. A synced passkey gives the same Nostr key on your devices wherever this library runs with the same RP ID.",
    passkey_create = "Create new Nostr identity",
    passkey_restore = "I already have a Nostr passkey — restore it",
    read_only_info = "Read-only mode — you can browse but cannot post or send messages.",
    read_only_warning = "Never paste a secret key here. Only a public key belongs in this field. Anything rejected is cleared from this field.",
    read_only_placeholder = "npub1... or nprofile1...",
    read_only_input_label = "Public key (npub or nprofile)",
    read_only_submit = "Browse read-only",
    ncryptsec_intro_before = "Paste your ",
    ncryptsec_intro_after = " encrypted key and enter your password to decrypt it. A value no password can open is cleared from this field.",
    ncryptsec_placeholder = "ncryptsec1...",
    ncryptsec_input_label = "ncryptsec encrypted key",
    ncryptsec_empty_error = "Please paste your ncryptsec1... key.",
    password_placeholder = "Password",
    password_input_label = "ncryptsec decryption password",
    password_empty_error = "Please enter your password.",
    decrypt = "Decrypt and sign in",
    unlocking = "Unlocking your key, this can take up to a minute",
    unlock_prompt_before = "Enter the password for ",
    unlock_prompt_after = "",
    unlock_prompt_anonymous = "Enter the password for your saved key.",
    unlock = "Unlock",
    use_different_key = "Use a different key",
    saved_key_changed = "Your saved key has changed. Paste your ncryptsec1... key.",
    approval_prompt = "Your remote signer asks you to approve a pending request",
    approval_at = "Approve at ",
    approval_dialog_label = "Approve a pending request",
    dismiss_label = "Dismiss approval link",
    dismiss = "Dismiss",
    ;
    advanced = "Advanced",
    title_secret_key = "Secret Key",
    method_secret_key = "Secret Key",
    subtitle_secret_key = "⚠️ Paste nsec — not recommended for web use",
    nsec_warn_heading = "⚠️ This is not recommended",
    nsec_risk_script = "Any malicious script on this page can steal your key",
    nsec_risk_clipboard = "Your clipboard may be monitored",
    nsec_risk_alternative = "Use a browser extension or passkey instead",
    nsec_warn_proceed = "If you understand the risks and still want to proceed, tap below.",
    nsec_continue = "I understand the risks — continue",
    nsec_placeholder = "nsec1... or 64-char hex",
    nsec_input_label = "Secret key (nsec or hex)",
    nsec_import = "Import secret key",
}

/// Configuration for [`crate::modal::NostrAuthModal`] and [`crate::context::NostrAuthProvider`].
///
/// Start from [`Default`] and change fields with [`NostrAuthConfig::with`]:
/// ```rust
/// use leptos_nostr_auth::NostrAuthConfig;
///
/// let config = NostrAuthConfig::default().with(|c| c.rp_name = "My App".to_owned());
/// assert_eq!(config.rp_name, "My App");
/// ```
#[derive(Clone)]
#[non_exhaustive]
pub struct NostrAuthConfig {
    /// Persist session to localStorage after login (default: `true`).
    ///
    /// With `false` the crate writes nothing on login, starts no restore, ignores removal in
    /// other tabs, and neither deletes nor reports a stored value it cannot read. `logout` still
    /// deletes whatever is stored.
    pub persist_session: bool,
    /// localStorage key (default: `"leptos_nostr_auth_session"`)
    pub storage_key: String,
    /// Close modal on backdrop click (default: `true`)
    pub close_on_backdrop_click: bool,
    /// Close modal on Escape key (default: `true`)
    pub close_on_escape: bool,
    /// Which login methods to show; the modal fixes their order (default:
    /// [`LoginMethod::all()`], which never includes `RawNsec`). A stored session whose method is not
    /// listed is kept but not restored: `restore_error` is [`NostrAuthError::RestoreMethodNotAllowed`].
    pub allowed_methods: Vec<LoginMethod>,
    /// NIP-46 timeout in seconds (default: `30`), applied per relay and per step: each socket open
    /// and each request gets the full value. A request whose signer sends an approval link waits
    /// one extra 300 s, only while a mounted [`crate::modal::NostrAuthModal`] can show the link.
    ///
    /// This is not a limit on a whole call. With `n` relays, at most 5, and this value as `T`, the
    /// most a call can take is `(n+1)T` for a call that reconnects or waits on another call's
    /// reconnect, and `(2n+1)T` for login. Approval links add up to 300 s to a call, and up to
    /// 600 s to a login. A restore asks every relay at once: opening takes at most `T`, and the
    /// signer's answer at most `T` more once every relay has opened or failed, so `2T`, plus up
    /// to 300 s for an approval link.
    pub bunker_timeout_secs: u32,
    /// WebAuthn relying party ID (default: this page's hostname, or `localhost` if it has none), with no `https://` prefix.
    ///
    /// Every origin that can use the RP ID can derive the user's Nostr key, so the hostname default
    /// is the safe choice; a parent domain hands the key to every host under it. A parent domain,
    /// e.g. `"myapp.com"`, must be a registrable-domain suffix of the host, not a public suffix.
    ///
    /// Every ceremony sends it, so changing it strands credentials made under the old value,
    /// including ones made under the hostname before it was set. Reverting the config recovers them.
    pub rp_id: Option<String>,
    /// WebAuthn relying party display name (default: `"Nostr App"`)
    pub rp_name: String,
    /// URL of the ncryptsec worker script (default: `None`): an absolute same-origin path such as
    /// `/nostr-auth-worker_loader.js`, started as a module worker.
    ///
    /// With `None`, ncryptsec decrypts on the main thread and the page freezes while it runs. A
    /// configured worker that does not start is [`NostrAuthError::NcryptsecWorkerFailed`], never a
    /// main-thread decrypt. The README explains how to build and serve the worker script.
    pub ncryptsec_worker_url: Option<String>,
    /// NIP-46 permissions requested from the signer when pairing, as the comma-separated `perms`
    /// parameter of `connect` (default: `"sign_event,get_public_key,nip44_encrypt,nip44_decrypt"`).
    ///
    /// A signer that ignores the list is unaffected. Narrow it to `"sign_event,get_public_key"` when
    /// the app never calls [`BunkerSession::nip44_encrypt`] or [`BunkerSession::nip44_decrypt`], so a
    /// stolen pairing key cannot decrypt. NIP-44 callers must keep those two. Only a fresh pairing
    /// sends it; restoring a saved session does not.
    pub bunker_perms: String,
    /// The modal's wording (default: English). The unlock step's busy text and every message the
    /// modal writes itself are here.
    pub strings: NostrAuthStrings,
}

impl NostrAuthConfig {
    /// Changes fields in place and returns the config. The struct is `#[non_exhaustive]`, so a
    /// struct literal with `..Default::default()` does not compile outside this crate.
    #[must_use]
    pub fn with(mut self, change: impl FnOnce(&mut Self)) -> Self {
        change(&mut self);
        self
    }
}

impl Default for NostrAuthConfig {
    fn default() -> Self {
        Self {
            persist_session: true,
            storage_key: "leptos_nostr_auth_session".to_owned(),
            close_on_backdrop_click: true,
            close_on_escape: true,
            allowed_methods: LoginMethod::all(),
            bunker_timeout_secs: 30,
            rp_id: None,
            rp_name: "Nostr App".to_owned(),
            ncryptsec_worker_url: None,
            bunker_perms: DEFAULT_BUNKER_PERMS.to_owned(),
            strings: NostrAuthStrings::default(),
        }
    }
}

/// The `perms` sent when pairing a bunker, unless [`NostrAuthConfig::bunker_perms`] says otherwise.
pub const DEFAULT_BUNKER_PERMS: &str = "sign_event,get_public_key,nip44_encrypt,nip44_decrypt";

/// Errors returned by authentication operations.
#[derive(Debug, Error, Clone)]
#[non_exhaustive]
pub enum NostrAuthError {
    /// `window.nostr` or the requested method was not found.
    #[error("Browser extension (window.nostr) not found")]
    ExtensionNotFound,
    /// The extension rejected the request (e.g. user denied permission), or `getPublicKey` resolved
    /// to a non-string.
    #[error("Extension request rejected: {0}")]
    ExtensionRejected(String),
    /// The extension did not answer `getPublicKey` within 30 s while restoring a stored session, for
    /// example because it is locked or its prompt went unanswered. The session is kept and retried on
    /// the next load, and a late answer is discarded. A login through the modal waits without a limit.
    #[error("Browser extension did not answer in time")]
    ExtensionTimeout,
    /// A public key could not be parsed or is not on the curve.
    ///
    /// As `NostrAuthContext::restore_error` it means an extension currently returning no valid
    /// key: the same session restores once that is fixed.
    #[error("Invalid public key format: {0}")]
    InvalidPublicKey(String),
    /// A 64-character hex key was pasted where only `npub` or `nprofile` is accepted.
    #[error("Paste an npub or nprofile, not a hex key.")]
    HexPublicKey,
    /// The supplied bunker URI was malformed.
    #[error("Invalid bunker URI: {0}")]
    InvalidBunkerUri(String),
    /// The WebSocket connection to the bunker failed.
    #[error("Bunker connection failed: {0}")]
    BunkerConnectionFailed(String),
    /// The bunker's relay refused a request. The text is fixed, because relay frames are
    /// unauthenticated and a hostile relay chooses `reason`; the modal shows only the fixed text.
    #[error("The bunker's relay refused the request")]
    #[non_exhaustive]
    BunkerRelayRefused {
        /// The relay's text with control and invisible characters removed, at most 200 characters.
        /// Untrusted: never show it as the app's own message.
        reason: String,
    },
    /// The bunker did not respond within the configured timeout.
    #[error("Bunker connection timed out")]
    BunkerTimeout,
    /// The remote signer asked for approval through a link, and no mounted
    /// [`crate::modal::NostrAuthModal`] could show it. The link is never part of this error.
    #[error(
        "Remote signer requires link approval, but no NostrAuthModal is mounted to show the link"
    )]
    BunkerAuthRequired,
    /// This session was closed for good. Retrying cannot succeed; read the current session from `NostrAuthContext::auth`.
    #[error("Bunker session closed by logout or replacement")]
    BunkerSessionClosed,
    /// The signer used a different key than this session, usually after an account switch in the extension: two valid keys that differ; a signer returning no valid key is reported as that signer's parse failure. Log in again to switch. As `NostrAuthContext::restore_error`, the stored session is kept and retried next time, so switching the signer back to its key restores it.
    #[error("Signer is using a different account than this session. Log in again to switch.")]
    SignerKeyMismatch,
    /// The stored session's login method is no longer in `NostrAuthConfig::allowed_methods`. The session is kept, and restores if the method is allowed again.
    #[error("This session's login method is no longer allowed")]
    RestoreMethodNotAllowed,
    /// The stored session could not be decoded when the page loaded, so it was deleted: it may have
    /// held a secret that nothing could use. If the browser refuses the deletion, the next load
    /// tries again. Ask the user to sign in again. Reported once, in `NostrAuthContext::restore_error`.
    #[error("Your saved sign-in could not be read. Sign in again")]
    SavedSessionUnreadable,
    /// A WebAuthn / passkey operation failed.
    #[error("Passkey operation failed: {0}")]
    PasskeyFailed(String),
    /// The browser or authenticator does not support the WebAuthn PRF extension.
    #[error("This browser or authenticator does not support the WebAuthn PRF extension")]
    PasskeyNotSupported,
    /// The supplied ncryptsec string was malformed.
    #[error("Invalid ncryptsec string: {0}")]
    InvalidNcryptsec(String),
    /// The password supplied for ncryptsec decryption was incorrect.
    #[error("Wrong password for ncryptsec")]
    WrongPassword,
    /// The configured ncryptsec worker did not start: its script failed to load, was not ready within
    /// 60 s, or is from another version. Nothing was sent to it, and nothing was decrypted on the main
    /// thread.
    #[error("Couldn't start the decrypt worker. Retry")]
    NcryptsecWorkerFailed,
    /// The ncryptsec worker stopped, or sent a reply this version cannot read, after it received
    /// the request.
    ///
    /// The decrypt is not retried on the main thread, where the same allocation would abort the
    /// whole app.
    #[error(
        "Decrypting stopped before it finished, most likely for lack of memory. Close other tabs and try again, or use another login method."
    )]
    NcryptsecDecryptAborted,
    /// `NostrAuthContext::unlock` was called while another unlock was still decrypting.
    #[error("An unlock is already running")]
    UnlockInProgress,
    /// `NostrAuthContext::unlock` was ended by a logout, a login or the saved session's removal
    /// in another tab.
    #[error("The unlock was cancelled")]
    UnlockCancelled,
    /// The supplied secret key string was invalid.
    #[error("Invalid secret key: {0}")]
    InvalidSecretKey(String),
    /// Event signing failed.
    #[error("Signing failed: {0}")]
    SigningFailed(String),
    /// This session cannot run NIP-44. In the browser, [`AuthResult::can_sign`] being false predicts it.
    #[error(
        "This session cannot encrypt or decrypt: it is read-only, or its signer is only reachable in the browser"
    )]
    EncryptionUnavailable,
    /// NIP-44 failed, in either direction. The text may come from the signer, sanitized and capped at
    /// 200 characters. On a key session it can give a byte position within a plaintext, never its
    /// bytes.
    #[error("NIP-44 encryption or decryption failed: {0}")]
    EncryptionFailed(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::key::Keys;

    #[test]
    fn default_bunker_perms_are_unchanged() {
        assert_eq!(
            NostrAuthConfig::default().bunker_perms,
            "sign_event,get_public_key,nip44_encrypt,nip44_decrypt"
        );
    }

    #[test]
    fn method_names_are_stable() {
        assert_eq!(LoginMethod::Extension.name(), "Browser Extension");
        assert_eq!(LoginMethod::Bunker.name(), "Nostr Connect");
        assert_eq!(LoginMethod::Passkey.name(), "Passkey");
        assert_eq!(LoginMethod::ReadOnly.name(), "Read-Only");
        assert_eq!(LoginMethod::Ncryptsec.name(), "Encrypted Key");
        #[cfg(feature = "insecure_nsec_input")]
        assert_eq!(LoginMethod::RawNsec.name(), "Secret Key");
        let public_key = Keys::generate().public_key();
        let ext = AuthResult::Extension(Nip07Handle { public_key });
        assert_eq!(ext.method_name(), "Browser Extension");
        let ro = AuthResult::ReadOnly(ReadOnlyHandle { public_key });
        assert_eq!(ro.method_name(), "Read-Only");
    }

    #[test]
    #[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
    fn persisted_session_debug_redacts_secrets() {
        const SENTINEL: &str = "SENTINELSECRET";
        let public_key = Keys::generate().public_key();
        let hex = public_key.to_hex();
        let cases = [
            PersistedSession::Bunker {
                public_key,
                uri: format!("bunker://x?secret={SENTINEL}"),
                client_secret_hex: SENTINEL.to_owned(),
            },
            PersistedSession::Ncryptsec {
                public_key,
                ncryptsec: format!("ncryptsec1{SENTINEL}"),
            },
        ];
        for (session, redacted) in cases.into_iter().zip([2, 1]) {
            for text in [format!("{session:?}"), format!("{session:#?}")] {
                assert!(!text.contains(SENTINEL), "{text}");
                assert_eq!(text.matches("<redacted>").count(), redacted, "{text}");
                assert!(text.contains(&hex), "{text}");
            }
        }
        let passkey = PersistedSession::Passkey {
            public_key,
            credential_id: "credential".to_owned(),
        };
        assert!(format!("{passkey:?}").contains("credential"));
        let json = serde_json::to_string(&passkey).unwrap();
        assert_eq!(
            serde_json::from_str::<PersistedSession>(&json).unwrap(),
            passkey
        );
    }

    #[test]
    #[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
    fn persisted_session_decode_refuses_invalid_states() {
        const USER: &str = "82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2";
        const OFF_CURVE: &str = "eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34";
        let decode = |json: String| serde_json::from_str::<PersistedSession>(&json).ok();
        let read_only = |key: &str| format!(r#"{{"ReadOnly":{{"public_key":"{key}"}}}}"#);
        assert_eq!(
            decode(read_only(USER)),
            Some(PersistedSession::ReadOnly {
                public_key: PublicKey::from_hex(USER).unwrap()
            })
        );
        assert_eq!(decode(read_only(OFF_CURVE)), None);
        assert_eq!(decode(read_only("zz")), None);
        assert_eq!(decode(r#"{"Bunker":{"public_key":"x"}}"#.to_owned()), None);
        let missing = [
            r#"{"Bunker":{"public_key":"K","client_secret_hex":"cc"}}"#,
            r#"{"Bunker":{"public_key":"K","uri":"bunker://bb"}}"#,
            r#"{"Passkey":{"public_key":"K"}}"#,
            r#"{"Ncryptsec":{"public_key":"K"}}"#,
            r#"{"Unknown":{"public_key":"K"}}"#,
            r#"{"public_key":"K"}"#,
        ];
        for json in missing {
            assert_eq!(decode(json.replace('K', USER)), None, "{json}");
        }
    }

    const CRYPTSEC: &str = "ncryptsec1qgg9947rlpvqu76pj5ecreduf9jxhselq2nae2kghhvd5g7dgjtcxfqtd67p9m0w57lspw8gsq6yphnm8623nsl8xn9j4jdzz84zm3frztj3z7s35vpzmqf6ksu8r89qk5z2zxfmu5gv8th8wclt0h4p";
    const CRYPTSEC_PUBKEY: &str =
        "672a31bfc59d3f04548ec9b7daeeba2f61814e8ccc40448045007f5479f693a3";
    const CRYPTSEC_SECRET_HEX: &str =
        "3501454135014541350145413501453fefb02227e449e57cf4d3a3ce05378683";

    #[test]
    #[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
    fn ncryptsec_login_persists_only_ncryptsec_and_key() {
        use crate::signers::RawKeySession;
        let auth = AuthResult::Ncryptsec(RawKeySession::from_ncryptsec(CRYPTSEC, "nostr").unwrap());
        let saved = auth.to_persisted_session().unwrap();
        assert_eq!(
            saved,
            PersistedSession::Ncryptsec {
                public_key: PublicKey::from_hex(CRYPTSEC_PUBKEY).unwrap(),
                ncryptsec: CRYPTSEC.to_owned(),
            }
        );
        let json = serde_json::to_string(&saved).unwrap();
        assert!(!json.contains(CRYPTSEC_SECRET_HEX), "{json}");
        assert!(!json.contains("nostr\""), "{json}");
        let back: PersistedSession = serde_json::from_str(&json).unwrap();
        assert_eq!(back, saved);
    }

    #[test]
    fn ncryptsec_session_without_its_string_persists_nothing() {
        use crate::signers::RawKeySession;
        let auth = AuthResult::Ncryptsec(RawKeySession::for_tests(Keys::generate()));
        assert!(auth.to_persisted_session().is_none());
    }

    #[test]
    #[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
    fn debug_prints_variant_and_public_key_only() {
        use crate::signers::{PasskeySession, RawKeySession};
        let keys = Keys::new(
            nostr::key::SecretKey::from_hex(
                "0000000000000000000000000000000000000000000000000000000000000001",
            )
            .unwrap(),
        );
        let hex = keys.public_key().to_hex();
        let check = |name: &str, auth: &AuthResult| {
            assert_eq!(
                format!("{auth:?}"),
                format!("{name} {{ public_key: PublicKey({hex}) }}")
            );
            assert_eq!(
                format!("{auth:#?}"),
                format!("{name} {{\n    public_key: PublicKey({hex}),\n}}")
            );
        };
        #[cfg(feature = "insecure_nsec_input")]
        check(
            "RawNsec",
            &AuthResult::RawNsec(RawKeySession::for_tests(keys.clone())),
        );
        let cases = [
            (
                "Extension",
                AuthResult::Extension(Nip07Handle {
                    public_key: keys.public_key(),
                }),
            ),
            (
                "ReadOnly",
                AuthResult::ReadOnly(ReadOnlyHandle {
                    public_key: keys.public_key(),
                }),
            ),
            (
                "Ncryptsec",
                AuthResult::Ncryptsec(RawKeySession::for_tests(keys.clone())),
            ),
            (
                "Passkey",
                AuthResult::Passkey(PasskeySession::for_tests(keys, vec![7, 8, 9])),
            ),
        ];
        for (name, auth) in &cases {
            check(name, auth);
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests assert by unwrapping")]
mod persisted_session_pins {
    use super::*;

    const K: &str = "82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2";

    fn key() -> PublicKey {
        PublicKey::from_hex(K).unwrap()
    }

    fn ext() -> PersistedSession {
        PersistedSession::Extension { public_key: key() }
    }

    fn read_only() -> PersistedSession {
        PersistedSession::ReadOnly { public_key: key() }
    }

    fn bunker() -> PersistedSession {
        PersistedSession::Bunker {
            public_key: key(),
            uri: "u".to_owned(),
            client_secret_hex: "c".to_owned(),
        }
    }

    fn passkey() -> PersistedSession {
        PersistedSession::Passkey {
            public_key: key(),
            credential_id: "i".to_owned(),
        }
    }

    fn ncryptsec() -> PersistedSession {
        PersistedSession::Ncryptsec {
            public_key: key(),
            ncryptsec: "n".to_owned(),
        }
    }

    fn decode(json: &str) -> Option<PersistedSession> {
        serde_json::from_str(json).ok()
    }

    #[test]
    fn every_variant_round_trips() {
        for session in [ext(), bunker(), passkey(), read_only(), ncryptsec()] {
            let json = serde_json::to_string(&session).unwrap();
            assert_eq!(decode(&json), Some(session), "{json}");
        }
    }

    #[test]
    fn serialised_shape_is_the_variant_name_around_its_fields() {
        let at = |s: &PersistedSession| serde_json::to_string(s).unwrap();
        assert_eq!(
            at(&ext()),
            format!(r#"{{"Extension":{{"public_key":"{K}"}}}}"#)
        );
        assert_eq!(
            at(&bunker()),
            format!(r#"{{"Bunker":{{"public_key":"{K}","uri":"u","client_secret_hex":"c"}}}}"#)
        );
        assert_eq!(
            at(&passkey()),
            format!(r#"{{"Passkey":{{"public_key":"{K}","credential_id":"i"}}}}"#)
        );
        assert_eq!(
            at(&read_only()),
            format!(r#"{{"ReadOnly":{{"public_key":"{K}"}}}}"#)
        );
        assert_eq!(
            at(&ncryptsec()),
            format!(r#"{{"Ncryptsec":{{"public_key":"{K}","ncryptsec":"n"}}}}"#)
        );
        let escaped = PersistedSession::Passkey {
            public_key: key(),
            credential_id: "a\"b\\c\n\u{e9}".to_owned(),
        };
        assert_eq!(decode(&at(&escaped)), Some(escaped));
    }

    #[test]
    fn accepted_shapes() {
        let up = K.to_uppercase();
        let cases: Vec<(String, PersistedSession)> = vec![
            (format!(r#"{{"Extension":["{K}"]}}"#), ext()),
            (
                format!(r#" {{ "ReadOnly" : {{ "public_key" : "{K}" }} }} "#),
                read_only(),
            ),
            (
                format!(r#"{{"Bunker":{{"uri":"u","client_secret_hex":"c","public_key":"{K}"}}}}"#),
                bunker(),
            ),
            (
                format!(r#"{{"Bunker":{{"client_secret_hex":"c","uri":"u","public_key":"{K}"}}}}"#),
                bunker(),
            ),
            (
                format!(r#"{{"Ext\u0065nsion":{{"public_key":"{K}"}}}}"#),
                ext(),
            ),
            (
                format!(r#"{{"Extension":{{"public\u005fkey":"{K}"}}}}"#),
                ext(),
            ),
            (format!(r#"{{"Extension":{{"public_key":"{up}"}}}}"#), ext()),
            (
                format!(r#"{{"Extension":{{"public_key":"{K}00"}}}}"#),
                ext(),
            ),
            (
                format!(r#"{{"Extension":{{"public_key":"{K}","extra":1}}}}"#),
                ext(),
            ),
            (
                format!(r#"{{"Extension":{{"x":{{"a":[1,{{"b":null}}]}},"public_key":"{K}"}}}}"#),
                ext(),
            ),
            (
                format!(r#"{{"Extension":{{"public_key":"{K}","x":1,"x":2}}}}"#),
                ext(),
            ),
            (
                format!(r#"{{"Extension":{{"public_key":"{K}","uri":5,"ncryptsec":null}}}}"#),
                ext(),
            ),
            (
                format!(
                    r#"{{"Passkey":{{"public_key":"{K}","credential_id":"i","ncryptsec":1}}}}"#
                ),
                passkey(),
            ),
            (
                format!(r#"{{"Ncryptsec":{{"public_key":"{K}","ncryptsec":"n","uri":[]}}}}"#),
                ncryptsec(),
            ),
        ];
        for (json, expected) in cases {
            assert_eq!(decode(&json), Some(expected), "{json}");
        }
    }

    #[test]
    fn rejected_shapes() {
        let off_curve = "0".repeat(64);
        let cases: Vec<String> = vec![
            String::new(),
            "null".to_owned(),
            "true".to_owned(),
            "5".to_owned(),
            "[]".to_owned(),
            "{}".to_owned(),
            r#""Extension""#.to_owned(),
            format!(r#"["Extension","{K}"]"#),
            format!(r#"{{"Extension":{{"public_key":"{K}"}}}} x"#),
            format!(r#"{{"Extension":{{"public_key":"{K}"}}"#),
            format!(r#"{{"method":"Extension","public_key":"{K}"}}"#),
            format!(r#"{{"method":"ReadOnly","public_key":"{K}","uri":"u"}}"#),
            format!(r#"{{"public_key":"{K}"}}"#),
            format!(r#"{{"extension":{{"public_key":"{K}"}}}}"#),
            format!(r#"{{"RawNsec":{{"public_key":"{K}"}}}}"#),
            format!(r#"{{"Nsec":{{"public_key":"{K}"}}}}"#),
            format!(r#"{{"":{{"public_key":"{K}"}}}}"#),
            format!(r#"{{"Extension":{{"public_key":"{K}"}},"ReadOnly":{{"public_key":"{K}"}}}}"#),
            format!(r#"{{"Extension":{{"public_key":"{K}"}},"Extension":{{"public_key":"{K}"}}}}"#),
            r#"{"Extension":{}}"#.to_owned(),
            r#"{"Extension":null}"#.to_owned(),
            r#"{"Extension":"x"}"#.to_owned(),
            format!(r#"{{"Extension":{{"public_key":"{K}","public_key":"{K}"}}}}"#),
            format!(r#"{{"Extension":{{"public_key":"{off_curve}"}}}}"#),
            r#"{"Extension":{"public_key":"zz"}}"#.to_owned(),
            r#"{"Extension":{"public_key":""}}"#.to_owned(),
            format!(r#"{{"Extension":{{"public_key":"{}"}}}}"#, &K[2..]),
            r#"{"Extension":{"public_key":null}}"#.to_owned(),
            r#"{"Extension":{"public_key":5}}"#.to_owned(),
            format!(r#"{{"Extension":{{"public_key":["{K}"]}}}}"#),
            format!(r#"{{"Bunker":{{"public_key":"{K}","uri":"u"}}}}"#),
            format!(r#"{{"Bunker":{{"public_key":"{K}","client_secret_hex":"c"}}}}"#),
            format!(r#"{{"Bunker":{{"public_key":"{K}"}}}}"#),
            format!(r#"{{"Bunker":{{"public_key":"{K}","uri":null,"client_secret_hex":"c"}}}}"#),
            format!(r#"{{"Bunker":{{"public_key":"{K}","uri":"u","client_secret_hex":5}}}}"#),
            format!(r#"{{"Bunker":{{"public_key":"{K}","uri":["u"],"client_secret_hex":"c"}}}}"#),
            format!(
                r#"{{"Bunker":{{"public_key":"{K}","uri":"u","client_secret_hex":"c","uri":"u"}}}}"#
            ),
            format!(r#"{{"Passkey":{{"public_key":"{K}"}}}}"#),
            format!(r#"{{"Passkey":{{"public_key":"{K}","credential_id":1}}}}"#),
            format!(r#"{{"Passkey":{{"public_key":"{K}","credential_id":null}}}}"#),
            format!(
                r#"{{"Passkey":{{"public_key":"{K}","credential_id":"i","credential_id":"i"}}}}"#
            ),
            format!(r#"{{"Ncryptsec":{{"public_key":"{K}"}}}}"#),
            format!(r#"{{"Ncryptsec":{{"public_key":"{K}","ncryptsec":true}}}}"#),
            format!(r#"{{"Ncryptsec":{{"public_key":"{K}","uri":"u"}}}}"#),
            format!(r#"{{"ReadOnly":{{"public_key":"{off_curve}","uri":"u"}}}}"#),
        ];
        for json in cases {
            assert_eq!(decode(&json), None, "{json}");
        }
    }
}
