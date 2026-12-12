//! Passkeys (WebAuthn credentials) for a Laravel for Rust app: users register passkeys and sign
//! in with them, passwordless or as a second factor. A `passkeys` table, the registration and
//! login ceremonies with their challenge kept in the session, and sign-count tracking.
//!
//! A Rust take on spatie/laravel-passkeys, the base of filament-multifactor-passkeys. The
//! ceremonies are verified by [webauthn-rs](https://docs.rs/webauthn-rs).

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::db::Json;
use laravel::foundation::ServiceProvider;
use laravel::model::{create, model};
use laravel::session::Session;
use laravel::time::Timestamp;
use uuid::Uuid;
use webauthn_rs::prelude::{
    CreationChallengeResponse, DiscoverableAuthentication, Passkey as Credential,
    PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse, Url,
};
use webauthn_rs::{Webauthn, WebauthnBuilder};

pub use webauthn_rs::prelude as webauthn;

/// A registered passkey. `authenticatable_id` is the owner's id.
#[model(table = "passkeys")]
pub struct Passkey {
    pub id: i64,
    pub authenticatable_id: String,
    pub name: String,
    /// Base64url.
    pub credential_id: String,
    #[serde(skip)]
    pub data: Json<Credential>,
    pub last_used_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// The relying party: the site the passkeys belong to.
#[derive(Clone)]
pub struct PasskeysConfig {
    /// `PASSKEYS_RP_ID`, default the host of `APP_URL`.
    pub rp_id: String,
    /// `PASSKEYS_RP_NAME`, default `APP_NAME`.
    pub rp_name: String,
    /// `PASSKEYS_ORIGINS` (comma separated), default the origin of `APP_URL`.
    pub origins: Vec<String>,
    webauthn: Option<Arc<Webauthn>>,
}

fn build(rp_id: &str, rp_name: &str, origins: &[String]) -> Result<Webauthn, String> {
    let origins: Vec<Url> = origins
        .iter()
        .map(|o| Url::parse(o.trim()).map_err(|e| format!("origin {o:?}: {e}")))
        .collect::<Result<_, _>>()?;
    let first = origins.first().ok_or("no origin")?;
    let mut builder = WebauthnBuilder::new(rp_id, first)
        .map_err(|e| e.to_string())?
        .rp_name(rp_name);
    for origin in &origins[1..] {
        builder = builder.append_allowed_origin(origin);
    }
    builder.build().map_err(|e| e.to_string())
}

fn webauthn() -> laravel::Result<Arc<Webauthn>> {
    laravel::config::config()
        .get::<PasskeysConfig>()
        .and_then(|c| c.webauthn.clone())
        .ok_or_else(|| {
            laravel::Error::msg(
                "passkeys: invalid relying party (set APP_URL, or PASSKEYS_RP_ID and PASSKEYS_ORIGINS)",
            )
        })
}

/// The user a passkey belongs to: its id and the names the authenticator shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub id: String,
    /// Such as the email.
    pub name: String,
    pub display_name: String,
}

/// The WebAuthn user handle of an owner id: a UUID derived from it.
#[must_use]
pub fn user_handle(owner_id: &str) -> Uuid {
    Uuid::new_v5(&Uuid::NAMESPACE_OID, owner_id.as_bytes())
}

fn invalid(e: impl std::fmt::Display) -> laravel::Error {
    laravel::abort_with(422, format!("passkeys: {e}"))
}

/// A user's passkeys, oldest first.
///
/// # Errors
///
/// Fails when the query fails.
pub async fn of(owner_id: &str) -> laravel::Result<Vec<Passkey>> {
    Passkey::query()
        .filter(Passkey::authenticatable_id.eq(owner_id.to_owned()))
        .order_by(Passkey::id)
        .get()
        .await
}

/// Whether a user has a passkey (`hasPasskeyAuthentication` in the Filament plugin).
///
/// # Errors
///
/// Fails when the query fails.
pub async fn has(owner_id: &str) -> laravel::Result<bool> {
    Passkey::query()
        .filter(Passkey::authenticatable_id.eq(owner_id.to_owned()))
        .exists()
        .await
}

/// Removes one of a user's passkeys.
///
/// # Errors
///
/// Fails when the query fails.
pub async fn delete(owner_id: &str, id: i64) -> laravel::Result<()> {
    Passkey::query()
        .filter(Passkey::authenticatable_id.eq(owner_id.to_owned()) & Passkey::id.eq(id))
        .delete()
        .await?;
    Ok(())
}

const REGISTRATION: &str = "passkeys.registration";
const LOGIN: &str = "passkeys.login";
const DISCOVERABLE: &str = "passkeys.discoverable";

/// The error of a finish call without its begin in this session (or a second finish: a
/// challenge is single use).
pub const NO_CEREMONY: &str = "passkeys: no ceremony in progress";

fn pull<T: serde::de::DeserializeOwned>(session: &Session, key: &str) -> laravel::Result<T> {
    let state = session.pull::<T>(key);
    state.ok_or_else(|| laravel::abort_with(422, NO_CEREMONY))
}

/// Starts adding a passkey for `owner` and returns the options for the browser's
/// `navigator.credentials.create()` (send them as JSON). The owner's passkeys are excluded.
///
/// # Errors
///
/// When the relying party is invalid or a query fails.
pub async fn begin_registration(
    session: &Session,
    owner: &Owner,
) -> laravel::Result<CreationChallengeResponse> {
    let exclude = of(&owner.id)
        .await?
        .into_iter()
        .map(|k| k.data.0.cred_id().clone())
        .collect::<Vec<_>>();
    let (mut options, state) = webauthn()?
        .start_passkey_registration(
            user_handle(&owner.id),
            &owner.name,
            &owner.display_name,
            Some(exclude),
        )
        .map_err(invalid)?;
    // A discoverable credential, so the passkey also works passwordless (begin_login).
    if let Some(selection) = options.public_key.authenticator_selection.as_mut() {
        selection.require_resident_key = true;
        selection.resident_key = Some(webauthn_rs_proto::ResidentKeyRequirement::Required);
    }
    session.put(REGISTRATION, &state);
    Ok(options)
}

/// Verifies the browser's answer (the created credential) and stores the passkey under `name`.
///
/// # Errors
///
/// `422` without a ceremony in progress or when the answer doesn't verify; a database failure.
pub async fn finish_registration(
    session: &Session,
    owner: &Owner,
    name: &str,
    response: &RegisterPublicKeyCredential,
) -> laravel::Result<Passkey> {
    let state: PasskeyRegistration = pull(session, REGISTRATION)?;
    let credential = webauthn()?
        .finish_passkey_registration(response, &state)
        .map_err(invalid)?;
    create!(Passkey {
        authenticatable_id: owner.id.clone(),
        name: name.to_owned(),
        credential_id: URL_SAFE_NO_PAD.encode(credential.cred_id()),
        data: Json(credential),
    })
    .await
}

/// Starts a passwordless login and returns the options for the browser's
/// `navigator.credentials.get()`: any passkey of this site may answer.
///
/// # Errors
///
/// When the relying party is invalid.
pub fn begin_login(session: &Session) -> laravel::Result<RequestChallengeResponse> {
    let (options, state) = webauthn()?
        .start_discoverable_authentication()
        .map_err(invalid)?;
    session.forget(LOGIN);
    session.put(DISCOVERABLE, &state);
    Ok(options)
}

/// Starts a login limited to one user's passkeys (the second factor after a password).
///
/// # Errors
///
/// `422` when the user has no passkey; when the relying party is invalid or a query fails.
pub async fn begin_login_for(
    session: &Session,
    owner_id: &str,
) -> laravel::Result<RequestChallengeResponse> {
    let keys: Vec<Credential> = of(owner_id).await?.into_iter().map(|k| k.data.0).collect();
    let (options, state) = webauthn()?
        .start_passkey_authentication(&keys)
        .map_err(invalid)?;
    session.forget(DISCOVERABLE);
    session.put(LOGIN, &state);
    Ok(options)
}

/// Verifies the browser's answer (the assertion) and returns the passkey used; its
/// `authenticatable_id` is the user to log in. The sign count and `last_used_at` are updated.
///
/// # Errors
///
/// `422` without a ceremony in progress, for an unknown credential or when the answer doesn't
/// verify; a database failure.
pub async fn finish_login(
    session: &Session,
    response: &PublicKeyCredential,
) -> laravel::Result<Passkey> {
    let discoverable = session.get::<DiscoverableAuthentication>(DISCOVERABLE);
    let user_scoped = session.get::<PasskeyAuthentication>(LOGIN);
    session.forget(DISCOVERABLE);
    session.forget(LOGIN);
    if discoverable.is_none() && user_scoped.is_none() {
        return Err(laravel::abort_with(422, NO_CEREMONY));
    }
    let credential_id = URL_SAFE_NO_PAD.encode(response.get_credential_id());
    let mut key = Passkey::query()
        .filter(Passkey::credential_id.eq(credential_id))
        .first()
        .await?
        .ok_or_else(|| invalid("unknown credential"))?;
    let webauthn = webauthn()?;
    let result = match (discoverable, user_scoped) {
        (Some(state), _) => {
            let (handle, _) = webauthn
                .identify_discoverable_authentication(response)
                .map_err(invalid)?;
            if handle != user_handle(&key.authenticatable_id) {
                return Err(invalid("the user handle doesn't own this credential"));
            }
            webauthn
                .finish_discoverable_authentication_v2(response, state, &key.data.0)
                .map_err(invalid)?
        }
        (None, Some(state)) => webauthn
            .finish_passkey_authentication(response, &state)
            .map_err(invalid)?,
        (None, None) => unreachable!("checked above"),
    };
    key.data.0.update_credential(&result);
    let now = laravel::now().timestamp();
    Passkey::query()
        .filter(Passkey::id.eq(key.id))
        .update()
        .data(key.data.clone())
        .last_used_at(Some(now))
        .await?;
    key.last_used_at = Some(now);
    Ok(key)
}

/// Registers the `passkeys` migration and builds the relying party from `APP_URL`, `APP_NAME`
/// and `PASSKEYS_*`.
pub struct PasskeysServiceProvider;

impl ServiceProvider for PasskeysServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let app_url: String = env.get("APP_URL").unwrap_or_default();
        let parsed = Url::parse(&app_url).ok();
        let host = parsed
            .as_ref()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_default();
        let origin = parsed
            .as_ref()
            .map(|u| u.origin().ascii_serialization())
            .filter(|o| o != "null");
        let rp_id = env.get("PASSKEYS_RP_ID").unwrap_or(host);
        let rp_name = env
            .get("PASSKEYS_RP_NAME")
            .or_else(|| env.get("APP_NAME"))
            .unwrap_or_else(|| "Laravel".to_owned());
        let origins: Vec<String> = env
            .get::<String>("PASSKEYS_ORIGINS")
            .map(|o| o.split(',').map(str::to_owned).collect())
            .unwrap_or_else(|| origin.into_iter().collect());
        let webauthn = build(&rp_id, &rp_name, &origins).ok().map(Arc::new);
        config.set(PasskeysConfig {
            rp_id,
            rp_name,
            origins,
            webauthn,
        });
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
    }
}

laravel::db::migrations!(fn migrations = "database/migrations");
