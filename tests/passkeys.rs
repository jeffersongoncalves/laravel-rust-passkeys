use laravel::config::Env;
use laravel::session::Session;
use laravel::testing::prelude::*;
use laravel_rust_passkeys::webauthn::{
    CreationChallengeResponse, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse, Url,
};
use laravel_rust_passkeys::{
    Owner, Passkey, PasskeysServiceProvider, begin_login, begin_login_for, begin_registration,
    delete, finish_login, finish_registration, has, of, user_handle,
};

use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

const ORIGIN: &str = "https://example.com";

fn ana() -> Owner {
    Owner {
        id: "7".into(),
        name: "ana@example.com".into(),
        display_name: "Ana".into(),
    }
}

fn json<T: serde::Serialize>(value: laravel::Result<T>) -> laravel::Result<String> {
    Ok(serde_json::to_string(&value?)?)
}

fn new_app(db: &str) -> Application {
    let database = format!("sqlite://target/passkeys-{db}.sqlite?mode=rwc");
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            ("APP_URL", ORIGIN),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("SESSION_DRIVER", "memory"),
            ("DB_CONNECTION", "primary"),
            ("DATABASE_URL", database.as_str()),
        ]))
        .with_providers(|providers| {
            providers.add(PasskeysServiceProvider);
        })
        .with_routing(|route, _| {
            route.web(|route| {
                route.get("/register", |session: Session| async move {
                    json(begin_registration(&session, &ana()).await)
                });
                route.post("/register", |session: Session, body: String| async move {
                    let response: RegisterPublicKeyCredential = serde_json::from_str(&body)?;
                    json(finish_registration(&session, &ana(), "Laptop", &response).await)
                });
                route.get("/login", |session: Session| async move {
                    json(begin_login(&session))
                });
                route.get("/login/ana", |session: Session| async move {
                    json(begin_login_for(&session, "7").await)
                });
                route.post("/login", |session: Session, body: String| async move {
                    let response: PublicKeyCredential = serde_json::from_str(&body)?;
                    json(finish_login(&session, &response).await)
                });
            });
        })
        .refresh_database()
        .create()
}

#[tokio::test]
async fn register_then_sign_in_passwordless_and_as_second_factor() -> laravel::Result<()> {
    let app = new_app("flow");
    let origin = Url::parse(ORIGIN).unwrap();
    let mut authenticator = SoftPasskey::new(true);

    // Registration.
    let begin = app.get("/register").await;
    begin.assert_ok();
    let mut options: CreationChallengeResponse = serde_json::from_str(&begin.text())?;
    let selection = options.public_key.authenticator_selection.as_mut().unwrap();
    assert!(
        selection.require_resident_key,
        "a discoverable credential is asked"
    );
    // The soft passkey can't store resident keys.
    selection.require_resident_key = false;
    selection.resident_key = None;
    let created = authenticator
        .do_registration(origin.clone(), options)
        .expect("the soft passkey registers");
    let stored = app
        .post("/register")
        .with_cookies_from(&begin)
        .header("content-type", "application/json")
        .body(serde_json::to_string(&created)?)
        .await;
    stored.assert_ok();
    let passkey: serde_json::Value = serde_json::from_str(&stored.text())?;
    assert_eq!(passkey["name"], "Laptop");

    // A second finish without a begin is refused: a challenge is single use.
    app.post("/register")
        .with_cookies_from(&stored)
        .header("content-type", "application/json")
        .body(serde_json::to_string(&created)?)
        .await
        .assert_status(422);

    // Second factor (only Ana's passkeys), then passwordless (any passkey of the site).
    let mut allowed = Vec::new();
    for path in ["/login/ana", "/login"] {
        let begin = app.get(path).await;
        begin.assert_ok();
        let mut options: RequestChallengeResponse = serde_json::from_str(&begin.text())?;
        let discoverable = options.public_key.allow_credentials.is_empty();
        if discoverable {
            // The soft passkey can't discover its keys: hand it the list, and answer with the
            // user handle a discoverable authenticator returns (not part of the signature).
            options.public_key.allow_credentials = allowed.clone();
        } else {
            allowed = options.public_key.allow_credentials.clone();
        }
        let mut assertion = authenticator
            .do_authentication(origin.clone(), options)
            .expect("the soft passkey signs");
        if discoverable {
            assertion.response.user_handle = Some(user_handle("7").as_bytes().to_vec());
        }
        let signed = app
            .post("/login")
            .with_cookies_from(&begin)
            .header("content-type", "application/json")
            .body(serde_json::to_string(&assertion)?)
            .await;
        signed.assert_ok();
        let used: serde_json::Value = serde_json::from_str(&signed.text())?;
        assert_eq!(used["authenticatable_id"], "7", "{path}");
        assert!(!used["last_used_at"].is_null(), "{path}");
    }

    app.scope(async || {
        assert!(has("7").await?);
        let keys: Vec<Passkey> = of("7").await?;
        delete("7", keys[0].id).await?;
        assert!(!has("7").await?);
        Ok(())
    })
    .await
}
