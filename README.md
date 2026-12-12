![Laravel Rust Passkeys](banners/laravel-rust-passkeys.png)

# Laravel Rust Passkeys

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-passkeys?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-passkeys/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-passkeys/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-passkeys/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-passkeys?style=flat-square)](LICENSE.md)

Passkeys (WebAuthn credentials) for a [Laravel for Rust](https://laravel.com/rust/docs) app: users register passkeys and sign in with them, passwordless or as a second factor. A `passkeys` table, the registration and login ceremonies with their challenge kept in the session, and sign-count tracking.

A Rust take on [spatie/laravel-passkeys](https://github.com/spatie/laravel-passkeys), the base of [filament-multifactor-passkeys](https://github.com/jeffersongoncalves/filament-multifactor-passkeys). The ceremonies are verified by [webauthn-rs](https://docs.rs/webauthn-rs). Same design as [laravel-go-passkeys](https://github.com/jeffersongoncalves/laravel-go-passkeys).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
jeffersongoncalves-laravel-rust-passkeys = "0.1"
```

```rust
providers.add(laravel_rust_passkeys::PasskeysServiceProvider);
```

| Env | Default | |
|---|---|---|
| `PASSKEYS_RP_ID` | host of `APP_URL` | the relying party id (your domain) |
| `PASSKEYS_RP_NAME` | `APP_NAME` | shown by the authenticator |
| `PASSKEYS_ORIGINS` | origin of `APP_URL` | comma separated origins allowed to answer |

## Usage

Each ceremony is a pair of routes: `begin_*` returns the JSON options for the browser (`navigator.credentials.create()` / `.get()`) and keeps the challenge in the session; `finish_*` verifies the browser's answer. A challenge is single use.

```rust
use laravel_rust_passkeys::{self as passkeys, Owner};
use laravel_rust_passkeys::webauthn::{PublicKeyCredential, RegisterPublicKeyCredential};

let owner = Owner { id: user.id.to_string(), name: user.email.clone(), display_name: user.name.clone() };

// Add a passkey (the user's own passkeys are excluded).
let options = passkeys::begin_registration(&session, &owner).await?;               // -> JSON
let key = passkeys::finish_registration(&session, &owner, "Laptop", &answer).await?; // RegisterPublicKeyCredential

// Passwordless: any passkey of the site may answer.
let options = passkeys::begin_login(&session)?;
// Second factor after a password: only this user's passkeys.
let options = passkeys::begin_login_for(&session, &owner.id).await?;

let key = passkeys::finish_login(&session, &answer).await?; // PublicKeyCredential
// key.authenticatable_id is the user to log in; sign count and last_used_at are updated.

passkeys::of(&owner.id).await?;      // the user's passkeys, oldest first
passkeys::has(&owner.id).await?;     // hasPasskeyAuthentication
passkeys::delete(&owner.id, key.id).await?;
```

Registration asks for a discoverable credential with user verification, so the same passkey works for both logins. The WebAuthn user handle is a UUID derived from the owner id (`user_handle(id)`).

## Errors

`finish_*` answer `422` without a ceremony in progress, for an unknown credential, a user handle that doesn't own the credential, or an answer that doesn't verify. An invalid relying party (no `APP_URL`, or `PASSKEYS_RP_ID` not matching the origins) fails each call with a message naming the variables.

## Testing

```bash
cargo test
```

The tests run both ceremonies against a software authenticator (`webauthn-authenticator-rs`).

## License

MIT. See [LICENSE.md](LICENSE.md).
