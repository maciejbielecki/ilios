//! Passkeys: registration, second factor, login without a password,
//! confirmation, removal and recovery, with a software authenticator.

use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::authenticator::Authenticator;
use crate::common::{ADMIN_PASS, ADMIN_USER, Client, TestServer, eventually, totp};
use crate::hardening::cli;
use crate::server;

const ADDRESS: &str = "https://ilios.example.org";

async fn set_address(admin: &Client, address: &str) {
    let (s, b) = admin.put("/settings/notifications.public_base_url", json!({ "value": address })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

async fn add(c: &Client, a: &mut Authenticator, name: &str) -> Value {
    let (s, o) = c.post("/auth/passkeys/register/options", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{o}");
    let (s, b) = c.post("/auth/passkeys", json!({ "name": name, "credential": a.create(&o["publicKey"]) })).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    b
}

/// Password step, then the options for the passkey.
async fn password_step(srv: &TestServer) -> (Client, Value) {
    let c = srv.client();
    let b = c.login(ADMIN_USER, ADMIN_PASS).await;
    assert_eq!(b["mfa_required"], json!(true), "{b}");
    let (s, o) = c.post("/auth/mfa/passkey/options", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{o}");
    (c, o["publicKey"].clone())
}

async fn passwordless(srv: &TestServer, a: &mut Authenticator) -> (Client, StatusCode, Value) {
    let c = srv.client();
    let (s, o) = c.post("/auth/passkeys/login/options", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{o}");
    assert_eq!((&o["publicKey"]["allowCredentials"], &o["publicKey"]["userVerification"]), (&json!([]), &json!("required")));
    let (s, b) = c.post("/auth/passkeys/login", json!({ "credential": a.get(&o["publicKey"]) })).await;
    (c, s, b)
}

fn code(b: &Value) -> &str {
    b["error"]["code"].as_str().unwrap_or("")
}

#[tokio::test]
async fn passkey_as_second_factor_login_and_confirmation() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;

    // without a suitable address: a plain sentence instead of a browser error
    let (s, b) = admin.post("/auth/passkeys/register/options", json!({})).await;
    assert_eq!((s, code(&b)), (StatusCode::CONFLICT, "passkeys_unavailable"), "{b}");
    set_address(&admin, "https://192.168.1.10:8443").await;
    let (_, b) = admin.post("/auth/passkeys/register/options", json!({})).await;
    assert!(b["error"]["message"].as_str().unwrap().contains("IP address"), "{b}");
    assert!(admin.get("/auth/passkeys").await.1["unavailable"].as_str().unwrap().contains("IP address"));
    set_address(&admin, ADDRESS).await;
    assert_eq!(srv.client().get("/auth/methods").await.1["passkey"], json!(false));

    let mut key = Authenticator::new(-7, ADDRESS);
    let added = add(&admin, &mut key, "Laptop").await;
    assert_eq!(added["recovery_codes"].as_array().unwrap().len(), 10);
    assert_eq!(added["passkey"]["usable"], json!(true));
    let me = admin.get("/auth/me").await.1;
    assert_eq!((&me["mfa_enabled"], &me["second_factors"]), (&json!(true), &json!(["passkey", "recovery_code"])));
    assert_eq!(srv.client().get("/auth/methods").await.1["passkey"], json!(true));

    // the second passkey brings no new codes; the same one cannot be added twice
    let mut second = Authenticator::new(-8, ADDRESS);
    let more = add(&admin, &mut second, "Security key").await;
    assert_eq!(more["recovery_codes"], json!([]));
    let (_, o) = admin.post("/auth/passkeys/register/options", json!({})).await;
    assert_eq!(o["publicKey"]["excludeCredentials"].as_array().unwrap().len(), 2);
    let (s, b) = admin.post("/auth/passkeys", json!({ "name": "again", "credential": key.create(&o["publicKey"]) })).await;
    assert_eq!((s, code(&b)), (StatusCode::CONFLICT, "passkey_exists"));

    // second factor
    let (c, o) = password_step(&srv).await;
    let answer = key.get(&o);
    let (s, b) = c.post("/auth/mfa/verify", json!({ "passkey": answer })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["user"]["username"], ADMIN_USER);
    assert_eq!(c.get("/auth/me").await.0, StatusCode::OK);
    // the answer to one login is worthless in the next
    let (c, _) = password_step(&srv).await;
    let (s, b) = c.post("/auth/mfa/verify", json!({ "passkey": answer })).await;
    assert_eq!((s, code(&b)), (StatusCode::UNAUTHORIZED, "passkey_rejected"), "{b}");
    assert_eq!(c.post("/auth/mfa/verify", json!({})).await.0, StatusCode::UNPROCESSABLE_ENTITY);

    // login without a password, but not without a PIN or fingerprint
    let (c, s, b) = passwordless(&srv, &mut second).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    second.verifies_user = false;
    let (_, s, b) = passwordless(&srv, &mut second).await;
    assert_eq!((s, code(&b)), (StatusCode::UNAUTHORIZED, "passkey_rejected"));
    assert!(b["error"]["message"].as_str().unwrap().contains("fingerprint"), "{b}");

    // confirmation: a verified passkey alone, an unverified one next to the password
    sqlx::query("UPDATE sessions SET confirmed_until = NULL").execute(&srv.state.db).await.unwrap();
    let id = more["passkey"]["id"].as_str().unwrap().to_string();
    let (s, b) = c.delete(&format!("/auth/passkeys/{id}")).await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "reauth_required"));
    let options = async || c.post("/auth/confirm/passkey/options", json!({})).await.1["publicKey"].clone();
    let (s, b) = c.post("/auth/confirm", json!({ "passkey": second.get(&options().await) })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let body = json!({ "password": "wrong-password-1", "passkey": second.get(&options().await) });
    assert_eq!(c.post("/auth/confirm", body).await.0, StatusCode::UNAUTHORIZED);
    let body = json!({ "password": ADMIN_PASS, "passkey": second.get(&options().await) });
    assert_eq!(c.post("/auth/confirm", body).await.0, StatusCode::OK);
    sqlx::query("UPDATE sessions SET confirmed_until = NULL").execute(&srv.state.db).await.unwrap();
    // an answer made in another session does not count
    let foreign = key.get(&admin.post("/auth/confirm/passkey/options", json!({})).await.1["publicKey"]);
    let (s, b) = c.post("/auth/confirm", json!({ "passkey": foreign })).await;
    assert_eq!((s, code(&b)), (StatusCode::UNAUTHORIZED, "passkey_rejected"));
    let (s, b) = c.post("/auth/confirm", json!({ "passkey": key.get(&options().await) })).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    // rename and remove; with the last factor MFA is off
    let (s, b) = c.patch(&format!("/auth/passkeys/{id}"), json!({ "name": "Blue key" })).await;
    assert_eq!((s, &b["name"]), (StatusCode::OK, &json!("Blue key")));
    assert_eq!(c.delete(&format!("/auth/passkeys/{id}")).await.1["mfa_enabled"], json!(true));
    let first = added["passkey"]["id"].as_str().unwrap();
    assert_eq!(c.delete(&format!("/auth/passkeys/{first}")).await.1["mfa_enabled"], json!(false));
    assert_eq!(c.get("/auth/me").await.1["second_factors"], json!([]));
    assert_eq!(srv.client().login(ADMIN_USER, ADMIN_PASS).await["mfa_required"], json!(false));
    srv.stop().await;
}

#[tokio::test]
async fn copied_passkey_is_refused_and_reported() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    set_address(&admin, ADDRESS).await;
    let mut key = Authenticator::new(-257, ADDRESS);
    add(&admin, &mut key, "Laptop").await;
    assert_eq!(passwordless(&srv, &mut key).await.1, StatusCode::OK);
    key.counter = 0; // the copy counts on its own
    let (_, s, b) = passwordless(&srv, &mut key).await;
    assert_eq!((s, code(&b)), (StatusCode::UNAUTHORIZED, "passkey_rejected"));
    assert!(b["error"]["message"].as_str().unwrap().contains("copied"), "{b}");
    let title: String = eventually(async || {
        sqlx::query_scalar("SELECT title FROM incidents WHERE title LIKE 'A passkey of%'").fetch_optional(&srv.state.db).await.unwrap()
    })
    .await;
    assert!(title.contains(ADMIN_USER));

    // disabled accounts stay out, also with a passkey
    let bob = srv.user(&admin, "bob", "viewer").await;
    let mut bobs = Authenticator::new(-7, ADDRESS);
    add(&bob, &mut bobs, "Phone").await;
    let id = bob.get("/auth/me").await.1["user"]["id"].as_str().unwrap().to_string();
    assert_eq!(admin.patch(&format!("/users/{id}"), json!({ "disabled": true })).await.0, StatusCode::OK);
    let (_, s, b) = passwordless(&srv, &mut bobs).await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "account_disabled"));
    srv.stop().await;
}

#[tokio::test]
async fn passkey_next_to_an_authenticator_app_and_recovery() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    set_address(&admin, ADDRESS).await;
    let bob = srv.user(&admin, "bob", "admin").await;
    let ola = srv.user(&admin, "ola", "admin").await;
    let id = bob.get("/auth/me").await.1["user"]["id"].as_str().unwrap().to_string();

    // a passkey satisfies the requirement for administrators
    let (s, b) = admin.put("/settings/security.require_mfa_for_admins", json!({ "value": true })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (_, b) = bob.get("/users").await;
    assert_eq!(code(&b), "mfa_enrollment_required");
    let mut key = Authenticator::new(-7, ADDRESS);
    let codes = add(&bob, &mut key, "Laptop").await["recovery_codes"].clone();
    assert_eq!(bob.get("/users").await.0, StatusCode::OK);

    // a screen left open is not enough to add an app next to the passkey
    let confirmed = async |on: bool| {
        let to = if on { "now() + interval '5 minutes'" } else { "NULL" };
        sqlx::query(sqlx::AssertSqlSafe(format!("UPDATE sessions SET confirmed_until = {to}"))).execute(&srv.state.db).await.unwrap();
    };
    confirmed(false).await;
    assert_eq!(code(&bob.post("/auth/mfa/setup", json!({})).await.1), "reauth_required");
    // but the first factor, which administrators are sent to add here, needs no more than the login
    let secret = ola.post("/auth/mfa/setup", json!({})).await.1["secret"].as_str().unwrap().to_string();
    let (s, b) = ola.post("/auth/mfa/enable", json!({ "code": totp(&secret) })).await;
    assert_eq!((s, b["recovery_codes"].as_array().unwrap().len()), (StatusCode::OK, 10));
    confirmed(true).await;

    // the app can be added and removed while the passkey stays
    let secret = bob.post("/auth/mfa/setup", json!({})).await.1["secret"].as_str().unwrap().to_string();
    let (s, b) = bob.post("/auth/mfa/disable", json!({ "password": "Unrelated-Pass-2024", "code": codes[0] })).await;
    assert_eq!((s, code(&b)), (StatusCode::CONFLICT, "no_authenticator_app"));
    confirmed(false).await;
    assert_eq!(code(&bob.post("/auth/mfa/enable", json!({ "code": totp(&secret) })).await.1), "reauth_required");
    confirmed(true).await;
    // the codes that came with the passkey stay valid (used below), so there are no new ones
    let (s, b) = bob.post("/auth/mfa/enable", json!({ "code": totp(&secret) })).await;
    assert_eq!((s, &b["recovery_codes"]), (StatusCode::OK, &json!([])), "{b}");
    assert_eq!(bob.get("/auth/me").await.1["second_factors"], json!(["totp", "passkey", "recovery_code"]));
    let (s, b) = bob.post("/auth/mfa/disable", json!({ "password": "Unrelated-Pass-2024", "code": codes[0] })).await;
    assert_eq!((s, &b["mfa_enabled"]), (StatusCode::OK, &json!(true)), "{b}");

    // ILIOS moved to another address: the passkey is useless there, a recovery code still works
    let c = srv.client();
    srv.state
        .settings
        .set(&mut srv.state.db.acquire().await.unwrap(), "notifications.public_base_url", &json!("https://new.example.org"), None)
        .await
        .unwrap();
    let b = c.login("bob", "Unrelated-Pass-2024").await;
    assert_eq!(b["methods"], json!(["recovery_code"]), "{b}");
    assert_eq!(c.post("/auth/mfa/passkey/options", json!({})).await.1["error"]["code"], "no_passkey");
    let (s, b) = c.post("/auth/mfa/verify", json!({ "code": codes[1] })).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    // the command line removes passkeys as well
    let (status, said) = cli(&srv, &["admin", "reset-mfa", "--username", "bob"]).await;
    assert!(status == 0 && said.contains("1 passkey(s) removed"), "{said}");
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM passkeys WHERE user_id = $1::uuid").bind(&id).fetch_one(&srv.state.db).await.unwrap();
    assert_eq!(left, 0);
    assert_eq!(srv.client().login("bob", "Unrelated-Pass-2024").await["mfa_required"], json!(false));
    srv.stop().await;
}
