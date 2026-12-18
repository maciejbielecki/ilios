//! Setup, login, lockout, MFA, CSRF, session expiry, API tokens.

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use crate::common::{ADMIN_PASS, ADMIN_USER, Client, totp};
use crate::server;

#[tokio::test]
async fn setup_login_csrf_and_lockout() {
    let Some(srv) = server!(|c| c.security.login_max_failures = 3) else { return };
    let c = srv.client();

    let (s, b) = c.get("/setup/status").await;
    assert_eq!((s, b["needs_setup"].clone()), (StatusCode::OK, json!(true)));
    // validation errors carry details.fields
    let (s, b) = c.post("/setup", json!({ "username": "admin", "password": "short" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert_eq!(b["error"]["code"], "validation_failed");
    assert!(b["error"]["details"]["fields"]["password"].is_string(), "{b}");

    let (s, b) = c.post("/setup", json!({ "username": ADMIN_USER, "password": ADMIN_PASS })).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (s, _) = c.post("/setup", json!({ "username": "second", "password": ADMIN_PASS })).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(c.get("/setup/status").await.1["needs_setup"], json!(false));

    // unauthenticated
    let (s, b) = c.get("/auth/me").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(b["error"]["code"], "unauthenticated");

    // login: session cookie attributes
    let resp =
        c.request(Method::POST, "/auth/login").json(&json!({ "username": ADMIN_USER, "password": ADMIN_PASS })).send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = resp.headers().get("set-cookie").unwrap().to_str().unwrap().to_string();
    assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict") && cookie.contains("Path=/"), "{cookie}");
    assert!(!cookie.contains("Secure"), "plain-HTTP test server must not set Secure: {cookie}");

    let admin = srv.client();
    let b = admin.login(ADMIN_USER, ADMIN_PASS).await;
    assert_eq!(b["mfa_required"], json!(false));
    assert!(b["permissions"].as_array().unwrap().iter().any(|p| p == "users:manage"));
    let (s, me) = admin.get("/auth/me").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["user"]["username"], ADMIN_USER);

    // CSRF: cookie-authenticated mutation without the header is refused
    let csrf = admin.csrf();
    *admin.csrf.lock().unwrap() = None;
    let (s, b) = admin.post("/systems", json!({ "name": "web" })).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(b["error"]["code"], "csrf_failed");
    *admin.csrf.lock().unwrap() = Some("wrong".into());
    assert_eq!(admin.post("/systems", json!({ "name": "web" })).await.0, StatusCode::FORBIDDEN);
    *admin.csrf.lock().unwrap() = csrf;
    assert_eq!(admin.post("/systems", json!({ "name": "web" })).await.0, StatusCode::CREATED);

    // lockout after 3 failures, even the right password is refused then
    let x = srv.client();
    for _ in 0..3 {
        let (s, b) = x.post("/auth/login", json!({ "username": ADMIN_USER, "password": "nope-nope-nope" })).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
        assert_eq!(b["error"]["code"], "invalid_credentials");
    }
    let (s, b) = x.post("/auth/login", json!({ "username": ADMIN_USER, "password": ADMIN_PASS })).await;
    assert_eq!(s, StatusCode::LOCKED, "{b}");
    assert_eq!(b["error"]["code"], "account_locked");
    // unknown users look like wrong passwords
    let (s, b) = x.post("/auth/login", json!({ "username": "ghost", "password": "whatever-123" })).await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::UNAUTHORIZED, json!("invalid_credentials")));

    // the existing session still works; logout revokes it
    assert_eq!(admin.get("/auth/me").await.0, StatusCode::OK);
    let (s, _) = admin.post("/auth/logout", json!({})).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(admin.cookie().is_none());

    // audit trail of the auth events
    let db = &srv.state.db;
    let actions: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_log ORDER BY id").fetch_all(db).await.unwrap();
    for a in ["setup.complete", "auth.login", "system.create", "auth.logout"] {
        assert!(actions.iter().any(|x| x == a), "missing audit action {a}: {actions:?}");
    }
    let denied: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'auth.login' AND outcome <> 'success'")
        .fetch_one(db)
        .await
        .unwrap();
    assert!(denied >= 4, "failed/denied logins must be audited");
    srv.stop().await;
}

#[tokio::test]
async fn mfa_enrollment_login_and_recovery() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;

    let (s, setup) = admin.post("/auth/mfa/setup", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{setup}");
    let secret = setup["secret"].as_str().unwrap().to_string();
    assert!(setup["otpauth_url"].as_str().unwrap().starts_with("otpauth://totp/"));
    let (s, _) = admin.post("/auth/mfa/enable", json!({ "code": "000000" })).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, en) = admin.post("/auth/mfa/enable", json!({ "code": totp(&secret) })).await;
    assert_eq!(s, StatusCode::OK, "{en}");
    let codes: Vec<String> = en["recovery_codes"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    assert_eq!(codes.len(), 10);
    // the secret is stored encrypted, never in clear
    let stored: Vec<u8> =
        sqlx::query_scalar("SELECT mfa_secret_enc FROM users WHERE username = $1").bind(ADMIN_USER).fetch_one(&srv.state.db).await.unwrap();
    assert!(!String::from_utf8_lossy(&stored).contains(&secret));

    // password step → pending session that cannot be used yet
    let c = srv.client();
    let b = c.login(ADMIN_USER, ADMIN_PASS).await;
    assert_eq!(b["mfa_required"], json!(true));
    assert!(b.get("user").is_none() || b["user"].is_null());
    let (s, b) = c.get("/auth/me").await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::UNAUTHORIZED, json!("mfa_required")));
    let pending_cookie = c.cookie();
    let (s, _) = c.post("/auth/mfa/verify", json!({ "code": "123456" })).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // next time step (the current one was used to enable MFA; replay is refused)
    let next = ilios_server::auth::mfa::totp_at(&secret, chrono::Utc::now().timestamp() + 30).unwrap();
    let (s, b) = c.post("/auth/mfa/verify", json!({ "code": next })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_ne!(c.cookie(), pending_cookie, "a new session token is issued after MFA");
    assert_eq!(c.get("/auth/me").await.1["mfa_enabled"], json!(true));

    // a recovery code works once
    let r = srv.client();
    r.login(ADMIN_USER, ADMIN_PASS).await;
    let (s, _) = r.post("/auth/mfa/verify", json!({ "code": codes[0] })).await;
    assert_eq!(s, StatusCode::OK);
    let r2 = srv.client();
    r2.login(ADMIN_USER, ADMIN_PASS).await;
    let (s, _) = r2.post("/auth/mfa/verify", json!({ "code": codes[0] })).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "recovery codes are single-use");

    // disabling needs password + code
    let (s, _) = c.post("/auth/mfa/disable", json!({ "password": "wrong-password", "code": codes[1] })).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, b) = c.post("/auth/mfa/disable", json!({ "password": ADMIN_PASS, "code": codes[1] })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(srv.client().login(ADMIN_USER, ADMIN_PASS).await["mfa_required"], json!(false));
    srv.stop().await;
}

#[tokio::test]
async fn require_mfa_for_admins_restricts_session() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let (s, b) = admin.put("/settings/security.require_mfa_for_admins", json!({ "value": true })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, b) = admin.get("/systems").await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("mfa_enrollment_required")));
    let (s, me) = admin.get("/auth/me").await;
    assert_eq!((s, me["mfa_enrollment_required"].clone()), (StatusCode::OK, json!(true)));
    let (s, _) = admin.post("/auth/mfa/setup", json!({})).await;
    assert_eq!(s, StatusCode::OK);
    srv.stop().await;
}

#[tokio::test]
async fn session_expiry_revocation_and_password_change() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let other = srv.client();
    other.login(ADMIN_USER, ADMIN_PASS).await;
    let (s, list) = admin.get("/auth/sessions").await;
    assert_eq!(s, StatusCode::OK);
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items.iter().filter(|i| i["current"] == json!(true)).count(), 1);

    // idle expiry
    sqlx::query("UPDATE sessions SET idle_expires_at = now() - interval '1 minute' WHERE token_hash = $1")
        .bind(ilios_server::crypto::sha256(other.cookie().unwrap().as_bytes()).to_vec())
        .execute(&srv.state.db)
        .await
        .unwrap();
    assert_eq!(other.get("/auth/me").await.0, StatusCode::UNAUTHORIZED);

    // absolute expiry
    let third = srv.client();
    third.login(ADMIN_USER, ADMIN_PASS).await;
    sqlx::query("UPDATE sessions SET expires_at = now() - interval '1 second' WHERE token_hash = $1")
        .bind(ilios_server::crypto::sha256(third.cookie().unwrap().as_bytes()).to_vec())
        .execute(&srv.state.db)
        .await
        .unwrap();
    assert_eq!(third.get("/auth/me").await.0, StatusCode::UNAUTHORIZED);

    // explicit revocation of another session
    let fourth = srv.client();
    fourth.login(ADMIN_USER, ADMIN_PASS).await;
    let list = admin.get("/auth/sessions").await.1;
    let victim =
        list["items"].as_array().unwrap().iter().find(|i| i["current"] == json!(false)).unwrap()["id"].as_str().unwrap().to_string();
    assert_eq!(admin.delete(&format!("/auth/sessions/{victim}")).await.0, StatusCode::NO_CONTENT);
    assert_eq!(fourth.get("/auth/me").await.0, StatusCode::UNAUTHORIZED);

    // password change revokes the other sessions, keeps the current one
    let fifth = srv.client();
    fifth.login(ADMIN_USER, ADMIN_PASS).await;
    let (s, b) = admin.post("/auth/password", json!({ "current_password": "bad-bad-bad", "new_password": "new-password-123" })).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    let (s, b) = admin.post("/auth/password", json!({ "current_password": ADMIN_PASS, "new_password": "new-password-123" })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(fifth.get("/auth/me").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(admin.get("/auth/me").await.0, StatusCode::OK);
    srv.client().login(ADMIN_USER, "new-password-123").await;
    srv.stop().await;
}

#[tokio::test]
async fn api_tokens_scopes_and_revocation() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let (s, b) = admin.post("/auth/tokens", json!({ "name": "ci", "scopes": ["systems:read", "events:read"] })).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let token = b["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("ilios_pat_"));
    let id = b["record"]["id"].as_str().unwrap().to_string();
    // only the hash is stored
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE token_prefix = $1 AND token_hash <> $2::bytea")
        .bind(b["record"]["token_prefix"].as_str().unwrap())
        .bind(token.as_bytes())
        .fetch_one(&srv.state.db)
        .await
        .unwrap();
    assert_eq!(n, 1);

    let t = Client::new(&srv.base);
    t.set_bearer(Some(token.clone()));
    assert_eq!(t.get("/systems").await.0, StatusCode::OK);
    // no CSRF needed for bearer tokens, but scopes apply
    let (s, b) = t.post("/systems", json!({ "name": "x" })).await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("forbidden")));
    assert_eq!(t.get("/users").await.0, StatusCode::FORBIDDEN);
    // account-security operations need an interactive session
    let (s, b) = t.post("/auth/tokens", json!({ "name": "nested" })).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");

    // a scope the creator does not have is refused
    let viewer = srv.user(&admin, "vera", "viewer").await;
    let (s, b) = viewer.post("/auth/tokens", json!({ "name": "x", "scopes": ["users:manage"] })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");

    // expired tokens are refused
    let (_, b) = admin.post("/auth/tokens", json!({ "name": "short" })).await;
    let short = b["token"].as_str().unwrap().to_string();
    sqlx::query("UPDATE api_tokens SET expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(b["record"]["id"].as_str().unwrap().parse::<uuid::Uuid>().unwrap())
        .execute(&srv.state.db)
        .await
        .unwrap();
    let e = Client::new(&srv.base);
    e.set_bearer(Some(short));
    assert_eq!(e.get("/systems").await.0, StatusCode::UNAUTHORIZED);

    // revocation
    assert_eq!(admin.delete(&format!("/auth/tokens/{id}")).await.0, StatusCode::NO_CONTENT);
    assert_eq!(t.get("/systems").await.0, StatusCode::UNAUTHORIZED);
    let (_, list) = admin.get("/auth/tokens").await;
    assert!(list["items"].as_array().unwrap().iter().all(|i: &Value| i.get("token").is_none()));
    srv.stop().await;
}
