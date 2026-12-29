//! Login through an OpenID Connect provider, with a provider in this process.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use base64::Engine as _;
use reqwest::StatusCode;
use serde_json::{Value, json};
use sha2::Digest as _;

use crate::authenticator::b64;
use crate::common::{ADMIN_USER, Client, TestServer, eventually, totp};
use crate::hardening::{cli, cli_with};
use crate::jwt::Signer;
use crate::server;

const PUBLIC: &str = "https://ilios.example.org";
const SECRET: &str = "s3cret with & and +";

#[derive(Default)]
struct Inner {
    /// code → (nonce, challenge, claims)
    codes: HashMap<String, (String, String, Value)>,
    signer: Option<Arc<Signer>>,
    published: Vec<Value>,
    down: bool,
    key_requests: u32,
}

#[derive(Clone)]
struct Provider {
    issuer: String,
    inner: Arc<Mutex<Inner>>,
}

impl Provider {
    async fn start() -> Provider {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}/realms/test", l.local_addr().unwrap());
        let p = Provider { issuer, inner: Arc::default() };
        p.sign_with(Signer::rsa("k1"), true);
        let app = axum::Router::new()
            .route("/realms/test/.well-known/openid-configuration", get(describe))
            .route("/keys", get(keys))
            .route("/token", post(token))
            .with_state(p.clone());
        tokio::spawn(async move { axum::serve(l, app).await });
        p
    }

    fn sign_with(&self, s: Signer, publish: bool) {
        let mut i = self.inner.lock().unwrap();
        if publish {
            i.published = vec![s.jwk()];
        }
        i.signer = Some(Arc::new(s));
    }

    fn set_down(&self, down: bool) {
        self.inner.lock().unwrap().down = down;
    }

    /// The person logs in at `url`; returns the query of the way back.
    fn visit(&self, url: &str, claims: Value) -> String {
        let q = query(url);
        assert_eq!((q["response_type"].as_str(), q["code_challenge_method"].as_str()), ("code", "S256"));
        assert_eq!(q["redirect_uri"], format!("{PUBLIC}/api/v1/auth/oidc/callback"));
        let code = format!("code-{}", rand::random::<u64>());
        self.inner.lock().unwrap().codes.insert(code.clone(), (q["nonce"].clone(), q["code_challenge"].clone(), claims));
        format!("code={code}&state={}", q["state"])
    }
}

fn query(url: &str) -> HashMap<String, String> {
    reqwest::Url::parse(url).unwrap().query_pairs().into_owned().collect()
}

async fn describe(State(p): State<Provider>) -> Result<axum::Json<Value>, StatusCode> {
    if p.inner.lock().unwrap().down {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let base = p.issuer.trim_end_matches("/realms/test");
    Ok(axum::Json(json!({
        "issuer": p.issuer, "authorization_endpoint": format!("{base}/authorize?tenant=1"), "token_endpoint": format!("{base}/token"),
        "jwks_uri": format!("{base}/keys"),
    })))
}

async fn keys(State(p): State<Provider>) -> axum::Json<Value> {
    let mut i = p.inner.lock().unwrap();
    i.key_requests += 1;
    axum::Json(json!({ "keys": i.published }))
}

async fn token(State(p): State<Provider>, h: HeaderMap, Form(f): Form<HashMap<String, String>>) -> (StatusCode, axum::Json<Value>) {
    let mut i = p.inner.lock().unwrap();
    if i.down {
        return (StatusCode::BAD_GATEWAY, axum::Json(json!({})));
    }
    let expected = base64::engine::general_purpose::STANDARD.encode("ilios:s3cret%20with%20%26%20and%20%2B");
    let refuse = |e: &str| (StatusCode::BAD_REQUEST, axum::Json(json!({ "error": e, "error_description": f.get("code") })));
    if h.get("authorization").and_then(|v| v.to_str().ok()) != Some(&format!("Basic {expected}")) {
        return refuse("invalid_client");
    }
    // a code works once
    let Some((nonce, challenge, mut claims)) = i.codes.remove(&f["code"]) else { return refuse("invalid_grant") };
    if b64(&sha2::Sha256::digest(f["code_verifier"].as_bytes())) != challenge || f["grant_type"] != "authorization_code" {
        return refuse("invalid_grant");
    }
    let now = chrono::Utc::now().timestamp();
    for (k, v) in
        [("iss", json!(p.issuer)), ("aud", json!("ilios")), ("nonce", json!(nonce)), ("iat", json!(now)), ("exp", json!(now + 300))]
    {
        if claims.get(k).is_none() {
            claims[k] = v;
        }
    }
    (
        StatusCode::OK,
        axum::Json(json!({ "id_token": i.signer.as_ref().unwrap().token(&claims), "token_type": "Bearer", "access_token": "x" })),
    )
}

/// A browser: does not follow redirects and keeps the cookie of the trip.
struct Browser {
    c: Client,
    flow: Mutex<Option<String>>,
}

impl Browser {
    fn new(srv: &TestServer) -> Browser {
        Browser::of(srv.client())
    }

    fn of(mut c: Client) -> Browser {
        c.http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        Browser { c, flow: Mutex::default() }
    }

    async fn start(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let (s, b, h) = self.c.send(self.c.request(reqwest::Method::POST, path).json(&body)).await;
        for v in h.get_all("set-cookie") {
            let v = v.to_str().unwrap();
            if let Some(x) = v.strip_prefix("ilios_oidc=") {
                assert!(v.contains("HttpOnly") && v.contains("SameSite=Lax"), "{v}");
                *self.flow.lock().unwrap() = Some(x.split(';').next().unwrap().to_string());
            }
        }
        (s, b)
    }

    /// Follow the way back; returns the address the browser lands on. The
    /// session cookie is `SameSite=Strict`, so it is not sent.
    async fn back(&self, q: &str) -> String {
        let mut rb = self.c.http.get(format!("{}/auth/oidc/callback?{q}", self.c.base));
        if let Some(f) = self.flow.lock().unwrap().clone() {
            rb = rb.header("cookie", format!("ilios_oidc={f}"));
        }
        let (s, _, h) = self.c.send(rb).await;
        assert_eq!(s, StatusCode::SEE_OTHER);
        assert!(h.get_all("set-cookie").iter().any(|v| v.to_str().unwrap().starts_with("ilios_oidc=;")), "the trip is over");
        h["location"].to_str().unwrap().to_string()
    }

    async fn trip(&self, p: &Provider, path: &str, claims: Value) -> String {
        let (s, b) = self.start(path, json!({})).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        self.back(&p.visit(b["redirect_url"].as_str().unwrap(), claims)).await
    }

    async fn login(&self, p: &Provider, claims: Value) -> String {
        self.trip(p, "/auth/oidc/login/start", claims).await
    }

    /// `/auth/me`, taking over the CSRF token as the web interface does.
    async fn me(&self) -> Value {
        self.c.get("/auth/me").await.1
    }
}

fn config(p: &Provider) -> Value {
    json!({ "enabled": true, "name": "Company login", "issuer": p.issuer, "client_id": "ilios", "client_secret": SECRET })
}

fn merge(mut a: Value, b: Value) -> Value {
    for (k, v) in b.as_object().unwrap() {
        a[k] = v.clone();
    }
    a
}

async fn configured(srv: &TestServer, extra: Value) -> (Client, Provider) {
    let admin = srv.admin().await;
    let p = Provider::start().await;
    let (s, b) = admin.put("/settings/notifications.public_base_url", json!({ "value": PUBLIC })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, b) = admin.put("/auth/oidc/provider", merge(config(&p), extra)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    (admin, p)
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

#[tokio::test]
async fn provider_settings() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let p = Provider::start().await;
    assert_eq!(srv.client().get("/auth/methods").await.1["sso"], Value::Null);
    let (s, b) = srv.client().post("/auth/oidc/login/start", json!({})).await;
    assert_eq!((s, &b["error"]["code"]), (StatusCode::CONFLICT, &json!("sso_off")));

    // plain sentences for the usual mistakes
    let put = async |x: Value| {
        let (s, b) = admin.put("/auth/oidc/provider", merge(config(&p), x)).await;
        (s, b["error"]["details"]["fields"].clone())
    };
    let (s, f) = put(json!({})).await;
    assert!(s == StatusCode::UNPROCESSABLE_ENTITY && f["enabled"].as_str().unwrap().contains("public address"), "{f}");
    admin.put("/settings/notifications.public_base_url", json!({ "value": PUBLIC })).await;
    let (_, f) = put(json!({ "issuer": format!("{}/", p.issuer) })).await;
    assert!(f["issuer"].as_str().unwrap().contains("enter exactly that"), "{f}");
    let (_, f) = put(json!({ "issuer": "http://id.example.org" })).await;
    assert!(f["issuer"].as_str().unwrap().contains("https://"), "{f}");
    let (_, f) = put(json!({ "issuer": "https://169.254.169.254" })).await;
    assert!(f["issuer"].as_str().unwrap().contains("never contacted"), "{f}");
    assert!(put(json!({ "auto_create": "mapped" })).await.1["role_mapping"].is_string());

    let (s, b) = admin.put("/auth/oidc/provider", config(&p)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["redirect_uri"], format!("{PUBLIC}/api/v1/auth/oidc/callback"));
    let (_, b) = admin.get("/auth/oidc/provider").await;
    assert_eq!((&b["has_client_secret"], &b["auto_create"], &b["password_for_linked"]), (&json!(true), &json!("off"), &json!(true)));
    assert!(!b.to_string().contains("s3cret"));
    // the secret is kept for the same issuer only
    let (_, f) = put(json!({ "issuer": "https://other.example.org", "client_secret": null })).await;
    assert!(f["client_secret"].is_string(), "{f}");
    assert_eq!(put(json!({ "client_secret": null })).await.0, StatusCode::OK);
    assert_eq!(admin.get("/auth/oidc/provider").await.1["has_client_secret"], json!(true));
    assert_eq!(srv.client().get("/auth/methods").await.1["sso"]["name"], "Company login");
    let (_, b) = admin.post("/auth/oidc/provider/test", json!({ "issuer": p.issuer })).await;
    assert_eq!(b, json!({ "ok": true, "keys": 1 }));

    // administrators only, and only after a confirmation
    let op = srv.user(&admin, "oskar", "operator").await;
    assert_eq!(op.get("/auth/oidc/provider").await.0, StatusCode::FORBIDDEN);
    sqlx::query("UPDATE sessions SET confirmed_until = NULL").execute(&srv.state.db).await.unwrap();
    let (_, b) = admin.delete("/auth/oidc/provider").await;
    assert_eq!(b["error"]["code"], "reauth_required");
    srv.stop().await;
}

#[tokio::test]
async fn link_login_and_second_factor() {
    let Some(srv) = server!() else { return };
    let (admin, p) = configured(&srv, json!({ "trusted_mfa": ["mfa"] })).await;

    // nobody gets in by name or address
    let who = json!({ "sub": "abc", "preferred_username": ADMIN_USER, "email": "admin@example.org" });
    assert_eq!(Browser::new(&srv).login(&p, who.clone()).await, "/login?sso_error=sso_not_allowed");

    let a = Browser::of(admin);
    let (_, b) = a.start("/auth/oidc/link/start", json!({ "return_to": "https://evil.example" })).await;
    assert_eq!(b["error"]["code"], "validation_failed");
    assert_eq!(a.trip(&p, "/auth/oidc/link/start", who.clone()).await, "/profile?sso=linked");
    let me = a.me().await;
    assert_eq!((&me["sso"]["linked"], &me["sso"]["account"]), (&json!(true), &json!(ADMIN_USER)));

    // a login of yesterday at the provider is a login, but no confirmation
    let b = Browser::new(&srv);
    let old = merge(who.clone(), json!({ "auth_time": now() - 86_400 }));
    assert_eq!(b.login(&p, old).await, "/?sso=ok");
    let me = b.me().await;
    assert_eq!((&me["user"]["username"], &me["confirmed_until"]), (&json!(ADMIN_USER), &Value::Null));
    let (_, r) = b.c.post("/users", json!({ "username": "eve", "password": "Unrelated-Pass-2024", "role": "admin" })).await;
    assert_eq!(r["error"]["code"], "reauth_required", "{r}");
    // confirming needs a fresh login of the same person
    let confirm = "/auth/oidc/confirm/start";
    let (_, s) = b.start(confirm, json!({ "return_to": "/users" })).await;
    let url = s["redirect_url"].as_str().unwrap().to_string();
    assert_eq!((query(&url)["prompt"].as_str(), query(&url)["max_age"].as_str()), ("login", "0"));
    assert_eq!(b.back(&p.visit(&url, merge(who.clone(), json!({ "auth_time": now() - 3600 })))).await, "/users?sso_error=sso_not_fresh");
    assert_eq!(b.trip(&p, confirm, who.clone()).await, "/profile?sso_error=sso_not_fresh");
    let other = json!({ "sub": "xyz", "auth_time": now() });
    assert_eq!(b.trip(&p, confirm, other).await, "/profile?sso_error=sso_wrong_account");
    let fresh = merge(who.clone(), json!({ "auth_time": now() }));
    assert_eq!(b.trip(&p, confirm, fresh.clone()).await, "/profile?sso=confirmed");
    assert!(b.me().await["confirmed_until"].is_string());

    // with MFA in ILIOS the provider's word counts only as configured
    let secret = b.c.post("/auth/mfa/setup", json!({})).await.1["secret"].as_str().unwrap().to_string();
    let (s, en) = b.c.post("/auth/mfa/enable", json!({ "code": totp(&secret) })).await;
    assert_eq!(s, StatusCode::OK, "{en}");
    let codes = en["recovery_codes"].clone();
    let d = Browser::new(&srv);
    assert_eq!(d.login(&p, merge(fresh.clone(), json!({ "amr": ["pwd"] }))).await, "/login?sso=second_factor");
    assert_eq!(d.c.get("/auth/me").await.1["error"]["code"], "mfa_required");
    assert_eq!(d.c.get("/auth/methods").await.1["pending_second_factors"], json!(["totp", "recovery_code"]));
    assert_eq!(d.c.post("/auth/mfa/verify", json!({ "code": codes[0] })).await.0, StatusCode::OK);
    let e = Browser::new(&srv);
    assert_eq!(e.login(&p, merge(fresh.clone(), json!({ "amr": ["pwd", "mfa"] }))).await, "/?sso=ok");
    e.me().await;

    // confirmation with MFA: provider first, then the code instead of the password
    sqlx::query("UPDATE sessions SET confirmed_until = NULL").execute(&srv.state.db).await.unwrap();
    assert_eq!(e.c.post("/auth/confirm", json!({ "code": codes[1] })).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(e.trip(&p, confirm, fresh).await, "/profile?sso=second_factor");
    assert_eq!(e.me().await["confirmed_until"], Value::Null);
    let (s, r) = e.c.post("/auth/confirm", json!({ "code": codes[1] })).await;
    assert_eq!(s, StatusCode::OK, "{r}");

    assert_eq!(e.c.delete("/auth/oidc/link").await.0, StatusCode::NO_CONTENT);
    assert_eq!(Browser::new(&srv).login(&p, who).await, "/login?sso_error=sso_not_allowed");
    srv.stop().await;
}

#[tokio::test]
async fn accounts_and_roles_from_the_provider() {
    let Some(srv) = server!() else { return };
    let rules = json!([{ "group": "soc", "role": "analyst" }, { "group": "root", "role": "admin" }]);
    let (admin, p) =
        configured(&srv, json!({ "auto_create": "mapped", "role_mapping": rules, "password_for_linked": false, "trusted_mfa": ["mfa"] }))
            .await;

    assert_eq!(Browser::new(&srv).login(&p, json!({ "sub": "1", "groups": ["sales"] })).await, "/login?sso_error=sso_not_allowed");
    // the name of an existing account is not taken over
    let b = Browser::new(&srv);
    let who = json!({ "sub": "2", "preferred_username": "Admin", "name": "Ann", "email": "ann@example.org", "auth_time": now() });
    assert_eq!(b.login(&p, merge(who.clone(), json!({ "groups": ["soc"] }))).await, "/?sso=ok");
    let me = b.me().await;
    assert!(me["user"]["username"].as_str().unwrap().starts_with("Admin-"), "{me}");
    assert_eq!(
        (&me["user"]["role"], &me["user"]["email"], &me["has_password"]),
        (&json!("analyst"), &json!("ann@example.org"), &json!(false))
    );
    let id = me["user"]["id"].as_str().unwrap().to_string();
    let name = me["user"]["username"].as_str().unwrap().to_string();

    // no password works, and there is no way out of the only way in
    for pw in ["!", "", "Unrelated-Pass-2024"] {
        assert_eq!(srv.client().post("/auth/login", json!({ "username": name, "password": pw })).await.0, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(b.c.delete("/auth/oidc/link").await.1["error"]["code"], "managed_by_provider");

    // without a recent login at the provider: no way to a confirmation through a new authenticator app
    let stale = Browser::new(&srv);
    assert_eq!(stale.login(&p, merge(who.clone(), json!({ "groups": ["soc"], "auth_time": now() - 86_400 }))).await, "/?sso=ok");
    stale.me().await;
    assert_eq!(stale.c.post("/auth/mfa/setup", json!({})).await.1["error"]["code"], "reauth_required");
    assert_eq!(stale.c.post("/auth/confirm", json!({})).await.1["error"]["code"], "sso_confirm_required");

    // the role follows the groups; becoming an administrator is reported
    let again = Browser::new(&srv);
    assert_eq!(again.login(&p, merge(who.clone(), json!({ "groups": ["soc", "root"] }))).await, "/?sso=ok");
    assert_eq!(again.me().await["user"]["role"], "admin");
    eventually(async || {
        sqlx::query_scalar::<_, i32>("SELECT 1 FROM incidents WHERE title LIKE '%is now an ILIOS administrator'")
            .fetch_optional(&srv.state.db)
            .await
            .unwrap()
    })
    .await;
    assert_eq!(again.login(&p, merge(who.clone(), json!({ "groups": ["soc"] }))).await, "/?sso=ok");
    assert_eq!(b.me().await["user"]["role"], "analyst", "open sessions have the new role at once");
    // a second factor at a trusted provider satisfies the requirement for administrators, in that session
    srv.state
        .settings
        .set(&mut srv.state.db.acquire().await.unwrap(), "security.require_mfa_for_admins", &json!(true), None)
        .await
        .unwrap();
    let root = merge(who.clone(), json!({ "groups": ["root"] }));
    let (with, without) = (Browser::new(&srv), Browser::new(&srv));
    with.login(&p, merge(root.clone(), json!({ "amr": ["mfa"] }))).await;
    without.login(&p, root).await;
    assert_eq!(with.me().await["mfa_enrollment_required"], json!(false));
    assert_eq!(with.c.get("/users").await.0, StatusCode::OK);
    assert_eq!(without.c.get("/users").await.1["error"]["code"], "mfa_enrollment_required");
    srv.state
        .settings
        .set(&mut srv.state.db.acquire().await.unwrap(), "security.require_mfa_for_admins", &json!(false), None)
        .await
        .unwrap();
    // the provider manages this account
    let (s, r) = with.c.delete("/auth/oidc/link").await;
    assert_eq!((s, &r["error"]["code"]), (StatusCode::CONFLICT, &json!("managed_by_provider")), "{r}");
    // whoever leaves all groups loses what is open as well, until they are back
    let (s, tok) = with.c.post("/auth/tokens", json!({ "name": "t" })).await;
    assert_eq!(s, StatusCode::CREATED, "{tok}");
    let bearer = srv.client();
    bearer.set_bearer(Some(tok["token"].as_str().unwrap().into()));
    assert_eq!(bearer.get("/users").await.0, StatusCode::OK);
    assert_eq!(bearer.get("/auth/me").await.1["permissions"].as_array().unwrap().iter().filter(|p| **p == "updates:manage").count(), 0);
    let gone = merge(who.clone(), json!({ "groups": ["sales"] }));
    assert_eq!(Browser::new(&srv).login(&p, gone.clone()).await, "/login?sso_error=sso_not_allowed");
    assert_eq!(with.c.get("/users").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(bearer.get("/users").await.0, StatusCode::UNAUTHORIZED);
    // another role does not let them in again, an administrator who says so does
    assert_eq!(admin.get(&format!("/users/{id}")).await.1["access_lost"], json!(true));
    let (s, r) = admin.patch(&format!("/users/{id}"), json!({ "role": "viewer" })).await;
    assert_eq!((s, &r["access_lost"]), (StatusCode::OK, &json!(true)), "{r}");
    assert_eq!(Browser::new(&srv).login(&p, gone.clone()).await, "/login?sso_error=sso_not_allowed");
    let (s, r) = admin.patch(&format!("/users/{id}"), json!({ "restore_access": true })).await;
    assert_eq!((s, &r["access_lost"]), (StatusCode::OK, &json!(false)), "{r}");
    assert_eq!(Browser::new(&srv).login(&p, gone.clone()).await, "/?sso=ok");
    // from here on as if nobody had touched the account
    let follow = "UPDATE oidc_identities SET role_from_provider = true WHERE user_id = $1";
    sqlx::query(follow).bind(uuid::Uuid::parse_str(&id).unwrap()).execute(&srv.state.db).await.unwrap();
    assert_eq!(again.login(&p, merge(who.clone(), json!({ "groups": ["root"] }))).await, "/?sso=ok");
    // the group is renamed at the provider: one administrator stays in, although others have the role still
    let local = "UPDATE users SET disabled = $2 WHERE username = $1";
    sqlx::query(local).bind(ADMIN_USER).bind(true).execute(&srv.state.db).await.unwrap();
    let second = Browser::new(&srv);
    let other = json!({ "sub": "second", "preferred_username": "second" });
    assert_eq!(second.login(&p, merge(other.clone(), json!({ "groups": ["root"] }))).await, "/?sso=ok");
    for c in [gone, merge(other, json!({ "groups": ["sales"] }))] {
        assert_eq!(Browser::new(&srv).login(&p, c).await, "/login?sso_error=sso_not_allowed");
    }
    assert_eq!(again.c.get("/users").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(second.c.get("/users").await.0, StatusCode::OK);
    sqlx::query(local).bind(ADMIN_USER).bind(false).execute(&srv.state.db).await.unwrap();
    assert_eq!(again.login(&p, merge(who.clone(), json!({ "groups": ["root"] }))).await, "/?sso=ok");
    // a role given by hand stays
    let (s, r) = admin.patch(&format!("/users/{id}"), json!({ "role": "operator" })).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(again.login(&p, merge(who.clone(), json!({ "groups": ["root"] }))).await, "/?sso=ok");
    assert_eq!(again.me().await["user"]["role"], "operator");

    // it can set a password after a fresh login, but that opens nothing while linked users must use the provider
    let (s, r) = again.c.post("/auth/password", json!({ "new_password": "Another-Pass-2025" })).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let login = async || srv.client().post("/auth/login", json!({ "username": name, "password": "Another-Pass-2025" })).await;
    let (s, r) = login().await;
    assert_eq!((s, &r["error"]["code"]), (StatusCode::FORBIDDEN, &json!("sso_required")));
    // administrators always get in with the password
    srv.client().login(ADMIN_USER, crate::common::ADMIN_PASS).await;
    // with the provider switched off everybody does
    let (s, r) = admin.put("/auth/oidc/provider", merge(config(&p), json!({ "enabled": false, "password_for_linked": false }))).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(login().await.0, StatusCode::OK);
    admin.put("/auth/oidc/provider", config(&p)).await;

    admin.patch(&format!("/users/{id}"), json!({ "disabled": true })).await;
    assert_eq!(Browser::new(&srv).login(&p, who).await, "/login?sso_error=account_disabled");
    srv.stop().await;
}

#[tokio::test]
async fn hostile_answers_outage_and_key_change() {
    let Some(srv) = server!() else { return };
    let (admin, p) = configured(&srv, json!({ "auto_create": "all" })).await;
    let who = json!({ "sub": "7", "preferred_username": "greta", "auth_time": now() });
    let start = async |b: &Browser| b.start("/auth/oidc/login/start", json!({})).await.1["redirect_url"].as_str().unwrap().to_string();

    // the answer to a login somebody else started
    let (mine, theirs) = (Browser::new(&srv), Browser::new(&srv));
    let _ = start(&mine).await;
    let q = p.visit(&start(&theirs).await, who.clone());
    assert_eq!(mine.back(&q).await, "/login?sso_error=sso_failed");
    let bare = Browser::new(&srv);
    assert_eq!(bare.back(&q).await, "/login?sso_error=sso_expired");
    // a code works once
    assert_eq!(theirs.back(&q).await, "/?sso=ok");
    assert_eq!(theirs.back(&q).await, "/login?sso_error=sso_failed");
    // tokens for others
    for bad in
        [json!({ "aud": "other" }), json!({ "iss": "https://evil.example" }), json!({ "nonce": "old" }), json!({ "exp": now() - 999 })]
    {
        assert_eq!(Browser::new(&srv).login(&p, merge(who.clone(), bad)).await, "/login?sso_error=sso_failed");
    }
    // the person said no
    let b = Browser::new(&srv);
    let state = query(&start(&b).await)["state"].clone();
    assert_eq!(b.back(&format!("error=access_denied&error_description=%3Cb%3E&state={state}")).await, "/login?sso_error=sso_denied");
    // mixed up with another provider
    let b = Browser::new(&srv);
    let q = p.visit(&start(&b).await, who.clone());
    assert_eq!(b.back(&format!("{q}&iss=https%3A%2F%2Fevil.example")).await, "/login?sso_error=sso_failed");

    // the provider changed its key: noticed with the first token
    p.sign_with(Signer::ec("k2"), true);
    let cached: u32 = p.inner.lock().unwrap().key_requests;
    let b = Browser::new(&srv);
    let r = b.login(&p, who.clone()).await;
    assert!(r == "/?sso=ok" || r == "/login?sso_error=sso_failed", "{r}");
    if r != "/?sso=ok" {
        // keys are not read again within 5 seconds of the last time
        tokio::time::sleep(std::time::Duration::from_secs(6)).await;
        assert_eq!(b.login(&p, who.clone()).await, "/?sso=ok");
    }
    assert_eq!(p.inner.lock().unwrap().key_requests, cached + 1);
    p.sign_with(Signer::ec("k3"), false);
    assert_eq!(Browser::new(&srv).login(&p, who.clone()).await, "/login?sso_error=sso_failed", "a key that is not published");
    p.sign_with(Signer::ec("k2"), true);

    // outage: a plain message, and the password still works
    let b = Browser::new(&srv);
    let q = p.visit(&start(&b).await, who.clone());
    p.set_down(true);
    assert_eq!(b.back(&q).await, "/login?sso_error=sso_unavailable");
    srv.client().login(ADMIN_USER, crate::common::ADMIN_PASS).await;
    let (s, r) = admin.put("/auth/oidc/provider", config(&p)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{r}");

    // neither codes nor tokens nor the secret in the audit log
    let log: Vec<String> = sqlx::query_scalar("SELECT details::text FROM audit_log").fetch_all(&srv.state.db).await.unwrap();
    assert!(log.iter().any(|l| l.contains("sso_failed")));
    assert!(!log.iter().any(|l| l.contains("code-") || l.contains("eyJ") || l.contains("s3cret")), "{log:?}");
    srv.stop().await;
}

/// The attack: a stolen password, the thief links an account of
/// their own at the provider, and the owner's account is then recovered.
#[tokio::test]
async fn recovery_ends_a_link_somebody_added() {
    let Some(srv) = server!() else { return };
    let (admin, p) = configured(&srv, json!({ "auto_create": "all" })).await;
    let id = |me: Value| me["user"]["id"].as_str().unwrap().to_string();
    let link = async |c: Client, sub: &str| {
        let b = Browser::of(c);
        let who = json!({ "sub": sub, "preferred_username": sub, "auth_time": now() });
        assert_eq!(b.trip(&p, "/auth/oidc/link/start", who).await, "/profile?sso=linked");
        b
    };

    // a reset by an administrator
    let vera = link(srv.user(&admin, "vera", "analyst").await, "thief-1").await;
    let path = format!("/users/{}", id(vera.me().await));
    let (s, r) = admin.post(&format!("{path}/reset-mfa"), json!({})).await;
    assert_eq!((s, &r["sso"]["account"], &r["sso"]["removed"]), (StatusCode::OK, &json!("thief-1"), &json!(false)), "{r}");
    let (s, r) = admin.post(&format!("{path}/reset-password"), json!({ "new_password": "Another-Pass-2025" })).await;
    assert_eq!((s, &r["sso"]["account"], &r["sso"]["removed"]), (StatusCode::OK, &json!("thief-1"), &json!(true)), "{r}");
    let t = Browser::new(&srv);
    t.login(&p, json!({ "sub": "thief-1" })).await;
    assert_ne!(t.me().await["user"]["username"], "vera", "the thief is back in the account");

    // the same on the command line
    let walt = link(srv.user(&admin, "walt", "analyst").await, "thief-2").await;
    let (n, out) = cli(&srv, &["admin", "reset-mfa", "--username", "walt"]).await;
    assert!(n == 0 && out.contains("\"thief-2\" at the login provider still opens the account"), "{out}");
    let (n, out) = cli_with(&srv, &["admin", "reset-password", "--username", "walt"], "Another-Pass-2025\n").await;
    assert!(n == 0 && out.contains("the link with \"thief-2\" at the login provider is removed"), "{out}");
    assert_eq!(walt.c.get("/auth/me").await.0, StatusCode::UNAUTHORIZED);
    let t = Browser::new(&srv);
    t.login(&p, json!({ "sub": "thief-2" })).await;
    assert_ne!(t.me().await["user"]["username"], "walt", "the thief is back in the account");

    // the owner is told about the link, with the day it was made
    let xena = link(srv.user(&admin, "xena", "analyst").await, "xena@example.org").await;
    xena.me().await;
    let (s, r) =
        xena.c.post("/auth/password", json!({ "current_password": "Unrelated-Pass-2024", "new_password": "Another-Pass-2025" })).await;
    assert_eq!((s, &r["sso"]["account"], &r["sso"]["removed"]), (StatusCode::OK, &json!("xena@example.org"), &json!(false)), "{r}");
    assert!(r["sso"]["linked_at"].is_string(), "{r}");

    srv.stop().await;
}

/// An account the provider made has no other way in: neither a forced password
/// change nor a recovery may close it.
#[tokio::test]
async fn account_without_a_password_is_not_locked_out() {
    let Some(srv) = server!() else { return };
    let (admin, p) = configured(&srv, json!({ "auto_create": "all" })).await;
    let own = json!({ "sub": "own", "preferred_username": "yuri", "auth_time": now() });
    let y = Browser::new(&srv);
    assert_eq!(y.login(&p, own.clone()).await, "/?sso=ok");
    let path = format!("/users/{}", y.me().await["user"]["id"].as_str().unwrap());
    // also with a role given by hand, which ends the role from the provider
    assert_eq!(admin.patch(&path, json!({ "role": "analyst" })).await.0, StatusCode::OK);
    // it has no password that could be changed: asking for that would lock it out
    let (s, r) = admin.patch(&path, json!({ "must_change_password": true })).await;
    assert_eq!((s, r["error"]["details"]["fields"]["must_change_password"].is_string()), (StatusCode::UNPROCESSABLE_ENTITY, true), "{r}");
    assert_eq!(admin.patch(&path, json!({ "must_change_password": false })).await.0, StatusCode::OK);
    // and where it was asked before, there is a way through
    sqlx::query("UPDATE users SET must_change_password = true WHERE username = 'yuri'").execute(&srv.state.db).await.unwrap();
    sqlx::query("UPDATE sessions SET confirmed_until = NULL WHERE user_id = (SELECT id FROM users WHERE username = 'yuri')")
        .execute(&srv.state.db)
        .await
        .unwrap();
    let new = json!({ "new_password": "Another-Pass-2025" });
    assert_eq!(y.c.post("/auth/password", new.clone()).await.1["error"]["code"], "reauth_required");
    assert_eq!(y.trip(&p, "/auth/oidc/confirm/start", own.clone()).await, "/profile?sso=confirmed");
    assert_eq!(y.c.post("/auth/password", new).await.0, StatusCode::OK);
    let (s, r) = admin.post(&format!("{path}/reset-password"), json!({ "new_password": "Third-Pass-2026" })).await;
    assert_eq!((s, &r["sso"]["account"], &r["sso"]["removed"]), (StatusCode::OK, &json!("yuri"), &json!(false)), "{r}");
    let again = Browser::new(&srv);
    assert_eq!(again.login(&p, own).await, "/?sso=ok");
    assert_eq!(again.me().await["user"]["username"], "yuri");
    srv.stop().await;
}

/// A code after a login at the provider says nothing about how old that login is.
#[tokio::test]
async fn second_factor_does_not_refresh_an_old_provider_login() {
    let Some(srv) = server!() else { return };
    let (admin, p) = configured(&srv, json!({})).await;
    let a = Browser::of(admin);
    let who = json!({ "sub": "abc", "preferred_username": ADMIN_USER });
    assert_eq!(a.trip(&p, "/auth/oidc/link/start", merge(who.clone(), json!({ "auth_time": now() }))).await, "/profile?sso=linked");
    a.me().await;
    let secret = a.c.post("/auth/mfa/setup", json!({})).await.1["secret"].as_str().unwrap().to_string();
    let codes = a.c.post("/auth/mfa/enable", json!({ "code": totp(&secret) })).await.1["recovery_codes"].clone();

    let cases = [
        (json!({}), 0),
        (json!({ "auth_time": now() - 86_400 }), 0),
        (json!({ "auth_time": now() - 300 }), 300),
        (json!({ "auth_time": now() }), 600),
    ];
    for (i, (x, secs)) in cases.into_iter().enumerate() {
        let b = Browser::new(&srv);
        assert_eq!(b.login(&p, merge(who.clone(), x.clone())).await, "/login?sso=second_factor");
        let (s, r) = b.c.post("/auth/mfa/verify", json!({ "code": codes[i] })).await;
        assert_eq!(s, StatusCode::OK, "{r}");
        let left =
            b.me().await["confirmed_until"].as_str().map_or(0, |t| chrono::DateTime::parse_from_rfc3339(t).unwrap().timestamp() - now());
        assert!((secs - 60..=secs).contains(&left), "{x}: {left} s instead of {secs}");
    }
    // after the password the code completes a full confirmation, as before
    let c = srv.client();
    c.login(ADMIN_USER, crate::common::ADMIN_PASS).await;
    assert_eq!(c.post("/auth/mfa/verify", json!({ "code": codes[4] })).await.0, StatusCode::OK);
    assert!(c.get("/auth/me").await.1["confirmed_until"].is_string());
    srv.stop().await;
}
