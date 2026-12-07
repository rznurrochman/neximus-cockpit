//! HTTP-level tests of phase 12 / F4 against a real (temporary) panel database: passkey registration and login with a
//! software authenticator, passkey as second factor, the 2FA policy, the IP allowlist with its anti-lockout
//! confirmation, "log out everywhere" and the CLI reset.
use crate::state::{AppState, Config};
use crate::webauthn::{b64, soft::SoftKey};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use tower::ServiceExt;

const HOST: &str = "panel.example.com";
const ORIGIN: &str = "https://panel.example.com";
const PW: &str = "correct-horse-battery";

async fn setup(name: &str) -> (AppState, Router) {
    let dir = std::env::temp_dir().join(format!("cockpit-f4-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let db = crate::db::open(&dir.join("t.db")).await.unwrap();
    let cfg = Config {
        listen: "127.0.0.1:0".into(),
        db_path: dir.join("t.db"),
        key_file: dir.join("secret.key"),
        agent_socket: dir.join("agent.sock"),
        secure_cookies: true,
        dev_origin: None,
    };
    let state = AppState {
        cfg: Arc::new(cfg.clone()),
        db,
        agent: crate::agent::AgentClient::new(cfg.agent_socket.clone()),
        vault: crate::crypto::Vault::from_key([7u8; 32]),
        jwt_key: Arc::new(vec![3u8; 32]),
        jobs: Default::default(),
        docker: None,
        limiter: Default::default(),
        stats: Default::default(),
    };
    crate::db::upsert_admin(&state, "andi", PW, None).await.unwrap();
    crate::db::set_setting(&state, "panel_domain", HOST).await.unwrap();
    let app = crate::routes::api().with_state(state.clone());
    (state, app)
}

struct Res {
    status: StatusCode,
    body: Value,
    cookies: Vec<String>,
}

async fn call(app: &Router, method: Method, path: &str, host: &str, ip: &str, token: Option<&str>, cookie: Option<&str>, body: Option<Value>) -> Res {
    let mut b = Request::builder().method(method).uri(path).header(header::HOST, host).header("x-real-ip", ip).header(header::USER_AGENT, "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0");
    if let Some(t) = token {
        b = b.header("x-cockpit-token", t);
    }
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    let mut req = match body {
        Some(v) => b.header(header::CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    req.extensions_mut().insert(ConnectInfo::<SocketAddr>("127.0.0.1:40000".parse().unwrap()));
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let cookies = res.headers().get_all(header::SET_COOKIE).iter().filter_map(|v| v.to_str().ok()).map(|v| v.split(';').next().unwrap_or("").to_string()).collect();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Res { status, body, cookies }
}

async fn login(app: &Router, ip: &str) -> Res {
    call(app, Method::POST, "/api/auth/login", HOST, ip, None, None, Some(json!({"username": "andi", "password": PW}))).await
}

fn token(r: &Res) -> String {
    r.body["access_token"].as_str().unwrap_or_else(|| panic!("no token: {} {}", r.status, r.body)).to_string()
}

/// Register a soft passkey for the logged-in user; returns the authenticator.
async fn register(app: &Router, tok: &str, seed: u8) -> SoftKey {
    let start = call(app, Method::POST, "/api/account/passkeys/register/start", HOST, "198.51.100.1", Some(tok), None, Some(json!({"name": "Laptop", "password": PW}))).await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    assert_eq!(start.body["options"]["rp"]["id"], HOST);
    let challenge = start.body["options"]["challenge"].as_str().unwrap().to_string();
    let key = SoftKey::new(seed);
    let (cd, att) = key.register(HOST, &challenge, ORIGIN);
    let fin = call(
        app,
        Method::POST,
        "/api/account/passkeys/register/finish",
        HOST,
        "198.51.100.1",
        Some(tok),
        None,
        Some(json!({"challenge_id": start.body["challenge_id"], "name": "Laptop", "credential": {
            "id": b64(&key.id), "rawId": b64(&key.id), "type": "public-key",
            "response": {"clientDataJSON": b64(&cd), "attestationObject": b64(&att), "transports": ["internal", "bogus"]}
        }})),
    )
    .await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    assert_eq!(fin.body["transports"], json!(["internal"]));
    key
}

fn assertion(key: &mut SoftKey, challenge: &str, handle: Option<&[u8]>) -> Value {
    let (cd, ad, sig) = key.assert(HOST, challenge, ORIGIN);
    json!({"id": b64(&key.id), "rawId": b64(&key.id), "type": "public-key",
        "response": {"clientDataJSON": b64(&cd), "authenticatorData": b64(&ad), "signature": b64(&sig), "userHandle": handle.map(b64)}})
}

#[tokio::test]
async fn passkey_register_and_passwordless_login() {
    let (state, app) = setup("pk").await;
    // IP hosts cannot use passkeys
    let m = call(&app, Method::GET, "/api/auth/methods", "203.0.113.10:7843", "198.51.100.1", None, None, None).await;
    assert_eq!(m.body["passkeys"]["available"], false);
    let m = call(&app, Method::GET, "/api/auth/methods", HOST, "198.51.100.1", None, None, None).await;
    assert_eq!(m.body["passkeys"]["available"], true);

    let first = login(&app, "198.51.100.1").await;
    let tok = token(&first);
    assert_eq!(first.body["setup_2fa_required"], false);
    let on_ip = call(&app, Method::POST, "/api/account/passkeys/register/start", "203.0.113.10:7843", "198.51.100.1", Some(&tok), None, None).await;
    assert_eq!(on_ip.status, StatusCode::CONFLICT);
    let mut key = register(&app, &tok, 1).await;
    let list = call(&app, Method::GET, "/api/account/passkeys", HOST, "198.51.100.1", Some(&tok), None, None).await;
    assert_eq!(list.body["items"].as_array().unwrap().len(), 1);

    // passwordless
    let start = call(&app, Method::POST, "/api/auth/passkey/start", HOST, "198.51.100.2", None, None, Some(json!({}))).await;
    assert_eq!(start.body["mode"], "passwordless");
    assert_eq!(start.body["options"]["userVerification"], "required");
    let challenge = start.body["options"]["challenge"].as_str().unwrap().to_string();
    let handle = crate::routes::passkeys::user_handle(&state, 1);
    let cred = assertion(&mut key, &challenge, Some(&handle));
    let body = json!({"challenge_id": start.body["challenge_id"], "credential": cred});
    let ok = call(&app, Method::POST, "/api/auth/passkey/finish", HOST, "198.51.100.2", None, None, Some(body.clone())).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    assert!(ok.cookies.iter().any(|c| c.starts_with("cockpit_rt=")));
    // challenges are single use
    let replay = call(&app, Method::POST, "/api/auth/passkey/finish", HOST, "198.51.100.2", None, None, Some(body)).await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    let (count, method): (i64, String) =
        sqlx::query_as("SELECT (SELECT sign_count FROM passkeys), (SELECT detail FROM audit_log WHERE action = 'auth.login' ORDER BY id DESC LIMIT 1)").fetch_one(&state.db).await.unwrap();
    assert_eq!(count, 1);
    assert!(method.starts_with("method=passkey"), "{method}");

    // a wrong user handle is refused
    let start = call(&app, Method::POST, "/api/auth/passkey/start", HOST, "198.51.100.2", None, None, None).await;
    let cred = assertion(&mut key, start.body["options"]["challenge"].as_str().unwrap(), Some(b"someone-else"));
    let bad = call(&app, Method::POST, "/api/auth/passkey/finish", HOST, "198.51.100.2", None, None, Some(json!({"challenge_id": start.body["challenge_id"], "credential": cred}))).await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);

    // rename, delete
    let id = list.body["items"][0]["id"].as_i64().unwrap();
    let r = call(&app, Method::PATCH, &format!("/api/account/passkeys/{id}"), HOST, "198.51.100.1", Some(&tok), None, Some(json!({"name": "Phone"}))).await;
    assert_eq!(r.body["name"], "Phone");
    let d = call(&app, Method::DELETE, &format!("/api/account/passkeys/{id}"), HOST, "198.51.100.1", Some(&tok), None, None).await;
    assert_eq!(d.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn passkey_as_second_factor() {
    let (state, app) = setup("2fa").await;
    let tok = token(&login(&app, "198.51.100.1").await);
    let mut key = register(&app, &tok, 2).await;
    let secret = crate::totp::new_secret();
    sqlx::query("UPDATE users SET totp_secret = ? WHERE id = 1").bind(state.vault.encrypt(&secret)).execute(&state.db).await.unwrap();

    let step1 = login(&app, "198.51.100.1").await;
    assert_eq!(step1.status, StatusCode::UNAUTHORIZED);
    assert_eq!(step1.body["second_factor_required"], true);
    assert_eq!(step1.body["totp_required"], true);
    assert_eq!(step1.body["methods"], json!(["totp", "passkey"]));
    let ticket = step1.body["login_ticket"].as_str().unwrap().to_string();

    // a ticket is bound to its host
    let other = call(&app, Method::POST, "/api/auth/passkey/start", "other.example.com", "198.51.100.1", None, None, Some(json!({"login_ticket": ticket}))).await;
    assert_eq!(other.status, StatusCode::CONFLICT, "only the configured panel domain serves passkeys");

    let step1 = login(&app, "198.51.100.1").await;
    let ticket = step1.body["login_ticket"].as_str().unwrap().to_string();
    let start = call(&app, Method::POST, "/api/auth/passkey/start", HOST, "198.51.100.1", None, None, Some(json!({"login_ticket": ticket}))).await;
    assert_eq!(start.body["mode"], "second_factor");
    assert_eq!(start.body["options"]["allowCredentials"][0]["id"], b64(&key.id));
    let cred = assertion(&mut key, start.body["options"]["challenge"].as_str().unwrap(), None);
    let ok = call(&app, Method::POST, "/api/auth/passkey/finish", HOST, "198.51.100.1", None, None, Some(json!({"challenge_id": start.body["challenge_id"], "credential": cred}))).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    // tickets are single use too
    let again = call(&app, Method::POST, "/api/auth/passkey/start", HOST, "198.51.100.1", None, None, Some(json!({"login_ticket": ticket}))).await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED);
    // wrong TOTP code: asked again, with a fresh ticket
    let wrong = call(&app, Method::POST, "/api/auth/login", HOST, "198.51.100.1", None, None, Some(json!({"username": "andi", "password": PW, "totp": "000000"}))).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(wrong.body["login_ticket"].is_string());
}

#[tokio::test]
async fn policy_requires_2fa_restricts_session() {
    let (state, app) = setup("policy").await;
    let tok = token(&login(&app, "198.51.100.1").await);
    let policy = json!({"require_2fa": "admins", "min_password_length": 12, "session_ttl_hours": 24});
    // an admin without 2FA cannot switch the requirement on (it would restrict their own session)
    let refused = call(&app, Method::PUT, "/api/security/login/policy", HOST, "198.51.100.1", Some(&tok), None, Some(policy.clone())).await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    register(&app, &tok, 4).await;
    let p = call(&app, Method::PUT, "/api/security/login/policy", HOST, "198.51.100.1", Some(&tok), None, Some(policy)).await;
    assert_eq!(p.status, StatusCode::OK, "{}", p.body);
    let bad = call(&app, Method::PUT, "/api/security/login/policy", HOST, "198.51.100.1", Some(&tok), None, Some(json!({"require_2fa": "all", "min_password_length": 4, "session_ttl_hours": 24}))).await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);

    // a second admin without any factor
    crate::db::upsert_admin(&state, "ops", PW, None).await.unwrap();
    let ops_login = || call(&app, Method::POST, "/api/auth/login", HOST, "198.51.100.4", None, None, Some(json!({"username": "ops", "password": PW})));
    let second = ops_login().await;
    assert_eq!(second.body["setup_2fa_required"], true, "{}", second.body);
    let restricted = token(&second);
    let blocked = call(&app, Method::GET, "/api/security/login/policy", HOST, "198.51.100.4", Some(&restricted), None, None).await;
    assert_eq!(blocked.status, StatusCode::FORBIDDEN);
    assert!(blocked.body["error"].as_str().unwrap().contains("two-factor"));
    let allowed = call(&app, Method::GET, "/api/account/passkeys", HOST, "198.51.100.4", Some(&restricted), None, None).await;
    assert_eq!(allowed.status, StatusCode::OK);
    // a passkey satisfies the requirement
    register(&app, &restricted, 5).await;
    let free = call(&app, Method::GET, "/api/security/login/policy", HOST, "198.51.100.4", Some(&restricted), None, None).await;
    assert_eq!(free.status, StatusCode::OK);
    // ... and is now required at login; the last factor cannot be removed
    let step1 = ops_login().await;
    assert_eq!(step1.status, StatusCode::UNAUTHORIZED);
    assert_eq!(step1.body["methods"], json!(["passkey"]));
    let id: i64 = sqlx::query_scalar("SELECT p.id FROM passkeys p JOIN users u ON u.id = p.user_id WHERE u.username = 'ops'").fetch_one(&state.db).await.unwrap();
    let del = call(&app, Method::DELETE, &format!("/api/account/passkeys/{id}"), HOST, "198.51.100.4", Some(&restricted), None, None).await;
    assert_eq!(del.status, StatusCode::CONFLICT);
    // password length policy
    let pw = call(&app, Method::PUT, "/api/account/password", HOST, "198.51.100.4", Some(&restricted), None, Some(json!({"current": PW, "new": "short-pw-1"}))).await;
    assert_eq!(pw.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", pw.body);
    // session lifetime applies to the refresh cookie
    let exp: i64 = sqlx::query_scalar("SELECT expires_at - created_at FROM refresh_tokens ORDER BY id DESC LIMIT 1").fetch_one(&state.db).await.unwrap();
    assert_eq!(exp, 24 * 3600);
}

#[tokio::test]
async fn allowlist_lockout_protection() {
    let (state, app) = setup("allow").await;
    let home = "198.51.100.7";
    let cafe = "203.0.113.9";
    let tok = token(&login(&app, cafe).await);
    // lock the admin to the home address while sitting in the cafe
    let put = call(&app, Method::PUT, "/api/security/login/allowlist", HOST, cafe, Some(&tok), None, Some(json!({"enabled": true, "rules": [{"cidr": home, "note": "home", "user_id": 1}]}))).await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    assert_eq!(put.body["you_allowed"], false);
    assert!(put.body["pending"]["deadline"].is_i64());
    // the cafe is now refused, so it cannot confirm
    let refused = call(&app, Method::POST, "/api/security/login/allowlist/confirm", HOST, cafe, Some(&tok), None, None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let relog = login(&app, cafe).await;
    assert_eq!(relog.status, StatusCode::FORBIDDEN);
    assert_eq!(relog.body["ip_denied"], true);
    // the deadline passes: rolled back, the cafe works again
    let mut s = crate::login_security::allow_state(&state).await;
    s.pending.as_mut().unwrap().deadline = crate::util::now() - 1;
    crate::login_security::save_allow_state(&state, &s).await.unwrap();
    let back = call(&app, Method::GET, "/api/security/login/allowlist", HOST, cafe, Some(&tok), None, None).await;
    assert_eq!(back.status, StatusCode::OK);
    assert_eq!(back.body["enabled"], false);
    assert!(back.body["pending"].is_null());

    // confirmed from an allowed address: kept
    call(&app, Method::PUT, "/api/security/login/allowlist", HOST, cafe, Some(&tok), None, Some(json!({"enabled": true, "rules": [{"cidr": "198.51.100.0/24", "user_id": null}]}))).await;
    let ok = call(&app, Method::POST, "/api/security/login/allowlist/confirm", HOST, home, Some(&tok), None, None).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    assert!(ok.body["pending"].is_null());
    assert_eq!(call(&app, Method::GET, "/api/auth/me", HOST, cafe, Some(&tok), None, None).await.status, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, Method::GET, "/api/auth/me", HOST, "127.0.0.1", Some(&tok), None, None).await.status, StatusCode::FORBIDDEN, "no loopback exemption");
    // validation
    let zero = call(&app, Method::PUT, "/api/security/login/allowlist", HOST, home, Some(&tok), None, Some(json!({"enabled": true, "rules": [{"cidr": "0.0.0.0/0"}]}))).await;
    assert_eq!(zero.status, StatusCode::UNPROCESSABLE_ENTITY);

    // emergency CLI reset
    crate::login_security::reset_allowlist(&state.db).await.unwrap();
    assert_eq!(call(&app, Method::GET, "/api/auth/me", HOST, cafe, Some(&tok), None, None).await.status, StatusCode::OK);
}

#[tokio::test]
async fn devices_activity_and_logout_everywhere() {
    let (state, app) = setup("dev").await;
    let first = login(&app, "198.51.100.1").await;
    let tok = token(&first);
    let dev = first.cookies.iter().find(|c| c.starts_with("cockpit_dev=")).cloned().expect("device cookie");
    let rt = first.cookies.iter().find(|c| c.starts_with("cockpit_rt=")).cloned().unwrap();
    // same browser again: known device; another browser: new device
    let again = call(&app, Method::POST, "/api/auth/login", HOST, "198.51.100.1", None, Some(&dev), Some(json!({"username": "andi", "password": PW}))).await;
    assert!(again.cookies.iter().all(|c| !c.starts_with("cockpit_dev=")));
    login(&app, "198.51.100.3").await;
    let details: Vec<String> = sqlx::query_scalar("SELECT detail FROM audit_log WHERE action = 'auth.login' ORDER BY id").fetch_all(&state.db).await.unwrap();
    assert_eq!(details.iter().map(|d| d.ends_with("new_device=1")).collect::<Vec<_>>(), vec![false, false, true]);
    call(&app, Method::POST, "/api/auth/login", HOST, "198.51.100.1", None, None, Some(json!({"username": "andi", "password": "wrong-password"}))).await;

    let act = call(&app, Method::GET, "/api/account/login-activity", HOST, "198.51.100.1", Some(&tok), None, None).await;
    let rows = act.body.as_array().unwrap();
    assert_eq!(rows[0]["event"], "login_failed");
    assert_eq!(rows[0]["success"], false);
    assert_eq!(rows[1]["device"], "Firefox on Linux");
    let admin = call(&app, Method::GET, "/api/security/login/activity?failed=1", HOST, "198.51.100.1", Some(&tok), None, None).await;
    assert_eq!(admin.body.as_array().unwrap().len(), 1);
    let devs = call(&app, Method::GET, "/api/account/devices", HOST, "198.51.100.1", Some(&tok), Some(&dev), None).await;
    assert_eq!(devs.body.as_array().unwrap().len(), 2);
    assert!(devs.body.as_array().unwrap().iter().any(|d| d["current"] == true));

    // log out everywhere, keeping this browser: old access tokens die, this refresh cookie keeps working
    let old = {
        let claims = crate::auth::Claims { sub: 1, name: "andi".into(), role: "admin".into(), iat: crate::util::now() - 60, exp: crate::util::now() + 600, imp: None };
        jsonwebtoken::encode(&jsonwebtoken::Header::default(), &claims, &jsonwebtoken::EncodingKey::from_secret(&state.jwt_key).unwrap()).unwrap()
    };
    let r = call(&app, Method::POST, "/api/account/sessions/revoke-all", HOST, "198.51.100.1", Some(&tok), Some(&rt), Some(json!({"keep_current": true}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body["passkeys"].is_array(), "passkeys are listed, not removed");
    assert_eq!(r.body["revoked"], 2);
    assert_eq!(call(&app, Method::GET, "/api/auth/me", HOST, "198.51.100.1", Some(&old), None, None).await.status, StatusCode::UNAUTHORIZED);
    let refreshed = call(&app, Method::POST, "/api/auth/refresh", HOST, "198.51.100.1", None, Some(&rt), None).await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.body);
    assert_eq!(call(&app, Method::GET, "/api/auth/me", HOST, "198.51.100.1", Some(&token(&refreshed)), None, None).await.status, StatusCode::OK);
}

#[tokio::test]
async fn passkey_registration_needs_reauth_and_the_panel_domain() {
    let (state, app) = setup("reauth").await;
    let tok = token(&login(&app, "198.51.100.1").await);
    let none = call(&app, Method::POST, "/api/account/passkeys/register/start", HOST, "198.51.100.1", Some(&tok), None, Some(json!({"name": "x"}))).await;
    assert_eq!(none.status, StatusCode::UNPROCESSABLE_ENTITY);
    let wrong = call(&app, Method::POST, "/api/account/passkeys/register/start", HOST, "198.51.100.1", Some(&tok), None, Some(json!({"password": "nope"}))).await;
    assert_eq!(wrong.status, StatusCode::UNPROCESSABLE_ENTITY);
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'account.reauth_failed'").fetch_one(&state.db).await.unwrap();
    assert_eq!(n, 1);
    // any other Host (even a valid name) is refused: only the configured panel domain
    let m = call(&app, Method::GET, "/api/auth/methods", "evil.example.net", "198.51.100.1", None, None, None).await;
    assert_eq!(m.body["passkeys"]["available"], false);
    let other = call(&app, Method::POST, "/api/account/passkeys/register/start", "evil.example.net", "198.51.100.1", Some(&tok), None, Some(json!({"password": PW}))).await;
    assert_eq!(other.status, StatusCode::CONFLICT);
    // no panel domain configured: unavailable everywhere
    crate::db::set_setting(&state, "panel_domain", "").await.unwrap();
    let m = call(&app, Method::GET, "/api/auth/methods", HOST, "198.51.100.1", None, None, None).await;
    assert_eq!(m.body["passkeys"]["available"], false);
    crate::db::set_setting(&state, "panel_domain", HOST).await.unwrap();
    // with the password: works, and a password change lists the passkeys (they are not removed)
    register(&app, &tok, 9).await;
    let pw = call(&app, Method::PUT, "/api/account/password", HOST, "198.51.100.1", Some(&tok), None, Some(json!({"current": PW, "new": "another-long-password"}))).await;
    assert_eq!(pw.status, StatusCode::OK, "{}", pw.body);
    assert_eq!(pw.body["passkeys"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn small_bodies_and_start_rate_limit() {
    let (_state, app) = setup("limits").await;
    let big = json!({"username": "andi", "password": "x".repeat(100 * 1024)});
    let r = call(&app, Method::POST, "/api/auth/login", HOST, "198.51.100.1", None, None, Some(big)).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    let mut last = StatusCode::OK;
    for _ in 0..31 {
        last = call(&app, Method::POST, "/api/auth/passkey/start", HOST, "198.51.100.9", None, None, None).await.status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    // another address is not affected
    assert_eq!(call(&app, Method::POST, "/api/auth/passkey/start", HOST, "198.51.100.10", None, None, None).await.status, StatusCode::OK);
}

#[tokio::test]
async fn local_callers_cannot_forge_their_address() {
    let (_state, app) = setup("proxy").await;
    let secret = "5a".repeat(32);
    crate::login_security::set_test_proxy_secret(Some(Some(secret.clone())));
    let through_nginx = |ip: &str, path: &str, tok: Option<&str>, body: Option<Value>, method: Method| {
        let mut b = Request::builder().method(method).uri(path).header(header::HOST, HOST).header("x-real-ip", ip).header("x-cockpit-proxy", secret.clone());
        if let Some(t) = tok {
            b = b.header("x-cockpit-token", t);
        }
        let mut req = match body {
            Some(v) => b.header(header::CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        req.extensions_mut().insert(ConnectInfo::<SocketAddr>("127.0.0.1:40000".parse().unwrap()));
        app.clone().oneshot(req)
    };
    let res = through_nginx("198.51.100.7", "/api/auth/login", None, Some(json!({"username": "andi", "password": PW})), Method::POST).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let tok = serde_json::from_slice::<Value>(&bytes).unwrap()["access_token"].as_str().unwrap().to_string();
    // lock the admin to 198.51.100.7 and confirm from there
    let put = through_nginx("198.51.100.7", "/api/security/login/allowlist", Some(&tok), Some(json!({"enabled": true, "rules": [{"cidr": "198.51.100.7", "user_id": 1}]})), Method::PUT).await.unwrap();
    assert_eq!(put.status(), StatusCode::OK);
    assert_eq!(through_nginx("198.51.100.7", "/api/security/login/allowlist/confirm", Some(&tok), None, Method::POST).await.unwrap().status(), StatusCode::OK);
    // a local process (tenant PHP, SSRF) that claims 198.51.100.7 without the secret is 127.0.0.1 — refused
    let forged = call(&app, Method::GET, "/api/auth/me", HOST, "198.51.100.7", Some(&tok), None, None).await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN, "{}", forged.body);
    assert!(forged.body["error"].as_str().unwrap().contains("127.0.0.1"));
    assert_eq!(through_nginx("198.51.100.7", "/api/auth/me", Some(&tok), None, Method::GET).await.unwrap().status(), StatusCode::OK);
    // its failed logins count against 127.0.0.1, not against the address it claims (no lock-out of a real visitor)
    crate::db::upsert_admin(&_state, "ops", PW, None).await.unwrap();
    for _ in 0..11 {
        call(&app, Method::POST, "/api/auth/login", HOST, "198.51.100.50", None, None, Some(json!({"username": "nobody", "password": "x"}))).await;
    }
    let real = through_nginx("198.51.100.50", "/api/auth/login", None, Some(json!({"username": "ops", "password": PW})), Method::POST).await.unwrap();
    assert_eq!(real.status(), StatusCode::OK);
    crate::login_security::set_test_proxy_secret(None);
}
