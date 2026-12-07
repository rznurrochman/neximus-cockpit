//! End-to-end test against a throwaway dovecot container (`nxtest-mail`) and an in-process SMTP sink.
//! Run with: WEBMAIL_ITEST_IMAP=127.0.0.1:19993 WEBMAIL_ITEST_SIEVE=127.0.0.1:14190 cargo test -p cockpit-webmail itest -- --ignored
use crate::config::Config;
use crate::imap::Imap;
use crate::net::Endpoint;
use crate::state::AppState;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

type Inbox = Arc<Mutex<Vec<(Vec<String>, String)>>>;

async fn smtp_sink() -> (u16, Inbox) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let got: Inbox = Arc::default();
    let g = got.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let g = g.clone();
            tokio::spawn(async move {
                let (r, mut w) = s.into_split();
                let mut r = BufReader::new(r);
                w.write_all(b"220 sink ESMTP\r\n").await.unwrap();
                let mut rcpts = Vec::new();
                let mut line = String::new();
                loop {
                    line.clear();
                    if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let up = line.to_ascii_uppercase();
                    if up.starts_with("EHLO") {
                        w.write_all(b"250-sink\r\n250-SIZE 10000000\r\n250 AUTH PLAIN\r\n").await.unwrap();
                    } else if up.starts_with("AUTH PLAIN") {
                        let ok = crate::crypto::b64_decode(line.trim()[11..].trim()).map(|d| d.ends_with(b"\0pass") && d.starts_with(b"\0test")).unwrap_or(false);
                        w.write_all(if ok { b"235 ok\r\n" } else { b"535 no\r\n" }).await.unwrap();
                    } else if up.starts_with("MAIL") {
                        w.write_all(b"250 ok\r\n").await.unwrap();
                    } else if up.starts_with("RCPT") {
                        rcpts.push(line.trim()[8..].trim_matches(|c| c == '<' || c == '>').to_string());
                        w.write_all(b"250 ok\r\n").await.unwrap();
                    } else if up.starts_with("DATA") {
                        w.write_all(b"354 go\r\n").await.unwrap();
                        let mut data = String::new();
                        loop {
                            line.clear();
                            r.read_line(&mut line).await.unwrap();
                            if line == ".\r\n" {
                                break;
                            }
                            data.push_str(&line);
                        }
                        g.lock().await.push((std::mem::take(&mut rcpts), data));
                        w.write_all(b"250 queued\r\n").await.unwrap();
                    } else if up.starts_with("QUIT") {
                        w.write_all(b"221 bye\r\n").await.unwrap();
                        return;
                    } else {
                        w.write_all(b"500 ?\r\n").await.unwrap();
                    }
                }
            });
        }
    });
    (port, got)
}

struct Client {
    base: String,
    http: reqwest::Client,
    cookie: String,
}

impl Client {
    async fn call(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> (u16, Value) {
        let mut rb = self.http.request(method.clone(), format!("{}{path}", self.base)).header("cookie", &self.cookie);
        if method != reqwest::Method::GET {
            rb = rb.header("x-webmail", "1");
        }
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        let r = rb.send().await.unwrap();
        let status = r.status().as_u16();
        let text = r.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }
    async fn get(&self, path: &str) -> Value {
        let (s, v) = self.call(reqwest::Method::GET, path, None).await;
        assert_eq!(s, 200, "GET {path}: {v}");
        v
    }
    async fn post(&self, path: &str, body: Value) -> Value {
        let (s, v) = self.call(reqwest::Method::POST, path, Some(body)).await;
        assert_eq!(s, 200, "POST {path}: {v}");
        v
    }
    async fn put(&self, path: &str, body: Value) -> Value {
        let (s, v) = self.call(reqwest::Method::PUT, path, Some(body)).await;
        assert_eq!(s, 200, "PUT {path}: {v}");
        v
    }
}

fn cookies_of(r: &reqwest::Response) -> String {
    r.headers().get_all("set-cookie").iter().map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string()).collect::<Vec<_>>().join("; ")
}

async fn login(base: &str, http: &reqwest::Client, email: &str, pass: &str, totp: Option<&str>) -> (u16, String, Value) {
    let r = http
        .post(format!("{base}/api/login"))
        .header("x-webmail", "1")
        .json(&json!({"email": email, "password": pass, "totp": totp, "remember": true}))
        .send()
        .await
        .unwrap();
    let c = cookies_of(&r);
    let s = r.status().as_u16();
    (s, c, r.json().await.unwrap_or(Value::Null))
}

const THREAD_A: &str = "From: Ann <ann@example.org>\r\nTo: test@example.com\r\nSubject: Rapat\r\nMessage-ID: <a1@example.org>\r\nDate: Mon, 30 Nov 2026 09:00:00 +0700\r\n\r\nAgenda rapat besok.\r\n";
const THREAD_B: &str = "From: Bob <bob@example.org>\r\nTo: test@example.com\r\nSubject: Re: Rapat\r\nMessage-ID: <a2@example.org>\r\nIn-Reply-To: <a1@example.org>\r\nReferences: <a1@example.org>\r\nDate: Mon, 30 Nov 2026 10:00:00 +0700\r\n\r\nSetuju.\r\n";
const WITH_FILE: &str = "From: Cara <cara@example.net>\r\nTo: test@example.com\r\nSubject: Laporan =?UTF-8?B?8J+Tig==?=\r\nMessage-ID: <c1@example.net>\r\nDate: Tue, 1 Dec 2026 08:00:00 +0700\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=xx\r\n\r\n--xx\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p onclick=\"x()\">Lihat <img src=\"https://tracker.example/p.gif\"></p><script>alert(1)</script>\r\n--xx\r\nContent-Type: application/pdf; name=\"laporan.pdf\"\r\nContent-Disposition: attachment; filename=\"laporan.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--xx--\r\n";

#[tokio::test]
#[ignore]
async fn itest_dovecot_end_to_end() {
    let imap_addr = std::env::var("WEBMAIL_ITEST_IMAP").unwrap_or_else(|_| "127.0.0.1:19993".into());
    let sieve_addr = std::env::var("WEBMAIL_ITEST_SIEVE").unwrap_or_else(|_| "127.0.0.1:14190".into());
    let user = format!("test{}@example.com", std::process::id());
    let user = if std::env::var("WEBMAIL_ITEST_FIXED_USER").is_ok() { "test@example.com".to_string() } else { user };
    let (smtp_port, sent) = smtp_sink().await;
    let dir = std::env::temp_dir().join(format!("cockpit-webmail-itest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cfg = Config {
        imap: imap_addr.clone(),
        smtp: format!("127.0.0.1:{smtp_port}"),
        sieve: sieve_addr,
        state_dir: dir.clone(),
        ..Config::default()
    };
    let state = Arc::new(AppState::new(cfg).await.unwrap());
    let app = crate::routes::router(state.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() });
    let http = reqwest::Client::new();

    // Seed mail directly.
    let ep = Endpoint::parse(&imap_addr).unwrap();
    let mut seed = Imap::connect(&ep, true).await.unwrap();
    seed.login(&user, "pass").await.unwrap();
    for m in [THREAD_A, THREAD_B, WITH_FILE] {
        seed.append("INBOX", &[], m.as_bytes()).await.unwrap();
    }

    // Wrong password, CSRF, then login.
    let (s, _, v) = login(&base, &http, &user, "wrong", None).await;
    assert_eq!(s, 401, "{v}");
    let r = http.post(format!("{base}/api/login")).json(&json!({"email": user, "password": "pass"})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 403, "missing X-Webmail");
    let (s, cookie, sess) = login(&base, &http, &user, "pass", None).await;
    assert_eq!(s, 200, "{sess}");
    assert_eq!(sess["email"], json!(user));
    assert_eq!(sess["capabilities"]["thread"], json!(true));
    assert_eq!(sess["capabilities"]["sieve"], json!(true));
    assert!(sess["quota"]["limit_kb"].as_u64().unwrap_or(0) > 0, "{sess}");
    let c = Client { base: base.clone(), http: http.clone(), cookie };

    // Folders.
    let folders = c.get("/api/folders").await;
    let names: Vec<(String, Value)> = folders.as_array().unwrap().iter().map(|f| (f["path"].as_str().unwrap().to_string(), f["special"].clone())).collect();
    assert_eq!(names[0], ("INBOX".to_string(), json!("inbox")), "{folders}");
    assert!(names.contains(&("Sent".into(), json!("sent"))));
    assert_eq!(folders[0]["total"], json!(3));
    c.post("/api/folders", json!({"name": "Arsip Ü"})).await;
    c.post("/api/folders", json!({"name": "2026", "parent": "Arsip Ü"})).await;
    let folders = c.get("/api/folders").await;
    let child = folders.as_array().unwrap().iter().find(|f| f["path"] == "Arsip Ü.2026").expect("child folder");
    assert_eq!(child["parent"], json!("Arsip Ü"));
    assert_eq!(child["name"], json!("2026"));
    let (s, _) = c.call(reqwest::Method::DELETE, "/api/folders?path=Sent", None).await;
    assert_eq!(s, 422, "special folders protected");

    // Lists, threads, search.
    let l = c.get("/api/messages?folder=INBOX").await;
    assert_eq!(l["total"], json!(3));
    assert_eq!(l["items"][0]["subject"], json!("Laporan 📊"), "{l}");
    assert_eq!(l["items"][0]["has_attachments"], json!(true));
    assert_eq!(l["items"][0]["seen"], json!(false));
    let t = c.get("/api/messages?folder=INBOX&threads=1").await;
    assert_eq!(t["total"], json!(2), "{t}");
    let rapat = t["items"].as_array().unwrap().iter().find(|m| m["thread_count"] == json!(2)).expect("thread");
    assert_eq!(rapat["subject"], json!("Re: Rapat"), "newest message represents the thread");
    let s = c.get("/api/messages?folder=INBOX&q=setuju&scope=all").await;
    assert_eq!(s["total"], json!(1));
    let s = c.get("/api/messages?folder=INBOX&q=Ann&scope=from").await;
    assert_eq!(s["total"], json!(1));
    let s = c.get("/api/messages?folder=INBOX&filter=attachments").await;
    assert_eq!(s["total"], json!(1));
    let s = c.get("/api/messages?folder=INBOX&sort=subject&order=asc").await;
    assert_eq!(s["items"][0]["subject"], json!("Laporan 📊"));

    // Read one.
    let uid = l["items"][0]["uid"].as_u64().unwrap();
    let m = c.get(&format!("/api/messages/{uid}?folder=INBOX")).await;
    let html = m["html"].as_str().unwrap();
    assert!(!html.contains("script") && !html.contains("onclick"), "{html}");
    assert!(html.contains("data-src=\"https://tracker.example/p.gif\""), "{html}");
    assert_eq!(m["remote_images"], json!(1));
    assert_eq!(m["seen"], json!(true));
    let part = m["attachments"][0]["part"].as_str().unwrap();
    let r = http.get(format!("{base}/api/messages/{uid}/attachments/{part}?folder=INBOX")).header("cookie", &c.cookie).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.headers()["content-disposition"].to_str().unwrap().starts_with("attachment; filename=\"laporan.pdf\""));
    assert!(r.bytes().await.unwrap().starts_with(b"%PDF"));
    let r = http.get(format!("{base}/api/messages/{uid}/raw?folder=INBOX")).header("cookie", &c.cookie).send().await.unwrap();
    assert!(r.text().await.unwrap().contains("Message-ID: <c1@example.net>"));
    c.post("/api/messages/allow-images", json!({"sender": "cara@example.net"})).await;
    let m = c.get(&format!("/api/messages/{uid}?folder=INBOX")).await;
    assert_eq!(m["images_allowed"], json!(true));
    let rapat_uid = rapat["uid"].as_u64().unwrap();
    let m = c.get(&format!("/api/messages/{rapat_uid}?folder=INBOX&peek=1")).await;
    assert_eq!(m["thread"].as_array().unwrap().len(), 1, "{m}");
    assert_eq!(m["seen"], json!(false), "peek leaves it unread");

    // Flags, move, spam, delete.
    c.post("/api/messages/flags", json!({"folder": "INBOX", "uids": [uid], "add": ["flagged"], "remove": ["seen"]})).await;
    let l = c.get("/api/messages?folder=INBOX&filter=flagged").await;
    assert_eq!(l["total"], json!(1));
    c.post("/api/messages/move", json!({"folder": "INBOX", "uids": [uid], "to": "Arsip Ü.2026"})).await;
    assert_eq!(c.get("/api/messages?folder=Arsip%20%C3%9C.2026").await["total"], json!(1));
    let first = c.get("/api/messages?folder=INBOX").await["items"][0]["uid"].as_u64().unwrap();
    c.post("/api/messages/spam", json!({"folder": "INBOX", "uids": [first], "spam": true})).await;
    assert_eq!(c.get("/api/messages?folder=Junk").await["total"], json!(1));
    let junk_uid = c.get("/api/messages?folder=Junk").await["items"][0]["uid"].as_u64().unwrap();
    c.post("/api/messages/spam", json!({"folder": "Junk", "uids": [junk_uid], "spam": false})).await;
    assert_eq!(c.get("/api/messages?folder=INBOX").await["total"], json!(2));
    let agenda = c.get("/api/messages?folder=INBOX&q=Agenda").await["items"][0]["uid"].as_u64().unwrap();
    let d = c.post("/api/messages/delete", json!({"folder": "INBOX", "uids": [agenda]})).await;
    assert_eq!(d["permanent"], json!(false));
    let trash = c.get("/api/messages?folder=Trash").await;
    assert!(trash["total"].as_u64().unwrap() >= 1, "{trash}");
    let tuid = trash["items"][0]["uid"].as_u64().unwrap();
    let d = c.post("/api/messages/delete", json!({"folder": "Trash", "uids": [tuid]})).await;
    assert_eq!(d["permanent"], json!(true));

    // Identities, settings, contacts.
    let ids = c.get("/api/identities").await;
    let id = ids[0]["id"].as_i64().unwrap();
    c.put(&format!("/api/identities/{id}"), json!({"name": "Tim Halo", "signature_html": "<p>Salam<script>x</script></p>", "is_default": true})).await;
    let ids = c.get("/api/identities").await;
    assert_eq!(ids[0]["signature_html"], json!("<p>Salam</p>"));
    assert_eq!(ids[0]["email"], json!(user));
    let mut st = c.get("/api/settings").await;
    st["theme"] = json!("dark");
    c.put("/api/settings", st.clone()).await;
    assert_eq!(c.get("/api/settings").await["theme"], json!("dark"));
    st["page_size"] = json!(33);
    assert_eq!(c.call(reqwest::Method::PUT, "/api/settings", Some(st)).await.0, 422);
    let g = c.post("/api/contact-groups", json!({"name": "Kantor"})).await;
    let ct = c.post("/api/contacts", json!({"name": "Dewi Lestari", "emails": ["dewi@example.id"], "phones": ["+62 811"], "groups": [g["id"]]})).await;
    assert_eq!(ct["groups"], json!([g["id"]]));
    let sug = c.get("/api/contacts/suggest?q=dew").await;
    assert_eq!(sug[0]["email"], json!("dewi@example.id"));
    let sug = c.get("/api/contacts/suggest?q=cara").await;
    assert_eq!(sug[0]["source"], json!("collected"), "sender collected on read: {sug}");
    let r = http.get(format!("{base}/api/contacts/export")).header("cookie", &c.cookie).send().await.unwrap();
    assert!(r.text().await.unwrap().contains("EMAIL;TYPE=INTERNET:dewi@example.id"));
    assert_eq!(c.get(&format!("/api/contacts?group={}", g["id"])).await.as_array().unwrap().len(), 1);

    // Upload, draft, send.
    let form = reqwest::multipart::Form::new().part("file", reqwest::multipart::Part::bytes(b"hello file".to_vec()).file_name("catatan.txt").mime_str("text/plain").unwrap());
    let up: Value = http.post(format!("{base}/api/uploads")).header("cookie", &c.cookie).header("x-webmail", "1").multipart(form).send().await.unwrap().json().await.unwrap();
    assert_eq!(up["size"], json!(10), "{up}");
    let draft = c.post("/api/drafts", json!({"to": [], "subject": "Draf", "html": "<p>belum</p>", "attachments": [up["id"]]})).await;
    let draft_uid = draft["uid"].as_u64().expect("APPENDUID");
    assert_eq!(c.get("/api/messages?folder=Drafts").await["total"], json!(1));
    let rapat_uid2 = c.get("/api/messages?folder=INBOX&q=Setuju").await["items"][0]["uid"].as_u64().unwrap();
    let sent_resp = c
        .post(
            "/api/send",
            json!({"identity_id": id, "to": [{"name": "Dewi", "email": "dewi@example.id"}], "bcc": [{"email": "rahasia@example.id"}],
                   "subject": "Re: Rapat", "html": "<p>Oke</p>", "attachments": [up["id"]], "draft_uid": draft_uid,
                   "in_reply_to": {"folder": "INBOX", "uid": rapat_uid2}}),
        )
        .await;
    assert_eq!(sent_resp["saved"], json!(true));
    let got = sent.lock().await.clone();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, vec!["dewi@example.id", "rahasia@example.id"]);
    assert!(!got[0].1.contains("rahasia@example.id"), "Bcc not in transmitted headers");
    assert!(got[0].1.contains("In-Reply-To: <a2@example.org>"), "{}", got[0].1);
    assert!(got[0].1.contains("Tim Halo"), "identity name used");
    assert!(got[0].1.contains("catatan.txt"));
    assert_eq!(c.get("/api/messages?folder=Drafts").await["total"], json!(0), "draft removed");
    let sentbox = c.get("/api/messages?folder=Sent").await;
    assert_eq!(sentbox["total"], json!(1));
    let replied = c.get(&format!("/api/messages/{rapat_uid2}?folder=INBOX&peek=1")).await;
    assert_eq!(replied["answered"], json!(true));

    // Filters and vacation through ManageSieve.
    let f = c.get("/api/filters").await;
    assert_eq!(f["supported"], json!(true), "{f}");
    let rules = json!([{"id": "1", "name": "Tagihan", "enabled": true, "match": "all",
        "conditions": [{"field": "subject", "op": "contains", "value": "Invoice"}],
        "actions": [{"type": "move", "value": "Arsip Ü"}, {"type": "mark_read"}]}]);
    c.put("/api/filters", json!({"rules": rules})).await;
    assert_eq!(c.get("/api/filters").await["rules"][0]["name"], json!("Tagihan"));
    let v = c.put("/api/vacation", json!({"enabled": true, "subject": "Cuti", "body": "Sedang cuti", "days": 2})).await;
    assert_eq!(v["addresses"], json!([user]));
    assert_eq!(c.get("/api/filters").await["rules"][0]["name"], json!("Tagihan"), "vacation keeps rules");
    let mut sv = crate::managesieve::Sieve::connect(&Endpoint::parse(&state.cfg.sieve).unwrap(), &user, "pass").await.unwrap();
    let list = sv.list().await.unwrap();
    assert!(list.contains(&("cockpit-webmail".to_string(), true)), "{list:?}");
    let script = sv.get("cockpit-webmail").await.unwrap();
    assert!(script.contains("fileinto \"Arsip Ü\";") && script.contains("vacation :days 2"), "{script}");
    sv.put("other", "keep;\n").await.unwrap();
    sv.set_active("other").await.unwrap();
    sv.logout().await;
    let (s, v) = c.call(reqwest::Method::PUT, "/api/filters", Some(json!({"rules": rules}))).await;
    assert_eq!(s, 409, "{v}");
    assert_eq!(v["foreign"], json!(true));
    assert_eq!(v["foreign_script"], json!("keep;\n"));
    c.put("/api/filters", json!({"rules": rules, "replace_foreign": true})).await;
    let mut sv = crate::managesieve::Sieve::connect(&Endpoint::parse(&state.cfg.sieve).unwrap(), &user, "pass").await.unwrap();
    let list = sv.list().await.unwrap();
    assert!(list.contains(&("cockpit-webmail".to_string(), true)) && list.contains(&("other".to_string(), false)), "foreign kept: {list:?}");
    sv.logout().await;

    // Live events: a new message arrives while the stream is open.
    let mut resp = http.get(format!("{base}/api/events")).header("cookie", &c.cookie).send().await.unwrap();
    let first = resp.chunk().await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&first).contains("\"type\":\"counts\""), "{first:?}");
    seed.append("INBOX", &[], b"From: x@example.org\r\nSubject: baru\r\n\r\nhai\r\n").await.unwrap();
    let mut seen_new = false;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    while tokio::time::Instant::now() < deadline && !seen_new {
        if let Ok(Ok(Some(chunk))) = tokio::time::timeout(std::time::Duration::from_secs(20), resp.chunk()).await {
            seen_new = String::from_utf8_lossy(&chunk).contains("\"type\":\"new\"");
        }
    }
    assert!(seen_new, "new mail event via IDLE");
    drop(resp);

    // TOTP, sessions, logout.
    let setup = c.post("/api/security/totp/setup", json!({})).await;
    let secret = setup["secret"].as_str().unwrap().to_string();
    let step = chrono::Utc::now().timestamp() / 30;
    c.post("/api/security/totp/enable", json!({"code": crate::totp::code_for(&secret, step)})).await;
    let (s, _, v) = login(&base, &http, &user, "pass", None).await;
    assert_eq!(s, 428, "{v}");
    assert_eq!(v["totp_required"], json!(true));
    let (s, _, v) = login(&base, &http, &user, "pass", Some(&crate::totp::code_for(&secret, step))).await;
    assert_eq!(s, 401, "replayed code refused: {v}");
    let (s, cookie2, v) = login(&base, &http, &user, "pass", Some(&crate::totp::code_for(&secret, step + 1))).await;
    assert_eq!(s, 200, "{v}");
    let sessions = c.get("/api/security/sessions").await;
    assert_eq!(sessions.as_array().unwrap().len(), 2);
    let other = sessions.as_array().unwrap().iter().find(|x| x["current"] == json!(false)).unwrap()["id"].as_str().unwrap().to_string();
    let (s, _) = c.call(reqwest::Method::DELETE, &format!("/api/security/sessions/{other}"), None).await;
    assert_eq!(s, 200);
    let c2 = Client { base: base.clone(), http: http.clone(), cookie: cookie2 };
    assert_eq!(c2.call(reqwest::Method::GET, "/api/session", None).await.0, 401, "revoked session");
    c.post("/api/logout", json!({})).await;
    assert_eq!(c.call(reqwest::Method::GET, "/api/session", None).await.0, 401);

    // Throttle: 5 failures lock the account for 15 minutes.
    for _ in 0..5 {
        login(&base, &http, &user, "wrong", None).await;
    }
    let (s, _, _) = login(&base, &http, &user, "pass", None).await;
    assert_eq!(s, 429);

    // Stored session secrets are not usable without the cookie key.
    let rows: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as("SELECT pw_nonce, pw_ct FROM sessions").fetch_all(&state.db).await.unwrap();
    for (n, ct) in rows {
        assert!(!String::from_utf8_lossy(&ct).contains("pass"));
        assert!(crate::crypto::open(&crate::crypto::random_key(), &n, &ct).is_none());
    }
    seed.logout().await;
    let _ = std::fs::remove_dir_all(&dir);
}

