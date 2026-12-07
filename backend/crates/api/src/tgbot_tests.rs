//! Tests of the Telegram bot against a temporary panel database and a local mock of the Bot API (never the real one).
use super::*;
use axum::extract::Path as AxPath;
use axum::routing::post;
use axum::Router;
use std::collections::VecDeque;
use std::sync::Arc;

// ------------------------------------------------------------------ pure parts

#[test]
fn parse_commands() {
    assert_eq!(parse("/start"), Cmd::Start(None));
    assert_eq!(parse("/start K7QXM2PD"), Cmd::Start(Some("K7QXM2PD".into())));
    assert_eq!(parse("/pair k7qx-m2pd"), Cmd::Pair(Some("k7qx-m2pd".into())));
    assert_eq!(parse("/status@cockpit_bot"), Cmd::Status);
    assert_eq!(parse("  /situs  "), Cmd::Sites);
    assert_eq!(parse("/restart web-1"), Cmd::Container { verb: "restart", name: Some("web-1".into()) });
    assert_eq!(parse("/nyalakan web-1"), Cmd::Container { verb: "start", name: Some("web-1".into()) });
    assert_eq!(parse("/matikan"), Cmd::Container { verb: "stop", name: None });
    assert_eq!(parse("/reload nginx"), Cmd::WebService { service: Some("nginx".into()), restart: false });
    assert_eq!(parse("/restart_layanan php8.3-fpm"), Cmd::WebService { service: Some("php8.3-fpm".into()), restart: true });
    assert_eq!(parse("/blokir 203.0.113.7"), Cmd::Block { target: Some("203.0.113.7".into()), block: true });
    assert_eq!(parse("/buka_blokir 203.0.113.7"), Cmd::Block { target: Some("203.0.113.7".into()), block: false });
    assert_eq!(parse("/jeda 12 30"), Cmd::Monitor { query: Some("12".into()), pause: true, minutes: Some("30".into()) });
    assert_eq!(parse("/lanjut shop"), Cmd::Monitor { query: Some("shop".into()), pause: false, minutes: None });
    assert_eq!(parse("/backup_sekarang"), Cmd::BackupNow);
    assert_eq!(parse("/putus"), Cmd::Unlink);
    assert_eq!(parse("halo"), Cmd::Text);
    assert_eq!(parse("/hapus_semua"), Cmd::Unknown("hapus_semua".into()));
    // very long arguments are cut
    let long = format!("/restart {}", "a".repeat(500));
    let Cmd::Container { name: Some(n), .. } = parse(&long) else { panic!() };
    assert_eq!(n.len(), 200);
}

#[test]
fn codes() {
    for _ in 0..200 {
        let c = new_code();
        assert_eq!(c.len(), 8);
        assert!(c.bytes().all(|b| CODE_ALPHABET.contains(&b)), "{c}");
        assert_eq!(normalize_code(&display_code(&c).to_lowercase()), Some(c.clone()));
    }
    assert_eq!(display_code("K7QXM2PD"), "K7QX-M2PD");
    assert_eq!(normalize_code("k7qx m2pd"), Some("K7QXM2PD".into()));
    assert_eq!(normalize_code("K7QX-M2P0"), None, "0 is not in the alphabet");
    assert_eq!(normalize_code("K7QXM2P"), None);
    assert_eq!(normalize_code("K7QXM2PDD"), None);
    assert!(is_pair_code(&Some("K7QX-M2PD".into())));
    assert!(!is_pair_code(&Some("web-1".into())));
    assert!(valid_hhmm("07:00") && !valid_hhmm("7:00") && !valid_hhmm("24:00"));
}

#[test]
fn action_questions_escape() {
    let a = Action::Container { name: "<b>x".into(), verb: "restart".into() };
    assert!(a.question().contains("&lt;b&gt;x"));
    assert_eq!(a.category(), "container");
    let json = serde_json::to_string(&Action::Monitor { id: 3, name: "m".into(), pause: true, minutes: Some(5) }).unwrap();
    assert_eq!(serde_json::from_str::<Action>(&json).unwrap(), Action::Monitor { id: 3, name: "m".into(), pause: true, minutes: Some(5) });
}

// ------------------------------------------------------------------ mock Bot API

#[derive(Clone, Default)]
struct Mock {
    calls: Arc<parking_lot::Mutex<Vec<(String, Value)>>>,
    updates: Arc<parking_lot::Mutex<VecDeque<Value>>>,
}

impl Mock {
    fn sent(&self, method: &str) -> Vec<Value> {
        self.calls.lock().iter().filter(|(m, _)| m == method).map(|(_, v)| v.clone()).collect()
    }
}

async fn mock_api() -> (String, Mock) {
    let mock = Mock::default();
    let m2 = mock.clone();
    let app = Router::new().route(
        "/{bot}/{method}",
        post(move |AxPath((bot, method)): AxPath<(String, String)>, Json(body): Json<Value>| {
            let m = m2.clone();
            async move {
                assert!(bot.starts_with("bot123456:"), "the token is in the path");
                m.calls.lock().push((method.clone(), body.clone()));
                let result = match method.as_str() {
                    "getMe" => json!({"id": 123456, "is_bot": true, "username": "cockpit_test_bot"}),
                    "getUpdates" => {
                        let all: Vec<Value> = m.updates.lock().drain(..).collect();
                        json!(all)
                    }
                    "sendMessage" => json!({"message_id": 77}),
                    _ => json!(true),
                };
                Json(json!({"ok": true, "result": result}))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), mock)
}

const TOKEN: &str = "123456:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw";

async fn test_state(name: &str) -> AppState {
    let dir = std::env::temp_dir().join(format!("cockpit-tgbot-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let pool = crate::db::open(&dir.join("t.db")).await.unwrap();
    let mut cfg = crate::state::Config::from_env();
    cfg.agent_socket = dir.join("no-agent.sock");
    let state = AppState {
        agent: crate::agent::AgentClient::new(cfg.agent_socket.clone()),
        cfg: Arc::new(cfg),
        db: pool,
        vault: crate::crypto::Vault::from_key([7u8; 32]),
        jwt_key: Arc::new(vec![1; 32]),
        jobs: crate::jobs::Jobs::default(),
        docker: None,
        limiter: crate::util::RateLimiter::default(),
        stats: crate::system::StatsHub::default(),
    };
    for (id, u, r) in [(1, "andi", "admin"), (2, "budi", "user"), (3, "sari", "user")] {
        sqlx::query("INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?, ?, ?, ?, 0)").bind(id).bind(u).bind(format!("hash-{u}")).bind(r).execute(&state.db).await.unwrap();
        sqlx::query("INSERT INTO user_permissions (user_id) VALUES (?)").bind(id).execute(&state.db).await.unwrap();
    }
    crate::db::set_setting(&state, "telegram_bot_token", &state.vault.encrypt(TOKEN)).await.unwrap();
    state
}

fn from(id: i64) -> From {
    From { id, username: Some(format!("tg{id}")), first_name: Some("Budi".into()) }
}

async fn link(state: &AppState, tg: &Tg, user_id: i64, chat: i64) {
    let (_, code, _) = create_pairing(state, user_id).await.unwrap();
    let r = on_message(state, tg, chat, "private", &from(chat), &format!("/pair {}", display_code(&code))).await.unwrap();
    assert!(r.contains("Terhubung"), "{r}");
}

// ------------------------------------------------------------------ pairing

#[tokio::test]
async fn pairing_flow() {
    let state = test_state("pairing").await;
    let (base, _mock) = mock_api().await;
    let tg = Tg::new(&base, TOKEN);
    assert_eq!(refresh_username(&state, &tg).await.unwrap(), "cockpit_test_bot");

    // valid code through the deep link (/start <code>)
    let (pid, code, exp) = create_pairing(&state, 2).await.unwrap();
    assert!(exp > now());
    let stored: String = sqlx::query_scalar("SELECT code_hash FROM telegram_pairings WHERE id = ?").bind(&pid).fetch_one(&state.db).await.unwrap();
    assert_ne!(stored, code, "only the hash is stored");
    let r = on_message(&state, &tg, 1001, "private", &from(1001), &format!("/start {code}")).await.unwrap();
    assert!(r.contains("budi"), "{r}");
    let (uid, tgu): (i64, Option<i64>) = sqlx::query_as("SELECT user_id, tg_user_id FROM telegram_links WHERE chat_id = 1001").fetch_one(&state.db).await.unwrap();
    assert_eq!((uid, tgu), (2, Some(1001)));
    let link_id: Option<i64> = sqlx::query_scalar("SELECT link_id FROM telegram_pairings WHERE id = ?").bind(&pid).fetch_one(&state.db).await.unwrap();
    assert!(link_id.is_some(), "the panel can show the link");

    // reused code
    let r = on_message(&state, &tg, 1002, "private", &from(1002), &format!("/pair {code}")).await.unwrap();
    assert!(r.contains("tidak valid"), "{r}");

    // expired code
    let (pid2, code2, _) = create_pairing(&state, 3).await.unwrap();
    sqlx::query("UPDATE telegram_pairings SET expires_at = ? WHERE id = ?").bind(now() - 1).bind(&pid2).execute(&state.db).await.unwrap();
    let r = on_message(&state, &tg, 1003, "private", &from(1003), &format!("/pair {code2}")).await.unwrap();
    assert!(r.contains("tidak valid"));

    // from a group: refused, nothing linked
    let (_, code3, _) = create_pairing(&state, 3).await.unwrap();
    let r = on_message(&state, &tg, -100500, "supergroup", &from(1003), &format!("/pair {code3}")).await.unwrap();
    assert!(r.contains("chat pribadi"));
    assert!(on_message(&state, &tg, -100500, "group", &from(1003), "/status").await.is_none(), "groups are ignored");
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM telegram_links WHERE chat_id = -100500").fetch_one(&state.db).await.unwrap();
    assert_eq!(n, 0);
    // the code still works from the private chat afterwards
    let r = on_message(&state, &tg, 1003, "private", &from(1003), &format!("/pair {code3}")).await.unwrap();
    assert!(r.contains("sari"), "{r}");

    // at most 5 open codes per user
    for _ in 0..7 {
        create_pairing(&state, 2).await.unwrap();
    }
    let open: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM telegram_pairings WHERE user_id = 2 AND used_at IS NULL AND expires_at >= ?").bind(now()).fetch_one(&state.db).await.unwrap();
    assert_eq!(open, MAX_OPEN_CODES);
}

#[tokio::test]
async fn wrong_codes_lock_the_chat_and_unlinked_chats_are_quiet() {
    let state = test_state("throttle").await;
    let (base, _mock) = mock_api().await;
    let tg = Tg::new(&base, TOKEN);
    for _ in 0..PAIR_FAILS {
        let r = on_message(&state, &tg, 2001, "private", &from(2001), "/pair AAAA-BBBB").await.unwrap();
        assert!(r.contains("tidak valid"));
    }
    // locked for an hour, even with a right code
    let (_, code, _) = create_pairing(&state, 2).await.unwrap();
    assert!(on_message(&state, &tg, 2001, "private", &from(2001), &format!("/pair {code}")).await.is_none());
    // an unlinked chat: /start explains, other commands are ignored
    assert!(on_message(&state, &tg, 2002, "private", &from(2002), "/start").await.unwrap().contains("/pair"));
    assert!(on_message(&state, &tg, 2002, "private", &from(2002), "/status").await.is_none());
}

#[tokio::test]
async fn per_chat_rate_limit() {
    let state = test_state("ratelimit").await;
    let (base, _mock) = mock_api().await;
    let tg = Tg::new(&base, TOKEN);
    link(&state, &tg, 2, 3001).await; // 1 message
    let mut answered = 0;
    for _ in 0..30 {
        if on_message(&state, &tg, 3001, "private", &from(3001), "/help").await.is_some() {
            answered += 1;
        }
    }
    assert_eq!(answered, CHAT_MSGS_PER_MIN as usize - 1);
}

// ------------------------------------------------------------------ permissions and confirmations

#[tokio::test]
async fn admin_only_commands_are_refused_for_tenants() {
    let state = test_state("perm").await;
    let (base, _mock) = mock_api().await;
    let tg = Tg::new(&base, TOKEN);
    link(&state, &tg, 2, 4001).await;
    for c in ["/reload nginx", "/backup_sekarang", "/blokir 203.0.113.7", "/kesehatan", "/backup"] {
        let r = on_message(&state, &tg, 4001, "private", &from(4001), c).await.unwrap();
        assert!(r.contains("hanya untuk admin"), "{c}: {r}");
    }
    // no Docker permission
    let r = on_message(&state, &tg, 4001, "private", &from(4001), "/restart web-1").await.unwrap();
    assert!(r.contains("izin Docker"), "{r}");
    // an admin's monitor is invisible to the tenant
    sqlx::query("INSERT INTO monitors (id, owner_id, name, kind, target, created_at, updated_at) VALUES (9, 1, 'adminmon', 'http', 'https://a.test/', 0, 0)").execute(&state.db).await.unwrap();
    let r = on_message(&state, &tg, 4001, "private", &from(4001), "/jeda 9").await.unwrap();
    assert!(r.contains("tidak ditemukan"), "{r}");
    // admin: bad inputs are refused before any confirmation
    link(&state, &tg, 1, 4002).await;
    let r = on_message(&state, &tg, 4002, "private", &from(4002), "/reload postfix").await.unwrap();
    assert!(r.contains("nginx"), "{r}");
    let r = on_message(&state, &tg, 4002, "private", &from(4002), "/blokir 127.0.0.1").await.unwrap();
    assert!(r.contains("cannot be blocked"), "{r}");
    crate::db::set_setting(&state, "public_ipv4", "198.51.100.9").await.unwrap();
    let r = on_message(&state, &tg, 4002, "private", &from(4002), "/blokir 198.51.100.9").await.unwrap();
    assert!(r.contains("server ini sendiri"), "{r}");
    // switched-off categories
    let mut s = load_settings(&state).await;
    s.actions.retain(|a| a != "ip_block");
    save_settings(&state, &s).await.unwrap();
    let r = on_message(&state, &tg, 4002, "private", &from(4002), "/blokir 203.0.113.7").await.unwrap();
    assert!(r.contains("dimatikan"), "{r}");
}

fn callback_ids(mock: &Mock) -> Vec<String> {
    mock.sent("sendMessage")
        .iter()
        .filter_map(|m| m["reply_markup"]["inline_keyboard"][0][0]["callback_data"].as_str().map(|s| s.trim_start_matches("ok:").to_string()))
        .collect()
}

#[tokio::test]
async fn confirmation_single_use_expiry_and_binding() {
    let state = test_state("confirm").await;
    let (base, mock) = mock_api().await;
    let tg = Tg::new(&base, TOKEN);
    link(&state, &tg, 2, 5001).await;
    sqlx::query("INSERT INTO monitors (id, owner_id, name, kind, target, created_at, updated_at) VALUES (5, 2, 'shop', 'http', 'https://shop.test/', 0, 0)").execute(&state.db).await.unwrap();

    // the action asks first and changes nothing yet
    assert!(on_message(&state, &tg, 5001, "private", &from(5001), "/jeda shop 30").await.is_none());
    let status: String = sqlx::query_scalar("SELECT status FROM monitors WHERE id = 5").fetch_one(&state.db).await.unwrap();
    assert_eq!(status, "pending");
    let ids = callback_ids(&mock);
    assert_eq!(ids.len(), 1);
    let id = ids[0].clone();

    // another Telegram user in the chat cannot press it; another chat neither
    assert!(on_callback(&state, 5001, &from(9999), &format!("ok:{id}")).await.is_none());
    assert!(on_callback(&state, 5002, &from(5002), &format!("ok:{id}")).await.is_none());

    let r = on_callback(&state, 5001, &from(5001), &format!("ok:{id}")).await.unwrap();
    assert!(r.contains("dijeda"), "{r}");
    let (status, until): (String, Option<i64>) = sqlx::query_as("SELECT status, paused_until FROM monitors WHERE id = 5").fetch_one(&state.db).await.unwrap();
    assert_eq!(status, "paused");
    assert!(until.is_some_and(|u| u > now() + 25 * 60));
    let audit: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'telegram.action' AND ip = 'telegram'").fetch_one(&state.db).await.unwrap();
    assert_eq!(audit, 1);

    // replay
    let r = on_callback(&state, 5001, &from(5001), &format!("ok:{id}")).await.unwrap();
    assert!(r.contains("sudah dipakai"), "{r}");

    // expiry
    assert!(on_message(&state, &tg, 5001, "private", &from(5001), "/lanjut 5").await.is_none());
    let id2 = callback_ids(&mock).last().cloned().unwrap();
    sqlx::query("UPDATE telegram_confirms SET expires_at = ? WHERE id = ?").bind(now() - 1).bind(&id2).execute(&state.db).await.unwrap();
    let r = on_callback(&state, 5001, &from(5001), &format!("ok:{id2}")).await.unwrap();
    assert!(r.contains("kedaluwarsa"), "{r}");
    let status: String = sqlx::query_scalar("SELECT status FROM monitors WHERE id = 5").fetch_one(&state.db).await.unwrap();
    assert_eq!(status, "paused", "an expired confirmation does nothing");

    // cancel
    assert!(on_message(&state, &tg, 5001, "private", &from(5001), "/lanjut shop").await.is_none());
    let id3 = callback_ids(&mock).last().cloned().unwrap();
    assert_eq!(on_callback(&state, 5001, &from(5001), &format!("no:{id3}")).await.unwrap(), "Dibatalkan.");
    assert!(on_callback(&state, 5001, &from(5001), &format!("ok:{id3}")).await.unwrap().contains("sudah dipakai"));
}

#[tokio::test]
async fn password_change_and_disable_unlink() {
    let state = test_state("unlink").await;
    let (base, _mock) = mock_api().await;
    let tg = Tg::new(&base, TOKEN);
    link(&state, &tg, 2, 6001).await;
    link(&state, &tg, 3, 6002).await;
    // someone else writing in the linked private chat (cannot normally happen) is ignored
    assert!(on_message(&state, &tg, 6001, "private", &from(6999), "/status").await.is_none());
    sqlx::query("UPDATE users SET password_hash = 'new' WHERE id = 2").execute(&state.db).await.unwrap();
    let r = on_message(&state, &tg, 6001, "private", &from(6001), "/status").await.unwrap();
    assert!(r.contains("password"), "{r}");
    assert!(link_for_chat(&state, 6001).await.is_none());
    sqlx::query("UPDATE users SET active = 0 WHERE id = 3").execute(&state.db).await.unwrap();
    assert_eq!(sweep_links(&state).await, 1);
    assert!(link_for_chat(&state, 6002).await.is_none());
    // /putus
    sqlx::query("UPDATE users SET active = 1 WHERE id = 3").execute(&state.db).await.unwrap();
    link(&state, &tg, 3, 6003).await;
    assert!(on_message(&state, &tg, 6003, "private", &from(6003), "/putus").await.unwrap().contains("diputus"));
    assert!(link_for_chat(&state, 6003).await.is_none());
}

// ------------------------------------------------------------------ polling, summary, routing

#[tokio::test]
async fn poll_once_answers_and_moves_the_offset() {
    let state = test_state("poll").await;
    let (base, mock) = mock_api().await;
    let tg = Tg::new(&base, TOKEN);
    link(&state, &tg, 2, 7001).await;
    mock.updates.lock().push_back(json!({"update_id": 41, "message": {"message_id": 1, "chat": {"id": 7001, "type": "private"}, "from": {"id": 7001}, "text": "/help"}}));
    mock.updates.lock().push_back(json!({"update_id": 42, "message": {"message_id": 2, "chat": {"id": 7999, "type": "private"}, "from": {"id": 7999}, "text": "/status"}}));
    assert_eq!(poll_once(&state, &tg, 0).await.unwrap(), 2);
    assert_eq!(load_offset(&state, "123456").await, 43);
    assert_eq!(load_offset(&state, "999").await, 0, "offsets belong to one bot");
    let replies: Vec<Value> = mock.sent("sendMessage");
    assert!(replies.iter().any(|m| m["chat_id"] == json!(7001) && m["text"].as_str().unwrap_or("").contains("/status")));
    assert!(!replies.iter().any(|m| m["chat_id"] == json!(7999)), "unlinked chats get no answer to /status");
    let gu = mock.sent("getUpdates");
    assert_eq!(gu.last().unwrap()["offset"], json!(0));
    assert_eq!(gu.last().unwrap()["allowed_updates"], json!(["message", "callback_query"]));
}

#[tokio::test]
async fn summary_and_routing() {
    let state = test_state("summary").await;
    let (base, mock) = mock_api().await;
    let tg = Tg::new(&base, TOKEN);
    link(&state, &tg, 2, 8001).await;
    link(&state, &tg, 1, 8002).await;
    let t = now();
    sqlx::query("INSERT INTO certificates (owner_id, name, domains, kind, expires_at, status, created_at, updated_at) VALUES (2, 'shop-le', '[\"shop.test\"]', 'letsencrypt', ?, 'valid', 0, 0)")
        .bind(t + 5 * 86_400 + 60)
        .execute(&state.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO certificates (owner_id, name, domains, kind, expires_at, status, created_at, updated_at) VALUES (1, 'admin-le', '[\"a.test\"]', 'letsencrypt', ?, 'valid', 0, 0)")
        .bind(t + 3 * 86_400)
        .execute(&state.db)
        .await
        .unwrap();
    let tenant = auth::load_user(&state, 2).await.unwrap();
    let s = summary_text(&state, &tenant).await;
    assert!(s.contains("Ringkasan harian") && s.contains("shop-le (5 hari)") && !s.contains("admin-le"), "{s}");
    assert!(s.contains("Uptime"), "{s}");
    let admin = auth::load_user(&state, 1).await.unwrap();
    let s = summary_text(&state, &admin).await;
    assert!(s.contains("Tidak ada backup lengkap") && s.contains("admin-le"), "{s}");

    // once a day at the set WIB time
    let at = chrono::NaiveDate::from_ymd_opt(2026, 12, 7).unwrap().and_hms_opt(7, 0, 10).unwrap().and_utc().timestamp();
    summary_tick(&state, &tg, at - 120).await;
    let before = mock.sent("sendMessage").len();
    summary_tick(&state, &tg, at).await;
    let after = mock.sent("sendMessage").len();
    assert_eq!(after - before, 2, "one summary per linked chat");
    summary_tick(&state, &tg, at + 20).await;
    assert_eq!(mock.sent("sendMessage").len(), after, "not twice the same day");

    // routing: admin recipients = legacy chat + admin links, without duplicates; tenant links stay separate
    crate::db::set_setting(&state, "telegram_chat_id", "8002").await.unwrap();
    let (_, chats) = crate::notify::admin_recipients(&state).await.unwrap();
    assert_eq!(chats, vec!["8002".to_string()]);
    crate::db::set_setting(&state, "telegram_chat_id", "-100777").await.unwrap();
    let (_, chats) = crate::notify::admin_recipients(&state).await.unwrap();
    assert_eq!(chats, vec!["-100777".to_string(), "8002".to_string()]);
    assert_eq!(crate::notify::linked_chats(&state, Some(2)).await, vec!["8001".to_string()]);
    // a bot token and linked admins are enough
    crate::db::set_setting(&state, "telegram_chat_id", "").await.unwrap();
    assert!(crate::notify::configured(&state).await);
    sqlx::query("DELETE FROM telegram_links WHERE chat_id = 8002").execute(&state.db).await.unwrap();
    assert!(!crate::notify::configured(&state).await);
}

#[tokio::test]
async fn notification_settings_count_linked_chats_without_a_chat_id() {
    // regression: a saved token showed "Not set up" because only the old chat id counted as a recipient
    let state = test_state("notify-settings").await;
    let (base, _mock) = mock_api().await;
    let tg = Tg::new(&base, TOKEN);
    refresh_username(&state, &tg).await.unwrap();
    let v = crate::routes::notifications::settings_json(&state).await.unwrap();
    assert_eq!(v["telegram"]["bot_saved"], true);
    assert_eq!(v["telegram"]["configured"], false, "no chat yet");
    assert_eq!(v["telegram"]["recipients"], 0);
    assert_eq!(v["telegram"]["bot_username"], "cockpit_test_bot");
    link(&state, &tg, 1, 5001).await; // the admin links by /pair, no chat id typed anywhere
    let v = crate::routes::notifications::settings_json(&state).await.unwrap();
    assert_eq!(v["telegram"]["configured"], true);
    assert_eq!(v["telegram"]["recipients"], 1);
    assert_eq!(v["telegram"]["chat_id"], "");
}
