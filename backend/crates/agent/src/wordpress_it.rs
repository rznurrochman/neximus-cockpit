//! Live check of the WordPress toolkit against a real WordPress + MariaDB in throwaway `nxtest-w3b-*` containers:
//! the WP-CLI command lines (`WpAction::argv`), wp-config rewriting for clones, the one-click login mu-plugin
//! (single use, expiry, administrators only) and the rsync push arguments.
//! Run: `cargo test -p cockpit-agent wordpress::it -- --ignored --nocapture` (needs docker + network).
use super::*;
use cockpit_proto::wordpress::{self as wp, WpAction, WpConstant};
use std::process::Command;

const NET: &str = "nxtest-w3b-net";
const DB: &str = "nxtest-w3b-db";
const WPC: &str = "nxtest-w3b-wp";
const ROOT_PW: &str = "rootpw-test-only";
const DB_PW: &str = "wppw-test-only-1";

fn sh(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(args[0]).args(&args[1..]).output().expect("run");
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

fn ok(args: &[&str]) -> String {
    let (c, o, e) = sh(args);
    assert_eq!(c, 0, "{args:?}\nstdout: {o}\nstderr: {e}");
    o
}

/// WP-CLI in the WordPress container as www-data (the tenant there), like the agent runs it.
fn wpcli(args: &[String], stdin: Option<&str>) -> (i32, String, String) {
    let mut a = vec!["exec".to_string()];
    if stdin.is_some() {
        a.push("-i".into());
    }
    a.extend(["-u".into(), "www-data".into(), WPC.into(), "php".into(), "-d".into(), "memory_limit=512M".into(), "/tmp/wp".into(), "--path=/var/www/html".into(), "--no-color".into()]);
    a.extend(args.iter().cloned());
    let mut c = Command::new("docker");
    c.args(&a);
    let o = if let Some(s) = stdin {
        use std::io::Write;
        c.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
        let mut ch = c.spawn().unwrap();
        ch.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
        ch.wait_with_output().unwrap()
    } else {
        c.output().unwrap()
    };
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

fn wp_ok(args: &[&str]) -> String {
    let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (c, o, e) = wpcli(&a, None);
    assert_eq!(c, 0, "wp {args:?}\n{o}\n{e}");
    o
}

fn cleanup() {
    let _ = sh(&["docker", "rm", "-f", WPC, DB]);
    let _ = sh(&["docker", "network", "rm", NET]);
}

/// GET inside the WordPress container (Apache on :80) → (status line, headers+body).
fn get(path: &str) -> (u16, String) {
    let out = ok(&["docker", "exec", WPC, "curl", "-s", "-i", "-o", "-", &format!("http://localhost{path}")]);
    let code = out.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    (code, out)
}

fn write_in(path: &str, content: &str, mode: &str) {
    let tmp = std::env::temp_dir().join(format!("w3b-{}", crate::wordpress::random_hex(6).unwrap()));
    std::fs::write(&tmp, content).unwrap();
    ok(&["docker", "cp", &tmp.to_string_lossy(), &format!("{WPC}:{path}")]);
    ok(&["docker", "exec", WPC, "chown", "www-data:www-data", path]);
    ok(&["docker", "exec", WPC, "chmod", mode, path]);
    let _ = std::fs::remove_file(tmp);
}

#[test]
#[ignore]
fn live_wordpress() {
    cleanup();
    let r = std::panic::catch_unwind(run_live);
    cleanup();
    if let Err(e) = r {
        std::panic::resume_unwind(e);
    }
}

fn run_live() {
    ok(&["docker", "network", "create", NET]);
    ok(&["docker", "run", "-d", "--name", DB, "--network", NET, "-e", &format!("MARIADB_ROOT_PASSWORD={ROOT_PW}"), "-e", "MARIADB_DATABASE=wp", "-e", "MARIADB_USER=wp", "-e", &format!("MARIADB_PASSWORD={DB_PW}"), "mariadb:11"]);
    ok(&["docker", "run", "-d", "--name", WPC, "--network", NET, "wordpress:php8.3-apache"]);
    // WP-CLI (the same phar the agent installs) + a standard wp-config.php with literal defines, like a panel site
    ok(&["docker", "exec", WPC, "curl", "-sSfo", "/tmp/wp", "https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar"]);
    ok(&["docker", "exec", WPC, "chmod", "755", "/tmp/wp"]);
    for _ in 0..60 {
        if sh(&["docker", "exec", DB, "mariadb", "-uwp", &format!("-p{DB_PW}"), "-e", "select 1", "wp"]).0 == 0 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    ok(&["docker", "exec", WPC, "sh", "-c", "cp -a /usr/src/wordpress/. /var/www/html/ 2>/dev/null; rm -f /var/www/html/wp-config.php; chown -R www-data:www-data /var/www/html"]);
    wp_ok(&["config", "create", "--dbname=wp", "--dbuser=wp", &format!("--dbpass={DB_PW}"), &format!("--dbhost={DB}"), "--skip-check"]);
    wp_ok(&["core", "install", "--url=http://localhost", "--title=T", "--admin_user=admin", "--admin_password=adminpw-1234", "--admin_email=a@example.com", "--skip-email"]);
    wp_ok(&["user", "create", "sub", "s@example.com", "--role=subscriber", "--user_pass=subpw-1234"]);

    // --- detection
    let version_php = ok(&["docker", "exec", WPC, "cat", "/var/www/html/wp-includes/version.php"]);
    let v = wp::wp_version(&version_php).expect("version");
    println!("WordPress {v}");

    // --- clone: copy the database, point a rewritten wp-config at it, the site still answers
    let cfg = ok(&["docker", "exec", WPC, "cat", "/var/www/html/wp-config.php"]);
    let parsed = wp::parse_wp_config(&cfg).expect("parsed");
    assert_eq!((parsed.db_name.as_str(), parsed.db_user.as_str()), ("wp", "wp"));
    ok(&["docker", "exec", DB, "mariadb", "-uroot", &format!("-p{ROOT_PW}"), "-e",
        "CREATE DATABASE wp2; CREATE USER 'wp2u'@'%' IDENTIFIED BY 'n3w-Pass\\'x'; GRANT ALL ON wp2.* TO 'wp2u'@'%';"]);
    ok(&["docker", "exec", DB, "sh", "-c", &format!("mariadb-dump -uroot -p{ROOT_PW} --single-transaction wp | mariadb -uroot -p{ROOT_PW} wp2")]);
    let new_cfg = wp::rewrite_wp_config(&cfg, "wp2", "wp2u", "n3w-Pass'x").unwrap();
    write_in("/var/www/html/wp-config.php", &new_cfg, "640");
    assert_eq!(wp_ok(&["config", "get", "DB_NAME"]).trim(), "wp2");
    assert_eq!(wp_ok(&["config", "get", "DB_PASSWORD"]).trim(), "n3w-Pass'x");
    assert_eq!(wp_ok(&["option", "get", "home"]).trim(), "http://localhost");

    let args = |a: &WpAction| a.argv();
    // --- search-replace (clone/push URL change): count, dry run first
    let dry = WpAction::SearchReplace { from: "http://localhost".into(), to: "http://stg.example.com".into(), dry_run: true };
    let (c, o, e) = wpcli(&args(&dry), None);
    assert_eq!(c, 0, "{o}{e}");
    let n: u64 = o.trim().lines().last().unwrap().trim().parse().unwrap();
    assert!(n >= 2, "dry-run count {n}");
    assert_eq!(wp_ok(&["option", "get", "home"]).trim(), "http://localhost");
    let real = WpAction::SearchReplace { from: "http://localhost".into(), to: "http://stg.example.com".into(), dry_run: false };
    let (c, _, _) = wpcli(&args(&real), None);
    assert_eq!(c, 0);
    assert_eq!(wp_ok(&["option", "get", "home"]).trim(), "http://stg.example.com");
    let back = WpAction::SearchReplace { from: "http://stg.example.com".into(), to: "http://localhost".into(), dry_run: false };
    assert_eq!(wpcli(&args(&back), None).0, 0);

    // --- update policy / hardening constants
    for a in [
        WpAction::ConfigSet { name: WpConstant::WpAutoUpdateCore, value: "minor".into() },
        WpAction::ConfigSet { name: WpConstant::DisallowFileEdit, value: "true".into() },
    ] {
        let (c, o, e) = wpcli(&args(&a), None);
        assert_eq!(c, 0, "{o}{e}");
    }
    let cfg = ok(&["docker", "exec", WPC, "cat", "/var/www/html/wp-config.php"]);
    assert_eq!(wp::auto_update_policy(&cfg), "minor");
    assert_eq!(wp::config_constant(&cfg, "DISALLOW_FILE_EDIT").as_deref(), Some("true"));
    assert_eq!(wpcli(&args(&WpAction::ConfigSet { name: WpConstant::AutomaticUpdaterDisabled, value: "true".into() }), None).0, 0);
    assert_eq!(wp::auto_update_policy(&ok(&["docker", "exec", WPC, "cat", "/var/www/html/wp-config.php"])), "none");
    assert_eq!(wpcli(&args(&WpAction::ConfigDelete { name: WpConstant::AutomaticUpdaterDisabled }), None).0, 0);
    assert_eq!(wp::auto_update_policy(&ok(&["docker", "exec", WPC, "cat", "/var/www/html/wp-config.php"])), "minor");

    // --- maintenance mode
    assert_eq!(wpcli(&args(&WpAction::Maintenance { enabled: true }), None).0, 0);
    assert_eq!(sh(&["docker", "exec", WPC, "test", "-f", "/var/www/html/.maintenance"]).0, 0);
    assert_eq!(get("/").0, 503);
    assert_eq!(wpcli(&args(&WpAction::Maintenance { enabled: false }), None).0, 0);
    assert_ne!(sh(&["docker", "exec", WPC, "test", "-f", "/var/www/html/.maintenance"]).0, 0);

    // --- password reset through stdin (never in argv)
    let pw = crate::wordpress::random_password(24).unwrap();
    let (c, o, e) = wpcli(&args(&WpAction::ResetPassword { user_id: 1 }), Some(&format!("{pw}\n")));
    assert_eq!(c, 0, "{o}{e}");
    let check = wp_ok(&["eval", &format!("echo wp_check_password('{pw}', get_user_by('id', 1)->user_pass) ? 'yes' : 'no';")]);
    assert_eq!(check.trim(), "yes");

    // --- plugin update (an old Hello Dolly → latest), JSON output
    wp_ok(&["plugin", "install", "hello-dolly", "--version=1.6"]);
    let (c, o, e) = wpcli(&args(&WpAction::PluginUpdate { names: vec!["*".into()] }), None);
    assert_eq!(c, 0, "{o}{e}");
    let j: serde_json::Value = serde_json::from_str(o.trim()).unwrap_or_else(|_| panic!("plugin update JSON: {o}"));
    assert!(j.as_array().unwrap().iter().any(|p| p["name"] == "hello-dolly" && p["status"] == "Updated"), "{j}");
    // core minor update on the newest release: nothing to do, still success
    assert_eq!(wpcli(&args(&WpAction::CoreUpdate { minor: true }), None).0, 0);
    assert_eq!(wpcli(&args(&WpAction::CoreUpdateDb), None).0, 0);

    // --- read commands the overview uses
    let pl: serde_json::Value = serde_json::from_str(&wp_ok(&["--skip-plugins", "--skip-themes", "plugin", "list", "--format=json", "--fields=name,title,status,version,update,update_version", "--skip-update-check"])).unwrap();
    assert!(pl.as_array().unwrap().iter().any(|p| p["name"] == "hello-dolly"));
    let admins: serde_json::Value = serde_json::from_str(&wp_ok(&["--skip-plugins", "--skip-themes", "user", "list", "--role=administrator", "--format=json", "--fields=ID,user_login,user_email"])).unwrap();
    assert_eq!(admins[0]["user_login"], "admin");
    let size = wp_ok(&["--skip-plugins", "--skip-themes", "db", "size", "--size_format=b"]);
    assert!(size.split_whitespace().next().unwrap().parse::<u64>().unwrap() > 0, "db size: {size}");

    // --- one-click login mu-plugin
    ok(&["docker", "exec", WPC, "sh", "-c", "mkdir -p /var/www/private /var/www/html/wp-content/mu-plugins && chown www-data:www-data /var/www/private && chmod 700 /var/www/private"]);
    let key = crate::wordpress::random_hex(32).unwrap();
    write_in("/var/www/private/wp-login.key", &key, "600");
    write_in("/var/www/html/wp-content/mu-plugins/cockpit-login.php", &wp::login_plugin("/var/www/private"), "640");
    let token = |uid: u64, exp: i64, nonce: &str, make_nonce: bool| {
        if make_nonce {
            write_in(&format!("/var/www/private/{nonce}.nonce"), "", "600");
        }
        let msg = wp::login_message(uid, exp, nonce);
        format!("{msg}.{}", crate::wordpress::login_mac(&key, &msg))
    };
    let now = super::now();
    let n1 = crate::wordpress::random_hex(16).unwrap();
    let t1 = token(1, now + 60, &n1, true);
    let (code, out) = get(&format!("/?cockpit_login={t1}"));
    assert_eq!(code, 302, "{out}");
    assert!(out.contains("wp-admin"), "{out}");
    assert!(out.to_ascii_lowercase().contains("set-cookie: wordpress_logged_in"), "{out}");
    // used once
    assert_eq!(get(&format!("/?cockpit_login={t1}")).0, 403);
    // expired
    let n2 = crate::wordpress::random_hex(16).unwrap();
    assert_eq!(get(&format!("/?cockpit_login={}", token(1, now - 5, &n2, true))).0, 403);
    // wrong key
    let n3 = crate::wordpress::random_hex(16).unwrap();
    write_in(&format!("/var/www/private/{n3}.nonce"), "", "600");
    let msg = wp::login_message(1, now + 60, &n3);
    assert_eq!(get(&format!("/?cockpit_login={msg}.{}", crate::wordpress::login_mac("0000000000000000000000000000000000000000000000000000000000000000", &msg))).0, 403);
    // not an administrator
    let n4 = crate::wordpress::random_hex(16).unwrap();
    assert_eq!(get(&format!("/?cockpit_login={}", token(2, now + 60, &n4, true))).0, 403);
    // too far in the future (a stolen key cannot mint long-lived links)
    let n5 = crate::wordpress::random_hex(16).unwrap();
    assert_eq!(get(&format!("/?cockpit_login={}", token(1, now + 3600, &n5, true))).0, 403);
    // junk
    assert_eq!(get("/?cockpit_login=1.2.3.4").0, 403);
    // without the parameter the site is unaffected
    assert_eq!(get("/").0, 200);
}

#[test]
fn rsync_push_locally() {
    if sys::which("rsync").is_none() {
        return;
    }
    let base = std::env::temp_dir().join(format!("w3b-rsync-{}", random_hex(4).unwrap()));
    let (src, dst) = (base.join("stg"), base.join("prod"));
    for d in [&src, &dst] {
        std::fs::create_dir_all(d.join("wp-content/cache")).unwrap();
        std::fs::create_dir_all(d.join(".cockpit")).unwrap();
    }
    std::fs::write(dst.join("index.php"), "old").unwrap();
    std::fs::write(dst.join("wp-config.php"), "prod creds").unwrap();
    std::fs::write(dst.join(".cockpit/wp-login.key"), "prod key").unwrap();
    std::fs::write(dst.join("only-prod.txt"), "kept").unwrap();
    // staging edits come later (rsync's quick check compares size + mtime)
    std::thread::sleep(std::time::Duration::from_millis(1100));
    std::fs::write(src.join("index.php"), "new").unwrap();
    std::fs::write(src.join("wp-config.php"), "staging creds").unwrap();
    std::fs::write(src.join("wp-content/cache/x"), "stg cache").unwrap();
    std::fs::write(src.join(".cockpit/wp-login.key"), "stg key").unwrap();
    let excludes: Vec<String> = wp::PUSH_DEFAULT_EXCLUDES.iter().map(|s| s.to_string()).collect();
    let run = |delete: bool| {
        let (c, o, e) = sh(&[&["rsync"][..], &wp::rsync_args(&src.to_string_lossy(), &dst.to_string_lossy(), &excludes, delete).iter().map(String::as_str).collect::<Vec<_>>()[..]].concat());
        assert_eq!(c, 0, "{o}{e}");
    };
    run(false);
    let rd = |p: &str| std::fs::read_to_string(dst.join(p)).unwrap_or_default();
    assert_eq!(rd("index.php"), "new");
    assert_eq!(rd("wp-config.php"), "prod creds");
    assert_eq!(rd(".cockpit/wp-login.key"), "prod key");
    assert_eq!(rd("wp-content/cache/x"), "");
    assert_eq!(rd("only-prod.txt"), "kept");
    run(true);
    // --delete removes production-only files, but never the excluded ones
    assert!(!dst.join("only-prod.txt").exists());
    assert_eq!(rd("wp-config.php"), "prod creds");
    assert_eq!(rd(".cockpit/wp-login.key"), "prod key");
    let _ = std::fs::remove_dir_all(base);
}
