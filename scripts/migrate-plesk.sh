#!/usr/bin/env bash
# shellcheck disable=SC2119  # py, copy_sites, install_cockpit (migrate-lib.sh) take optional arguments
# Move a Plesk (Obsidian, Linux) server to Neximus Cockpit, step by step.
# Runs on the NEW server (Ubuntu 22.04/24.04, Debian 12, Rocky/Alma/RHEL 8-10, CentOS Stream 9/10 or Arch;
# docs/PLATFORMS.md) and pulls from the old one over SSH as root.
#
#   migrate-plesk.sh --from root@old-host [options] COMMAND
#
# Commands (in this order; every one accepts --dry-run):
#   inventory          read Plesk over SSH, read-only (psa database, site folders, certificates, databases, FTP,
#                      cron, mail, DNS zones); FTP/database passwords are decrypted ON the old server
#   plan               print what will happen, with warnings
#   prepare            install Cockpit (+ mail server when Plesk has mailboxes), copy certificates, site files and
#                      every Maildir, rehearse the database dumps, record how every domain answers now
#   import             restore the rehearsal dumps, register everything in Cockpit and serve it here
#                      (DNS still points at Plesk: test with a hosts file); new mailbox passwords are written to
#                      <state>/mail-passwords.txt
#   final-sync         copy what changed since prepare: files, databases (dumped again), new mail; after the
#                      cutover it only fetches mail that still arrived at Plesk (never deletes anything)
#   cutover            final-sync, then compare every domain with the baseline and print the DNS changes
#   certs              re-issue Let's Encrypt certificates (after DNS points here)
#   dns-to-cloudflare  copy the Plesk DNS zones to Cloudflare, A/AAAA/SPF moved to this server (--cf-token-file)
#   status             what has been done so far
#
# Options:
#   --from USER@HOST       the Plesk server (root, SSH key login); remembered after `inventory`
#   --subscriptions LIST   only these subscriptions (main domains, comma separated); default: all
#   --owner NAME           Cockpit user that owns everything imported (default: andi)
#   --state-dir DIR        default /var/lib/neximus/migration-plesk
#   --panel-port PORT      default 7843
#   --cf-token-file FILE   Cloudflare API token (dns-to-cloudflare, certs with DNS-01)
#   --cf-config-id N       Cockpit Cloudflare config for wildcard certificates (certs)
#   --api-token-file FILE  Cockpit API token (ck_...) for certs
#   --yes                  do not ask
#   --dry-run              print, change nothing
#   -h, --help
set -Eeuo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
COCKPIT_LOG=${COCKPIT_LOG:-/var/log/neximus-migration.log}
# shellcheck source=lib/common.sh
. "$HERE/lib/common.sh"
# shellcheck source=lib/migrate-lib.sh
. "$HERE/lib/migrate-lib.sh"

SOURCE_LABEL=plesk
PANEL_NAME=Plesk
MODE=remote
FROM=""
OWNER=andi
STATE=/var/lib/neximus/migration-plesk
PANEL_PORT=7843
CF_TOKEN_FILE=""
CF_CONFIG_ID=""
API_TOKEN_FILE=""
SUBSCRIPTIONS=""
CMD=""
SCRIPT=$0
EXTRA_STEPS=()
INV_PY=$HERE/lib/inventory_plesk.py
# on the Plesk server: the MySQL `admin` password is the literal content of .psa.shadow (never on a command line)
# shellcheck disable=SC2016  # expanded on the Plesk server
PLESK_MYSQL_ENV='MYSQL_PWD="$(cat /etc/psa/.psa.shadow)"; export MYSQL_PWD;'

usage() { sed -n '3,36p' "$0"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --from) FROM=${2:-}; shift ;;
        --subscriptions) SUBSCRIPTIONS=${2:-}; shift ;;
        --owner) OWNER=${2:-}; shift ;;
        --state-dir) STATE=${2:-}; shift ;;
        --panel-port) PANEL_PORT=${2:-}; shift ;;
        --cf-token-file) CF_TOKEN_FILE=${2:-}; shift ;;
        --cf-config-id) CF_CONFIG_ID=${2:-}; shift ;;
        --api-token-file) API_TOKEN_FILE=${2:-}; shift ;;
        --yes|-y) ASSUME_YES=1 ;;
        --dry-run) DRY_RUN=1 ;;
        --in-place) die "Plesk is migrated from another server only: run this on the NEW server with --from root@plesk-host" ;;
        -h|--help) usage; exit 0 ;;
        -*) die "Unknown option $1 (see --help)" ;;
        *) if [ -z "$CMD" ]; then CMD=$1; else die "One command at a time ($CMD, $1)"; fi ;;
    esac
    shift
done
[ -n "$CMD" ] || { usage; exit 1; }
SUBSCRIPTIONS=${SUBSCRIPTIONS,,}
[[ "$SUBSCRIPTIONS" =~ ^[a-z0-9.,-]*$ ]] || die "Bad --subscriptions $SUBSCRIPTIONS (domain names, comma separated)"
[[ "$PANEL_PORT" =~ ^[0-9]+$ ]] || die "Bad --panel-port $PANEL_PORT"

# --from is remembered by `inventory`; commands that never touch the old server do not need it
[ -z "$FROM" ] && [ -r "$STATE/from" ] && FROM=$(head -n1 "$STATE/from")
case "$CMD" in
    inventory|prepare|final-sync|cutover)
        [ -n "$FROM" ] || die "--from root@plesk-host is needed (the Plesk server, reached over SSH with a key)" ;;
    *) [ -n "$FROM" ] || FROM="not-needed@localhost" ;;
esac
[[ "$FROM" =~ ^[A-Za-z0-9._-]+@[A-Za-z0-9._:-]+$ ]] || die "Bad --from $FROM (USER@HOST)"
migrate_init

# ------------------------------------------------------------------ helpers

# plesk_sql 'SQL': one query on the Plesk MySQL as admin (batch output, no header). stdin is /dev/null: ssh
# would otherwise eat the input of the `while read` loops it runs in
plesk_sql() {
    src "$PLESK_MYSQL_ENV M=\$(command -v mysql || command -v mariadb); \"\$M\" -uadmin -N -B -e $(printf '%q' "$1")" </dev/null
}

# migrated MySQL databases: name
db_names() { db_rows | cut -f1; }

# migrated MySQL databases: name<TAB>its first user (the DEFINER of its views, triggers and routines here)
db_rows() { py <<'EOF'
import json, re, sys
for d in json.load(open(sys.argv[1]))["databases"]:
    if d["engine"] == "mariadb" and not d.get("remote"):
        users = [u for u in (d.get("users") or []) + ([d["username"]] if d.get("username") else []) if re.match(r"^[A-Za-z0-9_.-]{1,80}$", u)]
        print("%s\t%s" % (d["name"], users[0] if users else ""))
EOF
}

# SQL list of the users of the migrated databases: 'a','b'
db_user_list() { py <<'EOF'
import json, re, sys
users = set()
for d in json.load(open(sys.argv[1]))["databases"]:
    if d["engine"] == "mariadb" and not d.get("remote"):
        for u in d.get("users") or ([d["username"]] if d.get("username") else []):
            if re.match(r"^[A-Za-z0-9_.@-]{1,80}$", u):
                users.add(u)
            else:
                sys.stderr.write("database user %r skipped (unusual name): recreate it by hand\n" % u)
print(",".join("'%s'" % u for u in sorted(users)))
EOF
}

source_is_mysql8() { py <<'EOF'
import json, sys
v = (json.load(open(sys.argv[1])).get("source") or {}).get("mysql_version") or ""
print("yes" if v and "mariadb" not in v.lower() else "no")
EOF
}

# dump_databases DIR: <db>.sql.zst for every migrated database + users.sql (CREATE USER with the password hash,
# GRANTs). The dumps and SHOW CREATE USER / SHOW GRANTS come from the old server: every dump is checked and rewritten
# here (convert_dump_file: refused when it reaches outside its database), users.sql is built here from parsed fields
# (inventory_plesk.py users-sql). MySQL 8 caching_sha2 accounts cannot move by hash: they are created locked and
# listed in locked-users.tsv; fix_locked_users sets their decrypted password afterwards.
dump_databases() {
    local out=$1 db definer u h extra="" raw
    run install -d -m 700 "$out"
    [ "$(source_is_mysql8)" = yes ] && extra="--set-gtid-purged=OFF"
    while IFS=$'\t' read -r db definer; do
        [ -n "$db" ] || continue
        info "dump $db"
        [ "$DRY_RUN" = 1 ] && continue
        raw=$(umask 077; mktemp -p "$out" ".$db.raw.XXXXXX")
        if ! src "$PLESK_MYSQL_ENV D=\$(command -v mariadb-dump || command -v mysqldump); \"\$D\" -uadmin --single-transaction --quick --routines --triggers --events --default-character-set=utf8mb4 --hex-blob $extra --databases $(printf '%q' "$db")" </dev/null >"$raw"; then
            rm -f "$raw"
            warn "dump of $db failed"
            return 1
        fi
        [ -s "$raw" ] || { rm -f "$raw"; warn "dump of $db is empty"; return 1; }
        if ! convert_dump_file "$db" "$raw" "$out/$db.sql.zst" "$definer"; then
            rm -f "$raw"
            warn "dump of $db refused (see above): it is not restored; check it by hand"
            return 1
        fi
        rm -f "$raw"
    done < <(db_rows)
    [ "$DRY_RUN" = 1 ] && return 0
    ( umask 077; : >"$out/users.sql"; : >"$out/locked-users.tsv"; : >"$out/.users.raw" )
    local list kind rest
    list=$(db_user_list)
    [ -n "$list" ] || { rm -f "$out/.users.raw"; ok "dumps in $out ($(du -sh "$out" | cut -f1))"; return 0; }
    while IFS=$'\t' read -r u h; do
        [ -n "$u" ] || continue
        [[ "$u" =~ ^[A-Za-z0-9_.@-]{1,80}$ && "$h" =~ ^[A-Za-z0-9_.:%-]{1,255}$ ]] || { warn "database user $u@$h: odd name, not migrated"; continue; }
        plesk_sql "SHOW CREATE USER '$u'@'$h'" >>"$out/.users.raw" 2>/dev/null || true
        # MariaDB 5.5 (CentOS 7) has no SHOW CREATE USER: its GRANT lines carry IDENTIFIED BY PASSWORD
        plesk_sql "SHOW GRANTS FOR '$u'@'$h'" >>"$out/.users.raw" || warn "grants of $u@$h not dumped"
    done < <(plesk_sql "SELECT User, Host FROM mysql.user WHERE User IN ($list)")
    python3 -I "$INV_PY" users-sql "$out/.users.raw" --dbs "$(db_names | paste -sd, -)" >"$out/users.sql" 2>"$out/.users.log" ||
        { rm -f "$out/.users.raw"; die "could not build users.sql (see $out/.users.log)"; }
    while IFS=$'\t' read -r kind rest; do
        case "$kind" in
            LOCKED) printf '%s\n' "$rest" >>"$out/locked-users.tsv" ;;
            warn) warn "$rest" ;;
        esac
    done <"$out/.users.log"
    rm -f "$out/.users.raw" "$out/.users.log"
    ok "dumps in $out ($(du -sh "$out" | cut -f1))"
}

# fix_locked_users DIR: MySQL 8 accounts get their decrypted Plesk password (over stdin) and are unlocked
fix_locked_users() {
    local dir=$1
    [ "$DRY_RUN" = 1 ] && return 0
    [ -s "$dir/locked-users.tsv" ] || return 0
    mdb_init
    python3 - "$SECRETS" "$dir/locked-users.tsv" <<'EOF' | "${MDB[@]}" --force || warn "some MySQL 8 accounts could not get their password"
import json, sys
pw = json.load(open(sys.argv[1])).get("db_users") or {}
q = lambda s: s.replace("\\", "\\\\").replace("'", "\\'")
for line in open(sys.argv[2]):
    u, _, h = line.rstrip("\n").partition("\t")
    if pw.get(u):
        print("ALTER USER '%s'@'%s' IDENTIFIED BY '%s' ACCOUNT UNLOCK;" % (q(u), q(h), q(pw[u])))
    else:
        sys.stderr.write("database user %s@%s: MySQL 8 password unknown, account stays locked: set a password in Cockpit\n" % (u, h))
EOF
}

drop_migrated_databases() {
    local db
    mdb_init
    while read -r db; do
        [ -n "$db" ] && [ -s "$DUMPS/$db.sql.zst" ] || continue
        run "${MDB[@]}" -e "DROP DATABASE IF EXISTS \`$db\`"
    done < <(db_names)
}

# certificates: secrets.json -> $CERTS/<name>/{fullchain,privkey}.pem
write_certs() {
    if [ "$DRY_RUN" = 1 ]; then
        info "(dry-run) would write the certificates of the inventory to $CERTS"
        return 0
    fi
    local tmp name n=0
    tmp=$(mktemp -d -p "$STATE")
    while read -r name; do
        [ -n "$name" ] || continue
        store_cert "$name" "$tmp/$name.fullchain" "$tmp/$name.key"
        n=$((n + 1))
    done < <(python3 - "$SECRETS" "$tmp" <<'EOF'
import json, os, sys
os.umask(0o077)
for name, c in sorted((json.load(open(sys.argv[1])).get("certs") or {}).items()):
    open(os.path.join(sys.argv[2], name + ".fullchain"), "w").write(c["fullchain"])
    open(os.path.join(sys.argv[2], name + ".key"), "w").write(c["privkey"])
    print(name, flush=True)
EOF
)
    rm -rf "$tmp"
    ok "$n certificate(s) in $CERTS"
}

# address<TAB>source Maildir of every mailbox
mailbox_rows() { py <<'EOF'
import json, sys
for b in json.load(open(sys.argv[1])).get("mail", {}).get("mailboxes", []):
    if b.get("source_maildir"):
        print("%s\t%s" % (b["address"], b["source_maildir"]))
EOF
}

copy_mail() {
    local addr dir n=0
    while IFS=$'\t' read -r addr dir; do
        [ -n "$addr" ] || continue
        info "mail $addr"
        copy_maildir "$dir" "$addr" || warn "Maildir of $addr not copied"
        n=$((n + 1))
    done < <(mailbox_rows)
    [ "$n" = 0 ] || ok "$n Maildir(s) copied"
}

# after the cutover: messages that still reached Plesk (DNS caches) are added, nothing is deleted or replaced
mail_catchup() {
    local addr dir d
    while IFS=$'\t' read -r addr dir; do
        [ -n "$addr" ] || continue
        addr=${addr,,}
        d=/www/vmail/${addr#*@}/${addr%@*}
        valid_mailbox "$addr" && path_inside /www/vmail "$d" || { warn "mailbox address $addr refused (unsafe name): skipped"; continue; }
        [ -d "$d" ] || [ "$DRY_RUN" = 1 ] || continue
        run rsync -a --ignore-existing --exclude='dovecot*' --exclude='.quota*' --exclude='maildirsize' --exclude=courierimapuiddb \
            -e "${SSH[*]}" "$FROM:$dir/" "$d/"
        run chown -R vmail:"${COCKPIT_MAIL_GROUP:-mail}" "$d"
        migrate_relabel "$d"
    done < <(mailbox_rows)
}

baseline_ip() {
    local ip
    ip=$(source_ip || true)
    [ -n "$ip" ] || ip=$(py <<'EOF'
import json, sys
ips = [i for i in (json.load(open(sys.argv[1])).get("source") or {}).get("ips") or [] if ":" not in i]
print(ips[0] if ips else "")
EOF
)
    echo "$ip"
}

plan_extras() { py <<'EOF'
import json, sys
inv = json.load(open(sys.argv[1]))
print("== Plesk specifics")
subs = inv.get("subscriptions") or []
print("  subscriptions: %d%s" % (len(subs), ": " + ", ".join(subs[:20]) + (" ..." if len(subs) > 20 else "") if subs else ""))
print("  collector: %s on the Plesk server, MySQL %s" % (inv["source"].get("collector"), inv["source"].get("mysql_version")))
m = inv.get("mail", {})
if m.get("mailboxes") or m.get("aliases"):
    print("  mail: %d mailbox(es), %d forwarder/alias(es) in %d domain(s); Maildirs copied from %s" % (
        len(m.get("mailboxes", [])), len(m.get("aliases", [])), len(m.get("domains", [])), m.get("mailnames_dir")))
    print("        every mailbox gets a NEW password (mail-passwords.txt after import); messages and folders are kept")
z = inv.get("dns", {}).get("zones", [])
if z:
    print("  DNS zones (%d): %s" % (len(z), ", ".join(x["name"] for x in z)))
    print("        `dns-to-cloudflare` copies them (optional); otherwise change the A/AAAA/MX records where DNS is hosted")
print("  source IPs (replaced in DNS): %s" % ", ".join(inv["source"].get("ips") or []))
for c in inv.get("cron", []):
    if c.get("command") != c.get("original"):
        print("  cron %s: %s\n     -> %s" % (c["name"], c.get("original"), c["command"]))
w = inv.get("warnings") or []
if w:
    print("\n== Warnings (%d)" % len(w))
    for x in w:
        print("  - %s" % x)
print("\nOrder: prepare -> import -> test (hosts file) -> final-sync (optional, repeatable) -> cutover -> DNS -> certs")
print("Lower the TTL of the A/MX records at the DNS host a day before the cutover.")
EOF
}

dns_instructions() {
    local new
    new=$(new_server_ip || true)
    python3 - "$INV" "$new" <<'EOF'
import json, sys
inv, new = json.load(open(sys.argv[1])), sys.argv[2]
old = inv["source"].get("ips") or []
print("\n== Point DNS at this server (%s)" % new)
print("  Change every A/AAAA record that holds %s to %s (and ip4:/ip6: in SPF TXT records)." % (" or ".join(old) or "the old IP", new))
names = sorted({d for s in inv["sites"] for d in s["domains"]} | {m["domain"] for m in inv.get("mail", {}).get("domains", [])})
for n in names:
    print("    %s" % n)
if inv.get("mail", {}).get("mailboxes"):
    print("  Mail: MX records must point at a name that resolves here; the DKIM record (default._domainkey) must be")
    print("  replaced with the key Cockpit shows in Mail. Run `final-sync` after a day: it fetches mail that still")
    print("  reached Plesk, without deleting anything.")
if inv.get("dns", {}).get("zones"):
    print("  Zones are hosted on Plesk today: `migrate-plesk.sh dns-to-cloudflare --cf-token-file F` copies them,")
    print("  then set the Cloudflare nameservers at each registrar.")
EOF
}

# ------------------------------------------------------------------ commands

cmd_inventory() {
    need_root
    migrate_tools
    run install -d -m 700 "$STATE" "$STATE/dns"
    info "Reading Plesk on $FROM (read-only)${SUBSCRIPTIONS:+, subscriptions $SUBSCRIPTIONS}"
    [ "$DRY_RUN" = 1 ] && return 0
    src true || die "Cannot log in to $FROM over SSH (root, key login, BatchMode)."
    src 'test -d /etc/psa && test -r /etc/psa/.psa.shadow' || die "$FROM does not look like a Plesk server (no /etc/psa/.psa.shadow), or you are not root there."
    local raw out subs=()
    [ -n "$SUBSCRIPTIONS" ] && subs=(--subscriptions "$SUBSCRIPTIONS")
    raw=$(mktemp -p "$STATE" .plesk-raw.XXXXXX)
    out=$(mktemp -p "$STATE" .inventory.XXXXXX)
    if src 'command -v python3 >/dev/null 2>&1 && python3 -c "import sys; sys.exit(sys.version_info < (3, 6))"'; then
        info "collector: python3 on $FROM (passwords decrypted there, in-process)"
        if ! "${SSH[@]}" "$FROM" python3 - collect "${subs[@]}" <"$INV_PY" >"$raw"; then
            shred -u "$raw" 2>/dev/null || rm -f "$raw"
            die "The collector failed on $FROM (see above)."
        fi
    else
        warn "no python3 >= 3.6 on $FROM: reading it one SSH call per query (slower; openssl decrypts the passwords there)"
        if ! python3 "$INV_PY" collect-via "${subs[@]}" -- "${SSH[@]}" "$FROM" >"$raw"; then
            shred -u "$raw" 2>/dev/null || rm -f "$raw"
            die "Reading $FROM failed (see above)."
        fi
    fi
    if ! python3 "$INV_PY" map "$raw" --owner "$OWNER" "${subs[@]}" --dns-dir "$STATE/dns" >"$out"; then
        shred -u "$raw" "$out" 2>/dev/null || rm -f "$raw" "$out"
        die "Could not map the Plesk data (see above)."
    fi
    shred -u "$raw" 2>/dev/null || rm -f "$raw"
    save_inventory "$out"
    printf '%s\n' "$FROM" >"$STATE/from"
    mark inventory
    cmd_plan
    plan_extras
}

cmd_prepare() {
    need_root; need_inventory
    confirm "Install Cockpit here and copy sites, certificates and mail from $FROM (Plesk keeps serving)?" || die "Stopped."
    install_cockpit
    info "Certificates"
    write_certs
    info "Site files -> $SITES_DIR"
    copy_sites
    rewrite_all_paths
    info "Mail"
    copy_mail
    info "Rehearsal dumps of the databases (final-sync/cutover dump again)"
    dump_databases "$DUMPS.rehearsal"
    info "Recording how every domain answers now (baseline)"
    if [ "$DRY_RUN" != 1 ]; then
        health "$(baseline_ip)" "$STATE/baseline.tsv"
        awk -F'\t' '{printf "  %-45s HTTP %s  tls %s\n", $1, $2, ($3=="0"?"ok":"invalid")}' "$STATE/baseline.tsv"
    fi
    mark prepare
    ok "prepare done. Next: $SCRIPT import"
}

cmd_import() {
    need_root; need_inventory
    [ -n "$(done_at prepare)" ] || [ "$DRY_RUN" = 1 ] || die "Run prepare first."
    restore_databases "$DUMPS.rehearsal"
    fix_locked_users "$DUMPS.rehearsal"
    run_import "$STATE/import-report.json" 0 || warn "the import reported errors (see above)"
    mark import
    local ip
    ip=$(new_server_ip || true)
    ok "Everything is served here now, DNS still points at Plesk. Test with a hosts file entry, e.g.:"
    python3 - "$INV" "$ip" <<'EOF'
import json, sys
inv = json.load(open(sys.argv[1]))
for s in inv["sites"][:10]:
    print("    %s %s" % (sys.argv[2], " ".join(d for d in s["domains"] if not d.startswith("*."))))
EOF
    echo "Next: $SCRIPT final-sync (optional, repeatable), then $SCRIPT cutover"
}

final_sync_inner() {
    info "Site files (changes since the last copy)"
    copy_sites
    rewrite_all_paths
    info "Mail (changes since the last copy)"
    copy_mail
    info "Databases from $FROM"
    dump_databases "$DUMPS"
    drop_migrated_databases
    restore_databases "$DUMPS"
    fix_locked_users "$DUMPS"
    run_import "$STATE/import-report.json" 0 || warn "the import reported errors (see above)"
}

cmd_final_sync() {
    need_root; need_inventory
    [ -n "$(done_at import)" ] || [ "$DRY_RUN" = 1 ] || die "Run import first."
    if [ -n "$(done_at cutover)" ]; then
        info "The cutover is done: only mail that still reached Plesk is fetched (nothing is deleted or overwritten)"
        mail_catchup
        ok "mail catch-up done"
        return 0
    fi
    confirm "Copy changed files, dump the databases again (the copies here are replaced) and copy new mail?" || die "Stopped."
    final_sync_inner
    mark final-sync
    ok "final-sync done. Next: $SCRIPT cutover (or final-sync again)"
}

cmd_cutover() {
    need_root; need_inventory
    [ -n "$(done_at import)" ] || [ "$DRY_RUN" = 1 ] || die "Run import first."
    [ -z "$(done_at cutover)" ] || die "The cutover was done at $(done_at cutover)."
    confirm "Final sync from $FROM, then serve every site here? (Stop changes on Plesk first: the copy is final.)" || die "Stopped."
    local t0
    t0=$(date +%s)
    notify "Cutover Plesk → Cockpit dimulai (sinkronisasi akhir dari $FROM)."
    final_sync_inner
    run systemctl reload nginx || true
    if [ "$DRY_RUN" != 1 ] && [ -f "$STATE/baseline.tsv" ]; then
        health 127.0.0.1 "$STATE/after.tsv"
        health_compare "$STATE/baseline.tsv" "$STATE/after.tsv" ||
            warn "Some domains answer differently here than on Plesk: fix them before changing DNS (Plesk is untouched)."
    fi
    [ "$DRY_RUN" = 1 ] || { shred -u "$IMPORT_SECRETS" 2>/dev/null || rm -f "$IMPORT_SECRETS"; }
    mark cutover
    notify "Cutover Plesk selesai dalam $(( $(date +%s) - t0 )) detik. Arahkan DNS ke server ini."
    ok "Cutover done in $(( $(date +%s) - t0 )) s. Plesk was not changed: to go back, leave DNS as it is."
    dns_instructions
    echo "Next (after DNS points here): $SCRIPT certs"
}

# tests source this file with MIGRATE_PLESK_FUNCTIONS_ONLY=1 to call single steps
[ "${MIGRATE_PLESK_FUNCTIONS_ONLY:-0}" = 1 ] && return 0

case "$CMD" in
    inventory) cmd_inventory ;;
    plan) cmd_plan; plan_extras ;;
    prepare) cmd_prepare ;;
    import) cmd_import ;;
    final-sync) cmd_final_sync ;;
    cutover) cmd_cutover ;;
    certs) cmd_certs ;;
    dns-to-cloudflare) cmd_dns_to_cloudflare ;;
    status) cmd_status ;;
    *) die "Unknown command $CMD (see --help)" ;;
esac
