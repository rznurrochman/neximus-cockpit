#!/usr/bin/env bash
# Move cPanel accounts to Neximus Cockpit. Runs on the NEW server (Ubuntu/Debian, Rocky/Alma/RHEL 8-10, CentOS Stream
# 9/10 or Arch; docs/PLATFORMS.md); the cPanel server keeps serving until the DNS points here.
#
#   migrate-cpanel.sh --from root@old-host [options] COMMAND        live: pkgacct + rsync over SSH
#   migrate-cpanel.sh --archive cpmove-USER.tar.gz [...] COMMAND    offline: cpmove / backup-*.tar.gz archives
#
# Commands (in this order; every one accepts --dry-run):
#   inventory          live: list the accounts (whmapi1), run pkgacct --skiphomedir per account on the old server
#                      (metadata + database dumps, in a temp folder that is removed afterwards), pull it, pull the
#                      .htaccess/marker files and mail account lists of each home; archive: check and extract every
#                      archive into the state folder. Then read everything into inventory.json (+ secrets.json)
#                      and print the plan. With archives, --dry-run still extracts and reads them (local only).
#   plan               print what will happen, with warnings
#   prepare            install Cockpit (+ mail server when there are mailboxes, + the PHP versions in use), copy the
#                      site files, certificates and Maildirs, convert the database dumps, record how every domain
#                      answers now
#   import             restore the databases and their users (same passwords), register everything in Cockpit and
#                      write nginx/PHP-FPM; test the sites through your hosts file before touching DNS
#   final-sync         live only: fresh pkgacct dumps, file and mail delta, restore, import again
#   cutover            live: final-sync; then reload nginx, compare every domain with the baseline, print the DNS
#                      changes to make (archives: no sync is possible, the content is as of the archive)
#   mail-catchup       live, AFTER the MX points here: copy messages that still reached the old server (no deletes)
#   certs              re-issue Let's Encrypt certificates through Cockpit (needs the DNS on this server)
#   dns-to-cloudflare  copy the cPanel DNS zones to Cloudflare and move A records/SPF to this server
#   status             what has been done so far
#
# Options:
#   --from USER@HOST       the cPanel server (root over SSH, key login)
#   --archive FILE         a cpmove-USER.tar.gz / backup-*_USER.tar.gz / USER.tar.gz (repeatable); with --from it
#                          replaces the pkgacct run for that account (files and mail still come over SSH)
#   --archive-dir DIR      every *.tar.gz / *.tgz / *.tar in DIR
#   --accounts u1,u2       only these cPanel accounts (default: all)
#   --owner NAME           Cockpit user that owns everything imported (default: andi)
#   --state-dir DIR        default /var/lib/neximus/migration-cpanel
#   --panel-port PORT      default 7843
#   --cf-token-file FILE   Cloudflare API token (dns-to-cloudflare, certs with DNS-01)
#   --cf-config-id N       Cockpit Cloudflare config used for wildcard certificates (certs)
#   --api-token-file FILE  Cockpit API token (ck_...) for certs
#   --yes                  do not ask
#   --dry-run              print, change nothing (see inventory above)
set -Eeuo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
COCKPIT_LOG=${COCKPIT_LOG:-/var/log/neximus-migration.log}
# shellcheck source=lib/common.sh
. "$HERE/lib/common.sh"
# shellcheck source=lib/migrate-lib.sh
. "$HERE/lib/migrate-lib.sh"

SOURCE_LABEL=cpanel
PANEL_NAME=cPanel
SCRIPT=$0
MODE=archive
FROM=""
OWNER=andi
STATE=/var/lib/neximus/migration-cpanel
PANEL_PORT=7843
CF_TOKEN_FILE=""
CF_CONFIG_ID=""
API_TOKEN_FILE=""
ACCOUNTS=""
ARCHIVES=()
CMD=""
EXTRA_STEPS=(mail-catchup)
REMOTE_TMP=()

usage() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --from) FROM=$2; shift ;;
        --archive) ARCHIVES+=("$2"); shift ;;
        --archive-dir)
            [ -d "$2" ] || die "--archive-dir: $2 is not a folder"
            for f in "$2"/*.tar.gz "$2"/*.tgz "$2"/*.tar; do [ -f "$f" ] && ARCHIVES+=("$f"); done
            shift ;;
        --accounts) ACCOUNTS=$2; shift ;;
        --owner) OWNER=$2; shift ;;
        --state-dir) STATE=$2; shift ;;
        --panel-port) PANEL_PORT=$2; shift ;;
        --cf-token-file) CF_TOKEN_FILE=$2; shift ;;
        --cf-config-id) CF_CONFIG_ID=$2; shift ;;
        --api-token-file) API_TOKEN_FILE=$2; shift ;;
        --yes|-y) ASSUME_YES=1 ;;
        --dry-run) DRY_RUN=1 ;;
        -h|--help) usage; exit 0 ;;
        -*) die "Unknown option $1 (see --help)" ;;
        *) if [ -z "$CMD" ]; then CMD=$1; else die "One command at a time ($CMD, $1)"; fi ;;
    esac
    shift
done
[ -n "$CMD" ] || { usage; exit 1; }
[ -n "$FROM" ] && MODE=remote
[ -z "$FROM" ] || [[ "$FROM" =~ ^[A-Za-z0-9._-]+@[A-Za-z0-9.:_-]+$ ]] || die "--from: USER@HOST"
[[ "$ACCOUNTS" =~ ^[a-z0-9_.,-]*$ ]] || die "--accounts: comma-separated cPanel user names"
STATE=${STATE%/}
migrate_init
ACCT_DIR=$STATE/archives
ACCOUNTS_TSV=$STATE/accounts.tsv     # user<TAB>home<TAB>suspended(0|1)

# ------------------------------------------------------------------ helpers

pycp() { COCKPIT_FAMILY="${COCKPIT_FAMILY:-}" python3 -I "$HERE/lib/inventory_cpanel.py" "$@"; }

# this server's public IP (no lookup on the internet in a dry run)
my_ip() {
    local ip=""
    if [ "$DRY_RUN" = 1 ]; then ip=$(primary_ip 2>/dev/null) || true; else ip=$(new_server_ip) || true; fi
    echo "${ip:-THIS_SERVER_IP}"
}

wanted() {
    [ -z "$ACCOUNTS" ] && return 0
    case ",$ACCOUNTS," in *",$1,"*) return 0 ;; esac
    return 1
}

valid_user() { [[ "$1" =~ ^[a-z][a-z0-9_.-]{0,31}$ ]]; }

# temp folders this run created on the cPanel server (removed on exit, and only these)
cleanup_remote() {
    local d
    for d in "${REMOTE_TMP[@]}"; do
        [[ "$d" =~ ^/home/\.cockpit-migrate\.[A-Za-z0-9]{8}$ ]] || continue
        src "rm -rf -- '$d'" 2>/dev/null || warn "could not remove $d on $FROM: remove it by hand"
    done
    REMOTE_TMP=()
}
trap cleanup_remote EXIT

json_field() { python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get(sys.argv[2]) or "")' "$1" "$2"; }

# extract_archive FILE [USER]: check every member, extract into $ACCT_DIR/<user>; prints the user
extract_archive() {
    local f=$1 want=${2:-} meta top user tmp root
    [ -r "$f" ] || die "Cannot read the archive $f"
    meta=$(pycp check-archive "$f") || die "Archive $f refused (see above): it is not extracted."
    top=$(json_field "$meta" top)
    user=$(json_field "$meta" user)
    [ -n "$want" ] && [ -z "$user" ] && user=$want
    valid_user "$user" || die "Cannot tell the cPanel user of $f (expected cpmove-USER.tar.gz with cp/USER inside)"
    [ -z "$want" ] || [ "$user" = "$want" ] || die "$f holds the account $user, expected $want"
    if ! wanted "$user"; then
        info "skip $user (not in --accounts)" >&2
        return 0
    fi
    install -d -m 700 "$ACCT_DIR"
    tmp=$(mktemp -d -p "$ACCT_DIR" .extract.XXXXXX)
    info "extract $(basename "$f") -> $ACCT_DIR/$user" >&2
    tar -x --no-same-owner -f "$f" -C "$tmp" || { rm -rf "$tmp"; die "tar failed on $f"; }
    root=$tmp${top:+/$top}
    [ -d "$root" ] || { rm -rf "$tmp"; die "$f: no folder $top inside"; }
    # old archives: the home is a tar of its own
    if [ -f "$root/homedir.tar" ]; then
        pycp check-archive "$root/homedir.tar" >/dev/null || { rm -rf "$tmp"; die "$f: homedir.tar refused (see above)"; }
        install -d -m 711 "$root/homedir"
        tar -x --no-same-owner -f "$root/homedir.tar" -C "$root/homedir" || { rm -rf "$tmp"; die "tar failed on homedir.tar"; }
        rm -f "$root/homedir.tar"
        # some archives keep a homedir/ prefix inside homedir.tar
        if [ -d "$root/homedir/homedir" ] && [ "$(find "$root/homedir" -mindepth 1 -maxdepth 1 | wc -l)" = 1 ]; then
            mv "$root/homedir" "$root/homedir.x" && mv "$root/homedir.x/homedir" "$root/homedir" && rmdir "$root/homedir.x"
        fi
    fi
    # symbolic links that point outside the archive (absolute or ".."): removed before anything reads or copies the
    # tree (a public_html -> / link would otherwise make the site copy read this server's /)
    pycp drop-unsafe-links "$root" || { rm -rf "$tmp"; die "$f: could not check its symbolic links"; }
    rm -rf "${ACCT_DIR:?}/$user"
    mv "$root" "$ACCT_DIR/$user"
    rm -rf "$tmp"
    chmod 700 "$ACCT_DIR/$user"
    echo "$user"
}

# ------------------------------------------------------------------ live: the cPanel server over SSH

SRV_HOST="" SRV_VERSION="" SRV_OS_ID="" SRV_OS_NAME="" SRV_PHP=""
live_facts() {
    local out
    # shellcheck disable=SC2016  # expanded on the cPanel server
    out=$(src 'hostname -f 2>/dev/null || hostname; cat /usr/local/cpanel/version 2>/dev/null || echo; . /etc/os-release 2>/dev/null; echo "${ID:-}"; echo "${PRETTY_NAME:-}"; sed -n "s/^default: *//p" /etc/cpanel/ea4/php.conf 2>/dev/null | head -n1; echo') ||
        die "Cannot reach $FROM over SSH (key login as root needed)"
    { read -r SRV_HOST; read -r SRV_VERSION; read -r SRV_OS_ID; read -r SRV_OS_NAME; read -r SRV_PHP; } <<<"$out" || true
    [ -n "$SRV_VERSION" ] || die "$FROM does not look like a cPanel server (/usr/local/cpanel/version missing)"
    info "cPanel $SRV_VERSION on $SRV_HOST ($SRV_OS_NAME), default PHP ${SRV_PHP:-unknown}"
}

# user<TAB>suspended of every account
live_accounts() {
    src 'whmapi1 --output=json listaccts' | python3 -c '
import json, sys
d = json.load(sys.stdin)
for a in (d.get("data") or {}).get("acct") or []:
    print("%s\t%s" % (a.get("user", ""), 1 if str(a.get("suspended", 0)) in ("1", "true", "True") else 0))
' || die "whmapi1 listaccts failed on $FROM"
}

# live_pkgacct USER: pkgacct --skiphomedir on the old server, pulled and extracted here
live_pkgacct() {
    local u=$1 d inc f
    # shellcheck disable=SC2016  # expanded on the cPanel server
    d=$(src 'd=$(mktemp -d /home/.cockpit-migrate.XXXXXXXX) && chmod 700 "$d" && echo "$d"') || die "mktemp failed on $FROM"
    [[ "$d" =~ ^/home/\.cockpit-migrate\.[A-Za-z0-9]{8}$ ]] || die "unexpected temp folder on $FROM: $d"
    REMOTE_TMP+=("$d")
    info "pkgacct $u on $FROM (metadata and database dumps; the home is copied apart)"
    src "/usr/local/cpanel/scripts/pkgacct --skiphomedir --skiplogs --skipbwdata $(printf '%q' "$u") '$d'" >>"$COCKPIT_LOG" 2>&1 ||
        die "pkgacct $u failed on $FROM (see $COCKPIT_LOG)"
    inc=$STATE/incoming/$u
    rm -rf "$inc"
    install -d -m 700 "$inc"
    rsync -a -e "${SSH[*]}" "$FROM:$d/" "$inc/" || die "could not pull the pkgacct archive of $u"
    cleanup_remote
    f=$(find "$inc" -maxdepth 1 -type f \( -name '*.tar.gz' -o -name '*.tar' \) | head -n1)
    [ -n "$f" ] || die "pkgacct left no archive for $u"
    extract_archive "$f" "$u" >/dev/null
    rm -rf "$inc"
}

# live_skeleton USER HOME: what the inventory reads from a home (no site or mail content)
live_skeleton() {
    local u=$1 home=$2 m
    local inc=(--include=/etc/ --include='/etc/*/' --include='/etc/*/passwd' --include='/etc/*/quota' --exclude='/etc/**'
               --include=/mail/ --include=/mail/mailbox_format.cpanel --exclude='/mail/**'
               --exclude=/.trash/ --exclude=/tmp/ --exclude=/logs/ --exclude=/access-logs --exclude=/.cpanel/
               --exclude=/.cagefs/ --exclude=/.htpasswds/ --exclude=/ssl/ --exclude=/.softaculous/ --exclude=/.cl.selector/
               --include='*/' --include='/.autorespond/*')
    for m in .htaccess wp-config.php artisan index.php index.html index.htm composer.json symfony.lock .user.ini php.ini \
             configuration.php Drupal.php CodeIgniter.php config.inc.php; do inc+=(--include="$m"); done
    inc+=(--exclude='*')
    info "reading $home (.htaccess, marker files, mail account lists)"
    rsync -a -m --max-size=2m --delete "${inc[@]}" -e "${SSH[*]}" "$FROM:$home/" "$ACCT_DIR/$u/homedir/" ||
        die "could not read $home on $FROM"
    src "timeout 900 du -m --max-depth=3 $(printf '%q' "$home") 2>/dev/null" >"$ACCT_DIR/$u/.cockpit-du.tsv" || true
    [ -s "$ACCT_DIR/$u/homedir_paths" ] || echo "$home" >"$ACCT_DIR/$u/homedir_paths"
}

# ------------------------------------------------------------------ inventory

PARSE_ARGS=()
gather_live() {
    live_facts
    local u s home have=() a
    declare -A from_archive=()
    for a in "${ARCHIVES[@]}"; do
        u=$(extract_archive "$a")
        [ -n "$u" ] && from_archive[$u]=1
    done
    local list=() row
    mapfile -t list < <(live_accounts)
    : >"$ACCOUNTS_TSV.new"
    for row in "${list[@]}"; do
        IFS=$'\t' read -r u s <<<"$row"
        valid_user "$u" || continue
        wanted "$u" || continue
        home=$(src "getent passwd $(printf '%q' "$u") | cut -d: -f6" </dev/null) || true
        [[ "$home" =~ ^/[A-Za-z0-9._/-]+$ ]] || home=/home/$u
        [ -n "${from_archive[$u]:-}" ] || live_pkgacct "$u" </dev/null
        live_skeleton "$u" "$home" </dev/null
        printf '%s\t%s\t%s\n' "$u" "$home" "$s" >>"$ACCOUNTS_TSV.new"
        have+=("$u")
    done
    [ ${#have[@]} -gt 0 ] || die "No account to migrate on $FROM${ACCOUNTS:+ (--accounts $ACCOUNTS)}"
    mv "$ACCOUNTS_TSV.new" "$ACCOUNTS_TSV"
    PARSE_ARGS=(--mode live --hostname "$SRV_HOST" --panel-version "$SRV_VERSION" --os-id "$SRV_OS_ID" --os-name "$SRV_OS_NAME"
                --php-default "$SRV_PHP")
    local ip
    ip=$(source_ip)
    [ -n "$ip" ] && PARSE_ARGS+=(--source-ip "$ip")
    while IFS=$'\t' read -r u home s; do
        [ "$s" = 1 ] && PARSE_ARGS+=(--suspended "$u")
    done <"$ACCOUNTS_TSV"
}

gather_archives() {
    local a u home
    [ ${#ARCHIVES[@]} -gt 0 ] || die "Give --from root@host or --archive FILE (see --help)"
    : >"$ACCOUNTS_TSV.new"
    for a in "${ARCHIVES[@]}"; do
        u=$(extract_archive "$a")
        [ -n "$u" ] || continue
        home=$(head -n1 "$ACCT_DIR/$u/homedir_paths" 2>/dev/null || true)
        [[ "$home" =~ ^/[A-Za-z0-9._/-]+$ ]] || home=/home/$u
        grep -q "^$u	" "$ACCOUNTS_TSV.new" && die "The account $u is in two archives"
        printf '%s\t%s\t0\n' "$u" "$home" >>"$ACCOUNTS_TSV.new"
    done
    [ -s "$ACCOUNTS_TSV.new" ] || die "No account to migrate${ACCOUNTS:+ (--accounts $ACCOUNTS)}"
    mv "$ACCOUNTS_TSV.new" "$ACCOUNTS_TSV"
    PARSE_ARGS=(--mode archive --hostname "cpanel-archive" --os-name "cPanel archive")
}

parse_accounts() {
    local dirs=() u home s tmp
    while IFS=$'\t' read -r u home s; do dirs+=("$ACCT_DIR/$u"); done <"$ACCOUNTS_TSV"
    tmp=$(umask 077; mktemp -p "$STATE" .inventory.XXXXXX)
    rm -rf "$STATE/dns"
    install -d -m 750 "$STATE/dns"
    pycp inventory "${PARSE_ARGS[@]}" --owner "$OWNER" --dns-dir "$STATE/dns" "${dirs[@]}" >"$tmp" ||
        { rm -f "$tmp"; die "reading the accounts failed"; }
    save_inventory "$tmp"
}

cmd_inventory() {
    need_root
    migrate_tools
    if [ "$MODE" = remote ] && [ "$DRY_RUN" = 1 ]; then
        info "(dry-run) would read $FROM: whmapi1 listaccts, then per account pkgacct --skiphomedir --skiplogs --skipbwdata"
        info "(dry-run) into a temp folder /home/.cockpit-migrate.* (removed afterwards), rsync of .htaccess/marker files,"
        info "(dry-run) du of the home; then $STATE/inventory.json"
        return 0
    fi
    install -d -m 700 "$STATE"
    if [ "$MODE" = remote ]; then
        info "Reading cPanel on $FROM (read-only, except pkgacct's temp folder)"
        gather_live
    else
        info "Reading ${#ARCHIVES[@]} cPanel archive(s) (local only)"
        gather_archives
    fi
    parse_accounts
    [ "$DRY_RUN" = 1 ] && info "(dry-run) the archives were still extracted and read: that only touches $STATE"
    mark inventory
    cmd_plan_cpanel
}

cmd_plan_cpanel() {
    need_inventory
    python3 "$HERE/lib/plan.py" "$INV" "$OWNER"
    py "$MODE" <<'EOF'
import json, sys
inv = json.load(open(sys.argv[1]))
mode = sys.argv[2]
src = inv.get("source", {})
print("== cPanel accounts: %s (%s)" % (", ".join(src.get("accounts", [])), "live over SSH" if mode == "remote" else "from archives"))
m = inv.get("mail", {})
print("== Mail: %d mailbox(es), %d forwarder(s): installed with install.sh --with-mail; every mailbox gets a NEW password"
      % (len(m.get("mailboxes", [])), len(m.get("aliases", []))))
print("  (written to mail-passwords.txt in the state folder, root only); all messages are copied (Maildir)")
for d in m.get("domains", []):
    print("  - %s: %d mailboxes, %d forwarders" % (d["domain"], d["mailboxes"], d["aliases"]))
zones = sorted((inv.get("dns") or {}).get("zone_files", {}))
print("== DNS zones (%d): %s" % (len(zones), ", ".join(zones) or "none"))
print("  copied to Cloudflare only by `dns-to-cloudflare` (A records and SPF ip4: move to this server)")
print("== Databases: restored with their users and the same passwords (users.sql); PostgreSQL is not migrated")
print("== Old server IPs: %s" % (", ".join(src.get("ips", [])) or "unknown"))
if mode != "remote":
    print("== Archives: files, mail and databases are as of the archive; final-sync is not possible")
print("== Downtime: none while preparing; the switch is the DNS change (test first through your hosts file)")
w = inv.get("warnings", [])
if w:
    print("\n== Account warnings (%d)" % len(w))
    for x in w:
        print("  - %s" % x)
EOF
}

# ------------------------------------------------------------------ prepare

php_versions() { py <<'EOF'
import json, sys
v = {"8.3"}
for s in json.load(open(sys.argv[1]))["sites"]:
    if s["kind"] == "php" and s.get("php_version"):
        v.add(s["php_version"])
print(" ".join(sorted(v, key=lambda x: tuple(int(p) for p in x.split(".")), reverse=True)))
EOF
}

# slug<TAB>copy source<TAB>nested site folders to leave out (|-separated)
copy_rows() { py <<'EOF'
import json, sys
for s in json.load(open(sys.argv[1]))["sites"]:
    if s["kind"] != "proxy" and s.get("copy_src"):
        print("%s\t%s\t%s" % (s["slug"], s["copy_src"], "|".join(s.get("copy_exclude") or [])))
EOF
}

copy_sites_cpanel() {
    local slug from excl dest e opts parts wg
    wg=$(migrate_web_group)
    info "Copying site files to $SITES_DIR"
    while IFS=$'\t' read -r slug from excl; do
        dest="$SITES_DIR/$slug"
        valid_slug "$slug" && path_inside "$SITES_DIR" "$dest" || { warn "site $slug: unsafe name, not copied"; continue; }
        if [ "$MODE" != remote ] && ! path_inside "$ACCT_DIR" "$from"; then
            warn "site $slug: $from is not a folder of the extracted archive (symbolic link?): not copied"
            continue
        fi
        opts=()
        if [ -n "$excl" ]; then
            IFS='|' read -r -a parts <<<"$excl"
            for e in "${parts[@]}"; do opts+=(--exclude="/$e/"); done
        fi
        # an archive is untrusted: symlinks pointing out of the tree are not copied
        [ "$MODE" = remote ] || opts+=(--safe-links)
        info "$from -> $dest"
        copy_from "$from" "$dest" "${opts[@]}" </dev/null
        run chown -R "$TENANT_USER:$wg" "$dest"
        run chmod 2750 "$dest"
    done < <(copy_rows)
    migrate_relabel "$SITES_DIR"
    info "Rewriting /home/<user>/... paths in config files"
    rewrite_all_paths
}

store_certs() {
    local tmp name
    info "Copying certificates to $CERTS"
    if [ "$DRY_RUN" = 1 ]; then
        py <<'EOF'
import json, sys
for c in json.load(open(sys.argv[1]))["certs"]:
    print("  (dry-run) certificate %s: %s" % (c["name"], " ".join(c["domains"])))
EOF
        return 0
    fi
    install -d -m 700 "$CERTS"
    tmp=$(mktemp -d)
    chmod 700 "$tmp"
    python3 - "$SECRETS" "$tmp" <<'EOF' | while read -r name; do store_cert "$name" "$tmp/$name.full" "$tmp/$name.key"; done
import json, os, re, sys
os.umask(0o077)
for name, c in sorted(json.load(open(sys.argv[1])).get("certs", {}).items()):
    if not re.match(r"^[A-Za-z0-9._-]{1,100}$", name):
        continue
    open(os.path.join(sys.argv[2], name + ".full"), "w").write(c["fullchain"])
    open(os.path.join(sys.argv[2], name + ".key"), "w").write(c["privkey"])
    print(name)
EOF
    rm -rf "$tmp"
}

copy_mail() {
    local addr from
    while IFS=$'\t' read -r addr from; do
        [ -n "$addr" ] || continue
        info "mail $addr"
        copy_maildir "$from" "$addr" </dev/null || warn "mail of $addr not copied"
    done < <(py <<'EOF'
import json, sys
for b in json.load(open(sys.argv[1])).get("mail", {}).get("mailboxes", []):
    if b.get("source_maildir"):
        print("%s\t%s" % (b["address"], b["source_maildir"]))
EOF
)
}

# build_dumps DIR: <db>.sql.zst (checked, ready for mariadb) + users.sql from the extracted accounts
build_dumps() {
    local dir=$1 db dump create user rc
    [ "$(client_sandbox)" = yes ] || warn "old MariaDB client: dumps are restored without its sandbox mode (the dump check still refuses client commands)"
    info "Converting the database dumps into $dir"
    run install -d -m 700 "$dir"
    while IFS=$'\t' read -r db dump create user; do
        [ -n "$db" ] || continue
        info "dump $db"
        [ "$DRY_RUN" = 1 ] && continue
        rc=0
        convert_dump_file "$db" "$dump" "$dir/$db.sql.zst" "$user" "$create" || rc=$?
        if [ "$rc" != 0 ]; then
            rm -f "$dir/$db.sql.zst"
            warn "database $db NOT converted (refused or failed, see above): restore it by hand after checking $dump"
        fi
    done < <(py <<'EOF'
import json, sys
for d in json.load(open(sys.argv[1]))["databases"]:
    if d.get("dump"):
        print("%s\t%s\t%s\t%s" % (d["name"], d["dump"], d.get("create") or "", d.get("username") or ""))
EOF
)
    [ "$DRY_RUN" = 1 ] && return 0
    python3 - "$SECRETS" "$dir/users.sql" <<'EOF'
import json, os, sys
os.umask(0o077)
open(sys.argv[2], "w").write(json.load(open(sys.argv[1])).get("mysql_users_sql") or "")
EOF
    chmod 600 "$dir/users.sql"
    ok "dumps in $dir ($(du -sh "$dir" | cut -f1))"
}

baseline_ip() {
    if [ "$MODE" = remote ]; then source_ip; else py <<'EOF'
import json, sys
ips = json.load(open(sys.argv[1]))["source"].get("ips") or []
print(next((i for i in ips if ":" not in i), ""))
EOF
    fi
}

cmd_prepare() {
    need_root; need_inventory
    confirm "Install Cockpit here and copy sites, certificates and mail (the cPanel server keeps serving)?" || die "Stopped."
    install_cockpit --php "$(php_versions)"
    copy_sites_cpanel
    store_certs
    info "Copying mailboxes (Maildir) to /www/vmail"
    copy_mail
    build_dumps "$DUMPS"
    local ip
    ip=$(baseline_ip)
    if [ -n "$ip" ] && [ "$DRY_RUN" != 1 ]; then
        info "Recording how every domain answers now on $ip (baseline for the cutover check)"
        health "$ip" "$STATE/baseline.tsv"
        awk -F'\t' '{printf "  %-45s HTTP %s  tls %s\n", $1, $2, ($3=="0"?"ok":"invalid")}' "$STATE/baseline.tsv"
    elif [ -z "$ip" ]; then
        warn "the old server's IP is unknown: no baseline, the cutover check is skipped"
    fi
    mark prepare
    ok "prepare done. Next: $SCRIPT import"
}

# ------------------------------------------------------------------ import

restore_and_import() {
    local report=$1
    # restore_databases refuses databases and users that exist here and did not come from this migration
    restore_databases "$DUMPS" || die "database restore failed (see above)"
    run_import "$report" 0 || warn "the import reported errors (see above)"
    [ "$DRY_RUN" = 1 ] || systemctl reload nginx 2>/dev/null || warn "nginx reload failed"
}

hosts_lines() {
    local ip=$1
    python3 "$HERE/lib/plan.py" "$INV" "$OWNER" --domains | awk -v ip="$ip" '{printf "  %s %s\n", ip, $1}'
}

cmd_import() {
    need_root; need_inventory
    [ -n "$(done_at prepare)" ] || [ "$DRY_RUN" = 1 ] || die "Run prepare first."
    confirm "Restore the databases and import everything into Cockpit (nginx serves the sites here, DNS unchanged)?" || die "Stopped."
    restore_and_import "$STATE/import-report.json"
    mark import
    ok "import done. Test the sites from your computer with these hosts-file lines, then: $SCRIPT ${FROM:+--from $FROM }cutover"
    hosts_lines "$(my_ip)"
}

# ------------------------------------------------------------------ final sync / cutover

final_sync() {
    [ "$MODE" = remote ] || die "final-sync needs --from: an archive is a frozen copy (make new archives, then run inventory, prepare and import again)"
    if [ "$DRY_RUN" = 1 ]; then
        info "(dry-run) would run pkgacct --skiphomedir again for every account, pull fresh dumps, copy changed files and new mail,"
        info "(dry-run) restore the databases and import again"
        return 0
    fi
    info "Final sync from $FROM: fresh metadata and database dumps"
    ARCHIVES=()  # an archive is a frozen copy: pkgacct runs again for every account
    gather_live
    parse_accounts
    copy_sites_cpanel
    store_certs
    info "Mail delta"
    copy_mail
    build_dumps "$DUMPS"
    restore_and_import "$STATE/import-final-report.json"
    mark final-sync
}

cmd_final_sync() {
    need_root; need_inventory
    [ "$MODE" = remote ] || die "final-sync needs --from: an archive is a frozen copy (make new archives, then run inventory, prepare and import again)"
    [ -n "$(done_at import)" ] || [ "$DRY_RUN" = 1 ] || die "Run import first."
    confirm "Copy every change from $FROM again (databases are overwritten with fresh dumps)?" || die "Stopped."
    final_sync
    ok "final-sync done."
}

cmd_cutover() {
    need_root; need_inventory
    [ -n "$(done_at import)" ] || [ "$DRY_RUN" = 1 ] || die "Run import first."
    if [ "$MODE" = remote ]; then
        confirm "Final sync from $FROM and start serving here? (stop writes on the old sites first: orders, comments, uploads)" || die "Stopped."
        final_sync
    else
        warn "archive mode: no final sync is possible; this server serves the content as of the archive"
        confirm "Serve the imported sites here?" || die "Stopped."
        run_import "$STATE/import-apply-report.json" 0 || warn "the import reported errors (see above)"
        [ "$DRY_RUN" = 1 ] || systemctl reload nginx 2>/dev/null || warn "nginx reload failed"
    fi
    if [ "$DRY_RUN" != 1 ]; then
        health 127.0.0.1 "$STATE/after.tsv"
        if [ -f "$STATE/baseline.tsv" ]; then
            health_compare "$STATE/baseline.tsv" "$STATE/after.tsv" || warn "Some domains answer differently here than on the old server (see above)."
        fi
    fi
    mark cutover
    local new
    new=$(my_ip)
    notify "Migrasi cPanel: cutover selesai di server baru ($new). Arahkan DNS ke IP ini."
    ok "This server serves every imported site. Now point the DNS at $new:"
    echo "  - A records of every domain below (and www) -> $new; MX hosts (mail.<domain>) -> $new"
    echo "  - SPF: replace the old server's ip4: entry by ip4:$new; DKIM: publish the new mail server's key"
    echo "  - or, with the zones in Cloudflare: $SCRIPT --cf-token-file FILE dns-to-cloudflare"
    python3 "$HERE/lib/plan.py" "$INV" "$OWNER" --domains | awk '{print "    " $1}'
    echo "  After the MX switch: '$SCRIPT ${FROM:+--from $FROM }mail-catchup' once the old server receives no more mail; then 'certs'."
}

# ------------------------------------------------------------------ mail catch-up (after the MX switch)

cmd_mail_catchup() {
    need_root; need_inventory
    [ "$MODE" = remote ] || die "mail-catchup needs --from (the live cPanel server)"
    [ -n "$(done_at cutover)" ] || [ "$DRY_RUN" = 1 ] || die "Run the cutover first."
    confirm "Copy messages that reached $FROM after the last sync (nothing is deleted here)?" || die "Stopped."
    local addr from d
    while IFS=$'\t' read -r addr from; do
        [ -n "$addr" ] || continue
        addr=${addr,,}
        d=/www/vmail/${addr#*@}/${addr%@*}
        valid_mailbox "$addr" && path_inside /www/vmail "$d" || { warn "mailbox address $addr refused (unsafe name): skipped"; continue; }
        [ -d "$d" ] || [ "$DRY_RUN" = 1 ] || { warn "no mailbox folder $d: skipped"; continue; }
        # no --delete: mail delivered here since the switch stays; a message read on the old server meanwhile may
        # appear twice (Maildir renames it when its flags change)
        run rsync -a --ignore-existing --exclude='dovecot*' --exclude='.quota*' --exclude=maildirsize -e "${SSH[*]}" "$FROM:$from/" "$d/" </dev/null
        run chown -R vmail:"${COCKPIT_MAIL_GROUP:-mail}" "$d"
        migrate_relabel "$d"
    done < <(py <<'EOF'
import json, sys
for b in json.load(open(sys.argv[1])).get("mail", {}).get("mailboxes", []):
    if b.get("source_maildir"):
        print("%s\t%s" % (b["address"], b["source_maildir"]))
EOF
)
    [ "$DRY_RUN" = 1 ] || doveadm force-resync -A '*' 2>/dev/null || true
    mark mail-catchup
    ok "mail catch-up done"
}

case "$CMD" in
    inventory) cmd_inventory ;;
    plan) need_inventory; cmd_plan_cpanel ;;
    prepare) cmd_prepare ;;
    import) cmd_import ;;
    final-sync) cmd_final_sync ;;
    cutover) cmd_cutover ;;
    mail-catchup) cmd_mail_catchup ;;
    certs) cmd_certs ;;
    dns-to-cloudflare) cmd_dns_to_cloudflare ;;
    status) cmd_status ;;
    *) die "Unknown command $CMD (see --help)" ;;
esac
