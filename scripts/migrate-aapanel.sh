#!/usr/bin/env bash
# Move an aaPanel server to Neximus Cockpit, step by step.
#
#   migrate-aapanel.sh [--in-place | --from root@old-host] [options] COMMAND
#
# In-place runs on Debian/Ubuntu only (aaPanel's own services are swapped for the distro packages). With --from, this
# (new) server may be any supported system (Debian/Ubuntu, Rocky/Alma/RHEL 8-10, CentOS Stream 9/10, Arch).
#
# Commands (run them in this order; every one accepts --dry-run):
#   inventory          read aaPanel (database, every nginx vhost, certs, DBs, FTP, cron, docker, mail, DNS)
#   plan               print what will happen, with warnings
#   prepare            install Cockpit (web services deferred), copy site files and certificates, rehearse DB dumps,
#                      record how every domain answers now
#   import             register everything in Cockpit (no nginx change yet)
#   cutover            switch nginx/PHP/MariaDB/Pure-FTPd from aaPanel to the distro packages (downtime: minutes),
#                      health-check every domain, roll back by itself on failure
#   rollback           put aaPanel's services back (in-place)
#   certs              re-issue Let's Encrypt certificates through Cockpit (expired ones first; wildcards by DNS-01
#                      with a Cloudflare config made from --cf-token-file when --cf-config-id is not given)
#   firewall           ufw cleanup: close aaPanel/RustDesk/unused ports, keep SSH/web/mail/FTP, open the panel port
#   schedule-cutover   run cutover + certs + firewall unattended at --at HH:MM (Asia/Jakarta), Telegram reports
#                      (--cancel removes the schedule)
#   dns-to-cloudflare  copy PowerDNS zones to Cloudflare (needs --cf-token-file); PowerDNS keeps running
#   disable-pdns       stop PowerDNS once the registrars point at Cloudflare
#   remove-aapanel     stop and remove aaPanel's panel, tasks, firewall service and leftovers, then the firewall
#                      cleanup ([--purge] also deletes its compiled nginx/php/mysql/apache/pgsql/redis/pure-ftpd,
#                      the old MySQL data /www/server/data and /www/server/panel once nothing uses them)
#   status             what has been done so far
#
# Options:
#   --in-place             migrate this server (default)
#   --from USER@HOST       pull from another aaPanel server over SSH (this server is the new one)
#   --owner NAME           panel user that owns everything imported (default: andi)
#   --state-dir DIR        default /var/lib/neximus/migration
#   --panel-port PORT      default 7843
#   --cf-token-file FILE   Cloudflare API token (dns-to-cloudflare, certs with DNS-01)
#   --cf-config-id N       Cockpit Cloudflare config used for wildcard certificates (certs)
#   --api-token-file FILE  Cockpit API token (ck_..., Account > API tokens) for certs; needed by schedule-cutover
#   --at HH:MM             schedule-cutover: start time in WIB (Asia/Jakarta), default 01:00
#   --cancel               schedule-cutover: remove the scheduled run
#   --no-auto-rollback     cutover: report failures instead of rolling back
#   --purge                remove-aapanel: also delete aaPanel's compiled services
#   --yes                  do not ask
#   --dry-run              print, change nothing
set -Eeuo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
COCKPIT_LOG=${COCKPIT_LOG:-/var/log/neximus-migration.log}
# shellcheck source=lib/common.sh
. "$HERE/lib/common.sh"
# the platform helpers (migrate_platform, migrate_web_group, migrate_relabel, mdb_init...); every other function of the
# shared library is defined again below, as this script always had it
# shellcheck source=lib/migrate-lib.sh
. "$HERE/lib/migrate-lib.sh"

MODE=in-place
FROM=""
OWNER=andi
STATE=/var/lib/neximus/migration
PANEL_PORT=7843
CF_TOKEN_FILE=""
CF_CONFIG_ID=""
AUTO_ROLLBACK=1
PURGE=0
CMD=""
API_TOKEN_FILE=""
AT=01:00
CANCEL=0
AAPANEL=/www/server
API=http://127.0.0.1:7800

while [ $# -gt 0 ]; do
    case "$1" in
        --in-place) MODE=in-place ;;
        --from) MODE=remote; FROM=$2; shift ;;
        --owner) OWNER=$2; shift ;;
        --state-dir) STATE=$2; shift ;;
        --panel-port) PANEL_PORT=$2; shift ;;
        --cf-token-file) CF_TOKEN_FILE=$2; shift ;;
        --cf-config-id) CF_CONFIG_ID=$2; shift ;;
        --api-token-file) API_TOKEN_FILE=$2; shift ;;
        --at) AT=$2; shift ;;
        --cancel) CANCEL=1 ;;
        --no-auto-rollback) AUTO_ROLLBACK=0 ;;
        --purge) PURGE=1 ;;
        --yes|-y) ASSUME_YES=1 ;;
        --dry-run) DRY_RUN=1 ;;
        -h|--help) sed -n '2,47p' "$0"; exit 0 ;;
        -*) die "Unknown option $1 (see --help)" ;;
        *) [ -z "$CMD" ] && CMD=$1 || die "One command at a time ($CMD, $1)" ;;
    esac
    shift
done
[ -n "$CMD" ] || { sed -n '2,47p' "$0"; exit 1; }
[[ "$OWNER" =~ ^[a-z][a-z0-9_]{2,30}$ ]] || die "Bad --owner $OWNER"
[ "$MODE" = remote ] && [ -z "$FROM" ] && die "--from needs USER@HOST"

INV=$STATE/inventory.json
SECRETS=$STATE/secrets.json
IMPORT_SECRETS=$STATE/import-secrets.json
CERTS=$STATE/certs
DUMPS=$STATE/db
SAVED=$STATE/aapanel          # what cutover moved aside (rollback puts it back)
TENANT_USER="cp-$OWNER"
SITES_DIR="/var/www/users/$OWNER/sites"
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=15)

export DRY_RUN ASSUME_YES COCKPIT_LOG

# the platform of this server; the in-place migration swaps aaPanel's services for Debian/Ubuntu packages
SCRIPT=$0
migrate_platform
if [ "$MODE" = in-place ] && [ "$CMD" != status ]; then refuse_in_place_off_debian aaPanel; fi

# ------------------------------------------------------------------ helpers

src() {
    # src 'shell command' : on the aaPanel server
    if [ "$MODE" = remote ]; then "${SSH[@]}" "$FROM" "$1"; else bash -c "$1"; fi
}

unit_exists() { systemctl cat "$1" >/dev/null 2>&1; }

need_inventory() { [ -f "$INV" ] || die "Run the inventory first: $0 inventory"; }
mark() { [ "$DRY_RUN" = 1 ] || date '+%F %T' >"$STATE/$1.done"; }
done_at() { [ -f "$STATE/$1.done" ] && cat "$STATE/$1.done"; }

py() { python3 - "$INV" "$@"; }

# site rows: slug<TAB>kind<TAB>base_dir (sites with files)
site_rows() {
    py <<'EOF'
import json, sys
for s in json.load(open(sys.argv[1]))["sites"]:
    if s["kind"] != "proxy" and s.get("base_dir"):
        print("%s\t%s\t%s" % (s.get("slug") or s["name"], s["kind"], s["base_dir"]))
EOF
}

cert_names() { py <<'EOF'
import json, sys
for c in json.load(open(sys.argv[1]))["certs"]:
    print(c["name"])
EOF
}

# mariadb databases that exist: name
db_names() { py <<'EOF'
import json, sys
for d in json.load(open(sys.argv[1]))["databases"]:
    if d["engine"] == "mariadb" and d.get("exists") is not False and not d.get("remote"):
        print(d["name"])
EOF
}

# user<TAB>host of the migrated databases
db_grantees() { py <<'EOF'
import json, re, sys
seen = set()
for d in json.load(open(sys.argv[1]))["databases"]:
    for g in d.get("grants", []):
        k = (g["user"], g["host"])
        if k not in seen and all(re.match(r"^[A-Za-z0-9_.%:-]+$", x) for x in k):
            seen.add(k); print("%s\t%s" % k)
EOF
}

mysql_root_pw() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("mysql_root") or "")' "$SECRETS"; }

# aaPanel MariaDB client, password over stdin (never on a command line)
src_mysql() {
    # src_mysql BINARY ARGS... (runs on the source, root password from the secrets file)
    local bin=$1; shift
    local q
    q=$(printf '%q ' "$@")
    mysql_root_pw | src "read -r MYSQL_PWD; export MYSQL_PWD; exec $AAPANEL/mysql/bin/$bin -uroot $q"
}

dump_databases() {
    # dump_databases DIR : every database + its users (CREATE USER with password hashes, GRANTs)
    local out=$1 db u h
    run install -d -m 700 "$out"
    while read -r db; do
        [ -n "$db" ] || continue
        info "dump $db"
        [ "$DRY_RUN" = 1 ] && continue
        src_mysql mysqldump --single-transaction --quick --routines --triggers --events --default-character-set=utf8mb4 --databases "$db" |
            zstd -q -T0 -o "$out/$db.sql.zst" -f
        [ -s "$out/$db.sql.zst" ] || { warn "dump of $db is empty"; return 1; }
    done < <(db_names)
    [ "$DRY_RUN" = 1 ] && return 0
    : >"$out/users.sql"; chmod 600 "$out/users.sql"
    while IFS=$'\t' read -r u h; do
        [ -n "$u" ] || continue
        { src_mysql mysql -N -B -e "SHOW CREATE USER '$u'@'$h'" | sed 's/$/;/'
          src_mysql mysql -N -B -e "SHOW GRANTS FOR '$u'@'$h'" | sed 's/$/;/'; } >>"$out/users.sql" || warn "user $u@$h not dumped"
    done < <(db_grantees)
    ok "dumps in $out ($(du -sh "$out" | cut -f1))"
}

restore_databases() {
    local dir=$1 f
    info "Restoring databases into the distro MariaDB"
    [ "$DRY_RUN" = 1 ] && return 0
    mdb_init
    for f in "$dir"/*.sql.zst; do
        [ -e "$f" ] || continue
        info "restore $(basename "$f" .sql.zst)"
        zstd -dc "$f" | "${MDB[@]}" --default-character-set=utf8mb4 || { warn "restore of $f failed"; return 1; }
    done
    if [ -s "$dir/users.sql" ]; then
        # users first may not exist yet in the new server: CREATE USER IF NOT EXISTS keeps re-runs working
        sed -E 's/^CREATE USER /CREATE USER IF NOT EXISTS /' "$dir/users.sql" | "${MDB[@]}" || { warn "restore of users failed"; return 1; }
        "${MDB[@]}" -e 'FLUSH PRIVILEGES'
    fi
    ok "databases restored"
}

# health: domain<TAB>http_code<TAB>tls_verify for every domain, resolved to IP
health() {
    local ip=$1 out=$2 d scheme code verify
    : >"$out"
    while IFS=$'\t' read -r d scheme; do
        [ -n "$d" ] || continue
        if [ "$scheme" = https ]; then
            # -w ends with a newline: `read` fails (and set -e stops the script) on a line without one
            # -k: the HTTP code says whether the app answers even when the certificate is already wrong today
            # (expired, other name); a second call without -k: 0 = the certificate verifies
            read -r code < <(curl -k -s -o /dev/null --max-time 15 -w '%{http_code}\n' \
                --resolve "$d:443:$ip" "https://$d/" 2>/dev/null || echo "000") || true
            verify=0
            curl -s -o /dev/null --max-time 15 --resolve "$d:443:$ip" "https://$d/" 2>/dev/null || verify=$?
        else
            read -r code verify < <(curl -s -o /dev/null --max-time 15 -w '%{http_code} 0\n' \
                --resolve "$d:80:$ip" "http://$d/" 2>/dev/null || echo "000 0") || true
        fi
        printf '%s\t%s\t%s\n' "$d" "${code:-000}" "${verify:-99}" >>"$out"
    done < <(python3 "$HERE/lib/plan.py" "$INV" "$OWNER" --domains)
}

# compare BEFORE AFTER: prints problems, returns 1 when there is one
health_compare() {
    python3 - "$1" "$2" <<'EOF'
import sys
def load(p):
    d = {}
    for line in open(p):
        f = line.rstrip("\n").split("\t")
        if len(f) == 3: d[f[0]] = (f[1], f[2])
    return d
before, after = load(sys.argv[1]), load(sys.argv[2])
bad = 0
for dom, (code, verify) in sorted(after.items()):
    b = before.get(dom, ("?", "?"))
    problem = None
    if code == "000" and b[0] != "000":
        problem = "no answer"
    elif code.startswith("5") and not b[0].startswith("5"):
        problem = "HTTP %s (was %s)" % (code, b[0])
    elif b[1] == "0" and verify != "0":
        problem = "TLS certificate not valid any more"
    mark = "FAIL" if problem else "ok  "
    print("  %s %-45s %s -> %s%s" % (mark, dom, b[0], code, "  " + problem if problem else ""))
    bad += 1 if problem else 0
sys.exit(1 if bad else 0)
EOF
}

source_ip() {
    if [ "$MODE" = remote ]; then
        local h=${FROM#*@}
        getent ahostsv4 "$h" | awk 'NR==1{print $1}'
    else
        echo 127.0.0.1
    fi
}

cockpit_cli() {
    # the panel CLI (neximus) as the neximus user, with the panel's settings
    local envs=()
    [ -f /etc/neximus/cockpit.env ] && mapfile -t envs < <(grep -E '^[A-Z_]+=' /etc/neximus/cockpit.env)
    runuser -u neximus -- env "${envs[@]}" "$@"
}

notify() {
    # Telegram through the panel (best effort: nothing happens when Telegram is not configured or the panel is missing)
    [ "$DRY_RUN" = 1 ] && { info "(dry-run) would notify: $1"; return 0; }
    [ -x /usr/local/bin/neximus ] || return 0
    # timeout runs a program, not a shell function: the neximus user's environment is passed explicitly
    local envs=()
    [ -f /etc/neximus/cockpit.env ] && mapfile -t envs < <(grep -E '^[A-Z_]+=' /etc/neximus/cockpit.env)
    timeout 30 runuser -u neximus -- env "${envs[@]}" /usr/local/bin/neximus notify --event migration "[$(hostname)] $1" >/dev/null 2>&1 || true
}

# ------------------------------------------------------------------ inventory / plan

cmd_inventory() {
    need_root
    migrate_tools
    run install -d -m 700 "$STATE"
    info "Reading aaPanel ($MODE${FROM:+ $FROM}) — read-only"
    [ "$DRY_RUN" = 1 ] && return 0
    local tmp
    tmp=$(mktemp -p "$STATE" .inventory.XXXXXX)
    if [ "$MODE" = remote ]; then
        "${SSH[@]}" "$FROM" python3 - <"$HERE/lib/inventory.py" >"$tmp"
    else
        python3 "$HERE/lib/inventory.py" >"$tmp"
    fi
    python3 - "$tmp" "$INV" "$SECRETS" <<'EOF'
import json, os, sys
d = json.load(open(sys.argv[1]))
old = os.umask(0o077)
json.dump(d["inventory"], open(sys.argv[2], "w"), indent=1)
json.dump(d["secrets"], open(sys.argv[3], "w"), indent=1)
os.umask(old)
EOF
    shred -u "$tmp" 2>/dev/null || rm -f "$tmp"
    chmod 600 "$SECRETS"
    chmod 640 "$INV"
    getent group neximus >/dev/null && chgrp neximus "$INV" && chmod 750 "$STATE" && chgrp neximus "$STATE"
    ok "inventory: $INV  (secrets apart in $SECRETS, root only)"
    mark inventory
    cmd_plan
}

cmd_plan() {
    need_inventory
    python3 "$HERE/lib/plan.py" "$INV" "$OWNER"
}

# ------------------------------------------------------------------ prepare

cmd_prepare() {
    need_root; need_inventory
    confirm "Install Cockpit on this server and copy the sites (aaPanel keeps serving everything)?" || die "Stopped."
    local install_args=(--admin-user "$OWNER" --panel-port "$PANEL_PORT")
    [ "$ASSUME_YES" = 1 ] && install_args+=(--yes)
    [ "$DRY_RUN" = 1 ] && install_args+=(--dry-run)
    if [ "$MODE" = in-place ]; then
        # aaPanel holds 80/443/21/3306 until the cutover: nginx, mariadb-server and pure-ftpd are only downloaded
        install_args+=(--defer-conflicting)
        # ufw rules of aaPanel are kept as they are
    fi
    run "$HERE/install.sh" "${install_args[@]}"

    info "Linux user of $OWNER"
    run /usr/local/bin/neximus-agent op "{\"op\":\"tenant_create\",\"username\":\"$OWNER\"}" || warn "tenant_create answered an error (it may exist already)"
    id "$TENANT_USER" >/dev/null 2>&1 || [ "$DRY_RUN" = 1 ] || die "Linux user $TENANT_USER missing"

    info "Copying site files to $SITES_DIR"
    local slug kind base dest wg
    wg=$(migrate_web_group)
    [ -d "$SITES_DIR" ] || run install -d -m 2750 -o "$TENANT_USER" -g "$wg" "$SITES_DIR"
    while IFS=$'\t' read -r slug kind base; do
        dest="$SITES_DIR/$slug"
        info "$base -> $dest"
        # .user.ini of aaPanel pins open_basedir to /www/wwwroot: Cockpit's PHP pool sets its own
        if [ "$MODE" = remote ]; then
            run rsync -a --delete --exclude=.user.ini -e "${SSH[*]}" "$FROM:$base/" "$dest/"
        else
            run rsync -a --delete --exclude=.user.ini "$base/" "$dest/"
        fi
        run chown -R "$TENANT_USER:$wg" "$dest"
        run chmod 2750 "$dest"
    done < <(site_rows)
    migrate_relabel "$SITES_DIR"

    info "Copying certificates to $CERTS"
    run install -d -m 700 "$CERTS"
    local c
    while read -r c; do
        [ -n "$c" ] || continue
        run install -d -m 700 "$CERTS/$c"
        if [ "$MODE" = remote ]; then
            [ "$DRY_RUN" = 1 ] || { src "cat $AAPANEL/panel/vhost/cert/$c/fullchain.pem" >"$CERTS/$c/fullchain.pem"
                                    src "cat $AAPANEL/panel/vhost/cert/$c/privkey.pem" >"$CERTS/$c/privkey.pem"; }
        else
            run cp "$AAPANEL/panel/vhost/cert/$c/fullchain.pem" "$AAPANEL/panel/vhost/cert/$c/privkey.pem" "$CERTS/$c/"
        fi
        run chmod 600 "$CERTS/$c/fullchain.pem" "$CERTS/$c/privkey.pem"
    done < <(cert_names)
    run chown -R neximus:neximus "$CERTS"

    info "Rehearsal dumps of the databases (the cutover dumps again)"
    dump_databases "$DUMPS.rehearsal"

    info "Recording how every domain answers now (baseline for the cutover check)"
    [ "$DRY_RUN" = 1 ] || health "$(source_ip)" "$STATE/baseline.tsv"
    [ "$DRY_RUN" = 1 ] || awk -F'\t' '{printf "  %-45s HTTP %s  tls %s\n", $1, $2, ($3=="0"?"ok":"invalid")}' "$STATE/baseline.tsv"
    mark prepare
    ok "prepare done. Next: $0 import"
}

# ------------------------------------------------------------------ import

write_import_secrets() {
    # only what the import needs, readable by the neximus user; removed after the cutover
    [ "$DRY_RUN" = 1 ] && return 0
    python3 - "$SECRETS" "$IMPORT_SECRETS" <<'EOF'
import json, os, sys
s = json.load(open(sys.argv[1]))
os.umask(0o077)
json.dump({"databases": s.get("databases", {}), "ftp": s.get("ftp", {})}, open(sys.argv[2], "w"))
EOF
    chown neximus:neximus "$IMPORT_SECRETS"
}

run_import() {
    # run_import REPORT NO_APPLY(0|1)
    local report=$1 no_apply=$2 args=(--file "$INV" --owner "$OWNER")
    [ "$DRY_RUN" = 1 ] && args+=(--dry-run)
    write_import_secrets
    info "neximus import (apply nginx/PHP: $([ "$no_apply" = 1 ] && echo no || echo yes))"
    if [ "$DRY_RUN" = 1 ]; then
        printf '  $ neximus import %s\n' "${args[*]}"
        return 0
    fi
    cockpit_cli COCKPIT_IMPORT_SECRETS="$IMPORT_SECRETS" COCKPIT_IMPORT_CERTS="$CERTS" COCKPIT_IMPORT_NO_APPLY="$no_apply" \
        /usr/local/bin/neximus import "${args[@]}" >"$report" || { cat "$report"; warn "import failed"; return 1; }
    python3 - "$report" <<'EOF'
import json, sys
r = json.load(open(sys.argv[1]))
for k, v in sorted(r["counts"].items()):
    print("  %-28s %d" % (k, v))
for i in r["items"]:
    if i["action"] == "error":
        print("  ERROR %s %s: %s" % (i["kind"], i["name"], i.get("detail", "")))
for w in r["warnings"]:
    print("  warn: %s" % w)
sys.exit(1 if any(i["action"] == "error" for i in r["items"]) else 0)
EOF
}

cmd_import() {
    need_root; need_inventory
    [ -n "$(done_at prepare)" ] || [ "$DRY_RUN" = 1 ] || die "Run prepare first."
    local no_apply=1
    [ "$MODE" = remote ] && no_apply=0
    run_import "$STATE/import-report.json" "$no_apply" || warn "the import reported errors (see above)"
    mark import
    ok "import done. Next: $0 cutover   (in-place: websites are down a few minutes)"
}

# ------------------------------------------------------------------ cutover / rollback (in-place)

AA_INITD=(nginx mysqld pure-ftpd httpd)

# aaPanel's init scripts source /lib/lsb/init-functions, which hands "start"/"stop" to systemctl when a unit of
# that name exists. Once the distro packages are installed, mysqld.service is an alias of the distro
# mariadb.service: the call would act on the wrong server. Always run them directly.
aa_initd() { run env SYSTEMCTL_SKIP_REDIRECT=1 _SYSTEMCTL_SKIP_REDIRECT=1 "$@"; }

port_busy() { ss -ltnH "( sport = :$1 )" 2>/dev/null | grep -q .; }

# wait_port_free PORT SECONDS
wait_port_free() {
    local p=$1 t=${2:-30} i
    [ "$DRY_RUN" = 1 ] && return 0
    for i in $(seq 1 "$t"); do port_busy "$p" || return 0; sleep 1; done
    return 1
}

aapanel_stop() {
    info "Stopping aaPanel's panel and web services"
    [ -x /etc/init.d/bt ] && aa_initd /etc/init.d/bt stop || true
    [ -x /etc/init.d/nginx ] && grep -q /www/server /etc/init.d/nginx && aa_initd /etc/init.d/nginx stop || true
    if ! wait_port_free 80 20; then
        warn "port 80 still busy: stopping aaPanel's nginx by its binary"
        [ -x "$AAPANEL/nginx/sbin/nginx" ] && run "$AAPANEL/nginx/sbin/nginx" -s quit || true
        wait_port_free 80 20 || { ss -ltnp "( sport = :80 )"; die "port 80 is still in use"; }
    fi
}

aapanel_stop_rest() {
    local s f
    for s in mysqld pure-ftpd httpd; do
        [ -x "/etc/init.d/$s" ] && grep -q /www/server "/etc/init.d/$s" && aa_initd "/etc/init.d/$s" stop || true
    done
    for f in /etc/init.d/php-fpm-*; do [ -x "$f" ] && aa_initd "$f" stop || true; done
    systemctl is-active --quiet lshttpd 2>/dev/null && run systemctl stop lshttpd || true
    # whatever still holds 3306 (aaPanel's server, or the distro binary that aaPanel's watchdog started
    # through the mysqld alias): a clean shutdown, never a kill
    for s in mariadb mysql mysqld; do systemctl is-active --quiet "$s" 2>/dev/null && run systemctl stop "$s" || true; done
    if ! wait_port_free 3306 30; then
        warn "port 3306 still busy: mysqladmin shutdown"
        [ "$DRY_RUN" = 1 ] || src_mysql mysqladmin shutdown || true
        wait_port_free 3306 90 || { ss -ltnp "( sport = :3306 )"; die "MySQL on 3306 did not stop"; }
    fi
    systemctl is-active --quiet pure-ftpd 2>/dev/null && run systemctl stop pure-ftpd || true
    wait_port_free 21 20 || { ss -ltnp "( sport = :21 )"; die "port 21 is still in use"; }
}

aapanel_move_aside() {
    info "Moving aaPanel's init scripts, /etc/my.cnf and command symlinks aside ($SAVED)"
    run install -d -m 700 "$SAVED/initd"
    local s f l
    for s in "${AA_INITD[@]}"; do
        f=/etc/init.d/$s
        [ -f "$f" ] && grep -q /www/server "$f" && run mv "$f" "$SAVED/initd/$s" || true
    done
    for f in /etc/init.d/php-fpm-*; do [ -f "$f" ] && run mv "$f" "$SAVED/initd/" || true; done
    [ -f /etc/my.cnf ] && grep -q /www/server /etc/my.cnf && run mv /etc/my.cnf "$SAVED/my.cnf"
    # /usr/bin/nginx, /usr/local/bin/php, mysql... point into /www/server and shadow the distro binaries
    if [ "$DRY_RUN" != 1 ]; then
        : >>"$SAVED/symlinks.tsv"
        for l in /usr/bin/* /usr/local/bin/* /usr/sbin/* /usr/local/sbin/*; do
            [ -L "$l" ] || continue
            case "$(readlink "$l")" in /www/server/*)
                printf '%s\t%s\n' "$l" "$(readlink "$l")" >>"$SAVED/symlinks.tsv"
                rm -f "$l" ;;
            esac
        done
        sort -u -o "$SAVED/symlinks.tsv" "$SAVED/symlinks.tsv"
    fi
    systemctl is-enabled --quiet lshttpd 2>/dev/null && run systemctl disable lshttpd && touch "$SAVED/lshttpd.was-enabled" || true
    run systemctl daemon-reload
    run systemctl reset-failed
}

aapanel_restore() {
    info "Putting aaPanel's files back"
    local f l t
    if [ -d "$SAVED/initd" ]; then
        for f in "$SAVED"/initd/*; do [ -e "$f" ] && run mv "$f" /etc/init.d/ || true; done
    fi
    [ -f "$SAVED/my.cnf" ] && run mv "$SAVED/my.cnf" /etc/my.cnf
    if [ -f "$SAVED/symlinks.tsv" ]; then
        while IFS=$'\t' read -r l t; do
            [ -n "$l" ] && run ln -sfn "$t" "$l" || true
        done <"$SAVED/symlinks.tsv"
        [ "$DRY_RUN" = 1 ] || rm -f "$SAVED/symlinks.tsv"
    fi
    [ -f "$SAVED/lshttpd.was-enabled" ] && run systemctl enable lshttpd && rm -f "$SAVED/lshttpd.was-enabled"
    run systemctl daemon-reload
}

aapanel_start() {
    info "Starting aaPanel's services"
    local f
    [ -x /etc/init.d/mysqld ] && aa_initd /etc/init.d/mysqld start || true
    for f in /etc/init.d/php-fpm-*; do [ -x "$f" ] && aa_initd "$f" start || true; done
    [ -x /etc/init.d/nginx ] && aa_initd /etc/init.d/nginx start || true
    [ -x /etc/init.d/pure-ftpd ] && aa_initd /etc/init.d/pure-ftpd start || true
    [ -x /etc/init.d/httpd ] && aa_initd /etc/init.d/httpd start || true
    systemctl is-enabled --quiet lshttpd 2>/dev/null && run systemctl start lshttpd || true
    [ -x /etc/init.d/bt ] && aa_initd /etc/init.d/bt start || true
}

# files written to the aaPanel sites since `prepare` (uploads, sessions, logs): copied again once nginx is stopped
# Config files that name the old aaPanel folder (Roundcube's mime_types, app .env...): point them at the new one.
# Exact folder string only, text config files only, never vendor/ or node_modules/.
rewrite_paths() {
    local base=$1 dest=$2 f
    [ "$DRY_RUN" = 1 ] && { info "(dry-run) would rewrite $base -> $dest in config files"; return 0; }
    while IFS= read -r -d '' f; do
        grep -qF "$base/" "$f" 2>/dev/null || grep -qF "$base'" "$f" 2>/dev/null || grep -qF "$base\"" "$f" 2>/dev/null || continue
        info "path in $(basename "$f"): $base -> $dest"
        # the original goes OUTSIDE the web root (a copy next to it would be served as plain text)
        install -d -m 700 "$STATE/rewritten"
        cp -p "$f" "$STATE/rewritten/$(printf '%s' "$f" | tr '/' '_')"
        python3 - "$f" "$base" "$dest" <<'PY'
import sys
p, old, new = sys.argv[1:4]
t = open(p, encoding="utf-8", errors="surrogateescape").read()
for end in ("/", "'", '"'):
    t = t.replace(old + end, new + end)
open(p, "w", encoding="utf-8", errors="surrogateescape").write(t)
PY
    done < <(find "$dest" \( -name vendor -o -name node_modules -o -name .git \) -prune -o -type f -size -1024k \
                \( -name '*.php' -o -name '*.env' -o -name '.env' -o -name '*.ini' -o -name '*.json' -o -name '*.yml' -o -name '*.yaml' -o -name '*.conf' \) \
                -print0 2>/dev/null)
}

final_sync() {
    info "Final sync of site files (changes since prepare)"
    local slug kind base dest wg
    wg=$(migrate_web_group)
    while IFS=$'\t' read -r slug kind base; do
        dest="$SITES_DIR/$slug"
        [ -d "$base" ] || continue
        run rsync -a --delete --exclude=.user.ini "$base/" "$dest/"
        rewrite_paths "$base" "$dest"
        run chown -R "$TENANT_USER:$wg" "$dest"
    done < <(site_rows)
    migrate_relabel "$SITES_DIR"
}

cmd_cutover() {
    need_root; need_inventory
    [ -n "$(done_at import)" ] || [ "$DRY_RUN" = 1 ] || die "Run import first."
    [ -z "$(done_at cutover)" ] || die "The cutover was done at $(done_at cutover). To redo it: $0 rollback first."
    if [ "$MODE" = remote ]; then cutover_remote; return; fi

    systemctl is-active --quiet neximus-agent || [ "$DRY_RUN" = 1 ] || die "neximus-agent is not running"
    confirm "Switch web hosting from aaPanel to Cockpit now? Websites are down for a few minutes (mail and Docker apps keep running)." || die "Stopped."
    local t0 rc=0
    t0=$(date +%s)
    notify "Cutover aaPanel → Cockpit dimulai (website down beberapa menit)."
    info "Pre-downloading packages"
    run apt-get -y -o DPkg::Lock::Timeout=600 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 install --download-only nginx mariadb-server mariadb-client pure-ftpd >/dev/null

    # from here on, any failure rolls back
    trap 'warn "cutover failed at line $LINENO"; cutover_failed' ERR
    aapanel_stop                         # websites down from here
    final_sync
    info "Final database dumps"
    dump_databases "$DUMPS"
    aapanel_stop_rest
    aapanel_move_aside

    info "Installing the distro nginx, MariaDB, Pure-FTPd"
    # distro units masked by an earlier rollback; /etc/mysql pieces aaPanel deleted (mariadb.cnf includes conf.d/)
    run systemctl unmask nginx mariadb pure-ftpd || true
    run install -d -m 755 /etc/mysql/conf.d
    if [ -e "$SAVED/etc-mysql-my.cnf" ] || [ -L "$SAVED/etc-mysql-my.cnf" ]; then
        run mv "$SAVED/etc-mysql-my.cnf" /etc/mysql/my.cnf
    fi
    run "$HERE/install.sh" --only-conflicting --yes $( [ "$DRY_RUN" = 1 ] && echo --dry-run )
    have php8.3 && run update-alternatives --set php /usr/bin/php8.3 || true
    [ -e /etc/mysql/my.cnf ] || run update-alternatives --auto my.cnf || true
    # the package's own initialisation was skipped while services could not start
    if [ ! -d /var/lib/mysql/mysql ]; then
        run mariadb-install-db --user=mysql --datadir=/var/lib/mysql --auth-root-authentication-method=socket --skip-test-db
    fi
    run systemctl enable --now mariadb
    [ "$DRY_RUN" = 1 ] || mariadb -e 'SELECT 1' >/dev/null || die "the distro MariaDB does not answer"
    restore_databases "$DUMPS"

    info "Writing nginx and PHP-FPM files for every site"
    run /usr/local/bin/neximus-agent bootstrap
    run_import "$STATE/import-apply-report.json" 0
    local v
    for v in /etc/php/*/fpm; do
        [ -d "$v" ] || continue
        v=${v#/etc/php/}; v=${v%/fpm}
        unit_exists "php$v-fpm.service" && { run systemctl restart "php$v-fpm" || true; }
    done
    run "$HERE/install.sh" --finish --yes $( [ "$DRY_RUN" = 1 ] && echo --dry-run )
    trap - ERR

    info "Checking every domain"
    if [ "$DRY_RUN" != 1 ]; then
        health 127.0.0.1 "$STATE/after.tsv"
        health_compare "$STATE/baseline.tsv" "$STATE/after.tsv" || rc=1
    fi
    if [ "$rc" != 0 ]; then
        if [ "$AUTO_ROLLBACK" = 1 ]; then
            warn "Some domains got worse: rolling back."
            cmd_rollback_inner
            notify "Cutover GAGAL: ada domain yang memburuk, sudah rollback ke aaPanel. Lihat $COCKPIT_LOG."
            die "Rolled back to aaPanel. Fix the problem (see $COCKPIT_LOG) and run the cutover again."
        fi
        warn "Some domains got worse (--no-auto-rollback): check them, or run: $0 rollback"
    fi
    run systemctl restart neximus-panel
    [ "$DRY_RUN" = 1 ] || { shred -u "$IMPORT_SECRETS" 2>/dev/null || rm -f "$IMPORT_SECRETS"; }
    mark cutover
    notify "Cutover selesai dalam $(( $(date +%s) - t0 )) detik. Semua website kini dilayani Cockpit."
    ok "Cutover done in $(( $(date +%s) - t0 )) s. Panel: https://<server>:$PANEL_PORT/"
    echo "Next: $0 certs   (re-issue Let's Encrypt certificates for every host; expired and mismatched ones first)"
}

cutover_failed() {
    trap - ERR
    if [ "$AUTO_ROLLBACK" = 1 ]; then
        cmd_rollback_inner
        notify "Cutover GAGAL dan sudah rollback ke aaPanel. Lihat $COCKPIT_LOG."
        die "Cutover failed and was rolled back. See $COCKPIT_LOG."
    fi
    notify "Cutover GAGAL (tanpa rollback otomatis). Jalankan rollback secara manual."
    die "Cutover failed (no automatic rollback). Run: $0 rollback"
}

cmd_rollback_inner() {
    info "Rollback: stopping the distro services"
    local s
    for s in nginx pure-ftpd mariadb; do
        # masked: aaPanel's watchdog runs `systemctl start mysqld`/`nginx`, which would start these through aliases
        unit_exists "$s.service" && { run systemctl stop "$s" || true; run systemctl disable "$s" || true; run systemctl mask "$s" || true; }
    done
    wait_port_free 3306 60 || warn "3306 still busy after stopping the distro MariaDB"
    # the distro /etc/mysql/my.cnf (read after /etc/my.cnf) would override aaPanel's datadir/socket
    if [ -e /etc/mysql/my.cnf ] || [ -L /etc/mysql/my.cnf ]; then
        run install -d -m 700 "$SAVED"
        run mv /etc/mysql/my.cnf "$SAVED/etc-mysql-my.cnf"
    fi
    aapanel_restore
    aapanel_start
    rm -f "$STATE/cutover.done"
    if [ -f "$STATE/baseline.tsv" ] && [ "$DRY_RUN" != 1 ]; then
        health 127.0.0.1 "$STATE/rollback.tsv"
        health_compare "$STATE/baseline.tsv" "$STATE/rollback.tsv" || warn "Some domains still differ from before the migration."
    fi
}

cmd_rollback() {
    need_root
    [ "$MODE" = remote ] && { info "Remote mode: the old server was never changed. Point DNS back at it to roll back."; return 0; }
    confirm "Put aaPanel's nginx/PHP/MySQL/Pure-FTPd back? Data written to the new MariaDB since the cutover is NOT copied back." || die "Stopped."
    cmd_rollback_inner
    notify "Rollback manual selesai: aaPanel melayani website lagi."
    ok "aaPanel is serving again."
}

cutover_remote() {
    confirm "Final sync from $FROM and start serving here?" || die "Stopped."
    local slug kind base wg
    wg=$(migrate_web_group)
    info "Final file sync"
    while IFS=$'\t' read -r slug kind base; do
        run rsync -a --delete --exclude=.user.ini -e "${SSH[*]}" "$FROM:$base/" "$SITES_DIR/$slug/"
        run chown -R "$TENANT_USER:$wg" "$SITES_DIR/$slug"
    done < <(site_rows)
    migrate_relabel "$SITES_DIR"
    info "Final database dumps from $FROM"
    dump_databases "$DUMPS"
    restore_databases "$DUMPS"
    run_import "$STATE/import-apply-report.json" 0 || warn "import reported errors"
    run systemctl reload nginx
    if [ "$DRY_RUN" != 1 ]; then
        health 127.0.0.1 "$STATE/after.tsv"
        health_compare "$STATE/baseline.tsv" "$STATE/after.tsv" || warn "Some domains answer differently here than on $FROM."
    fi
    mark cutover
    ok "This server serves every site. Now point the DNS records at $(curl -4 -fsS --max-time 5 https://api.ipify.org || primary_ip)."
}

# ------------------------------------------------------------------ certificates

api_login() {
    [ -n "${COCKPIT_TOKEN:-}" ] && return 0
    local tf=${API_TOKEN_FILE:-${COCKPIT_TOKEN_FILE:-}}
    if [ -n "$tf" ]; then
        [ -r "$tf" ] || die "Cannot read the API token file $tf"
        COCKPIT_TOKEN=$(tr -d ' \n\r' <"$tf")
        api GET /api/auth/me | grep -q '"user"' || die "The API token in $tf is not accepted by Cockpit."
        return 0
    fi
    [ "$ASSUME_YES" = 1 ] && [ ! -t 0 ] && [ -z "${COCKPIT_PASSWORD:-}" ] && die "Unattended run: pass --api-token-file (a Cockpit API token)."
    local pw="${COCKPIT_PASSWORD:-}"
    [ -n "$pw" ] || read -r -s -p "Cockpit password for $OWNER: " pw </dev/tty
    echo
    COCKPIT_TOKEN=$(python3 -c 'import json,sys; print(json.dumps({"username": sys.argv[1], "password": sys.stdin.read().rstrip("\n")}))' "$OWNER" <<<"$pw" |
        curl -fsS -H 'Content-Type: application/json' -d @- "$API/api/auth/login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])') ||
        die "Login to the Cockpit API failed (is neximus-panel running? 2FA accounts: set COCKPIT_TOKEN)"
}

api() {
    # api METHOD PATH [JSON]
    local args=(-sS -X "$1" -H "Authorization: Bearer $COCKPIT_TOKEN" -H 'Content-Type: application/json')
    [ $# -ge 3 ] && args+=(-d "$3")
    curl "${args[@]}" "$API$2"
}

# Cloudflare config for DNS-01 (wildcards): --cf-config-id, else one named "migration" made from --cf-token-file
cf_config_for_certs() {
    [ -n "$CF_CONFIG_ID" ] && { echo "$CF_CONFIG_ID"; return 0; }
    local existing
    existing=$(api GET /api/cloudflare | python3 -c 'import json,sys
for c in json.load(sys.stdin):
    if c.get("label") == "migration":
        print(c["id"]); break' 2>/dev/null || true)
    [ -n "$existing" ] && { echo "$existing"; return 0; }
    [ -n "$CF_TOKEN_FILE" ] || return 0
    [ -r "$CF_TOKEN_FILE" ] || die "Cannot read $CF_TOKEN_FILE"
    local ans
    ans=$(python3 -c 'import json,sys; print(json.dumps({"label": "migration", "api_token": open(sys.argv[1]).read().strip()}))' "$CF_TOKEN_FILE" |
        curl -sS -X POST -H "Authorization: Bearer $COCKPIT_TOKEN" -H 'Content-Type: application/json' -d @- "$API/api/cloudflare")
    python3 -c 'import json,sys; print(json.loads(sys.argv[1])["id"])' "$ans" 2>/dev/null ||
        die "Cockpit refused the Cloudflare token: $ans"
}

cmd_certs() {
    need_root
    [ -n "$(done_at cutover)" ] || [ "$DRY_RUN" = 1 ] || die "Run the cutover first (Let's Encrypt must reach this nginx)."
    if [ "$DRY_RUN" = 1 ]; then
        info "(dry-run) would re-issue Let's Encrypt certificates for every imported host, in this order:"
        info "  1. hosts whose certificate expired, 2. hosts with no or a mismatched certificate, 3. the rest (soonest expiry first)"
        info "  wildcard hosts (e.g. *.acme-erp.example) use DNS-01 through Cloudflare config ${CF_CONFIG_ID:-"\"migration\" (made from --cf-token-file)"}"
        return 0
    fi
    api_login
    local cf
    cf=$(cf_config_for_certs)
    [ -n "$cf" ] && info "Cloudflare config #$cf for DNS-01 (wildcards)" || warn "No Cloudflare config: wildcard hosts are skipped (pass --cf-token-file or --cf-config-id)"
    local list
    list=$(mktemp -d)
    api GET /api/websites >"$list/websites.json"
    api GET /api/proxies >"$list/proxies.json"
    api GET /api/certificates >"$list/certs.json"
    python3 - "$list" "$cf" <<'EOF' >"$list/plan"
import json, sys, time
sites, proxies, certs = (json.load(open("%s/%s.json" % (sys.argv[1], n))) for n in ("websites", "proxies", "certs"))
cf = sys.argv[2]
by_id = {c["id"]: c for c in certs}
now = time.time()
def covers(cd, d):
    return any(c == d or (c.startswith("*.") and d.count(".") == c.count(".") and d.endswith(c[1:])) for c in cd)
rows = []
for kind, items in (("websites", sites), ("proxies", proxies)):
    for it in items:
        if it.get("source") != "aapanel":
            continue
        c = by_id.get(it.get("cert_id"))
        if c and c["kind"] == "letsencrypt" and c["status"] == "valid":
            continue
        wildcard = any(d.startswith("*.") for d in it["domains"])
        if wildcard and not cf:
            print("SKIP\t%s\t%s\twildcard domain needs DNS-01: pass --cf-token-file or --cf-config-id" % (kind, it["name"]))
            continue
        exp = (c or {}).get("expires_at") or 0
        if c and (c["status"] == "expired" or (exp and exp < now)):
            prio = 0                                   # expired: visitors see errors now
        elif (not c) or c["status"] != "valid" or not all(covers(c["domains"], d) for d in it["domains"]):
            prio = 1                                   # missing or wrong certificate
        else:
            prio = 2                                   # imported aaPanel certificate, still valid
        rows.append((prio, exp, kind, it))
rows.sort(key=lambda r: (r[0], r[1]))
for prio, _, kind, it in rows:
    wildcard = any(d.startswith("*.") for d in it["domains"])
    body = {"name": ("le-" + it["name"])[:50].rstrip("-"), "domains": it["domains"], "challenge": "dns01" if wildcard else "http01"}
    if wildcard:
        body["cf_config_id"] = int(cf)
    print("ISSUE\t%s\t%s\t%s" % (kind, it["id"], json.dumps(body)))
EOF
    local action kind id body ans job status cert_id issued=0 failed=0 skipped=0
    while IFS=$'\t' read -r action kind id body; do
        if [ "$action" = SKIP ]; then warn "$kind $id: $body"; skipped=$((skipped + 1)); continue; fi
        info "Let's Encrypt for $kind #$id: $(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(" ".join(d["domains"]), "("+d["challenge"]+")")' "$body")"
        ans=$(api POST /api/certificates "$body")
        job=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("job_id") or "")' "$ans" 2>/dev/null || true)
        cert_id=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["certificate"]["id"])' "$ans" 2>/dev/null || true)
        [ -n "$job" ] && [ -n "$cert_id" ] || { warn "refused: $ans"; failed=$((failed + 1)); continue; }
        status=running
        while [ "$status" = running ]; do
            sleep 3
            status=$(api GET "/api/jobs/$job" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')
        done
        if [ "$status" != "done" ]; then
            warn "issuing failed: $(api GET "/api/jobs/$job" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("error"))')"
            failed=$((failed + 1))
            continue
        fi
        # switch the host to its new certificate
        local cur
        cur=$(api GET "/api/$kind/$id")
        if api PUT "/api/$kind/$id" "$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); d["cert_id"]=int(sys.argv[2]); print(json.dumps(d))' "$cur" "$cert_id")" >/dev/null; then
            ok "$kind #$id uses certificate #$cert_id"
            issued=$((issued + 1))
        else
            warn "could not attach certificate #$cert_id to $kind #$id"
            failed=$((failed + 1))
        fi
    done <"$list/plan"
    rm -rf "$list"
    notify "Sertifikat Let's Encrypt: $issued diterbitkan, $failed gagal, $skipped dilewati."
    [ "$failed" = 0 ] || warn "$failed certificate(s) failed: run '$0 certs' again later (see $COCKPIT_LOG)."
    mark certs
}

# ------------------------------------------------------------------ DNS

dns_zones() { py <<'EOF'
import json, sys
for z in json.load(open(sys.argv[1])).get("dns", {}).get("zones", []):
    print(z["name"])
EOF
}

cmd_dns_to_cloudflare() {
    need_root; need_inventory
    local zones
    zones=$(dns_zones)
    if [ -z "$zones" ]; then
        ok "PowerDNS holds no zone: nothing to copy. It can be disabled: $0 disable-pdns"
        return 0
    fi
    [ -n "$CF_TOKEN_FILE" ] && [ -r "$CF_TOKEN_FILE" ] || die "--cf-token-file FILE (Cloudflare token with Zone:Edit and DNS:Edit)"
    local args=(--token-file "$CF_TOKEN_FILE")
    [ "$DRY_RUN" = 1 ] && args+=(--dry-run)
    # shellcheck disable=SC2086
    run python3 "$HERE/lib/cfdns.py" "${args[@]}" $zones
    mark dns-to-cloudflare
    echo "PowerDNS keeps answering. After changing the nameservers at the registrar(s), wait for the change and run: $0 disable-pdns"
}

cmd_disable_pdns() {
    need_root; need_inventory
    # PowerDNS runs on the aaPanel server: stopping it is an in-place step (Debian/Ubuntu)
    [ "${COCKPIT_FAMILY:-debian}" = debian ] || die "disable-pdns stops PowerDNS on the aaPanel server itself: run 'systemctl disable --now pdns' there once the registrars point at Cloudflare."
    local z ns bad=0
    for z in $(dns_zones); do
        ns=$(dig +short NS "$z" @1.1.1.1; dig +short NS "$z" @8.8.8.8)
        if echo "$ns" | grep -qi 'cloudflare.com'; then
            ok "$z: nameservers are Cloudflare's"
        else
            warn "$z: nameservers are not Cloudflare's yet: $(echo $ns)"
            bad=1
        fi
    done
    [ "$bad" = 0 ] || confirm "Disable PowerDNS anyway?" || die "Stopped."
    confirm "Stop and disable PowerDNS (port 53)?" || die "Stopped."
    run systemctl disable --now pdns
    ufw status 2>/dev/null | grep -qE '^53(/|\s)' && { run ufw delete allow 53/udp || true; run ufw delete allow 53/tcp || true; }
    mark disable-pdns
    ok "PowerDNS is off (package kept; apt purge pdns-server pdns-backend-bind removes it)."
}

# ------------------------------------------------------------------ firewall

# closed after the migration: aaPanel (888 phpMyAdmin, 25707 panel), RustDesk, PostgreSQL (listens on localhost only),
# FTP active data (20, passive is used) and UDP twins of the mail ports (mail is TCP only)
FW_CLOSE=(2222/tcp 21114:21119/tcp 21116/udp 888/tcp 25707/tcp 5432/tcp 5432/udp 20/tcp
          25/udp 110/udp 143/udp 465/udp 587/udp 993/udp 995/udp)
# kept or opened: SSH (plus sshd's real ports), web, FTP + passive range, mail, the Cockpit panel
fw_keep() {
    printf '%s\n' 22/tcp 80/tcp 443/tcp 21/tcp 39000:40000/tcp 25/tcp 110/tcp 143/tcp 465/tcp 587/tcp 993/tcp 995/tcp "$PANEL_PORT/tcp"
    sshd_ports | sed 's|$|/tcp|'
}

sshd_ports() {
    local p
    p=$( (sshd -T 2>/dev/null || true) | awk '$1 == "port" {print $2}')
    [ -n "$p" ] || p=$(ss -ltnpH 2>/dev/null | awk '/"sshd"/ {n=split($4, a, ":"); print a[n]}')
    printf '%s\n' "${p:-22}" | sort -u
}

ufw_added() { ufw show added 2>/dev/null | sed -n 's/^ufw allow \([^ ]*\)$/\1/p'; }

cmd_firewall() {
    need_root
    if [ "${COCKPIT_FIREWALL:-ufw}" = firewalld ]; then
        # only the remote mode gets here (in-place is Debian/Ubuntu only): this server never had aaPanel's ufw rules,
        # and Cockpit's installer opened what it serves in firewalld
        ok "The firewall here is firewalld, set up by Cockpit's installer (Firewall menu in the panel): no aaPanel rules to clean."
        mark firewall
        return 0
    fi
    have ufw || die "ufw is not installed."
    local ssh_p keep close=() open=() r added
    ssh_p=$(sshd_ports | tr '\n' ' ')
    keep=$(fw_keep | sort -u)
    added=$(ufw_added || true)
    local candidates=("${FW_CLOSE[@]}")
    # 443/udp only serves HTTP/3; Cockpit's nginx files don't enable QUIC
    if ! (nginx -T 2>/dev/null || true) | grep -qE '^[[:space:]]*listen[^;]*quic'; then
        candidates+=(443/udp)
    fi
    for r in "${candidates[@]}"; do
        # never close an SSH port, even when it is in the list (e.g. sshd moved to 2222)
        if printf '%s\n' "$keep" | grep -qx "$r"; then
            warn "$r is an SSH/kept port here: left open"
            continue
        fi
        printf '%s\n' "$added" | grep -qx "$r" && close+=("$r")
    done
    while read -r r; do
        [ -n "$r" ] || continue
        printf '%s\n' "$added" | grep -qx "$r" || open+=("$r")
    done <<<"$keep"
    info "sshd listens on: $ssh_p"
    info "to close: ${close[*]:-nothing}"
    info "to open:  ${open[*]:-nothing}"
    [ ${#close[@]} -gt 0 ] || [ ${#open[@]} -gt 0 ] || { ok "ufw is already clean"; mark firewall; return 0; }
    confirm "Apply these ufw changes?" || die "Stopped."

    # safety net: the current rules come back in 5 minutes unless the change is confirmed
    local snap
    snap=/var/backups/neximus-ufw-$(date +%Y%m%d-%H%M%S)
    run install -d -m 700 "$snap"
    run cp -a /etc/ufw "$snap/ufw"
    run_quiet systemctl stop neximus-ufw-revert.timer || true
    run_quiet systemctl reset-failed neximus-ufw-revert.service neximus-ufw-revert.timer || true
    run systemd-run --on-active=300 --unit=neximus-ufw-revert /bin/sh -c "cp -a '$snap/ufw/.' /etc/ufw/ && ufw reload" || true

    for r in "${open[@]}"; do run ufw allow "$r" || warn "could not open $r"; done
    for r in "${close[@]}"; do run ufw delete allow "$r" || warn "could not close $r"; done

    local healthy=1 p
    if [ "$DRY_RUN" != 1 ] && ufw status | grep -q '^Status: active'; then
        for p in $ssh_p; do
            ufw status | grep -qE "^$p(/tcp)?[[:space:]]+ALLOW" || { warn "no ALLOW rule for SSH port $p!"; healthy=0; }
        done
    fi
    if [ "$healthy" = 1 ] && { [ "$ASSUME_YES" = 1 ] || confirm "Open a NEW SSH session to this server now. Does it work (keep the new rules)?"; }; then
        # unattended runs (--yes) keep the rules when every SSH port is still allowed
        run systemctl stop neximus-ufw-revert.timer || true
        ok "firewall cleaned (old rules saved in $snap)"
        notify "Firewall dibersihkan: ditutup ${close[*]:-tidak ada}; dibuka ${open[*]:-tidak ada}."
        mark firewall
    else
        warn "Not confirmed: the previous rules come back in 5 minutes (from $snap)."
        notify "Firewall: perubahan TIDAK dikonfirmasi, aturan lama kembali dalam 5 menit."
        return 1
    fi
}

# ------------------------------------------------------------------ unattended cutover (01:00 WIB)

SCHED_UNIT=neximus-cutover

# the options a phase needs, to run this script again for each phase
phase_args() {
    local a=(--yes --owner "$OWNER" --state-dir "$STATE" --panel-port "$PANEL_PORT")
    if [ "$MODE" = remote ]; then a+=(--from "$FROM"); else a+=(--in-place); fi
    [ -n "$API_TOKEN_FILE" ] && a+=(--api-token-file "$API_TOKEN_FILE")
    [ -n "$CF_TOKEN_FILE" ] && a+=(--cf-token-file "$CF_TOKEN_FILE")
    [ -n "$CF_CONFIG_ID" ] && a+=(--cf-config-id "$CF_CONFIG_ID")
    [ "$AUTO_ROLLBACK" = 1 ] || a+=(--no-auto-rollback)
    printf '%s\n' "${a[@]}"
}

cmd_schedule_cutover() {
    need_root
    if [ "$CANCEL" = 1 ]; then
        run systemctl stop "$SCHED_UNIT.timer" || true
        run_quiet systemctl reset-failed "$SCHED_UNIT.service" "$SCHED_UNIT.timer" || true
        notify "Jadwal cutover dibatalkan."
        ok "schedule removed"
        return 0
    fi
    [[ "$AT" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || die "--at HH:MM (24 h, WIB)"
    need_inventory
    [ -n "$(done_at prepare)" ] || [ "$DRY_RUN" = 1 ] || die "Run prepare first."
    [ -n "$(done_at import)" ] || [ "$DRY_RUN" = 1 ] || die "Run import first."
    [ -z "$(done_at cutover)" ] || die "The cutover was already done at $(done_at cutover)."
    if [ "$DRY_RUN" != 1 ]; then
        systemctl is-active --quiet neximus-agent || die "neximus-agent is not running"
        systemctl is-active --quiet neximus-panel || die "neximus-panel (the panel API) is not running"
        [ -n "$API_TOKEN_FILE" ] || die "--api-token-file FILE: a Cockpit API token (Account > API tokens) for the certs phase"
        [ "$(stat -c %a "$API_TOKEN_FILE")" = 600 ] || [ "$(stat -c %a "$API_TOKEN_FILE")" = 400 ] || die "chmod 600 $API_TOKEN_FILE first"
        api_login
        if [ -z "$CF_CONFIG_ID" ] && [ -z "$CF_TOKEN_FILE" ]; then
            warn "No --cf-token-file / --cf-config-id: wildcard certificates (*.acme-erp.example) will be skipped."
        fi
        systemctl is-active --quiet "$SCHED_UNIT.timer" && die "Already scheduled: $(systemctl show -p NextElapseUSecRealtime --value "$SCHED_UNIT.timer"). Cancel first: $0 schedule-cutover --cancel"
        [ "$(systemctl --version | awk 'NR==1 {print $2}')" -ge 241 ] || die "systemd >= 241 is needed for time zones in timers"
    fi
    # next AT in Asia/Jakarta (today if still at least 5 minutes ahead, else tomorrow), whatever the server's zone
    local day target now
    now=$(date +%s)
    day=$(TZ=Asia/Jakarta date +%F)
    target=$(TZ=Asia/Jakarta date -d "$day $AT" +%s)
    if [ "$target" -lt $((now + 300)) ]; then
        day=$(TZ=Asia/Jakarta date -d "$day + 1 day" +%F)
        target=$(TZ=Asia/Jakarta date -d "$day $AT" +%s)
    fi
    local when="$day $AT:00 Asia/Jakarta" args
    mapfile -t args < <(phase_args)
    info "Cutover + certs + firewall unattended at $when (server time: $(date -d "@$target" '+%F %T %Z'))"
    confirm "Schedule it?" || die "Stopped."
    run systemd-run --unit="$SCHED_UNIT" --on-calendar="$when" --timer-property=AccuracySec=1s \
        --property=Type=oneshot --property=TimeoutStartSec=3h \
        --setenv=COCKPIT_LOG="$COCKPIT_LOG" \
        /bin/bash "$HERE/migrate-aapanel.sh" "${args[@]}" scheduled-run
    [ "$DRY_RUN" = 1 ] || systemctl list-timers "$SCHED_UNIT.timer" --no-pager | head -3
    notify "Cutover dijadwalkan: $when (cutover → sertifikat → firewall). Batalkan: migrate-aapanel.sh schedule-cutover --cancel"
    ok "scheduled. Follow it with: tail -f $COCKPIT_LOG   (or journalctl -u $SCHED_UNIT)"
}

# what the timer runs: each phase as its own process (so errexit and the cutover's own rollback work as usual)
cmd_scheduled_run() {
    need_root
    local args rc=0
    mapfile -t args < <(phase_args)
    info "Scheduled migration run started"
    bash "$HERE/migrate-aapanel.sh" "${args[@]}" cutover || rc=$?
    if [ "$rc" != 0 ] || [ -z "$(done_at cutover)" ]; then
        notify "Jadwal cutover berhenti: cutover tidak selesai (lihat $COCKPIT_LOG). Sertifikat dan firewall TIDAK dijalankan."
        die "cutover failed (rc=$rc); certs and firewall skipped"
    fi
    bash "$HERE/migrate-aapanel.sh" "${args[@]}" certs || { rc=$?; notify "Tahap sertifikat gagal (rc=$rc). Website tetap jalan dengan sertifikat lama."; }
    bash "$HERE/migrate-aapanel.sh" "${args[@]}" firewall || { rc=$?; notify "Tahap firewall gagal (rc=$rc). Aturan ufw lama dipertahankan."; }
    notify "Migrasi terjadwal selesai. Cek panel: https://$(hostname -f 2>/dev/null || hostname):$PANEL_PORT/"
    ok "scheduled run finished"
}

# ------------------------------------------------------------------ remove aaPanel

# rspamd configured to use a Redis on this machine (aaPanel's mail plugin does: 127.0.0.1:6379)
rspamd_uses_redis() {
    grep -rqsE '^[[:space:]]*(servers|read_servers|write_servers)[[:space:]]*=.*(127\.0\.0\.1|localhost)' \
        /etc/rspamd/local.d /etc/rspamd/override.d 2>/dev/null
}

process_under() {
    # PIDs whose executable lives under DIR
    local dir=$1 p exe
    for p in /proc/[0-9]*; do
        exe=$(readlink "$p/exe" 2>/dev/null) || continue
        case "$exe" in "$dir"/*) echo "${p#/proc/} $exe" ;; esac
    done
}

# PIDs that have DIR open (files, cwd, exe); fast /proc walk (lsof +D is far too slow on big trees)
open_under() {
    local dir=$1 p l
    for p in /proc/[0-9]*; do
        for l in "$p/exe" "$p/cwd" "$p"/fd/*; do
            l=$(readlink "$l" 2>/dev/null) || continue
            case "$l" in "$dir"|"$dir"/*) echo "${p#/proc/} $l"; break ;; esac
        done
    done
}

# config that still points into DIR (systemd units, cron, mail/web/db configs)
referenced_by() {
    local dir=$1
    grep -rlsF -- "$dir" /etc/systemd/system /lib/systemd/system /run/systemd/system /etc/crontab /etc/cron.d \
        /var/spool/cron/crontabs /etc/postfix /etc/dovecot /etc/rspamd /etc/nginx /etc/php /etc/mysql /etc/fail2ban \
        /etc/pure-ftpd /etc/neximus /etc/init.d 2>/dev/null | grep -v '\.bak$' || true
}

# the old MySQL data and the panel itself, only when nothing uses them any more
purge_data_and_panel() {
    local backup=$1 d why size freed=0
    local datadir
    datadir=$(mariadb -NBe 'SELECT @@datadir' 2>/dev/null || true)
    for d in "$AAPANEL/data" "$AAPANEL/panel"; do
        [ -d "$d" ] || continue
        why=""
        [ -n "$(open_under "$d" | head -1)" ] && why="in use by: $(open_under "$d" | head -3 | tr '\n' ' ')"
        [ -z "$why" ] && [ -n "$(referenced_by "$d")" ] && why="still referenced in: $(referenced_by "$d" | head -5 | tr '\n' ' ')"
        if [ -z "$why" ] && [ "$d" = "$AAPANEL/data" ]; then
            case "$datadir" in
                /var/lib/mysql|/var/lib/mysql/) ;;
                *) why="the running MariaDB datadir is '${datadir:-unknown}', not /var/lib/mysql" ;;
            esac
            [ -z "$why" ] && ! ls "$DUMPS"/*.sql.zst >/dev/null 2>&1 && why="no database dumps in $DUMPS"
        fi
        if [ -z "$why" ] && [ "$d" = "$AAPANEL/panel" ] && [ "$DRY_RUN" != 1 ]; then
            tar --zstd -tf "$backup/panel.tar.zst" >/dev/null 2>&1 || why="the backup $backup/panel.tar.zst is missing or unreadable"
        fi
        if [ -n "$why" ]; then
            warn "kept $d: $why"
            continue
        fi
        size=$(du -sm "$d" 2>/dev/null | cut -f1)
        if confirm "Delete $d for good (${size:-?} MB)?"; then
            run rm -rf "${d:?}"
            freed=$((freed + ${size:-0}))
            ok "deleted $d (${size:-?} MB)"
        fi
    done
    ok "purge freed about ${freed} MB. Kept: $AAPANEL/dkim (rspamd DKIM keys), /www/vmail, /www/wwwroot, /www/dk_master. Panel backup: $backup"
}

cmd_remove_aapanel() {
    need_root
    [ "$MODE" = remote ] && die "remove-aapanel runs on the aaPanel server itself (in-place)."
    [ -n "$(done_at cutover)" ] || [ "$DRY_RUN" = 1 ] || die "Run the cutover first."
    confirm "Stop and remove aaPanel's panel, task runner, firewall service and site statistics? (mail, Docker, /www/wwwroot, /www/vmail, /www/dk_master, /www/server/dkim stay)" || die "Stopped."
    local stamp backup
    stamp=$(date +%Y%m%d-%H%M%S)
    backup=/var/backups/aapanel-$stamp
    run install -d -m 700 "$backup"

    info "Backing up aaPanel's panel data to $backup"
    run tar --zstd -cf "$backup/panel.tar.zst" --exclude="$AAPANEL/panel/pyenv" --exclude="$AAPANEL/panel/logs" "$AAPANEL/panel"
    run sh -c "crontab -l > '$backup/root.crontab' 2>/dev/null || true"
    run cp -a /etc/init.d/bt "$backup/" 2>/dev/null || true
    for u in BT-FirewallServices.service site_total.service btpanel.service; do
        [ -f "/etc/systemd/system/$u" ] && run cp -a "/etc/systemd/system/$u" "$backup/" || true
    done

    info "Panel and task runner"
    [ -x /etc/init.d/bt ] && { run /etc/init.d/bt stop || true; }
    unit_exists btpanel.service && { run systemctl disable --now btpanel.service || true; }
    [ -f /etc/init.d/bt ] && { run update-rc.d -f bt remove || true; run mv /etc/init.d/bt "$backup/bt.initd"; }
    [ -f /etc/systemd/system/btpanel.service ] && run rm -f /etc/systemd/system/btpanel.service

    info "Site statistics service"
    unit_exists site_total.service && { run systemctl disable --now site_total.service || true; }
    [ -f /etc/systemd/system/site_total.service ] && run rm -f /etc/systemd/system/site_total.service

    info "aaPanel firewall service (ufw keeps the rules; a revert timer brings it back in 5 minutes unless confirmed)"
    if unit_exists BT-FirewallServices.service; then
        run systemd-run --on-active=300 --unit=neximus-fw-revert systemctl start BT-FirewallServices.service || true
        run systemctl disable --now BT-FirewallServices.service || true
        if [ "$DRY_RUN" != 1 ]; then
            ufw status | grep -q '^Status: active' || warn "ufw is not active!"
            ufw status | grep -qE '^22/tcp\s+ALLOW' || warn "ufw has no 22/tcp rule!"
            iptables -S INPUT | grep -q ufw-before-input || warn "INPUT has no ufw chain!"
        fi
        if confirm "Open a NEW SSH session to this server now. Does it work (cancel the revert timer)?"; then
            run systemctl stop neximus-fw-revert.timer || true
            [ -f /etc/systemd/system/BT-FirewallServices.service ] && run mv /etc/systemd/system/BT-FirewallServices.service "$backup/"
            ok "firewall service removed"
        else
            warn "Keeping the revert timer: BT-FirewallServices comes back in 5 minutes."
        fi
    fi

    info "aaPanel cron jobs of root"
    if crontab -l 2>/dev/null | grep -q '/www/server/cron/'; then
        run sh -c "crontab -l | grep -v '/www/server/cron/' | crontab -"
    fi

    info "Leftover aaPanel services (Apache, OpenLiteSpeed, Redis, PostgreSQL)"
    # rspamd (the mail spam filter) keeps its statistics in aaPanel's Redis on 127.0.0.1:6379; it connects per
    # request, so "no client right now" proves nothing: Redis stays while rspamd is configured to use it.
    unit_exists lshttpd.service && { run systemctl disable --now lshttpd.service || true; }
    local s
    for s in redis pgsql; do
        [ -x "/etc/init.d/$s" ] || continue
        if [ "$s" = redis ] && rspamd_uses_redis; then
            info "redis is kept: rspamd (mail) uses it"
            continue
        fi
        local port=6379; [ "$s" = pgsql ] && port=5432
        if ss -tnH state established "( sport = :$port )" 2>/dev/null | grep -q .; then
            warn "$s still has clients on :$port: left running"
        elif confirm "Stop and disable aaPanel's $s (no client connected)?"; then
            run "/etc/init.d/$s" stop || true
            run update-rc.d -f "$s" remove || true
            run mv "/etc/init.d/$s" "$backup/$s.initd"
        fi
    done
    run systemctl daemon-reload

    if [ -z "$(done_at firewall)" ]; then
        info "Firewall cleanup"
        cmd_firewall || warn "firewall cleanup not finished: run $0 firewall"
    fi

    if [ "$PURGE" = 1 ]; then
        info "Purge of aaPanel's compiled services"
        local d busy=0 purge_dirs=(nginx php mysql apache pgsql pure-ftpd)
        rspamd_uses_redis && info "$AAPANEL/redis is kept: rspamd (mail) uses it" || purge_dirs+=(redis)
        for d in "${purge_dirs[@]}"; do
            [ -d "$AAPANEL/$d" ] || continue
            if [ -n "$(process_under "$AAPANEL/$d")" ]; then
                warn "$AAPANEL/$d is still in use: $(process_under "$AAPANEL/$d" | head -3 | tr '\n' ' ')"
                busy=1
            fi
        done
        [ "$busy" = 0 ] || die "Stop those processes first."
        confirm "Delete $(printf "$AAPANEL/%s " "${purge_dirs[@]}")for good? ($AAPANEL/data and $AAPANEL/panel follow after checks; /www/server/dkim stays)" || die "Stopped."
        for d in "${purge_dirs[@]}"; do
            [ -d "$AAPANEL/$d" ] && run rm -rf "${AAPANEL:?}/$d" || true
        done
        purge_data_and_panel "$backup"
    fi
    mark remove-aapanel
    ok "aaPanel removed. Backups in $backup."
}

cmd_status() {
    local step
    for step in inventory prepare import cutover certs firewall dns-to-cloudflare disable-pdns remove-aapanel; do
        printf '  %-18s %s\n' "$step" "$(done_at "$step" || true)"
    done
    if systemctl is-active --quiet "$SCHED_UNIT.timer" 2>/dev/null; then
        echo; echo "Scheduled cutover: $(systemctl show -p NextElapseUSecRealtime --value "$SCHED_UNIT.timer")"
    fi
    [ -f "$STATE/after.tsv" ] && { echo; echo "Last domain check:"; health_compare "$STATE/baseline.tsv" "$STATE/after.tsv" || true; } || true
}

case "$CMD" in
    inventory) cmd_inventory ;;
    plan) cmd_plan ;;
    prepare) cmd_prepare ;;
    import) cmd_import ;;
    cutover) cmd_cutover ;;
    rollback) cmd_rollback ;;
    certs) cmd_certs ;;
    dns-to-cloudflare) cmd_dns_to_cloudflare ;;
    disable-pdns) cmd_disable_pdns ;;
    remove-aapanel) cmd_remove_aapanel ;;
    firewall) cmd_firewall ;;
    schedule-cutover) cmd_schedule_cutover ;;
    scheduled-run) cmd_scheduled_run ;;
    status) cmd_status ;;
    *) die "Unknown command $CMD (see --help)" ;;
esac
