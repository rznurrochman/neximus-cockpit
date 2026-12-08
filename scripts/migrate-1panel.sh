#!/usr/bin/env bash
# Move a 1Panel server (v1.10 or v2.x) to Neximus Cockpit, step by step.
#
#   migrate-1panel.sh [--in-place | --from root@old-host] [options] COMMAND
#
# In-place runs on Debian/Ubuntu only. With --from, this (new) server may be any supported system (Debian/Ubuntu,
# Rocky/Alma/RHEL 8-10, CentOS Stream 9/10, Arch) and the 1Panel server any system 1Panel runs on.
#
# Commands (in this order; every one accepts --dry-run):
#   inventory          read 1Panel (its SQLite database, site folders, certificates, MySQL/MariaDB apps, FTP, cron,
#                      App Store apps) — read-only. With --dry-run it still writes the inventory into --state-dir.
#   plan               print what will happen, with warnings
#   prepare            install Cockpit (in-place: web services deferred, OpenResty keeps 80/443), copy site files,
#                      certificates and (remote) app stacks, rehearse the database dumps, record how every domain
#                      answers now
#   import             register everything in Cockpit (in-place: no nginx change and no cron yet; remote: applied,
#                      the rehearsal dumps are restored so the new server can be tested with a hosts entry)
#   final-sync         copy what changed since prepare (remote: files, stacks, fresh dumps restored, import again)
#   cutover            in-place: stop 1Panel and its OpenResty container, install nginx/MariaDB/Pure-FTPd, restore
#                      the databases, apply, health-check every domain, roll back by itself on failure.
#                      remote: final-sync, start the app stacks here, health-check, print the DNS change to make
#   rollback           in-place: put OpenResty / 1Panel back (data written since the cutover stays in MariaDB)
#   certs              re-issue Let's Encrypt certificates through Cockpit (expired first; wildcards by DNS-01)
#   dns-to-cloudflare  1Panel has no DNS server: prints what to change at your DNS provider
#   remove-1panel      stop and disable 1Panel, its OpenResty, PHP and (when no app uses it) MySQL containers.
#                      Never deletes {base}/1panel and never runs `1pctl uninstall`
#   status             what has been done so far
#
# Options:
#   --in-place             migrate this server (default)
#   --from USER@HOST       pull from another 1Panel server over SSH (this server is the new one)
#   --owner NAME           Cockpit user that owns everything imported (default: andi)
#   --state-dir DIR        default /var/lib/neximus/migration-1panel
#   --panel-port PORT      Cockpit panel port (default 7843)
#   --stop-stacks          remote final-sync/cutover: stop the app stacks on the old server before the last copy
#                          (consistent copies of databases inside app containers)
#   --cf-token-file FILE   Cloudflare API token (certs with DNS-01 for wildcards)
#   --cf-config-id N       Cockpit Cloudflare config for wildcard certificates
#   --api-token-file FILE  Cockpit API token (ck_..., Account > API tokens) for certs
#   --no-auto-rollback     cutover: report failures instead of rolling back
#   --yes                  do not ask
#   --dry-run              print, change nothing
set -Eeuo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
COCKPIT_LOG=${COCKPIT_LOG:-/var/log/neximus-migration.log}
# shellcheck source=lib/common.sh
. "$HERE/lib/common.sh"
# shellcheck source=lib/migrate-lib.sh
. "$HERE/lib/migrate-lib.sh"

MODE=in-place
FROM=""
OWNER=andi
STATE=/var/lib/neximus/migration-1panel
PANEL_PORT=7843
CF_TOKEN_FILE=""
CF_CONFIG_ID=""
API_TOKEN_FILE=""
AUTO_ROLLBACK=1
STOP_STACKS=0
CMD=""
SOURCE_LABEL=1panel
PANEL_NAME=1Panel
SCRIPT=$0
STACK_ROOT=/opt/cockpit-stacks/1panel
EXTRA_STEPS=(rollback remove-1panel)
READER=$HERE/lib/inventory_1panel.py

usage() { sed -n '2,42p' "$0"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --in-place) MODE=in-place ;;
        --from) MODE=remote; FROM=${2:-}; shift ;;
        --owner) OWNER=${2:-}; shift ;;
        --state-dir) STATE=${2:-}; shift ;;
        --panel-port) PANEL_PORT=${2:-}; shift ;;
        --cf-token-file) CF_TOKEN_FILE=${2:-}; shift ;;
        --cf-config-id) CF_CONFIG_ID=${2:-}; shift ;;
        --api-token-file) API_TOKEN_FILE=${2:-}; shift ;;
        --stop-stacks) STOP_STACKS=1 ;;
        --no-auto-rollback) AUTO_ROLLBACK=0 ;;
        --yes|-y) ASSUME_YES=1 ;;
        --dry-run) DRY_RUN=1 ;;
        -h|--help) usage; exit 0 ;;
        -*) die "Unknown option $1 (see --help)" ;;
        *) if [ -z "$CMD" ]; then CMD=$1; else die "One command at a time ($CMD, $1)"; fi ;;
    esac
    shift
done
[ -n "$CMD" ] || { usage; exit 1; }
STATE=${STATE%/}
migrate_init
# the in-place cutover needs install.sh --defer-conflicting / --only-conflicting (Debian/Ubuntu only)
if [ "$MODE" = in-place ] && [ "$CMD" != status ]; then refuse_in_place_off_debian 1Panel; fi
SAVED=$STATE/1panel            # what the in-place cutover changed (rollback reverses it)
# stack folders named by the (remote) inventory must lie below STACK_ROOT (checked by inventory_guard)
if [ "$MODE" = remote ]; then export MIGRATE_STACK_ROOT=$STACK_ROOT; fi

# ------------------------------------------------------------------ inventory readers

# json_inv EXPR: one value of inventory.json (python expression over `d`)
json_inv() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); v=eval(sys.argv[2]); print("" if v is None else v)' "$INV" "$1"; }

# slug<TAB>base_dir<TAB>container path of the files<TAB>old database host names (space separated)
site_fix_rows() { py <<'EOF'
import json, sys
for s in json.load(open(sys.argv[1]))["sites"]:
    if s["kind"] != "proxy" and s.get("base_dir"):
        print("%s\t%s\t%s\t%s" % (s["slug"], s["base_dir"], s.get("container_root") or "", " ".join(s.get("db_hosts") or [])))
EOF
}

# database<TAB>server<TAB>its first user (the DEFINER of views, triggers and routines here) of every database
# dumped into the host MariaDB
db_rows() { py <<'EOF'
import json, re, sys
for d in json.load(open(sys.argv[1]))["databases"]:
    if d["engine"] == "mariadb" and not d.get("remote") and re.match(r"^[A-Za-z0-9_$-]+$", d["name"]):
        users = [g.get("user") for g in d.get("grants") or [] if re.match(r"^[A-Za-z0-9_.-]{1,80}$", g.get("user") or "")]
        print("%s\t%s\t%s" % (d["name"], d.get("server") or "", users[0] if users else ""))
EOF
}

# server<TAB>container<TAB>engine<TAB>host ports (comma)<TAB>stacks using it (comma) of local MySQL/MariaDB apps
mysql_rows() { py <<'EOF'
import json, sys
for s in json.load(open(sys.argv[1])).get("mysql_servers", []):
    if s.get("local") and s.get("container"):
        print("%s\t%s\t%s\t%s\t%s" % (s["name"], s["container"], s["engine"], ",".join(map(str, s.get("host_ports") or [])),
                                      ",".join(s.get("used_by_stacks") or [])))
EOF
}

# name<TAB>source dir (old server)<TAB>dir here<TAB>compose file here<TAB>db (a MySQL app other stacks use) or app
stack_rows() { py <<'EOF2'
import json, sys
for s in json.load(open(sys.argv[1])).get("stacks", []):
    print("%s\t%s\t%s\t%s\t%s" % (s["name"], s["source_dir"], s["dir"], s["compose_file"], "db" if s.get("db_server") else "app"))
EOF2
}

cert_names() { python3 -c 'import json,sys; [print(n) for n in sorted(json.load(open(sys.argv[1])).get("certs", {}))]' "$SECRETS"; }

php_versions() { py <<'EOF'
import json, sys
v = {"8.3"} | {s["php_version"] for s in json.load(open(sys.argv[1]))["sites"] if s.get("php_version")}
print(" ".join(sorted(v)))
EOF
}

openresty_container() { json_inv '(d.get("openresty") or {}).get("container")'; }
panel_units() { json_inv '" ".join(u["unit"] for u in d["source"].get("services", []))'; }

# ------------------------------------------------------------------ MySQL/MariaDB inside 1Panel's containers

# server_pw SERVER: root password of a 1Panel MySQL app, escaped for a MySQL option file (stdout, for a pipe)
server_pw() {
    python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); p=(s.get("mysql_servers", {}).get(sys.argv[2]) or {}).get("root_password") or s.get("mysql_root") or ""; print(p.replace("\\", "\\\\").replace("\"", "\\\""))' "$SECRETS" "$1"
}

server_field() {
    python3 -c 'import json,sys
for s in json.load(open(sys.argv[1])).get("mysql_servers", []):
    if s["name"] == sys.argv[2]: print(s.get(sys.argv[3]) or "")' "$INV" "$1" "$2"
}

# ctr_mysql SERVER dump|client ARGS...: mysqldump / mysql inside the server's container on the old server.
# The root password goes over stdin into a 0600 option file inside the container, removed on exit: never on a
# command line, never in an environment variable or docker's API call. MYSQL_PWD is deprecated in MySQL 8.
ctr_mysql() {
    local server=$1 tool=$2 c inner bins='mariadb || command -v mysql'
    shift 2
    c=$(server_field "$server" container)
    [ -n "$c" ] || { warn "no container known for MySQL server $server"; return 1; }
    [ "$tool" = dump ] && bins='mariadb-dump || command -v mysqldump'
    # shellcheck disable=SC2016  # expanded by the container's shell
    inner='umask 077; f=$(mktemp) || exit 1; trap '"'"'rm -f "$f"'"'"' EXIT
IFS= read -r P; printf "[client]\nuser=root\npassword=\"%s\"\n" "$P" >"$f"
B=$(command -v '"$bins"') || exit 127
"$B" --defaults-extra-file="$f" "$@"'
    server_pw "$server" | src "docker exec -i $(printf '%q' "$c") sh -c $(printf '%q' "$inner") sh $(printf '%q ' "$@")"
}

# dump lines the host MariaDB may refuse: MySQL 8's DEFAULT ENCRYPTION, the "sandbox mode" line of recent MariaDB
# dumps (older clients stop at it). Collations are handled by restore_databases.
dump_compat() { sed -E -e "s#/\*!80016 DEFAULT ENCRYPTION='[NY]' \*/##g" -e '1{/^\/\*M!999999\\- enable the sandbox mode \*\/ *$/d}'; }

# dump_databases DIR: <db>.sql.zst per migrated database + users.sql (users with their 1Panel passwords + grants)
# The dumps come from the old server: each one is checked and rewritten here (convert_dump_file in migrate-lib.sh:
# refused when it reaches outside its database) before restore_databases may load it.
dump_databases() {
    local out=$1 db server definer engine extra raw
    run install -d -m 700 "$out"
    while IFS=$'\t' read -r db server definer; do
        [ -n "$db" ] || continue
        info "dump $db (from $server)"
        [ "$DRY_RUN" = 1 ] && continue
        engine=$(server_field "$server" engine)
        extra=()
        [ "$engine" = mysql ] && extra=(--set-gtid-purged=OFF)
        raw=$(umask 077; mktemp -p "$out" ".$db.raw.XXXXXX")
        ctr_mysql "$server" dump --single-transaction --quick --routines --triggers --events \
            --default-character-set=utf8mb4 "${extra[@]}" --databases "$db" </dev/null | dump_compat >"$raw" ||
            { rm -f "$raw"; warn "dump of $db failed"; return 1; }
        [ -s "$raw" ] || { rm -f "$raw"; warn "dump of $db is empty"; return 1; }
        convert_dump_file "$db" "$raw" "$out/$db.sql.zst" "$definer" ||
            { rm -f "$raw"; warn "dump of $db refused (see above): it is not restored; check it by hand"; return 1; }
        rm -f "$raw"
    done < <(db_rows)
    [ "$DRY_RUN" = 1 ] && { info "(dry-run) would write $out/users.sql (database users with their 1Panel passwords)"; return 0; }
    ( umask 077; : >"$out/users.sql"; : >"$out/users-missing.tsv" )
    local s u h d sh line
    for s in $(db_rows | cut -f2 | sort -u); do
        python3 "$READER" --users-sql "$INV" "$SECRETS" "$s" >>"$out/users.sql" 2>"$out/users-missing.tsv"
        engine=$(server_field "$s" engine)
        # users whose password could not be read: their hash from the server, when MariaDB can use it
        while IFS=$'\t' read -r line u h d sh; do
            if [ "$line" = SKIPPED ]; then warn "database user $u@$h ($d): odd name, not migrated"; continue; fi
            [ "$line" = MISSING ] || continue
            [[ "$u" =~ ^[A-Za-z0-9_.-]+$ && "$h$sh" =~ ^[A-Za-z0-9_.%:-]+$ && "$d" =~ ^[A-Za-z0-9_$-]+$ ]] || { warn "user $u@$h: odd name, not migrated"; continue; }
            if ctr_mysql "$s" client -N -B -e "SHOW CREATE USER '$u'@'$sh'" </dev/null | python3 "$READER" --convert-create-user "$engine" "$h" >>"$out/users.sql"; then
                printf "GRANT ALL PRIVILEGES ON \`%s\`.* TO '%s'@'%s';\n" "$d" "$u" "$h" >>"$out/users.sql"
            else
                warn "database user $u@$h ($d): password unknown and its hash is not usable by MariaDB: set a new one in Cockpit"
            fi
        done <"$out/users-missing.tsv"
    done
    chmod 600 "$out/users.sql"
    ok "dumps in $out ($(du -sh "$out" | cut -f1))"
}

# ------------------------------------------------------------------ files

# fix_site SLUG BASE CONTAINER_ROOT HOSTS: the copy of one site works outside 1Panel's containers
fix_site() {
    local slug=$1 base=$2 croot=$3 hosts=$4 dest=$SITES_DIR/$1 kind rest
    rewrite_paths "$base" "$dest"
    # PHP ran in a container that saw the files at /www/sites/<alias>/index. Its own STATE: the backups of the first
    # pass (the untouched originals) must not be overwritten by already rewritten files.
    if [ -n "$croot" ]; then
        local tmp
        tmp=$(mktemp -d -p "$STATE" .rewrite.XXXXXX)
        STATE=$tmp rewrite_paths "$croot" "$dest"
        if [ -d "$tmp/rewritten" ]; then
            install -d -m 700 "$STATE/rewritten"
            cp -pn "$tmp"/rewritten/* "$STATE/rewritten/" 2>/dev/null || true
        fi
        rm -rf "$tmp"
    fi
    [ -n "$hosts" ] || return 0
    if [ "$DRY_RUN" = 1 ]; then
        info "(dry-run) would point database hosts $hosts at 127.0.0.1 in $dest"
        return 0
    fi
    # shellcheck disable=SC2086
    while IFS=$'\t' read -r kind rest; do
        case "$kind" in
            CHANGED) info "database host -> 127.0.0.1 in ${rest#"$dest"/}" ;;
            CHECK) warn "$slug: check the database host by hand: $rest"; printf '%s\n' "$rest" >>"$STATE/db-host-check.txt" ;;
        esac
    done < <(python3 "$READER" --fix-db-hosts "$dest" "$STATE/rewritten" $hosts)
}

# sync_sites: site folders (delta after the first run) + fixes; .user.ini of 1Panel pins open_basedir to /www/...
sync_sites() {
    local slug base croot hosts
    info "Copying site files to $SITES_DIR"
    copy_sites --exclude=.user.ini
    while IFS=$'\t' read -r slug base croot hosts; do
        fix_site "$slug" "$base" "$croot" "$hosts"
    done < <(site_fix_rows)
}

write_certs() {
    info "Certificates to $CERTS"
    run install -d -m 700 "$CERTS"
    local n tmp
    while read -r n; do
        [ -n "$n" ] || continue
        if [ "$DRY_RUN" = 1 ]; then info "(dry-run) certificate $n"; continue; fi
        tmp=$(mktemp -d -p "$STATE" .cert.XXXXXX)
        python3 - "$SECRETS" "$n" "$tmp" <<'EOF'
import json, os, sys
c = json.load(open(sys.argv[1]))["certs"][sys.argv[2]]
os.umask(0o077)
open(os.path.join(sys.argv[3], "fullchain.pem"), "w").write(c["fullchain"])
open(os.path.join(sys.argv[3], "privkey.pem"), "w").write(c["privkey"])
EOF
        store_cert "$n" "$tmp/fullchain.pem" "$tmp/privkey.pem"
        rm -rf "$tmp"
    done < <(cert_names)
}

# copy_stacks: remote mode, App Store apps into /opt/cockpit-stacks/1panel/<key>/<name> (not started)
copy_stacks() {
    [ "$MODE" = remote ] || return 0
    local name s d f k
    while IFS=$'\t' read -r name s d f k; do
        [ -n "$name" ] || continue
        path_inside "$STACK_ROOT" "$d" && path_inside "$d" "$f" || { warn "stack $name: folder $d is not below $STACK_ROOT: not copied"; continue; }
        info "stack $name: $FROM:$s -> $d"
        run install -d -m 755 "$d"
        copy_from "$s" "$d"
        # a MySQL app kept for other apps must not take 3306 from this server's MariaDB (the apps reach it by name)
        if [ "$k" = db ] && [ -f "$d/.env" ] && grep -q '^PANEL_APP_PORT_HTTP=3306$' "$d/.env"; then
            warn "stack $name published 3306 on the old server: here it publishes 13306 (apps use the docker network)"
            run sed -i 's/^PANEL_APP_PORT_HTTP=3306$/PANEL_APP_PORT_HTTP=13306/' "$d/.env"
        fi
    done < <(stack_rows)
}

# stop_old_stacks app|db: --stop-stacks, remote: stop stacks on the old server before their last copy
stop_old_stacks() {
    [ "$MODE" = remote ] && [ "$STOP_STACKS" = 1 ] || return 0
    local which=$1 name s d f k
    while IFS=$'\t' read -r name s d f k; do
        [ -n "$name" ] && [ "$k" = "$which" ] || continue
        info "stopping stack $name on $FROM (consistent last copy)"
        [ "$DRY_RUN" = 1 ] && continue
        if src "cd $(printf '%q' "$s") && docker compose -p $(printf '%q' "$name") stop" </dev/null; then
            printf '%s\t%s\n' "$name" "$s" >>"$STATE/old-stacks-stopped.tsv"
        else
            warn "could not stop $name on $FROM"
        fi
    done < <(stack_rows)
}

# start_old_stacks: rollback of --stop-stacks
start_old_stacks() {
    [ -f "$STATE/old-stacks-stopped.tsv" ] || return 0
    local name s
    while IFS=$'\t' read -r name s; do
        [ -n "$name" ] || continue
        info "starting stack $name on $FROM again"
        [ "$DRY_RUN" = 1 ] || src "cd $(printf '%q' "$s") && docker compose -p $(printf '%q' "$name") start" </dev/null || warn "could not start $name on $FROM"
    done < <(sort -u "$STATE/old-stacks-stopped.tsv")
    [ "$DRY_RUN" = 1 ] || rm -f "$STATE/old-stacks-stopped.tsv"
}

start_stacks() {
    local name s d f k
    while IFS=$'\t' read -r name s d f k; do
        [ -n "$name" ] || continue
        if [ ! -f "$f" ] && [ "$DRY_RUN" != 1 ]; then
            warn "stack $name: no compose file $f"
            continue
        fi
        info "starting stack $name"
        run docker compose -p "$name" --project-directory "$d" -f "$f" up -d || warn "stack $name did not start: see docker compose logs"
    done < <(stack_rows)
}

ensure_1panel_network() {
    if [ "$DRY_RUN" = 1 ]; then
        info "(dry-run) would create the docker network 1panel-network when missing (the App Store apps join it)"
        return 0
    fi
    docker network inspect 1panel-network >/dev/null 2>&1 || run docker network create 1panel-network
}

# ------------------------------------------------------------------ inventory / plan

cmd_inventory() {
    need_root
    migrate_tools
    install -d -m 700 "$STATE"
    info "Reading 1Panel ($MODE${FROM:+ $FROM}) — read-only"
    local tmp
    tmp=$(mktemp -p "$STATE" .inventory.XXXXXX)
    if [ "$MODE" = remote ]; then
        "${SSH[@]}" "$FROM" python3 - --stack-root "$STACK_ROOT" <"$READER" >"$tmp" || { rm -f "$tmp"; die "inventory on $FROM failed"; }
    else
        python3 "$READER" >"$tmp" || { rm -f "$tmp"; die "inventory failed"; }
    fi
    save_inventory "$tmp"
    localize_cron
    mark inventory
    cmd_plan_1panel
}

# cron commands that name an old site folder: point them at the copy under /var/www/users/<owner>/sites/<slug>
localize_cron() {
    python3 - "$INV" "$SITES_DIR" <<'EOF'
import json, os, sys
p, sites_dir = sys.argv[1], sys.argv[2]
inv = json.load(open(p))
pairs = []
for s in inv["sites"]:
    if s.get("base_dir"):
        pairs.append((s["base_dir"].rstrip("/"), os.path.join(sites_dir, s["slug"])))
pairs.sort(key=lambda x: -len(x[0]))
changed = 0
for c in inv.get("cron", []):
    cmd = c.get("command") or ""
    for old, new in pairs:
        if old + "/" in cmd or cmd.endswith(old) or old + " " in cmd:
            cmd = cmd.replace(old, new)
    if cmd != c.get("command"):
        c["command"] = cmd
        changed += 1
if changed:
    st = os.stat(p)
    json.dump(inv, open(p, "w"), indent=1)
    os.chmod(p, st.st_mode & 0o777)
    print("  %d cron command(s) now use the new site folders" % changed)
EOF
}

cmd_plan_1panel() {
    need_inventory
    python3 "$HERE/lib/plan.py" "$INV" "$OWNER"
    py "$MODE" "$PANEL_PORT" <<'EOF'
import json, sys
inv = json.load(open(sys.argv[1]))
mode, panel_port = sys.argv[2], int(sys.argv[3])
src = inv["source"]
print("== 1Panel %s (v%s layout), data in %s" % (src.get("panel_version"), src.get("panel_major"), src.get("data_dir")))
o = inv.get("openresty") or {}
print("  OpenResty container %s (ports %s/%s) %s at the cutover" % (o.get("container"), o.get("http_port"), o.get("https_port"),
      "is stopped (not removed)" if mode == "in-place" else "keeps serving on the old server until DNS moves"))
if src.get("panel_port") == panel_port:
    print("  WARNING: 1Panel's own port is %s, the same as --panel-port: pick another --panel-port" % panel_port)
for s in inv.get("mysql_servers", []):
    if not s.get("local"):
        print("  MySQL server %s at %s: remote, its databases are not migrated" % (s["name"], s.get("address")))
        continue
    used = s.get("used_by_stacks") or []
    print("  %s %s container %s: dumped into the host MariaDB; %s" % (s["engine"], s.get("version") or "", s["container"],
          "kept running (used by: %s)" % ", ".join(used) if used else "stopped by remove-1panel"))
    if mode == "in-place" and 3306 in (s.get("host_ports") or []):
        if used:
            print("  BLOCKER: it publishes 3306 on the host and apps use it: in 1Panel change its port (App Store > Installed >")
            print("           %s > Parameters) to e.g. 13306, then run inventory again. Cockpit's MariaDB needs 3306." % s["name"])
        else:
            print("  note: it publishes 3306 on the host: the cutover stops it after the last dump (rollback starts it)")
pcs = inv.get("php_containers", [])
if pcs:
    print("  PHP containers replaced by the host PHP-FPM (stopped by remove-1panel): %s" % ", ".join(p["container"] for p in pcs))
stacks = inv.get("stacks", [])
if stacks:
    print("  App stacks adopted by Cockpit%s:" % (" (copied to /opt/cockpit-stacks/1panel, started at the cutover)" if mode == "remote" else " in place"))
    for s in stacks:
        print("    - %-24s %s%s" % (s["name"], s["dir"], ("  [" + "; ".join(s["warnings"]) + "]") if s.get("warnings") else ""))
for u in inv.get("unsupported_sites", []):
    print("  NOT migrated: site %s (%s): %s" % (u["name"], u["type"], u["reason"]))
for c in inv.get("cron", []):
    if c.get("note"):
        print("  cron %s: %s" % (c["name"], c["note"]))
for w in inv.get("warnings", []):
    print("  warning: %s" % w)
print()
print("== After the cutover")
print("  certs: `migrate-1panel.sh certs` re-issues Let's Encrypt certificates (expired first)")
print("  remove-1panel: stops and disables 1Panel; {base}/1panel is NEVER deleted (app stacks may live there)")
EOF
}

# ------------------------------------------------------------------ prepare / import

cmd_prepare() {
    need_root; need_inventory
    local pp
    pp=$(json_inv 'd["source"].get("panel_port")')
    [ "$MODE" = remote ] || [ "$pp" != "$PANEL_PORT" ] || die "1Panel itself uses port $PANEL_PORT: pass another --panel-port."
    if [ "$MODE" = in-place ]; then
        confirm "Install Cockpit on this server and copy the sites (1Panel keeps serving everything)?" || die "Stopped."
    else
        confirm "Install Cockpit here and copy sites, certificates and app stacks from $FROM (it keeps serving)?" || die "Stopped."
    fi
    local args=(--php "$(php_versions)")
    if [ "$MODE" = in-place ]; then
        # OpenResty holds 80/443 until the cutover; nginx, mariadb-server and pure-ftpd are only downloaded.
        # 1Panel manages the firewall here: Cockpit only opens its panel port below.
        args+=(--defer-conflicting --skip-firewall)
    fi
    install_cockpit "${args[@]}"
    if [ "$MODE" = in-place ]; then
        migrate_open_port "$PANEL_PORT"
    fi
    sync_sites
    write_certs
    if [ "$MODE" = remote ]; then
        ensure_1panel_network
        copy_stacks
    fi
    info "Rehearsal dumps of the databases (the cutover dumps again)"
    dump_databases "$DUMPS.rehearsal"
    info "Recording how every domain answers now (baseline for the cutover check)"
    if [ "$DRY_RUN" != 1 ]; then
        health "$(source_ip)" "$STATE/baseline.tsv"
        awk -F'\t' '{printf "  %-45s HTTP %s  tls %s\n", $1, $2, ($3=="0"?"ok":"invalid")}' "$STATE/baseline.tsv"
    fi
    mark prepare
    ok "prepare done. Next: $0 import"
}

# inventory without cron jobs: in-place, 1Panel keeps running its own scheduler until the cutover
inventory_without_cron() {
    local f=$STATE/inventory-nocron.json
    python3 - "$INV" "$f" <<'EOF'
import json, os, sys
d = json.load(open(sys.argv[1]))
d["cron"] = []
old = os.umask(0o027)
json.dump(d, open(sys.argv[2], "w"), indent=1)
os.umask(old)
EOF
    getent group neximus >/dev/null && chgrp neximus "$f"
    echo "$f"
}

cmd_import() {
    need_root; need_inventory
    [ -n "$(done_at prepare)" ] || [ "$DRY_RUN" = 1 ] || die "Run prepare first."
    if [ "$MODE" = in-place ]; then
        local inv=$INV
        [ "$DRY_RUN" = 1 ] || inv=$(inventory_without_cron)
        INV=$inv run_import "$STATE/import-report.json" 1 || warn "the import reported errors (see above)"
        info "cron jobs are imported at the cutover (1Panel runs them until then)"
    else
        restore_databases "$DUMPS.rehearsal"
        run_import "$STATE/import-report.json" 0 || warn "the import reported errors (see above)"
        info "Test the sites here with a hosts-file entry pointing at this server; app stacks start at the cutover."
    fi
    mark import
    ok "import done. Next: $0 cutover   $([ "$MODE" = in-place ] && echo "(websites are down a few minutes)")"
}

# ------------------------------------------------------------------ final sync (remote) / cutover (remote)

final_sync_remote() {
    stop_old_stacks app
    sync_sites
    info "Fresh database dumps from $FROM"
    dump_databases "$DUMPS"
    stop_old_stacks db                  # after the dumps: they come from these containers
    copy_stacks
    restore_databases "$DUMPS"
    run_import "$STATE/import-apply-report.json" 0 || warn "import reported errors"
    run systemctl reload nginx || true
}

cmd_final_sync() {
    need_root; need_inventory
    [ -n "$(done_at import)" ] || [ "$DRY_RUN" = 1 ] || die "Run import first."
    if [ "$MODE" = in-place ]; then
        info "In-place: copying site changes now; the cutover copies again once OpenResty is stopped."
        sync_sites
    else
        final_sync_remote
    fi
    mark final-sync
    ok "final-sync done."
}

cutover_remote() {
    [ "$STOP_STACKS" = 1 ] || warn "app stacks are copied while they run on $FROM (--stop-stacks stops them first for a consistent copy)"
    confirm "Final sync from $FROM, start the app stacks here and serve every site from this server?" || die "Stopped."
    notify "Cutover 1Panel ($FROM) → Cockpit dimulai."
    final_sync_remote
    ensure_1panel_network
    start_stacks
    if [ "$DRY_RUN" != 1 ]; then
        health 127.0.0.1 "$STATE/after.tsv"
        health_compare "$STATE/baseline.tsv" "$STATE/after.tsv" || warn "Some domains answer differently here than on $FROM (see above)."
    fi
    mark cutover
    local ip="<this server's IP>"
    [ "$DRY_RUN" = 1 ] || ip=$(new_server_ip)
    notify "Cutover 1Panel selesai: arahkan DNS ke $ip."
    ok "This server serves every site. Point the A/AAAA records of every domain at ${ip:-this server}."
    echo "Then: $0 certs   (after DNS points here)"
}

# ------------------------------------------------------------------ cutover / rollback (in-place)

unit_exists() { systemctl cat "$1" >/dev/null 2>&1; }

# fail MESSAGE: a failing command (inside the cutover the ERR trap rolls back; `die` would just exit)
fail() { warn "$*"; return 1; }

port_busy() { [ -n "$(ss -ltnH "( sport = :$1 )" 2>/dev/null)" ]; }

wait_port_free() {
    local p=$1 t=${2:-30} _
    [ "$DRY_RUN" = 1 ] && return 0
    for _ in $(seq 1 "$t"); do port_busy "$p" || return 0; sleep 1; done
    return 1
}

# container_off NAME: stop a container and keep it from coming back at boot (its restart policy is saved)
container_off() {
    local c=$1 pol
    [ -n "$c" ] || return 0
    [ -d "$SAVED" ] || run install -d -m 700 "$SAVED"
    if [ "$DRY_RUN" != 1 ]; then
        docker inspect "$c" >/dev/null 2>&1 || { warn "container $c not found"; return 0; }
        pol=$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$c" 2>/dev/null || echo always)
        [ -f "$SAVED/restart.$c" ] || printf '%s\n' "${pol:-always}" >"$SAVED/restart.$c"
    fi
    run docker update --restart=no "$c"
    run docker stop "$c"
}

# container_on NAME: start it again with its old restart policy
container_on() {
    local c=$1 pol=always
    [ -n "$c" ] || return 0
    [ -f "$SAVED/restart.$c" ] && pol=$(cat "$SAVED/restart.$c")
    [ "$pol" = no ] && pol=always
    run docker update --restart="$pol" "$c" || true
    run docker start "$c" || warn "container $c did not start"
    [ "$DRY_RUN" = 1 ] || rm -f "$SAVED/restart.$c"
}

# local MySQL apps that publish 3306 on the host: "server<TAB>container<TAB>used by" (live check, inventory fallback)
mysql_on_3306() {
    local s c ports used live
    while IFS=$'\t' read -r s c _ ports used; do
        live=""
        [ "$DRY_RUN" = 1 ] || live=$(docker port "$c" 3306/tcp 2>/dev/null || true)
        if grep -qE ':3306$' <<<"$live" || { [ -z "$live" ] && [[ ",$ports," == *,3306,* ]]; }; then
            printf '%s\t%s\t%s\n' "$s" "$c" "$used"
        fi
    done < <(mysql_rows)
}

cmd_cutover() {
    need_root; need_inventory
    [ -n "$(done_at import)" ] || [ "$DRY_RUN" = 1 ] || die "Run import first."
    [ -z "$(done_at cutover)" ] || die "The cutover was done at $(done_at cutover). To redo it: $0 rollback first."
    if [ "$MODE" = remote ]; then cutover_remote; return; fi

    systemctl is-active --quiet neximus-agent || [ "$DRY_RUN" = 1 ] || die "neximus-agent is not running"
    local or_c s c used conflict=()
    or_c=$(openresty_container)
    [ -n "$or_c" ] || die "No OpenResty app in the inventory: nothing holds 80/443 for 1Panel? Check $INV."
    while IFS=$'\t' read -r s c used; do
        [ -n "$s" ] || continue
        if [ -n "$used" ]; then
            die "The 1Panel MySQL app '$s' publishes port 3306 and apps use it ($used). In 1Panel change its port
     (App Store > Installed > $s > Parameters) to e.g. 13306, check the apps, run '$0 inventory', then the cutover."
        fi
        conflict+=("$c")
    done < <(mysql_on_3306)

    confirm "Switch web hosting from 1Panel to Cockpit now? Websites are down for a few minutes (app stacks keep running)." || die "Stopped."
    local t0 rc=0 u
    t0=$(date +%s)
    notify "Cutover 1Panel → Cockpit dimulai (website down beberapa menit)."
    info "Pre-downloading packages"
    run apt-get -y -o DPkg::Lock::Timeout=600 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 install --download-only nginx mariadb-server mariadb-client pure-ftpd >/dev/null
    run install -d -m 700 "$SAVED"
    if [ "$DRY_RUN" != 1 ]; then
        systemctl is-active --quiet mariadb 2>/dev/null && touch "$SAVED/mariadb.was-active" || true
        systemctl is-active --quiet pure-ftpd 2>/dev/null && touch "$SAVED/pure-ftpd.was-active" || true
    fi

    # from here on, any failure rolls back
    trap 'warn "cutover failed at line $LINENO"; cutover_failed' ERR
    info "Stopping 1Panel (its scheduler would run the cron jobs twice) and its OpenResty"
    [ "$DRY_RUN" = 1 ] || : >"$SAVED/units.stopped"
    for u in $(panel_units); do
        if unit_exists "$u.service" && systemctl is-active --quiet "$u"; then
            run systemctl stop "$u"
            [ "$DRY_RUN" = 1 ] || echo "$u" >>"$SAVED/units.stopped"
        fi
    done
    container_off "$or_c"                  # websites down from here
    wait_port_free 80 30 || { ss -ltnp "( sport = :80 )"; fail "port 80 is still in use"; }
    wait_port_free 443 30 || { ss -ltnp "( sport = :443 )"; fail "port 443 is still in use"; }

    sync_sites
    info "Final database dumps"
    dump_databases "$DUMPS"
    for c in "${conflict[@]}"; do
        info "1Panel MySQL container $c publishes 3306: stopping it for the host MariaDB"
        container_off "$c"
    done
    if [ "${#conflict[@]}" -gt 0 ]; then
        wait_port_free 3306 60 || { ss -ltnp "( sport = :3306 )"; fail "port 3306 is still in use"; }
    fi
    if [ -d /etc/pure-ftpd ] && [ ! -f "$SAVED/etc-pure-ftpd.tar" ]; then
        run tar -C /etc -cf "$SAVED/etc-pure-ftpd.tar" pure-ftpd
    fi

    info "Installing the distro nginx, MariaDB, Pure-FTPd"
    run systemctl unmask nginx mariadb pure-ftpd || true
    local dry=()
    [ "$DRY_RUN" = 1 ] && dry=(--dry-run)
    run "$HERE/install.sh" --only-conflicting --yes "${dry[@]}"
    if [ ! -d /var/lib/mysql/mysql ]; then
        run mariadb-install-db --user=mysql --datadir=/var/lib/mysql --auth-root-authentication-method=socket --skip-test-db
    fi
    run systemctl enable --now mariadb
    [ "$DRY_RUN" = 1 ] || mariadb -e 'SELECT 1' >/dev/null || fail "the host MariaDB does not answer"
    restore_databases "$DUMPS"

    info "Writing nginx and PHP-FPM files for every site, cron jobs"
    run /usr/local/bin/neximus-agent bootstrap
    run_import "$STATE/import-apply-report.json" 0
    local v
    for v in /etc/php/*/fpm; do
        [ -d "$v" ] || continue
        v=${v#/etc/php/}; v=${v%/fpm}
        unit_exists "php$v-fpm.service" && { run systemctl restart "php$v-fpm" || true; }
    done
    run "$HERE/install.sh" --finish --yes "${dry[@]}"
    trap - ERR

    info "Checking every domain"
    if [ "$DRY_RUN" != 1 ]; then
        health 127.0.0.1 "$STATE/after.tsv"
        health_compare "$STATE/baseline.tsv" "$STATE/after.tsv" || rc=1
    fi
    if [ "$rc" != 0 ]; then
        if [ "$AUTO_ROLLBACK" = 1 ]; then
            warn "Some domains got worse: rolling back."
            rollback_inner
            notify "Cutover 1Panel GAGAL: ada domain yang memburuk, sudah rollback. Lihat $COCKPIT_LOG."
            die "Rolled back to 1Panel. Fix the problem (see $COCKPIT_LOG) and run the cutover again."
        fi
        warn "Some domains got worse (--no-auto-rollback): check them, or run: $0 rollback"
    fi
    run systemctl restart neximus-panel
    [ "$DRY_RUN" = 1 ] || { shred -u "$IMPORT_SECRETS" 2>/dev/null || rm -f "$IMPORT_SECRETS"; }
    mark cutover
    [ -s "$STATE/db-host-check.txt" ] && warn "Database hosts to check by hand: $STATE/db-host-check.txt"
    notify "Cutover 1Panel selesai dalam $(( $(date +%s) - t0 )) detik. Semua website kini dilayani Cockpit."
    ok "Cutover done in $(( $(date +%s) - t0 )) s. Panel: https://<server>:$PANEL_PORT/"
    echo "Next: $0 certs, and once everything is fine for a few days: $0 remove-1panel"
}

cutover_failed() {
    trap - ERR
    if [ "$AUTO_ROLLBACK" = 1 ]; then
        rollback_inner
        notify "Cutover 1Panel GAGAL dan sudah rollback. Lihat $COCKPIT_LOG."
        die "Cutover failed and was rolled back. See $COCKPIT_LOG."
    fi
    notify "Cutover 1Panel GAGAL (tanpa rollback otomatis). Jalankan rollback secara manual."
    die "Cutover failed (no automatic rollback). Run: $0 rollback"
}

rollback_inner() {
    set +e
    info "Rollback: stopping the host nginx"
    unit_exists nginx.service && { run systemctl stop nginx; run systemctl disable nginx; }
    wait_port_free 80 30 || warn "80 still busy after stopping nginx"
    local f c u
    # MySQL containers that gave 3306 to the host MariaDB
    for f in "$SAVED"/restart.*; do
        [ -e "$f" ] || continue
        c=${f##*/restart.}
        [ "$c" = "$(openresty_container)" ] && continue
        if [ ! -f "$SAVED/mariadb.was-active" ] && unit_exists mariadb.service; then
            run systemctl stop mariadb; run systemctl disable mariadb
            wait_port_free 3306 60 || warn "3306 still busy after stopping MariaDB"
        fi
        info "starting the 1Panel MySQL container $c again"
        container_on "$c"
    done
    if [ -f "$SAVED/etc-pure-ftpd.tar" ]; then
        info "Pure-FTPd settings of 1Panel back"
        run tar -C /etc -xf "$SAVED/etc-pure-ftpd.tar"
        if [ -f "$SAVED/pure-ftpd.was-active" ]; then run systemctl restart pure-ftpd; else run systemctl stop pure-ftpd; fi
    fi
    info "Starting OpenResty and 1Panel again"
    container_on "$(openresty_container)"
    if [ -f "$SAVED/units.stopped" ]; then
        while read -r u; do [ -n "$u" ] && run systemctl start "$u"; done <"$SAVED/units.stopped"
        [ "$DRY_RUN" = 1 ] || rm -f "$SAVED/units.stopped"
    fi
    [ "$DRY_RUN" = 1 ] || rm -f "$STATE/cutover.done"
    warn "Cron jobs imported into Cockpit stay in the crontab of $TENANT_USER: disable them in Cockpit while 1Panel runs them."
    if [ -f "$STATE/baseline.tsv" ] && [ "$DRY_RUN" != 1 ]; then
        health 127.0.0.1 "$STATE/rollback.tsv"
        health_compare "$STATE/baseline.tsv" "$STATE/rollback.tsv" || warn "Some domains still differ from before the migration."
    fi
    [ "$DRY_RUN" = 1 ] || date '+%F %T' >"$STATE/rollback.done"
    set -e
}

cmd_rollback() {
    need_root; need_inventory
    if [ "$MODE" = remote ]; then
        start_old_stacks
        info "Remote mode: 1Panel on $FROM was not changed (apart from stacks stopped by --stop-stacks, started again). Point DNS back at it."
        [ "$DRY_RUN" = 1 ] || rm -f "$STATE/cutover.done"
        return 0
    fi
    confirm "Put OpenResty and 1Panel back? Data written to the host MariaDB since the cutover is NOT copied back." || die "Stopped."
    rollback_inner
    notify "Rollback manual selesai: 1Panel melayani website lagi."
    ok "1Panel's OpenResty is serving again."
}

# ------------------------------------------------------------------ after the cutover

cmd_dns() {
    need_inventory
    ok "1Panel has no DNS server: nothing to copy to Cloudflare."
    local ips
    ips=$(json_inv '" ".join(d["source"].get("ips", []))')
    if [ "$MODE" = remote ]; then
        local new="<this server's IP>"
        [ "$DRY_RUN" = 1 ] || new=$(new_server_ip)
        echo "At your DNS provider, change the A/AAAA records that point at the old server (${ips:-its IP}) to $new."
    else
        echo "In-place: the server's IP did not change, DNS stays as it is."
    fi
}

cmd_remove_1panel() {
    need_root; need_inventory
    [ "$MODE" = remote ] && die "remove-1panel runs on the 1Panel server itself (in-place). With --from, switch the old server off yourself once DNS points here."
    [ -n "$(done_at cutover)" ] || [ "$DRY_RUN" = 1 ] || die "Run the cutover first."
    local data stamp backup u c s pc used
    data=$(json_inv 'd["source"]["data_dir"]')
    confirm "Stop and disable 1Panel, its OpenResty and PHP containers (and MySQL containers no app uses)? $data is kept." || die "Stopped."
    stamp=$(date +%Y%m%d-%H%M%S)
    backup=/var/backups/1panel-$stamp
    run install -d -m 700 "$backup"
    info "Backing up 1Panel's database and service files to $backup"
    run tar --zstd -C "$data" -cf "$backup/db.tar.zst" db
    for f in /usr/local/bin/1pctl /etc/systemd/system/1panel.service /etc/systemd/system/1panel-core.service \
             /etc/systemd/system/1panel-agent.service; do
        if [ -e "$f" ]; then run cp -a "$f" "$backup/"; fi
    done

    info "1Panel services"
    for u in $(panel_units); do
        unit_exists "$u.service" && { run systemctl disable --now "$u" || true; }
    done
    info "OpenResty and PHP containers (Cockpit's nginx and PHP-FPM serve the sites)"
    container_off "$(openresty_container)"
    while read -r pc; do
        [ -n "$pc" ] && container_off "$pc"
    done < <(json_inv '"\n".join(p["container"] for p in d.get("php_containers", []))')
    while IFS=$'\t' read -r s c _ _ used; do
        [ -n "$s" ] || continue
        if [ -n "$used" ]; then
            info "MySQL container $c is kept: the app stacks $used use it"
        elif confirm "Stop the 1Panel MySQL container $c (its databases were restored into the host MariaDB)?"; then
            container_off "$c"
        fi
    done < <(mysql_rows)
    mark remove-1panel
    ok "1Panel is off. Backups in $backup."
    cat <<EOF
Kept on disk (delete by hand only when you are sure):
  $data/apps/openresty      OpenResty config and the old site folders (www/ in v1)
  $data/www                 v2 site folders (the copies Cockpit serves are in $SITES_DIR)
  $data/runtime/php         1Panel PHP runtimes
  $data/apps/mysql, mariadb MySQL data of 1Panel (dumps in $DUMPS)
  /usr/local/bin/1panel*, /usr/local/bin/1pctl, the unit files listed above, docker images of 1panel/*
NEVER delete $data/apps while Cockpit stacks still live there, and do not run '1pctl uninstall':
in v1 it deletes $data, including the data of every app.
EOF
}

cmd_status_1panel() {
    cmd_status
    [ -f "$STATE/after.tsv" ] && [ -f "$STATE/baseline.tsv" ] && { echo; echo "Last domain check:"; health_compare "$STATE/baseline.tsv" "$STATE/after.tsv" || true; }
    return 0
}

case "$CMD" in
    inventory) cmd_inventory ;;
    plan) cmd_plan_1panel ;;
    prepare) cmd_prepare ;;
    import) cmd_import ;;
    final-sync) cmd_final_sync ;;
    cutover) cmd_cutover ;;
    rollback) cmd_rollback ;;
    certs) cmd_certs ;;
    dns-to-cloudflare) cmd_dns ;;
    remove-1panel) cmd_remove_1panel ;;
    status) cmd_status_1panel ;;
    *) die "Unknown command $CMD (see --help)" ;;
esac
