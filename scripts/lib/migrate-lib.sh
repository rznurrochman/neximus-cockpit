# Shared steps of the migrate-1panel.sh / migrate-cpanel.sh / migrate-plesk.sh scripts (sourced, not run).
#
# The caller sets, before `migrate_init`:
#   HERE           scripts/ folder
#   STATE          state folder (inventory, dumps, certificates, reports)
#   OWNER          Cockpit user that owns everything imported
#   MODE           in-place | remote
#   FROM           user@host of the old server (remote)
#   SOURCE_LABEL   1panel | cpanel | plesk (the `source` of imported rows)
#   PANEL_NAME     human name for messages
#   SCRIPT         the calling script (for "next step" hints)
# and may set API (default http://127.0.0.1:7800), PANEL_PORT, CF_TOKEN_FILE, CF_CONFIG_ID, API_TOKEN_FILE.
#
# The NEW server may be any supported family (docs/PLATFORMS.md): Debian/Ubuntu, the RHEL family or Arch. What differs
# (web group, package manager, firewall, MariaDB client and socket, SELinux) comes from the platform table, loaded by
# migrate_init (migrate_platform). migrate-aapanel.sh sources this file too, for the platform helpers only.
# shellcheck shell=bash disable=SC2034

API=${API:-http://127.0.0.1:7800}
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=30)

# ------------------------------------------------------------------ platform of this (the new) server

# migrate_platform: the COCKPIT_* variables of this server (`neximus-agent platform --format sh` of the release or
# the installed agent; without one, /etc/os-release: platform_load in common.sh). Never refuses (FORCE_OS): install.sh
# does that. COCKPIT_FAMILY already in the environment = a platform given by the caller (tests): used as it is.
migrate_platform() {
    [ "${MIGRATE_PLATFORM_LOADED:-0}" = 1 ] && return 0
    if [ -z "${COCKPIT_FAMILY:-}" ]; then
        FORCE_OS=1 platform_load "${HERE:-.}/../bin/neximus-agent"
    fi
    MIGRATE_PLATFORM_LOADED=1
    if [ "${COCKPIT_SELINUX_APPLICABLE:-0}" = 1 ] && ! declare -F selinux_relabel >/dev/null && [ -f "${HERE:-.}/lib/selinux.sh" ]; then
        # shellcheck source=selinux.sh
        . "$HERE/lib/selinux.sh"
    fi
    return 0
}

# migrate_web_group: group of the site folders = nginx's worker user (www-data / nginx / http). The installed panel's
# setting wins (cockpit.env, written by install.sh), else the platform's.
migrate_web_group() {
    local g=""
    [ -r /etc/neximus/cockpit.env ] && g=$(sed -n 's/^COCKPIT_WEB_USER=//p' /etc/neximus/cockpit.env | tail -n1 | tr -d "\"' ")
    [ -n "$g" ] || g=${COCKPIT_WEB_GROUP:-${COCKPIT_WEB_USER:-www-data}}
    [[ "$g" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || g=www-data
    printf '%s\n' "$g"
}

# migrate_relabel PATH...: SELinux labels of files copied into a labeled tree (restorecon -RF; RHEL family only,
# nothing elsewhere). rsync/install -d give new files the label of their parent, not the one their path should have.
migrate_relabel() {
    [ "${COCKPIT_SELINUX_APPLICABLE:-0}" = 1 ] || return 0
    if [ "$DRY_RUN" = 1 ]; then
        info "(dry-run) SELinux: would relabel (restorecon -R -F) $*"
        return 0
    fi
    if declare -F selinux_relabel >/dev/null; then
        selinux_relabel "$@" || warn "SELinux relabel of $* failed: run restorecon -RF $*"
        return 0
    fi
    have restorecon || return 0
    local p todo=()
    for p in "$@"; do [ -e "$p" ] && todo+=("$p"); done
    [ ${#todo[@]} -eq 0 ] || run restorecon -R -F "${todo[@]}" || warn "restorecon -RF ${todo[*]} failed"
}

# migrate_tools: commands needed before Cockpit (and its base packages) is installed: python3, rsync, zstd, tar, ssh,
# curl. RHEL/Arch: missing ones are installed with the family's package manager (lib/pkg.sh). Debian/Ubuntu: nothing
# is done here (as before the port).
migrate_tools() {
    [ "${COCKPIT_FAMILY:-debian}" != debian ] || return 0
    local t pk missing=()
    for t in python3 rsync zstd tar ssh curl; do
        have "$t" && continue
        case "$t:$COCKPIT_FAMILY" in
            python3:arch) pk=python ;;
            ssh:rhel) pk=openssh-clients ;;
            ssh:arch) pk=openssh ;;
            *) pk=$t ;;
        esac
        missing+=("$pk")
    done
    [ ${#missing[@]} -gt 0 ] || return 0
    if ! declare -F pkg_install >/dev/null; then
        # shellcheck source=pkg.sh
        . "$HERE/lib/pkg.sh"
    fi
    info "Installing what the migration needs: ${missing[*]}"
    pkg_install "${missing[@]}" || die "could not install ${missing[*]}"
}

# migrate_php_versions "8.3 8.1 7.4": the versions install.sh can install on this family (one per line on stdout,
# warnings on stderr). Debian: unchanged. RHEL: only the ones the platform offers (Remi). Arch: two slots, `current`
# (php) and `legacy` (php-legacy): a version that is neither goes to the closest slot, and its sites must be switched
# to that version in Cockpit after the import.
migrate_php_versions() {
    local want=$1 v slots=() keys cur="" leg="" slot
    case "${COCKPIT_FAMILY:-debian}" in
        rhel)
            keys=" ${COCKPIT_PHP_KEYS:-} "
            for v in $want; do
                if [ -z "${COCKPIT_PHP_KEYS:-}" ] || [[ "$keys" == *" ${v/./} "* ]]; then
                    slots+=("$v")
                else
                    warn "PHP $v is not offered on ${COCKPIT_OS_PRETTY:-this system}: its sites are imported with PHP $v, switch them to an installed version in Cockpit" >&2
                fi
            done ;;
        arch)
            if have pacman; then
                cur=$(pacman -Si php 2>/dev/null | awk -F': ' '/^Version/ {split($2, v, "."); print v[1] "." v[2]; exit}')
                leg=$(pacman -Si php-legacy 2>/dev/null | awk -F': ' '/^Version/ {split($2, v, "."); print v[1] "." v[2]; exit}')
            fi
            slots=(current)
            for v in $want; do
                if [ "$v" = "$cur" ]; then
                    slot=current
                elif [ "$v" = "$leg" ]; then
                    slot=legacy
                else
                    # older than the current php (or unknown): php-legacy is the closer one
                    slot=legacy
                    if [ -n "$cur" ] && [ "$(printf '%s\n%s\n' "$v" "$cur" | sort -V | tail -n1)" = "$v" ]; then slot=current; fi
                    warn "PHP $v is not in Arch's repositories: installing $([ "$slot" = current ] && echo "php ${cur:-(current)}" || echo "php-legacy ${leg:-(legacy)}") instead; switch the sites on PHP $v to it in Cockpit after the import" >&2
                fi
                [[ " ${slots[*]} " == *" $slot "* ]] || slots+=("$slot")
            done ;;
        *) printf '%s\n' "$want"; return 0 ;;
    esac
    [ ${#slots[@]} -eq 0 ] || printf '%s\n' "${slots[*]}"
}

# migrate_open_port PORT: TCP port opened in this server's active firewall (ufw, or firewalld: permanent + runtime,
# never --reload, which would drop Fail2ban's bans)
migrate_open_port() {
    local p=$1
    case "${COCKPIT_FIREWALL:-ufw}" in
        firewalld)
            if [ "$DRY_RUN" = 1 ] || { have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; }; then
                run firewall-cmd --permanent --add-port="$p/tcp"
                run firewall-cmd --add-port="$p/tcp"
            fi ;;
        *)
            if have ufw && grep -q '^Status: active' < <(ufw status 2>/dev/null); then
                run ufw allow "$p/tcp"
            fi ;;
    esac
}

# MDB: this server's MariaDB client as root over the unix socket. RHEL/Arch: `mariadb`, or `mysql` where only that
# name exists (old MariaDB), with the platform's socket when it is there. Debian: `mariadb`, as before the port.
mdb_init() {
    MDB=(mariadb)
    [ "${COCKPIT_FAMILY:-debian}" != debian ] || return 0
    have mariadb || ! have mysql || MDB=(mysql)
    if [ -n "${COCKPIT_MARIADB_SOCKET:-}" ] && [ -S "$COCKPIT_MARIADB_SOCKET" ]; then MDB+=(--socket="$COCKPIT_MARIADB_SOCKET"); fi
    return 0
}
MDB=(mariadb)

# refuse_in_place_off_debian WHAT: an in-place migration (install.sh --defer-conflicting / --only-conflicting) runs on
# Debian/Ubuntu only
refuse_in_place_off_debian() {
    [ "${COCKPIT_FAMILY:-debian}" = debian ] && return 0
    die "$1 in-place migration runs on Debian/Ubuntu only; this server is ${COCKPIT_OS_PRETTY:-$COCKPIT_FAMILY} ($COCKPIT_FAMILY family).
     Install a NEW server (Debian/Ubuntu, Rocky/Alma/RHEL 8-10, CentOS Stream 9/10 or Arch) and run there:
     $(basename "${SCRIPT:-$0}") --from root@<this server> inventory"
}

# ------------------------------------------------------------------ steps

migrate_init() {
    [[ "$OWNER" =~ ^[a-z][a-z0-9_]{2,30}$ ]] || die "Bad --owner $OWNER"
    [ "$MODE" = remote ] && [ -z "$FROM" ] && die "--from needs USER@HOST"
    migrate_platform
    INV=$STATE/inventory.json
    SECRETS=$STATE/secrets.json
    IMPORT_SECRETS=$STATE/import-secrets.json
    CERTS=$STATE/certs
    DUMPS=$STATE/db
    MAILPW=$STATE/mail-passwords.txt
    TENANT_USER="cp-$OWNER"
    SITES_DIR="/var/www/users/$OWNER/sites"
    export DRY_RUN ASSUME_YES COCKPIT_LOG
}

need_inventory() {
    [ -f "$INV" ] || die "Run the inventory first: $SCRIPT inventory"
    inventory_guard "$INV" "${SECRETS:-}" || die "$INV holds values this server refuses to use (see above): run the inventory again"
}
mark() { [ "$DRY_RUN" = 1 ] || date '+%F %T' >"$STATE/$1.done"; }
done_at() { [ -f "$STATE/$1.done" ] && cat "$STATE/$1.done"; }
py() { python3 - "$INV" "$@"; }

# src 'shell command': run on the old server (over SSH when remote). It reads stdin (ssh does): inside a
# `while read` loop call it with </dev/null, or it swallows the loop's input.
src() {
    if [ "$MODE" = remote ]; then "${SSH[@]}" "$FROM" "$1"; else bash -c "$1"; fi
}

# copy_from SRC_PATH DEST_PATH [rsync options...]: a folder of the old server into this one (trailing slashes added)
copy_from() {
    local s=$1 d=$2
    shift 2
    if [ "$MODE" = remote ]; then
        run rsync -a --delete "$@" -e "${SSH[*]}" "$FROM:$s/" "$d/"
    else
        run rsync -a --delete "$@" "$s/" "$d/"
    fi
}

# fetch_file SRC_PATH DEST_FILE: one file of the old server (mode 600)
fetch_file() {
    [ "$DRY_RUN" = 1 ] && { info "(dry-run) would fetch $1"; return 0; }
    ( umask 077; src "cat $(printf '%q' "$1")" >"$2" ) || { rm -f "$2"; return 1; }
}

new_server_ip() {
    [ "$DRY_RUN" = 1 ] && { echo 203.0.113.1; return 0; }   # no internet lookup in a dry run
    # primary_ip (common.sh): `hostname -I`, or the default route's source where hostname has no -I (Arch)
    curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null || primary_ip 2>/dev/null || true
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
    local envs=()
    [ -f /etc/neximus/cockpit.env ] && mapfile -t envs < <(grep -E '^[A-Z_]+=' /etc/neximus/cockpit.env)
    runuser -u neximus -- env "${envs[@]}" "$@"
}

notify() {
    [ "$DRY_RUN" = 1 ] && { info "(dry-run) would notify: $1"; return 0; }
    [ -x /usr/local/bin/neximus ] || return 0
    # timeout runs a program, not a shell function: the neximus user's environment is passed explicitly
    local envs=()
    [ -f /etc/neximus/cockpit.env ] && mapfile -t envs < <(grep -E '^[A-Z_]+=' /etc/neximus/cockpit.env)
    timeout 30 runuser -u neximus -- env "${envs[@]}" /usr/local/bin/neximus notify --event migration "[$(hostname)] $1" >/dev/null 2>&1 || true
}

# ------------------------------------------------------------------ untrusted inventory (docs/SECURITY.md)

# The inventory comes from the OLD server (1Panel/Plesk collectors run there, cPanel archives are files from anywhere):
# every value that ends up in a path, a file name or SQL on this server is checked here, on this server, before any
# step uses it (save_inventory and need_inventory). Refused = nothing is copied; the message names the field.
# MIGRATE_STACK_ROOT (1Panel remote): stack folders must lie below it.
inventory_guard() {
    python3 - "$1" "${2:-}" "${MIGRATE_STACK_ROOT:-}" <<'EOF'
import json, os, re, sys
inv = json.load(open(sys.argv[1]))
sec = json.load(open(sys.argv[2])) if sys.argv[2] and os.path.isfile(sys.argv[2]) else {}
stack_root = sys.argv[3].rstrip("/")
CTRL = re.compile(r"[\x00-\x1f\x7f]")
SLUG = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?$")
NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_-]|\.(?![.]|$)){0,99}$")
LOCAL = re.compile(r"^[a-z0-9_%+-]+(?:\.[a-z0-9_%+-]+)*$")
LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
DOMAIN = re.compile(r"^(?:\*\.)?%s(?:\.%s)+$" % (LABEL, LABEL))
DB = re.compile(r"^[A-Za-z0-9_$-]{1,64}$")
DBUSER = re.compile(r"^[A-Za-z0-9_.@$-]{1,80}$")
DBHOST = re.compile(r"^[A-Za-z0-9_.:%-]{1,255}$")
CTR = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
UNIT = re.compile(r"^[A-Za-z0-9@_.:-]{1,200}$")
bad = []
def need(ok, what, v):
    if not ok:
        bad.append("%s: %r" % (what, v))
def text(v):
    return isinstance(v, str) and not CTRL.search(v)
def abspath(v, what):
    ok = text(v) and v.startswith("/") and v.strip("/") != "" and not any(p in ("..", ".") for p in v.split("/"))
    need(ok, what, v)
    return ok
def below(v, root, what):
    if abspath(v, what):
        need(v.rstrip("/").startswith(root + "/"), what + " (must lie below %s)" % root, v)
def relpath(v, what):
    need(text(v) and v != "" and not v.startswith("/") and not any(p in ("..", ".", "") for p in v.rstrip("/").split("/")), what, v)
def opt(v):
    return v not in (None, "")
for s in inv.get("sites") or []:
    tag = "site %s" % s.get("slug")
    need(isinstance(s.get("slug"), str) and SLUG.match(s["slug"]), "site slug", s.get("slug"))
    for k in ("base_dir", "copy_src", "container_root", "root"):
        if opt(s.get(k)):
            abspath(s[k], "%s: %s" % (tag, k))
    for e in s.get("copy_exclude") or []:
        relpath(e, "%s: copy_exclude" % tag)
    for h in s.get("db_hosts") or []:
        need(text(h) and DBHOST.match(h), "%s: database host" % tag, h)
for c in inv.get("certs") or []:
    for k in ("name", "slug"):
        if k in c:
            need(isinstance(c[k], str) and NAME.match(c[k]), "certificate %s" % k, c[k])
for n in (sec.get("certs") or {}):
    need(NAME.match(n), "certificate name (secrets)", n)
mail = inv.get("mail") or {}
for b in mail.get("mailboxes") or []:
    a = b.get("address")
    loc, _, dom = (a or "").lower().rpartition("@")
    need(text(a) and LOCAL.match(loc) and DOMAIN.match(dom) and not dom.startswith("*."), "mailbox address", a)
    if opt(b.get("source_maildir")):
        abspath(b["source_maildir"], "mailbox %s: source_maildir" % a)
for d in mail.get("domains") or []:
    need(text(d.get("domain")) and DOMAIN.match(d["domain"].lower()), "mail domain", d.get("domain"))
for d in inv.get("databases") or []:
    need(text(d.get("name")) and DB.match(d["name"]), "database name", d.get("name"))
    for u in (d.get("users") or []) + ([d["username"]] if d.get("username") else []):
        need(text(u) and DBUSER.match(u), "database %s: user" % d.get("name"), u)
    for g in d.get("grants") or []:
        need(text(g.get("user")) and DBUSER.match(g["user"]), "database %s: grant user" % d.get("name"), g.get("user"))
        if opt(g.get("host")):
            need(text(g["host"]) and DBHOST.match(g["host"]), "database %s: grant host" % d.get("name"), g["host"])
    if opt(d.get("server")):
        need(text(d["server"]) and CTR.match(d["server"]), "database %s: server" % d.get("name"), d["server"])
for m in inv.get("mysql_servers") or []:
    need(text(m.get("name")) and CTR.match(m["name"]), "MySQL server name", m.get("name"))
    if opt(m.get("container")):
        need(text(m["container"]) and CTR.match(m["container"]), "MySQL server container", m["container"])
for s in inv.get("stacks") or []:
    tag = "stack %s" % s.get("name")
    need(text(s.get("name")) and CTR.match(s["name"]), "stack name", s.get("name"))
    abspath(s.get("source_dir"), tag + ": source_dir")
    if stack_root:
        below(s.get("dir"), stack_root, tag + ": dir")
    else:
        abspath(s.get("dir"), tag + ": dir")
    f = s.get("compose_file")
    if abspath(f, tag + ": compose_file"):
        need(os.path.dirname(f) == (s.get("dir") or "").rstrip("/"), tag + ": compose_file outside its folder", f)
o = inv.get("openresty") or {}
if opt(o.get("container")):
    need(text(o["container"]) and CTR.match(o["container"]), "OpenResty container", o["container"])
for u in (inv.get("source") or {}).get("services") or []:
    need(text(u.get("unit")) and UNIT.match(u["unit"]), "service unit", u.get("unit"))
for z, f in ((inv.get("dns") or {}).get("zone_files") or {}).items():
    # the zone files are written on this server (by the cPanel/Plesk readers), only their names come from the old one
    need(text(z) and DOMAIN.match(z.lower().rstrip(".")), "DNS zone", z)
    abspath(f, "DNS zone file of %s" % z)
for x in bad[:30]:
    sys.stderr.write("  refused: %s\n" % x)
if bad:
    sys.stderr.write("inventory refused: %d unsafe value(s)%s\n" % (len(bad), " (first 30 shown)" if len(bad) > 30 else ""))
    sys.exit(1)
EOF
}

# path_inside ROOT PATH: PATH lies strictly below ROOT, without "." or ".." parts and without a symbolic link from
# ROOT down to it (parts that do not exist yet are fine). For paths built from inventory values before root writes.
path_inside() {
    local root=${1%/} p=${2%/} lr rr lp rp
    case "$p/" in */../*|*/./*|*//*) return 1 ;; esac
    [[ "$p" == "$root"/?* ]] || return 1
    lr=$(realpath -m -s -- "$root") && rr=$(realpath -m -- "$root") && lp=$(realpath -m -s -- "$p") && rp=$(realpath -m -- "$p") || return 1
    [ "$lp" = "$lr${p#"$root"}" ] && [ "$rp" = "$rr${p#"$root"}" ]
}

# valid_mailbox ADDRESS: local part and domain safe as /www/vmail/<domain>/<local> (no "." / ".." / leading or
# trailing dots, no "/")
valid_mailbox() {
    local a=${1,,}
    [[ "$a" =~ ^[a-z0-9_%+-]+(\.[a-z0-9_%+-]+)*@[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+$ ]]
}

valid_slug() { [[ "$1" =~ ^[a-z0-9]([a-z0-9-]{0,48}[a-z0-9])?$ ]]; }
valid_cert_name() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$ && "$1" != *..* && "$1" != *. ]]; }

# save_inventory RAW_JSON: {"inventory": ..., "secrets": ...} → inventory.json (readable by the panel user) + secrets.json (root)
save_inventory() {
    python3 - "$1" "$INV" "$SECRETS" <<'EOF'
import json, os, sys
d = json.load(open(sys.argv[1]))
old = os.umask(0o077)
json.dump(d["inventory"], open(sys.argv[2], "w"), indent=1)
json.dump(d["secrets"], open(sys.argv[3], "w"), indent=1)
os.umask(old)
EOF
    shred -u "$1" 2>/dev/null || rm -f "$1"
    chmod 600 "$SECRETS"
    if ! inventory_guard "$INV" "$SECRETS"; then
        shred -u "$SECRETS" 2>/dev/null || rm -f "$SECRETS"
        rm -f "$INV"
        die "The inventory of the old server holds values that are unsafe here (see above): nothing was saved"
    fi
    chmod 640 "$INV"
    getent group neximus >/dev/null && chgrp neximus "$INV" && chmod 750 "$STATE" && chgrp neximus "$STATE"
    ok "inventory: $INV  (secrets apart in $SECRETS, root only)"
}

cmd_plan() {
    need_inventory
    python3 "$HERE/lib/plan.py" "$INV" "$OWNER"
}

# ------------------------------------------------------------------ health (same as migrate-aapanel.sh)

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

# ------------------------------------------------------------------ install Cockpit (+ mail server when needed)

inventory_has_mail() { py <<'EOF'
import json, sys
m = json.load(open(sys.argv[1])).get("mail", {})
print("yes" if m.get("mailboxes") or m.get("aliases") else "no")
EOF
}

# install_cockpit [extra install.sh options...] (--php LIST is fitted to this family: migrate_php_versions)
install_cockpit() {
    local args=(--admin-user "$OWNER" --panel-port "${PANEL_PORT:-7843}") passed=() php
    while [ $# -gt 0 ]; do
        if [ "$1" = --php ] && [ $# -ge 2 ]; then
            php=$(migrate_php_versions "$2")
            [ -z "$php" ] || passed+=(--php "$php")
            shift 2
            continue
        fi
        passed+=("$1")
        shift
    done
    [ "$ASSUME_YES" = 1 ] && args+=(--yes)
    [ "$DRY_RUN" = 1 ] && args+=(--dry-run)
    if [ "$(inventory_has_mail)" = yes ]; then
        if [ -f /www/vmail/postfixadmin.db ]; then
            info "A mail server is already here (/www/vmail): mailboxes are added to it"
        else
            args+=(--with-mail)
        fi
    fi
    run "$HERE/install.sh" "${args[@]}" "${passed[@]}"
    info "Linux user of $OWNER"
    run /usr/local/bin/neximus-agent op "{\"op\":\"tenant_create\",\"username\":\"$OWNER\"}" || warn "tenant_create answered an error (it may exist already)"
    id "$TENANT_USER" >/dev/null 2>&1 || [ "$DRY_RUN" = 1 ] || die "Linux user $TENANT_USER missing"
    [ -d "$SITES_DIR" ] || run install -d -m 2750 -o "$TENANT_USER" -g "$(migrate_web_group)" "$SITES_DIR"
}

# ------------------------------------------------------------------ site files

# site_rows: slug<TAB>kind<TAB>source folder (sites that have files to copy)
site_rows() { py <<'EOF'
import json, sys
for s in json.load(open(sys.argv[1]))["sites"]:
    if s["kind"] != "proxy" and s.get("base_dir"):
        print("%s\t%s\t%s" % (s["slug"], s["kind"], s["base_dir"]))
EOF
}

# copy_sites [rsync excludes...]: every site folder of the old server into /var/www/users/<owner>/sites/<slug>
copy_sites() {
    local slug kind base dest wg
    wg=$(migrate_web_group)
    while IFS=$'\t' read -r slug kind base; do
        dest="$SITES_DIR/$slug"
        valid_slug "$slug" && path_inside "$SITES_DIR" "$dest" || { warn "site $slug: unsafe name or folder, not copied"; continue; }
        info "$base -> $dest"
        copy_from "$base" "$dest" "$@"
        run chown -R "$TENANT_USER:$wg" "$dest"
        run chmod 2750 "$dest"
    done < <(site_rows)
    migrate_relabel "$SITES_DIR"
}

# rewrite_paths OLD NEW: absolute paths in config files of one site (originals kept in $STATE/rewritten)
rewrite_paths() {
    local base=$1 dest=$2 f
    [ "$base" = "$dest" ] && return 0
    [ "$DRY_RUN" = 1 ] && { info "(dry-run) would rewrite $base -> $dest in config files"; return 0; }
    while IFS= read -r -d '' f; do
        grep -qF "$base/" "$f" 2>/dev/null || grep -qF "$base'" "$f" 2>/dev/null || grep -qF "$base\"" "$f" 2>/dev/null || continue
        info "path in $(basename "$f"): $base -> $dest"
        install -d -m 700 "$STATE/rewritten"
        # keep the very first original (a re-run must not overwrite it with an already rewritten copy)
        cp -pn "$f" "$STATE/rewritten/$(printf '%s' "$f" | tr '/' '_')"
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

rewrite_all_paths() {
    local slug kind base
    while IFS=$'\t' read -r slug kind base; do
        rewrite_paths "$base" "$SITES_DIR/$slug"
    done < <(site_rows)
}

# ------------------------------------------------------------------ certificates (PEM pairs → $CERTS/<name>/)

# store_cert NAME FULLCHAIN_FILE KEY_FILE
store_cert() {
    valid_cert_name "$1" && path_inside "$CERTS" "$CERTS/$1" || { warn "certificate name $1 refused (unsafe): not stored"; return 0; }
    [ "$DRY_RUN" = 1 ] && return 0
    install -d -m 700 "$CERTS/$1"
    install -m 600 "$2" "$CERTS/$1/fullchain.pem"
    install -m 600 "$3" "$CERTS/$1/privkey.pem"
    chown -R neximus:neximus "$CERTS" 2>/dev/null || true
    migrate_relabel "$CERTS/$1"
}

# ------------------------------------------------------------------ databases

# Dumps and users.sql come from the old server: they are restored as MariaDB root, so nothing reaches MariaDB
# unchecked (docs/SECURITY.md). Every tool converts its dumps with `inventory_cpanel.py convert-dump` (statement
# scanner: no client commands, users, grants, files, plugins, CALL or other databases; DEFINER rewritten to the
# database's own user), users.sql is built on this server from parsed fields and checked again line by line, and
# databases or users that exist here already (and did not come from this migration) stop the restore before it starts.

# client_sandbox: yes when this server's MariaDB client knows the "sandbox mode" line (no client commands while
# restoring): client 10.5.25 / 10.6.18 / 10.11.8 / 11.0.6 / 11.1.5 / 11.2.4 / 11.4.2 or later; older clients stop with
# "Unknown command '\-'". The version banner is "mariadb  Ver 15.1 Distrib 10.11.8-MariaDB" (10.x) or
# "mariadb from 11.4.2-MariaDB, client 15.2" (11.x and later). Without it the scanner is the only guard.
client_sandbox() {
    local v
    mdb_init
    have "${MDB[0]}" || { echo yes; return 0; }
    v=$("${MDB[0]}" --version 2>/dev/null | sed -n 's/.*\(Distrib\|from\) \([0-9][0-9.]*\)-MariaDB.*/\2/p')
    python3 - "$v" <<'EOF'
import sys
v = tuple(int(x) for x in sys.argv[1].split(".") if x.isdigit()) if sys.argv[1] else ()
need = {(10, 5): 25, (10, 6): 18, (10, 11): 8, (11, 0): 6, (11, 1): 5, (11, 2): 4, (11, 4): 2}
ok = len(v) >= 3 and (v[:2] > (11, 4) or (v[:2] in need and v[2] >= need[v[:2]]))
print("yes" if ok else "no")
EOF
}

# migration_db_names: the databases of this migration (inventory), one per line
migration_db_names() { py <<'EOF'
import json, sys
for d in json.load(open(sys.argv[1])).get("databases") or []:
    if d.get("name"):
        print(d["name"])
EOF
}

# convert_dump_file DB RAW OUT DEFINER [CREATE_FILE]: RAW (a dump of the old server) checked and rewritten into OUT
# (zstd). A dump that reaches outside DB is refused (exit != 0, OUT removed). db.table qualifiers naming another
# database of this server are refused; the other databases of this migration are allowed.
convert_dump_file() {
    local db=$1 raw=$2 out=$3 definer=$4 create=${5:-} args=() foreign rc=0 x
    [ "$(client_sandbox)" = yes ] || args+=(--no-sandbox)
    foreign=$(umask 077; mktemp -p "${STATE:-/tmp}" .foreign-dbs.XXXXXX)
    mdb_init
    if have "${MDB[0]}"; then
        "${MDB[@]}" -N -B -e 'SHOW DATABASES' >"$foreign" 2>/dev/null || warn "cannot list this server's databases: only the system schemas are protected while checking $db"
    fi
    while read -r x; do [ -n "$x" ] && args+=(--allow "$x"); done < <(migration_db_names)
    python3 -I "$HERE/lib/inventory_cpanel.py" convert-dump "${args[@]}" --foreign-file "$foreign" --db "$db" \
        --definer "$definer" --create "$create" "$raw" | zstd -q -T0 -f -o "$out" || rc=$?
    rm -f "$foreign"
    if [ "$rc" != 0 ]; then rm -f "$out"; fi
    return "$rc"
}

# dump_checked FILE.sql.zst: made by convert_dump_file (its marker is in the first lines)
dump_checked() {
    { zstd -dc "$1" 2>/dev/null || true; } | head -n 3 | grep -qxF -- '-- neximus: checked dump'
}

# db_preflight DIR: databases of DIR that exist here already and were not restored by this migration: never
# overwritten (the restore stops before it starts). $STATE/restored-dbs.txt lists what this migration restored.
db_preflight() {
    local dir=$1 f db clash=()
    for f in "$dir"/*.sql.zst; do
        [ -e "$f" ] || continue
        db=$(basename "$f" .sql.zst)
        grep -qxF "$db" "$STATE/restored-dbs.txt" 2>/dev/null && continue
        [ -n "$("${MDB[@]}" -N -B -e "SHOW DATABASES LIKE '$(printf '%s' "$db" | sed 's/[\\_%]/\\&/g')'")" ] && clash+=("$db")
    done
    [ ${#clash[@]} = 0 ] || die "These databases exist on this server already and did not come from this migration: ${clash[*]} (rename or drop them first)"
}

# users_sql_check DIR: DIR/users.sql (built on this server) checked statement by statement into DIR/.users.checked.sql:
# only CREATE USER / ALTER USER with a password, a native hash or ACCOUNT LOCK, and GRANTs of database privileges on
# the databases of DIR. A user that exists here already and was not created by this migration ($STATE/created-users.txt)
# stops the restore: its password would be reset (ALTER USER) and it would get grants. DIR/.users.new: the users to
# record as created once the statements ran.
users_sql_check() {
    local dir=$1 existing rc=0
    existing=$(umask 077; mktemp -p "$dir" .users-existing.XXXXXX)
    "${MDB[@]}" -N -B -e "SELECT CONCAT(User, '@', Host) FROM mysql.user" >"$existing" || { rm -f "$existing"; die "cannot list the MariaDB users of this server"; }
    ( umask 077; python3 - "$dir" "$existing" "$STATE/created-users.txt" <<'EOF' ) || rc=$?
import glob, os, re, sys
d, existing_f, created_f = sys.argv[1:4]
def lines(p):
    return {l.rstrip("\n") for l in open(p)} if os.path.exists(p) else set()
existing, created = lines(existing_f), lines(created_f)
dbs = {os.path.basename(f)[:-len(".sql.zst")] for f in glob.glob(os.path.join(d, "*.sql.zst"))}
S = r"'((?:[^'\\]|\\.)*)'"
HASH = r"'(\*[0-9A-Fa-f]{40})'"
PRIV = (r"(?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|REFERENCES|INDEX|ALTER|CREATE TEMPORARY TABLES|LOCK TABLES|EXECUTE|"
        r"CREATE VIEW|SHOW VIEW|CREATE ROUTINE|ALTER ROUTINE|EVENT|TRIGGER|ALL PRIVILEGES|ALL|DELETE HISTORY|USAGE)")
CREATE = re.compile(r"^CREATE USER (?:IF NOT EXISTS )?%s@%s (IDENTIFIED BY PASSWORD %s|IDENTIFIED BY %s|ACCOUNT LOCK);$" % (S, S, HASH, S), re.I)
ALTER = re.compile(r"^ALTER USER %s@%s (?:IDENTIFIED BY PASSWORD %s|IDENTIFIED BY %s)(?: ACCOUNT UNLOCK)?;$" % (S, S, HASH, S), re.I)
GRANT = re.compile(r"^GRANT (%s(?:, ?%s)*) ON `((?:[^`]|``)+)`\.(\*|`(?:[^`]|``)+`) TO %s@%s;$" % (PRIV, PRIV, S, S), re.I)
USER = re.compile(r"^[A-Za-z0-9_.@$-]{1,80}$")
HOST = re.compile(r"^[A-Za-z0-9_.:%-]{1,255}$")
unq = lambda s: re.sub(r"\\(.)", r"\1", s)
problems, out, new = [], [], []
for no, raw in enumerate(open(os.path.join(d, "users.sql")), 1):
    s = raw.strip()
    if not s or s.startswith("--"):
        continue
    m = CREATE.match(s) or ALTER.match(s)
    g = GRANT.match(s)
    if m:
        u, h = unq(m.group(1)), unq(m.group(2))
    elif g:
        u, h = unq(g.group(4)), unq(g.group(5))
        db = g.group(2).replace("``", "`")
        if re.search(r"(?<!\\)%", db):
            problems.append("line %d: grant on a database pattern: %s" % (no, s[:100]))
            continue
        name = unq(db)
        if name not in dbs:
            problems.append("line %d: grant on %s, not a database of this migration" % (no, name))
            continue
        # wildcards escaped: `shop_db`.* must not also match shopXdb of someone else
        s = s.replace("`%s`." % g.group(2), "`%s`." % re.sub(r"([_%\\])", r"\\\1", name).replace("`", "``"), 1)
    else:
        problems.append("line %d: not a user statement this migration writes: %s" % (no, s[:100]))
        continue
    if not USER.match(u) or not HOST.match(h):
        problems.append("line %d: odd user name %r@%r" % (no, u, h))
        continue
    key = "%s@%s" % (u, h)
    if key in existing and key not in created:
        problems.append("database user %s exists on this server already and did not come from this migration" % key)
        continue
    if m and s.upper().startswith("CREATE USER ") and not s.upper().startswith("CREATE USER IF NOT EXISTS "):
        s = "CREATE USER IF NOT EXISTS " + s[len("CREATE USER "):]
    if key not in existing and key not in new:
        new.append(key)
    out.append(s)
if problems:
    sys.stderr.write("users.sql refused:\n  %s\n" % "\n  ".join(sorted(set(problems))[:30]))
    sys.exit(1)
open(os.path.join(d, ".users.checked.sql"), "w").write("\n".join(out) + ("\n" if out else ""))
open(os.path.join(d, ".users.new"), "w").write("".join(k + "\n" for k in new))
EOF
    rm -f "$existing"
    [ "$rc" = 0 ] || die "users.sql of $dir refused (see above): users that exist on this server already must be renamed or dropped first"
}

# restore_databases DIR: <db>.sql.zst files (made by convert_dump_file) + users.sql (CREATE USER with a password or
# hash, GRANTs). The client runs with --sandbox where it has it.
restore_databases() {
    local dir=$1 f db
    info "Restoring databases into MariaDB"
    [ "$DRY_RUN" = 1 ] && return 0
    mdb_init
    for f in "$dir"/*.sql.zst; do
        [ -e "$f" ] || continue
        db=$(basename "$f" .sql.zst)
        [[ "$db" =~ ^[A-Za-z0-9_$-]{1,64}$ ]] || die "$f: odd database name, nothing restored"
        dump_checked "$f" || die "$f was not checked by this version of the migration (made before an upgrade?): run the step that dumps the databases again (prepare / final-sync)"
    done
    db_preflight "$dir"
    [ -s "$dir/users.sql" ] && users_sql_check "$dir"
    local client=("${MDB[@]}" --default-character-set=utf8mb4 --max-allowed-packet=1G)
    "${MDB[0]}" --help 2>/dev/null | grep -q -- '--sandbox' && client+=(--sandbox)
    for f in "$dir"/*.sql.zst; do
        [ -e "$f" ] || continue
        db=$(basename "$f" .sql.zst)
        info "restore $db"
        zstd -dc "$f" | dump_compat | "${client[@]}" || { warn "restore of $db failed"; return 1; }
        grep -qxF "$db" "$STATE/restored-dbs.txt" 2>/dev/null || echo "$db" >>"$STATE/restored-dbs.txt"
    done
    if [ -s "$dir/users.sql" ]; then
        "${MDB[@]}" --force <"$dir/.users.checked.sql" || warn "some database users were not restored (see above)"
        cat "$dir/.users.new" >>"$STATE/created-users.txt"
        rm -f "$dir/.users.checked.sql" "$dir/.users.new"
        "${MDB[@]}" -e 'FLUSH PRIVILEGES'
    fi
    ok "databases restored"
}

# dump_compat: stdin → stdout, a MySQL 8 / new MariaDB dump made loadable by this server's MariaDB client:
# unknown utf8mb4_0900_* collations, MySQL 8's DEFAULT ENCRYPTION clause, and MariaDB's "enable the sandbox mode"
# first line (older clients stop at it)
dump_compat() {
    sed -E -e '1{/^\/\*M?!999999\\- enable the sandbox mode \*\/$/d}' \
        -e 's/utf8mb4_0900_(as_cs|ai_ci|as_ci|bin)/utf8mb4_unicode_ci/g' \
        -e "s#/\*!80016 DEFAULT ENCRYPTION='N' \*/##g"
}

# ------------------------------------------------------------------ mail

# copy_maildir SRC_FOLDER ADDRESS: one Maildir of the old server into /www/vmail/<domain>/<local>/
# The address comes from the old server: "..", "." and dots at either end are refused, and the destination must stay
# below /www/vmail/<domain>/ without symbolic links (rsync --delete into /www/vmail itself would wipe every mailbox).
# An archive (MODE=archive) is read from the state folder only.
copy_maildir() {
    local s=$1 addr=${2,,}
    local local=${addr%@*} domain=${addr#*@}
    local d=/www/vmail/$domain/$local
    valid_mailbox "$addr" && path_inside /www/vmail "/www/vmail/$domain" && path_inside "/www/vmail/$domain" "$d" ||
        { warn "mailbox address $2 refused (unsafe name or folder): mail not copied"; return 1; }
    if [ "$MODE" = archive ] && ! path_inside "$STATE" "$s"; then
        warn "Maildir of $addr ($s) is not inside the extracted archive: not copied"
        return 1
    fi
    [ -d /www/vmail ] || [ "$DRY_RUN" = 1 ] || { warn "no /www/vmail here: mail of $addr not copied"; return 1; }
    run install -d -m 700 -o vmail -g "${COCKPIT_MAIL_GROUP:-mail}" "/www/vmail/$domain"
    # dovecot rebuilds its indexes; uidlist is kept so POP3/IMAP clients do not download everything again
    copy_from "$s" "$d" --exclude='dovecot.index*' --exclude='dovecot.list.index*' --exclude='dovecot-uidvalidity*' --exclude='.quota*' --exclude='maildirsize'
    run chown -R vmail:"${COCKPIT_MAIL_GROUP:-mail}" "$d"
    run chmod 700 "$d"
    migrate_relabel "$d"
}

# ------------------------------------------------------------------ import into Cockpit

write_import_secrets() {
    [ "$DRY_RUN" = 1 ] && return 0
    python3 - "$SECRETS" "$IMPORT_SECRETS" <<'EOF'
import json, os, sys
s = json.load(open(sys.argv[1]))
os.umask(0o077)
json.dump({"databases": s.get("databases", {}), "ftp": s.get("ftp", {})}, open(sys.argv[2], "w"))
EOF
    chown neximus:neximus "$IMPORT_SECRETS"
}

# run_import REPORT NO_APPLY(0|1)
run_import() {
    local report=$1 no_apply=$2 args=(--file "$INV" --owner "$OWNER")
    [ "$DRY_RUN" = 1 ] && args+=(--dry-run)
    write_import_secrets
    info "neximus import (apply nginx/PHP: $([ "$no_apply" = 1 ] && echo no || echo yes))"
    if [ "$DRY_RUN" = 1 ]; then
        printf '  $ neximus import %s\n' "${args[*]}"
        return 0
    fi
    ( umask 077; cockpit_cli COCKPIT_IMPORT_SECRETS="$IMPORT_SECRETS" COCKPIT_IMPORT_CERTS="$CERTS" COCKPIT_IMPORT_NO_APPLY="$no_apply" \
        /usr/local/bin/neximus import "${args[@]}" >"$report" ) || { cat "$report"; warn "import failed"; return 1; }
    # new mailbox passwords: into a root-only file, out of the report
    python3 - "$report" "$MAILPW" <<'EOF'
import json, os, sys
r = json.load(open(sys.argv[1]))
pw = r.pop("mail_passwords", {})
if pw:
    os.umask(0o077)
    with open(sys.argv[2], "a") as f:
        for a, p in sorted(pw.items()):
            f.write("%s\t%s\n" % (a, p))
    json.dump(r, open(sys.argv[1], "w"), indent=1)
for k, v in sorted(r["counts"].items()):
    print("  %-28s %d" % (k, v))
for i in r["items"]:
    if i["action"] == "error":
        print("  ERROR %s %s: %s" % (i["kind"], i["name"], i.get("detail", "")))
for w in r["warnings"]:
    print("  warn: %s" % w)
if pw:
    print("  %d new mailbox password(s) in %s (root only): hand them to the mailbox users" % (len(pw), sys.argv[2]))
sys.exit(1 if any(i["action"] == "error" for i in r["items"]) else 0)
EOF
}

# ------------------------------------------------------------------ Cockpit API (certificates)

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
    local args=(-sS -X "$1" -H "Authorization: Bearer $COCKPIT_TOKEN" -H 'Content-Type: application/json')
    [ $# -ge 3 ] && args+=(-d "$3")
    curl "${args[@]}" "$API$2"
}

cf_config_for_certs() {
    [ -n "${CF_CONFIG_ID:-}" ] && { echo "$CF_CONFIG_ID"; return 0; }
    local existing
    existing=$(api GET /api/cloudflare | python3 -c 'import json,sys
for c in json.load(sys.stdin):
    if c.get("label") == "migration":
        print(c["id"]); break' 2>/dev/null || true)
    [ -n "$existing" ] && { echo "$existing"; return 0; }
    [ -n "${CF_TOKEN_FILE:-}" ] || return 0
    [ -r "$CF_TOKEN_FILE" ] || die "Cannot read $CF_TOKEN_FILE"
    local ans
    ans=$(python3 -c 'import json,sys; print(json.dumps({"label": "migration", "api_token": open(sys.argv[1]).read().strip()}))' "$CF_TOKEN_FILE" |
        curl -sS -X POST -H "Authorization: Bearer $COCKPIT_TOKEN" -H 'Content-Type: application/json' -d @- "$API/api/cloudflare")
    python3 -c 'import json,sys; print(json.loads(sys.argv[1])["id"])' "$ans" 2>/dev/null || die "Cockpit refused the Cloudflare token: $ans"
}

# cmd_certs: Let's Encrypt for every imported host (expired first, then missing/wrong, then the rest)
cmd_certs() {
    need_root
    [ -n "$(done_at cutover)" ] || [ "$DRY_RUN" = 1 ] || die "Run the cutover first (Let's Encrypt must reach this server: DNS has to point here)."
    if [ "$DRY_RUN" = 1 ]; then
        info "(dry-run) would re-issue Let's Encrypt certificates for every host imported from $PANEL_NAME"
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
    python3 - "$list" "$cf" "$SOURCE_LABEL" <<'EOF' >"$list/plan"
import json, sys, time
sites, proxies, certs = (json.load(open("%s/%s.json" % (sys.argv[1], n))) for n in ("websites", "proxies", "certs"))
cf, label = sys.argv[2], sys.argv[3]
by_id = {c["id"]: c for c in certs}
now = time.time()
def covers(cd, d):
    return any(c == d or (c.startswith("*.") and d.count(".") == c.count(".") and d.endswith(c[1:])) for c in cd)
rows = []
for kind, items in (("websites", sites), ("proxies", proxies)):
    for it in items:
        if it.get("source") != label:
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
            prio = 0
        elif (not c) or c["status"] != "valid" or not all(covers(c["domains"], d) for d in it["domains"]):
            prio = 1
        else:
            prio = 2
        rows.append((prio, exp, kind, it))
rows.sort(key=lambda r: (r[0], r[1]))
for prio, _, kind, it in rows:
    wildcard = any(d.startswith("*.") for d in it["domains"])
    body = {"name": ("le-" + it["name"])[:50].rstrip("-"), "domains": it["domains"], "challenge": "dns01" if wildcard else "http01"}
    if wildcard:
        body["cf_config_id"] = int(cf)
    print("ISSUE\t%s\t%s\t%s" % (kind, it["id"], json.dumps(body)))
EOF
    local action kind id body ans job status cert_id cur issued=0 failed=0 skipped=0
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
    notify "Sertifikat Let's Encrypt ($PANEL_NAME): $issued diterbitkan, $failed gagal, $skipped dilewati."
    [ "$failed" = 0 ] || warn "$failed certificate(s) failed: run '$SCRIPT certs' again later (see $COCKPIT_LOG)."
    mark certs
}

# ------------------------------------------------------------------ DNS zones → Cloudflare

# cmd_dns_to_cloudflare: zone files listed in inventory.dns.zone_files ({zone: file under $STATE}) to Cloudflare,
# A/AAAA (and SPF ip4:) of the old server moved to this one
cmd_dns_to_cloudflare() {
    need_root; need_inventory
    local args=() z f old
    while IFS=$'\t' read -r z f; do
        [ -n "$z" ] && args+=(--zone-file "$z=$f")
    done < <(py <<'EOF'
import json, sys
for z, f in sorted(json.load(open(sys.argv[1])).get("dns", {}).get("zone_files", {}).items()):
    print("%s\t%s" % (z, f))
EOF
)
    if [ ${#args[@]} = 0 ]; then
        ok "$PANEL_NAME held no DNS zone: nothing to copy."
        return 0
    fi
    [ -n "${CF_TOKEN_FILE:-}" ] && [ -r "$CF_TOKEN_FILE" ] || die "--cf-token-file FILE (Cloudflare token with Zone:Edit and DNS:Edit)"
    local new
    new=$(new_server_ip)
    for old in $(py <<'EOF'
import json, sys
print(" ".join(json.load(open(sys.argv[1])).get("source", {}).get("ips", [])))
EOF
); do
        [ -n "$new" ] && [ "$old" != "$new" ] && args+=(--replace-ip "$old=$new")
    done
    args+=(--token-file "$CF_TOKEN_FILE" --source "$PANEL_NAME")
    for h in cpanel whm webdisk cpcalendars cpcontacts webmail autoconfig autodiscover; do args+=(--drop-host "$h"); done
    # the old server's DKIM keys stay behind: publish the new ones (Mail > DKIM in the panel) instead
    args+=(--drop-dkim)
    [ "$DRY_RUN" = 1 ] && args+=(--dry-run)
    run python3 "$HERE/lib/cfdns.py" "${args[@]}"
    mark dns-to-cloudflare
    echo "Set the Cloudflare nameservers above at each domain's registrar. Until then the old DNS keeps answering."
    echo "Old DKIM records were not copied: generate DKIM per mail domain in Cockpit (Mail > DKIM) and publish that record."
}

cmd_status() {
    local s
    for s in inventory prepare import final-sync cutover certs dns-to-cloudflare "${EXTRA_STEPS[@]}"; do
        printf '  %-20s %s\n' "$s" "$(done_at "$s" || echo -)"
    done
}
