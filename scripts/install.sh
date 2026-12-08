#!/usr/bin/env bash
# Neximus Cockpit installer (x86_64): Ubuntu 22.04 / 24.04, Debian 12, Rocky Linux / AlmaLinux / RHEL 8, 9, 10,
# CentOS Stream 9 / 10, Arch Linux (docs/PLATFORMS.md). Idempotent: run it again to repair or update. Run from an
# unpacked release (bin/neximus, bin/neximus-agent, packaging/, scripts/). The platform table (package names,
# units, users, paths) comes from `bin/neximus-agent platform --format sh`; the per-family steps are in
# scripts/lib/platform-{debian,rhel,arch}.sh, the package manager helpers in scripts/lib/pkg.sh.
# A server installed before release 0.2 (names "cockpit": /etc/cockpit, cockpit.service...) is moved to the
# "neximus" names first (scripts/lib/rename.sh, docs/INSTALL.md "Upgrading from 0.1").
#
#   sudo ./scripts/install.sh --admin-user andi
#
# Options:
#   --admin-user NAME        first administrator (created when missing; password asked or generated)
#   --admin-email EMAIL
#   --panel-port PORT        HTTPS port of the panel (default 7843)
#   --php "8.3 8.2"          PHP versions to install (default 8.3; Arch: current and/or legacy, default current)
#   --mariadb 10.11|distro   MariaDB from mariadb.org 10.11 LTS (default) or the distro's version (Arch: always
#                            the distro's; EL10: the distro's 10.11)
#   --with-postgresql        also install PostgreSQL
#   --bin-dir DIR            where neximus and neximus-agent are (default: <release>/bin)
#   --no-start-web           do not let apt start nginx / mariadb / pure-ftpd (another panel holds the ports)
#   --defer-conflicting      install everything except nginx, mariadb-server and pure-ftpd; only download them
#                            (in-place aaPanel migration, before the cutover; Debian/Ubuntu only)
#   --only-conflicting       install and configure just nginx, mariadb-server, pure-ftpd (the cutover)
#   --finish                 after --only-conflicting: write nginx base files, start nginx and pure-ftpd,
#                            create the panel's database logins (MariaDB must be running)
#   --only-webmail           install / update just the webmail service (bin/neximus-webmail) and exit
#   --with-mail              also install a mail server (postfix, dovecot, rspamd) for the panel's Mail menu
#                            (docs/MAIL-SERVER.md); an existing mail server is detected and left alone
#   --only-mail              install / repair just the mail server and exit (an existing Cockpit server)
#   --mail-hostname NAME     the mail server's name, e.g. mail.example.com (default: hostname -f)
#   --skip-firewall          leave the firewall alone (ufw; firewalld on the RHEL family)
#   --rename-only            only move a 0.1 server ("cockpit" names) to the "neximus" names, then exit
#   --force-os               try an unsupported derivative as its closest family (untested, reported unsupported)
#   --os-release FILE        dry runs and tests: plan for the system described by FILE
#   --yes                    no questions (RHEL 8: also switches to cgroup v2, which needs a reboot afterwards)
#   --dry-run                print what would be done
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
RELEASE=$(cd "$HERE/.." && pwd)
COCKPIT_LOG=${COCKPIT_LOG:-/var/log/neximus-install.log}
# shellcheck source=lib/common.sh
. "$HERE/lib/common.sh"
# shellcheck source=lib/pkg.sh
. "$HERE/lib/pkg.sh"
# shellcheck source=lib/mail-install.sh
. "$HERE/lib/mail-install.sh"
# shellcheck source=lib/rename.sh
. "$HERE/lib/rename.sh"
# shellcheck source=lib/tenant-mount.sh
. "$HERE/lib/tenant-mount.sh"

ADMIN_USER=""
ADMIN_EMAIL=""
PANEL_PORT=7843
API_PORT=7800
PHP_VERSIONS="8.3"
PHP_SET=0
MARIADB=10.11
WITH_PG=0
BIN_DIR="$RELEASE/bin"
NO_START_WEB=0
DEFER=0
ONLY_CONFLICTING=0
FINISH=0
ONLY_WEBMAIL=0
WITH_MAIL=0
ONLY_MAIL=0
MAIL_HOSTNAME=""
RENAME_ONLY=0
SKIP_FW=0
PASSIVE_PORTS="39000 40000"
WEB_USER=www-data
LOG_GROUP=adm
NOLOGIN=/usr/sbin/nologin
FORCE_OS=0
PLATFORM_OS_RELEASE=""
REBOOT_NEEDED=""
CERTBOT_TIMER=""
FTP_CONF_CHANGED=0

# shellcheck disable=SC2034  # PHP_SET (--php given) is read by lib/platform-arch.sh
while [ $# -gt 0 ]; do
    case "$1" in
        --admin-user) ADMIN_USER=$2; shift ;;
        --admin-email) ADMIN_EMAIL=$2; shift ;;
        --panel-port) PANEL_PORT=$2; shift ;;
        --php) PHP_VERSIONS=$2; PHP_SET=1; shift ;;
        --mariadb) MARIADB=$2; shift ;;
        --with-postgresql) WITH_PG=1 ;;
        --bin-dir) BIN_DIR=$2; shift ;;
        --no-start-web) NO_START_WEB=1 ;;
        --defer-conflicting) DEFER=1; NO_START_WEB=1 ;;
        --only-conflicting) ONLY_CONFLICTING=1; NO_START_WEB=1 ;;
        --finish) FINISH=1 ;;
        --only-webmail) ONLY_WEBMAIL=1 ;;
        --with-mail) WITH_MAIL=1 ;;
        --only-mail) ONLY_MAIL=1 ;;
        --mail-hostname) MAIL_HOSTNAME=$2; shift ;;
        --skip-firewall) SKIP_FW=1 ;;
        --yes|-y) ASSUME_YES=1 ;;
        --dry-run) DRY_RUN=1 ;;
        --rename-only) RENAME_ONLY=1 ;;
        --force-os) FORCE_OS=1 ;;
        --os-release) PLATFORM_OS_RELEASE=$2; shift ;;
        -h|--help) sed -n '2,37p' "$0"; exit 0 ;;
        *) die "Unknown option $1 (see --help)" ;;
    esac
    shift
done

# ------------------------------------------------------------------ checks

# (need_root and platform_load ran first, at the top level: the family file needs COCKPIT_FAMILY)
preflight() {
    if [ "$COCKPIT_FAMILY" = debian ]; then
        ok "OS $COCKPIT_OS_ID $COCKPIT_OS_VERSION_ID"
    else
        ok "OS $COCKPIT_OS_PRETTY ($COCKPIT_FAMILY family)"
    fi
    [ "${COCKPIT_OS_SUPPORTED:-1}" = 1 ] || warn "unsupported system (--force-os / dry run): ${COCKPIT_OS_UNSUPPORTED_REASON:-see docs/PLATFORMS.md}"
    local arch
    arch=$(uname -m)
    [ "$arch" = x86_64 ] || warn "Built for x86_64, this machine is $arch."
    WEB_USER=${COCKPIT_WEB_USER:-www-data}
    LOG_GROUP=${COCKPIT_LOG_GROUP:-adm}
    NOLOGIN=${COCKPIT_NOLOGIN:-/usr/sbin/nologin}
    case "$PANEL_PORT" in ''|*[!0-9]*) die "--panel-port must be a number" ;; esac
    [ -z "$ADMIN_USER" ] || [[ "$ADMIN_USER" =~ ^[a-z][a-z0-9_]{2,30}$ ]] || die "--admin-user: 3-31 lowercase letters, digits, _"
    local v
    for v in $PHP_VERSIONS; do
        case "$COCKPIT_FAMILY" in
            rhel) rhel_php_check "$v" ;;
            arch) arch_php_check "$v" ;;
            *) [[ "$v" =~ ^[5-9]\.[0-9]$ ]] || die "Bad PHP version $v" ;;
        esac
    done
    if [ "$ONLY_CONFLICTING" = 0 ] && [ "$FINISH" = 0 ] && [ "$ONLY_MAIL" = 0 ]; then
        [ -x "$BIN_DIR/neximus" ] && [ -x "$BIN_DIR/neximus-agent" ] || [ "$DRY_RUN" = 1 ] ||
            die "Binaries not found in $BIN_DIR (build them with scripts/build-release.sh, or pass --bin-dir)."
    fi
    if [ "$COCKPIT_FAMILY" != debian ]; then
        # the in-place aaPanel migration (migrate-aapanel.sh) runs on Debian/Ubuntu only
        [ "$DEFER" = 0 ] && [ "$ONLY_CONFLICTING" = 0 ] && [ "$FINISH" = 0 ] ||
            die "--defer-conflicting / --only-conflicting / --finish are for the in-place aaPanel migration on Debian/Ubuntu only"
        if [ "$WITH_MAIL" = 1 ] || [ "$ONLY_MAIL" = 1 ]; then
            declare -F "mail_pkgs_$COCKPIT_FAMILY" >/dev/null || declare -F mail_supports_family >/dev/null ||
                die "the mail server installer of this release supports Debian/Ubuntu only (--with-mail / --only-mail)"
        fi
    fi
    family_call preflight
}

# family_call STEP ARGS...: the step of this server's family (debian_STEP, rhel_STEP, arch_STEP)
family_call() {
    local f="${COCKPIT_FAMILY}_$1"
    shift
    declare -F "$f" >/dev/null || die "internal: $f is missing (scripts/lib/platform-$COCKPIT_FAMILY.sh)"
    "$f" "$@"
}

# the family file and the optional helpers of other parts of the release (sourced at the top level, after preflight's
# platform_load: their variables stay global)
load_family() {
    local f="$HERE/lib/platform-$COCKPIT_FAMILY.sh"
    [ -f "$f" ] || die "scripts/lib/platform-$COCKPIT_FAMILY.sh is missing from the release"
    echo "$f"
}

# ------------------------------------------------------------------ configuration

configure_nginx() {
    [ -f /etc/nginx/nginx.conf ] || { [ "$DRY_RUN" = 1 ] && return 0; die "nginx is not installed"; }
    info "nginx: worker user $WEB_USER, the panel's includes"
    # Arch / the distro nginx of EL: no conf.d include, no user line, an inline default server (Debian: nothing)
    family_call nginx_conf
    # nginx.org packages run as "nginx"; PHP-FPM pools and tenant folders use www-data
    run sed -i -E "s/^\s*user\s+[^;]+;/user $WEB_USER;/" /etc/nginx/nginx.conf
    grep -q 'server_names_hash_bucket_size' /etc/nginx/nginx.conf ||
        run sed -i -E 's/^(\s*)include\s+\/etc\/nginx\/conf\.d\/\*\.conf;/\1server_names_hash_bucket_size 128;\n\1include \/etc\/nginx\/conf.d\/*.conf;/' /etc/nginx/nginx.conf
    # the package's welcome page would answer for every unknown host on :80
    [ -f /etc/nginx/conf.d/default.conf ] && run mv /etc/nginx/conf.d/default.conf /etc/nginx/conf.d/default.conf.disabled
    run install -d -m 755 /etc/nginx/neximus /etc/nginx/neximus/sites /etc/nginx/neximus/http /etc/nginx/neximus/snippets
    run install -d -m 750 -o "$WEB_USER" -g "$LOG_GROUP" /var/log/nginx/cockpit
    return 0
}

# nginx_conf_normalize: an nginx.conf from Arch or the distro packages of EL gets what nginx.org's has: a `user`
# line, `include /etc/nginx/conf.d/*.conf;` in http {}, and no inline server {} (the panel answers for unknown
# hosts). The original is kept as nginx.conf.neximus-orig. Idempotent; nginx.org's file is left as it is.
NGINX_CONF=${NGINX_CONF:-/etc/nginx/nginx.conf}
nginx_conf_normalize() {
    [ -f "$NGINX_CONF" ] || return 0
    local out
    out=$(python3 - "$NGINX_CONF" "$WEB_USER" <<'PY'
import re, sys
path, user = sys.argv[1], sys.argv[2]
src = open(path).read()

def blocks(s):
    """(name, start, open_brace, end) of every block with its depth, skipping comments and quotes"""
    out, stack, i, n, quote = [], [], 0, len(s), None
    stmt = 0  # start of the current statement
    while i < n:
        c = s[i]
        if quote:
            if c == '\\':
                i += 2
                continue
            if c == quote:
                quote = None
        elif c == '#':
            j = s.find('\n', i)
            i = n if j < 0 else j
            continue
        elif c in '"\'':
            quote = c
        elif c == '{':
            name = re.sub(r'#[^\n]*', '', s[stmt:i]).split()
            stack.append((name[0] if name else '', stmt, i, len(stack)))
            stmt = i + 1
        elif c == '}':
            if stack:
                name, start, ob, depth = stack.pop()
                out.append((name, start, ob, i + 1, depth))
            stmt = i + 1
        elif c == ';':
            stmt = i + 1
        i += 1
    return out

def active(s, pattern):
    return any(re.match(pattern, l) for l in s.splitlines())

s = src
http = [b for b in blocks(s) if b[0] == 'http' and b[4] == 0]
if http:
    _, hs, hob, he, _ = http[0]
    # inline server blocks directly in http {} (depth 1), removed from the end backwards
    servers = sorted([b for b in blocks(s) if b[0] == 'server' and b[4] == 1 and hob < b[1] < he], key=lambda b: -b[1])
    for _, st, _, en, _ in servers:
        ls = s.rfind('\n', 0, st) + 1
        le = s.find('\n', en)
        le = len(s) if le < 0 else le + 1
        s = s[:ls] + s[le:]
    if not active(s, r'^\s*include\s+/etc/nginx/conf\.d/\*\.conf\s*;'):
        http = [b for b in blocks(s) if b[0] == 'http' and b[4] == 0][0]
        close = http[3] - 1
        ls = s.rfind('\n', 0, close) + 1
        s = s[:ls] + '    include /etc/nginx/conf.d/*.conf;\n' + s[ls:]
    # Arch's mime.types is larger than nginx's default hash ("could not build optimal types_hash"); only in a file
    # changed anyway (nginx.org's stays as it is)
    if s != src and not active(s, r'^\s*types_hash_max_size\s'):
        http = [b for b in blocks(s) if b[0] == 'http' and b[4] == 0][0]
        le = s.find('\n', http[2]) + 1
        s = s[:le] + '    types_hash_max_size 4096;\n' + s[le:]
    # Arch's nginx is built with --error-log-path=stderr: the Logs page and Fail2ban read the files
    if s != src and not active(s, r'^\s*access_log\s'):
        http = [b for b in blocks(s) if b[0] == 'http' and b[4] == 0][0]
        le = s.find('\n', http[2]) + 1
        s = s[:le] + '    access_log /var/log/nginx/access.log;\n' + s[le:]
if s != src and not active(s, r'^error_log\s'):
    s = 'error_log /var/log/nginx/error.log warn;\n' + s
if not active(s, r'^\s*user\s+[^;]+;'):
    s = 'user %s;\n' % user + s
if s != src:
    sys.stdout.write(s)
PY
) || { warn "could not read $NGINX_CONF"; return 0; }
    [ -n "$out" ] || return 0
    info "nginx.conf: the panel's include, user $WEB_USER, no inline default server (original: $NGINX_CONF.neximus-orig)"
    [ "$DRY_RUN" = 1 ] && return 0
    [ -f "$NGINX_CONF.neximus-orig" ] || cp -p "$NGINX_CONF" "$NGINX_CONF.neximus-orig"
    printf '%s' "$out" >"$NGINX_CONF"
}

# /run/php for the panel's PHP-FPM sockets, owned by the web user (Debian's php-fpm packages create it; Remi and
# Arch do not); systemd-tmpfiles creates it at every boot before PHP-FPM starts
platform_tmpfiles() {
    local f="$RELEASE/packaging/tmpfiles/neximus.conf"
    [ -f "$f" ] || { warn "packaging/tmpfiles/neximus.conf missing from the release"; return 0; }
    local user=${COCKPIT_WEB_USER:-$WEB_USER} group=${COCKPIT_WEB_GROUP:-${COCKPIT_WEB_USER:-$WEB_USER}}
    printf '%s  $ write /etc/tmpfiles.d/neximus.conf (/run/php %s:%s)%s\n' "$C_DIM" "$user" "$group" "$C_OFF"
    _log_file "WRITE /etc/tmpfiles.d/neximus.conf"
    [ "$DRY_RUN" = 1 ] || sed -e "s/@WEB_USER@/$user/g" -e "s/@WEB_GROUP@/$group/g" "$f" >/etc/tmpfiles.d/neximus.conf
    [ "$DRY_RUN" = 1 ] || chmod 644 /etc/tmpfiles.d/neximus.conf
    run systemd-tmpfiles --create /etc/tmpfiles.d/neximus.conf
}

# the certificate renewal timer: Debian's certbot package enables certbot.timer itself; EPEL ships
# certbot-renew.timer disabled; Arch (and a pip certbot) get neximus-certbot.timer from packaging/systemd
certbot_timer_enable() {
    local unit=${CERTBOT_TIMER:-${COCKPIT_UNIT_CERTBOT_TIMER:-certbot.timer}}
    [ "$unit" = certbot.timer ] && return 0
    if [ -f "$RELEASE/packaging/systemd/$unit" ]; then
        run install -m 644 "$RELEASE/packaging/systemd/${unit%.timer}.service" "/etc/systemd/system/${unit%.timer}.service"
        run install -m 644 "$RELEASE/packaging/systemd/$unit" "/etc/systemd/system/$unit"
        run systemctl daemon-reload
    fi
    run systemctl enable --now "$unit" || warn "certificate renewal ($unit) could not be enabled"
    return 0
}

# pg_include_dir DATA: the panel's PostgreSQL settings live in DATA/conf.d (Debian's clusters include it already)
pg_include_dir() {
    local conf=$1/postgresql.conf
    [ -f "$conf" ] || { [ "$DRY_RUN" = 1 ] && return 0; warn "$conf not found"; return 0; }
    if ! grep -qE "^\s*include_dir\s*=\s*'conf\.d'" "$conf"; then
        run sh -c "printf '\n# Neximus Cockpit: the panel writes its settings to conf.d\ninclude_dir = '\\''conf.d'\\''\n' >> '$conf'"
    fi
    run install -d -m 700 -o postgres -g postgres "$1/conf.d"
}

create_layout() {
    info "System user and folders"
    if ! id neximus >/dev/null 2>&1; then
        run useradd --system --home-dir /var/lib/neximus --no-create-home --shell "$NOLOGIN" --comment "Neximus Cockpit" neximus
    fi
    # NOTE: the docker group is root-equivalent; the API needs it for the Docker module (see docs/INSTALL.md)
    getent group docker >/dev/null && run usermod -aG docker neximus
    run install -d -m 711 -o neximus -g neximus /var/lib/neximus
    run install -d -m 750 -o neximus -g neximus /var/lib/neximus/backups /var/lib/neximus/stacks
    run install -d -m 755 -o root -g root /var/lib/neximus/acme
    run install -d -m 750 -o root -g neximus /etc/neximus
    run install -d -m 700 -o root -g root /etc/neximus/ssl
    run install -d -m 755 -o root -g root /var/www /var/www/users
    if [ ! -s /etc/neximus/secret.key ] && [ "$DRY_RUN" != 1 ]; then
        ( umask 077; head -c 32 /dev/urandom | base64 >/etc/neximus/secret.key )
        chown neximus:neximus /etc/neximus/secret.key
        ok "new secret key /etc/neximus/secret.key (back it up: it decrypts saved passwords)"
    fi
    if [ ! -f /etc/neximus/cockpit.env ] && [ "$DRY_RUN" != 1 ]; then
        cat >/etc/neximus/cockpit.env <<EOF
# Neximus Cockpit settings (read by neximus-panel.service and neximus-agent.service)
COCKPIT_LISTEN=127.0.0.1:$API_PORT
COCKPIT_PANEL_PORT=$PANEL_PORT
COCKPIT_WEB_USER=$WEB_USER
EOF
        chmod 640 /etc/neximus/cockpit.env; chown root:neximus /etc/neximus/cockpit.env
    fi
    if [ ! -f /etc/neximus/db.env ] && [ "$DRY_RUN" != 1 ]; then
        ( umask 077; : >/etc/neximus/db.env ); chown neximus:neximus /etc/neximus/db.env
    fi
    # self-signed certificate of the panel port until a domain is attached
    if [ ! -f /etc/neximus/ssl/panel/fullchain.pem ] && [ "$DRY_RUN" != 1 ]; then
        install -d -m 700 /etc/neximus/ssl/panel
        openssl req -x509 -nodes -newkey rsa:2048 -days 3650 -subj "/CN=neximus" \
            -keyout /etc/neximus/ssl/panel/privkey.pem -out /etc/neximus/ssl/panel/fullchain.pem >/dev/null 2>&1
        chmod 600 /etc/neximus/ssl/panel/privkey.pem
    fi
}

install_binaries() {
    info "Binaries and services"
    run install -m 755 "$BIN_DIR/neximus" /usr/local/bin/neximus
    run install -m 755 "$BIN_DIR/neximus-agent" /usr/local/bin/neximus-agent
    local unit
    for unit in neximus-panel.service neximus-agent.service; do
        if [ -f "$RELEASE/packaging/systemd/$unit" ]; then
            run install -m 644 "$RELEASE/packaging/systemd/$unit" "/etc/systemd/system/$unit"
        else
            warn "packaging/systemd/$unit missing from the release"
        fi
    done
    run systemctl daemon-reload
    run systemctl enable --now neximus-agent.service
    run systemctl enable neximus-panel.service
    run systemctl restart neximus-panel.service
}

install_webmail() {
    # Webmail service (docs/WEBMAIL.md). Idempotent; never touches postfix/dovecot/rspamd.
    if [ ! -f "$BIN_DIR/neximus-webmail" ]; then
        warn "bin/neximus-webmail missing from the release: webmail skipped"
        return 0
    fi
    info "Webmail service"
    if ! id neximus-webmail >/dev/null 2>&1; then
        run useradd --system --home-dir /nonexistent --no-create-home --shell "$NOLOGIN" --comment "Neximus Cockpit Webmail" neximus-webmail
    fi
    run install -m 755 "$BIN_DIR/neximus-webmail" /usr/local/bin/neximus-webmail
    run install -d -m 750 -o root -g neximus /etc/neximus
    # systemd < 247 (RHEL 8: 239) has no LoadCredential=: the config moves to a folder the service user may read
    local conf=/etc/neximus/webmail.toml group=neximus legacy=0 sd
    sd=$(systemd_version)
    if [ "${sd:-0}" -gt 0 ] && [ "$sd" -lt 247 ]; then
        legacy=1 conf=$WEBMAIL_LEGACY_CONF group=neximus-webmail
        webmail_legacy_layout
    fi
    if [ ! -f "$conf" ] && [ "$DRY_RUN" != 1 ]; then
        cat >"$conf" <<'EOT'
# Cockpit Webmail (see docs/WEBMAIL.md). Restart neximus-webmail after changes.
listen = "127.0.0.1:7810"
imap = "127.0.0.1:993"          # implicit TLS (certificate not checked for loopback)
smtp = "127.0.0.1:587"          # submission, STARTTLS + AUTH as the mailbox user
sieve = "127.0.0.1:4190"        # ManageSieve; filters/auto-reply are off when it does not answer
max_upload_mb = 25
session_idle_minutes = 120
remember_days = 14
EOT
        chmod 640 "$conf"; chown "root:$group" "$conf"
    fi
    if [ -f "$RELEASE/packaging/systemd/neximus-webmail.service" ]; then
        run install -m 644 "$RELEASE/packaging/systemd/neximus-webmail.service" /etc/systemd/system/neximus-webmail.service
    else
        warn "packaging/systemd/neximus-webmail.service missing from the release"; return 0
    fi
    local dropin=/etc/systemd/system/neximus-webmail.service.d/legacy-systemd.conf
    if [ "$legacy" = 1 ]; then
        run install -d -m 755 /etc/systemd/system/neximus-webmail.service.d
        run install -m 644 "$RELEASE/packaging/systemd/neximus-webmail.service.d/legacy-systemd.conf" "$dropin"
    elif [ -f "$dropin" ]; then
        run rm -f "$dropin"
    fi
    if [ -d /etc/fail2ban/filter.d ] && [ -f "$RELEASE/packaging/fail2ban/neximus-webmail.conf" ]; then
        run install -m 644 "$RELEASE/packaging/fail2ban/neximus-webmail.conf" /etc/fail2ban/filter.d/neximus-webmail.conf
    fi
    run systemctl daemon-reload
    run systemctl enable neximus-webmail.service
    run systemctl restart neximus-webmail.service
    if [ "$DRY_RUN" != 1 ]; then
        local i code=000
        for i in $(seq 1 20); do
            code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:7810/api/session || true)
            [ "$code" = 401 ] && break
            sleep 0.5
        done
        if [ "$code" = 401 ]; then ok "webmail answers on 127.0.0.1:7810"; else warn "webmail did not answer (journalctl -u neximus-webmail)"; fi
    fi
}

# systemd < 247: /etc/neximus-webmail/webmail.toml (0640 root:neximus-webmail), /etc/neximus/webmail.toml links to it
WEBMAIL_LEGACY_DIR=/etc/neximus-webmail
WEBMAIL_LEGACY_CONF=$WEBMAIL_LEGACY_DIR/webmail.toml
webmail_legacy_layout() {
    info "systemd $(systemd_version) has no LoadCredential=: webmail config in $WEBMAIL_LEGACY_CONF"
    run install -d -m 750 -o root -g neximus-webmail "$WEBMAIL_LEGACY_DIR"
    [ "$DRY_RUN" = 1 ] && return 0
    if [ -f /etc/neximus/webmail.toml ] && [ ! -L /etc/neximus/webmail.toml ] && [ ! -e "$WEBMAIL_LEGACY_CONF" ]; then
        mv /etc/neximus/webmail.toml "$WEBMAIL_LEGACY_CONF"
        chmod 640 "$WEBMAIL_LEGACY_CONF"; chown root:neximus-webmail "$WEBMAIL_LEGACY_CONF"
    fi
    [ -e /etc/neximus/webmail.toml ] || [ -L /etc/neximus/webmail.toml ] || ln -s "$WEBMAIL_LEGACY_CONF" /etc/neximus/webmail.toml
}

wait_for() {
    # wait_for TEST... (10 s)
    local i
    [ "$DRY_RUN" = 1 ] && return 0
    for i in $(seq 1 20); do "$@" && return 0; sleep 0.5; done
    return 1
}

agent_op() {
    # agent_op JSON: one agent operation as root (prints its JSON answer)
    run /usr/local/bin/neximus-agent op "$1"
}

# the same for an operation that carries a password: never echoed or written to the log
agent_op_secret() {
    local label=$1 json=$2
    printf '%s  $ neximus-agent op %s (password hidden)%s\n' "$C_DIM" "$label" "$C_OFF"
    _log_file "RUN  neximus-agent op $label (password hidden)"
    [ "$DRY_RUN" = 1 ] && return 0
    /usr/local/bin/neximus-agent op "$json" >/dev/null
}

bootstrap_web() {
    [ -f /etc/nginx/nginx.conf ] || return 0
    info "nginx base files (neximus-agent bootstrap)"
    wait_for test -S /run/neximus/agent.sock || warn "agent socket not up yet"
    run /usr/local/bin/neximus-agent bootstrap --panel-port "$PANEL_PORT"
    if [ "$NO_START_WEB" = 1 ] && [ "$ONLY_CONFLICTING" = 0 ]; then
        info "nginx stays stopped (--no-start-web)"
    else
        run nginx -t
        run systemctl enable --now nginx
        run systemctl reload nginx
        family_call ftp_start
    fi
}

db_bootstrap() {
    systemctl is-active --quiet mariadb 2>/dev/null || [ "$DRY_RUN" = 1 ] || { warn "MariaDB is not running: database provisioning skipped"; return 0; }
    if grep -q '^COCKPIT_MARIADB_PASSWORD=' /etc/neximus/db.env 2>/dev/null; then
        ok "MariaDB admin login exists"
    else
        info "MariaDB admin login for the panel (cockpit_admin)"
        local pw
        pw=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 28)
        agent_op_secret db_bootstrap/mariadb "{\"op\":\"db_bootstrap\",\"engine\":\"mariadb\",\"password\":\"$pw\"}"
        [ "$DRY_RUN" = 1 ] || echo "COCKPIT_MARIADB_PASSWORD=$pw" >>/etc/neximus/db.env
    fi
    if [ "$WITH_PG" = 1 ] || systemctl is-active --quiet postgresql 2>/dev/null; then
        if ! grep -q '^COCKPIT_POSTGRES_PASSWORD=' /etc/neximus/db.env 2>/dev/null; then
            info "PostgreSQL admin login for the panel"
            local pg
            pg=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 28)
            agent_op_secret db_bootstrap/postgres "{\"op\":\"db_bootstrap\",\"engine\":\"postgres\",\"password\":\"$pg\"}"
            [ "$DRY_RUN" = 1 ] || echo "COCKPIT_POSTGRES_PASSWORD=$pg" >>/etc/neximus/db.env
        fi
    fi
    run systemctl restart neximus-panel.service
}

create_admin() {
    [ -n "$ADMIN_USER" ] || { warn "No --admin-user: create one later with: sudo -u neximus neximus admin --username NAME"; return 0; }
    wait_for test -f /var/lib/neximus/cockpit.db || warn "panel database not created yet"
    if [ "$DRY_RUN" != 1 ] && [ -f /var/lib/neximus/cockpit.db ] &&
        [ "$(sqlite3 /var/lib/neximus/cockpit.db "SELECT COUNT(*) FROM users WHERE username = '$ADMIN_USER'" 2>/dev/null)" = 1 ]; then
        ok "administrator $ADMIN_USER exists"
        return 0
    fi
    local pw="" pw2=""
    if [ "$ASSUME_YES" = 1 ] || [ ! -t 0 ]; then
        pw=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)
        GENERATED_PW=$pw
    else
        while :; do
            read -r -s -p "Password for $ADMIN_USER (8+ chars, empty = generate): " pw </dev/tty; echo
            [ -z "$pw" ] && { pw=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20); GENERATED_PW=$pw; break; }
            read -r -s -p "Again: " pw2 </dev/tty; echo
            [ "$pw" = "$pw2" ] && [ ${#pw} -ge 8 ] && break
            warn "Passwords differ or are shorter than 8 characters."
        done
    fi
    info "Administrator $ADMIN_USER"
    [ "$DRY_RUN" = 1 ] && return 0
    local args=(admin --username "$ADMIN_USER")
    [ -n "$ADMIN_EMAIL" ] && args+=(--email "$ADMIN_EMAIL")
    printf '%s\n' "$pw" | runuser -u neximus -- env $(grep -v '^#' /etc/neximus/cockpit.env | xargs) /usr/local/bin/neximus "${args[@]}"
}

firewall() {
    [ "$SKIP_FW" = 1 ] && return 0
    family_call firewall
}

# ufw (Debian, Arch): 22, 80, 443, 21, the passive range, the panel; EXTRA: more PORT/PROTO (a custom SSH port)
# shellcheck disable=SC2120  # lib/platform-arch.sh passes extra ports, lib/platform-debian.sh none
firewall_ufw() {
    have ufw || return 0
    info "Firewall (ufw): 22, 80, 443, 21, ${PASSIVE_PORTS/ /:}, $PANEL_PORT${1:+, $*}"
    local p
    # no 443/udp: the nginx files Cockpit writes do not enable HTTP/3 (QUIC)
    for p in 22/tcp 80/tcp 443/tcp 21/tcp "${PASSIVE_PORTS/ /:}/tcp" "$PANEL_PORT/tcp" "$@"; do
        run_quiet ufw allow "$p"
    done
    if [ "$WITH_MAIL" = 1 ]; then mail_firewall; fi
    if ! ufw status 2>/dev/null | grep -q '^Status: active'; then
        if confirm "ufw is off. Turn it on (SSH 22 is allowed)?"; then
            run ufw --force enable
        fi
    fi
}

firewall_mail() {
    case "$COCKPIT_FAMILY" in
        rhel) rhel_mail_firewall ;;
        *) mail_firewall ;;
    esac
}

summary() {
    local ip
    ip=$(curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null || primary_ip)
    echo
    ok "Neximus Cockpit is installed."
    echo "   Panel:  https://$ip:$PANEL_PORT/   (self-signed certificate until you attach a domain)"
    if [ -n "${GENERATED_PW:-}" ] && [ "$DRY_RUN" != 1 ]; then
        # never into logs or the journal: a root-only file
        ( umask 077; printf 'Neximus Cockpit\nuser: %s\npassword: %s\n' "$ADMIN_USER" "$GENERATED_PW" >/root/neximus-admin-password.txt )
        echo "   Login:  $ADMIN_USER, password in /root/neximus-admin-password.txt (root only; change it under Account, then delete the file)"
    fi
    echo "   Logs:   journalctl -u neximus-panel -u neximus-agent"
    echo "   Keep a copy of /etc/neximus/secret.key: saved passwords cannot be read without it."
    if [ -n "$REBOOT_NEEDED" ]; then
        echo
        warn "REBOOT NEEDED: $REBOOT_NEEDED. Reboot the server when convenient (systemctl reboot)."
    fi
}

# ------------------------------------------------------------------ main

need_root
platform_load
# shellcheck source=lib/platform-debian.sh
. "$(load_family)"
# optional parts of the release (other work packages): SELinux labels (RHEL), Pure-FTPd container (Arch)
if [ "${COCKPIT_SELINUX_APPLICABLE:-0}" = 1 ] && [ -f "$HERE/lib/selinux.sh" ]; then
    # shellcheck source=/dev/null
    . "$HERE/lib/selinux.sh"
fi
if [ "${COCKPIT_FTP_MODE:-native}" = container ] && [ -f "$HERE/lib/ftp-container.sh" ]; then
    # shellcheck source=/dev/null
    . "$HERE/lib/ftp-container.sh"
fi
preflight
# a server installed by release 0.1 ("cockpit" names) moves to the "neximus" names before anything else
if [ "$RENAME_ONLY" = 1 ]; then
    # (in an if: the step handles its own errors and rolls back; set -e must not cut it short)
    if rename_legacy_layout; then exit 0; else exit 1; fi
fi
if rename_needed; then
    rename_legacy_layout || die "the server still uses the release 0.1 names; fix the reason above, then run the installer again"
fi
if [ "$ONLY_WEBMAIL" = 1 ]; then
    install_webmail
    exit 0
fi
if [ "$ONLY_MAIL" = 1 ]; then
    mail_install
    [ "$MAIL_SKIPPED" = 1 ] && exit 1
    # /www (vmail, dkim) and rspamd's Redis folders exist now: label them (RHEL; mkdir takes the parent's label)
    if declare -F selinux_setup >/dev/null; then selinux_setup || warn "SELinux setup failed: check labels (selinux.sh status)"; fi
    [ "$SKIP_FW" = 1 ] || firewall_mail
    exit 0
fi
if [ "$ONLY_CONFLICTING" = 1 ]; then
    hold_begin
    debian_install_conflicting
    hold_end
    systemctl daemon-reload 2>/dev/null || true
    # the caller (migrate-aapanel.sh cutover) starts mariadb, restores data, then starts nginx and pure-ftpd
    exit 0
fi
if [ "$FINISH" = 1 ]; then
    configure_nginx
    debian_ftp_configure
    bootstrap_web
    db_bootstrap
    exit 0
fi
hold_begin
family_call add_repos
family_call packages
hold_end
# RHEL / Arch: package scripts start nothing; databases initialised, cron, Docker, certificate renewal enabled
family_call post_packages
create_layout
# security review X2: setuid programs and device files in tenant homes are ignored (fstab bind mount, printed)
tenant_mount_nosuid
install_binaries
# SELinux (RHEL, enforcing or permissive): ports (the panel port: $PANEL_PORT), booleans, file labels before nginx
# and PHP-FPM start
# (called in an || list: a failing step inside warns instead of stopping the whole installation)
if declare -F selinux_setup >/dev/null; then selinux_setup || warn "SELinux setup failed: check labels (selinux.sh status)"; fi
# after hold_end: the mail services are configured first, then started (mail-install.sh)
if [ "$WITH_MAIL" = 1 ]; then
    mail_install
    # the mail folders (/www, rspamd's Redis) exist only now: label them too (RHEL)
    if declare -F selinux_setup >/dev/null && [ "${MAIL_SKIPPED:-0}" != 1 ]; then
        selinux_setup || warn "SELinux setup failed: check labels (selinux.sh status)"
    fi
fi
install_webmail
for v in $PHP_VERSIONS; do run systemctl enable --now "$(family_call php_unit "$v")"; done
if [ "$DEFER" = 0 ]; then
    systemctl is-active --quiet mariadb || run systemctl enable --now mariadb
    bootstrap_web
    db_bootstrap
fi
create_admin
firewall
summary
