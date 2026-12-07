#!/usr/bin/env bash
# Neximus Cockpit installer for Ubuntu 22.04 / 24.04 and Debian 12 (x86_64). Idempotent: run it again to repair
# or update. Run from an unpacked release (bin/cockpit, bin/cockpit-agent, packaging/, scripts/).
#
#   sudo ./scripts/install.sh --admin-user andi
#
# Options:
#   --admin-user NAME        first administrator (created when missing; password asked or generated)
#   --admin-email EMAIL
#   --panel-port PORT        HTTPS port of the panel (default 7843)
#   --php "8.3 8.2"          PHP versions to install (default 8.3)
#   --mariadb 10.11|distro   MariaDB from mariadb.org 10.11 LTS (default) or the distro's version
#   --with-postgresql        also install PostgreSQL
#   --bin-dir DIR            where cockpit and cockpit-agent are (default: <release>/bin)
#   --no-start-web           do not let apt start nginx / mariadb / pure-ftpd (another panel holds the ports)
#   --defer-conflicting      install everything except nginx, mariadb-server and pure-ftpd; only download them
#                            (in-place aaPanel migration, before the cutover)
#   --only-conflicting       install and configure just nginx, mariadb-server, pure-ftpd (the cutover)
#   --finish                 after --only-conflicting: write nginx base files, start nginx and pure-ftpd,
#                            create the panel's database logins (MariaDB must be running)
#   --only-webmail           install / update just the webmail service (bin/cockpit-webmail) and exit
#   --skip-firewall          leave ufw alone
#   --yes                    no questions
#   --dry-run                print what would be done
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
RELEASE=$(cd "$HERE/.." && pwd)
COCKPIT_LOG=${COCKPIT_LOG:-/var/log/cockpit-install.log}
# shellcheck source=lib/common.sh
. "$HERE/lib/common.sh"

ADMIN_USER=""
ADMIN_EMAIL=""
PANEL_PORT=7843
API_PORT=7800
PHP_VERSIONS="8.3"
MARIADB=10.11
WITH_PG=0
BIN_DIR="$RELEASE/bin"
NO_START_WEB=0
DEFER=0
ONLY_CONFLICTING=0
FINISH=0
ONLY_WEBMAIL=0
SKIP_FW=0
PASSIVE_PORTS="39000 40000"
WEB_USER=www-data

while [ $# -gt 0 ]; do
    case "$1" in
        --admin-user) ADMIN_USER=$2; shift ;;
        --admin-email) ADMIN_EMAIL=$2; shift ;;
        --panel-port) PANEL_PORT=$2; shift ;;
        --php) PHP_VERSIONS=$2; shift ;;
        --mariadb) MARIADB=$2; shift ;;
        --with-postgresql) WITH_PG=1 ;;
        --bin-dir) BIN_DIR=$2; shift ;;
        --no-start-web) NO_START_WEB=1 ;;
        --defer-conflicting) DEFER=1; NO_START_WEB=1 ;;
        --only-conflicting) ONLY_CONFLICTING=1; NO_START_WEB=1 ;;
        --finish) FINISH=1 ;;
        --only-webmail) ONLY_WEBMAIL=1 ;;
        --skip-firewall) SKIP_FW=1 ;;
        --yes|-y) ASSUME_YES=1 ;;
        --dry-run) DRY_RUN=1 ;;
        -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
        *) die "Unknown option $1 (see --help)" ;;
    esac
    shift
done
export DEBIAN_FRONTEND=noninteractive
# Ubuntu's needrestart would restart every service using an upgraded library (postfix, dovecot...): list only
export NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1
# DPkg::Lock::Timeout: wait for another apt/dpkg (apt-daily, unattended-upgrades) instead of failing;
# Acquire timeouts: a dead mirror fails after 30 s instead of hanging for days (seen on this kind of server)
APT=(apt_wait apt-get -y -o DPkg::Lock::Timeout=600 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30
     -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confmiss)
# --force-confmiss: config files another panel deleted (aaPanel empties /etc/mysql) come back from the package;
# without it mariadb-common's postinst fails on the missing /etc/mysql/mariadb.cnf

# apt-get update takes /var/lib/apt/lists/lock, which DPkg::Lock::Timeout does not cover: wait up to 10 min
apt_wait() {
    local i
    for i in $(seq 1 120); do
        fuser /var/lib/apt/lists/lock /var/lib/dpkg/lock-frontend >/dev/null 2>&1 || break
        [ "$i" = 1 ] && echo "   waiting for another apt/dpkg to finish..."
        sleep 5
    done
    "$@"
}
CONFLICTING=(nginx mariadb-server mariadb-client pure-ftpd)

# ------------------------------------------------------------------ checks

preflight() {
    need_root
    local id ver arch
    id=$(os_field ID); ver=$(os_field VERSION_ID); arch=$(uname -m)
    case "$id:$ver" in
        ubuntu:22.04|ubuntu:24.04|debian:12) ok "OS $id $ver" ;;
        *) [ "$DRY_RUN" = 1 ] && warn "OS $id $ver is not supported (dry run continues)" || die "Supported: Ubuntu 22.04/24.04, Debian 12 (found $id $ver)." ;;
    esac
    [ "$arch" = x86_64 ] || warn "Built for x86_64, this machine is $arch."
    case "$PANEL_PORT" in ''|*[!0-9]*) die "--panel-port must be a number" ;; esac
    [ -z "$ADMIN_USER" ] || [[ "$ADMIN_USER" =~ ^[a-z][a-z0-9_]{2,30}$ ]] || die "--admin-user: 3-31 lowercase letters, digits, _"
    for v in $PHP_VERSIONS; do
        [[ "$v" =~ ^[5-9]\.[0-9]$ ]] || die "Bad PHP version $v"
    done
    if [ "$ONLY_CONFLICTING" = 0 ] && [ "$FINISH" = 0 ]; then
        [ -x "$BIN_DIR/cockpit" ] && [ -x "$BIN_DIR/cockpit-agent" ] || [ "$DRY_RUN" = 1 ] ||
            die "Binaries not found in $BIN_DIR (build them with scripts/build-release.sh, or pass --bin-dir)."
    fi
}

# Stop apt's postinst scripts from starting services that would fight another panel for its ports.
POLICY=/usr/sbin/policy-rc.d
policy_block() {
    [ -e "$POLICY" ] && ! grep -q cockpit-install "$POLICY" && { warn "$POLICY exists already: leaving it"; return 0; }
    local web=""
    # the mail server is never started, stopped or restarted by a package install (even a library upgrade)
    info "Holding postfix, dovecot, rspamd, docker and containerd as they are during apt"
    if [ "$NO_START_WEB" = 1 ]; then
        info "Blocking automatic start of nginx, mariadb and pure-ftpd during apt"
        web="nginx|mariadb|mysql|mysqld|pure-ftpd|pure-ftpd-mysql|pure-ftpd-ldap|"
    fi
    [ "$DRY_RUN" = 1 ] && return 0
    cat >"$POLICY" <<POLICY_EOF
#!/bin/sh
# cockpit-install: keep these as they are while Cockpit is installed
case "\$1" in ${web}postfix|postfix@*|dovecot|rspamd|redis-server|docker|containerd) exit 101 ;; esac
exit 0
POLICY_EOF
    chmod 755 "$POLICY"
    trap policy_unblock EXIT
}
policy_unblock() { [ -f "$POLICY" ] && grep -q cockpit-install "$POLICY" && rm -f "$POLICY"; return 0; }

# ------------------------------------------------------------------ apt repositories

add_repos() {
    local id codename
    id=$(os_field ID); codename=$(os_field VERSION_CODENAME)
    run "${APT[@]}" update
    run "${APT[@]}" install ca-certificates curl gnupg lsb-release apt-transport-https rsync zstd ufw sqlite3 openssl acl unzip python3 dnsutils
    run install -d -m 755 /etc/apt/keyrings

    if [ ! -f /etc/apt/sources.list.d/nginx.list ]; then
        info "nginx.org stable repository"
        run sh -c "curl -fsSL https://nginx.org/keys/nginx_signing.key | gpg --dearmor --yes -o /etc/apt/keyrings/nginx.gpg"
        run sh -c "echo 'deb [signed-by=/etc/apt/keyrings/nginx.gpg] https://nginx.org/packages/$id $codename nginx' > /etc/apt/sources.list.d/nginx.list"
        run sh -c "printf 'Package: *\nPin: origin nginx.org\nPin-Priority: 900\n' > /etc/apt/preferences.d/99nginx"
    fi
    if ! ls /etc/apt/sources.list.d/ 2>/dev/null | grep -qiE 'ondrej|sury'; then
        info "PHP repository (ondrej / sury)"
        if [ "$id" = ubuntu ]; then
            run "${APT[@]}" install software-properties-common
            run add-apt-repository -y ppa:ondrej/php
        else
            run sh -c "curl -fsSL https://packages.sury.org/php/apt.gpg -o /etc/apt/keyrings/sury-php.gpg"
            run sh -c "echo 'deb [signed-by=/etc/apt/keyrings/sury-php.gpg] https://packages.sury.org/php/ $codename main' > /etc/apt/sources.list.d/sury-php.list"
        fi
    fi
    if [ "$MARIADB" != distro ] && [ ! -f /etc/apt/sources.list.d/mariadb.list ]; then
        info "MariaDB $MARIADB LTS repository"
        run sh -c "curl -fsSL https://mariadb.org/mariadb_release_signing_key.pgp -o /etc/apt/keyrings/mariadb-keyring.pgp"
        run sh -c "echo 'deb [signed-by=/etc/apt/keyrings/mariadb-keyring.pgp] https://deb.mariadb.org/$MARIADB/$id $codename main' > /etc/apt/sources.list.d/mariadb.list"
    fi
    if ! have docker; then
        info "Docker repository"
        run sh -c "curl -fsSL https://download.docker.com/linux/$id/gpg | gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg"
        run sh -c "echo 'deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/$id $codename stable' > /etc/apt/sources.list.d/docker.list"
    fi
    run "${APT[@]}" update
}

php_packages() {
    local v out=()
    for v in $PHP_VERSIONS; do
        out+=("php$v-fpm" "php$v-cli" "php$v-mysql" "php$v-pgsql" "php$v-sqlite3" "php$v-mbstring" "php$v-xml" "php$v-curl"
              "php$v-zip" "php$v-gd" "php$v-intl" "php$v-bcmath" "php$v-soap" "php$v-imagick" "php$v-redis")
        case "$v" in 8.[5-9]) ;; *) out+=("php$v-opcache") ;; esac
    done
    printf '%s\n' "${out[@]}"
}

install_packages() {
    local pkgs
    mapfile -t pkgs < <(php_packages)
    pkgs+=(certbot python3-certbot-dns-cloudflare)
    [ "$WITH_PG" = 1 ] && pkgs+=(postgresql postgresql-client)
    have docker || pkgs+=(docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin)
    info "Installing PHP, certbot$( [ "$WITH_PG" = 1 ] && echo ", PostgreSQL")$(have docker || echo ", Docker")"
    run "${APT[@]}" install "${pkgs[@]}"
    if [ "$DEFER" = 1 ]; then
        info "Downloading (not installing) ${CONFLICTING[*]} for the cutover"
        run "${APT[@]}" install --download-only "${CONFLICTING[@]}"
    else
        install_conflicting
    fi
}

install_conflicting() {
    info "Installing ${CONFLICTING[*]}"
    run "${APT[@]}" install "${CONFLICTING[@]}"
    configure_nginx
    configure_pureftpd
}

# ------------------------------------------------------------------ configuration

configure_nginx() {
    [ -f /etc/nginx/nginx.conf ] || { [ "$DRY_RUN" = 1 ] && return 0; die "nginx is not installed"; }
    info "nginx: worker user $WEB_USER, cockpit includes"
    # nginx.org packages run as "nginx"; PHP-FPM pools and tenant folders use www-data
    run sed -i -E "s/^\s*user\s+[^;]+;/user $WEB_USER;/" /etc/nginx/nginx.conf
    grep -q 'server_names_hash_bucket_size' /etc/nginx/nginx.conf ||
        run sed -i -E 's/^(\s*)include\s+\/etc\/nginx\/conf\.d\/\*\.conf;/\1server_names_hash_bucket_size 128;\n\1include \/etc\/nginx\/conf.d\/*.conf;/' /etc/nginx/nginx.conf
    # the package's welcome page would answer for every unknown host on :80
    [ -f /etc/nginx/conf.d/default.conf ] && run mv /etc/nginx/conf.d/default.conf /etc/nginx/conf.d/default.conf.disabled
    run install -d -m 755 /etc/nginx/cockpit /etc/nginx/cockpit/sites /etc/nginx/cockpit/http /etc/nginx/cockpit/snippets
    run install -d -m 750 -o "$WEB_USER" -g adm /var/log/nginx/cockpit
    return 0
}

configure_pureftpd() {
    [ -d /etc/pure-ftpd/conf ] || { [ "$DRY_RUN" = 1 ] && return 0; warn "pure-ftpd not installed"; return 0; }
    info "Pure-FTPd: virtual users (PureDB), chroot, passive ports $PASSIVE_PORTS"
    local c=/etc/pure-ftpd/conf
    if [ "$DRY_RUN" != 1 ]; then
        echo yes >"$c/ChrootEveryone"
        echo yes >"$c/NoAnonymous"
        echo no >"$c/UnixAuthentication"
        echo no >"$c/PAMAuthentication"
        echo /etc/pure-ftpd/pureftpd.pdb >"$c/PureDB"
        echo "$PASSIVE_PORTS" >"$c/PassivePortRange"
        echo 1000 >"$c/MinUID"
        echo yes >"$c/DontResolve"
        echo 1 >"$c/TLS"
        echo "133 022" >"$c/Umask"
        ln -sf ../conf/PureDB /etc/pure-ftpd/auth/50puredb
        touch /etc/pure-ftpd/pureftpd.passwd
        chmod 600 /etc/pure-ftpd/pureftpd.passwd
        [ -f /etc/pure-ftpd/pureftpd.pdb ] || pure-pw mkdb /etc/pure-ftpd/pureftpd.pdb -f /etc/pure-ftpd/pureftpd.passwd
        if [ ! -f /etc/ssl/private/pure-ftpd.pem ]; then
            openssl req -x509 -nodes -newkey rsa:2048 -days 3650 -subj "/CN=$(hostname -f 2>/dev/null || hostname)" \
                -keyout /etc/ssl/private/pure-ftpd.pem -out /etc/ssl/private/pure-ftpd.pem >/dev/null 2>&1
            chmod 600 /etc/ssl/private/pure-ftpd.pem
        fi
    fi
    return 0
}

create_layout() {
    info "System user and folders"
    if ! id cockpit >/dev/null 2>&1; then
        run useradd --system --home-dir /var/lib/cockpit --no-create-home --shell /usr/sbin/nologin --comment "Neximus Cockpit" cockpit
    fi
    # NOTE: the docker group is root-equivalent; the API needs it for the Docker module (see docs/INSTALL.md)
    getent group docker >/dev/null && run usermod -aG docker cockpit
    run install -d -m 711 -o cockpit -g cockpit /var/lib/cockpit
    run install -d -m 750 -o cockpit -g cockpit /var/lib/cockpit/backups /var/lib/cockpit/stacks
    run install -d -m 755 -o root -g root /var/lib/cockpit/acme
    run install -d -m 750 -o root -g cockpit /etc/cockpit
    run install -d -m 700 -o root -g root /etc/cockpit/ssl
    run install -d -m 755 -o root -g root /var/www /var/www/users
    if [ ! -s /etc/cockpit/secret.key ] && [ "$DRY_RUN" != 1 ]; then
        ( umask 077; head -c 32 /dev/urandom | base64 >/etc/cockpit/secret.key )
        chown cockpit:cockpit /etc/cockpit/secret.key
        ok "new secret key /etc/cockpit/secret.key (back it up: it decrypts saved passwords)"
    fi
    if [ ! -f /etc/cockpit/cockpit.env ] && [ "$DRY_RUN" != 1 ]; then
        cat >/etc/cockpit/cockpit.env <<EOF
# Neximus Cockpit settings (read by cockpit.service and cockpit-agent.service)
COCKPIT_LISTEN=127.0.0.1:$API_PORT
COCKPIT_PANEL_PORT=$PANEL_PORT
COCKPIT_WEB_USER=$WEB_USER
EOF
        chmod 640 /etc/cockpit/cockpit.env; chown root:cockpit /etc/cockpit/cockpit.env
    fi
    if [ ! -f /etc/cockpit/db.env ] && [ "$DRY_RUN" != 1 ]; then
        ( umask 077; : >/etc/cockpit/db.env ); chown cockpit:cockpit /etc/cockpit/db.env
    fi
    # self-signed certificate of the panel port until a domain is attached
    if [ ! -f /etc/cockpit/ssl/panel/fullchain.pem ] && [ "$DRY_RUN" != 1 ]; then
        install -d -m 700 /etc/cockpit/ssl/panel
        openssl req -x509 -nodes -newkey rsa:2048 -days 3650 -subj "/CN=cockpit" \
            -keyout /etc/cockpit/ssl/panel/privkey.pem -out /etc/cockpit/ssl/panel/fullchain.pem >/dev/null 2>&1
        chmod 600 /etc/cockpit/ssl/panel/privkey.pem
    fi
}

install_binaries() {
    info "Binaries and services"
    run install -m 755 "$BIN_DIR/cockpit" /usr/local/bin/cockpit
    run install -m 755 "$BIN_DIR/cockpit-agent" /usr/local/bin/cockpit-agent
    local unit
    for unit in cockpit.service cockpit-agent.service; do
        if [ -f "$RELEASE/packaging/systemd/$unit" ]; then
            run install -m 644 "$RELEASE/packaging/systemd/$unit" "/etc/systemd/system/$unit"
        else
            warn "packaging/systemd/$unit missing from the release"
        fi
    done
    run systemctl daemon-reload
    run systemctl enable --now cockpit-agent.service
    run systemctl enable cockpit.service
    run systemctl restart cockpit.service
}

install_webmail() {
    # Webmail service (docs/WEBMAIL.md). Idempotent; never touches postfix/dovecot/rspamd.
    if [ ! -f "$BIN_DIR/cockpit-webmail" ]; then
        warn "bin/cockpit-webmail missing from the release: webmail skipped"
        return 0
    fi
    info "Webmail service"
    if ! id cockpit-webmail >/dev/null 2>&1; then
        run useradd --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin --comment "Cockpit Webmail" cockpit-webmail
    fi
    run install -m 755 "$BIN_DIR/cockpit-webmail" /usr/local/bin/cockpit-webmail
    run install -d -m 750 -o root -g cockpit /etc/cockpit
    if [ ! -f /etc/cockpit/webmail.toml ] && [ "$DRY_RUN" != 1 ]; then
        cat >/etc/cockpit/webmail.toml <<'EOT'
# Cockpit Webmail (see docs/WEBMAIL.md). Restart cockpit-webmail after changes.
listen = "127.0.0.1:7810"
imap = "127.0.0.1:993"          # implicit TLS (certificate not checked for loopback)
smtp = "127.0.0.1:587"          # submission, STARTTLS + AUTH as the mailbox user
sieve = "127.0.0.1:4190"        # ManageSieve; filters/auto-reply are off when it does not answer
max_upload_mb = 25
session_idle_minutes = 120
remember_days = 14
EOT
        chmod 640 /etc/cockpit/webmail.toml; chown root:cockpit /etc/cockpit/webmail.toml
    fi
    if [ -f "$RELEASE/packaging/systemd/cockpit-webmail.service" ]; then
        run install -m 644 "$RELEASE/packaging/systemd/cockpit-webmail.service" /etc/systemd/system/cockpit-webmail.service
    else
        warn "packaging/systemd/cockpit-webmail.service missing from the release"; return 0
    fi
    if [ -d /etc/fail2ban/filter.d ] && [ -f "$RELEASE/packaging/fail2ban/cockpit-webmail.conf" ]; then
        run install -m 644 "$RELEASE/packaging/fail2ban/cockpit-webmail.conf" /etc/fail2ban/filter.d/cockpit-webmail.conf
    fi
    run systemctl daemon-reload
    run systemctl enable cockpit-webmail.service
    run systemctl restart cockpit-webmail.service
    if [ "$DRY_RUN" != 1 ]; then
        local i code=000
        for i in $(seq 1 20); do
            code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:7810/api/session || true)
            [ "$code" = 401 ] && break
            sleep 0.5
        done
        if [ "$code" = 401 ]; then ok "webmail answers on 127.0.0.1:7810"; else warn "webmail did not answer (journalctl -u cockpit-webmail)"; fi
    fi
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
    run /usr/local/bin/cockpit-agent op "$1"
}

# the same for an operation that carries a password: never echoed or written to the log
agent_op_secret() {
    local label=$1 json=$2
    printf '%s  $ cockpit-agent op %s (password hidden)%s\n' "$C_DIM" "$label" "$C_OFF"
    _log_file "RUN  cockpit-agent op $label (password hidden)"
    [ "$DRY_RUN" = 1 ] && return 0
    /usr/local/bin/cockpit-agent op "$json" >/dev/null
}

bootstrap_web() {
    [ -f /etc/nginx/nginx.conf ] || return 0
    info "nginx base files (cockpit-agent bootstrap)"
    wait_for test -S /run/cockpit/agent.sock || warn "agent socket not up yet"
    run /usr/local/bin/cockpit-agent bootstrap --panel-port "$PANEL_PORT"
    if [ "$NO_START_WEB" = 1 ] && [ "$ONLY_CONFLICTING" = 0 ]; then
        info "nginx stays stopped (--no-start-web)"
    else
        run nginx -t
        run systemctl enable --now nginx
        run systemctl reload nginx
        have pure-ftpd-wrapper && run systemctl enable --now pure-ftpd || true
    fi
}

db_bootstrap() {
    systemctl is-active --quiet mariadb 2>/dev/null || [ "$DRY_RUN" = 1 ] || { warn "MariaDB is not running: database provisioning skipped"; return 0; }
    if grep -q '^COCKPIT_MARIADB_PASSWORD=' /etc/cockpit/db.env 2>/dev/null; then
        ok "MariaDB admin login exists"
    else
        info "MariaDB admin login for the panel (cockpit_admin)"
        local pw
        pw=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 28)
        agent_op_secret db_bootstrap/mariadb "{\"op\":\"db_bootstrap\",\"engine\":\"mariadb\",\"password\":\"$pw\"}"
        [ "$DRY_RUN" = 1 ] || echo "COCKPIT_MARIADB_PASSWORD=$pw" >>/etc/cockpit/db.env
    fi
    if [ "$WITH_PG" = 1 ] || systemctl is-active --quiet postgresql 2>/dev/null; then
        if ! grep -q '^COCKPIT_POSTGRES_PASSWORD=' /etc/cockpit/db.env 2>/dev/null; then
            info "PostgreSQL admin login for the panel"
            local pg
            pg=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 28)
            agent_op_secret db_bootstrap/postgres "{\"op\":\"db_bootstrap\",\"engine\":\"postgres\",\"password\":\"$pg\"}"
            [ "$DRY_RUN" = 1 ] || echo "COCKPIT_POSTGRES_PASSWORD=$pg" >>/etc/cockpit/db.env
        fi
    fi
    run systemctl restart cockpit.service
}

create_admin() {
    [ -n "$ADMIN_USER" ] || { warn "No --admin-user: create one later with: sudo -u cockpit cockpit admin --username NAME"; return 0; }
    wait_for test -f /var/lib/cockpit/cockpit.db || warn "panel database not created yet"
    if [ "$DRY_RUN" != 1 ] && [ -f /var/lib/cockpit/cockpit.db ] &&
        [ "$(sqlite3 /var/lib/cockpit/cockpit.db "SELECT COUNT(*) FROM users WHERE username = '$ADMIN_USER'" 2>/dev/null)" = 1 ]; then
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
    printf '%s\n' "$pw" | runuser -u cockpit -- env $(grep -v '^#' /etc/cockpit/cockpit.env | xargs) /usr/local/bin/cockpit "${args[@]}"
}

firewall() {
    [ "$SKIP_FW" = 1 ] && return 0
    have ufw || return 0
    info "Firewall (ufw): 22, 80, 443, 21, ${PASSIVE_PORTS/ /:}, $PANEL_PORT"
    local p
    # no 443/udp: the nginx files Cockpit writes do not enable HTTP/3 (QUIC)
    for p in 22/tcp 80/tcp 443/tcp 21/tcp "${PASSIVE_PORTS/ /:}/tcp" "$PANEL_PORT/tcp"; do
        run_quiet ufw allow "$p"
    done
    if ! ufw status 2>/dev/null | grep -q '^Status: active'; then
        if confirm "ufw is off. Turn it on (SSH 22 is allowed)?"; then
            run ufw --force enable
        fi
    fi
}

summary() {
    local ip
    ip=$(curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')
    echo
    ok "Neximus Cockpit is installed."
    echo "   Panel:  https://$ip:$PANEL_PORT/   (self-signed certificate until you attach a domain)"
    if [ -n "${GENERATED_PW:-}" ] && [ "$DRY_RUN" != 1 ]; then
        # never into logs or the journal: a root-only file
        ( umask 077; printf 'Neximus Cockpit\nuser: %s\npassword: %s\n' "$ADMIN_USER" "$GENERATED_PW" >/root/cockpit-admin-password.txt )
        echo "   Login:  $ADMIN_USER, password in /root/cockpit-admin-password.txt (root only; change it under Account, then delete the file)"
    fi
    echo "   Logs:   journalctl -u cockpit -u cockpit-agent"
    echo "   Keep a copy of /etc/cockpit/secret.key: saved passwords cannot be read without it."
}

# ------------------------------------------------------------------ main

preflight
if [ "$ONLY_WEBMAIL" = 1 ]; then
    install_webmail
    exit 0
fi
if [ "$ONLY_CONFLICTING" = 1 ]; then
    policy_block
    install_conflicting
    policy_unblock
    systemctl daemon-reload 2>/dev/null || true
    # the caller (migrate-aapanel.sh cutover) starts mariadb, restores data, then starts nginx and pure-ftpd
    exit 0
fi
if [ "$FINISH" = 1 ]; then
    configure_nginx
    configure_pureftpd
    bootstrap_web
    db_bootstrap
    exit 0
fi
policy_block
add_repos
install_packages
policy_unblock
create_layout
install_binaries
install_webmail
for v in $PHP_VERSIONS; do run systemctl enable --now "php$v-fpm"; done
if [ "$DEFER" = 0 ]; then
    systemctl is-active --quiet mariadb || run systemctl enable --now mariadb
    bootstrap_web
    db_bootstrap
fi
create_admin
firewall
summary
