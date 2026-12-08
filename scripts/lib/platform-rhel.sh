# shellcheck shell=bash
# RHEL family steps of install.sh: Rocky Linux / AlmaLinux / RHEL 8, 9, 10 and CentOS Stream 9, 10 (sourced;
# install.sh calls rhel_<step> through family_call). Names, packages and repository URLs come from the platform table
# (`neximus-agent platform --format sh`, COCKPIT_*); the procedures are here. docs/PLATFORMS.md, docs/INSTALL.md.
#
# Repositories: EPEL + CRB (PowerTools on EL8), Remi (PHP as SCL packages php<XY>-php-*, several versions side by
# side), nginx.org, rpm.mariadb.org (EL8/9; EL10: the distro's MariaDB), Docker CE. Firewall: firewalld (never
# --reload: it would drop Fail2ban's runtime bans). SELinux: scripts/lib/selinux.sh (install.sh calls it).
#
# Needs: lib/common.sh, lib/pkg.sh, install.sh's globals (PHP_VERSIONS, MARIADB, WITH_PG, PASSIVE_PORTS, PANEL_PORT,
# WITH_MAIL, SKIP_FW, RELEASE...) and COCKPIT_* from platform_load.

RHEL_MARIADB_PKGS=()
RHEL_CERTBOT_VENV=/opt/neximus/certbot

rhel_preflight() {
    if [ "${COCKPIT_PLATFORM_FALLBACK:-0}" = 1 ]; then
        [ "$DRY_RUN" = 1 ] || die "bin/neximus-agent of the release did not run: it holds the package names for $COCKPIT_OS_PRETTY (run the installer of a complete release, or pass --bin-dir)"
        warn "no platform table from bin/neximus-agent (dry run): package lists are empty"
    fi
    if [ "${COCKPIT_REPO_CRB_TOOL:-}" = subscription-manager ] && [ "$DRY_RUN" != 1 ]; then
        subscription-manager identity >/dev/null 2>&1 ||
            die "Register this Red Hat system first (subscription-manager register): EPEL needs the CodeReady Builder repository ($COCKPIT_REPO_CRB)."
    fi
    if [ "${COCKPIT_OS_STREAM:-0}" = 1 ]; then
        info "CentOS Stream: security updates are checked and reported, not installed automatically (Stream publishes no errata)"
    fi
    case "${COCKPIT_SELINUX:-}" in
        enforcing|permissive)
            info "SELinux: $COCKPIT_SELINUX"
            [ -f "$HERE/lib/selinux.sh" ] || warn "this release has no scripts/lib/selinux.sh: file labels and booleans for nginx, PHP-FPM and Pure-FTPd are not set (expect SELinux denials)" ;;
        *) info "SELinux: ${COCKPIT_SELINUX:-unknown}" ;;
    esac
    if rpm -q --quiet cockpit-ws 2>/dev/null; then
        info "The RHEL web console (cockpit-ws, port 9090) is installed: it stays as it is (Neximus Cockpit uses its own names)"
    fi
    rhel_cgroup_check
}

# EL8 boots with cgroup v1: app memory limits and container metrics need v2 (one kernel argument + one reboot)
# shellcheck disable=SC2034  # REBOOT_NEEDED is install.sh's
rhel_cgroup_check() {
    if [ "${COCKPIT_CGROUP_V2:-}" = 1 ] || { [ -z "${COCKPIT_CGROUP_V2:-}" ] && [ -f /sys/fs/cgroup/cgroup.controllers ]; }; then
        return 0
    fi
    if [ "${COCKPIT_OS_MAJOR:-0}" != 8 ]; then
        warn "this server runs cgroup v1: app memory limits and container metrics do not work (boot with systemd.unified_cgroup_hierarchy=1)"
        return 0
    fi
    if systemd-detect-virt --container --quiet 2>/dev/null; then
        warn "cgroup v1 inside a container: the kernel's cgroup mode is the host's (not changed)"
        return 0
    fi
    if grubby --info=ALL 2>/dev/null | grep -q 'systemd.unified_cgroup_hierarchy=1'; then
        REBOOT_NEEDED="cgroup v2 is configured for the next boot (systemd.unified_cgroup_hierarchy=1)"
        warn "cgroup v2 is set for the next boot: reboot the server to finish (app memory limits and container metrics until then: off)"
        return 0
    fi
    info "EL8 boots with cgroup v1: app memory limits and Docker container metrics need cgroup v2"
    if confirm "Switch the kernel to cgroup v2 (grubby, takes effect after ONE reboot)?"; then
        run grubby --update-kernel=ALL --args=systemd.unified_cgroup_hierarchy=1
        REBOOT_NEEDED="cgroup v2 was switched on (grubby --update-kernel=ALL --args=systemd.unified_cgroup_hierarchy=1)"
        warn "REBOOT NEEDED: the installation continues now; reboot the server afterwards to run on cgroup v2"
    else
        warn "staying on cgroup v1: app memory limits and container metrics will not work (switch later: grubby --update-kernel=ALL --args=systemd.unified_cgroup_hierarchy=1; reboot)"
    fi
}

# ------------------------------------------------------------------ repositories

# rhel_repo_text ID NAME BASEURL GPGKEY: a .repo file (module_hotfixes: the packages win over AppStream modules)
rhel_repo_text() {
    cat <<EOF
# Neximus Cockpit (install.sh)
[$1]
name=$2
baseurl=$3
gpgcheck=1
gpgkey=$4
enabled=1
module_hotfixes=1
EOF
}

# rhel_write_repo FILE ID NAME BASEURL GPGKEY
rhel_write_repo() {
    local file=$1; shift
    printf '%s  $ write %s [%s] %s%s\n' "$C_DIM" "$file" "$1" "$3" "$C_OFF"
    _log_file "WRITE $file [$1] $3"
    [ "$DRY_RUN" = 1 ] && return 0
    rhel_repo_text "$@" >"$file"
    chmod 644 "$file"
}

# rhel_probe_repo ID FILE: the repository must answer (a distro version it does not build yet: 404) - else removed
rhel_probe_repo() {
    [ "$DRY_RUN" = 1 ] && return 0
    if dnf -q makecache --disablerepo='*' --enablerepo="$1" >/dev/null 2>&1; then
        return 0
    fi
    rm -f "$2"
    return 1
}

rhel_repo_enabled() {
    grep -qx "$1" <<<"$(dnf -q repolist --enabled 2>/dev/null | awk '{print $1}')"
}

# EL8's default AppStream nginx is 1.14, too old for the panel's files (ssl_reject_handshake needs 1.19.4): a newer
# module stream instead (EL9: 1.20 by default, EL10: 1.26)
rhel_nginx_appstream() {
    [ "${COCKPIT_OS_MAJOR:-0}" = 8 ] || return 0
    local stream
    for stream in nginx:1.24 nginx:1.22; do
        if run dnf -y module enable "$stream"; then return 0; fi
    done
    warn "no nginx module stream >= 1.22 could be enabled: nginx 1.14 is too old for the panel's configuration"
    return 0
}

# the MariaDB.repo base URL for --mariadb VERSION (the table has 10.11)
rhel_mariadb_baseurl() {
    local u=$COCKPIT_REPO_MARIADB_BASEURL
    printf '%s\n' "${u//\/10.11\//\/$MARIADB\/}"
}

rhel_add_repos() {
    # shellcheck disable=SC2086
    pkg_install $COCKPIT_PKGS_BASE

    if ! pkg_installed epel-release; then
        info "EPEL repository"
        if [ "$COCKPIT_REPO_EPEL" = epel-release ]; then
            pkg_install epel-release ||
                pkg_install "https://dl.fedoraproject.org/pub/epel/epel-release-latest-$COCKPIT_OS_MAJOR.noarch.rpm"
        else
            pkg_install "$COCKPIT_REPO_EPEL"
        fi
    fi
    if [ -n "${COCKPIT_REPO_CRB:-}" ] && ! rhel_repo_enabled "$COCKPIT_REPO_CRB"; then
        info "CodeReady Builder repository ($COCKPIT_REPO_CRB, needed by EPEL)"
        case "$COCKPIT_REPO_CRB_TOOL" in
            subscription-manager) run subscription-manager repos --enable "$COCKPIT_REPO_CRB" ;;
            *) run dnf config-manager --set-enabled "$COCKPIT_REPO_CRB" ;;
        esac
    fi
    if ! pkg_installed remi-release; then
        info "Remi repository (PHP as php<XY>-php-* packages, several versions side by side)"
        pkg_install "$COCKPIT_REPO_REMI"
    fi
    if [ -n "${COCKPIT_REPO_NGINX_BASEURL:-}" ] && [ ! -f /etc/yum.repos.d/nginx.repo ]; then
        info "nginx.org stable repository"
        rhel_write_repo /etc/yum.repos.d/nginx.repo nginx-stable "nginx stable (nginx.org)" \
            "$COCKPIT_REPO_NGINX_BASEURL" "$COCKPIT_REPO_NGINX_GPGKEY"
        if ! rhel_probe_repo nginx-stable /etc/yum.repos.d/nginx.repo; then
            warn "nginx.org did not answer (unreachable, or no packages for EL$COCKPIT_OS_MAJOR): the distro's nginx is used"
            rhel_nginx_appstream
        fi
    fi

    # MariaDB: rpm.mariadb.org (EL8/9) or the distro's packages (EL10, --mariadb distro)
    read -r -a RHEL_MARIADB_PKGS <<<"$COCKPIT_PKGS_MARIADB"
    if [ "$MARIADB" = distro ]; then
        RHEL_MARIADB_PKGS=(mariadb-server mariadb)
    elif [ -n "${COCKPIT_REPO_MARIADB_BASEURL:-}" ]; then
        if [ ! -f /etc/yum.repos.d/MariaDB.repo ]; then
            info "MariaDB $MARIADB LTS repository"
            if [ "${COCKPIT_REPO_MARIADB_MODULE_DISABLE:-0}" = 1 ]; then
                run dnf -y module disable mariadb mysql
            fi
            rhel_write_repo /etc/yum.repos.d/MariaDB.repo mariadb "MariaDB $MARIADB (rpm.mariadb.org)" \
                "$(rhel_mariadb_baseurl)" "$COCKPIT_REPO_MARIADB_GPGKEY"
            if ! rhel_probe_repo mariadb /etc/yum.repos.d/MariaDB.repo; then
                warn "rpm.mariadb.org has no MariaDB $MARIADB for EL$COCKPIT_OS_MAJOR: the distro's MariaDB is used"
                RHEL_MARIADB_PKGS=(mariadb-server mariadb)
            fi
        fi
    else
        info "MariaDB: the distro's packages (no rpm.mariadb.org repository for EL$COCKPIT_OS_MAJOR in this release)"
    fi

    if ! have docker && [ -n "${COCKPIT_REPO_DOCKER:-}" ] && [ ! -f /etc/yum.repos.d/docker-ce.repo ]; then
        info "Docker repository"
        run curl -fsSL --retry 3 -o /etc/yum.repos.d/docker-ce.repo "$COCKPIT_REPO_DOCKER"
    fi
    pkg_refresh
}

# ------------------------------------------------------------------ packages

# 8.3 -> 83 (the Remi key)
rhel_php_key() { echo "${1//./}"; }

# rhel_php_check VERSION: dies for a version the platform table does not offer (called by preflight, not in $(...))
rhel_php_check() {
    local var
    [[ "$1" =~ ^[5-9]\.[0-9]$ ]] || die "Bad PHP version $1"
    var=COCKPIT_PHP_UNIT_$(rhel_php_key "$1")
    [ -n "${!var:-}" ] || [ "${COCKPIT_PLATFORM_FALLBACK:-0}" = 1 ] ||
        die "PHP $1 is not offered on $COCKPIT_OS_PRETTY (offered: $(rhel_php_offered))"
}
rhel_php_offered() {
    local k out=()
    for k in ${COCKPIT_PHP_KEYS:-}; do out+=("${k:0:1}.${k:1}"); done
    echo "${out[*]}"
}

rhel_php_unit() {
    local var
    var=COCKPIT_PHP_UNIT_$(rhel_php_key "$1")
    echo "${!var}"
}

# the platform's PHP packages + pdo (sqlite), soap and process (posix, pcntl) like the Debian list
rhel_php_packages() {
    local v k var pk out=()
    for v in $PHP_VERSIONS; do
        k=$(rhel_php_key "$v")
        var=COCKPIT_PHP_PKGS_$k
        read -r -a pk <<<"${!var:-}"
        out+=("${pk[@]}" "php$k-php-pdo" "php$k-php-soap" "php$k-php-process")
    done
    # once each, in order (the table may list some of the extras already)
    printf '%s\n' "${out[@]}" | awk '!seen[$0]++'
}

rhel_packages() {
    local php
    mapfile -t php < <(rhel_php_packages)
    info "Installing PHP $PHP_VERSIONS (Remi)"
    pkg_install "${php[@]}"

    info "Installing certbot"
    # shellcheck disable=SC2086
    pkg_install $COCKPIT_PKGS_CERTBOT || rhel_certbot_venv

    # the panel's automatic security updates drive dnf-automatic (CentOS Stream: check + notify only)
    if [ "${COCKPIT_AUTO_UPDATES:-}" = dnf-automatic ]; then
        pkg_install dnf-automatic || warn "dnf-automatic could not be installed: automatic security updates will not work"
    fi

    if [ "$WITH_PG" = 1 ]; then
        info "Installing PostgreSQL"
        if [ -n "${COCKPIT_REPO_POSTGRESQL_MODULE:-}" ]; then
            run dnf -y module enable "$COCKPIT_REPO_POSTGRESQL_MODULE" ||
                warn "dnf module enable $COCKPIT_REPO_POSTGRESQL_MODULE failed (another stream is enabled?): the enabled stream is used"
        fi
        # shellcheck disable=SC2086
        pkg_install $COCKPIT_PKGS_POSTGRESQL
    fi
    have docker || rhel_docker

    if [ "$DEFER" = 1 ]; then
        die "--defer-conflicting is for the in-place aaPanel migration on Debian/Ubuntu only"
    fi
    rhel_install_conflicting
}

# EPEL has no certbot for this version: a virtualenv (pip) in /opt/neximus/certbot, renewed by neximus-certbot.timer
# shellcheck disable=SC2034  # CERTBOT_TIMER is install.sh's
rhel_certbot_venv() {
    warn "certbot is not in the repositories here: installing it with pip into $RHEL_CERTBOT_VENV"
    run python3 -m venv "$RHEL_CERTBOT_VENV" &&
        run "$RHEL_CERTBOT_VENV/bin/pip" install --quiet --upgrade pip certbot certbot-dns-cloudflare &&
        run ln -sfn "$RHEL_CERTBOT_VENV/bin/certbot" /usr/local/bin/certbot &&
        { CERTBOT_TIMER=neximus-certbot.timer; return 0; }
    warn "certbot could not be installed: Let's Encrypt certificates will not work until it is (dnf install certbot)"
    return 0
}

rhel_docker() {
    local p conflicts=()
    info "Installing Docker"
    for p in ${COCKPIT_REPO_DOCKER_CONFLICTS:-}; do
        pkg_installed "$p" && conflicts+=("$p")
    done
    if [ ${#conflicts[@]} -gt 0 ]; then
        warn "Docker CE cannot be installed next to ${conflicts[*]} (EL8 container-tools)"
        if confirm "Remove ${conflicts[*]} (containers run by podman stop working) and install Docker CE?"; then
            run dnf -y remove --noautoremove "${conflicts[@]}"
        else
            warn "Docker skipped: the Docker, app and FTP-in-container features will not work"
            return 0
        fi
    fi
    # shellcheck disable=SC2086
    pkg_install $COCKPIT_PKGS_DOCKER ||
        warn "Docker could not be installed (download.docker.com for EL$COCKPIT_OS_MAJOR?): the Docker and app menus will not work until it is"
    return 0
}

rhel_install_conflicting() {
    info "Installing nginx, MariaDB and Pure-FTPd"
    # shellcheck disable=SC2086
    pkg_install $COCKPIT_PKGS_NGINX "${RHEL_MARIADB_PKGS[@]}"
    local p
    for p in $COCKPIT_PKGS_PURE_FTPD; do
        pkg_install "$p" || warn "$p could not be installed (EPEL): FTP accounts may not work"
    done
    configure_nginx
    rhel_ftp_configure
}

# RPM scriptlets do not start services: enable what the packages installed
rhel_post_packages() {
    platform_tmpfiles
    run systemctl enable --now "${COCKPIT_UNIT_CRON:-crond}" || warn "cron (${COCKPIT_UNIT_CRON:-crond}) did not start"
    if have docker; then run systemctl enable --now docker || warn "Docker did not start (journalctl -u docker)"; fi
    certbot_timer_enable
    rhel_php_cli_link
    if [ "$WITH_PG" = 1 ]; then rhel_pg_init; fi
    return 0
}

# Remi's SCL builds have no /usr/bin/php: /usr/local/bin/php -> the first --php version (the panel may change it)
rhel_php_cli_link() {
    local v var
    v=${PHP_VERSIONS%% *}
    var=COCKPIT_PHP_CLI_BIN_$(rhel_php_key "$v")
    [ -e /usr/local/bin/php ] || [ -L /usr/local/bin/php ] || run ln -s "${!var}" /usr/local/bin/php
    return 0
}

rhel_pg_init() {
    local data=${COCKPIT_PG_DATA_DIR:-/var/lib/pgsql/data}
    if [ ! -f "$data/PG_VERSION" ]; then
        info "PostgreSQL: new cluster in $data (local: peer, TCP: scram-sha-256)"
        run env PGSETUP_INITDB_OPTIONS="--auth-local=peer --auth-host=scram-sha-256" postgresql-setup --initdb
    fi
    pg_include_dir "$data"
    run systemctl enable --now "${COCKPIT_UNIT_POSTGRESQL:-postgresql}"
}

rhel_nginx_conf() { nginx_conf_normalize; }

# ------------------------------------------------------------------ Pure-FTPd (EPEL: one config file)

# conf_set_kv FILE KEY VALUE: "Key value" lines of pure-ftpd.conf; replaces the active line, else appends one
conf_set_kv() {
    local tmp
    tmp=$(mktemp)
    awk -v k="$2" -v v="$3" '
        $1 == k { if (!done) print k " " v; done = 1; next }
        { print }
        END { if (!done) print k " " v }' "$1" >"$tmp" && { [ "$(cat "$tmp")" = "$(cat "$1")" ] || cat "$tmp" >"$1"; }
    rm -f "$tmp"
}

rhel_ftp_configure() {
    local f=${COCKPIT_FTP_CONF:-/etc/pure-ftpd/pure-ftpd.conf} cert=${COCKPIT_FTP_CERT:-/etc/neximus/ssl/pure-ftpd.pem}
    [ -f "$f" ] || { [ "$DRY_RUN" = 1 ] && return 0; warn "pure-ftpd not installed"; return 0; }
    info "Pure-FTPd: virtual users (PureDB), chroot, passive ports $PASSIVE_PORTS"
    [ "$DRY_RUN" = 1 ] && return 0
    [ -f "$f.neximus-orig" ] || cp -p "$f" "$f.neximus-orig"
    local before
    before=$(ftp_conf_sum "$f")
    conf_set_kv "$f" ChrootEveryone yes
    conf_set_kv "$f" NoAnonymous yes
    conf_set_kv "$f" UnixAuthentication no
    conf_set_kv "$f" PAMAuthentication no
    conf_set_kv "$f" PureDB /etc/pure-ftpd/pureftpd.pdb
    conf_set_kv "$f" PassivePortRange "$PASSIVE_PORTS"
    conf_set_kv "$f" MinUID 1000
    conf_set_kv "$f" DontResolve yes
    conf_set_kv "$f" TLS 1
    conf_set_kv "$f" Umask 133:022
    conf_set_kv "$f" CertFile "$cert"
    touch /etc/pure-ftpd/pureftpd.passwd
    chmod 600 /etc/pure-ftpd/pureftpd.passwd
    [ -f /etc/pure-ftpd/pureftpd.pdb ] || pure-pw mkdb /etc/pure-ftpd/pureftpd.pdb -f /etc/pure-ftpd/pureftpd.passwd
    if [ ! -f "$cert" ]; then
        install -d -m 700 "$(dirname "$cert")"
        openssl req -x509 -nodes -newkey rsa:2048 -days 3650 -subj "/CN=$(host_fqdn)" \
            -keyout "$cert" -out "$cert" >/dev/null 2>&1
        chmod 600 "$cert"
    fi
    [ "$before" = "$(ftp_conf_sum "$f")" ] || FTP_CONF_CHANGED=1
    return 0
}

rhel_ftp_start() {
    local unit=${COCKPIT_FTP_UNIT:-pure-ftpd}
    have pure-ftpd || return 0
    run systemctl enable --now "$unit" || true
    if [ "${FTP_CONF_CHANGED:-0}" = 1 ] || ftp_stale "$unit" "${COCKPIT_FTP_CONF:-/etc/pure-ftpd/pure-ftpd.conf}"; then
        run systemctl restart "$unit" || true
    fi
    return 0
}

# ------------------------------------------------------------------ firewalld

# the zone of the default-route interface, else the default zone
rhel_fw_zone() {
    local dev z=""
    dev=$(ip -4 route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
    [ -n "$dev" ] && z=$(firewall-cmd --get-zone-of-interface="$dev" 2>/dev/null) || true
    [ -n "$z" ] || z=$(firewall-cmd --get-default-zone 2>/dev/null || firewall-offline-cmd --get-default-zone 2>/dev/null || echo public)
    echo "$z"
}


# rhel_fw_args [mail]: one firewall-cmd argument per line (the ufw rules of Debian)
rhel_fw_args() {
    local p
    printf '%s\n' --add-service=ssh --add-service=http --add-service=https --add-service=ftp \
        "--add-port=${PASSIVE_PORTS/ /-}/tcp" "--add-port=$PANEL_PORT/tcp"
    for p in $(sshd_extra_ports); do echo "--add-port=$p/tcp"; done
    if [ "${1:-}" = mail ]; then
        for p in ${MAIL_PORTS_PUBLIC:-}; do echo "--add-port=$p/tcp"; done
    fi
}

# rhel_fw_apply ARG...: runtime and permanent (never --reload: Fail2ban's bans live in the runtime config only)
rhel_fw_apply() {
    local zone a
    if systemctl is-active --quiet firewalld 2>/dev/null || [ "$DRY_RUN" = 1 ]; then
        zone=$(rhel_fw_zone)
        for a in "$@"; do
            run_quiet firewall-cmd --zone="$zone" "$a" || warn "firewall-cmd --zone=$zone $a failed"
            run_quiet firewall-cmd --permanent --zone="$zone" "$a" || warn "firewall-cmd --permanent --zone=$zone $a failed"
        done
    elif have firewall-offline-cmd; then
        zone=$(rhel_fw_zone)
        for a in "$@"; do
            run_quiet firewall-offline-cmd --zone="$zone" "$a" || warn "firewall-offline-cmd --zone=$zone $a failed"
        done
    fi
}

rhel_firewall() {
    have firewall-cmd || { warn "firewalld is not installed: no firewall rules written"; return 0; }
    local mail="" args
    [ "$WITH_MAIL" = 1 ] && [ "${MAIL_SKIPPED:-0}" != 1 ] && mail=mail
    mapfile -t args < <(rhel_fw_args "$mail")
    info "Firewall (firewalld): ssh, http, https, ftp, ${PASSIVE_PORTS/ /-}, $PANEL_PORT${mail:+, mail ports ${MAIL_PORTS_PUBLIC// /, }}"
    rhel_fw_apply "${args[@]}"
    if ! systemctl is-active --quiet firewalld 2>/dev/null; then
        # the rules are written (offline) before the start: SSH is never cut off
        if confirm "firewalld is off. Turn it on (SSH stays allowed)?"; then
            run systemctl unmask firewalld
            run systemctl enable --now firewalld || warn "firewalld did not start (journalctl -u firewalld)"
        fi
    fi
    return 0
}

rhel_mail_firewall() {
    [ "${MAIL_SKIPPED:-0}" = 1 ] && return 0
    have firewall-cmd || return 0
    local p args=()
    info "Firewall (firewalld): mail ports ${MAIL_PORTS_PUBLIC// /, } (never 4190, 11332, 11334)"
    for p in ${MAIL_PORTS_PUBLIC:-}; do args+=("--add-port=$p/tcp"); done
    rhel_fw_apply "${args[@]}"
}
