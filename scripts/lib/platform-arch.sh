# shellcheck shell=bash
# Arch Linux steps of install.sh (sourced; install.sh calls arch_<step> through family_call). Official repositories
# only. Every install is `pacman -Syu --needed` (Arch supports no partial upgrades), pacman never starts or restarts
# services. PHP: two slots, `current` (package php) and `legacy` (php-legacy). Pure-FTPd runs in a panel-managed
# container (scripts/lib/ftp-container.sh). Firewall: ufw. docs/PLATFORMS.md, docs/INSTALL.md.
#
# Needs: lib/common.sh, lib/pkg.sh, install.sh's globals (PHP_VERSIONS, PHP_SET, WITH_PG, PASSIVE_PORTS...) and
# COCKPIT_* from platform_load.

# extensions the Debian packages enable and Arch ships as shared modules (enabled with the panel's own
# conf.d/cockpit-ext-<name>.ini files, the same files the PHP page switches; only those present and not loaded yet)
ARCH_PHP_EXTS="bcmath curl exif gd iconv intl mysqli pdo_mysql pdo_pgsql pdo_sqlite pgsql soap sodium sqlite3 zip"

arch_preflight() {
    if [ "${COCKPIT_PLATFORM_FALLBACK:-0}" = 1 ]; then
        [ "$DRY_RUN" = 1 ] || die "bin/neximus-agent of the release did not run: it holds the package names for Arch Linux (run the installer of a complete release, or pass --bin-dir)"
        warn "no platform table from bin/neximus-agent (dry run): package lists are empty"
    fi
    info "Arch Linux: packages come with a full system upgrade (pacman -Syu); updates are reported, never installed automatically"
}

# --php on Arch: current | legacy | x.y (matched against the versions of the php / php-legacy packages)
arch_php_check() {
    case "$1" in
        current|legacy) return 0 ;;
        [5-9].[0-9]) return 0 ;;
        *) die "Bad PHP version $1 (Arch: current, legacy or the x.y of one of them)" ;;
    esac
}

# the x.y of a repository package (pacman -Si), empty when unknown
arch_pkg_xy() {
    pacman -Si "$1" 2>/dev/null | awk -F': ' '/^Version/ {split($2, v, "."); print v[1] "." v[2]; exit}'
}

# PHP_VERSIONS -> slots (current legacy); x.y must be the version of one of the two packages
arch_resolve_php() {
    local v cur leg out=()
    if [ "${PHP_SET:-0}" != 1 ]; then
        PHP_VERSIONS=current
        return 0
    fi
    cur=$(arch_pkg_xy php); leg=$(arch_pkg_xy php-legacy)
    for v in $PHP_VERSIONS; do
        case "$v" in
            current|legacy) ;;
            *)
                if [ "$v" = "$cur" ]; then v=current
                elif [ "$v" = "$leg" ]; then v=legacy
                elif [ "$DRY_RUN" = 1 ] && [ -z "$cur" ]; then v=current
                else die "PHP $v is not in Arch's repositories: php is ${cur:-?}, php-legacy is ${leg:-?} (--php current / legacy)"
                fi ;;
        esac
        [[ " ${out[*]} " == *" $v "* ]] || out+=("$v")
    done
    PHP_VERSIONS=${out[*]}
}

# slot -> the platform key (CURRENT / LEGACY)
arch_php_key() { echo "${1^^}"; }

arch_php_unit() {
    local var
    var=COCKPIT_PHP_UNIT_$(arch_php_key "$1")
    echo "${!var:-php-fpm}"
}

arch_php_packages() {
    local s var pk out=()
    for s in $PHP_VERSIONS; do
        var=COCKPIT_PHP_PKGS_$(arch_php_key "$s")
        read -r -a pk <<<"${!var:-}"
        out+=("${pk[@]}")
    done
    printf '%s\n' "${out[@]}"
}

arch_add_repos() {
    # official repositories only: nothing to add. The first install upgrades the whole system.
    info "Base packages (pacman -Syu: full system upgrade first)"
    # diffutils (cmp, diff): used by the panel's scripts; logrotate: rotates /var/log/nginx (nginx ships the rule);
    # neither is in Arch's base system
    # shellcheck disable=SC2086
    pkg_install $COCKPIT_PKGS_BASE diffutils logrotate
}

arch_packages() {
    local pkgs
    arch_resolve_php
    mapfile -t pkgs < <(arch_php_packages)
    # shellcheck disable=SC2206
    pkgs+=($COCKPIT_PKGS_CERTBOT)
    # shellcheck disable=SC2206
    [ "$WITH_PG" = 1 ] && pkgs+=($COCKPIT_PKGS_POSTGRESQL)
    # shellcheck disable=SC2206
    have docker || pkgs+=($COCKPIT_PKGS_DOCKER)
    info "Installing PHP ($PHP_VERSIONS), certbot$( [ "$WITH_PG" = 1 ] && echo ", PostgreSQL")$(have docker || echo ", Docker")"
    pkg_install "${pkgs[@]}"
    if [ "$DEFER" = 1 ]; then
        die "--defer-conflicting is for the in-place aaPanel migration on Debian/Ubuntu only"
    fi
    arch_install_conflicting
}

arch_install_conflicting() {
    info "Installing nginx and MariaDB"
    # shellcheck disable=SC2086
    pkg_install $COCKPIT_PKGS_NGINX $COCKPIT_PKGS_MARIADB
    # nginx.conf gets error_log / access_log under /var/log/nginx (nginx_conf_normalize): the Logs page and Fail2ban
    run install -d -m 755 /var/log/nginx
    configure_nginx
}

# pacman starts nothing: initialise the databases and enable the services the panel relies on
arch_post_packages() {
    platform_tmpfiles
    run systemctl enable --now "${COCKPIT_UNIT_CRON:-cronie}" || warn "cron (${COCKPIT_UNIT_CRON:-cronie}) did not start"
    run systemctl enable --now logrotate.timer || warn "logrotate.timer could not be enabled: /var/log/nginx is not rotated"
    if have docker; then run systemctl enable --now docker || warn "Docker did not start (journalctl -u docker)"; fi
    certbot_timer_enable
    arch_php_extensions
    if [ ! -d /var/lib/mysql/mysql ]; then
        info "MariaDB: new data directory /var/lib/mysql"
        run mariadb-install-db --user=mysql --basedir=/usr --datadir=/var/lib/mysql --skip-test-db
    fi
    if [ "$WITH_PG" = 1 ]; then arch_pg_init; fi
    # Pure-FTPd needs Docker running (a container on Arch)
    arch_ftp_configure
}

arch_php_extensions() {
    local s cli var conf extdir loaded e n
    for s in $PHP_VERSIONS; do
        n=0
        var=COCKPIT_PHP_CLI_BIN_$(arch_php_key "$s"); cli=${!var:-}
        var=COCKPIT_PHP_POOL_DIR_$(arch_php_key "$s"); conf=${!var:-}
        conf=${conf%/php-fpm.d}/conf.d
        if [ "$DRY_RUN" = 1 ] && [ ! -x "$cli" ]; then
            info "PHP ($s): would enable $ARCH_PHP_EXTS in $conf"
            continue
        fi
        [ -x "$cli" ] || { warn "PHP $s: $cli not found"; continue; }
        extdir=$("$cli" -r 'echo ini_get("extension_dir");' 2>/dev/null) || continue
        loaded=$("$cli" -m 2>/dev/null)
        for e in $ARCH_PHP_EXTS; do
            [ -f "$extdir/$e.so" ] || continue
            grep -qix "$e" <<<"$loaded" && continue
            [ "$n" -gt 0 ] || run install -d -m 755 "$conf"
            [ "$DRY_RUN" = 1 ] || printf '; Neximus Cockpit: extension switched on by install.sh (PHP page)\nextension=%s\n' "$e" >"$conf/cockpit-ext-$e.ini"
            n=$((n + 1))
        done
        [ "$n" = 0 ] || info "PHP ($s): $n extension(s) switched on ($conf/cockpit-ext-*.ini)"
    done
    return 0
}

arch_pg_init() {
    local data=${COCKPIT_PG_DATA_DIR:-/var/lib/postgres/data}
    if [ ! -f "$data/PG_VERSION" ]; then
        info "PostgreSQL: new cluster in $data (local: peer, TCP: scram-sha-256)"
        run install -d -m 700 -o postgres -g postgres "$data"
        run runuser -u postgres -- initdb --locale=C.UTF-8 --encoding=UTF8 --auth-local=peer --auth-host=scram-sha-256 -D "$data"
    fi
    pg_include_dir "$data"
    run systemctl enable --now "${COCKPIT_UNIT_POSTGRESQL:-postgresql}"
}

arch_nginx_conf() { nginx_conf_normalize; }

# Pure-FTPd in a container: scripts/lib/ftp-container.sh (built from packaging/pure-ftpd) when the release has it
arch_ftp_configure() {
    if ! declare -F ftp_container_install >/dev/null; then
        warn "Pure-FTPd on Arch runs in a container set up by scripts/lib/ftp-container.sh, which this release does not have: FTP skipped"
        return 0
    fi
    info "Pure-FTPd (container ${COCKPIT_FTP_UNIT:-neximus-pure-ftpd}): virtual users (PureDB), chroot, passive ports $PASSIVE_PORTS"
    if declare -F ftp_container_build >/dev/null; then
        ftp_container_build || { warn "the Pure-FTPd image could not be built: FTP skipped"; return 0; }
    fi
    ftp_container_install || warn "the Pure-FTPd container could not be set up: FTP skipped"
    return 0
}

arch_ftp_start() {
    local unit=${COCKPIT_FTP_UNIT:-neximus-pure-ftpd}
    if systemctl cat "$unit.service" >/dev/null 2>&1; then
        run systemctl enable --now "$unit" || warn "$unit did not start (journalctl -u $unit)"
    fi
    return 0
}

arch_firewall() {
    local p extra=()
    for p in $(sshd_extra_ports); do extra+=("$p/tcp"); done
    firewall_ufw "${extra[@]}"
    # Arch does not enable ufw.service with the package: without it the rules are gone after a reboot
    if [ "$DRY_RUN" = 1 ] || grep -q '^Status: active' <<<"$(ufw status 2>/dev/null)"; then
        run systemctl enable ufw
    fi
    return 0
}

arch_mail_firewall() { mail_firewall; }
