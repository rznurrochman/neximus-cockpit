# shellcheck shell=bash
# Debian / Ubuntu steps of install.sh (sourced; install.sh calls debian_<step> through family_call).
# This is the installer as it was before the RHEL/Arch port, moved here unchanged: a run on Ubuntu 22.04 / 24.04 or
# Debian 12 does exactly the same as before (same repositories, packages, files and messages).
#
# Needs: lib/common.sh, lib/pkg.sh, install.sh's globals (PHP_VERSIONS, MARIADB, WITH_PG, DEFER, PASSIVE_PORTS...)
# and COCKPIT_* from platform_load.

DEBIAN_CONFLICTING=(nginx mariadb-server mariadb-client pure-ftpd)

debian_preflight() { return 0; }

debian_add_repos() {
    local id codename
    id=$COCKPIT_OS_ID; codename=$COCKPIT_OS_CODENAME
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

debian_php_packages() {
    local v out=()
    for v in $PHP_VERSIONS; do
        out+=("php$v-fpm" "php$v-cli" "php$v-mysql" "php$v-pgsql" "php$v-sqlite3" "php$v-mbstring" "php$v-xml" "php$v-curl"
              "php$v-zip" "php$v-gd" "php$v-intl" "php$v-bcmath" "php$v-soap" "php$v-imagick" "php$v-redis")
        case "$v" in 8.[5-9]) ;; *) out+=("php$v-opcache") ;; esac
    done
    printf '%s\n' "${out[@]}"
}

debian_packages() {
    local pkgs
    mapfile -t pkgs < <(debian_php_packages)
    pkgs+=(certbot python3-certbot-dns-cloudflare)
    # the panel's automatic security updates (Health page) drive unattended-upgrades: minimal Debian images lack it
    pkgs+=(unattended-upgrades)
    [ "$WITH_PG" = 1 ] && pkgs+=(postgresql postgresql-client)
    have docker || pkgs+=(docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin)
    info "Installing PHP, certbot$( [ "$WITH_PG" = 1 ] && echo ", PostgreSQL")$(have docker || echo ", Docker")"
    pkg_install "${pkgs[@]}"
    if [ "$DEFER" = 1 ]; then
        info "Downloading (not installing) ${DEBIAN_CONFLICTING[*]} for the cutover"
        pkg_download_only "${DEBIAN_CONFLICTING[@]}"
    else
        debian_install_conflicting
    fi
}

debian_install_conflicting() {
    info "Installing ${DEBIAN_CONFLICTING[*]}"
    pkg_install "${DEBIAN_CONFLICTING[@]}"
    configure_nginx
    debian_ftp_configure
}

# the packages start their services themselves (unless held): nothing to do after the install
debian_post_packages() { return 0; }

# PHP-FPM unit of a version from --php
debian_php_unit() { echo "php$1-fpm"; }

debian_nginx_conf() { return 0; }

debian_ftp_configure() {
    [ -d /etc/pure-ftpd/conf ] || { [ "$DRY_RUN" = 1 ] && return 0; warn "pure-ftpd not installed"; return 0; }
    info "Pure-FTPd: virtual users (PureDB), chroot, passive ports $PASSIVE_PORTS"
    local c=/etc/pure-ftpd/conf before
    if [ "$DRY_RUN" != 1 ]; then
        before=$(ftp_conf_sum "$c"/* /etc/pure-ftpd/auth/*)
        # written only when different: the file times tell whether the running pure-ftpd is older (ftp_stale)
        put_line "$c/ChrootEveryone" yes
        put_line "$c/NoAnonymous" yes
        put_line "$c/UnixAuthentication" no
        put_line "$c/PAMAuthentication" no
        put_line "$c/PureDB" /etc/pure-ftpd/pureftpd.pdb
        put_line "$c/PassivePortRange" "$PASSIVE_PORTS"
        put_line "$c/MinUID" 1000
        put_line "$c/DontResolve" yes
        put_line "$c/TLS" 1
        put_line "$c/Umask" "133 022"
        [ "$(readlink /etc/pure-ftpd/auth/50puredb 2>/dev/null)" = ../conf/PureDB ] || ln -sf ../conf/PureDB /etc/pure-ftpd/auth/50puredb
        touch /etc/pure-ftpd/pureftpd.passwd
        chmod 600 /etc/pure-ftpd/pureftpd.passwd
        [ -f /etc/pure-ftpd/pureftpd.pdb ] || pure-pw mkdb /etc/pure-ftpd/pureftpd.pdb -f /etc/pure-ftpd/pureftpd.passwd
        if [ ! -f /etc/ssl/private/pure-ftpd.pem ]; then
            openssl req -x509 -nodes -newkey rsa:2048 -days 3650 -subj "/CN=$(hostname -f 2>/dev/null || hostname)" \
                -keyout /etc/ssl/private/pure-ftpd.pem -out /etc/ssl/private/pure-ftpd.pem >/dev/null 2>&1
            chmod 600 /etc/ssl/private/pure-ftpd.pem
        fi
        [ "$before" = "$(ftp_conf_sum "$c"/* /etc/pure-ftpd/auth/*)" ] || FTP_CONF_CHANGED=1
    fi
    return 0
}

# apt started pure-ftpd with the package defaults (PAM) before its configuration was written: restart it when the
# configuration changed, or every virtual account gets "530 Login authentication failed"
debian_ftp_start() {
    have pure-ftpd-wrapper || return 0
    run systemctl enable --now pure-ftpd || true
    if [ "${FTP_CONF_CHANGED:-0}" = 1 ] || ftp_stale pure-ftpd /etc/pure-ftpd/conf/* /etc/pure-ftpd/auth/*; then
        run systemctl restart pure-ftpd || true
    fi
    return 0
}

debian_firewall() {
    firewall_ufw
}
