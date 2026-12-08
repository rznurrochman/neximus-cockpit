# shellcheck shell=bash
# Mail server for Neximus Cockpit (install.sh --with-mail / --only-mail). Sourced by install.sh; functions only.
#
# Postfix + Dovecot + rspamd (+ its own Redis) on aaPanel's mail_sys layout, which is what neximus-agent manages
# (backend/crates/agent/src/mail.rs, extras/mailx.rs, webmail.rs, mailops.rs):
#   accounts   /www/vmail/postfixadmin.db (SQLite: domain, mailbox, alias, alias_domain), root:mail 0640 (written by
#              neximus-agent as root; postfix and dovecot's auth worker only read it), vmail uid 150 / group mail
#              (gid 8 on Debian, 12 on RHEL and Arch: always by name)
#   mail       /www/vmail/<domain>/<local>/ (Maildir)
#   DKIM       /www/server/dkim/<domain>/default.{private,pub}, entries in /etc/rspamd/local.d/dkim_signing.conf
#   TLS        self-signed /etc/ssl/cockpit-mail/{cert,key}.pem until the panel's Mail → TLS switches postfix
#              (postconf smtpd_tls_cert_file) and dovecot (/etc/dovecot/conf.d/99-cockpit-ssl.conf)
# Idempotent: files are rewritten only when their content changes, services are restarted only then.
# Needs from the caller (install.sh / common.sh): info ok warn die run run_quiet have os_field, DRY_RUN, ASSUME_YES.
# Optional: APT (apt-get command array), MAIL_HOSTNAME, ONLY_MAIL.
#
# Families (docs/PLATFORMS.md; COCKPIT_* from `neximus-agent platform --format sh`, absent = Debian as before):
#   debian  apt + policy-rc.d hold, Dovecot 2.3
#   rhel    dnf (AppStream: postfix-sqlite, dovecot-pigeonhole; rspamd from rspamd.com, Redis 5/6 or Valkey on EL10),
#           runtime masking hold (pkg.sh hold_begin), CA bundle file, chroot as the package's smtp service, SELinux
#           labels (selinux.sh, when sourced), firewalld through install.sh (rhel_mail_firewall)
#   arch    pacman (postfix-sqlite, pigeonhole, rspamd, valkey), Dovecot 2.4: a second configuration template
#           (mail_dovecot24, chosen by `dovecot --version`), ufw
# install.sh's preflight requires mail_pkgs_<family> for --with-mail / --only-mail.

MAIL_MARKER=/etc/neximus/mail-server.conf
MAIL_DB=/www/vmail/postfixadmin.db
MAIL_VMAIL_DIR=/www/vmail
MAIL_DKIM_DIR=/www/server/dkim
MAIL_TLS_DIR=/etc/ssl/cockpit-mail
MAIL_REDIS_CONF=/etc/redis/rspamd.conf
MAIL_REDIS_UNIT=neximus-rspamd-redis
MAIL_REDIS_SOCK=/run/neximus-rspamd-redis/redis.sock
MAIL_POLICY=/usr/sbin/policy-rc.d
MAIL_PACKAGES=(postfix postfix-sqlite dovecot-core dovecot-imapd dovecot-pop3d dovecot-lmtpd dovecot-sqlite
               dovecot-sieve dovecot-managesieved rspamd redis-server sqlite3 openssl curl ca-certificates)
MAIL_FAMILY=${COCKPIT_FAMILY:-debian}   # set again by mail_install (after platform_load)
MAIL_PORTS_PUBLIC="25 465 587 143 993 110 995"
MAIL_CHANGED=""          # files written in this run (decides which services are restarted)
MAIL_SKIPPED=0           # 1 = an existing mail server was found and left alone

# ------------------------------------------------------------------ helpers

# mail_put FILE MODE OWNER GROUP < content: write only when the content differs (atomic), always fix mode/owner
mail_put() {
    local f=$1 mode=$2 owner=$3 group=$4 tmp
    tmp=$(mktemp)
    cat >"$tmp"
    if [ "$DRY_RUN" = 1 ]; then
        printf '%s  would write %s%s\n' "$C_DIM" "$f" "$C_OFF"
        rm -f "$tmp"
        return 0
    fi
    install -d -m 755 "$(dirname "$f")"
    if [ -f "$f" ] && mail_same "$tmp" "$f"; then
        rm -f "$tmp"
    else
        install -m "$mode" -o "$owner" -g "$group" "$tmp" "$f.cockpit-new"
        mv -f "$f.cockpit-new" "$f"
        rm -f "$tmp"
        _log_file "WROTE $f"
        MAIL_CHANGED="$MAIL_CHANGED $f"
    fi
    chmod "$mode" "$f"
    chown "$owner:$group" "$f"
}

# mail_same A B: same content (cmp, from diffutils, is not in every minimal Arch / EL image)
mail_same() {
    if have cmp; then cmp -s "$1" "$2"; return; fi
    [ "$(sha256sum <"$1")" = "$(sha256sum <"$2")" ]
}

# keep the package's original once (FILE.cockpit-orig)
mail_keep_orig() {
    [ "$DRY_RUN" = 1 ] && return 0
    if [ -f "$1" ] && [ ! -e "$1.cockpit-orig" ]; then cp -a "$1" "$1.cockpit-orig"; fi
    return 0
}

mail_changed() {
    # mail_changed PREFIX: was a file under PREFIX written in this run?
    case "$MAIL_CHANGED" in *" $1"*) return 0 ;; esac
    return 1
}

mail_apt() {
    if declare -p APT >/dev/null 2>&1; then
        run "${APT[@]}" "$@"
    else
        run apt-get -y -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@"
    fi
}

mail_pkg_installed() {
    case "$MAIL_FAMILY" in
        debian) dpkg-query -W -f '${db:Status-Abbrev}' "$1" 2>/dev/null | grep -q '^ii' ;;
        rhel) rpm -q --quiet "$1" 2>/dev/null ;;
        *) pacman -Q "$1" >/dev/null 2>&1 ;;
    esac
}

# The package lists per family (install.sh's preflight looks for mail_pkgs_<family>)
mail_pkgs_debian() { printf '%s\n' "${MAIL_PACKAGES[@]}"; }
mail_pkgs_rhel() {
    # EL8/EL9: redis (the unit redis-server maps to), EL10: valkey; rspamd from rspamd.com (mail_repos_rhel)
    printf '%s\n' postfix postfix-sqlite dovecot dovecot-pigeonhole rspamd "${COCKPIT_UNIT_REDIS_SERVER:-redis}" \
        sqlite openssl curl ca-certificates
}
mail_pkgs_arch() {
    printf '%s\n' postfix postfix-sqlite dovecot pigeonhole rspamd valkey sqlite openssl curl ca-certificates
}
# the unit of the distribution's default Redis instance (disabled when it came with the mail packages)
mail_redis_default_unit() {
    case "$MAIL_FAMILY" in
        debian) echo redis-server ;;
        *) echo "${COCKPIT_UNIT_REDIS_SERVER:-valkey}" ;;
    esac
}

# A config file the package shipped and nobody changed (RHEL: rpm -V, Arch: pacman -Qkk); Debian: never asked.
mail_pkg_file_pristine() {
    local f=$1 owner
    [ -f "$f" ] || return 1
    case "$MAIL_FAMILY" in
        rhel)
            rpm -qf "$f" >/dev/null 2>&1 || return 1
            ! rpm -Vf "$f" 2>/dev/null | awk '{print $NF}' | grep -qxF "$f" ;;
        arch)
            owner=$(pacman -Qoq "$f" 2>/dev/null) || return 1
            # the content counts, not the time stamp
            ! pacman -Qkk "$owner" 2>&1 | grep -F " $f (" | grep -qE 'checksum|Size' ;;
        *) return 1 ;;
    esac
}

# Dovecot's major.minor as one number (2.3 -> 203, 2.4 -> 204); 0 = not installed
mail_dovecot_version() {
    local v
    v=$(dovecot --version 2>/dev/null | awk '{print $1}')
    [[ "$v" =~ ^([0-9]+)\.([0-9]+) ]] || { echo 0; return 0; }
    echo $(( BASH_REMATCH[1] * 100 + BASH_REMATCH[2] ))
}

# Postfix's compatibility_level: "3.6" exists from Postfix 3.6 on (EL8/EL9 ship 3.5: level 2)
mail_postfix_compat() {
    local v
    v=$(postconf -dh mail_version 2>/dev/null || true)
    if [[ "$v" =~ ^([0-9]+)\.([0-9]+) ]] && [ $(( BASH_REMATCH[1] * 100 + BASH_REMATCH[2] )) -lt 306 ]; then
        echo 2
    else
        echo 3.6
    fi
}

mail_random() { head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "${1:-32}"; }

# ------------------------------------------------------------------ checks

mail_resolve_hostname() {
    local h=${MAIL_HOSTNAME:-}
    if [ -z "$h" ] && [ -f "$MAIL_MARKER" ] && have postconf; then
        h=$(postconf -h myhostname 2>/dev/null || true)       # a re-run keeps the name chosen the first time
    fi
    [ -n "$h" ] || h=$(hostname -f 2>/dev/null || hostname)
    h=$(printf '%s' "$h" | tr 'A-Z' 'a-z')
    [[ "$h" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]] ||
        die "Mail host name \"$h\" is not a fully qualified name: pass --mail-hostname mail.example.com"
    MAIL_HOST=$h
}

# Prints what was found and returns 0 when a mail server that this installer did not write is configured.
mail_foreign_config() {
    [ -f "$MAIL_MARKER" ] && return 1
    if [ -d /www/server/panel/plugin/mail_sys ]; then echo "aaPanel's mail_sys plugin (/www/server/panel/plugin/mail_sys)"; return 0; fi
    if have postconf && [ -n "$(postconf -nh virtual_mailbox_domains 2>/dev/null || true)" ]; then
        echo "postfix virtual domains (virtual_mailbox_domains = $(postconf -nh virtual_mailbox_domains))"; return 0
    fi
    if grep -Eqs '^[[:space:]]*(connect|password_query|user_query)[[:space:]]*=' /etc/dovecot/dovecot-sql.conf.ext; then
        echo "a dovecot SQL login configuration (/etc/dovecot/dovecot-sql.conf.ext)"; return 0
    fi
    # (Arch's own dovecot.conf has a passdb pam {} block: the package's unchanged file is no mail server)
    if grep -Eqs '^[[:space:]]*(passdb|userdb)' /etc/dovecot/dovecot.conf && ! mail_pkg_file_pristine /etc/dovecot/dovecot.conf; then
        echo "a customised /etc/dovecot/dovecot.conf"; return 0
    fi
    return 1
}

# /etc/neximus/agent.toml may point the panel somewhere else: this installer uses the defaults only.
mail_check_agent_conf() {
    local f=/etc/neximus/agent.toml k v want
    [ -f "$f" ] || return 0
    for k in mail_db vmail_dir dkim_dir; do
        v=$(sed -n "s/^[[:space:]]*${k}[[:space:]]*=[[:space:]]*\"\{0,1\}\([^\"#]*\)\"\{0,1\}.*/\1/p" "$f" | tail -n1 | sed 's/[[:space:]]*$//')
        [ -n "$v" ] || continue
        case $k in mail_db) want=$MAIL_DB ;; vmail_dir) want=$MAIL_VMAIL_DIR ;; dkim_dir) want=$MAIL_DKIM_DIR ;; esac
        [ "$v" = "$want" ] || warn "$f sets $k = $v, but this mail server uses $want: remove that line so the panel manages this server"
    done
    return 0
}

# ------------------------------------------------------------------ packages

# Hold the mail services while apt installs them: they start once, with this configuration.
mail_policy_block() {
    [ "$DRY_RUN" = 1 ] && return 0
    if [ -e "$MAIL_POLICY" ]; then
        grep -qE '(neximus|cockpit)-install' "$MAIL_POLICY" || warn "$MAIL_POLICY exists already (not Cockpit's): apt may start the mail services with the package defaults for a moment"
        return 0
    fi
    cat >"$MAIL_POLICY" <<'EOF'
#!/bin/sh
# neximus-install (mail): the mail services start after they are configured
case "$1" in postfix|postfix@*|dovecot|rspamd|redis-server) exit 101 ;; esac
exit 0
EOF
    chmod 755 "$MAIL_POLICY"
    trap mail_policy_unblock EXIT
}
mail_policy_unblock() { [ -f "$MAIL_POLICY" ] && grep -qE '(neximus|cockpit)-install \(mail\)' "$MAIL_POLICY" && rm -f "$MAIL_POLICY"; return 0; }

mail_packages_debian() {
    local missing=() p had_redis=0
    for p in "${MAIL_PACKAGES[@]}"; do mail_pkg_installed "$p" || missing+=("$p"); done
    mail_pkg_installed redis-server && had_redis=1
    if [ ${#missing[@]} = 0 ]; then
        ok "mail packages installed"
        return 0
    fi
    info "Installing ${missing[*]}"
    if [ "$DRY_RUN" != 1 ]; then
        printf '%s\n' "postfix postfix/main_mailer_type select Internet Site" "postfix postfix/mailname string $MAIL_HOST" | debconf-set-selections
    fi
    [ "${ONLY_MAIL:-0}" = 1 ] && mail_apt update
    mail_policy_block
    mail_apt install "${missing[@]}"
    mail_policy_unblock
    # redis-server came with this run: its default instance (127.0.0.1:6379) is not needed, rspamd has its own
    if [ "$had_redis" = 0 ] && [ "$DRY_RUN" != 1 ]; then
        run_quiet systemctl disable --now redis-server.service || true
    fi
}

mail_packages() {
    case "$MAIL_FAMILY" in
        debian) mail_packages_debian ;;
        *) mail_packages_other ;;
    esac
}

# RHEL: rspamd is not in EL nor EPEL: rspamd.com's repository (needs EPEL for its dependencies)
mail_repos_rhel() {
    if ! mail_pkg_installed epel-release; then
        info "EPEL repository (rspamd's dependencies)"
        if [ "${COCKPIT_REPO_EPEL:-epel-release}" = epel-release ]; then
            pkg_install epel-release ||
                pkg_install "https://dl.fedoraproject.org/pub/epel/epel-release-latest-${COCKPIT_OS_MAJOR:-9}.noarch.rpm"
        else
            pkg_install "$COCKPIT_REPO_EPEL"
        fi
    fi
    local f=/etc/yum.repos.d/rspamd.repo url=${COCKPIT_REPO_RSPAMD:-} tmp
    [ -f "$f" ] && return 0
    [ -n "$url" ] || url="https://rspamd.com/rpm-stable/centos-${COCKPIT_OS_MAJOR:-9}/rspamd.repo"
    info "rspamd repository ($url)"
    [ "$DRY_RUN" = 1 ] && return 0
    tmp=$(mktemp)
    curl -fsSL --max-time 60 "$url" -o "$tmp" || { rm -f "$tmp"; die "could not download $url (rspamd for EL${COCKPIT_OS_MAJOR:-?})"; }
    grep -q '^\[rspamd' "$tmp" || { rm -f "$tmp"; die "$url is not a dnf repository file"; }
    # the file says http://: the packages are signed (gpgcheck, repo_gpgcheck) but TLS costs nothing
    sed -i 's|http://rspamd\.com/|https://rspamd.com/|g' "$tmp"
    install -m 644 "$tmp" "$f"
    rm -f "$tmp"
    _log_file "WROTE $f"
}

# RHEL / Arch: the package manager of pkg.sh; running mail services are held (dnf: runtime mask; pacman starts
# and restarts nothing), new ones are not started by RPM scriptlets / pacman: mail_services starts them configured.
mail_packages_other() {
    local missing=() p pkgs had_redis=0 redis
    declare -F pkg_install >/dev/null || die "internal: scripts/lib/pkg.sh is not loaded"
    mapfile -t pkgs < <("mail_pkgs_$MAIL_FAMILY")
    for p in "${pkgs[@]}"; do mail_pkg_installed "$p" || missing+=("$p"); done
    redis=$(mail_redis_default_unit)
    mail_pkg_installed "$redis" && had_redis=1
    if [ ${#missing[@]} = 0 ]; then
        ok "mail packages installed"
        return 0
    fi
    info "Installing ${missing[*]}"
    if [ "$MAIL_FAMILY" = rhel ]; then
        mail_repos_rhel
        run dnf -y -q makecache || warn "dnf makecache failed (continuing with the cached metadata)"
    fi
    hold_begin
    pkg_install "${missing[@]}" || { hold_end; die "the mail packages could not be installed (see above)"; }
    hold_end
    if [ "$had_redis" = 0 ] && [ "$DRY_RUN" != 1 ]; then
        run_quiet systemctl disable --now "$redis.service" || true
    fi
}

# ------------------------------------------------------------------ users, folders, TLS, database

mail_users() {
    info "vmail user, folders"
    [ "$DRY_RUN" = 1 ] && { MAIL_UID=150; MAIL_GID=8; return 0; }
    getent group mail >/dev/null || groupadd -g 8 mail || groupadd mail
    local nologin=${COCKPIT_NOLOGIN:-/usr/sbin/nologin}
    if ! id vmail >/dev/null 2>&1; then
        if getent passwd 150 >/dev/null; then
            warn "uid 150 is taken by $(getent passwd 150 | cut -d: -f1): vmail gets another uid"
            run useradd --system -g mail -d "$MAIL_VMAIL_DIR" -M -s "$nologin" -c "virtual mail" vmail
        else
            run useradd --system -u 150 -g mail -d "$MAIL_VMAIL_DIR" -M -s "$nologin" -c "virtual mail" vmail
        fi
    fi
    MAIL_UID=$(id -u vmail)
    MAIL_GID=$(id -g vmail)
    # postfix's table lookups (proxymap, user postfix) read the account database through the group
    id -nG postfix 2>/dev/null | tr ' ' '\n' | grep -qx "$(getent group "$MAIL_GID" | cut -d: -f1)" || run usermod -aG "$(getent group "$MAIL_GID" | cut -d: -f1)" postfix
    [ -d /www ] || install -d -m 755 /www
    install -d -m 770 -o vmail -g "$MAIL_GID" "$MAIL_VMAIL_DIR"
    chown vmail:"$MAIL_GID" "$MAIL_VMAIL_DIR"; chmod 770 "$MAIL_VMAIL_DIR"
    [ -d /www/server ] || install -d -m 755 /www/server
    local rgrp=_rspamd
    getent group _rspamd >/dev/null || rgrp=rspamd
    getent group "$rgrp" >/dev/null || rgrp=root
    install -d -m 750 -o root -g "$rgrp" "$MAIL_DKIM_DIR"
    chgrp "$rgrp" "$MAIL_DKIM_DIR"; chmod 750 "$MAIL_DKIM_DIR"
    MAIL_RSPAMD_GROUP=$rgrp
}

mail_tls() {
    local cert=$MAIL_TLS_DIR/cert.pem key=$MAIL_TLS_DIR/key.pem cn=""
    [ "$DRY_RUN" = 1 ] && { info "self-signed certificate $cert"; return 0; }
    install -d -m 755 "$MAIL_TLS_DIR"
    [ -f "$cert" ] && cn=$(openssl x509 -noout -subject -in "$cert" 2>/dev/null | sed -n 's/.*CN *= *\([^,/]*\).*/\1/p')
    if [ ! -s "$key" ] || [ "$cn" != "$MAIL_HOST" ]; then
        info "Self-signed mail certificate for $MAIL_HOST ($cert, until a real one is chosen under Mail → TLS)"
        openssl req -x509 -nodes -newkey rsa:2048 -days 3650 -subj "/CN=$MAIL_HOST" -addext "subjectAltName=DNS:$MAIL_HOST" \
            -keyout "$key.new" -out "$cert.new" >/dev/null 2>&1 || die "openssl could not create $cert"
        chmod 600 "$key.new"; chmod 644 "$cert.new"
        mv -f "$key.new" "$key"; mv -f "$cert.new" "$cert"
        MAIL_CHANGED="$MAIL_CHANGED $cert"
    fi
}

# The account database: exactly the four tables neximus-agent (mail.rs) and the maps below use.
mail_db() {
    info "Account database $MAIL_DB"
    [ "$DRY_RUN" = 1 ] && return 0
    sqlite3 "$MAIL_DB" <<'SQL'
PRAGMA foreign_keys = OFF;
CREATE TABLE IF NOT EXISTS domain (domain varchar(255) NOT NULL, a_record TEXT DEFAULT '', mailboxes int DEFAULT 50, mailbox_quota bigint NOT NULL DEFAULT 5368709120, quota bigint NOT NULL DEFAULT 10737418240, current_usage bigint NOT NULL DEFAULT 0, rate_limit int DEFAULT 12, created datetime NOT NULL, active tinyint(1) NOT NULL DEFAULT 1, ssl_alarm INT DEFAULT 0, PRIMARY KEY (domain));
CREATE TABLE IF NOT EXISTS mailbox (username varchar(255) NOT NULL, password varchar(255) NOT NULL, password_encode varchar(255) NOT NULL, full_name varchar(255) NOT NULL, is_admin tinyint(1) NOT NULL DEFAULT 0, maildir varchar(255) NOT NULL, quota bigint NOT NULL DEFAULT 0, current_usage bigint NOT NULL DEFAULT 0, quota_active tinyint(1) NOT NULL DEFAULT 1, local_part varchar(255) NOT NULL, domain varchar(255) NOT NULL, created datetime NOT NULL, modified datetime NOT NULL, active tinyint(1) NOT NULL DEFAULT 1, PRIMARY KEY (username));
CREATE TABLE IF NOT EXISTS alias (address varchar(255) NOT NULL, goto text NOT NULL, domain varchar(255) NOT NULL, created datetime NOT NULL, modified datetime NOT NULL, active tinyint(1) NOT NULL DEFAULT 1, PRIMARY KEY (address));
CREATE TABLE IF NOT EXISTS alias_domain (alias_domain varchar(255) NOT NULL, target_domain varchar(255) NOT NULL, created datetime NOT NULL, modified datetime NOT NULL, active tinyint(1) NOT NULL DEFAULT 1, PRIMARY KEY (alias_domain));
SQL
    # root:mail 0640: only neximus-agent (root) writes it; postfix (proxymap, group mail) and dovecot's auth worker
    # (vmail, group mail) read it. Dovecot 2.3 opens it with sqlite3_open() (read-write first, read-only when that
    # is refused): the file mode refuses the write open before SELinux sees it (no AVC denial for dovecot_auth_t
    # on etc_t), and a compromised auth worker cannot change accounts. Dovecot 2.4: sqlite_readonly = yes too.
    chown root:"$MAIL_GID" "$MAIL_DB"
    chmod 640 "$MAIL_DB"
    # an older database (restored from a backup) must have every column the panel and the maps use
    local t c cols
    for t in "domain:domain a_record mailboxes mailbox_quota quota rate_limit created active" \
             "mailbox:username password password_encode full_name is_admin maildir quota local_part domain created modified active quota_active" \
             "alias:address goto domain created modified active" "alias_domain:alias_domain target_domain active"; do
        cols=" $(sqlite3 "$MAIL_DB" "SELECT group_concat(name, ' ') FROM pragma_table_info('${t%%:*}')") "
        for c in ${t#*:}; do
            case "$cols" in *" $c "*) ;; *) warn "$MAIL_DB: table ${t%%:*} has no column $c (the panel needs it)" ;; esac
        done
    done
}

# ------------------------------------------------------------------ postfix

mail_postfix_maps() {
    local d=/etc/postfix
    mail_put $d/sqlite_virtual_domains_maps.cf 640 root postfix <<EOF
# Managed by Neximus Cockpit
dbpath = $MAIL_DB
query = SELECT domain FROM domain WHERE domain='%s' AND active = 1
EOF
    mail_put $d/sqlite_virtual_mailbox_maps.cf 640 root postfix <<EOF
# Managed by Neximus Cockpit
dbpath = $MAIL_DB
query = SELECT maildir FROM mailbox WHERE username='%s' AND active = 1
EOF
    mail_put $d/sqlite_virtual_alias_domain_mailbox_maps.cf 640 root postfix <<EOF
# Managed by Neximus Cockpit
dbpath = $MAIL_DB
query = SELECT maildir FROM mailbox,alias_domain WHERE alias_domain.alias_domain = '%d' and mailbox.username = '%u' || '@' || alias_domain.target_domain AND mailbox.active = 1 AND alias_domain.active = 1
EOF
    mail_put $d/sqlite_virtual_alias_maps.cf 640 root postfix <<EOF
# Managed by Neximus Cockpit
dbpath = $MAIL_DB
query = SELECT goto FROM alias WHERE address='%s' AND active = 1
EOF
    mail_put $d/sqlite_virtual_alias_domain_maps.cf 640 root postfix <<EOF
# Managed by Neximus Cockpit
dbpath = $MAIL_DB
query = SELECT goto FROM alias,alias_domain WHERE alias_domain.alias_domain = '%d' and alias.address = '%u' || '@' || alias_domain.target_domain AND alias.active = 1 AND alias_domain.active = 1
EOF
    mail_put $d/sqlite_virtual_alias_domain_catchall_maps.cf 640 root postfix <<EOF
# Managed by Neximus Cockpit
dbpath = $MAIL_DB
query = SELECT goto FROM alias,alias_domain WHERE alias_domain.alias_domain = '%d' and alias.address = '@' || alias_domain.target_domain AND alias.active = 1 AND alias_domain.active = 1
EOF
    # Two maps aaPanel/PostfixAdmin do not have: they rely on a "self" alias row per mailbox, which the panel does
    # not write. Without them, delivery over LMTP fails for <user>@<alias domain> ("User doesn't exist"), and a
    # catch-all alias (from a migrated database) would take the mail of every existing mailbox.
    mail_put $d/sqlite_virtual_alias_domain_mailbox_rewrite_maps.cf 640 root postfix <<EOF
# Managed by Neximus Cockpit: <user>@<alias domain> → the mailbox <user>@<target domain>
dbpath = $MAIL_DB
query = SELECT mailbox.username FROM mailbox,alias_domain WHERE alias_domain.alias_domain = '%d' and mailbox.username = '%u' || '@' || alias_domain.target_domain AND mailbox.active = 1 AND alias_domain.active = 1
EOF
    mail_put $d/sqlite_virtual_mailbox_self_maps.cf 640 root postfix <<EOF
# Managed by Neximus Cockpit: every mailbox is its own alias (looked up before any catch-all)
dbpath = $MAIL_DB
query = SELECT username FROM mailbox WHERE username='%s' AND active = 1
EOF
}

mail_postfix() {
    info "postfix ($MAIL_HOST)"
    have postconf || { [ "$DRY_RUN" = 1 ] && return 0; die "postfix is not installed"; }
    mail_keep_orig /etc/postfix/main.cf
    mail_keep_orig /etc/postfix/master.cf
    mail_postfix_maps
    local before after m=/etc/postfix
    before=$(postconf -n 2>/dev/null; postconf -M 2>/dev/null; postconf -P 2>/dev/null)
    # proxy: the lookups run in proxymap (not chrooted, user postfix in group mail); the tables are the
    # same SQLite queries as aaPanel's sqlite: maps
    local ca_set="smtp_tls_CApath=${COCKPIT_CA_DIR-/etc/ssl/certs}"
    # RHEL has no hashed CA folder: the bundle file
    [ -n "${COCKPIT_CA_DIR-/etc/ssl/certs}" ] || ca_set="smtp_tls_CAfile=${COCKPIT_CA_BUNDLE:-/etc/pki/tls/certs/ca-bundle.crt}"
    local settings=(
        "compatibility_level=$(mail_postfix_compat)"
        "myhostname=$MAIL_HOST"
        "myorigin=\$myhostname"
        "mydestination=\$myhostname, localhost.\$mydomain, localhost"
        "inet_interfaces=all"
        "smtp_address_preference=ipv4"
        "mynetworks=127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128"
        "recipient_delimiter=+"
        "message_size_limit=102400000"
        "mailbox_size_limit=0"
        "biff=no"
        "append_dot_mydomain=no"
        "smtpd_banner=\$myhostname ESMTP"
        "disable_vrfy_command=yes"
        "smtpd_helo_required=yes"
        "smtpd_milters=unix:neximus-rspamd/milter.sock"
        "non_smtpd_milters=unix:neximus-rspamd/milter.sock"
        "milter_protocol=6"
        "milter_default_action=accept"
        "milter_mail_macros=i {mail_addr} {client_addr} {client_name} {auth_authen}"
        "smtpd_sasl_type=dovecot"
        "smtpd_sasl_path=private/auth"
        "smtpd_sasl_auth_enable=yes"
        "smtpd_sasl_security_options=noanonymous"
        "smtpd_sasl_local_domain="
        "smtpd_tls_auth_only=yes"
        "smtpd_recipient_restrictions=permit_sasl_authenticated, permit_mynetworks, reject_unauth_destination"
        "smtpd_relay_restrictions=permit_mynetworks permit_sasl_authenticated defer_unauth_destination"
        "smtpd_data_restrictions=reject_unauth_pipelining"
        "smtpd_tls_security_level=may"
        "smtpd_tls_protocols=!SSLv2, !SSLv3, !TLSv1, !TLSv1.1"
        "smtpd_tls_mandatory_protocols=!SSLv2, !SSLv3, !TLSv1, !TLSv1.1"
        "smtpd_tls_loglevel=1"
        "smtp_tls_security_level=may"
        "$ca_set"
        "smtp_tls_protocols=!SSLv2, !SSLv3"
        "smtp_tls_loglevel=1"
        "virtual_transport=lmtp:unix:private/dovecot-lmtp"
        "virtual_mailbox_domains=proxy:sqlite:$m/sqlite_virtual_domains_maps.cf"
        "virtual_mailbox_maps=proxy:sqlite:$m/sqlite_virtual_mailbox_maps.cf, proxy:sqlite:$m/sqlite_virtual_alias_domain_mailbox_maps.cf"
        "virtual_alias_maps=proxy:sqlite:$m/sqlite_virtual_alias_maps.cf, proxy:sqlite:$m/sqlite_virtual_alias_domain_maps.cf, proxy:sqlite:$m/sqlite_virtual_alias_domain_mailbox_rewrite_maps.cf, proxy:sqlite:$m/sqlite_virtual_mailbox_self_maps.cf, proxy:sqlite:$m/sqlite_virtual_alias_domain_catchall_maps.cf"
    )
    # the certificate: ours until the panel (Mail → TLS, MailSetCert) chose another one
    local cur
    cur=$(postconf -nh smtpd_tls_cert_file 2>/dev/null || true)
    case "$cur" in
        # the packages' defaults: Debian's snakeoil, RHEL's /etc/pki/tls/certs/postfix.pem
        ""|/etc/ssl/certs/ssl-cert-snakeoil.pem|/etc/pki/tls/certs/postfix.pem|"$MAIL_TLS_DIR/cert.pem")
            settings+=("smtpd_tls_cert_file=$MAIL_TLS_DIR/cert.pem" "smtpd_tls_key_file=$MAIL_TLS_DIR/key.pem") ;;
        *) ok "postfix keeps the certificate chosen in the panel ($cur)" ;;
    esac
    run_quiet postconf -e "${settings[@]}"

    # submission (587, STARTTLS required) and smtps (465, implicit TLS): authenticated users only
    # chroot like the package's own smtp service (Debian: y; RHEL, Arch: n, their chroot has no /etc files)
    local svc chroot
    chroot=$(postconf -Fh smtp/inet/chroot 2>/dev/null || true)
    case "$chroot" in y|n) ;; *) chroot=y ;; esac
    for svc in submission smtps; do
        run_quiet postconf -M "$svc/inet=$svc inet n - $chroot - - smtpd"
        run_quiet postconf -P "$svc/inet/syslog_name=postfix/$svc" \
            "$svc/inet/smtpd_sasl_auth_enable=yes" \
            "$svc/inet/smtpd_client_restrictions=permit_sasl_authenticated,reject" \
            "$svc/inet/smtpd_relay_restrictions=permit_sasl_authenticated,reject" \
            "$svc/inet/smtpd_sender_restrictions=reject_sender_login_mismatch" \
            "$svc/inet/milter_macro_daemon_name=ORIGINATING"
    done
    run_quiet postconf -P "submission/inet/smtpd_tls_security_level=encrypt" "submission/inet/smtpd_tls_auth_only=yes"
    run_quiet postconf -P "smtps/inet/smtpd_tls_wrappermode=yes"
    after=$(postconf -n 2>/dev/null; postconf -M 2>/dev/null; postconf -P 2>/dev/null)
    if [ "$before" != "$after" ]; then
        MAIL_CHANGED="$MAIL_CHANGED /etc/postfix/main.cf"
        ok "postfix: main.cf / master.cf updated (submission 587, smtps 465)"
    fi
    # RHEL / Arch: the local alias database (alias_maps) may not exist yet; postfix warns on every lookup without it
    if [ "$MAIL_FAMILY" != debian ] && [ "$DRY_RUN" != 1 ]; then
        run_quiet newaliases || warn "newaliases failed (local aliases of $MAIL_HOST may not resolve)"
    fi
    if [ "$DRY_RUN" != 1 ]; then
        postfix check || die "postfix check failed (see above); /etc/postfix/*.cockpit-orig hold the package's files"
    fi
}

# ------------------------------------------------------------------ dovecot

mail_dovecot() {
    info "dovecot (IMAP, POP3, LMTP, ManageSieve on 127.0.0.1:4190, quota, sieve)"
    [ -d /etc/dovecot ] || { [ "$DRY_RUN" = 1 ] && return 0; die "dovecot is not installed"; }
    mail_keep_orig /etc/dovecot/dovecot.conf
    # Dovecot 2.4 (Arch) reads another configuration syntax
    if [ "$(mail_dovecot_version)" -ge 204 ]; then
        mail_dovecot24
        return 0
    fi
    local dh=""
    [ -f /usr/share/dovecot/dh.pem ] && dh="ssl_dh = </usr/share/dovecot/dh.pem"
    mail_put /etc/dovecot/dovecot.conf 644 root root <<EOF
# Managed by Neximus Cockpit (scripts/lib/mail-install.sh): rewritten by install.sh --only-mail.
# The package's original: dovecot.conf.cockpit-orig. Your own settings: /etc/dovecot/local.conf (read last).
# The panel writes conf.d/95-cockpit-managesieve.conf and conf.d/99-cockpit-ssl.conf (certificate).

protocols = imap pop3 lmtp sieve

# ---- mail storage: /www/vmail/<domain>/<local>/ (Maildir), owned by vmail ($MAIL_UID) / mail ($MAIL_GID)
mail_location = maildir:$MAIL_VMAIL_DIR/%d/%n
mail_uid = $MAIL_UID
mail_gid = $MAIL_GID
mail_privileged_group = mail
first_valid_uid = $MAIL_UID
last_valid_uid = $MAIL_UID
mail_plugins = \$mail_plugins quota
recipient_delimiter = +
lmtp_save_to_detail_mailbox = no

namespace inbox {
  inbox = yes
  mailbox Drafts {
    special_use = \Drafts
    auto = subscribe
  }
  mailbox Junk {
    special_use = \Junk
    auto = subscribe
  }
  mailbox Sent {
    special_use = \Sent
    auto = subscribe
  }
  mailbox "Sent Messages" {
    special_use = \Sent
  }
  mailbox Trash {
    special_use = \Trash
    auto = subscribe
  }
}

# ---- logins: the panel's SQLite accounts (MD5-CRYPT hashes); plain text only over TLS or from localhost
auth_mechanisms = plain login
disable_plaintext_auth = yes
auth_username_format = %Lu
passdb {
  driver = sql
  args = /etc/dovecot/dovecot-sql.conf.ext
}
userdb {
  driver = prefetch
}
userdb {
  driver = sql
  args = /etc/dovecot/dovecot-sql.conf.ext
}

# ---- TLS (the panel's Mail → TLS overrides ssl_cert/ssl_key in conf.d/99-cockpit-ssl.conf)
ssl = required
ssl_cert = <$MAIL_TLS_DIR/cert.pem
ssl_key = <$MAIL_TLS_DIR/key.pem
$dh
ssl_min_protocol = TLSv1.2
ssl_prefer_server_ciphers = yes

# ---- services
service imap-login {
  inet_listener imap {
    port = 143
  }
  inet_listener imaps {
    port = 993
    ssl = yes
  }
}
service pop3-login {
  inet_listener pop3 {
    port = 110
  }
  inet_listener pop3s {
    port = 995
    ssl = yes
  }
}
# ManageSieve (webmail filters): loopback only, never public
service managesieve-login {
  inet_listener sieve {
    address = 127.0.0.1
    port = 4190
  }
}
service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode = 0600
    user = postfix
    group = postfix
  }
}
service auth {
  # postfix SMTP AUTH
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
  unix_listener auth-userdb {
    mode = 0600
    user = vmail
  }
}
service auth-worker {
  user = vmail
}
service stats {
  unix_listener stats-writer {
    mode = 0660
    group = mail
  }
}

protocol imap {
  mail_plugins = \$mail_plugins imap_quota imap_sieve
  mail_max_userip_connections = 20
}
protocol lmtp {
  mail_plugins = \$mail_plugins sieve
}

plugin {
  # quota limits come from the database (mailbox.quota, bytes; 0 = unlimited)
  quota = maildir:User quota
  quota_rule = *:storage=0
  quota_grace = 10%%

  sieve = file:~/sieve;active=~/.dovecot.sieve
  # messages rspamd marked (X-Spam: Yes) go to Junk
  sieve_before = /etc/dovecot/sieve/spam-to-junk.sieve
  # moving a message into / out of Junk teaches rspamd (spam / not spam)
  sieve_plugins = sieve_imapsieve sieve_extprograms
  sieve_global_extensions = +vnd.dovecot.pipe +vnd.dovecot.environment
  sieve_pipe_bin_dir = /etc/dovecot/sieve-pipe
  imapsieve_mailbox1_name = Junk
  imapsieve_mailbox1_causes = COPY APPEND
  imapsieve_mailbox1_before = file:/etc/dovecot/sieve/report-spam.sieve
  imapsieve_mailbox2_name = *
  imapsieve_mailbox2_from = Junk
  imapsieve_mailbox2_causes = COPY
  imapsieve_mailbox2_before = file:/etc/dovecot/sieve/report-ham.sieve
}

!include_try /etc/dovecot/conf.d/*-cockpit-*.conf
!include_try /etc/dovecot/local.conf
EOF
    mail_keep_orig /etc/dovecot/dovecot-sql.conf.ext
    # quota_rule "*:bytes=N": the limit in bytes as stored by the panel (storage=N would be read as KiB)
    mail_put /etc/dovecot/dovecot-sql.conf.ext 640 root dovecot <<EOF
# Managed by Neximus Cockpit: logins and mailboxes from the panel's account database.
driver = sqlite
connect = $MAIL_DB
default_pass_scheme = MD5-CRYPT
password_query = SELECT username AS user, password, '$MAIL_VMAIL_DIR/%d/%n' AS userdb_home, 'maildir:$MAIL_VMAIL_DIR/%d/%n' AS userdb_mail, $MAIL_UID AS userdb_uid, $MAIL_GID AS userdb_gid, '*:bytes=' || quota AS userdb_quota_rule FROM mailbox WHERE username = '%u' AND active = 1
user_query = SELECT '$MAIL_VMAIL_DIR/%d/%n' AS home, 'maildir:$MAIL_VMAIL_DIR/%d/%n' AS mail, $MAIL_UID AS uid, $MAIL_GID AS gid, '*:bytes=' || quota AS quota_rule FROM mailbox WHERE username = '%u' AND active = 1
iterate_query = SELECT username AS user FROM mailbox WHERE active = 1
EOF
    mail_sieve
    if [ "$DRY_RUN" != 1 ]; then
        doveconf -n >/dev/null || die "dovecot rejected the configuration (doveconf -n); the original is /etc/dovecot/dovecot.conf.cockpit-orig"
    fi
}

# Dovecot 2.4 (Arch): the same server as mail_dovecot in 2.4 syntax (settings renamed, SQL in dovecot.conf,
# named sieve_script / quota filters, imapsieve per mailbox). No dovecot-sql.conf.ext in 2.4.
mail_dovecot24() {
    mail_put /etc/dovecot/dovecot.conf 644 root root <<EOF
# Managed by Neximus Cockpit (scripts/lib/mail-install.sh, Dovecot 2.4 syntax): rewritten by install.sh --only-mail.
# The package's original: dovecot.conf.cockpit-orig. Your own settings: /etc/dovecot/local.conf (read last).
# The panel writes conf.d/95-cockpit-managesieve.conf and conf.d/99-cockpit-ssl.conf (certificate).
dovecot_config_version = 2.4.0
dovecot_storage_version = 2.4.0

protocols = imap pop3 lmtp sieve

# ---- mail storage: /www/vmail/<domain>/<local>/ (Maildir), owned by vmail ($MAIL_UID) / mail ($MAIL_GID)
mail_driver = maildir
mail_home = $MAIL_VMAIL_DIR/%{user | domain}/%{user | username}
mail_path = $MAIL_VMAIL_DIR/%{user | domain}/%{user | username}
mail_uid = $MAIL_UID
mail_gid = $MAIL_GID
mail_privileged_group = mail
first_valid_uid = $MAIL_UID
last_valid_uid = $MAIL_UID
recipient_delimiter = +
lmtp_save_to_detail_mailbox = no
mail_plugins {
  quota = yes
}

namespace inbox {
  inbox = yes
  mailbox Drafts {
    special_use = \Drafts
    auto = subscribe
  }
  mailbox Junk {
    special_use = \Junk
    auto = subscribe
    # moving or saving a message into Junk teaches rspamd (spam)
    sieve_script report-spam {
      type = before
      cause = copy append
      path = /etc/dovecot/sieve/report-spam.sieve
    }
  }
  mailbox Sent {
    special_use = \Sent
    auto = subscribe
  }
  mailbox "Sent Messages" {
    special_use = \Sent
  }
  mailbox Trash {
    special_use = \Trash
    auto = subscribe
  }
}
# moving a message out of Junk (not to Trash) teaches rspamd (not spam)
imapsieve_from Junk {
  sieve_script report-ham {
    type = before
    cause = copy
    path = /etc/dovecot/sieve/report-ham.sieve
  }
}

# ---- logins: the panel's SQLite accounts (MD5-CRYPT hashes), read-only; plain text only over TLS or from localhost
auth_mechanisms = plain login
auth_allow_cleartext = no
# the panel stores MD5-CRYPT hashes (as aaPanel did); 2.4 refuses them unless weak schemes are allowed
auth_allow_weak_schemes = yes
auth_username_format = %{user | lower}
sql_driver = sqlite
sqlite_path = $MAIL_DB
sqlite_readonly = yes
# never switch the panel's database to WAL (2.4's default): its readers have no write access
sqlite_journal_mode = delete
passdb sql {
  default_password_scheme = MD5-CRYPT
  query = SELECT username AS user, password FROM mailbox WHERE username = '%{user}' AND active = 1
}
# quota_storage_size: the limit in bytes as stored by the panel (0 = unlimited)
userdb sql {
  query = SELECT $MAIL_UID AS uid, $MAIL_GID AS gid, CASE WHEN quota > 0 THEN quota ELSE 'unlimited' END AS quota_storage_size FROM mailbox WHERE username = '%{user}' AND active = 1
  iterate_query = SELECT username AS user FROM mailbox WHERE active = 1
}
quota "User quota" {
  driver = maildir
}

# ---- TLS (the panel's Mail → TLS overrides ssl_server_cert_file/key_file in conf.d/99-cockpit-ssl.conf)
ssl = required
ssl_server_cert_file = $MAIL_TLS_DIR/cert.pem
ssl_server_key_file = $MAIL_TLS_DIR/key.pem
ssl_min_protocol = TLSv1.2
ssl_server_prefer_ciphers = server

# ---- services
service imap-login {
  inet_listener imap {
    port = 143
  }
  inet_listener imaps {
    port = 993
    ssl = yes
  }
}
service pop3-login {
  inet_listener pop3 {
    port = 110
  }
  inet_listener pop3s {
    port = 995
    ssl = yes
  }
}
# ManageSieve (webmail filters): loopback only, never public
service managesieve-login {
  inet_listener sieve {
    listen = 127.0.0.1
    port = 4190
  }
}
service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode = 0600
    user = postfix
    group = postfix
  }
}
service auth {
  # postfix SMTP AUTH
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
  unix_listener auth-userdb {
    mode = 0600
    user = vmail
  }
}
service auth-worker {
  user = vmail
}
service stats {
  unix_listener stats-writer {
    mode = 0660
    group = mail
  }
}

protocol imap {
  mail_plugins {
    imap_quota = yes
    imap_sieve = yes
  }
  mail_max_userip_connections = 20
}
protocol lmtp {
  mail_plugins {
    sieve = yes
  }
}

# ---- sieve: the user's own scripts (ManageSieve), then rspamd's verdict (X-Spam: Yes → Junk) before them
sieve_script personal {
  driver = file
  path = ~/sieve
  active_path = ~/.dovecot.sieve
}
sieve_script spam-to-junk {
  type = before
  path = /etc/dovecot/sieve/spam-to-junk.sieve
}
sieve_plugins {
  sieve_imapsieve = yes
  sieve_extprograms = yes
}
sieve_global_extensions {
  vnd.dovecot.pipe = yes
  vnd.dovecot.environment = yes
}
sieve_pipe_bin_dir = /etc/dovecot/sieve-pipe

!include_try /etc/dovecot/conf.d/*-cockpit-*.conf
!include_try /etc/dovecot/local.conf
EOF
    mail_sieve
    if [ "$DRY_RUN" != 1 ]; then
        doveconf -n >/dev/null || die "dovecot rejected the configuration (doveconf -n); the original is /etc/dovecot/dovecot.conf.cockpit-orig"
    fi
}

mail_sieve() {
    local s=/etc/dovecot/sieve p=/etc/dovecot/sieve-pipe
    mail_put $s/spam-to-junk.sieve 644 root root <<'EOF'
# Managed by Neximus Cockpit: rspamd adds "X-Spam: Yes" (action "add header"); such mail goes to Junk.
require ["fileinto", "mailbox"];
if header :is "X-Spam" "Yes" {
  fileinto :create "Junk";
  stop;
}
EOF
    mail_put $s/report-spam.sieve 644 root root <<'EOF'
# Managed by Neximus Cockpit: a message moved or saved into Junk is learned as spam by rspamd.
require ["vnd.dovecot.pipe", "copy", "imapsieve", "environment", "variables"];
pipe :copy "rspamd-learn-spam.sh";
EOF
    mail_put $s/report-ham.sieve 644 root root <<'EOF'
# Managed by Neximus Cockpit: a message moved out of Junk (not to Trash) is learned as not spam.
require ["vnd.dovecot.pipe", "copy", "imapsieve", "environment", "variables"];
if environment :matches "imap.mailbox" "*" {
  set "mailbox" "${1}";
}
if string "${mailbox}" "Trash" {
  stop;
}
pipe :copy "rspamd-learn-ham.sh";
EOF
    # the pipes run as vmail; the controller password reaches curl from a file (never on a command line)
    mail_put $p/rspamd-learn-spam.sh 755 root root <<'EOF'
#!/bin/sh
# Managed by Neximus Cockpit: the message on stdin → rspamd (learn spam)
/usr/bin/curl -s -o /dev/null --max-time 30 -H @/etc/dovecot/rspamd-controller.header --data-binary @- http://127.0.0.1:11334/learnspam
exit 0
EOF
    mail_put $p/rspamd-learn-ham.sh 755 root root <<'EOF'
#!/bin/sh
# Managed by Neximus Cockpit: the message on stdin → rspamd (learn ham)
/usr/bin/curl -s -o /dev/null --max-time 30 -H @/etc/dovecot/rspamd-controller.header --data-binary @- http://127.0.0.1:11334/learnham
exit 0
EOF
    mail_rspamd_password
    # readable by vmail only (the mail group also holds postfix)
    printf 'Password: %s\n' "$MAIL_RSPAMD_PW" | mail_put /etc/dovecot/rspamd-controller.header 400 vmail root
    if [ "$DRY_RUN" != 1 ] && have sievec; then
        local f
        for f in spam-to-junk report-spam report-ham; do
            if [ ! -f "$s/$f.svbin" ] || [ "$s/$f.sieve" -nt "$s/$f.svbin" ]; then
                # -c: compile with this configuration (the sieve plugins, extensions). Without it sievec asks
                # a running dovecot's config service, which still has the package's configuration (no
                # vnd.dovecot.pipe / imapsieve: "unknown Sieve capability")
                sievec -c /etc/dovecot/dovecot.conf "$s/$f.sieve" || die "sievec $s/$f.sieve failed"
            fi
        done
    fi
}

# ------------------------------------------------------------------ rspamd + redis

# The controller password: kept from the previous run, else new. Clear text in a root/_rspamd-only file, so that
# neximus-agent (mailops.rs) can send it; local processes (tenants' PHP) get nothing without it.
mail_rspamd_password() {
    [ -n "${MAIL_RSPAMD_PW:-}" ] && return 0
    local f=/etc/rspamd/local.d/worker-controller.inc
    MAIL_RSPAMD_PW=$(sed -n 's/^[[:space:]]*password[[:space:]]*=[[:space:]]*"\([A-Za-z0-9]\{20,\}\)";.*/\1/p' "$f" 2>/dev/null | head -n1 || true)
    [ -n "$MAIL_RSPAMD_PW" ] || MAIL_RSPAMD_PW=$(mail_random 32)
}

mail_redis() {
    # rspamd's own Redis: a unix socket only rspamd's user can open (the shared 127.0.0.1:6379 instance, if
    # any, is left to the websites)
    local home=/var/lib/neximus-rspamd-redis user=_rspamd bin=/usr/bin/redis-server
    id _rspamd >/dev/null 2>&1 || user=rspamd
    # EL10 ships Valkey only (valkey-server; Arch has both names)
    if [ "$MAIL_FAMILY" != debian ] && [ ! -x "$bin" ]; then
        bin=$(command -v redis-server || command -v valkey-server || echo /usr/bin/valkey-server)
    fi
    [ "$DRY_RUN" = 1 ] || install -d -m 750 -o "$user" -g "$user" "$home"
    mail_put "$MAIL_REDIS_CONF" 640 root "$user" <<EOF
# Managed by Neximus Cockpit: Redis for rspamd only (unit $MAIL_REDIS_UNIT.service). No TCP port.
port 0
unixsocket $MAIL_REDIS_SOCK
unixsocketperm 600
daemonize no
supervised no
protected-mode yes
dir $home
dbfilename dump.rdb
save 900 1
save 300 100
maxmemory 256mb
maxmemory-policy volatile-ttl
logfile ""
EOF
    mail_put /etc/systemd/system/$MAIL_REDIS_UNIT.service 644 root root <<EOF
# Managed by Neximus Cockpit: Redis for rspamd (statistics, history, greylisting)
[Unit]
Description=Redis for rspamd (Neximus Cockpit)
After=network.target
Before=rspamd.service

[Service]
Type=simple
User=$user
Group=$user
ExecStart=$bin $MAIL_REDIS_CONF
RuntimeDirectory=$MAIL_REDIS_UNIT
RuntimeDirectoryMode=0750
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
LimitNOFILE=10032

[Install]
WantedBy=multi-user.target
EOF
    mail_put /etc/systemd/system/rspamd.service.d/cockpit.conf 644 root root <<EOF
# Managed by Neximus Cockpit
[Unit]
Wants=$MAIL_REDIS_UNIT.service
After=$MAIL_REDIS_UNIT.service
EOF
}

mail_rspamd() {
    info "rspamd (milter on a socket only postfix reaches, controller 127.0.0.1:11334 with a password, DKIM signing)"
    [ -d /etc/rspamd ] || { [ "$DRY_RUN" = 1 ] && return 0; die "rspamd is not installed"; }
    mail_redis
    mail_rspamd_password
    local l=/etc/rspamd/local.d grp=${MAIL_RSPAMD_GROUP:-_rspamd}
    getent group "$grp" >/dev/null || grp=root
    mail_put $l/worker-proxy.inc 644 root root <<'EOF'
# Managed by Neximus Cockpit: the milter postfix calls (smtpd_milters / non_smtpd_milters)
bind_socket = "127.0.0.1:11332";
milter = yes;
timeout = 120s;
upstream "local" {
  default = yes;
  self_scan = yes;
}
EOF
    mail_put $l/worker-normal.inc 644 root root <<'EOF'
# Managed by Neximus Cockpit
bind_socket = "127.0.0.1:11333";
EOF
    # Security review N1: on TCP any local process could have rspamd scan a message "from" any user and get a DKIM
    # signature back. The milter listens on a socket in a folder only rspamd and postfix's group can enter (postfix:
    # unix:neximus-rspamd/milter.sock, relative to its queue directory, chrooted or not); the normal worker only for
    # rspamd (the proxy scans itself). These override.d files replace the bind_socket lines above. The agent applies
    # the same to existing servers (neximus-agent op mail_sender_policy, extras/mailx.rs).
    local qdir ruser=_rspamd
    qdir=$(postconf -h queue_directory 2>/dev/null || echo /var/spool/postfix)
    id _rspamd >/dev/null 2>&1 || ruser=rspamd
    if [ "$DRY_RUN" != 1 ]; then
        install -d -o "$ruser" -g postfix -m 2750 "$qdir/neximus-rspamd"
        install -d -m 755 /etc/rspamd/override.d
    fi
    mail_put /etc/rspamd/override.d/worker-proxy.inc 644 root root <<EOF
# Managed by Neximus Cockpit (security review N1): the milter only on a socket postfix's group can reach
bind_socket = "$qdir/neximus-rspamd/milter.sock mode=0660";
EOF
    mail_put /etc/rspamd/override.d/worker-normal.inc 644 root root <<'EOF'
# Managed by Neximus Cockpit (security review N1): the normal worker only for rspamd itself (the proxy scans itself)
bind_socket = "${DBDIR}/neximus-normal.sock mode=0600";
EOF
    # secure_ip emptied: without it any local process (a website's PHP) could use the controller unauthenticated
    mail_put $l/worker-controller.inc 640 root "$grp" <<EOF
# Managed by Neximus Cockpit: web interface / API on the loopback only, always with this password.
bind_socket = "127.0.0.1:11334";
password = "$MAIL_RSPAMD_PW";
enable_password = "$MAIL_RSPAMD_PW";
EOF
    mail_put /etc/rspamd/override.d/worker-controller.inc 644 root root <<'EOF'
# Managed by Neximus Cockpit: no address is trusted without the password (the default trusts 127.0.0.1 / ::1)
secure_ip = null;
EOF
    mail_put $l/redis.conf 644 root root <<EOF
# Managed by Neximus Cockpit
servers = "$MAIL_REDIS_SOCK";
EOF
    mail_put $l/classifier-bayes.conf 644 root root <<'EOF'
# Managed by Neximus Cockpit
backend = "redis";
autolearn = true;
EOF
    mail_put $l/milter_headers.conf 644 root root <<'EOF'
# Managed by Neximus Cockpit. "X-Spam: Yes" itself comes from the proxy (action "add header"); the sieve
# rule sieve_before (/etc/dovecot/sieve/spam-to-junk.sieve) files such mail into Junk.
use = ["x-spamd-bar", "x-spam-level", "authentication-results"];
authenticated_headers = ["authentication-results"];
EOF
    # DKIM: created once; neximus-agent (extras/mailx.rs) adds one entry per domain inside "domain { }". The
    # top-level path (as on aaPanel) is the default key location, and how the full backup (fullbackup.rs
    # dkim_dir) finds the key folder.
    if [ ! -f $l/dkim_signing.conf ]; then
        mail_put $l/dkim_signing.conf 644 root root <<EOF
# Managed in part by Neximus Cockpit (domain entries).
enabled = true;
allow_username_mismatch = false;
path = "$MAIL_DKIM_DIR/\$domain/default.private";
selector = "default";
domain {
}
EOF
    else
        ok "$l/dkim_signing.conf exists: kept"
    fi
    if [ "$DRY_RUN" != 1 ]; then
        rspamadm configtest >/dev/null || { rspamadm configtest || true; die "rspamd rejected the configuration (rspamadm configtest)"; }
    fi
}

# ------------------------------------------------------------------ fail2ban, services, checks

mail_fail2ban() {
    if ! have fail2ban-client; then
        info "Fail2ban is not installed: Security → Fail2ban → Install turns on the postfix and dovecot jails"
        return 0
    fi
    local panel=/etc/fail2ban/jail.d/neximus.local j
    if [ -f "$panel" ]; then
        for j in postfix dovecot; do
            if awk -v s="[$j]" '$0==s{f=1;next} /^\[/{f=0} f && /^enabled *= *true/{e=1} END{exit !e}' "$panel"; then
                ok "Fail2ban jail $j is on (managed in the panel)"
            else
                warn "Fail2ban jail $j is off: turn it on under Security → Fail2ban"
            fi
        done
    else
        info "Fail2ban jails postfix and dovecot (until the panel writes its own jail.d/neximus.local)"
        # the journal backend (backend = systemd) needs fail2ban's python bindings of systemd
        case "$MAIL_FAMILY" in
            debian) mail_pkg_installed python3-systemd || mail_apt install python3-systemd ;;
            rhel) mail_pkg_installed python3-systemd || pkg_install python3-systemd || warn "python3-systemd could not be installed: the mail jails cannot read the journal" ;;
            *) mail_pkg_installed python-systemd || pkg_install python-systemd || warn "python-systemd could not be installed: the mail jails cannot read the journal" ;;
        esac
        # the same definitions as neximus-agent's (security.rs); the panel's neximus.local is read after this file
        mail_put /etc/fail2ban/jail.d/neximus-mail.local 644 root root <<'EOF'
# Managed by Neximus Cockpit (install.sh --with-mail). The panel's jail.d/neximus.local, once written, wins.
[postfix]
enabled = true
filter = postfix[mode=auth]
backend = systemd
journalmatch = SYSLOG_IDENTIFIER=postfix/smtpd + SYSLOG_IDENTIFIER=postfix/submission/smtpd + SYSLOG_IDENTIFIER=postfix/smtps/smtpd
port = smtp,465,submission

[dovecot]
enabled = true
backend = systemd
port = pop3,pop3s,imap,imaps,submission,465,sieve
EOF
    fi
    [ "$DRY_RUN" = 1 ] && return 0
    if fail2ban-client -t >/dev/null 2>&1; then
        if systemctl is-active --quiet fail2ban; then run_quiet fail2ban-client reload || warn "fail2ban reload failed"; fi
    else
        warn "fail2ban-client -t fails (maybe because of another jail): fix /etc/fail2ban, then run fail2ban-client reload"
    fi
    return 0
}

# start what is stopped, restart what changed; nothing is touched when nothing changed
mail_services() {
    info "Starting the mail services"
    [ "$DRY_RUN" = 1 ] && return 0
    run systemctl daemon-reload
    local unit prefix
    for unit in "$MAIL_REDIS_UNIT:$MAIL_REDIS_CONF /etc/systemd/system/$MAIL_REDIS_UNIT" "rspamd:/etc/rspamd /etc/systemd/system/rspamd.service.d" \
                "dovecot:/etc/dovecot $MAIL_TLS_DIR" "postfix:/etc/postfix $MAIL_TLS_DIR"; do
        local name=${unit%%:*} changed=0
        for prefix in ${unit#*:}; do mail_changed "$prefix" && changed=1; done
        run_quiet systemctl enable "$name" || warn "systemctl enable $name failed"
        if ! systemctl is-active --quiet "$name"; then
            run systemctl start "$name" || die "$name did not start: journalctl -u $name"
        elif [ "$changed" = 1 ]; then
            run systemctl restart "$name" || die "$name did not restart: journalctl -u $name"
        fi
    done
}

mail_wait_port() {
    # mail_wait_port ADDR PORT: ss shows a listener (10 s)
    local _
    for _ in $(seq 1 20); do
        ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "^(\\[?$1\\]?):$2\$" && return 0
        sleep 0.5
    done
    return 1
}

mail_checks() {
    [ "$DRY_RUN" = 1 ] && return 0
    local p bad=0
    for p in $MAIL_PORTS_PUBLIC; do
        mail_wait_port '(0\.0\.0\.0|\*|::)' "$p" || { warn "nothing listens on port $p"; bad=1; }
    done
    for p in 4190 11334; do
        mail_wait_port '127\.0\.0\.1' "$p" || { warn "nothing listens on 127.0.0.1:$p"; bad=1; }
        if ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "^(0\.0\.0\.0|\*|\[?::\]?):$p\$"; then
            warn "port $p listens on every address: it must stay on the loopback"; bad=1
        fi
    done
    # rspamd's milter and normal worker: sockets only (security review N1)
    local q
    q=$(postconf -h queue_directory 2>/dev/null || echo /var/spool/postfix)
    for _ in $(seq 1 30); do [ -S "$q/neximus-rspamd/milter.sock" ] && break; sleep 1; done
    [ -S "$q/neximus-rspamd/milter.sock" ] || { warn "rspamd's milter socket $q/neximus-rspamd/milter.sock is missing (journalctl -u rspamd)"; bad=1; }
    if ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq ':(11332|11333)$'; then
        warn "rspamd still listens on TCP 11332/11333: any local process could have it sign mail"; bad=1
    fi
    [ "$bad" = 0 ] && ok "mail ports: ${MAIL_PORTS_PUBLIC// /, } public; 4190, 11334 on 127.0.0.1 only; rspamd's milter on $q/neximus-rspamd/milter.sock"
    mail_dns_hints
}

mail_dns_hints() {
    have dig || return 0
    local a ptr ip
    a=$(dig +short +time=3 +tries=1 A "$MAIL_HOST" 2>/dev/null | grep -E '^[0-9.]+$' || true)
    if [ -z "$a" ]; then
        warn "$MAIL_HOST has no A record yet: create it, then MX records of your mail domains pointing to it"
    else
        for ip in $a; do
            ptr=$(dig +short +time=3 +tries=1 -x "$ip" 2>/dev/null | head -n1 | sed 's/\.$//' || true)
            if [ "$ptr" != "$MAIL_HOST" ]; then
                warn "reverse DNS (PTR) of $ip is \"${ptr:-none}\": ask the server provider to set it to $MAIL_HOST (big providers reject mail otherwise)"
            fi
        done
    fi
    warn "Many providers block outgoing port 25. Check: timeout 5 bash -c '</dev/tcp/gmail-smtp-in.l.google.com/25' && echo open"
}

mail_firewall() {
    [ "$MAIL_SKIPPED" = 1 ] && return 0
    # firewalld (RHEL): install.sh's family step, runtime + permanent, never --reload
    if [ "${COCKPIT_FIREWALL:-ufw}" = firewalld ]; then
        if declare -F rhel_mail_firewall >/dev/null; then rhel_mail_firewall; fi
        return 0
    fi
    have ufw || return 0
    info "Firewall (ufw): mail ports ${MAIL_PORTS_PUBLIC// /, } (never 4190, 11332, 11334)"
    local p
    for p in $MAIL_PORTS_PUBLIC; do run_quiet ufw allow "$p/tcp"; done
}

mail_marker() {
    [ "$DRY_RUN" = 1 ] && return 0
    [ -d /etc/neximus ] || install -d -m 755 /etc/neximus
    mail_put "$MAIL_MARKER" 644 root root <<EOF
# Written by install.sh --with-mail / --only-mail: this mail server was set up by Neximus Cockpit and may be
# reconfigured by running it again.
hostname = $MAIL_HOST
mail_db = $MAIL_DB
vmail_dir = $MAIL_VMAIL_DIR
dkim_dir = $MAIL_DKIM_DIR
EOF
}

# Security review M2 (docs/SECURITY.md "Mail"): a mailbox sends only as itself and the aliases pointing to it
# (postfix smtpd_sender_login_maps + reject_sender_login_mismatch on 587/465), rspamd signs an authenticated user's
# mail only for the login's domain and a tenant's local mail (PHP mail()) only for that tenant's own domains. The
# agent does it (the same code keeps existing servers right at every panel start): neximus-agent op mail_sender_policy.
mail_sender_policy() {
    local agent=/usr/local/bin/neximus-agent
    [ -x "$agent" ] || { warn "neximus-agent is not installed yet: the panel applies the mail sender policy at its next start"; return 0; }
    info "Mail sender policy: postfix sender login check, rspamd DKIM signing rules"
    run_quiet "$agent" op '{"op":"mail_sender_policy"}' || warn "the mail sender policy could not be applied (journalctl -u neximus-agent; the panel retries at its next start)"
}

# ------------------------------------------------------------------ entry point

mail_install() {
    need_root
    # (this file is sourced before install.sh's platform_load)
    MAIL_FAMILY=${COCKPIT_FAMILY:-debian}
    # RHEL's /etc/redis is redis:root 0750 (rspamd's user cannot read in it), EL10 / Arch have Valkey's /etc/valkey:
    # off Debian the configuration lives with rspamd's
    [ "$MAIL_FAMILY" = debian ] || MAIL_REDIS_CONF=/etc/rspamd/neximus-redis.conf
    local found
    if found=$(mail_foreign_config); then
        warn "A mail server is configured already: $found."
        warn "It is left as it is (the panel manages aaPanel-style mail servers in place). Mail installation skipped."
        MAIL_SKIPPED=1
        return 0
    fi
    mail_resolve_hostname
    info "Mail server for $MAIL_HOST"
    mail_check_agent_conf
    mail_packages
    mail_users
    mail_marker
    mail_tls
    mail_db
    mail_postfix
    mail_dovecot
    mail_rspamd
    mail_fail2ban
    # RHEL: /www (vmail, dkim) and rspamd's Redis folder were just created and took their parent's label; dovecot
    # and postfix cannot read them until they carry the panel's labels (selinux.sh, sourced by install.sh)
    if declare -F selinux_setup >/dev/null; then
        selinux_setup || warn "SELinux setup failed: check labels (selinux.sh status)"
    fi
    mail_services
    mail_sender_policy
    if declare -F selinux_relabel >/dev/null; then
        selinux_relabel /www /run/neximus-rspamd-redis /var/lib/neximus-rspamd-redis || true
    fi
    mail_checks
    ok "Mail server ready: add domains and mailboxes under Mail in the panel (DNS help: docs/MAIL-SERVER.md)"
}
