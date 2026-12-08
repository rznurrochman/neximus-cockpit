# shellcheck shell=bash
# Upgrade step of release 0.2: a server installed by release 0.1 used the OS-level names "cockpit" (cockpit.service,
# /etc/cockpit, /var/lib/cockpit, user cockpit...), which clash with the RHEL web console. This moves such a server
# to the "neximus" names in place. Sourced by install.sh, which runs `rename_legacy_layout` before anything else
# when an old layout is found; `install.sh --rename-only [--dry-run]` runs only this step.
#
# What it does (docs/INSTALL.md "Upgrading from 0.1" has the list for the server owner):
#   pre-flight (refuse when the old and the new layout both hold data, or the distro's own cockpit package is
#   installed), the plan, a backup (/var/backups/neximus-rename-<time>: /etc/cockpit tarball, a copy of the panel
#   database, every file changed), stop the panel, the agent and the webmail (never nginx, PHP, MariaDB, mail or
#   Docker), rename the users/groups (uids stay), move the folders (with compatibility symlinks for /etc/cockpit,
#   /var/lib/cockpit, /etc/nginx/cockpit and the old binaries, for one release), rewrite the old absolute paths in
#   the files the panel wrote and in the database, replace the units (app units restarted under their new names),
#   start agent -> panel -> webmail, nginx -t + reload, check the panel answers. Any failure: every step is undone
#   from the journal and the old units are started again.
#
# Needs from the caller: lib/common.sh (info ok warn die run confirm), RELEASE (packaging/), BIN_DIR (the new
# binaries), DRY_RUN, ASSUME_YES. Idempotent: a second run finds nothing to do.

RN_LIB=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
RN_PY=${RN_PY:-$RN_LIB/rename_paths.py}
RN_BACKUP=""
RN_JOURNAL=""
RN_MODE=plan            # plan: only list the actions; apply: do them (journaled)
RN_PLAN=()
RN_STARTED_APPS=()
RN_FAIL_AT=${RN_FAIL_AT:-}   # tests: fail on purpose at this step (rollback check)

# old -> new folders that get a compatibility symlink for one release
RN_DIRS_LINKED=("/etc/cockpit:/etc/neximus" "/var/lib/cockpit:/var/lib/neximus" "/etc/nginx/cockpit:/etc/nginx/neximus")

rn_real_dir() { [ -d "$1" ] && [ ! -L "$1" ]; }
rn_real_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
rn_nonempty_dir() { rn_real_dir "$1" && [ -n "$(ls -A "$1" 2>/dev/null)" ]; }
rn_unit_exists() { [ -f "/etc/systemd/system/$1" ] && [ ! -L "/etc/systemd/system/$1" ]; }
# a file written by the panel (its header); other packages' files with "cockpit" in the name are not ours
rn_ours() { grep -qs -e 'Neximus Cockpit' -e 'Managed by Cockpit' "$1"; }
# conf.d/cockpit.conf is the panel's when it is marked or includes the panel's folder
rn_ours_include() { rn_real_file /etc/nginx/conf.d/cockpit.conf && { rn_ours /etc/nginx/conf.d/cockpit.conf || grep -qs '/etc/nginx/cockpit/' /etc/nginx/conf.d/cockpit.conf; }; }

rn_journal() { [ "$RN_MODE" = apply ] && printf '%s\n' "$(IFS=$'\t'; echo "$*")" >>"$RN_JOURNAL"; return 0; }
rn_say() { RN_PLAN+=("$*"); [ "$RN_MODE" = apply ] && _log_file "RENAME $*"; return 0; }

rn_failpoint() {
    if [ -n "$RN_FAIL_AT" ] && [ "$RN_FAIL_AT" = "$1" ] && [ "$RN_MODE" = apply ]; then
        warn "forced failure at step $1 (RN_FAIL_AT)"
        return 1
    fi
    return 0
}

# ------------------------------------------------------------------ journaled operations

# rn_mv SRC DST: rename a file or folder (refuses to overwrite)
rn_mv() {
    local src=$1 dst=$2
    [ -e "$src" ] || [ -L "$src" ] || return 0
    rn_say "move $src -> $dst"
    [ "$RN_MODE" = apply ] || return 0
    if [ -e "$dst" ] || [ -L "$dst" ]; then
        warn "$dst exists already: not moving $src over it"
        return 1
    fi
    mv -T -- "$src" "$dst" || return 1
    rn_journal MV "$src" "$dst"
}

# rn_link LINK TARGET: compatibility symlink for one release
rn_link() {
    rn_say "symlink $1 -> $2 (compatibility, removed in the next release)"
    [ "$RN_MODE" = apply ] || return 0
    ln -sT -- "$2" "$1" || return 1
    rn_journal LN "$1"
}

# rn_backup_file FILE: a copy in the backup folder (path kept), printed
rn_backup_file() {
    local b="$RN_BACKUP/files$1"
    mkdir -p "$(dirname "$b")" && cp -a -- "$1" "$b" && printf '%s' "$b"
}

# rn_rewrite PROFILE FILE...: the old absolute paths/names inside the files (rename_paths.py).
# 0 = something changed (or would), 1 = nothing to change, 2 = failed
rn_rewrite() {
    local profile=$1 f b changed=1 out
    shift
    [ $# -gt 0 ] || return 1
    out=$(python3 "$RN_PY" check "$profile" "$@") || return 2
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        changed=0
        rn_say "rewrite $f"
        [ "$RN_MODE" = apply ] || continue
        b=$(rn_backup_file "$f") || return 2
        rn_journal FILE "$f" "$b"
        python3 "$RN_PY" rewrite "$profile" "$f" >/dev/null || return 2
    done <<<"$out"
    return $changed
}
# rn_rewrite_ok PROFILE FILE...: rn_rewrite where "nothing to change" is fine
rn_rewrite_ok() { rn_rewrite "$@"; [ $? -le 1 ]; }

# rn_at NEW OLD: where a moved file or folder is now (OLD while only planning)
rn_at() { if [ "$RN_MODE" = plan ] && { [ -e "$2" ] || [ -L "$2" ]; } && [ ! -e "$1" ]; then echo "$2"; else echo "$1"; fi; }

# rn_install SRC DST MODE: a new file (removed again by a rollback)
rn_install() {
    rn_say "install $2"
    [ "$RN_MODE" = apply ] || return 0
    local b=""
    if [ -e "$2" ] || [ -L "$2" ]; then
        b=$(rn_backup_file "$2") || return 1
        rn_journal FILE "$2" "$b"
    else
        rn_journal NEW "$2"
    fi
    install -m "$3" -- "$1" "$2"
}

# rn_remove FILE: deleted (a copy kept for a rollback)
rn_remove() {
    [ -e "$1" ] || [ -L "$1" ] || return 0
    rn_say "remove $1"
    [ "$RN_MODE" = apply ] || return 0
    local b
    b=$(rn_backup_file "$1") || return 1
    rm -f -- "$1" || return 1
    rn_journal RM "$1" "$b"
}

rn_user() {
    local old=$1 new=$2 home=${3:-}
    getent passwd "$old" >/dev/null || return 0
    rn_say "rename user and group $old -> $new (uid/gid unchanged)${home:+, home $home}"
    [ "$RN_MODE" = apply ] || return 0
    local oldhome
    oldhome=$(getent passwd "$old" | cut -d: -f6)
    usermod -l "$new" "$old" || return 1
    rn_journal USER "$old" "$new"
    if getent group "$old" >/dev/null; then
        groupmod -n "$new" "$old" || return 1
        rn_journal GROUP "$old" "$new"
    fi
    if [ -n "$home" ] && [ "$oldhome" != "$home" ]; then
        usermod -d "$home" "$new" || return 1
        rn_journal HOME "$new" "$oldhome"
    fi
}

# rn_stop UNIT: stop (and disable) an old unit, remembering its state for a rollback
rn_stop() {
    local u=$1 disable=${2:-1}
    rn_unit_exists "$u" || return 0
    rn_say "stop $u$([ "$disable" = 1 ] && echo " (and disable it)")"
    [ "$RN_MODE" = apply ] || return 0
    if systemctl is-active --quiet "$u"; then
        systemctl stop "$u" || return 1
        rn_journal STOPPED "$u"
    fi
    if [ "$disable" = 1 ] && systemctl is-enabled --quiet "$u" 2>/dev/null; then
        systemctl disable --quiet "$u" 2>/dev/null || return 1
        rn_journal DISABLED "$u"
    fi
}

# ------------------------------------------------------------------ detection

# Prints what belongs to release 0.1 (empty: nothing to do).
rn_legacy_items() {
    local f
    { rn_real_dir /etc/cockpit && { [ -e /etc/cockpit/secret.key ] || [ -e /etc/cockpit/cockpit.env ]; }; } && echo /etc/cockpit
    { rn_real_dir /var/lib/cockpit && [ -e /var/lib/cockpit/cockpit.db ]; } && echo /var/lib/cockpit
    rn_real_dir /etc/nginx/cockpit && echo /etc/nginx/cockpit
    rn_ours_include && echo /etc/nginx/conf.d/cockpit.conf
    for f in cockpit.service cockpit-agent.service cockpit-webmail.service cockpit-rspamd-redis.service; do
        rn_unit_exists "$f" && echo "/etc/systemd/system/$f"
    done
    for f in /etc/systemd/system/cockpit-app-*.service; do rn_unit_exists "${f##*/}" && echo "$f"; done
    for f in /usr/local/bin/cockpit /usr/local/bin/cockpit-agent /usr/local/bin/cockpit-webmail; do rn_real_file "$f" && echo "$f"; done
    getent passwd cockpit >/dev/null && echo "user cockpit"
    getent passwd cockpit-webmail >/dev/null && echo "user cockpit-webmail"
    for f in /etc/fail2ban/jail.d/cockpit.local /etc/fail2ban/jail.d/cockpit-mail.local /etc/fail2ban/jail.d/cockpit-webmail.local \
             /etc/fail2ban/filter.d/cockpit-panel.conf /etc/fail2ban/filter.d/cockpit-waf.conf /etc/fail2ban/filter.d/cockpit-webmail.conf \
             /etc/apt/apt.conf.d/52cockpit-unattended /etc/apt/apt.conf.d/99cockpit-modsec /etc/apt/preferences.d/cockpit-redis \
             /usr/local/sbin/cockpit-modsec-check /var/lib/cockpit-webmail /var/lib/cockpit-rspamd-redis /root/cockpit-admin-password.txt; do
        { [ -e "$f" ] && [ ! -L "$f" ]; } && echo "$f"
    done
    for f in /etc/cron.d/cockpit-* /etc/tmpfiles.d/cockpit-app-*.conf; do rn_real_file "$f" && rn_ours "$f" && echo "$f"; done
    return 0
}

rename_needed() { [ -n "$(rn_legacy_items)" ]; }

# Reasons to stop before touching anything (printed); empty = go.
rn_preflight() {
    local pair old new
    for pair in "${RN_DIRS_LINKED[@]}" "/var/lib/cockpit-webmail:/var/lib/neximus-webmail"; do
        old=${pair%%:*}; new=${pair#*:}
        if rn_nonempty_dir "$old" && { rn_nonempty_dir "$new" || { [ -e "$new" ] && ! rn_real_dir "$new"; }; }; then
            echo "both $old and $new hold data: merge them by hand (docs/INSTALL.md \"Upgrading from 0.1\")"
        fi
    done
    if rn_real_file /etc/nginx/conf.d/cockpit.conf && [ -e /etc/nginx/conf.d/neximus.conf ]; then
        echo "both /etc/nginx/conf.d/cockpit.conf and neximus.conf exist"
    fi
    getent passwd cockpit >/dev/null && getent passwd neximus >/dev/null && echo "both users cockpit and neximus exist"
    getent passwd cockpit-webmail >/dev/null && getent passwd neximus-webmail >/dev/null && echo "both users cockpit-webmail and neximus-webmail exist"
    getent group neximus >/dev/null && ! getent passwd neximus >/dev/null && getent passwd cockpit >/dev/null && echo "a group neximus exists already"
    # the distro's own web console shares /etc/cockpit: never move its files
    if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f '${Status}' cockpit-ws 2>/dev/null | grep -q 'install ok installed'; then
        echo "the distro's cockpit web console (cockpit-ws) is installed and shares /etc/cockpit: rename by hand"
    fi
    if [ "$RN_MODE" = apply ]; then
        [ -x "$BIN_DIR/neximus" ] && [ -x "$BIN_DIR/neximus-agent" ] || echo "the new binaries are missing from $BIN_DIR (run from an unpacked release)"
        [ -f "$RELEASE/packaging/systemd/neximus-panel.service" ] && [ -f "$RELEASE/packaging/systemd/neximus-agent.service" ] ||
            echo "packaging/systemd/neximus-*.service missing from $RELEASE"
        have python3 || echo "python3 is needed"
        if rn_unit_exists cockpit-webmail.service && [ ! -x "$BIN_DIR/neximus-webmail" ]; then
            echo "bin/neximus-webmail is missing from $BIN_DIR (this server runs the webmail)"
        fi
    fi
    return 0
}

# ------------------------------------------------------------------ the steps (plan and apply share them)

RN_HAD_WEBMAIL=0
RN_WEBMAIL_ACTIVE=0

rn_step_stop() {
    rn_failpoint stop || return 1
    RN_HAD_WEBMAIL=0; RN_WEBMAIL_ACTIVE=0
    # webmail first, the agent last: the panel talks to the agent until it stops
    rn_unit_exists cockpit-webmail.service && { RN_HAD_WEBMAIL=1; systemctl is-active --quiet cockpit-webmail.service && RN_WEBMAIL_ACTIVE=1; }
    rn_stop cockpit-webmail.service || return 1
    rn_stop cockpit.service || return 1
    rn_stop cockpit-agent.service || return 1
}

rn_step_users() {
    rn_failpoint users || return 1
    rn_user cockpit neximus /var/lib/neximus || return 1
    rn_user cockpit-webmail neximus-webmail || return 1
    # a crontab of the API user (none is written by the panel; one made by hand follows the user)
    if [ -f /var/spool/cron/crontabs/cockpit ]; then rn_mv /var/spool/cron/crontabs/cockpit /var/spool/cron/crontabs/neximus || return 1; fi
}

rn_step_dirs() {
    rn_failpoint dirs || return 1
    local pair old new f n
    for pair in "${RN_DIRS_LINKED[@]}"; do
        old=${pair%%:*}; new=${pair#*:}
        rn_real_dir "$old" || continue
        if rn_real_dir "$new" && ! rn_nonempty_dir "$new"; then
            rn_say "remove the empty $new"
            if [ "$RN_MODE" = apply ]; then rmdir "$new" || return 1; rn_journal RMDIR "$new"; fi
        fi
        rn_mv "$old" "$new" || return 1
        rn_link "$old" "$new" || return 1
    done
    # no symlink here: conf.d/*.conf would include it twice
    if rn_ours_include; then
        rn_mv /etc/nginx/conf.d/cockpit.conf /etc/nginx/conf.d/neximus.conf || return 1
    fi
    if rn_real_dir /var/lib/cockpit-webmail; then rn_mv /var/lib/cockpit-webmail /var/lib/neximus-webmail || return 1; fi
    # the agent's socket folder (systemd makes /run/neximus for the new unit)
    if rn_real_dir /run/cockpit; then
        rn_say "remove the stale /run/cockpit (agent socket)"
        if [ "$RN_MODE" = apply ]; then rm -rf /run/cockpit; fi
    fi
    # install/migration/restore logs (this run may already write neximus-install.log: the old one is kept aside)
    for f in /var/log/cockpit-*.log; do
        rn_real_file "$f" || continue
        n="/var/log/neximus-${f#/var/log/cockpit-}"
        { [ -e "$n" ] || [ "$f" = /var/log/cockpit-install.log ]; } && n="${n%.log}-0.1.log"
        rn_mv "$f" "$n" || return 1
    done
    if rn_real_file /root/cockpit-admin-password.txt && [ ! -e /root/neximus-admin-password.txt ]; then
        rn_mv /root/cockpit-admin-password.txt /root/neximus-admin-password.txt || return 1
    fi
    return 0
}

# panel-written drop-in files named after the panel
rn_step_files() {
    rn_failpoint files || return 1
    local f n pair
    for f in /etc/cron.d/cockpit-*; do
        rn_real_file "$f" && rn_ours "$f" || continue
        n="/etc/cron.d/neximus-${f#/etc/cron.d/cockpit-}"
        rn_mv "$f" "$n" || return 1
    done
    for f in /etc/logrotate.d/*cockpit* /etc/sysctl.d/*cockpit*; do
        rn_real_file "$f" && rn_ours "$f" || continue
        n="${f%/*}/$(basename "$f" | sed 's/cockpit/neximus/')"
        rn_mv "$f" "$n" || return 1
    done
    for pair in "/etc/apt/apt.conf.d/52cockpit-unattended:/etc/apt/apt.conf.d/52neximus-unattended" \
                "/etc/apt/apt.conf.d/99cockpit-modsec:/etc/apt/apt.conf.d/99neximus-modsec" \
                "/etc/apt/preferences.d/cockpit-redis:/etc/apt/preferences.d/neximus-redis" \
                "/usr/local/sbin/cockpit-modsec-check:/usr/local/sbin/neximus-modsec-check" \
                "/etc/fail2ban/jail.d/cockpit.local:/etc/fail2ban/jail.d/neximus.local" \
                "/etc/fail2ban/jail.d/cockpit-mail.local:/etc/fail2ban/jail.d/neximus-mail.local" \
                "/etc/fail2ban/jail.d/cockpit-webmail.local:/etc/fail2ban/jail.d/neximus-webmail.local" \
                "/etc/fail2ban/filter.d/cockpit-panel.conf:/etc/fail2ban/filter.d/neximus-panel.conf" \
                "/etc/fail2ban/filter.d/cockpit-waf.conf:/etc/fail2ban/filter.d/neximus-waf.conf" \
                "/etc/fail2ban/filter.d/cockpit-webmail.conf:/etc/fail2ban/filter.d/neximus-webmail.conf"; do
        rn_real_file "${pair%%:*}" || continue
        if [ -e "${pair#*:}" ]; then
            # written meanwhile under the new name (a newer agent or installer): the old copy goes
            rn_remove "${pair%%:*}" || return 1
        else
            rn_mv "${pair%%:*}" "${pair#*:}" || return 1
        fi
    done
    return 0
}

# rn_find_into ARRAY DIR FIND-ARGS...: regular files below DIR (none when DIR is missing)
rn_find_into() {
    local -n _out=$1
    local dir=$2 f
    shift 2
    [ -d "$dir" ] || return 0
    while IFS= read -r -d '' f; do _out+=("$f"); done < <(find "$dir/" -type f "$@" -print0 2>/dev/null)
}

# absolute paths inside what the panel wrote (the folders are in their new place by now)
rn_step_rewrite() {
    rn_failpoint rewrite || return 1
    local files=() f ngx conf state f2b_jail f2b_filter
    ngx=$(rn_at /etc/nginx/neximus /etc/nginx/cockpit)
    conf=$(rn_at /etc/neximus /etc/cockpit)
    state=$(rn_at /var/lib/neximus /var/lib/cockpit)
    # nginx: the panel's folder, its conf.d include, the modules include in nginx.conf
    rn_find_into files "$ngx"
    files+=("$(rn_at /etc/nginx/conf.d/neximus.conf /etc/nginx/conf.d/cockpit.conf)" /etc/nginx/nginx.conf)
    # web engines and PHP-FPM pools of the sites (these file names keep their cockpit- prefix, see docs/INSTALL.md);
    # not reloaded: the old paths keep working through the symlinks until their next reload
    files+=(/etc/php/*/fpm/pool.d/cockpit-*.conf /etc/apache2/sites-available/cockpit-*.conf /etc/apache2/conf-available/cockpit.conf
            /usr/local/lsws/conf/vhosts/cockpit-*/vhconf.conf /usr/local/lsws/conf/httpd_config.conf)
    # certbot: webroot paths (/var/lib/cockpit/acme) and hooks in the renewal configs
    files+=(/etc/letsencrypt/renewal/*.conf /etc/letsencrypt/renewal-hooks/deploy/cockpit-nginx-reload)
    # the panel's own settings (not the apps' environment files: those are the tenants' values)
    rn_find_into files "$conf" \( -name '*.env' -o -name '*.toml' -o -name '*.conf' -o -name '*.json' \) -not -path '*/ssl/*' -not -path '*/apps/*'
    # compose files of the panel's stacks
    rn_find_into files "$state/stacks" \( -name 'compose.y*ml' -o -name 'docker-compose.y*ml' -o -name '.cockpit-compose.yaml' \)
    files+=(/etc/redis/cockpit.conf)
    local existing=()
    for f in "${files[@]}"; do rn_real_file "$f" && existing+=("$f"); done
    rn_rewrite_ok paths "${existing[@]}" || return 1
    # unit-aware: cron.d, systemd drop-ins, the apt hook and its script
    existing=()
    for f in /etc/cron.d/neximus-* /etc/cron.d/cockpit-* /etc/systemd/system/*.service.d/cockpit.conf \
             "$(rn_at /etc/apt/apt.conf.d/99neximus-modsec /etc/apt/apt.conf.d/99cockpit-modsec)" \
             "$(rn_at /usr/local/sbin/neximus-modsec-check /usr/local/sbin/cockpit-modsec-check)" \
             "$(rn_at /etc/apt/apt.conf.d/52neximus-unattended /etc/apt/apt.conf.d/52cockpit-unattended)"; do
        rn_real_file "$f" && rn_ours "$f" && existing+=("$f")
    done
    rn_rewrite_ok units "${existing[@]}" || return 1
    existing=()
    [ "$RN_MODE" = plan ] && { f2b_jail=cockpit; f2b_filter=cockpit; } || { f2b_jail=neximus; f2b_filter=neximus; }
    for f in /etc/fail2ban/jail.d/"$f2b_jail"*.local /etc/fail2ban/filter.d/"$f2b_filter"-*.conf; do rn_real_file "$f" && existing+=("$f"); done
    rn_rewrite_ok f2b "${existing[@]}" || return 1
    return 0
}

rn_step_db() {
    rn_failpoint db || return 1
    local db b changes
    db=$(rn_at /var/lib/neximus/cockpit.db /var/lib/cockpit/cockpit.db)
    rn_real_file "$db" || return 0
    changes=$(python3 "$RN_PY" db "$db" --check) || return 1
    [ -n "$changes" ] || return 0
    rn_say "rewrite old paths/names in the panel database: $(echo "$changes" | tr '\n' ' ')"
    [ "$RN_MODE" = apply ] || return 0
    b="$RN_BACKUP/files$db"
    mkdir -p "$(dirname "$b")" && python3 "$RN_PY" backup-db "$db" "$b" || return 1
    chown --reference="$db" "$b" && chmod --reference="$db" "$b" || return 1
    rn_journal DB "$db" "$b"
    python3 "$RN_PY" db "$db" >/dev/null || return 1
    # sqlite may have left root-owned -wal/-shm files: the panel's user must open them
    chown --reference="$db" "$db"-wal "$db"-shm 2>/dev/null || true
    return 0
}

# the new binaries and units of the panel, the agent and the webmail; the old binaries become symlinks
rn_step_units() {
    rn_failpoint units || return 1
    local b old new
    for b in "neximus:cockpit" "neximus-agent:cockpit-agent" "neximus-webmail:cockpit-webmail"; do
        new=${b%%:*}; old=${b#*:}
        [ -f "$BIN_DIR/$new" ] || [ "$RN_MODE" = plan ] || continue
        if [ "$new" = neximus-webmail ] && [ "$RN_HAD_WEBMAIL" = 0 ] && ! rn_real_file "/usr/local/bin/$old"; then continue; fi
        rn_install "$BIN_DIR/$new" "/usr/local/bin/$new" 755 || return 1
        if rn_real_file "/usr/local/bin/$old"; then
            rn_remove "/usr/local/bin/$old" || return 1
            rn_link "/usr/local/bin/$old" "/usr/local/bin/$new" || return 1
        fi
    done
    for b in "neximus-panel.service:cockpit.service" "neximus-agent.service:cockpit-agent.service" "neximus-webmail.service:cockpit-webmail.service"; do
        new=${b%%:*}; old=${b#*:}
        if [ "$new" = neximus-webmail.service ] && ! rn_unit_exists "$old"; then continue; fi
        rn_install "$RELEASE/packaging/systemd/$new" "/etc/systemd/system/$new" 644 || return 1
        if rn_unit_exists "$old"; then rn_remove "/etc/systemd/system/$old" || return 1; fi
        # drop-ins made by hand for the old unit follow it
        if rn_real_dir "/etc/systemd/system/$old.d" && [ ! -e "/etc/systemd/system/$new.d" ]; then
            rn_mv "/etc/systemd/system/$old.d" "/etc/systemd/system/$new.d" || return 1
            if [ "$RN_MODE" = apply ]; then
                local drop=()
                rn_find_into drop "/etc/systemd/system/$new.d" -name '*.conf'
                rn_rewrite_ok units "${drop[@]}" || return 1
            fi
        fi
    done
    if [ "$RN_MODE" = apply ]; then systemctl daemon-reload || return 1; fi
    return 0
}

# app sites: cockpit-app-<site>.service -> neximus-app-<site>.service, restarted under the new name
rn_step_apps() {
    rn_failpoint apps || return 1
    local f site was_active was_enabled
    RN_APPS_TO_START=()
    RN_APPS_TO_ENABLE=()
    for f in /etc/systemd/system/cockpit-app-*.service; do
        rn_unit_exists "${f##*/}" || continue
        site=${f#/etc/systemd/system/cockpit-app-}; site=${site%.service}
        was_active=0; was_enabled=0
        systemctl is-active --quiet "cockpit-app-$site.service" && was_active=1
        systemctl is-enabled --quiet "cockpit-app-$site.service" 2>/dev/null && was_enabled=1
        rn_stop "cockpit-app-$site.service" || return 1
        rn_mv "$f" "/etc/systemd/system/neximus-app-$site.service" || return 1
        if [ "$RN_MODE" = apply ]; then rn_rewrite_ok units "/etc/systemd/system/neximus-app-$site.service" || return 1; fi
        if rn_real_dir "$f.d"; then
            rn_mv "$f.d" "/etc/systemd/system/neximus-app-$site.service.d" || return 1
            if [ "$RN_MODE" = apply ]; then
                local drop=()
                rn_find_into drop "/etc/systemd/system/neximus-app-$site.service.d" -name '*.conf'
                rn_rewrite_ok units "${drop[@]}" || return 1
            fi
        fi
        if rn_real_file "/etc/tmpfiles.d/cockpit-app-$site.conf"; then
            rn_mv "/etc/tmpfiles.d/cockpit-app-$site.conf" "/etc/tmpfiles.d/neximus-app-$site.conf" || return 1
            if [ "$RN_MODE" = apply ]; then rn_rewrite_ok units "/etc/tmpfiles.d/neximus-app-$site.conf" || return 1; fi
        fi
        [ "$was_enabled" = 1 ] && RN_APPS_TO_ENABLE+=("neximus-app-$site.service")
        [ "$was_active" = 1 ] && RN_APPS_TO_START+=("neximus-app-$site.service")
        rn_say "start neximus-app-$site.service$([ "$was_active" = 1 ] || echo " (was stopped: stays stopped)")"
    done
    if rn_real_dir /run/cockpit-apps; then rn_mv /run/cockpit-apps /run/neximus-apps || return 1; fi
    [ "$RN_MODE" = apply ] || return 0
    systemctl daemon-reload || return 1
    # socket-mode folders (normally moved above with /run/cockpit-apps)
    for f in /etc/tmpfiles.d/neximus-app-*.conf; do [ -f "$f" ] && { systemd-tmpfiles --create "$f" || warn "systemd-tmpfiles --create $f failed"; }; done
    local u
    for u in "${RN_APPS_TO_ENABLE[@]}"; do systemctl enable --quiet "$u" || return 1; rn_journal ENABLED "$u"; done
    for u in "${RN_APPS_TO_START[@]}"; do
        systemctl start "$u" || { warn "$u did not start"; return 1; }
        rn_journal STARTED "$u"
        RN_STARTED_APPS+=("$u")
    done
    return 0
}

# rspamd's own Redis (install.sh --with-mail): unit, runtime folder and data folder renamed; rspamd reloaded
rn_step_redis() {
    rn_failpoint redis || return 1
    rn_unit_exists cockpit-rspamd-redis.service || return 0
    local was_active=0
    systemctl is-active --quiet cockpit-rspamd-redis.service && was_active=1
    rn_stop cockpit-rspamd-redis.service || return 1
    rn_mv /etc/systemd/system/cockpit-rspamd-redis.service /etc/systemd/system/neximus-rspamd-redis.service || return 1
    if rn_real_dir /var/lib/cockpit-rspamd-redis; then rn_mv /var/lib/cockpit-rspamd-redis /var/lib/neximus-rspamd-redis || return 1; fi
    local files=() f
    for f in /etc/systemd/system/neximus-rspamd-redis.service /etc/redis/rspamd.conf /etc/rspamd/local.d/redis.conf \
             /etc/systemd/system/rspamd.service.d/cockpit.conf; do
        { rn_real_file "$f" || [ "$RN_MODE" = plan ]; } && files+=("$f")
    done
    if [ "$RN_MODE" = apply ]; then
        rn_rewrite_ok units "${files[@]}" || return 1
        systemctl daemon-reload || return 1
        if systemctl enable --quiet neximus-rspamd-redis.service; then rn_journal ENABLED neximus-rspamd-redis.service; fi
        if [ "$was_active" = 1 ]; then
            systemctl start neximus-rspamd-redis.service || return 1
            rn_journal STARTED neximus-rspamd-redis.service
        fi
        if systemctl is-active --quiet rspamd; then systemctl reload rspamd || systemctl restart rspamd || warn "rspamd did not reload"; fi
    else
        rn_say "rewrite /etc/redis/rspamd.conf, /etc/rspamd/local.d/redis.conf (socket /run/neximus-rspamd-redis), start neximus-rspamd-redis, reload rspamd"
    fi
    return 0
}

rn_wait() { local i; for i in $(seq 1 40); do "$@" && return 0; sleep 0.5; done; return 1; }

rn_panel_answers() {
    local listen code
    listen=$(sed -n 's/^COCKPIT_LISTEN=//p' /etc/neximus/cockpit.env 2>/dev/null | tail -n1)
    listen=${listen:-127.0.0.1:7800}
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://$listen/api/auth/me" 2>/dev/null || true)
    [ -n "$code" ] && [ "$code" != 000 ]
}

rn_step_start() {
    rn_failpoint start || return 1
    rn_say "start neximus-agent, neximus-panel$([ "$RN_HAD_WEBMAIL" = 1 ] && echo ", neximus-webmail"); nginx -t and reload; check the panel answers"
    [ "$RN_MODE" = apply ] || return 0
    local u
    for u in neximus-agent.service neximus-panel.service; do
        systemctl enable --quiet "$u" || return 1
        rn_journal ENABLED "$u"
        systemctl restart "$u" || { warn "$u did not start: journalctl -u $u"; return 1; }
        rn_journal STARTED "$u"
        if [ "$u" = neximus-agent.service ]; then
            rn_wait test -S /run/neximus/agent.sock || { warn "the agent socket /run/neximus/agent.sock did not appear"; return 1; }
        fi
    done
    if [ "$RN_HAD_WEBMAIL" = 1 ]; then
        systemctl enable --quiet neximus-webmail.service || return 1
        rn_journal ENABLED neximus-webmail.service
        if [ "$RN_WEBMAIL_ACTIVE" = 1 ]; then
            systemctl restart neximus-webmail.service || { warn "neximus-webmail did not start"; return 1; }
            rn_journal STARTED neximus-webmail.service
        fi
    fi
    rn_failpoint verify || return 1
    if command -v nginx >/dev/null 2>&1 && systemctl is-active --quiet nginx; then
        nginx -t -q || { warn "nginx -t fails with the new paths"; return 1; }
        systemctl reload nginx || return 1
    fi
    if command -v fail2ban-client >/dev/null 2>&1 && systemctl is-active --quiet fail2ban; then
        if fail2ban-client -t >/dev/null 2>&1; then fail2ban-client reload >/dev/null 2>&1 || warn "fail2ban reload failed"; else warn "fail2ban-client -t fails: check /etc/fail2ban (jails renamed to neximus-*)"; fi
    fi
    rn_wait rn_panel_answers || { warn "the panel does not answer on its port"; return 1; }
    # still running a few seconds later (a crash loop shows as "activating")
    sleep 2
    for u in neximus-agent.service neximus-panel.service $([ "$RN_WEBMAIL_ACTIVE" = 1 ] && echo neximus-webmail.service) "${RN_STARTED_APPS[@]}"; do
        [ "$(systemctl is-active "$u" 2>/dev/null)" = active ] || { warn "$u is not running: journalctl -u $u"; return 1; }
    done
    ok "agent, panel$([ "$RN_HAD_WEBMAIL" = 1 ] && echo ", webmail") running under the new names"
    return 0
}

rn_steps() {
    rn_step_stop && rn_step_users && rn_step_dirs && rn_step_files && rn_step_rewrite && rn_step_db &&
        rn_step_units && rn_step_redis && rn_step_apps && rn_step_start
}

# ------------------------------------------------------------------ rollback

rn_rollback() {
    warn "undoing the rename (journal $RN_JOURNAL)"
    local u
    for u in "${RN_STARTED_APPS[@]}" neximus-webmail.service neximus-panel.service neximus-agent.service neximus-rspamd-redis.service; do
        systemctl stop "$u" 2>/dev/null || true
    done
    local lines=() line kind a b to_start=() to_enable=()
    [ -f "$RN_JOURNAL" ] && mapfile -t lines <"$RN_JOURNAL"
    local i
    for ((i = ${#lines[@]} - 1; i >= 0; i--)); do
        line=${lines[$i]}
        IFS=$'\t' read -r kind a b <<<"$line"
        case "$kind" in
            MV) if [ -e "$b" ] || [ -L "$b" ]; then mv -T -- "$b" "$a" || warn "could not move $b back to $a"; fi ;;
            LN) [ -L "$a" ] && rm -f -- "$a" ;;
            RMDIR) mkdir -p -- "$a" ;;
            FILE|RM) cp -a -- "$b" "$a" || warn "could not restore $a" ;;
            NEW) rm -f -- "$a" ;;
            DB) cp -a -- "$b" "$a" && rm -f -- "$a-wal" "$a-shm" || warn "could not restore $a" ;;
            USER) usermod -l "$a" "$b" || warn "could not rename user $b back to $a" ;;
            GROUP) groupmod -n "$a" "$b" || warn "could not rename group $b back to $a" ;;
            HOME) usermod -d "$b" "$a" || true ;;
            STOPPED) to_start+=("$a") ;;
            DISABLED) to_enable+=("$a") ;;
            STARTED|ENABLED) systemctl disable --quiet "$a" 2>/dev/null || true ;;
        esac
    done
    systemctl daemon-reload 2>/dev/null || true
    for u in "${to_enable[@]}"; do systemctl enable --quiet "$u" 2>/dev/null || warn "could not enable $u again"; done
    # in the order they were stopped, reversed: agent first
    for u in "${to_start[@]}"; do systemctl start "$u" 2>/dev/null || warn "could not start $u again"; done
    if command -v nginx >/dev/null 2>&1 && systemctl is-active --quiet nginx && nginx -t -q 2>/dev/null; then systemctl reload nginx || true; fi
    if command -v fail2ban-client >/dev/null 2>&1 && systemctl is-active --quiet fail2ban; then fail2ban-client reload >/dev/null 2>&1 || true; fi
    if systemctl is-active --quiet rspamd 2>/dev/null; then systemctl reload rspamd 2>/dev/null || true; fi
    warn "rolled back: the server runs under the old names again. Backup and journal: $RN_BACKUP"
}

# ------------------------------------------------------------------ entry point

# rename_legacy_layout: 0 = done or nothing to do; 1 = refused or rolled back
rename_legacy_layout() {
    local items reasons
    items=$(rn_legacy_items)
    if [ -z "$items" ]; then
        ok "no release 0.1 names (cockpit) on this server: nothing to rename"
        return 0
    fi
    info "This server still uses the release 0.1 names (cockpit):"
    printf '%s\n' "$items" | sed 's/^/     /'
    if [ "$DRY_RUN" = 1 ]; then reasons=$(RN_MODE=plan rn_preflight); else reasons=$(RN_MODE=apply rn_preflight); fi
    if [ -n "$reasons" ]; then
        printf '%s\n' "$reasons" | while IFS= read -r l; do warn "$l"; done
        warn "nothing was changed"
        return 1
    fi
    # the plan: the same steps, without doing anything
    RN_MODE=plan; RN_PLAN=()
    rn_steps || true
    info "Plan (websites keep being served by nginx, PHP and the databases meanwhile):"
    printf '     %s\n' "${RN_PLAN[@]}"
    if [ "$DRY_RUN" = 1 ]; then
        info "(dry-run) nothing was changed"
        return 0
    fi
    confirm "Rename now? The panel, its agent and the webmail stop for about a minute" || { warn "not renamed"; return 1; }

    RN_BACKUP=/var/backups/neximus-rename-$(date +%Y%m%d-%H%M%S)
    RN_JOURNAL=$RN_BACKUP/journal
    install -d -m 700 "$RN_BACKUP" || return 1
    : >"$RN_JOURNAL"
    info "Backup in $RN_BACKUP"
    local t
    for t in /etc/cockpit /etc/nginx/cockpit; do
        rn_real_dir "$t" && { tar -C / -cpzf "$RN_BACKUP/$(echo "${t#/}" | tr / -).tar.gz" "${t#/}" || { warn "backup of $t failed"; return 1; }; }
    done
    if rn_real_file /var/lib/cockpit/cockpit.db; then
        python3 "$RN_PY" backup-db /var/lib/cockpit/cockpit.db "$RN_BACKUP/cockpit.db" || { warn "backup of the panel database failed"; return 1; }
    fi
    # shellcheck disable=SC2046  # unit file names, no spaces: one argument each
    tar -C / -cpzf "$RN_BACKUP/units.tar.gz" $(cd / && ls -d etc/systemd/system/cockpit*.service 2>/dev/null) 2>/dev/null || true

    RN_MODE=apply; RN_PLAN=(); RN_STARTED_APPS=()
    if rn_steps; then
        RN_MODE=plan
        ok "Renamed. Old names kept as symlinks for one release: /etc/cockpit, /var/lib/cockpit, /etc/nginx/cockpit, /usr/local/bin/cockpit*"
        echo "   Backup and journal: $RN_BACKUP (keep it until you are happy, then delete it)"
        rn_mail_notes
        return 0
    fi
    RN_MODE=plan
    rn_rollback
    return 1
}

# mail settings the panel wrote with a certificate path under /etc/cockpit: left alone (the symlink serves them),
# re-apply Mail -> TLS in the panel to point them at /etc/neximus before the next release removes the symlink
rn_mail_notes() {
    local f hits=()
    for f in /etc/postfix/main.cf /etc/dovecot/conf.d/99-cockpit-ssl.conf; do
        grep -qs -e '/etc/cockpit/' "$f" && hits+=("$f")
    done
    [ ${#hits[@]} -eq 0 ] && return 0
    warn "mail settings still name /etc/cockpit (served through the symlink): ${hits[*]}. Re-apply Mail → TLS in the panel."
}
