# shellcheck shell=bash
# Package manager helpers of the installer (sourced after lib/common.sh, used after platform_load).
# One function per job; the package manager comes from COCKPIT_PKG (apt | dnf | pacman, `neximus-agent platform`).
#
#   pkg_refresh                  refresh the package lists (pacman: nothing, -Syu does it in pkg_install)
#   pkg_install PKG...           install (apt: the APT array as before the port; dnf -y; pacman -Syu --needed)
#   pkg_download_only PKG...     download without installing (apt only: the in-place aaPanel migration)
#   pkg_installed PKG            0 when the package is installed
#   pkg_wait_lock CMD...         wait until no other package manager holds the lock, then run CMD
#   hold_begin / hold_end        keep the mail server, Docker (and with --no-start-web nginx, MariaDB, Pure-FTPd)
#                                as they are while packages are installed: apt = /usr/sbin/policy-rc.d,
#                                dnf = `systemctl mask --runtime` of the running units, pacman = nothing to do
#                                (pacman never starts or restarts services)
#
# Needs: run, info, warn (lib/common.sh), DRY_RUN, NO_START_WEB, COCKPIT_PKG, COCKPIT_UNIT_REDIS_SERVER.

export DEBIAN_FRONTEND=noninteractive
# Ubuntu's needrestart would restart every service using an upgraded library (postfix, dovecot...): list only
export NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1
# DPkg::Lock::Timeout: wait for another apt/dpkg (apt-daily, unattended-upgrades) instead of failing;
# Acquire timeouts: a dead mirror fails after 30 s instead of hanging for days (seen on this kind of server)
APT=(apt_wait apt-get -y -o DPkg::Lock::Timeout=600 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30
     -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confmiss)
# --force-confmiss: config files another panel deleted (aaPanel empties /etc/mysql) come back from the package;
# without it mariadb-common's postinst fails on the missing /etc/mysql/mariadb.cnf

# dnf waits for its own lock; a dead mirror fails after 30 s (3 tries) instead of hanging.
# RPM never asks about config files: a changed one is kept and the package's version lands in *.rpmnew.
DNF=(dnf -y --setopt=timeout=30 --setopt=retries=3)
# pacman fails at once when another pacman holds /var/lib/pacman/db.lck: pkg_wait_lock waits for it
PACMAN=(pkg_wait_lock pacman --noconfirm)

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

PACMAN_LOCK=${PACMAN_LOCK:-/var/lib/pacman/db.lck}
pkg_wait_lock() {
    local i
    case "${COCKPIT_PKG:-apt}" in
        apt) apt_wait "$@"; return ;;
        pacman)
            for i in $(seq 1 120); do
                [ -e "$PACMAN_LOCK" ] || break
                [ "$i" = 1 ] && echo "   waiting for another pacman to finish ($PACMAN_LOCK)..."
                sleep 5
            done ;;
    esac
    "$@"
}

pkg_refresh() {
    case "$COCKPIT_PKG" in
        apt) run "${APT[@]}" update ;;
        dnf) run dnf -q makecache ;;
        pacman) return 0 ;;
        *) die "unknown package manager '${COCKPIT_PKG:-}'" ;;
    esac
}

pkg_install() {
    [ $# -gt 0 ] || return 0
    case "$COCKPIT_PKG" in
        apt) run "${APT[@]}" install "$@" ;;
        dnf) run "${DNF[@]}" install "$@" ;;
        # never -S alone: Arch supports no partial upgrades, every install is a full system upgrade too
        pacman) run "${PACMAN[@]}" -Syu --needed "$@" ;;
        *) die "unknown package manager '${COCKPIT_PKG:-}'" ;;
    esac
}

pkg_download_only() {
    [ $# -gt 0 ] || return 0
    case "$COCKPIT_PKG" in
        apt) run "${APT[@]}" install --download-only "$@" ;;
        dnf) run "${DNF[@]}" install --downloadonly "$@" ;;
        pacman) run "${PACMAN[@]}" -Syuw --needed "$@" ;;
        *) die "unknown package manager '${COCKPIT_PKG:-}'" ;;
    esac
}

pkg_installed() {
    case "$COCKPIT_PKG" in
        apt) dpkg-query -W -f '${db:Status-Abbrev}' "$1" 2>/dev/null | grep -q '^ii' ;;
        dnf) rpm -q --quiet "$1" 2>/dev/null ;;
        pacman) pacman -Q "$1" >/dev/null 2>&1 ;;
        *) return 1 ;;
    esac
}

# ------------------------------------------------------------------ holding services during installs

# the units held while packages are installed (logical names mapped by the platform)
hold_units() {
    local u
    if [ "${NO_START_WEB:-0}" = 1 ]; then
        printf '%s\n' nginx mariadb pure-ftpd
    fi
    for u in postfix dovecot rspamd "${COCKPIT_UNIT_REDIS_SERVER:-redis-server}" docker containerd; do
        printf '%s\n' "$u"
    done
}

hold_begin() {
    case "$COCKPIT_PKG" in
        apt) policy_block ;;
        dnf) hold_mask_begin ;;
        *) return 0 ;;
    esac
}

hold_end() {
    case "$COCKPIT_PKG" in
        apt) policy_unblock ;;
        dnf) hold_mask_end ;;
        *) return 0 ;;
    esac
}

# Stop apt's postinst scripts from starting services that would fight another panel for its ports.
POLICY=${POLICY:-/usr/sbin/policy-rc.d}
policy_block() {
    # neximus-install marks ours (cockpit-install: one left behind by an installer before release 0.2)
    [ -e "$POLICY" ] && ! grep -qE '(neximus|cockpit)-install' "$POLICY" && { warn "$POLICY exists already: leaving it"; return 0; }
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
# neximus-install: keep these as they are while Cockpit is installed
case "\$1" in ${web}postfix|postfix@*|dovecot|rspamd|redis-server|docker|containerd) exit 101 ;; esac
exit 0
POLICY_EOF
    chmod 755 "$POLICY"
    trap policy_unblock EXIT
}
policy_unblock() { [ -f "$POLICY" ] && grep -qE '(neximus|cockpit)-install' "$POLICY" && rm -f "$POLICY"; return 0; }

# RPM scriptlets never start a newly installed service (presets at most enable it), but an upgrade try-restarts a
# running one (%systemd_postun_with_restart). A runtime mask makes that try-restart fail harmlessly; the running
# process is not touched. The mask lives in /run (gone after a reboot) and is listed in HOLD_STATE for hold_end.
HOLD_STATE=${HOLD_STATE:-/run/neximus-install-held}
hold_mask_begin() {
    local u held=()
    # a list left by an interrupted run: unmask those first
    hold_mask_end
    while read -r u; do
        [ -n "$u" ] || continue
        systemctl is-active --quiet "$u.service" 2>/dev/null && held+=("$u")
    done < <(hold_units)
    info "Holding postfix, dovecot, rspamd, docker and containerd as they are during dnf${held[*]:+ (running: ${held[*]})}"
    [ "${#held[@]}" -gt 0 ] || return 0
    [ "$DRY_RUN" = 1 ] && return 0
    : >"$HOLD_STATE"
    for u in "${held[@]}"; do
        if systemctl mask --runtime --quiet "$u.service" 2>/dev/null; then
            echo "$u" >>"$HOLD_STATE"
        else
            warn "could not hold $u (systemctl mask --runtime): a package upgrade may restart it"
        fi
    done
    trap hold_mask_end EXIT
}
hold_mask_end() {
    [ -f "$HOLD_STATE" ] || return 0
    local u link reload=0
    while read -r u; do
        [ -n "$u" ] || continue
        if systemctl unmask --runtime --quiet "$u.service" 2>/dev/null; then
            continue
        fi
        # systemd 239 (EL8) refuses `unmask --runtime`: the runtime mask is our /dev/null link in /run
        link=${HOLD_RUNTIME_DIR:-/run/systemd/system}/$u.service
        if [ -L "$link" ] && [ "$(readlink "$link")" = /dev/null ]; then
            rm -f "$link" && reload=1
        else
            warn "could not unhold $u (systemctl unmask --runtime $u)"
        fi
    done <"$HOLD_STATE"
    if [ "$reload" = 1 ]; then systemctl daemon-reload || true; fi
    rm -f "$HOLD_STATE"
    return 0
}
