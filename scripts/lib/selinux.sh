# shellcheck shell=bash
# SELinux for Neximus Cockpit on the RHEL family (Rocky / AlmaLinux / RHEL 8-10, CentOS Stream 9/10). SELinux stays
# enforcing: this file gives the panel's folders their labels, labels the ports nginx/Apache listen on, turns on the
# few booleans the stack needs and installs the small policy module packaging/selinux/neximus.cil. docs/SELINUX.md.
#
# Sourced by install.sh (COCKPIT_SELINUX_APPLICABLE=1), which calls:
#   selinux_setup               idempotent; after the packages and the panel folders exist, before nginx, PHP-FPM
#                               and Pure-FTPd start. Run it again after creating /www (mail) or call selinux_relabel.
#   selinux_relabel PATH...     restorecon -RF of existing paths (after copying/moving files into a labeled tree)
#   selinux_status              report; exit 1 when a rule, port, boolean, the module or a file label is missing
# Or run directly as root:  bash scripts/lib/selinux.sh setup|status|plan|relabel PATH...  [--panel-port N]
#
# Globals used when present (install.sh): PANEL_PORT, DRY_RUN, COCKPIT_SELINUX_APPLICABLE, COCKPIT_PKG and the
# helpers info/ok/warn/run/pkg_install (fallbacks below). Nothing here runs on Debian/Ubuntu or Arch.
#
# Every change goes through ONE `semanage import` transaction (one policy rebuild instead of one per rule), built
# from what the policy store already has: existing rules are left alone, so a second run changes nothing.

SELINUX_LIB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SELINUX_MODULE=neximus
SELINUX_CIL_SRC=${SELINUX_CIL_SRC:-$SELINUX_LIB_DIR/../../packaging/selinux/neximus.cil}
SELINUX_SHARE_DIR=${SELINUX_SHARE_DIR:-/usr/local/share/neximus/selinux}

# ---- what gets labeled. Mirrored by FCONTEXTS / PORTS / BOOLEANS in backend/crates/agent/src/selinux.rs (a unit
# test there parses these three blocks: change both together). Order matters for fcontexts: general before specific.
#
# file contexts: TYPE REGEX. Rules under /run are written the way the policy's equivalence wants them: EL8/EL9 have
# "/run = /var/run" (rules must say /var/run/...), EL10 "/var/run = /run" (rules must say /run/...); see
# selinux__plan_from. matchpathcon answers the same type for both spellings.
SELINUX_FCONTEXTS='
httpd_sys_content_t     /var/www/users(/.*)?
httpd_sys_rw_content_t  /var/www/users/[^/]+/sites(/.*)?
httpd_sys_rw_content_t  /var/www/users/[^/]+/tmp(/.*)?
httpd_log_t             /var/www/users/[^/]+/logs(/.*)?
httpd_sys_content_t     /var/lib/neximus/acme(/.*)?
cert_t                  /etc/neximus/ssl(/.*)?
httpd_var_run_t         /run/php(/.*)?
httpd_var_run_t         /run/neximus-apps(/.*)?
var_t                   /www
mail_spool_t            /www/vmail(/.*)?
etc_t                   /www/vmail/postfixadmin\.db
var_t                   /www/server(/.*)?
redis_var_run_t         /run/neximus-rspamd-redis(/.*)?
redis_var_lib_t         /var/lib/neximus-rspamd-redis(/.*)?
'
# ports: TYPE PROTO PORT (PANEL = the panel's HTTPS port, --panel-port)
SELINUX_PORTS='
http_port_t tcp PANEL
http_port_t tcp 8081
'
# booleans turned on (persistent)
SELINUX_BOOLEANS='
httpd_can_network_connect
httpd_can_sendmail
httpd_setrlimit
ftpd_full_access
'
# ---- end of the mirrored blocks

# restorecon -RF: trees the panel owns (labels exactly as the rules above say, customizable types included)
SELINUX_RESTORE_OWN='/var/www/users /var/lib/neximus/acme /etc/neximus/ssl /run/php /run/neximus-apps /www /run/neximus-rspamd-redis /var/lib/neximus-rspamd-redis'
# restorecon -R (no -F): system trees the panel writes into; files it created get the policy's type
SELINUX_RESTORE_SYS='/etc/neximus /var/lib/neximus /etc/nginx /var/log/nginx /var/cache/nginx /etc/letsencrypt /etc/pure-ftpd /opt/remi /etc/opt/remi /var/opt/remi /usr/local/bin /usr/local/share/neximus /etc/systemd/system /etc/tmpfiles.d'

declare -F info >/dev/null || info() { printf '==> %s\n' "$*"; }
declare -F ok >/dev/null || ok() { printf ' ok %s\n' "$*"; }
declare -F warn >/dev/null || warn() { printf 'warn %s\n' "$*" >&2; }
declare -F run >/dev/null || run() {
    printf '  $ %s\n' "$*"
    [ "${DRY_RUN:-0}" = 1 ] && return 0
    "$@"
}

# RHEL family? (install.sh: from the platform table; standalone: /etc/os-release)
selinux_applicable() {
    if [ -n "${COCKPIT_SELINUX_APPLICABLE:-}" ]; then
        [ "$COCKPIT_SELINUX_APPLICABLE" = 1 ]
        return
    fi
    local id like
    # shellcheck source=/dev/null
    id=$(. /etc/os-release 2>/dev/null && printf '%s' "${ID:-}")
    # shellcheck source=/dev/null
    like=$(. /etc/os-release 2>/dev/null && printf '%s' "${ID_LIKE:-}")
    case " $id $like " in
        *" rhel "* | *" centos "* | *" rocky "* | *" almalinux "*) return 0 ;;
    esac
    return 1
}

# enforcing | permissive | disabled (the running kernel; /etc/selinux/config may say otherwise until a reboot)
selinux_mode() {
    local f=${SELINUX_ENFORCE_FILE:-/sys/fs/selinux/enforce}
    if [ -r "$f" ]; then
        case "$(tr -d '[:space:]' <"$f")" in
            1) echo enforcing ;;
            *) echo permissive ;;
        esac
    else
        echo disabled
    fi
}

# the PANEL placeholder resolved; one "TYPE PROTO PORT" per line
selinux__ports() {
    local port=${PANEL_PORT:-7843}
    printf '%s\n' "$SELINUX_PORTS" | awk -v p="$port" 'NF == 3 { if ($3 == "PANEL") $3 = p; print $1, $2, $3 }' | sort -u
}

# Remi SCL roots present (/opt/remi/php83/root ...): their equivalences to /, /etc, /var (Remi's own scriptlet adds
# them; repeated here in case it ran while SELinux tools were missing). Prints "SRC DST" pairs.
selinux__remi_equivalences() {
    local d tag
    for d in "${SELINUX_REMI_DIR:-/opt/remi}"/php*/root; do
        [ -d "$d" ] || continue
        tag=${d%/root}
        tag=${tag##*/}
        printf '%s %s\n' "/opt/remi/$tag/root" / "/etc/opt/remi/$tag" /etc "/var/opt/remi/$tag" /var
    done
}

# selinux__plan_from FCONTEXT_LISTING PORT_LISTING BOOLEAN_LISTING [EQUIVALENCES]: the `semanage import` lines that
# are still needed (empty = nothing to do). The listings are the outputs of `semanage fcontext -l`, `semanage port -l`
# and `semanage boolean -l`; pure text processing, so it is testable without SELinux.
selinux__plan_from() {
    local fc=$1 ports=$2 bools=$3 equiv=${4-} runp=/run
    # semanage refuses a rule on the "wrong" side of the distribution equivalence between /run and /var/run
    if printf '%s\n' "$fc" | awk '$1 == "/run" && $2 == "=" && $3 == "/var/run" { f = 1 } END { exit !f }'; then
        runp=/var/run
    fi
    # file contexts: REGEX "all files" CONTEXT; skip when present with our type, -m when present with another
    printf '%s\n' "$SELINUX_FCONTEXTS" | while read -r type regex; do
        [ -n "${regex:-}" ] || continue
        case $regex in /run/*) regex=$runp/${regex#/run/} ;; esac
        local have
        # (ENVIRON, not -v: awk -v would turn the regex's \. into .)
        have=$(printf '%s\n' "$fc" | R=$regex awk '$1 == ENVIRON["R"] && /all files/ { n = split($NF, c, ":"); if (n >= 3) print c[3] }' | tail -n1)
        if [ -z "$have" ]; then
            printf "fcontext -a -t %s '%s'\n" "$type" "$regex"
        elif [ "$have" != "$type" ]; then
            printf "fcontext -m -t %s '%s'\n" "$type" "$regex"
        fi
    done
    # equivalences "SRC = DST"
    printf '%s\n' "$equiv" | while read -r src dst; do
        [ -n "${dst:-}" ] || continue
        if ! printf '%s\n' "$fc" | S=$src D=$dst awk '$1 == ENVIRON["S"] && $2 == "=" && $3 == ENVIRON["D"] { f = 1 } END { exit !f }'; then
            printf "fcontext -a -e %s %s\n" "$dst" "$src"
        fi
    done
    # ports: an exact entry with our type = done; an exact entry with another type = -m; none = -a
    selinux__ports | while read -r type proto port; do
        local types
        types=$(printf '%s\n' "$ports" | awk -v pr="$proto" -v p="$port" '
            $2 == pr { for (i = 3; i <= NF; i++) { x = $i; gsub(",", "", x); if (x == p) print $1 } }' | sort -u)
        if printf '%s\n' "$types" | grep -qx "$type"; then
            :
        elif [ -n "$types" ]; then
            printf 'port -m -t %s -p %s %s\n' "$type" "$proto" "$port"
        else
            printf 'port -a -t %s -p %s %s\n' "$type" "$proto" "$port"
        fi
    done
    # booleans: "name (state , default) description"; on unless both are on. One this policy does not know would make
    # the whole import fail: skipped with a warning.
    printf '%s\n' "$SELINUX_BOOLEANS" | while read -r b; do
        [ -n "$b" ] || continue
        local st
        st=$(printf '%s\n' "$bools" | awk -v b="$b" '$1 == b { s = $0; sub(/^[^(]*\(/, "", s); sub(/\).*/, "", s); gsub(/[ \t]/, "", s); print s; exit }')
        if [ -z "$st" ]; then
            echo "SELinux boolean $b does not exist in this policy: skipped" >&2
        elif [ "$st" != "on,on" ]; then
            printf 'boolean -m -1 %s\n' "$b"
        fi
    done
}

# what `semanage import` still has to do on this server
selinux_plan() {
    local fc ports bools
    fc=$(semanage fcontext -l 2>/dev/null) || return 1
    ports=$(semanage port -l 2>/dev/null) || return 1
    bools=$(semanage boolean -l 2>/dev/null) || return 1
    selinux__plan_from "$fc" "$ports" "$bools" "$(selinux__remi_equivalences)"
}

# semanage, restorecon, semodule and the targeted policy (plus Pure-FTPd's module when Pure-FTPd is installed)
selinux__tools() {
    local want=()
    command -v semanage >/dev/null 2>&1 || want+=(policycoreutils-python-utils)
    command -v restorecon >/dev/null 2>&1 || want+=(policycoreutils)
    [ -d /etc/selinux/targeted ] || want+=(selinux-policy-targeted)
    if rpm -q --quiet pure-ftpd 2>/dev/null && ! rpm -q --quiet pure-ftpd-selinux 2>/dev/null; then
        want+=(pure-ftpd-selinux)
    fi
    [ ${#want[@]} -eq 0 ] && return 0
    if declare -F pkg_install >/dev/null && [ -n "${COCKPIT_PKG:-}" ]; then
        pkg_install "${want[@]}"
    else
        run dnf -y install "${want[@]}"
    fi
}

# the CIL module: installed when missing or different from the release's copy (semodule -E gives the CIL back as is)
selinux__module() {
    local src=$SELINUX_CIL_SRC dst=$SELINUX_SHARE_DIR/$SELINUX_MODULE.cil tmp
    if [ ! -f "$src" ]; then
        warn "SELinux: $src is missing from this release: the module $SELINUX_MODULE is not installed"
        return 0
    fi
    if [ "${DRY_RUN:-0}" != 1 ]; then
        install -d -m 755 "$SELINUX_SHARE_DIR"
        install -m 644 "$src" "$dst"
    fi
    tmp=$(mktemp -d)
    if (cd "$tmp" && semodule -c -E "$SELINUX_MODULE" >/dev/null 2>&1) && cmp -s "$tmp/$SELINUX_MODULE.cil" "$src"; then
        rm -rf "$tmp"
        ok "SELinux module $SELINUX_MODULE is up to date"
        return 0
    fi
    rm -rf "$tmp"
    if [ "${DRY_RUN:-0}" = 1 ]; then run semodule -i "$dst"; return 0; fi
    run semodule -i "$dst" || { warn "SELinux: semodule -i $dst failed"; return 1; }
}

# selinux_relabel PATH...: restorecon -RF of the paths that exist (no-op when SELinux is disabled or not applicable)
selinux_relabel() {
    selinux_applicable || return 0
    [ "$(selinux_mode)" != disabled ] || return 0
    command -v restorecon >/dev/null 2>&1 || return 0
    local p todo=()
    for p in "$@"; do [ -e "$p" ] && todo+=("$p"); done
    [ ${#todo[@]} -eq 0 ] && return 0
    run restorecon -R -F "${todo[@]}"
}

selinux__restore() {
    local p own=() sys=()
    for p in $SELINUX_RESTORE_OWN; do [ -e "$p" ] && own+=("$p"); done
    for p in $SELINUX_RESTORE_SYS; do [ -e "$p" ] && sys+=("$p"); done
    [ ${#own[@]} -eq 0 ] || run restorecon -R -F "${own[@]}" || warn "SELinux: restorecon of ${own[*]} failed"
    [ ${#sys[@]} -eq 0 ] || run restorecon -R "${sys[@]}" || warn "SELinux: restorecon of ${sys[*]} failed"
    return 0
}

selinux_setup() {
    if ! selinux_applicable; then
        return 0
    fi
    local mode plan f policy
    mode=$(selinux_mode)
    info "SELinux ($mode): file labels, ports and booleans for nginx, PHP-FPM, Pure-FTPd and mail (docs/SELINUX.md)"
    policy=$(sed -n 's/^SELINUXTYPE=//p' /etc/selinux/config 2>/dev/null | tr -d '[:space:]' || true)  # no config file (minimal images): default below
    if [ -n "$policy" ] && [ "$policy" != targeted ]; then
        warn "SELinux policy '$policy' is not 'targeted': the panel's rules are written for targeted; check denials with ausearch -m AVC"
    fi
    selinux__tools || { warn "SELinux tools could not be installed: labels are NOT set (expect denials)"; return 0; }
    if [ "${DRY_RUN:-0}" = 1 ] && ! command -v semanage >/dev/null 2>&1; then
        info "dry run: semanage is not installed yet, no plan"
        return 0
    fi
    if ! plan=$(selinux_plan); then
        warn "SELinux: semanage could not read the policy store: labels are NOT set"
        return 0
    fi
    if [ -n "$plan" ]; then
        printf '%s\n' "$plan" | sed 's/^/     semanage /'
        if [ "${DRY_RUN:-0}" != 1 ]; then
            f=$(mktemp)
            printf '%s\n' "$plan" >"$f"
            if ! run semanage import -f "$f"; then
                rm -f "$f"
                warn "SELinux: semanage import failed: labels, ports or booleans are NOT set (see above)"
                return 0
            fi
            rm -f "$f"
        fi
        if [ "${DRY_RUN:-0}" = 1 ]; then
            info "dry run: $(printf '%s\n' "$plan" | wc -l) SELinux change(s) not stored"
        else
            ok "SELinux rules stored ($(printf '%s\n' "$plan" | wc -l) change(s))"
        fi
    else
        ok "SELinux file contexts, ports and booleans already set"
    fi
    selinux__module || true
    if [ "$mode" = disabled ]; then
        warn "SELinux is disabled: the rules are stored and apply once it is enabled (set SELINUX=enforcing in /etc/selinux/config, touch /.autorelabel, reboot)"
    else
        selinux__restore
    fi
    return 0
}

# report for people and the VM test: exit 1 when something is missing or mislabeled
selinux_status() {
    local mode plan bad=0 tmp mis p own=()
    if ! selinux_applicable; then
        echo "SELinux: not managed on this distribution"
        return 0
    fi
    mode=$(selinux_mode)
    echo "SELinux mode: $mode"
    [ "$mode" = enforcing ] || bad=1
    if ! command -v semanage >/dev/null 2>&1; then
        echo "semanage is not installed (policycoreutils-python-utils)"
        return 1
    fi
    plan=$(selinux_plan) || { echo "semanage could not read the policy store"; return 1; }
    if [ -n "$plan" ]; then
        echo "missing (semanage import would run):"
        printf '%s\n' "$plan" | sed 's/^/  /'
        bad=1
    else
        echo "file contexts, ports, booleans: complete"
    fi
    tmp=$(mktemp -d)
    if (cd "$tmp" && semodule -c -E "$SELINUX_MODULE" >/dev/null 2>&1); then
        if [ -f "$SELINUX_CIL_SRC" ] && ! cmp -s "$tmp/$SELINUX_MODULE.cil" "$SELINUX_CIL_SRC"; then
            echo "module $SELINUX_MODULE: installed, differs from $SELINUX_CIL_SRC"
            bad=1
        else
            echo "module $SELINUX_MODULE: installed"
        fi
    else
        echo "module $SELINUX_MODULE: NOT installed"
        bad=1
    fi
    rm -rf "$tmp"
    if [ "$mode" != disabled ]; then
        for p in $SELINUX_RESTORE_OWN; do [ -e "$p" ] && own+=("$p"); done
        if [ ${#own[@]} -gt 0 ]; then
            mis=$(restorecon -R -F -n -v "${own[@]}" 2>/dev/null | head -n 20)
            if [ -n "$mis" ]; then
                echo "mislabeled (first 20; fix: restorecon -RF PATH):"
                printf '%s\n' "$mis" | sed 's/^/  /'
                bad=1
            else
                echo "file labels: correct"
            fi
        fi
    fi
    return "$bad"
}

selinux__main() {
    local action=${1:-}
    shift || true
    local args=()
    while [ $# -gt 0 ]; do
        case "$1" in
            --panel-port) PANEL_PORT=$2; shift ;;
            --dry-run) DRY_RUN=1 ;;
            *) args+=("$1") ;;
        esac
        shift
    done
    case "$action" in
        setup) selinux_setup ;;
        status) selinux_status ;;
        plan) selinux_plan ;;
        relabel) selinux_relabel "${args[@]}" ;;
        *) echo "usage: $0 setup|status|plan|relabel PATH... [--panel-port N] [--dry-run]" >&2; return 2 ;;
    esac
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    set -u
    selinux__main "$@"
    exit $?
fi
