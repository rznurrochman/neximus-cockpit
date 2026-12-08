# shellcheck shell=bash
# Shared helpers for install.sh and migrate-aapanel.sh (sourced, not run).

COCKPIT_LOG=${COCKPIT_LOG:-/var/log/neximus-migration.log}
DRY_RUN=${DRY_RUN:-0}
ASSUME_YES=${ASSUME_YES:-0}

if [ -t 1 ]; then
    C_RED=$'\e[31m'; C_GRN=$'\e[32m'; C_YLW=$'\e[33m'; C_BLU=$'\e[34m'; C_DIM=$'\e[2m'; C_OFF=$'\e[0m'
else
    C_RED=; C_GRN=; C_YLW=; C_BLU=; C_DIM=; C_OFF=
fi

_log_file() {
    # the log may not be writable yet (dry runs as a normal user)
    { printf '%s %s\n' "$(date '+%F %T')" "$*" >>"$COCKPIT_LOG"; } 2>/dev/null || true
}

info()  { printf '%s==>%s %s\n' "$C_BLU" "$C_OFF" "$*"; _log_file "INFO $*"; }
ok()    { printf '%s ok%s %s\n' "$C_GRN" "$C_OFF" "$*"; _log_file "OK   $*"; }
warn()  { printf '%swarn%s %s\n' "$C_YLW" "$C_OFF" "$*" >&2; _log_file "WARN $*"; }
die()   { printf '%sfail%s %s\n' "$C_RED" "$C_OFF" "$*" >&2; _log_file "FAIL $*"; exit 1; }

# run CMD...: prints it, runs it (not in dry-run), logs output
run() {
    printf '%s  $ %s%s\n' "$C_DIM" "$*" "$C_OFF"
    _log_file "RUN  $*"
    [ "$DRY_RUN" = 1 ] && return 0
    "$@" 2>&1 | tee -a "$COCKPIT_LOG" 2>/dev/null
    return "${PIPESTATUS[0]}"
}

# run_quiet CMD...: like run, output only to the log
run_quiet() {
    _log_file "RUN  $*"
    [ "$DRY_RUN" = 1 ] && { printf '%s  $ %s%s\n' "$C_DIM" "$*" "$C_OFF"; return 0; }
    "$@" >>"$COCKPIT_LOG" 2>&1
}

# confirm "question": yes with --yes; no in dry-run (nothing happens anyway)
confirm() {
    [ "$ASSUME_YES" = 1 ] && return 0
    [ "$DRY_RUN" = 1 ] && { info "(dry-run) would ask: $1"; return 0; }
    local a
    read -r -p "$1 [y/N] " a </dev/tty || return 1
    case "$a" in y|Y|yes|ya|Ya) return 0 ;; *) return 1 ;; esac
}

need_root() {
    [ "$(id -u)" = 0 ] || [ "$DRY_RUN" = 1 ] || die "Run as root (sudo -i)."
}

have() { command -v "$1" >/dev/null 2>&1; }

# os_id / os_version / os_codename from /etc/os-release
os_field() { (. /etc/os-release 2>/dev/null; eval "printf '%s' \"\${$1:-}\""); }

# is a TCP port taken? (prints the process)
port_owner() { ss -ltnpH "sport = :$1" 2>/dev/null | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | head -n1; }

json_get() {
    # json_get FILE PYTHON_EXPR  (expr over `d`)
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$1" "$2"
}

# ------------------------------------------------------------------ platform (docs/PLATFORMS.md)

# platform_load [AGENT]: the platform table of this server as COCKPIT_* shell variables, from the release's agent
# (`neximus-agent platform --format sh`; tried: AGENT, $BIN_DIR/neximus-agent, /usr/local/bin/neximus-agent). Without
# a working agent (an older release, another CPU) a small /etc/os-release check stands in: it knows the families and
# the Debian values, and sets COCKPIT_PLATFORM_FALLBACK=1. Unsupported systems are refused (dry run: a warning, and
# the closest family is used). Optional: FORCE_OS=1 (--force-os), PLATFORM_OS_RELEASE=FILE (tests, dry runs).
platform_load() {
    local agent="" cand out err rc args=(platform --format sh)
    for cand in "${1:-}" "${BIN_DIR:+$BIN_DIR/neximus-agent}" /usr/local/bin/neximus-agent; do
        [ -n "$cand" ] && [ -x "$cand" ] && { agent=$cand; break; }
    done
    [ -n "${PLATFORM_OS_RELEASE:-}" ] && args+=(--os-release "$PLATFORM_OS_RELEASE")
    [ "${FORCE_OS:-0}" = 1 ] && args+=(--force-os)
    COCKPIT_PLATFORM_FALLBACK=0
    if [ -n "$agent" ]; then
        err=$(mktemp 2>/dev/null || echo /tmp/neximus-platform.err)
        rc=0
        out=$("$agent" "${args[@]}" 2>"$err") || rc=$?
        if [ "$rc" = 3 ] && [ "$DRY_RUN" = 1 ] && [ "${FORCE_OS:-0}" != 1 ]; then
            warn "$(head -n1 "$err" | sed 's/^neximus-agent: //') (dry run continues with --force-os)"
            rc=0
            out=$("$agent" "${args[@]}" --force-os 2>"$err") || rc=$?
        fi
        if [ "$rc" = 0 ] && grep -q "^COCKPIT_FAMILY='[a-z]*'$" <<<"$out"; then
            rm -f "$err"
            platform_eval "$out"
            return 0
        fi
        if [ "$rc" = 3 ]; then
            local reason
            reason=$(head -n1 "$err" | sed 's/^neximus-agent: //')
            rm -f "$err"
            die "This system is not supported: ${reason:-unknown distribution} (docs/PLATFORMS.md)"
        fi
        rm -f "$err"
    fi
    platform_fallback "${PLATFORM_OS_RELEASE:-/etc/os-release}"
}

# platform_eval TEXT: only COCKPIT_NAME='value' lines (the agent quotes every value) become variables
platform_eval() {
    local line re="^COCKPIT_[A-Z0-9_]+='([^']|'\\\\'')*'\$"
    while IFS= read -r line; do
        [[ "$line" =~ $re ]] || continue
        eval "$line"
    done <<<"$1"
}

# platform_fallback FILE: the families from os-release alone (no package lists outside Debian)
# shellcheck disable=SC2034  # the COCKPIT_* variables are read by the scripts that source this file
platform_fallback() {
    local f=$1 id ver like major stream=0 family="" ok=0
    id=$(_osr_field "$f" ID); ver=$(_osr_field "$f" VERSION_ID); like=" $(_osr_field "$f" ID_LIKE) "
    major=${ver%%.*}
    case "$id" in
        ubuntu) family=debian; case "$ver" in 22.04|24.04) ok=1 ;; esac ;;
        debian) family=debian; [ "$ver" = 12 ] && ok=1 ;;
        rocky|almalinux|rhel) family=rhel; case "$major" in 8|9|10) ok=1 ;; esac ;;
        centos) family=rhel; stream=1; case "$major" in 9|10) ok=1 ;; esac ;;
        arch) family=arch; ok=1; major=0 ;;
        *) case "$like" in
               *" rhel "*|*" centos "*) family=rhel ;;
               *" arch "*) family=arch ;;
               *" debian "*|*" ubuntu "*) family=debian ;;
           esac ;;
    esac
    if [ "$ok" != 1 ]; then
        local msg
        msg="$(_osr_field "$f" PRETTY_NAME) ($id $ver) is not supported: Ubuntu 22.04/24.04, Debian 12, Rocky Linux / AlmaLinux / RHEL 8, 9, 10, CentOS Stream 9/10, Arch Linux (docs/PLATFORMS.md)"
        if [ "$DRY_RUN" = 1 ] || [ "${FORCE_OS:-0}" = 1 ]; then
            warn "$msg"
            [ -n "$family" ] || family=debian
        else
            die "$msg"
        fi
    fi
    COCKPIT_PLATFORM_FALLBACK=1
    COCKPIT_FAMILY=$family COCKPIT_OS_ID=$id COCKPIT_OS_VERSION_ID=$ver COCKPIT_OS_MAJOR=${major:-0}
    COCKPIT_OS_CODENAME=$(_osr_field "$f" VERSION_CODENAME) COCKPIT_OS_STREAM=$stream
    COCKPIT_OS_PRETTY=$(_osr_field "$f" PRETTY_NAME) COCKPIT_OS_SUPPORTED=$ok
    case "$family" in
        debian)
            COCKPIT_PKG=apt COCKPIT_FIREWALL=ufw COCKPIT_WEB_USER=www-data COCKPIT_WEB_GROUP=www-data
            COCKPIT_LOG_GROUP=adm COCKPIT_NOLOGIN=/usr/sbin/nologin COCKPIT_SELINUX_APPLICABLE=0
            COCKPIT_FTP_MODE=native COCKPIT_FTP_UNIT=pure-ftpd COCKPIT_FTP_CONF=/etc/pure-ftpd/conf
            COCKPIT_FTP_CERT=/etc/ssl/private/pure-ftpd.pem COCKPIT_UNIT_REDIS_SERVER=redis-server
            COCKPIT_UNIT_CERTBOT_TIMER=certbot.timer COCKPIT_UNIT_CRON=cron ;;
        rhel)
            COCKPIT_PKG=dnf COCKPIT_FIREWALL=firewalld COCKPIT_WEB_USER=nginx COCKPIT_WEB_GROUP=nginx
            COCKPIT_LOG_GROUP=adm COCKPIT_NOLOGIN=/usr/sbin/nologin COCKPIT_SELINUX_APPLICABLE=1 ;;
        arch)
            COCKPIT_PKG=pacman COCKPIT_FIREWALL=ufw COCKPIT_WEB_USER=http COCKPIT_WEB_GROUP=http
            COCKPIT_LOG_GROUP=root COCKPIT_NOLOGIN=/usr/bin/nologin COCKPIT_SELINUX_APPLICABLE=0 ;;
    esac
}

# shellcheck disable=SC1090  # an os-release file named by the caller
_osr_field() { (. "$1" 2>/dev/null; eval "printf '%s' \"\${$2:-}\""); }

# the systemd version (the agent's fact, else asked)
systemd_version() {
    if [ -n "${COCKPIT_SYSTEMD:-}" ]; then echo "$COCKPIT_SYSTEMD"; return; fi
    systemctl --version 2>/dev/null | awk 'NR == 1 {print $2 + 0; exit}'
}

# host_fqdn: hostname -f where it works (Arch's minimal images have no `hostname`)
host_fqdn() {
    hostname -f 2>/dev/null || hostname 2>/dev/null || cat /proc/sys/kernel/hostname
}

# primary_ip: the address of the default route (no `hostname -I` on Arch)
primary_ip() {
    hostname -I 2>/dev/null | awk '{print $1}' | grep . ||
        ip -4 -o route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p'
}

# the sshd ports other than 22 (a custom SSH port must stay reachable when the firewall goes on)
sshd_extra_ports() {
    { sshd -T 2>/dev/null || true; } | awk '$1 == "port" && $2 != 22 {print $2}' | sort -un
}

# ftp_conf_sum FILE...: a checksum of Pure-FTPd's configuration (restart only when it changed)
ftp_conf_sum() {
    local f
    for f in "$@"; do
        if [ -e "$f" ]; then printf '%s\n' "$f"; cat "$f" 2>/dev/null || true; fi
    done | md5sum | cut -c1-32
}

# ftp_stale UNIT FILE...: the running UNIT started before the newest FILE was written (it runs an older config)
ftp_stale() {
    local unit=$1 started newest
    shift
    systemctl is-active --quiet "$unit" 2>/dev/null || return 1
    started=$(date -d "$(systemctl show "$unit" -p ActiveEnterTimestamp --value 2>/dev/null)" +%s 2>/dev/null) || return 1
    newest=$(stat -c %Y "$@" 2>/dev/null | sort -n | tail -n1)
    [ -n "$newest" ] && [ "$newest" -gt "$started" ]
}

# put_line FILE VALUE: a one-line file, rewritten only when the value differs (keeps the file time otherwise)
put_line() {
    [ -f "$1" ] && [ "$(cat "$1")" = "$2" ] && return 0
    printf '%s\n' "$2" >"$1"
}
