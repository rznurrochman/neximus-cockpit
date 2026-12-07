# shellcheck shell=bash
# Shared helpers for install.sh and migrate-aapanel.sh (sourced, not run).

COCKPIT_LOG=${COCKPIT_LOG:-/var/log/cockpit-migration.log}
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
