#!/usr/bin/env bash
# shellcheck shell=bash
# Pure-FTPd in a panel-managed container, for hosts without a distribution package (Arch Linux). docs/PLATFORMS.md,
# design: the image neximus/pure-ftpd:current is built locally from packaging/pure-ftpd/Dockerfile (Debian's
# pure-ftpd package, so /etc/pure-ftpd/conf/* has the Debian layout), run by neximus-pure-ftpd.service with host
# networking (passive ports, real client addresses for Fail2ban, ufw applies) and rebuilt weekly by
# neximus-pure-ftpd-rebuild.timer. Virtual users keep the host's numeric uid/gid and home paths: /etc/pure-ftpd and
# /var/www/users are bind-mounted at the same paths. pure-ftpd logs through the host's /dev/log (journal, _COMM=pure-ftpd:
# Fail2ban's pure-ftpd filter matches it).
#
# Two ways in:
# - sourced by install.sh (Arch): ftp_container_build, then ftp_container_install; arch_ftp_start enables the unit.
#   Uses install.sh's info/warn/run, DRY_RUN, PASSIVE_PORTS and COCKPIT_FTP_* when present.
# - run as a program, from the copy in /usr/local/share/neximus/pure-ftpd (the agent's FTP install, the units):
#     ftp-container.sh install   stage, build if needed, configuration, units, then (re)start the server
#     ftp-container.sh run       the server in the foreground (neximus-pure-ftpd.service ExecStart)
#     ftp-container.sh rebuild   weekly: rebuild without cache, swap in only when Debian's packages changed
#     ftp-container.sh pure-pw ARGS...   pure-pw against /etc/pure-ftpd (works while the server is stopped)
#
# The server and pure-pw run the image by its ID (sha256:...), recorded by the build in $FTP_SHARE/image-id (root's
# folder), never by the tag: a tenant with Docker access can make any tag point at its own image (security review H1).
#
# Overridable (tests): FTP_ETC FTP_USERS FTP_CERT FTP_IMAGE FTP_NAME FTP_SHARE FTP_UNIT_DIR FTP_DEVLOG FTP_SYSTEMD=0.

FTP_ETC=${FTP_ETC:-/etc/pure-ftpd}
FTP_USERS=${FTP_USERS:-/var/www/users}
FTP_CERT=${FTP_CERT:-${COCKPIT_FTP_CERT:-/etc/neximus/ssl/pure-ftpd.pem}}
FTP_IMAGE=${FTP_IMAGE:-${COCKPIT_FTP_IMAGE:-neximus/pure-ftpd}:current}
FTP_NAME=${FTP_NAME:-${COCKPIT_FTP_UNIT:-neximus-pure-ftpd}}
FTP_SHARE=${FTP_SHARE:-/usr/local/share/neximus/pure-ftpd}
FTP_IMAGE_ID_FILE=${FTP_IMAGE_ID_FILE:-$FTP_SHARE/image-id}
FTP_UNIT_DIR=${FTP_UNIT_DIR:-/etc/systemd/system}
FTP_DEVLOG=${FTP_DEVLOG:-/run/systemd/journal/dev-log}
FTP_SYSTEMD=${FTP_SYSTEMD:-1}
FTP_PASSIVE=${PASSIVE_PORTS:-39000 40000}
FTP_UNITS="neximus-pure-ftpd.service neximus-pure-ftpd-rebuild.service neximus-pure-ftpd-rebuild.timer"
FTP_SELF=$(readlink -f "${BASH_SOURCE[0]}")
FTP_CHANGED=0

# helpers of install.sh when sourced; small stand-ins when run on their own
declare -F info >/dev/null || info() { printf '==> %s\n' "$*"; }
declare -F warn >/dev/null || warn() { printf 'warn %s\n' "$*" >&2; }
declare -F run >/dev/null || run() {
    printf '  $ %s\n' "$*"
    [ "${DRY_RUN:-0}" = 1 ] && return 0
    "$@"
}

_fc_dry() { [ "${DRY_RUN:-0}" = 1 ]; }

# _fc_put FILE CONTENT: one-line file, written only when it differs (FTP_CHANGED=1 then)
_fc_put() {
    [ -f "$1" ] && [ "$(cat "$1")" = "$2" ] && return 0
    printf '%s\n' "$2" >"$1" && FTP_CHANGED=1
}

# _fc_copy SRC DEST MODE: copy when different (FTP_CHANGED=1 then)
_fc_copy() {
    [ -f "$2" ] && cmp -s "$1" "$2" && return 0
    install -m "$3" "$1" "$2" && FTP_CHANGED=1
}

# where the packaging files are: next to this script (the share copy) or in the release tree
_fc_src() {
    local d
    d=$(dirname "$FTP_SELF")
    case "$1" in
        Dockerfile) if [ -f "$d/Dockerfile" ]; then echo "$d/Dockerfile"; else echo "$d/../../packaging/pure-ftpd/Dockerfile"; fi ;;
        *) if [ -f "$d/$1" ]; then echo "$d/$1"; else echo "$d/../../packaging/systemd/$1"; fi ;;
    esac
}

# the files the units and the weekly rebuild use, in /usr/local/share/neximus/pure-ftpd
ftp_container_stage() {
    local u src
    _fc_dry && return 0
    install -d -m 755 "$FTP_SHARE"
    src=$(_fc_src Dockerfile)
    [ -f "$src" ] || { warn "packaging/pure-ftpd/Dockerfile missing from the release"; return 1; }
    [ "$src" -ef "$FTP_SHARE/Dockerfile" ] || _fc_copy "$src" "$FTP_SHARE/Dockerfile" 644
    [ "$FTP_SELF" -ef "$FTP_SHARE/ftp-container.sh" ] || _fc_copy "$FTP_SELF" "$FTP_SHARE/ftp-container.sh" 755
    for u in $FTP_UNITS; do
        src=$(_fc_src "$u")
        [ -f "$src" ] || { warn "packaging/systemd/$u missing from the release"; return 1; }
        [ "$src" -ef "$FTP_SHARE/$u" ] || _fc_copy "$src" "$FTP_SHARE/$u" 644
    done
}

_fc_dockerfile_sum() { sha256sum "$FTP_SHARE/Dockerfile" | cut -c1-64; }

# _fc_valid_id ID: a full image ID (sha256:<64 hex>)
_fc_valid_id() { [[ "$1" =~ ^sha256:[0-9a-f]{64}$ ]]; }

# _fc_id: the recorded image ID (empty when none or malformed)
_fc_id() {
    local id
    id=$(head -c 200 "$FTP_IMAGE_ID_FILE" 2>/dev/null | tr -d '[:space:]')
    _fc_valid_id "$id" && printf '%s' "$id"
}

# _fc_label ID KEY: a label of an image
_fc_label() { docker image inspect -f "{{index .Config.Labels \"$2\"}}" "$1" 2>/dev/null; }

# _fc_id_ok [SUM]: the recorded image exists, is ours, and was built from this Dockerfile (when SUM is given)
_fc_id_ok() {
    local id
    id=$(_fc_id)
    [ -n "$id" ] || return 1
    [ "$(_fc_label "$id" org.neximus.image)" = pure-ftpd ] || return 1
    [ -z "${1:-}" ] || [ "$(_fc_label "$id" org.neximus.dockerfile)" = "$1" ]
}

# _fc_build OUT_ID_FILE ARGS...: docker build of $FTP_SHARE; the new image's ID goes to OUT_ID_FILE (--iidfile: no
# tag is read back, so nothing a tenant tags meanwhile can be picked up)
_fc_build() {
    local out=$1
    shift
    rm -f "$out"
    # --network host: the build only downloads Debian packages; no dependency on Docker's bridge, NAT and forwarding
    # rules (the server itself runs with --network host too)
    run docker build -q --network host --pull --iidfile "$out" "$@" "$FTP_SHARE" >/dev/null || return 1
    _fc_valid_id "$(tr -d '[:space:]' <"$out" 2>/dev/null)" || { warn "docker build gave no image ID"; return 1; }
}

# _fc_record ID: remember the image the server runs (root-owned file) and tag it for people (the tag is never used)
_fc_record() {
    local tmp="$FTP_IMAGE_ID_FILE.tmp"
    ( umask 022; printf '%s\n' "$1" >"$tmp" ) && chmod 644 "$tmp" && mv -f "$tmp" "$FTP_IMAGE_ID_FILE" || return 1
    docker tag "$1" "$FTP_IMAGE" >/dev/null 2>&1 || true
}

# ftp_container_build: the image, when none is recorded, it is gone, or it was built from another Dockerfile
ftp_container_build() {
    command -v docker >/dev/null 2>&1 || { warn "Pure-FTPd runs in a container here and Docker is not installed"; return 1; }
    ftp_container_stage || return 1
    _fc_dry && { info "would build $FTP_IMAGE from packaging/pure-ftpd/Dockerfile"; return 0; }
    systemctl is-active --quiet docker 2>/dev/null || [ "$FTP_SYSTEMD" = 0 ] || run systemctl enable --now docker || return 1
    local sum iid
    sum=$(_fc_dockerfile_sum)
    _fc_id_ok "$sum" && return 0
    info "Building the Pure-FTPd image $FTP_IMAGE (Debian 12 + pure-ftpd)"
    iid=$(mktemp) || return 1
    _fc_build "$iid" --label "org.neximus.dockerfile=$sum" || { rm -f "$iid"; return 1; }
    _fc_record "$(tr -d '[:space:]' <"$iid")" || { rm -f "$iid"; warn "cannot write $FTP_IMAGE_ID_FILE"; return 1; }
    rm -f "$iid"
    FTP_CHANGED=1
    docker image prune -f --filter label=org.neximus.image=pure-ftpd >/dev/null 2>&1 || true
}

# ftp_pure_pw ARGS...: pure-pw of the image against the host's /etc/pure-ftpd (no network; stdin passes through)
ftp_pure_pw() {
    local id
    id=$(_fc_id)
    _fc_id_ok || { warn "no Pure-FTPd image recorded in $FTP_IMAGE_ID_FILE: run ftp-container.sh install"; return 1; }
    docker run --rm -i --network none --log-driver none --entrypoint /usr/bin/pure-pw \
        -v "$FTP_ETC:/etc/pure-ftpd" "$id" "$@"
}

# ftp_container_configure: /etc/pure-ftpd in the Debian layout (the options of install.sh's Debian step plus the Debian
# package defaults, which the bind mount hides), the PureDB files and the TLS certificate
ftp_container_configure() {
    _fc_dry && { info "would write $FTP_ETC/conf (PureDB, chroot, passive ports $FTP_PASSIVE, TLS)"; return 0; }
    local c=$FTP_ETC/conf k v
    install -d -m 755 "$FTP_ETC" "$c" "$FTP_ETC/auth"
    while read -r k v; do
        _fc_put "$c/$k" "$v"
    done <<EOF
ChrootEveryone yes
NoAnonymous yes
UnixAuthentication no
PAMAuthentication no
PureDB /etc/pure-ftpd/pureftpd.pdb
PassivePortRange $FTP_PASSIVE
MinUID 1000
DontResolve yes
TLS 1
Umask 133 022
CreateHomeDir no
FSCharset UTF-8
TLSCipherSuite HIGH
EOF
    if [ "$(readlink "$FTP_ETC/auth/50puredb" 2>/dev/null)" != ../conf/PureDB ]; then
        ln -sfn ../conf/PureDB "$FTP_ETC/auth/50puredb" && FTP_CHANGED=1
    fi
    [ -f "$FTP_ETC/pureftpd.passwd" ] || : >"$FTP_ETC/pureftpd.passwd"
    chmod 600 "$FTP_ETC/pureftpd.passwd"
    if [ ! -f "$FTP_ETC/pureftpd.pdb" ]; then
        ftp_pure_pw mkdb /etc/pure-ftpd/pureftpd.pdb -f /etc/pure-ftpd/pureftpd.passwd || return 1
    fi
    if [ ! -f "$FTP_CERT" ]; then
        install -d -m 700 "$(dirname "$FTP_CERT")"
        openssl req -x509 -nodes -newkey rsa:2048 -days 3650 -subj "/CN=$(hostname -f 2>/dev/null || cat /proc/sys/kernel/hostname)" \
            -keyout "$FTP_CERT" -out "$FTP_CERT" >/dev/null 2>&1 || { warn "openssl could not create $FTP_CERT"; return 1; }
        chmod 600 "$FTP_CERT"
        FTP_CHANGED=1
    fi
}

# ftp_container_units: the systemd units (server, weekly rebuild timer)
ftp_container_units() {
    local u
    _fc_dry && { info "would install $FTP_UNITS"; return 0; }
    [ "$FTP_SYSTEMD" = 0 ] && return 0
    for u in $FTP_UNITS; do
        _fc_copy "$FTP_SHARE/$u" "$FTP_UNIT_DIR/$u" 644
    done
    systemctl daemon-reload
    systemctl enable --now neximus-pure-ftpd-rebuild.timer >/dev/null 2>&1 || warn "neximus-pure-ftpd-rebuild.timer could not be enabled"
}

# ftp_container_install: configuration + units; a running server restarts when anything it reads changed
ftp_container_install() {
    ftp_container_stage || return 1
    ftp_container_configure || return 1
    ftp_container_units || return 1
    _fc_dry && return 0
    if [ "$FTP_SYSTEMD" = 1 ] && [ "$FTP_CHANGED" = 1 ] && systemctl is-active --quiet "$FTP_NAME"; then
        run systemctl restart "$FTP_NAME" || { warn "$FTP_NAME did not restart (journalctl -u $FTP_NAME)"; return 1; }
    fi
    return 0
}

# ftp_container_start: enabled and running with the current configuration
ftp_container_start() {
    [ "$FTP_SYSTEMD" = 1 ] || return 0
    run systemctl enable "$FTP_NAME" >/dev/null 2>&1
    run systemctl restart "$FTP_NAME" || { warn "$FTP_NAME did not start (journalctl -u $FTP_NAME)"; return 1; }
}

# ftp_container_run: the server (exec, foreground). Capabilities: exactly the set pure-ftpd keeps at startup
# (src/caps_p.h: it fails with "Unable to switch capabilities" when one is missing; AUDIT_WRITE because Debian builds
# it with PAM); read-only root; the configuration and the certificate read-only.
ftp_container_run() {
    local log=() id
    id=$(_fc_id)
    _fc_id_ok || { warn "no Pure-FTPd image recorded in $FTP_IMAGE_ID_FILE (or it is not ours): run ftp-container.sh install"; return 1; }
    [ -S "$FTP_DEVLOG" ] && log=(-v "$FTP_DEVLOG:/dev/log")
    exec docker run --rm --name "$FTP_NAME" --network host \
        --cap-drop ALL --cap-add SETUID --cap-add SETGID --cap-add CHOWN --cap-add NET_BIND_SERVICE \
        --cap-add SYS_CHROOT --cap-add SYS_NICE --cap-add DAC_READ_SEARCH --cap-add AUDIT_WRITE \
        --security-opt no-new-privileges \
        --read-only --tmpfs /run --tmpfs /tmp \
        -v "$FTP_ETC:/etc/pure-ftpd:ro" -v "$FTP_USERS:/var/www/users" \
        -v "$FTP_CERT:/etc/ssl/private/pure-ftpd.pem:ro" "${log[@]}" \
        --log-driver none "$id"
}

# _fc_packages IMAGE: Debian package versions in an image (what a rebuild may have changed)
_fc_packages() { docker run --rm --network none --log-driver none --entrypoint dpkg-query "$1" -W -f '${Package} ${Version}\n'; }

# ftp_container_rebuild: fresh build (base image + `apt-get upgrade`, no cache); the new image replaces the current one
# and the server restarts only when a package version changed
ftp_container_rebuild() {
    local sum iid cand cur
    [ -f "$FTP_SHARE/Dockerfile" ] || { warn "$FTP_SHARE/Dockerfile missing"; return 1; }
    sum=$(_fc_dockerfile_sum)
    iid=$(mktemp) || return 1
    _fc_build "$iid" --no-cache --label "org.neximus.dockerfile=$sum" || { rm -f "$iid"; return 1; }
    cand=$(tr -d '[:space:]' <"$iid")
    rm -f "$iid"
    cur=$(_fc_id)
    if [ "$cand" = "$cur" ] || { _fc_id_ok "$sum" && [ "$(_fc_packages "$cand")" = "$(_fc_packages "$cur")" ]; }; then
        [ "$cand" = "$cur" ] || docker rmi "$cand" >/dev/null 2>&1 || true
        info "Pure-FTPd image: no package changed"
        return 0
    fi
    _fc_record "$cand" || { warn "cannot write $FTP_IMAGE_ID_FILE"; return 1; }
    info "Pure-FTPd image updated"
    if [ "$FTP_SYSTEMD" = 1 ]; then systemctl try-restart "$FTP_NAME"; fi
    docker image prune -f --filter label=org.neximus.image=pure-ftpd >/dev/null 2>&1 || true
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    set -u
    cmd=${1:-}
    [ $# -gt 0 ] && shift
    case "$cmd" in
        install) ftp_container_build && ftp_container_install && ftp_container_start ;;
        build) ftp_container_build ;;
        run) ftp_container_run ;;
        rebuild) ftp_container_rebuild ;;
        pure-pw) ftp_pure_pw "$@" ;;
        *) echo "usage: $0 install|build|run|rebuild|pure-pw ARGS..." >&2; exit 2 ;;
    esac
fi
