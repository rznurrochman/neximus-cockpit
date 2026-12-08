#!/usr/bin/env bash
# Neximus Cockpit: download a release from GitHub, verify it and run the installer.
# Ubuntu 22.04 / 24.04, Debian 12, Rocky Linux / AlmaLinux / RHEL 8, 9, 10, CentOS Stream 9 / 10 or Arch Linux;
# x86_64, as root.
#
#   curl -fsSL https://github.com/rznurrochman/neximus-cockpit/releases/latest/download/get.sh | sudo bash -s -- --admin-user andi
#
# or, to read it first:
#
#   curl -fsSLO https://github.com/rznurrochman/neximus-cockpit/releases/latest/download/get.sh
#   less get.sh && sudo bash get.sh --admin-user andi
#
# Options (everything else goes to scripts/install.sh, see its --help):
#   --version vX.Y.Z    install this release instead of the latest
#   --dir DIR           where releases are unpacked (default /opt/neximus-cockpit)
#   --download-only     download, verify and unpack, but do not run the installer
#   -h, --help
#
# Running it again updates an existing installation to the latest release (the installer is idempotent).
# Environment: COCKPIT_REPO=owner/name to install from a fork.
set -euo pipefail

# everything sits in main(), called on the last line: with `curl | bash` the whole script is read before anything runs
main() {
    local repo=${COCKPIT_REPO:-rznurrochman/neximus-cockpit}
    local version="" dir=/opt/neximus-cockpit download_only=0
    local pass=()
    while [ $# -gt 0 ]; do
        case "$1" in
            --version) version=${2:?--version needs a value}; shift ;;
            --dir) dir=${2:?--dir needs a value}; shift ;;
            --download-only) download_only=1 ;;
            -h|--help) sed -n '2,20p' "${BASH_SOURCE[0]:-/dev/null}" 2>/dev/null || echo "see https://github.com/$repo"; return 0 ;;
            *) pass+=("$1") ;;
        esac
        shift
    done

    [ "$(id -u)" = 0 ] || die "run it as root (sudo bash ...)"
    [ "$(uname -m)" = x86_64 ] || die "only x86_64 is supported (this machine: $(uname -m))"
    # shellcheck disable=SC1091
    . /etc/os-release 2>/dev/null || die "cannot read /etc/os-release"
    # the same list as the installer (neximus-agent platform, docs/PLATFORMS.md), which checks again in detail
    local vid=${VERSION_ID:-} os_ok=0
    case "${ID:-}" in
        ubuntu) case "$vid" in 22.04|24.04) os_ok=1 ;; esac ;;
        debian) [ "$vid" = 12 ] && os_ok=1 ;;
        rocky|almalinux|rhel) case "${vid%%.*}" in 8|9|10) os_ok=1 ;; esac ;;
        centos) case "${vid%%.*}" in 9|10) os_ok=1 ;; esac ;;
        arch) os_ok=1 ;;
    esac
    [ "$os_ok" = 1 ] || die "supported: Ubuntu 22.04 / 24.04, Debian 12, Rocky Linux / AlmaLinux / RHEL 8, 9, 10, CentOS Stream 9 / 10, Arch Linux (this machine: ${PRETTY_NAME:-unknown})"
    case "$repo" in */*) ;; *) die "COCKPIT_REPO must look like owner/name" ;; esac
    [[ "$dir" = /* ]] || die "--dir must be an absolute path"

    need curl curl
    need sha256sum coreutils
    need tar tar

    # the latest release: GitHub redirects /releases/latest to /releases/tag/<tag>
    if [ -z "$version" ]; then
        local url
        url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest") || die "cannot reach github.com"
        version=${url##*/}
        [[ "$version" = v* ]] || die "no published release found in $repo"
    fi
    [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]] || die "--version must look like v0.1.0"
    local ver=${version#v}
    local base="https://github.com/$repo/releases/download/$version"

    say "Neximus Cockpit $version from github.com/$repo"
    # global (not local): the EXIT trap runs after main has returned
    TMP_DIR=$(mktemp -d)
    trap 'rm -rf "${TMP_DIR:-}"' EXIT
    local tmp=$TMP_DIR
    fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"
    # the tarball is neximus-<version>-x86_64 since release 0.2 (cockpit-<version>-x86_64 before)
    local name="neximus-$ver-x86_64"
    grep -qE "  $name\.tar\.gz\$" "$tmp/SHA256SUMS" || name="cockpit-$ver-x86_64"
    fetch "$base/$name.tar.gz" "$tmp/$name.tar.gz"
    (cd "$tmp" && grep -E "  $name\.tar\.gz\$" SHA256SUMS | sha256sum -c --quiet -) || die "checksum mismatch: the download is damaged or was changed"
    say "checksum ok"

    # unpack beside earlier releases; `current` points at the one installed last
    install -d -m 755 "$dir/releases"
    local dest="$dir/releases/$version"
    rm -rf "$dest.tmp" && mkdir -p "$dest.tmp"
    tar -xzf "$tmp/$name.tar.gz" -C "$dest.tmp" --no-same-owner
    [ -x "$dest.tmp/$name/scripts/install.sh" ] && { [ -x "$dest.tmp/$name/bin/neximus" ] || [ -x "$dest.tmp/$name/bin/cockpit" ]; } ||
        die "the archive does not look like a Cockpit release"
    rm -rf "$dest" && mv "$dest.tmp/$name" "$dest" && rmdir "$dest.tmp"
    ln -sfn "$dest" "$dir/current"
    say "unpacked to $dest"
    # keep the three newest releases
    ls -1dt "$dir/releases"/v* 2>/dev/null | tail -n +4 | while read -r old; do [ "$old" = "$dest" ] || rm -rf "$old"; done

    if [ "$download_only" = 1 ]; then
        say "done. Install with: sudo $dest/scripts/install.sh --admin-user NAME"
        return 0
    fi
    # the installer asks for the admin password on the terminal; with no terminal it generates one
    say "running the installer"
    if { : </dev/tty; } 2>/dev/null; then
        "$dest/scripts/install.sh" ${pass[@]+"${pass[@]}"} </dev/tty
    else
        "$dest/scripts/install.sh" ${pass[@]+"${pass[@]}"} </dev/null
    fi
}

say() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

# need COMMAND PACKAGE: install the package when the command is missing (curl also needs the CA bundle)
need() {
    if command -v "$1" >/dev/null 2>&1 && { [ "$1" != curl ] || [ -e /etc/ssl/certs/ca-certificates.crt ] || [ -e /etc/pki/tls/certs/ca-bundle.crt ]; }; then
        return 0
    fi
    say "installing $2"
    if command -v apt-get >/dev/null 2>&1; then
        { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates "$2"; } >/dev/null </dev/null
    elif command -v dnf >/dev/null 2>&1; then
        dnf -y -q install curl ca-certificates "$2" >/dev/null </dev/null
    elif command -v pacman >/dev/null 2>&1; then
        # Arch: no partial upgrades, an install is always a full upgrade
        pacman -Syu --needed --noconfirm curl ca-certificates "$2" >/dev/null </dev/null
    else
        false
    fi || die "could not install $2"
}

fetch() {
    curl -fL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 20 --progress-bar -o "$2" "$1" || die "download failed: $1"
}

main "$@"
