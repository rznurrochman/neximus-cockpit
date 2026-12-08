#!/usr/bin/env bash
# Disaster recovery: rebuild a server from a Neximus Cockpit full backup set (docs/API.md "Full server backup").
# Run on a FRESH server of the same family as the old one (Ubuntu 22.04 / 24.04, Debian 12; Rocky / Alma / RHEL
# 8-10, CentOS Stream 9/10; Arch Linux) from an unpacked release (bin/, scripts/, packaging/). A set of another family
# is refused, except --only databases,docker (SQL dumps and Docker volumes do not depend on the distribution).
#
#   sudo ./scripts/restore-server.sh --from s3 --endpoint https://ACCOUNT.r2.cloudflarestorage.com --bucket backups \
#        --prefix cockpit [--region auto] [--path-style]          (keys: env S3_ACCESS_KEY / S3_SECRET_KEY, or asked)
#   sudo ./scripts/restore-server.sh --from sftp --host backup.example.com [--port 22] --user u --path backups \
#        --key /root/backup_ed25519                               (the private key that the old panel showed)
#   sudo ./scripts/restore-server.sh --from dir --path /mnt/copy  (a folder with <hostname>/<set>/ inside)
#   sudo ./scripts/restore-server.sh --set-dir /root/20261205-020000   (a set already fetched and decrypted)
#
# Options:
#   --set latest|YYYYMMDD-HHMMSS   which set (default latest)
#   --hostname NAME                the old server's folder on the destination (when several servers share it)
#   --passphrase-file FILE         age passphrase of encrypted sets (otherwise asked)
#   --only LIST                    comma list of: config,databases,sites,mail,docker,packages (default all; packages
#                                  only on RHEL / Arch: reinstall the old server's own packages from its list)
#   --with-packages                also reinstall the old server's packages on Debian/Ubuntu (apt-mark showmanual)
#   --without-packages             do not reinstall the old server's packages (RHEL / Arch)
#   --with-firewall                also restore firewall rules (ufw / firewalld; off by default: they could lock you out)
#   --list                         list the sets on the destination and exit
#   --dry-run                      print the plan, change nothing
#   --force                        allow running where Cockpit is already installed
#   --yes                          no questions
#
# Order: install Cockpit → fetch + decrypt + check hashes → the old server's packages (RHEL / Arch) → configuration
# (panel database + secret key, nginx, certificates, PHP, FTP; SELinux customizations on RHEL) → databases (accounts
# first) → websites → mail → Docker (volumes, then stacks) → services reloaded → health report.
set -Eeuo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REL=$(cd "$HERE/.." && pwd)
export COCKPIT_LOG=${COCKPIT_LOG:-/var/log/neximus-restore.log}
# shellcheck source=lib/common.sh
. "$HERE/lib/common.sh"

FROM=""; ENDPOINT=""; BUCKET=""; REGION=""; PREFIX=""; PATH_STYLE=false
SFTP_HOST=""; SFTP_PORT=22; SFTP_USER=""; RPATH=""; KEY=""
SET=latest; HOSTNAME_ARG=""; PASSFILE=""; ONLY="config,databases,sites,mail,docker"
WITH_FW=0; LIST=0; FORCE=0; SET_DIR=""; ONLY_SET=0; PKGS_OPT=""
AGENT="$REL/bin/neximus-agent"
WORK=/var/lib/neximus/restore

usage() { sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --from) FROM=$2; shift ;;
        --endpoint) ENDPOINT=$2; shift ;;
        --bucket) BUCKET=$2; shift ;;
        --region) REGION=$2; shift ;;
        --prefix) PREFIX=$2; shift ;;
        --path-style) PATH_STYLE=true ;;
        --host) SFTP_HOST=$2; shift ;;
        --port) SFTP_PORT=$2; shift ;;
        --user) SFTP_USER=$2; shift ;;
        --path) RPATH=$2; shift ;;
        --key) KEY=$2; shift ;;
        --set) SET=$2; shift ;;
        --set-dir) SET_DIR=$2; shift ;;
        --hostname) HOSTNAME_ARG=$2; shift ;;
        --passphrase-file) PASSFILE=$2; shift ;;
        --only) ONLY=$2; ONLY_SET=1; shift ;;
        --with-packages) PKGS_OPT=with ;;
        --without-packages) PKGS_OPT=without ;;
        --with-firewall) WITH_FW=1 ;;
        --list) LIST=1 ;;
        --dry-run) DRY_RUN=1 ;;
        --force) FORCE=1 ;;
        --yes|-y) ASSUME_YES=1 ;;
        -h|--help) usage 0 ;;
        *) warn "unknown option $1"; usage 2 ;;
    esac
    shift
done
export DRY_RUN ASSUME_YES

want() { case ",$ONLY," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }

need_root
# this server's family, package manager and unit names (docs/PLATFORMS.md)
platform_load "$AGENT"
case "${COCKPIT_FAMILY:-debian}" in
    rhel) have python3 || die "python3 is needed (dnf -y install python3)" ;;
    arch) have python3 || die "python3 is needed (pacman -Syu --needed python)" ;;
    *) have python3 || die "python3 is needed (apt-get install -y python3)" ;;
esac
[ -x "$AGENT" ] || die "$AGENT is missing: run this script from an unpacked Cockpit release"
# RHEL / Arch: the old server's packages come back too (Debian/Ubuntu: only with --with-packages, as before)
if [ "$ONLY_SET" = 0 ] && [ "${COCKPIT_FAMILY:-debian}" != debian ]; then ONLY="$ONLY,packages"; fi
case "$PKGS_OPT" in
    with) case ",$ONLY," in *",packages,"*) ;; *) ONLY="$ONLY,packages" ;; esac ;;
    without) ONLY=$(printf '%s' ",$ONLY," | sed 's/,packages,/,/g; s/^,//; s/,$//') ;;
esac
[ -n "$SET_DIR" ] || case "$FROM" in s3|sftp|dir) ;; *) die "--from s3|sftp|dir (or --set-dir DIR) is required" ;; esac

TMP=$(mktemp -d "${RESTORE_TMPDIR:-/root}/.neximus-restore.XXXXXX")
chmod 700 "$TMP"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

# ------------------------------------------------------------------ destination spec (secrets stay in files)

ask_secret() { # prompt var
    local v
    [ "$ASSUME_YES" = 1 ] && die "$1 is required (non-interactive)"
    read -r -s -p "$1: " v </dev/tty; echo >&2
    printf '%s' "$v"
}

write_spec() {
    local pass="" ak="${S3_ACCESS_KEY:-}" sk="${S3_SECRET_KEY:-}"
    if [ -n "$PASSFILE" ]; then pass=$(head -n1 "$PASSFILE"); fi
    if [ "$FROM" = s3 ]; then
        [ -n "$ENDPOINT" ] && [ -n "$BUCKET" ] || die "--endpoint and --bucket are required"
        [ -n "$ak" ] || ak=$(ask_secret "S3 access key")
        [ -n "$sk" ] || sk=$(ask_secret "S3 secret key")
    fi
    if [ "$FROM" = sftp ]; then
        [ -n "$SFTP_HOST" ] && [ -n "$SFTP_USER" ] && [ -n "$RPATH" ] && [ -n "$KEY" ] || die "--host, --user, --path and --key are required"
        mkdir -p "$TMP/ssh"; chmod 700 "$TMP/ssh"
        install -m 600 "$KEY" "$TMP/ssh/id_ed25519"
        export COCKPIT_BACKUP_SSH_DIR="$TMP/ssh"
    fi
    FROM="$FROM" ENDPOINT="$ENDPOINT" BUCKET="$BUCKET" REGION="$REGION" PREFIX="$PREFIX" PATH_STYLE="$PATH_STYLE" \
    SFTP_HOST="$SFTP_HOST" SFTP_PORT="$SFTP_PORT" SFTP_USER="$SFTP_USER" RPATH="$RPATH" AK="$ak" SK="$sk" PASS="$pass" \
    python3 -I - >"$TMP/spec.json" <<'PY'
import json, os
e = os.environ
k = e["FROM"]
if k == "s3":
    spec = {"kind": "s3", "endpoint": e["ENDPOINT"], "region": e["REGION"], "bucket": e["BUCKET"], "prefix": e["PREFIX"],
            "access_key": e["AK"], "secret_key": e["SK"], "path_style": e["PATH_STYLE"] == "true"}
elif k == "sftp":
    spec = {"kind": "sftp", "host": e["SFTP_HOST"], "port": int(e["SFTP_PORT"]), "user": e["SFTP_USER"], "path": e["RPATH"]}
else:
    spec = {"kind": "dir", "path": e["RPATH"]}
print(json.dumps({"dest": {"id": 0, "spec": spec, "host_key_fp": None}, "passphrase": e["PASS"] or None}))
PY
    chmod 600 "$TMP/spec.json"
}

host_args() { [ -n "$HOSTNAME_ARG" ] && printf -- '--hostname\n%s\n' "$HOSTNAME_ARG"; return 0; }

# ------------------------------------------------------------------ manifest helpers

# items KIND...: "file<TAB>name<TAB>meta-json" of the ok items of these kinds
items() {
    python3 -I - "$SETDIR/manifest.json" "$@" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
kinds = sys.argv[2:]
for i in m["items"]:
    if i["ok"] and i["kind"] in kinds:
        print("\t".join([i["file"], i["name"], json.dumps(i.get("meta") or {})]))
PY
}

meta() { python3 -I -c 'import json,sys; v=json.loads(sys.argv[1]).get(sys.argv[2]); print("" if v is None else v)' "$1" "$2"; }

plan() {
    python3 -I - "$SETDIR/manifest.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
print(f"Set {m['id']} of {m['hostname']} ({m['public_ipv4'] or 'no IP recorded'}), status {m['status']}, Cockpit {m['cockpit_version']}")
order = ["config", "db-globals", "database", "site", "mail-config", "mail-db", "mail-vmail", "volume", "stack", "container-db"]
for k in order:
    for i in m["items"]:
        if i["kind"] == k:
            flag = "" if i["ok"] else "  (FAILED at backup time: skipped)"
            print(f"  {k:<13} {i['name']:<40} {i['size']:>14,} B{flag}")
PY
}

# ------------------------------------------------------------------ 1. fetch (or list)

if [ -n "$SET_DIR" ]; then
    SETDIR=$(cd "$SET_DIR" && pwd)
    [ -f "$SETDIR/manifest.json" ] || die "$SETDIR/manifest.json is missing"
else
    write_spec
    if [ "$LIST" = 1 ]; then
        mapfile -t HA < <(host_args)
        "$AGENT" backup-fetch --spec "$TMP/spec.json" --list "${HA[@]}"
        exit 0
    fi
    if grep -q '"passphrase": null' "$TMP/spec.json" && [ "$DRY_RUN" != 1 ]; then
        info "Encrypted sets need the passphrase shown by the old panel (Backup → Settings)."
        P=$(ask_secret "Backup passphrase (empty if the set is not encrypted)")
        P="$P" python3 -I -c 'import json,os,sys; d=json.load(open(sys.argv[1])); d["passphrase"]=os.environ["P"] or None; json.dump(d,open(sys.argv[1],"w"))' "$TMP/spec.json"
        unset P
    fi
    if [ "$DRY_RUN" = 1 ]; then
        mapfile -t HA < <(host_args)
        info "(dry-run) sets on the destination:"
        "$AGENT" backup-fetch --spec "$TMP/spec.json" --list "${HA[@]}" || true
        info "(dry-run) would install Cockpit, fetch set '$SET' into $WORK and restore: $ONLY"
        exit 0
    fi
    install -d -m 700 "$WORK"
    info "Fetching set $SET (download, decrypt, check every checksum)…"
    mapfile -t HA < <(host_args)
    OUT=$("$AGENT" backup-fetch --spec "$TMP/spec.json" --out "$WORK" --set "$SET" "${HA[@]}") || die "fetch failed"
    SETDIR=$(printf '%s' "$OUT" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["dir"])')
    ok "set ready in $SETDIR"
fi

info "Plan"
plan

# ------------------------------------------------------------------ same family only

# set_platform: "family<TAB>description" of the server the set comes from: the manifest's platform (sets made after
# the RHEL/Arch port), else the os-release fields in config.tar.zst's cockpit-extra/info.json, else Debian (every
# older set was made on Ubuntu/Debian)
set_platform() {
    local info=""
    if [ -f "$SETDIR/config.tar.zst" ]; then
        info=$(tar --zstd -xOf "$SETDIR/config.tar.zst" cockpit-extra/info.json 2>/dev/null || true)
    fi
    INFO="$info" python3 -I - "$SETDIR/manifest.json" <<'PY'
import json, os, sys
m = json.load(open(sys.argv[1]))
p = m.get("platform") or {}
fam, desc = p.get("family"), p.get("pretty") or p.get("id") or ""
if fam not in ("debian", "rhel", "arch"):
    try:
        o = json.loads(os.environ.get("INFO") or "{}").get("os") or {}
    except ValueError:
        o = {}
    i = (o.get("ID") or "").lower()
    like = (o.get("ID_LIKE") or "").lower().split()
    desc = o.get("PRETTY_NAME") or i
    if i in ("rhel", "rocky", "almalinux", "centos", "fedora", "ol") or any(x in ("rhel", "centos", "fedora") for x in like):
        fam = "rhel"
    elif i == "arch" or "arch" in like:
        fam = "arch"
    else:
        fam = "debian"
        desc = desc or "Ubuntu/Debian"
print(f"{fam}\t{desc}")
PY
}

SETFAM=$(set_platform)
SETDESC=${SETFAM#*$'\t'}; SETFAM=${SETFAM%%$'\t'*}
HOSTFAM=${COCKPIT_FAMILY:-debian}
CROSS=0
if [ "$SETFAM" != "$HOSTFAM" ]; then
    CROSS=1
    case ",$ONLY," in
        *",config,"*|*",sites,"*|*",mail,"*|*",packages,"*)
            die "This set comes from a $SETFAM server (${SETDESC:-unknown}); this server is $HOSTFAM (${COCKPIT_OS_PRETTY:-$(os_field PRETTY_NAME)}). A whole server is only restored onto the same family: configuration, PHP layout, package names and paths differ. Use a $SETFAM server, or move only the data with --only databases,docker (database dumps and Docker volumes are portable; website files can be unpacked by hand from the site-*.tar.zst archives of the set)." ;;
    esac
    warn "set of a $SETFAM server restored onto $HOSTFAM: only $ONLY (no configuration, websites, mail or packages)"
fi

# set_packages: the package names the old server installed on purpose, one per line, from config.tar.zst's
# cockpit-extra/: Debian apt-manual.txt (apt-mark showmanual), RHEL dnf-userinstalled.txt (else the first column of
# rpm-packages.txt), Arch pacman-explicit.txt without pacman-foreign.txt (AUR and other foreign packages)
set_packages() {
    local f="$SETDIR/config.tar.zst" list="" foreign=""
    [ -f "$f" ] || return 0
    case "$SETFAM" in
        rhel) list=$(tar --zstd -xOf "$f" cockpit-extra/dnf-userinstalled.txt 2>/dev/null) ||
                  list=$(tar --zstd -xOf "$f" cockpit-extra/rpm-packages.txt 2>/dev/null) || true ;;
        arch) list=$(tar --zstd -xOf "$f" cockpit-extra/pacman-explicit.txt 2>/dev/null) || true
              foreign=$(tar --zstd -xOf "$f" cockpit-extra/pacman-foreign.txt 2>/dev/null) || true ;;
        *) list=$(tar --zstd -xOf "$f" cockpit-extra/apt-manual.txt 2>/dev/null) || true ;;
    esac
    LIST="$list" FOREIGN="$foreign" python3 -I -c '
import os, re
ok = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
foreign = set(os.environ["FOREIGN"].split())
listed = {l.split()[0].split(":")[0] for l in os.environ["LIST"].splitlines() if l.split()}
if listed and listed <= foreign:
    foreign = set()  # recorded without pacman sync databases: every package looked foreign
seen = []
for line in os.environ["LIST"].splitlines():
    cols = line.split()
    if not cols:
        continue
    n = cols[0].split(":")[0]
    if ok.match(n) and n != "gpg-pubkey" and n not in foreign and n not in seen:
        seen.append(n)
print("\n".join(seen))
'
}

if [ "$DRY_RUN" = 1 ] && want packages; then
    mapfile -t PKGS < <(set_packages | grep . || true)
    info "(dry-run) would reinstall ${#PKGS[@]} package(s) of the old server with ${COCKPIT_PKG:-apt}: ${PKGS[*]:0:30}"
fi
[ "$DRY_RUN" = 1 ] && { info "(dry-run) nothing changed"; exit 0; }

if { [ -x /usr/local/bin/neximus ] || [ -x /usr/local/bin/cockpit ]; } && [ "$FORCE" != 1 ]; then
    die "Cockpit is already installed here. This script rebuilds a NEW server; use --force only if you know what it overwrites."
fi
confirm "Restore this set onto $(hostname) now?" || die "cancelled"

# ------------------------------------------------------------------ 2. install Cockpit (same PHP versions as before)

EX="$TMP/x"; mkdir -p "$EX"
PHPS=""
if [ -f "$SETDIR/config.tar.zst" ] && [ "$CROSS" = 0 ]; then
    case "$SETFAM" in
        # Remi SCL: etc/opt/remi/php83 → 8.3
        rhel) tar --zstd -tf "$SETDIR/config.tar.zst" 2>/dev/null | sed -n 's#^etc/opt/remi/php\([0-9]\)\([0-9]\)/.*#\1.\2#p' | sort -u >"$TMP/php" || true ;;
        # Arch: the slots (/etc/php = current, /etc/php-legacy = legacy)
        arch) tar --zstd -tf "$SETDIR/config.tar.zst" 2>/dev/null | sed -n 's#^etc/php/.*#current#p; s#^etc/php-legacy/.*#legacy#p' | sort -u >"$TMP/php" || true ;;
        *) tar --zstd -tf "$SETDIR/config.tar.zst" 2>/dev/null | sed -n 's#^etc/php/\([0-9]\.[0-9]\)/.*#\1#p' | sort -u >"$TMP/php" || true ;;
    esac
    PHPS=$(tr '\n' ' ' <"$TMP/php" | sed 's/ *$//')
fi
WANT_PG=""
[ -n "$(items database | grep '"engine": "postgres"' || true)" ] && WANT_PG=--with-postgresql
if [ ! -x /usr/local/bin/neximus ]; then
    info "Installing Cockpit (PHP ${PHPS:-8.3})"
    "$REL/scripts/install.sh" --yes --skip-firewall ${PHPS:+--php "$PHPS"} $WANT_PG
fi
systemctl stop neximus-panel.service 2>/dev/null || true

agent() { "$AGENT" op "$1" >/dev/null; }

# A set taken before release 0.2 holds the old names (etc/cockpit, var/lib/cockpit, cockpit-app-*.service, the
# fail2ban jails cockpit-*...): moved to the new names inside the extracted copy, with the same exact-path rewrite
# as the installer's upgrade step (lib/rename_paths.py), before anything is copied onto this server.
modernize_extract() {
    local x=$1 py="$HERE/lib/rename_paths.py" f n moved=0
    for pair in etc/cockpit:etc/neximus var/lib/cockpit:var/lib/neximus var/lib/cockpit-webmail:var/lib/neximus-webmail \
                etc/nginx/cockpit:etc/nginx/neximus etc/nginx/conf.d/cockpit.conf:etc/nginx/conf.d/neximus.conf \
                etc/fail2ban/jail.d/cockpit.local:etc/fail2ban/jail.d/neximus.local \
                etc/fail2ban/filter.d/cockpit-panel.conf:etc/fail2ban/filter.d/neximus-panel.conf \
                etc/fail2ban/filter.d/cockpit-waf.conf:etc/fail2ban/filter.d/neximus-waf.conf \
                etc/fail2ban/filter.d/cockpit-webmail.conf:etc/fail2ban/filter.d/neximus-webmail.conf; do
        if [ -e "$x/${pair%%:*}" ] && [ ! -e "$x/${pair#*:}" ]; then mv -T "$x/${pair%%:*}" "$x/${pair#*:}"; moved=1; fi
    done
    for f in "$x"/etc/cron.d/cockpit-* "$x"/etc/systemd/system/cockpit-*.service "$x"/etc/fail2ban/jail.d/cockpit-*.local; do
        [ -f "$f" ] || continue
        n="${f%/*}/$(basename "$f" | sed 's/^cockpit\.service$/neximus-panel.service/; s/^cockpit-/neximus-/')"
        [ -e "$n" ] || { mv "$f" "$n"; moved=1; }
    done
    [ "$moved" = 1 ] || return 0
    info "the set was taken before release 0.2: old names and paths moved to the neximus ones"
    find "$x/etc/nginx" "$x/etc/neximus" "$x/etc/letsencrypt/renewal" "$x/etc/php" "$x/etc/apache2" "$x/usr/local/lsws/conf" \
        "$x/var/lib/neximus/stacks" -type f \( -name '*.conf' -o -name '*.env' -o -name '*.toml' -o -name '*.json' -o -name '*.y*ml' \) \
        -not -path '*/apps/*' -print0 2>/dev/null | xargs -0 -r python3 "$py" rewrite paths >/dev/null || true
    find "$x/etc/cron.d" "$x/etc/systemd/system" -maxdepth 2 -type f -name 'neximus*' -print0 2>/dev/null | xargs -0 -r python3 "$py" rewrite units >/dev/null || true
    find "$x/etc/systemd/system" -path '*.service.d/*.conf' -type f -print0 2>/dev/null | xargs -0 -r python3 "$py" rewrite units >/dev/null || true
    find "$x/etc/fail2ban" -type f -name 'neximus*' -print0 2>/dev/null | xargs -0 -r python3 "$py" rewrite f2b >/dev/null || true
    [ -f "$x/cockpit-extra/cockpit.db" ] && python3 "$py" db "$x/cockpit-extra/cockpit.db" >/dev/null
    return 0
}

# ------------------------------------------------------------------ 2b. the old server's packages

# Reinstalls the recorded list with this family's package manager (best effort: what the repositories of this server
# do not have is reported, never fatal). RHEL / Arch by default, Debian/Ubuntu with --with-packages.
restore_packages() {
    local names=() missing=() n avail="" r
    mapfile -t names < <(set_packages | grep . || true)
    if [ ${#names[@]} -eq 0 ]; then
        warn "the set records no package list (cockpit-extra/ in config.tar.zst): packages skipped"
        return 0
    fi
    # shellcheck source=lib/pkg.sh
    . "$HERE/lib/pkg.sh"
    case "$COCKPIT_PKG" in
        apt) avail=$(apt-cache pkgnames 2>/dev/null || true) ;;
        pacman) avail=$(pacman -Sql 2>/dev/null || true) ;;
    esac
    local want=("${names[@]}")
    if [ -n "$avail" ]; then
        mapfile -t want < <(printf '%s\n' "${names[@]}" | grep -Fxf <(printf '%s\n' "$avail") || true)
    fi
    info "Packages of the old server (${#want[@]} of ${#names[@]} on its list)"
    if [ ${#want[@]} -gt 0 ]; then
        case "$COCKPIT_PKG" in
            # strict=0: names this server's repositories do not have are skipped instead of failing everything
            dnf) run "${DNF[@]}" --setopt=strict=0 --setopt=skip_if_unavailable=True install "${want[@]}" ;;
            *) pkg_install "${want[@]}" ;;
        esac || warn "some packages could not be installed: see $COCKPIT_LOG"
    fi
    for n in "${names[@]}"; do pkg_installed "$n" || missing+=("$n"); done
    if [ ${#missing[@]} -gt 0 ]; then
        warn "${#missing[@]} package(s) of the old server are not installed (not in this server's repositories): ${missing[*]:0:40}"
        printf '%s\n' "${missing[@]}" >>"$COCKPIT_LOG" 2>/dev/null || true
    fi
    if [ "$SETFAM" = rhel ]; then
        missing=()
        while read -r r; do [ -n "$r" ] && [ ! -e "/etc/yum.repos.d/$r" ] && missing+=("$r"); done \
            < <(tar --zstd -tf "$SETDIR/config.tar.zst" 2>/dev/null | sed -n 's#^etc/yum.repos.d/\([^/]*\.repo\)$#\1#p')
        [ ${#missing[@]} -eq 0 ] || warn "repositories of the old server not set up here: ${missing[*]} (copies in the set's config.tar.zst, etc/yum.repos.d/ and etc/pki/rpm-gpg/; add the ones you need, then run again with --only packages)"
    fi
    if [ "$SETFAM" = arch ]; then
        r=$(tar --zstd -xOf "$SETDIR/config.tar.zst" cockpit-extra/pacman-foreign.txt 2>/dev/null | tr '\n' ' ' || true)
        [ -z "${r// /}" ] || warn "foreign (AUR) packages of the old server are not reinstalled: $r"
    fi
    ok "packages done"
}

if want packages && [ "$CROSS" = 0 ]; then
    restore_packages
fi

# ------------------------------------------------------------------ 3. configuration

if want config && [ -f "$SETDIR/config.tar.zst" ]; then
    info "Configuration"
    tar --zstd -xpf "$SETDIR/config.tar.zst" -C "$EX"
    modernize_extract "$EX"
    # panel: secret key (decrypts the stored secrets) + database; keep this server's fresh database logins (db.env)
    install -d -m 750 /etc/neximus
    cp -a /etc/neximus/db.env "$TMP/db.env.new" 2>/dev/null || true
    [ -d "$EX/etc/neximus" ] && cp -a "$EX/etc/neximus/." /etc/neximus/
    [ -f "$TMP/db.env.new" ] && cp -a "$TMP/db.env.new" /etc/neximus/db.env
    if [ -f "$EX/cockpit-extra/cockpit.db" ]; then
        rm -f /var/lib/neximus/cockpit.db-wal /var/lib/neximus/cockpit.db-shm
        install -o neximus -g neximus -m 600 "$EX/cockpit-extra/cockpit.db" /var/lib/neximus/cockpit.db
    fi
    for d in acme stacks backup-ssh; do
        [ -d "$EX/var/lib/neximus/$d" ] && cp -a "$EX/var/lib/neximus/$d" /var/lib/neximus/
    done
    if [ -f "$EX/cockpit-extra/webmail.db" ] && [ -d /var/lib/neximus-webmail ]; then
        install -o neximus-webmail -g neximus-webmail -m 600 "$EX/cockpit-extra/webmail.db" /var/lib/neximus-webmail/webmail.db 2>/dev/null || true
    fi
    chown -R neximus:neximus /var/lib/neximus/cockpit.db 2>/dev/null || true
    # web server, certificates, PHP pools, FTP users, cron
    # PHP trees: Debian /etc/php, Remi SCL /etc/opt/remi/php<XY>, Arch /etc/php + /etc/php-legacy
    case "$HOSTFAM" in rhel) CONF_MORE="etc/opt/remi" ;; arch) CONF_MORE="etc/php-legacy" ;; *) CONF_MORE="" ;; esac
    for d in etc/letsencrypt etc/nginx etc/php $CONF_MORE etc/pure-ftpd etc/fail2ban; do
        [ -d "$EX/$d" ] && [ -d "/$(dirname "$d")" ] && cp -a "$EX/$d/." "/$d/" 2>/dev/null || true
    done
    [ -d "$EX/etc/cron.d" ] && find "$EX/etc/cron.d" -maxdepth 1 -name 'neximus-*' -exec cp -a {} /etc/cron.d/ \;
    [ -d "$EX/var/spool/cron/crontabs" ] && cp -a "$EX/var/spool/cron/crontabs/." /var/spool/cron/crontabs/ 2>/dev/null || true
    # cronie (RHEL, Arch) keeps one file per user directly in /var/spool/cron
    if [ "$HOSTFAM" != debian ] && [ -d "$EX/var/spool/cron" ]; then
        find "$EX/var/spool/cron" -maxdepth 1 -type f -exec cp -a {} /var/spool/cron/ \; 2>/dev/null || true
    fi
    if [ "$WITH_FW" = 1 ] && [ "${COCKPIT_FIREWALL:-ufw}" = firewalld ] && [ -d "$EX/etc/firewalld" ]; then
        warn "restoring firewalld zones (they apply when firewalld restarts: check that your SSH port is allowed first)"
        cp -a "$EX/etc/firewalld/." /etc/firewalld/
    fi
    if [ "$WITH_FW" = 1 ] && [ -d "$EX/etc/ufw" ]; then
        warn "restoring ufw rules (check that your SSH port is allowed before enabling ufw)"
        cp -a "$EX/etc/ufw/." /etc/ufw/
    fi
    # RHEL: the old server's local SELinux customizations (ports, booleans, file contexts)
    if [ -s "$EX/cockpit-extra/selinux-local.txt" ] && have selinuxenabled && selinuxenabled && have semanage; then
        semanage import -f "$EX/cockpit-extra/selinux-local.txt" >>"$COCKPIT_LOG" 2>&1 && ok "SELinux customizations" ||
            warn "SELinux customizations could not be imported: see $COCKPIT_LOG"
    fi
    ok "configuration restored"
fi

# tenants (Linux users) for every site owner
tenants=$(items site | while IFS=$'\t' read -r _ _ m; do meta "$m" owner; done | sort -u)
for t in $tenants; do
    [ "$t" = root ] && continue
    agent "{\"op\":\"tenant_create\",\"username\":\"$t\"}" || warn "tenant $t"
done

# ------------------------------------------------------------------ 4. databases

if want databases; then
    info "Databases"
    MYSQL=$(command -v mariadb || command -v mysql || true)
    while IFS=$'\t' read -r f name m; do
        [ -n "$f" ] || continue
        if [ "$(meta "$m" engine)" = postgres ]; then
            zstd -dc "$SETDIR/$f" | runuser -u postgres -- psql -q -d postgres >/dev/null 2>>"$COCKPIT_LOG" || warn "PostgreSQL accounts: see $COCKPIT_LOG"
        elif [ -n "$MYSQL" ]; then
            zstd -dc "$SETDIR/$f" | "$MYSQL" --protocol=socket -uroot --force 2>>"$COCKPIT_LOG" || warn "MariaDB accounts: see $COCKPIT_LOG"
        fi
    done < <(items db-globals)
    while IFS=$'\t' read -r f name m; do
        [ -n "$f" ] || continue
        if [ "$(meta "$m" engine)" = postgres ]; then
            runuser -u postgres -- psql -q -d postgres -c "CREATE DATABASE \"${name//\"/\"\"}\"" >/dev/null 2>&1 || true
            zstd -dc "$SETDIR/$f" | runuser -u postgres -- psql -q -d "$name" >/dev/null 2>>"$COCKPIT_LOG" && ok "postgres $name" || warn "postgres $name: see $COCKPIT_LOG"
        elif [ -n "$MYSQL" ]; then
            printf 'CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n' "${name//\`/\`\`}" | "$MYSQL" --protocol=socket -uroot
            zstd -dc "$SETDIR/$f" | "$MYSQL" --protocol=socket -uroot "$name" 2>>"$COCKPIT_LOG" && ok "mariadb $name" || warn "mariadb $name: see $COCKPIT_LOG"
        fi
    done < <(items database)
fi

# ------------------------------------------------------------------ 5. websites

if want sites; then
    info "Websites"
    while IFS=$'\t' read -r f name m; do
        [ -n "$f" ] || continue
        owner=$(meta "$m" owner); path=$(meta "$m" path)
        case "$path" in /var/www/users/*/sites/*) ;; *) warn "site $name: unexpected path $path, skipped"; continue ;; esac
        install -d "$path"
        tar --zstd -xf "$SETDIR/$f" -C "$path" --no-same-owner
        chown -R "cp-$owner:cp-$owner" "$path" 2>/dev/null || warn "site $name: owner cp-$owner missing"
        ok "site $name"
    done < <(items site)
    # app sites (phase 12 F9): their units come with the configuration; runtimes are downloaded again
    if [ -d "$EX/etc/systemd/system" ]; then
        for u in "$EX"/etc/systemd/system/neximus-app-*.service; do
            [ -f "$u" ] || continue
            app=$(basename "$u" .service); app=${app#neximus-app-}
            cp -a "$u" /etc/systemd/system/
            owner=$(sed -n 's/^User=cp-//p' "$u" | head -1)
            [ -f "/etc/neximus/apps/$app.env" ] && [ -n "$owner" ] && chgrp "cp-$owner" "/etc/neximus/apps/$app.env" 2>/dev/null
            node=$(sed -n 's#.*/opt/cockpit/runtimes/node/\([0-9]*\)/bin.*#\1#p' "$u" | head -1)
            if [ -n "$node" ] && [ ! -x "/opt/cockpit/runtimes/node/$node/bin/node" ]; then
                agent "{\"op\":\"app_runtime_install\",\"runtime\":\"node\",\"version\":\"$node\"}" || warn "Node.js $node for app $app"
            fi
            py=$(sed -n 's/^Description=.*(python)$/python/p' "$u" | head -1)
            [ -n "$py" ] && warn "app $app (Python): rebuild it from the panel to recreate its virtualenv"
            ok "app $app"
        done
        systemctl daemon-reload
    fi
fi

# ------------------------------------------------------------------ 6. mail

if want mail && [ -n "$(items mail-config mail-vmail mail-db)" ]; then
    info "Mail"
    if [ "$HOSTFAM" = debian ]; then
        echo "postfix postfix/main_mailer_type select No configuration" | debconf-set-selections
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q postfix postfix-sqlite dovecot-imapd dovecot-lmtpd dovecot-pop3d \
            dovecot-sieve dovecot-managesieved dovecot-sqlite rspamd redis-server >>"$COCKPIT_LOG" 2>&1 || warn "mail packages: see $COCKPIT_LOG"
    else
        # repositories (rspamd.com, EPEL) and package names differ per family: the mail installer knows them; the
        # configuration it writes is replaced by the old server's right after
        "$REL/scripts/install.sh" --yes --only-mail >>"$COCKPIT_LOG" 2>&1 || warn "mail server install: see $COCKPIT_LOG"
    fi
    systemctl stop postfix dovecot rspamd 2>/dev/null || true
    while IFS=$'\t' read -r f _ m; do
        tar --zstd -xpf "$SETDIR/$f" -C /
        if [ -f /www/server/redis/redis.conf ]; then
            warn "rspamd used aaPanel's Redis (/www/server/redis): point /etc/rspamd/local.d/redis.conf at redis-server"
        fi
    done < <(items mail-config)
    while IFS=$'\t' read -r f _ m; do
        dir=$(meta "$m" vmail_dir); uid=$(meta "$m" uid); gid=$(meta "$m" gid)
        getent group vmail >/dev/null || groupadd -g "$gid" vmail 2>/dev/null || groupadd vmail
        id vmail >/dev/null 2>&1 || useradd -u "$uid" -g vmail -d "$dir" -s "${COCKPIT_NOLOGIN:-/usr/sbin/nologin}" -M vmail 2>/dev/null || useradd -g vmail -d "$dir" -s "${COCKPIT_NOLOGIN:-/usr/sbin/nologin}" -M vmail
        install -d "$dir"
        tar --zstd -xpf "$SETDIR/$f" -C "$dir" --numeric-owner
        ok "mailboxes in $dir"
    done < <(items mail-vmail)
    while IFS=$'\t' read -r f _ m; do
        db=$(meta "$m" mail_db)
        [ -n "$db" ] && install -d "$(dirname "$db")" && zstd -q -d -f "$SETDIR/$f" -o "$db" && ok "mail accounts ($db)"
    done < <(items mail-db)
    systemctl restart "${COCKPIT_UNIT_REDIS_SERVER:-redis-server}" rspamd dovecot postfix 2>>"$COCKPIT_LOG" || warn "a mail service did not start: see journalctl"
fi

# ------------------------------------------------------------------ 7. Docker

if want docker && [ -n "$(items volume stack)" ]; then
    info "Docker"
    have docker || agent '{"op":"package_install","component":{"name":"docker"}}' || die "Docker could not be installed"
    while IFS=$'\t' read -r f name m; do
        docker volume inspect "$name" >/dev/null 2>&1 || docker volume create "$name" >/dev/null
        mp=$(docker volume inspect -f '{{.Mountpoint}}' "$name")
        tar --zstd -xpf "$SETDIR/$f" -C "$mp" --numeric-owner
        ok "volume $name"
    done < <(items volume)
    stacks=()
    while IFS=$'\t' read -r f name m; do
        dir=$(meta "$m" dir)
        case "$dir" in /*/*) ;; *) warn "stack $name: bad folder $dir"; continue ;; esac
        install -d "$dir"
        tar --zstd -xpf "$SETDIR/$f" -C "$dir"
        stacks+=("$dir")
        ok "stack $name → $dir"
    done < <(items stack)
    for dir in "${stacks[@]}"; do
        (cd "$dir" && docker compose up -d >>"$COCKPIT_LOG" 2>&1) && ok "started $dir" \
            || warn "$dir did not start (images built on the old server must be built again): see $COCKPIT_LOG"
    done
    [ -n "$(items container-db)" ] && info "Database containers were restored from their volumes; their logical dumps (cdb-*.sql.zst) stay in $SETDIR if needed."
fi

# ------------------------------------------------------------------ 8. services + health

# SELinux (RHEL): files copied or unpacked from the set get the labels of where they are now
if have selinuxenabled && selinuxenabled && have restorecon; then
    for p in /etc/neximus /var/lib/neximus /etc/nginx /etc/letsencrypt /etc/opt/remi /etc/pure-ftpd /etc/fail2ban \
             /etc/cron.d /var/spool/cron /var/www/users /var/lib/neximus-webmail /etc/postfix /etc/dovecot /etc/rspamd \
             $(items mail-vmail mail-db | while IFS=$'\t' read -r _ _ m; do meta "$m" vmail_dir; meta "$m" mail_db; done); do
        [ -e "$p" ] && { restorecon -RF "$p" 2>>"$COCKPIT_LOG" || warn "restorecon $p"; }
    done
fi

info "Starting services"
case "$HOSTFAM" in
    rhel)
        for v in /etc/opt/remi/php*/php-fpm.d; do
            [ -d "$v" ] || continue
            tag=$(basename "$(dirname "$v")")
            [ -x "/opt/remi/$tag/root/usr/sbin/php-fpm" ] || continue
            systemctl restart "$tag-php-fpm" 2>>"$COCKPIT_LOG" || warn "$tag-php-fpm did not start"
        done ;;
    arch)
        for u in php-fpm php-fpm-legacy; do
            [ -x "/usr/bin/$u" ] || continue
            systemctl restart "$u" 2>>"$COCKPIT_LOG" || warn "$u did not start"
        done ;;
    *)
        for v in /etc/php/*/fpm; do
            [ -d "$v" ] || continue
            ver=$(basename "$(dirname "$v")")
            systemctl restart "php$ver-fpm" 2>>"$COCKPIT_LOG" || warn "php$ver-fpm did not start"
        done ;;
esac
if nginx -t >>"$COCKPIT_LOG" 2>&1; then systemctl reload nginx || systemctl restart nginx; else warn "nginx -t failed: see $COCKPIT_LOG"; fi
systemctl restart "${COCKPIT_FTP_UNIT:-pure-ftpd}" 2>/dev/null || true
systemctl restart neximus-agent neximus-panel 2>>"$COCKPIT_LOG" || warn "the panel did not start"
systemctl restart neximus-webmail 2>/dev/null || true
for u in /etc/systemd/system/neximus-app-*.service; do
    [ -f "$u" ] || continue
    systemctl enable --now "$(basename "$u")" 2>>"$COCKPIT_LOG" || warn "$(basename "$u") did not start (build the app from the panel)"
done

info "Health report"
for s in nginx mariadb postgresql "${COCKPIT_FTP_UNIT:-pure-ftpd}" neximus-agent neximus-panel neximus-webmail postfix dovecot rspamd "${COCKPIT_UNIT_REDIS_SERVER:-redis-server}" docker; do
    systemctl list-unit-files "$s.service" >/dev/null 2>&1 || continue
    state=$(systemctl is-active "$s" 2>/dev/null || true)
    [ "$state" = inactive ] && ! systemctl is-enabled --quiet "$s" 2>/dev/null && continue
    printf '  %-16s %s\n' "$s" "$state"
done
FWTXT="not restored"; [ "$WITH_FW" = 1 ] && FWTXT="restored"
OLDIP=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["public_ipv4"])' "$SETDIR/manifest.json")
cat <<EOF

Next steps:
  - point DNS records from ${OLDIP:-the old IP} to this server's IP, then renew certificates from the panel if needed
  - open the panel: https://$(primary_ip):7843 (same users and passwords as before)
  - check firewall rules (${COCKPIT_FIREWALL:-ufw} rules were $FWTXT), Telegram, backup destinations
  - the fetched set stays in ${SETDIR}; remove it when everything works
EOF
ok "restore finished (log: $COCKPIT_LOG)"
