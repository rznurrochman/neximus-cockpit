# shellcheck shell=bash
# Helpers for the scenarios (sourced; runs inside the test container as root).
# A scenario ends with pass (exit 0), skip REASON (exit 77) or fail REASON (exit 1); run.sh reads the exit code
# and the last "PASS|SKIP|FAIL: reason" line.
set -uo pipefail

NXTEST_TARGET=${NXTEST_TARGET:-unknown}
NXTEST_FAMILY=${NXTEST_FAMILY:-unknown}
NXTEST_OS_ID=${NXTEST_OS_ID:-}
NXTEST_MAJOR=${NXTEST_MAJOR:-}
NXTEST_STREAM=${NXTEST_STREAM:-0}
STATE=/root/nxtest-state
mkdir -p "$STATE"
PANEL_PORT=${NXTEST_PANEL_PORT:-7843}
PANEL_URL=https://127.0.0.1:$PANEL_PORT
# test data (documentation domains only)
T_TENANT=nxtuser
T_PASS='Nxtest-Pass-2026x'
T_DOMAIN=nxtest.example.com

pass() { echo "PASS${1:+: $*}"; exit 0; }
skip() { echo "SKIP: $*"; exit 77; }
fail() { echo "FAIL: $*"; exit 1; }
step() { echo; echo "--- $*"; }
have() { command -v "$1" >/dev/null 2>&1; }

# ------------------------------------------------------------------ release

# unpack the mounted tarball once (into /opt/nxtest-release/<top dir>); prints the release dir
release_dir() {
    [ -f /nxtest/release.tar.gz ] || return 1
    local top
    top=$(tar -tzf /nxtest/release.tar.gz | head -n1 | cut -d/ -f1)
    if [ ! -d "/opt/nxtest-release/$top" ]; then
        mkdir -p /opt/nxtest-release
        tar -C /opt/nxtest-release -xzf /nxtest/release.tar.gz >&2 || return 1
        if [ "${NXTEST_REPO_SCRIPTS:-0}" = 1 ]; then
            echo "nxtest: working-tree scripts/ and packaging/ copied over the release" >&2
            cp -a /nxtest/repo/scripts/. "/opt/nxtest-release/$top/scripts/"
            cp -a /nxtest/repo/packaging/. "/opt/nxtest-release/$top/packaging/"
        fi
    fi
    printf '%s\n' "/opt/nxtest-release/$top"
}

need_release() {
    # shellcheck disable=SC2034  # REL is used by the scenarios
    REL=$(release_dir) || skip "no release tarball mounted (build one with scripts/build-release.sh or pass --tarball)"
}

# the OS-level prefix of the release in the tarball / on this host: neximus (0.2+) or cockpit (0.1)
release_prefix() {
    if [ -x "$1/bin/neximus-agent" ]; then echo neximus; elif [ -x "$1/bin/cockpit-agent" ]; then echo cockpit; else return 1; fi
}

host_prefix() {
    if [ -x /usr/local/bin/neximus-agent ]; then echo neximus; elif [ -x /usr/local/bin/cockpit-agent ]; then echo cockpit; else return 1; fi
}

# installer output that means "this OS is not supported by this installer (yet)"
unsupported_os_in() {
    grep -qE 'Supported: Ubuntu|is not supported|not supported on this (OS|system|platform)|unsupported (OS|distribution)' "$1"
}

# ------------------------------------------------------------------ panel

panel_installed() {
    local p
    p=$(host_prefix) || return 1
    case "$p" in
        neximus) systemctl is-active --quiet neximus-panel.service ;;
        cockpit) systemctl is-active --quiet cockpit.service ;;
    esac
}

need_panel() {
    panel_installed || skip "panel not installed or not running (the install scenario failed or was not run)"
}

admin_user() { sed -n 's/^user: //p' "$(pw_file)" 2>/dev/null | head -n1; }
admin_pass() { sed -n 's/^password: //p' "$(pw_file)" 2>/dev/null | head -n1; }
pw_file() {
    local f
    for f in /root/neximus-admin-password.txt /root/cockpit-admin-password.txt; do
        [ -f "$f" ] && { echo "$f"; return 0; }
    done
    echo /root/neximus-admin-password.txt
}

# API_CODE / API_BODY of the last call; every call is appended to $STATE/api.log (no passwords: bodies of
# requests are not logged)
API_CODE=""
API_BODY=""
api() { # METHOD PATH [JSON]
    local method=$1 path=$2 data=${3:-} out
    local args=(-sk -X "$method" -H "Authorization: Bearer $(token)" -H 'Accept: application/json' --max-time 600
                -w '\n%{http_code}')
    [ -n "$data" ] && args+=(-H 'Content-Type: application/json' --data-binary "$data")
    out=$(curl "${args[@]}" "$PANEL_URL$path" 2>&1)
    API_CODE=${out##*$'\n'}
    API_BODY=${out%$'\n'*}
    printf '%s %s %s -> %s %s\n' "$(date +%T)" "$method" "$path" "$API_CODE" "${API_BODY:0:300}" >>"$STATE/api.log"
    case "$API_CODE" in 2??) return 0 ;; *) return 1 ;; esac
}

# like api, but a non-2xx answer fails the scenario
api_ok() {
    api "$@" || fail "$1 $2 -> HTTP $API_CODE: ${API_BODY:0:400}"
}

# The login limiter allows 10 attempts per IP in 15 minutes: one login per 10 minutes, shared by all scenarios.
token() {
    local f=$STATE/token
    if [ -s "$f" ] && [ $(( $(date +%s) - $(stat -c %Y "$f") )) -lt 600 ]; then
        cat "$f"
        return 0
    fi
    login >/dev/null || return 1
    cat "$f"
}

login() {
    local user pass body code out
    user=$(admin_user); pass=$(admin_pass)
    [ -n "$user" ] && [ -n "$pass" ] || { echo "no admin password file ($(pw_file))" >&2; return 1; }
    body=$(jq -nc --arg u "$user" --arg p "$pass" '{username: $u, password: $p}')
    out=$(curl -sk --max-time 60 -X POST -H 'Content-Type: application/json' --data-binary "$body" -w '\n%{http_code}' \
          "$PANEL_URL/api/auth/login")
    code=${out##*$'\n'}; body=${out%$'\n'*}
    printf '%s POST /api/auth/login -> %s\n' "$(date +%T)" "$code" >>"$STATE/api.log"
    [ "$code" = 200 ] || { echo "login: HTTP $code ${body:0:300}" >&2; return 1; }
    jq -er '.access_token' <<<"$body" >"$STATE/token.new" || { echo "login: no access_token" >&2; return 1; }
    mv "$STATE/token.new" "$STATE/token"
    printf '%s\n' "$body" | jq -c 'del(.access_token)' >"$STATE/login.json"
}

# poll /api/jobs/<id> until it is not running; prints the final job JSON
wait_job() { # ID [TIMEOUT]
    local id=$1 limit=${2:-1800} t0 errs=0
    t0=$(date +%s)
    while :; do
        # an nginx reload (the panel reloads it on its own, e.g. after the country data update) can drop one
        # request: only consecutive failures count
        if ! api GET "/api/jobs/$id"; then
            errs=$((errs + 1))
            [ "$errs" -lt 10 ] || { echo "job $id: HTTP $API_CODE ${API_BODY:0:200} (10 times in a row)" >&2; return 1; }
            sleep 3
            continue
        fi
        errs=0
        [ "$(jq -r '.status' <<<"$API_BODY")" != running ] && { printf '%s\n' "$API_BODY"; return 0; }
        [ $(( $(date +%s) - t0 )) -lt "$limit" ] || { echo "job $id: still running after ${limit}s" >&2; return 1; }
        sleep 3
    done
}

# the test tenant (a panel user with a Linux account): sets TENANT_ID
ensure_tenant() {
    TENANT_ID=""
    api_ok GET /api/admin/users
    TENANT_ID=$(jq -r --arg u "$T_TENANT" '(if type == "array" then . else (.users // .items // []) end)[] | select(.username == $u) | .id' \
         <<<"$API_BODY" | head -n1)
    if [ -z "$TENANT_ID" ]; then
        api_ok POST /api/admin/users "$(jq -nc --arg u "$T_TENANT" --arg p "$T_PASS" '{username: $u, password: $p, role: "user", email: "nxtuser@example.com"}')"
        TENANT_ID=$(jq -r '.id' <<<"$API_BODY")
    fi
    [ -n "$TENANT_ID" ] && [ "$TENANT_ID" != null ] || fail "no tenant id"
    id -u "cp-$T_TENANT" >/dev/null 2>&1 || id -u "$T_TENANT" >/dev/null 2>&1 || fail "tenant $T_TENANT has no Linux user"
    echo "tenant $T_TENANT id $TENANT_ID"
}

# installed PHP versions as the panel sees them: sets PHP_INSTALLED (array)
php_installed() {
    api_ok GET /api/php/versions
    mapfile -t PHP_INSTALLED < <(jq -r '.installed[] | if type == "object" then (.version // .id) else . end' <<<"$API_BODY")
    echo "PHP installed: ${PHP_INSTALLED[*]:-none}"
}

# a PHP site of the test tenant for one PHP version: sets SITE_ID SITE_NAME SITE_DOMAIN SITE_ROOT
ensure_php_site() { # OWNER_ID VERSION
    local owner=$1 v=$2
    SITE_NAME="nxt-php${v//./}"
    SITE_DOMAIN="php${v//./}.$T_DOMAIN"
    SITE_ROOT="/var/www/users/$T_TENANT/sites/$SITE_NAME/public_html"
    api_ok GET /api/websites
    SITE_ID=$(jq -r --arg n "$SITE_NAME" '(if type == "array" then . else (.websites // .items // []) end)[] | select(.name == $n) | .id' \
         <<<"$API_BODY" | head -n1)
    if [ -z "$SITE_ID" ]; then
        api_ok POST /api/websites "$(jq -nc --arg n "$SITE_NAME" --arg d "$SITE_DOMAIN" --arg v "$v" --argjson o "$owner" \
            '{name: $n, kind: "php", domains: [$d], php_version: $v, owner_id: $o, force_https: false}')"
        SITE_ID=$(jq -r '.id' <<<"$API_BODY")
    fi
    [ -n "$SITE_ID" ] && [ "$SITE_ID" != null ] || fail "site $SITE_NAME: no id"
    echo "site $SITE_NAME id $SITE_ID ($SITE_DOMAIN, $SITE_ROOT)"
}

# write a file into a site as the tenant's Linux user (what an FTP upload would produce)
put_site_file() { # DOCROOT NAME CONTENT
    local u="cp-$T_TENANT"
    id -u "$u" >/dev/null 2>&1 || u=$T_TENANT
    mkdir -p "$1"
    printf '%s\n' "$3" >"$1/$2"
    chown "$u:" "$1/$2" 2>/dev/null || chown "$u" "$1/$2"
    chmod 644 "$1/$2"
}

# GET through nginx on port 80 with a Host header; prints the body
http_get() { # HOST PATH
    curl -s --max-time 60 -H "Host: $1" "http://127.0.0.1$2"
}
