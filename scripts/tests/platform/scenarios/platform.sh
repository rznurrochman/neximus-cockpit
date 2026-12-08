#!/usr/bin/env bash
# `neximus-agent platform --format json|sh` from the release (runs before anything is installed): the detected
# family / distro / major version must match the target. With an installed panel, GET /api/system/platform too.
. "$(dirname "$0")/lib.sh"

need_release
pfx=$(release_prefix "$REL") || fail "no agent binary in $REL/bin"
agent=$REL/bin/$pfx-agent

step "agent runs on this glibc"
"$agent" --version || fail "$agent does not run here (glibc too old for this build?): $("$agent" --version 2>&1 | head -n2)"

step "$pfx-agent platform --format json"
out=$(timeout 30 "$agent" platform --format json 2>&1)
code=$?
echo "$out"
if [ "$code" != 0 ]; then
    grep -qiE 'usage|unknown|unrecognized' <<<"$out" && skip "this $pfx-agent has no 'platform' subcommand yet (WP0)"
    fail "platform --format json exited $code"
fi
jq -e . >/dev/null <<<"$out" || fail "not JSON"
# the platform object itself, or nested under .platform
P=$(jq -c 'if has("platform") then .platform else . end' <<<"$out")
family=$(jq -r '.family' <<<"$P")
osid=$(jq -r '.id' <<<"$P")
major=$(jq -r '.major' <<<"$P")
stream=$(jq -r '.stream // false' <<<"$P")
[ "$family" = "$NXTEST_FAMILY" ] || fail "family $family, expected $NXTEST_FAMILY"
[ "$osid" = "$NXTEST_OS_ID" ] || fail "id $osid, expected $NXTEST_OS_ID"
[ "$major" = "$NXTEST_MAJOR" ] || fail "major $major, expected $NXTEST_MAJOR"
want_stream=false; [ "$NXTEST_STREAM" = 1 ] && want_stream=true
[ "$stream" = "$want_stream" ] || fail "stream $stream, expected $want_stream"
# facts probed on this host (when the JSON carries them)
facts=$(jq -c '.facts // .host // empty' <<<"$out")
if [ -n "$facts" ]; then
    echo "facts: $facts"
    cg=$(jq -r '.cgroup_v2 // empty' <<<"$facts")
    if [ -n "$cg" ]; then
        real=false; [ -f /sys/fs/cgroup/cgroup.controllers ] && real=true
        [ "$cg" = "$real" ] || fail "facts.cgroup_v2 = $cg, but this host says $real"
    fi
fi

step "$pfx-agent platform --format sh"
sh_out=$(timeout 30 "$agent" platform --format sh 2>&1) || fail "platform --format sh failed: $sh_out"
echo "$sh_out"
# it is meant to be eval'd by install.sh
sh_family=$( eval "$sh_out" >/dev/null 2>&1 || exit 1; echo "${COCKPIT_FAMILY:-${NEXIMUS_FAMILY:-}}" ) ||
    fail "--format sh output does not eval"
[ "$sh_family" = "$NXTEST_FAMILY" ] || fail "--format sh: FAMILY=$sh_family, expected $NXTEST_FAMILY"

if panel_installed; then
    step "GET /api/system/platform"
    if api GET /api/system/platform && jq -e 'type == "object"' >/dev/null 2>&1 <<<"$API_BODY"; then
        echo "$API_BODY"
        f=$(jq -r 'if has("platform") then .platform.family else .family end' <<<"$API_BODY")
        [ "$f" = "$NXTEST_FAMILY" ] || fail "API platform family $f, expected $NXTEST_FAMILY"
    elif [[ "$API_CODE" =~ ^(2..|404)$ ]]; then
        echo "(no /api/system/platform in this panel yet)"
    else
        fail "GET /api/system/platform -> HTTP $API_CODE"
    fi
fi
pass "$family $osid $major (stream=$stream)"
