#!/usr/bin/env bash
# Automatic security updates through the panel (Health → Updates): switch on with an extra exclusion, check the
# file the platform uses, switch back to how it was.
#   Debian/Ubuntu: unattended-upgrades drop-in /etc/apt/apt.conf.d/52neximus-unattended
#   Rocky/Alma/RHEL: dnf-automatic, /etc/dnf/automatic.conf (upgrade_type = security, apply_updates = yes,
#                    exclude = ...), dnf-automatic.timer enabled
#   CentOS Stream, Arch: notify only (no file; the panel must say so instead of pretending)
. "$(dirname "$0")/lib.sh"

need_panel

step "GET /api/health/updates"
api_ok GET /api/health/updates
before=$API_BODY
echo "$before" | jq -c '.unattended'
was_enabled=$(jq -r '.unattended.enabled // false' <<<"$before")
was_list=$(jq -c '.unattended.blacklist // []' <<<"$before")

# an exclusion in the syntax of the platform (Debian: regex, RHEL: glob)
case "$NXTEST_FAMILY" in
    debian) extra='^nxtest-pkg' ;;
    *) extra='nxtest-pkg*' ;;
esac

notify_only=0
[ "$NXTEST_FAMILY" = arch ] && notify_only=1
[ "$NXTEST_FAMILY" = rhel ] && [ "$NXTEST_STREAM" = 1 ] && notify_only=1

step "PUT enabled=true (+ $extra)"
body=$(jq -nc --arg x "$extra" --argjson l "$was_list" '{enabled: true, blacklist: ($l + [$x] | unique)}')
if ! api PUT /api/health/updates "$body"; then
    if [ "$notify_only" = 1 ] && [[ "$API_CODE" =~ ^(400|409|422)$ ]]; then
        echo "refused on a notify-only platform: ${API_BODY:0:300}"
        pass "notify-only platform: the panel refuses automatic installs (HTTP $API_CODE)"
    fi
    fail "PUT /api/health/updates -> HTTP $API_CODE: ${API_BODY:0:400}"
fi
echo "$API_BODY" | jq -c '.unattended'

restore() {
    api PUT /api/health/updates "$(jq -nc --argjson e "$was_enabled" --argjson l "$was_list" '{enabled: $e, blacklist: $l}')" ||
        echo "warning: could not restore the update settings (HTTP $API_CODE)"
}
trap restore EXIT

step "on-disk configuration"
case "$NXTEST_FAMILY" in
    debian)
        f=/etc/apt/apt.conf.d/52neximus-unattended
        [ -f "$f" ] || f=/etc/apt/apt.conf.d/52cockpit-unattended
        [ -f "$f" ] || fail "no unattended-upgrades drop-in written"
        cat "$f"
        grep -qF 'nxtest-pkg' "$f" || fail "$f lacks the extra exclusion"
        grep -q 'nxtest-pkg' <<<"$(apt-config dump 2>/dev/null)" || fail "apt-config does not see the exclusion"
        ;;
    rhel)
        if [ "$notify_only" = 1 ]; then
            [ -f /etc/dnf/automatic.conf ] && grep -qE '^apply_updates *= *yes' /etc/dnf/automatic.conf &&
                fail "CentOS Stream must stay notify-only, but automatic.conf applies updates"
            [ "$(systemctl is-enabled dnf-automatic.timer 2>/dev/null)" = enabled ] &&
                fail "dnf-automatic.timer enabled on CentOS Stream (notify-only)"
        else
            f=/etc/dnf/automatic.conf
            [ -f "$f" ] || fail "no $f"
            grep -vE '^\s*(#|$)' "$f"
            grep -qE '^upgrade_type *= *security' "$f" || fail "$f: upgrade_type is not security"
            grep -qE '^apply_updates *= *yes' "$f" || fail "$f: apply_updates is not yes"
            grep -qE '^reboot *= *never' "$f" || grep -q '^reboot' "$f" || echo "(no reboot = line: dnf default)"
            grep -E '^exclude *=' "$f" | grep -F 'nxtest-pkg*' >/dev/null || fail "$f: exclude lacks nxtest-pkg*"
            grep -E '^exclude *=' "$f" | grep -iE 'mariadb' >/dev/null || fail "$f: the critical exclusions (MariaDB...) are missing"
            [ "$(systemctl is-enabled dnf-automatic.timer 2>/dev/null)" = enabled ] || fail "dnf-automatic.timer not enabled"
        fi
        ;;
    arch)
        systemctl list-timers --all --no-pager | grep -iE 'neximus|update' || true
        ;;
esac

step "GET /api/health/updates (the panel reads back what it wrote)"
api_ok GET /api/health/updates
echo "$API_BODY" | jq -c '.unattended'
if [ "$NXTEST_FAMILY" = debian ] && [ "$(jq -r '.unattended.installed' <<<"$API_BODY")" = false ]; then
    fail "unattended-upgrades is not installed (install.sh does not install it), yet the panel accepted enabled=true"
fi
[ "$(jq -r '.unattended.enabled' <<<"$API_BODY")" = true ] || [ "$notify_only" = 1 ] || fail "panel does not report enabled"
jq -e --arg x "$extra" '.unattended.blacklist | index($x)' <<<"$API_BODY" >/dev/null || [ "$notify_only" = 1 ] ||
    fail "panel does not report the exclusion"
pass "auto-update config written and read back ($NXTEST_FAMILY$([ "$notify_only" = 1 ] && echo ', notify only'))"
