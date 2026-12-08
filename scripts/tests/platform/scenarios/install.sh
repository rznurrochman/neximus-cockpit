#!/usr/bin/env bash
# install.sh --yes --admin-user tester (+ NXTEST_INSTALL_ARGS), then the same again (idempotent), then the
# basics: units active, panel answering on :7843, admin password file written.
. "$(dirname "$0")/lib.sh"

need_release
pfx=$(release_prefix "$REL") || fail "no agent binary in $REL/bin"
[ -x "$REL/scripts/install.sh" ] || fail "no scripts/install.sh in $REL"
args=(--yes --admin-user tester)
if [ -n "${NXTEST_INSTALL_ARGS:-}" ]; then
    eval "extra=($NXTEST_INSTALL_ARGS)"
    # shellcheck disable=SC2154
    args+=("${extra[@]}")
fi

for pass_no in 1 2; do
    step "install.sh ${args[*]} (run $pass_no)"
    log=$STATE/install-$pass_no.log
    t0=$(date +%s)
    "$REL/scripts/install.sh" "${args[@]}" </dev/null 2>&1 | tee "$log"
    rc=${PIPESTATUS[0]}
    echo "(run $pass_no: exit $rc after $(( $(date +%s) - t0 ))s)"
    if [ "$rc" != 0 ]; then
        unsupported_os_in "$log" && skip "installer does not support $NXTEST_TARGET yet: $(sed 's/\x1b\[[0-9;]*m//g' "$log" | grep -m1 -oE '(Supported:|[^ ]* ?not supported).*')"
        fail "install.sh run $pass_no exited $rc"
    fi
done

step "after install"
units=("$pfx-agent.service")
[ "$pfx" = neximus ] && units+=(neximus-panel.service) || units+=(cockpit.service)
units+=(nginx.service)
bad=()
for u in "${units[@]}"; do
    s=$(systemctl is-active "$u" 2>&1)
    echo "$u: $s"
    [ "$s" = active ] || bad+=("$u=$s")
done
[ ${#bad[@]} -eq 0 ] || fail "not active: ${bad[*]}"
[ -s "$(pw_file)" ] || fail "no admin password file ($(pw_file))"
[ "$(stat -c %a "$(pw_file)")" = 600 ] || fail "$(pw_file) is not 0600"
[ "$(admin_user)" = tester ] || fail "password file names user '$(admin_user)', not tester"
code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 20 "$PANEL_URL/") || true
echo "GET $PANEL_URL/ -> $code"
[ "$code" = 200 ] || fail "panel answers HTTP $code on $PANEL_URL/"

# Webmail: LoadCredential= cannot work in this container (systemd cannot mount the credentials ramfs here and leaves
# /run/credentials/<unit> 0700 root, so the service user cannot read webmail.toml). TEST-ONLY workaround, never
# shipped: a runtime drop-in hands the file over through a folder the service user owns, which proves the binary and
# its configuration work on this target. systemd < 247 (RHEL 8) uses the legacy layout and needs nothing.
webmail_note=""
if [ "$pfx" = neximus ] && systemctl cat neximus-webmail.service >/dev/null 2>&1; then
    step "webmail (127.0.0.1:7810)"
    wm_code() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://127.0.0.1:7810/api/session 2>/dev/null || true; }
    code=000
    for _ in 1 2 3 4 5; do code=$(wm_code); [ "$code" = 000 ] || break; sleep 2; done
    if [ "$code" = 000 ] && systemd-detect-virt -cq && grep -q '^LoadCredential=' <<<"$(systemctl cat neximus-webmail.service 2>/dev/null)" &&
            grep -q 'webmail.toml: Permission denied' <<<"$(journalctl -u neximus-webmail -n 50 --no-pager 2>/dev/null)"; then
        echo "LoadCredential unusable in this container (/run/credentials/<unit> stays 0700 root): test-only drop-in"
        install -d -m 755 /run/systemd/system/neximus-webmail.service.d
        cat >/run/systemd/system/neximus-webmail.service.d/zz-nxtest-container.conf <<'EOF2'
# nxtest only (scripts/tests/platform/scenarios/install.sh): containers cannot mount the credentials ramfs
[Service]
LoadCredential=
Environment=CREDENTIALS_DIRECTORY=/run/nxtest-webmail
ExecStartPre=+/bin/sh -c 'install -d -m 700 -o neximus-webmail -g neximus-webmail /run/nxtest-webmail && install -m 600 -o neximus-webmail -g neximus-webmail /etc/neximus/webmail.toml /run/nxtest-webmail/webmail.toml'
EOF2
        systemctl daemon-reload
        systemctl restart neximus-webmail.service
        for _ in 1 2 3 4 5 6 7 8 9 10; do code=$(wm_code); [ "$code" = 000 ] || break; sleep 2; done
        webmail_note=" (webmail via the test-only credentials drop-in)"
    fi
    echo "webmail GET /api/session -> $code"
    if [ "$code" = 000 ]; then
        journalctl -u neximus-webmail -n 20 --no-pager
        fail "webmail does not answer on 127.0.0.1:7810"
    fi
fi
systemctl --failed --no-legend --plain
pass "installed twice ($pfx), panel up$webmail_note"
