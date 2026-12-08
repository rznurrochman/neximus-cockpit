#!/usr/bin/env bash
# Run as root inside a RHEL-family test VM after the scenarios: SELinux must be enforcing, no AVC denial since
# boot, and the panel's paths must carry the labels of design §5 (matchpathcon -V: label on disk = policy).
#
#   sudo bash avc-check.sh            exit 0 = clean, 1 = denials or wrong labels
set -uo pipefail
rc=0
say() { printf '%s\n' "$*"; }

if ! command -v getenforce >/dev/null; then
    say "SKIP: no SELinux tools (not a RHEL-family host)"
    exit 0
fi
mode=$(getenforce)
say "SELinux: $mode"
[ "$mode" = Enforcing ] || { say "FAIL: SELinux is $mode, the test needs Enforcing"; rc=1; }

say "--- AVC / USER_AVC since boot"
if command -v ausearch >/dev/null; then
    out=$(ausearch -m AVC,USER_AVC -ts boot -i 2>&1)
    if grep -q '<no matches>' <<<"$out" || [ -z "$out" ]; then
        say "none"
    else
        printf '%s\n' "$out" | tail -n 80
        say "FAIL: AVC denials (a module for them: ausearch -m AVC -ts boot --raw | audit2allow -m nxtest)"
        rc=1
    fi
else
    say "FAIL: ausearch missing (dnf install audit)"
    rc=1
fi

say "--- labels (matchpathcon -V)"
paths=(
    /usr/local/bin/neximus /usr/local/bin/neximus-agent /usr/local/bin/neximus-webmail
    /etc/neximus /var/lib/neximus /run/neximus /run/neximus/agent.sock
    /etc/nginx/neximus /etc/nginx/conf.d/neximus.conf /var/log/nginx /var/lib/neximus/acme
    /var/www/users
)
# every tenant's home, sites and logs
for d in /var/www/users/*/ /var/www/users/*/sites/*/ /var/www/users/*/logs/; do [ -e "$d" ] && paths+=("${d%/}"); done
for p in "${paths[@]}"; do
    [ -e "$p" ] || continue
    if command -v matchpathcon >/dev/null; then
        r=$(matchpathcon -V "$p" 2>&1)
        say "$r"
        grep -q 'verified' <<<"$r" || rc=1
    else
        say "$(ls -Zd "$p")"
    fi
done

say "--- booleans and ports"
getsebool httpd_can_network_connect httpd_can_network_connect_db httpd_can_sendmail ftpd_full_access 2>/dev/null
semanage port -l 2>/dev/null | grep -E '\b(7843|7800|8081|8088)\b' || say "(no custom port labels listed)"
semodule -l 2>/dev/null | grep -iE 'neximus|cockpit' || say "(no neximus/cockpit policy module loaded)"

[ "$rc" = 0 ] && say "PASS: enforcing, no AVC, labels verified" || say "FAIL"
exit "$rc"
