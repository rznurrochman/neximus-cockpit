#!/usr/bin/env bash
# An FTP account for a site (API), then a passive-mode upload over explicit TLS (curl; lftp too when present):
# the file must land in the site's folder, owned by the tenant's Linux user.
. "$(dirname "$0")/lib.sh"

need_panel
# Arch runs Pure-FTPd in a Docker container (design §6); Debian/RHEL natively
# (grep reads a here-string: `cmd | grep -q` under pipefail fails at random when grep exits early)
if ! grep -qE '^(neximus-|cockpit-)?pure-ftpd' <<<"$(systemctl list-unit-files --no-legend 2>/dev/null)"; then
    skip "no Pure-FTPd unit on this target (FTP not installed / not ported here yet)"
fi
systemctl list-units --all --no-legend --plain 'pure-ftpd*' '*pure-ftpd*' 2>/dev/null
ensure_tenant
php_installed
ensure_php_site "$TENANT_ID" "${PHP_INSTALLED[0]:-8.3}"

step "FTP account for $SITE_NAME"
login=nxtftp
pw='Nxtest-Ftp-Pass-2026'
api_ok GET /api/ftp
fid=$(jq -r --arg l "$login" '(if type == "array" then . else (.accounts // .items // []) end)[] | select(.login == $l) | .id' <<<"$API_BODY" | head -n1)
[ -n "$fid" ] && api_ok DELETE "/api/ftp/$fid"
api_ok POST "/api/websites/$SITE_ID/ftp" "$(jq -nc --arg l "$login" --arg p "$pw" '{login: $l, password: $p, note: "nxtest"}')"
echo "$API_BODY" | jq -c .
api GET /api/ftp/info && echo "ftp info: $API_BODY"

src=$(mktemp)
echo "nxtest ftp upload $(date +%s)" >"$src"
want_owner=cp-$T_TENANT; id -u "$want_owner" >/dev/null 2>&1 || want_owner=$T_TENANT

step "curl: passive upload (explicit TLS when offered)"
ok=0
for _ in 1 2 3 4 5; do
    # --ftp-skip-pasv-ip: the server may announce its public address for passive mode; use the control connection's
    if curl -sS --max-time 60 --ftp-pasv --ftp-skip-pasv-ip --ssl -k -u "$login:$pw" -T "$src" \
            "ftp://127.0.0.1/nxtest-ftp.txt"; then ok=1; break; fi
    sleep 3
done
[ "$ok" = 1 ] || fail "FTP upload with curl failed (journalctl -u pure-ftpd)"
dest=$SITE_ROOT/../nxtest-ftp.txt
[ -f "$dest" ] || dest=$(find "/var/www/users/$T_TENANT/sites/$SITE_NAME" -name nxtest-ftp.txt | head -n1)
[ -n "$dest" ] && [ -f "$dest" ] || fail "uploaded file not found under /var/www/users/$T_TENANT/sites/$SITE_NAME"
cmp -s "$src" "$dest" || fail "uploaded file differs"
owner=$(stat -c %U "$dest")
echo "landed: $dest (owner $owner, mode $(stat -c %a "$dest"))"
[ "$owner" = "$want_owner" ] || fail "uploaded file owned by $owner, expected $want_owner"

step "curl: listing"
curl -sS --max-time 60 --ftp-pasv --ftp-skip-pasv-ip --ssl -k -u "$login:$pw" "ftp://127.0.0.1/" | tee "$STATE/ftp-list.txt"
grep -q nxtest-ftp.txt "$STATE/ftp-list.txt" || fail "listing does not show the upload"

step "wrong password is refused"
if curl -sS --max-time 30 --ftp-pasv --ftp-skip-pasv-ip --ssl -k -u "$login:wrong-password" "ftp://127.0.0.1/" >/dev/null 2>&1; then
    fail "login with a wrong password worked"
fi

if have lftp; then
    step "lftp: passive upload"
    lftp -u "$login,$pw" -e "set ftp:passive-mode on; set ftp:ignore-pasv-address on; set ssl:verify-certificate no; put $src -o nxtest-lftp.txt; ls; bye" \
        127.0.0.1 || fail "lftp upload failed"
fi
rm -f "$src"
pass "FTP login $login, passive upload as $owner"
