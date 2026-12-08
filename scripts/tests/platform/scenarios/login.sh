#!/usr/bin/env bash
# API login over https://127.0.0.1:7843 with the generated admin password; a wrong password is refused.
. "$(dirname "$0")/lib.sh"

need_panel
[ -s "$(pw_file)" ] || fail "no admin password file ($(pw_file))"

step "wrong password is refused"
code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 30 -X POST -H 'Content-Type: application/json' \
       --data-binary "$(jq -nc --arg u "$(admin_user)" '{username: $u, password: "not-the-password"}')" "$PANEL_URL/api/auth/login")
echo "HTTP $code"
[ "$code" = 401 ] || fail "wrong password -> HTTP $code (expected 401)"

step "login as $(admin_user)"
rm -f "$STATE/token"
login || fail "login failed"
jq . "$STATE/login.json"
[ "$(jq -r '.user.role' "$STATE/login.json")" = admin ] || fail "logged in user is not an admin"

step "GET /api/auth/me with the token"
api_ok GET /api/auth/me
echo "$API_BODY" | jq -c '{username, role}'
[ "$(jq -r '.username // .user.username' <<<"$API_BODY")" = "$(admin_user)" ] || fail "/api/auth/me is not $(admin_user)"

step "GET /api/system/info"
api_ok GET /api/system/info
echo "${API_BODY:0:600}"
pass "login as $(admin_user) over $PANEL_URL"
