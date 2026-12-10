#!/usr/bin/env bash
# "Force HTTPS" behind Cloudflare with SSL mode Flexible: Cloudflare talks plain http to the server while the visitor
# is on https. The server must serve that request (no redirect loop) and tell the app it was https, but only when
# the request really comes from Cloudflare's ranges; everyone else still gets the 301, and ACME stays on port 80.
. "$(dirname "$0")/lib.sh"

need_panel
have openssl || skip "no openssl"
have python3 || skip "no python3"
CF=173.245.48.10 # in Cloudflare's 173.245.48.0/20
ip addr add "$CF/32" dev lo 2>/dev/null || ip addr show dev lo | grep -q "$CF/" || skip "cannot add a Cloudflare-range address here"

step "upstream that echoes X-Forwarded-Proto"
PORT=18090
pkill -f "nxt-echo-$PORT" 2>/dev/null || true
cat >/root/nxt-echo.py <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = ("proto=" + (self.headers.get("X-Forwarded-Proto") or "-")).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
(exec -a "nxt-echo-$PORT" python3 /root/nxt-echo.py "$PORT" >/dev/null 2>&1 &)
for _ in $(seq 1 20); do curl -fs "http://127.0.0.1:$PORT/" >/dev/null && break; sleep 0.3; done

step "proxy with an imported certificate and force HTTPS"
dom="flex.$T_DOMAIN"
d=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=$dom" -addext "subjectAltName=DNS:$dom" -keyout "$d/k.pem" -out "$d/c.pem" 2>/dev/null || fail "openssl"
api GET /api/proxies
old=$(jq -r '(if type == "array" then . else (.proxies // .items // []) end)[] | select(.name == "nxt-flex") | .id' <<<"$API_BODY" | head -n1)
[ -n "$old" ] && api DELETE "/api/proxies/$old"
api GET /api/certificates
oldc=$(jq -r '(if type == "array" then . else (.certificates // .items // []) end)[] | select(.name == "nxt-flex") | .id' <<<"$API_BODY" | head -n1)
[ -n "$oldc" ] && api DELETE "/api/certificates/$oldc"
api_ok POST /api/certificates/import "$(jq -nc --rawfile c "$d/c.pem" --rawfile k "$d/k.pem" '{name: "nxt-flex", cert_pem: $c, key_pem: $k}')"
cert=$(jq -r .id <<<"$API_BODY")
api_ok POST /api/proxies "$(jq -nc --arg d "$dom" --argjson p "$PORT" '{name: "nxt-flex", domains: [$d], target_kind: "port", scheme: "http", upstream_host: "127.0.0.1", upstream_port: $p, force_https: true}')"
id=$(jq -r .id <<<"$API_BODY")
api_ok PUT "/api/proxies/$id" "$(jq -nc --argjson c "$cert" '{cert_id: $c, force_https: true}')"
rm -rf "$d"
sleep 1

# code and body of one request on port 80 / 443 (to $3, from $4 when given), extra curl args after
req() {
    local scheme=$1 path=$2 to=$3 from=$4; shift 4
    local port=80; [ "$scheme" = https ] && port=443
    curl -sk --max-time 10 ${from:+--interface "$from"} --resolve "$dom:$port:$to" -o /tmp/nxt-flex.body -w "%{http_code}" "$@" "$scheme://$dom$path"
    printf ' %s' "$(head -c 100 /tmp/nxt-flex.body)"
}
check() { # label expected-prefix got
    case "$3" in "$2"*) echo "ok   $1: $3" ;; *) fail "$1: expected '$2…', got '$3'" ;; esac
}
check "visitor on http" "301" "$(req http / 127.0.0.1 '')"
check "https" "200 proto=https" "$(req https / 127.0.0.1 '')"
check "ACME on port 80 is not redirected" "404" "$(req http /.well-known/acme-challenge/nxt-none 127.0.0.1 '')"
check "Cloudflare Flexible (visitor on https)" "200 proto=https" "$(req http / "$CF" "$CF" -H 'CF-Visitor: {"scheme":"https"}')"
check "Cloudflare, visitor on http" "301" "$(req http / "$CF" "$CF" -H 'CF-Visitor: {"scheme":"http"}')"
check "CF-Visitor from outside Cloudflare is ignored" "301" "$(req http / 127.0.0.1 '' -H 'CF-Visitor: {"scheme":"https"}')"
check "X-Forwarded-Proto from a visitor is replaced" "200 proto=https" "$(req https / 127.0.0.1 '' -H 'X-Forwarded-Proto: http')"

api DELETE "/api/proxies/$id"
api DELETE "/api/certificates/$cert"
pkill -f "nxt-echo-$PORT" 2>/dev/null || true
pass "force HTTPS works behind Cloudflare Flexible without opening plain http to others"
