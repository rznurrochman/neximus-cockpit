#!/usr/bin/env bash
# ModSecurity + OWASP CRS through the API: install (EL10 builds libmodsecurity itself), switch it to "block" for one
# PHP site, then a normal request passes and attacks in the query string and in a JSON body get 403.
. "$(dirname "$0")/lib.sh"

need_panel
ensure_tenant
php_installed
[ ${#PHP_INSTALLED[@]} -gt 0 ] || fail "the panel sees no installed PHP version"
ensure_php_site "$TENANT_ID" "${PHP_INSTALLED[0]}"
put_site_file "$SITE_ROOT" index.php '<?php echo "nxtest waf ok\n";'

step "install ModSecurity"
api_ok POST /api/security/modsecurity/install
job=$(jq -r '.job_id' <<<"$API_BODY")
final=$(wait_job "$job" 5400) || fail "ModSecurity install job did not finish"
if [ "$(jq -r '.status' <<<"$final")" != done ]; then
    jq -r '(.log // [])[-40:][]?' <<<"$final" 2>/dev/null | tail -40
    fail "ModSecurity install: $(jq -c '.error // .result' <<<"$final" | cut -c1-400)"
fi
api_ok GET /api/security/waf
ms=$(jq -c '.modsecurity' <<<"$API_BODY")
echo "status: $ms"
[ "$(jq -r '.installed' <<<"$ms")" = true ] || fail "not installed after the install: $ms"
[ "$(jq -r '.module_loaded' <<<"$ms")" = true ] || fail "module not loaded: $ms"
[ "$(jq -r '.crs_version // empty' <<<"$ms")" != "" ] || fail "no CRS: $ms"

step "ModSecurity on (block) for $SITE_NAME"
api_ok GET "/api/websites/$SITE_ID"
waf=$(jq -c '(.waf // .website.waf) | .modsecurity = "block"' <<<"$API_BODY")
api_ok PUT "/api/websites/$SITE_ID" "$(jq -nc --argjson w "$waf" '{waf: $w}')"
nginx -T 2>/dev/null | grep -q "modsecurity on" || fail "no 'modsecurity on' in the nginx configuration"

code() { curl -s -o /dev/null --max-time 30 -w '%{http_code}' -H "Host: $SITE_DOMAIN" "$@"; }
c=""
for _ in $(seq 1 10); do
    c=$(code "http://127.0.0.1/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
    [ "$c" = 403 ] && break
    sleep 2
done
[ "$c" = 403 ] || fail "XSS in the query string -> HTTP $c (expected 403)"
c=$(code "http://127.0.0.1/?id=1%27%20OR%20%271%27%3D%271")
[ "$c" = 403 ] || fail "SQL injection in the query string -> HTTP $c (expected 403)"
c=$(code -X POST -H 'Content-Type: application/json' --data-binary '{"comment":"<script>alert(document.cookie)</script>"}' http://127.0.0.1/index.php)
[ "$c" = 403 ] || fail "XSS in a JSON body -> HTTP $c (expected 403: is the JSON body processor there?)"
c=$(code -X POST -H 'Content-Type: application/json' --data-binary '{"comment":' http://127.0.0.1/index.php)
# base.conf has no REQBODY_ERROR deny rule (200002 of modsecurity.conf-recommended): a body that does not parse
# passes on to the site like on every platform; it must not break nginx or the module
case "$c" in 200 | 400 | 403) ;; *) fail "broken JSON body -> HTTP $c" ;; esac
[ "$(http_get "$SITE_DOMAIN" /)" = "nxtest waf ok" ] || fail "a normal request did not pass ModSecurity"
c=$(code -X POST -H 'Content-Type: application/json' --data-binary '{"comment":"hello"}' http://127.0.0.1/index.php)
[ "$c" = 200 ] || fail "a normal JSON body -> HTTP $c (expected 200)"
pass "ModSecurity $(jq -r '.libmodsecurity // "?"' <<<"$ms"), CRS $(jq -r '.crs_version' <<<"$ms"): attacks 403 (query string, JSON body), normal requests pass"
