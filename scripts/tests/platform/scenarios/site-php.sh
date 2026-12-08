#!/usr/bin/env bash
# A tenant and one PHP site per installed PHP version (API), then phpinfo() through nginx with a Host header:
# the page must come from that site's PHP version (FPM pool of the tenant).
. "$(dirname "$0")/lib.sh"

need_panel
ensure_tenant
php_installed
[ ${#PHP_INSTALLED[@]} -gt 0 ] || fail "the panel sees no installed PHP version"

ok=()
for v in "${PHP_INSTALLED[@]}"; do
    step "PHP $v"
    ensure_php_site "$TENANT_ID" "$v"
    put_site_file "$SITE_ROOT" nxtest-info.php '<?php echo "NXTEST-PHP=" . PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION . " USER=" . get_current_user() . " SAPI=" . php_sapi_name() . "\n"; phpinfo(INFO_GENERAL);'
    body=""
    for _ in $(seq 1 15); do
        body=$(http_get "$SITE_DOMAIN" /nxtest-info.php)
        grep -q "NXTEST-PHP=" <<<"$body" && break
        sleep 2
    done
    grep -m1 "NXTEST-PHP=" <<<"$body" || { echo "${body:0:800}"; fail "PHP $v: no phpinfo output through nginx for $SITE_DOMAIN"; }
    got=$(sed -n 's/.*NXTEST-PHP=\([0-9.]*\).*/\1/p' <<<"$body" | head -n1)
    # Arch slots ("current", "legacy") have no x.y in the id: any version is fine there
    if [[ "$v" =~ ^[0-9]+\.[0-9]+$ ]] && [ "$got" != "$v" ]; then
        fail "site for PHP $v runs PHP $got"
    fi
    grep -q 'SAPI=fpm-fcgi' <<<"$body" || fail "PHP $v: not served by PHP-FPM"
    # static file and a missing one
    put_site_file "$SITE_ROOT" nxtest.txt "nxtest static $v"
    [ "$(http_get "$SITE_DOMAIN" /nxtest.txt)" = "nxtest static $v" ] || fail "PHP $v site: static file not served"
    # nginx reloads asynchronously: for a few ms after the site was added, workers of the old generation may still take
    # a connection and answer it from the default server (444 = closed, curl says 000)
    for _ in 1 2 3 4 5; do
        code=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: $SITE_DOMAIN" http://127.0.0.1/nxtest-missing.php)
        [ "$code" = 000 ] || break
        sleep 1
    done
    [ "$code" = 404 ] || fail "PHP $v site: missing .php -> HTTP $code (expected 404)"
    ok+=("$v=$got")
done
pass "PHP sites served by nginx + FPM: ${ok[*]}"
