#!/usr/bin/env bash
# A MariaDB database + user (API), then PHP (mysqli over the default socket, as WordPress would) creates a
# table, writes and reads a row through nginx.
. "$(dirname "$0")/lib.sh"

need_panel
ensure_tenant
php_installed
[ ${#PHP_INSTALLED[@]} -gt 0 ] || fail "no PHP version installed"
v=${PHP_INSTALLED[0]}
ensure_php_site "$TENANT_ID" "$v"

step "MariaDB engine"
api_ok GET /api/databases/engines
echo "$API_BODY" | jq -c .
systemctl is-active mariadb.service || systemctl is-active mysql.service || fail "MariaDB is not running"

step "create database + user"
dbpass='Nxtest-Db-Pass-2026'
api GET /api/databases
db=$(jq -r --arg n "${T_TENANT}_nxtdb" '(if type == "array" then . else (.databases // .items // []) end)[] | select(.name == $n) | .id' <<<"$API_BODY" | head -n1)
if [ -n "$db" ]; then
    echo "database exists (id $db): dropping it for a clean run"
    api_ok DELETE "/api/databases/$db"
    api GET /api/database-users
    uid=$(jq -r --arg n "${T_TENANT}_nxtdbu" '(if type == "array" then . else (.users // .items // []) end)[] | select(.username == $n) | .id' <<<"$API_BODY" | head -n1)
    [ -n "$uid" ] && api_ok DELETE "/api/database-users/$uid"
fi
api_ok POST /api/databases "$(jq -nc --argjson o "$TENANT_ID" --arg p "$dbpass" \
    '{engine: "mariadb", name: "nxtdb", owner_id: $o, user: {username: "nxtdbu", password: $p}}')"
echo "$API_BODY" | jq -c '{database: .database.name, user: .user.username}'
dbname=$(jq -r '.database.name' <<<"$API_BODY")
dbuser=$(jq -r '.user.username' <<<"$API_BODY")
dbid=$(jq -r '.database.id' <<<"$API_BODY")
[ "$dbname" = "${T_TENANT}_nxtdb" ] || fail "database name $dbname, expected ${T_TENANT}_nxtdb"

step "PHP $v connects through the socket"
php_src=$(cat <<EOF
<?php
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
\$db = new mysqli('localhost', '$dbuser', '$dbpass', '$dbname');
\$db->query('CREATE TABLE IF NOT EXISTS t (id INT PRIMARY KEY, v VARCHAR(20))');
\$db->query("REPLACE INTO t VALUES (1, 'nxtest-row')");
\$r = \$db->query('SELECT v FROM t WHERE id = 1')->fetch_row();
echo 'NXTEST-DB=' . \$r[0] . ' SERVER=' . \$db->server_info . "\n";
EOF
)
put_site_file "$SITE_ROOT" nxtest-db.php "$php_src"
body=$(http_get "$SITE_DOMAIN" /nxtest-db.php)
rm -f "$SITE_ROOT/nxtest-db.php"
echo "${body:0:600}"
grep -q 'NXTEST-DB=nxtest-row' <<<"$body" || fail "PHP could not use the database (mysqli missing or no socket?)"

step "the row through the panel's query API"
if [ -n "$dbid" ] && [ "$dbid" != null ]; then
    if api POST "/api/databases/$dbid/query" '{"sql":"SELECT v FROM t"}'; then
        grep -q nxtest-row <<<"$API_BODY" || fail "query API does not return the row: ${API_BODY:0:300}"
    else
        echo "(query API: HTTP $API_CODE ${API_BODY:0:200}; not part of the pass criteria)"
    fi
fi
pass "MariaDB $dbname, PHP $v reads/writes over the socket ($(sed -n 's/.*SERVER=\(.*\)/\1/p' <<<"$body"))"
