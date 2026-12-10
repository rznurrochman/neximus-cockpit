#!/usr/bin/env bash
# Reverse proxy to a Docker container, as the Proxy form sends it: one container with a published port, one
# reachable only on its network address. Both proxies must answer through nginx with the container's page.
. "$(dirname "$0")/lib.sh"

need_panel
have docker || skip "no Docker on this system"
systemctl is-active -q docker || systemctl start docker || skip "Docker does not start here"
# the test container's /proc/sys is read-only (no --privileged), which the inner dockerd needs for container
# networking (IPv6 sysctls); CAP_SYS_ADMIN lets this container remount its own copy
mount | grep -q " /proc/sys .*(ro," && { mount -o remount,rw /proc/sys || skip "/proc/sys is read-only here"; }

step "containers"
for c in nxt-pub nxt-net; do docker rm -f "$c" >/dev/null 2>&1 || true; done
docker pull -q docker.io/library/nginx:alpine >/dev/null || skip "cannot pull nginx:alpine"
# published like `-p 18081:80`: Docker lists it on 0.0.0.0 and [::], the form must still get one port 80
docker run -d --name nxt-pub -p 18081:80 docker.io/library/nginx:alpine >/dev/null || fail "docker run nxt-pub"
docker run -d --name nxt-net docker.io/library/nginx:alpine >/dev/null || fail "docker run nxt-net"
for c in nxt-pub nxt-net; do docker exec "$c" sh -c "echo nxtest-$c > /usr/share/nginx/html/index.html"; done

step "targets offered by the form"
api_ok GET /api/proxies/targets
jq -c '.[] | select(.container | startswith("nxt-"))' <<<"$API_BODY"
for c in nxt-pub nxt-net; do
    jq -e --arg c "$c" 'any(.[]; .container == $c)' <<<"$API_BODY" >/dev/null || fail "$c is not offered as a target"
done
dup=$(jq -r '.[] | select(.container | startswith("nxt-")) | select((.ports | map(.private) | unique | length) != (.ports | length)) | .container' <<<"$API_BODY")
[ -z "$dup" ] || fail "the same container port is listed twice for: $dup (the form's port list crashes on that)"

ok=()
for c in nxt-pub nxt-net; do
    step "proxy to $c:80"
    dom="$c.$T_DOMAIN"
    api GET /api/proxies
    old=$(jq -r --arg n "$c" '(if type == "array" then . else (.proxies // .items // []) end)[] | select(.name == $n) | .id' <<<"$API_BODY" | head -n1)
    [ -n "$old" ] && api DELETE "/api/proxies/$old"
    body=$(jq -nc --arg n "$c" --arg d "$dom" '{name: $n, domains: [$d], target_kind: "container", scheme: "http", websocket: true,
        block_exploits: true, streaming: false, read_timeout: null, force_https: false, http2: true, hsts: false,
        client_max_body_mb: null, container_name: $n, container_port: 80, owner_id: null}')
    api POST /api/proxies "$body" || fail "create proxy to $c -> HTTP $API_CODE: ${API_BODY:0:600}"
    echo "created: $(jq -c '{id, target_kind, container_name, container_port, upstream_host, upstream_port}' <<<"$API_BODY")"
    got=""
    for _ in $(seq 1 10); do
        got=$(http_get "$dom" /)
        [ "$got" = "nxtest-$c" ] && break
        sleep 1
    done
    [ "$got" = "nxtest-$c" ] || fail "proxy $dom answered: ${got:0:200}"
    ok+=("$c")
done
for c in nxt-pub nxt-net; do docker rm -f "$c" >/dev/null 2>&1 || true; done
pass "proxies to containers: ${ok[*]}"
