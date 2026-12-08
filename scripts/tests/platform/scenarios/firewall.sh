#!/usr/bin/env bash
# Panel firewall API: add an allow rule, see it in the panel and in ufw / firewalld (runtime + permanent), remove
# it again. In a container this checks the commands and their state, not real packet filtering (vm/README.md).
. "$(dirname "$0")/lib.sh"

need_panel
PORT=18089

step "GET /api/firewall"
api_ok GET /api/firewall
echo "$API_BODY" | jq -c 'del(.added)'
[ "$(jq -r '.installed' <<<"$API_BODY")" = true ] || skip "the panel reports no firewall installed on $NXTEST_TARGET"
backend=$(jq -r '.backend // "ufw"' <<<"$API_BODY")
echo "backend: $backend"
case "$NXTEST_FAMILY:$backend" in
    debian:ufw|arch:ufw|rhel:firewalld) ;;
    *) fail "firewall backend $backend on a $NXTEST_FAMILY system" ;;
esac
[ "$(jq -r '.active' <<<"$API_BODY")" = true ] || fail "firewall not active after install"

# what the firewall itself says about our port: prints how many places list it (ufw: 1; firewalld: runtime and
# permanent configuration, 2)
fw_port_count() {
    case "$backend" in
        ufw) ufw status | grep -cE "^$PORT/tcp[[:space:]]" ;;
        firewalld)
            { firewall-cmd --list-ports; echo; firewall-cmd --permanent --list-ports; } | tr ' ' '\n' | grep -cx "$PORT/tcp" ;;
    esac
}
fw_want=1; [ "$backend" = firewalld ] && fw_want=2

# the panel's row for our port: prints "number id"
rule_of_port() {
    jq -r --arg p "$PORT" '.rules[] | select(((.to // .port // .id // "") | tostring | test("(^|[^0-9])" + $p + "(/tcp)?($|[^0-9])"))) | "\(.number) \(.id // "")"' <<<"$1" | head -n1
}

# delete every panel row of our port (ufw lists IPv4 and IPv6 as two numbered rows; numbers shift after a delete)
remove_port_rules() {
    local n rid
    for _ in 1 2 3 4 5 6; do
        api_ok GET /api/firewall
        read -r n rid <<<"$(rule_of_port "$API_BODY")"
        [ -n "${n:-}" ] || return 0
        echo "delete row $n${rid:+ (id $rid)}"
        api_ok DELETE "/api/firewall/rules/$n${rid:+?id=$(jq -rn --arg s "$rid" '$s|@uri')}"
    done
    fail "rows for $PORT keep coming back"
}

remove_port_rules   # a left-over from an earlier run

step "add allow $PORT/tcp"
api_ok POST /api/firewall/rules "$(jq -nc --arg p "$PORT" '{action: "allow", port: $p, proto: "tcp", comment: "nxtest"}')"
read -r n rid <<<"$(rule_of_port "$API_BODY")"
echo "panel row: number=${n:-?} id=${rid:-}"
[ -n "${n:-}" ] || fail "the new rule is not in the panel's list: $(jq -c '.rules' <<<"$API_BODY")"
[ "$(fw_port_count)" -ge "$fw_want" ] || fail "$backend does not show $PORT/tcp (runtime and permanent)"
case "$backend" in
    ufw) ufw status numbered | grep -E "$PORT/tcp" ;;
    firewalld) echo "runtime: $(firewall-cmd --list-ports)"; echo "permanent: $(firewall-cmd --permanent --list-ports)" ;;
esac

step "remove it"
remove_port_rules
[ -z "$(rule_of_port "$API_BODY")" ] || fail "rule still listed by the panel"
[ "$(fw_port_count)" = 0 ] || fail "$backend still shows $PORT/tcp"
if [ "$backend" = firewalld ]; then
    # removing must not reload firewalld (a reload drops Fail2ban's runtime bans): the panel's own ports stay
    firewall-cmd --state
fi
pass "$backend: rule $PORT/tcp added and removed through the panel"
