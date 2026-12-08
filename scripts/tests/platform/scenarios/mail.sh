#!/usr/bin/env bash
# install.sh --only-mail (postfix, dovecot, rspamd), a mail domain + mailbox through the API, then SMTP AUTH on
# submission (587, STARTTLS) sending to itself and IMAP (993) finding the message (python3 smtplib/imaplib).
. "$(dirname "$0")/lib.sh"

need_panel
need_release
mailhost=$(hostname -f 2>/dev/null || hostname)
grep -q -- '--only-mail' "$REL/scripts/install.sh" || skip "the installer of this release has no --only-mail"

step "install.sh --only-mail --yes --mail-hostname $mailhost"
log=$STATE/install-mail.log
"$REL/scripts/install.sh" --only-mail --yes --mail-hostname "$mailhost" </dev/null 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
if [ "$rc" != 0 ]; then
    unsupported_os_in "$log" && skip "mail installer does not support $NXTEST_TARGET yet"
    fail "install.sh --only-mail exited $rc"
fi
for u in postfix dovecot rspamd; do
    printf '%s: %s\n' "$u" "$(systemctl is-active "$u" 2>&1)"
    systemctl is-active --quiet "$u" || fail "$u is not running"
done

step "mail domain + mailbox"
dom=$T_DOMAIN
addr=tester@$dom
mpw='Nxtest-Mail-Pass-2026'
api GET /api/mail
if ! jq -e --arg d "$dom" '[.domains[]? | .domain] | index($d)' <<<"$API_BODY" >/dev/null; then
    api_ok POST /api/mail/domains "$(jq -nc --arg d "$dom" '{domain: $d}')"
fi
if ! api POST /api/mail/mailboxes "$(jq -nc --arg a "$addr" --arg p "$mpw" '{address: $a, password: $p, full_name: "nxtest"}')"; then
    [ "$API_CODE" = 409 ] || fail "POST /api/mail/mailboxes -> HTTP $API_CODE: ${API_BODY:0:300}"
    api_ok PUT "/api/mail/mailboxes/$addr" "$(jq -nc --arg p "$mpw" '{password: $p}')"
fi

# A python3 stdlib client (smtplib/imaplib): the EL9/EL10 curl-minimal has no smtp/imap, python3 is on every target
# after install.sh. Certificates are self-signed in a container: not verified.
have python3 || fail "python3 missing after install.sh"
mailc=$STATE/mailclient.py
cat >"$mailc" <<'PY'
import imaplib, smtplib, ssl, sys
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
mode, addr, pw = sys.argv[1:4]
if mode in ("send", "badauth"):
    s = smtplib.SMTP("127.0.0.1", 587, timeout=60)
    s.ehlo()
    s.starttls(context=ctx)
    s.ehlo()
    try:
        s.login(addr, pw)
    except smtplib.SMTPAuthenticationError as e:
        print("AUTH refused:", e.smtp_code)
        sys.exit(3)
    if mode == "badauth":
        print("AUTH accepted")
        sys.exit(0)
    with open(sys.argv[4], "rb") as f:
        s.sendmail(addr, [addr], f.read())
    s.quit()
    print("sent")
elif mode == "search":
    i = imaplib.IMAP4_SSL("127.0.0.1", 993, ssl_context=ctx)
    i.login(addr, pw)
    i.select("INBOX", readonly=True)
    typ, data = i.search(None, "SUBJECT", '"%s"' % sys.argv[4])
    ids = (data[0] or b"").decode().split()
    print("* SEARCH " + " ".join(ids))
    i.logout()
    sys.exit(0 if ids else 1)
PY

step "SMTP AUTH on 587 (STARTTLS), to itself"
token="nxtest-$(date +%s)-$RANDOM"
msg=$(mktemp)
printf 'From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\n\r\nplatform test\r\n' \
    "$addr" "$addr" "$token" "$(date -R)" "$token" "$dom" >"$msg"
ok=0
for _ in 1 2 3 4 5; do
    if python3 -I "$mailc" send "$addr" "$mpw" "$msg"; then ok=1; break; fi
    sleep 5
done
rm -f "$msg"
[ "$ok" = 1 ] || fail "SMTP submission with AUTH failed (journalctl -u postfix)"

step "SMTP AUTH with a wrong password is refused"
python3 -I "$mailc" badauth "$addr" wrong-password
case $? in
    3) ;;
    0) fail "SMTP AUTH accepted a wrong password" ;;
    *) fail "SMTP check with a wrong password did not get an answer" ;;
esac

step "IMAP 993: the message arrives"
found=""
for _ in $(seq 1 30); do
    found=$(python3 -I "$mailc" search "$addr" "$mpw" "$token" 2>&1)
    grep -qE '^\* SEARCH [0-9]' <<<"$found" && break
    sleep 2
done
echo "$found"
grep -qE '^\* SEARCH [0-9]' <<<"$found" || { journalctl -u postfix -u dovecot -n 40 --no-pager; fail "message not in INBOX after 60s"; }
pass "mail: SMTP AUTH + delivery + IMAP for $addr"
