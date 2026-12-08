#!/usr/bin/env bash
# Run the in-place aaPanel → Cockpit migration NOW, on the server, detached from the SSH session.
#
#   sudo ./scripts/migrate-now.sh start      start it as the systemd unit "neximus-migration" (survives SSH loss)
#   sudo ./scripts/migrate-now.sh status     where it is: phase, unit state, last log lines, mail & docker check
#   sudo ./scripts/migrate-now.sh log        follow the log live (Ctrl+C only stops watching)
#   sudo ./scripts/migrate-now.sh check      compare mail server + docker now against the snapshot taken at start
#
# Phases: backup → inventory → prepare → import → cutover (automatic rollback to aaPanel if a domain gets worse).
# Not included (run them yourself afterwards): certs, firewall, remove-aapanel.
#
# Safety:
# - an extra backup in /root/pre-migration-<time>/ (aaPanel vhosts/certs, mail config + a consistent copy of
#   the mail database, crontab, ufw rules), on top of your VPS snapshot;
# - mail (postfix, dovecot, rspamd, Redis) and Docker are never stopped or restarted; this script records their
#   state before and after (containers by id + start time: a restart would show) and says so if anything differs.
set -Eeuo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
STATE=/var/lib/neximus/migration
LOG=/var/log/neximus-migration.log
PHASE_FILE=$STATE/now.phase
UNIT_FILE=$STATE/now.unit
# each run gets its own transient unit (a finished one can linger in /run/systemd/transient)
UNIT=$(cat "$UNIT_FILE" 2>/dev/null || echo neximus-migration)
OWNER=${OWNER:-andi}

say() { printf '%s  %s\n' "$(date '+%F %T')" "$*" | tee -a "$LOG"; }
phase() { mkdir -p "$STATE"; printf '%s\t%s\n' "$(date '+%F %T')" "$1" >"$PHASE_FILE"; say "=== PHASE: $1"; }
need_root() { [ "$(id -u)" = 0 ] || { echo "Run as root."; exit 1; }; }

# the in-place aaPanel migration runs on Debian/Ubuntu only (COCKPIT_FAMILY from the caller, else /etc/os-release)
debian_family() {
    if [ -n "${COCKPIT_FAMILY:-}" ]; then [ "$COCKPIT_FAMILY" = debian ]; return; fi
    # shellcheck source=/dev/null
    ( . "${PLATFORM_OS_RELEASE:-/etc/os-release}" 2>/dev/null
      case " ${ID:-} ${ID_LIKE:-} " in *" debian "* | *" ubuntu "*) exit 0 ;; esac
      exit 1 )
}
need_debian() {
    debian_family && return 0
    echo "The in-place aaPanel migration runs on Debian/Ubuntu only. On another system, install Cockpit on a NEW server" >&2
    echo "and run there: migrate-aapanel.sh --from root@<this server> inventory (docs/MIGRATION.md)" >&2
    exit 1
}

# mail + docker fingerprint (no secrets): services, listening mail ports, queue, mail db, containers
snapshot() {
    local s
    for s in postfix dovecot rspamd redis docker; do
        printf 'service %s %s\n' "$s" "$(systemctl is-active "$s" 2>/dev/null || true)"
    done
    printf 'mail-ports %s\n' "$(ss -ltnH | awk '{print $4}' | grep -oE ':(25|465|587|110|143|993|995)$' | sort -u | tr '\n' ' ')"
    printf 'redis-port %s\n' "$(ss -ltnH | awk '{print $4}' | grep -cE '127\.0\.0\.1:6379$' || true)"
    printf 'mailboxes %s\n' "$(sqlite3 -readonly /www/vmail/postfixadmin.db 'SELECT COUNT(*) FROM mailbox' 2>/dev/null || echo '?')"
    docker ps --format '{{.ID}} {{.Names}} {{.Status}}' 2>/dev/null | sed -E 's/ Up .*//' | sort | sed 's/^/container /'
    docker ps -q 2>/dev/null | xargs -r docker inspect -f 'started {{.Name}} {{.State.StartedAt}}' 2>/dev/null | sort
}

backup() {
    local dir=/root/pre-migration-$(date +%Y%m%d-%H%M%S)
    install -d -m 700 "$dir"
    say "Extra backup in $dir"
    tar -C / -cf "$dir/aapanel-vhost-cert.tar" www/server/panel/vhost 2>/dev/null || true
    tar -C / -cf "$dir/mail-config.tar" etc/postfix etc/dovecot etc/rspamd www/server/dkim 2>/dev/null || true
    sqlite3 -readonly /www/vmail/postfixadmin.db ".backup '$dir/postfixadmin.db'" 2>/dev/null || cp -a /www/vmail/postfixadmin.db "$dir/" || true
    crontab -l >"$dir/root.crontab" 2>/dev/null || true
    ufw show added >"$dir/ufw-added.txt" 2>/dev/null || true
    cp -a /etc/ufw "$dir/etc-ufw" 2>/dev/null || true
    zstd -q -T0 --rm "$dir"/*.tar 2>/dev/null || true
    chmod -R go-rwx "$dir"
    say "Backup: $(du -sh "$dir" | cut -f1)"
}

run() {
    need_root
    mkdir -p "$STATE"
    say "Migration aaPanel → Cockpit started (in-place, owner $OWNER)"
    snapshot >"$STATE/snapshot-before.txt"
    phase backup;    backup
    phase inventory; "$HERE/migrate-aapanel.sh" --in-place --owner "$OWNER" --yes inventory
    phase prepare;   "$HERE/migrate-aapanel.sh" --in-place --owner "$OWNER" --yes prepare
    phase import;    "$HERE/migrate-aapanel.sh" --in-place --owner "$OWNER" --yes import
    phase cutover;   "$HERE/migrate-aapanel.sh" --in-place --owner "$OWNER" --yes cutover
    phase verify
    if check; then
        phase "done: websites on Cockpit; mail and docker unchanged"
    else
        phase "done: websites on Cockpit; CHECK the differences above (mail/docker)"
    fi
}

on_error() {
    local rc=$?
    phase "FAILED (exit $rc) — see $LOG; the cutover rolls back to aaPanel by itself if it got that far"
    snapshot >"$STATE/snapshot-failed.txt" 2>/dev/null || true
    check || true
    exit "$rc"
}

check() {
    need_root
    [ -f "$STATE/snapshot-before.txt" ] || { echo "No snapshot yet (the migration has not started)."; return 1; }
    snapshot >"$STATE/snapshot-now.txt"
    if diff -u "$STATE/snapshot-before.txt" "$STATE/snapshot-now.txt" >"$STATE/snapshot.diff"; then
        say "CHECK OK: mail server (postfix, dovecot, rspamd, redis, ports, queue, mailboxes) and every Docker container unchanged (same ids, not restarted)."
        return 0
    fi
    say "CHECK: differences in mail/docker since the start:"
    tee -a "$LOG" <"$STATE/snapshot.diff"
    return 1
}

case "${1:-}" in
    start)
        need_root
        need_debian
        systemctl is-active --quiet "$UNIT" && { echo "Already running ($UNIT). See: $0 status"; exit 1; }
        [ -f "$STATE/cutover.done" ] && { echo "The cutover is already done ($(cat "$STATE/cutover.done"))."; exit 1; }
        mkdir -p "$STATE"
        UNIT=neximus-migration-$(date +%Y%m%d-%H%M%S)
        echo "$UNIT" >"$UNIT_FILE"
        systemd-run --unit "$UNIT" --collect --description "aaPanel to Cockpit migration" --property=KillMode=process \
            --setenv=OWNER="$OWNER" --setenv=COCKPIT_LOG="$LOG" /bin/bash "$HERE/migrate-now.sh" run
        echo "Started as the systemd unit $UNIT: closing SSH does not stop it."
        echo "Progress: sudo $0 status    Live log: sudo $0 log"
        ;;
    run)
        need_debian
        trap on_error ERR
        run
        ;;
    status)
        echo "== phase:  $(cut -f2- "$PHASE_FILE" 2>/dev/null || echo 'not started') (since $(cut -f1 "$PHASE_FILE" 2>/dev/null || echo -))"
        echo "== unit:   $(systemctl is-active "$UNIT" 2>/dev/null || true) ($(systemctl show -p ActiveEnterTimestamp --value "$UNIT" 2>/dev/null || true))"
        "$HERE/migrate-aapanel.sh" --in-place status 2>/dev/null || true
        echo "== last log lines:"
        tail -n 25 "$LOG" 2>/dev/null || true
        echo "== mail queue: $(mailq 2>/dev/null | tail -n 1)"
        echo "== mail & docker now vs. start:"
        check >/dev/null 2>&1 && echo "   unchanged" || { [ -f "$STATE/snapshot.diff" ] && cat "$STATE/snapshot.diff"; }
        ;;
    log)
        tail -n 50 -F "$LOG"
        ;;
    check)
        check
        ;;
    *)
        sed -n '2,13p' "$0"
        exit 2
        ;;
esac
