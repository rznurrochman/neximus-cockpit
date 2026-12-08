#!/usr/bin/env bash
# A full server backup (Backup → full, local only): start it through the API, wait for the job, check the set.
. "$(dirname "$0")/lib.sh"

need_panel

step "GET /api/backup-full/config"
api_ok GET /api/backup-full/config
echo "$API_BODY" | jq -c 'del(.destinations)' | cut -c1-600

step "POST /api/backup-full/run"
api_ok POST /api/backup-full/run '{}'
job=$(jq -r '.job_id' <<<"$API_BODY")
[ -n "$job" ] && [ "$job" != null ] || fail "no job id: $API_BODY"
echo "job $job"
final=$(wait_job "$job" 1800) || fail "backup job did not finish"
jq -r '.lines[]?' <<<"$final" | tail -n 60
status=$(jq -r '.status' <<<"$final")
[ "$status" = "done" ] || fail "job status $status: $(jq -r '.error // empty' <<<"$final")"
set_id=$(jq -r '.result.set_id' <<<"$final")
echo "result: $(jq -c '.result' <<<"$final")"

step "the set"
api_ok GET "/api/backup-full/sets/$set_id"
echo "$API_BODY" | jq -c 'del(.manifest)' | cut -c1-800
set_status=$(jq -r '.status' <<<"$API_BODY")
failed=$(jq -r '.items_failed // 0' <<<"$API_BODY")
okn=$(jq -r '.items_ok // 0' <<<"$API_BODY")
size=$(jq -r '.total_size // 0' <<<"$API_BODY")
if [ "$failed" != 0 ]; then
    jq -r '.manifest.items[]? | select(.ok != true) | "failed item: \(.kind // "") \(.name // .file // "") \(.error // "")"' <<<"$API_BODY"
    fail "set $set_id: $failed item(s) failed (status $set_status)"
fi
[ "$okn" -gt 0 ] || fail "set $set_id has no items"
[ "$size" -gt 0 ] || fail "set $set_id is empty"
ls -la /var/lib/neximus/backups 2>/dev/null | tail -n 5 || true
pass "full backup $set_id: $okn items, $size bytes, status $set_status"
