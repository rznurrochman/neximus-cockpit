#!/usr/bin/env bash
# Run run.sh for several targets and print a target x scenario table (PASS / FAIL / SKIP).
#
#   scripts/tests/platform/matrix.sh [-j N] [-s "scenario..."] [run.sh options] [target...]
#
#   -j N             targets in parallel (default 1: an install takes 1-2 GB RAM and a lot of downloads)
#   -s "a b c"       scenarios (default: all of run.sh)
#   run.sh options   --tarball FILE, --repo-scripts, --install-args S, --boot-only, --rebuild, --keep,
#                    --results DIR, --timeout SECS, --dns IP, --docker-opt OPT (passed to every run.sh)
#   target...        default: every target in targets.sh
#
# Exit status: 0 when no cell is FAIL, 1 otherwise. The table is also written to <results>/matrix.txt.
set -uo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=targets.sh
. "$HERE/targets.sh"

JOBS=1
SCEN=""
PASS_ARGS=()
TARGETS=()
RESULTS=${NXTEST_RESULTS:-${XDG_CACHE_HOME:-$HOME/.cache}/neximus-port/wp16/results}
BOOT_ONLY=0
while [ $# -gt 0 ]; do
    case "$1" in
        -j) JOBS=$2; shift ;;
        -j*) JOBS=${1#-j} ;;
        -s|--scenarios) SCEN=$2; shift ;;
        --tarball|--install-args|--timeout|--dns|--docker-opt) PASS_ARGS+=("$1" "$2"); shift ;;
        --results) RESULTS=$2; PASS_ARGS+=("$1" "$2"); shift ;;
        --boot-only) BOOT_ONLY=1; PASS_ARGS+=("$1") ;;
        --repo-scripts|--rebuild|--keep) PASS_ARGS+=("$1") ;;
        -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*) echo "matrix.sh: unknown option $1" >&2; exit 2 ;;
        *) TARGETS+=("$(nxt_normalize_target "$1")") ;;
    esac
    shift
done
[ ${#TARGETS[@]} -gt 0 ] || mapfile -t TARGETS < <(nxt_all_targets)
for t in "${TARGETS[@]}"; do
    nxt_known_target "$t" || { echo "matrix.sh: unknown target $t" >&2; exit 2; }
done
case "$JOBS" in ''|*[!0-9]*|0) echo "matrix.sh: -j needs a number" >&2; exit 2 ;; esac
mkdir -p "$RESULTS"
# shellcheck disable=SC2206
SCEN_LIST=(${SCEN:-$NXT_SCENARIOS_DEFAULT})
[ "$BOOT_ONLY" = 1 ] && SCEN_LIST=()

run_one() {
    local t=$1
    mkdir -p "$RESULTS/.matrix"
    "$HERE/run.sh" "${PASS_ARGS[@]}" "$t" "${SCEN_LIST[@]}" >"$RESULTS/.matrix/$t.out" 2>&1
    echo $? >"$RESULTS/.matrix/$t.rc"
}

rm -rf "$RESULTS/.matrix"
echo "matrix: ${TARGETS[*]} (-j $JOBS) scenarios: ${SCEN_LIST[*]:-boot only}"
running=0
for t in "${TARGETS[@]}"; do
    if [ "$running" -ge "$JOBS" ]; then
        wait -n
        running=$((running - 1))
    fi
    echo "  start $t"
    run_one "$t" &
    running=$((running + 1))
done
wait

# ------------------------------------------------------------------ table

cols=(boot "${SCEN_LIST[@]}")
table() {
    printf '%-17s' target
    for c in "${cols[@]}"; do printf ' %-9s' "$c"; done
    printf '\n'
    for t in "${TARGETS[@]}"; do
        local f=$RESULTS/$t/summary.tsv
        printf '%-17s' "$t"
        for c in "${cols[@]}"; do
            local st="-"
            [ -f "$f" ] && st=$(awk -F'\t' -v s="$c" '$1 == s {print $2}' "$f" | tail -n1)
            [ -n "$st" ] || st="-"
            printf ' %-9s' "$st"
        done
        printf '\n'
    done
    echo
    echo "(- = not run: an earlier step failed or the scenario was not asked for)"
    for t in "${TARGETS[@]}"; do
        local f=$RESULTS/$t/summary.tsv
        [ -f "$f" ] || { echo "$t: no results ($RESULTS/.matrix/$t.out)"; continue; }
        awk -F'\t' -v t="$t" '$2 != "PASS" || $1 == "boot" {printf "%s %s %s: %s\n", t, $1, $2, $4}' "$f"
    done
}
table | tee "$RESULTS/matrix.txt"

rc=0
for t in "${TARGETS[@]}"; do
    f=$RESULTS/$t/summary.tsv
    if [ ! -f "$f" ] || grep -qP '\tFAIL\t' "$f"; then rc=1; fi
    [ "$(cat "$RESULTS/.matrix/$t.rc" 2>/dev/null || echo 1)" = 0 ] || rc=1
done
echo "results: $RESULTS"
exit "$rc"
