#!/usr/bin/env bash
# Run the same scenarios in a throwaway test VM over SSH (vm/README.md), then the SELinux AVC check.
#
#   scripts/tests/platform/vm/run-in-vm.sh [--tarball FILE] [--repo-scripts] [--ssh-port N] USER@HOST TARGET [scenario...]
#
# TARGET names the expected platform (targets.sh: rocky-8, alma-10, arch...). The VM gets the tarball at
# /nxtest/release.tar.gz and the working tree's scripts/ + packaging/ at /nxtest/repo (the container layout), so
# scenario scripts run unchanged. Logs: <results>/vm-<TARGET>/. Only for test VMs you created: it installs the
# panel there as root.
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PLAT=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$PLAT/../../.." && pwd)
# shellcheck source=../targets.sh
. "$PLAT/targets.sh"

TARBALL=""
REPO_SCRIPTS=0
SSH_PORT=22
RESULTS=${NXTEST_RESULTS:-${XDG_CACHE_HOME:-$HOME/.cache}/neximus-port/wp16/results}
while [ $# -gt 0 ]; do
    case "$1" in
        --tarball) TARBALL=$2; shift ;;
        --repo-scripts) REPO_SCRIPTS=1 ;;
        --ssh-port) SSH_PORT=$2; shift ;;
        -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*) echo "unknown option $1" >&2; exit 2 ;;
        *) break ;;
    esac
    shift
done
[ $# -ge 2 ] || { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
HOST=$1; TARGET=$(nxt_normalize_target "$2"); shift 2
nxt_known_target "$TARGET" || { echo "unknown target $TARGET" >&2; exit 2; }
SCEN=("$@")
# shellcheck disable=SC2206
[ ${#SCEN[@]} -gt 0 ] || SCEN=($NXT_SCENARIOS_DEFAULT)
if [ -z "$TARBALL" ]; then
    VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/backend/Cargo.toml" | head -n1)
    TARBALL=$ROOT/dist/neximus-$VERSION-x86_64.tar.gz
fi
[ -f "$TARBALL" ] || { echo "no tarball $TARBALL" >&2; exit 2; }
OUT=$RESULTS/vm-$TARGET
mkdir -p "$OUT"
: >"$OUT/summary.tsv"
SSH=(ssh -p "$SSH_PORT" -o StrictHostKeyChecking=accept-new "$HOST")

echo "==> copy release + scripts to $HOST"
"${SSH[@]}" 'sudo mkdir -p /nxtest/repo && sudo chown "$(id -u)" /nxtest /nxtest/repo'
rsync -a -e "ssh -p $SSH_PORT" "$TARBALL" "$HOST:/nxtest/release.tar.gz"
rsync -a --delete -e "ssh -p $SSH_PORT" "$ROOT/scripts" "$ROOT/packaging" "$HOST:/nxtest/repo/"

ENV="NXTEST_TARGET=$TARGET NXTEST_FAMILY=$(nxt_target_field "$TARGET" 3) NXTEST_OS_ID=$(nxt_target_field "$TARGET" 4)"
ENV+=" NXTEST_MAJOR=$(nxt_target_field "$TARGET" 5) NXTEST_STREAM=$(nxt_target_field "$TARGET" 6)"
ENV+=" NXTEST_REPO_SCRIPTS=$REPO_SCRIPTS NXTEST_HAVE_TARBALL=1"
rc=0
for s in "${SCEN[@]}" avc; do
    if [ "$s" = avc ]; then
        cmd="sudo bash /nxtest/repo/scripts/tests/platform/vm/avc-check.sh"
    else
        cmd="sudo env $ENV bash /nxtest/repo/scripts/tests/platform/scenarios/$s.sh"
    fi
    echo "==> $s"
    set +e
    "${SSH[@]}" "$cmd" >"$OUT/$s.log" 2>&1
    code=$?
    set -e
    case "$code" in 0) st=PASS ;; 77) st=SKIP ;; *) st=FAIL; rc=1 ;; esac
    printf '%s\t%s\t-\t%s\n' "$s" "$st" "$(grep -E '^(PASS|FAIL|SKIP)' "$OUT/$s.log" | tail -n1)" | tee -a "$OUT/summary.tsv"
done
"${SSH[@]}" 'sudo journalctl -b --no-pager -o short-iso' >"$OUT/journal.log" 2>&1 || true
echo "results: $OUT"
exit "$rc"
