#!/usr/bin/env bash
# Boot one target distro in a container with systemd as PID 1 and run test scenarios inside it.
#
#   scripts/tests/platform/run.sh [options] <target> [scenario...]
#
# Targets: ubuntu-22.04 ubuntu-24.04 debian-12 rocky-8 rocky-9 alma-10 centos-stream9 centos-stream10 arch
#          (image spellings work too: ubuntu:22.04, rockylinux:9, almalinux:10, centos:stream10, archlinux)
# Scenarios (scenarios/<name>.sh; default: all, in this order):
#          platform install login site-php db ftp firewall updates backup mail (waf: only when named; it builds
#          ModSecurity, 5-15 minutes)
#
# Options:
#   --tarball FILE     release tarball (default: dist/neximus-<version>-x86_64.tar.gz of backend/Cargo.toml)
#   --repo-scripts     copy the working tree's scripts/ and packaging/ over the unpacked release (test an
#                      installer change with the tarball's binaries)
#   --install-args S   extra install.sh options, e.g. "--php '8.3 8.2' --with-postgresql"
#   --boot-only        only build, boot and check systemd (no scenarios)
#   --rebuild          rebuild the image even when it is up to date
#   --keep             leave the container running (docker exec -it nxtest-port-<target> bash)
#   --results DIR      where logs go (default: ${XDG_CACHE_HOME:-~/.cache}/neximus-port/wp16/results)
#   --timeout SECS     per scenario (default 2700)
#   --dns IP           DNS server for the container (repeatable; when the host's resolver refuses repositories)
#   --docker-opt OPT   one extra option for `docker run` (repeatable), e.g. --docker-opt --add-host=x.example.com:203.0.113.5
#
# Exit status: 0 = no scenario failed (PASS or SKIP), 1 = a scenario or the boot failed, 2 = usage.
# Per target: <results>/<target>/{summary.tsv,<scenario>.log,boot.log,journal.log,failed-units.txt,...}
#
# Docker runs the container with --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw and tmpfs on /run and /run/lock
# (systemd needs them), plus the capabilities systemd, ufw/firewalld and the Docker that install.sh puts inside need.
# Not --privileged: that hands the host's /dev/tty* to the container's systemd, which hangs up the desktop session
# on tty1 of the machine running the tests. Podman uses --systemd=always. The repo's scripts/ and packaging/ and
# the tarball are mounted read-only under /nxtest. Images are tagged nxtest-port-img-<target> and kept.
# /var/lib/docker and /var/lib/containerd inside are throwaway volumes (nxtest-port-<target>-docker/-containerd,
# removed with the container): the inner dockerd (Docker 29+ keeps images in containerd's overlayfs snapshotter)
# cannot mount overlay on the container's own overlay root, and the Arch FTP image is built in there.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
# shellcheck source=targets.sh
. "$HERE/targets.sh"

TARBALL=""
REPO_SCRIPTS=0
INSTALL_ARGS=""
BOOT_ONLY=0
REBUILD=0
KEEP=0
RESULTS=${NXTEST_RESULTS:-${XDG_CACHE_HOME:-$HOME/.cache}/neximus-port/wp16/results}
TIMEOUT=${NXTEST_TIMEOUT:-2700}
BOOT_TIMEOUT=${NXTEST_BOOT_TIMEOUT:-180}

usage() { sed -n '2,34p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

EXTRA_RUN_ARGS=()
TARGET=""
SCENARIOS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --tarball) TARBALL=$2; shift ;;
        --repo-scripts) REPO_SCRIPTS=1 ;;
        --install-args) INSTALL_ARGS=$2; shift ;;
        --boot-only) BOOT_ONLY=1 ;;
        --rebuild) REBUILD=1 ;;
        --keep) KEEP=1 ;;
        --results) RESULTS=$2; shift ;;
        --timeout) TIMEOUT=$2; shift ;;
        --dns) EXTRA_RUN_ARGS+=(--dns "$2"); shift ;;
        --docker-opt) EXTRA_RUN_ARGS+=("$2"); shift ;;
        -h|--help) usage ;;
        -*) echo "run.sh: unknown option $1" >&2; usage ;;
        *) if [ -z "$TARGET" ]; then TARGET=$(nxt_normalize_target "$1"); else SCENARIOS+=("$1"); fi ;;
    esac
    shift
done
[ -n "$TARGET" ] || usage
nxt_known_target "$TARGET" || { echo "run.sh: unknown target $TARGET (known: $(nxt_all_targets | xargs))" >&2; exit 2; }
# shellcheck disable=SC2206
[ ${#SCENARIOS[@]} -gt 0 ] || SCENARIOS=($NXT_SCENARIOS_DEFAULT)
[ "$BOOT_ONLY" = 1 ] && SCENARIOS=()
for s in "${SCENARIOS[@]}"; do
    [ -f "$HERE/scenarios/$s.sh" ] || { echo "run.sh: no scenario $s (scenarios/*.sh)" >&2; exit 2; }
done

ENGINE=${NXTEST_ENGINE:-$(command -v docker || command -v podman || true)}
[ -n "$ENGINE" ] || { echo "run.sh: docker or podman needed" >&2; exit 2; }
IS_PODMAN=0
grep -qi podman <<<"$("$ENGINE" --version 2>/dev/null)" && IS_PODMAN=1

BASE=$(nxt_target_field "$TARGET" 2)
FAMILY=$(nxt_target_field "$TARGET" 3)
OS_ID=$(nxt_target_field "$TARGET" 4)
MAJOR=$(nxt_target_field "$TARGET" 5)
STREAM=$(nxt_target_field "$TARGET" 6)
INIT=$(nxt_target_field "$TARGET" 7)
IMAGE=nxtest-port-img-$TARGET
NAME=nxtest-port-$TARGET
DOCKER_VOL=nxtest-port-$TARGET-docker
CTRD_VOL=nxtest-port-$TARGET-containerd
OUT=$RESULTS/$TARGET

if [ -z "$TARBALL" ]; then
    VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/backend/Cargo.toml" | head -n1)
    TARBALL=$ROOT/dist/neximus-$VERSION-x86_64.tar.gz
fi
if [ -f "$TARBALL" ]; then
    TARBALL=$(cd "$(dirname "$TARBALL")" && pwd)/$(basename "$TARBALL")
else
    echo "run.sh: note: no release tarball at $TARBALL: scenarios that need it will SKIP" >&2
    TARBALL=""
fi

mkdir -p "$OUT"
# results of an earlier run of this target would mix with this one
find "$OUT" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
SUMMARY=$OUT/summary.tsv
: >"$SUMMARY"
log() { printf '[%s %s] %s\n' "$(date +%H:%M:%S)" "$TARGET" "$*" | tee -a "$OUT/run.log" >&2; }
record() { # scenario status seconds reason
    printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "${4//$'\t'/ }" >>"$SUMMARY"
    log "$1: $2 (${3}s)${4:+ - $4}"
}

# ------------------------------------------------------------------ image

SETUP_HASH=$(cat "$HERE/Dockerfile" "$HERE/image-setup.sh" | sha256sum | cut -c1-16)
image_hash() { "$ENGINE" image inspect -f '{{ index .Config.Labels "org.neximus.nxtest.setup-hash" }}' "$IMAGE" 2>/dev/null || true; }
if [ "$REBUILD" = 1 ] || [ "$(image_hash)" != "$SETUP_HASH" ]; then
    log "building $IMAGE from $BASE"
    if ! "$ENGINE" build --pull=false -t "$IMAGE" --build-arg BASE="$BASE" --build-arg FAMILY="$FAMILY" \
            --build-arg TARGET="$TARGET" --build-arg SETUP_HASH="$SETUP_HASH" "$HERE" >"$OUT/image-build.log" 2>&1; then
        record boot FAIL 0 "image build failed (image-build.log)"
        tail -n 30 "$OUT/image-build.log" >&2
        exit 1
    fi
fi

# ------------------------------------------------------------------ container

cleanup() {
    local rc=$?
    if "$ENGINE" container inspect "$NAME" >/dev/null 2>&1; then
        "$ENGINE" logs "$NAME" >"$OUT/console.log" 2>&1 || true
        if [ "$KEEP" = 1 ]; then
            log "kept: $ENGINE exec -it $NAME bash   (remove: $ENGINE rm -f $NAME)"
        else
            "$ENGINE" rm -f "$NAME" >/dev/null 2>&1 || true
        fi
    fi
    [ "$KEEP" = 1 ] || "$ENGINE" volume rm -f "$DOCKER_VOL" "$CTRD_VOL" >/dev/null 2>&1 || true
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

"$ENGINE" rm -f "$NAME" >/dev/null 2>&1 || true
"$ENGINE" volume rm -f "$DOCKER_VOL" "$CTRD_VOL" >/dev/null 2>&1 || true
RUN_ARGS=(run -d --name "$NAME" --hostname "nxtest-$TARGET.example.com"
          -v "$ROOT/scripts:/nxtest/repo/scripts:ro" -v "$ROOT/packaging:/nxtest/repo/packaging:ro"
          -v "$DOCKER_VOL:/var/lib/docker" -v "$CTRD_VOL:/var/lib/containerd")
if [ "$IS_PODMAN" = 1 ]; then
    RUN_ARGS+=(--systemd=always --privileged)
else
    # All capabilities, as on a real server (systemd sandboxing, pure-ftpd's capset, ufw/firewalld, the inner dockerd),
    # but no host devices: /dev holds only null/zero/tty/pts..., and the device cgroup refuses the host's /dev/tty*
    # even if a node is created, so nothing in the container can touch the host VTs.
    # ip_forward is set here because /proc/sys is read-only without --privileged and the inner dockerd wants it on.
    RUN_ARGS+=(--cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock --cap-add ALL
               --security-opt seccomp=unconfined --security-opt apparmor=unconfined --sysctl net.ipv4.ip_forward=1)
fi
[ -n "$TARBALL" ] && RUN_ARGS+=(-v "$TARBALL:/nxtest/release.tar.gz:ro")
[ ${#EXTRA_RUN_ARGS[@]} -gt 0 ] && RUN_ARGS+=("${EXTRA_RUN_ARGS[@]}")
log "starting $NAME ($INIT)"
if ! "$ENGINE" "${RUN_ARGS[@]}" "$IMAGE" "$INIT" >"$OUT/boot.log" 2>&1; then
    record boot FAIL 0 "container did not start (boot.log)"
    exit 1
fi

# systemd is up when is-system-running says running or degraded (starting = still booting)
t0=$(date +%s)
state=""
while :; do
    state=$("$ENGINE" exec "$NAME" systemctl is-system-running 2>/dev/null || true)
    case "$state" in running|degraded) break ;; esac
    if [ $(( $(date +%s) - t0 )) -ge "$BOOT_TIMEOUT" ]; then break; fi
    if [ "$("$ENGINE" container inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" != true ]; then
        state="container exited"
        break
    fi
    sleep 2
done
boot_secs=$(( $(date +%s) - t0 ))
{
    echo "is-system-running: ${state:-none}"
    "$ENGINE" exec "$NAME" sh -c 'echo "PID 1: $(cat /proc/1/comm)"; cat /etc/os-release; echo; systemctl --version | head -n1;
        echo "cgroup: $(stat -fc %T /sys/fs/cgroup)"; uname -r' 2>&1 || true
} >>"$OUT/boot.log"
"$ENGINE" exec "$NAME" systemctl --failed --no-legend --plain >"$OUT/failed-units.txt" 2>&1 || true
case "$state" in
    running|degraded)
        failed=$(awk '{print $1}' "$OUT/failed-units.txt" | xargs)
        record boot PASS "$boot_secs" "systemd $state${failed:+ (failed: $failed)}" ;;
    *)
        record boot FAIL "$boot_secs" "systemd did not come up: ${state:-no answer} (boot.log, console.log)"
        exit 1 ;;
esac

# ------------------------------------------------------------------ scenarios

ENV_ARGS=(-e "NXTEST_TARGET=$TARGET" -e "NXTEST_FAMILY=$FAMILY" -e "NXTEST_OS_ID=$OS_ID" -e "NXTEST_MAJOR=$MAJOR"
          -e "NXTEST_STREAM=$STREAM" -e "NXTEST_REPO_SCRIPTS=$REPO_SCRIPTS" -e "NXTEST_INSTALL_ARGS=$INSTALL_ARGS"
          -e "NXTEST_HAVE_TARBALL=$([ -n "$TARBALL" ] && echo 1 || echo 0)")
rc=0
for s in "${SCENARIOS[@]}"; do
    log "scenario $s ..."
    t0=$(date +%s)
    set +e
    timeout --kill-after=30 "$TIMEOUT" "$ENGINE" exec "${ENV_ARGS[@]}" "$NAME" \
        bash /nxtest/repo/scripts/tests/platform/scenarios/"$s".sh >"$OUT/$s.log" 2>&1
    code=$?
    set -e
    secs=$(( $(date +%s) - t0 ))
    reason=$(grep -E '^(PASS|FAIL|SKIP)(:|$)' "$OUT/$s.log" | tail -n1 | sed -E 's/^(PASS|FAIL|SKIP):? ?//' || true)
    case "$code" in
        0) record "$s" PASS "$secs" "$reason" ;;
        77) record "$s" SKIP "$secs" "$reason" ;;
        124|137)
            # the exec'd scenario keeps running inside the container when the client is killed
            "$ENGINE" exec "$NAME" pkill -f "scenarios/$s.sh" >/dev/null 2>&1 || true
            record "$s" FAIL "$secs" "timeout after ${TIMEOUT}s"; rc=1 ;;
        *) record "$s" FAIL "$secs" "${reason:-exit $code} ($s.log)"; rc=1 ;;
    esac
done

# ------------------------------------------------------------------ logs

"$ENGINE" exec "$NAME" journalctl -b --no-pager -o short-iso >"$OUT/journal.log" 2>&1 || true
"$ENGINE" exec "$NAME" systemctl --failed --no-legend --plain >"$OUT/failed-units.txt" 2>&1 || true
"$ENGINE" exec "$NAME" sh -c 'systemctl list-units --type=service --state=running --no-legend --plain' \
    >"$OUT/running-services.txt" 2>&1 || true
for f in /var/log/neximus-install.log /var/log/cockpit-install.log /root/nxtest-state/api.log; do
    "$ENGINE" exec "$NAME" test -f "$f" && "$ENGINE" cp "$NAME:$f" "$OUT/$(basename "$f")" >/dev/null 2>&1 || true
done
log "results: $OUT"
exit "$rc"
