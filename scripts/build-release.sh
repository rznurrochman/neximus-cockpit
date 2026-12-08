#!/usr/bin/env bash
# Build a release tarball: dist/neximus-<version>-x86_64.tar.gz with bin/neximus, bin/neximus-agent,
# bin/neximus-webmail (the panel SPA is embedded in `neximus`, the webmail SPA in `neximus-webmail`), scripts/,
# packaging/, docs/.
#
# The binaries are built inside a Rocky Linux 8 container (glibc 2.28), so ONE tarball runs on Ubuntu 22.04/24.04,
# Debian 12, Rocky/Alma/RHEL 8, 9, 10, CentOS Stream 9/10 and Arch (a build on a newer distro links a newer glibc
# than the older servers have). A gate after the build refuses binaries that need a glibc newer than 2.28 or a
# shared library outside glibc.
#
#   scripts/build-release.sh            # container build (needs Docker or Podman)
#   scripts/build-release.sh --host     # build with the host toolchain (the gate fails unless the host glibc <= 2.28)
#
# Environment: BUILD_IMAGE (default docker.io/rockylinux/rockylinux:8), CACHE (default ~/.cache/neximus-release:
# cargo registry, rustup toolchain and target dirs, so rebuilds are incremental).
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HOST=0
[ "${1:-}" = --host ] && HOST=1
ENGINE=$(command -v docker || command -v podman || true)
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/backend/Cargo.toml" | head -n1)
OUT="$ROOT/dist/neximus-$VERSION-x86_64"
BUILD_IMAGE=${BUILD_IMAGE:-docker.io/rockylinux/rockylinux:8}
BINS=(neximus neximus-agent neximus-webmail)
MAX_GLIBC=2.28
# the cache used to be ~/.cache/cockpit-release: move it once so the cargo registry and toolchain are reused
if [ -z "${CACHE:-}" ] && [ ! -e "$HOME/.cache/neximus-release" ] && [ -d "$HOME/.cache/cockpit-release" ]; then
    mv "$HOME/.cache/cockpit-release" "$HOME/.cache/neximus-release"
fi
CACHE=${CACHE:-$HOME/.cache/neximus-release}

# The gate, run where the binaries were built (inside the container, or on the host with --host). Arguments: the
# highest allowed glibc version, then the binaries. Prints the highest GLIBC_ symbol version of each binary and its
# NEEDED libraries; fails on a newer glibc symbol (naming the symbols) or on a library that is not part of glibc.
# shellcheck disable=SC2016
GATE='
max=$1; shift; rc=0
for b in "$@"; do
    syms=$(objdump -T "$b") || { echo "objdump failed on $b"; exit 1; }
    top=$(printf "%s\n" "$syms" | grep -o "GLIBC_[0-9][0-9.]*" | sed "s/^GLIBC_//" | sort -uV | tail -n1)
    [ -n "$top" ] || { echo "no GLIBC_ symbol versions found in $b"; exit 1; }
    needed=$(objdump -p "$b" | awk "/NEEDED/{print \$2}" | tr "\n" " ")
    printf "  %-16s max GLIBC_%-6s needs: %s\n" "${b##*/}" "$top" "$needed"
    if [ "$(printf "%s\n%s\n" "$top" "$max" | sort -V | tail -n1)" != "$max" ]; then
        echo "  FAIL: ${b##*/} needs GLIBC_$top (> GLIBC_$max) for:"
        printf "%s\n" "$syms" | grep -o "GLIBC_[0-9][0-9.]*.*" | while read -r ver rest; do
            v=${ver#GLIBC_}; v=${v%)}
            [ "$(printf "%s\n%s\n" "$v" "$max" | sort -V | tail -n1)" = "$max" ] || echo "    GLIBC_$v ${rest##* }"
        done | sort -u
        rc=1
    fi
    for lib in $needed; do
        case "$lib" in
            libc.so.6|libm.so.6|libgcc_s.so.1|libpthread.so.0|libdl.so.2|librt.so.1|libutil.so.1|ld-linux-x86-64.so.2) ;;
            *) echo "  FAIL: ${b##*/} links $lib, which is not part of glibc (it would differ between distros)"; rc=1 ;;
        esac
    done
done
exit $rc'

echo "==> frontend"
if [ -f "$ROOT/frontend/package.json" ]; then
    (cd "$ROOT/frontend" && { [ -d node_modules ] || npm ci; } && npm run build)
fi

echo "==> webmail frontend"
if [ -f "$ROOT/webmail/package.json" ]; then
    (cd "$ROOT/webmail" && { [ -d node_modules ] || npm ci; } && npm run build)
    [ -f "$ROOT/webmail/build/index.html" ] || { echo "webmail/build/index.html missing after the build"; exit 1; }
fi

echo "==> binaries"
if [ "$HOST" = 1 ]; then
    TARGET="$CACHE/target-host"
    (cd "$ROOT/backend" && CARGO_TARGET_DIR="$TARGET" cargo build --release --locked)
    echo "==> glibc gate (<= $MAX_GLIBC)"
    (cd "$TARGET/release" && bash -c "$GATE" gate "$MAX_GLIBC" "${BINS[@]}") \
        || { echo "glibc gate failed: build in the container instead (drop --host)"; exit 1; }
else
    [ -n "$ENGINE" ] || { echo "Docker or Podman needed (or --host)"; exit 1; }
    # target-el8: objects from the old Ubuntu build container must never be mixed in (other glibc, other compiler)
    TARGET="$CACHE/target-el8"
    mkdir -p "$CACHE/cargo" "$CACHE/rustup" "$CACHE/dnf-el8" "$TARGET"
    # clang + lld from the EL8 llvm-toolset (AppStream): GCC 8.5 is never used for the C code (aws-lc-sys, ring,
    # bundled SQLite), and the link goes through clang because GCC 8 does not know -fuse-ld=lld.
    # The repo's own .cargo/config.toml files are overridden: RUSTFLAGS replaces their rustflags and CARGO_TARGET_DIR
    # their target-dir.
    "$ENGINE" run --rm \
        -v "$ROOT:/src:ro" -v "$CACHE/cargo:/root/.cargo" -v "$CACHE/rustup:/root/.rustup" -v "$TARGET:/target" \
        -v "$CACHE/dnf-el8:/var/cache/dnf" \
        -e CARGO_TARGET_DIR=/target -e CC=clang -e CXX=clang++ \
        -e CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=clang -e RUSTFLAGS="-C link-arg=-fuse-ld=lld" \
        -e GATE="$GATE" -e MAX_GLIBC="$MAX_GLIBC" \
        "$BUILD_IMAGE" bash -euc '
            export PATH=/root/.cargo/bin:$PATH
            echo "build container: $(. /etc/os-release && echo "$PRETTY_NAME"), $(ldd --version | head -n1)"
            dnf -q -y --setopt=keepcache=1 install gcc gcc-c++ make cmake clang lld binutils perl-interpreter \
                pkgconf-pkg-config curl ca-certificates >/dev/null
            command -v rustup >/dev/null || curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal
            rustup update stable >/dev/null
            echo "$(rustc --version), $(clang --version | head -n1)"
            cd /src/backend && cargo build --release --locked
            echo "==> glibc gate (<= $MAX_GLIBC)"
            cd /target/release && bash -c "$GATE" gate "$MAX_GLIBC" neximus neximus-agent neximus-webmail' \
        || { echo "build or glibc gate failed"; exit 1; }
fi

echo "==> package"
rm -rf "$OUT" && mkdir -p "$OUT/bin"
for b in "${BINS[@]}"; do cp "$TARGET/release/$b" "$OUT/bin/"; done
# only what git knows: local notes about a production server (ignored files) never end up in a public release.
# Files added but not committed yet are included, files deleted in the working tree are skipped (publish-release.sh
# still insists on a clean, pushed tree).
(cd "$ROOT" && git ls-files -z --cached --others --exclude-standard scripts packaging LICENSE README.md 'docs/*.md' \
    | sort -zu | while IFS= read -r -d '' f; do if [ -f "$f" ]; then printf '%s\0' "$f"; fi; done | xargs -0 cp --parents -t "$OUT/")
tar -C "$ROOT/dist" -czf "$OUT.tar.gz" "$(basename "$OUT")"
# assets of a GitHub release: the tarball, the one-line installer and their checksums
cp "$ROOT/scripts/get.sh" "$ROOT/dist/get.sh"
(cd "$ROOT/dist" && sha256sum "$(basename "$OUT").tar.gz" get.sh >SHA256SUMS)
echo "==> $OUT.tar.gz (+ dist/get.sh, dist/SHA256SUMS)"
[ -d "$CACHE/target" ] && echo "(the old Ubuntu-built $CACHE/target is no longer used and can be deleted)"
echo "Copy it to the server: scp $OUT.tar.gz root@SERVER:/root/ && ssh root@SERVER 'tar xzf $(basename "$OUT").tar.gz'"
echo "Or publish it: scripts/publish-release.sh (GitHub release v$VERSION with these assets)"
