#!/usr/bin/env bash
# Build a release tarball: dist/cockpit-<version>-x86_64.tar.gz with bin/cockpit, bin/cockpit-agent,
# bin/cockpit-webmail (the panel SPA is embedded in `cockpit`, the webmail SPA in `cockpit-webmail`), scripts/,
# packaging/, docs/.
#
# The binaries are built inside an Ubuntu 22.04 container so they run on Ubuntu 22.04/24.04 and Debian 12
# (a build on a newer desktop distro links a newer glibc than those servers have).
#
#   scripts/build-release.sh            # container build (needs Docker or Podman)
#   scripts/build-release.sh --host     # build with the host toolchain (only when the host glibc <= 2.35)
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HOST=0
[ "${1:-}" = --host ] && HOST=1
ENGINE=$(command -v docker || command -v podman || true)
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/backend/Cargo.toml" | head -n1)
OUT="$ROOT/dist/cockpit-$VERSION-x86_64"
CACHE=${CACHE:-$HOME/.cache/cockpit-release}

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
    (cd "$ROOT/backend" && CARGO_TARGET_DIR="$CACHE/target" cargo build --release --locked)
else
    [ -n "$ENGINE" ] || { echo "Docker or Podman needed (or --host)"; exit 1; }
    mkdir -p "$CACHE/cargo" "$CACHE/rustup" "$CACHE/target"
    "$ENGINE" run --rm \
        -v "$ROOT:/src:ro" -v "$CACHE/cargo:/root/.cargo" -v "$CACHE/rustup:/root/.rustup" -v "$CACHE/target:/target" \
        -e CARGO_TARGET_DIR=/target -e RUSTFLAGS="-C link-arg=-fuse-ld=lld" \
        docker.io/library/ubuntu:22.04 bash -euc '
            export DEBIAN_FRONTEND=noninteractive PATH=/root/.cargo/bin:$PATH
            apt-get update -qq && apt-get install -y -qq build-essential pkg-config cmake clang lld curl ca-certificates >/dev/null
            command -v cargo >/dev/null || curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal
            rustup update stable >/dev/null
            cd /src/backend && cargo build --release --locked'
fi

echo "==> package"
rm -rf "$OUT" && mkdir -p "$OUT/bin"
cp "$CACHE/target/release/cockpit" "$CACHE/target/release/cockpit-agent" "$CACHE/target/release/cockpit-webmail" "$OUT/bin/"
# only what git tracks: local notes about a production server (ignored files) never end up in a public release
(cd "$ROOT" && git ls-files -z scripts packaging LICENSE README.md 'docs/*.md' | xargs -0 cp --parents -t "$OUT/")
tar -C "$ROOT/dist" -czf "$OUT.tar.gz" "$(basename "$OUT")"
# assets of a GitHub release: the tarball, the one-line installer and their checksums
cp "$ROOT/scripts/get.sh" "$ROOT/dist/get.sh"
(cd "$ROOT/dist" && sha256sum "$(basename "$OUT").tar.gz" get.sh >SHA256SUMS)
echo "==> $OUT.tar.gz (+ dist/get.sh, dist/SHA256SUMS)"
echo "Copy it to the server: scp $OUT.tar.gz root@SERVER:/root/ && ssh root@SERVER 'tar xzf $(basename "$OUT").tar.gz'"
echo "Or publish it: scripts/publish-release.sh (GitHub release v$VERSION with these assets)"
