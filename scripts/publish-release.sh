#!/usr/bin/env bash
# Publish dist/ (built by scripts/build-release.sh) as GitHub release v<version>, with the tarball, get.sh and
# SHA256SUMS as assets. Needs the gh CLI logged in, a clean working tree and the commit already pushed.
#
#   scripts/build-release.sh && scripts/publish-release.sh [--notes-file FILE] [--draft]
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
NOTES=""
DRAFT=()
while [ $# -gt 0 ]; do
    case "$1" in
        --notes-file) NOTES=$2; shift ;;
        --draft) DRAFT=(--draft) ;;
        *) echo "unknown option $1"; exit 2 ;;
    esac
    shift
done
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' backend/Cargo.toml | head -n1)
TAG="v$VERSION"
TARBALL="dist/neximus-$VERSION-x86_64.tar.gz"
command -v gh >/dev/null || { echo "gh CLI is needed"; exit 1; }
[ -f "$TARBALL" ] && [ -f dist/get.sh ] && [ -f dist/SHA256SUMS ] || { echo "run scripts/build-release.sh first"; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "commit your changes first (the release must match a commit)"; exit 1; }
git fetch -q origin
[ "$(git rev-parse HEAD)" = "$(git rev-parse '@{u}')" ] || { echo "push the commit first"; exit 1; }
(cd dist && sha256sum -c --quiet SHA256SUMS) || { echo "dist/SHA256SUMS does not match the files"; exit 1; }
gh release view "$TAG" >/dev/null 2>&1 && { echo "release $TAG already exists: bump the version in backend/Cargo.toml"; exit 1; }

# safety net for a public repo: no file in the tarball may be one git ignores
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
tar -xzf "$TARBALL" -C "$tmp"
(cd "$tmp/neximus-$VERSION-x86_64" && find scripts packaging docs -type f) | while read -r f; do
    git ls-files --error-unmatch "$f" >/dev/null 2>&1 || { echo "not tracked by git, refusing to publish: $f"; exit 1; }
done

ARGS=(--title "Neximus Cockpit $TAG" --target "$(git rev-parse HEAD)" "${DRAFT[@]}")
if [ -n "$NOTES" ]; then ARGS+=(--notes-file "$NOTES"); else ARGS+=(--generate-notes); fi
gh release create "$TAG" "$TARBALL" dist/get.sh dist/SHA256SUMS "${ARGS[@]}"
