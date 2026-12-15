#!/usr/bin/env bash
# Build the Linux x86_64 release binaries locally, packaged the same way the
# Release workflow packages them (taiki-e/upload-rust-binary-action):
#   dist/binaric-x86_64-unknown-linux-gnu.tar.gz
#   dist/binaric-runtime-x86_64-unknown-linux-gnu.tar.gz
# plus a SHA256SUMS file.
#
# Usage:
#   ./build.sh                 build + package into dist/
#   ./build.sh --install       also copy binaric to tools/bin/binaric (viewer/samples use it)
#   ./build.sh --upload TAG    also attach the tarballs to GitHub release TAG
#                              (e.g. 0.1+4; replaces same-named assets)
set -euo pipefail

TARGET=x86_64-unknown-linux-gnu
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIST="$ROOT/dist"
INSTALL=0
UPLOAD_TAG=""

while [ $# -gt 0 ]; do
  case "$1" in
    --install) INSTALL=1 ;;
    --upload) UPLOAD_TAG="${2:?--upload needs a release tag, e.g. 0.1+4}"; shift ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]; then
  echo "build.sh builds $TARGET natively; this host is $(uname -s)-$(uname -m)." >&2
  exit 1
fi

cd "$ROOT"
echo "==> cargo build --release --target $TARGET (binaric, binaric-runtime)"
cargo build --release --locked --target "$TARGET" --bin binaric
cargo build --release --locked --target "$TARGET" -p binaric-runtime --bin binaric-runtime

rm -rf "$DIST"
mkdir -p "$DIST"
for bin in binaric binaric-runtime; do
  src="target/$TARGET/release/$bin"
  stage="$(mktemp -d)"
  cp "$src" "$stage/$bin"
  strip "$stage/$bin" 2>/dev/null || true
  tar -C "$stage" -czf "$DIST/$bin-$TARGET.tar.gz" "$bin"
  rm -rf "$stage"
done
(cd "$DIST" && sha256sum ./*.tar.gz > SHA256SUMS)

echo "==> built $(git rev-parse --short HEAD)$(git diff --quiet HEAD -- . ':!dist' || echo ' (dirty tree)')"
ls -lh "$DIST"

if [ "$INSTALL" = 1 ]; then
  mkdir -p tools/bin
  cp "target/$TARGET/release/binaric" tools/bin/binaric
  chmod +x tools/bin/binaric
  echo "==> installed tools/bin/binaric"
fi

if [ -n "$UPLOAD_TAG" ]; then
  echo "==> uploading to release $UPLOAD_TAG"
  gh release upload "$UPLOAD_TAG" "$DIST"/*.tar.gz --clobber
fi
