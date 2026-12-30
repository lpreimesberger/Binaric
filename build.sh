#!/usr/bin/env bash
# Build the Linux x86_64 release binaries locally, packaged the same way the
# Release workflow packages them (.github/workflows/release.yml):
#   dist/binaric-x86_64-unknown-linux-gnu.tar.gz          (binaric + libbinaric_crypto_rt.a)
#   dist/binaric-runtime-x86_64-unknown-linux-gnu.tar.gz  (binaric-runtime)
#   dist/binaric-ui-x86_64-unknown-linux-gnu.tar.gz       (binaric-ui + LICENSE-DejaVu.txt)
#   dist/binaric-skill.zip                                (when `zip` is installed)
# plus a SHA256SUMS file.
set -euo pipefail

TARGET=x86_64-unknown-linux-gnu
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIST="$ROOT/dist"
BIN_DIR="$ROOT/target/$TARGET/release"
DEJAVU_LICENSE="$ROOT/crates/binaric-ui/fonts/LICENSE-DejaVu.txt"
INSTALL=0
LINK_LOCAL=0
UPLOAD_TAG=""

usage() {
  cat <<'EOF'
Build the Linux x86_64 release binaries locally, packaged like release.yml:
  dist/binaric-x86_64-unknown-linux-gnu.tar.gz          (binaric + libbinaric_crypto_rt.a)
  dist/binaric-runtime-x86_64-unknown-linux-gnu.tar.gz  (binaric-runtime)
  dist/binaric-ui-x86_64-unknown-linux-gnu.tar.gz       (binaric-ui + LICENSE-DejaVu.txt)
  dist/binaric-skill.zip                                (when `zip` is installed)
plus dist/SHA256SUMS.

Usage:
  ./build.sh                 build + package into dist/
  ./build.sh --install       also copy binaries, libbinaric_crypto_rt.a, and
                             LICENSE-DejaVu.txt into tools/bin/
  ./build.sh --link-local    also symlink binaric, binaric-runtime, and
                             binaric-ui into ${XDG_BIN_HOME:-$HOME/.local/bin}
  ./build.sh --upload TAG    also attach dist/*.tar.gz (and binaric-skill.zip,
                             if built) to GitHub release TAG (replaces
                             same-named assets)
  -h, --help                 show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --install) INSTALL=1 ;;
    --link-local) LINK_LOCAL=1 ;;
    --upload) UPLOAD_TAG="${2:?--upload needs a release tag, e.g. 0.1+48}"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]; then
  echo "build.sh builds $TARGET natively; this host is $(uname -s)-$(uname -m)." >&2
  exit 1
fi

cd "$ROOT"
echo "==> cargo build --release --target $TARGET (binaric-crypto-rt, binaric, binaric-runtime, binaric-ui)"
cargo build --release --locked --target "$TARGET" \
  -p binaric-crypto-rt \
  -p binaric \
  -p binaric-runtime \
  -p binaric-ui

test -x "$BIN_DIR/binaric"
test -f "$BIN_DIR/libbinaric_crypto_rt.a"
test -x "$BIN_DIR/binaric-runtime"
test -x "$BIN_DIR/binaric-ui"
test -f "$DEJAVU_LICENSE"

pack_tarball() {
  local bin="$1"
  shift
  local stage
  stage="$(mktemp -d)"
  cp "$BIN_DIR/$bin" "$stage/$bin"
  strip "$stage/$bin" 2>/dev/null || true
  local members=("$bin")
  local extra
  for extra in "$@"; do
    cp "$extra" "$stage/"
    members+=("$(basename "$extra")")
  done
  tar -C "$stage" -czf "$DIST/$bin-$TARGET.tar.gz" "${members[@]}"
  rm -rf "$stage"
}

rm -rf "$DIST"
mkdir -p "$DIST"

pack_tarball binaric "$BIN_DIR/libbinaric_crypto_rt.a"
pack_tarball binaric-runtime
pack_tarball binaric-ui "$DEJAVU_LICENSE"

if command -v zip >/dev/null 2>&1; then
  stage="$(mktemp -d)"
  "$BIN_DIR/binaric" skill install --dir "$stage/binaric"
  (cd "$stage" && zip -q -r -X "$DIST/binaric-skill.zip" binaric)
  rm -rf "$stage"
else
  echo "warning: 'zip' not found on PATH; skipping dist/binaric-skill.zip" >&2
fi

(
  cd "$DIST"
  archives=(
    "binaric-$TARGET.tar.gz"
    "binaric-runtime-$TARGET.tar.gz"
    "binaric-ui-$TARGET.tar.gz"
  )
  if [ -f "binaric-skill.zip" ]; then
    archives+=("binaric-skill.zip")
  fi
  sha256sum "${archives[@]}" > SHA256SUMS
)

echo "==> built $(git rev-parse --short HEAD)$(git diff --quiet HEAD -- . ':!dist' || echo ' (dirty tree)')"
ls -lh "$DIST"

if [ "$INSTALL" = 1 ]; then
  mkdir -p tools/bin
  for bin in binaric binaric-runtime binaric-ui; do
    cp "$BIN_DIR/$bin" "tools/bin/$bin"
    chmod +x "tools/bin/$bin"
  done
  cp "$BIN_DIR/libbinaric_crypto_rt.a" tools/bin/libbinaric_crypto_rt.a
  cp "$DEJAVU_LICENSE" tools/bin/LICENSE-DejaVu.txt
  echo "==> installed binaric, binaric-runtime, binaric-ui, libbinaric_crypto_rt.a, LICENSE-DejaVu.txt to tools/bin/"
fi

if [ "$LINK_LOCAL" = 1 ]; then
  LOCAL_BIN="${XDG_BIN_HOME:-$HOME/.local/bin}"
  mkdir -p "$LOCAL_BIN"
  for bin in binaric binaric-runtime binaric-ui; do
    ln -sfn "$BIN_DIR/$bin" "$LOCAL_BIN/$bin"
  done
  echo "==> linked binaric, binaric-runtime, binaric-ui into $LOCAL_BIN"
fi

if [ -n "$UPLOAD_TAG" ]; then
  assets=("$DIST"/*.tar.gz)
  if [ -f "$DIST/binaric-skill.zip" ]; then
    assets+=("$DIST/binaric-skill.zip")
  fi
  echo "==> uploading to release $UPLOAD_TAG"
  gh release upload "$UPLOAD_TAG" "${assets[@]}" --clobber
fi
