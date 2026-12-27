#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"

CARGO_BIN="cargo"
RUSTC_BIN=""
if command -v rustup >/dev/null 2>&1; then
  CARGO_BIN="$(rustup which cargo)"
  RUSTC_BIN="$(rustup which rustc)"
fi

echo "==> Building aarch64-apple-darwin..."
if [[ -n "$RUSTC_BIN" ]]; then
  RUSTC="$RUSTC_BIN" "$CARGO_BIN" build --release --target aarch64-apple-darwin
else
  "$CARGO_BIN" build --release --target aarch64-apple-darwin
fi

echo "==> Building x86_64-apple-darwin..."
if [[ -n "$RUSTC_BIN" ]]; then
  RUSTC="$RUSTC_BIN" "$CARGO_BIN" build --release --target x86_64-apple-darwin
else
  "$CARGO_BIN" build --release --target x86_64-apple-darwin
fi

mkdir -p target/universal-apple-darwin/release
lipo -create \
  target/aarch64-apple-darwin/release/disksage \
  target/x86_64-apple-darwin/release/disksage \
  -output target/universal-apple-darwin/release/disksage
chmod +x target/universal-apple-darwin/release/disksage

echo "==> Universal binary ready:"
file target/universal-apple-darwin/release/disksage
ls -lh target/universal-apple-darwin/release/disksage
shasum -a 256 target/universal-apple-darwin/release/disksage
