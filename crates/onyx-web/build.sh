#!/usr/bin/env bash
# Build the web client into crates/onyx-web/dist (embedded by onyx-server).
#
# Requires: rustup target add wasm32-unknown-unknown
#           cargo install wasm-bindgen-cli --version <version of the wasm-bindgen crate in Cargo.lock>
# Optional: wasm-opt (binaryen) to shrink the output.
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
PROFILE=${PROFILE:-web}
TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/target}

cargo build -p onyx-web --target wasm32-unknown-unknown --profile "$PROFILE"
[ "$PROFILE" = dev ] && PROFILE=debug

OUT=dist
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
wasm-bindgen --target web --no-typescript --remove-name-section --remove-producers-section --out-dir "$STAGE" --out-name onyx_web \
  "$TARGET_DIR/wasm32-unknown-unknown/$PROFILE/onyx_web.wasm"

if command -v wasm-opt >/dev/null && [ "$PROFILE" != debug ]; then
  wasm-opt -Os --enable-bulk-memory --enable-nontrapping-float-to-int \
    "$STAGE/onyx_web_bg.wasm" -o "$STAGE/onyx_web_bg.wasm"
fi

# Content-hashed file names: the server serves everything but index.html
# with a one-year immutable cache lifetime.
hashed() { # file ext -> name-hash.ext
  local h
  h=$(sha256sum "$1" | cut -c1-16)
  echo "$2-$h.$3"
}

rm -rf "$OUT"
mkdir -p "$OUT"
WASM=$(hashed "$STAGE/onyx_web_bg.wasm" onyx_web_bg wasm)
cp "$STAGE/onyx_web_bg.wasm" "$OUT/$WASM"
JS=$(hashed "$STAGE/onyx_web.js" onyx_web js)
cp "$STAGE/onyx_web.js" "$OUT/$JS"
CSS=$(hashed static/style.css style css)
cp static/style.css "$OUT/$CSS"
ICON=$(hashed static/icon.svg icon svg)
cp static/icon.svg "$OUT/$ICON"
sed -e "s|__JS__|$JS|g" -e "s|__WASM__|$WASM|g" static/boot.js > "$STAGE/boot.js"
BOOT=$(hashed "$STAGE/boot.js" boot js)
cp "$STAGE/boot.js" "$OUT/$BOOT"
sed -e "s|__JS__|$JS|g" -e "s|__WASM__|$WASM|g" -e "s|__CSS__|$CSS|g" \
    -e "s|__ICON__|$ICON|g" -e "s|__BOOT__|$BOOT|g" static/index.html > "$OUT/index.html"

# Browsers look for these under fixed names (served with "no-cache").
cp static/sw.js static/manifest.webmanifest static/*.png "$OUT/"

# Pre-compressed copies: the server sends these to clients that accept gzip,
# so a Raspberry Pi never compresses on the fly.
for f in "$OUT"/*.wasm "$OUT"/*.js "$OUT"/*.css "$OUT"/*.svg; do
  gzip -9 -n -k "$f"
done

echo "web client built into $(pwd)/$OUT:"
ls -la "$OUT"
