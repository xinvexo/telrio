#!/usr/bin/env bash
set -euo pipefail

if ! xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
  if [ -d "/Applications/Xcode.app/Contents/Developer" ]; then
    export DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer"
  fi
fi

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IOS_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="$IOS_DIR/Telrio/RustLib"
mkdir -p "$OUT_DIR/include"

export IPHONEOS_DEPLOYMENT_TARGET=18.0

echo "[1/3] Ensuring Rust iOS targets are installed..."
rustup target add aarch64-apple-ios aarch64-apple-ios-sim

echo "[2/3] Building telrio-ffi (release) for iPhone (aarch64-apple-ios) & Simulator..."
cargo build --locked --manifest-path "$ROOT/Cargo.toml" --release -p telrio-ffi --target aarch64-apple-ios
cargo build --locked --manifest-path "$ROOT/Cargo.toml" --release -p telrio-ffi --target aarch64-apple-ios-sim

cp "$ROOT/crates/telrio-ffi/include/telrio_ffi.h" "$OUT_DIR/include/telrio_ffi.h"

cat > "$OUT_DIR/include/module.modulemap" <<'EOF'
module TelrioFFI {
    header "telrio_ffi.h"
    export *
}
EOF

rm -rf "$OUT_DIR/TelrioFFI.xcframework"
xcodebuild -create-xcframework \
    -library "$ROOT/target/aarch64-apple-ios/release/libtelrio_ffi.a" \
    -headers "$OUT_DIR/include" \
    -library "$ROOT/target/aarch64-apple-ios-sim/release/libtelrio_ffi.a" \
    -headers "$OUT_DIR/include" \
    -output "$OUT_DIR/TelrioFFI.xcframework"

echo "[3/3] Built $OUT_DIR/TelrioFFI.xcframework successfully."
