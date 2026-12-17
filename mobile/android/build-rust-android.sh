#!/usr/bin/env bash
set -euo pipefail

ndk="${1:?Android NDK directory required}"
output="${2:?JNI output directory required}"
case "$(uname -s)" in
  Darwin) host=darwin-x86_64 ;;
  Linux) host=linux-x86_64 ;;
  *) echo 'Build the Android native library on macOS or Linux.' >&2; exit 1 ;;
esac
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ndk/toolchains/llvm/prebuilt/$host/bin/aarch64-linux-android28-clang"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS='-C link-arg=-Wl,-z,max-page-size=16384'
cargo build --locked --release -p telrio-ffi --target aarch64-linux-android --target-dir target
mkdir -p "$output"
cp target/aarch64-linux-android/release/libtelrio_ffi.so "$output/"
