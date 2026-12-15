#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CC_aarch64_linux_android="$bin/aarch64-linux-android29-clang"
export CXX_aarch64_linux_android="$bin/aarch64-linux-android29-clang++"
export AR_aarch64_linux_android="$bin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384 -C link-arg=-Wl,--build-id=sha1"
cargo build --manifest-path native/Cargo.toml --target aarch64-linux-android --release --locked -j 4
# Keep the matching symbol table outside the APK for native crash reports.
lib=native/target/aarch64-linux-android/release/libsegue_android.so
mkdir -p build/symbols build/jni/arm64-v8a
"$bin/llvm-objcopy" --only-keep-debug "$lib" build/symbols/libsegue_android.so.dbg
"$bin/llvm-strip" --strip-unneeded "$lib" -o build/jni/arm64-v8a/libsegue_android.so
# Use the interface helper from the very same checkout Cargo compiled, not the gate apps.
manifest=$(cargo metadata --manifest-path native/Cargo.toml --locked --format-version=1 | \
    node -p 'JSON.parse(require("fs").readFileSync(0)).packages.find(p=>p.name==="segue-kernel").manifest_path')
install -Dm644 "${manifest%/crates/*}/platform/android/xraymobile/src/main/java/org/xrayrust/mobile/XrayTunInterface.kt" build/adapter/XrayTunInterface.kt
