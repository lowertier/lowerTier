#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
out="${1:-benchmark-results/.work/ios-v0.0.6-shots}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
app="$out/Preview.app"
mkdir -p "$app/Contents/MacOS"
cp ios/Snapshots/Info.plist "$app/Contents/Info.plist"
sdk="$(xcrun --sdk macosx --show-sdk-path)"
xcrun swiftc -sdk "$sdk" -target arm64-apple-ios16.0-macabi -swift-version 5 -parse-as-library \
    -F "$sdk/System/iOSSupport/System/Library/Frameworks" -I "$sdk/System/iOSSupport/usr/include" \
    -L "$sdk/System/iOSSupport/usr/lib" -D SCREENSHOTS ios/App/*.swift ios/Snapshots/Runner.swift \
    lowertier/gui/src-tauri/plugins/vpn/ios/Sources/Shared.swift -o "$app/Contents/MacOS/Preview"
codesign -s - --force "$app"
"$app/Contents/MacOS/Preview" "$out"
