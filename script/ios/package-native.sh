#!/bin/bash
# Build an unsigned device archive. Signing and provisioning are separate.
set -euo pipefail
cd "$(dirname "$0")/../.."
out="${1:-benchmark-results/.work/ios-v0.0.6-shots}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
python3 script/ios/build-core.py
(cd ios && xcodegen generate)
xcodebuild -project ios/LowTier.xcodeproj -scheme LowTier -configuration Release \
    -sdk iphoneos -destination 'generic/platform=iOS' -derivedDataPath "$out/Derived" \
    CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO ARCHS=arm64 build
app="$out/Derived/Build/Products/Release-iphoneos/LowTier.app"
python3 script/ios/check-bundle.py "$app" --native
stage=$(mktemp -d "$out/package.XXXXXX")
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/Payload"
ditto --norsrc --noextattr "$app" "$stage/Payload/LowTier.app"
(cd "$stage" && /usr/bin/zip -q -r LowTier.ipa Payload && unzip -tq LowTier.ipa)
mv "$stage/LowTier.ipa" "$out/LowTier.ipa"
echo "$out/LowTier.ipa"
