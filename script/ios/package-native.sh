#!/bin/bash
# Build an unsigned device archive. Signing and provisioning are separate.
set -euo pipefail
cd "$(dirname "$0")/../.."
version=$(cat VERSION)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid VERSION" >&2; exit 1; }
out="${1:-benchmark-results/.work/ios-v$version-shots}"
name=LowTier.ipa
if [[ $# == 2 && $2 == --versioned ]]; then
    name="lowertier-ios-arm64-v$version.ipa"
elif [[ $# -gt 1 ]]; then
    echo "Usage: $0 [output-directory [--versioned]]" >&2
    exit 2
fi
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
(cd "$stage" && unzip -qo LowTier.ipa -d extracted)
python3 script/ios/check-bundle.py "$stage/extracted/Payload/LowTier.app" --native
mv "$stage/LowTier.ipa" "$out/$name"
(cd "$out" && shasum -a 256 "$name")
