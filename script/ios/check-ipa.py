"""Verify the transferred IPA on Linux before either release upload."""

from pathlib import Path
import plistlib
import re
import sys
import zipfile

path = Path(sys.argv[1])
tag = sys.argv[2]
if not re.fullmatch(r"v\d+\.\d+\.\d+", tag) or path.name != f"lowertier-ios-arm64-{tag}.ipa":
    raise SystemExit("Unexpected IPA name or tag")

with zipfile.ZipFile(path) as archive:
    root = "Payload/LowTier.app"
    names = archive.namelist()
    if len(names) != len(set(names)) or archive.testzip() is not None:
        raise SystemExit("Duplicate or corrupt IPA entries")
    for name in names:
        if not (name == "Payload/" or name.startswith(root + "/")) or ".." in name.split("/"):
            raise SystemExit(f"Unexpected IPA entry: {name}")
    for bundle in (root, root + "/PlugIns/LowTierPacketTunnel.appex"):
        info = plistlib.loads(archive.read(bundle + "/Info.plist"))
        if info["CFBundleShortVersionString"] != tag[1:] or not info["DTSDKName"].startswith("iphoneos"):
            raise SystemExit(f"Unexpected version or SDK for {bundle}")
        binary = archive.getinfo(bundle + "/" + info["CFBundleExecutable"])
        if not binary.file_size or not (binary.external_attr >> 16) & 0o111:
            raise SystemExit(f"Invalid executable for {bundle}")
