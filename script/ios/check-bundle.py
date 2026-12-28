"""Check the app, embedded extension, and runtime library paths."""

import json
from pathlib import Path
import plistlib
import subprocess
import sys

if not __debug__:
    raise SystemExit("Bundle checks require Python assertions")

app = Path(sys.argv[1]).resolve()
native = "--native" in sys.argv[2:]
extension = app / "PlugIns/LowTierPacketTunnel.appex"
app_info = plistlib.loads((app / "Info.plist").read_bytes())
extension_info = plistlib.loads((extension / "Info.plist").read_bytes())
assert extension_info["CFBundleIdentifier"] == app_info["CFBundleIdentifier"] + ".PacketTunnel"
assert extension_info["NSExtension"]["NSExtensionPointIdentifier"] == "com.apple.networkextension.packet-tunnel"
assert extension_info["LowTierAppGroup"] == app_info["LowTierAppGroup"]
assert extension_info["LowTierKeychainGroup"] == app_info["LowTierKeychainGroup"]
assert extension_info["CFBundleShortVersionString"] == app_info["CFBundleShortVersionString"], \
    "The app and PacketTunnel extension versions must match."
assert extension_info["CFBundleVersion"] == app_info["CFBundleVersion"], \
    "The app and PacketTunnel extension build numbers must match."
if native:
    version = (Path(__file__).resolve().parents[2] / "VERSION").read_text().strip()
    assert app_info["CFBundleShortVersionString"] == version, "MARKETING_VERSION must match VERSION"
# Ensure only one LowTier core binary exists inside the iOS bundle (in the PacketTunnel extension).
app_binary = app / app_info["CFBundleExecutable"]
app_symbols = subprocess.check_output(["xcrun", "nm", "-gU", str(app_binary)], text=True, stderr=subprocess.DEVNULL)
assert "run_network_instance" not in app_symbols, "The host iOS app must not duplicate the LowTier core."

for folder, info in [(app, app_info), (extension, extension_info)]:
    binary = folder / info["CFBundleExecutable"]
    if native:
        assert sorted(info["UIDeviceFamily"]) == [1, 2], "Expected a universal iPhone and iPad bundle"
        assert info["DTSDKName"].startswith("iphoneos"), "Expected a device SDK"
        assert info["MinimumOSVersion"] == "16.0"
        contents = binary.read_bytes()
        assert b"/Users/" not in contents, "Remove local build paths before packaging"
        assert b"Studio Mesh" not in contents, "Screenshot fixtures must stay outside the app"
    architectures = subprocess.check_output(["xcrun", "lipo", "-archs", str(binary)], text=True).split()
    assert architectures == ["arm64"], f"Unexpected architectures: {architectures}"
    output = subprocess.check_output(["xcrun", "otool", "-L", str(binary)], text=True)
    dependencies = [line.strip().split(" (", 1)[0] for line in output.splitlines()[1:]]
    for library in dependencies:
        assert library.startswith(("/System/Library/", "/usr/lib/", "@rpath/", "@loader_path/", "@executable_path/")), \
            f"The bundle references an external build path: {library}"
        assert "lowertier_ffi" not in library, "The VPN core must link from its static archive."
    print(json.dumps({
        "bundle": info["CFBundleIdentifier"], "architectures": architectures,
        "binary_bytes": binary.stat().st_size, "libraries": dependencies,
    }))
