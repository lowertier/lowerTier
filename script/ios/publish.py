"""Attach an unsigned IPA to an existing release after checking every asset."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def gh(*args):
    return subprocess.check_output(["gh", *args])


def snapshot(tag):
    release = json.loads(gh("api", f"repos/{{owner}}/{{repo}}/releases/tags/{tag}"))
    if release["tag_name"] != tag or release["draft"] or release.get("immutable"):
        raise ValueError("Expected an existing mutable published release")
    assets = {}
    for asset in release["assets"]:
        # Use the current asset ID, avoiding cached downloads of a previous SHA256SUMS.
        data = gh("api", "-H", "Accept: application/octet-stream",
                  f"repos/{{owner}}/{{repo}}/releases/assets/{asset['id']}")
        if asset.get("digest") != "sha256:" + digest(data):
            raise ValueError(f"GitHub digest mismatch for {asset['name']}")
        assets[asset["name"]] = data
    return assets


def manifest(assets, ipa, contents):
    checks = {}
    for line in assets["SHA256SUMS"].decode().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (?:\./)?([A-Za-z0-9_.-]+)", line)
        if not match or match[2] in checks:
            raise ValueError("Malformed or duplicate checksum")
        checks[match[2]] = match[1]
    actual = {name: digest(data) for name, data in assets.items() if name != "SHA256SUMS"}
    if actual != checks or sum(n.endswith(".zip") for n in checks) != 6 or sum(
            n.endswith(".whl") for n in checks) != 6 or len(checks.keys() - {ipa}) != 12:
        raise ValueError("Release files do not match the expected checksums or asset set")
    checks[ipa] = digest(contents)
    return "".join(f"{sha}  ./{name}\n" for name, sha in checks.items()).encode()


def publish(tag, directory):
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise ValueError("Invalid tag")
    ipa = f"lowertier-ios-arm64-{tag}.ipa"
    original = snapshot(tag)
    contents = (directory / ipa).read_bytes()
    updates = {ipa: contents, "SHA256SUMS": manifest(original, ipa, contents)}
    with tempfile.TemporaryDirectory() as tmp:
        def upload(name, data):
            path = Path(tmp) / name
            path.write_bytes(data)
            gh("release", "upload", tag, str(path), "--clobber")

        changed = []
        try:
            for name, data in updates.items():
                if original.get(name) != data:
                    changed.append(name)
                    upload(name, data)
            if changed and snapshot(tag) != original | updates:
                raise ValueError("Release verification failed after upload")
        except Exception:
            # --clobber can delete the previous asset before an upload fails.
            for name in reversed(changed):
                try:
                    if name in original:
                        upload(name, original[name])
                    else:
                        gh("release", "delete-asset", tag, name, "--yes")
                except Exception as error:
                    print(f"Check {name} manually: rollback failed: {error}", file=sys.stderr)
            raise


if __name__ == "__main__":
    publish(sys.argv[1], Path(sys.argv[2]))
