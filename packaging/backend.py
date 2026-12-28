"""In-tree PEP 517 wheel backend. Only the Python standard library is required."""

import base64
import csv
import hashlib
import io
import json
import platform
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

from native import ARCHES, COMMANDS, filenames, platforms, require

ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT / "VERSION").read_text().strip()
require(re.fullmatch(r"\d+\.\d+\.\d+", VERSION), "Expected a numeric release VERSION")
INFO = f"lowertier-{VERSION}.dist-info"
SCRIPTS = """[console_scripts]
lowertier = lowertier._cli:main
lowertier-tracker = lowertier._cli:tracker
"""


def digest(data):
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")


def record(files):
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    for name, data in files.items():
        writer.writerow([name, digest(data), len(data)])
    writer.writerow([f"{INFO}/RECORD", "", ""])
    return output.getvalue().encode()


def contents(files, tags, readme, license_text):
    package = ROOT / "python/lowertier"
    entries = {f"lowertier/{name}": (package / name).read_bytes()
               for name in ("__init__.py", "__main__.py", "_cli.py")}
    entries.update({f"lowertier/_bin/{name}": data for name, data in files.items()})
    metadata = f"""Metadata-Version: 2.4
Name: lowertier
Version: {VERSION}
Summary: Peer-to-peer VPN with routed IP and optional Layer 2 Ethernet bridging
Requires-Python: >=3.9
License-File: LICENSE
Project-URL: Homepage, https://lowertier.github.io/
Project-URL: Documentation, https://lowertier.github.io/docs/
Project-URL: Repository, https://github.com/lowertier/lowerTier
Description-Content-Type: text/markdown

"""
    entries[f"{INFO}/METADATA"] = metadata.encode() + readme
    wheel = "Wheel-Version: 1.0\nGenerator: lowertier\nRoot-Is-Purelib: false\n"
    entries[f"{INFO}/WHEEL"] = (wheel + "".join(f"Tag: py3-none-{tag}\n" for tag in tags)).encode()
    entries[f"{INFO}/entry_points.txt"] = SCRIPTS.encode()
    entries[f"{INFO}/licenses/LICENSE"] = license_text
    entries[f"{INFO}/RECORD"] = record(entries)
    return entries


def mode(name):
    return 0o100755 if name in {f"lowertier/_bin/{cmd}" for cmd in COMMANDS} else 0o100644


def write_wheel(directory, system, arch, files, *, local=False, readme=None, license_text=None):
    tags = platforms(system, arch, files, local=local)
    path = Path(directory) / f"lowertier-{VERSION}-py3-none-{'.'.join(tags)}.whl"
    entries = contents(files, tags, readme or (ROOT / "README.md").read_bytes(),
                       license_text or (ROOT / "LICENSE").read_bytes())
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in entries.items():
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = mode(name) << 16
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
    return path


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    """Compile the checkout, never substitute a remote release for local code."""
    system = {"Linux": "linux", "Darwin": "macos", "Windows": "windows"}.get(platform.system())
    cpu = platform.machine().lower()
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(cpu, cpu)
    require(system and arch in ARCHES, f"Unsupported host: {platform.system()} {cpu}")
    for tool in ("cargo", "protoc"):
        if not shutil.which(tool):
            raise RuntimeError(f"Source builds require {tool} on PATH. Install it or use a prebuilt wheel.")
    command = [
        "cargo", "build", "--locked", "--release", "--package", "lowertier",
        "--package", "lowertier-tracker", "--features", "lowertier-tracker/server",
        "--bins", "--message-format=json-render-diagnostics",
    ]
    # Use Cargo's actual paths, including custom target directories.
    result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, check=True)
    files = {}
    for line in result.stdout.splitlines():
        event = json.loads(line)
        if event.get("executable") and event["target"]["name"] in COMMANDS:
            binary = Path(event["executable"])
            files[binary.name] = binary.read_bytes()
    if system == "windows":
        drivers = ROOT / "lowertier/third_party" / ("arm64" if arch == "aarch64" else arch)
        for name in filenames(system, arch):
            if not name.endswith(".exe"):
                files[name] = (drivers / name).read_bytes()
    return write_wheel(wheel_directory, system, arch, files, local=True).name
