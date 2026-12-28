"""Offline packaging checks, including negative architecture and integrity cases."""

import base64
import csv
import hashlib
import io
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from email.parser import BytesParser
from pathlib import Path
from unittest.mock import patch

import backend
import build_wheels
import native

try:
    import tomllib
except ImportError:
    tomllib = None


def elf(machine=62, dynamic=0):
    # One executable PT_LOAD, optionally followed by PT_INTERP or PT_DYNAMIC.
    image = bytearray(208)
    image[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HH", image, 16, 3, machine)
    struct.pack_into("<Q", image, 32, 64)
    struct.pack_into("<HH", image, 54, 56, 2)
    struct.pack_into("<IIQQQQ", image, 64, 1, 5, 0, 0, 0, len(image))
    struct.pack_into("<IIQQQQ", image, 120, dynamic, 4, 176, 0, 0, 32)
    struct.pack_into("<QQ", image, 176, 1, 1)
    return bytes(image)


class Packages(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.output = Path(tmp.name)
        self.files = dict.fromkeys(native.COMMANDS, elf())

    def wheel(self):
        return backend.write_wheel(self.output, "linux", "x86_64", self.files)

    @unittest.skipIf(tomllib is None, "Manifest checks run on Python 3.11+")
    def test_manifest_sync_and_all_cargo_targets(self):
        def manifest(name):
            return tomllib.loads((backend.ROOT / name).read_text())

        version = backend.VERSION
        self.assertEqual(manifest("Cargo.toml")["workspace"]["package"]["version"], version)
        for package in manifest("Cargo.lock")["package"]:
            if package["name"] in (*native.COMMANDS, "lowertier-ffi"):
                self.assertEqual(package["version"], version)
        for command in native.COMMANDS:
            crate = manifest(f"{command}/Cargo.toml")
            meta = crate["package"]["metadata"]["binstall"]
            self.assertEqual(meta["pkg-fmt"], "zip")
            self.assertEqual(meta["bin-dir"], "{ bin }{ binary-ext }")
            self.assertEqual(len(meta["overrides"]), 8)
            for arch in native.ARCHES:
                for suffix, system in [("apple-darwin", "macos"), ("pc-windows-msvc", "windows"),
                                       ("unknown-linux-musl", "linux"), ("unknown-linux-gnu", "linux")]:
                    url = meta["overrides"][f"{arch}-{suffix}"]["pkg-url"]
                    self.assertEqual(url.replace("{ version }", version),
                                     f"https://github.com/lowertier/lowerTier/releases/download/v{version}/"
                                     f"lowertier-{system}-{arch}-v{version}.zip")
        project = manifest("pyproject.toml")["project"]
        with zipfile.ZipFile(self.wheel()) as z:
            meta = BytesParser().parsebytes(z.read(f"{backend.INFO}/METADATA"))
            self.assertEqual(meta["Version"], version)
            self.assertEqual(meta["Summary"], project["description"])
            self.assertEqual(meta["Requires-Python"], project["requires-python"])
            for name, url in project["urls"].items():
                self.assertIn(f"{name}, {url}", meta.get_all("Project-URL"))
            for name, fn in project["scripts"].items():
                self.assertIn(f"{name} = {fn}", backend.SCRIPTS)

    def test_tags_permissions_and_record(self):
        path = self.wheel()
        build_wheels.verify(path)
        with zipfile.ZipFile(path) as z:
            info = backend.INFO
            wheel = BytesParser().parsebytes(z.read(f"{info}/WHEEL"))
            self.assertEqual(wheel["Root-Is-Purelib"], "false")
            self.assertEqual(wheel.get_all("Tag"), [
                "py3-none-manylinux_2_17_x86_64", "py3-none-musllinux_1_1_x86_64"])
            for name in native.COMMANDS:
                self.assertEqual(z.getinfo(f"lowertier/_bin/{name}").external_attr >> 16, 0o100755)
            rows = list(csv.reader(io.StringIO(z.read(f"{info}/RECORD").decode())))
            self.assertEqual({r[0] for r in rows}, set(z.namelist()))
            self.assertEqual(rows[-1], [f"{info}/RECORD", "", ""])
            for name, value, size in rows[:-1]:
                data = z.read(name)
                self.assertEqual(int(size), len(data))
                self.assertEqual(base64.urlsafe_b64decode(value[7:] + "="), hashlib.sha256(data).digest())

    def test_reject_tampered_record(self):
        path = self.wheel()
        original = path.read_bytes()
        with zipfile.ZipFile(io.BytesIO(original)) as src, zipfile.ZipFile(path, "w") as dst:
            for entry in src.infolist():
                dst.writestr(entry, b"bad" if entry.filename.endswith("/RECORD") else src.read(entry))
        with self.assertRaisesRegex(ValueError, "RECORD"):
            build_wheels.verify(path)

    def test_dynamic_linux_is_local_only(self):
        for kind in (2, 3):
            files = dict(self.files, lowertier=elf(dynamic=kind))
            with self.assertRaisesRegex(ValueError, "Release ELF"):
                native.platforms("linux", "x86_64", files)
            self.assertEqual(native.platforms("linux", "x86_64", files, local=True), ["linux_x86_64"])
        with self.assertRaisesRegex(ValueError, "architecture"):
            native.static_elf(elf(), "aarch64")

    def test_macos_uses_higher_minimum(self):
        def macho(v):
            return struct.pack("<14I", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 24, 0, 0,
                               0x32, 24, 1, v << 16, 0, 0)
        files = dict(zip(native.COMMANDS, (macho(11), macho(13))))
        self.assertEqual(native.platforms("macos", "aarch64", files), ["macosx_13_0_arm64"])

    def test_windows_requires_matching_sidecars(self):
        pe = bytearray(128)
        pe[:2] = b"MZ"
        struct.pack_into("<I4sH", pe, 60, 64, b"PE\0\0", 0xAA64)
        files = dict.fromkeys(native.filenames("windows", "aarch64"), bytes(pe))
        self.assertEqual(native.platforms("windows", "aarch64", files), ["win_arm64"])
        with self.assertRaises(ValueError):
            native.check_pe(pe, "x86_64")
        del files["wintun.dll"]
        with self.assertRaises(ValueError):
            native.platforms("windows", "aarch64", files)

    def test_missing_protoc(self):
        with patch("shutil.which", side_effect=["cargo", None]), self.assertRaisesRegex(RuntimeError, "protoc"):
            backend.build_wheel(self.output)

    def test_launchers(self):
        with zipfile.ZipFile(self.wheel()) as z:
            z.extractall(self.output)
        subprocess.run([sys.executable, "-c", """
import sys
from unittest.mock import patch
from lowertier import _cli, binary_path
sys.argv = ["shim", "one argument", "--version"]
try:
    binary_path("../other")
except ValueError:
    pass
else:
    raise AssertionError("untrusted command")
with patch.object(_cli, "binary_path", return_value="/test/cli"), patch.object(_cli, "os") as os:
    os.name = "posix"
    os.execv.side_effect = SystemExit
    try:
        _cli.main()
    except SystemExit:
        pass
    os.execv.assert_called_once_with("/test/cli", ["/test/cli", *sys.argv[1:]])
    os.name = "nt"
    with patch("subprocess.Popen") as popen:
        popen.return_value.__enter__.return_value.wait.side_effect = [KeyboardInterrupt, 42]
        assert _cli.tracker() == 42
        popen.assert_called_once_with(["/test/cli", *sys.argv[1:]])
        _cli.binary_path.assert_called_with("lowertier-tracker")
"""], check=True, cwd=self.output, env=dict(os.environ, PYTHONPATH=str(self.output)))


if __name__ == "__main__":
    unittest.main()
