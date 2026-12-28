"""Package the six core artifacts or checksum-verified GitHub release ZIPs."""

import argparse
import hashlib
import zipfile
from pathlib import Path

import backend
from native import TARGETS, filenames, platforms, require


def verify(path, expected=None):
    """Verify the platform, all payload hashes, file modes and generated metadata."""
    prefix = f"lowertier-{backend.VERSION}-py3-none-"
    require(path.name.startswith(prefix) and path.suffix == ".whl", f"Bad wheel name: {path}")
    tag = path.stem[len(prefix):]
    system = {"macosx": "macos", "win": "windows", "manylinux": "linux"}.get(tag.split("_")[0])
    arch = "x86_64" if tag.endswith(("_x86_64", "_amd64")) else "aarch64"
    require(system, f"Unsupported release tag: {tag}")
    with zipfile.ZipFile(path) as wheel:
        names = wheel.namelist()
        require(len(names) == len(set(names)), "Duplicate wheel members")
        files = {name: wheel.read(f"lowertier/_bin/{name}") for name in filenames(system, arch)}
        if expected is not None:
            require(files == expected, "Wheel payload differs from input")
        tags = platforms(system, arch, files)
        require(tag == ".".join(tags), "Wheel platform mismatch")
        info = backend.INFO
        readme = wheel.read(f"{info}/METADATA").partition(b"\n\n")[2]
        license_text = wheel.read(f"{info}/licenses/LICENSE")
        require(readme and license_text, "Missing project description or license")
        entries = backend.contents(files, tags, readme, license_text)
        require(set(names) == set(entries), "Unexpected or missing wheel members")
        for name, data in entries.items():
            require(wheel.getinfo(name).external_attr >> 16 == backend.mode(name), f"Wrong mode: {name}")
            require(wheel.read(name) == data, f"Invalid wheel member: {name}")
    print("Verified", path.name)
    return system, arch


def release_zip(path, names, checksums):
    require(hashlib.sha256(path.read_bytes()).hexdigest() == checksums.get(path.name),
            f"Missing or incorrect SHA256SUMS entry for {path.name}")
    with zipfile.ZipFile(path) as archive:
        members = archive.namelist()
        require(len(members) == len(set(members)), "Duplicate archive members")
        require(set(members) == {*names, "README.md", "LICENSE", "VERSION"},
                f"Unexpected archive contents: {path}")
        require(archive.read("VERSION").decode().strip() == backend.VERSION, "ZIP version mismatch")
        return ({name: archive.read(name) for name in names},
                archive.read("README.md"), archive.read("LICENSE"))


def build(args):
    args.output.mkdir(parents=True, exist_ok=True)
    if args.zips:
        checksums = {}
        for line in (args.zips / "SHA256SUMS").read_text().splitlines():
            sha, filename = line.split()
            checksums[filename.removeprefix("./")] = sha
    else:
        require({p.name for p in args.artifacts.iterdir()} == set(TARGETS),
                "Expected exactly the six release artifact directories")
    for target, (system, arch) in sorted(TARGETS.items()):
        names = filenames(system, arch)
        if args.zips:
            path = args.zips / f"{target}-v{backend.VERSION}.zip"
            files, readme, license_text = release_zip(path, names, checksums)
        else:
            directory = args.artifacts / target
            require({p.name for p in directory.iterdir()} == set(names), f"Wrong files in {target}")
            files = {name: (directory / name).read_bytes() for name in names}
            readme = license_text = None
        wheel = backend.write_wheel(args.output, system, arch, files,
                                    readme=readme, license_text=license_text)
        if args.verify:
            verify(wheel, files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--artifacts", type=Path, help="Directory of core.yml artifacts")
    source.add_argument("--zips", type=Path, help="Directory of release ZIPs and SHA256SUMS")
    parser.add_argument("--output", type=Path, default=Path("dist"))
    parser.add_argument("--verify", action="store_true", help="Validate all six wheels in output")
    args = parser.parse_args()
    if args.artifacts or args.zips:
        build(args)
    elif not args.verify:
        parser.error("Specify --artifacts, --zips or --verify")
    if args.verify:
        wheels = sorted(args.output.glob("*.whl"))
        require(len(wheels) == len(TARGETS), "Expected six wheels")
        if not (args.artifacts or args.zips):
            require({verify(p) for p in wheels} == set(TARGETS.values()), "Missing platform")


if __name__ == "__main__":
    main()
