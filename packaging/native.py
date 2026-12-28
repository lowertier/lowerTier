"""Classify release executables without running them or using host tools."""

import struct

COMMANDS = ("lowertier", "lowertier-tracker")
ARCHES = ("x86_64", "aarch64")
SYSTEMS = ("linux", "macos", "windows")
TARGETS = {f"lowertier-{os}-{arch}": (os, arch) for os in SYSTEMS for arch in ARCHES}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def filenames(system, arch):
    if system != "windows":
        return COMMANDS
    drivers = ("Packet.dll", "wintun.dll")
    if arch == "x86_64":
        drivers += ("WinDivert64.sys",)
    return tuple(name + ".exe" for name in COMMANDS) + drivers


def static_elf(data, arch):
    require(data.startswith(b"\x7fELF\x02\x01\x01"), "Expected little-endian ELF64")
    kind, machine = struct.unpack_from("<HH", data, 16)
    require(kind in (2, 3) and machine == {"x86_64": 62, "aarch64": 183}[arch],
            "Wrong ELF architecture or type")
    offset, = struct.unpack_from("<Q", data, 32)
    size, count = struct.unpack_from("<HH", data, 54)
    require(size == 56 and count and offset + count * size <= len(data), "Invalid ELF headers")
    executable = False
    static = True
    for i in range(count):
        kind, flags, start, _, _, length = struct.unpack_from("<IIQQQQ", data, offset + i * size)
        require(start + length <= len(data), "Truncated ELF segment")
        if kind == 1 and flags & 1 and length:
            executable = True
        elif kind == 3:  # PT_INTERP
            static = False
        elif kind == 2:  # PT_DYNAMIC is also present in static PIE binaries.
            require(length % 16 == 0, "Malformed dynamic segment")
            for tag, _ in struct.iter_unpack("<QQ", memoryview(data)[start:start + length]):
                if tag == 0:
                    break
                if tag == 1:  # DT_NEEDED
                    static = False
    require(executable, "Missing executable ELF segment")
    return static


def mac_minimum(data, arch):
    magic, cpu, _, kind, count, size = struct.unpack_from("<6I", data)
    require(magic == 0xFEEDFACF and kind == 2 and
            cpu == {"x86_64": 0x01000007, "aarch64": 0x0100000C}[arch],
            "Expected a thin Mach-O executable for the requested architecture")
    cursor = 32
    require(cursor + size <= len(data), "Truncated Mach-O")
    for _ in range(count):
        command, length = struct.unpack_from("<II", data, cursor)
        require(length >= 8 and cursor + length <= 32 + size, "Invalid Mach-O command")
        if command == 0x32:  # LC_BUILD_VERSION
            platform, minimum = struct.unpack_from("<II", data, cursor + 8)
            require(platform == 1, "Expected macOS")
        elif command == 0x24:  # LC_VERSION_MIN_MACOSX
            minimum, = struct.unpack_from("<I", data, cursor + 8)
        else:
            cursor += length
            continue
        require(minimum >= 10 << 16, "Invalid macOS deployment target")
        return minimum >> 16, (minimum >> 8) & 255
    raise ValueError("Missing macOS deployment target")


def check_pe(data, arch):
    offset, = struct.unpack_from("<I", data, 60)
    signature, machine = struct.unpack_from("<4sH", data, offset)
    require(data.startswith(b"MZ") and signature == b"PE\0\0" and
            machine == {"x86_64": 0x8664, "aarch64": 0xAA64}[arch],
            "Wrong PE architecture or signature")


def platforms(system, arch, files, *, local=False):
    require((system, arch) in TARGETS.values(), "Unsupported platform")
    require(set(files) == set(filenames(system, arch)), "Unexpected or missing native files")
    if system == "linux":
        static = [static_elf(data, arch) for data in files.values()]
        if all(static):
            return [f"manylinux_2_17_{arch}", f"musllinux_1_1_{arch}"]
        # A local GNU build is not a portable release wheel.
        require(local, "Release ELF has PT_INTERP or DT_NEEDED")
        return [f"linux_{arch}"]
    if system == "macos":
        major, minor = max(mac_minimum(data, arch) for data in files.values())
        cpu = "arm64" if arch == "aarch64" else arch
        return [f"macosx_{major}_{minor}_{cpu}"]
    for data in files.values():
        check_pe(data, arch)
    return ["win_arm64" if arch == "aarch64" else "win_amd64"]
