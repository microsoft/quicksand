#!/usr/bin/env python3
"""Remove wheels from a directory that don't match the current platform.

uv incorrectly prefers linux_aarch64 over macosx_arm64 when both are in
--find-links.  This script removes non-native platform-specific wheels
so only compatible ones remain.

Usage:
    python scripts/ci/filter_deps_platform.py deps/
"""

from __future__ import annotations

import contextlib
import platform
import re
import struct
import subprocess
import sys
import sysconfig
from collections.abc import Iterable
from pathlib import Path

_MACOSX_TAG_RE = re.compile(r"^macosx_(\d+)_(\d+)_(arm64|x86_64|universal2)$")
_MANYLINUX_TAG_RE = re.compile(r"^(?:manylinux_(\d+)_(\d+)|manylinux2014)_(x86_64|aarch64)$")
_MUSLLINUX_TAG_RE = re.compile(r"^musllinux_(\d+)_(\d+)_(x86_64|aarch64)$")
_MUSL_VERSION_RE = re.compile(r"Version\s+(\d+)\.(\d+)")
_PY_TAG_RE = re.compile(r"^(py|cp)(\d)(\d*)$")


def _parse_wheel_filename(filename: str) -> tuple[str, str, str, str] | None:
    """Parse ``{dist}-{ver}(-{build})?-{py}-{abi}-{plat}.whl`` into ``(name, py, abi, plat)``."""
    if not filename.endswith(".whl"):
        return None
    parts = filename[:-4].split("-")
    if len(parts) not in (5, 6):
        return None
    return parts[0], parts[-3], parts[-2], parts[-1]


def _expand_wheel_tags(py: str, abi: str, plat: str) -> set[tuple[str, str, str]]:
    """Expand PEP 425 compressed tag sets into concrete ``(py, abi, plat)`` triples."""
    return {
        (p, a, pl)
        for p in py.split(".")
        for a in abi.split(".")
        for pl in plat.split(".")
        if p and a and pl
    }


def _supported_sys_tags() -> frozenset[tuple[str, str, str]] | None:
    """Return concrete ``(py, abi, plat)`` tags supported by the current interpreter."""
    try:
        from packaging.tags import sys_tags
    except ImportError:
        return None
    return frozenset((t.interpreter, t.abi, t.platform) for t in sys_tags())


def _parse_version_tuple(raw: str) -> tuple[int, int] | None:
    parts = raw.split(".")
    if len(parts) < 2:
        return None
    try:
        return int(parts[0]), int(parts[1])
    except ValueError:
        return None


def _host_darwin_version() -> tuple[int, int] | None:
    ver, _, _ = platform.mac_ver()
    return _parse_version_tuple(ver) if ver else None


def _read_elf_interp(executable: str | Path) -> str | None:
    """Return the ELF ``PT_INTERP`` path for *executable*, or None if unreadable/non-ELF."""
    try:
        with Path(executable).open("rb") as f:
            ident = f.read(16)
            if len(ident) < 16 or ident[:4] != b"\x7fELF":
                return None
            ei_class, ei_data = ident[4], ident[5]
            if ei_class not in (1, 2) or ei_data not in (1, 2):
                return None
            endian = "<" if ei_data == 1 else ">"
            if ei_class == 1:
                hdr = f.read(36)
                if len(hdr) < 36:
                    return None
                e_phoff = struct.unpack_from(f"{endian}I", hdr, 12)[0]
                e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", hdr, 26)
                min_phentsize = 32
            else:
                hdr = f.read(48)
                if len(hdr) < 48:
                    return None
                e_phoff = struct.unpack_from(f"{endian}Q", hdr, 16)[0]
                e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", hdr, 38)
                min_phentsize = 56
            if e_phentsize < min_phentsize or e_phnum == 0:
                return None
            for idx in range(min(e_phnum, 128)):
                f.seek(e_phoff + idx * e_phentsize)
                phdr = f.read(min_phentsize)
                if len(phdr) < min_phentsize:
                    break
                p_type = struct.unpack_from(f"{endian}I", phdr, 0)[0]
                if p_type != 3:  # PT_INTERP
                    continue
                if ei_class == 1:
                    p_offset = struct.unpack_from(f"{endian}I", phdr, 4)[0]
                    p_filesz = struct.unpack_from(f"{endian}I", phdr, 16)[0]
                else:
                    p_offset = struct.unpack_from(f"{endian}Q", phdr, 8)[0]
                    p_filesz = struct.unpack_from(f"{endian}Q", phdr, 32)[0]
                if p_filesz == 0 or p_filesz > 4096:
                    return None
                f.seek(p_offset)
                raw = f.read(p_filesz).split(b"\x00", 1)[0]
                return raw.decode("utf-8", errors="replace") or None
    except OSError:
        return None
    return None


def _detect_musl_libc(
    executable: str | Path | None = None,
) -> tuple[str, tuple[int, int] | None] | None:
    """Detect musl via ``PT_INTERP`` on Linux when ``platform.libc_ver()`` returns empty."""
    interp = _read_elf_interp(sys.executable if executable is None else executable)
    if not interp or "musl" not in Path(interp).name.lower():
        return None
    version: tuple[int, int] | None = None
    # Executing the musl loader can fail in restricted environments; returning
    # ("musl", None) intentionally falls back to unversioned musllinux matching.
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        proc = subprocess.run([interp], capture_output=True, text=True, timeout=5, check=False)
        for stream in (proc.stderr, proc.stdout):
            if m := _MUSL_VERSION_RE.search(stream or ""):
                version = (int(m.group(1)), int(m.group(2)))
                break
    return "musl", version


def _host_linux_libc() -> tuple[str, tuple[int, int] | None]:
    lib, ver = platform.libc_ver()
    lib_lower = lib.lower()
    if lib_lower == "glibc" or "musl" in lib_lower:
        return lib_lower, _parse_version_tuple(ver) if ver else None
    if musl := _detect_musl_libc():
        return musl
    return lib_lower, _parse_version_tuple(ver) if ver else None


def _fallback_py_abi_matches(
    py: str,
    abi: str,
    *,
    py_version: tuple[int, int] | None = None,
    impl_name: str | None = None,
    gil_disabled: bool | None = None,
) -> bool:
    """Fallback PEP 425 interpreter/ABI check when ``packaging`` is unavailable."""
    major, minor = (
        (sys.version_info.major, sys.version_info.minor) if py_version is None else py_version
    )
    impl = sys.implementation.name if impl_name is None else impl_name
    free_threaded = (
        bool(sysconfig.get_config_var("Py_GIL_DISABLED")) if gil_disabled is None else gil_disabled
    )
    cur_cp_abi = f"cp{major}{minor}{'t' if free_threaded else ''}"

    for p in py.split("."):
        m = _PY_TAG_RE.match(p)
        if not m:
            continue
        prefix, tag_major_s, tag_minor_s = m.group(1), m.group(2), m.group(3)
        tag_major = int(tag_major_s)
        if tag_major != major:
            continue
        tag_minor = int(tag_minor_s) if tag_minor_s else None

        for a in abi.split("."):
            if a == "none":
                if (prefix == "py" and (tag_minor is None or tag_minor <= minor)) or (
                    prefix == "cp"
                    and impl == "cpython"
                    and (tag_minor is None or tag_minor == minor)
                ):
                    return True
            elif a == "abi3":
                if (
                    prefix == "cp"
                    and impl == "cpython"
                    and major == 3
                    and not free_threaded
                    and (tag_minor is None or tag_minor <= minor)
                ):
                    return True
            elif a == cur_cp_abi and prefix == "cp" and impl == "cpython" and tag_minor == minor:
                return True
    return False


def _fallback_platform_matches(
    plat: str,
    *,
    system: str,
    machine: str,
    darwin_version: tuple[int, int] | None = None,
    linux_libc: tuple[str, tuple[int, int] | None] | None = None,
) -> bool:
    """Fallback PEP 425 platform check when ``packaging`` is unavailable."""
    for part in plat.split("."):
        if part == "any":
            return True
        if system == "Darwin":
            m = _MACOSX_TAG_RE.match(part)
            if not m:
                continue
            tag_ver = (int(m.group(1)), int(m.group(2)))
            arch = m.group(3)
            if arch == "universal2":
                if machine not in ("arm64", "x86_64"):
                    continue
            elif arch != machine:
                continue
            if darwin_version is not None and tag_ver > darwin_version:
                continue
            return True
        if system == "Linux":
            if part == f"linux_{machine}":
                return True
            libc_name, libc_ver = linux_libc if linux_libc is not None else ("", None)
            if (m := _MANYLINUX_TAG_RE.match(part)) and m.group(3) == machine:
                if libc_name != "glibc":
                    continue
                tag_ver = (2, 17) if m.group(1) is None else (int(m.group(1)), int(m.group(2)))
                if libc_ver is not None and tag_ver > libc_ver:
                    continue
                return True
            if (m := _MUSLLINUX_TAG_RE.match(part)) and m.group(3) == machine:
                if "musl" not in libc_name:
                    continue
                tag_ver = (int(m.group(1)), int(m.group(2)))
                if libc_ver is not None and tag_ver > libc_ver:
                    continue
                return True
        if system == "Windows":
            if machine == "AMD64" and part == "win_amd64":
                return True
            if machine == "ARM64" and part == "win_arm64":
                return True
    return False


def _wheel_is_compatible(
    py: str,
    abi: str,
    plat: str,
    *,
    supported_tags: Iterable[tuple[str, str, str]] | None = None,
    system: str | None = None,
    machine: str | None = None,
    darwin_version: tuple[int, int] | None = None,
    linux_libc: tuple[str, tuple[int, int] | None] | None = None,
    py_version: tuple[int, int] | None = None,
    impl_name: str | None = None,
    gil_disabled: bool | None = None,
) -> bool:
    """Return True iff the wheel matches at least one tag supported by this interpreter."""
    if supported_tags is not None:
        supported = (
            supported_tags if isinstance(supported_tags, frozenset) else frozenset(supported_tags)
        )
        return not _expand_wheel_tags(py, abi, plat).isdisjoint(supported)
    if not _fallback_py_abi_matches(
        py,
        abi,
        py_version=py_version,
        impl_name=impl_name,
        gil_disabled=gil_disabled,
    ):
        return False
    sys_name = platform.system() if system is None else system
    mach_name = platform.machine() if machine is None else machine
    d_ver = (
        darwin_version
        if darwin_version is not None
        else (_host_darwin_version() if sys_name == "Darwin" else None)
    )
    l_libc = (
        linux_libc
        if linux_libc is not None
        else (_host_linux_libc() if sys_name == "Linux" else None)
    )
    return _fallback_platform_matches(
        plat,
        system=sys_name,
        machine=mach_name,
        darwin_version=d_ver,
        linux_libc=l_libc,
    )


def filter_deps_dir(
    deps_dir: Path,
    *,
    supported_tags: frozenset[tuple[str, str, str]] | None = None,
    system: str | None = None,
    machine: str | None = None,
    linux_libc: tuple[str, tuple[int, int] | None] | None = None,
) -> int:
    """Remove incompatible wheels and shadowed pure ``any`` stubs from *deps_dir*."""
    if not deps_dir.exists():
        return 0

    tags = _supported_sys_tags() if supported_tags is None else supported_tags
    sys_name = platform.system() if system is None else system
    mach_name = platform.machine() if machine is None else machine
    if tags is None and sys_name not in ("Darwin", "Linux", "Windows"):
        print(f"Unknown platform ({sys_name}, {mach_name}), skipping filter")
        return 0
    resolved_libc: tuple[str, tuple[int, int] | None] | None = None
    if tags is None and sys_name == "Linux":
        resolved_libc = _host_linux_libc() if linux_libc is None else linux_libc
        if resolved_libc[0] != "glibc" and "musl" not in resolved_libc[0]:
            print(f"Unknown Linux libc ({resolved_libc[0]!r}), skipping filter")
            return 0

    removed = 0
    # First pass: drop wheels incompatible with the current interpreter/platform.
    parsed: dict[Path, tuple[str, str]] = {}
    for whl in sorted(deps_dir.glob("*.whl")):
        info = _parse_wheel_filename(whl.name)
        if info is None:
            continue
        name, py, abi, plat = info
        if plat != "any" and not _wheel_is_compatible(
            py,
            abi,
            plat,
            supported_tags=tags,
            system=sys_name,
            machine=mach_name,
            linux_libc=resolved_libc,
        ):
            print(f"  Removing incompatible wheel: {whl.name}")
            whl.unlink()
            removed += 1
            continue
        parsed[whl] = (name, plat)

    # Second pass: for each distribution where a compatible platform-specific
    # wheel survived pass 1, drop the pure ``any`` stub wheel so it cannot
    # shadow the platform wheel during install.
    has_platform: set[str] = {name for (name, plat) in parsed.values() if plat != "any"}
    for whl, (name, plat) in parsed.items():
        if plat == "any" and name in has_platform:
            print(f"  Removing pure wheel shadowed by platform wheel: {whl.name}")
            whl.unlink()
            removed += 1

    if removed:
        print(f"Removed {removed} incompatible wheel(s) from {deps_dir}")
    return removed


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: filter_deps_platform.py <directory>", file=sys.stderr)
        return 1

    filter_deps_dir(Path(sys.argv[1]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
