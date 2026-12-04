#!/usr/bin/env python3
"""Remove wheels from a directory that don't match the current platform.

uv incorrectly prefers linux_aarch64 over macosx_arm64 when both are in
--find-links.  This script removes non-native platform-specific wheels
so only compatible ones remain.

Usage:
    python scripts/ci/filter_deps_platform.py deps/
"""

from __future__ import annotations

import platform
import re
import sys
from collections.abc import Iterable
from pathlib import Path

_MACOSX_TAG_RE = re.compile(r"^macosx_(\d+)_(\d+)_(arm64|x86_64|universal2)$")
_MANYLINUX_TAG_RE = re.compile(r"^(?:manylinux_(\d+)_(\d+)|manylinux2014)_(x86_64|aarch64)$")
_MUSLLINUX_TAG_RE = re.compile(r"^musllinux_(\d+)_(\d+)_(x86_64|aarch64)$")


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


def _host_linux_libc() -> tuple[str, tuple[int, int] | None]:
    lib, ver = platform.libc_ver()
    return lib.lower(), _parse_version_tuple(ver) if ver else None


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
            if arch != machine and arch != "universal2":
                continue
            if darwin_version is not None and tag_ver > darwin_version:
                continue
            return True
        if system == "Linux":
            if part == f"linux_{machine}":
                return True
            libc_name, libc_ver = linux_libc if linux_libc is not None else ("", None)
            if (m := _MANYLINUX_TAG_RE.match(part)) and m.group(3) == machine:
                if "musl" in libc_name:
                    continue
                tag_ver = (2, 17) if m.group(1) is None else (int(m.group(1)), int(m.group(2)))
                if libc_name == "glibc" and libc_ver is not None and tag_ver > libc_ver:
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
) -> bool:
    """Return True iff the wheel matches at least one tag supported by this interpreter."""
    if supported_tags is not None:
        supported = (
            supported_tags if isinstance(supported_tags, frozenset) else frozenset(supported_tags)
        )
        return not _expand_wheel_tags(py, abi, plat).isdisjoint(supported)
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
) -> int:
    """Remove incompatible wheels and shadowed pure ``any`` stubs from *deps_dir*."""
    if not deps_dir.exists():
        return 0

    tags = _supported_sys_tags() if supported_tags is None else supported_tags
    system = platform.system()
    machine = platform.machine()
    if tags is None and system not in ("Darwin", "Linux", "Windows"):
        print(f"Unknown platform ({system}, {machine}), skipping filter")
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
            py, abi, plat, supported_tags=tags, system=system, machine=machine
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
