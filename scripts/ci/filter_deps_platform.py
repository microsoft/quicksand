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
from pathlib import Path

_WHEEL_RE = re.compile(r"^(?P<name>.+?)-.+?-\w+-\w+-(?P<platform>.+)\.whl$")

# Map (system, machine) to compatible platform tag regex patterns.
# Exact arch matching prevents e.g. uv selecting macosx_10_13_x86_64 on arm64
# via Rosetta compatibility, while supporting PEP 425 compressed tags such as
# ``manylinux_2_17_x86_64.musllinux_1_1_x86_64`` and macOS deployment floors.
_PLATFORM_TAG_PATTERNS: dict[tuple[str, str], tuple[re.Pattern[str], ...]] = {
    ("Darwin", "arm64"): (re.compile(r"^macosx_\d+_\d+_arm64$"), re.compile(r"^any$")),
    ("Darwin", "x86_64"): (re.compile(r"^macosx_\d+_\d+_x86_64$"), re.compile(r"^any$")),
    ("Linux", "x86_64"): (
        re.compile(r"^(linux|manylinux_2_17|musllinux_1_1)_x86_64$"),
        re.compile(r"^any$"),
    ),
    ("Linux", "aarch64"): (
        re.compile(r"^(linux|manylinux_2_17|musllinux_1_1)_aarch64$"),
        re.compile(r"^any$"),
    ),
    ("Windows", "AMD64"): (re.compile(r"^win_amd64$"), re.compile(r"^any$")),
    ("Windows", "ARM64"): (re.compile(r"^win_arm64$"), re.compile(r"^any$")),
}


def _platform_matches(plat: str, patterns: tuple[re.Pattern[str], ...]) -> bool:
    """Return True if any dot-separated PEP 425 platform tag in *plat* matches."""
    return any(p.match(part) for part in plat.split(".") for p in patterns)


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: filter_deps_platform.py <directory>", file=sys.stderr)
        return 1

    deps_dir = Path(sys.argv[1])
    if not deps_dir.exists():
        return 0

    system = platform.system()
    machine = platform.machine()
    patterns = _PLATFORM_TAG_PATTERNS.get((system, machine))
    if not patterns:
        print(f"Unknown platform ({system}, {machine}), skipping filter")
        return 0

    removed = 0
    # First pass: drop wheels whose platform tag is incompatible with the
    # current platform.
    parsed: dict[Path, tuple[str, str]] = {}
    for whl in sorted(deps_dir.glob("*.whl")):
        m = _WHEEL_RE.match(whl.name)
        if not m:
            continue
        name = m.group("name")
        plat = m.group("platform")
        if plat != "any" and not _platform_matches(plat, patterns):
            print(f"  Removing incompatible wheel: {whl.name}")
            whl.unlink()
            removed += 1
            continue
        parsed[whl] = (name, plat)

    # Second pass: for each distribution where a platform-specific wheel
    # exists for the current platform, drop the pure ``any`` wheel. Pure
    # wheels for these packages are stubs without bundled image data and
    # would shadow the platform wheel during install.
    has_platform: set[str] = {name for (name, plat) in parsed.values() if plat != "any"}
    for whl, (name, plat) in parsed.items():
        if plat == "any" and name in has_platform:
            print(f"  Removing pure wheel shadowed by platform wheel: {whl.name}")
            whl.unlink()
            removed += 1

    if removed:
        print(f"Removed {removed} incompatible wheel(s) from {deps_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
