"""List installed quicksand extras and managed local builds."""

from __future__ import annotations

import argparse
from importlib.metadata import PackageNotFoundError, version

# Extra names -> installed package names displayed by `quicksand list`.
EXTRAS: dict[str, list[str]] = {
    "qemu": ["quicksand-qemu"],
    "kernel": ["quicksand-kernel"],
    "net": ["quicksand-net"],
    "alpine": ["quicksand-alpine"],
    "ubuntu": ["quicksand-ubuntu"],
    "alpine-desktop": ["quicksand-alpine-desktop"],
    "ubuntu-desktop": ["quicksand-ubuntu-desktop"],
    "agent": ["quicksand-agent"],
    "cua": ["quicksand-cua"],
    "dev": [
        "quicksand-image-tools",
        "quicksand-kernel",
    ],
}


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register the list subcommand."""
    parser = subparsers.add_parser(
        "list",
        help="List installed quicksand extras and managed local builds",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Also show extras that are not installed",
    )


def cmd(args: argparse.Namespace) -> int:
    """Print installed quicksand extras and builds under ``$QUICKSAND_HOME/images/``."""
    try:
        qs_ver = version("quick-sandbox")
    except PackageNotFoundError:
        qs_ver = "(not installed)"
    print(f"quicksand {qs_ver}")
    print()

    width = max(len(extra) for extra in EXTRAS)
    any_installed = False

    for extra, pkgs in EXTRAS.items():
        pkg_versions = [(pkg, _pkg_version(pkg)) for pkg in pkgs]
        installed = [(p, v) for p, v in pkg_versions if v is not None]

        if not installed:
            if args.all:
                print(f"  {extra:<{width}}  (not installed)")
            continue

        any_installed = True
        if len(pkg_versions) == 1:
            print(f"  {extra:<{width}}  {pkg_versions[0][0]} {pkg_versions[0][1]}")
        else:
            print(f"  {extra:<{width}}  {pkg_versions[0][0]} {_fmt_ver(pkg_versions[0][1])}")
            for pkg, ver in pkg_versions[1:]:
                print(f"  {' ' * width}  {pkg} {_fmt_ver(ver)}")

    if not any_installed and not args.all:
        print("  (no extras installed — use `pip install 'quick-sandbox[<extra>]'` to add some)")

    _print_local_images()

    return 0


def _print_local_images() -> None:
    """Print images built with ``quicksand dev build-image``, if any."""
    from quicksand_core.qemu.image_resolver import list_local_images

    images = list_local_images()
    if not images:
        return

    print()
    print("Local images (quicksand dev build-image):")
    width = max(len(m.name) for _, m in images)
    for image_dir, manifest in images:
        arch = manifest.arch or "?"
        kernel = "quicksand-kernel" if manifest.kernel else "bundled"
        print(
            f"  {manifest.name:<{width}}  {arch:<5}  {kernel:<16}  {manifest.source}  ({image_dir})"
        )


def _pkg_version(pkg: str) -> str | None:
    try:
        return version(pkg)
    except PackageNotFoundError:
        return None


def _fmt_ver(ver: str | None) -> str:
    return ver if ver is not None else "(not installed)"
