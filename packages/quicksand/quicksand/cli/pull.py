"""Pull and cache an OCI or PyPI VM image without booting it."""

from __future__ import annotations

import argparse
import sys


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register the pull subcommand."""
    parser = subparsers.add_parser(
        "pull",
        help="Pull and cache an OCI or PyPI VM image",
        description=(
            "Cache an image under $QUICKSAND_HOME/cache/ without booting it. "
            "Check the registry for tags or the index for unpinned packages. "
            "Named local builds are not changed."
        ),
    )
    parser.add_argument(
        "image",
        metavar="IMAGE",
        help="Image to pull: OCI ref (python:3.12-slim, ghcr.io/org/app:v1, "
        "oci://..., docker://...) or PyPI image ref "
        "(pypi://quicksand-alpine, pypi://index.example.com/simple/pkg==1.0.0)",
    )
    parser.add_argument(
        "--arch",
        default=None,
        help="Target guest architecture (e.g. amd64, arm64). Defaults to host architecture.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Rebuild the OCI disk or download the PyPI wheel again even if unchanged",
    )


def cmd(args: argparse.Namespace) -> int:
    """Download and cache an OCI or PyPI VM image."""
    from quicksand_core.qemu.oci import OciImageNotFoundError, pull_oci_image
    from quicksand_core.qemu.pypi import is_pypi_ref, pull_pypi_image

    try:
        if is_pypi_ref(args.image):
            cached_dir = pull_pypi_image(args.image, arch=args.arch, force=args.force)
        else:
            cached_dir = pull_oci_image(args.image, arch=args.arch, force=args.force)
    except (OciImageNotFoundError, ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Pulled {args.image} -> {cached_dir}")
    return 0
