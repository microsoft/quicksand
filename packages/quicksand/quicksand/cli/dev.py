"""Development tools for building images and packages."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register the dev subcommand."""
    parser = subparsers.add_parser(
        "dev",
        help="Development tools for building images and packages",
    )
    dev_sub = parser.add_subparsers(dest="dev_command")

    # quicksand dev scaffold <name> [--from BASE_IMAGE] [--output-dir DIR]
    scaffold_parser = dev_sub.add_parser("scaffold", help="Scaffold a new pristine image package")
    scaffold_parser.add_argument("name", help="Package name (e.g. quicksand-mylinux)")
    scaffold_parser.add_argument(
        "--from",
        dest="base_image",
        default="ubuntu:24.04",
        help="Docker FROM image for the starter Dockerfile (default: ubuntu:24.04)",
    )
    scaffold_parser.add_argument("--output-dir", type=Path, default=None, help="Output directory")

    # quicksand dev build-image <docker-tag|Dockerfile> --name <name>
    build_parser = dev_sub.add_parser(
        "build-image",
        help="Build a pristine sandbox image from a Docker image or Dockerfile (requires Docker)",
        description=(
            "Export any Docker image or Dockerfile as an unmodified rootfs under "
            "$QUICKSAND_HOME/images/<name>/ booted with quicksand-kernel. Launch it with "
            "`quicksand run <name>` or Sandbox(image='<name>')."
        ),
    )
    build_parser.add_argument(
        "source",
        metavar="SOURCE",
        help="Docker image reference (e.g. python:3.12) or path to a Dockerfile",
    )
    build_parser.add_argument(
        "--name",
        required=True,
        help="Name to store the image under (e.g. py312)",
    )
    build_parser.add_argument(
        "--platform",
        default=None,
        help="Docker platform, e.g. linux/amd64 or linux/arm64 (default: resolved image platform)",
    )
    build_parser.add_argument(
        "--rebuild",
        action="store_true",
        help="Re-pull and rebuild even if the stored image is up to date",
    )
    build_parser.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="Store under <workspace>/.quicksand/images/ instead of $QUICKSAND_HOME/images/. "
        "Launch by explicit path, not by name.",
    )

    parser.set_defaults(_dev_parser=parser)


def cmd(args: argparse.Namespace) -> int:
    """Route dev subcommands."""
    if args.dev_command == "scaffold":
        return _cmd_scaffold(args)
    if args.dev_command == "build-image":
        return _cmd_build_image(args)
    args._dev_parser.print_help()
    return 0


def _cmd_build_image(args: argparse.Namespace) -> int:
    """Build a local image from a Docker image or Dockerfile."""
    import logging

    try:
        from quicksand_image_tools.from_docker import build_image_from_docker
    except ImportError:
        print(
            "Error: quicksand-image-tools is not installed.\n\n"
            "Install with: pip install 'quick-sandbox[dev]'",
            file=sys.stderr,
        )
        return 1

    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)

    try:
        image_dir = build_image_from_docker(
            args.source,
            args.name,
            workspace=args.workspace,
            platform=args.platform,
            rebuild=args.rebuild,
        )
    except (RuntimeError, ValueError, FileExistsError, FileNotFoundError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    print(f"Built image '{args.name}' at {image_dir}")
    print("Launch it with:")
    ref = image_dir.absolute().as_posix() if args.workspace is not None else args.name
    print(f"  quicksand run {ref}")
    print(f'  Sandbox(image="{ref}")')
    return 0


def _cmd_scaffold(args: argparse.Namespace) -> int:
    """Handle scaffold subcommand."""
    try:
        from quicksand_image_tools.scaffold import scaffold
    except ImportError:
        print(
            "Error: quicksand-image-tools is not installed.\n\n"
            "Install with: pip install 'quick-sandbox[dev]'",
            file=sys.stderr,
        )
        return 1

    try:
        scaffold(
            name=args.name,
            base_image=args.base_image,
            output_dir=args.output_dir,
        )
    except (ValueError, FileExistsError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    return 0
