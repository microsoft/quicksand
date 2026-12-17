"""Command-line interface for quicksand-image-tools."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from .build import build_image


def _setup_logging(verbose: bool = False) -> None:
    """Configure logging for the CLI."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(message)s",
        stream=sys.stderr,
    )


def main() -> int:
    """Main entry point for the CLI."""
    parser = argparse.ArgumentParser(
        prog="quicksand-image-tools",
        description="Build custom pristine VM images for quicksand",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose output",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # build-image command
    build_parser = subparsers.add_parser(
        "build-image",
        help="Build a pristine VM image from a Docker image or Dockerfile",
        description=(
            "With --name, SOURCE may be any Docker image reference (python:3.12) or a "
            "Dockerfile with any FROM. Exports the filesystem unmodified into "
            "$QUICKSAND_HOME/images/<name>/ ready for Sandbox(image='<name>') booted with "
            "quicksand-kernel. Without --name, SOURCE must be a Dockerfile and the raw "
            "qcow2 is written to -o/--output or the image cache."
        ),
    )
    build_parser.add_argument(
        "source",
        metavar="SOURCE",
        help="Docker image reference or path to a Dockerfile",
    )
    build_parser.add_argument(
        "--name",
        help="Store the result as a named local image (enables Docker-image sources)",
    )
    build_parser.add_argument(
        "--platform",
        help="Docker platform, e.g. linux/amd64 or linux/arm64",
    )
    build_parser.add_argument(
        "--rebuild",
        action="store_true",
        help="Re-pull and rebuild even if the stored image is up to date",
    )
    build_parser.add_argument(
        "--workspace",
        type=Path,
        help="Store under <workspace>/.quicksand/images/ instead of $QUICKSAND_HOME/images/. "
        "Launch by explicit path, not by name.",
    )
    build_parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Raw mode only (without --name): destination qcow2 path",
    )
    build_parser.add_argument(
        "--cache-dir",
        type=Path,
        help="Raw mode only: directory for cached images",
    )

    # package subcommand
    package_parser = subparsers.add_parser(
        "package",
        help="Manage quicksand image packages",
    )
    package_subparsers = package_parser.add_subparsers(dest="package_command", required=True)

    pkg_init_parser = package_subparsers.add_parser(
        "init",
        help="Scaffold a new pristine quicksand image package",
    )
    pkg_init_parser.add_argument(
        "name",
        help="Package name, e.g. 'quicksand-mylinux'",
    )
    pkg_init_parser.add_argument(
        "--from",
        dest="base_image",
        default="ubuntu:24.04",
        help="Docker FROM image for the starter Dockerfile (default: ubuntu:24.04)",
    )
    pkg_init_parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=None,
        help="Root directory for the new package (default: ./<name>)",
    )

    args = parser.parse_args()
    _setup_logging(args.verbose)

    if args.command == "build-image":
        return cmd_build_image(args)
    if args.command == "package" and args.package_command == "init":
        return cmd_package_init(args)

    return 1


def cmd_build_image(args: argparse.Namespace) -> int:
    """Handle the build-image command.

    With ``--name``, any Docker image or Dockerfile is exported unmodified into
    a local pristine image. Without ``--name``, SOURCE must be a Dockerfile and
    the raw qcow2 is written to ``-o``/``--output`` or the image cache.
    """
    if args.name:
        return cmd_build_image_named(args)

    if getattr(args, "workspace", None) is not None:
        print(
            "Error: --workspace requires --name",
            file=sys.stderr,
        )
        return 1

    dockerfile = Path(args.source)
    if not dockerfile.is_file():
        print(
            f"Error: Dockerfile not found: {dockerfile}\n"
            f"To build from a Docker image reference, pass --name:\n"
            f"  quicksand-image-tools build-image {args.source} --name <name>",
            file=sys.stderr,
        )
        return 1

    try:
        output_path = build_image(
            dockerfile,
            output_path=args.output,
            cache_dir=args.cache_dir,
            force=getattr(args, "rebuild", False),
            platform=args.platform,
        )
        print(f"Built image: {output_path}")
        return 0
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


def cmd_build_image_named(args: argparse.Namespace) -> int:
    """Build SOURCE into the local image store as ``--name``."""
    from .from_docker import build_image_from_docker

    if args.cache_dir:
        print("Error: --cache-dir cannot be combined with --name", file=sys.stderr)
        return 1
    if args.output is not None:
        print("Error: -o/--output cannot be combined with --name", file=sys.stderr)
        return 1

    try:
        image_dir = build_image_from_docker(
            args.source,
            args.name,
            workspace=args.workspace,
            platform=args.platform,
            rebuild=args.rebuild,
        )
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    print(f"Built image '{args.name}' at {image_dir}")
    print("Launch it with:")
    ref = image_dir.absolute().as_posix() if args.workspace is not None else args.name
    print(f"  quicksand run {ref}")
    print(f'  Sandbox(image="{ref}")')
    return 0


def cmd_package_init(args: argparse.Namespace) -> int:
    """Scaffold a new pristine quicksand image package."""
    from .scaffold import scaffold

    try:
        scaffold(args.name, base_image=args.base_image, output_dir=args.output_dir)
    except (ValueError, FileExistsError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
