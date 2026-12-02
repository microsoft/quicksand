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

    # quicksand dev scaffold overlay <name> --base <base> [--output-dir DIR]
    scaffold_parser = dev_sub.add_parser("scaffold", help="Scaffold a new image package")
    scaffold_sub = scaffold_parser.add_subparsers(dest="scaffold_type")

    overlay_parser = scaffold_sub.add_parser("overlay", help="Scaffold an overlay image package")
    overlay_parser.add_argument("name", help="Package name (e.g. my-agent-sandbox)")
    overlay_parser.add_argument("--base", required=True, help="Base image (e.g. ubuntu, alpine)")
    overlay_parser.add_argument("--output-dir", type=Path, default=None, help="Output directory")

    base_parser = scaffold_sub.add_parser("base", help="Scaffold a base image package")
    base_parser.add_argument("name", help="Package name (e.g. quicksand-mylinux)")
    base_parser.add_argument("--output-dir", type=Path, default=None, help="Output directory")

    # quicksand dev build-image <docker-tag|Dockerfile> --name <name>
    build_parser = dev_sub.add_parser(
        "build-image",
        help="Build a sandbox image from a Docker image or Dockerfile (requires Docker)",
        description=(
            "Provision any Docker image or Dockerfile as a quicksand guest and store it "
            "under .quicksand/images/<name>/. Launch it with `quicksand run <name>` or "
            "Sandbox(image=<name>)."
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
        help="Docker platform, e.g. linux/amd64 or linux/arm64 (default: host)",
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
        help="Store under <workspace>/.quicksand/images/ instead of ~/.quicksand/images/",
    )
    build_parser.add_argument(
        "--pristine",
        dest="pristine",
        action="store_true",
        default=None,
        help=(
            "Store the container filesystem unmodified and boot it with the quicksand-kernel "
            "package. This is the default when quicksand-kernel is installed."
        ),
    )
    build_parser.add_argument(
        "--provision",
        dest="pristine",
        action="store_false",
        help=(
            "Install a kernel, init system, and agent into the image instead (Alpine and "
            "Debian-family images only)."
        ),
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
    """Build a local image from a Docker reference or Dockerfile."""
    import logging

    try:
        from quicksand_image_tools.from_docker import build_image_from_docker
    except ImportError:
        print(
            "Error: quicksand-image-tools is not installed.\n\n"
            "Install with: pip install 'quick-sandbox[dev]'  (or: quicksand install dev)",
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
            pristine=args.pristine,
        )
    except (RuntimeError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    print(f"Built image '{args.name}' at {image_dir}")
    print("Launch it with:")
    print(f"  quicksand run {args.name}")
    print(f'  Sandbox(image="{args.name}")')
    return 0


def _cmd_scaffold(args: argparse.Namespace) -> int:
    """Handle scaffold subcommands."""
    if args.scaffold_type == "overlay":
        try:
            from quicksand_overlay_scaffold.scaffold import scaffold
        except ImportError:
            print(
                "Error: quicksand-overlay-scaffold is not installed.\n\n"
                "Install with: pip install 'quicksand[dev]'",
                file=sys.stderr,
            )
            return 1
        try:
            scaffold(name=args.name, base=args.base, output_dir=args.output_dir)
        except (ValueError, FileExistsError) as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        return 0

    if args.scaffold_type == "base":
        try:
            from quicksand_base_scaffold.scaffold import scaffold
        except ImportError:
            print(
                "Error: quicksand-base-scaffold is not installed.\n\n"
                "Install with: pip install 'quicksand[dev]'",
                file=sys.stderr,
            )
            return 1
        try:
            scaffold(name=args.name, output_dir=args.output_dir)
        except (ValueError, FileExistsError) as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        return 0

    # No scaffold type — show help
    print("Usage: quicksand dev scaffold {overlay,base} ...", file=sys.stderr)
    return 1
