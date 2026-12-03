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
            ".quicksand/images/<name>/ ready for Sandbox(image=<name>) booted with "
            "quicksand-kernel. Without --name, SOURCE must be a Dockerfile and the raw "
            "qcow2 is written to -o/--output."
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
        help="Store under <workspace>/.quicksand/images/ instead of ~/.quicksand/images/",
    )
    build_parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Output path: .qsi portable archive, or raw qcow2 path (without --name)",
    )
    build_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing -o/--output .qsi file",
    )
    build_parser.add_argument(
        "--cache-dir",
        type=Path,
        help="Raw mode only: directory for cached images",
    )

    # export-image command
    export_parser = subparsers.add_parser(
        "export-image",
        help="Export a local image to a portable single-file .qsi archive",
    )
    export_parser.add_argument(
        "image",
        metavar="IMAGE",
        help="Local image name or path to a local image directory",
    )
    export_parser.add_argument(
        "-o",
        "--output",
        type=Path,
        required=True,
        help="Destination .qsi file path",
    )
    export_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing output .qsi file",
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
    if args.command == "export-image":
        return cmd_export_image(args)
    if args.command == "package" and args.package_command == "init":
        return cmd_package_init(args)

    return 1


def cmd_build_image(args: argparse.Namespace) -> int:
    """Handle the build-image command.

    With ``--name`` or ``-o *.qsi``, any Docker image or Dockerfile is exported
    unmodified into a local pristine image and/or packed into a portable ``.qsi``
    archive. Without either, SOURCE must be a Dockerfile and the raw qcow2 is
    written to ``-o``/``--output``.
    """
    from quicksand_core.qemu.qsi import is_qsi_path

    if args.name or (args.output is not None and is_qsi_path(args.output)):
        return cmd_build_image_named(args)

    if getattr(args, "workspace", None) is not None:
        print(
            "Error: --workspace requires --name or -o <file.qsi>",
            file=sys.stderr,
        )
        return 1

    dockerfile = Path(args.source)
    if not dockerfile.is_file():
        print(
            f"Error: Dockerfile not found: {dockerfile}\n"
            f"To build from a Docker image reference, pass --name or -o <file.qsi>:\n"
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
    """Build SOURCE into the local image store as ``--name`` and/or pack ``-o *.qsi``."""
    import re
    import tempfile

    from quicksand_core.qemu.qsi import is_qsi_path, pack_qsi

    from .from_docker import build_image_from_docker

    if args.cache_dir:
        print("Error: --cache-dir cannot be combined with --name or .qsi output", file=sys.stderr)
        return 1
    if args.output is not None and not is_qsi_path(args.output):
        print(
            "Error: -o/--output must end with '.qsi' when combined with --name",
            file=sys.stderr,
        )
        return 1

    overwrite = bool(getattr(args, "force", False))
    if args.output is not None:
        if args.output.is_symlink():
            print(
                f"Error: Refusing to overwrite symlink output path: {args.output}", file=sys.stderr
            )
            return 1
        if args.output.is_dir():
            print(f"Error: Output path is a directory, not a file: {args.output}", file=sys.stderr)
            return 1
        if args.output.exists() and not overwrite:
            print(
                f"Error: Output file already exists: {args.output} (pass --force to replace)",
                file=sys.stderr,
            )
            return 1

    try:
        if args.name:
            image_dir = build_image_from_docker(
                args.source,
                args.name,
                workspace=args.workspace,
                platform=args.platform,
                rebuild=args.rebuild,
            )
            if args.output is not None:
                qsi_path = pack_qsi(image_dir, args.output, overwrite=overwrite)
                print(f"Built image '{args.name}' at {image_dir}")
                print(f"Packed portable image: {qsi_path}")
                print("Launch it with:")
                print(f"  quicksand run {qsi_path}")
                print(f'  Sandbox(image="{qsi_path}")')
                return 0
            print(f"Built image '{args.name}' at {image_dir}")
            print("Launch it with:")
            print(f"  quicksand run {args.name}")
            print(f'  Sandbox(image="{args.name}")')
            return 0

        assert args.output is not None
        stem = re.sub(r"[^A-Za-z0-9._-]+", "-", args.output.stem).strip(".-_")
        derived_name = stem[:64] if stem and stem[0].isalnum() else "image"
        with tempfile.TemporaryDirectory(prefix="quicksand-qsi-build-") as tmpdir:
            image_dir = build_image_from_docker(
                args.source,
                derived_name,
                workspace=Path(tmpdir),
                platform=args.platform,
                rebuild=args.rebuild,
            )
            qsi_path = pack_qsi(image_dir, args.output, overwrite=overwrite)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    print(f"Built portable image: {qsi_path}")
    print("Launch it with:")
    print(f"  quicksand run {qsi_path}")
    print(f'  Sandbox(image="{qsi_path}")')
    return 0


def cmd_export_image(args: argparse.Namespace) -> int:
    """Export an existing local image to a portable ``.qsi`` archive."""
    from quicksand_core.qemu.image_resolver import find_local_image_dir, is_local_image_dir
    from quicksand_core.qemu.qsi import is_qsi_path, pack_qsi

    if not is_qsi_path(args.output):
        print(f"Error: Output path must end with '.qsi': {args.output}", file=sys.stderr)
        return 1

    explicit = Path(args.image)
    is_path_like = (
        explicit.is_absolute()
        or "/" in args.image
        or "\\" in args.image
        or args.image in (".", "..")
    )
    if is_local_image_dir(explicit):
        image_dir = explicit
    elif is_path_like:
        print(f"Error: Local image directory not found or incomplete: {explicit}", file=sys.stderr)
        return 1
    else:
        found = find_local_image_dir(args.image)
        if found is None:
            print(f"Error: Local image not found: {args.image!r}", file=sys.stderr)
            return 1
        image_dir = found

    try:
        qsi_path = pack_qsi(image_dir, args.output, overwrite=args.force)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    print(f"Exported '{args.image}' -> {qsi_path}")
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
