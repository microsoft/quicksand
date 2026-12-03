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

    # quicksand dev build-image <docker-tag|Dockerfile> [--name <name>] [-o <file.qsi>]
    build_parser = dev_sub.add_parser(
        "build-image",
        help="Build a pristine sandbox image from a Docker image or Dockerfile (requires Docker)",
        description=(
            "Export any Docker image or Dockerfile as an unmodified rootfs under "
            ".quicksand/images/<name>/ and/or pack it into a portable single-file .qsi "
            "archive booted with quicksand-kernel. Launch it with `quicksand run <name|file.qsi>` "
            "or Sandbox(image=...)."
        ),
    )
    build_parser.add_argument(
        "source",
        metavar="SOURCE",
        help="Docker image reference (e.g. python:3.12) or path to a Dockerfile",
    )
    build_parser.add_argument(
        "--name",
        default=None,
        help="Name to store the image under (e.g. py312). Optional when -o/--output is set.",
    )
    build_parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Write a portable single-file .qsi archive (e.g. py312.qsi)",
    )
    build_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing -o/--output .qsi file",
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

    # quicksand dev export-image <name|dir> -o <file.qsi>
    export_parser = dev_sub.add_parser(
        "export-image",
        help="Export a local image to a portable single-file .qsi archive",
        description=(
            "Pack a named local image (from workspace or global store) or an explicit "
            "local image directory into a single portable .qsi file."
        ),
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
        help="Destination .qsi file path (e.g. my-app.qsi)",
    )
    export_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing output .qsi file",
    )

    parser.set_defaults(_dev_parser=parser)


def cmd(args: argparse.Namespace) -> int:
    """Route dev subcommands."""
    if args.dev_command == "scaffold":
        return _cmd_scaffold(args)
    if args.dev_command == "build-image":
        return _cmd_build_image(args)
    if args.dev_command == "export-image":
        return _cmd_export_image(args)
    args._dev_parser.print_help()
    return 0


def _sanitize_qsi_stem(output: Path) -> str:
    """Derive a valid local image name from a ``.qsi`` output path."""
    import re

    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", output.stem).strip(".-_")
    if not stem or not stem[0].isalnum():
        return "image"
    return stem[:64]


def _check_qsi_output_writable(output: Path, *, overwrite: bool) -> None:
    """Fail fast before an expensive build if *output* is invalid or already exists."""
    from quicksand_core.qemu.qsi import is_qsi_path

    if not is_qsi_path(output):
        raise ValueError(f"Output path must end with '.qsi': {output}")
    if output.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink output path: {output}")
    if output.is_dir():
        raise ValueError(f"Output path is a directory, not a file: {output}")
    if output.exists() and not overwrite:
        raise FileExistsError(f"Output file already exists: {output} (pass --force to replace)")


def _cmd_build_image(args: argparse.Namespace) -> int:
    """Build a local image and/or portable .qsi archive from Docker."""
    import logging
    import tempfile

    from quicksand_core.qemu.qsi import pack_qsi

    if not args.name and not args.output:
        print("Error: specify --name and/or -o/--output <file.qsi>", file=sys.stderr)
        return 1

    overwrite = bool(args.force)
    if args.output is not None:
        try:
            _check_qsi_output_writable(args.output, overwrite=overwrite)
        except (ValueError, FileExistsError) as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1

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

        # Output-only mode: build into a temporary workspace and pack directly to .qsi.
        assert args.output is not None
        derived_name = _sanitize_qsi_stem(args.output)
        with tempfile.TemporaryDirectory(prefix="quicksand-qsi-build-") as tmpdir:
            image_dir = build_image_from_docker(
                args.source,
                derived_name,
                workspace=Path(tmpdir),
                platform=args.platform,
                rebuild=args.rebuild,
            )
            qsi_path = pack_qsi(image_dir, args.output, overwrite=overwrite)
    except (RuntimeError, ValueError, FileExistsError, FileNotFoundError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    print(f"Built portable image: {qsi_path}")
    print("Launch it with:")
    print(f"  quicksand run {qsi_path}")
    print(f'  Sandbox(image="{qsi_path}")')
    return 0


def _cmd_export_image(args: argparse.Namespace) -> int:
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
        print(
            f"Error: Local image directory not found or incomplete: {explicit}",
            file=sys.stderr,
        )
        return 1
    else:
        found = find_local_image_dir(args.image)
        if found is None:
            print(
                f"Error: Local image not found: {args.image!r}\n"
                "Provide a local image name (built with `quicksand dev build-image`) "
                "or a path to a local image directory.",
                file=sys.stderr,
            )
            return 1
        image_dir = found

    try:
        qsi_path = pack_qsi(image_dir, args.output, overwrite=args.force)
    except (ValueError, FileExistsError, FileNotFoundError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    print(f"Exported '{args.image}' -> {qsi_path}")
    print("Launch it with:")
    print(f"  quicksand run {qsi_path}")
    print(f'  Sandbox(image="{qsi_path}")')
    return 0


def _cmd_scaffold(args: argparse.Namespace) -> int:
    """Handle scaffold subcommand."""
    try:
        from quicksand_image_tools.scaffold import scaffold
    except ImportError:
        print(
            "Error: quicksand-image-tools is not installed.\n\n"
            "Install with: pip install 'quick-sandbox[dev]'  (or: quicksand install dev)",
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
