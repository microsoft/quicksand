"""Clean quicksand data directories.

Programmatic API::

    from quicksand.cli.clean import clean

    clean()                # remove managed images, saves and caches
"""

from __future__ import annotations

import argparse
import os
import shutil
from pathlib import Path

from quicksand_core._paths import raw_quicksand_home
from quicksand_core._types import FilePatterns


def _dir_size(path: Path) -> int:
    """Return total size in bytes of all files under *path*."""
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file())


def _fmt_size(size: int) -> str:
    n = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _is_symlink_or_junction(path: Path) -> bool:
    """True if *path* is a symlink or a Windows directory junction/reparse point."""
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction) and is_junction():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    # Python 3.11 on Windows lacks Path.is_junction(); check FILE_ATTRIBUTE_REPARSE_POINT.
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    return bool((file_attrs & 0x400) or reparse_tag)


def _remove(path: Path) -> None:
    if _is_symlink_or_junction(path):
        raise ValueError(f"Refusing to recursively remove symlinked directory: {path}")
    if not path.exists():
        return
    size = _dir_size(path)
    shutil.rmtree(path)
    print(f"  Removed {path} ({_fmt_size(size)})")


def _check_store_dirs(*paths: Path) -> None:
    for path in paths:
        if _is_symlink_or_junction(path):
            raise ValueError(f"Refusing to clean through symlinked store directory: {path}")


def clean(*, global_: bool = False) -> None:
    """Remove managed images, saves and caches under ``QUICKSAND_HOME``.

    Args:
        global_: Accepted for backwards compatibility; only the managed store
            is cleaned.

    Examples::

        from quicksand.cli.clean import clean

        clean()
    """
    from quicksand_core.qemu.image_resolver import _is_save_dir, is_local_image_dir

    root = raw_quicksand_home()
    images = root / FilePatterns.LOCAL_IMAGES_DIR
    saves = root / FilePatterns.SAVES_DIR
    cache = root / "cache"
    _check_store_dirs(root, images, saves, cache, cache / "oci", cache / "pypi")
    # QUICKSAND_HOME can point at an existing user directory, not just ~/.quicksand.
    for base, is_managed in ((images, is_local_image_dir), (saves, _is_save_dir)):
        if base.is_dir():
            for entry in base.iterdir():
                if not entry.name.startswith(".") and is_managed(entry):
                    _remove_named(entry, base)
    _remove(cache / "oci")
    _remove(cache / "pypi")


def _validate_clean_name(name: str) -> str:
    """Ensure *name* is a single safe directory component (no path traversal)."""
    if (
        not name
        or name.startswith(".")
        or "/" in name
        or "\\" in name
        or Path(name).name != name
        or Path(name).is_absolute()
    ):
        raise ValueError(
            f"Invalid image or save name {name!r}: must be a single name with no path separators "
            "and must not start with '.'."
        )
    return name


def _is_managed_entry(entry: Path, sub: str) -> bool:
    """True when *entry* is a symlink or a valid quicksand image/save directory."""
    if entry.is_symlink():
        return True
    if not entry.is_dir():
        return False
    if sub == FilePatterns.LOCAL_IMAGES_DIR:
        return (entry / FilePatterns.MANIFEST).is_file() or (
            entry / FilePatterns.LOCAL_IMAGE_QCOW2
        ).is_file()
    if sub == FilePatterns.SAVES_DIR:
        return (entry / FilePatterns.MANIFEST).is_file() or (
            entry / FilePatterns.OVERLAYS_DIR
        ).is_dir()
    return False


def _remove_named(entry: Path, base: Path) -> None:
    """Remove a single named image/save entry without following user symlinks."""
    if _is_symlink_or_junction(entry):
        generations_raw = base / ".generations"
        owned_gen: Path | None = None
        if (
            entry.is_symlink()
            and generations_raw.is_dir()
            and not _is_symlink_or_junction(generations_raw)
        ):
            generations_dir = generations_raw.resolve()
            raw_target = Path(os.readlink(entry))
            direct = raw_target if raw_target.is_absolute() else (entry.parent / raw_target)
            if direct.parent.resolve() == generations_dir and not _is_symlink_or_junction(direct):
                resolved = direct.resolve()
                if resolved.is_dir() and resolved.parent == generations_dir:
                    owned_gen = resolved
        if entry.is_symlink():
            entry.unlink()
        else:
            # Windows junction: rmdir removes the junction itself, never its target.
            os.rmdir(entry)
        if owned_gen is not None:
            still_referenced = False
            for p in base.iterdir():
                if p.name == ".generations" or not p.is_symlink():
                    continue
                try:
                    if p.resolve() == owned_gen:
                        still_referenced = True
                        break
                except (OSError, RuntimeError):
                    continue
            if not still_referenced:
                size = _dir_size(owned_gen)
                shutil.rmtree(owned_gen)
                print(f"  Removed {entry} ({_fmt_size(size)})")
                return
        print(f"  Removed symlink {entry}")
        return
    _remove(entry)


def clean_named(name: str, *, global_: bool = False, all_: bool = False) -> bool:
    """Remove the local image or save called *name* under ``QUICKSAND_HOME``.

    Searches ``images/`` and ``sandboxes/`` under ``$QUICKSAND_HOME`` (default
    ``~/.quicksand/``). If both an image and a save match and *all_* is False,
    raises ``ValueError`` listing the matching paths rather than silently
    deleting both. Returns True if anything was removed.
    """
    _validate_clean_name(name)

    root = raw_quicksand_home()
    stores = (root / FilePatterns.LOCAL_IMAGES_DIR, root / FilePatterns.SAVES_DIR)
    _check_store_dirs(root, *stores)
    matches: list[tuple[Path, Path]] = []
    for parent in stores:
        if not parent.is_dir():
            continue
        base = parent.resolve()
        entry = base / name
        if _is_managed_entry(entry, parent.name) and (
            _is_symlink_or_junction(entry) or entry.resolve().parent == base
        ):
            matches.append((entry, base))

    if not matches:
        return False
    if len(matches) > 1 and not all_:
        listed = "\n".join(f"  - {entry}" for entry, _ in matches)
        raise ValueError(
            f"Multiple images/saves named {name!r} found:\n{listed}\n"
            f"Pass --all to remove all of them."
        )
    for entry, base in matches:
        _remove_named(entry, base)
    return True


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register the clean subcommand."""
    parser = subparsers.add_parser(
        "clean",
        help="Remove managed images, saves and caches, or one image/save by name",
        description=(
            "Without a name, remove managed images, saves and image caches under "
            "QUICKSAND_HOME (default ~/.quicksand). Explicit workspaces are not searched."
        ),
    )
    parser.add_argument(
        "name",
        nargs="?",
        default=None,
        help="Remove only the local image or save with this name",
    )
    parser.add_argument(
        "--global",
        dest="global_",
        action="store_true",
        help="Accepted for compatibility; only QUICKSAND_HOME is cleaned",
    )
    parser.add_argument(
        "--all",
        dest="all_",
        action="store_true",
        help="When NAME matches multiple images/saves, remove all matches",
    )


def cmd(args: argparse.Namespace) -> int:
    """Clean quicksand data directories."""
    try:
        if args.name is None:
            clean(global_=args.global_)
        elif not clean_named(args.name, global_=args.global_, all_=args.all_):
            print(f"No local image or save named '{args.name}' found.")
            return 1
    except (OSError, ValueError) as e:
        print(f"Error: {e}")
        return 1
    return 0
