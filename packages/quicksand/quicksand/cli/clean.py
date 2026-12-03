"""Clean quicksand data directories.

Programmatic API::

    from quicksand.cli.clean import clean

    clean()                # remove local .quicksand/
    clean(global_=True)    # also remove ~/.quicksand/
"""

from __future__ import annotations

import argparse
import os
import shutil
from pathlib import Path

LOCAL_DIR = Path.cwd() / ".quicksand"
GLOBAL_DIR = Path.home() / ".quicksand"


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


def clean(*, global_: bool = False) -> None:
    """Remove quicksand data directories.

    Args:
        global_: If True, also remove ``~/.quicksand/``.

    Examples::

        from quicksand.cli.clean import clean

        clean()
        clean(global_=True)
    """
    _remove(LOCAL_DIR)
    if global_:
        _remove(GLOBAL_DIR)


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
    from quicksand_core._types import FilePatterns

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
                shutil.rmtree(owned_gen, ignore_errors=True)
                print(f"  Removed {entry} ({_fmt_size(size)})")
                return
        print(f"  Removed symlink {entry}")
        return
    _remove(entry)


def clean_named(name: str, *, global_: bool = False, all_: bool = False) -> bool:
    """Remove the local image or save called *name*.

    Searches the workspace ``.quicksand/`` and ``~/.quicksand/`` (or only
    ``~/.quicksand/`` when *global_* is True) under both ``images/`` and
    ``sandboxes/``. If multiple targets match and *all_* is False, raises
    ``ValueError`` listing the matching paths rather than silently deleting
    more than one copy. Returns True if anything was removed.
    """
    from quicksand_core._types import FilePatterns

    _validate_clean_name(name)

    roots = (GLOBAL_DIR,) if global_ else (LOCAL_DIR, GLOBAL_DIR)
    matches: list[tuple[Path, Path]] = []
    seen: set[Path] = set()
    for root in roots:
        if _is_symlink_or_junction(root):
            raise ValueError(f"Refusing to clean through symlinked store directory: {root}")
        for sub in (FilePatterns.LOCAL_IMAGES_DIR, FilePatterns.SAVES_DIR):
            parent = root / sub
            if _is_symlink_or_junction(parent):
                raise ValueError(f"Refusing to clean through symlinked store directory: {parent}")
            if not parent.is_dir():
                continue
            base = parent.resolve()
            entry = base / name
            if entry.parent != base or entry in seen:
                continue
            if _is_managed_entry(entry, sub) and (
                _is_symlink_or_junction(entry) or entry.resolve().parent == base
            ):
                matches.append((entry, base))
                seen.add(entry)

    if not matches:
        return False
    if len(matches) > 1 and not all_:
        listed = "\n".join(f"  - {entry}" for entry, _ in matches)
        raise ValueError(
            f"Multiple images/saves named {name!r} found:\n{listed}\n"
            f"Pass --all to remove all of them, or --global to target ~/.quicksand/ only."
        )
    for entry, base in matches:
        _remove_named(entry, base)
    return True


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register the clean subcommand."""
    parser = subparsers.add_parser(
        "clean",
        help="Remove quicksand data directories, or one image/save by name",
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
        help="Also remove ~/.quicksand/ (or limit NAME lookup to ~/.quicksand/)",
    )
    parser.add_argument(
        "--all",
        dest="all_",
        action="store_true",
        help="When NAME matches multiple images/saves, remove all matches",
    )


def cmd(args: argparse.Namespace) -> int:
    """Clean quicksand data directories."""
    if args.name is not None:
        try:
            removed = clean_named(
                args.name,
                global_=getattr(args, "global_", False),
                all_=getattr(args, "all_", False),
            )
        except ValueError as e:
            print(f"Error: {e}")
            return 1
        if not removed:
            print(f"No local image or save named '{args.name}' found.")
            return 1
        return 0
    clean(global_=args.global_)
    return 0
