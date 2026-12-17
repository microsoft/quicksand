"""Shared QUICKSAND_HOME path helpers and mount safety validation."""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

from ._types import EnvironmentVariables, FilePatterns, Mount, MountHandle


def raw_quicksand_home() -> Path:
    """Keep the top-level symlink visible to callers such as ``quicksand clean``."""
    raw = os.environ.get(EnvironmentVariables.QUICKSAND_HOME, "").strip()
    return Path(raw).expanduser() if raw else Path.home() / ".quicksand"


def quicksand_home() -> Path:
    """Return the active Quicksand state/cache root directory.

    Uses ``$QUICKSAND_HOME`` when set and non-empty, otherwise ``~/.quicksand``.
    Always returns a resolved absolute path.
    """
    return raw_quicksand_home().resolve()


def quicksand_saves_dir() -> Path:
    """Return the default named-saves directory (``$QUICKSAND_HOME/sandboxes``)."""
    return quicksand_home() / FilePatterns.SAVES_DIR


def quicksand_images_dir() -> Path:
    """Return the local built-images directory (``$QUICKSAND_HOME/images``)."""
    return quicksand_home() / FilePatterns.LOCAL_IMAGES_DIR


def quicksand_oci_cache_dir() -> Path:
    """Return the default OCI image cache directory (``$QUICKSAND_HOME/cache/oci``)."""
    return quicksand_home() / "cache" / "oci"


def quicksand_pypi_cache_dir() -> Path:
    """Return the default PyPI image cache directory (``$QUICKSAND_HOME/cache/pypi``)."""
    return quicksand_home() / "cache" / "pypi"


def is_filesystem_path(image: str) -> bool:
    """Recognize explicit paths without probing the working directory for OCI names."""
    return (
        image in (".", "..")
        or image.startswith(("./", "../", "/", "~"))
        or "\\" in image
        or (len(image) >= 3 and image[0].isalpha() and image[1:3] == ":/")
        or Path(image).is_absolute()
    )


def save_path(source: str | Path, workspace: Path | None = None) -> Path:
    """Use the same explicit path or managed name for writing and loading a save."""
    if isinstance(source, Path) or is_filesystem_path(source):
        return Path(source).expanduser()
    if not source or source.startswith(".") or "/" in source or Path(source).name != source:
        raise ValueError(
            f"Invalid save name {source!r}: use a single name without a leading '.' "
            "or an explicit path such as './my-save' or '/path/to/save'."
        )
    base = workspace.expanduser() if workspace is not None else quicksand_saves_dir()
    return base / source


def validate_mounts(mounts: Sequence[Mount | MountHandle]) -> list[str]:
    """Check mount permissions and return the resolved host paths to share.

    No host mount may overlap ``QUICKSAND_HOME``. A writable mount must not
    cover a read-only mount. A read-only parent with a writable child is allowed.
    """
    home = quicksand_home()
    paths: list[Path] = []
    for mount in mounts:
        path = Path(mount.host).expanduser().resolve()
        if path.is_relative_to(home) or home.is_relative_to(path):
            raise ValueError(
                f"Mount {os.fspath(mount.host)!r} -> {mount.guest!r} (resolved: {path}) "
                f"overlaps QUICKSAND_HOME ({home}). Re-run with QUICKSAND_HOME=<other_dir> "
                f"pointing to a directory outside {path} that does not contain it, "
                "or mount a narrower directory."
            )
        paths.append(path)

    for writable, parent in zip(mounts, paths, strict=True):
        if writable.readonly:
            continue
        for readonly, child in zip(mounts, paths, strict=True):
            if readonly.readonly and child.is_relative_to(parent):
                raise ValueError(
                    f"Contradictory mount permissions: read-only mount {child} -> "
                    f"{readonly.guest!r} is covered by writable mount {parent} -> "
                    f"{writable.guest!r}. Make the parent read-only or remove the conflict."
                )
    return [str(path) for path in paths]
