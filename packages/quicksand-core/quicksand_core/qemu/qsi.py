"""Single-file portable Quicksand images (``.qsi``).

A ``.qsi`` file is an uncompressed (``ZIP_STORED``) ZIP archive bundling a
local Quicksand image directory:

- ``manifest.json`` — ``LocalImageManifest`` metadata (required)
- ``image.qcow2`` — standalone guest root filesystem disk (required)
- ``image.kernel`` — guest kernel (optional, provisioned images only)
- ``image.initrd`` — guest initramfs (optional, provisioned images only)

Because ``image.qcow2`` is already internally compressed, ``ZIP_STORED`` avoids
double-compression overhead while remaining inspectable with standard zip tools
and supporting images larger than 4 GiB via ZIP64.

When booted via ``Sandbox(image="path/to/foo.qsi")``, the archive is verified
and atomically unpacked once into a content-hashed cache directory under
``~/.quicksand/cache/qsi/<sha256>/`` so QEMU blockdevs, ``quicksand-kernel``
boot, and ``save()`` backing chains work identically across macOS, Linux, and
Windows.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import shutil
import stat
import tempfile
import uuid
import zipfile
from pathlib import Path

from .._types import FilePatterns, LocalImageManifest

logger = logging.getLogger("quicksand")

QSI_EXTENSION = ".qsi"
QSI_CACHE_DIR_NAME = "qsi"
_COMPLETE_MARKER = ".complete"
_MAX_MANIFEST_BYTES = 1024 * 1024  # 1 MiB cap against crafted manifest zip bombs
_HASH_CHUNK_BYTES = 1024 * 1024  # 1 MiB streaming buffer
_COPY_CHUNK_BYTES = 1024 * 1024

_KERNEL_MEMBER = "image.kernel"
_INITRD_MEMBER = "image.initrd"

REQUIRED_QSI_MEMBERS: frozenset[str] = frozenset(
    {FilePatterns.MANIFEST, FilePatterns.LOCAL_IMAGE_QCOW2}
)
ALLOWED_QSI_MEMBERS: frozenset[str] = frozenset(
    {FilePatterns.MANIFEST, FilePatterns.LOCAL_IMAGE_QCOW2, _KERNEL_MEMBER, _INITRD_MEMBER}
)

# Fixed ZIP timestamp for reproducible archives (2020-01-01 avoids TZ edge cases).
_DETERMINISTIC_ZIP_TIME = (2020, 1, 1, 0, 0, 0)


def is_qsi_path(path: str | Path) -> bool:
    """Return True if *path* has the ``.qsi`` extension (case-insensitive)."""
    return str(path).lower().endswith(QSI_EXTENSION)


def default_qsi_cache_dir() -> Path:
    """Return ``~/.quicksand/cache/qsi``."""
    return Path.home() / ".quicksand" / "cache" / QSI_CACHE_DIR_NAME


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
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    return bool((file_attrs & 0x400) or reparse_tag)


def _sha256_stream(fh) -> str:
    """Return the hex SHA-256 digest of an open binary stream, streamed in 1 MiB chunks."""
    h = hashlib.sha256()
    while chunk := fh.read(_HASH_CHUNK_BYTES):
        h.update(chunk)
    return h.hexdigest()


def _sha256_file(path: Path) -> str:
    """Return the hex SHA-256 digest of *path*, streamed in 1 MiB chunks."""
    with path.open("rb") as fh:
        return _sha256_stream(fh)


def _is_unpacked_entry_valid(entry_dir: Path) -> bool:
    """Return True if *entry_dir* is a complete, non-symlinked unpacked ``.qsi`` directory."""
    return (
        entry_dir.is_dir()
        and not _is_symlink_or_junction(entry_dir)
        and (entry_dir / _COMPLETE_MARKER).is_file()
        and (entry_dir / FilePatterns.MANIFEST).is_file()
        and (entry_dir / FilePatterns.LOCAL_IMAGE_QCOW2).is_file()
    )


def _apply_umask_file_mode(path: Path) -> None:
    """Apply standard umask-derived file permissions (``0o666 & ~umask``) on POSIX."""
    if os.name == "nt":
        return
    umask = os.umask(0o022)
    os.umask(umask)
    os.chmod(path, 0o666 & ~umask)


def _mkdir_private(path: Path, *, parents: bool = False, exist_ok: bool = False) -> None:
    """Create a directory with owner-only permissions (``0o700``) on POSIX."""
    path.mkdir(mode=0o700, parents=parents, exist_ok=exist_ok)
    if os.name != "nt":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o700)


def _validate_archive_members(
    zf: zipfile.ZipFile,
    qsi_path: Path,
    *,
    archive_size: int | None = None,
) -> list[zipfile.ZipInfo]:
    """Validate all entries in *zf* against the strict ``.qsi`` schema.

    Rejects path traversal, unknown members, duplicate entries, directories,
    symlinks/special files, and compressed members (decompression bombs)
    before any bytes are extracted.
    """
    infos = zf.infolist()
    seen: set[str] = set()
    total_size = 0
    for info in infos:
        name = info.filename
        if "/" in name or "\\" in name or name not in ALLOWED_QSI_MEMBERS:
            raise ValueError(
                f"Invalid member {name!r} in .qsi archive {qsi_path}: "
                f"only {sorted(ALLOWED_QSI_MEMBERS)} are allowed."
            )
        if name in seen:
            raise ValueError(f"Duplicate member {name!r} in .qsi archive {qsi_path}")
        seen.add(name)
        if info.is_dir():
            raise ValueError(f"Directory member {name!r} is not allowed in .qsi archive {qsi_path}")
        if info.compress_type != zipfile.ZIP_STORED:
            raise ValueError(
                f"Compressed member {name!r} (method {info.compress_type}) is not allowed "
                f"in .qsi archive {qsi_path}; .qsi archives must use ZIP_STORED"
            )
        if info.file_size != info.compress_size:
            raise ValueError(
                f"Member {name!r} in .qsi archive {qsi_path} has inconsistent stored sizes "
                f"(uncompressed={info.file_size}, compressed={info.compress_size})"
            )
        total_size += info.file_size
        mode = info.external_attr >> 16
        if mode != 0:
            fmt = stat.S_IFMT(mode)
            if fmt != 0 and fmt != stat.S_IFREG:
                raise ValueError(
                    f"Non-regular file member {name!r} (mode {oct(mode)}) is not allowed "
                    f"in .qsi archive {qsi_path}"
                )

    if archive_size is not None and total_size > archive_size:
        raise ValueError(
            f"Declared member sizes ({total_size} bytes) exceed .qsi archive size "
            f"({archive_size} bytes) for {qsi_path}"
        )

    missing = REQUIRED_QSI_MEMBERS - seen
    if missing:
        raise ValueError(
            f"Incomplete .qsi archive {qsi_path}: missing required member(s) {sorted(missing)}"
        )
    return infos


def _read_manifest_from_zip(zf: zipfile.ZipFile, qsi_path: Path) -> LocalImageManifest:
    """Read and validate ``manifest.json`` from *zf* with a bounded byte cap."""
    from .image_resolver import LOCAL_IMAGE_VERSION

    with zf.open(FilePatterns.MANIFEST, "r") as fh:
        raw = fh.read(_MAX_MANIFEST_BYTES + 1)
    if len(raw) > _MAX_MANIFEST_BYTES:
        raise ValueError(f"Manifest in .qsi archive {qsi_path} exceeds {_MAX_MANIFEST_BYTES} bytes")
    manifest = LocalImageManifest.model_validate_json(raw.decode("utf-8"))
    if manifest.version > LOCAL_IMAGE_VERSION:
        raise ValueError(
            f".qsi archive {qsi_path} has manifest version {manifest.version}, "
            f"which is newer than supported version {LOCAL_IMAGE_VERSION}"
        )
    return manifest


def inspect_qsi(qsi_path: str | Path) -> LocalImageManifest:
    """Validate *qsi_path* and return its parsed ``LocalImageManifest`` without unpacking."""
    path = Path(qsi_path)
    if not path.is_file():
        raise FileNotFoundError(f".qsi archive not found: {path}")
    try:
        with path.open("rb") as fh:
            archive_size = os.fstat(fh.fileno()).st_size
            with zipfile.ZipFile(fh, "r") as zf:
                _validate_archive_members(zf, path, archive_size=archive_size)
                return _read_manifest_from_zip(zf, path)
    except zipfile.BadZipFile as e:
        raise ValueError(f"Invalid .qsi archive {path}: {e}") from e


def pack_qsi(
    image_dir: str | Path,
    output_path: str | Path,
    *,
    overwrite: bool = False,
) -> Path:
    """Pack a local image directory into a single portable ``.qsi`` archive.

    Args:
        image_dir: Local image directory containing ``manifest.json``,
            ``image.qcow2``, and optional ``image.kernel``/``image.initrd``.
        output_path: Destination ``.qsi`` file path.
        overwrite: Replace an existing file at *output_path* if True.

    Returns:
        Resolved path to the written ``.qsi`` archive.
    """
    from .image_resolver import (
        LOCAL_IMAGE_VERSION,
        _validate_standalone_qcow2,
        load_local_image_manifest,
    )

    src_dir = Path(image_dir)
    if not src_dir.exists():
        raise FileNotFoundError(f"Local image directory not found: {src_dir}")
    # Pin symlinked generation once so concurrent rebuilds cannot mix manifest + disk.
    concrete_dir = src_dir.resolve()
    if not concrete_dir.is_dir():
        raise ValueError(f"Local image path is not a directory: {src_dir}")

    manifest = load_local_image_manifest(concrete_dir)
    if manifest.version > LOCAL_IMAGE_VERSION:
        raise ValueError(
            f"Local image version {manifest.version} is newer than supported "
            f"version {LOCAL_IMAGE_VERSION}"
        )

    qcow2 = concrete_dir / FilePatterns.LOCAL_IMAGE_QCOW2
    if not qcow2.is_file() or _is_symlink_or_junction(qcow2):
        raise ValueError(f"Missing or invalid {FilePatterns.LOCAL_IMAGE_QCOW2} in {concrete_dir}")
    _validate_standalone_qcow2(qcow2)

    members: list[tuple[str, Path]] = [
        (FilePatterns.MANIFEST, concrete_dir / FilePatterns.MANIFEST),
        (FilePatterns.LOCAL_IMAGE_QCOW2, qcow2),
    ]
    for opt_name in (_KERNEL_MEMBER, _INITRD_MEMBER):
        opt_path = concrete_dir / opt_name
        if opt_path.exists():
            if not opt_path.is_file() or _is_symlink_or_junction(opt_path):
                raise ValueError(f"Invalid {opt_name} in {concrete_dir}: must be a regular file")
            members.append((opt_name, opt_path))

    out = Path(output_path)
    if out.exists() or _is_symlink_or_junction(out):
        if out.is_dir() and not _is_symlink_or_junction(out):
            raise ValueError(f"Output path is a directory, not a file: {out}")
        if not overwrite:
            raise FileExistsError(
                f"Output file already exists: {out} (pass overwrite=True or --force to replace)"
            )
        if _is_symlink_or_junction(out):
            raise ValueError(f"Refusing to overwrite symlink output path: {out}")

    out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{out.name}.", suffix=".tmp", dir=out.parent)
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        with zipfile.ZipFile(
            tmp_path,
            mode="w",
            compression=zipfile.ZIP_STORED,
            allowZip64=True,
        ) as zf:
            for arcname, file_path in members:
                zi = zipfile.ZipInfo(filename=arcname, date_time=_DETERMINISTIC_ZIP_TIME)
                zi.compress_type = zipfile.ZIP_STORED
                zi.external_attr = (stat.S_IFREG | 0o644) << 16
                with (
                    file_path.open("rb") as src_fh,
                    zf.open(zi, "w", force_zip64=file_path.stat().st_size >= (1 << 31)) as dst_fh,
                ):
                    shutil.copyfileobj(src_fh, dst_fh, length=_COPY_CHUNK_BYTES)
        _apply_umask_file_mode(tmp_path)
        if overwrite:
            os.replace(tmp_path, out)
        else:
            try:
                os.link(tmp_path, out)
                tmp_path.unlink()
            except FileExistsError:
                raise FileExistsError(
                    f"Output file already exists: {out} (pass overwrite=True or --force to replace)"
                ) from None
            except OSError:
                # Filesystems without hardlink support (e.g. FAT/exFAT): re-check then rename.
                if out.exists() or _is_symlink_or_junction(out):
                    raise FileExistsError(
                        f"Output file already exists: {out} "
                        "(pass overwrite=True or --force to replace)"
                    ) from None
                os.replace(tmp_path, out)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise

    return out


def unpack_qsi(
    qsi_path: str | Path,
    *,
    cache_root: Path | None = None,
) -> Path:
    """Verify and unpack *qsi_path* into a content-hashed cache directory.

    Subsequent calls for an archive with the same SHA-256 digest return the
    cached directory immediately without re-extracting.

    Args:
        qsi_path: Path to the ``.qsi`` archive.
        cache_root: Override the cache parent directory (defaults to
            ``~/.quicksand/cache/qsi``).

    Returns:
        Path to the unpacked local image directory inside the cache.
    """
    from .image_resolver import _validate_standalone_qcow2, load_local_image_manifest

    src = Path(qsi_path)
    if not src.is_file():
        raise FileNotFoundError(f".qsi archive not found: {src}")

    root = cache_root if cache_root is not None else default_qsi_cache_dir()
    if _is_symlink_or_junction(root):
        raise ValueError(f"Refusing to use symlinked .qsi cache directory: {root}")
    _mkdir_private(root, parents=True, exist_ok=True)
    if _is_symlink_or_junction(root):
        raise ValueError(f"Refusing to use symlinked .qsi cache directory: {root}")

    # Open once and reuse the same file descriptor for hashing and extraction
    # so an atomic replace of *src* between hash and unpack cannot poison cache/<digest>.
    with src.open("rb") as src_fh:
        digest = _sha256_stream(src_fh)
        archive_size = os.fstat(src_fh.fileno()).st_size

        target = root / digest
        if _is_symlink_or_junction(target):
            raise ValueError(f"Refusing to use symlinked .qsi cache entry: {target}")

        if _is_unpacked_entry_valid(target):
            logger.debug("Using cached unpacked .qsi image: %s", target)
            return target

        staging = root / f".staging-{digest[:16]}-{uuid.uuid4().hex[:8]}"
        _mkdir_private(staging, parents=False, exist_ok=False)
        try:
            src_fh.seek(0)
            try:
                with zipfile.ZipFile(src_fh, "r") as zf:
                    infos = _validate_archive_members(zf, src, archive_size=archive_size)
                    _read_manifest_from_zip(zf, src)
                    for info in infos:
                        dest = staging / info.filename
                        with zf.open(info, "r") as member_fh, dest.open("wb") as dst_fh:
                            shutil.copyfileobj(member_fh, dst_fh, length=_COPY_CHUNK_BYTES)
            except zipfile.BadZipFile as e:
                raise ValueError(f"Invalid .qsi archive {src}: {e}") from e

            load_local_image_manifest(staging)
            _validate_standalone_qcow2(staging / FilePatterns.LOCAL_IMAGE_QCOW2)
            (staging / _COMPLETE_MARKER).write_text(f"{digest}\n")

            if (
                target.exists()
                and not _is_symlink_or_junction(target)
                and not _is_unpacked_entry_valid(target)
            ):
                stale = root / f".stale-{digest[:16]}-{uuid.uuid4().hex[:8]}"
                with contextlib.suppress(OSError):
                    os.rename(target, stale)
                    shutil.rmtree(stale, ignore_errors=True)

            try:
                os.rename(staging, target)
            except OSError:
                if _is_unpacked_entry_valid(target):
                    # Another process finished unpacking the exact same content hash concurrently.
                    shutil.rmtree(staging, ignore_errors=True)
                    return target
                raise
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise

    logger.info("Unpacked .qsi archive %s -> %s", src.name, target)
    return target
