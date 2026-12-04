"""Image resolution — unified lookup for OCI refs, base images, local images, and saves.

Resolution order for string image references:

0. ``docker://...`` OCI registry reference — pulled without Docker via
   :mod:`quicksand_core.qemu.oci` and cached under ``~/.quicksand/cache/oci/``
1. Explicit path (file or directory on disk) — load as save or local image
2. ``$CWD/.quicksand/sandboxes/{name}/`` — local save
3. ``~/.quicksand/sandboxes/{name}/`` — global save
4. ``$CWD/.quicksand/images/{name}/`` — local image (built from Docker)
5. ``~/.quicksand/images/{name}/`` — global image (built from Docker)
6. Entry points (``quicksand.images`` group) — base image packages
7. Error
"""

from __future__ import annotations

import dataclasses
import hashlib
import logging
import struct
from importlib.metadata import entry_points
from pathlib import Path, PureWindowsPath

from .._types import FilePatterns, ImageConfig, LocalImageManifest, ResolvedImage, SaveManifest
from ..host.arch import Architecture, _detect_architecture
from .qsi import is_qsi_path, unpack_qsi

logger = logging.getLogger("quicksand.image")

# Current save file format version (v7 adds backing-layer digests and
# base_source/base_path so older readers do not silently mis-resolve local saves).
SAVE_VERSION = 7

# Current local image directory format version
LOCAL_IMAGE_VERSION = 1

# Manifest ``kernel`` value for images that boot with the quicksand-kernel package.
QUICKSAND_KERNEL = "quicksand-kernel"


def _get_quicksand_kernel(
    image_name: str, arch: str, *, expected_version: str | None = None
) -> tuple[Path, Path]:
    """Return ``(kernel, initrd)`` from the ``quicksand-kernel`` package."""
    try:
        from quicksand_kernel import get_kernel
    except ImportError as e:
        raise RuntimeError(
            f"Image '{image_name}' boots with the quicksand-kernel package, "
            f"which is not installed.\nInstall it with:  quicksand install kernel"
        ) from e
    try:
        artifacts = get_kernel(arch)
    except FileNotFoundError as e:
        raise RuntimeError(f"Image '{image_name}' needs quicksand-kernel for {arch}.\n{e}") from e
    if expected_version and artifacts.version != expected_version:
        logger.info(
            "Image '%s' was built against kernel %s; booting with installed %s",
            image_name,
            expected_version,
            artifacts.version,
        )
    return artifacts.kernel, artifacts.initrd


def _quicksand_kernel_artifacts(manifest: LocalImageManifest, arch: str) -> tuple[Path, Path]:
    """Kernel and initramfs from the quicksand-kernel package for a pristine image."""
    return _get_quicksand_kernel(manifest.name, arch, expected_version=manifest.kernel_version)


def _normalize_declared_arch(raw: object) -> str | None:
    """Normalize a manifest ``arch`` value to an image arch (or lowercase string if unknown)."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        return Architecture.from_str(cleaned).image_arch
    except ValueError:
        return cleaned.lower()


def _manifest_declared_arch(images_dir: Path) -> str | None:
    """Return normalized arch declared in ``manifest.json``, if any."""
    manifest_path = images_dir / FilePatterns.MANIFEST
    if not manifest_path.is_file():
        return None
    try:
        import json

        data = json.loads(manifest_path.read_text())
        if isinstance(data, dict):
            return _normalize_declared_arch(data.get("arch"))
    except Exception:
        return None
    return None


def _find_packaged_qcow2(
    images_dir: Path,
    name: str,
    arch: str,
    *,
    filename: str | None = None,
    filename_has_arch: bool = False,
    host_arch: str | None = None,
) -> Path | None:
    """Locate the qcow2 rootfs image for *arch* inside a package's ``images/`` dir."""
    if not images_dir.is_dir():
        return None
    if filename is not None:
        explicit = images_dir / filename
        if not explicit.is_file():
            return None
        if not filename_has_arch:
            declared_arch = _manifest_declared_arch(images_dir)
            if declared_arch is not None:
                return explicit if declared_arch == arch else None
            if host_arch is not None and arch != host_arch:
                return None
        return explicit
    canonical = images_dir / arch / FilePatterns.LOCAL_IMAGE_QCOW2
    if canonical.is_file():
        return canonical
    exact = images_dir / f"{name}-{arch}.qcow2"
    if exact.is_file():
        return exact
    arch_matches = sorted(p for p in images_dir.glob(f"*-{arch}.qcow2") if p.is_file())
    if len(arch_matches) == 1:
        return arch_matches[0]
    if len(arch_matches) > 1:
        names = ", ".join(p.name for p in arch_matches)
        raise ValueError(
            f"Ambiguous packaged images for {name!r} ({arch}) in {images_dir}: {names}. "
            "Pass an explicit filename= to resolve_packaged_image()."
        )
    fallback = images_dir / FilePatterns.LOCAL_IMAGE_QCOW2
    if fallback.is_file():
        declared_arch = _manifest_declared_arch(images_dir)
        if declared_arch is not None:
            return fallback if declared_arch == arch else None
        if host_arch is None or arch == host_arch:
            return fallback
    return None


_VERIFIED_PACKAGED_DIGESTS: set[tuple[Path, int, int, int, int, int, str]] = set()


def _verify_packaged_image_sha256(
    image_path: Path, expected_sha: str
) -> tuple[str | None, tuple[int, int, int, int] | None]:
    """Return ``(actual_sha, stat_identity)`` for *image_path*, using a re-stat cache.

    Returns ``(None, None)`` if the file's stat metadata changed mid-hash so
    callers can retry the full manifest+disk verification as one unit.
    Note: on POSIX ``st_ctime_ns`` is inode-change time; on Windows it is
    creation time, so the process cache is best-effort against deliberate
    same-size, mtime-preserving in-place rewrites on Windows.
    """
    resolved_path = image_path.resolve()
    st_before = image_path.stat()
    stat_id = (st_before.st_dev, st_before.st_ino, st_before.st_size, st_before.st_mtime_ns)
    cache_key = (resolved_path, *stat_id, st_before.st_ctime_ns, expected_sha)
    if cache_key in _VERIFIED_PACKAGED_DIGESTS:
        return expected_sha, stat_id
    with image_path.open("rb") as f:
        header = f.read(80)
        _validate_standalone_qcow2_header(header, image_path)
        f.seek(0)
        actual_sha = hashlib.file_digest(f, "sha256").hexdigest()
    st_after = image_path.stat()
    if (
        st_after.st_dev != st_before.st_dev
        or st_after.st_ino != st_before.st_ino
        or st_after.st_size != st_before.st_size
        or st_after.st_mtime_ns != st_before.st_mtime_ns
        or st_after.st_ctime_ns != st_before.st_ctime_ns
    ):
        return None, None
    if actual_sha == expected_sha:
        if len(_VERIFIED_PACKAGED_DIGESTS) >= 256:
            _VERIFIED_PACKAGED_DIGESTS.clear()
        _VERIFIED_PACKAGED_DIGESTS.add(cache_key)
    return actual_sha, stat_id


def _load_packaged_image_config(
    images_dir: Path,
    *,
    arch: str | None = None,
    image_path: Path | None = None,
    require_manifest: bool = False,
    package_name: str | None = None,
    verified_stats_out: dict[Path, tuple[int, int, int, int]] | None = None,
) -> ImageConfig:
    """Load optional OCI image config from ``manifest.json`` (or ``manifest-<arch>.json``)."""
    import json
    import time

    candidates: list[Path] = []
    if image_path is not None and image_path.parent != images_dir:
        # Arch-subdir layout: only read the sibling manifest next to image.qcow2
        # so a stale root manifest cannot be mixed with a subdirectory disk.
        candidates.append(image_path.parent / FilePatterns.MANIFEST)
    elif image_path is not None:
        # Legacy flat layout: only check root-level manifests next to the disk.
        if arch:
            candidates.append(images_dir / f"manifest-{arch}.json")
        candidates.append(images_dir / FilePatterns.MANIFEST)
    else:
        if arch:
            candidates.append(images_dir / arch / FilePatterns.MANIFEST)
            candidates.append(images_dir / f"manifest-{arch}.json")
        candidates.append(images_dir / FilePatterns.MANIFEST)

    for attempt in range(2):
        manifest_path = next((p for p in candidates if p.is_file()), None)
        if manifest_path is None:
            if require_manifest:
                pkg_hint = f" '{package_name}'" if package_name else ""
                install_hint = f" (e.g. `quicksand install {package_name}`)" if package_name else ""
                raise RuntimeError(
                    f"Packaged image {image_path or images_dir} is missing its manifest.json "
                    "(it may be a legacy pre-pristine build artifact). "
                    f"Rebuild or reinstall{pkg_hint}{install_hint}."
                )
            return ImageConfig()
        try:
            data = json.loads(manifest_path.read_text())
        except Exception as exc:
            if attempt == 0:
                time.sleep(0.05)
                continue
            if require_manifest:
                raise RuntimeError(
                    f"Packaged image manifest {manifest_path} is unreadable or corrupt. "
                    "Rebuild or reinstall the image package."
                ) from exc
            logger.warning("Ignoring unreadable image config in %s", manifest_path, exc_info=True)
            return ImageConfig()

        if require_manifest and not isinstance(data, dict):
            raise RuntimeError(
                f"Packaged image manifest {manifest_path} is malformed (expected JSON object). "
                "Rebuild or reinstall the image package."
            )

        if isinstance(data, dict) and arch:
            declared = data.get("arch")
            norm_declared = _normalize_declared_arch(declared)
            if norm_declared is not None and norm_declared != arch:
                if require_manifest:
                    raise RuntimeError(
                        f"Packaged image manifest {manifest_path} is declared for arch "
                        f"{declared!r}, expected {arch!r}. Rebuild or reinstall the image package."
                    )
                logger.warning(
                    "Ignoring %s config declared for arch %r when resolving arch %r",
                    manifest_path,
                    declared,
                    arch,
                )
                return ImageConfig()

        has_sha = (
            isinstance(data, dict)
            and isinstance(data.get("image_sha256"), str)
            and bool(data["image_sha256"].strip())
        )
        if require_manifest and image_path is not None and not has_sha:
            raise RuntimeError(
                f"Packaged image manifest {manifest_path} is missing required image_sha256 "
                "digest. Rebuild or reinstall the image package."
            )

        if isinstance(data, dict) and image_path is not None and has_sha:
            expected_sha = data["image_sha256"].strip().lower()
            actual_sha, verified_stat = _verify_packaged_image_sha256(image_path, expected_sha)
            if actual_sha is None or actual_sha != expected_sha:
                if attempt == 0:
                    # Tolerate a concurrent build_image() between disk and manifest rename;
                    # retry the entire manifest read, arch check, digest check, and config parse.
                    time.sleep(0.05)
                    continue
                if actual_sha is None:
                    raise RuntimeError(
                        f"Packaged image {image_path} changed concurrently during SHA-256 "
                        f"verification against {manifest_path}."
                    )
                raise RuntimeError(
                    f"Packaged image {image_path} does not match manifest {manifest_path} "
                    f"(expected sha256 {expected_sha[:12]}..., got {actual_sha[:12]}...). "
                    "Rebuild or reinstall the image package."
                )
            if verified_stats_out is not None and verified_stat is not None:
                verified_stats_out[image_path] = verified_stat

        if require_manifest and (
            not isinstance(data, dict) or not isinstance(data.get("config"), dict)
        ):
            raise RuntimeError(
                f"Packaged image manifest {manifest_path} is missing a valid 'config' object. "
                "Rebuild or reinstall the image package."
            )

        try:
            if isinstance(data, dict) and "config" in data:
                return ImageConfig.model_validate(data["config"])
            return ImageConfig.model_validate(data)
        except Exception as exc:
            if require_manifest:
                raise RuntimeError(
                    f"Packaged image manifest {manifest_path} has an invalid config section. "
                    "Rebuild or reinstall the image package."
                ) from exc
            logger.warning("Ignoring unreadable image config in %s", manifest_path, exc_info=True)
            return ImageConfig()

    return ImageConfig()


def resolve_packaged_image(
    name: str,
    package_name: str,
    images_dir: Path,
    *,
    arch: str | None = None,
    filename: str | None = None,
    require_manifest: bool = False,
) -> ResolvedImage:
    """Resolve a packaged pristine rootfs image booted with ``quicksand-kernel``.

    Args:
        name: Logical image name (e.g. ``"alpine"``, ``"quicksand-agent"``).
        package_name: Distribution package name for auto-install fallback.
        images_dir: Path to the package's ``images/`` directory.
        arch: Target image architecture (``"amd64"`` or ``"arm64"``). Defaults to host.
        filename: Optional exact qcow2 filename (or template containing ``{arch}``)
            inside *images_dir* (e.g. ``"ubuntu-24.04-{arch}.qcow2"``).
    """
    from .platform import get_platform_config

    host_config = get_platform_config()
    host_arch = "arm64" if host_config.arch.arch_type == Architecture.ARM64 else "amd64"
    resolved_arch = host_arch if arch is None else Architecture.from_str(arch).image_arch

    filename_has_arch = filename is not None and "{arch}" in filename
    resolved_filename = filename.format(arch=resolved_arch) if filename is not None else None
    image_path = _find_packaged_qcow2(
        images_dir,
        name,
        resolved_arch,
        filename=resolved_filename,
        filename_has_arch=filename_has_arch,
        host_arch=host_arch,
    )

    def _list_available() -> list[Path]:
        if not images_dir.exists():
            return []
        found = [
            p
            for pattern in ("*/*.qcow2", "*.qcow2")
            for p in images_dir.glob(pattern)
            if not p.name.startswith(".") and not p.parent.name.startswith(".")
        ]
        return sorted(found)

    available = _list_available()
    if image_path is None and not available and resolved_arch == host_arch:
        from .._auto_install import auto_install_images

        if auto_install_images(package_name, images_dir):
            image_path = _find_packaged_qcow2(
                images_dir,
                name,
                resolved_arch,
                filename=resolved_filename,
                filename_has_arch=filename_has_arch,
                host_arch=host_arch,
            )
            available = _list_available()

    if image_path is None:
        if available:
            available_str = ", ".join(p.relative_to(images_dir).as_posix() for p in available)
            from ..host.arch import _is_emulated

            if _is_emulated():
                raise FileNotFoundError(
                    f"Image '{name}' for {resolved_arch} not found. Available: {available_str}\n"
                    "Python is running under platform emulation, so pip installed "
                    "the wrong architecture variant.\n"
                    f"Reinstall with:  quicksand install {package_name}"
                )
            if resolved_arch != host_arch:
                raise FileNotFoundError(
                    f"Image '{name}' for {resolved_arch} not found. Available: {available_str}\n"
                    f"Installed '{package_name}' only bundles the host architecture ({host_arch}). "
                    f"Install the {resolved_arch} wheel or build on a {resolved_arch} host."
                )
            raise FileNotFoundError(
                f"Image '{name}' for {resolved_arch} not found. Available: {available_str}\n"
                f"Reinstall with:  quicksand install {package_name}"
            )
        raise FileNotFoundError(
            f"No images found for '{name}'. If you installed from PyPI, download images with:\n"
            f"  quicksand install {package_name}"
        )

    kernel, initrd = _get_quicksand_kernel(name, resolved_arch)
    verified_stats: dict[Path, tuple[int, int, int, int]] = {}
    image_config = _load_packaged_image_config(
        images_dir,
        arch=resolved_arch,
        image_path=image_path,
        require_manifest=require_manifest,
        package_name=package_name,
        verified_stats_out=verified_stats,
    )
    if image_path not in verified_stats:
        _validate_standalone_qcow2(image_path)
    return ResolvedImage(
        name=name,
        chain=[image_path],
        kernel=kernel,
        initrd=initrd,
        pristine=True,
        config=image_config,
        source="package",
        verified_base_stats=verified_stats or None,
    )


# =====================================================================
# Local image store helpers (shared by the resolver and the CLI)
# =====================================================================


def local_images_root(workspace: Path | None = None) -> Path:
    """Return the image store directory for *workspace* (``<ws>/.quicksand/images``).

    Defaults to the global store under the home directory.
    """
    base = Path(workspace) if workspace is not None else Path.home()
    return base / ".quicksand" / FilePatterns.LOCAL_IMAGES_DIR


def _stat_identity(path: Path) -> tuple[int, int, int, int]:
    """Return ``(st_dev, st_ino, st_size, st_mtime_ns)`` for *path*."""
    st = path.stat()
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def _sha256_disk(path: Path) -> str:
    """Return a portable ``sha256:<hex>`` digest of backing disk *path*.

    For qcow2 overlay files with a backing-file reference, hashes the fixed
    qcow2 header fields excluding the backing-file pointer (bytes 8..20) plus
    all clusters from cluster 1 to EOF. This keeps the digest invariant across
    ``qemu-img rebase -u`` updates that rewrite installation-specific absolute
    backing paths inside cluster 0, while still detecting any data, size,
    table, or snapshot change. For base disks without a backing file (and
    non-qcow2 files), hashes the entire file.
    """
    with open(path, "rb") as fh:
        header = fh.read(104)
        if len(header) >= 72 and header[:4] == b"QFI\xfb":
            backing_offset, backing_size, cluster_bits = struct.unpack(">QII", header[8:24])
            if backing_offset != 0 and backing_size != 0 and 9 <= cluster_bits <= 21:
                h = hashlib.sha256()
                h.update(header[:8])
                h.update(header[20:72])
                fh.seek(1 << cluster_bits)
                while chunk := fh.read(1024 * 1024):
                    h.update(chunk)
                return f"sha256:{h.hexdigest()}"
        fh.seek(0)
        return f"sha256:{hashlib.file_digest(fh, 'sha256').hexdigest()}"


def _sha256_file(path: Path) -> str:
    """Return ``sha256:<hex>`` digest of *path* for backing-disk verification."""
    return _sha256_disk(path)


def _verify_manifest_digests_with_stats(
    candidate: ResolvedImage, manifest: SaveManifest
) -> tuple[str | None, dict[Path, tuple[int, int, int, int]], list[str]]:
    """Verify every external backing layer recorded in *manifest*.

    Returns ``(error_message_or_none, stats_by_layer, digests)``. Also checks
    that each layer's stat identity did not change while hashing it.
    """
    parent_name = manifest.config.image
    stats: dict[Path, tuple[int, int, int, int]] = {}
    digests: list[str] = []

    def _hash_checked(layer: Path) -> tuple[str | None, str]:
        try:
            before = _stat_identity(layer)
            digest = _sha256_disk(layer)
            after = _stat_identity(layer)
        except OSError as e:
            return f"Base image disk {layer} could not be read: {e}", ""
        if before != after:
            return (
                f"Base image disk {layer} changed while verifying its digest; "
                "refusing to attach the save overlay to a modified disk."
            ), ""
        stats[layer] = before
        digests.append(digest)
        return None, digest

    if manifest.base_layer_sha256s is not None:
        if len(candidate.chain) != len(manifest.base_layer_sha256s):
            return (
                f"Base image '{parent_name}' has {len(candidate.chain)} backing layer(s), "
                f"but this save expects {len(manifest.base_layer_sha256s)}.\n"
                f"The base image or packaged overlay changed; refusing to attach the save "
                f"overlay to a different backing chain.",
                {},
                [],
            )
        for idx, (layer, expected) in enumerate(
            zip(candidate.chain, manifest.base_layer_sha256s, strict=True)
        ):
            err, actual = _hash_checked(layer)
            if err is not None:
                return err, {}, []
            if actual != expected:
                return (
                    f"Base image '{parent_name}' layer {idx} ({layer}) does not match "
                    f"the backing disk this save was created from.\n"
                    f"Expected {expected}, found {actual}.\n"
                    f"The base image or packaged overlay was rebuilt, updated, or shadowed; "
                    f"refusing to attach the save overlay to a different disk.",
                    {},
                    [],
                )
        return None, stats, digests

    if manifest.base_sha256 is not None:
        err, actual_sha256 = _hash_checked(candidate.chain[0])
        if err is not None:
            return err, {}, []
        if actual_sha256 != manifest.base_sha256:
            return (
                f"Base image '{parent_name}' ({candidate.chain[0]}) does not match "
                f"the base disk this save was created from.\n"
                f"Expected {manifest.base_sha256}, found {actual_sha256}.\n"
                f"The base image was rebuilt, updated, or shadowed by another image with "
                f"the same name; refusing to attach the save overlay to a different disk.",
                {},
                [],
            )
    return None, stats, digests


_QCOW2_MAGIC = b"QFI\xfb"


def _validate_standalone_qcow2_header(header: bytes, qcow2: Path) -> None:
    """Validate an already-read qcow2 header has no external backing/data file."""
    if len(header) < 72 or header[:4] != _QCOW2_MAGIC:
        return
    version = struct.unpack(">I", header[4:8])[0]
    backing_offset, backing_size = struct.unpack(">QI", header[8:20])
    if backing_offset != 0 or backing_size != 0:
        raise ValueError(
            f"Local image disk {qcow2} must be standalone: qcow2 backing_file "
            "headers are not permitted in local images."
        )
    if version >= 3 and len(header) >= 80:
        incompat_features = struct.unpack(">Q", header[72:80])[0]
        # Bit 2 (0x4) in qcow2 v3 incompatible_features is external data_file.
        if incompat_features & (1 << 2):
            raise ValueError(
                f"Local image disk {qcow2} uses an external qcow2 data_file, "
                "which is not permitted in local images."
            )


def _validate_standalone_qcow2(qcow2: Path) -> None:
    """Reject qcow2 images that reference an external backing file or data file.

    A local image in a workspace (e.g. a cloned repository's ``.quicksand/images/``)
    must be a standalone disk. Allowing arbitrary ``backing_file`` or external
    ``data_file`` headers would let QEMU read arbitrary host files as guest disk
    blocks.
    """
    with qcow2.open("rb") as fh:
        header = fh.read(80)
    _validate_standalone_qcow2_header(header, qcow2)


def _sorted_save_overlays(overlays_dir: Path) -> list[Path]:
    """Return save overlays in numeric layer order (``0.qcow2``, ``1.qcow2``, ..., ``10.qcow2``)."""
    entries: list[tuple[int, Path]] = []
    seen_indices: set[int] = set()
    for path in overlays_dir.glob("*.qcow2"):
        stem = path.stem
        if not stem.isdigit():
            raise ValueError(
                f"Invalid overlay filename {path.name!r} in {overlays_dir}: "
                "expected numeric layer name such as '0.qcow2'."
            )
        idx = int(stem)
        if idx in seen_indices:
            raise ValueError(f"Duplicate overlay layer index {idx} in {overlays_dir}")
        seen_indices.add(idx)
        entries.append((idx, path))
    entries.sort(key=lambda item: item[0])
    return [path for _, path in entries]


def _verify_manifest_digests(candidate: ResolvedImage, manifest: SaveManifest) -> str | None:
    """Verify every external backing layer recorded in *manifest*."""
    err, _, _ = _verify_manifest_digests_with_stats(candidate, manifest)
    return err


def _is_explicit_path(image: str) -> bool:
    """True when *image* specifies a filesystem path rather than a bare store name."""
    return (
        image in (".", "..")
        or "/" in image
        or "\\" in image
        or Path(image).is_absolute()
        or is_qsi_path(image)
    )


def local_image_search_dirs() -> list[Path]:
    """Image store directories in lookup order: workspace-local, then global."""
    cwd_root = local_images_root(Path.cwd())
    home_root = local_images_root()
    if cwd_root.resolve() == home_root.resolve():
        return [home_root]
    return [cwd_root, home_root]


def is_local_image_dir(path: Path) -> bool:
    """True if *path* holds a local image (manifest plus ``image.qcow2``)."""
    return (
        path.is_dir()
        and (path / FilePatterns.MANIFEST).is_file()
        and (path / FilePatterns.LOCAL_IMAGE_QCOW2).is_file()
    )


def find_local_image_dir(name: str) -> Path | None:
    """Find a local image named *name* in the workspace or global store."""
    for root in local_image_search_dirs():
        candidate = root / name
        if is_local_image_dir(candidate):
            return candidate
    return None


def list_local_images() -> list[tuple[Path, LocalImageManifest]]:
    """List every local image in the workspace and global stores.

    Returns ``(directory, manifest)`` pairs, workspace entries first.
    Directories whose manifest cannot be parsed are skipped.
    """
    found: list[tuple[Path, LocalImageManifest]] = []
    for root in local_image_search_dirs():
        if not root.is_dir():
            continue
        for candidate in sorted(root.iterdir()):
            if candidate.name.startswith(".") or not is_local_image_dir(candidate):
                continue
            try:
                found.append((candidate, load_local_image_manifest(candidate)))
            except Exception:
                logger.debug("Skipping unreadable local image: %s", candidate, exc_info=True)
    return found


def load_local_image_manifest(image_dir: Path) -> LocalImageManifest:
    """Load and parse ``manifest.json`` from a local image directory."""
    manifest_path = image_dir / FilePatterns.MANIFEST
    if not manifest_path.exists():
        raise ValueError(f"Missing {FilePatterns.MANIFEST} in local image: {image_dir}")
    return LocalImageManifest.model_validate_json(manifest_path.read_text())


class ImageResolver:
    """Resolves an image name to concrete artifacts.

    Saves are always directories. Tar files are not supported — users must
    extract them before use.
    """

    # =================================================================
    # Public: image resolution
    # =================================================================

    def resolve(self, image: str, *, arch: str | None = None) -> ResolvedImage:
        """Resolve an image reference to concrete paths.

        Args:
            image: Image name (``"ubuntu"``), ``docker://...`` OCI reference,
                local image name, save name, or filesystem path.
            arch: Force a specific image architecture (e.g. ``"amd64"``).
                  When set, the sandbox will use TCG emulation if the host
                  architecture differs.
        """
        # 0. Direct OCI registry reference (docker://...) — pulled & converted
        #    without Docker into ~/.quicksand/cache/oci/images/<digest>/.
        if image.startswith("docker://"):
            from .oci import pull_oci_image

            logger.info("Resolving OCI image without Docker: %s", image)
            cached_dir = pull_oci_image(image, arch=arch)
            return self._resolve_local_image(cached_dir, arch=arch)

        # 1. Explicit filesystem path (save or local image) always takes
        #    priority over named stores, and path-like arguments never fall
        #    through to named save/image/package lookups.
        explicit = Path(image)
        if explicit.is_file() and explicit.name.endswith((".tar.gz", ".tar")):
            raise RuntimeError(
                f"Tar save files are no longer supported: {explicit}\n"
                f"Extract the archive first: tar xzf {explicit}"
            )
        if explicit.is_file() and is_qsi_path(explicit):
            logger.info("Found .qsi image archive: %s", explicit)
            unpacked_dir = unpack_qsi(explicit)
            resolved = self._resolve_local_image(unpacked_dir, arch=arch)
            return dataclasses.replace(resolved, local_dir=explicit.resolve())
        if explicit.is_dir():
            if (explicit / FilePatterns.MANIFEST).exists() and (
                explicit / FilePatterns.OVERLAYS_DIR
            ).is_dir():
                logger.info("Found save directory: %s", explicit)
                return self._resolve_save(explicit)
            if is_local_image_dir(explicit):
                logger.info("Found local image directory: %s", explicit)
                return self._resolve_local_image(explicit, arch=arch)

        if not _is_explicit_path(image):
            # 2-3. Named saves: workspace store, global store
            save_dir = self._find_save_dir(image)
            if save_dir is not None:
                return self._resolve_save(save_dir)

            # 4-5. Named local images: workspace store, global store
            image_dir = self._find_local_image_dir(image)
            if image_dir is not None:
                try:
                    cwd_root = local_images_root(Path.cwd()).resolve()
                    if image_dir.parent.resolve() == cwd_root:
                        ep_names = {ep.name for ep in entry_points(group="quicksand.images")}
                        if image in ep_names or (
                            not image.startswith("quicksand-") and f"quicksand-{image}" in ep_names
                        ):
                            logger.warning(
                                "Workspace local image %s shadows installed package image %r.",
                                image_dir,
                                image,
                            )
                except Exception:
                    pass
                return self._resolve_local_image(image_dir, arch=arch)

            # 6. Entry points (quicksand.images)
            result = self._resolve_package_by_name(image, arch=arch)
            if result is None and not image.startswith("quicksand-"):
                result = self._resolve_package_by_name(f"quicksand-{image}", arch=arch)
            if result is not None:
                # Tag with guest_arch when cross-building
                if arch is not None:
                    host_arch = _detect_architecture()
                    image_arch = Architecture.from_str(arch).image_arch
                    if image_arch != host_arch.image_arch:
                        result = dataclasses.replace(result, guest_arch=image_arch)
                return result

        # 7. Fail
        raise RuntimeError(
            f"Image not found: '{image}'\n"
            f"Not a save, a local image, or an installed image package.\n"
            f"Install a packaged image with:  quicksand install {image}\n"
            f"Or build one from a Docker image or Dockerfile with:\n"
            f"  quicksand dev build-image <docker-tag-or-Dockerfile> --name {image}"
        )

    # =================================================================
    # Public: save validation
    # =================================================================

    def validate_save(self, path: Path) -> SaveManifest:
        """Validate save structure: manifest version and overlays directory.

        Args:
            path: Path to the save directory.

        Returns:
            The parsed SaveManifest.

        Raises:
            ValueError: If save is invalid.
        """
        if not path.is_dir():
            raise ValueError(f"Save path is not a directory: {path}")

        manifest = _load_manifest(path)

        if manifest.version > SAVE_VERSION:
            raise ValueError(
                f"Save version {manifest.version} is newer than supported version {SAVE_VERSION}"
            )

        overlays_dir = path / FilePatterns.OVERLAYS_DIR
        if not overlays_dir.is_dir():
            raise ValueError(f"Missing {FilePatterns.OVERLAYS_DIR}/ directory in save: {path}")

        overlays = _sorted_save_overlays(overlays_dir)
        if not overlays:
            raise ValueError(f"No overlay files found in {overlays_dir}")

        return manifest

    # =================================================================
    # Internal: save resolution
    # =================================================================

    def _resolve_save(self, save_dir: Path) -> ResolvedImage:
        """Load a save directory and resolve its base image."""
        manifest = _load_manifest(save_dir)

        if manifest.version > SAVE_VERSION:
            raise ValueError(
                f"Save version {manifest.version} is newer than supported version {SAVE_VERSION}"
            )

        # Read overlays from the directory in numeric layer order.
        overlays_dir = save_dir / FilePatterns.OVERLAYS_DIR
        if not overlays_dir.is_dir():
            raise ValueError(f"Missing {FilePatterns.OVERLAYS_DIR}/ directory in save: {save_dir}")
        overlays = _sorted_save_overlays(overlays_dir)
        if not overlays:
            raise ValueError(f"No overlay files found in {overlays_dir}")

        # Cross-arch detection
        host_arch = _detect_architecture()
        save_arch = manifest.arch
        image_arch: str | None = None

        if save_arch is not None and Architecture.from_str(save_arch) != host_arch:
            image_arch = Architecture.from_str(save_arch).image_arch
            logger.warning(
                "Save was created on %s but host is %s. "
                "Running in TCG (software emulation) — performance will be degraded.",
                save_arch,
                host_arch,
            )

        # Resolve the parent image according to its recorded source. Legacy
        # saves (no base_source and no base_sha256) predate local images and
        # must resolve only via installed packages so a same-named local image
        # cannot silently shadow the packaged backing disk.
        parent_name = manifest.config.image
        parent_resolved, verified_stats, verified_digests, mismatch = self._resolve_save_parent(
            manifest, arch=image_arch, save_dir=save_dir
        )

        if parent_resolved is None:
            arch_msg = f" for {image_arch}" if image_arch else ""
            install_hint = (
                f"Install the {image_arch} wheel for '{parent_name}' "
                f"(or run on a {image_arch} host)"
                if image_arch
                else f"Install it with: quicksand install {parent_name}"
            )
            raise RuntimeError(
                f"Base image '{parent_name}'{arch_msg} not installed.\n"
                f"{install_hint}\n"
                f"Or rebuild it with: quicksand dev build-image <source> --name {parent_name}"
            )

        if mismatch is not None:
            raise RuntimeError(mismatch)

        if (
            manifest.base_sha256 is None
            and not manifest.base_layer_sha256s
            and manifest.base_source != "local"
            and parent_resolved.pristine
        ):
            raise RuntimeError(
                f"Save was created with an older pre-digest '{parent_name}' image package "
                f"and cannot be safely attached to the new pristine '{parent_name}' disk "
                f"({parent_resolved.chain[0]}).\n"
                "Restore this save using the original package versions that created it."
            )

        # Merge: parent's full chain + this save's overlays
        full_chain = list(parent_resolved.chain) + overlays

        logger.info(
            "Loaded save: parent=%s, own_overlays=%d, total_chain=%d",
            parent_name,
            len(overlays),
            len(full_chain),
        )

        return ResolvedImage(
            name=parent_name,
            chain=full_chain,
            kernel=parent_resolved.kernel,
            initrd=parent_resolved.initrd,
            guest_arch=image_arch or parent_resolved.guest_arch,
            pristine=parent_resolved.pristine,
            config=parent_resolved.config,
            source=parent_resolved.source,
            local_dir=parent_resolved.local_dir,
            base_chain_len=len(parent_resolved.chain),
            verified_base_stats=verified_stats or None,
            verified_base_digests=verified_digests or None,
        )

    def _resolve_save_parent(
        self, manifest: SaveManifest, *, arch: str | None, save_dir: Path | None = None
    ) -> tuple[
        ResolvedImage | None,
        dict[Path, tuple[int, int, int, int]],
        list[str],
        str | None,
    ]:
        """Resolve a save's parent base image honoring ``base_source`` and ``base_path``.

        Evaluates candidates lazily in priority order (workspace local store,
        global local store, explicit ``base_path``, then package when allowed),
        hashing each candidate at most once and returning immediately on the
        first candidate whose digests match.
        """
        parent_name = manifest.config.image

        # Legacy saves (no base_source and no base_sha256) and explicit
        # package saves must only resolve via installed entry points.
        if manifest.base_source == "package" or (
            manifest.base_source is None and manifest.base_sha256 is None
        ):
            try:
                cand = self._resolve_package_by_name(parent_name, arch=arch)
            except FileNotFoundError as exc:
                logger.warning("Failed to resolve package parent %r: %s", parent_name, exc)
                return None, {}, [], None
            if cand is None:
                return None, {}, [], None
            err, stats, digests = _verify_manifest_digests_with_stats(cand, manifest)
            return cand, stats, digests, err

        has_digest = manifest.base_layer_sha256s is not None or manifest.base_sha256 is not None
        first_mismatch: tuple[ResolvedImage, str] | None = None
        first_error: Exception | None = None

        def _try_candidate(
            loader,
        ) -> tuple[ResolvedImage, dict[Path, tuple[int, int, int, int]], list[str]] | None:
            nonlocal first_mismatch, first_error
            try:
                cand = loader()
            except (RuntimeError, ValueError, OSError) as e:
                if first_error is None:
                    first_error = e
                return None
            if cand is None:
                return None
            if not has_digest:
                return cand, {}, []
            err, stats, digests = _verify_manifest_digests_with_stats(cand, manifest)
            if err is None:
                return cand, stats, digests
            if first_mismatch is None:
                first_mismatch = (cand, err)
            return None

        tried_dirs: set[Path] = set()
        for store_root in local_image_search_dirs():
            local_dir = store_root / parent_name
            if not is_local_image_dir(local_dir):
                continue
            try:
                resolved_local = local_dir.resolve()
            except OSError:
                resolved_local = local_dir
            if resolved_local in tried_dirs:
                continue
            tried_dirs.add(resolved_local)
            matched = _try_candidate(lambda d=local_dir: self._resolve_local_image(d, arch=arch))
            if matched is not None:
                return matched[0], matched[1], matched[2], None

        if manifest.base_path:
            explicit_path = Path(manifest.base_path)
            try:
                resolved_explicit = explicit_path.resolve()
            except OSError:
                resolved_explicit = explicit_path
            if resolved_explicit not in tried_dirs:
                if is_qsi_path(explicit_path) and explicit_path.is_file():
                    matched = _try_candidate(
                        lambda p=explicit_path: dataclasses.replace(
                            self._resolve_local_image(unpack_qsi(p), arch=arch),
                            local_dir=p.resolve(),
                        )
                    )
                    if matched is not None:
                        return matched[0], matched[1], matched[2], None
                elif is_local_image_dir(explicit_path):
                    matched = _try_candidate(
                        lambda d=explicit_path: self._resolve_local_image(d, arch=arch)
                    )
                    if matched is not None:
                        return matched[0], matched[1], matched[2], None

            # Portable fallback: if the save and its .qsi archive were moved together,
            # look for <base_path.name> alongside the save directory (handling Windows
            # backslash paths if the save was created on Windows and restored on POSIX).
            if is_qsi_path(manifest.base_path) and save_dir is not None:
                archive_name = (
                    PureWindowsPath(manifest.base_path).name
                    if "\\" in manifest.base_path
                    else explicit_path.name
                )
                sibling_qsi = save_dir.parent / archive_name
                try:
                    resolved_sibling = sibling_qsi.resolve()
                except OSError:
                    resolved_sibling = sibling_qsi
                if resolved_sibling not in tried_dirs and sibling_qsi.is_file():
                    matched = _try_candidate(
                        lambda p=sibling_qsi: dataclasses.replace(
                            self._resolve_local_image(unpack_qsi(p), arch=arch),
                            local_dir=p.resolve(),
                        )
                    )
                    if matched is not None:
                        return matched[0], matched[1], matched[2], None

        if is_qsi_path(parent_name) and Path(parent_name).is_file():
            qsi_file = Path(parent_name)
            matched = _try_candidate(
                lambda p=qsi_file: dataclasses.replace(
                    self._resolve_local_image(unpack_qsi(p), arch=arch),
                    local_dir=p.resolve(),
                )
            )
            if matched is not None:
                return matched[0], matched[1], matched[2], None

        if manifest.base_source is None:
            matched = _try_candidate(lambda: self._resolve_package_by_name(parent_name, arch=arch))
            if matched is not None:
                return matched[0], matched[1], matched[2], None

        if first_mismatch is not None:
            return first_mismatch[0], {}, [], first_mismatch[1]
        if first_error is not None:
            raise first_error
        return None, {}, [], None

    # =================================================================
    # Internal: local image resolution
    # =================================================================

    @staticmethod
    def _find_local_image_dir(image: str) -> Path | None:
        """Check the explicit path, then the workspace and global image stores."""
        explicit = Path(image)
        if is_local_image_dir(explicit):
            logger.info("Found local image directory: %s", explicit)
            return explicit
        if _is_explicit_path(image):
            return None
        found = find_local_image_dir(image)
        if found is not None:
            logger.info("Found local image: %s", found)
        return found

    @staticmethod
    def _resolve_local_image(image_dir: Path, *, arch: str | None = None) -> ResolvedImage:
        """Resolve a local image directory to its qcow2, kernel, and initrd."""
        # Pin the concrete generation directory BEFORE reading its manifest or
        # artifacts so a concurrent rebuild cannot mix one generation's manifest
        # with another generation's qcow2. If the pinned generation vanishes
        # mid-read because a rebuild replaced the symlink, retry against the new
        # target.
        public_dir = image_dir.parent.resolve() / image_dir.name
        manifest: LocalImageManifest | None = None
        concrete_dir: Path | None = None
        qcow2: Path | None = None
        for _ in range(3):
            is_link = image_dir.is_symlink()
            concrete_dir = image_dir.resolve() if is_link else image_dir
            try:
                manifest = load_local_image_manifest(concrete_dir)
                qcow2 = concrete_dir / FilePatterns.LOCAL_IMAGE_QCOW2
                if not qcow2.is_file():
                    raise FileNotFoundError(f"Local image is missing its disk: {qcow2}")
                _validate_standalone_qcow2(qcow2)
                break
            except (FileNotFoundError, ValueError):
                if is_link and image_dir.is_symlink() and image_dir.resolve() != concrete_dir:
                    continue
                raise
        else:
            raise RuntimeError(f"Local image '{image_dir}' kept changing during resolution")
        assert manifest is not None and concrete_dir is not None and qcow2 is not None

        if manifest.version > LOCAL_IMAGE_VERSION:
            raise ValueError(
                f"Local image version {manifest.version} is newer than supported "
                f"version {LOCAL_IMAGE_VERSION}"
            )

        # A local image has exactly one architecture, so a requested arch that
        # differs from it cannot be honored.
        host_arch = _detect_architecture()
        image_arch = manifest.arch
        if arch is not None and image_arch is not None:
            requested = Architecture.from_str(arch).image_arch
            if requested != image_arch:
                raise RuntimeError(
                    f"Local image '{manifest.name}' is {image_arch}, but {requested} was "
                    f"requested.\nRebuild it for that architecture with:\n"
                    f"  quicksand dev build-image {manifest.source} --name {manifest.name} "
                    f"--platform linux/{requested} --rebuild"
                )

        guest_arch: str | None = None
        if image_arch is not None and image_arch != host_arch.image_arch:
            guest_arch = image_arch
            logger.warning(
                "Local image '%s' is %s but host is %s. "
                "Running in TCG (software emulation) — performance will be degraded.",
                manifest.name,
                image_arch,
                host_arch,
            )

        pristine = manifest.kernel == QUICKSAND_KERNEL
        if pristine:
            kernel, initrd = _quicksand_kernel_artifacts(
                manifest, image_arch or host_arch.image_arch
            )
        elif manifest.kernel is not None:
            raise ValueError(
                f"Local image '{manifest.name}' names an unknown kernel provider "
                f"{manifest.kernel!r}; only {QUICKSAND_KERNEL!r} is supported."
            )
        else:
            kernel = qcow2.with_suffix(FilePatterns.KERNEL_SUFFIX)
            initrd_path = qcow2.with_suffix(FilePatterns.INITRD_SUFFIX)
            if not kernel.exists():
                raise ValueError(f"Local image is missing its kernel: {kernel}")
            initrd = initrd_path if initrd_path.exists() else None

        logger.info(
            "Resolved local image: %s (%s%s)",
            manifest.name,
            image_dir,
            ", quicksand-kernel" if pristine else "",
        )
        return ResolvedImage(
            name=manifest.name,
            chain=[qcow2],
            kernel=kernel,
            initrd=initrd,
            guest_arch=guest_arch,
            pristine=pristine,
            config=manifest.config,
            source="local",
            local_dir=public_dir,
        )

    # =================================================================
    # Internal: base image resolution
    # =================================================================

    @classmethod
    def _resolve_package_by_name(
        cls, name: str, *, arch: str | None = None
    ) -> ResolvedImage | None:
        """Look up a packaged base image by entry-point name."""
        last_error: RuntimeError | FileNotFoundError | ValueError | None = None
        for ep in entry_points(group="quicksand.images"):
            if ep.name != name:
                continue
            try:
                provider = ep.load()
                result = provider.resolve(arch=arch)
                if result.name != name or result.source != "package":
                    result = dataclasses.replace(result, name=name, source="package")
                logger.info("Resolved base image via entry point: %s", name)
                return result
            except (RuntimeError, FileNotFoundError, ValueError) as exc:
                # Preserve actionable resolution errors (e.g. missing quicksand-kernel,
                # cross-arch wheel mismatch, or ambiguous packaged disks) rather than
                # hiding them behind a generic "Image not found" error.
                last_error = exc
                logger.debug("Entry point %s raised %s: %s", ep.name, type(exc).__name__, exc)
                continue
            except Exception:
                logger.debug("Failed to load entry point %s", ep.name, exc_info=True)
                continue
        if last_error is not None:
            raise last_error
        return None

    @classmethod
    def _resolve_base_by_name(cls, name: str, *, arch: str | None = None) -> ResolvedImage | None:
        """Look up a base image by name: local image store first, then entry points."""
        image_dir = find_local_image_dir(name)
        if image_dir is not None:
            return cls._resolve_local_image(image_dir, arch=arch)
        return cls._resolve_package_by_name(name, arch=arch)

    # =================================================================
    # Internal: utilities
    # =================================================================

    @staticmethod
    def _find_save_dir(image: str) -> Path | None:
        """Check filesystem locations for a save matching the image name.

        Checks in order: explicit path, local saves, global saves. A save
        directory holds a manifest and an ``overlays/`` subdirectory, which
        distinguishes it from a local image directory.
        Tar files are not supported — raises an error if encountered.
        """
        candidates = [
            Path(image),  # 1. Explicit path
            Path.cwd() / ".quicksand" / FilePatterns.SAVES_DIR / image,  # 2. Local save
            Path.home() / ".quicksand" / FilePatterns.SAVES_DIR / image,  # 3. Global save
        ]
        for candidate in candidates:
            if candidate.is_file():
                if candidate.name.endswith((".tar.gz", ".tar")):
                    raise RuntimeError(
                        f"Tar save files are no longer supported: {candidate}\n"
                        f"Extract the archive first: tar xzf {candidate}"
                    )
                # Not a tar — skip (not a save directory)
                continue
            if (
                candidate.is_dir()
                and (candidate / FilePatterns.MANIFEST).exists()
                and (candidate / FilePatterns.OVERLAYS_DIR).is_dir()
            ):
                logger.info("Found save directory: %s", candidate)
                return candidate
        return None


def _load_manifest(save_dir: Path) -> SaveManifest:
    """Load and parse manifest.json from a save directory."""
    manifest_path = save_dir / FilePatterns.MANIFEST
    if not manifest_path.exists():
        raise ValueError(f"Missing {FilePatterns.MANIFEST} in save: {save_dir}")
    return SaveManifest.model_validate_json(manifest_path.read_text())
