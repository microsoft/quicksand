"""Image resolution — unified lookup for OCI refs, PyPI packages, local images, and saves.

Resolution order for string image references:

0. Explicit scheme:
   - ``docker://...`` or ``oci://...`` — pull directly from an OCI registry via
     :mod:`quicksand_core.qemu.oci` into ``~/.quicksand/cache/oci/``
   - ``pypi://<package>[==<version>]`` — use the installed ``quicksand.images``
     entry point when matching, otherwise download and cache the wheel via
     :mod:`quicksand_core.qemu.pypi` into ``~/.quicksand/cache/pypi/``
1. Explicit filesystem path (file or directory on disk) — load as save or local image
2. ``$CWD/.quicksand/sandboxes/{name}/`` — local save
3. ``~/.quicksand/sandboxes/{name}/`` — global save
4. ``$CWD/.quicksand/images/{name}/`` — local image (built from Docker)
5. ``~/.quicksand/images/{name}/`` — global image (built from Docker)
6. Schemeless OCI registry fallback (e.g. ``python:3.12-slim``,
   ``ghcr.io/org/app:v1``, or bare ``alpine`` -> Docker Hub ``library/alpine:latest``)
7. Error
"""

from __future__ import annotations

import dataclasses
import hashlib
import logging
import struct
import threading
from importlib.metadata import EntryPoint, entry_points
from pathlib import Path

from .._types import FilePatterns, ImageConfig, LocalImageManifest, ResolvedImage, SaveManifest
from ..host.arch import Architecture, _detect_architecture

logger = logging.getLogger("quicksand.image")

# Current save file format version (v8 replaces config.network_mode with
# config.network so older 0.16.x readers reject v8 saves instead of silently
# ignoring unknown network policies; v7 saves migrate on load).
SAVE_VERSION = 8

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
            f"which is not installed.\nInstall it with:  pip install quicksand-kernel"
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


def _find_packaged_qcow2(images_dir: Path, arch: str) -> Path | None:
    """Locate ``images/<arch>/image.qcow2`` inside a package's ``images/`` dir."""
    canonical = images_dir / arch / FilePatterns.LOCAL_IMAGE_QCOW2
    return canonical if canonical.is_file() else None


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
        header = f.read(_QCOW2_HEADER_PREFIX_SIZE)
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
    arch: str,
    image_path: Path,
    require_manifest: bool = False,
    package_name: str | None = None,
    verified_stats_out: dict[Path, tuple[int, int, int, int]] | None = None,
) -> ImageConfig:
    """Load OCI image config from ``images/<arch>/manifest.json``."""
    import json
    import time

    manifest_path = image_path.parent / FilePatterns.MANIFEST

    for attempt in range(2):
        if not manifest_path.is_file():
            if require_manifest:
                pkg_hint = f" '{package_name}'" if package_name else ""
                install_hint = (
                    f" (e.g. `pip install --force-reinstall {package_name}`)"
                    if package_name
                    else ""
                )
                raise RuntimeError(
                    f"Packaged image {image_path} is missing its manifest.json. "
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

        if isinstance(data, dict):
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
        if require_manifest and not has_sha:
            raise RuntimeError(
                f"Packaged image manifest {manifest_path} is missing required image_sha256 "
                "digest. Rebuild or reinstall the image package."
            )

        if isinstance(data, dict) and has_sha:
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


class PackagedImageProvider:
    """Reusable ``ImageProvider`` for packages bundling ``images/<arch>/image.qcow2``."""

    def __init__(
        self,
        name: str,
        package_name: str,
        images_dir: Path,
        *,
        require_manifest: bool = True,
    ) -> None:
        self.name = name
        self.package_name = package_name
        self.images_dir = images_dir
        self.require_manifest = require_manifest

    def resolve(self, arch: str | None = None) -> ResolvedImage:
        """Resolve the bundled image for *arch* (defaults to host arch)."""
        return resolve_packaged_image(
            self.name,
            self.package_name,
            self.images_dir,
            arch=arch,
            require_manifest=self.require_manifest,
        )


def resolve_packaged_image(
    name: str,
    package_name: str,
    images_dir: Path,
    *,
    arch: str | None = None,
    require_manifest: bool = False,
) -> ResolvedImage:
    """Resolve a packaged rootfs image at ``images/<arch>/image.qcow2``.

    Args:
        name: Logical image name (e.g. ``"alpine"``, ``"ubuntu"``).
        package_name: Distribution package name shown in error messages.
        images_dir: Path to the package's ``images/`` directory.
        arch: Target image architecture (``"amd64"`` or ``"arm64"``). Defaults to host.
        require_manifest: Require ``images/<arch>/manifest.json`` with ``image_sha256``
            and ``config``.
    """
    from .platform import get_platform_config

    host_config = get_platform_config()
    host_arch = "arm64" if host_config.arch.arch_type == Architecture.ARM64 else "amd64"
    resolved_arch = host_arch if arch is None else Architecture.from_str(arch).image_arch

    image_path = _find_packaged_qcow2(images_dir, resolved_arch)

    def _list_available() -> list[Path]:
        if not images_dir.exists():
            return []
        found = [
            p
            for p in images_dir.glob("*/*.qcow2")
            if not p.name.startswith(".") and not p.parent.name.startswith(".")
        ]
        return sorted(found)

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
                    f"Reinstall with:  pip install --force-reinstall {package_name}"
                )
            if resolved_arch != host_arch:
                raise FileNotFoundError(
                    f"Image '{name}' for {resolved_arch} not found. Available: {available_str}\n"
                    f"Installed '{package_name}' only bundles the host architecture ({host_arch}). "
                    f"Pull the {resolved_arch} wheel with:  "
                    f"quicksand pull pypi://{package_name} --arch {resolved_arch}"
                )
            raise FileNotFoundError(
                f"Image '{name}' for {resolved_arch} not found. Available: {available_str}\n"
                f"Reinstall with:  pip install --force-reinstall {package_name}"
            )
        raise FileNotFoundError(
            f"No bundled images found for '{name}'. Reinstall with:\n"
            f"  pip install --force-reinstall {package_name}"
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
    """Return a ``sha256:<hex>`` digest of standalone base disk *path*."""
    with open(path, "rb") as fh:
        return f"sha256:{hashlib.file_digest(fh, 'sha256').hexdigest()}"


def _sha256_file(path: Path) -> str:
    """Return ``sha256:<hex>`` digest of *path* for backing-disk verification."""
    return _sha256_disk(path)


def _verify_manifest_digests_with_stats(
    candidate: ResolvedImage, manifest: SaveManifest
) -> tuple[str | None, dict[Path, tuple[int, int, int, int]]]:
    """Verify the base backing disk recorded in *manifest*.

    Returns ``(error_message_or_none, stats_by_layer)``. Also checks that the
    base disk's stat identity did not change while hashing it.
    """
    parent_name = manifest.config.image
    if manifest.base_sha256 is None:
        return None, {}

    layer = candidate.chain[0]
    try:
        before = _stat_identity(layer)
        actual_sha256 = _sha256_disk(layer)
        after = _stat_identity(layer)
    except OSError as e:
        return f"Base image disk {layer} could not be read: {e}", {}
    if before != after:
        return (
            f"Base image disk {layer} changed while verifying its digest; "
            "refusing to attach the save overlay to a modified disk."
        ), {}
    if actual_sha256 != manifest.base_sha256:
        return (
            f"Base image '{parent_name}' ({layer}) does not match "
            f"the base disk this save was created from.\n"
            f"Expected {manifest.base_sha256}, found {actual_sha256}.\n"
            f"The base image was rebuilt, updated, or shadowed by another image with "
            f"the same name; refusing to attach the save overlay to a different disk."
        ), {}
    return None, {layer: before}


_QCOW2_MAGIC = b"QFI\xfb"
_QCOW2_HEADER_PREFIX_SIZE = 80  # Through incompatible_features in qcow2 v3.


def _qcow2_has_external_data_file(header: bytes) -> bool:
    if len(header) < _QCOW2_HEADER_PREFIX_SIZE or header[:4] != _QCOW2_MAGIC:
        return False
    version = struct.unpack_from(">I", header, 4)[0]
    if version < 3:
        return False
    incompat_features = struct.unpack_from(">Q", header, 72)[0]
    return bool(incompat_features & (1 << 2))


def _validate_standalone_qcow2_header(header: bytes, qcow2: Path) -> None:
    """Validate an already-read qcow2 header has no external backing/data file."""
    if len(header) < 72 or header[:4] != _QCOW2_MAGIC:
        return
    backing_offset, backing_size = struct.unpack(">QI", header[8:20])
    if backing_offset != 0 or backing_size != 0:
        raise ValueError(
            f"Local image disk {qcow2} must be standalone: qcow2 backing_file "
            "headers are not permitted in local images."
        )
    if _qcow2_has_external_data_file(header):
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
        header = fh.read(_QCOW2_HEADER_PREFIX_SIZE)
    _validate_standalone_qcow2_header(header, qcow2)


def _validate_save_overlay_headers(overlays: list[Path]) -> None:
    """Check each overlay's qcow2 features while allowing backing paths for rebase."""
    for overlay in overlays:
        if not overlay.is_file():
            raise ValueError(f"Save overlay {overlay} must be a regular file.")
        with overlay.open("rb") as fh:
            header = fh.read(_QCOW2_HEADER_PREFIX_SIZE)
        if _qcow2_has_external_data_file(header):
            raise ValueError(f"Save overlay {overlay} uses an external qcow2 data_file.")


def _sorted_save_overlays(overlays_dir: Path) -> list[Path]:
    """Validate save overlays and return them in numeric layer order."""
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
    overlays = [path for _, path in entries]
    _validate_save_overlay_headers(overlays)
    return overlays


def _verify_manifest_digests(candidate: ResolvedImage, manifest: SaveManifest) -> str | None:
    """Verify the base backing disk recorded in *manifest*."""
    err, _ = _verify_manifest_digests_with_stats(candidate, manifest)
    return err


def _is_filesystem_path(image: str) -> bool:
    """True when *image* is unambiguously a local filesystem path (never an OCI ref)."""
    if not image:
        return False
    if image in (".", ".."):
        return True
    if image.startswith(("./", "../", "/", "~", ".\\", "..\\", "\\")):
        return True
    if "\\" in image:
        return True
    if len(image) >= 3 and image[0].isalpha() and image[1] == ":" and image[2] in ("/", "\\"):
        return True
    return Path(image).is_absolute()


def _is_bare_store_name(image: str) -> bool:
    """True when *image* can match a single-segment save, local image, or entry point."""
    return (
        bool(image)
        and not _is_filesystem_path(image)
        and "/" not in image
        and ":" not in image
        and "@" not in image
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

    def resolve(
        self,
        image: str,
        *,
        arch: str | None = None,
        cancel_event: threading.Event | None = None,
    ) -> ResolvedImage:
        """Resolve an image reference to concrete paths.

        Args:
            image: OCI reference (``"python:3.12-slim"``, ``"ghcr.io/org/app:v1"``,
                ``"alpine"``, ``"docker://..."``, ``"oci://..."``), PyPI image
                package (``"pypi://quicksand-alpine"``), local image name,
                save name, or filesystem path.
            arch: Force a specific image architecture (e.g. ``"amd64"``).
                  When set, the sandbox will use TCG emulation if the host
                  architecture differs.
            cancel_event: Optional event checked during remote pulls so callers
                (e.g. ``Sandbox.start()``) can abort cold downloads promptly.
        """
        from .oci import OciImageNotFoundError, is_oci_ref, parse_oci_ref, pull_oci_image
        from .pypi import is_pypi_ref, parse_pypi_ref, pull_pypi_image

        # 0a. Explicit OCI scheme (docker:// or oci://) — always pulls from the
        #     registry, bypassing local saves, local images, and packages.
        if is_oci_ref(image):
            logger.info("Resolving OCI image without Docker: %s", image)
            cached_dir = (
                pull_oci_image(image, arch=arch, cancel_event=cancel_event)
                if cancel_event is not None
                else pull_oci_image(image, arch=arch)
            )
            return self._resolve_local_image(cached_dir, arch=arch)

        # 0b. Explicit PyPI scheme (pypi://[<index>/]<pkg>[==<ver>]) — uses the
        #     installed package when matching a default-index ref, otherwise
        #     downloads and caches the wheel without mutating the active Python
        #     environment.
        if is_pypi_ref(image):
            parsed_pypi = parse_pypi_ref(image)
            installed = (
                self._resolve_installed_pypi_package(
                    parsed_pypi.package, version=parsed_pypi.version, arch=arch
                )
                if parsed_pypi.index_url is None
                else None
            )
            if installed is not None:
                if arch is not None:
                    host_arch = _detect_architecture()
                    image_arch = Architecture.from_str(arch).image_arch
                    if image_arch != host_arch.image_arch:
                        installed = dataclasses.replace(installed, guest_arch=image_arch)
                return installed
            logger.info("Resolving PyPI image wheel: %s", image)
            cached_dir = (
                pull_pypi_image(image, arch=arch, cancel_event=cancel_event)
                if cancel_event is not None
                else pull_pypi_image(image, arch=arch)
            )
            resolved_cached = self._resolve_local_image(cached_dir, arch=arch)
            cached_ver = parsed_pypi.version
            if cached_ver is None:
                prefix = f"{parsed_pypi.package}-"
                if resolved_cached.name.startswith(prefix) and len(resolved_cached.name) > len(
                    prefix
                ):
                    cached_ver = resolved_cached.name[len(prefix) :]
                elif cached_dir.parent.parent.name == parsed_pypi.package:
                    cached_ver = cached_dir.parent.name
            canonical_ref = (
                dataclasses.replace(parsed_pypi, version=cached_ver) if cached_ver else parsed_pypi
            )
            return dataclasses.replace(
                resolved_cached,
                name=canonical_ref.canonical,
                source="package",
                local_dir=None,
            )

        # 1. Explicit filesystem path (save or local image) always takes
        #    priority over named stores, and unambiguous filesystem paths never
        #    fall through to named stores or OCI registries.
        explicit = Path(image)
        if explicit.is_file() and explicit.name.endswith((".tar.gz", ".tar")):
            raise RuntimeError(
                f"Tar save files are no longer supported: {explicit}\n"
                f"Extract the archive first: tar xzf {explicit}"
            )
        if explicit.is_dir():
            if (explicit / FilePatterns.MANIFEST).exists() and (
                explicit / FilePatterns.OVERLAYS_DIR
            ).is_dir():
                logger.info("Found save directory: %s", explicit)
                return self._resolve_save(explicit)
            if is_local_image_dir(explicit):
                logger.info("Found local image directory: %s", explicit)
                return self._resolve_local_image(explicit, arch=arch)

        if _is_bare_store_name(image):
            # 2-3. Named saves: workspace store, global store
            save_dir = self._find_save_dir(image)
            if save_dir is not None:
                return self._resolve_save(save_dir)

            # 4-5. Named local images: workspace store, global store
            image_dir = self._find_local_image_dir(image)
            if image_dir is not None:
                return self._resolve_local_image(image_dir, arch=arch)

        # 6. Schemeless OCI fallback (e.g. "python:3.12-slim", "ghcr.io/org/app:v1",
        #    or bare "alpine" -> Docker Hub library/alpine:latest). Explicit
        #    filesystem paths and invalid OCI refs never hit the network.
        if not _is_filesystem_path(image):
            try:
                parsed_oci = parse_oci_ref(image)
            except ValueError:
                parsed_oci = None
            if parsed_oci is not None:
                logger.info("Resolving OCI image without Docker: %s", image)
                try:
                    cached_dir = (
                        pull_oci_image(image, arch=arch, cancel_event=cancel_event)
                        if cancel_event is not None
                        else pull_oci_image(image, arch=arch)
                    )
                except OciImageNotFoundError as exc:
                    auth_hint = (
                        " (HTTP 401; if this is a private registry image, configure credentials "
                        "in ~/.docker/config.json)"
                        if exc.status_code == 401
                        else ""
                    )
                    raise RuntimeError(
                        f"Image not found: '{image}'\n"
                        f"Not a save, a local image, or an OCI registry image "
                        f"({parsed_oci.registry}/{parsed_oci.repository}:"
                        f"{parsed_oci.reference}){auth_hint}.\n"
                        f"For bundled PyPI images, use 'pypi://quicksand-alpine' or "
                        f"AlpineSandbox().\n"
                        f"Or build one from a Dockerfile with:\n"
                        f"  quicksand dev build-image <Dockerfile> --name {image}"
                    ) from exc
                return self._resolve_local_image(cached_dir, arch=arch)

        # 7. Fail
        raise RuntimeError(
            f"Image not found: '{image}'\n"
            f"Not a save or a local image.\n"
            f"Pass an OCI reference (e.g. python:3.12-slim or ghcr.io/org/app:v1),\n"
            f"a PyPI image package (e.g. pypi://quicksand-alpine),\n"
            f"or build one from a Dockerfile with:\n"
            f"  quicksand dev build-image <Dockerfile> --name {image}"
        )

    # =================================================================
    # Public: save validation
    # =================================================================

    def validate_save(self, path: Path) -> SaveManifest:
        """Validate the save manifest version, overlay filenames and qcow2 references.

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
        parent_resolved, verified_stats, mismatch = self._resolve_save_parent(
            manifest, arch=image_arch
        )

        if parent_resolved is None:
            arch_msg = f" for {image_arch}" if image_arch else ""
            if manifest.base_source == "local":
                path_detail = (
                    f" (recorded path: {manifest.base_path})" if manifest.base_path else ""
                )
                raise RuntimeError(
                    f"Base image '{parent_name}'{arch_msg} not found{path_detail}.\n"
                    "Restore the matching local backing disk (or rebuild the identical base "
                    f"image with: quicksand dev build-image <source> --name {parent_name})."
                )
            from .pypi import is_pypi_ref, parse_pypi_ref

            parsed_parent = parse_pypi_ref(parent_name) if is_pypi_ref(parent_name) else None
            install_target = parsed_parent.package if parsed_parent is not None else parent_name
            retired_dists = {
                "alpine-desktop": "quicksand-alpine-desktop",
                "quicksand-alpine-desktop": "quicksand-alpine-desktop",
                "ubuntu-desktop": "quicksand-ubuntu-desktop",
                "quicksand-ubuntu-desktop": "quicksand-ubuntu-desktop",
                "agent": "quicksand-agent",
                "quicksand-agent": "quicksand-agent",
                "cua": "quicksand-cua",
                "quicksand-cua": "quicksand-cua",
            }
            dist_name = retired_dists.get(install_target)
            if parsed_parent is not None:
                pull_cmd = f"quicksand pull {parent_name}"
                if image_arch:
                    pull_cmd += f" --arch {image_arch}"
                install_hint = f"Pull it with: {pull_cmd}"
            elif dist_name is not None:
                install_hint = (
                    f"Pull the original {image_arch} wheel that created this save: "
                    f"quicksand pull pypi://{dist_name}==<version> --arch {image_arch}"
                    if image_arch
                    else f"Pull the original wheel version that created this save: "
                    f"quicksand pull pypi://{dist_name}==<version>"
                )
            else:
                install_hint = (
                    f"Pull the {image_arch} wheel for '{install_target}' "
                    f"(e.g. `quicksand pull pypi://{install_target} --arch {image_arch}`)"
                    if image_arch
                    else f"Install or pull it with: pip install {install_target} "
                    f"(or `quicksand pull pypi://{install_target}`)"
                )
            raise RuntimeError(
                f"Base image '{parent_name}'{arch_msg} not found.\n"
                f"{install_hint}\n"
                f"Or rebuild it with: quicksand dev build-image <source> --name {parent_name}"
            )

        if mismatch is not None:
            raise RuntimeError(mismatch)

        if manifest.base_sha256 is None and manifest.base_source != "local":
            raise RuntimeError(
                f"Save was created with an older pre-digest '{parent_name}' image package "
                f"and cannot be safely attached to '{parent_name}' ({parent_resolved.chain[0]}).\n"
                "Restore this save using the original package versions that created it."
            )

        # Merge: parent's base disk + this save's overlays
        full_chain = [parent_resolved.chain[0], *overlays]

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
            config=parent_resolved.config,
            source=parent_resolved.source,
            local_dir=parent_resolved.local_dir,
            is_save=True,
            verified_base_stats=verified_stats or None,
        )

    def _resolve_save_parent(
        self, manifest: SaveManifest, *, arch: str | None
    ) -> tuple[
        ResolvedImage | None,
        dict[Path, tuple[int, int, int, int]],
        str | None,
    ]:
        """Resolve a save's parent base image honoring ``base_source`` and ``base_path``.

        Evaluates candidates lazily in priority order (workspace local store,
        global local store, explicit ``base_path``, then package when allowed),
        hashing each candidate at most once and returning immediately on the
        first candidate whose digest matches.
        """
        parent_name = manifest.config.image

        # Legacy saves (no base_source and no base_sha256) and explicit
        # package saves resolve via installed entry points, and for pypi://
        # saves also check already-cached PyPI wheels offline.
        if manifest.base_source == "package" or (
            manifest.base_source is None and manifest.base_sha256 is None
        ):
            from .pypi import find_cached_pypi_dirs, is_pypi_ref, parse_pypi_ref

            has_digest = manifest.base_sha256 is not None
            if is_pypi_ref(parent_name):
                parsed_pypi = parse_pypi_ref(parent_name)
                first_pkg_mismatch: tuple[ResolvedImage, str] | None = None
                first_pkg_error: Exception | None = None

                def _check_pkg_cand(
                    cand: ResolvedImage | None,
                ) -> tuple[ResolvedImage, dict[Path, tuple[int, int, int, int]]] | None:
                    nonlocal first_pkg_mismatch
                    if cand is None:
                        return None
                    if not has_digest:
                        return cand, {}
                    err, stats = _verify_manifest_digests_with_stats(cand, manifest)
                    if err is None:
                        return cand, stats
                    if first_pkg_mismatch is None:
                        first_pkg_mismatch = (cand, err)
                    return None

                if parsed_pypi.index_url is None:
                    try:
                        installed = self._resolve_installed_pypi_package(
                            parsed_pypi.package, version=parsed_pypi.version, arch=arch
                        )
                    except FileNotFoundError as exc:
                        logger.warning("Failed to resolve package parent %r: %s", parent_name, exc)
                        installed = None
                    except (ImportError, RuntimeError, ValueError, OSError) as exc:
                        logger.warning(
                            "Installed package parent %r failed validation: %s", parent_name, exc
                        )
                        first_pkg_error = exc
                        installed = None
                    matched_pkg = _check_pkg_cand(installed)
                    if matched_pkg is not None:
                        return matched_pkg[0], matched_pkg[1], None

                for cached_dir in find_cached_pypi_dirs(
                    parsed_pypi.package,
                    version=parsed_pypi.version,
                    arch=arch,
                    index_url=parsed_pypi.index_url,
                ):
                    try:
                        cached_cand = self._resolve_local_image(cached_dir, arch=arch)
                    except (RuntimeError, ValueError, OSError) as exc:
                        logger.debug("Skipping cached PyPI dir %s: %s", cached_dir, exc)
                        continue
                    # Preserve package source + pinned PyPI ref so re-saving
                    # does not bind the save to one machine's cache path.
                    cached_ver = parsed_pypi.version or cached_dir.parent.name
                    cached_ref = (
                        dataclasses.replace(parsed_pypi, version=cached_ver)
                        if cached_ver
                        else parsed_pypi
                    )
                    cached_cand = dataclasses.replace(
                        cached_cand,
                        name=cached_ref.canonical,
                        source="package",
                        local_dir=None,
                    )
                    matched_pkg = _check_pkg_cand(cached_cand)
                    if matched_pkg is not None:
                        return matched_pkg[0], matched_pkg[1], None

                # If pinned version was not found installed or cached, check any
                # installed version of the same default-index package so a digest
                # match succeeds (or an upgraded package surfaces a clear
                # digest-mismatch error).
                if parsed_pypi.index_url is None and parsed_pypi.version is not None and has_digest:
                    try:
                        any_installed = self._resolve_installed_pypi_package(
                            parsed_pypi.package, version=None, arch=arch
                        )
                    except (
                        FileNotFoundError,
                        ImportError,
                        RuntimeError,
                        ValueError,
                        OSError,
                    ) as exc:
                        if first_pkg_error is None and not isinstance(exc, FileNotFoundError):
                            first_pkg_error = exc
                        any_installed = None
                    matched_pkg = _check_pkg_cand(any_installed)
                    if matched_pkg is not None:
                        return matched_pkg[0], matched_pkg[1], None

                if first_pkg_mismatch is not None:
                    return first_pkg_mismatch[0], {}, first_pkg_mismatch[1]
                if first_pkg_error is not None:
                    raise first_pkg_error
                return None, {}, None

            first_legacy_mismatch: tuple[ResolvedImage, str] | None = None
            first_legacy_error: Exception | None = None
            try:
                cand = self._resolve_package_by_name(parent_name, arch=arch)
            except FileNotFoundError as exc:
                logger.warning("Failed to resolve package parent %r: %s", parent_name, exc)
                cand = None
            except (ImportError, RuntimeError, ValueError, OSError) as exc:
                logger.warning(
                    "Installed package parent %r failed validation: %s", parent_name, exc
                )
                first_legacy_error = exc
                cand = None
            if cand is not None:
                err, stats = _verify_manifest_digests_with_stats(cand, manifest)
                if err is None or not has_digest:
                    return cand, stats, err
                first_legacy_mismatch = (cand, err)

            if has_digest:
                from .pypi import _normalize_package_name

                norm_parent = _normalize_package_name(parent_name)
                pkg_candidates = (
                    (norm_parent,)
                    if norm_parent.startswith("quicksand-")
                    else (f"quicksand-{norm_parent}", norm_parent)
                )
                for pkg_name in pkg_candidates:
                    for cached_dir in find_cached_pypi_dirs(pkg_name, version=None, arch=arch):
                        try:
                            cached_cand = self._resolve_local_image(cached_dir, arch=arch)
                        except (RuntimeError, ValueError, OSError) as exc:
                            logger.debug("Skipping cached PyPI dir %s: %s", cached_dir, exc)
                            continue
                        cached_ver = cached_dir.parent.name
                        cached_name = (
                            f"pypi://{pkg_name}=={cached_ver}"
                            if cached_ver
                            else f"pypi://{pkg_name}"
                        )
                        cached_cand = dataclasses.replace(
                            cached_cand,
                            name=cached_name,
                            source="package",
                            local_dir=None,
                        )
                        err, stats = _verify_manifest_digests_with_stats(cached_cand, manifest)
                        if err is None:
                            return cached_cand, stats, None
                        if first_legacy_mismatch is None:
                            first_legacy_mismatch = (cached_cand, err)

            if first_legacy_mismatch is not None:
                return first_legacy_mismatch[0], {}, first_legacy_mismatch[1]
            if first_legacy_error is not None:
                raise first_legacy_error
            return None, {}, None

        has_digest = manifest.base_sha256 is not None
        first_mismatch: tuple[ResolvedImage, str] | None = None
        first_error: Exception | None = None

        def _try_candidate(
            loader,
        ) -> tuple[ResolvedImage, dict[Path, tuple[int, int, int, int]]] | None:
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
                return cand, {}
            err, stats = _verify_manifest_digests_with_stats(cand, manifest)
            if err is None:
                return cand, stats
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
                return matched[0], matched[1], None

        if manifest.base_path:
            explicit_path = Path(manifest.base_path)
            try:
                resolved_explicit = explicit_path.resolve()
            except OSError:
                resolved_explicit = explicit_path
            if resolved_explicit not in tried_dirs and is_local_image_dir(explicit_path):
                matched = _try_candidate(
                    lambda d=explicit_path: self._resolve_local_image(d, arch=arch)
                )
                if matched is not None:
                    return matched[0], matched[1], None

        if manifest.base_source is None:
            matched = _try_candidate(lambda: self._resolve_package_by_name(parent_name, arch=arch))
            if matched is not None:
                return matched[0], matched[1], None

        if first_mismatch is not None:
            return first_mismatch[0], {}, first_mismatch[1]
        if first_error is not None:
            raise first_error
        return None, {}, None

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
        if not _is_bare_store_name(image):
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

        if manifest.kernel != QUICKSAND_KERNEL:
            raise ValueError(
                f"Local image '{manifest.name}' requires kernel {QUICKSAND_KERNEL!r}, "
                f"got {manifest.kernel!r}. Rebuild it with 'quicksand dev build-image'."
            )
        kernel, initrd = _quicksand_kernel_artifacts(manifest, image_arch or host_arch.image_arch)

        logger.info("Resolved local image: %s (%s)", manifest.name, image_dir)
        return ResolvedImage(
            name=manifest.name,
            chain=[qcow2],
            kernel=kernel,
            initrd=initrd,
            guest_arch=guest_arch,
            config=manifest.config,
            source="local",
            local_dir=public_dir,
        )

    # =================================================================
    # Internal: base image resolution
    # =================================================================

    @staticmethod
    def _entry_point_dist_attr(ep: EntryPoint, attr: str) -> str | None:
        """Safely read a string metadata attribute from an entry point's distribution."""
        dist = getattr(ep, "dist", None)
        if dist is None:
            return None
        try:
            value = getattr(dist, attr, None)
        except (KeyError, FileNotFoundError):
            return None
        return value if isinstance(value, str) else None

    @classmethod
    def _matching_package_entry_points(
        cls, name: str, *, match_dist: bool = True, raise_on_ambiguous: bool = True
    ) -> list[EntryPoint]:
        """Return matching ``quicksand.images`` entry points by entry-point or dist name."""
        from .pypi import _normalize_package_name

        all_eps = list(entry_points(group="quicksand.images"))
        candidates = [ep for ep in all_eps if ep.name == name]
        if not candidates and match_dist:
            normalized = _normalize_package_name(name)
            dist_matches = [
                ep
                for ep in all_eps
                if (dist_name := cls._entry_point_dist_attr(ep, "name")) is not None
                and _normalize_package_name(dist_name) == normalized
            ]
            if len(dist_matches) == 1:
                candidates = dist_matches
            elif len(dist_matches) > 1:
                if raise_on_ambiguous:
                    ep_names = ", ".join(sorted(ep.name for ep in dist_matches))
                    raise RuntimeError(
                        f"Ambiguous installed package '{name}': multiple quicksand.images "
                        f"entry points found ({ep_names}). Each package must expose a single "
                        "quicksand.images entry point."
                    )
                candidates = dist_matches
        return candidates

    @classmethod
    def _resolve_package_by_name(
        cls, name: str, *, arch: str | None = None, match_dist: bool = True
    ) -> ResolvedImage | None:
        """Look up a packaged base image by entry-point name or distribution name."""
        candidates = cls._matching_package_entry_points(name, match_dist=match_dist)

        last_error: Exception | None = None
        for ep in candidates:
            try:
                provider = ep.load()
                result = provider.resolve(arch=arch)
                if result.name != ep.name or result.source != "package":
                    result = dataclasses.replace(result, name=ep.name, source="package")
                logger.info("Resolved base image via entry point: %s", ep.name)
                return result
            except Exception as exc:
                # Preserve any error from a matching installed entry point rather than
                # falling through silently to an unrelated OCI registry image in Step 7.
                last_error = exc
                logger.debug("Entry point %s raised %s: %s", ep.name, type(exc).__name__, exc)
                continue
        if last_error is not None:
            raise last_error
        return None

    @classmethod
    def _resolve_installed_pypi_package(
        cls, package: str, *, version: str | None = None, arch: str | None = None
    ) -> ResolvedImage | None:
        """Look up an already-installed ``quicksand.images`` provider by PyPI distribution name."""
        from .pypi import _normalize_package_name

        matches = []
        for ep in entry_points(group="quicksand.images"):
            dist_name = cls._entry_point_dist_attr(ep, "name")
            if dist_name is None or _normalize_package_name(dist_name) != package:
                continue
            if version is not None and cls._entry_point_dist_attr(ep, "version") != version:
                continue
            matches.append(ep)

        if not matches:
            return None
        if len(matches) > 1:
            names = ", ".join(sorted(ep.name for ep in matches))
            raise RuntimeError(
                f"Ambiguous installed package '{package}': multiple quicksand.images "
                f"entry points found ({names}). Each package must expose a single "
                "quicksand.images entry point."
            )

        ep = matches[0]
        provider = ep.load()
        installed_ver = cls._entry_point_dist_attr(ep, "version")
        canonical_name = (
            f"pypi://{package}=={installed_ver}" if installed_ver else f"pypi://{package}"
        )
        try:
            result = provider.resolve(arch=arch)
            if result.name != canonical_name or result.source != "package":
                result = dataclasses.replace(result, name=canonical_name, source="package")
            logger.info("Resolved pypi://%s via installed entry point: %s", package, ep.name)
            return result
        except FileNotFoundError:
            logger.debug(
                "Installed package %s missing disk for arch=%s; falling back to PyPI cache",
                package,
                arch,
                exc_info=True,
            )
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
