"""Image resolution — unified lookup for base images, local images, and saves.

Resolution order for string image references:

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
from importlib.metadata import entry_points
from pathlib import Path

from .._types import FilePatterns, ImageConfig, LocalImageManifest, ResolvedImage, SaveManifest
from ..host.arch import Architecture, _detect_architecture

logger = logging.getLogger("quicksand.image")

# Current save file format version
SAVE_VERSION = 6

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


def _find_packaged_qcow2(
    images_dir: Path, name: str, arch: str, *, filename: str | None = None
) -> Path | None:
    """Locate the qcow2 rootfs image for *arch* inside a package's ``images/`` dir."""
    if not images_dir.is_dir():
        return None
    if filename is not None:
        explicit = images_dir / filename
        return explicit if explicit.is_file() else None
    exact = images_dir / f"{name}-{arch}.qcow2"
    if exact.is_file():
        return exact
    arch_matches = sorted(images_dir.glob(f"*-{arch}.qcow2"))
    if arch_matches:
        return arch_matches[0]
    fallback = images_dir / FilePatterns.LOCAL_IMAGE_QCOW2
    if fallback.is_file():
        return fallback
    return None


def _load_packaged_image_config(images_dir: Path) -> ImageConfig:
    """Load optional OCI image config from ``images_dir/manifest.json``."""
    manifest_path = images_dir / FilePatterns.MANIFEST
    if not manifest_path.is_file():
        return ImageConfig()
    try:
        import json

        data = json.loads(manifest_path.read_text())
        if isinstance(data, dict) and "config" in data and isinstance(data["config"], dict):
            return ImageConfig.model_validate(data["config"])
        return ImageConfig.model_validate(data)
    except Exception:
        logger.debug("Ignoring unreadable image config in %s", manifest_path, exc_info=True)
        return ImageConfig()


def resolve_packaged_image(
    name: str,
    package_name: str,
    images_dir: Path,
    *,
    arch: str | None = None,
    filename: str | None = None,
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

    if arch is None:
        config = get_platform_config()
        resolved_arch = "arm64" if config.arch.arch_type == Architecture.ARM64 else "amd64"
    else:
        resolved_arch = Architecture.from_str(arch).image_arch

    resolved_filename = filename.format(arch=resolved_arch) if filename is not None else None
    image_path = _find_packaged_qcow2(images_dir, name, resolved_arch, filename=resolved_filename)
    if image_path is None:
        from .._auto_install import auto_install_images

        if auto_install_images(package_name, images_dir):
            image_path = _find_packaged_qcow2(
                images_dir, name, resolved_arch, filename=resolved_filename
            )

    if image_path is None:
        available = list(images_dir.glob("*.qcow2")) if images_dir.exists() else []
        if available:
            available_str = ", ".join(p.name for p in available)
            from ..host.arch import _is_emulated

            if _is_emulated():
                raise FileNotFoundError(
                    f"Image '{name}' for {resolved_arch} not found. Available: {available_str}\n"
                    "Python is running under platform emulation, so pip installed "
                    "the wrong architecture variant.\n"
                    f"Reinstall with:  quicksand install {package_name}"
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
    image_config = _load_packaged_image_config(images_dir)
    return ResolvedImage(
        name=name,
        chain=[image_path],
        kernel=kernel,
        initrd=initrd,
        pristine=True,
        config=image_config,
        source="package",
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


def _sha256_file(path: Path) -> str:
    """Return ``sha256:<hex>`` digest of *path* for backing-disk verification."""
    with open(path, "rb") as fh:
        return f"sha256:{hashlib.file_digest(fh, 'sha256').hexdigest()}"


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
            image: Image name (``"ubuntu"``), local image name, save name,
                or filesystem path.
            arch: Force a specific image architecture (e.g. ``"amd64"``).
                  When set, the sandbox will use TCG emulation if the host
                  architecture differs.
        """
        # 1-3. Check filesystem: explicit path, local save, global save
        save_dir = self._find_save_dir(image)
        if save_dir is not None:
            return self._resolve_save(save_dir)

        # 1, 4-5. Local images: explicit path, workspace store, global store
        image_dir = self._find_local_image_dir(image)
        if image_dir is not None:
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

        overlays = sorted(overlays_dir.glob("*.qcow2"))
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

        # Read overlays from the directory (canonical source)
        overlays_dir = save_dir / FilePatterns.OVERLAYS_DIR
        if not overlays_dir.is_dir():
            raise ValueError(f"Missing {FilePatterns.OVERLAYS_DIR}/ directory in save: {save_dir}")
        overlays = sorted(overlays_dir.glob("*.qcow2"))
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
        parent_resolved = self._resolve_save_parent(manifest, arch=image_arch)

        if parent_resolved is None:
            arch_msg = f" for {image_arch}" if image_arch else ""
            raise RuntimeError(
                f"Base image '{parent_name}'{arch_msg} not installed.\n"
                f"Install it with: quicksand install {parent_name}"
                + (f" --arch {image_arch}" if image_arch else "")
                + f"\nOr rebuild it with: quicksand dev build-image <source> --name {parent_name}"
            )

        if (
            manifest.base_sha256 is None
            and manifest.base_source != "local"
            and parent_resolved.pristine
        ):
            raise RuntimeError(
                f"Save was created with an older pre-digest '{parent_name}' image package "
                f"and cannot be safely attached to the new pristine '{parent_name}' disk "
                f"({parent_resolved.chain[0]}).\n"
                "Restore this save using the original package versions that created it."
            )

        if manifest.base_sha256 is not None:
            actual_sha256 = _sha256_file(parent_resolved.chain[0])
            if actual_sha256 != manifest.base_sha256:
                raise RuntimeError(
                    f"Base image '{parent_name}' ({parent_resolved.chain[0]}) does not match "
                    f"the base disk this save was created from.\n"
                    f"Expected {manifest.base_sha256}, found {actual_sha256}.\n"
                    f"The base image was rebuilt, updated, or shadowed by another image with "
                    f"the same name; refusing to attach the save overlay to a different disk."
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
        )

    def _resolve_save_parent(
        self, manifest: SaveManifest, *, arch: str | None
    ) -> ResolvedImage | None:
        """Resolve a save's parent base image honoring ``base_source`` and ``base_path``."""
        parent_name = manifest.config.image

        # Legacy saves (no base_source and no base_sha256) and explicit
        # package saves must only resolve via installed entry points.
        if manifest.base_source == "package" or (
            manifest.base_source is None and manifest.base_sha256 is None
        ):
            return self._resolve_package_by_name(parent_name, arch=arch)

        candidates: list[ResolvedImage] = []
        first_error: RuntimeError | None = None

        local_dir = find_local_image_dir(parent_name)
        if local_dir is not None:
            try:
                candidates.append(self._resolve_local_image(local_dir, arch=arch))
            except RuntimeError as e:
                first_error = e

        if manifest.base_path:
            explicit_dir = Path(manifest.base_path)
            if is_local_image_dir(explicit_dir) and (
                local_dir is None or explicit_dir.resolve() != local_dir.resolve()
            ):
                try:
                    candidates.append(self._resolve_local_image(explicit_dir, arch=arch))
                except RuntimeError as e:
                    if first_error is None:
                        first_error = e

        if manifest.base_source is None:
            pkg = self._resolve_package_by_name(parent_name, arch=arch)
            if pkg is not None:
                candidates.append(pkg)

        if not candidates:
            if first_error is not None:
                raise first_error
            return None
        if manifest.base_sha256 is not None:
            for candidate in candidates:
                if _sha256_file(candidate.chain[0]) == manifest.base_sha256:
                    return candidate
        return candidates[0]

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
        found = find_local_image_dir(image)
        if found is not None:
            logger.info("Found local image: %s", found)
        return found

    @staticmethod
    def _resolve_local_image(image_dir: Path, *, arch: str | None = None) -> ResolvedImage:
        """Resolve a local image directory to its qcow2, kernel, and initrd."""
        manifest = load_local_image_manifest(image_dir)

        if manifest.version > LOCAL_IMAGE_VERSION:
            raise ValueError(
                f"Local image version {manifest.version} is newer than supported "
                f"version {LOCAL_IMAGE_VERSION}"
            )

        # Pin symlinked generation directories to their concrete target so a
        # rebuild while a VM runs cannot repoint chain[0] under a live overlay.
        public_dir = image_dir.parent.resolve() / image_dir.name
        concrete_dir = image_dir.resolve() if image_dir.is_symlink() else image_dir
        qcow2 = concrete_dir / FilePatterns.LOCAL_IMAGE_QCOW2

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
            except Exception:
                logger.debug("Failed to load entry point %s", ep.name, exc_info=True)
                continue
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
