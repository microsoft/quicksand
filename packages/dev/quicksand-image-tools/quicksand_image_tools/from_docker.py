"""Build a quicksand image from any Docker image or Dockerfile.

The entry point is :func:`build_image_from_docker`. Given a Docker reference
(``python:3.12``) or a Dockerfile whose ``FROM`` can be anything, it:

1. Pulls the reference, or builds the Dockerfile to a local tag.
2. Exports the container root filesystem unmodified to a compressed qcow2 disk.
3. Writes it into the local image store at ``.quicksand/images/<name>/`` with
   a ``manifest.json`` pointing at ``quicksand-kernel``, where
   :class:`quicksand_core.qemu.image_resolver.ImageResolver` finds it by name.

Rebuilds are skipped when the source image ID matches the stored manifest.
"""

from __future__ import annotations

import contextlib
import datetime as _dt
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from collections.abc import Iterator
from pathlib import Path

from quicksand_core._types import FilePatterns, ImageConfig, LocalImageManifest
from quicksand_core.host.arch import Architecture
from quicksand_core.qemu.image_resolver import (
    LOCAL_IMAGE_VERSION,
    QUICKSAND_KERNEL,
    load_local_image_manifest,
    local_images_root,
)

from .build import _create_and_export_container, rootfs_tar_to_qcow2

logger = logging.getLogger(__name__)

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

# Image names that collide with resolver syntax or packaged images.
_RESERVED_NAMES = frozenset({"qemu", "dev", "all"})


def validate_image_name(name: str) -> str:
    """Validate a local image name and return it unchanged.

    Names are used as directory names and as ``Sandbox(image=...)`` values, so
    they must be a single path component with no separators.
    """
    if not _NAME_RE.match(name):
        raise ValueError(
            f"Invalid image name {name!r}. Use letters, digits, '.', '_' or '-', "
            f"starting with a letter or digit (e.g. py312, my-tool)."
        )
    if name in _RESERVED_NAMES:
        raise ValueError(f"Image name {name!r} is reserved.")
    return name


def is_dockerfile_source(source: str | Path) -> bool:
    """True if *source* names an existing file (a Dockerfile) rather than a Docker tag."""
    path = Path(source)
    return path.is_file()


def build_image_from_docker(
    source: str | Path,
    name: str,
    *,
    workspace: Path | None = None,
    platform: str | None = None,
    rebuild: bool = False,
    log: logging.Logger | None = None,
) -> Path:
    """Build a local quicksand image from a Docker reference or Dockerfile.

    The container filesystem is stored unmodified (pristine) and booted with
    the shared ``quicksand-kernel`` package.

    Args:
        source: A Docker image reference (``python:3.12``,
            ``ghcr.io/org/img:tag``) or a path to a Dockerfile.
        name: Name to store the image under. Launch it afterwards with
            ``Sandbox(image=name)`` or ``quicksand run name``.
        workspace: Store the image under ``<workspace>/.quicksand/images/``
            instead of the global ``~/.quicksand/images/``.
        platform: Docker platform (``linux/amd64`` or ``linux/arm64``).
            Defaults to the host platform.
        rebuild: Pull and rebuild even if the stored image matches the
            source's current image ID.
        log: Logger for progress output.

    Returns:
        Path to the image directory in the store.

    Raises:
        RuntimeError: If Docker or ``quicksand-kernel`` is unavailable, or any
            build step fails.
        ValueError: If *name* is not a valid image name.
    """
    log = log or logger
    validate_image_name(name)
    _require_docker()
    kernel_version = _require_quicksand_kernel(platform)

    source_str = str(source)
    source_tag: str | None = None
    if is_dockerfile_source(source):
        dockerfile = Path(source).resolve()
        source_str = str(dockerfile)
        log.info("Building Dockerfile %s ...", dockerfile)
        base_ref = source_tag = _build_user_dockerfile(
            dockerfile, platform=platform, pull=rebuild, log=log
        )
    else:
        base_ref = source_str
        _ensure_pulled(base_ref, platform=platform, force=rebuild, log=log)

    try:
        return _export_and_store(
            base_ref,
            name,
            source_str,
            workspace=workspace,
            platform=platform,
            rebuild=rebuild,
            kernel_version=kernel_version,
            log=log,
        )
    finally:
        if source_tag is not None:
            # The intermediate tag is only needed as a FROM target. Docker's
            # layer cache keeps rebuilds fast without it.
            with contextlib.suppress(OSError):
                subprocess.run(["docker", "rmi", "-f", source_tag], capture_output=True)


def _export_and_store(
    base_ref: str,
    name: str,
    source_str: str,
    *,
    workspace: Path | None,
    platform: str | None,
    rebuild: bool,
    kernel_version: str,
    log: logging.Logger,
) -> Path:
    """Export *base_ref* (a local Docker image) unmodified and store it as *name*."""
    with _pinned_docker_ref(base_ref) as pinned_ref:
        digest = _docker_image_id(pinned_ref, platform=platform)
        image_arch = _docker_image_arch(pinned_ref, platform=platform)
        expected_arch = _parse_platform_arch(platform)
        if expected_arch is not None and image_arch is not None and image_arch != expected_arch:
            raise RuntimeError(
                f"Docker image {base_ref} resolved to {image_arch}, not requested platform "
                f"{platform}."
            )
        image_config = _docker_image_config(pinned_ref, platform=platform)

        # If the user imported a local cross-arch tag without --platform, verify
        # quicksand-kernel against the image's actual architecture rather than host.
        if platform is None and image_arch is not None:
            kernel_version = _require_quicksand_kernel(f"linux/{image_arch}")

        effective_platform = platform or (f"linux/{image_arch}" if image_arch else None)

        image_dir = local_images_root(workspace) / name
        if not rebuild and _is_up_to_date(image_dir, digest, arch=image_arch):
            log.info("Image '%s' is up to date (source %s); skipping build.", name, digest)
            return image_dir

        # Build into a private per-invocation immutable generation directory under
        # .generations/ on the same filesystem so publication can atomically flip a
        # relative symlink (zero window where the public image path is missing).
        generations_root = image_dir.parent / ".generations"
        generations_root.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=f"{name}.", dir=generations_root))

        try:
            qcow2 = staging / FilePatterns.LOCAL_IMAGE_QCOW2
            with tempfile.TemporaryDirectory(
                prefix="quicksand-from-docker-", ignore_cleanup_errors=True
            ) as tmp:
                log.info("Exporting %s unmodified (boots with quicksand-kernel) ...", base_ref)
                _create_and_export_container(pinned_ref, Path(tmp), platform=effective_platform)
                rootfs_tar_to_qcow2(Path(tmp) / "rootfs.tar", qcow2, log=log)

            manifest = LocalImageManifest(
                version=LOCAL_IMAGE_VERSION,
                name=name,
                source=source_str,
                arch=image_arch,
                digest=digest,
                created=_dt.datetime.now(_dt.UTC).isoformat(timespec="seconds"),
                kernel=QUICKSAND_KERNEL,
                kernel_version=kernel_version,
                config=image_config,
            )
            (staging / FilePatterns.MANIFEST).write_text(
                json.dumps(manifest.model_dump(), indent=2) + "\n"
            )

            _publish_generation(staging, image_dir, generations_root=generations_root)
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise

    log.info("Stored image '%s' at %s", name, image_dir)
    return image_dir


@contextlib.contextmanager
def _publish_lock(lock_path: Path) -> Iterator[None]:
    """Serialize concurrent directory swaps for the same target image name."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+") as fh:
        if os.name == "nt":
            import msvcrt

            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)  # type: ignore[attr-defined]
            try:
                yield
            finally:
                fh.seek(0)
                with contextlib.suppress(OSError):
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _remove_backup_entry(backup: Path) -> None:
    """Remove a backup symlink or directory created during a locked swap."""
    if backup.is_symlink():
        try:
            backup.unlink(missing_ok=True)
        except OSError:
            # Windows directory symlinks may require rmdir if unlink fails.
            with contextlib.suppress(OSError):
                backup.rmdir()
    else:
        shutil.rmtree(backup, ignore_errors=True)


def _publish_generation(
    generation: Path, target: Path, *, generations_root: Path | None = None
) -> None:
    """Publish *generation* at *target* via a relative symlink (atomic on POSIX).

    On POSIX, replacing a symlink with ``os.replace`` is atomic, so concurrent
    readers never observe a missing image and an interrupted swap leaves either
    the previous complete generation or the new one. On Windows, ``os.replace``
    cannot overwrite an existing directory symlink (``WinError 5``), so
    replacements use a locked backup-rename swap with rollback; hosts without
    symlink privileges fall back to a locked directory swap.
    """
    gen_root = generations_root if generations_root is not None else target.parent / ".generations"
    staging_root = target.parent / ".staging"
    gen_root.mkdir(parents=True, exist_ok=True)
    staging_root.mkdir(parents=True, exist_ok=True)

    with _publish_lock(staging_root / f"{target.name}.lock"):
        rel_target = Path(gen_root.name) / generation.name
        tmp_link = staging_root / f"{target.name}.{uuid.uuid4().hex[:8]}.link"
        try:
            tmp_link.symlink_to(rel_target, target_is_directory=True)
        except OSError:
            # Windows without Developer Mode / symlink privilege: fall back to
            # a locked directory swap with rollback.
            tmp_link.unlink(missing_ok=True)
            _swap_directory_unlocked(generation, target, staging_root=staging_root)
            return

        old_gen: Path | None = None
        if target.is_symlink():
            resolved = target.resolve()
            if resolved.parent == gen_root.resolve() and resolved != generation.resolve():
                old_gen = resolved
            if os.name != "nt":
                try:
                    os.replace(tmp_link, target)
                    if old_gen is not None:
                        shutil.rmtree(old_gen, ignore_errors=True)
                    return
                except PermissionError:
                    # Fall through to the locked backup-rename swap below.
                    pass
                except BaseException:
                    _remove_backup_entry(tmp_link)
                    raise
            # Windows (or PermissionError replacing a directory symlink): swap
            # via a backup name under the publish lock with rollback on error.
            backup = staging_root / f"{target.name}.{uuid.uuid4().hex[:8]}.old"
            target.rename(backup)
            try:
                os.replace(tmp_link, target)
            except BaseException:
                _remove_backup_entry(tmp_link)
                if (backup.exists() or backup.is_symlink()) and not (
                    target.exists() or target.is_symlink()
                ):
                    backup.rename(target)
                raise
            _remove_backup_entry(backup)
            if old_gen is not None:
                shutil.rmtree(old_gen, ignore_errors=True)
            return

        if target.exists():
            # Migrating a pre-existing real directory to a generation symlink.
            backup = staging_root / f"{target.name}.{uuid.uuid4().hex[:8]}.old"
            target.rename(backup)
            try:
                os.replace(tmp_link, target)
            except BaseException:
                _remove_backup_entry(tmp_link)
                if backup.exists() and not (target.exists() or target.is_symlink()):
                    backup.rename(target)
                raise
            shutil.rmtree(backup, ignore_errors=True)
            return

        try:
            os.replace(tmp_link, target)
        except BaseException:
            _remove_backup_entry(tmp_link)
            raise


def _swap_directory_unlocked(staging: Path, target: Path, *, staging_root: Path) -> None:
    """Replace *target* with *staging* (caller holds ``_publish_lock``)."""
    backup = staging_root / f"{target.name}.{uuid.uuid4().hex[:8]}.old"
    had_existing = target.exists() or target.is_symlink()
    if had_existing:
        target.rename(backup)
    try:
        staging.rename(target)
    except BaseException:
        if (
            had_existing
            and (backup.exists() or backup.is_symlink())
            and not (target.exists() or target.is_symlink())
        ):
            backup.rename(target)
        raise
    if had_existing:
        _remove_backup_entry(backup)


def _swap_directory(staging: Path, target: Path, *, staging_root: Path | None = None) -> None:
    """Replace *target* with *staging*, rolling back *target* if the rename fails."""
    root = staging_root if staging_root is not None else target.parent / ".staging"
    root.mkdir(parents=True, exist_ok=True)
    with _publish_lock(root / f"{target.name}.lock"):
        _swap_directory_unlocked(staging, target, staging_root=root)


# =============================================================================
# Docker helpers
# =============================================================================


def _parse_platform_arch(platform: str | None) -> str | None:
    """Extract normalized ``amd64``/``arm64`` from a Docker platform string.

    Handles both 2-part (``linux/arm64``) and 3-part (``linux/arm64/v8``) forms.
    """
    if not platform:
        return None
    parts = platform.split("/")
    raw = parts[1] if len(parts) >= 2 else parts[0]
    return Architecture.from_str(raw).image_arch


def _require_quicksand_kernel(platform: str | None) -> str:
    """Return the installed quicksand-kernel version for *platform*, or raise."""
    try:
        from quicksand_kernel import get_kernel
    except ImportError as e:
        raise RuntimeError(
            "Pristine images boot with the quicksand-kernel package, which is not "
            "installed.\nInstall it with:  quicksand install kernel"
        ) from e
    try:
        arch = _parse_platform_arch(platform)
        return get_kernel(arch).version
    except (FileNotFoundError, ValueError) as e:
        raise RuntimeError(f"quicksand-kernel is not available for this build: {e}") from e


def _docker_image_config(ref: str, *, platform: str | None = None) -> ImageConfig | None:
    """Record the image's runtime config (Env, WorkingDir, User, Entrypoint, Cmd)."""
    try:
        raw = _docker_inspect(
            ref,
            platform=platform,
            fmt="{{json .Config}}",
            error=f"Docker image not found: {ref}",
        )
        cfg = json.loads(raw) or {}
    except (RuntimeError, ValueError):
        return None
    env: dict[str, str] = {}
    for item in cfg.get("Env") or []:
        key, _, value = item.partition("=")
        env[key] = value
    return ImageConfig(
        env=env,
        workdir=cfg.get("WorkingDir") or None,
        user=cfg.get("User") or None,
        entrypoint=list(cfg.get("Entrypoint") or []),
        cmd=list(cfg.get("Cmd") or []),
    )


def _require_docker() -> None:
    if not shutil.which("docker"):
        raise RuntimeError(
            "Docker is required to build images from Docker references. "
            "Install Docker from https://docs.docker.com/get-docker/"
        )


def _docker(args: list[str], *, error: str) -> str:
    """Run a docker CLI command and return stdout, raising *error* on failure."""
    result = subprocess.run(["docker", *args], capture_output=True, text=True)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise RuntimeError(f"{error}\n{detail}" if detail else error)
    return result.stdout.strip()


@contextlib.contextmanager
def _pinned_docker_ref(ref: str) -> Iterator[str]:
    """Pin a mutable Docker tag to a private local tag across inspect and export.

    Private ``quicksand-source:`` tags built from a Dockerfile are already
    unique per invocation and are returned unchanged.
    """
    if ref.startswith("quicksand-source:"):
        yield ref
        return
    tag = f"quicksand-pinned:{uuid.uuid4().hex[:12]}"
    _docker(["tag", ref, tag], error=f"Docker image not found: {ref}")
    try:
        yield tag
    finally:
        with contextlib.suppress(OSError):
            subprocess.run(["docker", "rmi", "-f", tag], capture_output=True)


def _is_platform_flag_unsupported(detail: str) -> bool:
    """True when ``docker image inspect --platform`` failed due to CLI/daemon version."""
    lower = detail.lower()
    return (
        "unknown flag" in lower
        or ("platform" in lower and "requires api version" in lower)
        or ("flag provided but not defined" in lower and "platform" in lower)
    )


def _docker_inspect(
    ref: str, *, platform: str | None = None, fmt: str | None = None, error: str
) -> str:
    """Run ``docker image inspect`` for *ref*, passing ``--platform`` when supported."""
    base_args = ["image", "inspect"]
    if fmt:
        base_args += ["--format", fmt]
    if platform:
        try:
            return _docker([*base_args, "--platform", platform, ref], error=error)
        except RuntimeError as e:
            if not _is_platform_flag_unsupported(str(e)):
                raise
    return _docker([*base_args, ref], error=error)


def _docker_image_exists(ref: str, *, platform: str | None = None) -> bool:
    if platform:
        result = subprocess.run(
            ["docker", "image", "inspect", "--platform", platform, ref],
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            return True
        if not _is_platform_flag_unsupported(result.stderr or ""):
            return False
    result = subprocess.run(["docker", "image", "inspect", ref], capture_output=True)
    return result.returncode == 0


def _ensure_pulled(ref: str, *, platform: str | None, force: bool, log: logging.Logger) -> None:
    """Pull *ref* unless it is already present locally for *platform* (or *force* is set)."""
    if not force and _docker_image_exists(ref, platform=platform):
        expected_arch = _parse_platform_arch(platform)
        if expected_arch is None or _docker_image_arch(ref, platform=platform) == expected_arch:
            log.info("Using local Docker image %s", ref)
            return
        log.info(
            "Local Docker image %s does not match requested platform %s; pulling ...",
            ref,
            platform,
        )
    cmd = ["docker", "pull"]
    if platform:
        cmd += ["--platform", platform]
    cmd.append(ref)
    log.info("Pulling %s ...", ref)
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    assert process.stdout is not None
    for line in process.stdout:
        log.info("%s", line.rstrip())
    if process.wait() != 0:
        raise RuntimeError(
            f"Failed to pull Docker image {ref!r}. Check the reference and that you are "
            f"logged in to its registry (docker login)."
        )


def _build_user_dockerfile(
    dockerfile: Path,
    *,
    platform: str | None,
    pull: bool = False,
    log: logging.Logger,
) -> str:
    """Build the user's Dockerfile to a unique local tag and return that tag."""
    content = dockerfile.read_bytes()
    tag = f"quicksand-source:{hashlib.sha256(content).hexdigest()[:12]}-{uuid.uuid4().hex[:8]}"
    cmd = ["docker", "build"]
    if pull:
        cmd.append("--pull")
    cmd.extend(["-f", str(dockerfile), "-t", tag])
    if platform:
        cmd += ["--platform", platform]
    cmd.append(str(dockerfile.parent))
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    assert process.stdout is not None
    for line in process.stdout:
        log.info("%s", line.rstrip())
    if process.wait() != 0:
        raise RuntimeError(f"Docker build failed for {dockerfile}")
    return tag


def _docker_image_id(ref: str, *, platform: str | None = None) -> str:
    return _docker_inspect(
        ref,
        platform=platform,
        fmt="{{.Id}}",
        error=f"Docker image not found: {ref}",
    )


def _docker_image_arch(ref: str, *, platform: str | None = None) -> str | None:
    """Return the image architecture as ``amd64``/``arm64``, or None if unreported."""
    raw = _docker_inspect(
        ref,
        platform=platform,
        fmt="{{.Architecture}}",
        error=f"Docker image not found: {ref}",
    )
    if not raw:
        return None
    try:
        return Architecture.from_str(raw).image_arch
    except ValueError as e:
        raise RuntimeError(
            f"Unsupported Docker image architecture {raw!r} for {ref}. "
            f"Quicksand supports amd64 and arm64 images."
        ) from e


def _is_up_to_date(
    image_dir: Path,
    digest: str,
    *,
    arch: str | None = None,
) -> bool:
    """True if *image_dir* holds a complete pristine image built from *digest*."""
    qcow2 = image_dir / FilePatterns.LOCAL_IMAGE_QCOW2
    if not qcow2.is_file():
        return False
    try:
        manifest = load_local_image_manifest(image_dir)
    except Exception:
        return False
    if manifest.digest != digest:
        return False
    if manifest.kernel != QUICKSAND_KERNEL:
        return False
    return arch is None or manifest.arch == arch
