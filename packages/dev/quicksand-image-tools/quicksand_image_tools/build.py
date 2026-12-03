"""Build custom VM images from Dockerfiles."""

from __future__ import annotations

import hashlib
import logging
import os
import shutil
import subprocess
import tarfile
import tempfile
import uuid
from pathlib import Path

from quicksand_core._types import FilePatterns

logger = logging.getLogger(__name__)

# Path to the Rust agent source directory in this package
AGENT_SOURCE_DIR = Path(__file__).parent / "quicksand-guest-agent"

# Default cache directory
DEFAULT_CACHE_DIR = Path.home() / ".cache/quicksand/images"


def get_agent_source_dir() -> Path:
    """Get the path to the Rust agent source directory.

    This is used by image packages to set up symlinks for multi-stage
    Docker builds that compile the Rust agent.
    """
    if not AGENT_SOURCE_DIR.exists():
        raise RuntimeError(f"Agent source directory not found at {AGENT_SOURCE_DIR}")
    return AGENT_SOURCE_DIR


def _agent_source_hash() -> str:
    """Hash of the Rust agent source (Cargo manifests + all .rs files).

    Folded into the image cache key so that changes to the agent — which the
    Dockerfile compiles but does not itself reference — invalidate cached
    images. Without this, an agent-only change reuses a stale qcow2.
    """
    h = hashlib.sha256()
    if AGENT_SOURCE_DIR.exists():
        paths = sorted(
            p
            for p in AGENT_SOURCE_DIR.rglob("*")
            if p.is_file()
            and "target" not in p.relative_to(AGENT_SOURCE_DIR).parts
            and (p.suffix == ".rs" or p.name in ("Cargo.toml", "Cargo.lock"))
        )
        for p in paths:
            h.update(p.relative_to(AGENT_SOURCE_DIR).as_posix().encode())
            h.update(p.read_bytes())
    return h.hexdigest()


def build_image(
    dockerfile: str | Path,
    output_path: Path | None = None,
    cache_dir: Path | None = None,
    force: bool = False,
    log: logging.Logger | None = None,
    *,
    platform: str | None = None,
    pull: bool | None = None,
    no_cache: bool | None = None,
) -> Path:
    """
    Build a VM image from a Dockerfile.

    The Dockerfile should use a multi-stage build to:
    - Compile the Rust agent from source (stage 1)
    - Install a kernel (linux-image-virtual for Ubuntu, linux-virt for Alpine)
    - Copy the compiled agent binary and configure a service to run it

    The agent source is copied to the build context if an agent symlink exists.

    Args:
        dockerfile: Path to a Dockerfile.
        output_path: Where to save the resulting qcow2 image.
                    If None, saves to cache directory with a hash-based name.
        cache_dir: Directory for cached images. Defaults to ~/.cache/quicksand/images/
        force: Rebuild the image, pull parent images, and bypass Docker's layer cache.
               Also enabled by QUICKSAND_REBUILD_IMAGES=1.
        log: Optional logger for progress output.
        platform: Docker platform for the build (e.g. ``linux/amd64``).
                  Defaults to the host platform.
        pull: Whether to pass ``--pull`` to ``docker build`` (defaults to *force*).

    Returns:
        Path to the built qcow2 image.

    Raises:
        RuntimeError: If Docker is not available or build fails.
    """
    log = log or logger
    force = force or os.environ.get("QUICKSAND_REBUILD_IMAGES", "").strip() == "1"

    if not shutil.which("docker"):
        raise RuntimeError(
            "Docker is required to build custom images. "
            "Install Docker from https://docs.docker.com/get-docker/"
        )

    cache = cache_dir or DEFAULT_CACHE_DIR
    cache.mkdir(parents=True, exist_ok=True)

    # Handle Dockerfile input
    dockerfile_path = Path(dockerfile)
    if not dockerfile_path.exists():
        raise RuntimeError(f"Dockerfile not found: {dockerfile_path}")

    dockerfile_content = dockerfile_path.read_text()
    context_dir = dockerfile_path.parent

    # Compute hash for caching. Includes the agent source (compiled from a
    # build-context copy not referenced in the Dockerfile text) and the target
    # platform so sequential builds for different CPUs cannot reuse each other.
    platform_key = f"\0platform={platform.strip()}" if platform else ""
    content_hash = hashlib.sha256(
        dockerfile_content.encode() + _agent_source_hash().encode() + platform_key.encode()
    ).hexdigest()[:16]

    explicit_output = output_path is not None
    if output_path is None:
        output_path = cache / f"custom-{content_hash}.qcow2"

    # A sidecar records the content hash of the inputs (Dockerfile + agent
    # source) that produced ``output_path``. A caller-supplied output path has
    # a fixed name, so without the sidecar a stale image (e.g. built before an
    # agent change) would be silently reused. The default ``custom-<hash>``
    # path already encodes the hash in its name, so existence alone proves
    # freshness there.
    hash_sidecar = output_path.with_name(output_path.name + ".buildhash")

    # Check cache
    if output_path.exists():
        if explicit_output:
            cached_hash = hash_sidecar.read_text().strip() if hash_sidecar.exists() else None
            stale = cached_hash != content_hash
        else:
            stale = False
        if force or stale:
            reason = "forced" if force else "inputs changed"
            log.info("Rebuilding image (%s): %s", reason, output_path)
            output_path.unlink()
        else:
            log.info("Using cached image: %s", output_path)
            return output_path

    # Copy agent source to build context (Dockerfiles expect it at agent/)
    agent_dest = context_dir / "agent"
    if agent_dest.exists():
        shutil.rmtree(agent_dest)
    shutil.copytree(
        AGENT_SOURCE_DIR,
        agent_dest,
        ignore=shutil.ignore_patterns("target", ".git"),
    )

    try:
        log.info("[1/5] Building Docker image...")

        with tempfile.TemporaryDirectory(
            prefix="quicksand-build-", ignore_cleanup_errors=True
        ) as tmpdir:
            tmpdir_path = Path(tmpdir)

            # Build Docker image with a unique per-invocation tag so concurrent
            # builds never overwrite or delete each other's intermediate image.
            tag = f"quicksand-build:{content_hash}-{uuid.uuid4().hex[:8]}"
            _run_docker_build(
                dockerfile_path,
                context_dir,
                tag,
                platform=platform,
                log=log,
                force=force,
                pull=force if pull is None else pull,
                no_cache=force if no_cache is None else no_cache,
            )

            try:
                log.info("[2/5] Exporting filesystem...")
                _create_and_export_container(tag, tmpdir_path, platform=platform)

                log.info("[3/5] Converting to VM image...")
                tar_path = tmpdir_path / "rootfs.tar"
                _tar_to_qcow2(tar_path, output_path, log=log)

            finally:
                log.info("[4/5] Cleaning up...")
                _remove_docker_image(tag)

        log.info("[5/5] Done!")
        # Record the inputs' hash so a later build can detect staleness.
        hash_sidecar.write_text(content_hash)
        final_size_mb = output_path.stat().st_size / (1024 * 1024)
        log.info("Output: %s (%.1f MB)", output_path, final_size_mb)

        return output_path

    finally:
        # Clean up copied agent source
        shutil.rmtree(agent_dest, ignore_errors=True)


def _run_docker_build(
    dockerfile: Path,
    context: Path,
    tag: str,
    platform: str | None = None,
    log: logging.Logger = logger,
    *,
    force: bool = False,
    pull: bool | None = None,
    no_cache: bool | None = None,
) -> None:
    """Build a Docker image, streaming output to the caller's logger."""
    cmd = ["docker", "build"]
    if force if pull is None else pull:
        cmd.append("--pull")
    if force if no_cache is None else no_cache:
        cmd.append("--no-cache")
    cmd.extend(["-f", str(dockerfile), "-t", tag])
    if platform:
        cmd.extend(["--platform", platform])
    cmd.append(str(context))

    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    assert process.stdout is not None
    for line in process.stdout:
        log.info("%s", line.rstrip())
    returncode = process.wait()
    if returncode != 0:
        raise RuntimeError(f"Docker build failed (exit code {returncode})")


def _create_and_export_container(image_tag: str, tmpdir: Path, platform: str | None = None) -> str:
    """Create a container and export its filesystem to ``tmpdir/rootfs.tar``.

    *platform* selects the variant of a multi-arch tag (``linux/amd64``);
    without it Docker picks the host's. Supplies a placeholder command so
    filesystem-only images without ``CMD`` or ``ENTRYPOINT`` can be created.
    """
    cmd = ["docker", "create"]
    if platform:
        cmd += ["--platform", platform]
    cmd.extend([image_tag, "/quicksand-noop"])
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"Failed to create container: {result.stderr}")

    container_id = result.stdout.strip()

    try:
        # Export filesystem
        tar_path = tmpdir / "rootfs.tar"
        with open(tar_path, "wb") as f:
            result = subprocess.run(
                ["docker", "export", container_id],
                stdout=f,
                stderr=subprocess.PIPE,
            )
        if result.returncode != 0:
            raise RuntimeError(f"Failed to export container: {result.stderr.decode()}")
    finally:
        # Remove container and any anonymous volumes declared by VOLUME.
        subprocess.run(["docker", "rm", "-f", "-v", container_id], capture_output=True)

    return container_id


def _remove_docker_image(tag: str) -> None:
    """Remove a Docker image."""
    subprocess.run(["docker", "rmi", "-f", tag], capture_output=True)


def _normalize_tar_path(name: str) -> str:
    """Normalize a tar member path to a clean guest-relative POSIX path."""
    import posixpath

    cleaned = name.lstrip("/")
    norm = posixpath.normpath(cleaned)
    return "" if norm == "." else norm


def _resolve_tar_regular_file(
    members: dict[str, tarfile.TarInfo],
    path: str,
    *,
    max_depth: int = 40,
) -> tarfile.TarInfo | None:
    """Resolve *path* strictly within the tar archive, returning a regular file.

    Follows symlinks and hardlinks purely against *members* (never the host
    filesystem). Returns ``None`` if the target does not exist, escapes the
    archive, exceeds *max_depth*, or is not a regular file.
    """
    import posixpath

    current = _normalize_tar_path(path)
    for _ in range(max_depth):
        if not current or current == ".." or current.startswith("../"):
            return None
        info = members.get(current)
        if info is None:
            return None
        if info.isreg():
            return info
        if info.islnk():
            current = _normalize_tar_path(info.linkname)
            continue
        if info.issym():
            target = info.linkname
            if target.startswith("/"):
                current = _normalize_tar_path(target)
            else:
                parent = posixpath.dirname(current)
                joined = posixpath.normpath(posixpath.join(parent, target))
                if joined == ".." or joined.startswith("../"):
                    return None
                current = "" if joined == "." else joined
            continue
        return None
    return None


def _extract_boot_artifacts_from_tar(
    tar_path: Path,
    kernel_dst: Path,
    initrd_dst: Path,
    log: logging.Logger = logger,
) -> None:
    """Locate and extract kernel/initrd directly from *tar_path* without host extraction.

    Resolving symlinks strictly inside the tar archive prevents a malicious
    image from using ``/boot/vmlinuz -> /etc/shadow`` to exfiltrate host files.
    """
    import fnmatch
    import posixpath
    import tarfile

    with tarfile.open(tar_path, "r:*") as tf:
        members: dict[str, tarfile.TarInfo] = {}
        for info in tf.getmembers():
            norm = _normalize_tar_path(info.name)
            if norm and not norm.startswith("../") and norm != "..":
                members[norm] = info

        # Collect direct entries under boot/
        boot_entries = {posixpath.basename(p): p for p in members if posixpath.dirname(p) == "boot"}

        kernel_names = sorted(
            (n for n in boot_entries if fnmatch.fnmatch(n, "vmlinuz-*")), reverse=True
        )
        if not kernel_names and "vmlinuz" in boot_entries:
            kernel_names = ["vmlinuz"]

        kernel_member: tarfile.TarInfo | None = None
        kernel_label: str | None = None
        for name in kernel_names:
            resolved = _resolve_tar_regular_file(members, boot_entries[name])
            if resolved is not None:
                kernel_member = resolved
                kernel_label = name
                break

        if kernel_member is None:
            raise RuntimeError(
                "No kernel found in image. Your Dockerfile must install a kernel package.\n"
                "For Ubuntu: RUN apt-get install -y linux-image-virtual\n"
                "For Alpine: RUN apk add linux-virt"
            )

        initrd_member: tarfile.TarInfo | None = None
        initrd_label: str | None = None
        for pattern in ("initrd.img-*", "initrd-*", "initramfs-*"):
            matches = sorted((n for n in boot_entries if fnmatch.fnmatch(n, pattern)), reverse=True)
            for name in matches:
                resolved = _resolve_tar_regular_file(members, boot_entries[name])
                if resolved is not None:
                    initrd_member = resolved
                    initrd_label = name
                    break
            if initrd_member is not None:
                break
        if initrd_member is None:
            for name in ("initrd.img", "initrd", "initramfs"):
                if name in boot_entries:
                    resolved = _resolve_tar_regular_file(members, boot_entries[name])
                    if resolved is not None:
                        initrd_member = resolved
                        initrd_label = name
                        break

        log.info("Kernel: %s", kernel_label)
        kernel_dst.parent.mkdir(parents=True, exist_ok=True)
        src_f = tf.extractfile(kernel_member)
        assert src_f is not None
        with src_f, open(kernel_dst, "wb") as dst_f:
            shutil.copyfileobj(src_f, dst_f)

        if initrd_member is not None:
            log.info("Initrd: %s", initrd_label)
            src_initrd = tf.extractfile(initrd_member)
            assert src_initrd is not None
            with src_initrd, open(initrd_dst, "wb") as dst_f:
                shutil.copyfileobj(src_initrd, dst_f)


def _tar_to_qcow2(tar_path: Path, qcow2_path: Path, log: logging.Logger = logger) -> None:
    """
    Convert a rootfs tar to a qcow2 image with kernel/initrd extracted.

    Extracts kernel/initrd directly from the tar archive (never following host
    symlinks) and uses Docker to create the ext4 image with proper root ownership.
    """
    qemu_img = _find_qemu_img()
    kernel_dst = qcow2_path.with_suffix(FilePatterns.KERNEL_SUFFIX)
    initrd_dst = qcow2_path.with_suffix(FilePatterns.INITRD_SUFFIX)
    _extract_boot_artifacts_from_tar(tar_path, kernel_dst, initrd_dst, log=log)
    rootfs_size, entry_count = _tar_unpacked_stats(tar_path)
    _rootfs_size_to_qcow2(
        tar_path, rootfs_size, qcow2_path, qemu_img, entry_count=entry_count, log=log
    )


def _find_qemu_img() -> str:
    """Find qemu-img: prefer the bundled runtime, then the system PATH."""
    qemu_img: str | None = None
    try:
        from quicksand_core.qemu.platform import _find_bundled_runtime

        bundled = _find_bundled_runtime()
        if bundled and bundled.qemu_img.exists():
            qemu_img = str(bundled.qemu_img)
    except ImportError:
        pass

    if not qemu_img:
        qemu_img = shutil.which("qemu-img") or shutil.which("qemu-img.exe")

    if not qemu_img:
        raise RuntimeError(
            "qemu-img not found. Install QEMU or quicksand-core:\n"
            "  pip install quicksand-core\n"
            "  Or install QEMU directly:\n"
            "    macOS: brew install qemu\n"
            "    Linux: sudo apt install qemu-utils\n"
            "    Windows: https://www.qemu.org/download/#windows"
        )
    return qemu_img


def _tar_unpacked_stats(tar_path: Path) -> tuple[int, int]:
    """Return ``(regular_file_bytes, entry_count)`` from tar headers without extracting."""
    total_bytes = 0
    entry_count = 0
    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf:
            entry_count += 1
            if member.isfile():
                total_bytes += member.size
    return total_bytes, entry_count


def _get_dir_stats(path: Path) -> tuple[int, int]:
    """Return ``(regular_file_bytes, entry_count)`` for an extracted rootfs tree.

    Unstattable entries (such as Linux device nodes extracted on Windows) are
    skipped rather than aborting the size estimate.
    """
    import stat

    total_bytes = 0
    entry_count = 0
    for root, dirs, files in os.walk(path):
        entry_count += len(dirs) + len(files)
        for name in files:
            fp = Path(root) / name
            try:
                st = fp.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                total_bytes += st.st_size
    return total_bytes, entry_count


def rootfs_tar_to_qcow2(
    tar_path: Path, qcow2_path: Path, log: logging.Logger | None = None
) -> None:
    """Convert a rootfs tar to a qcow2 disk as is, extracting no kernel.

    Used for pristine images that boot with the quicksand-kernel package, so
    the tar may contain no ``/boot`` at all. Sizes the filesystem directly from
    the tar headers without extracting Linux files onto the host filesystem.
    """
    log = log or logger
    qemu_img = _find_qemu_img()
    rootfs_size, entry_count = _tar_unpacked_stats(tar_path)
    _rootfs_size_to_qcow2(
        tar_path, rootfs_size, qcow2_path, qemu_img, entry_count=entry_count, log=log
    )


def _rootfs_to_qcow2(
    tar_path: Path,
    rootfs_dir: Path,
    qcow2_path: Path,
    qemu_img: str,
    log: logging.Logger = logger,
) -> None:
    """Size the filesystem from the tar headers, build ext4 in Docker, convert."""
    del rootfs_dir
    rootfs_size, entry_count = _tar_unpacked_stats(tar_path)
    _rootfs_size_to_qcow2(
        tar_path, rootfs_size, qcow2_path, qemu_img, entry_count=entry_count, log=log
    )


def _ext4_sizing(rootfs_size: int, entry_count: int = 0) -> tuple[int, int | None]:
    """Return ``(fs_size_mb, explicit_inodes)`` for an ext4 rootfs image.

    Accounts for file payload, 4 KiB ext4 block rounding per entry, inode table
    overhead, and journal/reserved blocks so small-file-heavy images exhaust
    neither inodes nor data blocks during ``mke2fs -d``.
    """
    min_inodes = max(65536, int(entry_count * 1.5) + 4096)
    # Each non-empty file occupies at least one 4 KiB block on ext4; add
    # per-inode metadata (256 B inode + bitmaps/dirs/xattrs) and journal room.
    block_padded_data = rootfs_size + entry_count * 4096
    inode_and_meta = min_inodes * 512 + 64 * 1024 * 1024
    estimated_bytes = max(int(rootfs_size * 1.5), int(block_padded_data * 1.35)) + inode_and_meta
    fs_size_bytes = max(estimated_bytes, 1024 * 1024 * 1024)
    fs_size_bytes = ((fs_size_bytes + 256 * 1024 * 1024 - 1) // (256 * 1024 * 1024)) * (
        256 * 1024 * 1024
    )
    default_inodes = fs_size_bytes // 16384
    explicit_inodes = min_inodes if min_inodes > default_inodes else None
    return fs_size_bytes // (1024 * 1024), explicit_inodes


def _rootfs_size_to_qcow2(
    tar_path: Path,
    rootfs_size: int,
    qcow2_path: Path,
    qemu_img: str,
    *,
    entry_count: int = 0,
    log: logging.Logger = logger,
) -> None:
    """Build ext4 in Docker for *rootfs_size* bytes of content, then convert to qcow2."""
    with tempfile.TemporaryDirectory(
        prefix="quicksand-ext4-", ignore_cleanup_errors=True
    ) as tmpdir:
        tmpdir_path = Path(tmpdir)

        fs_size_mb, explicit_inodes = _ext4_sizing(rootfs_size, entry_count)

        # Create ext4 image inside Docker to preserve root ownership
        raw_path = tmpdir_path / "rootfs.ext4"
        _create_ext4_in_docker(tar_path, raw_path, fs_size_mb, inodes=explicit_inodes, log=log)

        # Convert to qcow2
        log.debug("Converting to qcow2 (compressed)...")
        result = subprocess.run(
            [
                qemu_img,
                "convert",
                "-f",
                "raw",
                "-O",
                "qcow2",
                "-c",
                str(raw_path),
                str(qcow2_path),
            ],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise RuntimeError(f"Failed to convert to qcow2: {result.stderr}")


def _create_ext4_in_docker(
    tar_path: Path,
    output_path: Path,
    size_mb: int,
    *,
    inodes: int | None = None,
    log: logging.Logger = logger,
) -> None:
    """Create an ext4 filesystem image from a tar file using Docker.

    Uses docker cp instead of volume mounts for Docker-in-Docker compatibility.
    Volume mounts fail in Docker-in-Docker because paths inside the outer container
    don't exist on the Docker host where the daemon runs.
    """
    builder_image = "ubuntu:24.04"
    container_name = f"quicksand-builder-{uuid.uuid4().hex[:12]}"
    inode_flag = f"-N {inodes} " if inodes is not None else ""

    # Use /tmp which always exists in the container
    build_script = f"""#!/bin/bash
set -e
apt-get update -qq
apt-get install -y -qq e2fsprogs zerofree >/dev/null
mkdir -p /rootfs
tar --xattrs --xattrs-include='*' --xattrs-exclude='security.selinux' \\
  --xattrs-exclude='trusted.*' -xf /tmp/rootfs.tar -C /rootfs
mke2fs -q -t ext4 {inode_flag}-d /rootfs -L rootfs \\
  -O ^metadata_csum,^64bit /tmp/rootfs.ext4 {size_mb}M
zerofree /tmp/rootfs.ext4
"""

    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Create container (but don't start it yet)
    result = subprocess.run(
        ["docker", "create", "--name", container_name, builder_image, "bash", "-c", build_script],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"Failed to create Docker container:\n{result.stderr or result.stdout}")

    try:
        # Copy tar file into container (use /tmp which always exists)
        result = subprocess.run(
            ["docker", "cp", str(tar_path), f"{container_name}:/tmp/rootfs.tar"],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise RuntimeError(f"Failed to copy tar into container:\n{result.stderr}")

        # Start container and wait for completion, streaming output
        process = subprocess.Popen(
            ["docker", "start", "-a", container_name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        assert process.stdout is not None
        for line in process.stdout:
            log.info("%s", line.rstrip())
        returncode = process.wait()
        if returncode != 0:
            raise RuntimeError(f"Failed to create ext4 image in Docker (exit code {returncode})")

        # Copy ext4 file out of container
        result = subprocess.run(
            ["docker", "cp", f"{container_name}:/tmp/rootfs.ext4", str(output_path)],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise RuntimeError(f"Failed to copy ext4 from container:\n{result.stderr}")

    finally:
        # Always clean up the container and any anonymous volumes
        subprocess.run(["docker", "rm", "-f", "-v", container_name], capture_output=True)

    if not output_path.exists():
        raise RuntimeError(f"Docker build completed but output file not found: {output_path}")


def _find_kernel(rootfs: Path) -> Path | None:
    """Find the kernel in a rootfs directory."""
    boot_dir = rootfs / "boot"
    if not boot_dir.exists():
        return None

    kernels = list(boot_dir.glob("vmlinuz-*"))
    if not kernels:
        kernels = list(boot_dir.glob("vmlinuz"))

    if kernels:
        return sorted(kernels, reverse=True)[0]
    return None


def _find_initrd(rootfs: Path) -> Path | None:
    """Find the initrd/initramfs in a rootfs directory."""
    boot_dir = rootfs / "boot"
    if not boot_dir.exists():
        return None

    for pattern in ["initrd.img-*", "initrd-*", "initramfs-*"]:
        initrds = list(boot_dir.glob(pattern))
        if initrds:
            return sorted(initrds, reverse=True)[0]

    for name in ["initrd.img", "initrd", "initramfs"]:
        path = boot_dir / name
        if path.exists():
            return path

    return None


def _get_dir_size(path: Path) -> int:
    """Get the total size of regular files in a directory in bytes.

    Entries that cannot be stat-ed are skipped (e.g. Linux device nodes or
    restricted entries extracted on Windows).
    """
    return _get_dir_stats(path)[0]
