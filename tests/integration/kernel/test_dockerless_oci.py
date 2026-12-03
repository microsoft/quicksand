"""Live QEMU integration tests for Dockerless ``Sandbox(image="docker://...")``.

Verifies pulling directly from an OCI registry (Docker Hub) and booting an
ext4 rootfs with ``quicksand-kernel`` when ``docker`` is NOT on ``PATH``.
"""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest
from quicksand_core import Sandbox
from quicksand_core.qemu import oci as oci_mod
from quicksand_core.qemu.oci import pull_oci_image

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]


def _kernel_installed() -> bool:
    try:
        import quicksand_kernel
        from quicksand_core.host.arch import _detect_architecture

        host_arch = _detect_architecture().image_arch
        images_dir = quicksand_kernel._IMAGES_DIR
        return (images_dir / f"quicksand-{host_arch}.kernel").is_file() and (
            images_dir / f"quicksand-{host_arch}.initrd"
        ).is_file()
    except Exception:
        return False


pytestmark.append(
    pytest.mark.skipif(
        not _kernel_installed(),
        reason="quicksand-kernel is not built/installed in this environment",
    )
)


async def test_dockerless_alpine_pull_boot_and_save_restore(tmp_path: Path) -> None:
    """Pull & boot ``docker://alpine:3.23`` without invoking the ``docker`` CLI."""
    oci_cache = tmp_path / "oci-cache"
    save_dir = tmp_path / "saved-alpine"

    # Shadow `docker` on PATH with a poison script so any accidental Docker call fails loudly.
    poison_dir = tmp_path / "no-docker"
    poison_dir.mkdir()
    poison_docker = poison_dir / "docker"
    poison_docker.write_text("#!/bin/sh\necho 'DOCKER MUST NOT BE CALLED' >&2\nexit 99\n")
    poison_docker.chmod(0o755)
    poison_env = {**os.environ, "PATH": f"{poison_dir}:{os.environ.get('PATH', '')}"}

    with (
        patch.dict(os.environ, poison_env, clear=True),
        patch("quicksand_core.qemu.oci.default_oci_cache_dir", return_value=oci_cache),
    ):
        assert oci_mod.default_oci_cache_dir() == oci_cache

        # First launch pulls from Docker Hub + formats ext4 via quicksand-kernel mkfs VM.
        async with Sandbox(image="docker://alpine:3.23", memory="512M") as sb:
            os_release = await sb.execute("cat /etc/os-release")
            assert os_release.exit_code == 0
            assert "Alpine Linux" in os_release.stdout
            assert "3.23" in os_release.stdout

            # OCI image config metadata was preserved.
            assert sb.image_config is not None
            assert "PATH" in sb.image_config.env

            # Write state inside guest and save a checkpoint.
            write = await sb.execute("sh -c 'echo dockerless-ok > /root/marker.txt'")
            assert write.exit_code == 0
            await sb.save(str(save_dir))

        # Second pull of the same image hits the cache immediately.
        cached_dir = pull_oci_image("docker://alpine:3.23", cache_root=oci_cache)
        assert (cached_dir / "image.qcow2").is_file()

        # Restoring the checkpoint preserves guest state cleanly.
        async with Sandbox(image=str(save_dir), memory="512M") as restored:
            check = await restored.execute("cat /root/marker.txt")
            assert check.exit_code == 0
            assert check.stdout.strip() == "dockerless-ok"
