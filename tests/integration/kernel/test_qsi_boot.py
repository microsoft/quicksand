"""End-to-end QEMU integration test for booting and saving portable .qsi images."""

from __future__ import annotations

import shutil

import pytest
import quicksand_kernel
from quicksand import Sandbox, inspect_qsi, pack_qsi
from quicksand_core.qemu.qsi import default_qsi_cache_dir
from quicksand_image_tools import build_image_from_docker

from tests.conftest import skip_no_docker, skip_no_qemu


def _has_kernel() -> bool:
    from quicksand_core.host.arch import _detect_architecture

    host_arch = _detect_architecture().image_arch
    images_dir = quicksand_kernel._IMAGES_DIR
    return (images_dir / f"quicksand-{host_arch}.kernel").is_file() and (
        images_dir / f"quicksand-{host_arch}.initrd"
    ).is_file()


pytestmark = [
    pytest.mark.docker,
    pytest.mark.integration,
    skip_no_docker,
    skip_no_qemu,
    pytest.mark.skipif(
        not _has_kernel(),
        reason="quicksand-kernel has no built kernel/initrd for host arch",
    ),
]


async def test_qsi_pack_boot_save_and_restore_after_cache_clear(tmp_path, monkeypatch):
    """Build a pristine Alpine image, pack to .qsi, boot it, save a checkpoint,
    clear the .qsi unpack cache, and restore the checkpoint seamlessly."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))

    ws = tmp_path / "build-ws"
    ws.mkdir()
    image_dir = build_image_from_docker(
        "alpine:3.23",
        "qsi-alpine",
        workspace=ws,
    )

    qsi_path = tmp_path / "alpine-323.qsi"
    pack_qsi(image_dir, qsi_path)
    # Remove the original build directory to prove the .qsi is 100% self-contained.
    shutil.rmtree(ws)

    manifest = inspect_qsi(qsi_path)
    assert manifest.name == "qsi-alpine"

    save_dir = tmp_path / "qsi-checkpoint"
    async with Sandbox(image=str(qsi_path), memory="512M") as sb:
        r = await sb.execute("echo hello-from-qsi > /tmp/marker && cat /tmp/marker")
        assert r.exit_code == 0, r.stderr
        assert r.stdout.strip() == "hello-from-qsi"
        await sb.save(save_dir)

    # Clear the .qsi cache to prove save restore re-unpacks from the .qsi file.
    cache_dir = default_qsi_cache_dir()
    if cache_dir.exists():
        shutil.rmtree(cache_dir)

    async with Sandbox(image=str(save_dir), memory="512M") as sb2:
        r2 = await sb2.execute("cat /tmp/marker")
        assert r2.exit_code == 0, r2.stderr
        assert r2.stdout.strip() == "hello-from-qsi"
