"""End-to-end desktop boot smoke tests for shipped desktop images.

Boots ``ubuntu-desktop`` and ``alpine-desktop`` with ``enable_display=True`` on
the shared ``quicksand-kernel`` + ``/etc/quicksand/boot`` path, waits for
``Sandbox.start()`` (including Xfce readiness), and verifies an authenticated
X11/WM session as the ``quicksand`` user. Needs Docker and QEMU.
"""

from __future__ import annotations

import datetime as _dt
import importlib.util
import json
import logging
from pathlib import Path

import pytest
import quicksand_kernel
from quicksand import Sandbox
from quicksand_core._types import FilePatterns, LocalImageManifest
from quicksand_core.host.arch import _detect_architecture
from quicksand_core.qemu.image_resolver import LOCAL_IMAGE_VERSION, QUICKSAND_KERNEL
from quicksand_image_tools.browser_trust import (
    chromium_ca_distrust_files,
    firefox_ca_distrust_files,
)
from quicksand_image_tools.build import build_image

from tests.conftest import skip_no_docker, skip_no_qemu

pytestmark = [pytest.mark.docker, pytest.mark.integration, skip_no_docker, skip_no_qemu]

REPO = Path(__file__).parents[3]
KERNEL_PKG = REPO / "packages" / "quicksand-kernel"

_DESKTOP_SPECS = {
    "ubuntu-desktop": (
        REPO / "packages" / "contrib" / "quicksand-ubuntu-desktop" / "docker",
        5 * 1024,
        firefox_ca_distrust_files,
    ),
    "alpine-desktop": (
        REPO / "packages" / "contrib" / "quicksand-alpine-desktop" / "docker",
        5 * 1024,
        chromium_ca_distrust_files,
    ),
}


@pytest.fixture(scope="module")
def fresh_kernel() -> str:
    """Ensure the checkout's quicksand-kernel is built and up to date."""
    arch = _detect_architecture().image_arch
    spec = importlib.util.spec_from_file_location(
        "desktop_kernel_build_hook", KERNEL_PKG / "hatch_build.py"
    )
    assert spec is not None and spec.loader is not None
    hook = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hook)

    images_dir = KERNEL_PKG / "quicksand_kernel" / "images"
    docker_dir = KERNEL_PKG / "quicksand_kernel" / "docker"
    expected_hash = hook._compute_build_hash(docker_dir, quicksand_kernel.ALPINE_VERSION)
    sidecar = images_dir / f"quicksand-{arch}.buildhash"
    if not sidecar.exists() or sidecar.read_text().strip() != expected_hash:
        hook.build_kernel(
            docker_dir,
            images_dir,
            arch,
            alpine_version=quicksand_kernel.ALPINE_VERSION,
            log=logging.getLogger("quicksand-kernel"),
        )
    quicksand_kernel.get_kernel(arch)
    return arch


@pytest.mark.asyncio
@pytest.mark.parametrize("image_name", ["ubuntu-desktop", "alpine-desktop"])
async def test_shipped_desktop_boots_authenticated_xfce_session(
    fresh_kernel: str, image_name: str, tmp_path: Path
) -> None:
    """Checkout desktop images emit desktop-ready and serve authenticated X11/WM as quicksand."""
    docker_dir, min_fs_size_mb, trust_fn = _DESKTOP_SPECS[image_name]
    workspace = tmp_path / "ws"
    images_dir = tmp_path / "built-images" / image_name
    build_image(
        docker_dir / "Dockerfile",
        output_path=images_dir / FilePatterns.LOCAL_IMAGE_QCOW2,
        min_fs_size_mb=min_fs_size_mb,
        platform=f"linux/{fresh_kernel}",
        extra_context_files=trust_fn(),
        log=logging.getLogger(image_name),
    )
    kernel_art = quicksand_kernel.get_kernel(fresh_kernel)
    manifest = LocalImageManifest(
        version=LOCAL_IMAGE_VERSION,
        name=image_name,
        source=str(docker_dir / "Dockerfile"),
        arch=fresh_kernel,
        digest=f"test-{image_name}",
        created=_dt.datetime.now(_dt.UTC).isoformat(timespec="seconds"),
        kernel=QUICKSAND_KERNEL,
        kernel_version=kernel_art.version,
    )
    (images_dir / FilePatterns.MANIFEST).write_text(
        json.dumps(manifest.model_dump(), indent=2) + "\n",
        encoding="utf-8",
    )

    async with Sandbox(image=str(images_dir), workspace=workspace, enable_display=True) as sb:
        res = await sb.execute(
            "test -f /run/quicksand/desktop-ready "
            "&& test -S /tmp/.X11-unix/X0 "
            "&& test -s /home/quicksand/.Xauthority "
            "&& su -s /bin/sh quicksand -c '"
            "DISPLAY=:0 XAUTHORITY=/home/quicksand/.Xauthority "
            "xprop -root _NET_SUPPORTING_WM_CHECK"
            "'"
        )
        assert res.exit_code == 0, f"{image_name} desktop X11 check failed: {res.stderr}"
        assert "0x" in res.stdout, f"{image_name} missing live WM window ID: {res.stdout!r}"
