"""End-to-end test for quicksand-kernel: boot an unmodified container filesystem.

Builds the kernel and initramfs in Docker (or reuses the package's built
artifacts), converts ``alpine:3.21`` to ext4 with no provisioning at all, and
boots it through the normal Sandbox path with the quicksand kernel. Needs
Docker and QEMU and takes a few minutes on a cold cache.
"""

from __future__ import annotations

import importlib.util
import json
import logging
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import pytest
import quicksand_kernel
from quicksand import Sandbox
from quicksand_core.host.arch import _detect_architecture
from quicksand_core.qemu.platform import get_runtime
from quicksand_image_tools.build import _create_and_export_container, _create_ext4_in_docker

from tests.conftest import skip_no_docker, skip_no_qemu

pytestmark = [pytest.mark.docker, pytest.mark.integration, skip_no_docker, skip_no_qemu]

REPO = Path(__file__).parents[3]
KERNEL_PKG = REPO / "packages" / "contrib" / "quicksand-kernel"


@pytest.fixture(scope="module")
def kernel_artifacts():
    """The package's built kernel, building it in Docker if absent."""
    arch = _detect_architecture().image_arch
    try:
        return quicksand_kernel.get_kernel(arch)
    except FileNotFoundError:
        pass
    spec = importlib.util.spec_from_file_location(
        "kernel_build_hook", KERNEL_PKG / "hatch_build.py"
    )
    assert spec is not None and spec.loader is not None
    hook = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hook)
    hook.build_kernel(
        KERNEL_PKG / "quicksand_kernel" / "docker",
        KERNEL_PKG / "quicksand_kernel" / "images",
        arch,
        alpine_version=quicksand_kernel.ALPINE_VERSION,
        log=logging.getLogger("quicksand-kernel"),
    )
    return quicksand_kernel.get_kernel(arch)


def _pristine_image(kernel_artifacts, ref: str, name: str) -> tuple[Path, Path]:
    """Export *ref* straight from Docker into a local-image directory with no provisioning."""
    workspace = Path(tempfile.mkdtemp(prefix="quicksand-kernel-test-"))
    image_dir = workspace / ".quicksand" / "images" / name
    image_dir.mkdir(parents=True)

    subprocess.run(["docker", "pull", ref], check=True, capture_output=True)
    with tempfile.TemporaryDirectory(prefix="quicksand-kernel-rootfs-") as tmp:
        tmp_path = Path(tmp)
        _create_and_export_container(ref, tmp_path)
        raw = tmp_path / "rootfs.ext4"
        _create_ext4_in_docker(tmp_path / "rootfs.tar", raw, 1024)
        subprocess.run(
            [
                str(get_runtime().qemu_img),
                "convert",
                "-f",
                "raw",
                "-O",
                "qcow2",
                "-c",
                str(raw),
                str(image_dir / "image.qcow2"),
            ],
            check=True,
            capture_output=True,
        )

    shutil.copy(kernel_artifacts.kernel, image_dir / "image.kernel")
    shutil.copy(kernel_artifacts.initrd, image_dir / "image.initrd")
    (image_dir / "manifest.json").write_text(
        json.dumps(
            {
                "version": 1,
                "name": name,
                "source": ref,
                "arch": kernel_artifacts.arch,
                "digest": None,
            }
        )
    )
    return workspace, image_dir


@pytest.fixture(scope="module")
def pristine_alpine(kernel_artifacts):
    """alpine:3.21 with nothing added: musl userspace, no init system."""
    workspace, image_dir = _pristine_image(kernel_artifacts, "alpine:3.21", "pristine-alpine")
    yield image_dir
    shutil.rmtree(workspace, ignore_errors=True)


@pytest.fixture(scope="module")
def pristine_ubuntu(kernel_artifacts):
    """ubuntu:24.04 with nothing added: glibc userspace, no kernel package, no systemd."""
    workspace, image_dir = _pristine_image(kernel_artifacts, "ubuntu:24.04", "pristine-ubuntu")
    yield image_dir
    shutil.rmtree(workspace, ignore_errors=True)


async def test_pristine_rootfs_boots_with_quicksand_kernel(pristine_alpine):
    """No kernel, init, agent, or network config in the rootfs, yet it boots."""
    t0 = time.time()
    async with Sandbox(image=str(pristine_alpine), memory="512M") as sb:
        elapsed = time.time() - t0
        out = await sb.execute("cat /etc/alpine-release")
        assert out.exit_code == 0
        assert out.stdout.startswith("3.21")

        # Our init is PID 1 and the agent runs from the staged tmpfs.
        out = await sb.execute("cat /proc/1/comm; ls /run/quicksand")
        assert "init" in out.stdout
        assert "quicksand-guest-agent" in out.stdout

        # Network is configured by the init, not by anything in the image.
        out = await sb.execute("ip -4 addr show eth0 | grep -c 10.0.2.15")
        assert out.stdout.strip() == "1"
        out = await sb.execute("cat /etc/resolv.conf")
        assert "10.0.2.3" in out.stdout

    assert elapsed < 30, f"boot took {elapsed:.1f}s"


async def test_pristine_rootfs_cifs_mount(pristine_alpine, tmp_path):
    """CIFS works with the shipped modules; sudo is shimmed since the image has none."""
    (tmp_path / "hello.txt").write_text("hello from host\n")
    async with Sandbox(image=str(pristine_alpine), memory="512M") as sb:
        await sb.execute(
            "printf '#!/bin/sh\\nexec \"$@\"\\n' > /usr/bin/sudo && chmod +x /usr/bin/sudo"
        )
        handle = await sb.mount(str(tmp_path), "/mnt/data")
        out = await sb.execute("cat /mnt/data/hello.txt && echo back > /mnt/data/back.txt")
        assert out.exit_code == 0, out.stderr
        assert "hello from host" in out.stdout
        await sb.unmount(handle)
    assert (tmp_path / "back.txt").read_text().strip() == "back"


async def test_pristine_ubuntu_boots_with_quicksand_kernel(pristine_ubuntu):
    """A glibc distro boots on the Alpine-built kernel; its source is not a guest constraint."""
    async with Sandbox(image=str(pristine_ubuntu), memory="512M") as sb:
        out = await sb.execute("cat /etc/os-release")
        assert out.exit_code == 0
        assert "24.04" in out.stdout
        out = await sb.execute("cat /proc/1/comm; uname -r; ls /boot | wc -l")
        lines = out.stdout.split()
        assert lines[0] == "init"
        assert lines[1].endswith("-virt")
        assert lines[2] == "0", "rootfs should contain no kernel of its own"
        # ubuntu:24.04 ships no iproute2; read the address from procfs instead.
        out = await sb.execute("grep -c 10.0.2.15 /proc/net/fib_trie")
        assert int(out.stdout.strip()) >= 1
