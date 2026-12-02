"""End-to-end test for quicksand-kernel: boot unmodified container filesystems.

Verifies the shared kernel + initramfs boot path through ``image_resolver``
(``kernel: quicksand-kernel``): environment setup (``/dev/pts``, ``/dev/shm``,
hostname, loopback), on-demand CIFS and 9p module loading, ``NetworkMode.NONE``
fast boot, and numeric UID execution. Needs Docker and QEMU.
"""

from __future__ import annotations

import importlib.util
import json
import logging
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest
import quicksand_kernel
from quicksand import Mount, NetworkMode, Sandbox
from quicksand_core.host.arch import _detect_architecture
from quicksand_core.qemu.platform import get_runtime
from quicksand_image_tools.build import _create_and_export_container, _create_ext4_in_docker

from tests.conftest import skip_no_docker, skip_no_qemu

pytestmark = [pytest.mark.docker, pytest.mark.integration, skip_no_docker, skip_no_qemu]

REPO = Path(__file__).parents[3]
KERNEL_PKG = REPO / "packages" / "quicksand-kernel"


@pytest.fixture(scope="module")
def kernel_artifacts():
    """Ensure the package's built kernel is present and fresh."""
    arch = _detect_architecture().image_arch
    spec = importlib.util.spec_from_file_location(
        "kernel_build_hook", KERNEL_PKG / "hatch_build.py"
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
    return quicksand_kernel.get_kernel(arch)


def _pristine_image(kernel_artifacts, ref: str, name: str) -> tuple[Path, Path]:
    """Export *ref* from Docker into a local-image dir referencing quicksand-kernel."""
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

    (image_dir / "manifest.json").write_text(
        json.dumps(
            {
                "version": 1,
                "name": name,
                "source": ref,
                "arch": kernel_artifacts.arch,
                "digest": None,
                "kernel": "quicksand-kernel",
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
    """Pristine rootfs boots with proper /dev/pts, /dev/shm, hostname, network, and modprobe."""
    t0 = time.time()
    async with Sandbox(image=str(pristine_alpine), memory="512M") as sb:
        elapsed = time.time() - t0
        out = await sb.execute("cat /etc/alpine-release")
        assert out.exit_code == 0
        assert out.stdout.startswith("3.21")

        # PID 1 is our init; agent and on-demand modprobe live in /run/quicksand.
        out = await sb.execute("cat /proc/1/comm; ls /run/quicksand; cat /proc/sys/kernel/modprobe")
        assert "init" in out.stdout
        assert "quicksand-guest-agent" in out.stdout
        assert "/run/quicksand/modprobe" in out.stdout

        # /dev/pts, /dev/shm, /dev/{fd,stdin,stdout,stderr}, hostname, loopback, and eth0.
        out = await sb.execute(
            "grep -q ' /dev/pts devpts ' /proc/mounts && "
            "grep -q ' /dev/shm tmpfs ' /proc/mounts && "
            "test -L /dev/fd && test -L /dev/stdin && "
            "test -L /dev/stdout && test -L /dev/stderr && "
            "echo ok > /dev/stdout && "
            "hostname && "
            "ip -4 addr show lo | grep -c 127.0.0.1 && "
            "ip -4 addr show eth0 | grep -c 10.0.2.15"
        )
        assert out.exit_code == 0, out.stderr
        lines = out.stdout.strip().splitlines()
        assert lines[0] == "ok"
        assert lines[1] == "quicksand"
        assert lines[2] == "1"
        assert lines[3] == "1"

        out = await sb.execute("cat /etc/resolv.conf")
        assert "10.0.2.3" in out.stdout

        # On-demand modules should not be eagerly loaded before any share is mounted.
        out = await sb.execute("cut -d' ' -f1 /proc/modules")
        loaded = set(out.stdout.split())
        assert "cifs" not in loaded
        assert "9p" not in loaded

    assert elapsed < 30, f"boot took {elapsed:.1f}s"


async def test_ondemand_cifs_mount(pristine_alpine, tmp_path):
    """CIFS loads its kernel modules on demand via /run/quicksand/modprobe."""
    cifs_dir = tmp_path / "cifs"
    cifs_dir.mkdir()
    (cifs_dir / "hello.txt").write_text("hello cifs\n")

    async with Sandbox(image=str(pristine_alpine), memory="512M") as sb:
        handle = await sb.mount(str(cifs_dir), "/mnt/cifs")
        out = await sb.execute("cat /mnt/cifs/hello.txt && echo cifsback > /mnt/cifs/back.txt")
        assert out.exit_code == 0, out.stderr
        assert "hello cifs" in out.stdout
        await sb.unmount(handle)

        out = await sb.execute("cut -d' ' -f1 /proc/modules")
        assert "cifs" in set(out.stdout.split())

    assert (cifs_dir / "back.txt").read_text().strip() == "cifsback"


@pytest.mark.skipif(sys.platform == "win32", reason="9p mounts are not supported on Windows")
async def test_ondemand_9p_mount(pristine_alpine, tmp_path):
    """9p loads its kernel modules on demand via /run/quicksand/modprobe."""
    p9_dir = tmp_path / "p9"
    p9_dir.mkdir()
    (p9_dir / "hello.txt").write_text("hello 9p\n")

    async with Sandbox(
        image=str(pristine_alpine),
        memory="512M",
        mounts=[Mount(str(p9_dir), "/mnt/p9", type="9p")],
    ) as sb:
        out = await sb.execute("cat /mnt/p9/hello.txt && echo p9back > /mnt/p9/back.txt")
        assert out.exit_code == 0, out.stderr
        assert "hello 9p" in out.stdout

        out = await sb.execute("cut -d' ' -f1 /proc/modules")
        assert "9p" in set(out.stdout.split())

    assert (p9_dir / "back.txt").read_text().strip() == "p9back"


async def test_network_mode_none_skips_eth0_wait_and_brings_up_loopback(pristine_alpine):
    """NetworkMode.NONE passes quicksand.net=none so init does not wait 5s for eth0."""
    t0 = time.time()
    async with Sandbox(
        image=str(pristine_alpine),
        memory="512M",
        network_mode=NetworkMode.NONE,
    ) as sb:
        elapsed = time.time() - t0
        out = await sb.execute("ip -4 addr show lo | grep -c 127.0.0.1")
        assert out.exit_code == 0 and out.stdout.strip() == "1"
        out = await sb.execute("ip link show eth0")
        assert out.exit_code != 0
        out = await sb.execute("grep -q 10.0.2.3 /etc/resolv.conf 2>/dev/null")
        assert out.exit_code != 0
    assert elapsed < 4.5, f"NetworkMode.NONE boot took {elapsed:.1f}s (possible eth0 wait)"


async def test_numeric_uid_and_uid_gid_execution(pristine_alpine):
    """execute(user=...) supports bare numeric UIDs and uid:gid without /etc/passwd entries."""
    async with Sandbox(image=str(pristine_alpine), memory="512M") as sb:
        out = await sb.execute("id -u; id -g; id -G", user="65532")
        assert out.exit_code == 0, out.stderr
        assert out.stdout.strip().splitlines() == ["65532", "65532", "65532"]

        out = await sb.execute("id -u; id -g", user="1234:5678")
        assert out.exit_code == 0, out.stderr
        assert out.stdout.strip().splitlines() == ["1234", "5678"]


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
