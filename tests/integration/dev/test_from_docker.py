"""End-to-end tests for ``quicksand dev build-image`` from a Docker reference.

These tests need Docker (to provision and convert the image) and QEMU (to
boot the result). They pull small public images and compile the guest agent
inside Docker, so expect several minutes on a cold cache.
"""

from __future__ import annotations

import json
import subprocess
import sys

import pytest
from quicksand import Sandbox
from quicksand_core.qemu.image_resolver import ImageResolver

from tests.conftest import skip_no_docker, skip_no_qemu

pytestmark = [pytest.mark.docker, pytest.mark.integration, skip_no_docker, skip_no_qemu]


@pytest.mark.parametrize(
    ("source", "name", "probe", "expected"),
    [
        ("alpine:3.21", "it-alpine", "cat /etc/alpine-release", "3.21"),
        ("debian:bookworm-slim", "it-debian", "cat /etc/os-release", "bookworm"),
    ],
)
async def test_build_from_docker_tag_and_boot(dev_tmp_dir, source, name, probe, expected):
    """A stock distro image is provisioned (--provision), stored by name, and boots."""
    workspace = dev_tmp_dir / "ws"
    workspace.mkdir(exist_ok=True)

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from quicksand.cli import main; sys.exit(main())",
            "dev",
            "build-image",
            source,
            "--name",
            name,
            "--workspace",
            str(workspace),
            "--provision",
        ],
        capture_output=True,
        text=True,
        timeout=1800,
    )
    assert result.returncode == 0, f"build-image failed:\n{result.stdout}\n{result.stderr}"

    image_dir = workspace / ".quicksand" / "images" / name
    assert (image_dir / "image.qcow2").is_file()
    assert (image_dir / "image.kernel").is_file()
    assert (image_dir / "manifest.json").is_file()

    # Resolves by explicit directory path (the store is not under cwd or home).
    resolved = ImageResolver().resolve(str(image_dir))
    assert resolved.name == name

    async with Sandbox(image=str(image_dir), memory="512M") as sb:
        out = await sb.execute(probe)
        assert out.exit_code == 0
        assert expected in out.stdout
        # Provisioning created the quicksand user with passwordless sudo.
        who = await sb.execute("sudo -n id -u")
        assert who.stdout.strip() == "0"


@pytest.mark.parametrize(
    ("source", "name", "probe", "expected"),
    [
        ("alpine:3.21", "it-pristine-alpine", "cat /etc/alpine-release", "3.21"),
        ("ubuntu:24.04", "it-pristine-ubuntu", "cat /etc/os-release", "24.04"),
    ],
)
async def test_build_pristine_and_boot_with_quicksand_kernel(
    dev_tmp_dir, tmp_path, source, name, probe, expected
):
    """--pristine stores the filesystem untouched and boots it with quicksand-kernel.

    The image directory holds no kernel; the resolver takes it from the
    package. The host drops sudo, so a mount works without any shim.
    """
    pytest.importorskip("quicksand_kernel")
    workspace = dev_tmp_dir / "ws-pristine"
    workspace.mkdir(exist_ok=True)

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from quicksand.cli import main; sys.exit(main())",
            "dev",
            "build-image",
            source,
            "--name",
            name,
            "--workspace",
            str(workspace),
            "--pristine",
        ],
        capture_output=True,
        text=True,
        timeout=1800,
    )
    assert result.returncode == 0, f"build-image failed:\n{result.stdout}\n{result.stderr}"

    image_dir = workspace / ".quicksand" / "images" / name
    assert (image_dir / "image.qcow2").is_file()
    assert not (image_dir / "image.kernel").exists()
    manifest = json.loads((image_dir / "manifest.json").read_text())
    assert manifest["kernel"] == "quicksand-kernel"
    assert manifest["kernel_version"]
    assert manifest["config"] is not None

    resolved = ImageResolver().resolve(str(image_dir))
    assert resolved.pristine is True
    assert resolved.kernel is not None and resolved.kernel.name.endswith(".kernel")

    (tmp_path / "hello.txt").write_text("hello from host\n")
    async with Sandbox(image=str(image_dir), memory="512M") as sb:
        out = await sb.execute(probe)
        assert out.exit_code == 0
        assert expected in out.stdout
        out = await sb.execute("cat /proc/1/comm; uname -r; ls /boot | wc -l")
        pid1, release, boot_entries = out.stdout.split()
        assert pid1 == "init"
        assert release.endswith("-virt")
        assert boot_entries == "0"

        handle = await sb.mount(str(tmp_path), "/mnt/data")
        out = await sb.execute("cat /mnt/data/hello.txt && echo back > /mnt/data/back.txt")
        assert out.exit_code == 0, out.stderr
        assert "hello from host" in out.stdout
        await sb.unmount(handle)
    assert (tmp_path / "back.txt").read_text().strip() == "back"
