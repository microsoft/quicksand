"""End-to-end tests for ``quicksand dev build-image`` from a Docker reference.

These tests need Docker (to provision and convert the image) and QEMU (to
boot the result). They pull small public images and compile the guest agent
inside Docker, so expect several minutes on a cold cache.
"""

from __future__ import annotations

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
    """A stock distro image is provisioned, stored by name, and boots with a working agent."""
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
