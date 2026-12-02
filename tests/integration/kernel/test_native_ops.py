"""End-to-end tests for agent-native operations on pristine images.

Pristine images carry no sudo, mount, resize2fs, or shell, so these tests
prove the agent handles mounts, disk growth, sync, and argv execution by
itself. Needs Docker and QEMU plus a quicksand-kernel build that carries the
current agent.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from quicksand import Sandbox
from quicksand_core._types import AgentCapability

from tests.conftest import skip_no_docker, skip_no_qemu

pytestmark = [pytest.mark.docker, pytest.mark.integration, skip_no_docker, skip_no_qemu]


def _build_pristine(workspace: Path, source: str, name: str) -> Path:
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
    return workspace / ".quicksand" / "images" / name


@pytest.fixture(scope="module")
def workspace():
    pytest.importorskip("quicksand_kernel")
    path = Path(tempfile.mkdtemp(prefix="quicksand-native-ops-"))
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture(scope="module")
def pristine_alpine(workspace):
    return _build_pristine(workspace, "alpine:3.21", "native-alpine")


@pytest.fixture(scope="module")
def pristine_distroless(workspace):
    return _build_pristine(workspace, "gcr.io/distroless/python3-debian12", "native-distroless")


async def test_agent_advertises_native_capabilities(pristine_alpine):
    async with Sandbox(image=str(pristine_alpine), memory="512M") as sb:
        assert sb._agent_client is not None
        caps = sb._agent_client.capabilities
        for cap in (
            AgentCapability.ARGV,
            AgentCapability.SHELL,
            AgentCapability.MOUNT,
            AgentCapability.RESIZE_FS,
            AgentCapability.SYNC,
        ):
            assert cap in caps, f"agent lacks {cap}: {sorted(caps)}"


async def test_native_mount_needs_no_guest_tooling(pristine_alpine, tmp_path):
    """Boot-time and dynamic CIFS mounts work with no sudo or mount binary involved."""
    (tmp_path / "boot.txt").write_text("boot mount\n")
    dynamic = tmp_path / "dyn"
    dynamic.mkdir()
    (dynamic / "dyn.txt").write_text("dynamic mount\n")

    from quicksand import Mount

    async with Sandbox(
        image=str(pristine_alpine), memory="512M", mounts=[Mount(str(tmp_path), "/mnt/boot")]
    ) as sb:
        # Prove nothing in the guest could have done it the old way.
        out = await sb.execute("command -v sudo || command -v mount.cifs || echo none")
        assert out.stdout.strip() == "none"

        out = await sb.execute("cat /mnt/boot/boot.txt && echo back > /mnt/boot/back.txt")
        assert out.exit_code == 0, out.stderr
        assert "boot mount" in out.stdout

        handle = await sb.mount(str(dynamic), "/mnt/dyn")
        out = await sb.execute("cat /mnt/dyn/dyn.txt")
        assert "dynamic mount" in out.stdout
        await sb.unmount(handle)
        out = await sb.execute("ls /mnt/dyn | wc -l")
        assert out.stdout.strip() == "0"

    assert (tmp_path / "back.txt").read_text().strip() == "back"


async def test_native_resize_grows_root_filesystem(pristine_alpine):
    """disk_size works on a pristine image through EXT4_IOC_RESIZE_FS."""
    async with Sandbox(image=str(pristine_alpine), memory="512M", disk_size="3G") as sb:
        out = await sb.execute("df -k / | tail -1 | awk '{print $2}'")
        kib = int(out.stdout.strip())
        assert kib > 2_500_000, f"root fs is only {kib} KiB; resize did not happen"


async def test_native_sync_lets_save_work(pristine_alpine, workspace, tmp_path, monkeypatch):
    """save() runs sync and fstrim through the agent on a pristine image."""
    # A save names its parent image; the resolver finds local images in the
    # current directory's store, so reload from the workspace that holds it.
    monkeypatch.chdir(workspace)
    async with Sandbox(image=str(pristine_alpine), memory="512M") as sb:
        await sb.execute("echo persisted > /root/marker")
        await sb.save("native-save", workspace=tmp_path)
    manifest = json.loads((tmp_path / "native-save" / "manifest.json").read_text())
    assert manifest["config"]["image"] == "native-alpine"
    async with Sandbox(image=str(tmp_path / "native-save"), memory="512M") as sb:
        out = await sb.execute("cat /root/marker")
        assert out.stdout.strip() == "persisted"


async def test_distroless_runs_argv_without_a_shell(pristine_distroless, tmp_path):
    """An image with no /bin/sh runs commands via the argv form, and can mount."""
    (tmp_path / "data.txt").write_text("from host\n")
    async with Sandbox(image=str(pristine_distroless), memory="512M") as sb:
        out = await sb.execute("echo hi")
        assert out.exit_code == -1 and "No such file" in out.stderr

        out = await sb.execute(
            ["/usr/bin/python3", "-c", "import sys; print(sys.version_info[:2])"]
        )
        assert out.exit_code == 0, out.stderr
        assert out.stdout.strip() == "(3, 11)"

        out = await sb.execute(
            ["/usr/bin/python3", "-c", "import os; print(os.getpid() > 1)"], cwd="/"
        )
        assert out.stdout.strip() == "True"

        # The image's ENV (distroless sets LANG) applies by default; env= merges over it.
        out = await sb.execute(["/usr/bin/python3", "-c", "import os; print(os.environ['LANG'])"])
        assert out.stdout.strip() == "C.UTF-8", out.stderr
        out = await sb.execute(
            ["/usr/bin/python3", "-c", "import os; print(os.environ['QS_X'], os.environ['LANG'])"],
            env={"QS_X": "set"},
        )
        assert out.stdout.strip() == "set C.UTF-8", out.stderr

        # Recorded Docker image config (ENTRYPOINT/CMD/USER/ENV) is exposed on the sandbox.
        assert sb.image_config is not None
        assert sb.image_config.default_command, "distroless python3 sets ENTRYPOINT"

        handle = await sb.mount(str(tmp_path), "/mnt/data")
        out = await sb.execute(
            ["/usr/bin/python3", "-c", "print(open('/mnt/data/data.txt').read())"]
        )
        assert "from host" in out.stdout
        await sb.unmount(handle)
