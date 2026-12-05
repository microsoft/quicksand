"""Fixtures for readwrite mount tests - shared sandbox with readwrite mount."""

from __future__ import annotations

import asyncio

import pytest
import pytest_asyncio
from quicksand import OS, PUBLIC, Egress, Mount, NetworkPolicy, Sandbox, get_platform_config

from tests.conftest import has_qemu
from tests.integration.conftest import _skip_or_fail_live, get_vm_type


async def _wait_for_network(sandbox: Sandbox, timeout: float = 15.0) -> None:
    for _ in range(int(timeout / 0.5)):
        result = await sandbox.execute(
            "awk '$2 == \"00000000\" { found = 1 } END { exit !found }' /proc/net/route",
            timeout=5.0,
        )
        if result.exit_code == 0:
            return
        await asyncio.sleep(0.5)
    raise RuntimeError("guest network did not come up")


@pytest_asyncio.fixture(scope="module")
async def shared_sandbox(real_image, real_kernel, integration_tmp_dir):
    """Module-scoped sandbox with readwrite mount configured.

    All tests in this group share one sandbox with a readwrite mount.
    """
    if not has_qemu():
        _skip_or_fail_live("QEMU not installed")

    # Skip on Windows - SMB mounts require specific server configuration
    # that isn't available in CI environments
    platform_config = get_platform_config()
    if platform_config.os.os_type == OS.WINDOWS:
        pytest.skip("SMB mounts not supported in Windows CI environment")

    mount_dir = integration_tmp_dir / "readwrite"
    mount_dir.mkdir(exist_ok=True)

    sandbox = Sandbox(
        image=f"pypi://quicksand-{get_vm_type()}",
        mounts=[Mount(str(mount_dir), "/mnt/host", readonly=False)],
        network=NetworkPolicy(Egress.allow(PUBLIC)),
    )
    await sandbox.start()
    try:
        await _wait_for_network(sandbox)
        yield sandbox
    finally:
        await sandbox.stop()


@pytest.fixture(scope="module")
def mount_dir(integration_tmp_dir):
    """Return the mount directory path for assertions."""
    return integration_tmp_dir / "readwrite"
