"""Fixtures for full network tests - shared sandbox with NetworkPolicy.FULL."""

from __future__ import annotations

import pytest_asyncio
from quicksand import NetworkPolicy, Sandbox

from tests.conftest import has_qemu
from tests.integration.conftest import _skip_or_fail_live, get_vm_type


@pytest_asyncio.fixture(scope="module")
async def shared_sandbox(real_image, real_kernel):
    """Module-scoped sandbox with full network.

    All tests in this group share one sandbox with NetworkPolicy.FULL.
    """
    if not has_qemu():
        _skip_or_fail_live("QEMU not installed")

    sandbox = Sandbox(
        image=get_vm_type(),
        network=NetworkPolicy.FULL,
    )
    await sandbox.start()
    try:
        yield sandbox
    finally:
        await sandbox.stop()
