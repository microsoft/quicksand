"""End-to-end desktop boot smoke tests for shipped desktop images.

Boots ``ubuntu-desktop`` and ``alpine-desktop`` with ``enable_display=True`` on
the shared ``quicksand-kernel`` + ``/etc/quicksand/boot`` path, waits for
``Sandbox.start()`` (including Xfce readiness), and verifies an authenticated
X11/WM session as the ``quicksand`` user. Needs Docker and QEMU.
"""

from __future__ import annotations

import pytest
from quicksand import Sandbox

from tests.conftest import skip_no_docker, skip_no_qemu

pytestmark = [pytest.mark.docker, pytest.mark.integration, skip_no_docker, skip_no_qemu]


@pytest.mark.asyncio
@pytest.mark.parametrize("image_name", ["ubuntu-desktop", "alpine-desktop"])
async def test_shipped_desktop_boots_authenticated_xfce_session(image_name: str) -> None:
    """Shipped desktop images emit desktop-ready and serve authenticated X11/WM as quicksand."""
    async with Sandbox(image=image_name, enable_display=True) as sb:
        res = await sb.execute(
            "test -f /run/quicksand/desktop-ready "
            "&& test -S /tmp/.X11-unix/X0 "
            "&& test -s /home/quicksand/.Xauthority "
            "&& su -s /bin/sh quicksand -c '"
            "DISPLAY=:0 XAUTHORITY=/home/quicksand/.Xauthority "
            'sh -c "pgrep -u quicksand xfwm4 >/dev/null '
            "&& (command -v xprop >/dev/null 2>&1 "
            "&& xprop -root _NET_SUPPORTING_WM_CHECK >/dev/null "
            '|| xauth -f /home/quicksand/.Xauthority list :0 | grep -q MIT-MAGIC-COOKIE-1)"'
            "'"
        )
        assert res.exit_code == 0, f"{image_name} desktop check failed: {res.stderr}"
