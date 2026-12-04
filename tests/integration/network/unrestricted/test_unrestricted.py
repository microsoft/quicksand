"""Tests for unrestricted network mode."""

from __future__ import annotations

import asyncio
from urllib.parse import urlsplit

import pytest


async def _wait_for_network(sandbox, timeout: float = 15.0) -> None:
    """Wait for guest networking to be ready (default route present).

    With virtio-serial, the agent connects before networking is up.
    """
    for _ in range(int(timeout / 0.5)):
        result = await sandbox.execute("ip route show default", timeout=5.0)
        if result.exit_code == 0 and "default" in result.stdout:
            return
        await asyncio.sleep(0.5)


@pytest.mark.integration
@pytest.mark.slow
class TestUnrestrictedNetwork:
    """Unrestricted network tests using shared sandbox."""

    @pytest.mark.asyncio
    async def test_unrestricted_can_reach_external(self, shared_sandbox):
        """Test that unrestricted network allows direct raw-IP TCP egress.

        ``quicksand-net`` forwards TCP and UDP egress (including DNS) in
        userspace and does not proxy external ICMP echo (``ping``), so this
        verifies raw-IP TCP connectivity directly without DNS.
        """
        await _wait_for_network(shared_sandbox)
        result = await shared_sandbox.execute(
            "curl -s -o /dev/null -w '%{http_code}' --max-time 10 https://1.1.1.1",
            timeout=15.0,
        )
        assert result.exit_code == 0, f"Direct IP HTTPS failed: {result.stderr}"
        http_code = result.stdout.strip()
        assert http_code.isdigit() and 200 <= int(http_code) < 500, (
            f"Unexpected HTTP code from 1.1.1.1: {http_code!r}"
        )

    @pytest.mark.asyncio
    async def test_dns_resolution(self, shared_sandbox):
        """Test that DNS resolution works in unrestricted network mode."""
        await _wait_for_network(shared_sandbox)
        # Try to resolve a well-known hostname using getent (portable)
        result = await shared_sandbox.execute("getent hosts google.com", timeout=10.0)
        # getent should succeed if DNS is working
        assert result.exit_code == 0, f"DNS resolution failed: {result.stderr}"

        # Parse getent output and require google.com (or subdomain) as a
        # hostname token with proper host-boundary validation.
        lines = [line.split() for line in result.stdout.splitlines() if line.strip()]
        has_google_host = False
        for fields in lines:
            if len(fields) < 2:
                continue
            for token in fields[1:]:
                normalized = token.rstrip(".").lower()
                host = urlsplit(f"//{normalized}").hostname
                if host and (host == "google.com" or host.endswith(".google.com")):
                    has_google_host = True
                    break
            if has_google_host:
                break
        assert has_google_host, "Expected google.com hostname token in getent output"

    @pytest.mark.asyncio
    async def test_curl_https(self, shared_sandbox):
        """Test that HTTPS requests work (requires DNS + network)."""
        await _wait_for_network(shared_sandbox)
        # Try to fetch a URL - this tests both DNS and network connectivity
        result = await shared_sandbox.execute(
            "curl -s -o /dev/null -w '%{http_code}' --max-time 10 https://google.com",
            timeout=15.0,
        )
        # Should get a redirect (301/302) or success (200)
        assert result.exit_code == 0, f"curl failed: {result.stderr}"
        http_code = result.stdout.strip()
        assert http_code in ("200", "301", "302"), f"Unexpected HTTP code: {http_code}"
