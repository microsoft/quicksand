"""End-to-end VM integration tests for host-enforced NetworkPolicy via quicksand-net."""

from __future__ import annotations

import socket
from pathlib import Path

import pytest
from quicksand import EgressRule, IngressRule, NetworkPolicy
from quicksand_core._types import NetworkConstants

from .conftest import GUEST_FWD_PORT, GUEST_INGRESS_PORT, initial_policy

_FETCH = (
    'fetch() { if command -v curl >/dev/null 2>&1; then curl -sS --max-time 8 "$1"; '
    'else wget -qO- -T 8 "$1"; fi; }; '
)


@pytest.mark.integration
@pytest.mark.slow
class TestNetworkPolicyVM:
    """Host-enforced egress, DNS, anti-fronting, SSRF, SMB, and ingress tests in a real VM."""

    @pytest.mark.asyncio
    async def test_smb_mount_works_under_default_deny_policy(
        self, policy_sandbox, policy_mount_dir: Path
    ):
        read_res = await policy_sandbox.execute("cat /mnt/policy-host/seed.txt", timeout=10.0)
        assert read_res.exit_code == 0, read_res.stderr
        assert read_res.stdout.strip() == "from-host-under-policy"

        write_res = await policy_sandbox.execute(
            "echo guest-wrote-this > /mnt/policy-host/guest.txt", timeout=10.0
        )
        assert write_res.exit_code == 0, write_res.stderr
        assert (policy_mount_dir / "guest.txt").read_text().strip() == "guest-wrote-this"

    @pytest.mark.asyncio
    async def test_guest_forward_works_under_default_deny_policy(self, policy_sandbox):
        url = f"http://{NetworkConstants.GUESTFWD_DEFAULT_IP}:{GUEST_FWD_PORT}/ping"
        res = await policy_sandbox.execute(f"{_FETCH} fetch {url}", timeout=15.0)
        assert res.exit_code == 0, res.stderr
        assert res.stdout.strip() == "host-ok:/ping"

    @pytest.mark.asyncio
    async def test_default_deny_blocks_unlisted_domain_and_raw_ip(self, policy_sandbox):
        res_domain = await policy_sandbox.execute(
            f"{_FETCH} fetch http://neverssl.com/ >/dev/null", timeout=15.0
        )
        assert res_domain.exit_code != 0

        res_ip = await policy_sandbox.execute(
            f"{_FETCH} fetch http://1.1.1.1/ >/dev/null", timeout=15.0
        )
        assert res_ip.exit_code != 0

    @pytest.mark.asyncio
    async def test_imds_ssrf_blocked(self, policy_sandbox):
        res = await policy_sandbox.execute(
            f"{_FETCH} fetch http://169.254.169.254/latest/meta-data/ >/dev/null", timeout=15.0
        )
        assert res.exit_code != 0

    @pytest.mark.asyncio
    async def test_allowlisted_domain_succeeds_and_unlisted_port_blocked(self, policy_sandbox):
        # example.com resolves to a synthetic 198.18.x.y fake-IP.
        dns_res = await policy_sandbox.execute("getent hosts example.com", timeout=10.0)
        assert dns_res.exit_code == 0, dns_res.stderr
        fake_ip = dns_res.stdout.split()[0]
        assert fake_ip.startswith("198.18.") or fake_ip.startswith("198.19."), (
            f"expected fake-IP in 198.18.0.0/15, got {fake_ip}"
        )

        # Port 80 is allowed -> real response from example.com.
        ok_res = await policy_sandbox.execute(f"{_FETCH} fetch http://example.com/", timeout=15.0)
        assert ok_res.exit_code == 0, ok_res.stderr
        assert "example" in ok_res.stdout.lower()

        # Port 8080 is NOT in EgressRule.ports=[80, 443] -> refused.
        port_res = await policy_sandbox.execute(
            f"{_FETCH} fetch http://example.com:8080/ >/dev/null", timeout=15.0
        )
        assert port_res.exit_code != 0

    @pytest.mark.asyncio
    async def test_http_host_domain_fronting_blocked(self, policy_sandbox):
        # First verify raw HTTP over nc with a matching Host header reaches upstream.
        ok_script = (
            "IP=$(getent hosts example.com | awk '{print $1}'); "
            "printf 'GET / HTTP/1.1\\r\\nHost: example.com\\r\\n"
            "Connection: close\\r\\n\\r\\n' "
            '| nc -w 5 "$IP" 80'
        )
        ok_res = await policy_sandbox.execute(ok_script, timeout=15.0)
        assert "HTTP/1." in ok_res.stdout, f"expected matching Host to reach upstream: {ok_res}"

        before_events = len(await policy_sandbox.get_network_events())

        # Now send an HTTP request to the same fake-IP with a spoofed Host header.
        spoof_script = (
            "IP=$(getent hosts example.com | awk '{print $1}'); "
            "printf 'GET / HTTP/1.1\\r\\nHost: evil.example.org\\r\\n"
            "Connection: close\\r\\n\\r\\n' "
            '| nc -w 5 "$IP" 80'
        )
        spoof_res = await policy_sandbox.execute(spoof_script, timeout=15.0)
        assert "HTTP/" not in spoof_res.stdout, f"spoofed Host reached upstream: {spoof_res.stdout}"

        new_events = (await policy_sandbox.get_network_events())[before_events:]
        assert any(
            not e.allowed
            and e.direction == "egress"
            and e.target == "evil.example.org"
            and "host" in e.reason.lower()
            for e in new_events
        ), f"expected host-mismatch denial event, got {new_events}"

    @pytest.mark.asyncio
    async def test_ingress_allow_from_and_dynamic_lifecycle(self, policy_sandbox):
        bindings = await policy_sandbox.list_ingress()
        boot_web = next(b for b in bindings if b.id == "boot-web")
        assert boot_web.host_port > 0

        # Allowed loopback client succeeds.
        with socket.create_connection(("127.0.0.1", boot_web.host_port), timeout=5) as sock:
            data = sock.recv(1024)
        assert data.strip() == b"guest-ingress-ok"

        # Dynamically add an ingress rule whose allow_from excludes 127.0.0.1.
        denied_binding = await policy_sandbox.add_ingress(
            IngressRule(
                id="denied-src",
                guest_port=GUEST_INGRESS_PORT,
                host_port=0,
                allow_from=["203.0.113.0/24"],
            )
        )
        try:
            with socket.create_connection(
                ("127.0.0.1", denied_binding.host_port), timeout=5
            ) as sock:
                sock.settimeout(2.0)
                try:
                    data = sock.recv(1024)
                except (ConnectionResetError, TimeoutError):
                    data = b""
            assert data == b"", f"expected denied source CIDR to receive nothing, got {data!r}"
        finally:
            await policy_sandbox.remove_ingress(denied_binding.id)

        # Listener must be closed after remove_ingress().
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", denied_binding.host_port), timeout=2)

    @pytest.mark.asyncio
    async def test_live_policy_hot_update_and_audit_events(self, policy_sandbox):
        try:
            # Swap policy to deny example.com and replace ingress boot-web -> hot-web.
            await policy_sandbox.update_network_policy(
                NetworkPolicy(
                    egress=[EgressRule(domains=["iana.org"], ports=[80])],
                    ingress=[
                        IngressRule(
                            id="hot-web",
                            guest_port=GUEST_INGRESS_PORT,
                            host_port=0,
                            allow_from=["127.0.0.1/32"],
                        )
                    ],
                )
            )
            blocked = await policy_sandbox.execute(
                f"{_FETCH} fetch http://example.com/ >/dev/null", timeout=15.0
            )
            assert blocked.exit_code != 0

            bindings = await policy_sandbox.list_ingress()
            ids = {b.id for b in bindings}
            assert "hot-web" in ids and "boot-web" not in ids
            hot_web = next(b for b in bindings if b.id == "hot-web")
            with socket.create_connection(("127.0.0.1", hot_web.host_port), timeout=5) as sock:
                assert sock.recv(1024).strip() == b"guest-ingress-ok"

            # And audit events captured both allow and deny decisions.
            events = await policy_sandbox.get_network_events()
            assert len(events) > 0
            assert any(e.allowed for e in events)
            assert any(not e.allowed for e in events)
        finally:
            await policy_sandbox.update_network_policy(initial_policy())
