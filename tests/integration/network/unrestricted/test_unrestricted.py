"""Tests for unrestricted network mode."""

from __future__ import annotations

import asyncio
import ipaddress
import os
from urllib.parse import urlsplit

import pytest

_FAKE_IP_NETWORK = ipaddress.IPv4Network("198.18.0.0/15")

_RESOLVE_FAKE_IP = (
    "resolve_fake_ip() { "
    "if command -v nslookup >/dev/null 2>&1; then "
    'nslookup "$1" 10.0.2.3 2>/dev/null '
    "| grep -oE '198\\.(18|19)\\.[0-9]+\\.[0-9]+' | head -n 1; "
    "elif command -v python3 >/dev/null 2>&1; then "
    'python3 -c \'import socket,struct,sys; n=sys.argv[1].strip("."); '
    'q=b"\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00"+'
    'b"".join(bytes([len(p)])+p.encode() for p in n.split("."))+b"\\x00\\x00\\x01\\x00\\x01"; '
    "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); "
    's.sendto(q,("10.0.2.3",53)); r,_=s.recvfrom(512); '
    'ip=".".join(map(str,r[-4:])) if (r[3]&15)==0 and struct.unpack("!H",r[6:8])[0]>=1 else ""; '
    'print(ip) if ip.startswith(("198.18.","198.19.")) else None\' "$1" 2>/dev/null; '
    "else "
    "perl -MSocket -e '$n=shift;$n=~s/\\.$//;"
    '$q=pack("n6",0x1234,0x0100,1,0,0,0).join("",map{pack("C/a*",$_)}split(/\\./,$n)).pack("Cn2",0,1,1);'
    "socket(my $s,PF_INET,SOCK_DGRAM,0) or exit 1;"
    'send($s,$q,0,sockaddr_in(53,inet_aton("10.0.2.3"))) or exit 1;'
    'vec(my $rin="",fileno($s),1)=1;select($rin,undef,undef,3)>0 or exit 1;'
    'recv($s,my $r,512,0) or exit 1;my($f,$a)=unpack("x2n x2n",$r);'
    'if(($f&15)==0&&$a>=1&&length($r)>=4){my $ip=join(".",unpack("C4",substr($r,-4)));'
    'print "$ip\\n" if $ip=~/^198\\.(18|19)\\./}\' "$1" 2>/dev/null; '
    "fi; }; "
)


async def _wait_for_network(sandbox, timeout: float = 15.0) -> None:
    """Wait for guest networking to be ready (default route present).

    With virtio-serial, the agent connects before networking is up.
    """
    for _ in range(int(timeout / 0.5)):
        result = await sandbox.execute("ip route show default", timeout=5.0)
        if result.exit_code == 0 and "default" in result.stdout:
            return
        await asyncio.sleep(0.5)
    raise RuntimeError("guest network did not come up")


@pytest.mark.integration
@pytest.mark.slow
class TestUnrestrictedNetwork:
    """Unrestricted network tests using shared sandbox."""

    @pytest.mark.asyncio
    async def test_unrestricted_can_reach_external(
        self, shared_sandbox, host_non_loopback_http_server
    ):
        """Test that unrestricted network allows direct raw-IP TCP egress.

        Uses a job-owned HTTP server bound to the runner's non-loopback IPv4
        interface (outside 10.0.2.0/24) so required CI never depends on
        third-party internet availability.
        """
        await _wait_for_network(shared_sandbox)
        host_ip, host_port = host_non_loopback_http_server
        result = await shared_sandbox.execute(
            f"curl -sS --max-time 10 http://{host_ip}:{host_port}/raw-ip",
            timeout=15.0,
        )
        assert result.exit_code == 0, f"Direct IP HTTP failed: {result.stderr}"
        assert result.stdout.strip() == "unrestricted-ok:/raw-ip"

    @pytest.mark.asyncio
    async def test_dns_resolution(self, shared_sandbox, host_loopback_http_server):
        """Test that DNS resolution uses 10.0.2.3 and routes unrestricted HTTP egress."""
        await _wait_for_network(shared_sandbox)
        resolv = await shared_sandbox.execute("cat /etc/resolv.conf", timeout=5.0)
        assert resolv.exit_code == 0, f"Failed to read /etc/resolv.conf: {resolv.stderr}"
        assert "10.0.2.3" in resolv.stdout, (
            "Expected boot-configured 10.0.2.3 nameserver in /etc/resolv.conf, "
            f"got: {resolv.stdout!r}"
        )

        # Query 10.0.2.3 directly for localhost (always resolvable via the host
        # OS resolver without external internet access) and verify quicksand-net
        # allocates a synthetic 198.18.0.0/15 A address under PUBLIC+LAN policy.
        result = await shared_sandbox.execute(
            f"{_RESOLVE_FAKE_IP}resolve_fake_ip localhost",
            timeout=10.0,
        )
        assert result.exit_code == 0, f"DNS resolution failed: {result.stderr}"
        resolved_ip = result.stdout.strip()
        assert resolved_ip, "Expected synthetic 198.18.0.0/15 A address from 10.0.2.3"
        addr = ipaddress.ip_address(resolved_ip)
        assert isinstance(addr, ipaddress.IPv4Address) and addr in _FAKE_IP_NETWORK, (
            "Expected synthetic 198.18.0.0/15 A address from quicksand-net DNS, "
            f"got {resolved_ip!r}"
        )

        # Verify PUBLIC+LAN policy still enforces host-loopback protection even
        # when a real HTTP server is listening on 127.0.0.1 on the host.
        http_res = await shared_sandbox.execute(
            f"curl -sS --max-time 5 -H 'Host: localhost' "
            f"http://{resolved_ip}:{host_loopback_http_server}/loopback-probe",
            timeout=10.0,
        )
        assert http_res.exit_code != 0, (
            "PUBLIC+LAN policy must not expose host loopback services via localhost fake IP"
        )
        events = await shared_sandbox.network.events()
        assert any(
            not ev.allowed
            and ev.port == host_loopback_http_server
            and "loopback" in ev.reason.lower()
            for ev in events
        ), f"Expected host-loopback denial event on port {host_loopback_http_server}, got {events}"

    @pytest.mark.asyncio
    @pytest.mark.skipif(
        os.environ.get("QUICKSAND_NET_PUBLIC_INTERNET") != "1",
        reason="Set QUICKSAND_NET_PUBLIC_INTERNET=1 to run public internet egress smoke tests",
    )
    async def test_public_internet_smoke(self, shared_sandbox):
        """Opt-in smoke test verifying public DNS + HTTPS egress to external endpoints."""
        await _wait_for_network(shared_sandbox)

        raw_ip_res = await shared_sandbox.execute(
            "curl -s -o /dev/null -w '%{http_code}' --max-time 10 https://1.1.1.1",
            timeout=15.0,
        )
        assert raw_ip_res.exit_code == 0, f"Direct IP HTTPS failed: {raw_ip_res.stderr}"
        raw_code = raw_ip_res.stdout.strip()
        assert raw_code.isdigit() and 200 <= int(raw_code) < 500, (
            f"Unexpected HTTP code from 1.1.1.1: {raw_code!r}"
        )

        dns_res = await shared_sandbox.execute("getent hosts google.com", timeout=10.0)
        assert dns_res.exit_code == 0, f"DNS resolution failed: {dns_res.stderr}"
        lines = [line.split() for line in dns_res.stdout.splitlines() if line.strip()]
        has_fake_ip = False
        for fields in lines:
            if len(fields) < 2:
                continue
            try:
                addr = ipaddress.ip_address(fields[0])
            except ValueError:
                continue
            is_fake = isinstance(addr, ipaddress.IPv4Address) and addr in _FAKE_IP_NETWORK
            if is_fake and any(
                (h := urlsplit(f"//{tok.rstrip('.').lower()}").hostname)
                and (h == "google.com" or h.endswith(".google.com"))
                for tok in fields[1:]
            ):
                has_fake_ip = True
                break
        assert has_fake_ip, (
            f"Expected synthetic 198.18.0.0/15 for google.com, got:\n{dns_res.stdout}"
        )

        https_res = await shared_sandbox.execute(
            "curl -s -o /dev/null -w '%{http_code}' --max-time 10 https://google.com",
            timeout=15.0,
        )
        assert https_res.exit_code == 0, f"curl failed: {https_res.stderr}"
        http_code = https_res.stdout.strip()
        assert http_code in ("200", "301", "302"), f"Unexpected HTTP code: {http_code}"
