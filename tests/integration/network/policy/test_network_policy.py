"""End-to-end VM integration tests for host-enforced NetworkPolicy via quicksand-net."""

from __future__ import annotations

import os
import socket
from pathlib import Path

import pytest
from quicksand import LAN, PUBLIC, Egress, Forward, Guest, Host, Ingress, NetworkPolicy
from quicksand_core._types import NetworkConstants

from .conftest import GUEST_FWD_PORT, GUEST_INGRESS_PORT, initial_policy

_FETCH = (
    'fetch() { if command -v curl >/dev/null 2>&1; then curl -sS --max-time 8 "$1"; '
    'else wget -qO- -T 8 "$1"; fi; }; '
)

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


_SEND_RAW_TCP = (
    "send_raw_tcp() { "
    "if command -v nc >/dev/null 2>&1; then "
    'nc -w 5 "$1" "$2"; '
    "elif command -v python3 >/dev/null 2>&1; then "
    "python3 -c 'import socket,sys; s=socket.create_connection((sys.argv[1],int(sys.argv[2])),5); "
    "s.settimeout(5); s.sendall(sys.stdin.buffer.read()); "
    'out=b"";\n'
    "while True:\n"
    " try:\n  c=s.recv(4096)\n except OSError:\n  break\n"
    " if not c: break\n out+=c\n"
    'sys.stdout.buffer.write(out)\' "$1" "$2"; '
    "else "
    "perl -MSocket -e 'my($h,$p)=@ARGV;local $/;my $in=<STDIN>;"
    "socket(my $s,PF_INET,SOCK_STREAM,0) or exit 1;"
    "connect($s,sockaddr_in($p,inet_aton($h))) or exit 1;"
    "send($s,$in,0);"
    'while(1){vec(my $r="",fileno($s),1)=1;last unless select($r,undef,undef,5)>0;'
    'my $b="";my $n=sysread($s,$b,4096);last unless $n;print $b}\' "$1" "$2"; '
    "fi; }; "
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
        after_domain = max((e.seq for e in await policy_sandbox.network.events()), default=0)
        res_domain = await policy_sandbox.execute(
            f"{_FETCH} fetch http://neverssl.com/ >/dev/null", timeout=15.0
        )
        assert res_domain.exit_code != 0
        domain_events = [e for e in await policy_sandbox.network.events() if e.seq > after_domain]
        assert any(
            not e.allowed
            and e.direction == "dns"
            and e.target == "neverssl.com"
            and "default" in e.reason.lower()
            for e in domain_events
        ), f"expected DNS default-deny event for neverssl.com, got {domain_events}"

        after_ip = max((e.seq for e in await policy_sandbox.network.events()), default=0)
        res_ip = await policy_sandbox.execute(
            f"{_FETCH} fetch http://1.1.1.1/ >/dev/null", timeout=15.0
        )
        assert res_ip.exit_code != 0
        ip_events = [e for e in await policy_sandbox.network.events() if e.seq > after_ip]
        assert any(
            not e.allowed
            and e.direction == "egress"
            and e.protocol == "tcp"
            and e.target == "1.1.1.1"
            and e.port == 80
            and "default" in e.reason.lower()
            for e in ip_events
        ), f"expected TCP default-deny event for 1.1.1.1:80, got {ip_events}"

    @pytest.mark.asyncio
    async def test_block_private_under_permissive_policy_and_cidr_override(
        self, policy_sandbox, host_http_server
    ):
        target_port = host_http_server.server_port
        try:
            # Under Egress.allow(PUBLIC), both IMDS (link-local/private) and a domain
            # resolving to host loopback 127.0.0.1 must be rejected.
            await policy_sandbox.network.update(
                NetworkPolicy(
                    Egress.allow(PUBLIC),
                    *initial_policy().ingress,
                )
            )
            after_imds = max((e.seq for e in await policy_sandbox.network.events()), default=0)
            imds_res = await policy_sandbox.execute(
                f"{_FETCH} fetch http://169.254.169.254/latest/meta-data/ >/dev/null",
                timeout=15.0,
            )
            assert imds_res.exit_code != 0
            imds_events = [e for e in await policy_sandbox.network.events() if e.seq > after_imds]
            assert any(
                not e.allowed
                and e.direction == "egress"
                and e.target == "169.254.169.254"
                and "private" in e.reason.lower()
                for e in imds_events
            ), f"expected private/reserved IP denial for IMDS, got {imds_events}"

            after_priv = max((e.seq for e in await policy_sandbox.network.events()), default=0)
            priv_res = await policy_sandbox.execute(
                f"{_RESOLVE_FAKE_IP}{_FETCH}"
                'IP=$(resolve_fake_ip localhost); test -n "$IP" && '
                f'fetch "http://$IP:{target_port}/blocked-priv" >/dev/null',
                timeout=15.0,
            )
            assert priv_res.exit_code != 0
            priv_events = [e for e in await policy_sandbox.network.events() if e.seq > after_priv]
            assert any(
                not e.allowed and e.direction == "egress" and "loopback" in e.reason.lower()
                for e in priv_events
            ), f"expected loopback denial for localhost->127.0.0.1, got {priv_events}"

            # Pinning the domain's resolved IP via resolved_in permits only that
            # specific loopback target while keeping other private ranges blocked.
            await policy_sandbox.network.update(
                NetworkPolicy(
                    Egress.allow("localhost", resolved_in="127.0.0.1/32", ports=target_port),
                    *initial_policy().ingress,
                )
            )
            override_res = await policy_sandbox.execute(
                f"{_RESOLVE_FAKE_IP}{_FETCH}"
                'IP=$(resolve_fake_ip localhost); test -n "$IP" && '
                f'fetch "http://$IP:{target_port}/private-override"',
                timeout=15.0,
            )
            assert override_res.exit_code == 0, override_res.stderr
            assert override_res.stdout.strip() == "host-ok:/private-override"
        finally:
            await policy_sandbox.network.update(initial_policy())

    @pytest.mark.asyncio
    async def test_allowlisted_domain_succeeds_and_unlisted_port_blocked(
        self, policy_sandbox, host_http_server
    ):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class _BlockedPortHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = b"blocked-port-reached\n"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args) -> None:
                pass

        allowed_port = host_http_server.server_port
        blocked_server = ThreadingHTTPServer(("127.0.0.1", 0), _BlockedPortHandler)
        blocked_port = blocked_server.server_port
        blocked_thread = threading.Thread(target=blocked_server.serve_forever, daemon=True)
        blocked_thread.start()
        try:
            # Controlled host-side HTTP server resolved via FakeIP DNS ("localhost"
            # -> 198.18.x.y -> host 127.0.0.1) keeps CI deterministic and offline-safe.
            # resolved_in pins localhost to 127.0.0.1/32 without opening raw IP egress.
            await policy_sandbox.network.update(
                NetworkPolicy(
                    Egress.allow("localhost", resolved_in="127.0.0.1/32", ports=allowed_port),
                    *initial_policy().ingress,
                )
            )
            dns_res = await policy_sandbox.execute(
                f"{_RESOLVE_FAKE_IP}resolve_fake_ip localhost", timeout=10.0
            )
            assert dns_res.exit_code == 0, dns_res.stderr
            fake_ip = dns_res.stdout.strip()
            assert fake_ip.startswith("198.18.") or fake_ip.startswith("198.19."), (
                f"expected fake-IP in 198.18.0.0/15, got {fake_ip!r}"
            )

            # Allowed port succeeds through FakeIP -> controlled host HTTP server.
            ok_res = await policy_sandbox.execute(
                f"{_FETCH} fetch http://{fake_ip}:{allowed_port}/controlled", timeout=15.0
            )
            assert ok_res.exit_code == 0, ok_res.stderr
            assert ok_res.stdout.strip() == "host-ok:/controlled"

            # Unlisted port on the same FakeIP is blocked by policy (a real HTTP
            # server is listening on blocked_port, and we verify the deny event).
            after_seq = max((e.seq for e in await policy_sandbox.network.events()), default=0)
            port_res = await policy_sandbox.execute(
                f"{_FETCH} fetch http://{fake_ip}:{blocked_port}/ >/dev/null", timeout=15.0
            )
            assert port_res.exit_code != 0
            deny_events = [e for e in await policy_sandbox.network.events() if e.seq > after_seq]
            assert any(
                not e.allowed and e.direction == "egress" and e.port == blocked_port
                for e in deny_events
            ), f"expected policy denial event on port {blocked_port}, got {deny_events}"
        finally:
            blocked_server.shutdown()
            blocked_server.server_close()
            blocked_thread.join(timeout=2)
            await policy_sandbox.network.update(initial_policy())

    @pytest.mark.asyncio
    async def test_full_policy_blocks_host_loopback(self, policy_sandbox, host_http_server):
        target_port = host_http_server.server_port
        try:
            # Even when PUBLIC and LAN are allowed with inspect_sni=False,
            # host loopback (127.0.0.1 via localhost) must remain blocked unless an
            # explicit loopback CIDR or resolved_in rule permits it.
            await policy_sandbox.network.update(
                NetworkPolicy(
                    Egress.allow(PUBLIC, LAN),
                    *initial_policy().ingress,
                    inspect_sni=False,
                )
            )
            after_seq = max((e.seq for e in await policy_sandbox.network.events()), default=0)
            res = await policy_sandbox.execute(
                f"{_RESOLVE_FAKE_IP}{_FETCH}"
                'IP=$(resolve_fake_ip localhost); test -n "$IP" && '
                f'fetch "http://$IP:{target_port}/blocked-full-loopback" >/dev/null',
                timeout=15.0,
            )
            assert res.exit_code != 0
            events = [e for e in await policy_sandbox.network.events() if e.seq > after_seq]
            assert any(
                not e.allowed and e.direction == "egress" and "loopback" in e.reason.lower()
                for e in events
            ), f"expected loopback denial under PUBLIC+LAN policy, got {events}"
        finally:
            await policy_sandbox.network.update(initial_policy())

    @pytest.mark.asyncio
    async def test_http_host_domain_fronting_blocked(self, policy_sandbox, host_port80_server):
        try:
            # resolved_in pins localhost to 127.0.0.1/32 while keeping L7 HTTP Host
            # inspection active before dialing 127.0.0.1.
            await policy_sandbox.network.update(
                NetworkPolicy(
                    Egress.allow("localhost", resolved_in="127.0.0.1/32", ports=80),
                    *initial_policy().ingress,
                )
            )
            dns_res = await policy_sandbox.execute(
                f"{_RESOLVE_FAKE_IP}resolve_fake_ip localhost", timeout=10.0
            )
            assert dns_res.exit_code == 0, dns_res.stderr
            fake_ip = dns_res.stdout.strip()
            assert fake_ip, "failed to resolve localhost via 10.0.2.3"

            # Positive path: matching Host header passes L7 HTTP inspection.
            after_ok = max((e.seq for e in await policy_sandbox.network.events()), default=0)
            ok_script = (
                f"{_SEND_RAW_TCP}"
                "printf 'GET /front-ok HTTP/1.1\\r\\nHost: localhost\\r\\n"
                "Connection: close\\r\\n\\r\\n' "
                f"| send_raw_tcp {fake_ip} 80"
            )
            ok_res = await policy_sandbox.execute(ok_script, timeout=15.0)
            if host_port80_server is not None:
                assert "HTTP/1." in ok_res.stdout and "host-ok:/front-ok" in ok_res.stdout, (
                    f"expected matching Host to reach controlled port-80 server: {ok_res}"
                )
            else:
                ok_events = [e for e in await policy_sandbox.network.events() if e.seq > after_ok]
                assert not any(
                    not e.allowed and "http host" in e.reason.lower() for e in ok_events
                ), f"matching Host should not fail L7 Host check: {ok_events}"

            after_spoof = max((e.seq for e in await policy_sandbox.network.events()), default=0)

            # Spoofed Host header to the same FakeIP port 80 must be rejected before dialing.
            spoof_script = (
                f"{_SEND_RAW_TCP}"
                "printf 'GET / HTTP/1.1\\r\\nHost: evil.example.org\\r\\n"
                "Connection: close\\r\\n\\r\\n' "
                f"| send_raw_tcp {fake_ip} 80"
            )
            spoof_res = await policy_sandbox.execute(spoof_script, timeout=15.0)
            assert "host-ok:" not in spoof_res.stdout, (
                f"spoofed Host reached upstream: {spoof_res.stdout}"
            )
            if "HTTP/" in spoof_res.stdout:
                assert "403" in spoof_res.stdout.splitlines()[0], (
                    f"expected 403 Forbidden for spoofed Host, got: {spoof_res.stdout}"
                )

            new_events = [e for e in await policy_sandbox.network.events() if e.seq > after_spoof]
            assert any(
                not e.allowed
                and e.direction == "egress"
                and e.target == "evil.example.org"
                and "host" in e.reason.lower()
                for e in new_events
            ), f"expected host-mismatch denial event, got {new_events}"
        finally:
            await policy_sandbox.network.update(initial_policy())

    @pytest.mark.skipif(
        os.environ.get("QUICKSAND_NET_LIVE_INTERNET") != "1",
        reason="Opt-in live public internet probe (set QUICKSAND_NET_LIVE_INTERNET=1)",
    )
    @pytest.mark.asyncio
    async def test_live_internet_domain_allowlist(self, policy_sandbox):
        ok_res = await policy_sandbox.execute(f"{_FETCH} fetch http://example.com/", timeout=15.0)
        assert ok_res.exit_code == 0, ok_res.stderr
        assert "example" in ok_res.stdout.lower()

    @pytest.mark.asyncio
    async def test_ingress_firewall_and_dynamic_forwards_lifecycle(self, policy_sandbox):
        bindings = await policy_sandbox.port_forwards.list()
        boot_web = next(b for b in bindings if b.id == "boot-web")
        assert boot_web.host_port > 0

        # Allowed loopback client succeeds under initial Ingress.allow("127.0.0.1/32").
        with socket.create_connection(("127.0.0.1", boot_web.host_port), timeout=5) as sock:
            data = sock.recv(1024)
        assert data.strip() == b"guest-ingress-ok"

        # Dynamically deny 127.0.0.1/32 via scoped Ingress rule; listener stays open
        # while connections from 127.0.0.1 are immediately rejected, then restored on exit.
        async with policy_sandbox.network.ingress.deny("127.0.0.1/32", ports=GUEST_INGRESS_PORT):
            with socket.create_connection(("127.0.0.1", boot_web.host_port), timeout=5) as sock:
                sock.settimeout(2.0)
                try:
                    data = sock.recv(1024)
                except (ConnectionResetError, TimeoutError):
                    data = b""
            assert data == b"", f"expected denied source CIDR to receive nothing, got {data!r}"

        # After exiting the scoped deny, 127.0.0.1 is allowed again.
        with socket.create_connection(("127.0.0.1", boot_web.host_port), timeout=5) as sock:
            assert sock.recv(1024).strip() == b"guest-ingress-ok"

        # Dynamically open a scoped host->guest Forward and verify it closes on exit.
        async with policy_sandbox.port_forwards.add(
            Forward(Host(0), Guest(GUEST_INGRESS_PORT), id="dyn-web")
        ) as dyn_binding:
            assert dyn_binding.host_port > 0
            with socket.create_connection(("127.0.0.1", dyn_binding.host_port), timeout=5) as sock:
                assert sock.recv(1024).strip() == b"guest-ingress-ok"
            closed_port = dyn_binding.host_port

        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", closed_port), timeout=2)

    @pytest.mark.asyncio
    async def test_live_policy_hot_update_and_audit_events(self, policy_sandbox):
        try:
            # Swap policy to deny example.com while allowing iana.org and scoped ingress.
            await policy_sandbox.network.update(
                NetworkPolicy(
                    Egress.allow("iana.org", ports=80),
                    Ingress.allow("127.0.0.1/32", ports=GUEST_INGRESS_PORT),
                    Ingress.deny(ports=GUEST_INGRESS_PORT),
                )
            )
            blocked = await policy_sandbox.execute(
                f"{_FETCH} fetch http://example.com/ >/dev/null", timeout=15.0
            )
            assert blocked.exit_code != 0

            # Replace boot-web forward dynamically via port_forwards API and verify traffic flows.
            async with policy_sandbox.port_forwards.add(
                Forward(Host(0), Guest(GUEST_INGRESS_PORT), id="hot-web")
            ) as hot_web:
                with socket.create_connection(("127.0.0.1", hot_web.host_port), timeout=5) as sock:
                    assert sock.recv(1024).strip() == b"guest-ingress-ok"

            # And audit events captured both allow and deny decisions, and since= works.
            events = await policy_sandbox.network.events()
            assert len(events) > 0
            assert any(e.allowed for e in events)
            assert any(not e.allowed for e in events)
            assert await policy_sandbox.network.events(since=events[-1].seq) == []
        finally:
            await policy_sandbox.network.update(initial_policy())
