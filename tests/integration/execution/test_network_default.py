"""Tests for default network behavior (default NetworkPolicy.deny_all())."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from quicksand import NetworkPolicy

_FETCH = (
    'fetch() { if command -v curl >/dev/null 2>&1; then curl -sS --max-time 5 "$1"; '
    'else wget -qO- -T 5 "$1"; fi; }; '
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


@pytest.mark.integration
class TestNetworkDefault:
    """Default network tests using shared sandbox (default NetworkPolicy.deny_all())."""

    @pytest.mark.asyncio
    async def test_mounts_only_blocks_external(self, shared_sandbox):
        """Default NetworkPolicy.deny_all() denies TCP egress and DNS until permitted."""

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = b"default-net-control"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                pass

        server = HTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # 1. Under default NetworkPolicy.deny_all(), raw TCP egress to a public IP is
            # rejected by default egress deny and recorded as a denied egress audit event.
            tcp_res = await shared_sandbox.execute(
                f"{_FETCH} fetch http://1.1.1.1:80/", timeout=10.0
            )
            assert tcp_res.exit_code != 0

            # 2. DNS lookups are also refused under default NetworkPolicy.deny_all().
            dns_res = await shared_sandbox.execute(
                f'{_RESOLVE_FAKE_IP} ip=$(resolve_fake_ip localhost); test -n "$ip"',
                timeout=10.0,
            )
            assert dns_res.exit_code != 0

            events = await shared_sandbox.network.events()
            assert any(
                e.direction == "egress"
                and e.protocol == "tcp"
                and e.target == "1.1.1.1"
                and e.port == 80
                and not e.allowed
                and e.reason == "default egress deny"
                for e in events
            ), f"expected default egress deny audit event for 1.1.1.1:80, got {events}"
            assert any(
                e.direction == "dns" and e.target == "localhost" and not e.allowed for e in events
            ), f"expected denied DNS audit event for localhost, got {events}"

            # 3. Positive control: temporarily allowing localhost pinned to 127.0.0.1/32
            #    via scoped egress controller proves the guest TCP/DNS path through
            #    quicksand-net is live and healthy.
            async with shared_sandbox.network.egress.allow(
                "localhost", cidrs="127.0.0.1/32", ports=port
            ):
                ok_res = await shared_sandbox.execute(
                    f'{_FETCH} {_RESOLVE_FAKE_IP} ip=$(resolve_fake_ip localhost) && fetch "http://$ip:{port}/"',
                    timeout=10.0,
                )
            assert ok_res.exit_code == 0, ok_res.stderr
            assert ok_res.stdout.strip() == "default-net-control"
        finally:
            await shared_sandbox.network.update(NetworkPolicy.deny_all())
            server.shutdown()
            server.server_close()
