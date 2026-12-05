"""Unit tests for host-enforced network policy types, QEMU args, and HostNetStack."""

from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from pydantic import ValidationError
from quicksand import (
    EgressRule,
    Forward,
    Guest,
    Host,
    IngressRule,
    NetworkController,
    NetworkPolicy,
    NetworkProtocol,
    RuleAction,
    Sandbox,
    SandboxConfig,
)
from quicksand_core.host import Accelerator
from quicksand_core.host.netstack import (
    HostNetStack,
    NetStackEndpoint,
    _serialize_ingress,
    _serialize_policy,
)
from quicksand_core.host.smb import QuicksandSMBTCPServer
from quicksand_core.qemu.platform import RuntimeInfo, get_platform_config


class TestPolicyValidation:
    """Validation and normalization of EgressRule, IngressRule, and NetworkPolicy."""

    def test_egress_rule_normalizes_domains_and_cidrs(self):
        rule = EgressRule(
            domains=["  Example.COM. ", "*.GitHub.COM", "*"],
            cidrs=[
                "1.1.1.1",
                "2001:db8::1",
                "10.20.0.5/16",
                "::ffff:127.0.0.1/128",
                "::ffff:10.1.2.0/104",
            ],
            ports=[80, 443],
            protocol=NetworkProtocol.TCP,
        )
        assert rule.domains == ("example.com", "*.github.com", "*")
        assert rule.cidrs == (
            "1.1.1.1/32",
            "2001:db8::1/128",
            "10.20.0.0/16",
            "127.0.0.1/32",
            "10.0.0.0/8",
        )
        assert rule.ports == (80, 443)
        assert rule.action is RuleAction.ALLOW
        assert rule.protocol is NetworkProtocol.TCP

    def test_policy_models_are_immutable_and_forbid_extra_fields(self):
        rule = EgressRule(domains=["example.com"], ports=[443])
        assert isinstance(rule.domains, tuple)
        with pytest.raises(ValidationError):
            rule.action = RuleAction.DENY  # type: ignore[misc]
        with pytest.raises(ValidationError):
            EgressRule.model_validate({"domain": ["example.com"]})

        ing = IngressRule(id="web", guest_port=8080)
        with pytest.raises(ValidationError):
            ing.guest_port = 9090  # type: ignore[misc]
        with pytest.raises(ValidationError):
            IngressRule.model_validate({"guest_port": 80, "guest_addr": "10.0.2.15"})

        policy = NetworkPolicy([rule, ing])
        assert isinstance(policy.rules, tuple)
        assert isinstance(policy.egress, tuple)
        assert isinstance(policy.ingress, tuple)
        with pytest.raises(ValidationError):
            policy.default_egress = RuleAction.ALLOW  # type: ignore[misc]
        with pytest.raises(ValidationError):
            NetworkPolicy.model_validate({"unknown_field": True})
        with pytest.raises(ValidationError):
            NetworkPolicy.model_validate({"egress": [rule]})

    def test_egress_rule_requires_selector(self):
        with pytest.raises(ValidationError, match="at least one domain or CIDR"):
            EgressRule(ports=[443])

    @pytest.mark.parametrize(
        "bad_domain",
        ["", "   ", "https://example.com", "example.com/path", "foo.*.com", "a*b.com", "*."],
    )
    def test_egress_rule_rejects_invalid_domains(self, bad_domain: str):
        with pytest.raises(ValidationError):
            EgressRule(domains=[bad_domain])

    @pytest.mark.parametrize("bad_port", [0, -1, 65536, True, False])
    def test_egress_rule_rejects_invalid_ports(self, bad_port: int):
        with pytest.raises(ValidationError):
            EgressRule(domains=["example.com"], ports=[bad_port])

    def test_ingress_rule_rejects_boolean_ports(self):
        with pytest.raises(ValidationError):
            IngressRule(guest_port=True)
        with pytest.raises(ValidationError):
            IngressRule(guest_port=80, host_port=True)
        with pytest.raises(ValidationError):
            IngressRule(guest_port=80, host_port=False)

    def test_egress_rule_rejects_invalid_cidr(self):
        with pytest.raises(ValidationError):
            EgressRule(cidrs=["not-an-ip"])

    @pytest.mark.parametrize("zoned", ["fe80::a%en0/64", "fe80::1%en0"])
    def test_cidr_selectors_reject_ipv6_zone_ids(self, zoned: str):
        with pytest.raises(ValidationError, match="zone"):
            EgressRule(cidrs=[zoned])
        with pytest.raises(ValidationError, match="zone"):
            IngressRule(guest_port=80, allow_from=[zoned])

    def test_nat64_prefix_rejects_ipv6_zone_id_while_bind_address_allows_zone(self):
        with pytest.raises(ValidationError, match="zone"):
            NetworkPolicy(nat64_prefixes=["64:ff9b::%en0/96"])
        bind_rule = IngressRule(guest_port=80, host_address="fe80::1%en0")
        assert bind_rule.host_address == "fe80::1%en0"

    def test_ingress_rule_validation_and_normalization(self):
        rule = IngressRule(
            id="web_1-ok",
            guest_port=8080,
            guest_address="10.0.2.15",
            host_port=0,
            host_address="127.0.0.1",
            protocol="tcp",
            allow_from=["127.0.0.1", "10.0.0.5/24"],
        )
        assert rule.host_port == 0
        assert rule.guest_address == "10.0.2.15"
        assert rule.allow_from == ("127.0.0.1/32", "10.0.0.0/24")

        with pytest.raises(ValidationError):
            IngressRule(guest_port=0)
        with pytest.raises(ValidationError):
            IngressRule(guest_port=80, host_port=70000)
        with pytest.raises(ValidationError):
            IngressRule(guest_port=80, host_address="not-an-ip")
        with pytest.raises(ValidationError):
            IngressRule(guest_port=80, guest_address="::1")
        with pytest.raises(ValidationError):
            IngressRule(guest_port=80, allow_from=["bad-cidr"])

    @pytest.mark.parametrize(
        "bad_id",
        ["   ", "_quicksand_agent", "_quicksand_x", "a/b", "../x", "a b", "x?y=1"],
    )
    def test_ingress_rule_rejects_invalid_or_reserved_ids(self, bad_id: str):
        with pytest.raises(ValidationError):
            IngressRule(id=bad_id, guest_port=80)

    def test_network_policy_rejects_duplicate_ingress_ids(self):
        with pytest.raises(ValidationError, match="Duplicate ingress rule id"):
            NetworkPolicy(
                [
                    IngressRule(id="dup", guest_port=8000, host_port=0),
                    IngressRule(id="dup", guest_port=8001, host_port=0),
                ]
            )

    def test_network_policy_container_forms_and_presets(self):
        e1 = EgressRule(domains=["pypi.org"], ports=[443])
        i1 = IngressRule(id="web", guest_port=8000, host_port=0)
        e2 = EgressRule(action=RuleAction.DENY, domains=["bad.example"])

        p_list = NetworkPolicy([e1, i1, e2])
        p_varargs = NetworkPolicy(e1, i1, e2)
        p_kw = NetworkPolicy(rules=[e1, i1, e2])
        assert p_list == p_varargs == p_kw
        assert len(p_list) == 3
        assert list(p_list) == [e1, i1, e2]
        assert p_list[0] == e1
        assert p_list[1:] == (i1, e2)
        assert i1 in p_list
        assert p_list.egress == (e1, e2)
        assert p_list.ingress == (i1,)

        # Single positional rule works too.
        p_single = NetworkPolicy(e1)
        assert list(p_single) == [e1]

        # Reject passing rules both positionally and by keyword.
        with pytest.raises(TypeError, match="both positionally and by keyword"):
            NetworkPolicy([e1], rules=[e2])  # ty: ignore[no-matching-overload]

        # model_dump / model_validate roundtrip preserves ordered mixed rules.
        dumped = p_list.model_dump()
        restored = NetworkPolicy.model_validate(dumped)
        assert restored == p_list

        # Presets replace NetworkMode.
        assert NetworkPolicy.NONE.enabled is False
        assert NetworkPolicy.MOUNTS_ONLY.enabled is True
        assert NetworkPolicy.MOUNTS_ONLY.default_egress is RuleAction.DENY
        assert len(NetworkPolicy.MOUNTS_ONLY) == 0
        assert NetworkPolicy.FULL.enabled is True
        assert NetworkPolicy.FULL.default_egress is RuleAction.ALLOW
        assert NetworkPolicy.FULL.block_private is False
        assert NetworkPolicy.FULL.inspect_sni is False

        # NetworkPolicy(enabled=False) rejects rules, default_egress=ALLOW, and nat64_prefixes.
        with pytest.raises(ValidationError, match="enabled=False"):
            NetworkPolicy([e1], enabled=False)
        with pytest.raises(ValidationError, match="enabled=False"):
            NetworkPolicy(enabled=False, default_egress=RuleAction.ALLOW)
        with pytest.raises(ValidationError, match="enabled=False"):
            NetworkPolicy(enabled=False, nat64_prefixes=["2606:4700:6464::/96"])


class TestSandboxConfigNetworkPolicy:
    """SandboxConfig integration with NetworkPolicy."""

    def test_default_is_mounts_only_and_presets_work(self):
        cfg_default = SandboxConfig(image="alpine")
        assert cfg_default.network == NetworkPolicy.MOUNTS_ONLY

        cfg_none = SandboxConfig(image="alpine", network=NetworkPolicy.NONE)
        assert cfg_none.network == NetworkPolicy.NONE

        cfg_full = SandboxConfig(image="alpine", network=NetworkPolicy.FULL)
        assert cfg_full.network == NetworkPolicy.FULL

    def test_allows_multiple_ephemeral_ingress_ports(self):
        cfg = SandboxConfig(
            image="alpine",
            network=NetworkPolicy(
                [
                    IngressRule(guest_port=8000, host_port=0),
                    IngressRule(guest_port=8001, host_port=0),
                ]
            ),
        )
        assert len(cfg.network.ingress) == 2

    def test_rejects_duplicate_ingress_host_ports(self):
        with pytest.raises(ValidationError, match="Duplicate ingress listener"):
            SandboxConfig(
                image="alpine",
                network=NetworkPolicy(
                    [
                        IngressRule(guest_port=8000, host_port=18080),
                        IngressRule(guest_port=8001, host_port=18080),
                    ]
                ),
            )

    def test_rejects_collision_between_port_forward_and_ingress(self):
        with pytest.raises(ValidationError, match="Duplicate ingress listener"):
            SandboxConfig(
                image="alpine",
                port_forwards=[Forward(Host(18080), Guest(80))],
                network=NetworkPolicy([IngressRule(guest_port=8000, host_port=18080)]),
            )

    def test_allows_same_port_for_different_protocols(self):
        cfg = SandboxConfig(
            image="alpine",
            network=NetworkPolicy(
                [
                    IngressRule(guest_port=5353, host_port=15353, protocol="tcp"),
                    IngressRule(guest_port=5353, host_port=15353, protocol="udp"),
                ]
            ),
        )
        assert len(cfg.network.ingress) == 2


class TestQemuNetdevStreamArgs:
    """PlatformConfig builds -netdev stream args when netstack_endpoint is provided."""

    def _build_cmd(
        self,
        endpoint: NetStackEndpoint | None,
        *,
        policy: NetworkPolicy = NetworkPolicy.MOUNTS_ONLY,
    ) -> list[str]:
        platform = get_platform_config()
        runtime = RuntimeInfo(
            qemu_binary=Path("/usr/bin/qemu-system-fake"),
            qemu_img=Path("/usr/bin/qemu-img"),
            runtime_dir=Path("/usr/bin"),
        )
        config = SandboxConfig(
            image="alpine",
            network=policy,
        )
        return platform.build_qemu_command(
            config=config,
            runtime_info=runtime,
            kernel_path=None,
            initrd_path=None,
            overlay_path=Path("/tmp/overlay.qcow2"),
            agent_port=20001,
            agent_token="tok",
            accelerator=Accelerator.TCG,
            netstack_endpoint=endpoint,
        )

    def test_unix_stream_endpoint_and_comma_escaping(self):
        cmd = self._build_cmd(NetStackEndpoint(network="unix", address="/tmp/a,b/net.sock"))
        idx = cmd.index("-netdev")
        assert cmd[idx + 1] == "stream,id=net0,addr.type=unix,addr.path=/tmp/a,,b/net.sock"
        assert not any(arg.startswith("user,id=net0") for arg in cmd)

    def test_tcp_stream_endpoint(self):
        cmd = self._build_cmd(NetStackEndpoint(network="tcp", address="127.0.0.1:45678"))
        idx = cmd.index("-netdev")
        assert cmd[idx + 1] == "stream,id=net0,addr.type=inet,addr.host=127.0.0.1,addr.port=45678"

    def test_network_none_emits_nic_none(self):
        cmd = self._build_cmd(None, policy=NetworkPolicy.NONE)
        idx = cmd.index("-nic")
        assert cmd[idx + 1] == "none"
        assert "-netdev" not in cmd

    def test_enabled_network_without_endpoint_fails_closed(self):
        for preset in (NetworkPolicy.MOUNTS_ONLY, NetworkPolicy.FULL):
            with pytest.raises(ValueError, match="netstack_endpoint is required"):
                self._build_cmd(None, policy=preset)


class TestWireSerializationAndMixinGuards:
    """Wire serialization, SMB TCP stop behavior, and NetworkController guard errors."""

    def test_wire_serialization_matches_go_contract(self):
        policy = NetworkPolicy(
            [
                EgressRule(
                    action=RuleAction.ALLOW,
                    domains=["pypi.org"],
                    ports=[443],
                    protocol=NetworkProtocol.TCP,
                )
            ],
            default_egress=RuleAction.DENY,
            block_private=True,
            nat64_prefixes=["2606:4700:6464::1/96"],
            inspect_sni=False,
        )
        assert _serialize_policy(policy) == {
            "default_egress": "deny",
            "block_private": True,
            "nat64_prefixes": ["2606:4700:6464::/96"],
            "inspect_sni": False,
            "egress": [
                {
                    "action": "allow",
                    "domains": ["pypi.org"],
                    "cidrs": [],
                    "ports": [443],
                    "protocol": "tcp",
                }
            ],
        }

        ing = IngressRule(
            id="web",
            guest_port=8080,
            guest_address="10.0.2.20",
            host_port=0,
            host_address="127.0.0.1",
            protocol="tcp",
            allow_from=["127.0.0.1/32"],
        )
        assert _serialize_ingress(ing) == {
            "id": "web",
            "protocol": "tcp",
            "host_address": "127.0.0.1",
            "host_port": 0,
            "guest_port": 8080,
            "guest_address": "10.0.2.20",
            "allow_from": ["127.0.0.1/32"],
        }

    def test_smb_tcp_server_stops_cleanly_without_clients(self):
        server = QuicksandSMBTCPServer()
        server.start()
        try:
            assert server.port > 0
            assert server._accept_thread is not None
            assert server._accept_thread.is_alive()
        finally:
            server.stop()
        assert server.port == 0
        assert server._accept_thread is None

    @pytest.mark.asyncio
    async def test_sandbox_network_controller_guards(self):
        sb = Sandbox(image="alpine", network=NetworkPolicy.MOUNTS_ONLY)
        assert isinstance(sb.network, NetworkController)
        assert sb.network.policy == NetworkPolicy.MOUNTS_ONLY
        with pytest.raises(RuntimeError, match="running"):
            await sb.network.update(NetworkPolicy.FULL)
        with pytest.raises(ValueError, match=r"NetworkPolicy\.NONE"):
            await sb.network.update(NetworkPolicy.NONE)
        with pytest.raises(RuntimeError, match="running"):
            await sb.network.add_ingress(IngressRule(guest_port=80))
        with pytest.raises(RuntimeError, match="running"):
            await sb.network.remove_ingress("web")
        with pytest.raises(RuntimeError, match="running"):
            await sb.network.list_ingress()
        with pytest.raises(RuntimeError, match="running"):
            await sb.network.events()

        sb_none = Sandbox(image="alpine", network=NetworkPolicy.NONE)
        assert sb_none.network.policy == NetworkPolicy.NONE
        with pytest.raises(RuntimeError, match=r"NetworkPolicy\.NONE"):
            await sb_none.network.list_ingress()
        with pytest.raises(RuntimeError, match=r"NetworkPolicy\.NONE"):
            await sb_none.network.events()


class TestHostNetStackLive:
    """Direct sidecar lifecycle and authenticated control API tests against quicksand-net."""

    @pytest.mark.asyncio
    async def test_start_control_api_reconcile_and_stop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from quicksand_net import get_binary_path

        try:
            binary = get_binary_path()
        except FileNotFoundError:
            if os.environ.get("QUICKSAND_NET_REQUIRE_LIVE") == "1":
                raise
            pytest.skip("quicksand-net binary not built in this environment")

        # Proxy environment variables must not intercept loopback control-API traffic.
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:1")
        monkeypatch.delenv("NO_PROXY", raising=False)

        # Use a deep work_dir to also exercise the POSIX short-socket path fallback.
        work_dir = tmp_path / ("long_segment_" * 7)
        work_dir.mkdir(parents=True)

        policy = NetworkPolicy(
            [
                EgressRule(domains=["example.com"], ports=[443]),
                IngressRule(id="init-web", guest_port=8000, host_port=0),
            ]
        )
        stack = HostNetStack(
            policy,
            work_dir,
            agent_port=20001,
            extra_ingress=[
                IngressRule(
                    id="hostfwd-0",
                    guest_port=8080,
                    host_port=0,
                    allow_from=["127.0.0.1/32"],
                )
            ],
            binary_path=binary,
        )
        endpoint = stack.start()
        try:
            assert stack.is_running
            assert endpoint.network in ("unix", "tcp")
            if os.name != "nt":
                assert endpoint.network == "unix"

            # Unauthenticated control API call must be rejected with 401.
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            req = urllib.request.Request(f"{stack.control_url}/events")
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                opener.open(req, timeout=5)
            assert exc_info.value.code == 401

            # Internal _quicksand_agent is hidden; init-web and hostfwd-0 are visible.
            bindings = await stack.list_ingress()
            assert {b.id for b in bindings} == {"init-web", "hostfwd-0"}
            init_web = next(b for b in bindings if b.id == "init-web")
            assert init_web.host_port > 0

            # Dynamic ingress add/remove works and binds an ephemeral port.
            added = await stack.add_ingress(
                IngressRule(id="dyn", guest_port=9000, host_port=0, allow_from=["127.0.0.1/32"])
            )
            assert added.id == "dyn"
            assert added.host_port > 0
            with socket.create_connection(("127.0.0.1", added.host_port), timeout=2):
                pass

            # remove_ingress rejects empty/invalid/reserved IDs before touching the network.
            with pytest.raises(ValueError):
                await stack.remove_ingress("")
            with pytest.raises(ValueError):
                await stack.remove_ingress("_quicksand_agent")
            with pytest.raises(ValueError):
                await stack.remove_ingress("../bad")

            await stack.remove_ingress("dyn")
            assert {b.id for b in await stack.list_ingress()} == {"init-web", "hostfwd-0"}

            # Live policy update reconciles policy.ingress while keeping hostfwd-0 intact.
            updated = NetworkPolicy(
                [
                    EgressRule(domains=["pypi.org"], ports=[443]),
                    IngressRule(id="updated-web", guest_port=8001, host_port=0),
                ]
            )
            await stack.update_policy(updated)
            assert stack.policy == updated
            after_ids = {b.id for b in await stack.list_ingress()}
            assert after_ids == {"updated-web", "hostfwd-0"}

            # Removing a policy-managed ingress rule then reapplying the same policy
            # must reconcile against live bindings and re-open the removed listener.
            await stack.remove_ingress("updated-web")
            assert stack.policy.ingress == ()
            assert {b.id for b in await stack.list_ingress()} == {"hostfwd-0"}
            await stack.update_policy(updated)
            assert {b.id for b in await stack.list_ingress()} == {"updated-web", "hostfwd-0"}

            # Concurrent update_policy calls serialize cleanly without leaving orphaned listeners.
            p_a = NetworkPolicy(
                [
                    EgressRule(domains=["a.example"], ports=[443]),
                    IngressRule(id="ing-a", guest_port=8010, host_port=0),
                ]
            )
            p_b = NetworkPolicy(
                [
                    EgressRule(domains=["b.example"], ports=[443]),
                    IngressRule(id="ing-b", guest_port=8011, host_port=0),
                ]
            )
            await asyncio.gather(stack.update_policy(p_a), stack.update_policy(p_b))
            final_ids = {b.id for b in await stack.list_ingress()}
            expected_policy_id = stack.policy.ingress[0].id
            assert final_ids == {expected_policy_id, "hostfwd-0"}

            # Audit events endpoint returns structured events with strictly increasing seq.
            events = await stack.get_events()
            assert any(e.direction == "ingress" and e.allowed for e in events)
            seqs = [e.seq for e in events]
            assert all(s > 0 for s in seqs) and seqs == sorted(seqs) and len(set(seqs)) == len(seqs)

            # Policy generation starts at 1 and increments on each live update_policy().
            assert await stack.get_policy_generation() >= 4

            # Config/token is streamed over stdin (-config -), never written to disk.
            assert not (work_dir / "netstack-config.json").exists()
        finally:
            stack.stop()

        assert not stack.is_running
        assert not (work_dir / "netstack-config.json").exists()
        if endpoint.network == "unix":
            assert not Path(endpoint.address).exists()

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX Unix socket test")
    def test_failed_startup_preserves_preexisting_net_sock_file(self):
        from quicksand_net import get_binary_path

        try:
            binary = get_binary_path()
        except FileNotFoundError:
            if os.environ.get("QUICKSAND_NET_REQUIRE_LIVE") == "1":
                raise
            pytest.skip("quicksand-net binary not built in this environment")

        # Use a short 0700 directory so HostNetStack targets work_dir/net.sock directly.
        with tempfile.TemporaryDirectory(prefix="qs-r2-", dir="/tmp") as short_dir:
            work_dir = Path(short_dir)
            os.chmod(work_dir, 0o700)
            sentinel = work_dir / "net.sock"
            sentinel.write_text("keep-me", encoding="utf-8")

            stack = HostNetStack(
                NetworkPolicy(),
                work_dir,
                binary_path=binary,
            )
            with pytest.raises(RuntimeError, match="exited before ready"):
                stack.start(timeout=5.0)

            assert sentinel.exists()
            assert sentinel.read_text(encoding="utf-8") == "keep-me"

    def test_validate_ingress_id_rejects_dot_and_trailing_newline(self):
        with pytest.raises(ValidationError):
            IngressRule(id=".", guest_port=8000)
        with pytest.raises(ValidationError):
            IngressRule(id="web\n", guest_port=8000)

    @pytest.mark.asyncio
    async def test_sandbox_start_runs_launch_off_event_loop_and_cancels_cleanly(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        sb = Sandbox(image="alpine", network=NetworkPolicy())
        monkeypatch.setattr(sb, "_resolve_image", lambda: None)
        monkeypatch.setattr(sb, "_detect_accelerator", lambda: None)
        monkeypatch.setattr(sb, "_load_runtime", lambda: None)
        monkeypatch.setattr(sb, "_setup_disk", lambda: None)

        started = threading.Event()
        stopped = threading.Event()

        class _StalledNetStack:
            def start(self) -> None:
                started.set()
                stopped.wait(timeout=5.0)
                raise RuntimeError("stopped during startup")

            def stop(self) -> None:
                stopped.set()

        def _fake_launch() -> None:
            stalled = _StalledNetStack()
            monkeypatch.setattr(sb, "_netstack", stalled)
            stalled.start()

        monkeypatch.setattr(sb, "_launch_process", _fake_launch)

        ticks = 0

        async def _ticker() -> None:
            nonlocal ticks
            for _ in range(5):
                await asyncio.sleep(0.02)
                ticks += 1

        start_task = asyncio.create_task(sb.start())
        ticker_task = asyncio.create_task(_ticker())

        # Event loop must keep ticking while _launch_process blocks in a worker thread.
        await ticker_task
        assert ticks == 5
        assert started.is_set()

        # Cancelling Sandbox.start() promptly unblocks and stops the sidecar.
        t0 = time.monotonic()
        start_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await start_task
        elapsed = time.monotonic() - t0
        assert stopped.is_set()
        assert elapsed < 2.0

    def test_idna_domain_normalization(self):
        rule = EgressRule(domains=["bücher.example", "*.BÜCHER.example."], ports=[443])
        assert rule.domains == ("xn--bcher-kva.example", "*.xn--bcher-kva.example")

        with pytest.raises(ValidationError):
            EgressRule(domains=["bücher..example"])

    @pytest.mark.asyncio
    async def test_update_policy_rejects_reserved_ingress_id_before_put_policy(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        stack = HostNetStack(
            NetworkPolicy(),
            tmp_path,
            extra_ingress=[IngressRule(id="hostfwd-0", guest_port=8080)],
        )
        calls: list[tuple[str, str]] = []

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ) -> object:
            calls.append((method, path))
            return None

        monkeypatch.setattr(stack, "_request", _fake_request)

        with pytest.raises(ValueError, match="collides with a reserved"):
            await stack.update_policy(NetworkPolicy([IngressRule(id="hostfwd-0", guest_port=9090)]))
        assert calls == []

    @pytest.mark.asyncio
    async def test_update_policy_reconciles_lost_post_and_delete_acks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        stack = HostNetStack(NetworkPolicy(), tmp_path)
        sidecar_bindings: dict[str, dict[str, object]] = {}
        fail_next: dict[str, str] = {"op": "POST"}

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ) -> object:
            if method == "PUT" and path == "/policy":
                return {"status": "ok"}
            if method == "GET" and path == "/ingress":
                return {"ingress": list(sidecar_bindings.values())}
            if method == "POST" and path == "/ingress":
                assert json_body is not None
                rule_id = str(json_body["id"])
                if rule_id in sidecar_bindings:
                    raise RuntimeError(f"409 duplicate {rule_id}")
                binding = {
                    "id": rule_id,
                    "protocol": json_body["protocol"],
                    "host_address": json_body["host_address"],
                    "host_port": json_body["host_port"] or 45001,
                    "guest_address": json_body.get("guest_address", "10.0.2.15"),
                    "guest_port": json_body["guest_port"],
                    "allow_from": json_body.get("allow_from", []),
                }
                sidecar_bindings[rule_id] = binding
                if fail_next.get("op") == "POST":
                    fail_next["op"] = ""
                    raise TimeoutError("lost POST response after commit")
                return binding
            if method == "DELETE" and path.startswith("/ingress/"):
                rule_id = path.removeprefix("/ingress/").split("?", 1)[0]
                if rule_id not in sidecar_bindings:
                    raise RuntimeError(f"404 not found {rule_id}")
                del sidecar_bindings[rule_id]
                if fail_next.get("op") == "DELETE":
                    fail_next["op"] = ""
                    raise TimeoutError("lost DELETE response after commit")
                return {"status": "deleted"}
            raise AssertionError(f"Unexpected request: {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)

        web_rule = IngressRule(id="web", guest_port=8000, allow_from=["127.0.0.1/32"])
        # 1. Lost POST ack: sidecar committed "web", caller timed out.
        with pytest.raises(TimeoutError, match="lost POST"):
            await stack.update_policy(NetworkPolicy([web_rule]))
        assert "web" in sidecar_bindings

        # Subsequent update to empty ingress reconciles against GET /ingress and deletes "web".
        await stack.update_policy(NetworkPolicy())
        assert sidecar_bindings == {}

        # 2. Lost DELETE ack: sidecar deleted "web", caller timed out.
        await stack.update_policy(NetworkPolicy([web_rule]))
        assert "web" in sidecar_bindings
        fail_next["op"] = "DELETE"
        with pytest.raises(TimeoutError, match="lost DELETE"):
            await stack.update_policy(NetworkPolicy())
        assert sidecar_bindings == {}

        # Subsequent update to empty ingress observes "web" is already absent (no 404).
        await stack.update_policy(NetworkPolicy())
        assert sidecar_bindings == {}

    @pytest.mark.asyncio
    async def test_sandbox_start_cancellation_joins_worker_before_cleanup(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        sb = Sandbox(image="alpine", network=NetworkPolicy())
        monkeypatch.setattr(sb, "_resolve_image", lambda: None)
        monkeypatch.setattr(sb, "_detect_accelerator", lambda: None)
        monkeypatch.setattr(sb, "_load_runtime", lambda: None)
        monkeypatch.setattr(sb, "_setup_disk", lambda: None)

        worker_started = threading.Event()
        worker_exited = threading.Event()
        cleanup_saw_worker_exited: list[bool] = []

        def _slow_launch() -> None:
            worker_started.set()
            sb._launch_cancelled.wait(timeout=5.0)
            # Simulate teardown work inside the worker thread after cancellation is signalled.
            time.sleep(0.15)
            worker_exited.set()
            raise RuntimeError("cancelled")

        orig_cleanup = sb._cleanup

        async def _checked_cleanup() -> None:
            cleanup_saw_worker_exited.append(worker_exited.is_set())
            await orig_cleanup()

        monkeypatch.setattr(sb, "_launch_process", _slow_launch)
        monkeypatch.setattr(sb, "_cleanup", _checked_cleanup)

        start_task = asyncio.create_task(sb.start())
        while not worker_started.is_set():
            await asyncio.sleep(0.01)

        start_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await start_task

        assert worker_exited.is_set()
        assert cleanup_saw_worker_exited == [True]


class TestRound4PythonHardening:
    """Regression tests for Round 4 Python, netstack reconciliation, and SMB fixes."""

    def test_idna2008_non_transitional_and_ascii_label_validation(self):
        # IDNA2008 non-transitional preserves sharp-s as xn--fa-hia.example,
        # distinct from fass.example (unlike stdlib IDNA2003).
        r_eszett = EgressRule(domains=["faß.example"])
        r_ss = EgressRule(domains=["fass.example"])
        assert r_eszett.domains == ("xn--fa-hia.example",)
        assert r_ss.domains == ("fass.example",)
        assert r_eszett.domains != r_ss.domains

        # Wildcard IDNA2008 also uses non-transitional A-labels.
        r_wild = EgressRule(domains=["*.faß.example"])
        assert r_wild.domains == ("*.xn--fa-hia.example",)

        # Invalid ASCII domain labels and overlong hostnames fail closed.
        invalid_domains = (
            "a..b.example",
            "-bad.example",
            "bad-.example",
            "a:80.example",
            "a" * 64 + ".com",
        )
        for bad in invalid_domains:
            with pytest.raises(ValidationError):
                EgressRule(domains=[bad])
        overlong = ".".join(["a" * 50] * 5) + ".com"  # >253 chars
        with pytest.raises(ValidationError):
            EgressRule(domains=[overlong])

    def test_binding_matches_rule_unmaps_ipv4_mapped_ipv6(self):
        from quicksand_core import IngressBinding
        from quicksand_core.host.netstack import _binding_matches_rule

        binding = IngressBinding(
            id="web",
            protocol="tcp",
            host_address="127.0.0.1",
            host_port=18080,
            guest_address="10.0.2.15",
            guest_port=8080,
            allow_from=("127.0.0.1/32",),
        )
        rule = IngressRule(
            id="web",
            host_address="::ffff:127.0.0.1",
            guest_address="10.0.2.15",
            guest_port=8080,
            allow_from=["127.0.0.1/32"],
        )
        assert _binding_matches_rule(binding, rule)

        mapped_binding = binding.model_copy(update={"host_address": "::ffff:127.0.0.1"})
        plain_rule = IngressRule(
            id="web",
            host_address="127.0.0.1",
            guest_address="10.0.2.15",
            guest_port=8080,
            allow_from=["127.0.0.1/32"],
        )
        assert _binding_matches_rule(mapped_binding, plain_rule)

    @pytest.mark.asyncio
    async def test_update_policy_pre_put_conflict_auto_id_skip_and_ownership(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from quicksand_core.host.netstack import _NetStackHTTPError

        stack = HostNetStack(NetworkPolicy(), tmp_path)
        sidecar_bindings: dict[str, dict[str, object]] = {
            "policy-ing-1": {
                "id": "policy-ing-1",
                "protocol": "tcp",
                "host_address": "127.0.0.1",
                "host_port": 41001,
                "guest_address": "10.0.2.15",
                "guest_port": 9001,
                "allow_from": [],
            },
            "dyn": {
                "id": "dyn",
                "protocol": "tcp",
                "host_address": "127.0.0.1",
                "host_port": 41002,
                "guest_address": "10.0.2.15",
                "guest_port": 9002,
                "allow_from": [],
            },
        }
        put_calls: list[dict[str, object]] = []
        fail_post_mode: dict[str, str] = {"mode": ""}

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ) -> object:
            if method == "PUT" and path == "/policy":
                assert json_body is not None
                put_calls.append(json_body)
                return {"status": "ok"}
            if method == "GET" and path == "/ingress":
                return {"ingress": list(sidecar_bindings.values())}
            if method == "POST" and path == "/ingress":
                assert json_body is not None
                rule_id = str(json_body.get("id") or "dyn-auto")
                if fail_post_mode["mode"] == "http500":
                    fail_post_mode["mode"] = ""
                    raise _NetStackHTTPError("bind failed", status_code=500)
                if fail_post_mode["mode"] == "timeout_uncommitted":
                    fail_post_mode["mode"] = ""
                    raise TimeoutError("transport timeout before commit")
                if rule_id in sidecar_bindings:
                    raise _NetStackHTTPError(f"duplicate {rule_id}", status_code=409)
                binding = {
                    "id": rule_id,
                    "protocol": json_body["protocol"],
                    "host_address": json_body["host_address"],
                    "host_port": json_body["host_port"] or 45005,
                    "guest_address": json_body.get("guest_address", "10.0.2.15"),
                    "guest_port": json_body["guest_port"],
                    "allow_from": json_body.get("allow_from", []),
                }
                sidecar_bindings[rule_id] = binding
                return binding
            if method == "DELETE" and path.startswith("/ingress/"):
                rule_id = path.removeprefix("/ingress/").split("?", 1)[0]
                sidecar_bindings.pop(rule_id, None)
                return {"status": "deleted"}
            raise AssertionError(f"Unexpected request: {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)

        # 1. Explicit ID colliding with unmanaged dynamic binding fails BEFORE PUT /policy.
        with pytest.raises(_NetStackHTTPError, match="already exists"):
            await stack.update_policy(
                NetworkPolicy(
                    [
                        EgressRule(domains=["new.example"], ports=[443]),
                        IngressRule(id="dyn", guest_port=8080),
                    ]
                )
            )
        assert put_calls == []
        assert stack.policy.egress == ()

        # 2. Anonymous policy ingress rule auto-ID skips occupied dynamic "policy-ing-1".
        await stack.update_policy(NetworkPolicy([IngressRule(guest_port=8080)]))
        assert "policy-ing-2" in sidecar_bindings
        assert "policy-ing-1" in sidecar_bindings  # dynamic binding untouched

        # 3. Definite HTTP 500 on POST /ingress updates stack.policy.egress immediately AND
        # releases ownership of the failed ID so a later dynamic add_ingress() survives.
        fail_post_mode["mode"] = "http500"
        new_egress = [EgressRule(domains=["applied.example"], ports=[443])]
        with pytest.raises(_NetStackHTTPError, match="bind failed"):
            await stack.update_policy(
                NetworkPolicy([*new_egress, IngressRule(id="web2", guest_port=8081)])
            )
        assert stack.policy.egress == tuple(new_egress)
        await stack.add_ingress(IngressRule(id="web2", guest_port=8081))
        assert "web2" in sidecar_bindings
        # Future update_policy() must NOT delete dynamically added "web2".
        await stack.update_policy(NetworkPolicy(new_egress))
        assert "web2" in sidecar_bindings

        # 4. Transport timeout before commit followed by dynamic add_ingress() clears ownership.
        fail_post_mode["mode"] = "timeout_uncommitted"
        with pytest.raises(TimeoutError):
            await stack.update_policy(NetworkPolicy([IngressRule(id="web3", guest_port=8082)]))
        await stack.add_ingress(IngressRule(id="web3", guest_port=8082))
        await stack.update_policy(NetworkPolicy())
        assert "web3" in sidecar_bindings

    def test_smb_tcp_server_stop_closes_idle_client_and_enforces_cap(self):
        srv = QuicksandSMBTCPServer(max_connections=2)
        srv.start()
        clients: list[socket.socket] = []
        try:
            # Open two idle connections up to the cap.
            for _ in range(2):
                c = socket.create_connection(("127.0.0.1", srv.port), timeout=2.0)
                c.settimeout(2.0)
                clients.append(c)

            # Give accept loop a moment to register both connections.
            deadline = time.monotonic() + 2.0
            while len(srv._active_conns) < 2 and time.monotonic() < deadline:
                time.sleep(0.02)
            assert len(srv._active_conns) == 2

            # Third connection exceeds max_connections=2 and must be closed immediately.
            with socket.create_connection(("127.0.0.1", srv.port), timeout=2.0) as extra:
                extra.settimeout(2.0)
                assert extra.recv(16) == b""

            # stop() must shut down active idle client sockets and join handler threads promptly.
            t0 = time.monotonic()
            srv.stop()
            assert time.monotonic() - t0 < 2.0
            assert srv._active_conns == set()
            assert srv._conn_threads == set()
            for c in clients:
                with contextlib.suppress(OSError):
                    assert c.recv(16) == b""
        finally:
            for c in clients:
                c.close()
            if srv.port:
                srv.stop()

    @pytest.mark.skipif(sys.platform == "win32", reason="Unix domain sockets are POSIX-only")
    def test_smb_unix_server_for_netstack_has_no_tcp_port(self):
        from quicksand_core.host.smb import QuicksandSMBUnixServer, create_smb_server

        srv = create_smb_server(for_netstack=True)
        assert isinstance(srv, QuicksandSMBUnixServer)
        srv.start()
        sock_path = srv.socket_path
        client: socket.socket | None = None
        try:
            assert srv.port == 0
            assert srv.pid is not None and srv.pid != os.getpid()
            assert sock_path is not None and sock_path.exists()
            assert (sock_path.stat().st_mode & 0o777) == 0o600
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.settimeout(2.0)
            client.connect(str(sock_path))

            srv.stop()
            assert srv.pid is None
            assert not sock_path.exists()
            with contextlib.suppress(OSError):
                assert client.recv(16) == b""
        finally:
            if client is not None:
                client.close()
            if srv.socket_path is not None:
                srv.stop()

    def test_host_dns_proxy_true_with_network_policy_logs_warning(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
    ):
        sb = Sandbox(
            image="alpine",
            network=NetworkPolicy(),
            host_dns_proxy=True,
        )
        sb._temp_dir = tmp_path
        monkeypatch.setattr(sb, "_check_memory_budget", lambda: None)
        monkeypatch.setattr(
            sb,
            "_ensure_smb_server",
            lambda *, exclude_ports=None: type("_FakeSMB", (), {"port": 0})(),
        )

        def _stop_before_qemu() -> None:
            raise RuntimeError("stop-test")

        monkeypatch.setattr(sb, "_start_netstack", _stop_before_qemu)

        with (
            caplog.at_level("WARNING", logger="quicksand.sandbox"),
            pytest.raises(RuntimeError, match="stop-test"),
        ):
            sb._launch_process()

        assert any("host_dns_proxy=True is superseded" in r.message for r in caplog.records)


class TestRound5Hardening:
    """Regression tests for Round 5 findings across peer auth, generations, binds, and DNS."""

    def test_underscore_domain_labels_allowed_and_invalid_rejected(self):
        rule = EgressRule(
            domains=[
                "_dmarc.example.com",
                "foo_bar.example.com",
                "*.svc_mesh.example.com",
                "foo_bar.bücher.example",
            ],
            ports=[443],
        )
        assert rule.domains == (
            "_dmarc.example.com",
            "foo_bar.example.com",
            "*.svc_mesh.example.com",
            "foo_bar.xn--bcher-kva.example",
        )

        for bad in ("-_bad.example", "bad_-.example", "foo_bücher.example", "a..b_c.example"):
            with pytest.raises(ValidationError):
                EgressRule(domains=[bad])

    def test_canonical_and_wildcard_ingress_bind_conflict_detection(self):
        # Overlapping same-family canonical and wildcard fixed binds must fail validation.
        conflict_pairs = [
            ("0.0.0.0", "127.0.0.1"),
            ("127.0.0.1", "0.0.0.0"),
            ("::1", "0:0:0:0:0:0:0:1"),
            ("::ffff:127.0.0.1", "127.0.0.1"),
            ("::ffff:127.0.0.1", "0.0.0.0"),
            ("::", "::1"),
        ]
        for addr_a, addr_b in conflict_pairs:
            with pytest.raises(ValidationError, match="Duplicate ingress listener"):
                NetworkPolicy(
                    [
                        IngressRule(id="a", host_address=addr_a, host_port=8080, guest_port=80),
                        IngressRule(id="b", host_address=addr_b, host_port=8080, guest_port=81),
                    ]
                )

        # Forward(Host("0.0.0.0:8080"), ...) also conflicts with 127.0.0.1:8080 ingress.
        with pytest.raises(ValidationError, match="Duplicate ingress listener"):
            SandboxConfig(
                image="alpine",
                port_forwards=[Forward(Host("0.0.0.0:8080"), Guest(80))],
                network=NetworkPolicy(
                    [IngressRule(id="a", host_address="127.0.0.1", host_port=8080, guest_port=81)]
                ),
            )

        # Non-overlapping pairs (including IPv4 wildcard + IPv6-only :: on same port,
        # because quicksand-net binds :: with tcp6/udp6 IPV6_V6ONLY) and multiple
        # ephemeral host_port=0 rules remain valid.
        ok = NetworkPolicy(
            [
                IngressRule(id="v4", host_address="0.0.0.0", host_port=8080, guest_port=80),
                IngressRule(id="v6", host_address="::", host_port=8080, guest_port=81),
                IngressRule(
                    id="udp",
                    host_address="0.0.0.0",
                    host_port=8080,
                    guest_port=82,
                    protocol="udp",
                ),
                IngressRule(id="eph1", host_address="0.0.0.0", host_port=0, guest_port=83),
                IngressRule(id="eph2", host_address="127.0.0.1", host_port=0, guest_port=84),
            ]
        )
        assert len(ok.ingress) == 5

        ok_v4_loopback_and_v6_any = NetworkPolicy(
            [
                IngressRule(id="v4", host_address="127.0.0.1", host_port=8080, guest_port=80),
                IngressRule(id="v6", host_address="::", host_port=8080, guest_port=81),
            ]
        )
        assert len(ok_v4_loopback_and_v6_any.ingress) == 2

    @pytest.mark.asyncio
    async def test_update_policy_preflight_fixed_bind_conflict_before_put_policy(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from quicksand_net import get_binary_path

        try:
            binary = get_binary_path()
        except FileNotFoundError:
            if os.environ.get("QUICKSAND_NET_REQUIRE_LIVE") == "1":
                raise
            pytest.skip("quicksand-net binary not built in this environment")

        # Find a free fixed port for a dynamic/unmanaged binding.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            fixed_port = probe.getsockname()[1]

        init_policy = NetworkPolicy(
            [
                EgressRule(domains=["initial.example"], ports=[443]),
                IngressRule(id="init-web", guest_port=8000, host_port=0),
            ]
        )
        stack = HostNetStack(init_policy, tmp_path / "work", binary_path=binary)
        stack.start()
        try:
            dyn = await stack.add_ingress(
                IngressRule(
                    id="dyn-fixed",
                    host_address="127.0.0.1",
                    host_port=fixed_port,
                    guest_port=9000,
                )
            )
            gen_before = await stack.get_policy_generation()

            # Attempt to update policy with a conflicting 0.0.0.0:<fixed_port> rule:
            # must fail in preflight BEFORE PUT /policy and BEFORE deleting init-web.
            with pytest.raises(ValueError, match="conflicts with existing listener"):
                await stack.update_policy(
                    NetworkPolicy(
                        [
                            EgressRule(domains=["should-not-apply.example"], ports=[443]),
                            IngressRule(
                                id="clash",
                                host_address="0.0.0.0",
                                host_port=fixed_port,
                                guest_port=8001,
                            ),
                        ]
                    )
                )

            assert await stack.get_policy_generation() == gen_before
            assert stack.policy == init_policy
            live_ids = {b.id for b in await stack.list_ingress()}
            assert live_ids == {"init-web", dyn.id}

            # Multiple ephemeral host_port=0 rules still succeed cleanly.
            ephemeral_policy = NetworkPolicy(
                [
                    EgressRule(domains=["ok.example"], ports=[443]),
                    IngressRule(id="e1", guest_port=8001, host_port=0),
                    IngressRule(id="e2", guest_port=8002, host_port=0),
                ]
            )
            await stack.update_policy(ephemeral_policy)
            assert {b.id for b in await stack.list_ingress()} == {"e1", "e2", dyn.id}
        finally:
            stack.stop()

    @pytest.mark.asyncio
    async def test_policy_generation_reconciles_lost_put_ack(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        stack = HostNetStack(NetworkPolicy(), tmp_path)
        stack._committed_policy_generation = 1
        stack._attempted_policy_generation = 1
        committed_gen = 1
        sent_generations: list[int] = []

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ) -> object:
            nonlocal committed_gen
            if method == "GET" and path == "/policy":
                return {"generation": committed_gen}
            if method == "GET" and path == "/ingress":
                return {"ingress": []}
            if method == "PUT" and path == "/policy":
                assert json_body is not None
                raw_gen = json_body["generation"]
                assert isinstance(raw_gen, int)
                gen = raw_gen
                sent_generations.append(gen)
                committed_gen = gen
                if gen == 2:
                    raise TimeoutError("lost PUT /policy ack after sidecar commit")
                return {"status": "updated", "generation": gen}
            raise AssertionError(f"Unexpected request: {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)

        p1 = NetworkPolicy([EgressRule(domains=["first.example"], ports=[443])])
        with pytest.raises(TimeoutError, match="lost PUT"):
            await stack.update_policy(p1)

        # Next update_policy reconciles against GET /policy, adopts p1's egress before
        # running preflight, and sends generation 3.
        p2 = NetworkPolicy([EgressRule(domains=["second.example"], ports=[443])])
        await stack.update_policy(p2)
        assert sent_generations == [2, 3]
        assert stack.policy == p2

    def test_sibling_sandboxes_under_same_python_parent_cannot_cross_connect_qemu_link(
        self, tmp_path: Path
    ):
        from quicksand_core.host.netstack import _NetStackHTTPError
        from quicksand_net import get_binary_path

        try:
            binary = get_binary_path()
        except FileNotFoundError:
            if os.environ.get("QUICKSAND_NET_REQUIRE_LIVE") == "1":
                raise
            pytest.skip("quicksand-net binary not built in this environment")

        stack_a = HostNetStack(NetworkPolicy(), tmp_path / "sb_a", binary_path=binary)
        stack_b = HostNetStack(NetworkPolicy(), tmp_path / "sb_b", binary_path=binary)
        ep_a = stack_a.start()
        stack_b.start()

        # Spawn two sibling child processes under this SAME Python orchestrator,
        # mirroring two concurrent sandboxes' dedicated _reaper.py processes.
        probe_script = (
            "import socket, sys, time\n"
            "net, addr = sys.argv[1], sys.argv[2]\n"
            "if net == 'unix':\n"
            "    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "    s.connect(addr)\n"
            "else:\n"
            "    host, port = addr.rsplit(':', 1)\n"
            "    s = socket.create_connection((host, int(port)), timeout=3)\n"
            "s.settimeout(0.5)\n"
            "try:\n"
            "    data = s.recv(1)\n"
            "    # Immediate EOF means peer auth rejected the connection.\n"
            "    sys.exit(0 if data else 3)\n"
            "except TimeoutError:\n"
            "    # Connection stayed open -> peer auth accepted!\n"
            "    sys.exit(0)\n"
            "except OSError:\n"
            "    sys.exit(3)\n"
        )
        # Keep a long-lived child A acting as Sandbox A's reaper, and spawn a grandchild
        # under child A to dial stack_a (and a separate sibling child B under Python to
        # verify sibling B is rejected by stack_a).
        reaper_a_script = (
            "import subprocess, sys\n"
            "line = sys.stdin.readline().strip()\n"
            "net, addr = line.split(' ', 1)\n"
            "rc = subprocess.call([sys.executable, '-c', sys.argv[1], net, addr])\n"
            "sys.exit(rc)\n"
        )
        reaper_a = subprocess.Popen(
            [sys.executable, "-c", reaper_a_script, probe_script],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            stack_a.authorize_qemu_peer(reaper_a.pid)
            # Second authorization attempt must fail closed with 409 Conflict.
            with pytest.raises(_NetStackHTTPError) as exc_info:
                stack_a.authorize_qemu_peer(os.getpid())
            assert exc_info.value.status_code == 409

            # Sibling child B under the SAME Python parent MUST be rejected by stack_a!
            sibling_b = subprocess.run(
                [sys.executable, "-c", probe_script, ep_a.network, ep_a.address],
                timeout=10,
                check=False,
            )
            assert sibling_b.returncode == 3, (
                "expected sibling process under same Python parent to be rejected, "
                f"rc={sibling_b.returncode}"
            )

            # Grandchild under authorized reaper_a MUST be accepted by stack_a!
            assert reaper_a.stdin is not None
            reaper_a.stdin.write(f"{ep_a.network} {ep_a.address}\n".encode())
            reaper_a.stdin.flush()
            rc_a = reaper_a.wait(timeout=10)
            assert rc_a == 0, (
                f"expected authorized sandbox reaper child to connect cleanly, rc={rc_a}"
            )
        finally:
            if reaper_a.poll() is None:
                reaper_a.kill()
                reaper_a.wait(timeout=5)
            stack_a.stop()
            stack_b.stop()


class TestRound6Hardening:
    """Regression tests for Round 6: NAT64 prefixes, fencing, startup timeout, policy sync."""

    def test_nat64_prefixes_validation_and_normalization(self):
        p = NetworkPolicy(
            nat64_prefixes=[
                "64:ff9b::1/96",
                "2606:4700:6464::/96",
                "2606:4700:6464:1::/64",
                "2606:4700:6400::/56",
                "2606:4700:6400::/48",
                "2606:4700::/40",
                "2606:4700::/32",
            ]
        )
        assert p.nat64_prefixes == (
            "64:ff9b::/96",
            "2606:4700:6464::/96",
            "2606:4700:6464:1::/64",
            "2606:4700:6400::/56",
            "2606:4700:6400::/48",
            "2606:4700::/40",
            "2606:4700::/32",
        )

        for bad in ("192.0.2.0/24", "2606:4700:6464::/80", "2606:4700:6464::1/128", "not-a-cidr"):
            with pytest.raises(ValidationError):
                NetworkPolicy(nat64_prefixes=[bad])

    @pytest.mark.asyncio
    async def test_host_netstack_rejects_network_policy_none(self, tmp_path: Path):
        with pytest.raises(ValueError, match=r"NetworkPolicy\.NONE"):
            HostNetStack(NetworkPolicy.NONE, tmp_path)

        stack = HostNetStack(NetworkPolicy.MOUNTS_ONLY, tmp_path)
        with pytest.raises(ValueError, match=r"NetworkPolicy\.NONE"):
            await stack.update_policy(NetworkPolicy.NONE)

    @pytest.mark.asyncio
    async def test_update_policy_fences_ingress_mutations_and_rereads_after_put(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        stack = HostNetStack(
            NetworkPolicy([IngressRule(id="old", guest_port=8000)]),
            tmp_path,
        )
        stack._managed_policy_ids.add("old")
        stack._policy_ingress["old"] = IngressRule(id="old", guest_port=8000)
        stack._committed_policy_generation = 1
        stack._attempted_policy_generation = 1

        trace: list[tuple[str, str, object]] = []
        sidecar: dict[str, dict[str, object]] = {
            "old": {
                "id": "old",
                "protocol": "tcp",
                "host_address": "127.0.0.1",
                "host_port": 41000,
                "guest_address": "10.0.2.15",
                "guest_port": 8000,
                "allow_from": [],
            }
        }

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ) -> object:
            trace.append((method, path, json_body.get("policy_generation") if json_body else None))
            if method == "GET" and path == "/ingress":
                return {"ingress": list(sidecar.values())}
            if method == "PUT" and path == "/policy":
                return {"status": "ok"}
            if method == "DELETE" and path.startswith("/ingress/"):
                rule_id = path.removeprefix("/ingress/").split("?", 1)[0]
                sidecar.pop(rule_id, None)
                return {"status": "deleted"}
            if method == "POST" and path == "/ingress":
                assert json_body is not None
                rule_id = str(json_body["id"])
                binding = {
                    "id": rule_id,
                    "protocol": json_body["protocol"],
                    "host_address": json_body["host_address"],
                    "host_port": 41001,
                    "guest_address": "10.0.2.15",
                    "guest_port": json_body["guest_port"],
                    "allow_from": [],
                }
                sidecar[rule_id] = binding
                return binding
            raise AssertionError(f"Unexpected request: {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)

        new_policy = NetworkPolicy(
            [
                EgressRule(domains=["pypi.org"], ports=[443]),
                IngressRule(id="new", guest_port=8001),
            ]
        )
        await stack.update_policy(new_policy)

        # Must preflight GET /ingress, commit PUT /policy, then re-read GET /ingress
        # AFTER PUT /policy, and fence both DELETE and POST with policy_generation=2.
        assert trace == [
            ("GET", "/ingress", None),
            ("PUT", "/policy", None),
            ("GET", "/ingress", None),
            ("DELETE", "/ingress/old?policy_generation=2", None),
            ("POST", "/ingress", 2),
        ]

        # remove_ingress must also update stack.policy.ingress while keeping egress.
        await stack.remove_ingress("new")
        assert stack.policy.ingress == ()
        assert stack.policy.egress == new_policy.egress

    @pytest.mark.asyncio
    async def test_live_sidecar_rejects_stale_policy_generation_on_ingress(self, tmp_path: Path):
        from quicksand_core.host.netstack import _NetStackHTTPError
        from quicksand_net import get_binary_path

        try:
            binary = get_binary_path()
        except FileNotFoundError:
            if os.environ.get("QUICKSAND_NET_REQUIRE_LIVE") == "1":
                raise
            pytest.skip("quicksand-net binary not built in this environment")

        stack = HostNetStack(
            NetworkPolicy([IngressRule(id="live-ing", guest_port=8000, host_port=0)]),
            tmp_path / "work",
            binary_path=binary,
        )
        stack.start()
        try:
            await stack.update_policy(
                NetworkPolicy(
                    [
                        EgressRule(domains=["example.com"], ports=[443]),
                        IngressRule(id="live-ing", guest_port=8000, host_port=0),
                    ]
                )
            )
            current_gen = await stack.get_policy_generation()
            assert current_gen >= 2

            # Stale policy_generation on POST /ingress must be rejected with 409 Conflict.
            with pytest.raises(_NetStackHTTPError) as post_exc:
                await stack._request(
                    "POST",
                    "/ingress",
                    json_body=_serialize_ingress(
                        IngressRule(id="stale-ing", guest_port=8001, host_port=0),
                        rule_id="stale-ing",
                        policy_generation=current_gen - 1,
                    ),
                )
            assert post_exc.value.status_code == 409

            # Stale policy_generation on DELETE /ingress/<id> must be rejected with 409 Conflict.
            with pytest.raises(_NetStackHTTPError) as del_exc:
                await stack._request(
                    "DELETE",
                    f"/ingress/live-ing?policy_generation={current_gen - 1}",
                )
            assert del_exc.value.status_code == 409
            assert {b.id for b in await stack.list_ingress()} == {"live-ing"}
        finally:
            stack.stop()

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX executable stub script")
    def test_start_enforces_shared_deadline_and_stop_unblocks_stalled_stdin(self, tmp_path: Path):
        # Create a fake executable that sleeps forever without reading stdin or writing stdout.
        # Use `exec` so SIGTERM terminates the process directly rather than leaving a grandchild.
        stub = tmp_path / "stalled-net"
        stub.write_text("#!/bin/sh\nexec sleep 30\n", encoding="utf-8")
        stub.chmod(0o755)

        # Large policy (>1MB) so stdin write would block in a full OS pipe buffer if unbounded.
        big_rules = [EgressRule(domains=[f"h{i}.example.com"]) for i in range(4000)]
        policy = NetworkPolicy(big_rules)

        # 1. Timeout enforces shared deadline even when stdin never drains.
        stack1 = HostNetStack(policy, tmp_path / "w1", binary_path=stub)
        (tmp_path / "w1").mkdir()
        t0 = time.monotonic()
        with pytest.raises(TimeoutError, match="did not report readiness"):
            stack1.start(timeout=0.4)
        assert time.monotonic() - t0 < 2.5

        # 2. Concurrent stop() unblocks start() promptly without deadlocking on _lifecycle_lock.
        stack2 = HostNetStack(policy, tmp_path / "w2", binary_path=stub)
        (tmp_path / "w2").mkdir()
        errors: list[Exception] = []

        def _run_start() -> None:
            try:
                stack2.start(timeout=10.0)
            except Exception as exc:
                errors.append(exc)

        t = threading.Thread(target=_run_start)
        t.start()
        time.sleep(0.15)
        t_stop = time.monotonic()
        stack2.stop()
        t.join(timeout=3.0)
        assert not t.is_alive()
        assert time.monotonic() - t_stop < 2.5
        assert errors

    def test_sandbox_config_rejects_removed_network_kwargs(self):
        """Removed network_mode/network_policy kwargs raise ValidationError."""
        with pytest.raises(ValidationError, match="network_mode"):
            SandboxConfig(image="alpine", network_mode="full")  # ty: ignore[unknown-argument]
        with pytest.raises(ValidationError, match="network_policy"):
            SandboxConfig(image="alpine", network_policy=NetworkPolicy.FULL)  # ty: ignore[unknown-argument]
        with pytest.raises(ValidationError, match="network_mode"):
            SandboxConfig.model_validate({"image": "alpine", "network_mode": "full"})

    @pytest.mark.asyncio
    async def test_remove_ingress_clears_extra_ingress_and_fences_generation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """remove_ingress clears removed hostfwd entries and fences DELETE with generation."""
        from quicksand_core.host.netstack import _NetStackHTTPError
        from quicksand_net import get_binary_path

        try:
            binary = get_binary_path()
        except FileNotFoundError:
            if os.environ.get("QUICKSAND_NET_REQUIRE_LIVE") == "1":
                raise
            pytest.skip("quicksand-net binary not built in this environment")

        # Reserve a free fixed loopback port for hostfwd-0.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            fixed_port = probe.getsockname()[1]

        initial = NetworkPolicy([IngressRule(id="web", guest_port=8000, host_port=0)])
        stack = HostNetStack(
            initial,
            tmp_path,
            binary_path=binary,
            extra_ingress=[
                IngressRule(
                    id="hostfwd-0",
                    host_address="127.0.0.1",
                    host_port=fixed_port,
                    guest_port=8080,
                )
            ],
        )
        stack.start()
        try:
            # 1. Remove hostfwd-0, then reuse BOTH its host_port and its ID in update_policy().
            await stack.remove_ingress("hostfwd-0")
            await stack.update_policy(
                NetworkPolicy(
                    [
                        IngressRule(id="web", guest_port=8000, host_port=0),
                        IngressRule(
                            id="hostfwd-0",
                            host_address="127.0.0.1",
                            host_port=fixed_port,
                            guest_port=8081,
                        ),
                    ]
                )
            )
            bindings = {b.id: b for b in await stack.list_ingress()}
            assert "hostfwd-0" in bindings
            assert bindings["hostfwd-0"].host_port == fixed_port
            assert bindings["hostfwd-0"].guest_port == 8081

            # 2. Verify remove_ingress sends policy_generation so a stale DELETE captured
            # before a newer update_policy() is rejected with 409 Conflict instead of
            # deleting a listener kept by the newer policy.
            stale_gen = await stack.get_policy_generation()
            await stack.update_policy(
                NetworkPolicy([IngressRule(id="web", guest_port=8000, host_port=0)])
            )
            with pytest.raises(_NetStackHTTPError) as exc_info:
                await stack._request("DELETE", f"/ingress/web?policy_generation={stale_gen}")
            assert exc_info.value.status_code == 409
            assert {b.id for b in await stack.list_ingress()} == {"web"}

            # 3. Verify normal remove_ingress passes both policy_generation and instance_id.
            seen_paths: list[str] = []
            orig_request = stack._request

            async def _spy_request(
                method: str, path: str, *, json_body: dict[str, object] | None = None
            ) -> object:
                seen_paths.append(f"{method} {path}")
                return await orig_request(method, path, json_body=json_body)

            monkeypatch.setattr(stack, "_request", _spy_request)
            current_gen = await stack.get_policy_generation()
            await stack.remove_ingress("web")
            assert any(
                p.startswith(f"DELETE /ingress/web?policy_generation={current_gen}&instance_id=")
                for p in seen_paths
            ), seen_paths
            assert await stack.list_ingress() == []
        finally:
            stack.stop()

    @pytest.mark.asyncio
    async def test_remove_ingress_uses_committed_generation_after_rejected_or_timed_out_put(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from quicksand_core.host.netstack import _NetStackHTTPError

        stack = HostNetStack(
            NetworkPolicy([IngressRule(id="web", guest_port=8000)]),
            tmp_path,
        )
        stack._committed_policy_generation = 1
        stack._attempted_policy_generation = 1
        committed_gen = 1
        delete_paths: list[str] = []
        put_gens: list[int] = []
        fail_mode = "http"

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ) -> object:
            if method == "GET" and path == "/policy":
                return {"generation": committed_gen}
            if method == "GET" and path == "/ingress":
                return {"ingress": []}
            if method == "PUT" and path == "/policy":
                assert json_body is not None
                gen = json_body["generation"]
                assert isinstance(gen, int)
                put_gens.append(gen)
                if fail_mode == "http":
                    raise _NetStackHTTPError("bad policy", status_code=400)
                if fail_mode == "timeout":
                    raise TimeoutError("timeout before commit")
                return {"status": "updated", "generation": gen}
            if method == "DELETE" and path.startswith("/ingress/"):
                delete_paths.append(path)
                return {"status": "deleted"}
            raise AssertionError(f"Unexpected request: {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)

        # 1. Definite HTTP 400 on PUT /policy (gen=2) must NOT advance committed generation;
        #    subsequent remove_ingress() still fences with policy_generation=1.
        with pytest.raises(_NetStackHTTPError):
            await stack.update_policy(NetworkPolicy([EgressRule(domains=["a.example"])]))
        await stack.remove_ingress("web")
        assert delete_paths[-1] == "/ingress/web?policy_generation=1"

        # 2. Unacknowledged TimeoutError where sidecar did NOT commit (gen=3):
        #    remove_ingress() reconciles via GET /policy (=1) and fences with 1 (not 3).
        fail_mode = "timeout"
        with pytest.raises(TimeoutError):
            await stack.update_policy(NetworkPolicy([EgressRule(domains=["b.example"])]))
        await stack.remove_ingress("web")
        assert delete_paths[-1] == "/ingress/web?policy_generation=1"

        # 3. Next successful PUT mints strictly higher generation (4).
        fail_mode = "ok"
        await stack.update_policy(NetworkPolicy([EgressRule(domains=["c.example"])]))
        assert put_gens == [2, 3, 4]
        assert stack._committed_policy_generation == 4

    def test_start_rejects_mismatched_protocol_version(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        class _DummyProc:
            stdin = None
            stdout = None

            def poll(self) -> int | None:
                return None

            def terminate(self) -> None:
                pass

            def kill(self) -> None:
                pass

            def wait(self, timeout: float | None = None) -> int:
                return 0

        for bad_payload in (
            {"qemu_network": "unix", "qemu_addr": "/tmp/a.sock", "control_addr": "127.0.0.1:9"},
            {
                "protocol_version": 2,
                "qemu_network": "unix",
                "qemu_addr": "/tmp/a.sock",
                "control_addr": "127.0.0.1:9",
            },
            {
                "protocol_version": True,
                "qemu_network": "unix",
                "qemu_addr": "/tmp/a.sock",
                "control_addr": "127.0.0.1:9",
            },
        ):
            stack = HostNetStack(
                NetworkPolicy(), tmp_path / "pv", binary_path=tmp_path / "fake-bin"
            )
            monkeypatch.setattr(
                "quicksand_core.host.netstack.subprocess.Popen",
                lambda *a, **kw: _DummyProc(),
            )
            monkeypatch.setattr(
                stack,
                "_deliver_config_and_read_ready",
                lambda *a, _p=bad_payload, **kw: _p,
            )
            with pytest.raises(RuntimeError, match="protocol_version"):
                stack.start()

    def test_internal_guest_forwards_serialized_with_internal_flag(self, tmp_path: Path):
        stack = HostNetStack(
            NetworkPolicy(),
            tmp_path,
            internal_guest_forwards=[("10.0.2.100", 445, "unix:/tmp/smb.sock", 0)],
            guest_forwards=[("10.0.2.101", 8080, "127.0.0.1", 8080)],
        )
        cfg = stack._build_config()
        assert cfg["guest_forwards"] == [
            {
                "guest_ip": "10.0.2.100",
                "guest_port": 445,
                "host_addr": "unix:/tmp/smb.sock",
                "host_port": 0,
                "internal": True,
            },
            {
                "guest_ip": "10.0.2.101",
                "guest_port": 8080,
                "host_addr": "127.0.0.1",
                "host_port": 8080,
            },
        ]

    def test_deprecated_host_dns_proxy_config_accepted(self):
        assert SandboxConfig(image="alpine").host_dns_proxy is None
        assert SandboxConfig(image="alpine", host_dns_proxy=True).host_dns_proxy is True
        assert SandboxConfig(image="alpine", host_dns_proxy=False).host_dns_proxy is False

    @pytest.mark.asyncio
    async def test_delayed_policy_commit_reconciles_and_retries_remove_ingress_409(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from quicksand_core.host.netstack import _NetStackHTTPError

        stack = HostNetStack(NetworkPolicy(), tmp_path)
        stack._control_addr = "127.0.0.1:1"
        stack._committed_policy_generation = 1
        stack._attempted_policy_generation = 1

        sidecar_gen = 1
        delete_paths: list[str] = []
        commit_gen3_on_delete = False
        fail_put = "ok"

        async def fake_request(
            method: str, path: str, *, json_body: dict | None = None, timeout: float = 10.0
        ):
            nonlocal sidecar_gen, commit_gen3_on_delete
            if method == "GET" and path == "/policy":
                return {"generation": sidecar_gen}
            if method == "PUT" and path == "/policy":
                if fail_put == "timeout":
                    raise TimeoutError("put timed out before ack")
                if fail_put == "http_400":
                    raise _NetStackHTTPError("bad policy", status_code=400)
                assert json_body is not None
                sidecar_gen = int(json_body["generation"])
                return {"ok": True}
            if method == "DELETE" and path.startswith("/ingress/"):
                delete_paths.append(path)
                if commit_gen3_on_delete:
                    # Simulate delayed gen=3 committing right before DELETE runs.
                    commit_gen3_on_delete = False
                    sidecar_gen = 3
                req_gen = int(path.split("policy_generation=")[1])
                if req_gen != sidecar_gen:
                    raise _NetStackHTTPError("stale policy_generation", status_code=409)
                return {"ok": True}
            raise AssertionError(f"unexpected {method} {path}")

        monkeypatch.setattr(stack, "_request", fake_request)

        # 1. Cancelled/timed-out PUT /policy (gen=2) leaves gen=2 pending.
        policy_b = NetworkPolicy([EgressRule(domains=["b.example"])])
        fail_put = "timeout"
        with pytest.raises(TimeoutError):
            await stack.update_policy(policy_b)
        assert 2 in stack._pending_policies

        # 2. First remove_ingress observes sidecar_gen=1 (gen=2 hasn't committed yet):
        #    DELETE uses gen=1 AND gen=2 stays pending in _pending_policies!
        await stack.remove_ingress("web")
        assert delete_paths[-1] == "/ingress/web?policy_generation=1"
        assert 2 in stack._pending_policies

        # 3. A definite HTTP 400 rejection on gen=3 must NOT drop pending gen=2.
        fail_put = "http_400"
        with pytest.raises(_NetStackHTTPError):
            await stack.update_policy(NetworkPolicy([EgressRule(domains=["bad.example"])]))
        assert 2 in stack._pending_policies
        assert 3 not in stack._pending_policies

        # 4. Now delayed gen=2 commits on sidecar: next remove_ingress reconciles
        #    via GET /policy, updates stack.policy to policy_b, and fences with gen=2.
        sidecar_gen = 2
        await stack.remove_ingress("api")
        assert delete_paths[-1] == "/ingress/api?policy_generation=2"
        assert stack.policy.egress == policy_b.egress
        assert stack._pending_policies == {}

        # 5. Another timed-out PUT (gen=4 -> reset to simulate gen=3) commits mid-DELETE,
        #    triggering 409 -> remove_ingress re-syncs GET /policy (=3) and retries.
        stack._attempted_policy_generation = 2
        policy_c = NetworkPolicy([EgressRule(domains=["c.example"])])
        fail_put = "timeout"
        with pytest.raises(TimeoutError):
            await stack.update_policy(policy_c)
        commit_gen3_on_delete = True
        await stack.remove_ingress("late")
        assert delete_paths[-2:] == [
            "/ingress/late?policy_generation=2",
            "/ingress/late?policy_generation=3",
        ]
        assert stack.policy.egress == policy_c.egress
        assert stack._committed_policy_generation == 3

    def test_check_qemu_stream_netdev_validates_backend_and_skips_policy_none(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        import subprocess
        from types import SimpleNamespace

        from quicksand_core.qemu import platform as qemu_platform
        from quicksand_core.qemu.platform import RuntimeInfo, check_qemu_stream_netdev

        fake_qemu = tmp_path / "qemu-system-x86_64"
        fake_qemu.write_text("#!/bin/sh\n")
        fake_img = tmp_path / "qemu-img"
        fake_img.write_text("#!/bin/sh\n")
        qemu_platform._VERIFIED_STREAM_NETDEV.clear()

        # 1. QEMU without 'stream' backend (e.g. Ubuntu 22.04 QEMU 6.2.0) fails fast.
        def fake_run_old(cmd, **_kw):
            if "-netdev" in cmd:
                return SimpleNamespace(
                    returncode=0,
                    stdout="Available netdev backend types:\nsocket\nuser\ntap\n",
                    stderr="",
                )
            return SimpleNamespace(
                returncode=0,
                stdout="QEMU emulator version 6.2.0 (Debian 1:6.2+dfsg-2ubuntu6)\n",
                stderr="",
            )

        monkeypatch.setattr(subprocess, "run", fake_run_old)
        with pytest.raises(RuntimeError, match=r"6\.2\.0.*-netdev stream.*7\.2"):
            check_qemu_stream_netdev(fake_qemu)

        # 2. Fallback to --version when '-M none -netdev help' exits non-zero.
        def fake_run_fallback_old(cmd, **_kw):
            if "-netdev" in cmd:
                return SimpleNamespace(returncode=1, stdout="", stderr="unknown option")
            return SimpleNamespace(returncode=0, stdout="QEMU emulator version 7.1.0\n", stderr="")

        monkeypatch.setattr(subprocess, "run", fake_run_fallback_old)
        with pytest.raises(RuntimeError, match=r"7\.1\.0.*7\.2"):
            check_qemu_stream_netdev(fake_qemu)

        # 3. QEMU with 'stream' backend passes and caches by file identity.
        calls: list[list[str]] = []

        def fake_run_new(cmd, **_kw):
            calls.append(cmd)
            return SimpleNamespace(
                returncode=0,
                stdout="Available netdev backend types:\nsocket\nstream\nuser\n",
                stderr="",
            )

        monkeypatch.setattr(subprocess, "run", fake_run_new)
        check_qemu_stream_netdev(fake_qemu)
        check_qemu_stream_netdev(fake_qemu)
        assert len(calls) == 1

        # 4. Sandbox._load_runtime checks stream backend for default MOUNTS_ONLY
        #    and skips it for NetworkPolicy.NONE.
        checked: list[Path] = []
        runtime_info = RuntimeInfo(qemu_binary=fake_qemu, qemu_img=fake_img, runtime_dir=tmp_path)
        monkeypatch.setattr(
            "quicksand_core.sandbox._lifecycle.get_runtime", lambda _cfg: runtime_info
        )
        monkeypatch.setattr(
            "quicksand_core.sandbox._lifecycle.check_qemu_stream_netdev",
            lambda binary, *, module_dir=None: checked.append(binary),
        )

        sb_none = Sandbox(image="alpine", network=NetworkPolicy.NONE)
        sb_none._load_runtime()
        assert checked == []

        sb_default = Sandbox(image="alpine")
        sb_default._load_runtime()
        assert checked == [fake_qemu]

    def test_save_manifest_migrates_legacy_v7_network_mode(self, tmp_path: Path):
        import json

        from quicksand_core import SaveManifest
        from quicksand_core.qemu.image_resolver import ImageResolver

        base_config = SandboxConfig(image="ubuntu").model_dump(mode="json")
        base_config.pop("network")

        for legacy_value, expected_policy in (
            ("none", NetworkPolicy.NONE),
            ("mounts_only", NetworkPolicy.MOUNTS_ONLY),
            ("full", NetworkPolicy.FULL),
        ):
            payload = {
                "version": 7,
                "config": {**base_config, "network_mode": legacy_value},
            }
            manifest = SaveManifest.model_validate_json(json.dumps(payload))
            assert manifest.config.network == expected_policy

        # Direct SandboxConfig construction still rejects removed network_mode.
        with pytest.raises(ValidationError, match="network_mode"):
            SandboxConfig.model_validate({**base_config, "network_mode": "mounts_only"})

        # Unknown legacy network_mode fails validation cleanly.
        with pytest.raises(ValidationError, match=r"Unsupported legacy config\.network_mode"):
            SaveManifest.model_validate_json(
                json.dumps({"version": 7, "config": {**base_config, "network_mode": "invalid"}})
            )

        # End-to-end validate_save() on disk with a legacy v7 manifest.json.
        save_dir = tmp_path / "legacy-save"
        overlays = save_dir / "overlays"
        overlays.mkdir(parents=True)
        (overlays / "0.qcow2").write_bytes(b"fake-qcow2")
        (save_dir / "manifest.json").write_text(
            json.dumps({"version": 7, "config": {**base_config, "network_mode": "full"}})
        )
        validated = ImageResolver().validate_save(save_dir)
        assert validated.version == 7
        assert validated.config.network == NetworkPolicy.FULL

    @pytest.mark.asyncio
    async def test_remove_ingress_reconciles_policy_managed_listener_on_404(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from quicksand_core.host.netstack import _NetStackHTTPError

        web_rule = IngressRule(id="web", guest_port=8000, host_port=0)
        stack = HostNetStack(NetworkPolicy([web_rule]), tmp_path)
        stack._build_config()
        stack._control_addr = "127.0.0.1:1"
        assert [r.id for r in stack.policy.ingress] == ["web"]
        assert "web" in stack._managed_policy_ids

        calls = 0

        async def fake_request(
            method: str, path: str, *, json_body: dict | None = None, timeout: float = 10.0
        ):
            nonlocal calls
            assert method == "DELETE" and path == "/ingress/web?policy_generation=1"
            calls += 1
            if calls == 1:
                # First DELETE succeeded on sidecar, but response was lost.
                raise TimeoutError("lost DELETE response")
            # Retry confirms absence on sidecar with 404.
            raise _NetStackHTTPError("not found", status_code=404)

        monkeypatch.setattr(stack, "_request", fake_request)

        with pytest.raises(TimeoutError):
            await stack.remove_ingress("web")
        with pytest.raises(RuntimeError, match="unknown"):
            _ = stack.policy
        assert "web" in stack._policy_ingress

        with pytest.raises(_NetStackHTTPError) as exc_info:
            await stack.remove_ingress("web")
        assert exc_info.value.status_code == 404
        assert stack.policy.ingress == ()
        assert "web" not in stack._policy_ingress
        # Ownership tombstone stays until a newer generation confirms absence
        # or add_ingress() explicitly reclaims the ID.
        assert "web" in stack._managed_policy_ids

    @pytest.mark.asyncio
    async def test_remove_ingress_404_tombstone_cleans_up_late_same_gen_publish(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from quicksand_core.host.netstack import _NetStackHTTPError

        web_rule = IngressRule(id="web", guest_port=8000, host_port=0)
        stack = HostNetStack(NetworkPolicy.MOUNTS_ONLY, tmp_path)
        stack._build_config()
        stack._control_addr = "127.0.0.1:1"
        # Simulate a lost POST /ingress for policy-managed "web" at generation 1:
        # "web" is recorded in _managed_policy_ids, not yet published on the sidecar.
        stack._managed_policy_ids.add("web")

        published = False
        deleted_in_gen2: list[str] = []

        async def fake_request(
            method: str, path: str, *, json_body: dict | None = None, timeout: float = 10.0
        ):
            nonlocal published
            if method == "DELETE" and path == "/ingress/web?policy_generation=1":
                raise _NetStackHTTPError("not found", status_code=404)
            if method == "PUT" and path == "/policy":
                assert json_body is not None
                return {"status": "updated", "generation": json_body["generation"]}
            if method == "GET" and path == "/ingress":
                if published:
                    return {
                        "ingress": [
                            {
                                "id": "web",
                                "protocol": "tcp",
                                "host_address": "127.0.0.1",
                                "host_port": 45123,
                                "guest_address": "10.0.2.15",
                                "guest_port": 8000,
                                "allow_from": ["127.0.0.1/32"],
                            }
                        ]
                    }
                return {"ingress": []}
            if method == "DELETE" and path == "/ingress/web?policy_generation=2":
                published = False
                deleted_in_gen2.append(path)
                return {"status": "removed"}
            if method == "POST" and path == "/ingress":
                assert json_body is not None
                return {
                    "id": json_body["id"],
                    "protocol": json_body["protocol"],
                    "host_address": json_body["host_address"],
                    "host_port": 45124,
                    "guest_address": "10.0.2.15",
                    "guest_port": json_body["guest_port"],
                    "allow_from": json_body.get("allow_from", []),
                }
            raise AssertionError(f"Unexpected call: {method} {path}")

        monkeypatch.setattr(stack, "_request", fake_request)

        with pytest.raises(_NetStackHTTPError) as exc_info:
            await stack.remove_ingress("web")
        assert exc_info.value.status_code == 404
        assert "web" in stack._managed_policy_ids

        # Late same-generation POST publishes before generation 2 commits.
        published = True
        await stack.update_policy(NetworkPolicy.MOUNTS_ONLY)
        assert deleted_in_gen2 == ["/ingress/web?policy_generation=2"]
        assert "web" not in stack._managed_policy_ids

        # Reclaiming an ID via caller-managed add_ingress clears any tombstone.
        stack._managed_policy_ids.add("web")
        binding = await stack.add_ingress(web_rule)
        assert binding.id == "web"
        assert "web" not in stack._managed_policy_ids

    def test_network_policy_presets_are_truthy(self):
        assert bool(NetworkPolicy.FULL) is True
        assert bool(NetworkPolicy.MOUNTS_ONLY) is True
        assert bool(NetworkPolicy.NONE) is True
        assert bool(NetworkPolicy()) is True
        assert (NetworkPolicy.FULL or NetworkPolicy.MOUNTS_ONLY) == NetworkPolicy.FULL

    def test_get_binary_path_override_returns_absolute_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from quicksand_net import get_binary_path

        fake_bin = tmp_path / "quicksand-net"
        fake_bin.write_bytes(b"#!/bin/sh\n")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("QUICKSAND_NET_BIN", "./quicksand-net")

        resolved = get_binary_path()
        assert resolved.is_absolute()
        assert resolved == fake_bin

    def test_find_free_vnc_port_excludes_static_ingress_ports(self):
        from quicksand_core.utils.network import find_free_port, find_free_vnc_port

        p1 = find_free_vnc_port()
        p2 = find_free_vnc_port(exclude={p1})
        assert p2 != p1
        assert 5900 <= p2 < 6000

        ep1 = find_free_port()
        ep2 = find_free_port(exclude={ep1})
        assert ep2 != ep1

    def test_build_binary_forces_host_goos_goarch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        import subprocess
        from types import SimpleNamespace

        import quicksand_net

        src_root = tmp_path / "pkg"
        pkg_dir = src_root / "quicksand_net"
        bin_dir = pkg_dir / "bin"
        pkg_dir.mkdir(parents=True)
        (src_root / "go.mod").write_text("module example.com/test\n", encoding="utf-8")

        monkeypatch.setattr(quicksand_net, "_PACKAGE_DIR", pkg_dir)
        monkeypatch.setattr(quicksand_net, "_BIN_DIR", bin_dir)
        monkeypatch.setattr(quicksand_net.shutil, "which", lambda _name: "/usr/bin/go")
        monkeypatch.setenv("GOOS", "plan9")
        monkeypatch.setenv("GOARCH", "386")

        seen_calls: list[tuple[list[str], dict[str, str]]] = []

        def fake_run(cmd, *, cwd=None, env=None, **_kw):
            seen_calls.append((list(cmd), dict(env or {})))
            if cmd[1:3] == ["env", "GOHOSTOS"]:
                return SimpleNamespace(returncode=0, stdout="darwin\narm64\n", stderr="")
            out_idx = cmd.index("-o") + 1
            Path(cmd[out_idx]).write_bytes(b"fake-host-binary")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(subprocess, "run", fake_run)

        built = quicksand_net.build_binary()
        assert built == bin_dir / quicksand_net._BINARY_NAME
        assert built.read_bytes() == b"fake-host-binary"
        assert len(seen_calls) == 2
        env_cmd, env_query_env = seen_calls[0]
        assert env_cmd == ["/usr/bin/go", "env", "GOHOSTOS", "GOHOSTARCH"]
        assert "GOOS" not in env_query_env and "GOARCH" not in env_query_env
        build_cmd, build_env = seen_calls[1]
        assert build_cmd[:2] == ["/usr/bin/go", "build"]
        assert build_env["GOOS"] == "darwin"
        assert build_env["GOARCH"] == "arm64"
        assert build_env["CGO_ENABLED"] == "0"

    @pytest.mark.asyncio
    async def test_update_policy_binds_fixed_ingress_before_ephemeral(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Fixed host_port rules POST before host_port=0 while keeping declaration IDs/order."""
        stack = HostNetStack(NetworkPolicy.MOUNTS_ONLY, tmp_path)
        stack._build_config()
        stack._control_addr = "127.0.0.1:1"

        posted_order: list[tuple[str, int, int]] = []

        async def fake_request(
            method: str, path: str, *, json_body: dict | None = None, timeout: float = 10.0
        ):
            if method == "PUT" and path == "/policy":
                assert json_body is not None
                return {"status": "updated", "generation": json_body["generation"]}
            if method == "GET" and path == "/ingress":
                return {"ingress": []}
            if method == "POST" and path == "/ingress":
                assert json_body is not None
                posted_order.append(
                    (json_body["id"], json_body["host_port"], json_body["guest_port"])
                )
                return {
                    "id": json_body["id"],
                    "protocol": json_body["protocol"],
                    "host_address": json_body["host_address"],
                    "host_port": json_body["host_port"] or (45000 + json_body["guest_port"]),
                    "guest_address": "10.0.2.15",
                    "guest_port": json_body["guest_port"],
                    "allow_from": json_body.get("allow_from", []),
                }
            raise AssertionError(f"Unexpected call: {method} {path}")

        monkeypatch.setattr(stack, "_request", fake_request)

        new_policy = NetworkPolicy(
            [
                IngressRule(guest_port=8001, host_port=0),
                IngressRule(guest_port=8002, host_port=18082),
                IngressRule(id="custom", guest_port=8003, host_port=0),
                IngressRule(id="fixed-named", guest_port=8004, host_port=18084),
            ]
        )
        await stack.update_policy(new_policy)

        # Fixed-port rules must POST before ephemeral (host_port=0) rules.
        assert posted_order == [
            ("policy-ing-2", 18082, 8002),
            ("fixed-named", 18084, 8004),
            ("policy-ing-1", 0, 8001),
            ("custom", 0, 8003),
        ]
        # Stored policy order and auto-assigned IDs preserve original declaration order.
        assert list(stack._policy_ingress.keys()) == [
            "policy-ing-1",
            "policy-ing-2",
            "custom",
            "fixed-named",
        ]
        assert [r.guest_port for r in stack.policy.ingress] == [8001, 8002, 8003, 8004]

    @pytest.mark.asyncio
    async def test_live_sidecar_policy_size_limit_matches_between_startup_and_update(
        self, tmp_path: Path
    ):
        """Python->sidecar startup and PUT /policy agree on the 4 MiB wire-byte policy limit."""
        import json

        from quicksand_core.host.netstack import _NetStackHTTPError, _serialize_policy
        from quicksand_net import get_binary_path

        try:
            binary = get_binary_path()
        except FileNotFoundError:
            if os.environ.get("QUICKSAND_NET_REQUIRE_LIVE") == "1":
                raise
            pytest.skip("quicksand-net binary not built in this environment")

        # Each EgressRule serialized by Python includes explicit empty cidrs/ports lists,
        # making wire JSON > 4 MiB while Go's omitempty marshal stays ~3.2 MiB.
        over_policy = NetworkPolicy(
            [
                EgressRule(domains=[f"d{i:05d}.ex"], protocol=NetworkProtocol.TCP)
                for i in range(55000)
            ]
        )
        over_wire_bytes = len(
            json.dumps(_serialize_policy(over_policy), separators=(",", ":")).encode("utf-8")
        )
        assert over_wire_bytes > 4 * 1024 * 1024

        bad_stack = HostNetStack(over_policy, tmp_path / "over", binary_path=binary)
        with pytest.raises(RuntimeError, match=r"exited|exceeds maximum size"):
            bad_stack.start()
        assert bad_stack._proc is None

        # A policy under 4 MiB on the wire must succeed at BOTH startup and update_policy().
        under_policy = NetworkPolicy(
            [
                EgressRule(domains=[f"d{i:05d}.ex"], protocol=NetworkProtocol.TCP)
                for i in range(40000)
            ]
        )
        under_wire_bytes = len(
            json.dumps(_serialize_policy(under_policy), separators=(",", ":")).encode("utf-8")
        )
        assert 2 * 1024 * 1024 < under_wire_bytes < 4 * 1024 * 1024

        good_stack = HostNetStack(under_policy, tmp_path / "under", binary_path=binary)
        try:
            good_stack.start()
            await good_stack.update_policy(under_policy)
            with pytest.raises(_NetStackHTTPError) as exc_info:
                await good_stack.update_policy(over_policy)
            assert exc_info.value.status_code == 413
        finally:
            good_stack.stop()

    @pytest.mark.asyncio
    async def test_policy_unknown_after_unacknowledged_update_and_refresh_reconciles(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Unacknowledged policy/ingress updates report unknown until refresh_policy reconciles."""
        policy_a = NetworkPolicy([EgressRule(domains=["a.example"])])
        policy_b = NetworkPolicy([EgressRule(domains=["b.example"])])
        policy_ing = NetworkPolicy(
            [
                EgressRule(domains=["c.example"]),
                IngressRule(id="web", guest_port=8080, host_port=0),
            ]
        )

        stack = HostNetStack(policy_a, tmp_path)
        stack._committed_policy_generation = 1
        stack._attempted_policy_generation = 1

        sidecar_gen = 1
        fail_put = True
        fail_post = False
        live_ingress: list[dict[str, object]] = []

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ):
            nonlocal sidecar_gen
            if method == "GET" and path == "/policy":
                return {"generation": sidecar_gen}
            if method == "GET" and path == "/ingress":
                return {"ingress": list(live_ingress)}
            if method == "PUT" and path == "/policy":
                if fail_put:
                    raise TimeoutError("lost PUT /policy ack")
                assert json_body is not None
                gen_val = json_body["generation"]
                assert isinstance(gen_val, int)
                sidecar_gen = gen_val
                return {"status": "updated", "generation": sidecar_gen}
            if method == "POST" and path == "/ingress":
                assert json_body is not None
                binding: dict[str, object] = {
                    "id": json_body["id"],
                    "host_address": json_body["host_address"],
                    "host_port": 18080,
                    "guest_address": "10.0.2.15",
                    "guest_port": json_body["guest_port"],
                    "protocol": json_body["protocol"],
                    "allow_from": json_body["allow_from"],
                }
                live_ingress.append(binding)
                if fail_post:
                    raise TimeoutError("lost POST /ingress ack")
                return binding
            raise AssertionError(f"unexpected {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)

        # 1. Lost PUT /policy ack makes synchronous stack.policy raise instead of lying.
        with pytest.raises(TimeoutError):
            await stack.update_policy(policy_b)
        with pytest.raises(RuntimeError, match="unknown"):
            _ = stack.policy

        # 2. Read-only refresh while sidecar is still at gen=1 observes policy_a without
        #    mutating sidecar state; stack.policy stays cautious while gen=2 may still land.
        observed_before = await stack.refresh_policy()
        assert observed_before == policy_a
        with pytest.raises(RuntimeError, match="unknown"):
            _ = stack.policy

        # 3. Once delayed gen=2 commits on sidecar, refresh_policy reconciles and restores .policy.
        sidecar_gen = 2
        observed_after = await stack.refresh_policy()
        assert observed_after == policy_b
        assert stack.policy == policy_b

        # 4. Lost POST /ingress ack also marks policy uncertain until refresh_policy reconciles.
        fail_put = False
        fail_post = True
        with pytest.raises(TimeoutError):
            await stack.update_policy(policy_ing)
        with pytest.raises(RuntimeError, match="unknown"):
            _ = stack.policy

        reconciled_ing = await stack.refresh_policy()
        assert reconciled_ing.egress == policy_ing.egress
        assert [r.id for r in reconciled_ing.ingress] == ["web"]
        assert reconciled_ing.ingress[0].host_port == 0
        assert stack.policy == reconciled_ing

    @pytest.mark.asyncio
    async def test_refresh_policy_keeps_ingress_uncertain_until_late_post_publishes_or_fenced(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Read-only refresh keeps a timed-out POST uncertain if it has not published yet."""
        policy_base = NetworkPolicy([EgressRule(domains=["a.example"])])
        policy_ing = NetworkPolicy(
            [
                EgressRule(domains=["a.example"]),
                IngressRule(id="web", guest_port=8080, host_port=0),
            ]
        )
        policy_no_ing = NetworkPolicy([EgressRule(domains=["b.example"])])

        stack = HostNetStack(policy_base, tmp_path)
        stack._committed_policy_generation = 1
        stack._attempted_policy_generation = 1

        sidecar_gen = 1
        live_ingress: list[dict[str, object]] = []
        delayed_binding: dict[str, object] | None = None
        fail_post = True

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ):
            nonlocal sidecar_gen, delayed_binding
            if method == "GET" and path == "/policy":
                return {"generation": sidecar_gen}
            if method == "GET" and path == "/ingress":
                return {"ingress": list(live_ingress)}
            if method == "PUT" and path == "/policy":
                assert json_body is not None
                gen_val = json_body["generation"]
                assert isinstance(gen_val, int)
                sidecar_gen = gen_val
                return {"status": "updated", "generation": sidecar_gen}
            if method == "POST" and path == "/ingress":
                assert json_body is not None
                delayed_binding = {
                    "id": json_body["id"],
                    "host_address": json_body["host_address"],
                    "host_port": 18081,
                    "guest_address": "10.0.2.15",
                    "guest_port": json_body["guest_port"],
                    "protocol": json_body["protocol"],
                    "allow_from": json_body["allow_from"],
                }
                if fail_post:
                    # Simulate POST timing out BEFORE publishing to Go's live map.
                    raise TimeoutError("POST timed out before publishing")
                live_ingress.append(delayed_binding)
                return delayed_binding
            if method == "DELETE" and path.startswith("/ingress/"):
                live_ingress.clear()
                return {"status": "deleted"}
            raise AssertionError(f"unexpected {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)

        # 1. POST /ingress times out before publishing at gen=2.
        with pytest.raises(TimeoutError):
            await stack.update_policy(policy_ing)
        with pytest.raises(RuntimeError, match="unknown"):
            _ = stack.policy

        # 2. Read-only refresh observes gen=2 and empty live_ingress; because the
        #    same-gen POST may still publish afterwards, stack.policy MUST remain unknown.
        snapshot = await stack.refresh_policy()
        assert snapshot.ingress == ()
        with pytest.raises(RuntimeError, match="unknown"):
            _ = stack.policy

        # 3. Delayed same-gen POST now publishes; subsequent refresh observes it and settles.
        assert delayed_binding is not None
        live_ingress.append(delayed_binding)
        settled = await stack.refresh_policy()
        assert [r.id for r in settled.ingress] == ["web"]
        assert stack.policy == settled

        # 4. A timed-out POST that never publishes clears once a newer generation fences it.
        live_ingress.clear()
        with pytest.raises(TimeoutError):
            await stack.update_policy(policy_ing)
        _ = await stack.refresh_policy()
        with pytest.raises(RuntimeError, match="unknown"):
            _ = stack.policy

        # Advancing to a newer generation via update_policy fences the old POST.
        await stack.update_policy(policy_no_ing)
        assert stack.policy == policy_no_ing

    def test_with_ingress_preserves_mixed_rule_ordering(self):
        from quicksand_core.host.netstack import _with_ingress

        e1 = EgressRule(domains=["a.example"])
        i1 = IngressRule(id="i1", guest_port=8001)
        e2 = EgressRule(domains=["b.example"])
        i2 = IngressRule(id="i2", guest_port=8002)
        orig = NetworkPolicy([e1, i1, e2, i2])

        rebuilt = _with_ingress(orig, (i1,))
        assert rebuilt.rules == (e1, i1, e2)

        i3 = IngressRule(id="i3", guest_port=8003)
        rebuilt2 = _with_ingress(orig, (i1, i2, i3))
        assert rebuilt2.rules == (e1, i1, e2, i2, i3)

    @pytest.mark.asyncio
    async def test_add_ingress_recovers_on_ambiguous_timeout_and_fences_duplicate(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        stack = HostNetStack(NetworkPolicy.MOUNTS_ONLY, tmp_path)
        stack._control_addr = "127.0.0.1:1"
        live: dict[str, dict[str, object]] = {}
        posted_ids: list[str] = []

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ):
            if method == "POST" and path == "/ingress":
                assert json_body is not None
                rid = str(json_body["id"])
                posted_ids.append(rid)
                live[rid] = {
                    "id": rid,
                    "protocol": json_body["protocol"],
                    "host_address": json_body["host_address"],
                    "host_port": 49152,
                    "guest_address": "10.0.2.15",
                    "guest_port": json_body["guest_port"],
                    "allow_from": json_body.get("allow_from", []),
                }
                # Simulate transport timeout AFTER sidecar created the binding.
                raise TimeoutError("lost POST /ingress response")
            if method == "GET" and path == "/ingress":
                return {"ingress": list(live.values())}
            raise AssertionError(f"Unexpected request: {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)

        # Unnamed dynamic ingress gets a deterministic client ID and recovers on timeout.
        binding = await stack.add_ingress(IngressRule(guest_port=9000, host_port=0))
        assert len(posted_ids) == 1
        assert binding.id == posted_ids[0]
        assert binding.id.startswith("ing-")
        assert binding.host_port == 49152

    def test_read_log_seeks_tail_on_large_log_file(self, tmp_path: Path):
        stack = HostNetStack(NetworkPolicy.MOUNTS_ONLY, tmp_path)
        log_path = tmp_path / "netstack.log"
        log_path.write_text(("A" * 20000) + "TAIL_MARKER", encoding="utf-8")
        stack._log_path = log_path

        tail = stack._read_log()
        assert tail.endswith("TAIL_MARKER")
        assert len(tail) <= 4096

    @pytest.mark.asyncio
    async def test_live_sidecar_duplicate_ingress_id_returns_409(self, tmp_path: Path):
        from quicksand_core.host.netstack import _NetStackHTTPError
        from quicksand_net import get_binary_path

        try:
            binary = get_binary_path()
        except FileNotFoundError:
            if os.environ.get("QUICKSAND_NET_REQUIRE_LIVE") == "1":
                raise
            pytest.skip("quicksand-net binary not built in this environment")

        stack = HostNetStack(NetworkPolicy.MOUNTS_ONLY, tmp_path / "dup", binary_path=binary)
        stack.start()
        try:
            await stack.add_ingress(IngressRule(id="dup-1", guest_port=8000, host_port=0))
            with pytest.raises(_NetStackHTTPError) as exc_info:
                await stack.add_ingress(IngressRule(id="dup-1", guest_port=8001, host_port=0))
            assert exc_info.value.status_code == 409
        finally:
            stack.stop()

    @pytest.mark.asyncio
    async def test_cancelled_add_ingress_rolls_back_created_listener_without_deleting_conflict(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from quicksand_core.host.netstack import _NetStackHTTPError

        stack = HostNetStack(NetworkPolicy.MOUNTS_ONLY, tmp_path)
        stack._control_addr = "127.0.0.1:1"
        deleted_paths: list[str] = []
        post_started = asyncio.Event()
        release_post = asyncio.Event()
        conflict_mode = False

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ):
            if method == "POST" and path == "/ingress":
                assert json_body is not None
                post_started.set()
                await release_post.wait()
                if conflict_mode:
                    raise _NetStackHTTPError("duplicate id", status_code=409)
                return {
                    "id": json_body["id"],
                    "protocol": json_body["protocol"],
                    "host_address": json_body["host_address"],
                    "host_port": 50001,
                    "guest_address": "10.0.2.15",
                    "guest_port": json_body["guest_port"],
                    "allow_from": json_body.get("allow_from", []),
                }
            if method == "DELETE":
                deleted_paths.append(path)
                return {}
            raise AssertionError(f"Unexpected request: {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)

        # Case 1: Cancelled unnamed add_ingress whose POST completes must roll back via DELETE.
        task1 = asyncio.create_task(stack.add_ingress(IngressRule(guest_port=8080, host_port=0)))
        await post_started.wait()
        task1.cancel()
        await asyncio.sleep(0)
        release_post.set()
        with pytest.raises(asyncio.CancelledError):
            await task1
        assert len(deleted_paths) == 1
        assert deleted_paths[0].startswith("/ingress/ing-")

        # Case 2: Cancelled explicit-ID add_ingress hitting 409 Conflict must
        # NOT delete the pre-existing binding.
        deleted_paths.clear()
        post_started.clear()
        release_post.clear()
        conflict_mode = True
        task2 = asyncio.create_task(
            stack.add_ingress(IngressRule(id="existing", guest_port=8081, host_port=0))
        )
        await post_started.wait()
        task2.cancel()
        await asyncio.sleep(0)
        release_post.set()
        with pytest.raises(asyncio.CancelledError):
            await task2
        assert deleted_paths == []

    @pytest.mark.asyncio
    async def test_add_ingress_cancelled_failed_rollback_tracks_pending_removal_and_reconciles(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Failed compensating DELETE retains the generated ID, surfaces it, and reconciles."""
        import asyncio

        stack = HostNetStack(NetworkPolicy.MOUNTS_ONLY, tmp_path)
        stack._control_addr = "127.0.0.1:1"
        post_started = asyncio.Event()
        release_post = asyncio.Event()
        sidecar_bindings: dict[str, dict[str, object]] = {}
        delete_should_fail = True
        delete_attempts: list[str] = []

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ):
            if method == "POST" and path == "/ingress":
                assert json_body is not None
                post_started.set()
                await release_post.wait()
                binding = {
                    "id": json_body["id"],
                    "protocol": json_body["protocol"],
                    "host_address": json_body["host_address"],
                    "host_port": 50002,
                    "guest_address": "10.0.2.15",
                    "guest_port": json_body["guest_port"],
                    "allow_from": json_body.get("allow_from", []),
                }
                sidecar_bindings[str(json_body["id"])] = binding
                return binding
            if method == "DELETE" and path.startswith("/ingress/"):
                rid = path.removeprefix("/ingress/").split("?", 1)[0]
                delete_attempts.append(rid)
                if delete_should_fail:
                    raise ConnectionError("control socket reset")
                sidecar_bindings.pop(rid, None)
                return {}
            if method == "GET" and path == "/ingress":
                return {"ingress": list(sidecar_bindings.values())}
            if method == "GET" and path == "/policy":
                return {"generation": 1}
            raise AssertionError(f"Unexpected request: {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)

        task = asyncio.create_task(stack.add_ingress(IngressRule(guest_port=8080, host_port=0)))
        await post_started.wait()
        task.cancel()
        await asyncio.sleep(0)
        release_post.set()

        with pytest.raises(RuntimeError, match=r"ing-"):
            await task

        assert len(stack.pending_ingress_removals) == 1
        leaked_id = next(iter(stack.pending_ingress_removals))
        assert leaked_id in sidecar_bindings
        assert delete_attempts == [leaked_id]

        # Read-only refresh_policy() surfaces the still-active listener ID.
        with pytest.raises(RuntimeError, match=leaked_id):
            await stack.refresh_policy()

        # Subsequent mutating/listing operation fails with the ID while DELETE still fails.
        with pytest.raises(RuntimeError, match=leaked_id):
            await stack.list_ingress()

        # Once the control path recovers, list_ingress() reconciles removal and clears state.
        delete_should_fail = False
        remaining = await stack.list_ingress()
        assert remaining == []
        assert leaked_id not in sidecar_bindings
        assert stack.pending_ingress_removals == frozenset()

    def test_get_binary_path_refuses_implicit_path_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        import quicksand_net

        fake_bin = tmp_path / "quicksand-net"
        fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
        monkeypatch.delenv("QUICKSAND_NET_BIN", raising=False)
        monkeypatch.setattr(quicksand_net, "_BIN_DIR", tmp_path / "missing-bin")
        monkeypatch.setattr(quicksand_net.shutil, "which", lambda _name: str(fake_bin))

        with pytest.raises(FileNotFoundError, match="QUICKSAND_NET_BIN"):
            quicksand_net.get_binary_path()

        # Explicit QUICKSAND_NET_BIN override continues to work.
        monkeypatch.setenv("QUICKSAND_NET_BIN", str(fake_bin))
        assert quicksand_net.get_binary_path() == fake_bin

    def test_open_ingress_non_loopback_empty_allow_from_logs_warning(
        self, caplog: pytest.LogCaptureFixture
    ):
        import logging

        with caplog.at_level(logging.WARNING, logger="quicksand.netstack"):
            HostNetStack._warn_open_ingress(
                IngressRule(id="loop", host_address="127.0.0.1", guest_port=8000), "loop"
            )
            HostNetStack._warn_open_ingress(
                IngressRule(
                    id="scoped",
                    host_address="0.0.0.0",
                    guest_port=8000,
                    allow_from=["10.0.0.0/8"],
                ),
                "scoped",
            )
            assert caplog.text == ""

            HostNetStack._warn_open_ingress(
                IngressRule(id="open-lan", host_address="0.0.0.0", guest_port=8000),
                "open-lan",
            )
        assert "open-lan" in caplog.text
        assert "empty allow_from" in caplog.text

    @pytest.mark.asyncio
    async def test_add_ingress_generated_id_retained_when_probe_or_delete_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Generated ingress IDs stay in pending_ingress_removals if GET probe or DELETE fails."""
        stack = HostNetStack(NetworkPolicy.MOUNTS_ONLY, work_dir=tmp_path)
        sidecar_bindings: dict[str, dict] = {}
        get_should_fail = True
        delete_should_fail = True
        publish_on_post = True

        async def _fake_request(method: str, path: str, *, json_body=None, timeout=10.0):
            if method == "POST" and path == "/ingress":
                assert json_body is not None
                if publish_on_post:
                    sidecar_bindings[str(json_body["id"])] = {
                        "id": json_body["id"],
                        "protocol": json_body["protocol"],
                        "host_address": json_body["host_address"],
                        "host_port": 51001,
                        "guest_address": "10.0.2.15",
                        "guest_port": json_body["guest_port"],
                        "allow_from": json_body.get("allow_from", []),
                    }
                # Simulate dropped response after sidecar accepted/processed POST.
                raise ConnectionError("response lost after POST")
            if method == "GET" and path == "/ingress":
                if get_should_fail:
                    raise ConnectionError("probe GET failed")
                return {"ingress": list(sidecar_bindings.values())}
            if method == "DELETE" and path.startswith("/ingress/"):
                rid = path.removeprefix("/ingress/").split("?", 1)[0]
                if delete_should_fail:
                    raise ConnectionError("compensating DELETE failed")
                sidecar_bindings.pop(rid, None)
                return {}
            raise AssertionError(f"Unexpected request: {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)

        # Case 1: POST committed, response lost, follow-up GET fails -> ID stays tracked.
        with pytest.raises(RuntimeError, match="status unknown after transport error"):
            await stack.add_ingress(IngressRule(guest_port=8080, host_port=0))
        assert len(stack.pending_ingress_removals) == 1
        first_id = next(iter(stack.pending_ingress_removals))
        assert first_id in sidecar_bindings

        # Recover control path: next list_ingress reconciles and removes the orphan.
        get_should_fail = False
        delete_should_fail = False
        assert await stack.list_ingress() == []
        assert first_id not in sidecar_bindings
        assert stack.pending_ingress_removals == frozenset()

        # Case 2: POST response lost, GET returns empty (not yet published), DELETE fails ->
        # ID still remains tracked so a late-binding listener is cleaned up on recovery.
        publish_on_post = False
        delete_should_fail = True
        with pytest.raises(ConnectionError, match="response lost after POST"):
            await stack.add_ingress(IngressRule(guest_port=8081, host_port=0))
        assert len(stack.pending_ingress_removals) == 1
        second_id = next(iter(stack.pending_ingress_removals))
        # Simulate sidecar publishing late after our failed DELETE.
        sidecar_bindings[second_id] = {
            "id": second_id,
            "protocol": "tcp",
            "host_address": "127.0.0.1",
            "host_port": 51002,
            "guest_address": "10.0.2.15",
            "guest_port": 8081,
            "allow_from": [],
        }

        delete_should_fail = False
        assert await stack.list_ingress() == []
        assert second_id not in sidecar_bindings
        assert stack.pending_ingress_removals == frozenset()

    @pytest.mark.asyncio
    async def test_network_update_syncs_sandbox_config_and_save_persists_policy(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """sb.network.update() updates sb.config.network so save() persists the live policy."""
        from unittest.mock import AsyncMock, MagicMock

        from quicksand_core._types import ResolvedImage
        from quicksand_core.sandbox import Sandbox

        boot_policy = NetworkPolicy([EgressRule(domains=["pypi.org"], ports=[443])])
        live_policy = NetworkPolicy([EgressRule(domains=["example.com"], ports=[443])])
        sb = Sandbox(image="alpine", network=boot_policy)

        fake_netstack = MagicMock(spec=HostNetStack)
        fake_netstack.policy = boot_policy

        async def _fake_update(policy: NetworkPolicy) -> None:
            fake_netstack.policy = policy

        async def _fake_refresh() -> NetworkPolicy:
            return fake_netstack.policy

        fake_netstack.update_policy = AsyncMock(side_effect=_fake_update)
        fake_netstack.refresh_policy = AsyncMock(side_effect=_fake_refresh)

        sb._netstack = fake_netstack
        sb._is_running = True
        monkeypatch.setattr(type(sb._process_manager), "is_running", property(lambda _self: True))

        await sb.network.update(live_policy)
        assert sb.network.policy == live_policy
        assert sb.config.network == live_policy

        # Verify _save() writes the updated live_policy into SaveManifest.config.network.
        base_disk = tmp_path / "base.qcow2"
        base_disk.write_bytes(b"fake-base")
        overlay = tmp_path / "overlay.qcow2"
        overlay.write_bytes(b"fake-overlay")
        sb._temp_dir = tmp_path
        sb._overlay_path = overlay
        sb._image = ResolvedImage(
            name="alpine",
            source="package",
            chain=[base_disk],
            guest_arch="x86_64",
        )
        sb._qmp_client = MagicMock(execute=AsyncMock(return_value={}))
        sb._overlay_manager = MagicMock(get_overlay_chain=MagicMock(return_value=[overlay]))
        monkeypatch.setattr(sb, "_guest_sync", AsyncMock())

        captured_manifests = []

        class _FakeWriter:
            def __init__(self, _name, workspace=None):
                pass

            def write(self, *, overlay_chain, manifest, **_kwargs):
                captured_manifests.append(manifest)
                return manifest

        monkeypatch.setattr("quicksand_core.qemu.save.SaveWriter", _FakeWriter)
        manifest = await sb.save("updated-net", workspace=tmp_path / "saves")
        assert len(captured_manifests) == 1
        assert manifest.config.network == live_policy

    @pytest.mark.asyncio
    async def test_refresh_policy_keeps_pending_removal_when_absent_from_get_ingress(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """refresh_policy() retains pending rollback IDs even when absent from GET /ingress."""
        import asyncio

        stack = HostNetStack(NetworkPolicy.MOUNTS_ONLY, tmp_path)
        stack._control_addr = "127.0.0.1:1"
        post_started = asyncio.Event()
        release_post = asyncio.Event()
        sidecar_bindings: dict[str, dict[str, object]] = {}
        delete_should_fail = True
        delete_attempts: list[str] = []

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ):
            if method == "POST" and path == "/ingress":
                assert json_body is not None
                post_started.set()
                await release_post.wait()
                # Sidecar publishes only AFTER refresh_policy() ran while bind was pending.
                return {
                    "id": json_body["id"],
                    "protocol": json_body["protocol"],
                    "host_address": json_body["host_address"],
                    "host_port": 50009,
                    "guest_address": "10.0.2.15",
                    "guest_port": json_body["guest_port"],
                    "allow_from": json_body.get("allow_from", []),
                }
            if method == "DELETE" and path.startswith("/ingress/"):
                rid = path.removeprefix("/ingress/").split("?", 1)[0]
                delete_attempts.append(rid)
                if delete_should_fail:
                    raise ConnectionError("control socket reset")
                sidecar_bindings.pop(rid, None)
                return {}
            if method == "GET" and path == "/ingress":
                return {"ingress": list(sidecar_bindings.values())}
            if method == "GET" and path == "/policy":
                return {"generation": 1}
            raise AssertionError(f"Unexpected request: {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)

        task = asyncio.create_task(stack.add_ingress(IngressRule(guest_port=8080, host_port=0)))
        await post_started.wait()
        task.cancel()
        await asyncio.sleep(0)
        release_post.set()

        with pytest.raises(RuntimeError, match=r"ing-"):
            await task

        leaked_id = next(iter(stack.pending_ingress_removals))
        assert sidecar_bindings == {}  # Not yet published in GET /ingress (still pending bind)

        # Even though GET /ingress returns [], refresh_policy() must keep leaked_id pending.
        with pytest.raises(RuntimeError, match=leaked_id):
            await stack.refresh_policy()
        assert leaked_id in stack.pending_ingress_removals

        # Late publish arrives on the sidecar; list_ingress() sends DELETE and cleans it up.
        sidecar_bindings[leaked_id] = {
            "id": leaked_id,
            "protocol": "tcp",
            "host_address": "127.0.0.1",
            "host_port": 50009,
            "guest_address": "10.0.2.15",
            "guest_port": 8080,
            "allow_from": [],
        }
        delete_should_fail = False
        assert await stack.list_ingress() == []
        assert leaked_id not in sidecar_bindings
        assert stack.pending_ingress_removals == frozenset()
        assert delete_attempts.count(leaked_id) == 2

    @pytest.mark.asyncio
    async def test_removing_hostfwd_reconciles_port_forwards_for_reuse_and_save(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Removing hostfwd-* prunes config.port_forwards so port reuse passes SaveManifest."""
        from unittest.mock import AsyncMock, MagicMock

        from quicksand_core._types import Forward, Guest, Host, ResolvedImage
        from quicksand_core.sandbox import Sandbox

        fwd = Forward(Host("127.0.0.1", 18080), Guest("10.0.2.15", 8000))
        sb = Sandbox(image="alpine", port_forwards=[fwd])
        stack = HostNetStack(
            sb.config.network,
            tmp_path,
            extra_ingress=[
                IngressRule(
                    id="hostfwd-0",
                    host_address="127.0.0.1",
                    host_port=18080,
                    guest_address="10.0.2.15",
                    guest_port=8000,
                    protocol="tcp",
                )
            ],
        )
        stack._control_addr = "127.0.0.1:1"
        live_bindings: dict[str, dict[str, object]] = {
            "hostfwd-0": {
                "id": "hostfwd-0",
                "protocol": "tcp",
                "host_address": "127.0.0.1",
                "host_port": 18080,
                "guest_address": "10.0.2.15",
                "guest_port": 8000,
                "allow_from": [],
            }
        }
        gen = [1]

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ):
            if method == "GET" and path == "/policy":
                return {"generation": gen[0]}
            if method == "PUT" and path == "/policy":
                assert json_body is not None
                raw_gen = json_body["generation"]
                assert isinstance(raw_gen, int)
                gen[0] = raw_gen
                return {}
            if method == "GET" and path == "/ingress":
                return {"ingress": list(live_bindings.values())}
            if method == "DELETE" and path.startswith("/ingress/"):
                rid = path.removeprefix("/ingress/").split("?", 1)[0]
                live_bindings.pop(rid, None)
                return {}
            if method == "POST" and path == "/ingress":
                assert json_body is not None
                binding = {
                    "id": json_body["id"],
                    "protocol": json_body["protocol"],
                    "host_address": json_body["host_address"],
                    "host_port": json_body["host_port"],
                    "guest_address": json_body.get("guest_address", "10.0.2.15"),
                    "guest_port": json_body["guest_port"],
                    "allow_from": json_body.get("allow_from", []),
                }
                live_bindings[str(json_body["id"])] = binding
                return binding
            raise AssertionError(f"Unexpected request: {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)
        sb._netstack = stack
        sb._port_forward_ids = [("hostfwd-0", fwd)]
        sb._is_running = True
        monkeypatch.setattr(type(sb._process_manager), "is_running", property(lambda _self: True))

        await sb.network.remove_ingress("hostfwd-0")
        assert sb.config.port_forwards == []

        reused_policy = NetworkPolicy(
            [
                IngressRule(
                    id="reused-web",
                    host_address="127.0.0.1",
                    host_port=18080,
                    guest_port=8001,
                )
            ]
        )
        await sb.network.update(reused_policy)
        assert sb.config.port_forwards == []
        assert sb.config.network == reused_policy

        base_disk = tmp_path / "base.qcow2"
        base_disk.write_bytes(b"fake-base")
        overlay = tmp_path / "overlay.qcow2"
        overlay.write_bytes(b"fake-overlay")
        sb._temp_dir = tmp_path
        sb._overlay_path = overlay
        sb._image = ResolvedImage(
            name="alpine",
            source="package",
            chain=[base_disk],
            guest_arch="x86_64",
        )
        sb._qmp_client = MagicMock(execute=AsyncMock(return_value={}))
        sb._overlay_manager = MagicMock(get_overlay_chain=MagicMock(return_value=[overlay]))
        monkeypatch.setattr(sb, "_guest_sync", AsyncMock())

        captured_manifests = []

        class _FakeWriter:
            def __init__(self, _name, workspace=None):
                pass

            def write(self, *, overlay_chain, manifest, **_kwargs):
                captured_manifests.append(manifest)
                return manifest

        monkeypatch.setattr("quicksand_core.qemu.save.SaveWriter", _FakeWriter)
        manifest = await sb.save("reused-port", workspace=tmp_path / "saves")
        assert len(captured_manifests) == 1
        assert manifest.config.port_forwards == []
        assert manifest.config.network == reused_policy

    @pytest.mark.asyncio
    async def test_uncertain_extra_ingress_not_settled_at_same_generation_and_fenced_on_update(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Timed-out hostfwd DELETE stays uncertain at the same gen until absent or fenced."""
        from unittest.mock import AsyncMock, MagicMock

        from quicksand_core._types import Forward, Guest, Host, ResolvedImage
        from quicksand_core.sandbox import Sandbox

        fwd0 = Forward(Host("127.0.0.1", 18080), Guest("10.0.2.15", 8000))
        fwd1 = Forward(Host("127.0.0.1", 18081), Guest("10.0.2.15", 8001))
        sb = Sandbox(
            image="alpine",
            network=NetworkPolicy.MOUNTS_ONLY,
            port_forwards=[fwd0, fwd1],
        )
        stack = HostNetStack(
            NetworkPolicy.MOUNTS_ONLY,
            work_dir=tmp_path,
            extra_ingress=[
                IngressRule(
                    id="hostfwd-0", host_address="127.0.0.1", host_port=18080, guest_port=8000
                ),
                IngressRule(
                    id="hostfwd-1", host_address="127.0.0.1", host_port=18081, guest_port=8001
                ),
            ],
        )
        stack._control_addr = "127.0.0.1:1"
        live_bindings: dict[str, dict[str, object]] = {
            "hostfwd-0": {
                "id": "hostfwd-0",
                "protocol": "tcp",
                "host_address": "127.0.0.1",
                "host_port": 18080,
                "guest_address": "10.0.2.15",
                "guest_port": 8000,
                "allow_from": [],
            },
            "hostfwd-1": {
                "id": "hostfwd-1",
                "protocol": "tcp",
                "host_address": "127.0.0.1",
                "host_port": 18081,
                "guest_address": "10.0.2.15",
                "guest_port": 8001,
                "allow_from": [],
            },
        }
        gen = [1]
        ingress_gets = 0

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ):
            nonlocal ingress_gets
            if method == "GET" and path == "/policy":
                return {"generation": gen[0]}
            if method == "PUT" and path == "/policy":
                assert json_body is not None
                raw_gen = json_body["generation"]
                assert isinstance(raw_gen, int)
                gen[0] = raw_gen
                return {}
            if method == "GET" and path == "/ingress":
                ingress_gets += 1
                return {"ingress": list(live_bindings.values())}
            if method == "DELETE" and path.startswith("/ingress/"):
                # Simulate timed-out DELETE whose request has not committed yet.
                raise TimeoutError("DELETE timed out in flight")
            raise AssertionError(f"Unexpected request: {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)
        sb._netstack = stack
        sb._port_forward_ids = [("hostfwd-0", fwd0), ("hostfwd-1", fwd1)]
        sb._is_running = True
        monkeypatch.setattr(type(sb._process_manager), "is_running", property(lambda _self: True))

        base_disk = tmp_path / "base.qcow2"
        base_disk.write_bytes(b"fake-base")
        overlay = tmp_path / "overlay.qcow2"
        overlay.write_bytes(b"fake-overlay")
        sb._temp_dir = tmp_path
        sb._overlay_path = overlay
        sb._image = ResolvedImage(
            name="alpine",
            source="package",
            chain=[base_disk],
            guest_arch="x86_64",
        )
        sb._qmp_client = MagicMock(execute=AsyncMock(return_value={}))
        sb._overlay_manager = MagicMock(get_overlay_chain=MagicMock(return_value=[overlay]))
        monkeypatch.setattr(sb, "_guest_sync", AsyncMock())

        # 1. Timed-out DELETE on hostfwd-0 at gen=1 leaves hostfwd-0 uncertain.
        with pytest.raises(TimeoutError):
            await sb.network.remove_ingress("hostfwd-0")
        assert stack.has_uncertain_extra_ingress is True

        # 2. Observing hostfwd-0 still live at the SAME gen=1 must NOT clear uncertainty.
        await sb.network.refresh_policy()
        assert stack.has_uncertain_extra_ingress is True
        assert "hostfwd-0" in stack.active_extra_ingress_ids
        with pytest.raises(RuntimeError, match="uncertain"):
            await sb.save("should-fail", workspace=tmp_path / "saves")

        # 3. Once the delayed DELETE commits, a subsequent refresh_policy() still
        #    queries /ingress, removes hostfwd-0, and clears uncertainty.
        live_bindings.pop("hostfwd-0")
        gets_before = ingress_gets
        await sb.network.refresh_policy()
        assert ingress_gets > gets_before
        assert stack.has_uncertain_extra_ingress is False
        assert stack.active_extra_ingress_ids == frozenset({"hostfwd-1"})
        assert sb.config.port_forwards == [fwd1]

        # 4. Timed-out DELETE on hostfwd-1 at gen=1 that NEVER commits is fenced and
        #    settled once update() advances to gen=2 > 1.
        with pytest.raises(TimeoutError):
            await sb.network.remove_ingress("hostfwd-1")
        assert stack.has_uncertain_extra_ingress is True
        await sb.network.update(NetworkPolicy.MOUNTS_ONLY)
        assert gen[0] == 2
        assert stack.has_uncertain_extra_ingress is False
        assert stack.active_extra_ingress_ids == frozenset({"hostfwd-1"})
        assert sb.config.port_forwards == [fwd1]

    def test_start_netstack_skips_hostfwd_ids_claimed_by_policy_ingress(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Restarting with surviving port_forwards + policy rule id='hostfwd-0' must not collide."""
        from quicksand_core._types import Forward, Guest, Host
        from quicksand_core.host.netstack import _assign_policy_ingress_ids
        from quicksand_core.sandbox import Sandbox

        surviving_fwd = Forward(Host("127.0.0.1", 18081), Guest("10.0.2.15", 8001))
        net_policy = NetworkPolicy([IngressRule(id="hostfwd-0", guest_port=8000, host_port=0)])
        sb = Sandbox(
            image="alpine",
            port_forwards=[surviving_fwd],
            network=net_policy,
        )
        sb._temp_dir = tmp_path
        sb._agent_port = 40000

        captured_extra: list[IngressRule] = []

        class _FakeHostNetStack:
            def __init__(self, policy, work_dir, **kwargs):
                captured_extra.extend(kwargs.get("extra_ingress", []))

            def start(self):
                return None

            def stop(self):
                return None

        monkeypatch.setattr("quicksand_core.host.netstack.HostNetStack", _FakeHostNetStack)
        sb._start_netstack()

        assert [r.id for r in captured_extra] == ["hostfwd-1"]
        assert sb._port_forward_ids == [("hostfwd-1", surviving_fwd)]
        # Verify policy ingress ID assignment succeeds with zero collision.
        assigned = _assign_policy_ingress_ids(
            net_policy.ingress, {r.id for r in captured_extra if r.id}
        )
        assert list(assigned) == ["hostfwd-0"]

    @pytest.mark.asyncio
    async def test_live_sidecar_timed_out_add_ingress_fenced_by_operation_id_before_reservation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Delayed POST /ingress arriving after compensating DELETE 404 is rejected with 409."""
        from quicksand_core.host.netstack import _NetStackHTTPError
        from quicksand_net import get_binary_path

        try:
            binary = get_binary_path()
        except FileNotFoundError:
            if os.environ.get("QUICKSAND_NET_REQUIRE_LIVE") == "1":
                raise
            pytest.skip("quicksand-net binary not built in this environment")

        stack = HostNetStack(NetworkPolicy.MOUNTS_ONLY, tmp_path / "op-fence", binary_path=binary)
        stack.start()
        try:
            real_request = stack._request
            delayed_post_payload: list[dict[str, object]] = []

            async def _drop_first_post(
                method: str, path: str, *, json_body: dict[str, object] | None = None
            ):
                if method == "POST" and path == "/ingress" and not delayed_post_payload:
                    assert json_body is not None
                    delayed_post_payload.append(dict(json_body))
                    # Simulate client timeout BEFORE the POST even reaches Go.
                    raise TimeoutError("POST /ingress timed out before server reservation")
                return await real_request(method, path, json_body=json_body)

            monkeypatch.setattr(stack, "_request", _drop_first_post)

            with pytest.raises(TimeoutError, match="timed out before server reservation"):
                await stack.add_ingress(IngressRule(guest_port=8080, host_port=0))

            # Compensating DELETE (404) recorded operation_id on Go and cleared local pending state.
            assert stack.pending_ingress_removals == frozenset()
            assert len(delayed_post_payload) == 1
            assert delayed_post_payload[0].get("operation_id")

            # Now replay the delayed POST directly against the real sidecar:
            # Go must reject it with 409 Conflict and leak zero listeners.
            with pytest.raises(_NetStackHTTPError) as exc_info:
                await real_request("POST", "/ingress", json_body=delayed_post_payload[0])
            assert exc_info.value.status_code == 409
            assert await stack.list_ingress() == []
        finally:
            stack.stop()

    @pytest.mark.asyncio
    async def test_add_ingress_explicit_id_cancelled_during_recovery_retains_pending_removal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Explicit-ID add_ingress cancelled during transport recovery retains op_id rollback."""
        import asyncio

        stack = HostNetStack(NetworkPolicy.MOUNTS_ONLY, tmp_path / "explicit-cancel")
        stack._control_addr = "127.0.0.1:1"
        stack._committed_policy_generation = 1

        list_entered = asyncio.Event()
        delete_paths: list[str] = []

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ):
            if method == "POST" and path == "/ingress":
                raise TimeoutError("lost response after server committed")
            if method == "GET" and path == "/ingress":
                list_entered.set()
                await asyncio.sleep(10)
            if method == "DELETE":
                delete_paths.append(path)
                return {"status": "removed"}
            return {"ingress": []}

        monkeypatch.setattr(stack, "_request", _fake_request)

        task = asyncio.create_task(
            stack.add_ingress(IngressRule(id="web", guest_port=8000, host_port=0))
        )
        await list_entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        # Cancellation during _list_all_ingress() must leave ("web", op_id) queued.
        assert stack.pending_ingress_removals == frozenset({"web"})

        # Next operation reconciles via operation_id + match_operation=1 and clears pending state.
        async def _reconcile_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ):
            if method == "DELETE":
                delete_paths.append(path)
                return {"status": "removed"}
            if method == "GET" and path == "/ingress":
                return {"ingress": []}
            return {}

        monkeypatch.setattr(stack, "_request", _reconcile_request)
        assert await stack.list_ingress() == []
        assert stack.pending_ingress_removals == frozenset()
        assert len(delete_paths) == 1
        assert delete_paths[0].startswith("/ingress/web?operation_id=op-")
        assert delete_paths[0].endswith("&match_operation=1")

    @pytest.mark.asyncio
    async def test_live_sidecar_delayed_delete_fenced_by_instance_id_on_id_reuse(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Delayed DELETE after retry + ID reuse at same generation cannot close replacement."""
        from quicksand_core.host.netstack import _NetStackHTTPError
        from quicksand_net import get_binary_path

        try:
            binary = get_binary_path()
        except FileNotFoundError:
            if os.environ.get("QUICKSAND_NET_REQUIRE_LIVE") == "1":
                raise
            pytest.skip("quicksand-net binary not built in this environment")

        # Start with a boot-time "web" listener to also verify readiness populates instance_id.
        stack = HostNetStack(
            NetworkPolicy([IngressRule(id="web", guest_port=8000, host_port=0)]),
            tmp_path / "inst-fence",
            binary_path=binary,
        )
        stack.start()
        try:
            real_request = stack._request
            delayed_delete_paths: list[str] = []

            async def _drop_first_delete(
                method: str, path: str, *, json_body: dict[str, object] | None = None
            ):
                if (
                    method == "DELETE"
                    and path.startswith("/ingress/web")
                    and not delayed_delete_paths
                ):
                    delayed_delete_paths.append(path)
                    raise TimeoutError("DELETE /ingress/web delayed in flight")
                return await real_request(method, path, json_body=json_body)

            monkeypatch.setattr(stack, "_request", _drop_first_delete)

            # 1. First remove_ingress("web") times out while carrying boot listener's instance_id.
            with pytest.raises(TimeoutError, match="delayed in flight"):
                await stack.remove_ingress("web")
            assert len(delayed_delete_paths) == 1
            assert "&instance_id=" in delayed_delete_paths[0]

            # 2. Retry removes the original listener cleanly, and add_ingress reuses id="web"
            #    at the exact same policy generation.
            monkeypatch.setattr(stack, "_request", real_request)
            await stack.remove_ingress("web")
            replacement = await stack.add_ingress(
                IngressRule(id="web", guest_port=8001, host_port=0)
            )
            assert replacement.id == "web"
            assert replacement.guest_port == 8001

            # 3. Replay the delayed first DELETE directly against the live sidecar:
            #    must return 404 and leave the replacement "web" listener intact.
            with pytest.raises(_NetStackHTTPError) as exc_info:
                await real_request("DELETE", delayed_delete_paths[0])
            assert exc_info.value.status_code == 404
            live = await stack.list_ingress()
            assert len(live) == 1
            assert live[0].id == "web"
            assert live[0].host_port == replacement.host_port
            assert live[0].guest_port == 8001
        finally:
            stack.stop()

    @pytest.mark.asyncio
    async def test_unscoped_timed_out_delete_blocks_same_generation_id_reuse(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Timed-out unscoped DELETE blocks reusing the ID until generation advances."""
        stack = HostNetStack(NetworkPolicy.MOUNTS_ONLY, tmp_path / "unscoped-del")
        stack._control_addr = "127.0.0.1:1"
        stack._committed_policy_generation = 1
        gen = [1]

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ):
            if method == "DELETE" and path.startswith("/ingress/ghost"):
                raise TimeoutError("unscoped DELETE timed out")
            if method == "GET" and path == "/policy":
                return {"generation": gen[0]}
            if method == "PUT" and path == "/policy":
                assert json_body is not None
                raw_gen = json_body["generation"]
                assert isinstance(raw_gen, int)
                gen[0] = raw_gen
                return {"status": "updated", "generation": gen[0]}
            if method == "POST" and path == "/ingress":
                return {
                    "id": "ghost",
                    "instance_id": "9",
                    "host_address": "127.0.0.1",
                    "host_port": 18888,
                    "guest_address": "10.0.2.15",
                    "guest_port": 8080,
                    "protocol": "tcp",
                }
            return {"ingress": []}

        monkeypatch.setattr(stack, "_request", _fake_request)

        with pytest.raises(TimeoutError, match="unscoped DELETE timed out"):
            await stack.remove_ingress("ghost")

        # Same generation: reusing "ghost" must be refused until generation advances.
        with pytest.raises(RuntimeError, match="unscoped DELETE may still be in flight"):
            await stack.add_ingress(IngressRule(id="ghost", guest_port=8080, host_port=0))

        # Advancing policy generation fences the delayed DELETE and allows reuse.
        await stack.update_policy(NetworkPolicy.MOUNTS_ONLY)
        binding = await stack.add_ingress(IngressRule(id="ghost", guest_port=8080, host_port=0))
        assert binding.id == "ghost"

    @pytest.mark.asyncio
    async def test_update_policy_preserves_unchanged_anonymous_ingress_ids_and_ports(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Removing one anonymous ingress rule keeps unchanged anonymous listeners intact."""
        r7001 = IngressRule(guest_port=7001, host_port=0)
        r7002 = IngressRule(guest_port=7002, host_port=0)
        r7003 = IngressRule(guest_port=7003, host_port=0)
        initial = NetworkPolicy([r7001, r7002])

        stack = HostNetStack(initial, tmp_path / "anon-preserve")
        stack._control_addr = "127.0.0.1:1"
        stack._committed_policy_generation = 1
        stack._policy_ingress = {"policy-ing-1": r7001, "policy-ing-2": r7002}
        stack._managed_policy_ids = {"policy-ing-1", "policy-ing-2"}

        next_ephemeral = [41003]
        gen = [1]
        live_bindings: dict[str, dict[str, object]] = {
            "policy-ing-1": {
                "id": "policy-ing-1",
                "instance_id": "1",
                "protocol": "tcp",
                "host_address": "127.0.0.1",
                "host_port": 41001,
                "guest_address": "10.0.2.15",
                "guest_port": 7001,
                "allow_from": [],
            },
            "policy-ing-2": {
                "id": "policy-ing-2",
                "instance_id": "2",
                "protocol": "tcp",
                "host_address": "127.0.0.1",
                "host_port": 41002,
                "guest_address": "10.0.2.15",
                "guest_port": 7002,
                "allow_from": [],
            },
        }
        stack._ingress_instance_ids = {"policy-ing-1": "1", "policy-ing-2": "2"}
        ops: list[tuple[str, str]] = []

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, object] | None = None
        ):
            if method == "PUT" and path == "/policy":
                assert json_body is not None
                raw_gen = json_body["generation"]
                assert isinstance(raw_gen, int)
                gen[0] = raw_gen
                return {"status": "updated", "generation": gen[0]}
            if method == "GET" and path == "/ingress":
                return {"ingress": list(live_bindings.values())}
            if method == "DELETE" and path.startswith("/ingress/"):
                rid = path.removeprefix("/ingress/").split("?", 1)[0]
                ops.append(("DELETE", rid))
                live_bindings.pop(rid, None)
                return {"status": "removed"}
            if method == "POST" and path == "/ingress":
                assert json_body is not None
                rid = str(json_body["id"])
                ops.append(("POST", rid))
                hp = json_body["host_port"]
                assert isinstance(hp, int)
                if hp == 0:
                    hp = next_ephemeral[0]
                    next_ephemeral[0] += 1
                binding = {
                    "id": rid,
                    "instance_id": str(hp),
                    "protocol": json_body["protocol"],
                    "host_address": json_body["host_address"],
                    "host_port": hp,
                    "guest_address": "10.0.2.15",
                    "guest_port": json_body["guest_port"],
                    "allow_from": json_body.get("allow_from", []),
                }
                live_bindings[rid] = binding
                return binding
            raise AssertionError(f"Unexpected request: {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)

        # 1. Drop 7001, keep 7002: only policy-ing-1 is deleted; policy-ing-2 stays live on 41002.
        await stack.update_policy(NetworkPolicy([r7002]))
        assert ops == [("DELETE", "policy-ing-1")]
        assert list(live_bindings) == ["policy-ing-2"]
        assert live_bindings["policy-ing-2"]["host_port"] == 41002
        assert stack._policy_ingress == {"policy-ing-2": r7002}

        # 2. Prepend new anonymous rule 7003 ahead of retained 7002:
        #    7002 still keeps policy-ing-2 untouched on 41002; 7003 takes policy-ing-1.
        ops.clear()
        await stack.update_policy(NetworkPolicy([r7003, r7002]))
        assert ops == [("POST", "policy-ing-1")]
        assert live_bindings["policy-ing-2"]["host_port"] == 41002
        assert live_bindings["policy-ing-1"]["guest_port"] == 7003
        assert list(stack._policy_ingress.items()) == [
            ("policy-ing-1", r7003),
            ("policy-ing-2", r7002),
        ]

    def test_ingress_guest_address_validation_and_normalization(self):
        assert IngressRule(guest_port=8000, guest_address=None).guest_address is None
        rule_ws = IngressRule(guest_port=8000, guest_address=" 10.0.2.20 ")
        assert rule_ws.guest_address == "10.0.2.20"
        assert IngressRule(guest_port=8000, guest_address="10.0.2.15").guest_address == "10.0.2.15"

        for bad in (
            "0.0.0.0",
            "255.255.255.255",
            "127.0.0.1",
            "192.168.1.5",
            "10.0.2.0",
            "10.0.2.255",
            "10.0.2.2",
            "10.0.2.3",
            "10.0.2.100",
            "::1",
            "::ffff:10.0.2.15",
        ):
            with pytest.raises(ValidationError):
                IngressRule(guest_port=8000, guest_address=bad)
            with pytest.raises(ValueError, match=r"Guest\.address"):
                Forward(Host(8080), Guest(port=80, address=bad))

        # Forward(Host, Guest) canonicalizes valid guest addresses too.
        fwd_ok = Forward(Host(8080), Guest(80, " 10.0.2.20 "))
        assert fwd_ok.guest.address == "10.0.2.20"

        # Forward(Guest, Host) rejects network/broadcast/reserved guest-forward IPs.
        for bad_gf in (
            "10.0.2.0",
            "10.0.2.255",
            "192.168.1.5",
            " 10.0.2.2 ",
            "10.0.2.3",
            "10.0.2.15",
        ):
            with pytest.raises(ValueError, match=r"Guest\.address"):
                Forward(Guest(bad_gf, 80), Host(9000))
        gf_ok = Forward(Guest("10.0.2.101", 80), Host(9000))
        assert gf_ok.guest.address == "10.0.2.101"

        # SandboxConfig rejects ingress or host_forwards targeting a configured
        # guest-forward alias (sidecar-owned), while allowing unconfigured aliases.
        with pytest.raises(ValidationError, match=r"10\.0\.2\.101"):
            SandboxConfig(
                image="alpine",
                port_forwards=[Forward(Guest(8081), Host(8082))],
                network=NetworkPolicy([IngressRule(guest_address="10.0.2.101", guest_port=8080)]),
            )
        with pytest.raises(ValidationError, match=r"10\.0\.2\.101"):
            SandboxConfig(
                image="alpine",
                port_forwards=[
                    Forward(Guest(8081), Host(8082)),
                    Forward(Host(18080), Guest(8080, "10.0.2.101")),
                ],
            )
        # Without a guest-forward claiming 10.0.2.101, targeting 10.0.2.101 is allowed.
        cfg_unclaimed = SandboxConfig(
            image="alpine",
            network=NetworkPolicy([IngressRule(guest_address="10.0.2.101", guest_port=8080)]),
        )
        assert cfg_unclaimed.network.ingress[0].guest_address == "10.0.2.101"

    @pytest.mark.skipif(
        sys.platform == "win32", reason="AF_UNIX unlink semantics differ on Windows"
    )
    def test_host_netstack_stop_only_unlinks_matching_socket_inode(self, tmp_path: Path):
        import socket as sock_mod
        import tempfile

        # Keep socket paths short for macOS sun_path length limit.
        with tempfile.TemporaryDirectory(prefix="qs-ns-") as short_dir:
            sdir = Path(short_dir)

            # (a) Unreplaced socket with matching (st_dev, st_ino) IS unlinked on stop(),
            #     and an empty fallback _socket_temp_dir IS removed via rmdir().
            owned_dir = sdir / "owned-dir"
            owned_dir.mkdir()
            owned_sock = owned_dir / "n.sock"
            s1 = sock_mod.socket(sock_mod.AF_UNIX, sock_mod.SOCK_STREAM)
            try:
                s1.bind(str(owned_sock))
                st1 = os.lstat(owned_sock)
                stack1 = HostNetStack(NetworkPolicy.MOUNTS_ONLY, tmp_path)
                stack1._socket_path = owned_sock
                stack1._socket_identity = (st1.st_dev, st1.st_ino)
                stack1._socket_temp_dir = owned_dir
                stack1.stop()
                assert not owned_sock.exists()
                assert not owned_dir.exists()
            finally:
                s1.close()

            # (b) Socket path replaced with a new Unix socket (different inode) is preserved
            #     even when _socket_temp_dir is set (non-recursive rmdir leaves non-empty dir).
            replaced_dir = sdir / "replaced-dir"
            replaced_dir.mkdir()
            replaced_sock = replaced_dir / "n.sock"
            s2 = sock_mod.socket(sock_mod.AF_UNIX, sock_mod.SOCK_STREAM)
            s3 = sock_mod.socket(sock_mod.AF_UNIX, sock_mod.SOCK_STREAM)
            try:
                s2.bind(str(replaced_sock))
                st2 = os.lstat(replaced_sock)
                replaced_sock.unlink()
                s3.bind(str(replaced_sock))
                st3 = os.lstat(replaced_sock)
                assert (st3.st_dev, st3.st_ino) != (st2.st_dev, st2.st_ino)

                stack2 = HostNetStack(NetworkPolicy.MOUNTS_ONLY, tmp_path)
                stack2._socket_path = replaced_sock
                stack2._socket_identity = (st2.st_dev, st2.st_ino)
                stack2._socket_temp_dir = replaced_dir
                stack2.stop()
                assert replaced_dir.exists()
                assert replaced_sock.exists()
                st_after = os.lstat(replaced_sock)
                assert (st_after.st_dev, st_after.st_ino) == (st3.st_dev, st3.st_ino)
            finally:
                s2.close()
                s3.close()

    @pytest.mark.asyncio
    async def test_add_ingress_reclaiming_boot_hostfwd_id_clears_extra_ingress(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Reclaiming a boot-time hostfwd-* ID after a lost DELETE clears _extra_ingress."""
        from types import SimpleNamespace
        from typing import Any, cast

        from quicksand_core.sandbox._network import NetworkController

        boot_fwd = Forward(Host(18080), Guest(8000))
        extra_rule = IngressRule(id="hostfwd-0", host_port=18080, guest_port=8000)
        stack = HostNetStack(
            NetworkPolicy.MOUNTS_ONLY,
            tmp_path,
            extra_ingress=[extra_rule],
        )
        stack._control_addr = "127.0.0.1:9999"
        stack._ingress_instance_ids["hostfwd-0"] = "boot-inst-1"

        live_bindings: dict[str, dict[str, Any]] = {
            "hostfwd-0": {
                "id": "hostfwd-0",
                "host_address": "127.0.0.1",
                "host_port": 18080,
                "guest_address": "10.0.2.15",
                "guest_port": 8000,
                "protocol": "tcp",
                "allow_from": ["127.0.0.1/32"],
                "instance_id": "boot-inst-1",
            }
        }
        policy_gen = 1

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, Any] | None = None
        ) -> Any:
            nonlocal policy_gen
            if method == "DELETE" and path.startswith("/ingress/hostfwd-0"):
                # Sidecar removes the original forward, then the HTTP response is lost.
                live_bindings.pop("hostfwd-0", None)
                raise OSError("connection reset after commit")
            if method == "POST" and path == "/ingress":
                assert json_body is not None
                rid = str(json_body["id"])
                assert rid not in live_bindings
                binding: dict[str, Any] = {
                    "id": rid,
                    "host_address": str(json_body.get("host_address", "127.0.0.1")),
                    "host_port": 29999,
                    "guest_address": "10.0.2.15",
                    "guest_port": int(json_body["guest_port"]),
                    "protocol": str(json_body.get("protocol", "tcp")),
                    "allow_from": list(json_body.get("allow_from", ["127.0.0.1/32"])),
                    "instance_id": "dyn-inst-2",
                }
                live_bindings[rid] = binding
                return binding
            if method == "GET" and path == "/ingress":
                return {"ingress": list(live_bindings.values())}
            if method == "PUT" and path == "/policy":
                policy_gen += 1
                return {"generation": policy_gen}
            if method == "GET" and path == "/policy":
                return {"generation": policy_gen}
            raise AssertionError(f"Unexpected request: {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)

        sb = SimpleNamespace(
            config=SandboxConfig(
                image="alpine",
                network=NetworkPolicy.MOUNTS_ONLY,
                port_forwards=[boot_fwd],
            ),
            _netstack=stack,
            _port_forward_ids=[("hostfwd-0", boot_fwd)],
            is_running=True,
        )
        ctrl = NetworkController(cast(Any, sb))

        # 1. Lost DELETE leaves hostfwd-0 uncertain in _extra_ingress.
        with pytest.raises(OSError, match="connection reset"):
            await ctrl.remove_ingress("hostfwd-0")
        assert stack.has_uncertain_extra_ingress is True
        assert "hostfwd-0" in stack.active_extra_ingress_ids
        assert sb.config.port_forwards == [boot_fwd]

        # 2. Reclaiming hostfwd-0 dynamically drops the stale boot forward from
        #    _extra_ingress, _uncertain_extra_removals, and sandbox.config.port_forwards.
        new_binding = await ctrl.add_ingress(IngressRule(id="hostfwd-0", guest_port=9999))
        assert new_binding.guest_port == 9999
        assert stack.has_uncertain_extra_ingress is False
        assert "hostfwd-0" not in stack.active_extra_ingress_ids
        assert sb.config.port_forwards == []

        # 3. Subsequent network.update() keeps the dynamic binding and does not
        #    resurrect the removed boot-time forward in config.port_forwards.
        await ctrl.update(NetworkPolicy.MOUNTS_ONLY)
        listed = await ctrl.list_ingress()
        assert [(b.id, b.guest_port) for b in listed] == [("hostfwd-0", 9999)]
        assert sb.config.port_forwards == []

    @pytest.mark.asyncio
    async def test_hot_save_captures_concurrent_network_update_and_serializes_pivot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Hot save reflects updates completed during guest sync and serializes the pivot."""
        import asyncio
        from typing import Any
        from unittest.mock import MagicMock

        from quicksand_core._types import Forward, Guest, Host, ResolvedImage
        from quicksand_core.sandbox import Sandbox

        boot_fwd = Forward(Host("127.0.0.1", 18080), Guest("10.0.2.15", 8000))
        initial_policy = NetworkPolicy.FULL
        tighter_policy = NetworkPolicy(
            [EgressRule(domains=["pypi.org"], ports=[443])],
        )
        post_pivot_policy = NetworkPolicy.MOUNTS_ONLY

        sb = Sandbox(
            image="alpine",
            network=initial_policy,
            port_forwards=[boot_fwd],
        )
        stack = HostNetStack(
            initial_policy,
            work_dir=tmp_path,
            extra_ingress=[
                IngressRule(
                    id="hostfwd-0",
                    host_address="127.0.0.1",
                    host_port=18080,
                    guest_port=8000,
                )
            ],
        )
        stack._control_addr = "127.0.0.1:1"
        live_bindings: dict[str, dict[str, Any]] = {
            "hostfwd-0": {
                "id": "hostfwd-0",
                "protocol": "tcp",
                "host_address": "127.0.0.1",
                "host_port": 18080,
                "guest_address": "10.0.2.15",
                "guest_port": 8000,
                "allow_from": ["127.0.0.1/32"],
                "instance_id": "inst-1",
            }
        }
        gen = [1]
        events_order: list[str] = []

        async def _fake_request(
            method: str, path: str, *, json_body: dict[str, Any] | None = None
        ) -> Any:
            if method == "GET" and path == "/policy":
                return {"generation": gen[0]}
            if method == "PUT" and path == "/policy":
                assert json_body is not None
                gen[0] = int(json_body["generation"])
                events_order.append(f"put-policy-gen-{gen[0]}")
                return {"generation": gen[0]}
            if method == "GET" and path == "/ingress":
                return {"ingress": list(live_bindings.values())}
            if method == "DELETE" and path.startswith("/ingress/hostfwd-0"):
                live_bindings.pop("hostfwd-0", None)
                events_order.append("delete-hostfwd-0")
                return {}
            raise AssertionError(f"Unexpected request: {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)
        sb._netstack = stack
        sb._port_forward_ids = [("hostfwd-0", boot_fwd)]
        sb._is_running = True
        monkeypatch.setattr(type(sb._process_manager), "is_running", property(lambda _self: True))

        base_disk = tmp_path / "base.qcow2"
        base_disk.write_bytes(b"fake-base")
        overlay = tmp_path / "overlay.qcow2"
        overlay.write_bytes(b"fake-overlay")
        sb._temp_dir = tmp_path
        sb._overlay_path = overlay
        sb._image = ResolvedImage(
            name="alpine",
            source="package",
            chain=[base_disk],
            guest_arch="x86_64",
        )
        sb._overlay_manager = MagicMock(get_overlay_chain=MagicMock(return_value=[overlay]))

        sync_entered = asyncio.Event()
        release_sync = asyncio.Event()

        async def _paused_guest_sync(*, timeout: float = 30.0, trim: bool = False) -> None:
            sync_entered.set()
            await release_sync.wait()

        monkeypatch.setattr(sb, "_guest_sync", _paused_guest_sync)

        pivot_entered = asyncio.Event()
        release_pivot = asyncio.Event()

        async def _fake_qmp_execute(command: str, **kwargs: Any) -> dict[str, Any]:
            if command == "blockdev-snapshot-sync":
                pivot_entered.set()
                await release_pivot.wait()
                events_order.append("pivot-done")
            return {}

        sb._qmp_client = MagicMock(execute=_fake_qmp_execute)

        class _FakeWriter:
            def __init__(self, _name: str, workspace: Path | None = None):
                pass

            def write(self, *, overlay_chain: Any, manifest: Any, **_kwargs: Any) -> Any:
                return manifest

        monkeypatch.setattr("quicksand_core.qemu.save.SaveWriter", _FakeWriter)

        save_task = asyncio.create_task(sb.save("hot-sync-race", workspace=tmp_path / "saves"))
        await sync_entered.wait()

        # Tighten egress AND remove static forward while guest sync is waiting.
        await sb.network.update(tighter_policy)
        await sb.network.remove_ingress("hostfwd-0")
        release_sync.set()

        # Wait until save holds _control_lock inside QMP blockdev-snapshot-sync,
        # then kick off another policy change and prove it waits until after pivot.
        await pivot_entered.wait()
        post_pivot_task = asyncio.create_task(sb.network.update(post_pivot_policy))
        await asyncio.sleep(0.02)
        assert not post_pivot_task.done()

        release_pivot.set()
        manifest = await save_task
        await post_pivot_task

        assert manifest.config.network == tighter_policy
        assert manifest.config.port_forwards == []
        assert sb.network.policy == post_pivot_policy
        assert events_order == [
            "put-policy-gen-1",
            "delete-hostfwd-0",
            "pivot-done",
            "put-policy-gen-2",
        ]

    def test_build_network_args_validates_tcp_endpoint(self):
        from quicksand_core.host.netstack import NetStackEndpoint
        from quicksand_core.qemu.platform import get_platform_config

        cfg = SandboxConfig(image="alpine", network=NetworkPolicy.MOUNTS_ONLY)
        platform = get_platform_config()

        v4_args = platform._build_network_args(cfg, NetStackEndpoint("tcp", "127.0.0.1:42000"))
        assert "stream,id=net0,addr.type=inet,addr.host=127.0.0.1,addr.port=42000" in v4_args

        v6_args = platform._build_network_args(cfg, NetStackEndpoint("tcp", "[::1]:42000"))
        assert "stream,id=net0,addr.type=inet,addr.host=::1,addr.port=42000" in v6_args

        for bad_ep in (
            NetStackEndpoint("tcp", "127.0.0.1,foo=bar:42000"),
            NetStackEndpoint("tcp", "127.0.0.1"),
            NetStackEndpoint("tcp", "127.0.0.1:0"),
            NetStackEndpoint("tcp", "127.0.0.1:70000"),
            NetStackEndpoint("udp", "127.0.0.1:42000"),  # ty: ignore[invalid-argument-type]
        ):
            with pytest.raises(ValueError):
                platform._build_network_args(cfg, bad_ep)


class TestRound44Hardening:
    """Regression tests for Round 44: sidecar exit and fixed-port release on QEMU disconnect."""

    def test_sidecar_exits_and_releases_fixed_ingress_port_on_qemu_disconnect(self, tmp_path: Path):
        from quicksand_net import get_binary_path

        try:
            binary = get_binary_path()
        except FileNotFoundError:
            if os.environ.get("QUICKSAND_NET_REQUIRE_LIVE") == "1":
                raise
            pytest.skip("quicksand-net binary not built in this environment")

        # Reserve an unused host port so we can assert the first sidecar releases it
        # without waiting for parent stdin EOF or sandbox.stop().
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            fixed_port = probe.getsockname()[1]

        policy = NetworkPolicy(
            IngressRule(
                id="web",
                guest_port=8000,
                host_port=fixed_port,
                host_address="127.0.0.1",
            )
        )
        stack1 = HostNetStack(policy, tmp_path / "sb1", binary_path=binary)
        stack2 = HostNetStack(policy, tmp_path / "sb2", binary_path=binary)
        try:
            ep1 = stack1.start()
            assert stack1._proc is not None
            assert stack1._proc.stdin is not None
            assert not stack1._proc.stdin.closed

            stack1.authorize_qemu_peer(os.getpid())
            if ep1.network == "unix":
                peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                peer.connect(ep1.address)
            else:
                host, port_s = ep1.address.rsplit(":", 1)
                peer = socket.create_connection((host, int(port_s)), timeout=3)

            # Confirm the sidecar stays alive while QEMU is connected.
            time.sleep(0.15)
            assert stack1._proc.poll() is None

            # Simulate QEMU crashing or powering off while Python keeps stdin open.
            peer.close()
            rc = stack1._proc.wait(timeout=5)
            assert rc == 0, f"expected clean exit after QEMU disconnect, got rc={rc}"
            assert not stack1._proc.stdin.closed

            # A replacement sandbox can immediately rebind the same fixed host_port.
            stack2.start()
            assert stack2._proc is not None
            assert stack2._proc.poll() is None
        finally:
            stack1.stop()
            stack2.stop()


class TestRound45Hardening:
    """Regression tests for Round 45: pre-READY Unix socket cleanup without unverified unlinks."""

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX AF_UNIX peer credential test")
    def test_pre_ready_timeout_cleans_up_bound_unix_socket_and_fallback_dir(self, tmp_path: Path):
        # Force the short-path fallback dir (/tmp/qsnet-*) by using a 0755 work_dir.
        work_dir = tmp_path / "work"
        work_dir.mkdir(mode=0o755)
        os.chmod(work_dir, 0o755)

        marker = tmp_path / "bound_path.txt"
        stub = tmp_path / "stalling_sidecar.py"
        stub.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, socket, sys, time\n"
            "cfg = json.loads(sys.stdin.readline())\n"
            "listen = cfg['qemu_listen']\n"
            "assert listen.startswith('unix:')\n"
            "sock_path = listen[len('unix:'):]\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "s.bind(sock_path)\n"
            "s.listen(1)\n"
            f"pathlib.Path({str(marker)!r}).write_text(sock_path, encoding='utf-8')\n"
            "# Stall before printing READY with default SIGTERM (no unlink handler).\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        os.chmod(stub, 0o755)

        stack = HostNetStack(NetworkPolicy.MOUNTS_ONLY, work_dir, binary_path=stub)
        with pytest.raises(TimeoutError, match="did not report readiness"):
            stack.start(timeout=0.8)

        assert marker.exists(), "stub child did not reach bind+listen before timeout"
        bound_sock = Path(marker.read_text(encoding="utf-8").strip())
        fallback_dir = bound_sock.parent
        assert fallback_dir.name.startswith("qsnet-")
        assert not bound_sock.exists(), f"leaked pre-READY Unix socket: {bound_sock}"
        assert not fallback_dir.exists(), f"leaked fallback qsnet-* dir: {fallback_dir}"

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX AF_UNIX peer credential test")
    def test_pre_ready_probe_refuses_socket_owned_by_different_process(self, tmp_path: Path):
        from quicksand_core.host._unix_socket import probe_listening_socket_identity

        with tempfile.TemporaryDirectory(prefix="qs-r45-", dir="/tmp") as short_dir:
            sock_path = Path(short_dir) / "other.sock"
            other = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    (
                        "import socket, sys, time\n"
                        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                        "s.bind(sys.argv[1])\n"
                        "s.listen(1)\n"
                        "sys.stdout.write('OK\\n'); sys.stdout.flush()\n"
                        "time.sleep(30)\n"
                    ),
                    str(sock_path),
                ],
                stdout=subprocess.PIPE,
                text=True,
            )
            try:
                assert other.stdout is not None
                assert other.stdout.readline().strip() == "OK"
                # Matching PID returns the exact (st_dev, st_ino) identity.
                st = os.lstat(sock_path)
                assert probe_listening_socket_identity(sock_path, other.pid) == (
                    st.st_dev,
                    st.st_ino,
                )
                # Mismatched PID (another process's socket) returns None -> never unlinked.
                assert probe_listening_socket_identity(sock_path, os.getpid()) is None
            finally:
                other.kill()
                other.wait(timeout=5)


class TestRound46Hardening:
    """Regression tests for Round 46 hardening fixes."""

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX AF_UNIX SMB child test")
    def test_smb_unix_server_pre_ready_stall_cleans_up_socket_and_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from quicksand_core.host import smb as smb_mod

        marker = tmp_path / "smb_bound.txt"
        stub = tmp_path / "fake_smb_child.py"
        stub.write_text(
            "import pathlib, signal, socket, sys, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "idx = sys.argv.index('--unix-socket')\n"
            "sock_path = sys.argv[idx + 1]\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "s.bind(sock_path)\n"
            "s.listen(1)\n"
            f"pathlib.Path({str(marker)!r}).write_text(sock_path, encoding='utf-8')\n"
            "# Stall before printing READY and ignore stdin EOF + SIGTERM so parent must SIGKILL.\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )

        real_popen = subprocess.Popen

        def _fake_popen(cmd, *args, **kwargs):
            # Rewrite `-m quicksand_smb ...` to invoke our stalling stub with the same flags.
            idx = cmd.index("quicksand_smb")
            rewritten = [sys.executable, str(stub), *cmd[idx + 1 :]]
            return real_popen(rewritten, *args, **kwargs)

        monkeypatch.setattr(smb_mod.subprocess, "Popen", _fake_popen)
        monkeypatch.setattr(smb_mod.QuicksandSMBUnixServer, "_STARTUP_TIMEOUT_S", 0.6)

        srv = smb_mod.QuicksandSMBUnixServer()
        with pytest.raises(TimeoutError, match="did not become ready"):
            srv.start()

        assert marker.exists(), "stalling SMB stub did not reach bind+listen before timeout"
        bound_sock = Path(marker.read_text(encoding="utf-8").strip())
        sock_dir = bound_sock.parent
        assert sock_dir.name.startswith("qs-smb-")
        assert not bound_sock.exists(), f"leaked pre-READY SMB Unix socket: {bound_sock}"
        assert not sock_dir.exists(), f"leaked qs-smb-* dir: {sock_dir}"
