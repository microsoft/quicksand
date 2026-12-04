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
    NetworkMode,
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

        policy = NetworkPolicy(egress=[rule], ingress=[ing])
        assert isinstance(policy.egress, tuple)
        assert isinstance(policy.ingress, tuple)
        with pytest.raises(ValidationError):
            policy.default_egress = RuleAction.ALLOW  # type: ignore[misc]
        with pytest.raises(ValidationError):
            NetworkPolicy.model_validate({"unknown_field": True})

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

    @pytest.mark.parametrize("bad_port", [0, -1, 65536])
    def test_egress_rule_rejects_invalid_ports(self, bad_port: int):
        with pytest.raises(ValidationError):
            EgressRule(domains=["example.com"], ports=[bad_port])

    def test_egress_rule_rejects_invalid_cidr(self):
        with pytest.raises(ValidationError):
            EgressRule(cidrs=["not-an-ip"])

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
                ingress=[
                    IngressRule(id="dup", guest_port=8000, host_port=0),
                    IngressRule(id="dup", guest_port=8001, host_port=0),
                ]
            )


class TestSandboxConfigNetworkPolicy:
    """SandboxConfig integration with NetworkPolicy."""

    def test_rejects_network_mode_none(self):
        with pytest.raises(ValidationError, match=r"NetworkMode\.NONE"):
            SandboxConfig(
                image="alpine",
                network_mode=NetworkMode.NONE,
                network_policy=NetworkPolicy(),
            )

    def test_allows_default_and_full_network_mode(self):
        cfg_default = SandboxConfig(image="alpine", network_policy=NetworkPolicy())
        assert cfg_default.network_mode is NetworkMode.MOUNTS_ONLY
        assert cfg_default.network_policy is not None

        cfg_full = SandboxConfig(
            image="alpine",
            network_mode=NetworkMode.FULL,
            network_policy=NetworkPolicy(default_egress=RuleAction.ALLOW),
        )
        assert cfg_full.network_mode is NetworkMode.FULL

    def test_allows_multiple_ephemeral_ingress_ports(self):
        cfg = SandboxConfig(
            image="alpine",
            network_policy=NetworkPolicy(
                ingress=[
                    IngressRule(guest_port=8000, host_port=0),
                    IngressRule(guest_port=8001, host_port=0),
                ]
            ),
        )
        assert cfg.network_policy is not None
        assert len(cfg.network_policy.ingress) == 2

    def test_rejects_duplicate_ingress_host_ports(self):
        with pytest.raises(ValidationError, match="Duplicate ingress listener"):
            SandboxConfig(
                image="alpine",
                network_policy=NetworkPolicy(
                    ingress=[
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
                network_policy=NetworkPolicy(
                    ingress=[IngressRule(guest_port=8000, host_port=18080)]
                ),
            )

    def test_allows_same_port_for_different_protocols(self):
        cfg = SandboxConfig(
            image="alpine",
            network_policy=NetworkPolicy(
                ingress=[
                    IngressRule(guest_port=5353, host_port=15353, protocol="tcp"),
                    IngressRule(guest_port=5353, host_port=15353, protocol="udp"),
                ]
            ),
        )
        assert cfg.network_policy is not None
        assert len(cfg.network_policy.ingress) == 2


class TestQemuNetdevStreamArgs:
    """PlatformConfig builds -netdev stream args when netstack_endpoint is provided."""

    def _build_cmd(
        self,
        endpoint: NetStackEndpoint | None,
        *,
        policy: NetworkPolicy | None = None,
    ) -> list[str]:
        platform = get_platform_config()
        runtime = RuntimeInfo(
            qemu_binary=Path("/usr/bin/qemu-system-fake"),
            qemu_img=Path("/usr/bin/qemu-img"),
            runtime_dir=Path("/usr/bin"),
        )
        effective_policy = policy if policy is not None else (NetworkPolicy() if endpoint else None)
        config = SandboxConfig(
            image="alpine",
            network_policy=effective_policy,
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

    def test_none_endpoint_keeps_slirp_unchanged(self):
        cmd = self._build_cmd(None)
        idx = cmd.index("-netdev")
        assert cmd[idx + 1].startswith("user,id=net0,restrict=on,")

    def test_policy_without_endpoint_fails_closed(self):
        with pytest.raises(ValueError, match="netstack_endpoint is required"):
            self._build_cmd(None, policy=NetworkPolicy())


class TestWireSerializationAndMixinGuards:
    """Wire serialization, SMB TCP stop behavior, and unstarted Sandbox guard errors."""

    def test_wire_serialization_matches_go_contract(self):
        policy = NetworkPolicy(
            default_egress=RuleAction.DENY,
            block_private=True,
            inspect_sni=False,
            egress=[
                EgressRule(
                    action=RuleAction.ALLOW,
                    domains=["pypi.org"],
                    ports=[443],
                    protocol=NetworkProtocol.TCP,
                )
            ],
        )
        assert _serialize_policy(policy) == {
            "default_egress": "deny",
            "block_private": True,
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
    async def test_sandbox_network_methods_reject_unstarted_sandbox(self):
        sb = Sandbox(image="alpine", network_policy=NetworkPolicy())
        with pytest.raises(RuntimeError, match="network_policy"):
            await sb.update_network_policy(NetworkPolicy())
        with pytest.raises(RuntimeError, match="network_policy"):
            await sb.add_ingress(IngressRule(guest_port=80))
        with pytest.raises(RuntimeError, match="network_policy"):
            await sb.remove_ingress("web")
        with pytest.raises(RuntimeError, match="network_policy"):
            await sb.list_ingress()
        with pytest.raises(RuntimeError, match="network_policy"):
            await sb.get_network_events()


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
            egress=[EgressRule(domains=["example.com"], ports=[443])],
            ingress=[IngressRule(id="init-web", guest_port=8000, host_port=0)],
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
                egress=[EgressRule(domains=["pypi.org"], ports=[443])],
                ingress=[IngressRule(id="updated-web", guest_port=8001, host_port=0)],
            )
            await stack.update_policy(updated)
            assert stack.policy == updated
            after_ids = {b.id for b in await stack.list_ingress()}
            assert after_ids == {"updated-web", "hostfwd-0"}

            # Removing a policy-managed ingress rule then reapplying the same policy
            # must reconcile against live bindings and re-open the removed listener.
            await stack.remove_ingress("updated-web")
            assert {b.id for b in await stack.list_ingress()} == {"hostfwd-0"}
            await stack.update_policy(updated)
            assert {b.id for b in await stack.list_ingress()} == {"updated-web", "hostfwd-0"}

            # Concurrent update_policy calls serialize cleanly without leaving orphaned listeners.
            p_a = NetworkPolicy(
                egress=[EgressRule(domains=["a.example"], ports=[443])],
                ingress=[IngressRule(id="ing-a", guest_port=8010, host_port=0)],
            )
            p_b = NetworkPolicy(
                egress=[EgressRule(domains=["b.example"], ports=[443])],
                ingress=[IngressRule(id="ing-b", guest_port=8011, host_port=0)],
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
        sb = Sandbox(image="alpine", network_policy=NetworkPolicy())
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
            await stack.update_policy(
                NetworkPolicy(ingress=[IngressRule(id="hostfwd-0", guest_port=9090)])
            )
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
                rule_id = path.removeprefix("/ingress/")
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
            await stack.update_policy(NetworkPolicy(ingress=[web_rule]))
        assert "web" in sidecar_bindings

        # Subsequent update to empty ingress reconciles against GET /ingress and deletes "web".
        await stack.update_policy(NetworkPolicy())
        assert sidecar_bindings == {}

        # 2. Lost DELETE ack: sidecar deleted "web", caller timed out.
        await stack.update_policy(NetworkPolicy(ingress=[web_rule]))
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
        sb = Sandbox(image="alpine", network_policy=NetworkPolicy())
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
                rule_id = path.removeprefix("/ingress/")
                sidecar_bindings.pop(rule_id, None)
                return {"status": "deleted"}
            raise AssertionError(f"Unexpected request: {method} {path}")

        monkeypatch.setattr(stack, "_request", _fake_request)

        # 1. Explicit ID colliding with unmanaged dynamic binding fails BEFORE PUT /policy.
        with pytest.raises(_NetStackHTTPError, match="already exists"):
            await stack.update_policy(
                NetworkPolicy(
                    egress=[EgressRule(domains=["new.example"], ports=[443])],
                    ingress=[IngressRule(id="dyn", guest_port=8080)],
                )
            )
        assert put_calls == []
        assert stack.policy.egress == ()

        # 2. Anonymous policy ingress rule auto-ID skips occupied dynamic "policy-ing-1".
        await stack.update_policy(NetworkPolicy(ingress=[IngressRule(guest_port=8080)]))
        assert "policy-ing-2" in sidecar_bindings
        assert "policy-ing-1" in sidecar_bindings  # dynamic binding untouched

        # 3. Definite HTTP 500 on POST /ingress updates stack.policy.egress immediately AND
        # releases ownership of the failed ID so a later dynamic add_ingress() survives.
        fail_post_mode["mode"] = "http500"
        new_egress = [EgressRule(domains=["applied.example"], ports=[443])]
        with pytest.raises(_NetStackHTTPError, match="bind failed"):
            await stack.update_policy(
                NetworkPolicy(
                    egress=new_egress,
                    ingress=[IngressRule(id="web2", guest_port=8081)],
                )
            )
        assert stack.policy.egress == tuple(new_egress)
        await stack.add_ingress(IngressRule(id="web2", guest_port=8081))
        assert "web2" in sidecar_bindings
        # Future update_policy() must NOT delete dynamically added "web2".
        await stack.update_policy(NetworkPolicy(egress=new_egress))
        assert "web2" in sidecar_bindings

        # 4. Transport timeout before commit followed by dynamic add_ingress() clears ownership.
        fail_post_mode["mode"] = "timeout_uncommitted"
        with pytest.raises(TimeoutError):
            await stack.update_policy(
                NetworkPolicy(ingress=[IngressRule(id="web3", guest_port=8082)])
            )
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
            assert sock_path is not None and sock_path.exists()
            assert (sock_path.stat().st_mode & 0o777) == 0o600
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.settimeout(2.0)
            client.connect(str(sock_path))

            deadline = time.monotonic() + 2.0
            while len(srv._active_conns) < 1 and time.monotonic() < deadline:
                time.sleep(0.02)
            assert len(srv._active_conns) == 1

            srv.stop()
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
            network_policy=NetworkPolicy(),
            host_dns_proxy=True,
        )
        sb._temp_dir = tmp_path
        monkeypatch.setattr(sb, "_check_memory_budget", lambda: None)
        monkeypatch.setattr(sb, "_ensure_smb_server", lambda: None)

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
        # Overlapping canonical and wildcard fixed binds must fail validation.
        conflict_pairs = [
            ("0.0.0.0", "127.0.0.1"),
            ("127.0.0.1", "0.0.0.0"),
            ("::1", "0:0:0:0:0:0:0:1"),
            ("::ffff:127.0.0.1", "127.0.0.1"),
            ("::ffff:127.0.0.1", "0.0.0.0"),
            ("::", "::1"),
            ("::", "127.0.0.1"),
            ("::", "0.0.0.0"),
        ]
        for addr_a, addr_b in conflict_pairs:
            with pytest.raises(ValidationError, match="Duplicate ingress listener"):
                NetworkPolicy(
                    ingress=[
                        IngressRule(id="a", host_address=addr_a, host_port=8080, guest_port=80),
                        IngressRule(id="b", host_address=addr_b, host_port=8080, guest_port=81),
                    ]
                )

        # Forward(Host("0.0.0.0:8080"), ...) also conflicts with 127.0.0.1:8080 ingress.
        with pytest.raises(ValidationError, match="Duplicate ingress listener"):
            SandboxConfig(
                image="alpine",
                port_forwards=[Forward(Host("0.0.0.0:8080"), Guest(80))],
                network_policy=NetworkPolicy(
                    ingress=[
                        IngressRule(id="a", host_address="127.0.0.1", host_port=8080, guest_port=81)
                    ]
                ),
            )

        # Non-overlapping pairs and multiple ephemeral host_port=0 rules remain valid.
        ok = NetworkPolicy(
            ingress=[
                IngressRule(id="v4", host_address="127.0.0.1", host_port=8080, guest_port=80),
                IngressRule(id="v6", host_address="::1", host_port=8080, guest_port=81),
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
            egress=[EgressRule(domains=["initial.example"], ports=[443])],
            ingress=[IngressRule(id="init-web", guest_port=8000, host_port=0)],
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
                        egress=[EgressRule(domains=["should-not-apply.example"], ports=[443])],
                        ingress=[
                            IngressRule(
                                id="clash",
                                host_address="0.0.0.0",
                                host_port=fixed_port,
                                guest_port=8001,
                            )
                        ],
                    )
                )

            assert await stack.get_policy_generation() == gen_before
            assert stack.policy == init_policy
            live_ids = {b.id for b in await stack.list_ingress()}
            assert live_ids == {"init-web", dyn.id}

            # Multiple ephemeral host_port=0 rules still succeed cleanly.
            ephemeral_policy = NetworkPolicy(
                egress=[EgressRule(domains=["ok.example"], ports=[443])],
                ingress=[
                    IngressRule(id="e1", guest_port=8001, host_port=0),
                    IngressRule(id="e2", guest_port=8002, host_port=0),
                ],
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
        stack._policy_generation = 1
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

        p1 = NetworkPolicy(egress=[EgressRule(domains=["first.example"], ports=[443])])
        with pytest.raises(TimeoutError, match="lost PUT"):
            await stack.update_policy(p1)

        # Next update_policy reconciles against GET /policy, adopts p1's egress before
        # running preflight, and sends generation 3.
        p2 = NetworkPolicy(egress=[EgressRule(domains=["second.example"], ports=[443])])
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
