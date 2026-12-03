"""Unit tests for host-enforced network policy types, QEMU args, and HostNetStack."""

from __future__ import annotations

import json
import socket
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
from quicksand_core.qemu.platform import RuntimeInfo, get_platform_config


class TestPolicyValidation:
    """Validation and normalization of EgressRule, IngressRule, and NetworkPolicy."""

    def test_egress_rule_normalizes_domains_and_cidrs(self):
        rule = EgressRule(
            domains=["  Example.COM. ", "*.GitHub.COM", "*"],
            cidrs=["1.1.1.1", "2001:db8::1", "10.20.0.5/16"],
            ports=[80, 443],
            protocol=NetworkProtocol.TCP,
        )
        assert rule.domains == ["example.com", "*.github.com", "*"]
        assert rule.cidrs == ["1.1.1.1/32", "2001:db8::1/128", "10.20.0.0/16"]
        assert rule.action is RuleAction.ALLOW
        assert rule.protocol is NetworkProtocol.TCP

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
            guest_port=8080,
            host_port=0,
            host_address="127.0.0.1",
            protocol="tcp",
            allow_from=["127.0.0.1", "10.0.0.5/24"],
        )
        assert rule.host_port == 0
        assert rule.allow_from == ["127.0.0.1/32", "10.0.0.0/24"]

        with pytest.raises(ValidationError):
            IngressRule(guest_port=0)
        with pytest.raises(ValidationError):
            IngressRule(guest_port=80, host_port=70000)
        with pytest.raises(ValidationError):
            IngressRule(guest_port=80, host_address="not-an-ip")
        with pytest.raises(ValidationError):
            IngressRule(guest_port=80, allow_from=["bad-cidr"])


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

    def _build_cmd(self, endpoint: NetStackEndpoint | None) -> list[str]:
        platform = get_platform_config()
        runtime = RuntimeInfo(
            qemu_binary=Path("/usr/bin/qemu-system-fake"),
            qemu_img=Path("/usr/bin/qemu-img"),
            runtime_dir=Path("/usr/bin"),
        )
        config = SandboxConfig(
            image="alpine",
            network_policy=NetworkPolicy() if endpoint is not None else None,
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


class TestWireSerializationAndMixinGuards:
    """Wire serialization and unstarted Sandbox guard errors."""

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
            "allow_from": ["127.0.0.1/32"],
        }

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


class TestHostNetStackLiveBinary:
    """Direct sidecar lifecycle and authenticated control API tests against quicksand-net."""

    @pytest.mark.asyncio
    async def test_start_control_api_and_stop(self, tmp_path: Path):
        from quicksand_net import get_binary_path

        try:
            binary = get_binary_path()
        except FileNotFoundError:
            pytest.skip("quicksand-net binary not built in this environment")

        policy = NetworkPolicy(
            egress=[EgressRule(domains=["example.com"], ports=[443])],
            ingress=[IngressRule(id="init-web", guest_port=8000, host_port=0)],
        )
        stack = HostNetStack(
            policy,
            tmp_path,
            extra_ingress=[
                IngressRule(
                    id="_quicksand_agent",
                    guest_port=20001,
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

            # Unauthenticated control API call must be rejected with 401.
            req = urllib.request.Request(f"{stack.control_url}/events")
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                urllib.request.urlopen(req, timeout=5)
            assert exc_info.value.code == 401

            # Internal _quicksand_* ingress is hidden from user-facing list_ingress().
            bindings = await stack.list_ingress()
            assert [b.id for b in bindings] == ["init-web"]
            assert bindings[0].host_port > 0

            # Dynamic ingress add/remove works and binds an ephemeral port.
            added = await stack.add_ingress(
                IngressRule(id="dyn", guest_port=9000, host_port=0, allow_from=["127.0.0.1/32"])
            )
            assert added.id == "dyn"
            assert added.host_port > 0
            with socket.create_connection(("127.0.0.1", added.host_port), timeout=2):
                pass

            await stack.remove_ingress("dyn")
            assert [b.id for b in await stack.list_ingress()] == ["init-web"]

            # Live policy update succeeds.
            updated = NetworkPolicy(
                egress=[EgressRule(domains=["pypi.org"], ports=[443])],
            )
            await stack.update_policy(updated)
            assert stack.policy == updated

            # Audit events endpoint returns structured events (including the ingress probe).
            events = await stack.get_events()
            assert any(e.direction == "ingress" and e.allowed for e in events)

            # Config file written with guest_forwards using wire schema.
            assert json.loads((tmp_path / "netstack-config.json").read_text())["control_token"]
        finally:
            stack.stop()

        assert not stack.is_running
        assert not (tmp_path / "netstack-config.json").exists()
