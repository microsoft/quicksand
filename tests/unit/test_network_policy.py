"""Unit tests for network policy types, NetworkController, QEMU args, and HostNetStack."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import warnings
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Literal
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from pydantic import ValidationError
from quicksand import (
    LAN,
    PUBLIC,
    Egress,
    Forward,
    ForwardBinding,
    Guest,
    Host,
    Ingress,
    Mount,
    NetworkController,
    NetworkPolicy,
    NetworkProtocol,
    NetworkTarget,
    PortForwardsController,
    RuleAction,
    Sandbox,
    SandboxConfig,
)
from quicksand_core._types import ResolvedImage, SaveManifest
from quicksand_core.host import Accelerator
from quicksand_core.host.netstack import (
    HostNetStack,
    NetStackClient,
    NetStackEndpoint,
    NetStackHTTPError,
    _LoopTrackedLock,
    _PendingForwardRollback,
    _serialize_forward,
    _serialize_policy,
)
from quicksand_core.host.smb import QuicksandSMBTCPServer, QuicksandSMBUnixServer, create_smb_server
from quicksand_core.qemu.image_resolver import ImageResolver
from quicksand_core.qemu.platform import RuntimeInfo, check_qemu_stream_netdev, get_platform_config


def _require_net_binary() -> Path:
    from quicksand_net import get_binary_path

    try:
        return get_binary_path()
    except FileNotFoundError:
        if os.environ.get("QUICKSAND_NET_REQUIRE_LIVE") == "1":
            raise
        pytest.skip("quicksand-net binary not built in this environment")


class TestPolicyValidation:
    """Validation and normalization of Egress, Ingress, Forward, and NetworkPolicy."""

    def test_egress_allow_deny_auto_classifies_domains_and_cidrs(self):
        dom_rule = Egress.allow(
            "  Example.COM. ",
            "*.GitHub.COM",
            "*",
            ports=[80, 443],
            protocol=NetworkProtocol.TCP,
        )
        assert dom_rule.kind == "egress"
        assert dom_rule.action is RuleAction.ALLOW
        assert dom_rule.domains == ("example.com", "*.github.com", "*")
        assert dom_rule.cidrs == ()
        assert dom_rule.ports == (80, 443)
        assert dom_rule.protocol is NetworkProtocol.TCP

        cidr_rule = Egress.allow(
            "1.1.1.1",
            "2001:db8::1",
            "10.20.0.5/16",
            "::ffff:127.0.0.1/128",
            "::ffff:10.1.2.0/104",
            ports=[80, 443],
            protocol=NetworkProtocol.TCP,
        )
        assert cidr_rule.domains == ()
        assert cidr_rule.cidrs == (
            "1.1.1.1/32",
            "2001:db8::1/128",
            "10.20.0.0/16",
            "127.0.0.1/32",
            "10.0.0.0/8",
        )

        # Positional arguments cannot mix domains with CIDRs/targets.
        with pytest.raises(ValueError, match="Cannot mix domains and CIDRs/targets"):
            Egress.allow("example.com", "192.0.2.0/24")
        with pytest.raises(ValueError, match="Cannot mix domains and CIDRs/targets"):
            Egress.allow("example.com", PUBLIC)
        with pytest.raises(ValueError, match="Cannot mix domains and CIDRs/targets"):
            Egress.deny("evil.example", "192.0.2.0/24", ports=443)

        denied_dom = Egress.deny("evil.example", ports=443)
        assert denied_dom.action is RuleAction.DENY
        assert denied_dom.domains == ("evil.example",)
        assert denied_dom.cidrs == ()
        assert denied_dom.ports == (443,)

        denied_cidr = Egress.deny("192.0.2.0/24", ports=443)
        assert denied_cidr.action is RuleAction.DENY
        assert denied_cidr.domains == ()
        assert denied_cidr.cidrs == ("192.0.2.0/24",)
        assert denied_cidr.ports == (443,)

    def test_egress_cidrs_targets_literal_hostname_isolation_and_and_semantics(self):
        pub_lan = Egress.allow(PUBLIC, LAN, ports=443)
        assert pub_lan.domains == ()
        assert pub_lan.cidrs == (NetworkTarget.PUBLIC, NetworkTarget.LAN)
        assert pub_lan.ports == (443,)
        assert pub_lan == Egress.allow(cidrs=[PUBLIC, LAN], ports=443)

        # Plain strings "public" and "lan" remain hostnames and do not collide with PUBLIC/LAN.
        hostnames = Egress.allow("public", "lan", ports=80)
        assert hostnames.domains == ("public", "lan")
        assert hostnames.cidrs == ()

        # Pure AND: domains + cidrs constrains where the domain may resolve (CIDR or target).
        pinned_one = Egress.allow("git.corp.local", cidrs="10.24.0.5/16", ports=443)
        assert pinned_one.domains == ("git.corp.local",)
        assert pinned_one.cidrs == ("10.24.0.0/16",)
        assert pinned_one == Egress.allow(domains="git.corp.local", cidrs="10.24.0.0/16", ports=443)

        pinned_lan = Egress.allow("git.corp.local", cidrs=LAN, ports=443)
        assert pinned_lan.domains == ("git.corp.local",)
        assert pinned_lan.cidrs == (NetworkTarget.LAN,)

        pinned_many = Egress.allow(
            "*.corp.local",
            cidrs=[PUBLIC, LAN, "10.24.0.0/16", "192.168.10.5"],
            ports=[80, 443],
        )
        assert pinned_many.cidrs == (
            NetworkTarget.PUBLIC,
            NetworkTarget.LAN,
            "10.24.0.0/16",
            "192.168.10.5/32",
        )

        # Bare string/NetworkTarget coercion on direct constructor (never char-iterated).
        assert Egress(domains="pypi.org", cidrs=PUBLIC) == Egress.allow("pypi.org", cidrs=PUBLIC)
        assert Egress(cidrs="10.0.0.0/8") == Egress.allow("10.0.0.0/8")

        # Invalid combinations fail validation.
        with pytest.raises(ValidationError, match=r"Egress\.deny cannot combine domains and cidrs"):
            Egress.deny("git.corp.local", cidrs="10.24.0.0/16")
        with pytest.raises(ValidationError, match=r"Egress\.deny cannot combine domains and cidrs"):
            Egress(
                action=RuleAction.DENY,
                domains=["git.corp.local"],
                cidrs=[LAN],
            )
        with pytest.raises(ValidationError, match="belongs in cidrs="):
            Egress.allow(domains=PUBLIC)
        with pytest.raises(ValidationError, match="belongs in cidrs="):
            Egress(domains=[PUBLIC])
        with pytest.raises(ValidationError):
            Egress.allow("git.corp.local", cidrs="not-a-cidr")
        with pytest.raises(ValidationError):
            Egress.model_validate({"domains": ["git.corp.local"], "resolved_in": ["10.0.0.0/8"]})
        with pytest.raises(ValidationError):
            Egress.model_validate({"targets": ["public"]})
        # Non-Sequence iterables (dict/set/bytes/memoryview/int) fail with ValidationError.
        bad_vals: tuple[Any, ...] = (
            {"a.com": 1},
            {"a.com", "b.com"},
            b"a.com",
            memoryview(b"a.com"),
            123,
        )
        for bad_val in bad_vals:
            with pytest.raises(ValidationError):
                Egress.allow(domains=bad_val)
            with pytest.raises(ValidationError):
                Egress.allow("a.com", domains=bad_val)
            with pytest.raises(ValidationError):
                Egress.allow(cidrs=bad_val)
            with pytest.raises(ValidationError):
                Egress(domains=bad_val)
            with pytest.raises(ValidationError):
                Egress(cidrs=bad_val)
        bad_ports_list: tuple[Any, ...] = (
            {443: 1},
            {80, 443},
            b"ab",
            memoryview(b"ab"),
            "443",
            True,
        )
        for bad_ports in bad_ports_list:
            with pytest.raises(ValidationError):
                Egress.allow("a.com", ports=bad_ports)
            with pytest.raises(ValidationError):
                Egress(domains="a.com", ports=bad_ports)
            with pytest.raises(ValidationError):
                Ingress.allow("127.0.0.1/32", ports=bad_ports)
            with pytest.raises(ValidationError):
                Ingress(ports=bad_ports)
        bad_bytes: Any = b"127.0.0.1/32"
        with pytest.raises(ValidationError):
            Ingress(cidrs=bad_bytes)
        with pytest.raises(ValidationError):
            Ingress(cidrs=[PUBLIC])

    def test_ingress_allow_deny_pure_firewall_rules(self):
        rule = Ingress.allow("127.0.0.1", "10.0.0.5/24", ports=[8080, 8443], protocol="tcp")
        assert rule.kind == "ingress"
        assert rule.action is RuleAction.ALLOW
        assert rule.cidrs == ("127.0.0.1/32", "10.0.0.0/24")
        assert rule.ports == (8080, 8443)
        assert rule.protocol is NetworkProtocol.TCP

        denied = Ingress.deny("203.0.113.0/24", ports=8080)
        assert denied.action is RuleAction.DENY
        assert denied.cidrs == ("203.0.113.0/24",)
        assert denied.ports == (8080,)

        # Empty cidrs matches any source (subject to protocol/ports).
        any_src = Ingress.deny(ports=22)
        assert any_src.cidrs == ()
        assert any_src.ports == (22,)

    def test_policy_models_are_immutable_and_forbid_extra_fields(self):
        e = Egress.allow("example.com", ports=443)
        assert isinstance(e.domains, tuple)
        with pytest.raises(ValidationError):
            e.action = RuleAction.DENY  # type: ignore[misc]
        with pytest.raises(ValidationError):
            Egress.model_validate({"domain": ["example.com"]})

        i = Ingress.allow("127.0.0.1/32", ports=8080)
        with pytest.raises(ValidationError):
            i.action = RuleAction.DENY  # type: ignore[misc]
        with pytest.raises(ValidationError):
            Ingress.model_validate({"guest_port": 80, "host_port": 8080})

        policy = NetworkPolicy([e, i])
        assert isinstance(policy.rules, tuple)
        assert isinstance(policy.egress, tuple)
        assert isinstance(policy.ingress, tuple)
        with pytest.raises(ValidationError):
            policy.inspect_sni = False  # type: ignore[misc]
        with pytest.raises(ValidationError):
            NetworkPolicy.model_validate({"unknown_field": True})
        with pytest.raises(ValidationError):
            NetworkPolicy.model_validate({"egress": [e]})
        for removed in ("enabled", "default_egress", "default_ingress", "block_private"):
            with pytest.raises(ValidationError):
                NetworkPolicy.model_validate({removed: True})

    def test_egress_requires_selector_and_validates_inputs(self):
        with pytest.raises(ValidationError, match="at least one domain or CIDR/target"):
            Egress(ports=[443])

        for bad_domain in (
            "",
            "   ",
            "https://example.com",
            "example.com/path",
            "foo.*.com",
            "a*b.com",
            "*.",
            "a..b.example",
            "-bad.example",
            "bad-.example",
            "a:80.example",
            "a" * 64 + ".com",
            ".".join(["a" * 50] * 5) + ".com",
            "-_bad.example",
            "bad_-.example",
            "foo_bücher.example",
            "a..b_c.example",
        ):
            with pytest.raises(ValidationError):
                Egress(domains=[bad_domain])

        for bad_port in (0, -1, 65536, True, False):
            with pytest.raises(ValidationError):
                Egress(domains=["example.com"], ports=[bad_port])
            with pytest.raises(ValidationError):
                Ingress(cidrs=["127.0.0.1/32"], ports=[bad_port])

        with pytest.raises(ValidationError):
            Egress(cidrs=["not-an-ip"])
        with pytest.raises(ValidationError):
            Ingress(cidrs=["not-an-ip"])

    def test_idna2008_non_transitional_and_underscore_domains(self):
        # IDNA2008 non-transitional preserves sharp-s as xn--fa-hia.example,
        # distinct from fass.example (unlike stdlib IDNA2003).
        r_eszett = Egress.allow("faß.example")
        r_ss = Egress.allow("fass.example")
        assert r_eszett.domains == ("xn--fa-hia.example",)
        assert r_ss.domains == ("fass.example",)
        assert r_eszett.domains != r_ss.domains
        assert Egress.allow("*.faß.example").domains == ("*.xn--fa-hia.example",)
        assert Egress.allow("bücher.example", "*.BÜCHER.example.").domains == (
            "xn--bcher-kva.example",
            "*.xn--bcher-kva.example",
        )

        # Underscore labels (DNS-SD / DMARC / service mesh) are allowed.
        under = Egress.allow(
            "_dmarc.example.com",
            "foo_bar.example.com",
            "*.svc_mesh.example.com",
            "foo_bar.bücher.example",
        )
        assert under.domains == (
            "_dmarc.example.com",
            "foo_bar.example.com",
            "*.svc_mesh.example.com",
            "foo_bar.xn--bcher-kva.example",
        )

    @pytest.mark.parametrize("zoned", ["fe80::a%en0/64", "fe80::1%en0"])
    def test_cidr_selectors_and_nat64_reject_ipv6_zone_ids(self, zoned: str):
        with pytest.raises(ValidationError, match="zone"):
            Egress(cidrs=[zoned])
        with pytest.raises(ValidationError, match="zone"):
            Ingress(cidrs=[zoned])
        with pytest.raises(ValidationError, match="zone"):
            NetworkPolicy(rules=(), nat64_prefixes=["64:ff9b::%en0/96"])

    def test_nat64_prefixes_validation_and_normalization(self):
        p = NetworkPolicy(
            rules=(),
            nat64_prefixes=[
                "64:ff9b::1/96",
                "2606:4700:6464::/96",
                "2606:4700:6464:1::/64",
                "2606:4700:6400::/56",
                "2606:4700:6400::/48",
                "2606:4700::/40",
                "2606:4700::/32",
            ],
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
        for bad in ("10.0.0.0/8", "2606:4700::/44", "not-a-prefix"):
            with pytest.raises(ValidationError):
                NetworkPolicy(rules=(), nat64_prefixes=[bad])

    def test_network_policy_presets_and_required_rules(self):
        deny = NetworkPolicy.deny_all()
        assert deny == NetworkPolicy([]) == NetworkPolicy(rules=())
        assert len(deny) == 0
        assert bool(deny) is True
        assert deny.egress == ()
        assert deny.ingress == ()
        assert NetworkPolicy.model_validate(deny.model_dump()) == deny
        assert NetworkPolicy.model_validate_json(deny.model_dump_json()) == deny
        assert NetworkPolicy.model_validate({"rules": []}) == deny

        assert NetworkPolicy.public() == NetworkPolicy(Egress.allow(PUBLIC))
        assert NetworkPolicy.lan() == NetworkPolicy(Egress.allow(LAN))
        assert NetworkPolicy.allow_all() == NetworkPolicy(Egress.allow(PUBLIC, LAN))
        assert not hasattr(NetworkPolicy, "disabled")

        with pytest.raises(ValidationError, match=r"NetworkPolicy\.deny_all\(\)"):
            NetworkPolicy()  # ty: ignore[no-matching-overload]
        with pytest.raises(ValidationError, match=r"NetworkPolicy\.deny_all\(\)"):
            NetworkPolicy(inspect_sni=False)  # ty: ignore[no-matching-overload]
        with pytest.raises(ValidationError, match=r"NetworkPolicy\.deny_all\(\)"):
            NetworkPolicy(nat64_prefixes=["64:ff9b::/96"])  # ty: ignore[no-matching-overload]
        with pytest.raises(ValidationError, match=r"NetworkPolicy\.deny_all\(\)"):
            NetworkPolicy.model_validate({})
        with pytest.raises(ValidationError, match=r"NetworkPolicy\.deny_all\(\)"):
            NetworkPolicy.model_validate_json("{}")
        with pytest.raises(ValidationError):
            SandboxConfig.model_validate({"image": "alpine", "network": {}})

        bad_rules: tuple[Any, ...] = ("", "pypi.org", b"", b"ab", bytearray(), memoryview(b""))
        for bad in bad_rules:
            with pytest.raises(ValidationError):
                NetworkPolicy(bad)
            with pytest.raises(ValidationError):
                NetworkPolicy(rules=bad)

        # SandboxConfig errors distinguish network=False from NetworkPolicy.deny_all().
        assert SandboxConfig(image="alpine").network == NetworkPolicy.deny_all()
        with pytest.raises(ValidationError, match=r"NetworkPolicy\.deny_all\(\)"):
            SandboxConfig(image="alpine", network=False, mounts=[Mount("/tmp", "/mnt/x")])
        with pytest.raises(ValidationError, match=r"NetworkPolicy\.deny_all\(\)"):
            SandboxConfig(
                image="alpine",
                network=False,
                port_forwards=[Forward(Host(0), Guest(8000))],
            )

    def test_network_policy_container_forms_and_json_roundtrip(self):
        e1 = Egress.allow("pypi.org", ports=443)
        e_pub = Egress.allow(PUBLIC, LAN)
        e_pin = Egress.allow("git.corp.local", cidrs="10.24.0.0/16", ports=443)
        e_lan_pin = Egress.allow("db.corp.local", cidrs=LAN, ports=5432)
        i1 = Ingress.allow("127.0.0.1/32", ports=8000)
        e2 = Egress.deny("bad.example")

        p_list = NetworkPolicy([e1, e_pub, e_pin, e_lan_pin, i1, e2])
        p_varargs = NetworkPolicy(e1, e_pub, e_pin, e_lan_pin, i1, e2)
        p_kw = NetworkPolicy(rules=[e1, e_pub, e_pin, e_lan_pin, i1, e2])
        assert p_list == p_varargs == p_kw
        assert len(p_list) == 6
        assert list(p_list) == [e1, e_pub, e_pin, e_lan_pin, i1, e2]
        assert p_list[0] == e1
        assert p_list[4:] == (i1, e2)
        assert i1 in p_list
        assert p_list.egress == (e1, e_pub, e_pin, e_lan_pin, e2)
        assert p_list.ingress == (i1,)
        assert list(NetworkPolicy(e1)) == [e1]
        assert bool(NetworkPolicy.deny_all()) is True

        with pytest.raises(TypeError, match="both positionally and by keyword"):
            NetworkPolicy([e1], rules=[e2])  # ty: ignore[no-matching-overload]

        # JSON roundtrip preserves discriminated union ordering, targets, and domain+cidrs.
        restored = NetworkPolicy.model_validate_json(p_list.model_dump_json())
        assert restored == p_list

        # Removed preset class attributes do not exist.
        assert not hasattr(NetworkPolicy, "NONE")
        assert not hasattr(NetworkPolicy, "MOUNTS_ONLY")
        assert not hasattr(NetworkPolicy, "FULL")

    def test_forward_ids_protocols_and_bind_conflicts(self):
        for bad_id in (
            "   ",
            "_quicksand_agent",
            "_quicksand_x",
            ".",
            "a/b",
            "../x",
            "a b",
            "web\n",
        ):
            with pytest.raises(ValueError):
                Forward(Host(0), Guest(8000), id=bad_id)

        with pytest.raises(ValueError, match="protocol='tcp'"):
            Forward(Guest(8080), Host(8080), protocol="udp")

        # Duplicate forward IDs fail SandboxConfig validation.
        with pytest.raises(ValidationError, match="Duplicate forward id"):
            SandboxConfig(
                image="alpine",
                port_forwards=[
                    Forward(Host(0), Guest(8000), id="web"),
                    Forward(Host(0), Guest(8001), id="web"),
                ],
            )

        # Canonical / wildcard overlapping fixed host binds fail validation.
        for addr_a, addr_b in (
            ("0.0.0.0", "127.0.0.1"),
            ("127.0.0.1", "0.0.0.0"),
            ("::1", "0:0:0:0:0:0:0:1"),
            ("::ffff:127.0.0.1", "127.0.0.1"),
            ("::ffff:127.0.0.1", "0.0.0.0"),
            ("::", "::1"),
        ):
            with pytest.raises(ValidationError, match="Duplicate host-to-guest Forward"):
                SandboxConfig(
                    image="alpine",
                    port_forwards=[
                        Forward(Host(addr_a, 8080), Guest(80)),
                        Forward(Host(addr_b, 8080), Guest(81)),
                    ],
                )

        # Non-overlapping pairs (IPv4 0.0.0.0 + IPv6 ::, TCP + UDP, multiple Host(0)) work.
        cfg = SandboxConfig(
            image="alpine",
            port_forwards=[
                Forward(Host("0.0.0.0", 8080), Guest(80)),
                Forward(Host("::", 8080), Guest(81)),
                Forward(Host("0.0.0.0", 8080), Guest(82), protocol="udp"),
                Forward(Host(0), Guest(83)),
                Forward(Host(0), Guest(84)),
            ],
        )
        assert len(cfg.host_forwards) == 5

        # ForwardBinding.to_forward() round-trips both directions cleanly.
        h2g = ForwardBinding(
            id="web",
            direction="host_to_guest",
            protocol="udp",
            host_address="127.0.0.1",
            host_port=45000,
            guest_address="10.0.2.15",
            guest_port=5353,
        )
        assert h2g.to_forward() == Forward(
            Host("127.0.0.1", 45000), Guest(5353), protocol="udp", id="web"
        )
        g2h = ForwardBinding(
            id="proxy",
            direction="guest_to_host",
            protocol="tcp",
            host_address="127.0.0.1",
            host_port=3128,
            guest_address="10.0.2.101",
            guest_port=3128,
        )
        assert g2h.to_forward() == Forward(
            Guest("10.0.2.101", 3128), Host("127.0.0.1", 3128), protocol="tcp", id="proxy"
        )

    def test_sandbox_config_rejects_removed_kwargs_and_migrates_v7_saves(self, tmp_path: Path):
        with pytest.raises(ValidationError):
            SandboxConfig.model_validate({"image": "alpine", "network_mode": "mounts_only"})
        with pytest.raises(ValidationError):
            SandboxConfig.model_validate(
                {"image": "alpine", "network_policy": NetworkPolicy.deny_all()}
            )

        base_config = SandboxConfig(image="ubuntu").model_dump(mode="json")
        base_config.pop("network")

        expected_full = NetworkPolicy(Egress.allow(PUBLIC, LAN), inspect_sni=False)
        for legacy_value, expected in (
            ("none", False),
            ("mounts_only", NetworkPolicy.deny_all()),
            ("full", expected_full),
        ):
            manifest = SaveManifest.model_validate_json(
                json.dumps({"version": 7, "config": {**base_config, "network_mode": legacy_value}})
            )
            assert manifest.config.network == expected

        with pytest.raises(ValidationError, match=r"Unsupported legacy config\.network_mode"):
            SaveManifest.model_validate_json(
                json.dumps({"version": 7, "config": {**base_config, "network_mode": "invalid"}})
            )

        save_dir = tmp_path / "legacy-save"
        (save_dir / "overlays").mkdir(parents=True)
        (save_dir / "overlays" / "0.qcow2").write_bytes(b"fake-qcow2")
        (save_dir / "manifest.json").write_text(
            json.dumps({"version": 7, "config": {**base_config, "network_mode": "full"}})
        )
        validated = ImageResolver().validate_save(save_dir)
        assert validated.version == 7
        assert validated.config.network == expected_full


class TestQemuNetdevStreamArgs:
    """PlatformConfig builds -netdev stream args and validates backends."""

    def _build_cmd(
        self,
        endpoint: NetStackEndpoint | None,
        *,
        policy: NetworkPolicy | Literal[False] | None = None,
    ) -> list[str]:
        platform = get_platform_config()
        runtime = RuntimeInfo(
            qemu_binary=Path("/usr/bin/qemu-system-fake"),
            qemu_img=Path("/usr/bin/qemu-img"),
            runtime_dir=Path("/usr/bin"),
        )
        resolved: NetworkPolicy | Literal[False] = (
            NetworkPolicy.deny_all() if policy is None else policy
        )
        config = SandboxConfig(image="alpine", network=resolved)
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

    def test_tcp_stream_endpoint_and_validation(self):
        cmd = self._build_cmd(NetStackEndpoint(network="tcp", address="127.0.0.1:45678"))
        idx = cmd.index("-netdev")
        assert cmd[idx + 1] == "stream,id=net0,addr.type=inet,addr.host=127.0.0.1,addr.port=45678"

        for bad_addr in ("127.0.0.1", "127.0.0.1:0", "127.0.0.1:70000", "host,bad:45678", ":45678"):
            with pytest.raises(ValueError):
                self._build_cmd(NetStackEndpoint(network="tcp", address=bad_addr))

    def test_network_false_emits_nic_none(self):
        cmd = self._build_cmd(None, policy=False)
        idx = cmd.index("-nic")
        assert cmd[idx + 1] == "none"
        assert "-netdev" not in cmd

    def test_enabled_network_without_endpoint_fails_closed(self):
        for preset in (NetworkPolicy.deny_all(), NetworkPolicy(Egress.allow(PUBLIC))):
            with pytest.raises(ValueError, match="netstack_endpoint is required"):
                self._build_cmd(None, policy=preset)

    def test_check_qemu_stream_netdev_validates_backend_and_skips_network_false(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from quicksand_core.qemu import platform as plat_mod

        fake_qemu = tmp_path / "qemu-system-fake"
        fake_qemu.write_text("", encoding="utf-8")

        def _fake_run(cmd, **kwargs):
            return subprocess.CompletedProcess(
                cmd, 0, stdout="Available netdev backend types:\nstream\nuser\n", stderr=""
            )

        monkeypatch.setattr(plat_mod.subprocess, "run", _fake_run)
        check_qemu_stream_netdev(fake_qemu)

        def _missing_stream(cmd, **kwargs):
            return subprocess.CompletedProcess(
                cmd, 0, stdout="Available netdev backend types:\nuser\ntap\n", stderr=""
            )

        fake_qemu_old = tmp_path / "qemu-system-old"
        fake_qemu_old.write_text("", encoding="utf-8")
        monkeypatch.setattr(plat_mod.subprocess, "run", _missing_stream)
        with pytest.raises(RuntimeError, match="stream"):
            check_qemu_stream_netdev(fake_qemu_old)

        # Sandbox._load_runtime skips stream check when network=False.
        checked: list[Path] = []
        monkeypatch.setattr(
            "quicksand_core.sandbox._lifecycle.check_qemu_stream_netdev",
            lambda p, **_kw: checked.append(p),
        )
        monkeypatch.setattr(
            "quicksand_core.sandbox._lifecycle.get_runtime",
            lambda _plat: RuntimeInfo(
                qemu_binary=fake_qemu, qemu_img=tmp_path / "qemu-img", runtime_dir=tmp_path
            ),
        )
        sb_none = Sandbox(image="alpine", network=False)
        sb_none._load_runtime()
        assert checked == []

        sb_default = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
        sb_default._load_runtime()
        assert checked == [fake_qemu]

    def test_host_dns_proxy_logs_warning_and_binary_discovery_hardening(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
    ):
        import quicksand_net

        sb = Sandbox(image="alpine", network=NetworkPolicy.deny_all(), host_dns_proxy=True)
        sb._temp_dir = tmp_path
        monkeypatch.setattr(sb, "_check_memory_budget", lambda: None)
        monkeypatch.setattr(
            sb,
            "_ensure_smb_server",
            lambda *, exclude_ports=None: type("_FakeSMB", (), {"port": 0})(),
        )
        monkeypatch.setattr(
            sb, "_start_netstack", lambda: (_ for _ in ()).throw(RuntimeError("stop-test"))
        )

        with (
            caplog.at_level("WARNING", logger="quicksand.sandbox"),
            pytest.raises(RuntimeError, match="stop-test"),
        ):
            sb._launch_process()
        assert any("host_dns_proxy=True is superseded" in r.message for r in caplog.records)

        # QUICKSAND_NET_BIN returns an absolute path; missing binary never falls back to PATH.
        fake_bin = tmp_path / "quicksand-net"
        fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("QUICKSAND_NET_BIN", os.path.relpath(fake_bin, tmp_path))
        assert quicksand_net.get_binary_path() == fake_bin.resolve()

        monkeypatch.delenv("QUICKSAND_NET_BIN", raising=False)
        monkeypatch.setattr(quicksand_net, "_BIN_DIR", tmp_path / "nonexistent-bin-dir")
        with pytest.raises(FileNotFoundError):
            quicksand_net.get_binary_path()


class TestWireSerializationAndSMB:
    """Protocol v5 wire serialization and bundled SMB server lifecycle/hardening."""

    def test_wire_serialization_matches_go_protocol_v5_contract(self):
        policy = NetworkPolicy(
            [
                Egress.allow("pypi.org", ports=443, protocol=NetworkProtocol.TCP),
                Egress.allow(PUBLIC, LAN),
                Egress.allow("git.corp.local", cidrs="10.24.0.0/16", ports=443),
                Egress.allow("db.corp.local", cidrs=LAN, ports=5432),
                Ingress.deny("203.0.113.0/24", ports=8080, protocol=NetworkProtocol.TCP),
            ],
            nat64_prefixes=["2606:4700:6464::1/96"],
            inspect_sni=False,
        )
        assert _serialize_policy(policy, generation=3) == {
            "nat64_prefixes": ["2606:4700:6464::/96"],
            "inspect_sni": False,
            "generation": 3,
            "egress": [
                {
                    "action": "allow",
                    "domains": ["pypi.org"],
                    "ports": [443],
                    "protocol": "tcp",
                },
                {
                    "action": "allow",
                    "cidrs": ["public", "lan"],
                    "ports": [],
                    "protocol": "any",
                },
                {
                    "action": "allow",
                    "domains": ["git.corp.local"],
                    "cidrs": ["10.24.0.0/16"],
                    "ports": [443],
                    "protocol": "any",
                },
                {
                    "action": "allow",
                    "domains": ["db.corp.local"],
                    "cidrs": ["lan"],
                    "ports": [5432],
                    "protocol": "any",
                },
            ],
            "ingress": [
                {
                    "action": "deny",
                    "cidrs": ["203.0.113.0/24"],
                    "ports": [8080],
                    "protocol": "tcp",
                }
            ],
        }

        h2g = Forward(Host("127.0.0.1", 0), Guest("10.0.2.15", 8080), protocol="udp", id="web")
        assert _serialize_forward(h2g) == {
            "id": "web",
            "direction": "host_to_guest",
            "protocol": "udp",
            "host_address": "127.0.0.1",
            "host_port": 0,
            "guest_address": "10.0.2.15",
            "guest_port": 8080,
        }
        g2h = Forward(Guest("10.0.2.101", 3128), Host("127.0.0.1", 3128), id="proxy")
        assert _serialize_forward(g2h) == {
            "id": "proxy",
            "direction": "guest_to_host",
            "protocol": "tcp",
            "host_address": "127.0.0.1",
            "host_port": 3128,
            "guest_address": "10.0.2.101",
            "guest_port": 3128,
        }

    def test_smb_tcp_server_stop_closes_idle_clients_and_enforces_cap(self):
        srv = QuicksandSMBTCPServer(max_connections=2)
        srv.start()
        clients: list[socket.socket] = []
        try:
            for _ in range(2):
                c = socket.create_connection(("127.0.0.1", srv.port), timeout=2.0)
                c.settimeout(2.0)
                clients.append(c)

            deadline = time.monotonic() + 2.0
            while len(srv._active_conns) < 2 and time.monotonic() < deadline:
                time.sleep(0.02)
            assert len(srv._active_conns) == 2

            with socket.create_connection(("127.0.0.1", srv.port), timeout=2.0) as extra:
                extra.settimeout(2.0)
                assert extra.recv(16) == b""

            t0 = time.monotonic()
            srv.stop()
            assert time.monotonic() - t0 < 2.0
            assert srv._active_conns == set()
            assert srv._conn_threads == set()
        finally:
            for c in clients:
                c.close()
            if srv.port:
                srv.stop()

    @pytest.mark.skipif(sys.platform == "win32", reason="Unix domain sockets are POSIX-only")
    def test_smb_unix_server_socket_permissions_and_pre_ready_stall_cleanup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from quicksand_core.host import smb as smb_mod

        srv = create_smb_server()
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
        finally:
            if client is not None:
                client.close()
            if srv.socket_path is not None:
                srv.stop()

        # Pre-ready stall cleans up the bound Unix socket and parent dir.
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
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        real_popen = subprocess.Popen

        def _fake_popen(cmd, *args, **kwargs):
            idx = cmd.index("quicksand_smb")
            return real_popen([sys.executable, str(stub), *cmd[idx + 1 :]], *args, **kwargs)

        monkeypatch.setattr(smb_mod.subprocess, "Popen", _fake_popen)
        monkeypatch.setattr(smb_mod.QuicksandSMBUnixServer, "_STARTUP_TIMEOUT_S", 0.6)

        stalled = smb_mod.QuicksandSMBUnixServer()
        with pytest.raises(TimeoutError, match="did not become ready"):
            stalled.start()
        bound_sock = Path(marker.read_text(encoding="utf-8").strip())
        assert not bound_sock.exists()
        assert not bound_sock.parent.exists()


class TestNetworkControllerV2:
    """Tests for sb.network.{egress, ingress} and sb.port_forwards await/async-with and saves."""

    @pytest.mark.asyncio
    async def test_controller_guards_when_stopped_or_disabled(self):
        sb = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
        assert isinstance(sb.network, NetworkController)
        assert isinstance(sb.port_forwards, PortForwardsController)
        assert not hasattr(sb.network, "forwards")
        assert sb.network.policy == NetworkPolicy.deny_all()

        with pytest.raises(RuntimeError, match="running"):
            await sb.network.update(NetworkPolicy(Egress.allow(PUBLIC)))
        with pytest.raises(ValueError, match=r"network=False"):
            await sb.network.update(False)  # ty: ignore[invalid-argument-type]
        with pytest.raises(RuntimeError, match="running"):
            await sb.network.egress.allow("example.com")
        with pytest.raises(RuntimeError, match="running"):
            await sb.network.ingress.deny("203.0.113.0/24")
        with pytest.raises(RuntimeError, match="running"):
            await sb.port_forwards.add(Forward(Host(0), Guest(8000)))
        with pytest.raises(RuntimeError, match="running"):
            await sb.network.events()

        sb_none = Sandbox(image="alpine", network=False)
        assert sb_none.network.policy is None
        with pytest.raises(RuntimeError, match=r"network=False"):
            await sb_none.port_forwards.list()
        with pytest.raises(RuntimeError, match=r"network=False"):
            await sb_none.network.events()

    @pytest.mark.asyncio
    async def test_egress_ingress_forwards_await_and_async_with_without_mutating_config(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        binary = _require_net_binary()
        init_policy = NetworkPolicy([Egress.allow("initial.example", ports=443)])
        init_forward = Forward(Host(0), Guest(8000), id="boot-web")
        sb = Sandbox(image="alpine", network=init_policy, port_forwards=[init_forward])

        stack = HostNetStack(
            init_policy,
            tmp_path / "work",
            agent_port=20001,
            forwards=[init_forward],
            binary_path=binary,
        )
        stack.start()
        try:
            sb._netstack = stack
            sb._is_running = True
            monkeypatch.setattr(type(sb._process_manager), "is_running", property(lambda _s: True))

            # 1. Egress await prepends rule at index 0 (highest precedence),
            #    including PUBLIC and domain+cidrs pinning.
            r_pypi = await sb.network.egress.allow("pypi.org", ports=443)
            assert (await sb.network.egress.list())[0] == r_pypi
            assert (await sb.network.egress.list())[1] == Egress.allow("initial.example", ports=443)

            async with sb.network.egress.allow(
                "git.corp.local", cidrs="10.24.0.0/16", ports=443
            ) as r_corp:
                assert (await sb.network.egress.list())[0] == r_corp
            assert r_corp not in await sb.network.egress.list()

            async with sb.network.egress.allow(PUBLIC) as r_pub:
                assert (await sb.network.egress.list())[0] == r_pub
            assert r_pub not in await sb.network.egress.list()

            # 2. Egress async with temporarily prepends and reverts on exit.
            async with sb.network.egress.deny("pypi.org", ports=443) as r_deny:
                assert (await sb.network.egress.list())[0] == r_deny
            assert r_deny not in await sb.network.egress.list()
            assert (await sb.network.egress.list())[0] == r_pypi

            # 3. Egress async with tolerates manual removal inside block.
            async with sb.network.egress.allow("temp.example", ports=80) as r_tmp:
                await sb.network.egress.remove(r_tmp)
            assert r_tmp not in await sb.network.egress.list()

            with pytest.raises(ValueError, match="not present"):
                await sb.network.egress.remove(Egress.allow("absent.example"))

            # 4. Ingress await + async with + clear() preserves egress rules.
            i_allow = await sb.network.ingress.allow("127.0.0.1/32", ports=8000)
            async with sb.network.ingress.deny("203.0.113.0/24", ports=8000) as i_deny:
                assert await sb.network.ingress.list() == [i_deny, i_allow]
            assert await sb.network.ingress.list() == [i_allow]

            await sb.network.ingress.clear()
            assert await sb.network.ingress.list() == []
            assert len(await sb.network.egress.list()) == 2

            # 5. Port forwards await + async with + binding.close() + remove() + clear().
            boot_bindings = await sb.port_forwards.list()
            assert [b.id for b in boot_bindings] == ["boot-web"]
            assert boot_bindings[0].host_port > 0

            async with sb.port_forwards.add(
                Forward(Host(0), Guest(9000), id="scoped-fwd")
            ) as scoped:
                assert scoped.id == "scoped-fwd"
                assert scoped.host_port > 0
                assert any(b.id == "scoped-fwd" for b in await sb.port_forwards.list())
            assert not any(b.id == "scoped-fwd" for b in await sb.port_forwards.list())

            persisted = await sb.port_forwards.add(Forward(Host(0), Guest(9001), id="dyn-fwd"))
            assert any(b.id == "dyn-fwd" for b in await sb.port_forwards.list())
            await persisted.close()
            assert not any(b.id == "dyn-fwd" for b in await sb.port_forwards.list())

            with pytest.raises(KeyError):
                await sb.port_forwards.remove("nonexistent-id")

            # 6. Frozen sb.config is NEVER mutated by runtime network operations.
            assert sb.config.network == init_policy
            assert sb.config.port_forwards == [init_forward]

            # 7. Clear forwards removes all user forwards without breaking control API.
            await sb.port_forwards.clear()
            assert await sb.port_forwards.list() == []
        finally:
            stack.stop()

    @pytest.mark.asyncio
    async def test_hot_save_captures_live_snapshot_under_control_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Hot save() persists live policy + forwards without mutating sb.config."""
        binary = _require_net_binary()
        init_policy = NetworkPolicy([Egress.allow("initial.example", ports=443)])
        sb = Sandbox(image="alpine", network=init_policy)
        stack = HostNetStack(init_policy, tmp_path / "net", binary_path=binary)
        stack.start()
        try:
            sb._netstack = stack
            sb._is_running = True
            monkeypatch.setattr(type(sb._process_manager), "is_running", property(lambda _s: True))

            # Apply runtime mutations that must appear in SaveManifest without mutating sb.config.
            await sb.network.egress.allow("runtime.example", ports=443)
            dyn = await sb.port_forwards.add(Forward(Host(0), Guest(8080), id="saved-web"))

            base_disk = tmp_path / "base.qcow2"
            base_disk.write_bytes(b"fake-base")
            overlay_disk = tmp_path / "overlay.qcow2"
            overlay_disk.write_bytes(b"fake-overlay")

            st = base_disk.stat()
            sb._temp_dir = tmp_path
            sb._overlay_path = overlay_disk
            sb._image = ResolvedImage(
                name="alpine",
                chain=[base_disk],
                kernel=tmp_path / "vmlinuz",
                source="local",
                local_dir=None,
                guest_arch="arm64",
            )
            sb._base_disk_stats = {base_disk: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)}

            pivot_started = asyncio.Event()
            allow_pivot = asyncio.Event()
            concurrent_update_done = asyncio.Event()
            events_order: list[str] = []

            async def _fake_qmp_execute(command: str, **kwargs: object) -> dict[str, object]:
                if command == "blockdev-snapshot-sync":
                    pivot_started.set()
                    events_order.append("pivot_start")
                    await allow_pivot.wait()
                    new_path = Path(str(kwargs["snapshot-file"]))
                    new_path.write_bytes(b"new-overlay")
                    events_order.append("pivot_end")
                return {}

            qmp = MagicMock()
            qmp.execute = AsyncMock(side_effect=_fake_qmp_execute)
            sb._qmp_client = qmp

            overlay_mgr = MagicMock()
            overlay_mgr.get_overlay_chain.return_value = [overlay_disk]
            sb._overlay_manager = overlay_mgr
            monkeypatch.setattr(sb, "_guest_sync", AsyncMock(return_value=None))

            save_dest = tmp_path / "saved-vm"
            save_task = asyncio.create_task(sb.save(str(save_dest)))
            await asyncio.wait_for(pivot_started.wait(), timeout=5.0)

            # A concurrent policy update must wait until save() releases _control_lock after pivot.
            async def _concurrent_update() -> None:
                await sb.network.egress.allow("after-save.example", ports=443)
                events_order.append("concurrent_update_done")
                concurrent_update_done.set()

            upd_task = asyncio.create_task(_concurrent_update())
            await asyncio.sleep(0.05)
            assert not concurrent_update_done.is_set()

            allow_pivot.set()
            await asyncio.gather(save_task, upd_task)

            assert events_order == ["pivot_start", "pivot_end", "concurrent_update_done"]

            manifest = SaveManifest.model_validate_json((save_dest / "manifest.json").read_text())
            assert isinstance(manifest.config.network, NetworkPolicy)
            assert manifest.config.network.egress == (
                Egress.allow("runtime.example", ports=443),
                Egress.allow("initial.example", ports=443),
            )
            assert manifest.config.port_forwards == [dyn.to_forward()]
            # Original frozen sb.config was never mutated!
            assert sb.config.network == init_policy
            assert sb.config.port_forwards == []
        finally:
            stack.stop()


class TestHostNetStackLive:
    """Direct sidecar lifecycle, Protocol v5 control API, peer auth, and recovery tests."""

    @pytest.mark.asyncio
    async def test_start_control_api_forwards_state_events_and_stop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        binary = _require_net_binary()

        # Proxy environment variables must never intercept loopback control-API traffic.
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:1")
        monkeypatch.delenv("NO_PROXY", raising=False)

        # Deep work_dir exercises POSIX short-socket fallback under /tmp/qsnet-*.
        work_dir = tmp_path / ("long_segment_" * 7)
        work_dir.mkdir(parents=True)

        policy = NetworkPolicy([Egress.allow("example.com", ports=443)])
        boot_fwd = Forward(Host(0), Guest(8000), id="init-web")
        stack = HostNetStack(
            policy,
            work_dir,
            agent_port=20001,
            forwards=[boot_fwd],
            binary_path=binary,
        )
        endpoint = stack.start()
        try:
            assert stack.is_running
            assert endpoint.network in ("unix", "tcp")
            if os.name != "nt":
                assert endpoint.network == "unix"

            # Unauthenticated request returns 401.
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                opener.open(urllib.request.Request(f"{stack.control_url}/events"), timeout=5)
            assert exc_info.value.code == 401

            # Internal _quicksand_agent is hidden; init-web is materialized with ephemeral port.
            bindings = await stack.list_forwards()
            assert [b.id for b in bindings] == ["init-web"]
            assert bindings[0].host_port > 0

            # Dynamic TCP + UDP + guest-to-host forwards work cleanly.
            added_tcp = await stack.add_forward(Forward(Host(0), Guest(9000), id="dyn-tcp"))
            assert added_tcp.host_port > 0

            # Enforce an Ingress deny rule and verify structured audit event + since=N cursor.
            await stack.update_policy(
                NetworkPolicy(
                    [
                        Egress.allow("example.com", ports=443),
                        Ingress.deny("127.0.0.1/32", ports=9000),
                    ]
                )
            )
            with socket.create_connection(("127.0.0.1", added_tcp.host_port), timeout=2) as conn:
                conn.settimeout(2.0)
                with contextlib.suppress(OSError):
                    assert conn.recv(16) == b""

            added_udp = await stack.add_forward(
                Forward(Host(0), Guest(5353), protocol="udp", id="dyn-udp")
            )
            assert added_udp.protocol == "udp"
            assert added_udp.host_port > 0

            added_g2h = await stack.add_forward(
                Forward(Guest("10.0.2.101", 3128), Host("127.0.0.1", 3128), id="dyn-g2h")
            )
            assert added_g2h.direction == "guest_to_host"

            # Duplicate forward ID returns 409 Conflict.
            with pytest.raises(NetStackHTTPError) as dup_err:
                await stack.add_forward(Forward(Host(0), Guest(9002), id="dyn-tcp"))
            assert dup_err.value.status_code == 409

            # Invalid/reserved IDs rejected client-side.
            for bad_id in ("", "_quicksand_agent", "../bad"):
                with pytest.raises(ValueError):
                    await stack.remove_forward(bad_id)

            await stack.remove_forward("dyn-tcp")
            await stack.remove_forward("dyn-udp")
            await stack.remove_forward("dyn-g2h")
            with pytest.raises(KeyError):
                await stack.remove_forward("dyn-tcp")
            assert [b.id for b in await stack.list_forwards()] == ["init-web"]

            # Atomic PUT /state via update_policy + concurrent update_policy serialization.
            p_a = NetworkPolicy([Egress.allow("a.example", ports=443)])
            p_b = NetworkPolicy(
                [
                    Egress.allow("b.example", ports=443),
                    Ingress.deny("203.0.113.0/24", ports=8000),
                ]
            )
            await asyncio.gather(stack.update_policy(p_a), stack.update_policy(p_b))
            assert stack.policy in (p_a, p_b)
            snap = await stack.snapshot()
            assert snap.policy == stack.policy
            assert [b.id for b in snap.forwards] == ["init-web"]

            # Events endpoint supports incremental cursor pagination via since=N.
            events = await stack.get_events()
            assert any(
                e.direction == "ingress" and not e.allowed and e.port == 9000 for e in events
            )
            seqs = [e.seq for e in events]
            assert all(s > 0 for s in seqs) and seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
            assert await stack.get_events(since=seqs[-1]) == []

            # Config/token is streamed over stdin (-config -), never written to disk.
            assert not (work_dir / "netstack-config.json").exists()
        finally:
            stack.stop()

        assert not stack.is_running
        if endpoint.network == "unix":
            assert not Path(endpoint.address).exists()

    @pytest.mark.asyncio
    async def test_needs_sync_reconciles_from_sidecar_after_transport_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        binary = _require_net_binary()
        p0 = NetworkPolicy([Egress.allow("p0.example", ports=443)])
        stack = HostNetStack(p0, tmp_path / "work", binary_path=binary)
        stack.start()
        try:
            assert stack._client is not None
            real_request = stack._client._request
            fail_once = {"flag": True}

            async def _flaky_request(method: str, path: str, *, json_body=None):
                res = await real_request(method, path, json_body=json_body)
                if method == "PUT" and path == "/state" and fail_once["flag"]:
                    fail_once["flag"] = False
                    raise TimeoutError("lost PUT /state ack after commit")
                return res

            monkeypatch.setattr(stack._client, "_request", _flaky_request)

            # Commit succeeds on Go sidecar, response drops -> _needs_sync set.
            with pytest.raises(TimeoutError, match="lost PUT /state"):
                await stack.update_policy(NetworkPolicy([Egress.allow("committed.example")]))

            # Next mutate_policy automatically refreshes from GET /state so it sees
            # committed.example instead of stale p0.example!
            await stack.mutate_policy(
                lambda cur: cur.model_copy(
                    update={"rules": (Egress.allow("added.example"), *cur.rules)}
                )
            )
            assert stack.policy.egress == (
                Egress.allow("added.example"),
                Egress.allow("committed.example"),
            )
        finally:
            stack.stop()

    @pytest.mark.asyncio
    async def test_policy_size_limit_matches_between_startup_and_update(self, tmp_path: Path):
        binary = _require_net_binary()
        # Generate a policy exceeding the 4 MiB wire limit.
        huge_domains = [f"d{i:06d}.sub.example.com" for i in range(180_000)]
        huge_policy = NetworkPolicy([Egress(domains=huge_domains, ports=[443])])

        stack = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "work", binary_path=binary)
        stack.start()
        try:
            with pytest.raises(NetStackHTTPError) as exc_info:
                await stack.update_policy(huge_policy)
            assert exc_info.value.status_code in (400, 413)
        finally:
            stack.stop()

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX Unix socket test")
    def test_failed_startup_preserves_preexisting_net_sock_and_stop_checks_inode(
        self, tmp_path: Path
    ):
        binary = _require_net_binary()
        with tempfile.TemporaryDirectory(prefix="qs-r2-", dir="/tmp") as short_dir:
            work_dir = Path(short_dir)
            os.chmod(work_dir, 0o700)
            sentinel = work_dir / "net.sock"
            sentinel.write_text("keep-me", encoding="utf-8")

            stack = HostNetStack(NetworkPolicy.deny_all(), work_dir, binary_path=binary)
            with pytest.raises(RuntimeError, match="exited before ready"):
                stack.start(timeout=5.0)
            assert sentinel.read_text(encoding="utf-8") == "keep-me"

        # stop() only unlinks net.sock when (st_dev, st_ino) matches what it started.
        with tempfile.TemporaryDirectory(prefix="qs-ino-", dir="/tmp") as short_dir:
            work_dir = Path(short_dir)
            os.chmod(work_dir, 0o700)
            stack = HostNetStack(NetworkPolicy.deny_all(), work_dir, binary_path=binary)
            ep = stack.start()
            sock_path = Path(ep.address)
            # Replace the socket file with a different inode.
            replacement = work_dir / "replacement"
            replacement.write_text("foreign-inode", encoding="utf-8")
            os.replace(replacement, sock_path)
            stack.stop()
            assert sock_path.exists()
            assert sock_path.read_text(encoding="utf-8") == "foreign-inode"

    def test_start_rejects_mismatched_protocol_version_and_reads_large_log_tail(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        import quicksand_core.host.netstack as netstack_mod

        stub = tmp_path / "bad_proto.py"
        stub.write_text(
            "import json, sys\n"
            "sys.stdin.readline()\n"
            "print(json.dumps({'protocol_version': 999, 'qemu_network': 'tcp', "
            "'qemu_addr': '127.0.0.1:1', 'control_addr': '127.0.0.1:2'}), flush=True)\n",
            encoding="utf-8",
        )
        real_popen = subprocess.Popen

        def _fake_popen(cmd, *args, **kwargs):
            if cmd and str(cmd[0]) == str(stub):
                return real_popen([sys.executable, *cmd], *args, **kwargs)
            return real_popen(cmd, *args, **kwargs)

        monkeypatch.setattr(netstack_mod.subprocess, "Popen", _fake_popen)
        stack = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "work", binary_path=stub)
        with pytest.raises(RuntimeError, match="protocol_version"):
            stack.start(timeout=5.0)

        # _read_log reads the tail cleanly even on large log files.
        log_file = tmp_path / "big.log"
        log_file.write_text("A" * 50_000 + "TAIL_MARKER_XYZ\n", encoding="utf-8")
        stack._process._log_path = log_file
        tail = stack._process.read_log()
        assert "TAIL_MARKER_XYZ" in tail
        assert len(tail) <= 4096

    def test_sibling_sandboxes_cannot_cross_connect_qemu_link(self, tmp_path: Path):
        binary = _require_net_binary()
        stack_a = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "sb_a", binary_path=binary)
        stack_b = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "sb_b", binary_path=binary)
        ep_a = stack_a.start()
        stack_b.start()

        probe_script = (
            "import socket, sys\n"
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
            "    sys.exit(0 if data else 3)\n"
            "except TimeoutError:\n"
            "    sys.exit(0)\n"
            "except OSError:\n"
            "    sys.exit(3)\n"
        )
        reaper_a_script = (
            "import subprocess, sys\n"
            "net, addr = sys.stdin.readline().strip().split(' ', 1)\n"
            "sys.exit(subprocess.call([sys.executable, '-c', sys.argv[1], net, addr]))\n"
        )
        reaper_a = subprocess.Popen(
            [sys.executable, "-c", reaper_a_script, probe_script],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            stack_a.authorize_qemu_peer(reaper_a.pid)
            with pytest.raises(NetStackHTTPError) as exc_info:
                stack_a.authorize_qemu_peer(os.getpid())
            assert exc_info.value.status_code == 409

            sibling_b = subprocess.run(
                [sys.executable, "-c", probe_script, ep_a.network, ep_a.address],
                timeout=10,
                check=False,
            )
            assert sibling_b.returncode == 3

            assert reaper_a.stdin is not None
            reaper_a.stdin.write(f"{ep_a.network} {ep_a.address}\n".encode())
            reaper_a.stdin.flush()
            assert reaper_a.wait(timeout=10) == 0
        finally:
            if reaper_a.poll() is None:
                reaper_a.kill()
                reaper_a.wait(timeout=5)
            stack_a.stop()
            stack_b.stop()

    def test_sidecar_exits_and_releases_fixed_forward_port_on_qemu_disconnect(self, tmp_path: Path):
        binary = _require_net_binary()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            fixed_port = probe.getsockname()[1]

        fwd = Forward(Host("127.0.0.1", fixed_port), Guest(8000), id="web")
        stack1 = HostNetStack(
            NetworkPolicy.deny_all(), tmp_path / "sb1", forwards=[fwd], binary_path=binary
        )
        stack2 = HostNetStack(
            NetworkPolicy.deny_all(), tmp_path / "sb2", forwards=[fwd], binary_path=binary
        )
        try:
            ep1 = stack1.start()
            proc1 = stack1._process._proc
            assert proc1 is not None and proc1.stdin is not None and not proc1.stdin.closed

            stack1.authorize_qemu_peer(os.getpid())
            if ep1.network == "unix":
                peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                peer.connect(ep1.address)
            else:
                host, port_s = ep1.address.rsplit(":", 1)
                peer = socket.create_connection((host, int(port_s)), timeout=3)

            time.sleep(0.15)
            assert proc1.poll() is None

            peer.close()
            assert proc1.wait(timeout=5) == 0

            stack2.start()
            assert stack2.is_running
        finally:
            stack1.stop()
            stack2.stop()

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX AF_UNIX peer credential test")
    def test_pre_ready_timeout_cleans_up_socket_and_probe_refuses_foreign_pid(self, tmp_path: Path):
        from quicksand_core.host._unix_socket import probe_listening_socket_identity

        work_dir = tmp_path / "work"
        work_dir.mkdir(mode=0o755)
        os.chmod(work_dir, 0o755)

        marker = tmp_path / "bound_path.txt"
        stub = tmp_path / "stalling_sidecar.py"
        stub.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, socket, sys, time\n"
            "cfg = json.loads(sys.stdin.readline())\n"
            "sock_path = cfg['qemu_listen'][len('unix:'):]\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "s.bind(sock_path)\n"
            "s.listen(1)\n"
            f"pathlib.Path({str(marker)!r}).write_text(sock_path, encoding='utf-8')\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        os.chmod(stub, 0o755)

        stack = HostNetStack(NetworkPolicy.deny_all(), work_dir, binary_path=stub)
        with pytest.raises(TimeoutError, match="did not report readiness"):
            stack.start(timeout=0.8)

        bound_sock = Path(marker.read_text(encoding="utf-8").strip())
        assert bound_sock.parent.name.startswith("qsnet-")
        assert not bound_sock.exists()
        assert not bound_sock.parent.exists()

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
                st = os.lstat(sock_path)
                assert probe_listening_socket_identity(sock_path, other.pid) == (
                    st.st_dev,
                    st.st_ino,
                )
                assert probe_listening_socket_identity(sock_path, os.getpid()) is None
            finally:
                other.kill()
                other.wait(timeout=5)

    @pytest.mark.asyncio
    async def test_sandbox_start_runs_launch_off_event_loop_and_joins_worker_on_cancel(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        sb = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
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
            time.sleep(0.1)
            worker_exited.set()
            raise RuntimeError("cancelled")

        orig_cleanup = sb._cleanup

        async def _checked_cleanup() -> None:
            cleanup_saw_worker_exited.append(worker_exited.is_set())
            await orig_cleanup()

        monkeypatch.setattr(sb, "_launch_process", _slow_launch)
        monkeypatch.setattr(sb, "_cleanup", _checked_cleanup)

        ticks = 0

        async def _ticker() -> None:
            nonlocal ticks
            for _ in range(4):
                await asyncio.sleep(0.02)
                ticks += 1

        start_task = asyncio.create_task(sb.start())
        await _ticker()
        assert ticks == 4 and worker_started.is_set()

        start_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await start_task
        assert worker_exited.is_set()
        assert cleanup_saw_worker_exited == [True]

    def test_forward_binding_equality_hash_and_frozen_endpoints(self):
        unbound = ForwardBinding(
            id="web",
            direction="host_to_guest",
            protocol="tcp",
            host_address="127.0.0.1",
            host_port=8080,
            guest_address="10.0.2.15",
            guest_port=80,
        )

        async def _noop_closer(_id: str, _token: object | None) -> None:
            return None

        bound = unbound._bind_closer(_noop_closer)
        assert bound is not unbound
        assert unbound._closer is None
        assert bound == unbound
        assert hash(bound) == hash(unbound)
        assert len({bound, unbound}) == 1

        h = Host(8080)
        g = Guest(80)
        f = Forward(h, g, id="web")
        assert hash(h) and hash(g) and hash(f)
        with pytest.raises(AttributeError):
            h.port = 9090  # ty:ignore[invalid-assignment]
        with pytest.raises(AttributeError):
            g.port = 90  # ty:ignore[invalid-assignment]
        with pytest.raises(AttributeError):
            f.id = "other"  # ty:ignore[invalid-assignment]

    @pytest.mark.asyncio
    async def test_scoped_rule_occurrence_identity_and_cancellation_safety(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        binary = _require_net_binary()
        perm_rule = Egress.allow("dup.example", ports=443)
        init_policy = NetworkPolicy([perm_rule])
        sb = Sandbox(image="alpine", network=init_policy)
        stack = HostNetStack(init_policy, tmp_path / "work", binary_path=binary)
        stack.start()
        try:
            sb._netstack = stack
            sb._is_running = True
            monkeypatch.setattr(type(sb._process_manager), "is_running", property(lambda _s: True))

            # 1. Manual removal of the scoped rule inside async with must NOT delete
            #    the pre-existing equal permanent rule on exit.
            async with sb.network.egress.allow("dup.example", ports=443) as scoped:
                assert await sb.network.egress.list() == [perm_rule, perm_rule]
                await sb.network.egress.remove(scoped)
                assert await sb.network.egress.list() == [perm_rule]
            assert await sb.network.egress.list() == [perm_rule]

            # 2. clear() + re-adding an equal permanent rule inside async with must NOT
            #    have that new permanent rule removed when exiting the old scope.
            async with sb.network.egress.allow("dup.example", ports=443):
                await sb.network.egress.clear()
                await sb.network.egress.allow("dup.example", ports=443)
            assert await sb.network.egress.list() == [perm_rule]

            # 3. Normal exit after list()/forwards.clear() removes ONLY the scoped entry.
            async with sb.network.egress.allow("dup.example", ports=443):
                assert len(await sb.network.egress.list()) == 2
                await sb.port_forwards.clear()
            assert await sb.network.egress.list() == [perm_rule]

            # 4. Cancelling during __aenter__ after sidecar commit rolls back cleanly.
            assert stack._client is not None
            real_put = stack._client.put_state
            entered_put = asyncio.Event()
            release_put = asyncio.Event()

            async def _slow_put(policy, *, generation, forwards=None, **kwargs):
                res = await real_put(policy, generation=generation, forwards=forwards, **kwargs)
                if any("cancel-enter.example" in r.domains for r in policy.egress):
                    entered_put.set()
                    await release_put.wait()
                return res

            monkeypatch.setattr(stack._client, "put_state", _slow_put)

            async def _enter_cancelled() -> None:
                async with sb.network.egress.allow("cancel-enter.example", ports=443):
                    pytest.fail("body should not execute when __aenter__ is cancelled")

            task = asyncio.create_task(_enter_cancelled())
            await asyncio.wait_for(entered_put.wait(), timeout=5.0)
            task.cancel()
            await asyncio.sleep(0.02)
            release_put.set()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert await sb.network.egress.list() == [perm_rule]
        finally:
            stack.stop()

    @pytest.mark.asyncio
    async def test_needs_sync_marks_409_and_500_http_errors_and_recovers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        binary = _require_net_binary()
        stack = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "work", binary_path=binary)
        stack.start()
        try:
            assert stack._client is not None
            real_put = stack._client.put_state

            async def _conflict_put(*args, **kwargs):
                raise NetStackHTTPError("stale generation", status_code=409)

            monkeypatch.setattr(stack._client, "put_state", _conflict_put)
            with pytest.raises(NetStackHTTPError) as exc_info:
                await stack.update_policy(NetworkPolicy([Egress.allow("a.example")]))
            assert exc_info.value.status_code == 409
            assert stack._needs_sync is True

            # Restore real put_state; next mutation refreshes cleanly.
            monkeypatch.setattr(stack._client, "put_state", real_put)
            await stack.update_policy(NetworkPolicy([Egress.allow("recovered.example")]))
            assert stack._needs_sync is False
            assert stack.policy.egress == (Egress.allow("recovered.example"),)

            # 500 on add_forward also marks _needs_sync.
            async def _err_add_forward(*args, **kwargs):
                raise NetStackHTTPError("internal error", status_code=500)

            monkeypatch.setattr(stack._client, "add_forward", _err_add_forward)
            with pytest.raises(NetStackHTTPError):
                await stack.add_forward(Forward(Host(0), Guest(8080), id="boom"))
            assert stack._needs_sync is True
        finally:
            stack.stop()

    @pytest.mark.asyncio
    async def test_hot_save_validates_manifest_before_qmp_pivot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Manifest/config validation failure must abort before QMP snapshot pivot."""
        sb = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
        base_disk = tmp_path / "base.qcow2"
        base_disk.write_bytes(b"fake-base")
        overlay_disk = tmp_path / "overlay.qcow2"
        overlay_disk.write_bytes(b"fake-overlay")
        st = base_disk.stat()

        sb._is_running = True
        sb._temp_dir = tmp_path
        sb._overlay_path = overlay_disk
        sb._image = ResolvedImage(
            name="alpine",
            chain=[base_disk],
            kernel=tmp_path / "vmlinuz",
            source="local",
            local_dir=None,
            guest_arch="arm64",
        )
        sb._base_disk_stats = {base_disk: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)}
        sb._overlay_manager = MagicMock()
        monkeypatch.setattr(type(sb._process_manager), "is_running", property(lambda _s: True))
        monkeypatch.setattr(sb, "_guest_sync", AsyncMock(return_value=None))

        qmp_calls: list[str] = []

        async def _record_qmp(command: str, **kwargs: object) -> dict[str, object]:
            qmp_calls.append(command)
            return {}

        qmp = MagicMock()
        qmp.execute = AsyncMock(side_effect=_record_qmp)
        sb._qmp_client = qmp

        # Force duplicate forward IDs in the captured network state so SandboxConfig
        # validation fails; verify QMP flush/pivot was never invoked!
        dup = Forward(Host(0), Guest(8000), id="dup")
        monkeypatch.setattr(
            "quicksand_core.sandbox._saves._capture_save_network",
            AsyncMock(return_value=(NetworkPolicy.deny_all(), [dup, dup])),
        )
        with pytest.raises(ValueError, match="Duplicate forward id"):
            await sb.save(str(tmp_path / "aborted-save"))
        assert qmp_calls == []
        assert sb._overlay_path == overlay_disk

    @pytest.mark.asyncio
    async def test_scoped_reentry_forward_tokens_and_ambiguous_commit_rollback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        binary = _require_net_binary()
        sb = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
        stack = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "work", binary_path=binary)
        stack.start()
        try:
            sb._netstack = stack
            sb._is_running = True
            monkeypatch.setattr(type(sb._process_manager), "is_running", property(lambda _s: True))

            # 1. Re-entering an already-active _ScopedMutation raises RuntimeError
            #    without losing the outer scope's handle.
            mut = sb.network.egress.allow("once.example", ports=443)
            async with mut:
                with pytest.raises(RuntimeError, match="already active"):
                    async with mut:
                        pass
                assert len(await sb.network.egress.list()) == 1
            assert await sb.network.egress.list() == []

            # 2. Scoped forward exit & stale binding.close() must NOT delete a
            #    replacement forward that reused the same ID.
            async with sb.port_forwards.add(Forward(Host(0), Guest(8001), id="web")) as b1:
                await sb.port_forwards.remove("web")
                b2 = await sb.port_forwards.add(Forward(Host(0), Guest(8002), id="web"))
                await b1.close()
                assert [f.guest_port for f in await sb.port_forwards.list()] == [8002]
            remaining = await sb.port_forwards.list()
            assert len(remaining) == 1 and remaining[0] == b2
            await b2.close()
            assert await sb.port_forwards.list() == []

            # 3. An unrelated failed forward call setting _needs_sync must NOT wipe
            #    active scoped rule tokens when the subsequent refresh sees unchanged state.
            assert stack._client is not None
            real_add_fwd = stack._client.add_forward
            async with sb.network.egress.allow("keep-token.example", ports=443):

                async def _boom_add(*args, **kwargs):
                    raise NetStackHTTPError("transient 500", status_code=500)

                monkeypatch.setattr(stack._client, "add_forward", _boom_add)
                with pytest.raises(NetStackHTTPError):
                    await sb.port_forwards.add(Forward(Host(0), Guest(8080), id="err"))
                assert stack._needs_sync is True
                monkeypatch.setattr(stack._client, "add_forward", real_add_fwd)
                await sb.network.refresh()
            assert await sb.network.egress.list() == []

            # 4. Ambiguous response after sidecar commit rolls back scoped rule & forward.
            real_put = stack._client.put_state

            async def _commit_then_drop_put(policy, *, generation, forwards=None, **kwargs):
                await real_put(policy, generation=generation, forwards=forwards, **kwargs)
                raise httpx.ReadError("simulated dropped response after commit")

            monkeypatch.setattr(stack._client, "put_state", _commit_then_drop_put)
            with pytest.raises(httpx.ReadError):
                async with sb.network.egress.allow("leaked.example", ports=443):
                    pytest.fail("body must not run when __aenter__ raises")
            monkeypatch.setattr(stack._client, "put_state", real_put)
            assert await sb.network.egress.list() == []

            async def _commit_then_drop_add(fwd, **kwargs):
                await real_add_fwd(fwd, **kwargs)
                raise httpx.ReadError("simulated dropped response after forward commit")

            monkeypatch.setattr(stack._client, "add_forward", _commit_then_drop_add)
            with pytest.raises(httpx.ReadError):
                async with sb.port_forwards.add(Forward(Host(0), Guest(8090))):
                    pytest.fail("body must not run when __aenter__ raises")
            monkeypatch.setattr(stack._client, "add_forward", real_add_fwd)
            assert await sb.port_forwards.list() == []
        finally:
            stack.stop()

    @pytest.mark.asyncio
    async def test_round4_conflict_no_rollback_double_fault_and_instance_id(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        binary = _require_net_binary()
        sb = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
        stack = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "work", binary_path=binary)
        stack.start()
        try:
            sb._netstack = stack
            sb._is_running = True
            monkeypatch.setattr(type(sb._process_manager), "is_running", property(lambda _s: True))
            assert stack._client is not None
            other_client = NetStackClient(
                stack._client.base_url.removeprefix("http://"), stack._token
            )

            # 1. A 409 conflict on scoped prepend_rule must NOT roll back the competing winner.
            winner_rule = Egress.allow("winner.example", ports=443)
            await other_client.put_state(NetworkPolicy([winner_rule]), generation=2)
            with pytest.raises(NetStackHTTPError) as exc_info:
                async with sb.network.egress.allow("loser.example", ports=443):
                    pytest.fail("body must not execute on 409")
            assert exc_info.value.status_code == 409
            snap = await other_client.get_state()
            assert snap.policy.egress == (winner_rule,)
            await sb.network.refresh()
            assert await sb.network.egress.list() == [winner_rule]

            # 2. Consecutive transport failures during scoped rule & forward rollback retain
            #    the pending rollback and drain it on the next refresh().
            real_put = stack._client.put_state
            real_get = stack._client.get_state

            async def _commit_and_drop_put(policy, *, generation, forwards=None, **kwargs):
                await real_put(policy, generation=generation, forwards=forwards, **kwargs)
                raise httpx.ReadError("drop 1: put ack lost")

            async def _drop_get():
                raise httpx.ReadError("drop 2: immediate rollback get_state failed")

            monkeypatch.setattr(stack._client, "put_state", _commit_and_drop_put)
            monkeypatch.setattr(stack._client, "get_state", _drop_get)
            with pytest.raises(httpx.ReadError):
                async with sb.network.egress.allow("sticky-leak.example", ports=443):
                    pytest.fail("body must not execute on transport error")
            with pytest.raises(RuntimeError, match="uncertain"):
                _ = sb.network.policy

            monkeypatch.setattr(stack._client, "put_state", real_put)
            monkeypatch.setattr(stack._client, "get_state", real_get)
            await sb.network.refresh()
            assert await sb.network.egress.list() == [winner_rule]

            real_add = stack._client.add_forward
            real_remove = stack._client.remove_forward

            async def _commit_and_drop_add(fwd, **kwargs):
                await real_add(fwd, **kwargs)
                raise httpx.ReadError("drop 1: add_forward ack lost")

            async def _drop_remove(fid, *, instance_id=None):
                raise httpx.ReadError("drop 2: immediate rollback delete failed")

            monkeypatch.setattr(stack._client, "add_forward", _commit_and_drop_add)
            monkeypatch.setattr(stack._client, "remove_forward", _drop_remove)
            with pytest.raises(httpx.ReadError):
                async with sb.port_forwards.add(Forward(Host(0), Guest(8091))):
                    pytest.fail("body must not execute on transport error")

            monkeypatch.setattr(stack._client, "add_forward", real_add)
            monkeypatch.setattr(stack._client, "remove_forward", real_remove)
            assert await sb.port_forwards.list() == []

            # 3. Lost forwards.clear() ack inside an active scope preserves outer rule tokens.
            async with sb.network.egress.allow("outer-scope.example", ports=443):
                await sb.port_forwards.add(Forward(Host(0), Guest(8092), id="tmp"))

                async def _commit_and_drop_clear(policy, *, generation, forwards=None, **kwargs):
                    await real_put(policy, generation=generation, forwards=forwards, **kwargs)
                    raise httpx.ReadError("lost clear_forwards ack")

                monkeypatch.setattr(stack._client, "put_state", _commit_and_drop_clear)
                with pytest.raises(httpx.ReadError):
                    await sb.port_forwards.clear()
                monkeypatch.setattr(stack._client, "put_state", real_put)
            assert await sb.network.egress.list() == [winner_rule]

            # 4. Sidecar-issued instance_id prevents a stale binding from closing an
            #    identically configured replacement created by another control client.
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", 0))
                shared_port = probe.getsockname()[1]
            spec = Forward(Host("127.0.0.1", shared_port), Guest(8093), id="shared")
            b1 = await sb.port_forwards.add(spec)
            assert isinstance(b1._token, str) and b1._token

            await other_client.remove_forward("shared")
            b2 = await other_client.add_forward(spec)
            assert isinstance(b2._token, str) and b2._token != b1._token

            # Closing stale b1 must NOT remove b2 even though ports & ID are identical!
            await b1.close()
            live = await other_client.list_forwards()
            assert len(live) == 1 and live[0].id == "shared" and live[0]._token == b2._token
            await other_client.remove_forward("shared", instance_id=b2._token)
            assert await other_client.list_forwards() == []
        finally:
            stack.stop()

    @pytest.mark.asyncio
    async def test_round5_fenced_rollbacks_deferred_exit_and_cross_boot_binding(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        binary = _require_net_binary()
        sb = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
        stack1 = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "work1", binary_path=binary)
        stack1.start()
        stack2: HostNetStack | None = None
        try:
            sb._netstack = stack1
            sb._is_running = True
            monkeypatch.setattr(type(sb._process_manager), "is_running", property(lambda _s: True))
            assert stack1._client is not None
            other_client = NetStackClient(
                stack1._client.base_url.removeprefix("http://"), stack1._token
            )

            # 1. Identical rule added by competing writer at expected_gen must NOT be rolled
            #    back when our scoped PUT fails ambiguously (disambiguated via mutation_id).
            same_rule = Egress.allow("same.example", ports=443)
            real_put = stack1._client.put_state

            async def _competing_same_rule_put(policy, *, generation, forwards=None, **kwargs):
                await other_client.put_state(
                    NetworkPolicy([same_rule]), generation=generation, mutation_id="other-writer"
                )
                raise httpx.ReadError("lost response after competing identical write")

            monkeypatch.setattr(stack1._client, "put_state", _competing_same_rule_put)
            with pytest.raises(httpx.ReadError):
                async with sb.network.egress.allow("same.example", ports=443):
                    pytest.fail("body must not execute on transport error")
            monkeypatch.setattr(stack1._client, "put_state", real_put)
            await sb.network.refresh()
            assert await sb.network.egress.list() == [same_rule]

            # 2. Delayed PUT overtaken by rollback GET is fenced at expected_gen so late
            #    arrival receives 409 and cannot silently apply later.
            captured_delayed: list[tuple[NetworkPolicy, int, str | None]] = []

            async def _delay_then_drop_put(policy, *, generation, forwards=None, mutation_id=None):
                if any("delayed.example" in r.domains for r in policy.egress):
                    captured_delayed.append((policy, generation, mutation_id))
                    raise httpx.ReadError("timed out before reaching sidecar")
                return await real_put(
                    policy, generation=generation, forwards=forwards, mutation_id=mutation_id
                )

            monkeypatch.setattr(stack1._client, "put_state", _delay_then_drop_put)
            with pytest.raises(httpx.ReadError):
                async with sb.network.egress.allow("delayed.example", ports=443):
                    pytest.fail("body must not execute on delayed PUT timeout")
            monkeypatch.setattr(stack1._client, "put_state", real_put)
            assert len(captured_delayed) == 1
            delayed_pol, delayed_gen, delayed_mid = captured_delayed[0]
            # Late arrival of the delayed PUT must be rejected with 409 because
            # rollback already fenced expected_gen!
            with pytest.raises(NetStackHTTPError) as exc_info:
                await other_client.put_state(
                    delayed_pol, generation=delayed_gen, mutation_id=delayed_mid
                )
            assert exc_info.value.status_code == 409
            assert await sb.network.egress.list() == [same_rule]

            # 3. Rollback DELETE ack loss + immediate replacement with same ID must NOT
            #    delete the replacement on retry (client-generated instance_id).
            real_add = stack1._client.add_forward
            real_remove = stack1._client.remove_forward
            drop_del_once = {"armed": True}

            async def _commit_and_drop_add(fwd, **kwargs):
                await real_add(fwd, **kwargs)
                raise httpx.ReadError("lost POST /forwards ack")

            async def _commit_and_drop_del(fid, **kwargs):
                await real_remove(fid, **kwargs)
                if drop_del_once["armed"]:
                    drop_del_once["armed"] = False
                    raise httpx.ReadError("lost rollback DELETE ack")

            monkeypatch.setattr(stack1._client, "add_forward", _commit_and_drop_add)
            monkeypatch.setattr(stack1._client, "remove_forward", _commit_and_drop_del)
            with pytest.raises(httpx.ReadError):
                async with sb.port_forwards.add(Forward(Host(0), Guest(8094), id="reused")):
                    pytest.fail("body must not execute on add error")
            monkeypatch.setattr(stack1._client, "add_forward", real_add)
            monkeypatch.setattr(stack1._client, "remove_forward", real_remove)

            # Another client immediately recreates id="reused" before our deferred retry runs.
            replacement = await other_client.add_forward(Forward(Host(0), Guest(8095), id="reused"))
            live_after_drain = await sb.port_forwards.list()
            assert len(live_after_drain) == 1
            assert live_after_drain[0].id == "reused"
            assert live_after_drain[0].guest_port == 8095
            assert live_after_drain[0]._token == replacement._token
            await other_client.remove_forward("reused", instance_id=replacement._token)

            # 4. Failed scope-exit removal (egress rule and forward) is durably deferred
            #    and drained on next refresh() / list().
            async def _fail_exit_put(policy, *, generation, forwards=None, **kwargs):
                if not any("exit-fail.example" in r.domains for r in policy.egress):
                    raise httpx.ReadError("transient exit removal failure")
                return await real_put(policy, generation=generation, forwards=forwards, **kwargs)

            monkeypatch.setattr(stack1._client, "put_state", _fail_exit_put)
            with pytest.raises(httpx.ReadError):
                async with sb.network.egress.allow("exit-fail.example", ports=443):
                    pass
            monkeypatch.setattr(stack1._client, "put_state", real_put)
            assert await sb.network.egress.list() == [same_rule]

            async def _fail_exit_del(fid, *, instance_id=None):
                raise httpx.ReadError("transient forward exit delete failure")

            monkeypatch.setattr(stack1._client, "remove_forward", _fail_exit_del)
            with pytest.raises(httpx.ReadError):
                async with sb.port_forwards.add(Forward(Host(0), Guest(8096), id="exit-fwd")):
                    pass
            monkeypatch.setattr(stack1._client, "remove_forward", real_remove)
            assert await sb.port_forwards.list() == []

            # 5. Stale ForwardBinding from previous sandbox boot cannot close a new boot's forward.
            old_binding = await sb.port_forwards.add(Forward(Host(0), Guest(8097), id="boot"))
            stack2 = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "work2", binary_path=binary)
            stack2.start()
            sb._netstack = stack2
            new_binding = await sb.port_forwards.add(Forward(Host(0), Guest(8098), id="boot"))
            assert old_binding._token != new_binding._token
            await old_binding.close()
            live_boot2 = await sb.port_forwards.list()
            assert len(live_boot2) == 1 and live_boot2[0].guest_port == 8098
            await new_binding.close()
            assert await sb.port_forwards.list() == []
        finally:
            if stack2 is not None:
                stack2.stop()
            stack1.stop()

    @pytest.mark.asyncio
    async def test_round6_stale_remove_stop_in_scope_delayed_fence_inflight_and_bg_retry(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        binary = _require_net_binary()
        sb = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
        stack = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "work", binary_path=binary)
        stack.start()
        try:
            sb._netstack = stack
            sb._is_running = True
            monkeypatch.setattr(type(sb._process_manager), "is_running", property(lambda _s: True))
            assert stack._client is not None
            other_client = NetStackClient(
                stack._client.base_url.removeprefix("http://"), stack._token
            )

            # 1. Removing a stale ForwardBinding raises KeyError WITHOUT marking policy
            #    uncertain or queueing a spurious pending rollback.
            b1 = await sb.port_forwards.add(Forward(Host(0), Guest(8101), id="stale-check"))
            await sb.port_forwards.remove("stale-check")
            b2 = await sb.port_forwards.add(Forward(Host(0), Guest(8102), id="stale-check"))
            with pytest.raises(KeyError, match="stale-check"):
                await sb.port_forwards.remove(b1)
            assert stack._needs_sync is False
            assert len(stack._pending_rollbacks) == 0
            assert sb.network.policy == NetworkPolicy.deny_all()
            await b2.close()

            # 2. Delayed POST /forwards arriving after rollback DELETE (404) is fenced by
            #    monotonic forward_epoch (412 Precondition Failed) even after >256
            #    ordinary forward add/close cycles.
            real_add = stack._client.add_forward
            captured_post: list[tuple[Forward, str | None, int]] = []

            async def _delay_post(fwd, *, instance_id=None, expected_epoch=0):
                captured_post.append((fwd, instance_id, expected_epoch))
                raise httpx.ReadError("timed out before reaching sidecar")

            monkeypatch.setattr(stack._client, "add_forward", _delay_post)
            with pytest.raises(httpx.ReadError):
                async with sb.port_forwards.add(Forward(Host(0), Guest(8103), id="delayed-f")):
                    pytest.fail("body must not run when add_forward times out")
            monkeypatch.setattr(stack._client, "add_forward", real_add)
            assert len(captured_post) == 1
            delayed_fwd, delayed_inst, delayed_epoch = captured_post[0]
            assert delayed_inst is not None and delayed_epoch > 0
            for idx in range(260):
                tmp_b = await sb.port_forwards.add(
                    Forward(Host(0), Guest(8200 + (idx % 100)), id=f"churn-{idx}")
                )
                await tmp_b.close()
            with pytest.raises(NetStackHTTPError) as exc_info:
                await other_client.add_forward(
                    delayed_fwd, instance_id=delayed_inst, expected_epoch=delayed_epoch
                )
            assert exc_info.value.status_code == 412
            assert await other_client.list_forwards() == []

            # 3. Delayed clear_forwards() committing between two refreshes preserves outer
            #    scoped rule ownership so scope exit still removes the outer rule cleanly.
            real_put = stack._client.put_state
            delayed_clear: list[
                tuple[NetworkPolicy, int, Sequence[Forward] | None, str | None]
            ] = []

            async with sb.network.egress.allow("outer-keep.example", ports=443):
                await sb.port_forwards.add(Forward(Host(0), Guest(8104), id="tmp-clr"))

                async def _delay_clear(policy, *, generation, forwards=None, mutation_id=None):
                    delayed_clear.append((policy, generation, forwards, mutation_id))
                    raise httpx.ReadError("clear_forwards delayed in flight")

                monkeypatch.setattr(stack._client, "put_state", _delay_clear)
                with pytest.raises(httpx.ReadError):
                    await sb.port_forwards.clear()
                monkeypatch.setattr(stack._client, "put_state", real_put)

                # First refresh sees older generation (before delayed clear arrives).
                await sb.network.refresh()
                # Now deliver the delayed clear_forwards PUT to the sidecar.
                pol, gen, fwds, mid = delayed_clear[0]
                await other_client.put_state(pol, generation=gen, forwards=fwds, mutation_id=mid)
                # Second refresh observes the committed generation and retains outer rule token!
                await sb.network.refresh()
            assert await sb.network.egress.list() == []

            # 3b. Delayed undo PUT that commits right before retry's PUT (yielding 409)
            #     also preserves outer scoped rule ownership on subsequent sync.
            delayed_undo: list[tuple[NetworkPolicy, int, Sequence[Forward] | None, str | None]] = []
            undo_stage = {"n": 0}

            async with sb.network.egress.allow("outer-undo.example", ports=443):

                async def _undo_race_put(policy, *, generation, forwards=None, mutation_id=None):
                    if any("inner-race.example" in r.domains for r in policy.egress):
                        await real_put(
                            policy,
                            generation=generation,
                            forwards=forwards,
                            mutation_id=mutation_id,
                        )
                        raise httpx.ReadError("inner enter committed then timed out")
                    undo_stage["n"] += 1
                    if undo_stage["n"] == 1:
                        delayed_undo.append((policy, generation, forwards, mutation_id))
                        raise httpx.ReadError("undo attempt 1 delayed in flight")
                    if undo_stage["n"] == 2:
                        # Deliver delayed undo attempt 1 right before attempt 2 runs -> 409!
                        pol1, gen1, fwds1, mid1 = delayed_undo[0]
                        await other_client.put_state(
                            pol1, generation=gen1, forwards=fwds1, mutation_id=mid1
                        )
                    return await real_put(
                        policy,
                        generation=generation,
                        forwards=forwards,
                        mutation_id=mutation_id,
                    )

                monkeypatch.setattr(stack._client, "put_state", _undo_race_put)
                with pytest.raises(httpx.ReadError):
                    async with sb.network.egress.allow("inner-race.example", ports=443):
                        pytest.fail("inner body must not run")
                # Force retry of the pending undo -> triggers stage 2 (409) and subsequent sync!
                await sb.network.refresh()
                monkeypatch.setattr(stack._client, "put_state", real_put)
            assert await sb.network.egress.list() == []

            # 4. Cancelled __aenter__ with a transient removal failure drains automatically
            #    in the background without requiring any subsequent sb.network.* call.
            entered_put = asyncio.Event()
            release_put = asyncio.Event()
            fail_first_removal = {"armed": True}

            async def _cancel_then_flaky_remove(
                policy, *, generation, forwards=None, mutation_id=None
            ):
                if any("bg-retry.example" in r.domains for r in policy.egress):
                    res = await real_put(
                        policy, generation=generation, forwards=forwards, mutation_id=mutation_id
                    )
                    entered_put.set()
                    await release_put.wait()
                    return res
                if fail_first_removal["armed"]:
                    fail_first_removal["armed"] = False
                    raise httpx.ReadError("transient removal failure after cancel")
                return await real_put(
                    policy, generation=generation, forwards=forwards, mutation_id=mutation_id
                )

            monkeypatch.setattr(stack._client, "put_state", _cancel_then_flaky_remove)

            async def _cancelled_scope() -> None:
                async with sb.network.egress.allow("bg-retry.example", ports=443):
                    pytest.fail("body must not run after cancel")

            task = asyncio.create_task(_cancelled_scope())
            await asyncio.wait_for(entered_put.wait(), timeout=5.0)
            task.cancel()
            await asyncio.sleep(0.02)
            release_put.set()
            with pytest.raises(asyncio.CancelledError):
                await task

            # Poll sidecar directly (without calling any sb.network.* method) to prove
            # the background retry task drained the temporary rule autonomously.
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                snap = await other_client.get_state()
                if not snap.policy.egress:
                    break
                await asyncio.sleep(0.05)
            assert (await other_client.get_state()).policy.egress == ()
            monkeypatch.setattr(stack._client, "put_state", real_put)

            # 5. Stopping the sandbox inside a scope must NOT mask the body's exception.
            with pytest.raises(ValueError, match="body boom"):
                async with sb.network.egress.allow("stop-inside.example", ports=443):
                    sb._is_running = False
                    raise ValueError("body boom")
        finally:
            await stack.astop()

    @pytest.mark.asyncio
    async def test_round7_exit_409_retry_inflight_fence_and_debug_teardown(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        binary = _require_net_binary()
        sb = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
        stack = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "work", binary_path=binary)
        stack.start()
        try:
            sb._netstack = stack
            sb._is_running = True
            monkeypatch.setattr(type(sb._process_manager), "is_running", property(lambda _s: True))
            assert stack._client is not None
            other_client = NetStackClient(
                stack._client.base_url.removeprefix("http://"), stack._token
            )
            real_put = stack._client.put_state

            # 1. Scope exit receiving 409 (from a delayed clear_forwards committing right
            #    after refresh()) syncs, preserves the token, retries, and removes the rule.
            delayed_exit_clear: list[
                tuple[NetworkPolicy, int, Sequence[Forward] | None, str | None]
            ] = []

            async with sb.network.egress.allow("exit-409.example", ports=443):
                await sb.port_forwards.add(Forward(Host(0), Guest(8301), id="f-exit-409"))

                async def _delay_once(policy, *, generation, forwards=None, mutation_id=None):
                    delayed_exit_clear.append((policy, generation, forwards, mutation_id))
                    raise httpx.ReadError("delayed clear")

                monkeypatch.setattr(stack._client, "put_state", _delay_once)
                with pytest.raises(httpx.ReadError):
                    await sb.port_forwards.clear()
                monkeypatch.setattr(stack._client, "put_state", real_put)
                await sb.network.refresh()
                # Deliver the delayed clear AFTER refresh() and BEFORE scope exit's PUT!
                pol, gen, fwds, mid = delayed_exit_clear[0]
                await other_client.put_state(pol, generation=gen, forwards=fwds, mutation_id=mid)

            assert (await other_client.get_state()).policy.egress == ()

            # 2. Delaying 17 clear_forwards() attempts at the same generation must fence
            #    at capacity rather than evicting the first live mutation_id.
            delayed_many: list[tuple[NetworkPolicy, int, Sequence[Forward] | None, str | None]] = []

            async with sb.network.egress.allow("cap-keep.example", ports=443):
                await sb.port_forwards.add(Forward(Host(0), Guest(8302), id="f-cap"))

                async def _delay_all(policy, *, generation, forwards=None, mutation_id=None):
                    delayed_many.append((policy, generation, forwards, mutation_id))
                    raise httpx.ReadError("transport stalled")

                monkeypatch.setattr(stack._client, "put_state", _delay_all)
                for _ in range(17):
                    with pytest.raises(httpx.ReadError):
                        await sb.port_forwards.clear()
                monkeypatch.setattr(stack._client, "put_state", real_put)

                # Commit the FIRST delayed clear_forwards PUT; its token must NOT be evicted!
                pol0, gen0, fwds0, mid0 = delayed_many[0]
                await other_client.put_state(
                    pol0, generation=gen0, forwards=fwds0, mutation_id=mid0
                )
                await sb.network.refresh()
            assert (await other_client.get_state()).policy.egress == ()

            # 3. Delayed persistent forwards.add() arriving after forwards.clear() is
            #    rejected with 412 Precondition Failed and cannot reopen the tunnel.
            real_add = stack._client.add_forward
            captured_persistent: list[tuple[Forward, str | None, int]] = []

            async def _delay_persistent_add(fwd, *, instance_id=None, expected_epoch=0):
                captured_persistent.append((fwd, instance_id, expected_epoch))
                raise httpx.ReadError("persistent add delayed")

            monkeypatch.setattr(stack._client, "add_forward", _delay_persistent_add)
            with pytest.raises(httpx.ReadError):
                await sb.port_forwards.add(Forward(Host(0), Guest(8303), id="delayed-persist"))
            monkeypatch.setattr(stack._client, "add_forward", real_add)
            await sb.port_forwards.clear()
            p_fwd, p_inst, p_epoch = captured_persistent[0]
            assert p_epoch > 0
            with pytest.raises(NetStackHTTPError) as exc_412:
                await other_client.add_forward(p_fwd, instance_id=p_inst, expected_epoch=p_epoch)
            assert exc_412.value.status_code == 412
            assert await other_client.list_forwards() == []

            # 4. Capacity-fence 409 followed by a failing reconciliation GET must keep
            #    _needs_sync == True so sb.network.policy does not expose a stale policy.
            delayed_cap: list[tuple[NetworkPolicy, int, Sequence[Forward] | None, str | None]] = []

            async def _delay_for_cap(policy, *, generation, forwards=None, mutation_id=None):
                delayed_cap.append((policy, generation, forwards, mutation_id))
                raise httpx.ReadError("stalled")

            monkeypatch.setattr(stack._client, "put_state", _delay_for_cap)
            for _ in range(16):
                with pytest.raises(httpx.ReadError):
                    await sb.port_forwards.clear()
            monkeypatch.setattr(stack._client, "put_state", real_put)
            await sb.network.refresh()
            # External writer wins next_gen with a different rule, then fence GET fails.
            await other_client.put_state(
                NetworkPolicy([Egress.allow("external-winner.example", ports=443)]),
                generation=stack._generation + 1,
                mutation_id="ext-win",
            )
            real_get = stack._client.get_state

            async def _fail_get():
                raise httpx.ReadError("get_state failed after fence 409")

            monkeypatch.setattr(stack._client, "get_state", _fail_get)
            with pytest.raises(httpx.ReadError):
                await sb.port_forwards.clear()
            assert stack._needs_sync is True
            with pytest.raises(RuntimeError, match="uncertain"):
                _ = sb.network.policy
            monkeypatch.setattr(stack._client, "get_state", real_get)
            await sb.network.refresh()
            await sb.network.update(NetworkPolicy.deny_all())

            # 5. Teardown cancels and joins the retry task on its owning loop (both
            #    same-loop debug mode and cross-loop teardown) before stopping the sidecar.
            loop = asyncio.get_running_loop()
            prev_debug = loop.get_debug()
            loop.set_debug(True)
            try:
                stack._pending_rollbacks.append(
                    _PendingForwardRollback("never-exists", "qs-inst-teardown")
                )
                stack._schedule_rollback_retry()
                retry_task = stack._rollback_task
                assert retry_task is not None and not retry_task.done()
                await stack.astop()
                assert retry_task.done()
            finally:
                loop.set_debug(prev_debug)

            # Cross-loop astop(): retry task lives on a second running event loop thread;
            # astop() on the caller loop must wait until the foreign task is done.
            stack2 = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "work2", binary_path=binary)
            stack2.start()
            foreign_loop = asyncio.new_event_loop()
            foreign_ready = threading.Event()

            def _run_foreign() -> None:
                asyncio.set_event_loop(foreign_loop)
                foreign_ready.set()
                foreign_loop.run_forever()

            foreign_thread = threading.Thread(target=_run_foreign, daemon=True)
            foreign_thread.start()
            assert foreign_ready.wait(timeout=5.0)
            try:
                task_started = asyncio.Event()

                async def _spawn_on_foreign() -> asyncio.Task[None]:
                    async def _slow_cancel() -> None:
                        task_started.set()
                        try:
                            await asyncio.sleep(60.0)
                        except asyncio.CancelledError:
                            await asyncio.sleep(0.05)
                            raise

                    t = asyncio.create_task(_slow_cancel())
                    await task_started.wait()
                    stack2._rollback_task = t
                    return t

                foreign_task = asyncio.run_coroutine_threadsafe(
                    _spawn_on_foreign(), foreign_loop
                ).result(timeout=5.0)
                assert not foreign_task.done()
                await stack2.astop()
                assert foreign_task.done()
                assert stack2._rollback_task is None
                assert not stack2.is_running
            finally:
                foreign_loop.call_soon_threadsafe(foreign_loop.stop)
                foreign_thread.join(timeout=5.0)
                foreign_loop.close()
                await stack2.astop()

            # Cross-loop astop() failure modes: (a) foreign asyncio.run() exiting mid-handoff
            # must NOT cancel astop() or skip process teardown; (b) paused foreign loop must
            # not hang, must still stop the sidecar, and must retain task ownership until done.
            stack3 = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "work3", binary_path=binary)
            stack3.start()
            run_ready = threading.Event()
            release_run = threading.Event()

            def _run_short_asyncio_run() -> None:
                async def _main() -> None:
                    async def _sleeper() -> None:
                        await asyncio.sleep(60.0)

                    stack3._rollback_task = asyncio.create_task(_sleeper())
                    run_ready.set()
                    await asyncio.to_thread(release_run.wait, 5.0)

                asyncio.run(_main())

            run_thread = threading.Thread(target=_run_short_asyncio_run, daemon=True)
            run_thread.start()
            assert run_ready.wait(timeout=5.0)
            try:
                # Exit foreign asyncio.run() concurrently with astop().
                release_run.set()
                await asyncio.wait_for(stack3.astop(), timeout=5.0)
                assert not stack3.is_running
            finally:
                release_run.set()
                run_thread.join(timeout=5.0)
                await stack3.astop()

            # Paused foreign loop: astop() returns promptly, stops the sidecar, retains
            # _rollback_task until completed, and queued cancel runs once loop resumes.
            stack4 = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "work4", binary_path=binary)
            stack4.start()
            paused_loop = asyncio.new_event_loop()

            def _create_paused_task() -> asyncio.Task[None]:
                async def _make_paused_task() -> asyncio.Task[None]:
                    async def _bg() -> None:
                        await asyncio.sleep(60.0)

                    t = asyncio.create_task(_bg())
                    await asyncio.sleep(0)
                    return t

                return paused_loop.run_until_complete(_make_paused_task())

            def _tick_paused_loop() -> None:
                paused_loop.run_until_complete(asyncio.sleep(0))

            try:
                paused_task = await asyncio.to_thread(_create_paused_task)
                stack4._rollback_task = paused_task
                await asyncio.wait_for(stack4.astop(), timeout=5.0)
                assert not stack4.is_running
                assert stack4._rollback_task is paused_task
                # Resuming paused_loop executes the queued cancellation cleanly.
                await asyncio.to_thread(_tick_paused_loop)
                assert paused_task.cancelled()
                await stack4.astop()
                assert stack4._rollback_task is None
            finally:
                paused_loop.close()
                await stack4.astop()

            # Stopping a run_forever() foreign loop mid-handoff must not hang astop()
            # and must still stop the sidecar promptly.
            stack5 = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "work5", binary_path=binary)
            stack5.start()
            stopping_loop = asyncio.new_event_loop()
            stopping_ready = threading.Event()

            def _run_stopping() -> None:
                asyncio.set_event_loop(stopping_loop)
                stopping_ready.set()
                stopping_loop.run_forever()

            stopping_thread = threading.Thread(target=_run_stopping, daemon=True)
            stopping_thread.start()
            assert stopping_ready.wait(timeout=5.0)
            stopping_task: asyncio.Task[None] | None = None
            try:

                async def _spawn_stopping() -> asyncio.Task[None]:
                    async def _slow_exit() -> None:
                        try:
                            await asyncio.sleep(60.0)
                        except asyncio.CancelledError:
                            stopping_loop.stop()
                            await asyncio.sleep(60.0)

                    t = asyncio.create_task(_slow_exit())
                    await asyncio.sleep(0)
                    stack5._rollback_task = t
                    return t

                stopping_task = asyncio.run_coroutine_threadsafe(
                    _spawn_stopping(), stopping_loop
                ).result(timeout=5.0)
                await asyncio.wait_for(stack5.astop(), timeout=5.0)
                assert not stack5.is_running
                assert stack5._rollback_task is stopping_task
            finally:
                stopping_loop.call_soon_threadsafe(stopping_loop.stop)
                stopping_thread.join(timeout=5.0)

                def _drain_stopping_loop() -> None:
                    if stopping_task is not None and not stopping_task.done():
                        stopping_task.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            stopping_loop.run_until_complete(stopping_task)
                    stopping_loop.close()

                await asyncio.to_thread(_drain_stopping_loop)
                await stack5.astop()

            # 6. Same-loop astop() invoked inside a cancelled caller's finally block
            #    must NOT re-raise the retry task's CancelledError and abort cleanup.
            stack6 = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "work6", binary_path=binary)
            stack6.start()
            after_astop_ran = False
            try:
                entered = asyncio.Event()

                async def _cancelled_caller() -> None:
                    nonlocal after_astop_ran

                    async def _retry() -> None:
                        await asyncio.sleep(60.0)

                    stack6._rollback_task = asyncio.create_task(_retry())
                    await asyncio.sleep(0)
                    try:
                        entered.set()
                        await asyncio.sleep(60.0)
                    finally:
                        await stack6.astop()
                        after_astop_ran = True

                caller_task = asyncio.create_task(_cancelled_caller())
                await entered.wait()
                caller_task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await caller_task
                assert after_astop_ran is True
                assert not stack6.is_running
                assert stack6._rollback_task is None
            finally:
                await stack6.astop()

            # 7. Cancelling the last Sandbox.stop() waiter while astop()'s self.stop()
            #    is queued on an occupied 1-worker executor must keep teardown joined
            #    until the sidecar stops (even when asyncio.run() unwinds).
            def _run_cancel_last_stop_waiter() -> tuple[bool, bool, object]:
                import concurrent.futures

                stack7 = HostNetStack(
                    NetworkPolicy.deny_all(), tmp_path / "work7", binary_path=binary
                )
                stack7.start()
                sb7 = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
                sb7._netstack = stack7
                sb7._is_running = True
                blocker_started = threading.Event()
                release_blocker = threading.Event()
                running_after_cancel = True

                def _occupy_worker() -> None:
                    blocker_started.set()
                    release_blocker.wait(timeout=5.0)

                async def _main() -> None:
                    nonlocal running_after_cancel
                    loop7 = asyncio.get_running_loop()
                    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
                    loop7.set_default_executor(pool)
                    blocker_fut = loop7.run_in_executor(None, _occupy_worker)
                    while not blocker_started.is_set():
                        await asyncio.sleep(0.005)
                    stop_task = asyncio.create_task(sb7.stop())
                    # Give stop() time to reach astop() and queue self.stop on the busy pool.
                    await asyncio.sleep(0.05)
                    stop_task.cancel()
                    # Release the occupied worker shortly after cancelling stop().
                    loop7.call_later(0.05, release_blocker.set)
                    with pytest.raises(asyncio.CancelledError):
                        await stop_task
                    running_after_cancel = stack7.is_running
                    await blocker_fut

                try:
                    asyncio.run(_main())
                    still_running = stack7.is_running
                    leftover_task = sb7._stop_task
                finally:
                    release_blocker.set()
                    stack7.stop()
                return running_after_cancel, still_running, leftover_task

            # Run the nested asyncio.run() scenario on a worker thread.
            running_after_cancel, is_still_running, leftover_stop_task = await asyncio.to_thread(
                _run_cancel_last_stop_waiter
            )
            assert running_after_cancel is False
            assert is_still_running is False
            assert leftover_stop_task is None

            # Also verify standalone astop() cancelled by asyncio.run() shutdown while
            # its executor future is queued on a busy 1-worker pool still stops sidecar.
            def _run_astop_queued_during_runner_shutdown() -> bool:
                import concurrent.futures

                stack7b = HostNetStack(
                    NetworkPolicy.deny_all(), tmp_path / "work7b", binary_path=binary
                )
                stack7b.start()
                blocker_started = threading.Event()
                release_blocker = threading.Event()
                detached: list[asyncio.Task[None]] = []

                def _occupy_worker() -> None:
                    blocker_started.set()
                    release_blocker.wait(timeout=5.0)

                async def _main() -> None:
                    loop7b = asyncio.get_running_loop()
                    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
                    loop7b.set_default_executor(pool)
                    loop7b.run_in_executor(None, _occupy_worker)
                    while not blocker_started.is_set():
                        await asyncio.sleep(0.005)
                    # Detached astop() queues self.stop behind blocker; runner shutdown
                    # cancels the detached task while the executor future is still queued.
                    detached.append(asyncio.create_task(stack7b.astop()))
                    await asyncio.sleep(0.05)
                    loop7b.call_later(0.05, release_blocker.set)

                try:
                    asyncio.run(_main())
                    return stack7b.is_running
                finally:
                    release_blocker.set()
                    stack7b.stop()

            assert await asyncio.to_thread(_run_astop_queued_during_runner_shutdown) is False

            # 8. Auto-save on Sandbox.stop() must bound waiting on _control_lock when a
            #    foreign loop pauses while holding it, log auto-save failure, and still
            #    reach astop() to stop the sidecar cleanly.
            stack8 = HostNetStack(NetworkPolicy.deny_all(), tmp_path / "work8", binary_path=binary)
            stack8.start()
            lock_loop = asyncio.new_event_loop()

            def _hold_lock_on_paused_loop() -> asyncio.Task[None]:
                async def _holder() -> None:
                    async with stack8._control_lock:
                        await asyncio.sleep(60.0)

                async def _start_holder() -> asyncio.Task[None]:
                    t = asyncio.create_task(_holder())
                    await asyncio.sleep(0)
                    return t

                return lock_loop.run_until_complete(_start_holder())

            holder_task: asyncio.Task[None] | None = None
            try:
                holder_task = await asyncio.to_thread(_hold_lock_on_paused_loop)
                assert stack8._control_lock.locked()
                stack8._rollback_task = holder_task

                sb8 = Sandbox(
                    image="alpine",
                    network=NetworkPolicy.deny_all(),
                    save="autosave-blocked",
                    workspace=tmp_path / "saves8",
                )
                sb8._netstack = stack8
                sb8._is_running = True
                sb8._overlay_path = tmp_path / "overlay8.qcow2"
                sb8._temp_dir = tmp_path / "temp8"
                sb8._temp_dir.mkdir()
                base8 = tmp_path / "base8.qcow2"
                base8.write_bytes(b"base")
                from unittest.mock import MagicMock

                from quicksand_core._types import ResolvedImage

                sb8._image = ResolvedImage(name="alpine", chain=[base8], source="cache")
                sb8._qmp_client = MagicMock()
                sb8._qmp_client.close = AsyncMock()
                monkeypatch.setattr(
                    type(sb8._process_manager), "is_running", property(lambda _s: True)
                )

                await asyncio.wait_for(sb8.stop(), timeout=5.0)
                assert not stack8.is_running
                assert not (tmp_path / "saves8" / "autosave-blocked").exists()
                # Resuming lock_loop delivers the queued cancel to the holder task.
                await asyncio.to_thread(lambda: lock_loop.run_until_complete(asyncio.sleep(0)))
                assert holder_task.cancelled()
            finally:

                def _cleanup_lock_loop() -> None:
                    if holder_task is not None and not holder_task.done():
                        holder_task.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            lock_loop.run_until_complete(holder_task)
                    lock_loop.close()

                await asyncio.to_thread(_cleanup_lock_loop)
                await stack8.astop()

            # 9. Direct cancellation of _stop_task during SMB shutdown (e.g., two stop()
            #    waiters where cancelling main exits asyncio.run()) must STILL stop SMB,
            #    terminate QEMU, and stop the live sidecar before asyncio.run() returns.
            def _run_two_waiters_cancel_main_during_smb() -> tuple[bool, bool, bool]:
                stack9 = HostNetStack(
                    NetworkPolicy.deny_all(), tmp_path / "work9", binary_path=binary
                )
                stack9.start()
                smb_entered = threading.Event()
                release_smb = threading.Event()
                smb_stopped = False
                qemu_terminated = False

                def _slow_smb_stop() -> None:
                    nonlocal smb_stopped
                    smb_entered.set()
                    release_smb.wait(timeout=5.0)
                    smb_stopped = True

                def _record_terminate() -> list[tuple[str, Exception]]:
                    nonlocal qemu_terminated
                    qemu_terminated = True
                    return []

                sb9 = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
                sb9._netstack = stack9
                sb9._smb_server = MagicMock(stop=_slow_smb_stop)
                sb9._process_manager.terminate = _record_terminate  # type: ignore[method-assign]
                sb9._is_running = True

                async def _main() -> None:
                    loop9 = asyncio.get_running_loop()
                    other_waiter = asyncio.create_task(sb9.stop())
                    while not smb_entered.is_set():
                        await asyncio.sleep(0.005)
                    main_waiter = asyncio.create_task(sb9.stop())
                    await asyncio.sleep(0.01)
                    main_waiter.cancel()
                    with pytest.raises(asyncio.CancelledError):
                        await main_waiter
                    # Exit _main() while other_waiter & _stop_task are still pending;
                    # asyncio.run() cancels both directly while SMB stop is in flight.
                    loop9.call_later(0.05, release_smb.set)
                    assert not other_waiter.done()

                try:
                    asyncio.run(_main())
                    return smb_stopped, qemu_terminated, stack9.is_running
                finally:
                    release_smb.set()
                    stack9.stop()

            smb_done9, qemu_done9, still_running9 = await asyncio.to_thread(
                _run_two_waiters_cancel_main_during_smb
            )
            assert smb_done9 is True
            assert qemu_done9 is True
            assert still_running9 is False

            # 10. Foreign loop resuming and releasing _control_lock while auto-save is
            #     waiting must wake auto-save thread-safely under asyncio debug mode
            #     (no cross-loop Future RuntimeError) and complete teardown cleanly.
            stack10 = HostNetStack(
                NetworkPolicy.deny_all(), tmp_path / "work10", binary_path=binary
            )
            stack10.start()
            foreign_loop10 = asyncio.new_event_loop()
            release_foreign10 = threading.Event()
            foreign_held10 = threading.Event()
            foreign_errors10: list[BaseException] = []

            def _run_foreign_lock_holder() -> None:
                asyncio.set_event_loop(foreign_loop10)
                foreign_loop10.set_debug(True)

                async def _hold_then_release() -> None:
                    try:
                        async with stack10._control_lock:
                            foreign_held10.set()
                            await asyncio.to_thread(release_foreign10.wait, 5.0)
                    except BaseException as exc:
                        foreign_errors10.append(exc)

                try:
                    foreign_loop10.run_until_complete(_hold_then_release())
                finally:
                    foreign_loop10.close()

            foreign_thread10 = threading.Thread(target=_run_foreign_lock_holder, daemon=True)
            foreign_thread10.start()
            assert foreign_held10.wait(timeout=5.0)
            try:
                sb10 = Sandbox(
                    image="alpine",
                    network=NetworkPolicy.deny_all(),
                    save="autosave-foreign-release",
                    workspace=tmp_path / "saves10",
                )
                sb10._netstack = stack10
                sb10._is_running = True
                sb10._overlay_path = tmp_path / "overlay10.qcow2"
                sb10._temp_dir = tmp_path / "temp10"
                sb10._temp_dir.mkdir()
                base10 = tmp_path / "base10.qcow2"
                base10.write_bytes(b"base")
                sb10._image = ResolvedImage(name="alpine", chain=[base10], source="cache")
                sb10._qmp_client = MagicMock()
                sb10._qmp_client.close = AsyncMock()
                with monkeypatch.context() as mp10:
                    mp10.setattr(
                        type(sb10._process_manager), "is_running", property(lambda _s: True)
                    )
                    # Let _guest_sync raise after preflight acquires the lock cleanly.
                    mp10.setattr(
                        sb10, "_guest_sync", AsyncMock(side_effect=RuntimeError("no guest"))
                    )
                    asyncio.get_running_loop().call_later(0.05, release_foreign10.set)
                    await asyncio.wait_for(sb10.stop(), timeout=5.0)
                assert not stack10.is_running
                foreign_thread10.join(timeout=5.0)
                assert foreign_errors10 == []
            finally:
                release_foreign10.set()
                foreign_thread10.join(timeout=5.0)
                await stack10.astop()

            # 11. Cancelling stop() during a delayed _setup_disk boot step when
            #     asyncio.run() exits must wait for the _setup_disk worker thread
            #     to return BEFORE cleanup runs so _temp_dir/_overlay_path stay None.
            def _run_cancel_stop_during_delayed_setup_disk() -> tuple[object, object, bool]:
                disk_dir = tmp_path / "delayed-disk-work"
                disk_entered = threading.Event()
                release_disk = threading.Event()
                sb11 = Sandbox(image="alpine", network=NetworkPolicy.deny_all())

                def _delayed_setup_disk() -> None:
                    disk_entered.set()
                    release_disk.wait(timeout=5.0)
                    disk_dir.mkdir(exist_ok=True)
                    sb11._temp_dir = disk_dir
                    sb11._overlay_path = disk_dir / "overlay.qcow2"
                    sb11._overlay_path.write_bytes(b"disk")

                async def _main() -> None:
                    loop11 = asyncio.get_running_loop()
                    sb11._resolve_image = lambda: None  # type: ignore[method-assign]
                    sb11._detect_accelerator = lambda: None  # type: ignore[method-assign]
                    sb11._load_runtime = lambda: None  # type: ignore[method-assign]
                    sb11._setup_disk = _delayed_setup_disk  # type: ignore[method-assign]

                    start_task = asyncio.create_task(sb11.start())
                    while not disk_entered.is_set():
                        await asyncio.sleep(0.005)
                    stop_task = asyncio.create_task(sb11.stop())
                    await asyncio.sleep(0.01)
                    stop_task.cancel()
                    with pytest.raises(asyncio.CancelledError):
                        await stop_task
                    loop11.call_later(0.05, release_disk.set)
                    assert not start_task.done()

                try:
                    asyncio.run(_main())
                    return sb11._temp_dir, sb11._overlay_path, disk_dir.exists()
                finally:
                    release_disk.set()

            td11, ov11, exists11 = await asyncio.to_thread(
                _run_cancel_stop_during_delayed_setup_disk
            )
            assert td11 is None
            assert ov11 is None
            assert exists11 is False

            class _FakePM:
                def __init__(self, *, running: bool = True) -> None:
                    self.is_running = running
                    self.terminated = False

                def terminate(self) -> list[tuple[str, Exception]]:
                    self.is_running = False
                    self.terminated = True
                    return []

            # 12. If _stop_task is cancelled BEFORE its first step ever enters _run(),
            #     the waking waiter must take over mandatory cleanup inline, keep
            #     _stopping=True continuously so a concurrent start() is rejected while
            #     inline cleanup is suspended (even after _on_stop_task_done runs),
            #     stop SMB/QEMU/sidecar before returning, and clear _stopping/_stop_task
            #     so a later stop() succeeds cleanly.
            def _run_cancel_unstarted_stop_task(
                cancel_worker_too: bool,
            ) -> tuple[
                bool,
                bool,
                int,
                int,
                bool,
                bool,
                bool,
                bool,
                bool,
                object,
                bool,
                object,
                int,
                int,
            ]:
                work_suffix = "both" if cancel_worker_too else "task_only"
                stack12 = HostNetStack(
                    NetworkPolicy.deny_all(),
                    tmp_path / f"work12_{work_suffix}",
                    binary_path=binary,
                )
                stack12.start()
                smb_stopped12 = False
                inline_calls = 0
                cleanup_calls12 = 0
                start_rejected_during_inline = False
                stopping_during_inline = False
                captured_task: asyncio.Task[None] | None = None
                captured_state: Any = None

                def _smb_stop12() -> None:
                    nonlocal smb_stopped12
                    smb_stopped12 = True

                pm12 = _FakePM(running=True)
                sb12 = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
                sb12._netstack = stack12
                sb12._smb_server = MagicMock(stop=_smb_stop12)
                sb12._process_manager = pm12  # type: ignore[assignment]
                sb12._is_running = True

                orig_inline = sb12._run_inline_cleanup
                orig_cleanup12 = sb12._cleanup

                async def _counted_inline(*args: Any, **kwargs: Any) -> Any:
                    nonlocal inline_calls
                    inline_calls += 1
                    return await orig_inline(*args, **kwargs)

                async def _counted_cleanup12() -> None:
                    nonlocal cleanup_calls12
                    cleanup_calls12 += 1
                    await orig_cleanup12()

                sb12._run_inline_cleanup = _counted_inline  # type: ignore[method-assign]
                sb12._cleanup = _counted_cleanup12  # type: ignore[method-assign]

                async def _main() -> None:
                    nonlocal captured_task, captured_state
                    nonlocal start_rejected_during_inline, stopping_during_inline
                    close_entered = asyncio.Event()
                    release_close = asyncio.Event()

                    async def _slow_agent_close() -> None:
                        close_entered.set()
                        await release_close.wait()

                    sb12._agent_client = MagicMock(close=_slow_agent_close)
                    worker = asyncio.create_task(sb12.stop())
                    # Yield once: worker enters sb12.stop(), creates _stop_task,
                    # and suspends on shield(_stop_task) BEFORE _stop_task's first step.
                    await asyncio.sleep(0)
                    captured_task = sb12._stop_task
                    assert captured_task is not None
                    captured_state = sb12._stop_task_states.get(captured_task)
                    assert captured_state is not None and not captured_state.started
                    # Cancel _stop_task BEFORE its first step runs (with and without
                    # simultaneously cancelling worker so both done-callback orderings
                    # relative to inline takeover are exercised).
                    if cancel_worker_too:
                        worker.cancel()
                    captured_task.cancel()

                    async def _sibling_probe() -> None:
                        nonlocal start_rejected_during_inline, stopping_during_inline
                        try:
                            await asyncio.wait_for(close_entered.wait(), timeout=2.0)
                            # Let any queued done callbacks run while inline cleanup
                            # is still suspended in _agent_client.close().
                            await asyncio.sleep(0)
                            stopping_during_inline = sb12._stopping
                            # Stub _start_impl so a guard regression fails immediately
                            # instead of blocking inside cleanup on _slow_agent_close().
                            sb12._start_impl = AsyncMock(  # type: ignore[method-assign]
                                side_effect=AssertionError("start() bypassed stopping guard")
                            )
                            try:
                                await sb12.start()
                            except RuntimeError:
                                start_rejected_during_inline = True
                        finally:
                            release_close.set()

                    sibling = asyncio.create_task(_sibling_probe())
                    await sibling
                    with contextlib.suppress(asyncio.CancelledError):
                        await worker

                try:
                    asyncio.run(_main())
                    # Capture all assertions BEFORE calling sb12.stop() a second time
                    # so a second stop() cannot mask any first-call leak.
                    res = (
                        captured_task is not None and captured_task.cancelled(),
                        captured_state is not None and not captured_state.started,
                        inline_calls,
                        cleanup_calls12,
                        stopping_during_inline,
                        start_rejected_during_inline,
                        smb_stopped12,
                        pm12.terminated and not pm12.is_running,
                        stack12.is_running,
                        sb12._stop_task,
                        sb12._stopping,
                        sb12._inline_cleanup_done,
                        len(sb12._stop_task_waiters),
                        len(sb12._stop_task_states),
                    )
                    # A subsequent stop() must succeed cleanly (no stale CancelledError).
                    asyncio.run(sb12.stop())
                    return res
                finally:
                    stack12.stop()

            for cancel_worker_too in (False, True):
                (
                    task_cancelled12,
                    remained_unstarted12,
                    inline_calls12,
                    cleanup_calls12,
                    stopping_during_inline12,
                    start_rejected12,
                    smb_done12,
                    qemu_done12,
                    still_running12,
                    stop_task12,
                    stopping12,
                    inline_evt12,
                    waiters_left12,
                    states_left12,
                ) = await asyncio.to_thread(_run_cancel_unstarted_stop_task, cancel_worker_too)
                assert task_cancelled12 is True
                assert remained_unstarted12 is True
                assert inline_calls12 == 1
                assert cleanup_calls12 == 1
                assert stopping_during_inline12 is True
                assert start_rejected12 is True
                assert smb_done12 is True
                assert qemu_done12 is True
                assert still_running12 is False
                assert stop_task12 is None
                assert stopping12 is False
                assert inline_evt12 is None
                assert waiters_left12 == 0
                assert states_left12 == 0

            # 12b. Chaining two pre-start-cancelled stop() tasks into a third active
            #      stop() must keep single-owner teardown: _cleanup() / agent close
            #      runs strictly once (no concurrent inline + replacement overlap),
            #      start() stays rejected while teardown is suspended, and state is
            #      fully cleared on exit.
            def _run_chained_replacement_stop_tasks() -> tuple[
                int, int, bool, bool, bool, bool, bool, object, bool, object, int, int
            ]:
                stack12b = HostNetStack(
                    NetworkPolicy.deny_all(), tmp_path / "work12b", binary_path=binary
                )
                stack12b.start()
                cleanup_calls = 0
                close_calls = 0
                smb_stopped12b = False
                stopping_while_open = False
                start_rejected = False

                pm12b = _FakePM(running=True)
                sb12b = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
                sb12b._netstack = stack12b

                def _smb_stop12b() -> None:
                    nonlocal smb_stopped12b
                    smb_stopped12b = True

                sb12b._smb_server = MagicMock(stop=_smb_stop12b)
                sb12b._process_manager = pm12b  # type: ignore[assignment]
                sb12b._is_running = True

                orig_cleanup12b = sb12b._cleanup

                async def _counted_cleanup12b() -> None:
                    nonlocal cleanup_calls
                    cleanup_calls += 1
                    await orig_cleanup12b()

                sb12b._cleanup = _counted_cleanup12b  # type: ignore[method-assign]

                async def _main() -> None:
                    nonlocal close_calls, stopping_while_open, start_rejected
                    close_entered = asyncio.Event()
                    release_close = asyncio.Event()

                    async def _slow_close() -> None:
                        nonlocal close_calls
                        close_calls += 1
                        close_entered.set()
                        await release_close.wait()

                    sb12b._agent_client = MagicMock(close=_slow_close)
                    sb12b._start_impl = AsyncMock(  # type: ignore[method-assign]
                        side_effect=AssertionError("start() bypassed stopping guard")
                    )

                    w1 = asyncio.create_task(sb12b.stop())
                    await asyncio.sleep(0)
                    t1 = sb12b._stop_task
                    assert t1 is not None and not sb12b._stop_task_states[t1].started
                    t1.cancel()
                    await asyncio.sleep(0)

                    w2 = asyncio.create_task(sb12b.stop())
                    await asyncio.sleep(0)
                    t2 = sb12b._stop_task
                    assert (
                        t2 is not None and t2 is not t1 and not sb12b._stop_task_states[t2].started
                    )
                    t2.cancel()
                    await asyncio.sleep(0)

                    w3 = asyncio.create_task(sb12b.stop())
                    try:
                        await asyncio.wait_for(close_entered.wait(), timeout=2.0)
                        await asyncio.sleep(0)
                        assert sb12b._stop_task is not None and sb12b._stop_task is not t2
                        assert sb12b._inline_cleanup_done is None
                        stopping_while_open = sb12b._stopping
                        try:
                            await sb12b.start()
                        except RuntimeError:
                            start_rejected = True
                    finally:
                        release_close.set()

                    for w in (w1, w2, w3):
                        with contextlib.suppress(asyncio.CancelledError):
                            await w

                try:
                    asyncio.run(_main())
                    return (
                        cleanup_calls,
                        close_calls,
                        stopping_while_open,
                        start_rejected,
                        smb_stopped12b,
                        pm12b.terminated and not pm12b.is_running,
                        stack12b.is_running,
                        sb12b._stop_task,
                        sb12b._stopping,
                        sb12b._inline_cleanup_done,
                        len(sb12b._stop_task_waiters),
                        len(sb12b._stop_task_states),
                    )
                finally:
                    stack12b.stop()

            (
                cleanup_calls12b,
                close_calls12b,
                stopping_open12b,
                start_rej12b,
                smb_done12b,
                qemu_done12b,
                still_running12b,
                stop_task12b,
                stopping12b,
                inline_evt12b,
                waiters12b,
                states12b,
            ) = await asyncio.to_thread(_run_chained_replacement_stop_tasks)
            assert cleanup_calls12b == 1
            assert close_calls12b == 1
            assert stopping_open12b is True
            assert start_rej12b is True
            assert smb_done12b is True
            assert qemu_done12b is True
            assert still_running12b is False
            assert stop_task12b is None
            assert stopping12b is False
            assert inline_evt12b is None
            assert waiters12b == 0
            assert states12b == 0

            # 12c. Crash-recovery start() + stop() cancelled before _start_impl()
            #      takes its first step: if stop() cancels boot_task and is then
            #      cancelled itself at await asyncio.wait({boot_task}), start() must
            #      finish tearing down pre-existing host resources (real SMB listener
            #      + live sidecar) BEFORE raising RuntimeError("Sandbox was stopped..."),
            #      even when the caller carries a pre-existing nonzero cancelling() count.
            def _run_crash_recovery_prestart_stop_cancelled(
                *, stale_cancelling_count: bool = False
            ) -> tuple[bool, bool, bool, int, bool, bool, object, object, object, bool, bool]:
                tag = "stale" if stale_cancelling_count else "clean"
                stack12c = HostNetStack(
                    NetworkPolicy.deny_all(), tmp_path / f"work12c_{tag}", binary_path=binary
                )
                stack12c.start()
                smb12c = QuicksandSMBTCPServer()
                smb12c.start()
                smb_port12c = smb12c.port
                sb12c = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
                sb12c._process_manager = _FakePM(running=False)  # type: ignore[assignment]
                sb12c._smb_server = smb12c
                sb12c._netstack = stack12c
                orig_cleanup12c = sb12c._cleanup
                cleanup_calls12c = 0
                starter_pending_during_cleanup = False
                start_err_matched = False
                stopper_cancelled = False
                smb_still_accepting = True
                stack_still_running = True
                snap_boot_task: object = object()
                snap_stop_task: object = object()
                snap_inline_evt: object = object()
                snap_starting = True
                snap_stopping = True

                async def _main() -> None:
                    nonlocal cleanup_calls12c, starter_pending_during_cleanup
                    nonlocal start_err_matched, stopper_cancelled
                    nonlocal smb_still_accepting, stack_still_running
                    nonlocal snap_boot_task, snap_stop_task, snap_inline_evt
                    nonlocal snap_starting, snap_stopping
                    cleanup_entered = asyncio.Event()
                    cleanup_release = asyncio.Event()

                    async def _gated_cleanup() -> None:
                        nonlocal cleanup_calls12c
                        cleanup_calls12c += 1
                        cleanup_entered.set()
                        await cleanup_release.wait()
                        await orig_cleanup12c()

                    sb12c._cleanup = _gated_cleanup  # type: ignore[method-assign]

                    async def _run_start() -> None:
                        if stale_cancelling_count:
                            cur = asyncio.current_task()
                            assert cur is not None
                            cur.cancel()
                            with contextlib.suppress(asyncio.CancelledError):
                                await asyncio.sleep(0)
                            assert cur.cancelling() > 0
                        await sb12c.start()

                    starter = asyncio.create_task(_run_start())
                    if stale_cancelling_count:
                        # Advance _run_start() so its absorbed cancellation wakes up
                        # right before stopper runs on the next tick.
                        await asyncio.sleep(0)
                    stopper = asyncio.create_task(sb12c.stop())
                    # Yield once: starter creates boot_task and suspends on wait(),
                    # stopper cancels boot_task before _start_impl() enters step 1
                    # and suspends on await asyncio.wait({boot_task}).
                    await asyncio.sleep(0)
                    stopper.cancel()
                    try:
                        await stopper
                    except asyncio.CancelledError:
                        stopper_cancelled = True

                    # Cleanup must be running now and starter MUST remain pending
                    # until cleanup completes (proving start() joins teardown).
                    await asyncio.wait_for(cleanup_entered.wait(), timeout=2.0)
                    await asyncio.sleep(0)
                    starter_pending_during_cleanup = not starter.done()
                    cleanup_release.set()

                    try:
                        await starter
                    except RuntimeError as exc:
                        start_err_matched = "Sandbox was stopped during start()" in str(exc)

                    # Assert resource teardown and state BEFORE asyncio.run() exits.
                    try:
                        with socket.create_connection(("127.0.0.1", smb_port12c), timeout=0.5):
                            smb_still_accepting = True
                    except OSError:
                        smb_still_accepting = False
                    stack_still_running = stack12c.is_running
                    snap_boot_task = sb12c._boot_task
                    snap_stop_task = sb12c._stop_task
                    snap_inline_evt = sb12c._inline_cleanup_done
                    snap_starting = sb12c._starting
                    snap_stopping = sb12c._stopping

                try:
                    asyncio.run(_main())
                    return (
                        stopper_cancelled,
                        starter_pending_during_cleanup,
                        start_err_matched,
                        cleanup_calls12c,
                        smb_still_accepting,
                        stack_still_running,
                        snap_boot_task,
                        snap_stop_task,
                        snap_inline_evt,
                        snap_starting,
                        snap_stopping,
                    )
                finally:
                    with contextlib.suppress(Exception):
                        smb12c.stop()
                    stack12c.stop()

            for stale_count in (False, True):
                (
                    stopper_can12c,
                    starter_waited12c,
                    start_err12c,
                    cleanup_calls12c,
                    smb_open12c,
                    stack_up12c,
                    boot_task12c,
                    stop_task12c,
                    inline_evt12c,
                    starting12c,
                    stopping12c,
                ) = await asyncio.to_thread(
                    _run_crash_recovery_prestart_stop_cancelled,
                    stale_cancelling_count=stale_count,
                )
                assert stopper_can12c is True
                assert starter_waited12c is True
                assert start_err12c is True
                assert cleanup_calls12c == 1
                assert smb_open12c is False
                assert stack_up12c is False
                assert boot_task12c is None
                assert stop_task12c is None
                assert inline_evt12c is None
                assert starting12c is False
                assert stopping12c is False

            # 12d. Post-boot stop() accepted after boot_task finishes but before
            #      start() resumes: if stop() sets stop_requested and is then
            #      cancelled (e.g. asyncio.timeout(0)) at await asyncio.wait({boot_task}),
            #      start() must NOT take the success fast path; it must tear down
            #      the booted resources before raising RuntimeError.
            def _run_post_boot_stop_timeout() -> tuple[
                bool, bool, int, bool, bool, object, object, bool, bool
            ]:
                smb12d = QuicksandSMBTCPServer()
                smb12d.start()
                smb_port12d = smb12d.port
                sb12d = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
                sb12d._process_manager = _FakePM(running=False)  # type: ignore[assignment]
                orig_cleanup12d = sb12d._cleanup
                cleanup_calls12d = 0
                watchdog_timed_out = False
                start_err_matched = False
                smb_still_accepting = True
                snap_running = True
                snap_boot: object = object()
                snap_stop: object = object()
                snap_starting = True
                snap_stopping = True

                async def _main() -> None:
                    nonlocal cleanup_calls12d, watchdog_timed_out, start_err_matched
                    nonlocal smb_still_accepting, snap_running, snap_boot, snap_stop
                    nonlocal snap_starting, snap_stopping
                    boot_finishing = asyncio.Event()

                    async def _fake_start_impl() -> None:
                        sb12d._smb_server = smb12d
                        sb12d._is_running = True
                        # Wake watchdog right before boot_task resolves so watchdog
                        # runs sb12d.stop() before start() resumes from asyncio.wait.
                        boot_finishing.set()

                    async def _counting_cleanup() -> None:
                        nonlocal cleanup_calls12d
                        cleanup_calls12d += 1
                        await orig_cleanup12d()

                    sb12d._start_impl = _fake_start_impl  # type: ignore[method-assign]
                    sb12d._cleanup = _counting_cleanup  # type: ignore[method-assign]

                    async def _watchdog() -> None:
                        nonlocal watchdog_timed_out
                        await boot_finishing.wait()
                        try:
                            async with asyncio.timeout(0):
                                await sb12d.stop()
                        except TimeoutError:
                            watchdog_timed_out = True

                    wd = asyncio.create_task(_watchdog())
                    await asyncio.sleep(0)
                    starter = asyncio.create_task(sb12d.start())
                    try:
                        await starter
                    except RuntimeError as exc:
                        start_err_matched = "Sandbox was stopped during start()" in str(exc)
                    await wd

                    try:
                        with socket.create_connection(("127.0.0.1", smb_port12d), timeout=0.5):
                            smb_still_accepting = True
                    except OSError:
                        smb_still_accepting = False
                    snap_running = sb12d._is_running
                    snap_boot = sb12d._boot_task
                    snap_stop = sb12d._stop_task
                    snap_starting = sb12d._starting
                    snap_stopping = sb12d._stopping

                try:
                    asyncio.run(_main())
                    return (
                        watchdog_timed_out,
                        start_err_matched,
                        cleanup_calls12d,
                        smb_still_accepting,
                        snap_running,
                        snap_boot,
                        snap_stop,
                        snap_starting,
                        snap_stopping,
                    )
                finally:
                    with contextlib.suppress(Exception):
                        smb12d.stop()

            (
                wd_timeout12d,
                start_err12d,
                cleanup_calls12d,
                smb_open12d,
                running12d,
                boot12d,
                stop12d,
                starting12d,
                stopping12d,
            ) = await asyncio.to_thread(_run_post_boot_stop_timeout)
            assert wd_timeout12d is True
            assert start_err12d is True
            assert cleanup_calls12d == 1
            assert smb_open12d is False
            assert running12d is False
            assert boot12d is None
            assert stop12d is None
            assert starting12d is False
            assert stopping12d is False

            # 12e. Teardown-join cancellation fidelity:
            #      (a) Cancelling only the pre-start _stop_task worker (leaving
            #          starter uncancelled) must finish inline cleanup and raise
            #          RuntimeError("Sandbox was stopped during start()"), NOT
            #          CancelledError.
            #      (b) Cancelling starter itself during the teardown join with a
            #          custom message (e.g. AnyIO cancel-scope sentinel) must join
            #          cleanup to completion and preserve exc.args verbatim.
            def _run_teardown_join_cancel_fidelity(
                *, mode: str
            ) -> tuple[bool, tuple[object, ...], int, bool, object, object, bool, bool]:
                smb12e = QuicksandSMBTCPServer()
                smb12e.start()
                smb_port12e = smb12e.port
                sb12e = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
                sb12e._process_manager = _FakePM(running=False)  # type: ignore[assignment]
                sb12e._smb_server = smb12e
                orig_cleanup12e = sb12e._cleanup
                orig_start_stop12e = sb12e._start_stop_task
                cleanup_calls12e = 0
                start_err_matched = False
                cancel_args: tuple[object, ...] = ()
                smb_still_accepting = True
                snap_stop: object = object()
                snap_inline: object = object()
                snap_starting = True
                snap_stopping = True

                async def _main() -> None:
                    nonlocal cleanup_calls12e, start_err_matched, cancel_args
                    nonlocal smb_still_accepting, snap_stop, snap_inline
                    nonlocal snap_starting, snap_stopping
                    cleanup_entered = asyncio.Event()
                    cleanup_release = asyncio.Event()

                    async def _gated_cleanup() -> None:
                        nonlocal cleanup_calls12e
                        cleanup_calls12e += 1
                        cleanup_entered.set()
                        await cleanup_release.wait()
                        await orig_cleanup12e()

                    sb12e._cleanup = _gated_cleanup  # type: ignore[method-assign]
                    if mode == "worker_only_cancel":
                        cancelled_once = False

                        def _cancel_worker_prestart(*, auto_save: bool) -> asyncio.Task[None]:
                            nonlocal cancelled_once
                            task = orig_start_stop12e(auto_save=auto_save)
                            if not cancelled_once:
                                cancelled_once = True
                                task.cancel()
                            return task

                        sb12e._start_stop_task = _cancel_worker_prestart  # type: ignore[method-assign]

                    starter = asyncio.create_task(sb12e.start())
                    stopper = asyncio.create_task(sb12e.stop())
                    await asyncio.sleep(0)
                    stopper.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await stopper

                    await asyncio.wait_for(cleanup_entered.wait(), timeout=2.0)
                    if mode == "caller_cancel_preserves_args":
                        starter.cancel("cancel-scope-sentinel")
                        await asyncio.sleep(0)
                    cleanup_release.set()

                    try:
                        await starter
                    except RuntimeError as exc:
                        start_err_matched = "Sandbox was stopped during start()" in str(exc)
                    except asyncio.CancelledError as exc:
                        cancel_args = exc.args

                    try:
                        with socket.create_connection(("127.0.0.1", smb_port12e), timeout=0.5):
                            smb_still_accepting = True
                    except OSError:
                        smb_still_accepting = False
                    snap_stop = sb12e._stop_task
                    snap_inline = sb12e._inline_cleanup_done
                    snap_starting = sb12e._starting
                    snap_stopping = sb12e._stopping

                try:
                    asyncio.run(_main())
                    return (
                        start_err_matched,
                        cancel_args,
                        cleanup_calls12e,
                        smb_still_accepting,
                        snap_stop,
                        snap_inline,
                        snap_starting,
                        snap_stopping,
                    )
                finally:
                    with contextlib.suppress(Exception):
                        smb12e.stop()

            (
                err12e_a,
                args12e_a,
                calls12e_a,
                smb12e_a,
                stop12e_a,
                inline12e_a,
                starting12e_a,
                stopping12e_a,
            ) = await asyncio.to_thread(
                _run_teardown_join_cancel_fidelity, mode="worker_only_cancel"
            )
            assert err12e_a is True
            assert args12e_a == ()
            assert calls12e_a == 1
            assert smb12e_a is False
            assert stop12e_a is None
            assert inline12e_a is None
            assert starting12e_a is False
            assert stopping12e_a is False

            (
                err12e_b,
                args12e_b,
                calls12e_b,
                smb12e_b,
                stop12e_b,
                inline12e_b,
                starting12e_b,
                stopping12e_b,
            ) = await asyncio.to_thread(
                _run_teardown_join_cancel_fidelity, mode="caller_cancel_preserves_args"
            )
            assert err12e_b is False
            assert args12e_b == ("cancel-scope-sentinel",)
            assert calls12e_b == 1
            assert smb12e_b is False
            assert stop12e_b is None
            assert inline12e_b is None
            assert starting12e_b is False
            assert stopping12e_b is False

            # 12f. Pre-start worker-only cancellation on a named save= sandbox
            #      must preserve auto-save (self.save() called once) before _cleanup().
            def _run_prestart_cancel_preserves_auto_save() -> tuple[list[tuple[str, Any]], int]:
                sb12f = Sandbox(
                    image="alpine",
                    network=NetworkPolicy.deny_all(),
                    save="my-env",
                    workspace=tmp_path / "ws12f",
                )
                sb12f._process_manager = _FakePM(running=True)  # type: ignore[assignment]
                sb12f._is_running = True
                save_calls: list[tuple[str, Any]] = []
                cleanup_calls = 0
                orig_cleanup12f = sb12f._cleanup
                orig_start_stop12f = sb12f._start_stop_task

                async def _fake_save(name: str, *, workspace: Any = None, **_kw: Any) -> Any:
                    save_calls.append((name, workspace))

                async def _counting_cleanup() -> None:
                    nonlocal cleanup_calls
                    cleanup_calls += 1
                    await orig_cleanup12f()

                cancelled_once = False

                def _cancel_worker_prestart(*, auto_save: bool) -> asyncio.Task[None]:
                    nonlocal cancelled_once
                    task = orig_start_stop12f(auto_save=auto_save)
                    if not cancelled_once:
                        cancelled_once = True
                        task.cancel()
                    return task

                sb12f.save = _fake_save  # type: ignore[method-assign]
                sb12f._cleanup = _counting_cleanup  # type: ignore[method-assign]
                sb12f._start_stop_task = _cancel_worker_prestart  # type: ignore[method-assign]
                asyncio.run(sb12f.stop())
                return save_calls, cleanup_calls

            save_calls12f, cleanup_calls12f = await asyncio.to_thread(
                _run_prestart_cancel_preserves_auto_save
            )
            assert save_calls12f == [("my-env", tmp_path / "ws12f")]
            assert cleanup_calls12f == 1

            # 12g. Cross-loop stop() joining an active _stop_task from a different
            #      event loop wakes cleanly when the owning loop finishes teardown.
            def _run_cross_loop_stop_join() -> tuple[bool, int, bool]:
                sb12g = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
                sb12g._process_manager = _FakePM(running=False)  # type: ignore[assignment]
                sb12g._is_running = True
                orig_cleanup12g = sb12g._cleanup
                cleanup_calls = 0
                cleanup_entered = threading.Event()
                release_cleanup = threading.Event()
                foreign_joined = threading.Event()
                foreign_err: list[BaseException] = []

                async def _gated_cleanup() -> None:
                    nonlocal cleanup_calls
                    cleanup_calls += 1
                    cleanup_entered.set()
                    await asyncio.to_thread(release_cleanup.wait, 5.0)
                    await orig_cleanup12g()

                sb12g._cleanup = _gated_cleanup  # type: ignore[method-assign]

                def _foreign_stopper() -> None:
                    try:
                        assert cleanup_entered.wait(timeout=5.0)
                        asyncio.run(asyncio.wait_for(sb12g.stop(), timeout=5.0))
                        foreign_joined.set()
                    except BaseException as exc:
                        foreign_err.append(exc)

                t_foreign = threading.Thread(target=_foreign_stopper, daemon=True)
                t_foreign.start()

                async def _main() -> None:
                    stopper = asyncio.create_task(sb12g.stop())
                    await asyncio.to_thread(cleanup_entered.wait, 5.0)
                    await asyncio.sleep(0.05)
                    release_cleanup.set()
                    await stopper

                try:
                    asyncio.run(_main())
                    t_foreign.join(timeout=5.0)
                    assert foreign_err == []
                    return foreign_joined.is_set(), cleanup_calls, sb12g._stopping
                finally:
                    release_cleanup.set()
                    t_foreign.join(timeout=5.0)

            joined12g, calls12g, stopping12g = await asyncio.to_thread(_run_cross_loop_stop_join)
            assert joined12g is True
            assert calls12g == 1
            assert stopping12g is False

            # 12h. Expired anyio.fail_after() during slow teardown does NOT busy-loop
            #      and still completes cleanup before raising TimeoutError.
            def _run_anyio_fail_after_no_spin() -> tuple[bool, int, int, bool]:
                import anyio

                sb12h = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
                sb12h._process_manager = _FakePM(running=False)  # type: ignore[assignment]
                sb12h._is_running = True
                orig_cleanup12h = sb12h._cleanup
                wait_calls = 0
                orig_wait = asyncio.wait

                async def _counting_wait(*args: Any, **kwargs: Any) -> Any:
                    nonlocal wait_calls
                    wait_calls += 1
                    return await orig_wait(*args, **kwargs)

                async def _slow_cleanup() -> None:
                    await asyncio.sleep(0.15)
                    await orig_cleanup12h()

                sb12h._cleanup = _slow_cleanup  # type: ignore[method-assign]
                timed_out = False

                async def _main() -> None:
                    nonlocal timed_out
                    with patch.object(asyncio, "wait", side_effect=_counting_wait):
                        try:
                            with anyio.fail_after(0.02):
                                await sb12h.stop()
                        except TimeoutError:
                            timed_out = True

                asyncio.run(_main())
                return timed_out, wait_calls, int(sb12h._is_running), sb12h._stopping

            timed_out12h, wait_calls12h, running12h, stopping12h = await asyncio.to_thread(
                _run_anyio_fail_after_no_spin
            )
            assert timed_out12h is True
            assert wait_calls12h <= 5, f"AnyIO teardown spun ({wait_calls12h} wait calls)"
            assert running12h == 0
            assert stopping12h is False

            # 12i. SMB stop raising OSError while an anyio.fail_after() scope expires
            #      must emit ResourceWarning AND still raise TimeoutError (not swallow it).
            def _run_smb_error_preserves_anyio_timeout() -> tuple[bool, list[str]]:
                import anyio

                sb12i = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
                sb12i._process_manager = _FakePM(running=False)  # type: ignore[assignment]

                def _failing_slow_smb_stop() -> None:
                    time.sleep(0.08)
                    raise OSError("ENOSPC during SMB stop")

                sb12i._smb_server = MagicMock(stop=_failing_slow_smb_stop)
                timed_out = False

                async def _main() -> None:
                    nonlocal timed_out
                    try:
                        with anyio.fail_after(0.02):
                            await sb12i._cleanup()
                    except TimeoutError:
                        timed_out = True

                with warnings.catch_warnings(record=True) as caught_warnings:
                    warnings.simplefilter("always", ResourceWarning)
                    asyncio.run(_main())
                warn_msgs = [str(w.message) for w in caught_warnings]
                return timed_out, warn_msgs

            timed_out12i, warns12i = await asyncio.to_thread(_run_smb_error_preserves_anyio_timeout)
            assert timed_out12i is True
            assert any("ENOSPC during SMB stop" in m for m in warns12i)

            # 12j. HostNetStack.astop(): an earlier external cancellation during
            #      _acancel_rollback_task() must NOT be replaced by a later
            #      anyio.move_on_after() expiring during self.stop(), and sidecar
            #      still stops cleanly.
            def _run_astop_cancel_precedence() -> tuple[bool, tuple[object, ...], bool]:
                import anyio

                stack12j = HostNetStack(
                    NetworkPolicy.deny_all(), tmp_path / "work12j", binary_path=binary
                )
                stack12j.start()
                orig_stop12j = stack12j.stop
                rollback_entered = asyncio.Event()
                got_cancelled = False
                cancel_args: tuple[object, ...] = ()

                async def _blocking_rollback() -> None:
                    rollback_entered.set()
                    await asyncio.Event().wait()

                def _slow_stop() -> None:
                    time.sleep(0.08)
                    orig_stop12j()

                stack12j._acancel_rollback_task = _blocking_rollback  # type: ignore[method-assign]
                stack12j.stop = _slow_stop  # type: ignore[method-assign]

                async def _main() -> None:
                    nonlocal got_cancelled, cancel_args

                    async def _runner() -> None:
                        with anyio.move_on_after(0.04):
                            await stack12j.astop()

                    task = asyncio.create_task(_runner())
                    await asyncio.wait_for(rollback_entered.wait(), timeout=2.0)
                    task.cancel("external-cancel-first")
                    try:
                        await task
                    except asyncio.CancelledError as exc:
                        got_cancelled = True
                        cancel_args = exc.args

                try:
                    asyncio.run(_main())
                    return got_cancelled, cancel_args, stack12j.is_running
                finally:
                    orig_stop12j()

            cancelled12j, args12j, running12j = await asyncio.to_thread(
                _run_astop_cancel_precedence
            )
            assert cancelled12j is True
            assert args12j == ("external-cancel-first",)
            assert running12j is False

            # 12k. VirtioSerialAgentClient.close() propagates caller CancelledError
            #      while still closing the underlying transport.
            def _run_virtio_close_propagates_cancel() -> tuple[bool, tuple[object, ...], bool]:
                from quicksand_core.host.virtio_serial_agent_client import VirtioSerialAgentClient

                client = VirtioSerialAgentClient(socket_path=tmp_path / "dummy.sock", token="tok")
                transport_closed = False

                def _mark_closed() -> None:
                    nonlocal transport_closed
                    transport_closed = True

                client._close_transport = _mark_closed  # type: ignore[method-assign]
                reader_cancel_caught = asyncio.Event()
                release_reader = asyncio.Event()
                got_cancelled = False
                cancel_args: tuple[object, ...] = ()

                async def _main() -> None:
                    nonlocal got_cancelled, cancel_args

                    async def _stubborn_reader() -> None:
                        try:
                            await asyncio.Event().wait()
                        except asyncio.CancelledError:
                            reader_cancel_caught.set()
                            await release_reader.wait()

                    client._reader_task = asyncio.create_task(_stubborn_reader())
                    await asyncio.sleep(0)
                    closer = asyncio.create_task(client.close())
                    await asyncio.wait_for(reader_cancel_caught.wait(), timeout=2.0)
                    closer.cancel("caller-cancel-close")
                    try:
                        await closer
                    except asyncio.CancelledError as exc:
                        got_cancelled = True
                        cancel_args = exc.args
                    finally:
                        release_reader.set()
                        await asyncio.sleep(0)

                asyncio.run(_main())
                return got_cancelled, cancel_args, transport_closed

            cancelled12k, args12k, closed12k = await asyncio.to_thread(
                _run_virtio_close_propagates_cancel
            )
            assert cancelled12k is True
            assert args12k == ("caller-cancel-close",)
            assert closed12k is True

            # 12l. _ScopedMutation must revert rules and port forwards completely
            #      under AnyIO cancel scopes (move_on_after/fail_after) in both
            #      __aenter__ and __aexit__, and under repeated asyncio cancellation.
            import anyio

            stack12l = HostNetStack(
                NetworkPolicy.deny_all(), tmp_path / "work12l", binary_path=binary
            )
            stack12l.start()
            try:
                assert stack12l._client is not None
                client12l = NetStackClient(
                    stack12l._client.base_url.removeprefix("http://"), stack12l._token
                )
                real_put12l = stack12l._client.put_state
                sb12l = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
                sb12l._process_manager = _FakePM(running=True)  # type: ignore[assignment]
                sb12l._netstack = stack12l
                sb12l._is_running = True

                with anyio.CancelScope() as scope_egress:
                    async with sb12l.network.egress.allow("temp-anyio.example", ports=443):
                        scope_egress.deadline = anyio.current_time() + 0.02
                        await anyio.sleep(1.0)
                assert (
                    Egress.allow("temp-anyio.example", ports=443) not in sb12l.network.policy.egress
                )
                assert (
                    Egress.allow("temp-anyio.example", ports=443)
                    not in (await client12l.get_state()).policy.egress
                )

                captured_fwd_port: int | None = None
                with anyio.CancelScope() as scope_fwd:
                    async with sb12l.port_forwards.add(
                        Forward(Host(0), Guest(8399), id="f-anyio-temp")
                    ) as b_anyio:
                        captured_fwd_port = b_anyio.host_port
                        scope_fwd.deadline = anyio.current_time() + 0.02
                        await anyio.sleep(1.0)
                assert captured_fwd_port is not None
                with (
                    pytest.raises(OSError),
                    socket.create_connection(("127.0.0.1", captured_fwd_port), timeout=0.5),
                ):
                    pass
                assert all(f.id != "f-anyio-temp" for f in (await client12l.get_state()).forwards)

                # __aenter__ cancelled by AnyIO while apply PUT is in flight must finish
                # rollback before raising so the rule does not leak on the sidecar.
                async def _slow_enter_put(policy, *, generation, forwards=None, mutation_id=None):
                    await asyncio.sleep(0.3)
                    return await real_put12l(
                        policy, generation=generation, forwards=forwards, mutation_id=mutation_id
                    )

                monkeypatch.setattr(stack12l._client, "put_state", _slow_enter_put)
                try:
                    with anyio.move_on_after(0.05):
                        async with sb12l.network.egress.allow(
                            "temp-enter-anyio.example", ports=443
                        ):
                            pass
                finally:
                    monkeypatch.setattr(stack12l._client, "put_state", real_put12l)
                assert (
                    Egress.allow("temp-enter-anyio.example", ports=443)
                    not in (await client12l.get_state()).policy.egress
                )

                # Repeated plain-asyncio cancellation during __aexit__ must still finish
                # revert before raising the original CancelledError.
                revert_started = asyncio.Event()
                release_revert = asyncio.Event()

                async def _gated_exit_put(policy, *, generation, forwards=None, mutation_id=None):
                    if Egress.allow("temp-repeat-cancel.example", ports=443) not in policy.egress:
                        revert_started.set()
                        await release_revert.wait()
                    return await real_put12l(
                        policy, generation=generation, forwards=forwards, mutation_id=mutation_id
                    )

                monkeypatch.setattr(stack12l._client, "put_state", _gated_exit_put)
                try:

                    async def _repeat_cancel_scope() -> None:
                        async with sb12l.network.egress.allow(
                            "temp-repeat-cancel.example", ports=443
                        ):
                            pass

                    rc_task = asyncio.create_task(_repeat_cancel_scope())
                    await asyncio.wait_for(revert_started.wait(), timeout=2.0)
                    rc_task.cancel("first-cancel")
                    await asyncio.sleep(0)
                    rc_task.cancel("second-cancel")
                    await asyncio.sleep(0)
                    assert not rc_task.done()
                    release_revert.set()
                    with pytest.raises(asyncio.CancelledError) as rc_exc:
                        await rc_task
                    assert rc_exc.value.args == ("first-cancel",)
                finally:
                    release_revert.set()
                    monkeypatch.setattr(stack12l._client, "put_state", real_put12l)
                assert (
                    Egress.allow("temp-repeat-cancel.example", ports=443)
                    not in (await client12l.get_state()).policy.egress
                )
            finally:
                await stack12l.astop()

            # 12m. Cross-loop barrier stop(), closed-loop finished virtio reader,
            #      inline auto-save cancel precedence, promoted ResourceWarning,
            #      shutdown_default_executor fallback, and HostNetStack stop error
            #      reporting under cancellation.
            def _run_barrier_cross_loop_stops() -> tuple[int, int, int]:
                sb_b = Sandbox(
                    image="alpine",
                    network=NetworkPolicy.deny_all(),
                    save="barrier-env",
                    workspace=tmp_path / "ws_barrier",
                )
                term_calls = 0
                save_calls = 0
                close_calls = 0

                class _CountingPM(_FakePM):
                    def terminate(self) -> list[tuple[str, Exception]]:
                        nonlocal term_calls
                        term_calls += 1
                        return super().terminate()

                sb_b._process_manager = _CountingPM(running=True)  # type: ignore[assignment]
                sb_b._is_running = True

                async def _slow_close() -> None:
                    nonlocal close_calls
                    close_calls += 1
                    await asyncio.sleep(0.03)

                async def _slow_save(name: str, *, workspace: Any = None, **_kw: Any) -> Any:
                    nonlocal save_calls
                    save_calls += 1
                    await asyncio.sleep(0.03)

                sb_b._agent_client = MagicMock(close=_slow_close)
                sb_b.save = _slow_save  # type: ignore[method-assign]
                barrier = threading.Barrier(2)
                errs: list[BaseException] = []

                def _worker() -> None:
                    try:
                        barrier.wait(timeout=5.0)
                        asyncio.run(sb_b.stop(), debug=True)
                    except BaseException as exc:
                        errs.append(exc)

                t1 = threading.Thread(target=_worker, daemon=True)
                t2 = threading.Thread(target=_worker, daemon=True)
                t1.start()
                t2.start()
                t1.join(timeout=5.0)
                t2.join(timeout=5.0)
                assert errs == []
                return save_calls, close_calls, term_calls

            for _ in range(4):
                sc_b, cc_b, tc_b = await asyncio.to_thread(_run_barrier_cross_loop_stops)
                assert (sc_b, cc_b, tc_b) == (1, 1, 1)

            # Finished virtio reader on a closed foreign loop must not hang or raise.
            def _run_virtio_finished_closed_loop() -> bool:
                from quicksand_core.host.virtio_serial_agent_client import VirtioSerialAgentClient

                loop_a = asyncio.new_event_loop()

                async def _eof_reader() -> None:
                    return None

                reader_task = loop_a.create_task(_eof_reader())
                loop_a.run_until_complete(reader_task)
                loop_a.close()

                client = VirtioSerialAgentClient(socket_path=tmp_path / "eof.sock", token="tok")
                closed = False

                def _mark() -> None:
                    nonlocal closed
                    closed = True

                client._close_transport = _mark  # type: ignore[method-assign]
                client._reader_task = reader_task
                asyncio.run(asyncio.wait_for(client.close(), timeout=1.0))
                return closed

            assert await asyncio.to_thread(_run_virtio_finished_closed_loop) is True

            # Inline auto-save cancelled externally + later anyio.move_on_after()
            # expiring during slow SMB stop must preserve external cancel & terminate VM.
            def _run_inline_autosave_cancel_precedence() -> tuple[bool, tuple[object, ...], bool]:
                sb_s = Sandbox(
                    image="alpine",
                    network=NetworkPolicy.deny_all(),
                    save="prec-env",
                    workspace=tmp_path / "ws_prec",
                )
                pm_s = _FakePM(running=True)
                sb_s._process_manager = pm_s  # type: ignore[assignment]
                sb_s._is_running = True
                sb_s._smb_server = MagicMock(stop=lambda: time.sleep(0.08))
                orig_start_stop = sb_s._start_stop_task
                save_entered = asyncio.Event()
                got_cancel = False
                cancel_args: tuple[object, ...] = ()

                async def _blocking_save(name: str, *, workspace: Any = None, **_kw: Any) -> Any:
                    save_entered.set()
                    await asyncio.Event().wait()

                cancelled_once = False

                def _cancel_worker(*, auto_save: bool) -> asyncio.Task[None]:
                    nonlocal cancelled_once
                    t = orig_start_stop(auto_save=auto_save)
                    if not cancelled_once:
                        cancelled_once = True
                        t.cancel()
                    return t

                sb_s.save = _blocking_save  # type: ignore[method-assign]
                sb_s._start_stop_task = _cancel_worker  # type: ignore[method-assign]

                async def _main() -> None:
                    nonlocal got_cancel, cancel_args

                    async def _runner() -> None:
                        with anyio.move_on_after(0.04):
                            await sb_s.stop()

                    task = asyncio.create_task(_runner())
                    await asyncio.wait_for(save_entered.wait(), timeout=2.0)
                    task.cancel("external-first")
                    try:
                        await task
                    except asyncio.CancelledError as exc:
                        got_cancel = True
                        cancel_args = exc.args

                asyncio.run(_main())
                return got_cancel, cancel_args, pm_s.terminated

            got_c_s, args_s, term_s = await asyncio.to_thread(
                _run_inline_autosave_cancel_precedence
            )
            assert got_c_s is True
            assert args_s == ("external-first",)
            assert term_s is True

            # Promoted ResourceWarning during failing SMB stop + anyio.fail_after()
            # must still terminate VM and raise TimeoutError.
            def _run_promoted_warning_still_terminates() -> tuple[bool, bool]:
                sb_w = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
                pm_w = _FakePM(running=True)
                sb_w._process_manager = pm_w  # type: ignore[assignment]

                def _fail_smb() -> None:
                    time.sleep(0.08)
                    raise OSError("ENOSPC promoted")

                sb_w._smb_server = MagicMock(stop=_fail_smb)
                timed_out = False

                async def _main() -> None:
                    nonlocal timed_out
                    try:
                        with anyio.fail_after(0.02):
                            await sb_w._cleanup()
                    except TimeoutError:
                        timed_out = True

                with warnings.catch_warnings():
                    warnings.simplefilter("error", ResourceWarning)
                    asyncio.run(_main())
                return timed_out, pm_w.terminated

            to_w, term_w = await asyncio.to_thread(_run_promoted_warning_still_terminates)
            assert to_w is True
            assert term_w is True

            # Executor already shut down before sb.stop() still stops SMB, netstack,
            # and terminates VM without aborting cleanup.
            def _run_shutdown_executor_fallback() -> tuple[bool, bool, bool]:
                stack_e = HostNetStack(
                    NetworkPolicy.deny_all(), tmp_path / "work_exec_down", binary_path=binary
                )
                stack_e.start()
                smb_stopped_e = False
                pm_e = _FakePM(running=True)
                sb_e = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
                sb_e._process_manager = pm_e  # type: ignore[assignment]
                sb_e._netstack = stack_e

                def _mark_smb() -> None:
                    nonlocal smb_stopped_e
                    smb_stopped_e = True

                sb_e._smb_server = MagicMock(stop=_mark_smb)

                async def _main() -> None:
                    loop = asyncio.get_running_loop()
                    await loop.shutdown_default_executor()
                    await sb_e.stop()

                try:
                    asyncio.run(_main())
                    return smb_stopped_e, not stack_e.is_running, pm_e.terminated
                finally:
                    stack_e.stop()

            smb_e, stack_down_e, term_e = await asyncio.to_thread(_run_shutdown_executor_fallback)
            assert (smb_e, stack_down_e, term_e) == (True, True, True)

            # Real HostNetStack whose _process.stop() raises OSError under
            # anyio.fail_after() must still emit ResourceWarning and raise TimeoutError.
            def _run_netstack_stop_error_reported_on_cancel() -> tuple[bool, list[str]]:
                stack_n = HostNetStack(
                    NetworkPolicy.deny_all(), tmp_path / "work_ns_err", binary_path=binary
                )
                stack_n.start()
                orig_proc_stop = stack_n._process.stop

                def _failing_proc_stop() -> None:
                    time.sleep(0.08)
                    orig_proc_stop()
                    raise OSError("netstack-stop-boom")

                stack_n._process.stop = _failing_proc_stop  # type: ignore[method-assign]
                sb_n = Sandbox(image="alpine", network=NetworkPolicy.deny_all())
                sb_n._process_manager = _FakePM(running=False)  # type: ignore[assignment]
                sb_n._netstack = stack_n
                timed_out = False

                async def _main() -> None:
                    nonlocal timed_out
                    try:
                        with anyio.fail_after(0.02):
                            await sb_n._cleanup()
                    except TimeoutError:
                        timed_out = True

                try:
                    with warnings.catch_warnings(record=True) as caught_w:
                        warnings.simplefilter("always", ResourceWarning)
                        asyncio.run(_main())
                    return timed_out, [str(w.message) for w in caught_w]
                finally:
                    orig_proc_stop()

            to_n, warns_n = await asyncio.to_thread(_run_netstack_stop_error_reported_on_cancel)
            assert to_n is True
            assert any("netstack-stop-boom" in m for m in warns_n)

            # 12n. Eager task factory stop(), _ScopedMutation body-cancel precedence
            #      under AnyIO, cancelled executor future fallback in astop(),
            #      promoted ResourceWarning preserving inline auto-save cancel, and
            #      paused/running foreign-loop VirtioSerialAgentClient.close().
            def _run_eager_factory_stop() -> tuple[bool, bool, object]:
                sb_ef = Sandbox(image="alpine", network=False)
                sb_ef._process_manager = _FakePM(running=False)  # type: ignore[assignment]
                sb_ef._is_running = True

                async def _main() -> None:
                    asyncio.get_running_loop().set_task_factory(asyncio.eager_task_factory)
                    await sb_ef.stop()

                asyncio.run(_main())
                return sb_ef._is_running, sb_ef._stopping, sb_ef._stop_task

            assert await asyncio.to_thread(_run_eager_factory_stop) == (False, False, None)

            def _run_scoped_body_cancel_precedence() -> tuple[bool, tuple[object, ...], list[str]]:
                from quicksand_core.sandbox._network import _ScopedMutation

                reverted: list[str] = []
                got_cancel = False
                cancel_args: tuple[object, ...] = ()

                async def _apply(_scoped: bool) -> tuple[str, str]:
                    return "v", "h"

                async def _revert(h: str) -> None:
                    await asyncio.sleep(0.08)
                    reverted.append(h)

                async def _main() -> None:
                    nonlocal got_cancel, cancel_args
                    entered = asyncio.Event()

                    async def _runner() -> None:
                        with anyio.move_on_after(0.04):
                            async with _ScopedMutation(_apply, _revert):
                                entered.set()
                                await asyncio.Event().wait()

                    t = asyncio.create_task(_runner())
                    await asyncio.wait_for(entered.wait(), timeout=2.0)
                    t.cancel("external-first")
                    try:
                        await t
                    except asyncio.CancelledError as exc:
                        got_cancel = True
                        cancel_args = exc.args

                asyncio.run(_main())
                return got_cancel, cancel_args, reverted

            assert await asyncio.to_thread(_run_scoped_body_cancel_precedence) == (
                True,
                ("external-first",),
                ["h"],
            )

            def _run_cancelled_executor_future_stops_netstack() -> bool:
                import concurrent.futures

                stack_cf = HostNetStack(
                    NetworkPolicy.deny_all(), tmp_path / "work_cf", binary_path=binary
                )
                stack_cf.start()
                pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
                gate = threading.Event()
                pool.submit(gate.wait, 2.0)

                async def _main() -> None:
                    asyncio.get_running_loop().set_default_executor(pool)
                    stop_t = asyncio.create_task(stack_cf.astop())
                    await asyncio.sleep(0.01)
                    pool.shutdown(wait=False, cancel_futures=True)
                    gate.set()
                    await stop_t

                try:
                    asyncio.run(_main())
                    return not stack_cf.is_running
                finally:
                    gate.set()
                    pool.shutdown(wait=False)
                    stack_cf.stop()

            assert await asyncio.to_thread(_run_cancelled_executor_future_stops_netstack) is True

            def _run_promoted_warning_preserves_inline_autosave_cancel() -> tuple[
                bool, tuple[object, ...], bool
            ]:
                sb_pw = Sandbox(
                    image="alpine",
                    network=NetworkPolicy.deny_all(),
                    save="pw-env",
                    workspace=tmp_path / "ws_pw",
                )
                pm_pw = _FakePM(running=True)
                sb_pw._process_manager = pm_pw  # type: ignore[assignment]
                sb_pw._is_running = True

                def _boom_smb() -> None:
                    raise OSError("promoted-smb-boom")

                sb_pw._smb_server = MagicMock(stop=_boom_smb)
                orig_ss = sb_pw._start_stop_task
                save_entered = asyncio.Event()
                got_cancel = False
                cancel_args: tuple[object, ...] = ()

                async def _block_save(name: str, *, workspace: Any = None, **_kw: Any) -> Any:
                    save_entered.set()
                    await asyncio.Event().wait()

                cancelled_once = False

                def _cancel_w(*, auto_save: bool) -> asyncio.Task[None]:
                    nonlocal cancelled_once
                    t = orig_ss(auto_save=auto_save)
                    if not cancelled_once:
                        cancelled_once = True
                        t.cancel()
                    return t

                sb_pw.save = _block_save  # type: ignore[method-assign]
                sb_pw._start_stop_task = _cancel_w  # type: ignore[method-assign]

                async def _main() -> None:
                    nonlocal got_cancel, cancel_args
                    t = asyncio.create_task(sb_pw.stop())
                    await asyncio.wait_for(save_entered.wait(), timeout=2.0)
                    t.cancel("external-autosave")
                    try:
                        await t
                    except asyncio.CancelledError as exc:
                        got_cancel = True
                        cancel_args = exc.args

                with warnings.catch_warnings():
                    warnings.simplefilter("error", ResourceWarning)
                    asyncio.run(_main())
                return got_cancel, cancel_args, pm_pw.terminated

            assert await asyncio.to_thread(
                _run_promoted_warning_preserves_inline_autosave_cancel
            ) == (
                True,
                ("external-autosave",),
                True,
            )

            def _run_virtio_paused_and_running_foreign_loop() -> tuple[bool, bool]:
                from quicksand_core.host.virtio_serial_agent_client import VirtioSerialAgentClient

                # Paused foreign loop with pending reader must not block close().
                loop_p = asyncio.new_event_loop()
                pending_reader = loop_p.create_task(asyncio.Event().wait())
                loop_p.run_until_complete(asyncio.sleep(0))
                client_p = VirtioSerialAgentClient(socket_path=tmp_path / "p.sock", token="tok")
                client_p._reader_task = pending_reader
                asyncio.run(asyncio.wait_for(client_p.close(), timeout=1.0))
                with contextlib.suppress(asyncio.CancelledError):
                    loop_p.run_until_complete(pending_reader)
                loop_p.close()

                # Running foreign debug loop must close socket and deliver peer EOF.
                s1, s2 = socket.socketpair()
                loop_r = asyncio.new_event_loop()
                loop_r.set_debug(True)
                ready_r = threading.Event()
                release_r = threading.Event()
                client_r = VirtioSerialAgentClient(socket_path=tmp_path / "r.sock", token="tok")

                async def _setup_r() -> None:
                    r, w = await asyncio.open_connection(sock=s1)
                    client_r._reader, client_r._writer = r, w
                    client_r._reader_task = asyncio.create_task(asyncio.Event().wait())
                    ready_r.set()
                    await asyncio.to_thread(release_r.wait, 5.0)
                    with contextlib.suppress(Exception):
                        await w.wait_closed()

                def _thread_r() -> None:
                    asyncio.set_event_loop(loop_r)
                    loop_r.run_until_complete(_setup_r())

                th_r = threading.Thread(target=_thread_r, daemon=True)
                th_r.start()
                got_eof = False
                try:
                    assert ready_r.wait(timeout=5.0)
                    asyncio.run(asyncio.wait_for(client_r.close(), timeout=2.0))
                    s2.settimeout(1.0)
                    got_eof = s2.recv(16) == b""
                finally:
                    release_r.set()
                    th_r.join(timeout=5.0)
                    s2.close()
                    loop_r.close()
                return True, got_eof

            assert await asyncio.to_thread(_run_virtio_paused_and_running_foreign_loop) == (
                True,
                True,
            )

            # 13. _LoopTrackedLock: cancelling a foreign waiter AFTER release() hands
            #     off to it and closing the foreign loop before its queued callback
            #     runs must immediately release the lock (and if the callback does
            #     later run on an open loop, it must be a no-op that does not steal a
            #     subsequent holder's lock).
            lock13 = stack._control_lock
            assert isinstance(lock13, _LoopTrackedLock)
            for close_before_callback in (True, False):
                await lock13.acquire()
                loop13 = asyncio.new_event_loop()
                queued_cb: list[tuple[Callable[..., Any], tuple[Any, ...]]] = []
                orig_cst = loop13.call_soon_threadsafe

                def _defer_cst(
                    cb: Callable[..., Any],
                    *args: Any,
                    _q: list[tuple[Callable[..., Any], tuple[Any, ...]]] = queued_cb,
                ) -> Any:
                    _q.append((cb, args))
                    return MagicMock()

                loop13.call_soon_threadsafe = _defer_cst  # type: ignore[method-assign]
                waiter_ready = threading.Event()
                release_done = threading.Event()
                cancel_done = threading.Event()
                holder_reacquired = threading.Event()
                foreign_err13: list[BaseException] = []

                def _foreign_cancel_race(
                    _loop: asyncio.AbstractEventLoop = loop13,
                    _close_first: bool = close_before_callback,
                    _orig_cst: Any = orig_cst,
                    _q: list[tuple[Callable[..., Any], tuple[Any, ...]]] = queued_cb,
                    _ready: threading.Event = waiter_ready,
                    _rel: threading.Event = release_done,
                    _can: threading.Event = cancel_done,
                    _reacq: threading.Event = holder_reacquired,
                    _errs: list[BaseException] = foreign_err13,
                ) -> None:
                    asyncio.set_event_loop(_loop)
                    _loop.set_debug(True)
                    try:
                        waiter_task = _loop.create_task(lock13.acquire_with_timeout(5.0))
                        _loop.run_until_complete(asyncio.sleep(0))
                        _ready.set()
                        assert _rel.wait(timeout=5.0)
                        # Cancel waiter after release() transitioned it to handed_off
                        # but before the cross-loop handoff callback executes.
                        waiter_task.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            _loop.run_until_complete(waiter_task)
                        _can.set()
                        assert _reacq.wait(timeout=5.0)
                        for cb, cb_args in _q:
                            _orig_cst(cb, *cb_args)
                        if not _close_first:
                            # Run the late callback while the main loop holds the lock;
                            # it must be an idempotent no-op.
                            _loop.run_until_complete(asyncio.sleep(0))
                    except BaseException as exc:
                        _errs.append(exc)
                    finally:
                        _loop.close()

                t13 = threading.Thread(target=_foreign_cancel_race, daemon=True)
                t13.start()
                try:
                    assert waiter_ready.wait(timeout=5.0)
                    lock13.release()
                    release_done.set()
                    assert cancel_done.wait(timeout=5.0)
                    assert len(queued_cb) == 1
                    assert not lock13.locked()
                    # Lock must be immediately acquirable even though the foreign
                    # loop has not executed the handoff callback.
                    await asyncio.wait_for(lock13.acquire(), timeout=1.0)
                    holder_reacquired.set()
                    t13.join(timeout=5.0)
                    assert foreign_err13 == []
                    assert lock13.locked()
                finally:
                    release_done.set()
                    holder_reacquired.set()
                    t13.join(timeout=5.0)
                    if lock13.locked():
                        lock13.release()
        finally:
            await stack.astop()
