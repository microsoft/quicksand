"""Type definitions for quicksand-core.

This module provides strongly-typed enums, constants, and dataclasses for the
quicksand codebase. Using these types instead of magic strings improves type
safety, IDE autocomplete, and reduces typo-related bugs.

Note: The guest agent is a standalone Rust binary and cannot share these types.
The agent API contract is defined in quicksand-image-tools/agent-openapi.yaml.

Platform and Architecture enums are in platform.py.
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
from collections.abc import AsyncIterable, Awaitable, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import (
    Annotated,
    Any,
    Literal,
    Protocol,
    TypedDict,
    overload,
    runtime_checkable,
)

import idna
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    StrictInt,
    field_validator,
    model_validator,
)

from .host import Accelerator

# Pass to subprocess.run()/Popen(creationflags=...) so console binaries (QEMU,
# qemu-img, powershell) don't flash their own console window when launched from a
# windowed/GUI parent on Windows. No-op (0) on non-Windows platforms.
NO_WINDOW_CREATIONFLAGS: int = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0

# =============================================================================
# Mount Specification
# =============================================================================


MountType = Literal["cifs", "9p"]
"""Mount protocol. ``cifs`` (default) is hot-pluggable via SMB; ``9p`` is a
virtio-9p device configured at QEMU startup (permanent, no network required)."""


@dataclass
class Mount:
    """Specification for mounting a host directory into the guest."""

    host: str | Path
    guest: str
    readonly: bool = False
    type: MountType = "cifs"

    def __post_init__(self) -> None:
        self.host = os.fspath(self.host)


# =============================================================================
# Network Policy (Host-Enforced Egress & Ingress Rules)
# =============================================================================


class RuleAction(StrEnum):
    """Action taken when a network policy rule matches."""

    ALLOW = "allow"
    DENY = "deny"


class NetworkProtocol(StrEnum):
    """Transport protocol matched by a firewall rule."""

    ANY = "any"
    TCP = "tcp"
    UDP = "udp"


class NetworkTarget(StrEnum):
    """Built-in destination groups for :class:`Egress` rules.

    - :attr:`PUBLIC`: Globally routable public internet addresses (plus DNS
      resolution). Excludes RFC 1918, IPv6 ULA, link-local / cloud IMDS
      (``169.254.169.254``), Azure WireServer (``168.63.129.16``), CGNAT,
      reserved ranges, and host loopback.
    - :attr:`LAN`: Routed private networks ONLY (``10.0.0.0/8``,
      ``172.16.0.0/12``, ``192.168.0.0/16``, ``fc00::/7``). Excludes cloud
      metadata, link-local, Azure WireServer, CGNAT, and host loopback.
    """

    PUBLIC = "public"
    LAN = "lan"


PUBLIC = NetworkTarget.PUBLIC
"""Built-in :class:`Egress` target matching the public internet
(excludes LAN, IMDS, and host loopback)."""

LAN = NetworkTarget.LAN
"""Built-in :class:`Egress` target matching RFC 1918 and IPv6 ULA private networks
(excludes IMDS and host loopback)."""


_ASCII_UNDERSCORE_LABEL_RE = re.compile(r"\A[a-z0-9_-]{1,63}\Z")


def _to_idna_ascii(hostname: str, raw: str) -> str:
    """Validate and convert hostname labels to lowercase ASCII (IDNA2008 UTS #46).

    Pure-ASCII labels containing underscores (common in service/internal DNS
    names such as ``_dmarc.example.com`` or ``foo_bar.example.com``) are
    accepted when matching ``[a-z0-9_-]{1,63}`` without leading or trailing
    hyphens; all other labels are encoded with IDNA2008.
    """
    if "_" not in hostname:
        try:
            encoded = idna.encode(hostname, uts46=True, transitional=False).decode("ascii").lower()
        except (idna.IDNAError, UnicodeError) as exc:
            raise ValueError(f"Invalid domain pattern {raw!r}: {exc}") from exc
    else:
        encoded_labels: list[str] = []
        for label in hostname.split("."):
            if not label:
                raise ValueError(f"Invalid domain pattern {raw!r}: empty label")
            if "_" in label:
                lower = label.lower()
                if (
                    not lower.isascii()
                    or not _ASCII_UNDERSCORE_LABEL_RE.fullmatch(lower)
                    or lower.startswith("-")
                    or lower.endswith("-")
                ):
                    raise ValueError(
                        f"Invalid domain pattern {raw!r}: invalid underscore label {label!r}"
                    )
                encoded_labels.append(lower)
            else:
                try:
                    encoded_labels.append(
                        idna.encode(label, uts46=True, transitional=False).decode("ascii").lower()
                    )
                except (idna.IDNAError, UnicodeError) as exc:
                    raise ValueError(f"Invalid domain pattern {raw!r}: {exc}") from exc
        encoded = ".".join(encoded_labels)
    if not encoded or len(encoded) > 253:
        raise ValueError(f"Invalid domain pattern {raw!r}: hostname exceeds 253 ASCII characters")
    return encoded


_VALID_NAT64_PREFIX_LENGTHS = frozenset({32, 40, 48, 56, 64, 96})


def _normalize_nat64_prefix(raw: str) -> str:
    """Validate and normalize an RFC 6052 IPv6 NAT64 translation prefix."""
    s = raw.strip()
    if not s or "/" not in s:
        raise ValueError(
            f"Invalid NAT64 prefix {raw!r}: expected an IPv6 CIDR prefix "
            "with length /32, /40, /48, /56, /64, or /96"
        )
    if "%" in s:
        raise ValueError(f"Invalid NAT64 prefix {raw!r}: IPv6 zone identifiers are not allowed")
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid NAT64 prefix {raw!r}: {exc}") from exc
    if not isinstance(net, ipaddress.IPv6Network) or net.network_address.ipv4_mapped is not None:
        raise ValueError(f"NAT64 prefix {raw!r} must be an IPv6 prefix")
    if net.prefixlen not in _VALID_NAT64_PREFIX_LENGTHS:
        raise ValueError(
            f"NAT64 prefix {raw!r} has unsupported length /{net.prefixlen} "
            "(RFC 6052 allows /32, /40, /48, /56, /64, or /96)"
        )
    return str(net)


def canonical_bind_ip(addr: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse a host bind IP address and unmap IPv4-mapped IPv6 addresses."""
    ip = ipaddress.ip_address(addr.strip())
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def bind_addresses_overlap(addr_a: str, addr_b: str) -> bool:
    """Return True if two host bind addresses conflict on the same port and protocol.

    ``quicksand-net`` binds IPv4 listeners with ``tcp4``/``udp4`` and IPv6
    listeners with ``tcp6``/``udp6`` (IPv6-only, ``IPV6_V6ONLY=1``), so
    ``0.0.0.0`` and ``::`` can coexist on the same port. After unmapping
    IPv4-mapped IPv6 addresses, wildcard overlap applies only within the
    same address family.
    """
    ip_a = canonical_bind_ip(addr_a)
    ip_b = canonical_bind_ip(addr_b)
    if type(ip_a) is not type(ip_b):
        return False
    return ip_a == ip_b or ip_a.is_unspecified or ip_b.is_unspecified


def check_fixed_bind_conflicts(
    binds: Sequence[tuple[str, int, str]],
) -> tuple[tuple[str, int, str], tuple[str, int, str]] | None:
    """Return the first conflicting pair of fixed ``(host_address, host_port, protocol)`` binds.

    Ephemeral binds with ``host_port == 0`` are skipped because the OS assigns
    distinct free ports.
    """
    fixed: list[tuple[str, int, str]] = []
    for addr, port, proto in binds:
        if port == 0:
            continue
        for prev_addr, prev_port, prev_proto in fixed:
            if (
                prev_port == port
                and prev_proto == proto
                and bind_addresses_overlap(prev_addr, addr)
            ):
                return ((prev_addr, prev_port, prev_proto), (addr, port, proto))
        fixed.append((addr, port, proto))
    return None


def _normalize_domain_pattern(raw: str) -> str:
    """Normalize and validate a domain pattern (exact, ``*.example.com``, or ``*``)."""
    stripped = raw.strip().lower()
    if stripped == "*":
        return "*"
    if stripped.startswith("*."):
        suffix = stripped[2:].rstrip(".")
        if (
            not suffix
            or "*" in suffix
            or "://" in suffix
            or "/" in suffix
            or any(c.isspace() for c in suffix)
        ):
            raise ValueError(
                f"Invalid domain pattern {raw!r}: wildcards are only allowed as '*' or '*.domain'"
            )
        return f"*.{_to_idna_ascii(suffix, raw)}"
    d = stripped.rstrip(".")
    if not d:
        raise ValueError("Domain pattern must not be empty")
    if "://" in d or "/" in d or any(c.isspace() for c in d):
        raise ValueError(f"Invalid domain pattern {raw!r}: expected a hostname, not a URL")
    if "*" in d:
        raise ValueError(
            f"Invalid domain pattern {raw!r}: wildcards are only allowed as '*' or '*.domain'"
        )
    return _to_idna_ascii(d, raw)


_FORWARD_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,64}\Z")
_INTERNAL_INGRESS_PREFIX = "_quicksand_"


def validate_forward_id(forward_id: str, *, allow_empty: bool = False) -> str:
    """Validate a user-facing forward ID (path-safe and non-reserved)."""
    if not forward_id:
        if allow_empty:
            return ""
        raise ValueError("Forward id must not be empty")
    if forward_id.startswith(_INTERNAL_INGRESS_PREFIX):
        raise ValueError(
            f"Forward id {forward_id!r} uses reserved prefix {_INTERNAL_INGRESS_PREFIX!r}"
        )
    if forward_id == "." or ".." in forward_id or not _FORWARD_ID_RE.fullmatch(forward_id):
        raise ValueError(
            f"Invalid forward id {forward_id!r}: "
            "must match [A-Za-z0-9._-]{1,64} without '.' or '..'"
        )
    return forward_id


def _normalize_cidr(raw: str) -> str:
    """Normalize an IP address or CIDR string to canonical CIDR form.

    IPv4-mapped IPv6 prefixes (``::ffff:a.b.c.d/96..128``) are normalized to
    their equivalent IPv4 CIDR so policy checks match dual-stack addresses
    identically on both Python and Go sides. IPv6 zone identifiers (``%zone``)
    are rejected because policy CIDRs cannot enforce interface scopes.
    """
    s = raw.strip()
    if not s:
        raise ValueError("CIDR must not be empty")
    if "%" in s:
        raise ValueError(f"Invalid CIDR {raw!r}: IPv6 zone identifiers are not allowed")
    net = ipaddress.ip_network(s, strict=False)
    if isinstance(net, ipaddress.IPv6Network) and net.prefixlen >= 96:
        mapped = net.network_address.ipv4_mapped
        if mapped is not None:
            return str(ipaddress.IPv4Network((mapped, net.prefixlen - 96), strict=False))
    return str(net)


def _normalize_egress_cidr(raw: NetworkTarget | str) -> NetworkTarget | str:
    """Normalize an egress L3 selector (``PUBLIC``, ``LAN``, or IP/CIDR)."""
    if isinstance(raw, NetworkTarget):
        return raw
    if not isinstance(raw, str):
        raise ValueError(f"CIDR must be NetworkTarget or str, got {type(raw).__name__}")
    s = raw.strip()
    lower = s.lower()
    if lower == NetworkTarget.PUBLIC.value:
        return NetworkTarget.PUBLIC
    if lower == NetworkTarget.LAN.value:
        return NetworkTarget.LAN
    return _normalize_cidr(s)


_BYTES_LIKE = (bytes, bytearray, memoryview)


def _coerce_ports(ports: object) -> Any:
    if isinstance(ports, int):
        return (ports,)
    if isinstance(ports, Sequence) and not isinstance(ports, (str, *_BYTES_LIKE)):
        return tuple(ports)
    return ports


def _merge_domains_arg(positional: list[str], domains: object) -> Any:
    if isinstance(domains, str):
        return (*positional, domains)
    if isinstance(domains, Sequence) and not isinstance(domains, _BYTES_LIKE):
        return (*positional, *domains)
    return domains


def _merge_egress_cidrs_arg(
    positional: list[NetworkTarget | str],
    cidrs: object,
) -> Any:
    if isinstance(cidrs, (NetworkTarget, str)):
        return (*positional, cidrs)
    if isinstance(cidrs, Sequence) and not isinstance(cidrs, _BYTES_LIKE):
        return (*positional, *cidrs)
    return cidrs


def _split_egress_items(
    items: Sequence[str | NetworkTarget],
) -> tuple[list[str], list[NetworkTarget | str]]:
    """Classify positional egress arguments into ``(domains, cidrs)``.

    :class:`NetworkTarget` members (``PUBLIC``, ``LAN``) are checked before
    ``str`` so plain strings like ``"public"`` or ``"lan"`` remain single-label
    hostnames and never collide with built-in targets. Positional arguments
    cannot mix domains with CIDRs/targets — pass ``cidrs=...`` to constrain
    where domains may resolve, or use separate :class:`Egress` rules for OR.
    """
    domains: list[str] = []
    cidrs: list[NetworkTarget | str] = []
    for raw in items:
        if isinstance(raw, NetworkTarget):
            cidrs.append(raw)
            continue
        if not isinstance(raw, str):
            raise TypeError(
                f"Egress selector must be NetworkTarget or str, got {type(raw).__name__}"
            )
        s = raw.strip()
        if not s:
            raise ValueError("Egress selector must not be empty")
        if "%" in s:
            raise ValueError(
                f"Invalid egress selector {raw!r}: IPv6 zone identifiers are not allowed"
            )
        try:
            ipaddress.ip_network(s, strict=False)
        except ValueError:
            domains.append(raw)
        else:
            cidrs.append(raw)
    if domains and cidrs:
        raise ValueError(
            "Cannot mix domains and CIDRs/targets as positional arguments; "
            "pass cidrs=... to restrict where domains may resolve, or use "
            "separate Egress rules to allow either."
        )
    return domains, cidrs


class Egress(BaseModel):
    """Host-enforced outbound firewall rule evaluated top-to-bottom (first match wins).

    Every field is an independent match axis: values within one field OR, while
    different fields on the same rule AND (``domains`` AND ``cidrs`` AND
    ``ports`` AND ``protocol``). Use separate rules in :class:`NetworkPolicy`
    to OR across different selector kinds.

    Use :meth:`Egress.allow` and :meth:`Egress.deny` with built-in targets
    (:data:`PUBLIC`, :data:`LAN`), domain patterns, or IP/CIDRs::

        Egress.allow(PUBLIC)
        Egress.allow(PUBLIC, LAN)
        Egress.allow("pypi.org", "*.pythonhosted.org", ports=443)
        Egress.deny("internal.example.com")
        Egress.allow("git.corp.local", cidrs="10.24.0.0/16", ports=443)
        Egress.allow("git.corp.local", cidrs=LAN, ports=443)
        Egress.allow("10.0.0.0/8", ports=[80, 443], protocol="tcp")

    Domain allow rules without explicit ``cidrs`` default to :data:`PUBLIC`
    (preventing DNS-rebinding SSRF to private networks, cloud metadata, or
    host loopback). Specify ``cidrs=`` alongside domains to pin where those
    domains may resolve while retaining TLS SNI / HTTP Host inspection.
    CIDR-only allow rules authorize direct IP connections only and do not permit
    guest DNS resolution.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["egress"] = Field(default="egress", repr=False)
    action: RuleAction = RuleAction.ALLOW
    domains: Sequence[str] = ()
    cidrs: Sequence[NetworkTarget | str] = ()
    ports: Sequence[StrictInt] = ()
    protocol: NetworkProtocol = NetworkProtocol.ANY

    @classmethod
    def allow(
        cls,
        *items: str | NetworkTarget,
        domains: str | Sequence[str] = (),
        cidrs: str | NetworkTarget | Sequence[str | NetworkTarget] = (),
        ports: int | Sequence[int] = (),
        protocol: NetworkProtocol | Literal["any", "tcp", "udp"] = NetworkProtocol.ANY,
    ) -> Egress:
        """Create an allow :class:`Egress` rule."""
        item_domains, item_cidrs = _split_egress_items(items)
        return cls(
            action=RuleAction.ALLOW,
            domains=_merge_domains_arg(item_domains, domains),
            cidrs=_merge_egress_cidrs_arg(item_cidrs, cidrs),
            ports=_coerce_ports(ports),
            protocol=NetworkProtocol(protocol),
        )

    @classmethod
    def deny(
        cls,
        *items: str | NetworkTarget,
        domains: str | Sequence[str] = (),
        cidrs: str | NetworkTarget | Sequence[str | NetworkTarget] = (),
        ports: int | Sequence[int] = (),
        protocol: NetworkProtocol | Literal["any", "tcp", "udp"] = NetworkProtocol.ANY,
    ) -> Egress:
        """Create a deny :class:`Egress` rule."""
        item_domains, item_cidrs = _split_egress_items(items)
        return cls(
            action=RuleAction.DENY,
            domains=_merge_domains_arg(item_domains, domains),
            cidrs=_merge_egress_cidrs_arg(item_cidrs, cidrs),
            ports=_coerce_ports(ports),
            protocol=NetworkProtocol(protocol),
        )

    @field_validator("domains", mode="before")
    @classmethod
    def _coerce_domains_field(cls, v: object) -> object:
        if isinstance(v, NetworkTarget):
            raise ValueError("NetworkTarget (PUBLIC/LAN) belongs in cidrs=, not domains=")
        if isinstance(v, _BYTES_LIKE):
            raise ValueError("domains must be strings, not bytes")
        if isinstance(v, str):
            return (v,)
        if isinstance(v, Sequence):
            for item in v:
                if isinstance(item, NetworkTarget):
                    raise ValueError("NetworkTarget (PUBLIC/LAN) belongs in cidrs=, not domains=")
        return v

    @field_validator("domains")
    @classmethod
    def _validate_domains(cls, v: Sequence[str]) -> tuple[str, ...]:
        return tuple(_normalize_domain_pattern(item) for item in v)

    @field_validator("cidrs", mode="before")
    @classmethod
    def _coerce_cidrs_field(cls, v: object) -> object:
        if isinstance(v, _BYTES_LIKE):
            raise ValueError("cidrs must be NetworkTarget or CIDR strings, not bytes")
        if isinstance(v, (NetworkTarget, str)):
            return (v,)
        return v

    @field_validator("cidrs")
    @classmethod
    def _validate_cidrs(cls, v: Sequence[NetworkTarget | str]) -> tuple[NetworkTarget | str, ...]:
        return tuple(_normalize_egress_cidr(item) for item in v)

    @field_validator("ports", mode="before")
    @classmethod
    def _reject_bytes_ports(cls, v: object) -> object:
        if isinstance(v, (str, *_BYTES_LIKE)):
            raise ValueError("ports must be a sequence of integers, not str or bytes")
        return v

    @field_validator("ports")
    @classmethod
    def _validate_ports(cls, v: Sequence[int]) -> tuple[int, ...]:
        ports = tuple(v)
        for port in ports:
            if not 1 <= port <= 65535:
                raise ValueError(f"Egress port must be in 1..65535, got {port}")
        return ports

    @model_validator(mode="after")
    def _validate_selector(self) -> Egress:
        if not self.domains and not self.cidrs:
            raise ValueError("Egress rule must specify at least one domain or CIDR/target")
        if self.action is not RuleAction.ALLOW and self.domains and self.cidrs:
            raise ValueError(
                "Egress.deny cannot combine domains and cidrs; "
                "deny the domain or the CIDR separately"
            )
        return self


class Ingress(BaseModel):
    """Host-enforced inbound firewall rule evaluated top-to-bottom (first match wins).

    Controls which remote caller CIDRs may connect through user-declared
    ``Forward(Host(...), Guest(...))`` listeners to guest destination ports.
    Port binding/wiring itself is configured separately with :class:`Forward`.

    Use :meth:`Ingress.allow` and :meth:`Ingress.deny`::

        Ingress.allow("10.0.0.0/8", ports=8000)
        Ingress.deny("0.0.0.0/0", ports=8000)

    When ``cidrs`` is empty, all source addresses (IPv4 and IPv6) match.
    When ``ports`` is empty, all guest destination ports match.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["ingress"] = Field(default="ingress", repr=False)
    action: RuleAction = RuleAction.ALLOW
    cidrs: Sequence[str] = ()
    ports: Sequence[StrictInt] = ()
    protocol: NetworkProtocol = NetworkProtocol.ANY

    @classmethod
    def allow(
        cls,
        *cidrs: str,
        ports: int | Sequence[int] = (),
        protocol: NetworkProtocol | Literal["any", "tcp", "udp"] = NetworkProtocol.ANY,
    ) -> Ingress:
        """Create an allow :class:`Ingress` rule."""
        return cls(
            action=RuleAction.ALLOW,
            cidrs=cidrs,
            ports=_coerce_ports(ports),
            protocol=NetworkProtocol(protocol),
        )

    @classmethod
    def deny(
        cls,
        *cidrs: str,
        ports: int | Sequence[int] = (),
        protocol: NetworkProtocol | Literal["any", "tcp", "udp"] = NetworkProtocol.ANY,
    ) -> Ingress:
        """Create a deny :class:`Ingress` rule."""
        return cls(
            action=RuleAction.DENY,
            cidrs=cidrs,
            ports=_coerce_ports(ports),
            protocol=NetworkProtocol(protocol),
        )

    @field_validator("cidrs", mode="before")
    @classmethod
    def _coerce_cidrs_field(cls, v: object) -> object:
        if isinstance(v, NetworkTarget):
            raise ValueError("Ingress cidrs only accept IP/CIDR strings, not NetworkTarget")
        if isinstance(v, _BYTES_LIKE):
            raise ValueError("Ingress cidrs must be CIDR strings, not bytes")
        if isinstance(v, str):
            return (v,)
        if isinstance(v, Sequence):
            for item in v:
                if isinstance(item, NetworkTarget):
                    raise ValueError("Ingress cidrs only accept IP/CIDR strings, not NetworkTarget")
        return v

    @field_validator("cidrs")
    @classmethod
    def _validate_cidrs(cls, v: Sequence[str]) -> tuple[str, ...]:
        return tuple(_normalize_cidr(item) for item in v)

    @field_validator("ports", mode="before")
    @classmethod
    def _reject_bytes_ports(cls, v: object) -> object:
        if isinstance(v, (str, *_BYTES_LIKE)):
            raise ValueError("ports must be a sequence of integers, not str or bytes")
        return v

    @field_validator("ports")
    @classmethod
    def _validate_ports(cls, v: Sequence[int]) -> tuple[int, ...]:
        ports = tuple(v)
        for port in ports:
            if not 1 <= port <= 65535:
                raise ValueError(f"Ingress port must be in 1..65535, got {port}")
        return ports


NetworkRule = Annotated[Egress | Ingress, Field(discriminator="kind")]
"""A firewall rule entry inside a :class:`NetworkPolicy` (:class:`Egress` or :class:`Ingress`)."""


class NetworkPolicy(BaseModel):
    """Host-enforced firewall policy — an ordered list of ``Egress | Ingress`` rules.

    All networked sandboxes run on the host-side ``quicksand-net`` userspace
    network stack, enforcing egress, DNS, and ingress firewall rules outside the
    VM so even root inside the guest cannot bypass policy. Host <-> guest port
    wiring is configured separately with ``port_forwards`` / ``sb.port_forwards``.

    Use a preset or pass explicit rules (bare ``NetworkPolicy()`` is not allowed):

    - :meth:`NetworkPolicy.deny_all` (the :class:`Sandbox` default): virtual NIC
      attached, all outbound egress and DNS denied; CIFS mounts, declared
      ``port_forwards``, and live ``sb.network`` updates continue to work.
    - :meth:`NetworkPolicy.public`: allow public internet (:data:`PUBLIC`); blocks
      RFC 1918 / ULA, cloud metadata (IMDS / WireServer), and host loopback.
    - :meth:`NetworkPolicy.lan`: allow private RFC 1918 / IPv6 ULA networks
      (:data:`LAN`); blocks public internet, IMDS, and host loopback.
    - :meth:`NetworkPolicy.allow_all`: allow both :data:`PUBLIC` and :data:`LAN`;
      IMDS, link-local, and host loopback remain blocked.
    - ``Sandbox(..., network=False)``: disables the VM virtual NIC completely
      (air-gapped hardware; no CIFS mounts, no ``port_forwards``, no runtime
      ``sb.network``; 9p mounts only).

    Fixed firewall defaults:

    - **Unmatched outbound egress is denied.**
    - **Unmatched inbound callers on declared ``Forward(Host, Guest)`` listeners
      are allowed.** Append ``Ingress.deny(ports=...)`` after ``Ingress.allow(...)``
      rules for strict source-CIDR allowlisting.
    - **Private, cloud-metadata (IMDS/WireServer), and host-loopback ranges are
      always protected** unless explicitly allowed via :data:`LAN`, a narrow
      CIDR, or a domain rule with ``cidrs=``.

    Examples::

        NetworkPolicy.deny_all()                              # deny all egress (default)
        NetworkPolicy.public()                                # public internet only
        NetworkPolicy.lan()                                   # RFC 1918 / ULA only
        NetworkPolicy.allow_all()                             # public + RFC 1918 / ULA
        NetworkPolicy(
            Egress.deny("evil.example"),
            Egress.allow("pypi.org", "*.pythonhosted.org", ports=443),
            Egress.allow("git.corp.local", cidrs="10.24.0.0/16", ports=443),
            Ingress.allow("10.0.0.0/8", ports=8000),
            Ingress.deny(ports=8000),
        )
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    rules: tuple[NetworkRule, ...]
    nat64_prefixes: tuple[str, ...] = ()
    """Optional RFC 6052 IPv6 NAT64 translation prefixes (``/32``, ``/40``,
    ``/48``, ``/56``, ``/64``, or ``/96``) used by the host's DNS64/NAT64
    network in addition to ``64:ff9b::/96`` and automatic RFC 7050
    (``ipv4only.arpa.``) discovery."""
    inspect_sni: bool = True
    """Verify TLS ClientHello SNI on port 443 and HTTP/1.x Host headers on
    port 80 match the resolved domain, and block UDP/QUIC on ports 80 and 443
    for flows that rely on domain authorization."""

    @overload
    def __init__(
        self,
        rules: Sequence[NetworkRule],
        /,
        *,
        nat64_prefixes: Sequence[str] = (),
        inspect_sni: bool = True,
    ) -> None:
        pass

    @overload
    def __init__(
        self,
        first_rule: NetworkRule,
        /,
        *rules: NetworkRule,
        nat64_prefixes: Sequence[str] = (),
        inspect_sni: bool = True,
    ) -> None:
        pass

    @overload
    def __init__(
        self,
        *,
        rules: Sequence[NetworkRule],
        nat64_prefixes: Sequence[str] = (),
        inspect_sni: bool = True,
    ) -> None:
        pass

    def __init__(self, *args: object, **kwargs: object) -> None:
        if args:
            if "rules" in kwargs:
                raise TypeError("Cannot specify rules both positionally and by keyword")
            if (
                len(args) == 1
                and isinstance(args[0], Sequence)
                and not isinstance(args[0], (str, *_BYTES_LIKE, Egress, Ingress))
            ):
                kwargs["rules"] = args[0]
            else:
                kwargs["rules"] = args
        super().__init__(**kwargs)  # type: ignore[arg-type]

    @model_validator(mode="before")
    @classmethod
    def _require_explicit_rules(cls, data: object) -> object:
        if (
            isinstance(data, Mapping)
            and "rules" not in data
            and set(data).issubset(cls.model_fields)
        ):
            raise ValueError(
                "NetworkPolicy() requires explicit rules; use NetworkPolicy.deny_all() "
                "to deny all outbound egress (keeping mounts and port_forwards working), "
                "NetworkPolicy.public() for public internet, NetworkPolicy.lan() for "
                "private networks, NetworkPolicy.allow_all() for both, NetworkPolicy(rules) "
                "for dynamic rule lists, or network=False on Sandbox to disable the VM NIC."
            )
        return data

    @classmethod
    def deny_all(cls) -> NetworkPolicy:
        """Deny all outbound egress while keeping the virtual NIC attached.

        Default policy on :class:`Sandbox`: blocks outbound internet, LAN, and
        DNS while CIFS mounts, declared ``port_forwards``, and live
        ``sb.network`` updates continue to work. Pass ``network=False`` to
        :class:`Sandbox` instead to disable the VM virtual NIC completely.
        """
        return cls(rules=())

    @classmethod
    def public(cls) -> NetworkPolicy:
        """Allow outbound egress to the public internet (:data:`PUBLIC`).

        Blocks RFC 1918 / IPv6 ULA private networks, cloud metadata /
        link-local (``169.254.169.254``, ``168.63.129.16``), and host loopback.
        Equivalent to ``NetworkPolicy(Egress.allow(PUBLIC))``.
        """
        return cls(Egress.allow(PUBLIC))

    @classmethod
    def lan(cls) -> NetworkPolicy:
        """Allow outbound egress to private RFC 1918 and IPv6 ULA networks (:data:`LAN`).

        Blocks public internet, cloud metadata / link-local, and host loopback.
        Equivalent to ``NetworkPolicy(Egress.allow(LAN))``.
        """
        return cls(Egress.allow(LAN))

    @classmethod
    def allow_all(cls) -> NetworkPolicy:
        """Allow outbound egress to both :data:`PUBLIC` and :data:`LAN`.

        Allows globally routable internet and RFC 1918 / IPv6 ULA networks
        while keeping cloud metadata (IMDS / WireServer), link-local, and host
        loopback blocked. Equivalent to ``NetworkPolicy(Egress.allow(PUBLIC, LAN))``.
        """
        return cls(Egress.allow(PUBLIC, LAN))

    @field_validator("rules", mode="before")
    @classmethod
    def _reject_str_or_bytes_rules(cls, v: object) -> object:
        if isinstance(v, (str, *_BYTES_LIKE)):
            raise ValueError("rules must be a sequence of Egress/Ingress rules, not str or bytes")
        return v

    @field_validator("rules")
    @classmethod
    def _freeze_rules(cls, v: Sequence[NetworkRule]) -> tuple[NetworkRule, ...]:
        return tuple(v)

    @field_validator("nat64_prefixes")
    @classmethod
    def _validate_nat64_prefixes(cls, v: Sequence[str]) -> tuple[str, ...]:
        return tuple(_normalize_nat64_prefix(item) for item in v)

    @property
    def egress(self) -> tuple[Egress, ...]:
        """Ordered :class:`Egress` rules in this policy."""
        return tuple(r for r in self.rules if isinstance(r, Egress))

    @property
    def ingress(self) -> tuple[Ingress, ...]:
        """Ordered :class:`Ingress` rules in this policy."""
        return tuple(r for r in self.rules if isinstance(r, Ingress))

    def __len__(self) -> int:
        return len(self.rules)

    def __bool__(self) -> bool:
        return True

    def __iter__(self) -> Iterator[NetworkRule]:  # type: ignore[override]  # ty: ignore[invalid-method-override]
        return iter(self.rules)

    @overload
    def __getitem__(self, index: int) -> NetworkRule:
        pass

    @overload
    def __getitem__(self, index: slice) -> tuple[NetworkRule, ...]:
        pass

    def __getitem__(self, index: int | slice) -> NetworkRule | tuple[NetworkRule, ...]:
        return self.rules[index]

    def __contains__(self, item: object) -> bool:
        return item in self.rules


class ForwardBinding(BaseModel):
    """Active host <-> guest port forward managed by ``quicksand-net``."""

    model_config = ConfigDict(frozen=True)

    id: str
    direction: Literal["host_to_guest", "guest_to_host"]
    protocol: Literal["tcp", "udp"] = "tcp"
    host_address: str
    host_port: int
    guest_address: str = ""
    guest_port: int
    _closer: Callable[[str, object | None], Awaitable[None]] | None = PrivateAttr(default=None)
    _token: object | None = PrivateAttr(default=None)

    def _public_key(self) -> tuple[str, str, str, str, int, str, int]:
        return (
            self.id,
            self.direction,
            self.protocol,
            self.host_address,
            self.host_port,
            self.guest_address,
            self.guest_port,
        )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ForwardBinding):
            return NotImplemented
        return self._public_key() == other._public_key()

    def __hash__(self) -> int:
        return hash(self._public_key())

    def _bind_closer(
        self,
        closer: Callable[[str, object | None], Awaitable[None]],
        *,
        token: object | None = None,
    ) -> ForwardBinding:
        bound = self.model_copy()
        bound._closer = closer
        if token is not None:
            bound._token = token
        return bound

    async def close(self) -> None:
        """Close and remove this forward from the running sandbox."""
        if self._closer is None:
            raise RuntimeError("ForwardBinding is not attached to a running sandbox.")
        await self._closer(self.id, self._token)

    def to_forward(self) -> Forward:
        """Convert this live binding back to a :class:`Forward` specification."""
        if self.direction == "host_to_guest":
            guest_addr = (
                None
                if not self.guest_address
                or self.guest_address == NetworkConstants.QEMU_SLIRP_GUEST_IP
                else self.guest_address
            )
            return Forward(
                Host(self.host_address, self.host_port),
                Guest(self.guest_port, guest_addr),
                protocol=self.protocol,
                id=self.id,
            )
        guest_addr = self.guest_address or _GUESTFWD_DEFAULT_IP
        return Forward(
            Guest(guest_addr, self.guest_port),
            Host(self.host_address, self.host_port),
            protocol="tcp",
            id=self.id,
        )


class NetworkEvent(BaseModel):
    """Structured audit log entry emitted by ``quicksand-net``."""

    model_config = ConfigDict(frozen=True)

    seq: int = 0
    timestamp: str
    direction: str
    protocol: str
    target: str
    port: int = 0
    source: str = ""
    allowed: bool
    reason: str


# =============================================================================
# Port Forwarding
# =============================================================================


# Virtual IP inside the VM network that guest-to-host forwards listen on by
# default. Kept separate from the SMB tunnel IP (10.0.2.100) so the two never
# collide. Mirrored as ``NetworkConstants.GUESTFWD_DEFAULT_IP``.
_GUESTFWD_DEFAULT_IP = "10.0.2.101"
_LOOPBACK = "127.0.0.1"


def _endpoint_args(
    owner: str, args: tuple[int | str | None, ...], port: int | None, address: str | None
) -> tuple[int, str | None]:
    """Normalise the flexible endpoint constructor forms to ``(port, address)``.

    Accepted: ``(port)``, ``("addr", port)``, ``(port, "addr")``,
    ``("addr:port")``, ``("[ipv6]:port")``, and the keywords ``port=``/``address=``.
    A positional ``None`` address is ignored so callers can pass an optional address through.
    """
    if len(args) > 2:
        raise TypeError(f"{owner}() takes at most 2 positional arguments ({len(args)} given)")
    for arg in args:
        if arg is None:
            continue
        if isinstance(arg, bool) or not isinstance(arg, int | str):
            raise TypeError(
                f"{owner}() positional arguments must be an int port or a str address, "
                f"got {type(arg).__name__}"
            )
        if isinstance(arg, int):
            if port is not None:
                raise TypeError(f"{owner}() got multiple values for port")
            port = arg
            continue
        if address is not None:
            raise TypeError(f"{owner}() got multiple values for address")
        if arg.startswith("[") and "]:" in arg:
            addr, _, port_str = arg[1:].partition("]:")
            if port is not None:
                raise TypeError(f"{owner}() got multiple values for port")
            if not addr or not port_str.isdigit():
                raise ValueError(f"{owner}: expected '[address]:port', got {arg!r}")
            port = int(port_str)
            address = addr
        elif arg.startswith("[") and arg.endswith("]"):
            address = arg[1:-1]
        elif arg.count(":") == 1:
            addr, _, port_str = arg.rpartition(":")
            if port is not None:
                raise TypeError(f"{owner}() got multiple values for port")
            if not addr or not port_str.isdigit():
                raise ValueError(f"{owner}: expected 'address:port', got {arg!r}")
            port = int(port_str)
            address = addr
        else:
            address = arg
    if port is None:
        raise TypeError(
            f"{owner}() missing a port; use {owner}(port), {owner}('addr', port), "
            f"{owner}('addr:port') or {owner}(port=...)"
        )
    return port, address


@dataclass(frozen=True, init=False)
class Host:
    """An endpoint on the host machine.

    Construct with any of::

        Host(8080)                  # 127.0.0.1:8080
        Host(0)                     # 127.0.0.1:<ephemeral> (for Forward(Host, Guest))
        Host("0.0.0.0", 8080)
        Host("0.0.0.0:8080")
        Host("::1", 8080)
        Host("[::1]:8080")
        Host(port=8080, address="0.0.0.0")

    As the source of a :class:`Forward`, ``address`` is the IPv4 or IPv6
    interface ``quicksand-net`` listens on (``port=0`` requests an OS-assigned
    ephemeral port). As the destination, ``address`` is where the tunnel
    connects and may be a hostname (``port`` must be ``1..65535``).
    """

    port: int
    address: str = _LOOPBACK
    kind: Literal["host"] = field(default="host", repr=False, compare=False)
    """Discriminator for dict/JSON input. Not meant to be set by callers."""

    @overload
    def __init__(self, port: int, /, address: str = ...) -> None: ...
    @overload
    def __init__(self, address: str, port: int, /) -> None: ...
    @overload
    def __init__(self, address_and_port: str, /) -> None: ...
    @overload
    def __init__(self, address: str, /, *, port: int) -> None: ...
    @overload
    def __init__(self, *, port: int, address: str = ...) -> None: ...

    def __init__(
        self, *args: int | str | None, port: int | None = None, address: str | None = None
    ) -> None:
        parsed_port, addr = _endpoint_args("Host", args, port, address)
        object.__setattr__(self, "port", parsed_port)
        object.__setattr__(self, "address", addr if addr is not None else _LOOPBACK)
        object.__setattr__(self, "kind", "host")
        self.__post_init__()

    def __post_init__(self) -> None:
        _check_port("Host", self.port, allow_zero=True)


@dataclass(frozen=True, init=False)
class Guest:
    """An endpoint inside the guest VM.

    Construct with any of::

        Guest(80)                   # address chosen by the Forward direction
        Guest("10.0.2.102", 80)
        Guest("10.0.2.102:80")
        Guest(port=80, address="10.0.2.102")

    As the destination of a :class:`Forward`, ``address`` defaults to the
    guest's own IP (filled in by ``quicksand-net``) and rarely needs setting.
    As the source, it is a virtual address on the private VM network
    (``10.0.2.0/24``) that the guest dials to reach the host; the default
    ``10.0.2.101`` is filled in by :class:`Forward`.
    """

    port: int
    address: str | None = None
    kind: Literal["guest"] = field(default="guest", repr=False, compare=False)
    """Discriminator for dict/JSON input. Not meant to be set by callers."""

    @overload
    def __init__(self, port: int, /, address: str | None = ...) -> None: ...
    @overload
    def __init__(self, address: str, port: int, /) -> None: ...
    @overload
    def __init__(self, address_and_port: str, /) -> None: ...
    @overload
    def __init__(self, address: str, /, *, port: int) -> None: ...
    @overload
    def __init__(self, *, port: int, address: str | None = ...) -> None: ...

    def __init__(
        self, *args: int | str | None, port: int | None = None, address: str | None = None
    ) -> None:
        parsed_port, parsed_addr = _endpoint_args("Guest", args, port, address)
        object.__setattr__(self, "port", parsed_port)
        object.__setattr__(self, "address", parsed_addr)
        object.__setattr__(self, "kind", "guest")
        self.__post_init__()

    def __post_init__(self) -> None:
        _check_port("Guest", self.port)


Endpoint = Annotated[Host | Guest, Field(discriminator="kind")]
"""Either end of a :class:`Forward`."""


@dataclass(frozen=True)
class Forward:
    """Pure host <-> guest port wiring (no firewall rules; use :class:`Ingress` for filtering).

    ``src`` is where connections/packets are accepted and ``dst`` is where they
    are delivered. One end must be a :class:`Host` and the other a :class:`Guest`.

    Host to guest (TCP or UDP) exposes a guest service on the host::

        Forward(Host(8080), Guest(80))             # 127.0.0.1:8080 -> guest:80 (TCP)
        Forward(Host(0), Guest(80))                # OS-assigned ephemeral host port
        Forward(Host("0.0.0.0:8080"), Guest(80))   # bind all IPv4 interfaces
        Forward(Host("::1", 8080), Guest(80))      # bind IPv6 loopback
        Forward(Host(0), Guest(5353), protocol="udp")

    Guest to host (TCP only) exposes a host service inside the VM, even under
    the default deny-all :class:`NetworkPolicy`::

        Forward(Guest(3128), Host(8080))                 # guest 10.0.2.101:3128 -> host:8080
        Forward(Guest("10.0.2.102:80"), Host(5001))      # a second service on guest port 80
        Forward(Guest(5432), Host("db.internal", 5432))  # pinhole to one remote service
    """

    src: Endpoint
    dst: Endpoint
    protocol: Literal["tcp", "udp"] = "tcp"
    id: str = ""

    def __post_init__(self) -> None:
        if self.protocol not in ("tcp", "udp"):
            raise ValueError(f"Forward protocol must be 'tcp' or 'udp', got {self.protocol!r}")
        object.__setattr__(self, "id", validate_forward_id(self.id, allow_empty=True))
        if isinstance(self.src, Host) and isinstance(self.dst, Guest):
            norm_src, norm_dst = self._validate_host_to_guest(self.src, self.dst)
            object.__setattr__(self, "src", norm_src)
            object.__setattr__(self, "dst", norm_dst)
        elif isinstance(self.src, Guest) and isinstance(self.dst, Host):
            if self.protocol != "tcp":
                raise ValueError(
                    "Forward(Guest, Host) only supports protocol='tcp', "
                    f"got protocol={self.protocol!r}"
                )
            src = self.src
            if src.address is None:
                src = Guest(src.port, _GUESTFWD_DEFAULT_IP)
            norm_src = self._validate_guest_to_host(src, self.dst)
            object.__setattr__(self, "src", norm_src)
        else:
            raise ValueError(
                "Forward must connect a Host endpoint to a Guest endpoint, got "
                f"src={type(self.src).__name__} and dst={type(self.dst).__name__}"
            )

    @property
    def host(self) -> Host:
        """The :class:`Host` end, whichever side it is on."""
        end = self.src if isinstance(self.src, Host) else self.dst
        assert isinstance(end, Host)  # guaranteed by __post_init__
        return end

    @property
    def guest(self) -> Guest:
        """The :class:`Guest` end, whichever side it is on."""
        end = self.src if isinstance(self.src, Guest) else self.dst
        assert isinstance(end, Guest)  # guaranteed by __post_init__
        return end

    @property
    def host_to_guest(self) -> bool:
        """True for ``Forward(Host, Guest)``, False for ``Forward(Guest, Host)``."""
        return isinstance(self.src, Host)

    @property
    def direction(self) -> Literal["host_to_guest", "guest_to_host"]:
        """Wire direction string matching ``quicksand-net``."""
        return "host_to_guest" if self.host_to_guest else "guest_to_host"

    @staticmethod
    def _validate_host_to_guest(src: Host, dst: Guest) -> tuple[Host, Guest]:
        try:
            canon_src = str(canonical_bind_ip(src.address))
        except ValueError as e:
            raise ValueError(
                "Host.address must be an IP address when the host is the source "
                f"(bind address), got {src.address!r}"
            ) from e
        norm_src = Host(src.port, canon_src) if canon_src != src.address else src
        norm_dst = dst
        if dst.address is not None:
            canon_dst = _validate_guest_host_address(dst.address, "Guest.address")
            if canon_dst != dst.address:
                norm_dst = Guest(dst.port, canon_dst)
        return norm_src, norm_dst

    @staticmethod
    def _validate_guest_to_host(src: Guest, dst: Host) -> Guest:
        assert src.address is not None
        addr = _check_ipv4("Guest.address", src.address, "when the guest is the source")

        network = ipaddress.IPv4Network(
            f"{NetworkConstants.QEMU_SLIRP_GATEWAY}/{NetworkConstants.QEMU_SLIRP_NETMASK}",
            strict=False,
        )
        if (
            addr not in network
            or addr == network.network_address
            or addr == network.broadcast_address
        ):
            raise ValueError(
                f"Guest.address must be a host address inside the sandbox virtual network "
                f"{network} when the guest is the source, got {src.address}"
            )

        canonical = str(addr)
        reserved = {
            NetworkConstants.QEMU_SLIRP_GATEWAY: "the virtual gateway",
            NetworkConstants.QEMU_SLIRP_DNS: "the DNS forwarder",
            NetworkConstants.QEMU_SLIRP_GUEST_IP: "the guest itself",
            NetworkConstants.GUESTFWD_SMB_IP: "the CIFS mount tunnel",
        }
        if canonical in reserved:
            raise ValueError(f"Guest.address {canonical} is reserved for {reserved[canonical]}")
        norm_src = Guest(src.port, canonical) if canonical != src.address else src
        if dst.port < 1:
            raise ValueError(
                f"Host.port must be in 1..65535 when the host is the destination, got {dst.port}"
            )
        if not dst.address.strip():
            raise ValueError("Host.address must not be empty when the host is the destination")
        if dst.address.strip().lower().startswith("unix:"):
            raise ValueError(
                "Forward(Guest, Host) does not allow unix: targets; "
                "use a TCP host address and port."
            )
        return norm_src


def iter_host_binds(forwards: Sequence[Forward]) -> list[tuple[str, int, str]]:
    """Return ``(host_address, host_port, protocol)`` for all host-to-guest forwards."""
    return [(f.host.address, f.host.port, f.protocol) for f in forwards if f.host_to_guest]


def _check_port(owner: str, port: int, *, allow_zero: bool = False) -> None:
    lo = 0 if allow_zero else 1
    if isinstance(port, bool) or not lo <= port <= 65535:
        raise ValueError(f"{owner}.port must be in {lo}..65535, got {port}")


def _check_ipv4(name: str, value: str, context: str) -> ipaddress.IPv4Address:
    try:
        return ipaddress.IPv4Address(value)
    except ValueError as e:
        raise ValueError(f"{name} must be an IPv4 address {context}, got {value!r}") from e


def _validate_guest_host_address(value: str, owner: str) -> str:
    """Validate and canonicalize a guest destination IPv4 address for ingress/host forwards."""
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except ValueError as e:
        raise ValueError(f"{owner} must be an IPv4 address, got {value!r}") from e
    network = ipaddress.IPv4Network(
        f"{NetworkConstants.QEMU_SLIRP_GATEWAY}/{NetworkConstants.QEMU_SLIRP_NETMASK}",
        strict=False,
    )
    if addr not in network or addr in (network.network_address, network.broadcast_address):
        raise ValueError(f"{owner} must be a host address inside {network}, got {addr}")
    canonical = str(addr)
    reserved = {
        NetworkConstants.QEMU_SLIRP_GATEWAY: "the virtual gateway",
        NetworkConstants.QEMU_SLIRP_DNS: "the built-in DNS forwarder",
        NetworkConstants.GUESTFWD_SMB_IP: "the internal SMB mount tunnel",
    }
    if canonical in reserved:
        raise ValueError(f"{owner} {canonical} is reserved for {reserved[canonical]}")
    return canonical


# =============================================================================
# Guest Agent Protocol
# =============================================================================


class Key(StrEnum):
    """QKeyCode names for use with ``press_key()``.

    Values are the QEMU QKeyCode strings. Pass one or more to
    ``sandbox.press_key()``::

        sb.press_key(Key.CTRL, Key.C)
        sb.press_key(Key.RET)
        sb.press_key(Key.F5)
    """

    # Letters
    A = "a"
    B = "b"
    C = "c"
    D = "d"
    E = "e"
    F = "f"
    G = "g"
    H = "h"
    I = "i"  # noqa: E741
    J = "j"
    K = "k"
    L = "l"
    M = "m"
    N = "n"
    O = "o"  # noqa: E741
    P = "p"
    Q = "q"
    R = "r"
    S = "s"
    T = "t"
    U = "u"
    V = "v"
    W = "w"
    X = "x"
    Y = "y"
    Z = "z"

    # Digits
    KEY_0 = "0"
    KEY_1 = "1"
    KEY_2 = "2"
    KEY_3 = "3"
    KEY_4 = "4"
    KEY_5 = "5"
    KEY_6 = "6"
    KEY_7 = "7"
    KEY_8 = "8"
    KEY_9 = "9"

    # Modifiers
    SHIFT = "shift"
    SHIFT_R = "shift_r"
    CTRL = "ctrl"
    CTRL_R = "ctrl_r"
    ALT = "alt"
    ALT_R = "alt_r"
    META_L = "meta_l"
    META_R = "meta_r"
    CAPS_LOCK = "caps_lock"
    NUM_LOCK = "num_lock"
    SCROLL_LOCK = "scroll_lock"

    # Whitespace / Navigation
    RET = "ret"
    SPC = "spc"
    TAB = "tab"
    BACKSPACE = "backspace"
    ESC = "esc"
    DELETE = "delete"
    INSERT = "insert"
    HOME = "home"
    END = "end"
    PGUP = "pgup"
    PGDN = "pgdn"
    UP = "up"
    DOWN = "down"
    LEFT = "left"
    RIGHT = "right"

    # Function keys
    F1 = "f1"
    F2 = "f2"
    F3 = "f3"
    F4 = "f4"
    F5 = "f5"
    F6 = "f6"
    F7 = "f7"
    F8 = "f8"
    F9 = "f9"
    F10 = "f10"
    F11 = "f11"
    F12 = "f12"

    # Symbols
    MINUS = "minus"
    EQUAL = "equal"
    BRACKET_LEFT = "bracket_left"
    BRACKET_RIGHT = "bracket_right"
    BACKSLASH = "backslash"
    SEMICOLON = "semicolon"
    APOSTROPHE = "apostrophe"
    GRAVE_ACCENT = "grave_accent"
    COMMA = "comma"
    DOT = "dot"
    SLASH = "slash"

    # System
    PRINT = "print"
    PAUSE = "pause"
    MENU = "menu"

    # Numpad
    KP_0 = "kp_0"
    KP_1 = "kp_1"
    KP_2 = "kp_2"
    KP_3 = "kp_3"
    KP_4 = "kp_4"
    KP_5 = "kp_5"
    KP_6 = "kp_6"
    KP_7 = "kp_7"
    KP_8 = "kp_8"
    KP_9 = "kp_9"
    KP_ADD = "kp_add"
    KP_SUBTRACT = "kp_subtract"
    KP_MULTIPLY = "kp_multiply"
    KP_DIVIDE = "kp_divide"
    KP_DECIMAL = "kp_decimal"
    KP_ENTER = "kp_enter"


class QuicksandGuestAgentMethod(StrEnum):
    """Methods supported by the guest agent protocol.

    These are the JSON-RPC method names used in host-guest communication.
    """

    EXECUTE = "execute"
    EXECUTE_STREAM = "execute_stream"
    STDIN = "stdin"
    CANCEL = "cancel"
    PING = "ping"
    AUTHENTICATE = "authenticate"
    CREATE_USER = "create_user"
    DELETE_USER = "delete_user"
    # Native guest operations (agents advertising the matching capability).
    MOUNT = "mount"
    UNMOUNT = "unmount"
    RESIZE_FS = "resize_fs"
    SYNC = "sync"
    FSTRIM = "fstrim"


class AgentCapability:
    """Capability names advertised by the guest agent on authentication."""

    STDIN_STREAMING = "stdin_streaming"
    ARGV = "argv"  # execute with an argv list, no shell
    SHELL = "shell"  # the ``shell`` field of execute is honored
    MOUNT = "mount"  # mount/unmount via syscalls
    RESIZE_FS = "resize_fs"  # grow ext4 online via ioctl
    SYNC = "sync"  # sync/fstrim via syscalls
    ENV = "env"  # execute applies an env map


# =============================================================================
# File Patterns and Constants
# =============================================================================


class FilePatterns:
    """Standard file extensions and names used by quicksand."""

    OVERLAY = "overlay.qcow2"
    OVERLAYS_DIR = "overlays"
    MANIFEST = "manifest.json"
    CONSOLE_LOG = "console.log"
    # Local image store: ``.quicksand/images/<name>/`` holds a base disk built
    # from a Docker image or Dockerfile (see ``quicksand dev build-image``).
    LOCAL_IMAGES_DIR = "images"
    SAVES_DIR = "sandboxes"
    LOCAL_IMAGE_QCOW2 = "image.qcow2"


class KernelParams:
    """Kernel command line parameter names passed to guest VMs."""

    TOKEN = "quicksand_token"
    PORT = "quicksand_port"


# =============================================================================
# Network Constants
# =============================================================================


class NetworkConstants:
    """Network-related constants for VM configuration."""

    LOCALHOST = "127.0.0.1"

    # Virtual VM subnet used by quicksand-net (matching historical QEMU user-net defaults).
    QEMU_SLIRP_GATEWAY = "10.0.2.2"  # Gateway IP
    QEMU_SLIRP_GUEST_IP = "10.0.2.15"  # Guest static IP
    QEMU_SLIRP_DNS = "10.0.2.3"  # Built-in DNS forwarder
    QEMU_SLIRP_NETMASK = "255.255.255.0"

    GUEST_SMB_PORT = 445  # Standard SMB port for CIFS mounts
    GUESTFWD_SMB_IP = "10.0.2.100"  # Virtual IP relayed by quicksand-net to the host SMB server
    GUESTFWD_SMB_PORT = 445  # SMB port on the virtual SMB IP
    GUESTFWD_DEFAULT_IP = _GUESTFWD_DEFAULT_IP  # Default Guest source address in Forward


# =============================================================================
# Timeout Constants
# =============================================================================


class Timeouts:
    """Timeout values in seconds.

    These constants centralize timeout values that were previously scattered
    throughout the codebase. Names indicate the context where each is used.
    """

    # Boot timeouts
    BOOT_DEFAULT = 60.0
    BOOT_TCG = 600.0  # Software emulation is 10-20x slower
    BOOT_WHPX = 120.0  # Windows hypervisor is slower than KVM/HVF

    # Guest agent communication
    GUEST_AGENT_REQUEST = 30.0  # Default timeout for guest agent requests
    GUEST_AGENT_HTTP = 5.0  # HTTP client timeout
    GUEST_AGENT_CONNECT = 2.0  # HTTP connection timeout

    # File operations
    SMB_WAIT = 30.0  # Wait for SMB mount to complete
    MOUNT_OPERATION = 10.0  # Filesystem mount operations

    # Process management
    PROCESS_TERMINATE = 5.0  # Graceful process termination
    GRACEFUL_SHUTDOWN = 10.0  # Graceful VM shutdown


# =============================================================================
# Image Providers (entry point objects)
# =============================================================================


@runtime_checkable
class ImageProvider(Protocol):
    """Protocol for image packages registered as ``quicksand.images`` entry points.

    Image packages export a module-level ``ImageProvider`` instance (typically
    a :class:`PackagedImageProvider`). The resolver calls :meth:`resolve` and
    gets back a ``ResolvedImage`` with everything needed to boot.
    """

    name: str
    images_dir: Path

    def resolve(self, arch: str | None = None) -> ResolvedImage:
        """Resolve to concrete image paths.

        Args:
            arch: Image architecture (``"amd64"`` or ``"arm64"``).
                  Defaults to the host architecture.
        """
        ...


# =============================================================================
# I/O Constants
# =============================================================================


class EnvironmentVariables:
    """Environment variable names used by quicksand."""

    QEMU_MODULE_DIR = "QEMU_MODULE_DIR"


# =============================================================================
# Guest Commands
# =============================================================================


class GuestCommands:
    """Default guest command settings."""

    SHELL = "/bin/sh"


# =============================================================================
# Execute Protocol Types
# =============================================================================

StdinSource = AsyncIterable[bytes] | bytes | str


@dataclass
class ExecuteParams:
    """Parameters for an execute request to the guest agent.

    Exactly one of ``command`` (run as ``<shell> -c``) or ``argv`` (run
    directly, no shell) is meaningful; ``argv`` wins when both are present.
    """

    command: str
    timeout: float
    shell: str
    cwd: str | None = None
    exclusive: bool = False
    user: str | None = None
    argv: list[str] | None = None
    env: dict[str, str] | None = None


@dataclass
class ExecuteResponseResult:
    """Result body returned by the guest agent execute method."""

    stdout: str
    stderr: str
    exit_code: int


@dataclass
class AgentErrorBody:
    """Error body returned by the guest agent on failure."""

    message: str
    code: int = -1


@dataclass
class ExecuteResult:
    """Result of executing a command in the sandbox."""

    stdout: str
    stderr: str
    exit_code: int


# =============================================================================
# Mount Options
# =============================================================================


@dataclass(frozen=True)
class MountHandle:
    """Opaque handle returned by Sandbox.mount()."""

    host: str
    guest: str
    readonly: bool
    _share_name: str  # internal SMB share name


class MountOptions:
    """Constants and helpers for host-guest filesystem mounts."""

    STABILIZATION_DELAY = 2.0  # seconds to wait for guest to stabilize after boot
    MAX_RETRIES = 3
    RETRY_DELAY = 1.0  # seconds between mount retries

    @staticmethod
    def cifs_opts(username: str, password: str) -> str:
        """Return CIFS mount options string.

        Uses sec=none for guest/anonymous access, sec=ntlmssp for authenticated,
        and ``nosharesock`` so each mount uses a dedicated SMB TCP connection.
        """
        # An empty ``password=`` is rejected by the kernel's own option parser
        # ("Bad value for 'password'"). The mount.cifs helper and busybox strip
        # it, but util-linux mount without a helper (and native mount(2)) do
        # not, so omit the option entirely for anonymous access.
        if password:
            return f"username={username},password={password},sec=ntlmssp,vers=3.0,nosharesock"
        return f"username={username},sec=none,vers=3.0,nosharesock"


# =============================================================================
# Resolution Outputs (frozen, immutable after start)
# =============================================================================


@dataclass(frozen=True)
class ResolvedImage:
    """The resolved VM disk — produced by ImageResolver, consumed by lifecycle.

    ``name`` is the canonical image name (e.g. ``"ubuntu"``).
    ``chain`` is the full disk chain from base image to topmost overlay,
    where ``chain[0]`` is the standalone base qcow2 and ``chain[1:]`` are
    restored save overlay layers in bottom-to-top order.
    ``guest_arch`` is set when a cross-architecture save or local image is
    loaded and the sandbox should force TCG emulation.
    """

    name: str
    chain: list[Path]
    kernel: Path | None = None
    initrd: Path | None = None
    guest_arch: str | None = None
    # Runtime defaults recorded from the source container image. ``execute``
    # applies ``env`` and ``workdir`` unless overridden.
    config: ImageConfig | None = None
    # Origin of the base image ("local" store / explicit directory vs.
    # "package" entry point). Persisted in saves so restore doesn't confuse
    # packaged and local images that share a name.
    source: Literal["local", "package"] | None = None
    # Public directory of a local base image (e.g. ~/.quicksand/images/py312 or
    # an explicit --workspace path), preserved for save verification and
    # explicit-path restore fallback.
    local_dir: Path | None = None
    # True when resolved from a save directory (``chain[1:]`` holds restored
    # save overlays).
    is_save: bool = False
    # Stat tuples captured when verifying the base disk so startup can detect
    # a concurrent replacement before QEMU opens the disk.
    verified_base_stats: dict[Path, tuple[int, int, int, int]] | None = None


@dataclass(frozen=True)
class ResolvedAccelerator:
    """Resolved acceleration — produced by accelerator detection during start."""

    accel: Accelerator
    nested_virt: bool = False
    boot_timeout: float = Timeouts.BOOT_DEFAULT


@dataclass
class BootTiming:
    """Phase-level timing for a sandbox boot sequence."""

    resolve_image_s: float = 0.0
    detect_accelerator_s: float = 0.0
    load_runtime_s: float = 0.0
    setup_disk_s: float = 0.0
    launch_process_s: float = 0.0
    connect_agent_s: float = 0.0
    connect_qmp_s: float = 0.0
    post_boot_s: float = 0.0

    # Sub-breakdown of connect_agent_s, parsed from console log.
    # kernel_boot_s: time from QEMU launch to init system starting.
    # init_system_s: time spent in init (services, DHCP, etc.).
    # agent_startup_s: time from agent start to successful HTTP connection.
    kernel_boot_s: float | None = None
    init_system_s: float | None = None
    agent_startup_s: float | None = None
    console_log: str | None = None

    @property
    def total_s(self) -> float:
        return (
            self.resolve_image_s
            + self.detect_accelerator_s
            + self.load_runtime_s
            + self.setup_disk_s
            + self.launch_process_s
            + self.connect_agent_s
            + self.connect_qmp_s
            + self.post_boot_s
        )

    def __str__(self) -> str:
        phases: list[tuple[str, float]] = [
            ("resolve_image", self.resolve_image_s),
            ("detect_accelerator", self.detect_accelerator_s),
            ("load_runtime", self.load_runtime_s),
            ("setup_disk", self.setup_disk_s),
            ("launch_process", self.launch_process_s),
            ("connect_agent", self.connect_agent_s),
        ]
        if self.kernel_boot_s is not None:
            phases.append(("  ├ kernel_boot", self.kernel_boot_s))
        if self.init_system_s is not None:
            phases.append(("  ├ init_system", self.init_system_s))
        if self.agent_startup_s is not None:
            phases.append(("  └ agent_startup", self.agent_startup_s))
        phases.extend(
            [
                ("connect_qmp", self.connect_qmp_s),
                ("post_boot", self.post_boot_s),
            ]
        )
        lines = []
        for name, duration in phases:
            pct = (duration / self.total_s * 100) if self.total_s > 0 else 0
            bar_len = int(min(pct / 100, 1.0) * 20)
            bar = "#" * bar_len + "-" * (20 - bar_len)
            lines.append(f"  {name:<22} {bar} {duration:>7.3f}s ({pct:>5.1f}%)")
        lines.append(f"  {'total':<22} {'':>20} {self.total_s:>7.3f}s")
        return "\n".join(lines)


# =============================================================================
# Sandbox Configuration (frozen user input)
# =============================================================================


class SandboxConfig(BaseModel):
    """Configuration for a sandbox VM.

    ``image`` is a string resolved at start time: an OCI reference
    (``"python:3.12-slim"``, ``"ubuntu"``, ``"docker://..."``, ``"oci://..."``),
    a PyPI image package (``"pypi://quicksand-alpine"``), a local built image
    name (``"my-app"``), a save name (``"my-save"``), or a filesystem path.

    Frozen after construction — never mutated.
    """

    model_config = ConfigDict(frozen=True, extra="ignore")

    image: str
    arch: str | None = None
    memory: str = "512M"
    cpus: int = 1
    mounts: list[Mount] = []
    port_forwards: list[Forward] = []
    """TCP forwards in either direction. ``Forward(Host(...), Guest(...))``
    exposes a guest port on the host; ``Forward(Guest(...), Host(...))`` exposes
    a host service inside the guest."""
    network: NetworkPolicy | Literal[False] = NetworkPolicy.deny_all()
    """Host-enforced network policy powered by ``quicksand-net``, or ``False``
    to boot without a virtual NIC.

    - ``NetworkPolicy.deny_all()`` (default): virtual NIC attached; all outbound
      egress and DNS are denied while CIFS mounts, declared ``port_forwards``,
      and live ``sb.network`` updates continue to work.
    - ``NetworkPolicy.public()`` / ``NetworkPolicy.lan()`` /
      ``NetworkPolicy.allow_all()`` / ``NetworkPolicy(...)``: custom or preset
      firewall rules.
    - ``network=False``: disables the VM virtual NIC completely (hardware
      air-gap; no CIFS mounts, no ``port_forwards``, no runtime ``sb.network``;
      9p mounts only)."""
    extra_qemu_args: list[str] = []
    boot_timeout: float = Timeouts.BOOT_DEFAULT
    accel: Accelerator | Literal["auto"] | None = "auto"
    disk_size: str | None = None
    enable_display: bool = False
    host_dns_proxy: bool | None = None
    """Deprecated no-op retained for compatibility. ``quicksand-net`` resolves
    guest DNS natively on the host (OS resolver on macOS/Windows, pure-Go
    ``/etc/hosts`` + ``/etc/resolv.conf`` resolver on Linux)."""

    @model_validator(mode="before")
    @classmethod
    def _reject_removed_network_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            removed = [k for k in ("network_mode", "network_policy") if k in data]
            if removed:
                names = ", ".join(repr(k) for k in removed)
                raise ValueError(
                    f"SandboxConfig no longer accepts {names}; pass "
                    "`network=NetworkPolicy(...)` (or `network=False` to disable the VM NIC) "
                    "instead."
                )
        return data

    @field_validator("network", mode="before")
    @classmethod
    def _validate_network_value(cls, v: Any) -> Any:
        if v is False:
            return False
        if v is True:
            raise ValueError(
                "network=True is ambiguous; pass `NetworkPolicy.deny_all()` for default-deny "
                "(mounts and port_forwards only), `NetworkPolicy.public()` for public internet, "
                "or `NetworkPolicy.allow_all()` for public + LAN."
            )
        if v is None:
            raise ValueError(
                "network=None is not valid; omit `network` for default-deny "
                "`NetworkPolicy.deny_all()` or pass `network=False` to disable the VM NIC."
            )
        if isinstance(v, (int, float)):
            raise ValueError(f"network must be a NetworkPolicy or False, got {v!r}")
        return v

    @field_validator("memory")
    @classmethod
    def _validate_memory(cls, v: str) -> str:
        from .utils.memory import parse_memory_size

        parse_memory_size(v)
        return v

    @property
    def network_enabled(self) -> bool:
        """True when the VM boots with a virtual NIC and ``quicksand-net``."""
        return self.network is not False

    @property
    def host_forwards(self) -> list[Forward]:
        """The host-to-guest entries of :attr:`port_forwards` (``quicksand-net`` ingress)."""
        return [f for f in self.port_forwards if f.host_to_guest]

    @property
    def guest_forwards(self) -> list[Forward]:
        """The guest-to-host entries of :attr:`port_forwards` (``quicksand-net`` pinholes)."""
        return [f for f in self.port_forwards if not f.host_to_guest]

    @model_validator(mode="after")
    def _validate_port_forwards(self) -> SandboxConfig:
        if not self.network_enabled:
            if any(m.type == "cifs" for m in self.mounts):
                raise ValueError(
                    "CIFS mounts require a virtual NIC (cannot be used with network=False). "
                    "Use NetworkPolicy.deny_all() (the default) for offline sandboxes with "
                    "CIFS mounts, or type='9p' for mounts with network=False."
                )
            if self.port_forwards:
                raise ValueError(
                    "port_forwards require a virtual NIC (cannot be used with network=False). "
                    "Use NetworkPolicy.deny_all() (the default) for offline sandboxes with "
                    "port_forwards."
                )
            return self

        seen_ids: set[str] = set()
        for f in self.port_forwards:
            if f.id:
                if f.id in seen_ids:
                    raise ValueError(f"Duplicate forward id {f.id!r} in port_forwards")
                seen_ids.add(f.id)

        conflict = check_fixed_bind_conflicts(iter_host_binds(self.port_forwards))
        if conflict is not None:
            (prev_addr, prev_port, prev_proto), (addr, port, proto) = conflict
            raise ValueError(
                f"Duplicate host-to-guest Forward listening on {proto}://{addr}:{port} "
                f"(conflicts with {prev_proto}://{prev_addr}:{prev_port}); "
                "each host address/port/protocol may be forwarded only once."
            )

        guest_forwards = self.guest_forwards
        if not guest_forwards:
            return self

        seen_guest: set[tuple[str, int]] = set()
        guest_fwd_ips: set[str] = set()
        for f in guest_forwards:
            assert f.guest.address is not None  # filled in by Forward.__post_init__
            guest_fwd_ips.add(f.guest.address)
            key = (f.guest.address, f.guest.port)
            if key in seen_guest:
                raise ValueError(
                    f"Duplicate guest-to-host Forward from {f.guest.address}:{f.guest.port}; "
                    "each guest address/port may be forwarded only once."
                )
            seen_guest.add(key)

        for f in self.host_forwards:
            if f.guest.address is not None and f.guest.address in guest_fwd_ips:
                raise ValueError(
                    f"Host-to-guest Forward targeting Guest {f.guest.address} conflicts with "
                    f"Forward(Guest, Host) using {f.guest.address}; that address is owned by "
                    "the sidecar."
                )
        return self

    @property
    def memory_bytes(self) -> int:
        """Configured guest RAM in bytes."""
        from .utils.memory import parse_memory_size

        return parse_memory_size(self.memory)


class SandboxConfigParams(TypedDict, total=False):
    """TypedDict mirror of :class:`SandboxConfig` for ``Unpack``-based kwargs.

    ``image`` is intentionally excluded — it is exposed as an explicit
    parameter on ``Sandbox.__init__`` and its subclasses so they can give it
    a class-specific default. Kept in sync by the assertion below.
    """

    arch: str | None
    memory: str
    cpus: int
    mounts: list[Mount]
    port_forwards: list[Forward]
    network: NetworkPolicy | Literal[False]
    extra_qemu_args: list[str]
    boot_timeout: float
    accel: Accelerator | Literal["auto"] | None
    disk_size: str | None
    enable_display: bool
    host_dns_proxy: bool | None


_td_keys = set(SandboxConfigParams.__annotations__) | {"image"}
_bm_keys = set(SandboxConfig.model_fields)
assert _td_keys == _bm_keys, (
    f"SandboxConfigParams / SandboxConfig out of sync — "
    f"only in TypedDict: {_td_keys - _bm_keys}, "
    f"only in BaseModel: {_bm_keys - _td_keys}"
)


# =============================================================================
# Save Manifest (persistence format)
# =============================================================================


_LEGACY_NETWORK_MODE_TO_POLICY: dict[str, NetworkPolicy | Literal[False]] = {
    "none": False,
    "mounts_only": NetworkPolicy.deny_all(),
    "full": NetworkPolicy(Egress.allow(PUBLIC, LAN), inspect_sni=False),
}


class SaveManifest(BaseModel):
    """Manifest stored in a save directory's ``manifest.json``.

    ``config`` is a ``SandboxConfig`` with ``image`` set to the canonical
    base image name and ``mounts`` cleared. The save directory's
    ``overlays/`` subdirectory is the canonical source for the overlay chain.
    """

    version: int
    config: SandboxConfig
    arch: str | None = None
    base_sha256: str | None = None
    base_source: Literal["local", "package"] | None = None
    base_path: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _migrate_legacy_network_config(cls, data: Any) -> Any:
        """Migrate pre-NetworkPolicy v7 manifests storing ``config.network_mode``."""
        if not isinstance(data, dict):
            return data
        raw_config = data.get("config")
        if not isinstance(raw_config, dict) or "network_mode" not in raw_config:
            return data

        migrated = dict(raw_config)
        legacy_mode = migrated.pop("network_mode", None)
        if migrated.get("network") is None and legacy_mode is not None:
            mapped = (
                _LEGACY_NETWORK_MODE_TO_POLICY.get(legacy_mode.lower())
                if isinstance(legacy_mode, str)
                else None
            )
            if mapped is None:
                raise ValueError(
                    f"Unsupported legacy config.network_mode {legacy_mode!r} in SaveManifest"
                )
            migrated["network"] = mapped
        return {**data, "config": migrated}


class ImageConfig(BaseModel):
    """Runtime defaults recorded from a Docker image's config at build time.

    Mirrors the OCI image config fields quicksand may apply when running
    commands: ``env`` as a mapping, ``workdir``, ``user``, and the
    ``entrypoint`` and ``cmd`` argv lists. Recorded for every local image;
    consumers may ignore them.
    """

    env: dict[str, str] = {}
    workdir: str | None = None
    user: str | None = None
    entrypoint: list[str] = []
    cmd: list[str] = []

    @property
    def default_command(self) -> list[str]:
        """Effective OCI default command (``entrypoint + cmd``)."""
        return [*self.entrypoint, *self.cmd]


class LocalImageManifest(BaseModel):
    """Manifest stored in a local image directory's ``manifest.json``.

    A local image is a standalone ext4 rootfs disk (``image.qcow2``) built from
    a Docker image, Dockerfile, or OCI registry ref and booted with
    ``quicksand-kernel``. It lives under ``.quicksand/images/<name>/`` and
    resolves by bare ``name`` before falling back to OCI registries.

    ``source`` is the Docker reference or Dockerfile path the image was built
    from. ``digest`` is the source image ID, used to skip rebuilds when the
    source has not changed. ``arch`` is the guest architecture (``amd64`` or
    ``arm64``).
    """

    version: int
    name: str
    source: str
    arch: str | None = None
    digest: str | None = None
    created: str | None = None
    kernel: str | None = None
    kernel_version: str | None = None
    config: ImageConfig | None = None
