"""Host-side userspace network stack sidecar manager (``quicksand-net``).

Spawns the static ``quicksand-net`` Go binary (built on gVisor's ``pkg/tcpip``)
and communicates with its authenticated loopback HTTP control API to enforce
egress rules, DNS filtering, fake-IP domain binding, SNI/Host anti-fronting,
SSRF private-network blocking, and source-CIDR-filtered ingress.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import logging
import os
import secrets
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import httpx

from .._types import (
    NO_WINDOW_CREATIONFLAGS,
    EgressRule,
    IngressBinding,
    IngressRule,
    NetworkConstants,
    NetworkEvent,
    NetworkPolicy,
    bind_addresses_overlap,
    canonical_bind_ip,
    check_fixed_bind_conflicts,
    validate_ingress_id,
)

logger = logging.getLogger("quicksand.netstack")

_INTERNAL_INGRESS_PREFIX = "_quicksand_"
_STARTUP_TIMEOUT_S = 10.0
_EXPECTED_PROTOCOL_VERSION = 1


@dataclass(frozen=True)
class NetStackEndpoint:
    """QEMU ``-netdev stream`` listener endpoint exposed by ``quicksand-net``."""

    network: Literal["unix", "tcp"]
    address: str


def _serialize_policy(policy: NetworkPolicy, *, generation: int = 0) -> dict[str, Any]:
    """Serialize a :class:`NetworkPolicy` to ``quicksand-net`` wire JSON."""
    payload: dict[str, Any] = {
        "default_egress": policy.default_egress.value,
        "block_private": policy.block_private,
        "inspect_sni": policy.inspect_sni,
        "egress": [
            {
                "action": r.action.value,
                "domains": list(r.domains),
                "cidrs": list(r.cidrs),
                "ports": list(r.ports),
                "protocol": r.protocol.value,
            }
            for r in policy.egress
        ],
    }
    if policy.nat64_prefixes:
        payload["nat64_prefixes"] = list(policy.nat64_prefixes)
    if generation > 0:
        payload["generation"] = generation
    return payload


def _serialize_ingress(
    rule: IngressRule,
    *,
    rule_id: str | None = None,
    policy_generation: int = 0,
    operation_id: str | None = None,
) -> dict[str, Any]:
    """Serialize an :class:`IngressRule` to ``quicksand-net`` wire JSON."""
    spec: dict[str, Any] = {
        "id": rule_id if rule_id is not None else rule.id,
        "protocol": rule.protocol,
        "host_address": rule.host_address,
        "host_port": rule.host_port,
        "guest_port": rule.guest_port,
        "allow_from": list(rule.allow_from),
    }
    if rule.guest_address is not None:
        spec["guest_address"] = rule.guest_address
    if policy_generation > 0:
        spec["policy_generation"] = policy_generation
    if operation_id:
        spec["operation_id"] = operation_id
    return spec


def _assign_policy_ingress_ids(
    rules: Sequence[IngressRule],
    reserved: set[str],
    *,
    existing: Mapping[str, IngressRule] | None = None,
) -> dict[str, IngressRule]:
    """Map policy ingress rules to stable, collision-free IDs.

    Retained anonymous rules (``rule.id == ""``) preserve their existing IDs
    from *existing* before new anonymous rules are assigned fresh IDs, preventing
    unnecessary listener teardown and ephemeral ``host_port=0`` churn.
    """
    for rule in rules:
        if rule.id and rule.id in reserved:
            raise ValueError(
                f"Ingress rule id {rule.id!r} collides with a reserved host-forward binding"
            )
    used = set(reserved) | {r.id for r in rules if r.id}
    slots: list[str | None] = [rule.id or None for rule in rules]

    if existing:
        available_anon = [
            (old_id, old_rule)
            for old_id, old_rule in existing.items()
            if not old_rule.id and old_id not in used
        ]
        for idx, rule in enumerate(rules):
            if slots[idx] is not None:
                continue
            for cand_idx, (old_id, old_rule) in enumerate(available_anon):
                if old_rule == rule:
                    slots[idx] = old_id
                    used.add(old_id)
                    available_anon.pop(cand_idx)
                    break

    assigned: dict[str, IngressRule] = {}
    auto_idx = 1
    for idx, rule in enumerate(rules):
        rule_id = slots[idx]
        if rule_id is None:
            while f"policy-ing-{auto_idx}" in used:
                auto_idx += 1
            rule_id = f"policy-ing-{auto_idx}"
            used.add(rule_id)
            auto_idx += 1
        assigned[rule_id] = rule
    return assigned


def _binding_matches_rule(binding: IngressBinding, rule: IngressRule) -> bool:
    """Return True if a live sidecar binding matches the requested IngressRule."""
    if binding.protocol != rule.protocol:
        return False
    if binding.guest_port != rule.guest_port:
        return False
    if rule.host_port != 0 and binding.host_port != rule.host_port:
        return False
    expected_guest = rule.guest_address or NetworkConstants.QEMU_SLIRP_GUEST_IP
    try:
        if canonical_bind_ip(binding.host_address) != canonical_bind_ip(rule.host_address):
            return False
        if canonical_bind_ip(binding.guest_address) != canonical_bind_ip(expected_guest):
            return False
        live_allow = tuple(
            str(ipaddress.ip_network(cidr, strict=False)) for cidr in binding.allow_from
        )
    except ValueError:
        return False
    return live_allow == rule.allow_from


def _rule_from_binding(binding: IngressBinding) -> IngressRule:
    """Reconstruct an :class:`IngressRule` from a live sidecar :class:`IngressBinding`."""
    guest_addr = (
        None
        if not binding.guest_address
        or binding.guest_address == NetworkConstants.QEMU_SLIRP_GUEST_IP
        else binding.guest_address
    )
    return IngressRule(
        id=binding.id,
        guest_port=binding.guest_port,
        host_port=binding.host_port,
        host_address=binding.host_address,
        guest_address=guest_addr,
        protocol=binding.protocol,
        allow_from=binding.allow_from,
    )


class _NetStackHTTPError(RuntimeError):
    """Raised when the quicksand-net control API returns a definite HTTP 4xx/5xx error."""

    def __init__(self, message: str, *, status_code: int) -> None:
        super().__init__(message)
        self.status_code = status_code


def _resolve_netstack_binary() -> Path:
    """Locate the ``quicksand-net`` binary via the ``quicksand-net`` package."""
    try:
        from quicksand_net import get_binary_path
    except ImportError as exc:
        raise RuntimeError(
            "Enabled networking requires the 'quicksand-net' package "
            "(bundled with 'quick-sandbox', or install 'quicksand-net' directly)."
        ) from exc

    return get_binary_path()


@dataclass(frozen=True)
class _UncertainIngressOp:
    """Unacknowledged policy-managed ingress mutation awaiting reconciliation."""

    expected: Literal["present", "absent", "fenced"]
    policy_generation: int
    requested_rule: IngressRule | None = None


def _with_ingress(policy: NetworkPolicy, ingress_rules: tuple[IngressRule, ...]) -> NetworkPolicy:
    """Return a copy of *policy* replacing ingress rules while preserving mixed rule order.

    Existing ingress slots keep their original positions relative to egress rules
    when a matching rule remains; removed slots are omitted and newly added
    ingress rules are appended in declaration order.
    """
    remaining = list(ingress_rules)
    new_rules: list[EgressRule | IngressRule] = []
    for rule in policy.rules:
        if isinstance(rule, IngressRule):
            matched_idx: int | None = None
            if rule.id:
                for idx, cand in enumerate(remaining):
                    if cand.id == rule.id:
                        matched_idx = idx
                        break
            if matched_idx is None:
                for idx, cand in enumerate(remaining):
                    if cand == rule:
                        matched_idx = idx
                        break
            if matched_idx is None and not rule.id:
                for idx, cand in enumerate(remaining):
                    if (
                        not cand.id
                        and cand.guest_port == rule.guest_port
                        and cand.protocol == rule.protocol
                        and cand.host_address == rule.host_address
                    ):
                        matched_idx = idx
                        break
            if matched_idx is not None:
                new_rules.append(remaining.pop(matched_idx))
        else:
            new_rules.append(rule)
    new_rules.extend(remaining)
    return policy.model_copy(update={"rules": tuple(new_rules)})


_DARWIN_SOL_LOCAL = 0
_DARWIN_LOCAL_PEERPID = 0x002


def _probe_listening_socket_identity(
    socket_path: Path, expected_pid: int
) -> tuple[int, int] | None:
    """Verify via kernel peer credentials that ``expected_pid`` owns ``socket_path``.

    Used when startup is cancelled or times out before READY so ``stop()`` can
    clean up a Unix socket bound by our child without ever unlinking a
    pre-existing file or an unverified replacement socket.
    """
    if sys.platform == "win32" or expected_pid <= 0:
        return None
    try:
        st_before = os.lstat(socket_path)
    except OSError:
        return None
    if not stat.S_ISSOCK(st_before.st_mode):
        return None

    probe: socket.socket | None = None
    try:
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.2)
        probe.connect(str(socket_path))
        if sys.platform == "darwin":
            raw = probe.getsockopt(_DARWIN_SOL_LOCAL, _DARWIN_LOCAL_PEERPID, 4)
            (peer_pid,) = struct.unpack("i", raw)
        elif sys.platform.startswith("linux"):
            so_peercred = getattr(socket, "SO_PEERCRED", 17)
            raw = probe.getsockopt(socket.SOL_SOCKET, so_peercred, 12)
            peer_pid, _, _ = struct.unpack("3i", raw)
        else:
            return None
    except OSError:
        return None
    finally:
        if probe is not None:
            with contextlib.suppress(OSError):
                probe.close()

    if peer_pid != expected_pid:
        return None
    try:
        st_after = os.lstat(socket_path)
    except OSError:
        return None
    if not stat.S_ISSOCK(st_after.st_mode) or (st_after.st_dev, st_after.st_ino) != (
        st_before.st_dev,
        st_before.st_ino,
    ):
        return None
    return (st_before.st_dev, st_before.st_ino)


class HostNetStack:
    """Manages a per-sandbox ``quicksand-net`` sidecar process and control client."""

    def __init__(
        self,
        policy: NetworkPolicy,
        work_dir: Path,
        *,
        agent_port: int | None = None,
        guest_forwards: list[tuple[str, int, str, int]] | None = None,
        internal_guest_forwards: list[tuple[str, int, str, int]] | None = None,
        extra_ingress: list[IngressRule] | None = None,
        binary_path: Path | None = None,
    ) -> None:
        if not policy.enabled:
            raise ValueError(
                "HostNetStack requires an enabled NetworkPolicy (not NetworkPolicy.NONE)"
            )
        self._policy = policy
        self._work_dir = work_dir
        self._agent_port = agent_port
        self._guest_forwards = list(guest_forwards or [])
        self._internal_guest_forwards = list(internal_guest_forwards or [])
        self._extra_ingress = list(extra_ingress or [])
        self._binary_path = binary_path

        self._token = secrets.token_hex(32)
        self._log_path = work_dir / "netstack.log"
        self._socket_path: Path | None = None
        self._socket_identity: tuple[int, int] | None = None
        self._socket_temp_dir: Path | None = None
        self._policy_ingress: dict[str, IngressRule] = {}
        self._managed_policy_ids: set[str] = set()
        # Tracks unacknowledged removals of extra/host-forward bindings as
        # rule_id -> policy_generation used on DELETE; settled only when absence
        # is observed or a strictly newer generation fences the delayed DELETE.
        self._uncertain_extra_removals: dict[str, int] = {}
        # Tracks unacknowledged policy-managed ingress mutations as
        # rule_id -> _UncertainIngressOp(expected, policy_generation, requested_rule).
        self._uncertain_ingress_ops: dict[str, _UncertainIngressOp] = {}
        # Tracks listener IDs -> operation_id whose compensating DELETE after a
        # cancelled/failed add_ingress() has not yet been confirmed by the sidecar.
        self._pending_ingress_removals: dict[str, str] = {}
        # Maps live ingress rule_id -> server-assigned monotonic instance_id so
        # ordinary DELETEs target only a specific listener instance and a delayed
        # DELETE cannot close a replacement listener that reuses the same ID.
        self._ingress_instance_ids: dict[str, str] = {}
        # Tracks rule IDs that had an unacknowledged DELETE sent without an
        # instance_id fence as rule_id -> policy_generation used on DELETE;
        # blocks reusing rule_id at the same generation until generation advances.
        self._uncertain_unscoped_delete_gens: dict[str, int] = {}
        self._committed_policy_generation: int = 0
        self._attempted_policy_generation: int = 0
        self._pending_policies: dict[int, NetworkPolicy] = {}

        self._lifecycle_lock = threading.Lock()
        self._stopped = False
        self._control_lock = asyncio.Lock()

        self._proc: subprocess.Popen[bytes] | None = None
        self._config_thread: threading.Thread | None = None
        self._ready_thread: threading.Thread | None = None
        self._endpoint: NetStackEndpoint | None = None
        self._control_addr: str | None = None

    @property
    def endpoint(self) -> NetStackEndpoint:
        """QEMU ``-netdev stream`` endpoint; available after :meth:`start`."""
        if self._endpoint is None:
            raise RuntimeError("HostNetStack has not been started")
        return self._endpoint

    @property
    def control_url(self) -> str:
        """Base URL of the loopback control HTTP API."""
        if self._control_addr is None:
            raise RuntimeError("HostNetStack has not been started")
        return f"http://{self._control_addr}"

    @property
    def policy(self) -> NetworkPolicy:
        """The currently applied network policy.

        Raises :class:`RuntimeError` if a prior policy or policy-managed
        ingress update did not receive a definitive response from
        ``quicksand-net``; call :meth:`refresh_policy` or :meth:`update_policy`
        to reconcile.
        """
        if self._pending_policies or self._uncertain_ingress_ops:
            raise RuntimeError(
                "Active network policy is unknown after an unacknowledged update; "
                "await sb.network.refresh_policy() or sb.network.update(...) to reconcile."
            )
        return self._policy

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    @property
    def pending_ingress_removals(self) -> frozenset[str]:
        """Listener IDs awaiting confirmed rollback deletion after cancellation."""
        return frozenset(self._pending_ingress_removals)

    @property
    def active_extra_ingress_ids(self) -> frozenset[str]:
        """IDs of active extra/host-forward ingress bindings tracked on this stack."""
        return frozenset(r.id for r in self._extra_ingress if r.id)

    @property
    def has_uncertain_extra_ingress(self) -> bool:
        """True if an extra/host-forward removal did not receive a definitive response."""
        return bool(self._uncertain_extra_removals)

    @staticmethod
    def _rollback_ingress_path(rule_id: str, op_id: str) -> str:
        encoded = urllib.parse.quote(rule_id, safe="")
        if op_id:
            return (
                f"/ingress/{encoded}"
                f"?operation_id={urllib.parse.quote(op_id, safe='')}&match_operation=1"
            )
        return f"/ingress/{encoded}"

    @staticmethod
    def _warn_open_ingress(rule: IngressRule, effective_id: str) -> None:
        if not rule.allow_from and not ipaddress.ip_address(rule.host_address).is_loopback:
            logger.warning(
                "Ingress rule %r binds non-loopback address %s:%d with empty allow_from "
                "(accepts connections from any reachable source); pass allow_from=[...] "
                "to restrict source CIDRs",
                effective_id or "<unnamed>",
                rule.host_address,
                rule.host_port,
            )

    async def _reconcile_pending_removals(self, *, exclude_id: str | None = None) -> None:
        """Retry compensating DELETEs for cancelled/failed ingress adds until confirmed."""
        for rid in sorted(self._pending_ingress_removals):
            if rid == exclude_id:
                continue
            op_id = self._pending_ingress_removals[rid]
            try:
                await self._request("DELETE", self._rollback_ingress_path(rid, op_id))
                self._pending_ingress_removals.pop(rid, None)
                self._ingress_instance_ids.pop(rid, None)
            except _NetStackHTTPError as exc:
                if exc.status_code == 404:
                    self._pending_ingress_removals.pop(rid, None)
                    continue
                raise RuntimeError(
                    f"Unresolved ingress rollback for listener {rid!r}: DELETE failed ({exc})"
                ) from exc
            except Exception as exc:
                raise RuntimeError(
                    f"Unresolved ingress rollback for listener {rid!r}: DELETE failed ({exc})"
                ) from exc

    def _choose_qemu_listen(self) -> str:
        """Choose a private Unix socket on POSIX, or loopback TCP on Windows.

        On POSIX, always bind a Unix domain socket inside a ``0700`` directory
        so ``SO_PEERCRED`` / ``LOCAL_PEERCRED`` and filesystem permissions
        authenticate the QEMU peer. When ``work_dir`` produces a path exceeding
        the 96-byte safety margin for ``sun_path`` (common on macOS under
        ``/var/folders``) or is not mode ``0700``, create a short private temp
        directory in ``/tmp`` cleaned up on :meth:`stop`.
        """
        if sys.platform != "win32":
            self._work_dir.mkdir(parents=True, exist_ok=True)
            sock_path = self._work_dir / "net.sock"
            work_dir_private = (os.stat(self._work_dir).st_mode & 0o077) == 0
            if work_dir_private and len(str(sock_path).encode("utf-8")) <= 96:
                self._socket_path = sock_path
                return f"unix:{sock_path}"

            short_base = "/tmp" if Path("/tmp").is_dir() else None
            temp_dir = Path(tempfile.mkdtemp(prefix="qsnet-", dir=short_base))
            os.chmod(temp_dir, 0o700)
            self._socket_temp_dir = temp_dir
            self._socket_path = temp_dir / "n.sock"
            return f"unix:{self._socket_path}"
        return "tcp:127.0.0.1:0"

    def _build_config(self) -> dict[str, Any]:
        ingress_specs: list[dict[str, Any]] = []
        if self._agent_port is not None:
            ingress_specs.append(
                {
                    "id": f"{_INTERNAL_INGRESS_PREFIX}agent",
                    "protocol": "tcp",
                    "host_address": NetworkConstants.LOCALHOST,
                    "host_port": self._agent_port,
                    "guest_port": self._agent_port,
                    "allow_from": ["127.0.0.1/32"],
                }
            )
        reserved_ids = {r.id for r in self._extra_ingress if r.id}
        for extra_rule in self._extra_ingress:
            self._warn_open_ingress(extra_rule, extra_rule.id)
        ingress_specs.extend(_serialize_ingress(r) for r in self._extra_ingress)

        self._policy_ingress = _assign_policy_ingress_ids(self._policy.ingress, reserved_ids)
        self._managed_policy_ids = set(self._policy_ingress.keys())
        for rule_id, rule in self._policy_ingress.items():
            self._warn_open_ingress(rule, rule_id)
            ingress_specs.append(_serialize_ingress(rule, rule_id=rule_id))

        self._committed_policy_generation = 1
        self._attempted_policy_generation = 1
        self._pending_policies.clear()
        guest_forward_specs: list[dict[str, Any]] = [
            {
                "guest_ip": g_ip,
                "guest_port": g_port,
                "host_addr": h_ip,
                "host_port": h_port,
                "internal": True,
            }
            for g_ip, g_port, h_ip, h_port in self._internal_guest_forwards
        ]
        guest_forward_specs.extend(
            {
                "guest_ip": g_ip,
                "guest_port": g_port,
                "host_addr": h_ip,
                "host_port": h_port,
            }
            for g_ip, g_port, h_ip, h_port in self._guest_forwards
        )
        return {
            "qemu_listen": self._choose_qemu_listen(),
            "qemu_defer_peer_auth": True,
            "control_listen": "127.0.0.1:0",
            "control_token": self._token,
            "policy": _serialize_policy(self._policy, generation=self._committed_policy_generation),
            "guest_forwards": guest_forward_specs,
            "ingress": ingress_specs,
        }

    def start(self, *, timeout: float = _STARTUP_TIMEOUT_S) -> NetStackEndpoint:
        """Start ``quicksand-net`` and wait for its readiness handshake."""
        binary = self._binary_path or _resolve_netstack_binary()
        deadline = time.monotonic() + timeout

        needs_cleanup = False
        try:
            with self._lifecycle_lock:
                if self._stopped:
                    raise RuntimeError("HostNetStack was stopped before startup")
                if self._proc is not None:
                    raise RuntimeError("HostNetStack is already started")
                needs_cleanup = True
                self._work_dir.mkdir(parents=True, exist_ok=True)
                cfg = self._build_config()
                payload = json.dumps(cfg, separators=(",", ":")).encode("utf-8") + b"\n"
                with self._log_path.open("wb") as log_file:
                    proc = subprocess.Popen(
                        [str(binary), "-config", "-"],
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=log_file,
                        creationflags=NO_WINDOW_CREATIONFLAGS,
                    )
                self._proc = proc

            # Deliver the config JSON over stdin (keeping stdin open for EOF exit)
            # and wait for the readiness line under a single shared deadline while
            # _lifecycle_lock is released, so stop() can always terminate a stalled
            # child even if payload exceeds the OS pipe buffer.
            ready = self._deliver_config_and_read_ready(proc, payload, deadline, timeout)

            protocol_version = ready.get("protocol_version")
            if type(protocol_version) is not int or protocol_version != _EXPECTED_PROTOCOL_VERSION:
                raise RuntimeError(
                    f"Incompatible quicksand-net protocol_version {protocol_version!r} "
                    f"(expected {_EXPECTED_PROTOCOL_VERSION}); install matching "
                    "quicksand-core and quicksand-net versions."
                )
            network = ready.get("qemu_network")
            addr = ready.get("qemu_addr")
            ctrl = ready.get("control_addr")
            if (
                network not in ("unix", "tcp")
                or not isinstance(addr, str)
                or not isinstance(ctrl, str)
            ):
                raise RuntimeError(f"Invalid readiness handshake from quicksand-net: {ready!r}")

            with self._lifecycle_lock:
                if self._stopped or self._proc is not proc:
                    raise RuntimeError("HostNetStack was stopped during startup")
                if network == "unix" and self._socket_path is not None:
                    with contextlib.suppress(OSError):
                        st = os.lstat(self._socket_path)
                        if stat.S_ISSOCK(st.st_mode):
                            self._socket_identity = (st.st_dev, st.st_ino)
                raw_ingress = ready.get("ingress")
                if isinstance(raw_ingress, list):
                    self._record_ingress_instance_ids(raw_ingress, replace=True)
                self._endpoint = NetStackEndpoint(network=network, address=addr)
                self._control_addr = ctrl
                needs_cleanup = False
        finally:
            if needs_cleanup:
                self.stop()

        logger.debug(
            "quicksand-net started: qemu=%s:%s control=%s",
            network,
            addr,
            ctrl,
        )
        return self._endpoint

    def _deliver_config_and_read_ready(
        self,
        proc: subprocess.Popen[bytes],
        payload: bytes,
        deadline: float,
        timeout: float,
    ) -> dict[str, Any]:
        assert proc.stdin is not None
        assert proc.stdout is not None
        stdin = proc.stdin
        stdout = proc.stdout

        result: list[bytes] = []
        read_error: list[Exception] = []

        def _writer() -> None:
            with contextlib.suppress(BrokenPipeError, OSError, ValueError):
                stdin.write(payload)
                stdin.flush()

        def _reader() -> None:
            try:
                result.append(stdout.readline())
            except Exception as exc:
                read_error.append(exc)

        config_thread = threading.Thread(target=_writer, name="quicksand-net-config", daemon=True)
        ready_thread = threading.Thread(target=_reader, name="quicksand-net-ready", daemon=True)
        with self._lifecycle_lock:
            if self._stopped or self._proc is not proc:
                raise RuntimeError("HostNetStack was stopped during startup")
            self._config_thread = config_thread
            self._ready_thread = ready_thread
            config_thread.start()
            ready_thread.start()

        ready_thread.join(timeout=max(0.0, deadline - time.monotonic()))
        if ready_thread.is_alive():
            raise TimeoutError(
                f"quicksand-net did not report readiness within {timeout:.1f}s. "
                f"Log:\n{self._read_log()}"
            )

        with self._lifecycle_lock:
            if self._ready_thread is ready_thread:
                self._ready_thread = None
            stopped = self._stopped or self._proc is not proc
        if stopped:
            raise RuntimeError("HostNetStack was stopped during startup")
        if read_error:
            raise RuntimeError(
                f"Failed reading quicksand-net readiness: {read_error[0]}"
            ) from read_error[0]

        line = result[0].decode("utf-8", errors="replace").strip() if result else ""
        if not line:
            code = proc.poll()
            raise RuntimeError(
                f"quicksand-net exited before ready (code={code}). Log:\n{self._read_log()}"
            )

        # Ensure the stdin config writer has also finished within the same deadline.
        config_thread.join(timeout=max(0.0, deadline - time.monotonic()))
        if config_thread.is_alive():
            raise TimeoutError(
                f"quicksand-net config delivery did not complete within {timeout:.1f}s. "
                f"Log:\n{self._read_log()}"
            )
        with self._lifecycle_lock:
            if self._config_thread is config_thread:
                self._config_thread = None

        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"Malformed readiness output from quicksand-net ({line!r}). "
                f"Log:\n{self._read_log()}"
            ) from exc
        if not isinstance(parsed, dict):
            raise RuntimeError(f"Unexpected readiness payload from quicksand-net: {parsed!r}")
        return parsed

    def _read_log(self, max_bytes: int = 4096) -> str:
        if not self._log_path.is_file():
            return "(empty)"
        try:
            with self._log_path.open("rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - max_bytes))
                data = f.read(max_bytes)
            return data.decode("utf-8", errors="replace").strip() or "(empty)"
        except OSError:
            return "(unreadable)"

    def stop(self) -> None:
        """Stop ``quicksand-net`` and remove temporary config/socket files."""
        with self._lifecycle_lock:
            self._stopped = True
            proc = self._proc
            self._proc = None
            config_thread = self._config_thread
            self._config_thread = None
            ready_thread = self._ready_thread
            self._ready_thread = None
            socket_path = self._socket_path
            socket_identity = self._socket_identity
            self._socket_path = None
            self._socket_identity = None
            socket_temp_dir = self._socket_temp_dir
            self._socket_temp_dir = None
            self._policy_ingress.clear()
            self._endpoint = None
            self._control_addr = None

        if proc is not None:
            # If startup was cancelled or timed out after the child bound the
            # Unix socket but before READY recorded its inode, verify ownership
            # via kernel peer credentials while the child is still alive so we
            # can safely unlink it afterwards without risking an unverified path.
            proc_pid = getattr(proc, "pid", None)
            if (
                socket_path is not None
                and socket_identity is None
                and isinstance(proc_pid, int)
                and proc.poll() is None
            ):
                socket_identity = _probe_listening_socket_identity(socket_path, proc_pid)

            # Close stdin before terminate() ONLY when no startup config writer
            # thread is registered (closing a BufferedWriter while another thread
            # may hold or acquire its internal lock can deadlock). When
            # config_thread is present, terminate/kill the child first so broken
            # pipes wake both startup threads before joining and closing pipes.
            stdin_closed = False
            if proc.stdin is not None and config_thread is None:
                with contextlib.suppress(OSError):
                    proc.stdin.close()
                stdin_closed = True
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    proc.terminate()
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(OSError):
                        proc.kill()
                    with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                        proc.wait(timeout=2.0)
            if config_thread is not None and config_thread.is_alive():
                config_thread.join(timeout=2.0)
            if ready_thread is not None and ready_thread.is_alive():
                ready_thread.join(timeout=2.0)
            if (
                proc.stdin is not None
                and not stdin_closed
                and (config_thread is None or not config_thread.is_alive())
            ):
                with contextlib.suppress(OSError):
                    proc.stdin.close()
            if proc.stdout is not None and (ready_thread is None or not ready_thread.is_alive()):
                with contextlib.suppress(OSError):
                    proc.stdout.close()

        # Only unlink the exact socket inode we observed at readiness so a
        # replaced path or pre-existing file is never deleted.
        if socket_path is not None and socket_identity is not None:
            with contextlib.suppress(OSError):
                st = os.lstat(socket_path)
                if stat.S_ISSOCK(st.st_mode) and (st.st_dev, st.st_ino) == socket_identity:
                    socket_path.unlink()

        # Remove the fallback socket directory only if it is now empty so any
        # replaced socket or unexpected file inside it is never deleted.
        if socket_temp_dir is not None:
            with contextlib.suppress(OSError):
                socket_temp_dir.rmdir()

    # ------------------------------------------------------------------
    # Control API client
    # ------------------------------------------------------------------

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._token}"}

    def authorize_qemu_peer(self, pid: int, *, timeout: float = 5.0) -> None:
        """Register the per-sandbox QEMU/reaper ancestor PID allowed to attach.

        Must be called once after spawning this sandbox's VM process when
        ``qemu_defer_peer_auth`` is enabled so sibling sandboxes under the same
        Python orchestrator cannot connect to this sidecar's stream listener.
        """
        if pid <= 0:
            raise ValueError(f"QEMU peer pid must be > 0, got {pid}")
        with httpx.Client(
            base_url=self.control_url,
            headers=self._headers(),
            timeout=timeout,
            trust_env=False,
        ) as client:
            resp = client.put("/qemu-peer", json={"pid": pid})
        if resp.status_code >= 400:
            detail = resp.text.strip()
            with contextlib.suppress(json.JSONDecodeError):
                parsed = resp.json()
                if isinstance(parsed, dict) and "error" in parsed:
                    detail = str(parsed["error"])
            raise _NetStackHTTPError(
                f"quicksand-net PUT /qemu-peer failed ({resp.status_code}): {detail}",
                status_code=resp.status_code,
            )

    async def _request(
        self, method: str, path: str, *, json_body: dict[str, Any] | None = None
    ) -> Any:
        # Disable proxy environment inheritance so HTTP_PROXY/ALL_PROXY cannot
        # intercept loopback control traffic or exfiltrate the bearer token.
        async with httpx.AsyncClient(
            base_url=self.control_url,
            headers=self._headers(),
            timeout=10.0,
            trust_env=False,
        ) as client:
            if json_body is not None:
                resp = await client.request(
                    method,
                    path,
                    content=json.dumps(json_body, separators=(",", ":")).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
            else:
                resp = await client.request(method, path)
        if resp.status_code >= 400:
            detail = resp.text.strip()
            with contextlib.suppress(json.JSONDecodeError):
                parsed = resp.json()
                if isinstance(parsed, dict) and "error" in parsed:
                    detail = str(parsed["error"])
            raise _NetStackHTTPError(
                f"quicksand-net {method} {path} failed ({resp.status_code}): {detail}",
                status_code=resp.status_code,
            )
        if not resp.content:
            return None
        return resp.json()

    async def get_policy_generation(self) -> int:
        """Return the latest policy generation committed on ``quicksand-net``."""
        data = await self._request("GET", "/policy")
        if not isinstance(data, dict) or not isinstance(data.get("generation"), int):
            raise RuntimeError(f"Unexpected GET /policy payload: {data!r}")
        return int(data["generation"])

    def _apply_observed_generation(self, observed: int) -> None:
        """Advance local generation state from a sidecar-observed policy generation."""
        self._committed_policy_generation = max(self._committed_policy_generation, observed)
        self._attempted_policy_generation = max(self._attempted_policy_generation, observed)
        committed_policy = self._pending_policies.get(observed)
        if committed_policy is not None:
            self._policy = _with_ingress(committed_policy, tuple(self._policy_ingress.values()))
        # Any pending policy at or below the observed generation either just
        # committed or was superseded (the sidecar rejects older generations
        # with 409). Keep entries > observed because a delayed in-flight
        # PUT /policy may still commit afterwards.
        for gen in [g for g in self._pending_policies if g <= observed]:
            del self._pending_policies[gen]
        for rid, del_gen in list(self._uncertain_unscoped_delete_gens.items()):
            if observed > del_gen:
                del self._uncertain_unscoped_delete_gens[rid]

    def _record_ingress_instance_ids(self, items: list[Any], *, replace: bool = False) -> None:
        """Record server-assigned listener instance IDs from sidecar JSON payloads."""
        extracted: dict[str, str] = {}
        for item in items:
            if not isinstance(item, dict):
                continue
            rid = item.get("id")
            inst_id = item.get("instance_id")
            if isinstance(rid, str) and rid and isinstance(inst_id, str) and inst_id:
                extracted[rid] = inst_id
        if replace:
            self._ingress_instance_ids = extracted
        else:
            self._ingress_instance_ids.update(extracted)

    async def _reconcile_pending_policy(self) -> None:
        """Reconcile local policy state after an unacknowledged ``PUT /policy``."""
        if not self._pending_policies:
            return
        committed = await self.get_policy_generation()
        self._apply_observed_generation(committed)

    def _sync_policy_ingress_from_live(
        self, live_by_id: dict[str, IngressBinding], *, observed_gen: int
    ) -> None:
        """Align cached policy-managed ingress rules with live sidecar bindings.

        Unacknowledged ingress operations stay marked uncertain until either
        their intended live state is observed or live bindings are read at a
        strictly newer sidecar policy generation that fences any delayed
        same-generation mutation.
        """
        reconciled: dict[str, IngressRule] = {}
        for rid, prev in self._policy_ingress.items():
            live = live_by_id.get(rid)
            if live is not None:
                op = self._uncertain_ingress_ops.get(rid)
                if _binding_matches_rule(live, prev):
                    reconciled[rid] = prev
                elif (
                    op is not None
                    and op.requested_rule is not None
                    and _binding_matches_rule(live, op.requested_rule)
                ):
                    reconciled[rid] = op.requested_rule
                else:
                    reconciled[rid] = _rule_from_binding(live)
        for rid in sorted(self._managed_policy_ids):
            if rid in reconciled:
                continue
            live = live_by_id.get(rid)
            if live is not None:
                op = self._uncertain_ingress_ops.get(rid)
                if (
                    op is not None
                    and op.requested_rule is not None
                    and _binding_matches_rule(live, op.requested_rule)
                ):
                    reconciled[rid] = op.requested_rule
                else:
                    reconciled[rid] = _rule_from_binding(live)
        self._policy_ingress = reconciled

        for rid, op in list(self._uncertain_ingress_ops.items()):
            if (
                (op.policy_generation > 0 and observed_gen > op.policy_generation)
                or (op.expected == "present" and rid in live_by_id)
                or (op.expected == "absent" and rid not in live_by_id)
            ):
                del self._uncertain_ingress_ops[rid]

    def _reconcile_uncertain_extra_ingress(
        self,
        all_live_by_id: dict[str, IngressBinding],
        *,
        observed_gen: int,
    ) -> None:
        """Reconcile unacknowledged extra/host-forward removals against live bindings.

        Absence from ``GET /ingress`` settles a removal immediately because the
        deleted binding is gone. Presence at the same policy generation does NOT
        settle an uncertain removal — the lost ``DELETE`` may still commit later
        until a strictly newer policy generation (``observed_gen > del_gen``)
        fences it on the sidecar.
        """
        self._extra_ingress = [r for r in self._extra_ingress if not r.id or r.id in all_live_by_id]
        for rid, del_gen in list(self._uncertain_extra_removals.items()):
            if rid not in all_live_by_id or (del_gen > 0 and observed_gen > del_gen):
                del self._uncertain_extra_removals[rid]

    async def _refresh_policy_locked(self) -> NetworkPolicy:
        """Reconcile local policy and ingress state while ``self._control_lock`` is held."""
        observed = await self.get_policy_generation()
        self._apply_observed_generation(observed)
        if (
            self._managed_policy_ids
            or self._policy_ingress
            or self._uncertain_ingress_ops
            or self._pending_ingress_removals
            or self._uncertain_extra_removals
        ):
            all_live = await self._list_all_ingress()
            all_live_by_id = {b.id: b for b in all_live}
            if self._uncertain_extra_removals:
                self._reconcile_uncertain_extra_ingress(all_live_by_id, observed_gen=observed)
            live_by_id = {
                b.id: b for b in all_live if not b.id.startswith(_INTERNAL_INGRESS_PREFIX)
            }
            self._sync_policy_ingress_from_live(live_by_id, observed_gen=observed)
            self._policy = _with_ingress(self._policy, tuple(self._policy_ingress.values()))
            if self._pending_ingress_removals:
                # Absence from GET /ingress does not fence an in-flight POST
                # bind on the sidecar (GET lists published rules, not pending
                # binds). Keep these IDs pending until a compensating DELETE
                # acknowledges removal or fences the pending add.
                unresolved = ", ".join(sorted(self._pending_ingress_removals))
                raise RuntimeError(
                    f"Unresolved ingress rollback: listener(s) [{unresolved}] may remain "
                    "active or pending on quicksand-net; call remove_ingress(), "
                    "list_ingress(), or update() to reconcile removal."
                )
        return self._policy

    async def refresh_policy(self) -> NetworkPolicy:
        """Query ``quicksand-net`` and reconcile local policy state (read-only).

        Reconciles any unacknowledged policy generations via ``GET /policy``
        and refreshes policy-managed ingress bindings via ``GET /ingress``
        without mutating sidecar state. If an unacknowledged update with a
        higher generation or a same-generation ingress mutation may still be
        in flight, :attr:`policy` remains uncertain until the intended state
        is observed or a new :meth:`update_policy` fences it.
        """
        async with self._control_lock:
            return await self._refresh_policy_locked()

    async def _list_all_ingress(self) -> list[IngressBinding]:
        """Return all active sidecar listeners, including internal bindings."""
        data = await self._request("GET", "/ingress")
        items = data.get("ingress", []) if isinstance(data, dict) else []
        if isinstance(items, list):
            self._record_ingress_instance_ids(items, replace=True)
        return [IngressBinding.model_validate(item) for item in items]

    async def update_policy(self, policy: NetworkPolicy) -> None:
        """Replace egress rules atomically and reconcile policy-declared ingress rules.

        Egress rules are swapped atomically via ``PUT /policy`` first (fencing
        prior policy generations). Policy-declared ingress changes are then
        reconciled via ``DELETE``/``POST /ingress``; if an ingress step fails
        (e.g. ``EADDRINUSE`` or a transport error), the new egress rules remain
        active and removed listeners are not rolled back. Inspect
        :meth:`list_ingress` / :meth:`refresh_policy` or re-apply
        :meth:`update_policy` after a failure.
        """
        if not policy.enabled:
            raise ValueError(
                "Cannot switch a running sandbox to NetworkPolicy.NONE (the VM NIC cannot be "
                "unplugged at runtime); use NetworkPolicy.MOUNTS_ONLY to block all egress."
            )
        async with self._control_lock:
            if self._pending_ingress_removals:
                await self._reconcile_pending_removals()
            if self._pending_policies:
                await self._reconcile_pending_policy()

            live_by_id: dict[str, IngressBinding] = {}
            all_live_by_id: dict[str, IngressBinding] = {}
            unmanaged_live_ids: set[str] = set()
            live_fetched = False

            if self._uncertain_extra_removals:
                # A prior remove_ingress() on an extra/host-forward binding did
                # not receive a definitive response; refresh live bindings first
                # so already-deleted host forwards no longer block ID or port
                # reuse. Entries still present at the same generation remain
                # uncertain until PUT /policy commits next_gen and fences them.
                observed_gen = self._committed_policy_generation
                if observed_gen <= 0 and self._control_addr is not None:
                    observed_gen = await self.get_policy_generation()
                    self._apply_observed_generation(observed_gen)
                all_live = await self._list_all_ingress()
                live_fetched = True
                all_live_by_id = {b.id: b for b in all_live}
                live_by_id = {
                    b.id: b for b in all_live if not b.id.startswith(_INTERNAL_INGRESS_PREFIX)
                }
                unmanaged_live_ids = set(live_by_id) - self._managed_policy_ids
                self._reconcile_uncertain_extra_ingress(all_live_by_id, observed_gen=observed_gen)

            reserved_ids = {r.id for r in self._extra_ingress if r.id}
            for rule in policy.ingress:
                if rule.id and rule.id in reserved_ids:
                    raise ValueError(
                        f"Ingress rule id {rule.id!r} collides with a reserved host-forward binding"
                    )

            if not live_fetched and (self._managed_policy_ids or policy.ingress):
                # Inspect live sidecar bindings BEFORE PUT /policy so explicit ID
                # collisions and fixed-bind conflicts with retained/unmanaged
                # bindings fail fast without partially mutating egress or tearing
                # down existing listeners.
                all_live = await self._list_all_ingress()
                live_fetched = True
                all_live_by_id = {b.id: b for b in all_live}
                live_by_id = {
                    b.id: b for b in all_live if not b.id.startswith(_INTERNAL_INGRESS_PREFIX)
                }
                unmanaged_live_ids = set(live_by_id) - self._managed_policy_ids
                self._extra_ingress = [
                    r for r in self._extra_ingress if not r.id or r.id in all_live_by_id
                ]
                reserved_ids = {r.id for r in self._extra_ingress if r.id}

            if live_fetched:
                for rule in policy.ingress:
                    if rule.id and rule.id in unmanaged_live_ids:
                        raise _NetStackHTTPError(
                            f"quicksand-net POST /ingress failed (409): "
                            f"ingress rule id {rule.id!r} already exists",
                            status_code=409,
                        )

            existing_ingress: dict[str, IngressRule] = {}
            for rid, prev_rule in self._policy_ingress.items():
                live = live_by_id.get(rid)
                if not live_fetched or (
                    live is not None and _binding_matches_rule(live, prev_rule)
                ):
                    existing_ingress[rid] = prev_rule
            if live_fetched:
                for rid, op in self._uncertain_ingress_ops.items():
                    if rid in existing_ingress or op.requested_rule is None:
                        continue
                    live = live_by_id.get(rid)
                    if live is not None and _binding_matches_rule(live, op.requested_rule):
                        existing_ingress[rid] = op.requested_rule

            desired = _assign_policy_ingress_ids(
                policy.ingress,
                reserved_ids | unmanaged_live_ids,
                existing=existing_ingress,
            )

            # Preflight fixed host bind conflicts against all retained unmanaged,
            # host-forward, internal, and unchanged-managed bindings (as well as
            # pairwise within policy.ingress) while allowing multiple ephemeral
            # host_port=0 rules.
            retained_binds: list[tuple[str, str, int, str]] = []
            retained_ids: set[str] = set()
            for b in all_live_by_id.values():
                if b.id not in self._managed_policy_ids:
                    retained_binds.append((b.id, b.host_address, b.host_port, b.protocol))
                    retained_ids.add(b.id)
                else:
                    target_rule = desired.get(b.id)
                    prev_rule = self._policy_ingress.get(b.id)
                    unchanged = (
                        target_rule is not None
                        and _binding_matches_rule(b, target_rule)
                        and (prev_rule is None or prev_rule == target_rule)
                    )
                    if unchanged:
                        retained_binds.append((b.id, b.host_address, b.host_port, b.protocol))
                        retained_ids.add(b.id)
            if not live_fetched:
                for extra in self._extra_ingress:
                    if extra.id and extra.id in retained_ids:
                        continue
                    if extra.host_port != 0:
                        retained_binds.append(
                            (extra.id, extra.host_address, extra.host_port, extra.protocol)
                        )
                agent_id = f"{_INTERNAL_INGRESS_PREFIX}agent"
                if self._agent_port is not None and agent_id not in retained_ids:
                    retained_binds.append(
                        (agent_id, NetworkConstants.LOCALHOST, self._agent_port, "tcp")
                    )

            policy_fixed_conflict = check_fixed_bind_conflicts(
                [(r.host_address, r.host_port, r.protocol) for r in policy.ingress]
            )
            if policy_fixed_conflict is not None:
                (prev_addr, prev_port, prev_proto), (addr, port, proto) = policy_fixed_conflict
                raise ValueError(
                    f"Duplicate ingress listener on {proto}://{addr}:{port} "
                    f"(conflicts with {prev_proto}://{prev_addr}:{prev_port})"
                )
            for new_id, rule in desired.items():
                if rule.host_port == 0:
                    continue
                for prev_id, prev_addr, prev_port, prev_proto in retained_binds:
                    if prev_id and prev_id == new_id:
                        continue
                    if (
                        prev_port == rule.host_port
                        and prev_proto == rule.protocol
                        and bind_addresses_overlap(prev_addr, rule.host_address)
                    ):
                        raise ValueError(
                            f"Ingress listener on {rule.protocol}://"
                            f"{rule.host_address}:{rule.host_port} conflicts with "
                            f"existing listener on {prev_proto}://{prev_addr}:{prev_port}"
                        )

            next_gen = max(self._committed_policy_generation, self._attempted_policy_generation) + 1
            self._attempted_policy_generation = next_gen
            self._pending_policies[next_gen] = policy
            try:
                await self._request(
                    "PUT",
                    "/policy",
                    json_body=_serialize_policy(policy, generation=next_gen),
                )
            except _NetStackHTTPError:
                # Definite sidecar rejection: next_gen did not commit, so drop
                # only next_gen and keep any earlier unacknowledged generations
                # intact until reconciled or superseded.
                self._pending_policies.pop(next_gen, None)
                raise
            # Ack received: record committed generation, drop all pending markers
            # <= next_gen (sidecar rejects older generations), and reflect newly
            # applied egress immediately so any subsequent ingress failure or
            # cancellation never leaves stack.policy.egress stale.
            self._apply_observed_generation(next_gen)
            self._policy = _with_ingress(policy, tuple(self._policy_ingress.values()))

            if (
                self._managed_policy_ids
                or desired
                or self._uncertain_ingress_ops
                or self._uncertain_extra_removals
            ):
                try:
                    # Re-read live bindings AFTER PUT /policy committed next_gen:
                    # because Go fences policy-managed POST/DELETE mutations under
                    # PolicyEngine's read lock, any in-flight mutation from an older
                    # generation either already published before PUT /policy (and is
                    # present here) or will fail with 409 Conflict without publishing.
                    post_fence_live = await self._list_all_ingress()
                    if self._uncertain_extra_removals:
                        self._reconcile_uncertain_extra_ingress(
                            {b.id: b for b in post_fence_live},
                            observed_gen=next_gen,
                        )
                    live_by_id = {
                        b.id: b
                        for b in post_fence_live
                        if not b.id.startswith(_INTERNAL_INGRESS_PREFIX)
                    }
                    self._sync_policy_ingress_from_live(live_by_id, observed_gen=next_gen)

                    # Reconcile every managed policy ingress ID against the sidecar's
                    # post-fence live bindings so lost POST/DELETE acknowledgements or
                    # prior cancellations never leak or drift out of sync.
                    for old_id in list(self._managed_policy_ids):
                        live = live_by_id.get(old_id)
                        if live is None:
                            self._policy_ingress.pop(old_id, None)
                            if old_id not in desired:
                                self._managed_policy_ids.discard(old_id)
                            continue
                        target_rule = desired.get(old_id)
                        prev_rule = self._policy_ingress.get(old_id)
                        unchanged = (
                            target_rule is not None
                            and _binding_matches_rule(live, target_rule)
                            and (prev_rule is None or prev_rule == target_rule)
                        )
                        if unchanged:
                            assert target_rule is not None
                            self._policy_ingress[old_id] = target_rule
                            continue
                        encoded = urllib.parse.quote(old_id, safe="")
                        self._uncertain_ingress_ops[old_id] = _UncertainIngressOp(
                            "absent", next_gen
                        )
                        inst_id = self._ingress_instance_ids.get(old_id, "")
                        del_params = [f"policy_generation={next_gen}"]
                        if inst_id:
                            del_params.append(f"instance_id={urllib.parse.quote(inst_id, safe='')}")
                        try:
                            await self._request(
                                "DELETE",
                                f"/ingress/{encoded}?{'&'.join(del_params)}",
                            )
                        except _NetStackHTTPError:
                            self._uncertain_ingress_ops.pop(old_id, None)
                            raise
                        except BaseException:
                            if not inst_id:
                                self._uncertain_unscoped_delete_gens[old_id] = max(
                                    self._uncertain_unscoped_delete_gens.get(old_id, 0), next_gen
                                )
                            raise
                        if inst_id and self._ingress_instance_ids.get(old_id) == inst_id:
                            del self._ingress_instance_ids[old_id]
                        self._uncertain_ingress_ops.pop(old_id, None)
                        live_by_id.pop(old_id, None)
                        self._policy_ingress.pop(old_id, None)
                        if old_id not in desired:
                            self._managed_policy_ids.discard(old_id)

                    # Add new or modified policy-managed ingress rules, binding
                    # fixed host ports before ephemeral (host_port == 0) ones so
                    # an OS-assigned ephemeral port cannot claim a fixed port
                    # requested later in the same update.
                    ordered_desired = sorted(
                        desired.items(),
                        key=lambda item: item[1].host_port == 0,
                    )
                    for new_id, new_rule in ordered_desired:
                        if self._policy_ingress.get(new_id) == new_rule and new_id in live_by_id:
                            continue
                        if new_id in live_by_id and new_id not in self._managed_policy_ids:
                            raise _NetStackHTTPError(
                                f"quicksand-net POST /ingress failed (409): "
                                f"ingress rule id {new_id!r} already exists",
                                status_code=409,
                            )
                        # Record ownership BEFORE POST so a lost response or cancellation
                        # still reconciles the sidecar listener on the next update_policy().
                        # If the sidecar returns a definite HTTP 4xx/5xx rejection, discard
                        # ownership immediately so a later dynamic add_ingress(new_id) is
                        # never mistakenly deleted by policy reconciliation.
                        self._managed_policy_ids.add(new_id)
                        self._uncertain_ingress_ops[new_id] = _UncertainIngressOp(
                            "present", next_gen, requested_rule=new_rule
                        )
                        self._warn_open_ingress(new_rule, new_id)
                        try:
                            created_data = await self._request(
                                "POST",
                                "/ingress",
                                json_body=_serialize_ingress(
                                    new_rule,
                                    rule_id=new_id,
                                    policy_generation=next_gen,
                                ),
                            )
                        except _NetStackHTTPError:
                            self._managed_policy_ids.discard(new_id)
                            self._uncertain_ingress_ops.pop(new_id, None)
                            raise
                        self._record_ingress_instance_ids([created_data])
                        self._uncertain_ingress_ops.pop(new_id, None)
                        self._policy_ingress[new_id] = new_rule
                    # Preserve declaration order in _policy_ingress.
                    self._policy_ingress = {
                        rid: self._policy_ingress[rid]
                        for rid in desired
                        if rid in self._policy_ingress
                    }
                    self._uncertain_ingress_ops.clear()
                except BaseException:
                    reordered = {
                        rid: self._policy_ingress[rid]
                        for rid in desired
                        if rid in self._policy_ingress
                    }
                    for rid, rule in self._policy_ingress.items():
                        if rid not in reordered:
                            reordered[rid] = rule
                    self._policy_ingress = reordered
                    self._policy = _with_ingress(policy, tuple(self._policy_ingress.values()))
                    raise
            else:
                self._uncertain_ingress_ops.clear()

            self._policy = policy

    async def add_ingress(self, rule: IngressRule) -> IngressBinding:
        """Open a new host-to-guest ingress listener dynamically.

        Assigns a deterministic client-owned ID before ``POST /ingress`` when
        ``rule.id`` is empty so a transport timeout, dropped response, or task
        cancellation can be reconciled or rolled back without leaking an
        orphaned listener.
        """
        async with self._control_lock:
            if self._pending_ingress_removals:
                await self._reconcile_pending_removals()
            generated_id = not rule.id
            effective_id = rule.id or f"ing-{secrets.token_hex(6)}"
            del_gen = self._uncertain_unscoped_delete_gens.get(effective_id)
            if del_gen is not None:
                if self._committed_policy_generation <= del_gen and self._control_addr is not None:
                    observed = await self.get_policy_generation()
                    self._apply_observed_generation(observed)
                    del_gen = self._uncertain_unscoped_delete_gens.get(effective_id)
                if del_gen is not None:
                    raise RuntimeError(
                        f"Cannot reuse ingress rule id {effective_id!r} while an unscoped "
                        "DELETE may still be in flight at the current policy generation; "
                        "call update_policy() to advance the policy generation first."
                    )
            op_id = f"op-{secrets.token_hex(8)}"
            self._warn_open_ingress(rule, effective_id)
            rollback_path = self._rollback_ingress_path(effective_id, op_id)
            payload = _serialize_ingress(rule, rule_id=effective_id, operation_id=op_id)
            binding: IngressBinding | None = None
            # Track pending rollback unconditionally before issuing POST: because
            # rollback DELETE passes operation_id + match_operation=1, it fences
            # delayed unreserved POSTs and deletes only a listener created by this
            # operation without ever touching a pre-existing caller binding with
            # the same explicit ID — even if cancelled during exception recovery.
            self._pending_ingress_removals[effective_id] = op_id
            post_task = asyncio.ensure_future(self._request("POST", "/ingress", json_body=payload))
            try:
                data = await asyncio.shield(post_task)
                binding = IngressBinding.model_validate(data)
                self._record_ingress_instance_ids([data])
                self._pending_ingress_removals.pop(effective_id, None)
            except asyncio.CancelledError:
                # Shield POST to its definitive outcome so we know whether we
                # created effective_id or hit an ambiguous transport failure
                # (roll back & fence op_id) vs a definite HTTP rejection.
                while not post_task.done():
                    with contextlib.suppress(BaseException):
                        await asyncio.shield(post_task)
                should_rollback = False
                try:
                    post_task.result()
                    should_rollback = True
                except _NetStackHTTPError:
                    # Definite HTTP rejection (e.g. 409 Conflict): never delete.
                    should_rollback = False
                    self._pending_ingress_removals.pop(effective_id, None)
                except BaseException:
                    # Ambiguous transport/timeout error: rollback with
                    # operation_id + match_operation=1 fences any delayed POST
                    # without affecting pre-existing bindings.
                    should_rollback = True
                if should_rollback:
                    del_task = asyncio.ensure_future(self._request("DELETE", rollback_path))
                    while not del_task.done():
                        with contextlib.suppress(BaseException):
                            await asyncio.shield(del_task)
                    del_exc: BaseException | None = None
                    deleted_by_rollback = False
                    try:
                        del_task.result()
                        deleted_by_rollback = True
                    except _NetStackHTTPError as exc:
                        if exc.status_code != 404:
                            del_exc = exc
                    except BaseException as exc:
                        del_exc = exc
                    if del_exc is None:
                        self._pending_ingress_removals.pop(effective_id, None)
                        if deleted_by_rollback:
                            self._ingress_instance_ids.pop(effective_id, None)
                    else:
                        self._pending_ingress_removals[effective_id] = op_id
                        logger.error(
                            "Cancelled add_ingress(%r) failed compensating DELETE (%s); "
                            "retained pending removal for reconciliation",
                            effective_id,
                            del_exc,
                        )
                        raise RuntimeError(
                            f"Cancelled add_ingress({effective_id!r}) could not confirm rollback "
                            f"removal: {del_exc}"
                        ) from del_exc
                raise
            except _NetStackHTTPError:
                self._pending_ingress_removals.pop(effective_id, None)
                raise
            except Exception as exc:
                # Transport/timeout error: probe live bindings to see whether the
                # sidecar committed our request before the response was lost.
                # Retain pending removal (scoped to op_id) if probing or the
                # compensating DELETE fails, so delayed unreserved POSTs are
                # fenced once control recovers.
                try:
                    all_live = await self._list_all_ingress()
                except Exception:
                    self._pending_ingress_removals[effective_id] = op_id
                    raise RuntimeError(
                        f"add_ingress({effective_id!r}) status unknown after transport error: {exc}"
                    ) from exc
                live_match = next((b for b in all_live if b.id == effective_id), None)
                if live_match is not None and generated_id:
                    binding = live_match
                    self._pending_ingress_removals.pop(effective_id, None)
                else:
                    # Send compensating DELETE carrying operation_id + match_operation=1
                    # to fence any unreserved/pending POST for op_id and remove a
                    # listener created by op_id without touching a pre-existing rule.
                    del_exc: BaseException | None = None
                    deleted_by_rollback = False
                    try:
                        await self._request("DELETE", rollback_path)
                        deleted_by_rollback = True
                    except _NetStackHTTPError as derr:
                        if derr.status_code != 404:
                            del_exc = derr
                    except Exception as derr:
                        del_exc = derr
                    if del_exc is None:
                        self._pending_ingress_removals.pop(effective_id, None)
                        if deleted_by_rollback:
                            self._ingress_instance_ids.pop(effective_id, None)
                    else:
                        self._pending_ingress_removals[effective_id] = op_id
                    if live_match is None:
                        raise
                    raise RuntimeError(
                        f"add_ingress({effective_id!r}) failed with ambiguous transport error "
                        f"while a binding with that ID exists on the sidecar: {exc}"
                    ) from exc

            assert binding is not None
            # Dynamic add_ingress() succeeded — guarantee it is treated as
            # caller-managed even if a previous cancelled update_policy() or
            # lost DELETE on a boot-time host_forward left the same ID behind.
            self._managed_policy_ids.discard(binding.id)
            self._uncertain_ingress_ops.pop(binding.id, None)
            self._extra_ingress = [r for r in self._extra_ingress if r.id != binding.id]
            self._uncertain_extra_removals.pop(binding.id, None)
            if self._policy_ingress.pop(binding.id, None) is not None:
                self._policy = _with_ingress(self._policy, tuple(self._policy_ingress.values()))
            return binding

    def _clear_local_ingress_state(
        self,
        rule_id: str,
        *,
        is_extra: bool,
        keep_ownership_tombstone: bool = False,
        observed_gen: int = 0,
        expected_instance_id: str = "",
    ) -> None:
        """Remove a listener from local cached snapshots after confirmed deletion/absence.

        When *keep_ownership_tombstone* is True (used on HTTP 404), *rule_id* is
        retained in ``_managed_policy_ids`` until a newer policy generation confirms
        absence or a caller explicitly reclaims the ID via :meth:`add_ingress`, so a
        delayed same-generation policy-managed POST that publishes late cannot become
        an orphaned caller-managed listener.
        """
        removed = self._policy_ingress.pop(rule_id, None)
        pending_op = self._uncertain_ingress_ops.get(rule_id)
        if not (
            keep_ownership_tombstone
            and pending_op is not None
            and pending_op.expected in ("present", "fenced")
            and (pending_op.policy_generation <= 0 or observed_gen <= pending_op.policy_generation)
        ):
            self._uncertain_ingress_ops.pop(rule_id, None)
        if not keep_ownership_tombstone:
            self._managed_policy_ids.discard(rule_id)
        if is_extra:
            self._extra_ingress = [r for r in self._extra_ingress if r.id != rule_id]
        if removed is not None:
            self._policy = _with_ingress(self._policy, tuple(self._policy_ingress.values()))
        self._pending_ingress_removals.pop(rule_id, None)
        self._uncertain_extra_removals.pop(rule_id, None)
        if (
            not expected_instance_id
            or self._ingress_instance_ids.get(rule_id) == expected_instance_id
        ):
            self._ingress_instance_ids.pop(rule_id, None)

    async def remove_ingress(self, rule_id: str) -> None:
        """Close and remove an active ingress listener by ID."""
        validate_ingress_id(rule_id, allow_empty=False)
        encoded = urllib.parse.quote(rule_id, safe="")
        async with self._control_lock:
            if self._pending_ingress_removals:
                await self._reconcile_pending_removals(exclude_id=rule_id)
            if self._pending_policies:
                await self._reconcile_pending_policy()
            gen = self._committed_policy_generation
            if gen <= 0 and self._control_addr is not None:
                gen = await self.get_policy_generation()
                self._apply_observed_generation(gen)
            is_extra = any(r.id == rule_id for r in self._extra_ingress)
            pending_op_id = self._pending_ingress_removals.get(rule_id)
            inst_id = "" if pending_op_id else self._ingress_instance_ids.get(rule_id, "")
            for attempt in range(3):
                params: list[str] = []
                if gen > 0:
                    params.append(f"policy_generation={gen}")
                if pending_op_id:
                    params.append(f"operation_id={urllib.parse.quote(pending_op_id, safe='')}")
                if inst_id:
                    params.append(f"instance_id={urllib.parse.quote(inst_id, safe='')}")
                path = f"/ingress/{encoded}?{'&'.join(params)}" if params else f"/ingress/{encoded}"
                try:
                    await self._request("DELETE", path)
                    break
                except _NetStackHTTPError as exc:
                    if exc.status_code == 409 and gen > 0 and attempt < 2:
                        # A delayed in-flight PUT /policy may have committed
                        # between GET /policy and DELETE; re-sync generation
                        # and retry if the sidecar advanced past gen.
                        observed = await self.get_policy_generation()
                        self._apply_observed_generation(observed)
                        if observed > gen:
                            gen = observed
                            continue
                    if exc.status_code == 404:
                        # Absence in Go's published rules map is confirmed (e.g. a
                        # previous DELETE succeeded but its response was lost); clear
                        # local snapshots while keeping an ownership tombstone in
                        # _managed_policy_ids until a newer generation confirms absence
                        # or add_ingress() explicitly reclaims the ID.
                        self._clear_local_ingress_state(
                            rule_id,
                            is_extra=is_extra,
                            keep_ownership_tombstone=True,
                            observed_gen=gen,
                            expected_instance_id=inst_id,
                        )
                    raise
                except BaseException:
                    if not inst_id:
                        self._uncertain_unscoped_delete_gens[rule_id] = max(
                            self._uncertain_unscoped_delete_gens.get(rule_id, 0), gen
                        )
                    if is_extra:
                        self._uncertain_extra_removals[rule_id] = max(
                            self._uncertain_extra_removals.get(rule_id, 0), gen
                        )
                    if rule_id in self._managed_policy_ids or rule_id in self._policy_ingress:
                        existing = self._uncertain_ingress_ops.get(rule_id)
                        if (
                            existing is not None
                            and existing.expected in ("present", "fenced")
                            and existing.policy_generation == gen
                        ):
                            self._uncertain_ingress_ops[rule_id] = _UncertainIngressOp(
                                "fenced", gen, requested_rule=existing.requested_rule
                            )
                        else:
                            self._uncertain_ingress_ops[rule_id] = _UncertainIngressOp(
                                "absent", gen
                            )
                    raise
            self._clear_local_ingress_state(
                rule_id, is_extra=is_extra, observed_gen=gen, expected_instance_id=inst_id
            )

    async def list_ingress(self) -> list[IngressBinding]:
        """Return active user-facing ingress listeners."""
        async with self._control_lock:
            if self._pending_ingress_removals:
                await self._reconcile_pending_removals()
            return [
                b
                for b in await self._list_all_ingress()
                if not b.id.startswith(_INTERNAL_INGRESS_PREFIX)
            ]

    async def get_events(self) -> list[NetworkEvent]:
        """Return recent policy audit events recorded by ``quicksand-net``."""
        data = await self._request("GET", "/events")
        items = data.get("events", []) if isinstance(data, dict) else []
        return [NetworkEvent.model_validate(item) for item in items]
