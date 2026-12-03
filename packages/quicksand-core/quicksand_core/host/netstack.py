"""Host-side userspace network stack sidecar manager (``quicksand-net``).

Spawns the static ``quicksand-net`` Go binary (built on gVisor's ``pkg/tcpip``)
and communicates with its authenticated loopback HTTP control API to enforce
egress rules, DNS filtering, fake-IP domain binding, SNI/Host anti-fronting,
SSRF private-network blocking, and source-CIDR-filtered ingress.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import secrets
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import httpx

from .._types import (
    NO_WINDOW_CREATIONFLAGS,
    IngressBinding,
    IngressRule,
    NetworkEvent,
    NetworkPolicy,
)

logger = logging.getLogger("quicksand.netstack")

_INTERNAL_INGRESS_PREFIX = "_quicksand_"
_STARTUP_TIMEOUT_S = 10.0


@dataclass(frozen=True)
class NetStackEndpoint:
    """QEMU ``-netdev stream`` listener endpoint exposed by ``quicksand-net``."""

    network: Literal["unix", "tcp"]
    address: str


def _serialize_policy(policy: NetworkPolicy) -> dict[str, Any]:
    """Serialize a :class:`NetworkPolicy` to ``quicksand-net`` wire JSON."""
    return {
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


def _serialize_ingress(rule: IngressRule) -> dict[str, Any]:
    """Serialize an :class:`IngressRule` to ``quicksand-net`` wire JSON."""
    return {
        "id": rule.id,
        "protocol": rule.protocol,
        "host_address": rule.host_address,
        "host_port": rule.host_port,
        "guest_port": rule.guest_port,
        "allow_from": list(rule.allow_from),
    }


def _resolve_netstack_binary() -> Path:
    """Locate the ``quicksand-net`` binary via the ``quicksand-net`` package."""
    try:
        from quicksand_net import get_binary_path
    except ImportError as exc:
        raise RuntimeError(
            "NetworkPolicy requires the 'quicksand-net' package. "
            "Install with: pip install 'quick-sandbox[net]' (or 'quicksand-net')."
        ) from exc

    return get_binary_path()


class HostNetStack:
    """Manages a per-sandbox ``quicksand-net`` sidecar process and control client."""

    def __init__(
        self,
        policy: NetworkPolicy,
        work_dir: Path,
        *,
        guest_forwards: list[tuple[str, int, str, int]] | None = None,
        extra_ingress: list[IngressRule] | None = None,
        binary_path: Path | None = None,
    ) -> None:
        self._policy = policy
        self._work_dir = work_dir
        self._guest_forwards = list(guest_forwards or [])
        self._extra_ingress = list(extra_ingress or [])
        self._binary_path = binary_path

        self._token = secrets.token_hex(32)
        self._config_path = work_dir / "netstack-config.json"
        self._log_path = work_dir / "netstack.log"
        self._socket_path: Path | None = None

        self._proc: subprocess.Popen[bytes] | None = None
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
        """The currently applied network policy."""
        return self._policy

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _choose_qemu_listen(self) -> str:
        """Choose Unix socket on POSIX (when path fits sun_path) or loopback TCP."""
        if sys.platform != "win32":
            sock_path = self._work_dir / "net.sock"
            if len(str(sock_path).encode("utf-8")) <= 96:
                self._socket_path = sock_path
                return f"unix:{sock_path}"
        return "tcp:127.0.0.1:0"

    def _write_config(self) -> None:
        ingress_specs = [_serialize_ingress(r) for r in self._extra_ingress]
        ingress_specs.extend(_serialize_ingress(r) for r in self._policy.ingress)

        cfg = {
            "qemu_listen": self._choose_qemu_listen(),
            "control_listen": "127.0.0.1:0",
            "control_token": self._token,
            "policy": _serialize_policy(self._policy),
            "guest_forwards": [
                {
                    "guest_ip": g_ip,
                    "guest_port": g_port,
                    "host_addr": h_ip,
                    "host_port": h_port,
                }
                for g_ip, g_port, h_ip, h_port in self._guest_forwards
            ],
            "ingress": ingress_specs,
        }

        self._work_dir.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(cfg, indent=2).encode("utf-8")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        fd = os.open(self._config_path, flags, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(payload)

    def start(self, *, timeout: float = _STARTUP_TIMEOUT_S) -> NetStackEndpoint:
        """Start ``quicksand-net`` and wait for its readiness handshake."""
        if self._proc is not None:
            raise RuntimeError("HostNetStack is already started")

        binary = self._binary_path or _resolve_netstack_binary()
        self._write_config()

        try:
            with self._log_path.open("wb") as log_file:
                self._proc = subprocess.Popen(
                    [str(binary), "-config", str(self._config_path)],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=log_file,
                    creationflags=NO_WINDOW_CREATIONFLAGS,
                )
            ready = self._read_ready_line(timeout)
        except BaseException:
            self.stop()
            raise

        network = ready.get("qemu_network")
        addr = ready.get("qemu_addr")
        ctrl = ready.get("control_addr")
        if network not in ("unix", "tcp") or not isinstance(addr, str) or not isinstance(ctrl, str):
            self.stop()
            raise RuntimeError(f"Invalid readiness handshake from quicksand-net: {ready!r}")

        self._endpoint = NetStackEndpoint(network=network, address=addr)
        self._control_addr = ctrl
        logger.debug(
            "quicksand-net started: qemu=%s:%s control=%s",
            network,
            addr,
            ctrl,
        )
        return self._endpoint

    def _read_ready_line(self, timeout: float) -> dict[str, Any]:
        assert self._proc is not None and self._proc.stdout is not None
        stdout = self._proc.stdout
        result: list[bytes] = []
        error: list[BaseException] = []

        def _reader() -> None:
            try:
                result.append(stdout.readline())
            except BaseException as exc:
                error.append(exc)

        thread = threading.Thread(target=_reader, name="quicksand-net-ready", daemon=True)
        thread.start()
        thread.join(timeout=timeout)

        if thread.is_alive():
            raise TimeoutError(
                f"quicksand-net did not report readiness within {timeout:.1f}s. "
                f"Log:\n{self._read_log()}"
            )
        if error:
            raise RuntimeError(f"Failed reading quicksand-net readiness: {error[0]}") from error[0]

        line = result[0].decode("utf-8", errors="replace").strip() if result else ""
        if not line:
            code = self._proc.poll()
            raise RuntimeError(
                f"quicksand-net exited before ready (code={code}). Log:\n{self._read_log()}"
            )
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
            data = self._log_path.read_bytes()[-max_bytes:]
            return data.decode("utf-8", errors="replace").strip() or "(empty)"
        except OSError:
            return "(unreadable)"

    def stop(self) -> None:
        """Stop ``quicksand-net`` and remove temporary config/socket files."""
        proc = self._proc
        self._proc = None
        if proc is not None:
            if proc.stdin is not None:
                with contextlib.suppress(OSError):
                    proc.stdin.close()
            if proc.stdout is not None:
                with contextlib.suppress(OSError):
                    proc.stdout.close()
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

        if self._socket_path is not None:
            with contextlib.suppress(OSError):
                self._socket_path.unlink()
            self._socket_path = None

        with contextlib.suppress(OSError):
            self._config_path.unlink()

        self._endpoint = None
        self._control_addr = None

    # ------------------------------------------------------------------
    # Control API client
    # ------------------------------------------------------------------

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._token}"}

    async def _request(
        self, method: str, path: str, *, json_body: dict[str, Any] | None = None
    ) -> Any:
        async with httpx.AsyncClient(
            base_url=self.control_url,
            headers=self._headers(),
            timeout=10.0,
        ) as client:
            resp = await client.request(method, path, json=json_body)
        if resp.status_code >= 400:
            detail = resp.text.strip()
            with contextlib.suppress(json.JSONDecodeError):
                parsed = resp.json()
                if isinstance(parsed, dict) and "error" in parsed:
                    detail = str(parsed["error"])
            raise RuntimeError(
                f"quicksand-net {method} {path} failed ({resp.status_code}): {detail}"
            )
        if not resp.content:
            return None
        return resp.json()

    async def update_policy(self, policy: NetworkPolicy) -> None:
        """Atomically replace egress rules and policy flags on the running stack."""
        await self._request("PUT", "/policy", json_body=_serialize_policy(policy))
        self._policy = policy

    async def add_ingress(self, rule: IngressRule) -> IngressBinding:
        """Open a new host-to-guest ingress listener dynamically."""
        data = await self._request("POST", "/ingress", json_body=_serialize_ingress(rule))
        return IngressBinding.model_validate(data)

    async def remove_ingress(self, rule_id: str) -> None:
        """Close and remove an active ingress listener by ID."""
        await self._request("DELETE", f"/ingress/{rule_id}")

    async def list_ingress(self) -> list[IngressBinding]:
        """Return active user-facing ingress listeners."""
        data = await self._request("GET", "/ingress")
        items = data.get("ingress", []) if isinstance(data, dict) else []
        return [
            IngressBinding.model_validate(item)
            for item in items
            if not str(item.get("id", "")).startswith(_INTERNAL_INGRESS_PREFIX)
        ]

    async def get_events(self) -> list[NetworkEvent]:
        """Return recent policy audit events recorded by ``quicksand-net``."""
        data = await self._request("GET", "/events")
        items = data.get("events", []) if isinstance(data, dict) else []
        return [NetworkEvent.model_validate(item) for item in items]
