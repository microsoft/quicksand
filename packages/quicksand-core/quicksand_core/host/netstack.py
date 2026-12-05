"""Host-side userspace network stack sidecar manager (``quicksand-net``).

Organized into three focused layers:
- :class:`NetStackProcess`: subprocess spawn, stdin config delivery, readiness
  handshake (Protocol v4), private Unix socket ownership & cleanup.
- :class:`NetStackClient`: authenticated loopback HTTP client (``trust_env=False``)
  for ``/qemu-peer``, ``/state``, ``/policy``, ``/forwards``, and ``/events``.
- :class:`HostNetStack`: serialized runtime coordinator combining the process,
  control client, and atomic policy/forward mutations.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import logging
import os
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import httpx

from .._types import (
    NO_WINDOW_CREATIONFLAGS,
    Egress,
    Forward,
    ForwardBinding,
    Ingress,
    NetworkConstants,
    NetworkEvent,
    NetworkPolicy,
    NetworkProtocol,
    RuleAction,
    validate_forward_id,
)
from ._unix_socket import probe_listening_socket_identity

logger = logging.getLogger("quicksand.netstack")

_INTERNAL_INGRESS_PREFIX = "_quicksand_"
_STARTUP_TIMEOUT_S = 10.0
_EXPECTED_PROTOCOL_VERSION = 4
_MAX_INFLIGHT_PUTS = 16


@dataclass(frozen=True)
class NetStackEndpoint:
    """QEMU ``-netdev stream`` listener endpoint exposed by ``quicksand-net``."""

    network: Literal["unix", "tcp"]
    address: str


@dataclass(frozen=True)
class NetStackSnapshot:
    """Authoritative committed state returned by ``quicksand-net``."""

    generation: int
    policy: NetworkPolicy
    forwards: tuple[ForwardBinding, ...]
    mutation_id: str = ""
    forward_epoch: int = 1


@dataclass(frozen=True)
class _PendingRuleRollback:
    """Deferred rollback for an ambiguous scoped ``PUT /state``."""

    expected_gen: int
    mutation_id: str
    prev_policy: NetworkPolicy
    prev_tokens: tuple[object, ...]


@dataclass(frozen=True)
class _PendingRuleRemoval:
    """Deferred occurrence-scoped rule removal after an ambiguous exit/cancel error."""

    token: object
    mutation_id: str


@dataclass(frozen=True)
class _PendingForwardRollback:
    """Deferred rollback for an ambiguous scoped forward creation or removal."""

    forward_id: str
    instance_id: str
    fence_epoch: int = 0


class NetStackHTTPError(RuntimeError):
    """Raised when the ``quicksand-net`` control API returns an HTTP 4xx/5xx error."""

    def __init__(self, message: str, *, status_code: int) -> None:
        super().__init__(message)
        self.status_code = status_code


# ---------------------------------------------------------------------------
# Wire serialization helpers (Protocol v4)
# ---------------------------------------------------------------------------


def _serialize_policy(policy: NetworkPolicy, *, generation: int = 0) -> dict[str, Any]:
    """Serialize a :class:`NetworkPolicy` to ``quicksand-net`` Protocol v4 JSON."""
    payload: dict[str, Any] = {
        "default_egress": policy.default_egress.value,
        "default_ingress": policy.default_ingress.value,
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
        "ingress": [
            {
                "action": r.action.value,
                "cidrs": list(r.cidrs),
                "ports": list(r.ports),
                "protocol": r.protocol.value,
            }
            for r in policy.ingress
        ],
    }
    if policy.nat64_prefixes:
        payload["nat64_prefixes"] = list(policy.nat64_prefixes)
    if generation > 0:
        payload["generation"] = generation
    return payload


def _deserialize_policy(raw: dict[str, Any]) -> NetworkPolicy:
    """Deserialize ``quicksand-net`` ``PolicyConfig`` JSON into :class:`NetworkPolicy`."""
    egress_rules = [
        Egress(
            action=RuleAction(item.get("action") or "allow"),
            domains=item.get("domains") or (),
            cidrs=item.get("cidrs") or (),
            ports=item.get("ports") or (),
            protocol=NetworkProtocol(item.get("protocol") or "any"),
        )
        for item in (raw.get("egress") or ())
    ]
    ingress_rules = [
        Ingress(
            action=RuleAction(item.get("action") or "allow"),
            cidrs=item.get("cidrs") or (),
            ports=item.get("ports") or (),
            protocol=NetworkProtocol(item.get("protocol") or "any"),
        )
        for item in (raw.get("ingress") or ())
    ]
    return NetworkPolicy(
        rules=(*egress_rules, *ingress_rules),
        enabled=True,
        default_egress=RuleAction(raw.get("default_egress") or "deny"),
        default_ingress=RuleAction(raw.get("default_ingress") or "allow"),
        block_private=True if raw.get("block_private") is None else bool(raw["block_private"]),
        inspect_sni=True if raw.get("inspect_sni") is None else bool(raw["inspect_sni"]),
        nat64_prefixes=tuple(raw.get("nat64_prefixes") or ()),
    )


def _policy_equivalent(a: NetworkPolicy, b: NetworkPolicy) -> bool:
    """Return True when two policies have identical semantics (ignoring rule interleaving)."""
    return (
        a.enabled == b.enabled
        and a.default_egress == b.default_egress
        and a.default_ingress == b.default_ingress
        and a.block_private == b.block_private
        and a.inspect_sni == b.inspect_sni
        and a.nat64_prefixes == b.nat64_prefixes
        and a.egress == b.egress
        and a.ingress == b.ingress
    )


def _serialize_forward(fwd: Forward) -> dict[str, Any]:
    """Serialize a :class:`Forward` to ``quicksand-net`` ``ForwardSpec`` JSON."""
    spec: dict[str, Any] = {
        "direction": fwd.direction,
        "protocol": fwd.protocol,
        "host_address": fwd.host.address,
        "host_port": fwd.host.port,
        "guest_port": fwd.guest.port,
    }
    if fwd.id:
        spec["id"] = fwd.id
    if fwd.guest.address is not None:
        spec["guest_address"] = fwd.guest.address
    return spec


def _deserialize_forward(raw: dict[str, Any]) -> ForwardBinding:
    """Deserialize ``quicksand-net`` ``ForwardSpec`` JSON into :class:`ForwardBinding`."""
    direction = raw.get("direction") or "host_to_guest"
    protocol = raw.get("protocol") or "tcp"
    binding = ForwardBinding(
        id=str(raw["id"]),
        direction=direction,
        protocol=protocol,
        host_address=str(raw.get("host_address") or NetworkConstants.LOCALHOST),
        host_port=int(raw.get("host_port") or 0),
        guest_address=str(raw.get("guest_address") or ""),
        guest_port=int(raw["guest_port"]),
    )
    instance_id = raw.get("instance_id")
    if isinstance(instance_id, str) and instance_id:
        binding._token = instance_id
    return binding


def _deserialize_snapshot(raw: Any) -> NetStackSnapshot:
    if not isinstance(raw, dict):
        raise RuntimeError(f"Unexpected state snapshot payload from quicksand-net: {raw!r}")
    gen = raw.get("generation")
    raw_policy = raw.get("policy")
    raw_forwards = raw.get("forwards")
    raw_mutation_id = raw.get("mutation_id")
    raw_forward_epoch = raw.get("forward_epoch")
    if type(gen) is not int or not isinstance(raw_policy, dict):
        raise RuntimeError(f"Malformed state snapshot from quicksand-net: {raw!r}")
    forwards_list = raw_forwards if isinstance(raw_forwards, list) else []
    mutation_id = raw_mutation_id if isinstance(raw_mutation_id, str) else ""
    forward_epoch = (
        raw_forward_epoch if type(raw_forward_epoch) is int and raw_forward_epoch > 0 else 1
    )
    return NetStackSnapshot(
        generation=gen,
        policy=_deserialize_policy(raw_policy),
        forwards=tuple(_deserialize_forward(item) for item in forwards_list),
        mutation_id=mutation_id,
        forward_epoch=forward_epoch,
    )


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


def _extract_error_detail(resp: httpx.Response) -> str:
    detail = resp.text.strip()
    with contextlib.suppress(json.JSONDecodeError):
        parsed = resp.json()
        if isinstance(parsed, dict) and "error" in parsed:
            return str(parsed["error"])
    return detail


# ---------------------------------------------------------------------------
# Layer 1: Process supervisor
# ---------------------------------------------------------------------------


class NetStackProcess:
    """Manages the ``quicksand-net`` child process, stdin config, and Unix socket."""

    def __init__(self, work_dir: Path, *, binary_path: Path | None = None) -> None:
        self._work_dir = work_dir
        self._binary_path = binary_path
        self._log_path = work_dir / "quicksand-net.log"
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._stopped = False
        self._config_thread: threading.Thread | None = None
        self._ready_thread: threading.Thread | None = None
        self._socket_path: Path | None = None
        self._socket_identity: tuple[int, int] | None = None
        self._socket_temp_dir: Path | None = None
        self._endpoint: NetStackEndpoint | None = None
        self._control_addr: str | None = None

    @property
    def endpoint(self) -> NetStackEndpoint:
        if self._endpoint is None:
            raise RuntimeError("HostNetStack has not been started")
        return self._endpoint

    @property
    def control_addr(self) -> str:
        if self._control_addr is None:
            raise RuntimeError("HostNetStack has not been started")
        return self._control_addr

    @property
    def log_path(self) -> Path:
        return self._log_path

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def choose_qemu_listen(self) -> str:
        """Choose a private Unix socket on POSIX, or loopback TCP on Windows."""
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

    def start(
        self,
        config: dict[str, Any],
        *,
        timeout: float = _STARTUP_TIMEOUT_S,
    ) -> tuple[NetStackEndpoint, str, dict[str, Any]]:
        """Spawn ``quicksand-net``, write stdin config, and wait for readiness."""
        binary = self._binary_path or _resolve_netstack_binary()
        deadline = time.monotonic() + timeout
        needs_cleanup = False
        try:
            with self._lock:
                if self._stopped:
                    raise RuntimeError("HostNetStack was stopped before startup")
                if self._proc is not None:
                    raise RuntimeError("HostNetStack is already started")
                needs_cleanup = True
                self._work_dir.mkdir(parents=True, exist_ok=True)
                wire_cfg = dict(config)
                wire_cfg.setdefault("qemu_listen", self.choose_qemu_listen())
                payload = json.dumps(wire_cfg, separators=(",", ":")).encode("utf-8") + b"\n"
                with self._log_path.open("wb") as log_file:
                    proc = subprocess.Popen(
                        [str(binary), "-config", "-"],
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=log_file,
                        creationflags=NO_WINDOW_CREATIONFLAGS,
                    )
                self._proc = proc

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

            endpoint = NetStackEndpoint(network=network, address=addr)
            with self._lock:
                if self._stopped or self._proc is not proc:
                    raise RuntimeError("HostNetStack was stopped during startup")
                if network == "unix" and self._socket_path is not None:
                    with contextlib.suppress(OSError):
                        st = os.lstat(self._socket_path)
                        if stat.S_ISSOCK(st.st_mode):
                            self._socket_identity = (st.st_dev, st.st_ino)
                self._endpoint = endpoint
                self._control_addr = ctrl
                needs_cleanup = False
        finally:
            if needs_cleanup:
                self.stop()

        logger.debug("quicksand-net started: qemu=%s:%s control=%s", network, addr, ctrl)
        return endpoint, ctrl, ready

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
        with self._lock:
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
                f"Log:\n{self.read_log()}"
            )

        with self._lock:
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
                f"quicksand-net exited before ready (code={code}). Log:\n{self.read_log()}"
            )

        config_thread.join(timeout=max(0.0, deadline - time.monotonic()))
        if config_thread.is_alive():
            raise TimeoutError(
                f"quicksand-net config delivery did not complete within {timeout:.1f}s. "
                f"Log:\n{self.read_log()}"
            )
        with self._lock:
            if self._config_thread is config_thread:
                self._config_thread = None

        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"Malformed readiness output from quicksand-net ({line!r}). Log:\n{self.read_log()}"
            ) from exc
        if not isinstance(parsed, dict):
            raise RuntimeError(f"Unexpected readiness payload from quicksand-net: {parsed!r}")
        return parsed

    def read_log(self, max_bytes: int = 4096) -> str:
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
        """Terminate ``quicksand-net`` and unlink only its verified Unix socket."""
        with self._lock:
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
            self._endpoint = None
            self._control_addr = None

        if proc is not None:
            proc_pid = getattr(proc, "pid", None)
            if (
                socket_path is not None
                and socket_identity is None
                and isinstance(proc_pid, int)
                and proc.poll() is None
            ):
                socket_identity = probe_listening_socket_identity(socket_path, proc_pid)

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

        if socket_path is not None and socket_identity is not None:
            with contextlib.suppress(OSError):
                st = os.lstat(socket_path)
                if stat.S_ISSOCK(st.st_mode) and (st.st_dev, st.st_ino) == socket_identity:
                    socket_path.unlink()

        if socket_temp_dir is not None:
            with contextlib.suppress(OSError):
                socket_temp_dir.rmdir()


# ---------------------------------------------------------------------------
# Layer 2: Control HTTP client
# ---------------------------------------------------------------------------


class NetStackClient:
    """Authenticated loopback HTTP client for the ``quicksand-net`` control API."""

    def __init__(self, control_addr: str, token: str) -> None:
        self._base_url = f"http://{control_addr}"
        self._headers = {"Authorization": f"Bearer {token}"}

    @property
    def base_url(self) -> str:
        return self._base_url

    def authorize_qemu_peer(self, pid: int, *, timeout: float = 5.0) -> None:
        """Register the per-sandbox QEMU/reaper ancestor PID allowed to connect."""
        if pid <= 0:
            raise ValueError(f"QEMU peer pid must be > 0, got {pid}")
        with httpx.Client(
            base_url=self._base_url,
            headers=self._headers,
            timeout=timeout,
            trust_env=False,
        ) as client:
            resp = client.put("/qemu-peer", json={"pid": pid})
        if resp.status_code >= 400:
            raise NetStackHTTPError(
                f"quicksand-net PUT /qemu-peer failed ({resp.status_code}): "
                f"{_extract_error_detail(resp)}",
                status_code=resp.status_code,
            )

    async def _request(
        self, method: str, path: str, *, json_body: dict[str, Any] | None = None
    ) -> Any:
        # Disable proxy environment inheritance so HTTP_PROXY/ALL_PROXY cannot
        # intercept loopback control traffic or exfiltrate the bearer token.
        async with httpx.AsyncClient(
            base_url=self._base_url,
            headers=self._headers,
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
            raise NetStackHTTPError(
                f"quicksand-net {method} {path} failed ({resp.status_code}): "
                f"{_extract_error_detail(resp)}",
                status_code=resp.status_code,
            )
        if not resp.content:
            return None
        return resp.json()

    async def get_state(self) -> NetStackSnapshot:
        return _deserialize_snapshot(await self._request("GET", "/state"))

    async def put_state(
        self,
        policy: NetworkPolicy,
        *,
        generation: int = 0,
        forwards: Sequence[Forward] | None = None,
        mutation_id: str | None = None,
    ) -> NetStackSnapshot:
        body: dict[str, Any] = {"policy": _serialize_policy(policy, generation=generation)}
        if forwards is not None:
            body["forwards"] = [_serialize_forward(f) for f in forwards]
        if mutation_id:
            body["mutation_id"] = mutation_id
        return _deserialize_snapshot(await self._request("PUT", "/state", json_body=body))

    async def list_forwards(self) -> list[ForwardBinding]:
        data = await self._request("GET", "/forwards")
        if not isinstance(data, list):
            raise RuntimeError(f"Unexpected GET /forwards payload: {data!r}")
        return [_deserialize_forward(item) for item in data]

    async def add_forward(
        self,
        forward: Forward,
        *,
        instance_id: str | None = None,
        expected_epoch: int = 0,
    ) -> ForwardBinding:
        payload = _serialize_forward(forward)
        if instance_id:
            payload["instance_id"] = instance_id
        if expected_epoch > 0:
            payload["expected_epoch"] = expected_epoch
        data = await self._request("POST", "/forwards", json_body=payload)
        if not isinstance(data, dict):
            raise RuntimeError(f"Unexpected POST /forwards payload: {data!r}")
        return _deserialize_forward(data)

    async def remove_forward(
        self,
        forward_id: str,
        *,
        instance_id: str | None = None,
        fence_epoch: int = 0,
    ) -> None:
        encoded = urllib.parse.quote(forward_id, safe="")
        path = f"/forwards/{encoded}"
        params: dict[str, str] = {}
        if instance_id:
            params["instance_id"] = instance_id
        if fence_epoch > 0:
            params["fence_epoch"] = str(fence_epoch)
        if params:
            path = f"{path}?{urllib.parse.urlencode(params)}"
        await self._request("DELETE", path)

    async def get_events(self, *, since: int = 0) -> list[NetworkEvent]:
        path = f"/events?since={since}" if since > 0 else "/events"
        data = await self._request("GET", path)
        if not isinstance(data, list):
            return []
        return [NetworkEvent.model_validate(item) for item in data]


# ---------------------------------------------------------------------------
# Layer 3: High-level coordinator
# ---------------------------------------------------------------------------


@dataclass
class _LockWaiter:
    loop: asyncio.AbstractEventLoop
    fut: asyncio.Future[None]
    state: Literal["queued", "handed_off", "acquired", "cancelled"] = "queued"


class _LoopTrackedLock(asyncio.Lock):
    """Loop-safe ``asyncio.Lock`` that wakes each waiter on its own event loop."""

    def __init__(self) -> None:
        super().__init__()
        self._guard = threading.Lock()
        self._held = False
        self._waiters_by_loop: deque[_LockWaiter] = deque()

    def locked(self) -> bool:
        with self._guard:
            return self._held

    async def acquire(self) -> Literal[True]:
        return await self.acquire_with_timeout(None)

    async def acquire_with_timeout(self, timeout: float | None) -> Literal[True]:
        loop = asyncio.get_running_loop()
        with self._guard:
            if not self._held and not self._waiters_by_loop:
                self._held = True
                self._locked = True
                return True
            waiter = _LockWaiter(loop=loop, fut=loop.create_future())
            self._waiters_by_loop.append(waiter)

        try:
            if timeout is None:
                await waiter.fut
            else:
                async with asyncio.timeout(timeout):
                    await waiter.fut
            return True
        except BaseException:
            need_release = False
            with self._guard:
                if waiter.state == "queued":
                    waiter.state = "cancelled"
                    with contextlib.suppress(ValueError):
                        self._waiters_by_loop.remove(waiter)
                elif waiter.state in ("handed_off", "acquired"):
                    waiter.state = "cancelled"
                    need_release = True
            if need_release:
                self.release()
            raise

    def release(self) -> None:
        while True:
            wake: _LockWaiter | None = None
            with self._guard:
                if not self._held:
                    raise RuntimeError("Lock is not acquired.")
                while self._waiters_by_loop:
                    candidate = self._waiters_by_loop.popleft()
                    if (
                        candidate.state == "queued"
                        and not candidate.loop.is_closed()
                        and not candidate.fut.done()
                    ):
                        candidate.state = "handed_off"
                        wake = candidate
                        break
                    candidate.state = "cancelled"
                if wake is None:
                    self._held = False
                    self._locked = False
                    return

            try:
                running = asyncio.get_running_loop()
            except RuntimeError:
                running = None

            if running is wake.loop:
                if self._complete_handoff(wake):
                    continue
                return

            try:
                wake.loop.call_soon_threadsafe(self._complete_handoff_and_release, wake)
                return
            except RuntimeError:
                with self._guard:
                    if wake.state != "handed_off":
                        return
                    wake.state = "cancelled"
                continue

    def _complete_handoff(self, waiter: _LockWaiter) -> bool:
        """Complete handoff on ``waiter.loop``; return True if caller must release."""
        with self._guard:
            if waiter.state != "handed_off":
                return False
            if waiter.fut.done():
                waiter.state = "cancelled"
                return True
            waiter.state = "acquired"
            waiter.fut.set_result(None)
            return False

    def _complete_handoff_and_release(self, waiter: _LockWaiter) -> None:
        if self._complete_handoff(waiter):
            self.release()


class HostNetStack:
    """Supervises one ``quicksand-net`` sidecar and serializes live state mutations."""

    def __init__(
        self,
        policy: NetworkPolicy,
        work_dir: Path,
        *,
        agent_port: int | None = None,
        internal_smb: dict[str, Any] | None = None,
        forwards: Sequence[Forward] = (),
        binary_path: Path | None = None,
    ) -> None:
        if not policy.enabled:
            raise ValueError(
                "HostNetStack requires an enabled NetworkPolicy (not NetworkPolicy.NONE)"
            )
        self._policy = policy
        self._initial_forwards = tuple(forwards)
        self._agent_port = agent_port
        self._internal_smb = dict(internal_smb) if internal_smb is not None else None
        self._token = secrets.token_hex(24)
        self._process = NetStackProcess(work_dir, binary_path=binary_path)
        self._client: NetStackClient | None = None
        self._control_lock: asyncio.Lock = _LoopTrackedLock()
        self._generation = 1
        self._forward_epoch = 1
        self._forwards: tuple[ForwardBinding, ...] = ()
        self._forward_tokens: dict[str, object] = {}
        self._rule_tokens: list[object] = [object() for _ in self._policy.rules]
        self._inflight_puts: dict[tuple[int, str], tuple[NetworkPolicy, list[object]]] = {}
        self._pending_rollbacks: deque[
            _PendingRuleRollback | _PendingRuleRemoval | _PendingForwardRollback
        ] = deque()
        self._rollback_task: asyncio.Task[None] | None = None
        self._needs_sync = False
        self._last_stop_error: Exception | None = None

    @property
    def endpoint(self) -> NetStackEndpoint:
        return self._process.endpoint

    @property
    def control_url(self) -> str:
        return self._require_client().base_url

    @property
    def log_path(self) -> Path:
        return self._process.log_path

    @property
    def is_running(self) -> bool:
        return self._process.is_running

    @property
    def policy(self) -> NetworkPolicy:
        """Last committed :class:`NetworkPolicy`."""
        if self._needs_sync:
            raise RuntimeError(
                "Active network policy is uncertain after an interrupted update; "
                "await sb.network.refresh() or sb.network.update(...) to reconcile."
            )
        return self._policy

    def _require_client(self) -> NetStackClient:
        if self._client is None:
            raise RuntimeError("HostNetStack has not been started")
        return self._client

    @staticmethod
    def _warn_open_forward(forward: Forward, policy: NetworkPolicy) -> None:
        if (
            forward.host_to_guest
            and not ipaddress.ip_address(forward.host.address).is_loopback
            and policy.default_ingress is RuleAction.ALLOW
            and not policy.ingress
        ):
            logger.warning(
                "Forward %s:%d -> guest:%d binds a non-loopback address with "
                "default_ingress=ALLOW and no Ingress rules; add Ingress rules or set "
                "default_ingress=RuleAction.DENY to restrict source CIDRs",
                forward.host.address,
                forward.host.port,
                forward.guest.port,
            )

    def _build_startup_config(self) -> dict[str, Any]:
        internal_ingress: list[dict[str, Any]] = []
        if self._agent_port is not None:
            internal_ingress.append(
                {
                    "id": f"{_INTERNAL_INGRESS_PREFIX}agent",
                    "direction": "host_to_guest",
                    "protocol": "tcp",
                    "host_address": NetworkConstants.LOCALHOST,
                    "host_port": self._agent_port,
                    "guest_port": self._agent_port,
                }
            )
        for fwd in self._initial_forwards:
            self._warn_open_forward(fwd, self._policy)

        cfg: dict[str, Any] = {
            "qemu_defer_peer_auth": True,
            "control_listen": "tcp:127.0.0.1:0",
            "control_token": self._token,
            "policy": _serialize_policy(self._policy, generation=1),
            "internal_ingress": internal_ingress,
            "forwards": [_serialize_forward(f) for f in self._initial_forwards],
        }
        if self._internal_smb is not None:
            cfg["internal_smb"] = self._internal_smb
        return cfg

    @staticmethod
    def _attach_forward_token(binding: ForwardBinding, token: object) -> ForwardBinding:
        tagged = binding.model_copy()
        tagged._token = token
        return tagged

    def _reconcile_forwards(self, forwards: Sequence[ForwardBinding]) -> tuple[ForwardBinding, ...]:
        prev_by_id = {f.id: f for f in self._forwards}
        next_tokens: dict[str, object] = {}
        reconciled: list[ForwardBinding] = []
        for binding in forwards:
            if isinstance(binding._token, str) and binding._token:
                tok: object = binding._token
            else:
                prev = prev_by_id.get(binding.id)
                if prev is not None and prev == binding and binding.id in self._forward_tokens:
                    tok = self._forward_tokens[binding.id]
                else:
                    tok = object()
            next_tokens[binding.id] = tok
            reconciled.append(self._attach_forward_token(binding, tok))
        self._forward_tokens = next_tokens
        self._forwards = tuple(reconciled)
        return self._forwards

    def start(self, *, timeout: float = _STARTUP_TIMEOUT_S) -> NetStackEndpoint:
        """Start ``quicksand-net`` and initialize the control client."""
        cfg = self._build_startup_config()
        endpoint, control_addr, ready = self._process.start(cfg, timeout=timeout)
        self._client = NetStackClient(control_addr, self._token)
        self._generation = 1
        self._forward_epoch = 1
        self._inflight_puts.clear()
        self._pending_rollbacks.clear()
        self._cancel_rollback_task()
        self._needs_sync = False
        raw_forwards = ready.get("forwards")
        if isinstance(raw_forwards, list):
            self._reconcile_forwards([_deserialize_forward(item) for item in raw_forwards])
        else:
            self._reconcile_forwards(())
        return endpoint

    def stop(self) -> None:
        """Stop ``quicksand-net`` and release resources."""
        self._client = None
        self._forwards = ()
        self._forward_tokens = {}
        self._inflight_puts.clear()
        self._pending_rollbacks.clear()
        self._needs_sync = False
        self._cancel_rollback_task()
        self._process.stop()

    async def astop(self) -> None:
        """Async teardown: cancel/join background retry task, always stopping sidecar."""
        from ..sandbox._lifecycle import _shield_anyio_cancellation

        self._pending_rollbacks.clear()
        self._last_stop_error = None
        first_cancel: asyncio.CancelledError | None = None
        rollback_error: BaseException | None = None
        try:
            await self._acancel_rollback_task()
        except asyncio.CancelledError as exc:
            first_cancel = exc
        except BaseException as exc:
            rollback_error = exc

        loop = asyncio.get_running_loop()
        stop_error: BaseException | None = None
        try:
            stop_fut = loop.run_in_executor(None, self.stop)
        except RuntimeError:
            try:
                self.stop()
            except BaseException as exc:
                stop_error = exc
        else:
            while not stop_fut.done():
                try:
                    if first_cancel is not None:
                        with _shield_anyio_cancellation():
                            await asyncio.wait({stop_fut})
                    else:
                        await asyncio.wait({stop_fut})
                except asyncio.CancelledError as exc:
                    if first_cancel is None:
                        first_cancel = exc
            if stop_fut.cancelled():
                try:
                    self.stop()
                except BaseException as exc:
                    stop_error = exc
            else:
                stop_error = stop_fut.exception()

        if isinstance(stop_error, Exception):
            self._last_stop_error = stop_error
        if first_cancel is not None:
            raise first_cancel
        if rollback_error is not None:
            raise rollback_error
        if stop_error is not None:
            raise stop_error

    async def _acancel_rollback_task(self, *, cross_loop_timeout: float = 2.0) -> None:
        task = self._rollback_task
        if task is None:
            return
        if task.done():
            self._rollback_task = None
            return
        task_loop = task.get_loop()
        current_loop = asyncio.get_running_loop()

        if task_loop is current_loop:
            if not task.cancelling():
                task.cancel()
            try:
                await asyncio.wait({task})
                with contextlib.suppress(Exception, asyncio.CancelledError):
                    task.result()
            finally:
                if task.done() and self._rollback_task is task:
                    self._rollback_task = None
            return

        if task_loop.is_closed():
            if self._rollback_task is task:
                self._rollback_task = None
            return

        # Foreign loop: schedule cancellation and completion notification directly on
        # task_loop (no wrapper coroutine that could leak or inject CancelledError on
        # foreign asyncio.run() shutdown), and bound waiting if task_loop stops/pauses.
        done_evt = asyncio.Event()

        def _signal_done() -> None:
            with contextlib.suppress(RuntimeError):
                current_loop.call_soon_threadsafe(done_evt.set)

        def _cancel_on_foreign_loop() -> None:
            if task.done():
                _signal_done()
                return
            task.add_done_callback(lambda _t: _signal_done())
            if not task.cancelling():
                task.cancel()

        with contextlib.suppress(RuntimeError):
            task_loop.call_soon_threadsafe(_cancel_on_foreign_loop)

        deadline = time.monotonic() + cross_loop_timeout
        while not task.done():
            if task_loop.is_closed() or not task_loop.is_running():
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(done_evt.wait(), timeout=min(0.05, remaining))

        if (task.done() or task_loop.is_closed()) and self._rollback_task is task:
            self._rollback_task = None

    def _cancel_rollback_task(self) -> None:
        task = self._rollback_task
        if task is None:
            return
        if task.done():
            self._rollback_task = None
            return
        task_loop = task.get_loop()
        if task_loop.is_closed():
            self._rollback_task = None
            return
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None
        if running_loop is task_loop:
            if not task.cancelling():
                task.cancel()
        else:

            def _cancel_if_needed() -> None:
                if not task.done() and not task.cancelling():
                    task.cancel()

            with contextlib.suppress(RuntimeError):
                task_loop.call_soon_threadsafe(_cancel_if_needed)
        if task.done() and self._rollback_task is task:
            self._rollback_task = None

    def _record_inflight_put(
        self,
        gen: int,
        mutation_id: str,
        policy: NetworkPolicy,
        rule_tokens: Sequence[object],
    ) -> None:
        self._inflight_puts[(gen, mutation_id)] = (policy, list(rule_tokens))

    def _is_live_for_retry(self) -> bool:
        return self._client is not None and (
            self.is_running or (self._process._proc is None and not self._process._stopped)
        )

    def _schedule_rollback_retry(self) -> None:
        """Ensure pending rollbacks/removals drain in the background even if idle."""
        if not self._pending_rollbacks or not self._is_live_for_retry():
            return
        if self._rollback_task is not None and not self._rollback_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return

        async def _retry_loop() -> None:
            delay = 0.05
            while self._pending_rollbacks and self._is_live_for_retry():
                await asyncio.sleep(delay)
                if not self._pending_rollbacks or not self._is_live_for_retry():
                    return
                try:
                    async with self._control_lock:
                        if not self._pending_rollbacks or not self._is_live_for_retry():
                            return
                        await self._sync_from_sidecar_locked()
                except asyncio.CancelledError:
                    raise
                except BaseException:
                    delay = min(delay * 2.0, 2.0)
                else:
                    delay = 0.05

        self._rollback_task = loop.create_task(_retry_loop(), name="quicksand-net-rollback-retry")

    def authorize_qemu_peer(self, pid: int, *, timeout: float = 5.0) -> None:
        """Authorize this sandbox's QEMU/reaper PID to connect to the stream socket."""
        self._require_client().authorize_qemu_peer(pid, timeout=timeout)

    def _adopt_snapshot(
        self,
        snap: NetStackSnapshot,
        *,
        preferred_policy: NetworkPolicy | None = None,
        rule_tokens: Sequence[object] | None = None,
    ) -> NetStackSnapshot:
        prev_policy = self._policy
        prev_generation = self._generation
        matched_inflight = self._inflight_puts.get((snap.generation, snap.mutation_id))
        # Prune every put at or below the committed generation (strictly monotonic),
        # while keeping higher-generation delayed puts until resolved.
        for key in [k for k in self._inflight_puts if k[0] <= snap.generation]:
            self._inflight_puts.pop(key, None)

        adopted_tokens: list[object] | None = None
        if preferred_policy is not None:
            candidate = preferred_policy
            if (
                rule_tokens is not None
                and _policy_equivalent(candidate, snap.policy)
                and len(rule_tokens) == len(candidate.rules)
            ):
                adopted_tokens = list(rule_tokens)
        elif (
            matched_inflight is not None
            and _policy_equivalent(matched_inflight[0], snap.policy)
            and len(matched_inflight[1]) == len(matched_inflight[0].rules)
        ):
            candidate = matched_inflight[0]
            adopted_tokens = list(matched_inflight[1])
        else:
            candidate = prev_policy

        adopted_policy = candidate if _policy_equivalent(candidate, snap.policy) else snap.policy
        self._policy = adopted_policy
        self._generation = snap.generation
        self._forward_epoch = snap.forward_epoch
        self._reconcile_forwards(snap.forwards)
        self._needs_sync = bool(self._pending_rollbacks)
        if adopted_tokens is not None and adopted_policy is candidate:
            self._rule_tokens = adopted_tokens
        elif (
            preferred_policy is None
            and snap.generation == prev_generation
            and adopted_policy is prev_policy
            and len(self._rule_tokens) == len(adopted_policy.rules)
        ):
            # Sidecar confirmed unchanged generation and policy; preserve active scoped tokens.
            pass
        else:
            self._rule_tokens = [object() for _ in adopted_policy.rules]
        return NetStackSnapshot(
            generation=self._generation,
            policy=self._policy,
            forwards=self._forwards,
            mutation_id=snap.mutation_id,
            forward_epoch=self._forward_epoch,
        )

    async def _drain_pending_rollbacks_locked(self) -> None:
        """Complete any deferred scoped rollbacks before exposing or mutating state."""
        while self._pending_rollbacks:
            rb = self._pending_rollbacks[0]
            if isinstance(rb, _PendingRuleRollback):
                snap = await self._require_client().get_state()
                if snap.generation < rb.expected_gen:
                    # The original PUT may still be delayed in flight; fence expected_gen
                    # with prev_policy so a late arrival is rejected with 409.
                    fence_mid = f"fence-{rb.mutation_id}"
                    self._record_inflight_put(
                        rb.expected_gen, fence_mid, rb.prev_policy, rb.prev_tokens
                    )
                    try:
                        fenced = await self._require_client().put_state(
                            rb.prev_policy,
                            generation=rb.expected_gen,
                            mutation_id=fence_mid,
                        )
                    except NetStackHTTPError as exc:
                        if exc.status_code == 409:
                            self._needs_sync = True
                            continue
                        if exc.status_code < 500:
                            self._inflight_puts.pop((rb.expected_gen, fence_mid), None)
                            self._pending_rollbacks.popleft()
                        self._needs_sync = True
                        raise
                    except BaseException:
                        self._needs_sync = True
                        raise
                    self._pending_rollbacks.popleft()
                    self._adopt_snapshot(
                        fenced,
                        preferred_policy=rb.prev_policy,
                        rule_tokens=rb.prev_tokens,
                    )
                elif snap.generation == rb.expected_gen and snap.mutation_id == rb.mutation_id:
                    undo_gen = snap.generation + 1
                    undo_mid = f"undo-{rb.mutation_id}"
                    self._record_inflight_put(undo_gen, undo_mid, rb.prev_policy, rb.prev_tokens)
                    try:
                        reverted = await self._require_client().put_state(
                            rb.prev_policy,
                            generation=undo_gen,
                            mutation_id=undo_mid,
                        )
                    except NetStackHTTPError as exc:
                        if exc.status_code == 409:
                            self._pending_rollbacks.popleft()
                            self._needs_sync = True
                            continue
                        if exc.status_code < 500:
                            self._inflight_puts.pop((undo_gen, undo_mid), None)
                            self._pending_rollbacks.popleft()
                        self._needs_sync = True
                        raise
                    except BaseException:
                        self._needs_sync = True
                        raise
                    self._pending_rollbacks.popleft()
                    self._adopt_snapshot(
                        reverted,
                        preferred_policy=rb.prev_policy,
                        rule_tokens=rb.prev_tokens,
                    )
                else:
                    self._pending_rollbacks.popleft()
                    self._adopt_snapshot(snap)
            elif isinstance(rb, _PendingRuleRemoval):
                snap = await self._require_client().get_state()
                self._adopt_snapshot(snap)
                try:
                    idx = self._rule_tokens.index(rb.token)
                except ValueError:
                    self._pending_rollbacks.popleft()
                    self._needs_sync = bool(self._pending_rollbacks)
                    continue
                rules = list(self._policy.rules)
                tokens = list(self._rule_tokens)
                rules.pop(idx)
                tokens.pop(idx)
                updated = self._policy.model_copy(update={"rules": tuple(rules)})
                next_gen = self._generation + 1
                self._record_inflight_put(next_gen, rb.mutation_id, updated, tokens)
                try:
                    reverted = await self._require_client().put_state(
                        updated, generation=next_gen, mutation_id=rb.mutation_id
                    )
                except NetStackHTTPError as exc:
                    if exc.status_code == 409:
                        self._needs_sync = True
                        continue
                    if exc.status_code < 500:
                        self._inflight_puts.pop((next_gen, rb.mutation_id), None)
                        self._pending_rollbacks.popleft()
                    self._needs_sync = True
                    raise
                except BaseException:
                    self._needs_sync = True
                    raise
                self._pending_rollbacks.popleft()
                self._adopt_snapshot(reverted, preferred_policy=updated, rule_tokens=tokens)
            else:
                try:
                    await self._require_client().remove_forward(
                        rb.forward_id,
                        instance_id=rb.instance_id,
                        fence_epoch=rb.fence_epoch,
                    )
                except NetStackHTTPError as exc:
                    if exc.status_code == 404:
                        pass
                    elif exc.status_code < 500:
                        self._pending_rollbacks.popleft()
                        self._needs_sync = True
                        raise
                    else:
                        self._needs_sync = True
                        raise
                except BaseException:
                    self._needs_sync = True
                    raise
                self._pending_rollbacks.popleft()
                if rb.fence_epoch > 0 or not self._pending_rollbacks:
                    snap = await self._require_client().get_state()
                    self._adopt_snapshot(snap)

    async def _sync_from_sidecar_locked(self) -> NetStackSnapshot:
        await self._drain_pending_rollbacks_locked()
        snap = await self._require_client().get_state()
        return self._adopt_snapshot(snap)

    async def _sync_if_needed_locked(self) -> None:
        if self._needs_sync or self._pending_rollbacks:
            await self._sync_from_sidecar_locked()

    async def _fence_inflight_capacity_locked(self) -> None:
        """Advance sidecar generation when unresolved PUTs reach capacity.

        Fencing resolves or invalidates every older delayed PUT targeting the
        pending generation so no live mutation_id is ever evicted from
        ``_inflight_puts`` while it can still commit.
        """
        while len(self._inflight_puts) >= _MAX_INFLIGHT_PUTS:
            next_gen = self._generation + 1
            fence_mid = f"fence-cap-{next_gen}"
            self._record_inflight_put(next_gen, fence_mid, self._policy, self._rule_tokens)
            try:
                fenced = await self._require_client().put_state(
                    self._policy, generation=next_gen, mutation_id=fence_mid
                )
            except NetStackHTTPError as exc:
                if exc.status_code == 409:
                    self._needs_sync = True
                    snap = await self._require_client().get_state()
                    self._adopt_snapshot(snap)
                    continue
                if exc.status_code < 500:
                    self._inflight_puts.pop((next_gen, fence_mid), None)
                self._needs_sync = True
                raise
            except BaseException:
                self._needs_sync = True
                raise
            self._adopt_snapshot(
                fenced, preferred_policy=self._policy, rule_tokens=self._rule_tokens
            )

    async def _sync_before_put_locked(self) -> None:
        await self._sync_if_needed_locked()
        await self._fence_inflight_capacity_locked()

    async def refresh(self) -> NetStackSnapshot:
        """Fetch authoritative policy and forwards from ``quicksand-net``."""
        async with self._control_lock:
            return await self._sync_from_sidecar_locked()

    async def snapshot(self) -> NetStackSnapshot:
        """Return an authoritative snapshot of live policy and forwards (for ``save()``)."""
        async with self._control_lock:
            return await self._sync_from_sidecar_locked()

    async def _snapshot_locked(self) -> NetStackSnapshot:
        """Internal variant of :meth:`snapshot` when caller already holds ``_control_lock``."""
        return await self._sync_from_sidecar_locked()

    async def _put_state_locked(
        self,
        policy: NetworkPolicy,
        *,
        forwards: Sequence[Forward] | None = None,
        rule_tokens: Sequence[object] | None = None,
        mutation_id: str | None = None,
    ) -> NetStackSnapshot:
        next_gen = self._generation + 1
        mid = mutation_id or f"qs-mut-{secrets.token_hex(8)}"
        if rule_tokens is not None:
            self._record_inflight_put(next_gen, mid, policy, rule_tokens)
        try:
            snap = await self._require_client().put_state(
                policy, generation=next_gen, forwards=forwards, mutation_id=mid
            )
        except NetStackHTTPError as exc:
            if exc.status_code < 500:
                self._inflight_puts.pop((next_gen, mid), None)
            if exc.status_code == 409 or exc.status_code >= 500:
                self._needs_sync = True
            raise
        except BaseException:
            self._needs_sync = True
            raise
        return self._adopt_snapshot(snap, preferred_policy=policy, rule_tokens=rule_tokens)

    async def update_policy(self, policy: NetworkPolicy) -> NetworkPolicy:
        """Atomically replace active firewall policy (egress + ingress) on ``quicksand-net``."""
        if not policy.enabled:
            raise ValueError("Cannot update running sandbox to NetworkPolicy.NONE")
        async with self._control_lock:
            await self._sync_before_put_locked()
            snap = await self._put_state_locked(policy)
            return snap.policy

    async def mutate_policy(self, fn: Callable[[NetworkPolicy], NetworkPolicy]) -> NetworkPolicy:
        """Atomically read-modify-write the active firewall policy under ``_control_lock``."""
        async with self._control_lock:
            await self._sync_before_put_locked()
            updated = fn(self._policy)
            if not updated.enabled:
                raise ValueError("Cannot update running sandbox to NetworkPolicy.NONE")
            snap = await self._put_state_locked(updated)
            return snap.policy

    async def prepend_rule(
        self,
        rule: Egress | Ingress,
        *,
        rollback_on_error: bool = False,
    ) -> object:
        """Prepend *rule* at index 0 and return an occurrence token for scoped removal."""
        async with self._control_lock:
            await self._sync_before_put_locked()
            prev_policy = self._policy
            prev_tokens = list(self._rule_tokens)
            expected_gen = self._generation + 1
            mutation_id = f"qs-mut-{secrets.token_hex(8)}"
            token = object()
            updated = prev_policy.model_copy(update={"rules": (rule, *prev_policy.rules)})
            try:
                await self._put_state_locked(
                    updated, rule_tokens=[token, *prev_tokens], mutation_id=mutation_id
                )
            except BaseException as exc:
                ambiguous = not (isinstance(exc, NetStackHTTPError) and exc.status_code < 500)
                if rollback_on_error and ambiguous:
                    self._inflight_puts.pop((expected_gen, mutation_id), None)
                    self._pending_rollbacks.append(
                        _PendingRuleRollback(
                            expected_gen=expected_gen,
                            mutation_id=mutation_id,
                            prev_policy=prev_policy,
                            prev_tokens=tuple(prev_tokens),
                        )
                    )
                    with contextlib.suppress(BaseException):
                        await self._drain_pending_rollbacks_locked()
                    self._schedule_rollback_retry()
                raise
            return token

    async def remove_rule(self, rule: Egress | Ingress) -> None:
        """Remove the first occurrence of *rule* by value (raises ``ValueError`` if absent)."""
        async with self._control_lock:
            await self._sync_before_put_locked()
            rules = list(self._policy.rules)
            tokens = list(self._rule_tokens)
            try:
                idx = rules.index(rule)
            except ValueError as exc:
                raise ValueError(f"Rule is not present in policy: {rule!r}") from exc
            rules.pop(idx)
            tokens.pop(idx)
            updated = self._policy.model_copy(update={"rules": tuple(rules)})
            await self._put_state_locked(updated, rule_tokens=tokens)

    async def remove_rule_token(self, token: object, *, defer_on_error: bool = False) -> bool:
        """Remove the specific rule occurrence identified by *token* (no-op if gone)."""
        async with self._control_lock:
            for attempt in range(4):
                mutation_id = f"rm-{secrets.token_hex(8)}"
                try:
                    await self._sync_before_put_locked()
                    try:
                        idx = self._rule_tokens.index(token)
                    except ValueError:
                        return False
                    rules = list(self._policy.rules)
                    tokens = list(self._rule_tokens)
                    rules.pop(idx)
                    tokens.pop(idx)
                    updated = self._policy.model_copy(update={"rules": tuple(rules)})
                    await self._put_state_locked(
                        updated, rule_tokens=tokens, mutation_id=mutation_id
                    )
                    return True
                except NetStackHTTPError as exc:
                    if exc.status_code == 409:
                        self._needs_sync = True
                        if attempt < 3:
                            continue
                        if defer_on_error:
                            self._pending_rollbacks.append(_PendingRuleRemoval(token, mutation_id))
                            self._schedule_rollback_retry()
                        raise
                    if defer_on_error and exc.status_code >= 500:
                        self._needs_sync = True
                        self._pending_rollbacks.append(_PendingRuleRemoval(token, mutation_id))
                        self._schedule_rollback_retry()
                    raise
                except BaseException:
                    if defer_on_error:
                        self._needs_sync = True
                        self._pending_rollbacks.append(_PendingRuleRemoval(token, mutation_id))
                        self._schedule_rollback_retry()
                    raise
            return False

    async def clear_rules(self, rule_type: type[Egress] | type[Ingress]) -> None:
        """Remove all rules of *rule_type* while preserving all other rule occurrences."""
        async with self._control_lock:
            await self._sync_before_put_locked()
            kept_rules: list[Egress | Ingress] = []
            kept_tokens: list[object] = []
            for r, tok in zip(self._policy.rules, self._rule_tokens, strict=True):
                if not isinstance(r, rule_type):
                    kept_rules.append(r)
                    kept_tokens.append(tok)
            updated = self._policy.model_copy(update={"rules": tuple(kept_rules)})
            await self._put_state_locked(updated, rule_tokens=kept_tokens)

    async def add_forward(
        self,
        forward: Forward,
        *,
        rollback_on_error: bool = False,
    ) -> ForwardBinding:
        """Add a single host <-> guest port forward at runtime."""
        async with self._control_lock:
            await self._sync_if_needed_locked()
            self._warn_open_forward(forward, self._policy)
            wire_forward = forward
            client_instance_id: str | None = None
            expected_epoch = self._forward_epoch
            if rollback_on_error:
                client_instance_id = f"qs-inst-{secrets.token_hex(8)}"
                if not wire_forward.id:
                    client_id = f"qs-{secrets.token_hex(6)}"
                    while client_id in self._forward_tokens:
                        client_id = f"qs-{secrets.token_hex(6)}"
                    wire_forward = Forward(
                        forward.src, forward.dst, protocol=forward.protocol, id=client_id
                    )
            try:
                binding = await self._require_client().add_forward(
                    wire_forward,
                    instance_id=client_instance_id,
                    expected_epoch=expected_epoch,
                )
            except NetStackHTTPError as exc:
                if exc.status_code == 412:
                    self._needs_sync = True
                elif exc.status_code >= 500:
                    self._needs_sync = True
                    if rollback_on_error and wire_forward.id and client_instance_id is not None:
                        self._pending_rollbacks.append(
                            _PendingForwardRollback(
                                wire_forward.id, client_instance_id, expected_epoch
                            )
                        )
                        with contextlib.suppress(BaseException):
                            await self._drain_pending_rollbacks_locked()
                        self._schedule_rollback_retry()
                raise
            except BaseException:
                self._needs_sync = True
                if rollback_on_error and wire_forward.id and client_instance_id is not None:
                    self._pending_rollbacks.append(
                        _PendingForwardRollback(wire_forward.id, client_instance_id, expected_epoch)
                    )
                    with contextlib.suppress(BaseException):
                        await self._drain_pending_rollbacks_locked()
                    self._schedule_rollback_retry()
                raise
            tok: object = (
                binding._token if isinstance(binding._token, str) and binding._token else object()
            )
            self._forward_tokens[binding.id] = tok
            tagged = self._attach_forward_token(binding, tok)
            self._forwards = tuple(
                sorted(
                    (*[f for f in self._forwards if f.id != tagged.id], tagged),
                    key=lambda b: b.id,
                )
            )
            return tagged

    async def remove_forward(self, forward_id: str) -> None:
        """Close and remove a host <-> guest forward by ID."""
        rid = validate_forward_id(forward_id)
        async with self._control_lock:
            await self._sync_if_needed_locked()
            try:
                await self._require_client().remove_forward(rid)
            except NetStackHTTPError as exc:
                if exc.status_code == 404:
                    self._forward_tokens.pop(rid, None)
                    self._forwards = tuple(f for f in self._forwards if f.id != rid)
                    raise KeyError(rid) from exc
                if exc.status_code >= 500:
                    self._needs_sync = True
                raise
            except BaseException:
                self._needs_sync = True
                raise
            self._forward_tokens.pop(rid, None)
            self._forwards = tuple(f for f in self._forwards if f.id != rid)

    async def remove_forward_token(
        self,
        forward_id: str,
        token: object | None,
        *,
        missing_ok: bool = True,
        defer_on_error: bool = False,
    ) -> bool:
        """Close and remove a forward only if *token* still matches the live occurrence."""
        rid = validate_forward_id(forward_id)
        async with self._control_lock:
            instance_id = token if isinstance(token, str) and token else None
            try:
                await self._sync_if_needed_locked()
            except BaseException as exc:
                ambiguous = not (isinstance(exc, NetStackHTTPError) and exc.status_code < 500)
                if defer_on_error and ambiguous and instance_id is not None:
                    self._needs_sync = True
                    self._pending_rollbacks.append(_PendingForwardRollback(rid, instance_id))
                    self._schedule_rollback_retry()
                raise
            if token is not None and self._forward_tokens.get(rid) != token:
                if missing_ok:
                    return False
                raise KeyError(rid)
            try:
                await self._require_client().remove_forward(rid, instance_id=instance_id)
            except NetStackHTTPError as exc:
                if exc.status_code == 404:
                    if instance_id is None or self._forward_tokens.get(rid) == instance_id:
                        self._forward_tokens.pop(rid, None)
                        self._forwards = tuple(f for f in self._forwards if f.id != rid)
                    if instance_id is not None:
                        with contextlib.suppress(BaseException):
                            forwards = await self._require_client().list_forwards()
                            self._reconcile_forwards(forwards)
                    if missing_ok:
                        return False
                    raise KeyError(rid) from exc
                if exc.status_code >= 500:
                    self._needs_sync = True
                    if defer_on_error and instance_id is not None:
                        self._pending_rollbacks.append(_PendingForwardRollback(rid, instance_id))
                        self._schedule_rollback_retry()
                raise
            except BaseException:
                self._needs_sync = True
                if defer_on_error and instance_id is not None:
                    self._pending_rollbacks.append(_PendingForwardRollback(rid, instance_id))
                    self._schedule_rollback_retry()
                raise
            self._forward_tokens.pop(rid, None)
            self._forwards = tuple(f for f in self._forwards if f.id != rid)
            return True

    async def clear_forwards(self) -> None:
        """Atomically close all user forwards (preserving internal SMB/agent channels)."""
        async with self._control_lock:
            await self._sync_before_put_locked()
            await self._put_state_locked(self._policy, forwards=(), rule_tokens=self._rule_tokens)

    async def list_forwards(self) -> list[ForwardBinding]:
        """List active user forwards from ``quicksand-net``."""
        async with self._control_lock:
            await self._drain_pending_rollbacks_locked()
            forwards = await self._require_client().list_forwards()
            return list(self._reconcile_forwards(forwards))

    async def get_events(self, *, since: int = 0) -> list[NetworkEvent]:
        """Fetch structured policy audit events with ``seq > since``."""
        return await self._require_client().get_events(since=since)
