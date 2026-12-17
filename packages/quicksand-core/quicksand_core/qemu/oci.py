"""Dockerless OCI image pulling and ext4 disk creation.

Pulls container images directly from any OCI Distribution v2 registry
(Docker Hub, GHCR, MCR, ECR, local registries, etc.) using ``httpx``, merges
the tar layers in pure Python (applying OCI whiteouts without touching host
filesystem semantics), and formats a real ext4 ``image.qcow2`` inside a brief
one-shot ``quicksand-kernel`` VM (``quicksand.mkfs=1``).

Works identically on macOS, Linux, and Windows with **zero Docker dependency**.
"""

from __future__ import annotations

import base64
import contextlib
import contextvars
import dataclasses
import datetime as _dt
import errno
import gzip
import hashlib
import importlib
import json
import logging
import os
import re
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx

from .._paths import is_filesystem_path, quicksand_oci_cache_dir
from .._types import (
    NO_WINDOW_CREATIONFLAGS,
    EnvironmentVariables,
    FilePatterns,
    ImageConfig,
    LocalImageManifest,
    PullPolicy,
)
from ..host.arch import Architecture, _detect_architecture
from ..host.os_ import Accelerator
from .image_resolver import LOCAL_IMAGE_VERSION, QUICKSAND_KERNEL, ImageNotCachedError
from .platform import get_platform_config_for_arch, get_runtime

logger = logging.getLogger("quicksand.oci")

OCI_REF_PREFIX = "docker://"
OCI_REF_PREFIXES = ("docker://", "oci://")
QUICKSAND_GHCR_REGISTRY = "ghcr.io/microsoft/quicksand"

_DOCKER_HUB_REGISTRY = "registry-1.docker.io"
_DOCKER_HUB_ALIASES = frozenset({"docker.io", "index.docker.io", _DOCKER_HUB_REGISTRY})
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_REGISTRY_RE = re.compile(
    r"^(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::([0-9]{1,5}))?$"
)
_REPO_SEGMENT_RE = re.compile(r"^[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*$")
_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
_VERSION_TAG_RE = re.compile(
    r"^(?:[1-9]\d*|0)(?:\.(?:[1-9]\d*|0))*(?:(?:a|b|rc)(?:[1-9]\d*|0))?"
    r"(?:\.post(?:[1-9]\d*|0))?(?:\.dev(?:[1-9]\d*|0))?$"
)
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_WWW_AUTH_PARAM_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_-]*)="((?:\\.|[^"\\])*)"')


def _is_editable_distribution(package_name: str) -> bool:
    """Return True if *package_name* is installed as a PEP 610 editable package."""
    from importlib.metadata import PackageNotFoundError, distribution

    try:
        raw = distribution(package_name).read_text("direct_url.json")
    except (PackageNotFoundError, OSError):
        return False
    if not raw:
        return False
    try:
        data = json.loads(raw)
    except ValueError:
        return False
    dir_info = data.get("dir_info")
    return isinstance(dir_info, dict) and dir_info.get("editable") is True


def ghcr_image_ref(
    image_name: str, package_version: str, *, package_name: str | None = None
) -> str:
    """Return the GHCR OCI reference for a Quicksand image package.

    Published versions (stable, prerelease, post-release, or published ``.devN``
    wheels) pin to the exact matching tag
    ``ghcr.io/microsoft/quicksand/<image_name>:<version>``. Local editable
    ``.devN`` checkouts, local ``+...`` versions, or uninstalled (``"0.0.0"``)
    versions fall back to ``:latest``.
    """
    ver = package_version.strip()
    if ver and ver != "0.0.0" and _VERSION_TAG_RE.match(ver):
        if ".dev" in ver and package_name is not None and _is_editable_distribution(package_name):
            tag = "latest"
        else:
            tag = ver
    else:
        tag = "latest"
    return f"{QUICKSAND_GHCR_REGISTRY}/{image_name}:{tag}"


class OciImageNotFoundError(RuntimeError):
    """Raised when an OCI registry reports an image or manifest is not found."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class _NoMatchingPlatformError(RuntimeError):
    """Internal error raised when an OCI index branch has no matching platform."""


class _IndexDepthExceededError(_NoMatchingPlatformError):
    """Internal error raised when an OCI index branch exceeds ``_MAX_INDEX_DEPTH``."""


class _OciAuthError(RuntimeError):
    """Internal error raised when an OCI bearer token endpoint rejects credentials."""


_MEDIA_OCI_INDEX = "application/vnd.oci.image.index.v1+json"
_MEDIA_DOCKER_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
_MEDIA_OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_MEDIA_DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"

_MANIFEST_ACCEPT = ", ".join(
    [_MEDIA_OCI_INDEX, _MEDIA_DOCKER_LIST, _MEDIA_OCI_MANIFEST, _MEDIA_DOCKER_MANIFEST]
)
_INDEX_MEDIA_TYPES = frozenset({_MEDIA_OCI_INDEX, _MEDIA_DOCKER_LIST})

_COMPLETE_MARKER = ".complete"
_OCI_CONVERTER_VERSION = "2"
_MIN_DISK_BYTES = 256 * 1024 * 1024  # 256 MiB virtual sparse ext4
_DISK_ALIGN_BYTES = 64 * 1024 * 1024  # round up to 64 MiB increments
_DISK_HEADROOM_FACTOR = 1.45
_DISK_FIXED_OVERHEAD = 64 * 1024 * 1024
_MIN_DISK_SIZE_LABEL = "io.quicksand.min-disk-size-mb"
_MAX_LABEL_MIN_DISK_BYTES = 256 * 1024 * 1024 * 1024  # 256 GiB cap on label-requested size
_MKFS_TIMEOUT_SECS = 180
_MAX_REDIRECTS = 10
_MAX_INDEX_DEPTH = 4
_MAX_MANIFEST_REQUESTS = 32
_MAX_MANIFEST_BYTES = 4 * 1024 * 1024  # 4 MiB cap per manifest/index response
_DEFAULT_MAX_OCI_ENTRIES = 500_000
_DEFAULT_MAX_OCI_BYTES = 16 * 1024 * 1024 * 1024  # 16 GiB uncompressed cap


# =====================================================================
# Reference parsing & cache paths
# =====================================================================


class PullCancelledError(RuntimeError):
    """Raised when an image pull is cancelled before completion."""


def _check_cancelled(cancel_event: threading.Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise PullCancelledError("Image pull cancelled")


def is_oci_ref(image: str) -> bool:
    """Return True if *image* has an explicit OCI scheme (``docker://`` or ``oci://``)."""
    return image.startswith(OCI_REF_PREFIXES)


def default_oci_cache_dir() -> Path:
    """Return the default OCI cache root (``$QUICKSAND_HOME/cache/oci``)."""
    return quicksand_oci_cache_dir()


@dataclasses.dataclass(frozen=True)
class OciImageRef:
    """Parsed OCI image reference."""

    original: str
    registry: str
    repository: str
    tag: str | None
    digest: str | None

    @property
    def reference(self) -> str:
        """Manifest reference segment (digest takes precedence over tag)."""
        if self.digest:
            return self.digest
        return self.tag or "latest"

    @property
    def canonical(self) -> str:
        """Canonical ``docker://<registry>/<repository>[:<tag>][@<digest>]`` string."""
        ref = f"{OCI_REF_PREFIX}{self.registry}/{self.repository}"
        if self.tag:
            ref += f":{self.tag}"
        if self.digest:
            ref += f"@{self.digest}"
        return ref

    @property
    def display_name(self) -> str:
        """Short filesystem-safe display name for ``LocalImageManifest.name``."""
        repo = self.repository
        if self.registry == _DOCKER_HUB_REGISTRY and repo.startswith("library/"):
            repo = repo[len("library/") :]
        suffix = self.tag or (self.digest.split(":", 1)[1][:12] if self.digest else "latest")
        raw = f"{repo}-{suffix}"
        cleaned = _SAFE_NAME_RE.sub("-", raw).strip(".-")
        return (cleaned or "oci-image")[:120]


def parse_oci_ref(ref: str) -> OciImageRef:
    """Parse an OCI image reference into registry, repo, tag, and digest.

    Accepts schemeless refs as well as explicit ``docker://`` and ``oci://``
    prefixes, following Docker / OCI canonicalization rules:

    - ``alpine:3.23`` / ``docker://alpine:3.23`` -> ``registry-1.docker.io``, ``library/alpine``,
      ``3.23``
    - ``alpine`` -> ``registry-1.docker.io``, ``library/alpine``, ``latest``
    - ``ghcr.io/org/app:v1`` / ``oci://ghcr.io/org/app:v1`` -> ``ghcr.io``, ``org/app``, ``v1``
    - ``localhost:5000/img@sha256:...`` -> ``localhost:5000``, ``img``, digest
    """
    body = ref
    for prefix in OCI_REF_PREFIXES:
        if body.startswith(prefix):
            body = body[len(prefix) :]
            break
    body = body.strip()
    if not body:
        raise ValueError(f"Empty OCI image reference: {ref!r}")
    if "://" in body:
        raise ValueError(f"Unsupported scheme in OCI image reference: {ref!r}")
    if any(ch.isspace() for ch in body):
        raise ValueError(f"Whitespace is not allowed in OCI image reference: {ref!r}")
    if is_filesystem_path(body):
        raise ValueError(f"Filesystem path is not an OCI image reference: {ref!r}")

    digest: str | None = None
    if "@" in body:
        body, digest = body.rsplit("@", 1)
        if not _DIGEST_RE.match(digest):
            raise ValueError(
                f"Unsupported or malformed OCI digest {digest!r} in {ref!r} "
                "(expected 'sha256:<64 hex chars>')"
            )

    # Split optional registry from repository[:tag]. The first path segment is a
    # registry hostname if it contains '.', ':', or equals 'localhost'.
    if "/" in body:
        first, rest = body.split("/", 1)
        if "." in first or ":" in first or first.lower() == "localhost":
            reg_match = _REGISTRY_RE.match(first)
            if not reg_match:
                raise ValueError(f"Invalid registry in OCI image reference: {ref!r}")
            port_str = reg_match.group(1)
            if port_str is not None and not (1 <= int(port_str) <= 65535):
                raise ValueError(f"Invalid registry port in OCI image reference: {ref!r}")
            registry = first.lower()
            repo_and_tag = rest
        else:
            registry = _DOCKER_HUB_REGISTRY
            repo_and_tag = body
    else:
        registry = _DOCKER_HUB_REGISTRY
        repo_and_tag = body

    if registry in _DOCKER_HUB_ALIASES:
        registry = _DOCKER_HUB_REGISTRY

    tag: str | None = None
    if ":" in repo_and_tag:
        repository, tag = repo_and_tag.rsplit(":", 1)
        if not tag or "/" in tag or not _TAG_RE.match(tag):
            raise ValueError(f"Invalid tag in OCI image reference: {ref!r}")
    else:
        repository = repo_and_tag
        if digest is None:
            tag = "latest"

    if not repository or repository.startswith("/") or repository.endswith("/"):
        raise ValueError(f"Invalid repository in OCI image reference: {ref!r}")
    segments = repository.split("/")
    if any(not _REPO_SEGMENT_RE.match(seg) for seg in segments):
        raise ValueError(f"Invalid repository in OCI image reference: {ref!r}")

    if registry == _DOCKER_HUB_REGISTRY and "/" not in repository:
        repository = f"library/{repository}"

    return OciImageRef(
        original=ref,
        registry=registry,
        repository=repository,
        tag=tag,
        digest=digest,
    )


def _normalize_target_arch(arch: str | None) -> str:
    """Return OCI architecture string (``'amd64'`` or ``'arm64'``) for *arch*."""
    if arch is None:
        return _detect_architecture().image_arch
    try:
        return Architecture.from_str(arch).image_arch
    except ValueError as e:
        raise ValueError(f"Unsupported architecture {arch!r}; expected 'amd64' or 'arm64'") from e


def _mkdir_private(path: Path, *, parents: bool = True, exist_ok: bool = True) -> None:
    """Create *path* with owner-only permissions (``0o700``) on POSIX."""
    path.mkdir(mode=0o700, parents=parents, exist_ok=exist_ok)
    if os.name != "nt":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o700)


# =====================================================================
# Docker config credentials & OCI Distribution v2 client
# =====================================================================


def _load_docker_basic_auth(registry: str) -> str | None:
    """Return a ``Basic <b64>`` header value from ``~/.docker/config.json``, if present."""
    docker_dir = Path(os.environ.get("DOCKER_CONFIG", str(Path.home() / ".docker")))
    config_path = docker_dir / "config.json"
    if not config_path.is_file():
        return None
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    auths = data.get("auths")
    if not isinstance(auths, dict):
        return None

    candidates = [registry, f"https://{registry}", f"https://{registry}/v2/"]
    if registry == _DOCKER_HUB_REGISTRY:
        candidates.extend(
            [
                "https://index.docker.io/v1/",
                "https://index.docker.io/v2/",
                "index.docker.io",
                "docker.io",
            ]
        )

    for key in candidates:
        entry = auths.get(key)
        if not isinstance(entry, dict):
            continue
        raw_auth = entry.get("auth")
        if isinstance(raw_auth, str) and raw_auth.strip():
            return f"Basic {raw_auth.strip()}"
        username = entry.get("username")
        password = entry.get("password")
        if isinstance(username, str) and isinstance(password, str):
            token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
            return f"Basic {token}"
    return None


def _parse_bearer_challenge(header: str) -> dict[str, str] | None:
    """Parse ``WWW-Authenticate: Bearer realm="...",service="...",scope="..."``."""
    stripped = header.strip()
    if not stripped.lower().startswith("bearer "):
        return None
    params: dict[str, str] = {}
    for match in _WWW_AUTH_PARAM_RE.finditer(stripped[7:]):
        params[match.group(1).lower()] = match.group(2).replace('\\"', '"')
    if "realm" not in params:
        return None
    return params


_IN_PROGRESS_ERRNOS = frozenset(
    e
    for e in (errno.EINPROGRESS, errno.EWOULDBLOCK, getattr(errno, "WSAEWOULDBLOCK", None))
    if e is not None
)
_DNS_MAX_CONCURRENT = 8
_DNS_SEMAPHORE = threading.BoundedSemaphore(_DNS_MAX_CONCURRENT)


def _abort_stream(stream: Any) -> None:
    """Wake blocked I/O on an httpcore NetworkStream's socket.

    On POSIX, calls ``socket.socket.shutdown(raw_sock, SHUT_RDWR)`` directly so
    ``SSLSocket.shutdown()`` never clears ``_sslobj`` and the request thread
    retains sole ownership of fd teardown (avoiding macOS OpenSSL close races).
    On Windows, Winsock ``shutdown()`` does not unblock a pending ``recv()``, so
    we also close the underlying socket handle directly via
    ``socket.socket.close(raw_sock)``.
    """
    raw_sock = getattr(stream, "_sock", None)
    if raw_sock is None:
        return
    if isinstance(raw_sock, socket.socket):
        with contextlib.suppress(OSError):
            socket.socket.shutdown(raw_sock, socket.SHUT_RDWR)
        if sys.platform == "win32":
            with contextlib.suppress(OSError):
                socket.socket.close(raw_sock)
        return
    with contextlib.suppress(OSError):
        raw_sock.shutdown(socket.SHUT_RDWR)
    if sys.platform == "win32":
        with contextlib.suppress(OSError):
            raw_sock.close()


def _connection_stream_ids(conn: Any) -> set[int]:
    """Collect ids of all ``_network_stream`` objects (wrapped and inner) on *conn*."""
    ids: set[int] = set()
    seen: set[int] = set()
    cur = conn
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        stream = getattr(cur, "_network_stream", None)
        if stream is not None:
            ids.add(id(stream))
            inner = getattr(stream, "_stream", None)
            if inner is not None:
                ids.add(id(inner))
        cur = getattr(cur, "_connection", None)
    return ids


def _abort_connection_streams(conn: Any) -> None:
    """Abort every ``_network_stream`` reachable through nested httpcore connections."""
    seen: set[int] = set()
    cur = conn
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        stream = getattr(cur, "_network_stream", None)
        if stream is not None:
            _abort_stream(stream)
        cur = getattr(cur, "_connection", None)


def _iter_client_pools(client: httpx.Client) -> list[Any]:
    """Return all httpcore pools attached to *client* (default transport + proxy mounts)."""
    transports: list[Any] = []
    default_transport = getattr(client, "_transport", None)
    if default_transport is not None:
        transports.append(default_transport)
    mounts = getattr(client, "_mounts", None)
    if isinstance(mounts, dict):
        transports.extend(mounts.values())
    pools: list[Any] = []
    seen: set[int] = set()
    for transport in transports:
        pool = getattr(transport, "_pool", None)
        if pool is not None and id(pool) not in seen:
            seen.add(id(pool))
            pools.append(pool)
    return pools


class _StreamTracker:
    """Tracks live httpcore NetworkStreams from TCP connect through TLS and reads."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._streams: set[Any] = set()
        self._aborted = False

    @property
    def is_aborted(self) -> bool:
        with self._lock:
            return self._aborted

    def add(self, stream: Any) -> None:
        with self._lock:
            self._streams.add(stream)
            aborted = self._aborted
        if aborted:
            _abort_stream(stream)

    def discard(self, stream: Any) -> None:
        with self._lock:
            self._streams.discard(stream)

    def abort_all(self, *, exclude_ids: set[int] | None = None) -> None:
        with self._lock:
            self._aborted = True
            streams = list(self._streams)
        for stream in streams:
            if exclude_ids and id(stream) in exclude_ids:
                continue
            _abort_stream(stream)


def _detach_exclusive_connection(pool: Any, target_pr: Any, conn: Any) -> bool:
    """Atomically detach *conn* from *pool* if no other request shares it.

    Holding ``pool._optional_thread_lock`` across both the sharing check and
    removal from ``pool._connections`` prevents another request (e.g. an HTTP/2
    stream) from being assigned to *conn* before its socket is shut down.
    """
    if conn is None:
        return False
    if pool is None:
        return True
    pool_lock = getattr(pool, "_optional_thread_lock", None)
    lock_cm = pool_lock if pool_lock is not None else contextlib.nullcontext()
    with lock_cm:
        for other_pr in getattr(pool, "_requests", ()):
            if other_pr is not target_pr and getattr(other_pr, "connection", None) is conn:
                return False
        conns = getattr(pool, "_connections", None)
        if isinstance(conns, list):
            with contextlib.suppress(ValueError):
                conns.remove(conn)
        return True


def _wrap_pool_request_wait(
    pool: Any,
    pool_request: Any,
    cancel_event: threading.Event,
) -> None:
    """Make ``pool_request.wait_for_connection`` cancellation-aware without re-queuing."""
    if getattr(pool_request, "_quicksand_cancel_wrapped", False):
        return
    orig_wait = getattr(pool_request, "wait_for_connection", None)
    if not callable(orig_wait):
        return

    def _abort_if_cancelled() -> None:
        if not cancel_event.is_set():
            return
        pool_lock = getattr(pool, "_optional_thread_lock", None)
        lock_cm = pool_lock if pool_lock is not None else contextlib.nullcontext()
        conn_to_close: Any = None
        with lock_cm:
            conn = getattr(pool_request, "connection", None)
            if conn is not None and not conn.is_idle():
                shared = any(
                    other is not pool_request and getattr(other, "connection", None) is conn
                    for other in getattr(pool, "_requests", ())
                )
                if not shared:
                    conns = getattr(pool, "_connections", None)
                    if isinstance(conns, list):
                        with contextlib.suppress(ValueError):
                            conns.remove(conn)
                    conn_to_close = conn
        if conn_to_close is not None and hasattr(conn_to_close, "close"):
            with contextlib.suppress(Exception):
                conn_to_close.close()
        _check_cancelled(cancel_event)

    def _check_assigned_or_mark_timed_out() -> Any:
        pool_lock = getattr(pool, "_optional_thread_lock", None)
        lock_cm = pool_lock if pool_lock is not None else contextlib.nullcontext()
        with lock_cm:
            conn = getattr(pool_request, "connection", None)
            if conn is not None:
                return conn
            pool_request._quicksand_timed_out = True
            return None

    def _wait(timeout: float | None = None) -> Any:
        import httpcore

        _abort_if_cancelled()
        conn = getattr(pool_request, "connection", None)
        if conn is not None:
            return conn
        if timeout == float("inf"):
            timeout = None
        deadline = (time.monotonic() + timeout) if isinstance(timeout, (int, float)) else None
        while getattr(pool_request, "connection", None) is None:
            _abort_if_cancelled()
            step = 0.05
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    conn = _check_assigned_or_mark_timed_out()
                    if conn is not None:
                        _abort_if_cancelled()
                        return conn
                    raise httpcore.PoolTimeout("Timed out waiting for a connection from the pool")
                step = min(step, remaining)
            try:
                conn = orig_wait(timeout=step)
            except httpcore.PoolTimeout:
                _abort_if_cancelled()
                if deadline is not None and time.monotonic() >= deadline:
                    conn = _check_assigned_or_mark_timed_out()
                    if conn is not None:
                        _abort_if_cancelled()
                        return conn
                    raise
                continue
            _abort_if_cancelled()
            return conn
        _abort_if_cancelled()
        return pool_request.connection

    pool_request.wait_for_connection = _wait
    pool_request._quicksand_cancel_wrapped = True


class _CancellablePoolAssign:
    """Refcounted ``pool._assign_requests_to_connections`` keeping cancelled requests exclusive.

    Runs under ``pool._optional_thread_lock`` so cancellable requests never share a
    connection (e.g. HTTP/2 multiplexing) with unrelated requests while preserving
    ``max_connections``, ``pool=0``, FIFO queue ordering, idle keep-alive reuse, and
    all pool subclasses (``ConnectionPool``, ``HTTPProxy``, ``SOCKSProxy``).
    """

    def __init__(self, pool: Any, orig: Any, *, had_instance_attr: bool) -> None:
        self._pool = pool
        self._orig = orig
        self._had_instance_attr = had_instance_attr
        self._refcount = 0
        self.cancellable_requests: dict[int, threading.Event | None] = {}

    def __call__(self) -> list[Any]:
        cancellable_reqs = self.cancellable_requests
        if not cancellable_reqs:
            return self._orig()

        pool = self._pool
        conns = pool._connections
        reqs = pool._requests
        max_conns = getattr(pool, "_max_connections", None)
        max_keepalive = getattr(pool, "_max_keepalive_connections", None)

        closing_connections: list[Any] = []
        for connection in list(conns):
            if connection.is_closed():
                conns.remove(connection)
            elif connection.has_expired() or (
                max_keepalive is not None
                and connection.is_idle()
                and sum(1 for c in conns if c.is_idle()) > max_keepalive
            ):
                conns.remove(connection)
                closing_connections.append(connection)

        busy_conns: set[Any] = set()
        cancellable_conns: set[Any] = set()
        for pr in reqs:
            assigned = getattr(pr, "connection", None)
            if assigned is not None:
                busy_conns.add(assigned)
                if id(pr.request) in cancellable_reqs:
                    cancellable_conns.add(assigned)

        draining_conns: set[Any] = set()
        for pool_request in [pr for pr in reqs if pr.is_queued()]:
            if getattr(pool_request, "_quicksand_timed_out", False):
                continue
            origin = pool_request.request.url.origin
            req_id = id(pool_request.request)
            is_cancellable = req_id in cancellable_reqs
            cancel_event = cancellable_reqs.get(req_id) if is_cancellable else None
            if is_cancellable and cancel_event is not None and cancel_event.is_set():
                _wrap_pool_request_wait(pool, pool_request, cancel_event)
                continue

            available_connections = [
                connection
                for connection in conns
                if connection.can_handle_request(origin)
                and connection.is_available()
                and (
                    connection not in busy_conns
                    if is_cancellable
                    else (connection not in cancellable_conns and connection not in draining_conns)
                )
            ]
            idle_connections = [
                connection
                for connection in conns
                if connection.is_idle() and connection not in busy_conns
            ]

            if available_connections:
                connection = available_connections[0]
                pool_request.assign_to_connection(connection)
            elif max_conns is None or len(conns) < max_conns:
                connection = pool.create_connection(origin)
                conns.append(connection)
                pool_request.assign_to_connection(connection)
            elif idle_connections:
                connection = idle_connections[0]
                conns.remove(connection)
                closing_connections.append(connection)
                connection = pool.create_connection(origin)
                conns.append(connection)
                pool_request.assign_to_connection(connection)
            else:
                if is_cancellable:
                    if cancel_event is not None:
                        _wrap_pool_request_wait(pool, pool_request, cancel_event)
                    matching_busy = [
                        c for c in conns if c in busy_conns and c.can_handle_request(origin)
                    ]
                    candidates = matching_busy or [c for c in conns if c in busy_conns]
                    for conn in candidates:
                        if conn not in cancellable_conns and conn not in draining_conns:
                            draining_conns.add(conn)
                            break
                continue

            busy_conns.add(connection)
            if is_cancellable:
                cancellable_conns.add(connection)

        return closing_connections


class _ActiveRequest:
    """Per-request ownership state coordinating socket abort vs. return to pool."""

    def __init__(self, request: Any) -> None:
        self.request = request
        self.tracker = _StreamTracker()
        self.lock = threading.Lock()
        self.closed = False
        self.aborted = False
        self.detached_conns: list[Any] = []


def _close_detached_conns(conns: list[Any]) -> None:
    """Close connections detached during abort on the request thread so fds never leak."""
    for conn in conns:
        if hasattr(conn, "close"):
            with contextlib.suppress(Exception):
                conn.close()


class _CancelScope:
    """Per-scope cancellation state routing only this scope's in-flight requests."""

    def __init__(
        self,
        cancel_event: threading.Event,
        pools: tuple[Any, ...] = (),
        parent: _CancelScope | None = None,
    ) -> None:
        self.cancel_event = cancel_event
        self.pools = pools
        self.parent = parent
        self.fallback_tracker = _StreamTracker()
        self._lock = threading.Lock()
        self._active_requests: dict[int, _ActiveRequest] = {}
        self._aborted = False

    def resolve_for_pool(self, pool: Any) -> _CancelScope | None:
        """Return the innermost scope covering *pool*, walking enclosing scopes."""
        cur: _CancelScope | None = self
        while cur is not None:
            if any(p is pool for p in cur.pools):
                return cur
            cur = cur.parent
        return None

    def register_request(self, request: Any) -> _ActiveRequest:
        active_req = _ActiveRequest(request)
        with self._lock:
            self._active_requests[id(request)] = active_req
            aborted = self._aborted
        if aborted:
            with active_req.lock:
                if not active_req.closed:
                    active_req.aborted = True
                    active_req.tracker.abort_all()
        return active_req

    def unregister_request(self, request: Any) -> tuple[bool, list[Any]]:
        """Mark *request* closed atomically; return ``(aborted, detached_conns)``."""
        with self._lock:
            active_req = self._active_requests.pop(id(request), None)
        if active_req is None:
            return False, []
        with active_req.lock:
            active_req.closed = True
            detached = list(active_req.detached_conns)
            active_req.detached_conns.clear()
            return active_req.aborted, detached

    def abort_active(self, pools: list[Any]) -> None:
        with self._lock:
            self._aborted = True
            active_reqs = list(self._active_requests.values())
        self.fallback_tracker.abort_all()
        has_pool_queue = any(hasattr(pool, "_requests") for pool in pools)
        for active_req in active_reqs:
            with active_req.lock:
                if active_req.closed:
                    continue
                shared = False
                matched_conns: list[Any] = []
                other_stream_ids: set[int] = set()
                for pool in pools:
                    pool_lock = getattr(pool, "_optional_thread_lock", None)
                    lock_cm = pool_lock if pool_lock is not None else contextlib.nullcontext()
                    with lock_cm:
                        reqs = list(getattr(pool, "_requests", ()))
                        for pool_req in reqs:
                            if getattr(pool_req, "request", None) is not active_req.request:
                                continue
                            conn = getattr(pool_req, "connection", None)
                            if conn is None:
                                continue
                            if any(
                                other is not pool_req and getattr(other, "connection", None) is conn
                                for other in reqs
                            ):
                                shared = True
                            else:
                                conns = getattr(pool, "_connections", None)
                                if isinstance(conns, list):
                                    with contextlib.suppress(ValueError):
                                        conns.remove(conn)
                                matched_conns.append(conn)
                        for other_conn in getattr(pool, "_connections", ()):
                            other_stream_ids.update(_connection_stream_ids(other_conn))
                if shared:
                    continue
                if has_pool_queue and not matched_conns:
                    continue
                active_req.aborted = True
                active_req.tracker.abort_all(exclude_ids=other_stream_ids)
                for conn in matched_conns:
                    if conn not in active_req.detached_conns:
                        active_req.detached_conns.append(conn)
                    _abort_connection_streams(conn)


_ACTIVE_CANCEL_SCOPE: contextvars.ContextVar[_CancelScope | None] = contextvars.ContextVar(
    "quicksand_http_cancel_scope",
    default=None,
)
_ACTIVE_REQUEST_TRACKER: contextvars.ContextVar[_StreamTracker | None] = contextvars.ContextVar(
    "quicksand_http_request_tracker",
    default=None,
)
_POOL_WRAP_LOCK = threading.Lock()


def _cancellable_getaddrinfo(
    host: str,
    port: int,
    *,
    timeout: float | None,
    cancel_event: threading.Event,
) -> list[Any]:
    """Run ``socket.getaddrinfo`` in a bounded daemon worker so DNS stalls respect cancellation."""
    _check_cancelled(cancel_event)
    deadline = (time.monotonic() + timeout) if timeout is not None else None
    while True:
        step = 0.05
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"DNS lookup timed out for {host}:{port}")
            step = min(step, remaining)
        if _DNS_SEMAPHORE.acquire(timeout=step):
            break
        _check_cancelled(cancel_event)

    done = threading.Event()
    result: list[Any] = []
    error: list[BaseException] = []

    def _resolve() -> None:
        try:
            result.extend(socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM))
        except BaseException as exc:
            error.append(exc)
        finally:
            _DNS_SEMAPHORE.release()
            done.set()

    try:
        threading.Thread(target=_resolve, name="quicksand-dns-resolve", daemon=True).start()
    except BaseException:
        _DNS_SEMAPHORE.release()
        raise

    while True:
        step = 0.05
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"DNS lookup timed out for {host}:{port}")
            step = min(step, remaining)
        if done.wait(step):
            break
        _check_cancelled(cancel_event)
    _check_cancelled(cancel_event)
    if error:
        raise error[0]
    return result


def _wait_socket_connect_ready(sock: socket.socket, timeout: float) -> bool:
    """Wait up to *timeout* seconds for a non-blocking ``connect_ex`` socket to complete."""
    if hasattr(select, "poll"):
        poller = select.poll()
        poller.register(sock, select.POLLOUT | select.POLLERR | select.POLLHUP)
        return bool(poller.poll(max(1, int(timeout * 1000))))
    _, writable, exceptional = select.select([], [sock], [sock], timeout)
    return bool(writable or exceptional)


def _cancellable_connect_tcp(
    host: str,
    port: int,
    *,
    timeout: float | None,
    local_address: str | None,
    socket_options: Any,
    cancel_event: threading.Event,
) -> socket.socket:
    """Dial TCP with cancellation polling across DNS lookup and per-address connect()."""
    infos = _cancellable_getaddrinfo(host, port, timeout=timeout, cancel_event=cancel_event)
    if not infos:
        raise OSError(f"getaddrinfo returned empty list for {host}:{port}")

    last_err: OSError | None = None
    for af, socktype, proto, _, sa in infos:
        _check_cancelled(cancel_event)
        addr_deadline = (time.monotonic() + timeout) if timeout is not None else None
        sock: socket.socket | None = None
        try:
            sock = socket.socket(af, socktype, proto)
            if local_address is not None:
                sock.bind((local_address, 0))
            sock.setblocking(False)
            err = sock.connect_ex(sa)
            if err in _IN_PROGRESS_ERRNOS:
                while True:
                    _check_cancelled(cancel_event)
                    step = 0.05
                    if addr_deadline is not None:
                        remaining = addr_deadline - time.monotonic()
                        if remaining <= 0:
                            raise TimeoutError(f"Timed out connecting to {host}:{port}")
                        step = min(step, remaining)
                    if _wait_socket_connect_ready(sock, step):
                        err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                        break
            if err != 0:
                raise OSError(err, os.strerror(err))
            sock.setblocking(True)
            sock.settimeout(timeout)
            for option in socket_options or ():
                sock.setsockopt(*option)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return sock
        except BaseException as exc:
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.close()
            if isinstance(exc, OSError):
                last_err = exc
                continue
            raise
    assert last_err is not None
    raise last_err


class _TrackedNetworkStream:
    """Proxy over an httpcore NetworkStream that registers TCP and TLS sockets."""

    def __init__(self, stream: Any, tracker: _StreamTracker) -> None:
        self._stream = stream
        self._tracker = tracker
        tracker.add(stream)

    def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> Any:
        if isinstance(self._stream, _TrackedNetworkStream):
            upgraded = self._stream.start_tls(
                ssl_context, server_hostname=server_hostname, timeout=timeout
            )
            return _TrackedNetworkStream(upgraded, self._tracker)

        raw_sock = getattr(self._stream, "_sock", None)
        if not isinstance(raw_sock, socket.socket) or isinstance(raw_sock, ssl.SSLSocket):
            upgraded = self._stream.start_tls(
                ssl_context, server_hostname=server_hostname, timeout=timeout
            )
            return _TrackedNetworkStream(upgraded, self._tracker)

        import httpcore
        from httpcore._backends.sync import SyncStream

        try:
            raw_sock.settimeout(timeout)
            ssl_sock = ssl_context.wrap_socket(
                raw_sock,
                server_hostname=server_hostname,
                do_handshake_on_connect=False,
            )
        except TimeoutError as exc:
            self.close()
            raise httpcore.ConnectTimeout(exc) from exc
        except OSError as exc:
            self.close()
            raise httpcore.ConnectError(exc) from exc

        upgraded = SyncStream(ssl_sock)
        wrapped = _TrackedNetworkStream(upgraded, self._tracker)
        try:
            if self._tracker.is_aborted:
                raise httpcore.ConnectError("Connection cancelled before TLS handshake")
            ssl_sock.do_handshake()
        except TimeoutError as exc:
            wrapped.close()
            raise httpcore.ConnectTimeout(exc) from exc
        except httpcore.ConnectError:
            wrapped.close()
            raise
        except (OSError, AttributeError, ValueError) as exc:
            wrapped.close()
            raise httpcore.ConnectError(exc) from exc
        finally:
            self._tracker.discard(self._stream)
        return wrapped

    def close(self) -> None:
        self._tracker.discard(self._stream)
        self._stream.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def _wrap_response_stream(
    response: Any,
    on_release: Callable[[], tuple[bool, list[Any]]],
    on_untrack: Callable[[], None] | None = None,
) -> None:
    """Hook ``response.stream.close`` so tracking releases before pool return."""
    stream = getattr(response, "stream", None)
    if stream is None or not hasattr(stream, "close"):
        _, detached = on_release()
        _close_detached_conns(detached)
        if on_untrack is not None:
            on_untrack()
        return
    orig_close = stream.close
    released = False

    def _close() -> Any:
        nonlocal released
        if not released:
            released = True
            was_aborted, detached = on_release()
            _close_detached_conns(detached)
            if was_aborted:
                pool_req = getattr(stream, "_pool_request", None)
                pool = getattr(stream, "_pool", None)
                conn = getattr(pool_req, "connection", None)
                if (
                    conn is not None
                    and conn not in detached
                    and hasattr(conn, "close")
                    and _detach_exclusive_connection(pool, pool_req, conn)
                ):
                    with contextlib.suppress(Exception):
                        conn.close()
            if on_untrack is not None:
                on_untrack()
        return orig_close()

    stream.close = _close


class _CancellableHandleRequest:
    """Refcounted ``pool.handle_request`` wrapper tracking per-request cancellation."""

    def __init__(
        self,
        pool: Any,
        orig: Any,
        *,
        had_instance_attr: bool,
        assign_wrapper: _CancellablePoolAssign | None = None,
    ) -> None:
        self._pool = pool
        self._orig = orig
        self._had_instance_attr = had_instance_attr
        self._assign_wrapper = assign_wrapper
        self._refcount = 0

    def _mark_cancellable(self, req_id: int, cancel_event: threading.Event | None = None) -> None:
        if self._assign_wrapper is None:
            return
        pool_lock = getattr(self._pool, "_optional_thread_lock", None)
        lock_cm = pool_lock if pool_lock is not None else contextlib.nullcontext()
        with lock_cm:
            self._assign_wrapper.cancellable_requests[req_id] = cancel_event

    def _unmark_cancellable(self, req_id: int) -> None:
        if self._assign_wrapper is None:
            return
        pool_lock = getattr(self._pool, "_optional_thread_lock", None)
        lock_cm = pool_lock if pool_lock is not None else contextlib.nullcontext()
        with lock_cm:
            self._assign_wrapper.cancellable_requests.pop(req_id, None)

    def __call__(self, request: Any) -> Any:
        active = _ACTIVE_CANCEL_SCOPE.get()
        scope = active.resolve_for_pool(self._pool) if active is not None else None
        if scope is None:
            return self._orig(request)

        _check_cancelled(scope.cancel_event)
        req_id = id(request)
        self._mark_cancellable(req_id, scope.cancel_event)
        active_req = scope.register_request(request)
        req_token = _ACTIVE_REQUEST_TRACKER.set(active_req.tracker)
        try:
            response = self._orig(request)
        except BaseException:
            _, detached = scope.unregister_request(request)
            _close_detached_conns(detached)
            self._unmark_cancellable(req_id)
            raise
        finally:
            _ACTIVE_REQUEST_TRACKER.reset(req_token)

        _wrap_response_stream(
            response,
            lambda: scope.unregister_request(request),
            lambda: self._unmark_cancellable(req_id),
        )
        return response


class _CancellableNetworkBackend:
    """Refcounted per-pool SyncBackend wrapper routing cancellation via ContextVar."""

    def __init__(self, inner: Any, pool: Any) -> None:
        self._inner = inner
        self._pool = pool
        self._refcount = 0

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> Any:
        active = _ACTIVE_CANCEL_SCOPE.get()
        scope = active.resolve_for_pool(self._pool) if active is not None else None
        if scope is None:
            return self._inner.connect_tcp(
                host,
                port,
                timeout=timeout,
                local_address=local_address,
                socket_options=socket_options,
            )

        _check_cancelled(scope.cancel_event)
        tracker = _ACTIVE_REQUEST_TRACKER.get() or scope.fallback_tracker
        import httpcore
        from httpcore._backends.sync import SyncBackend, SyncStream

        if type(self._inner) is SyncBackend:
            try:
                sock = _cancellable_connect_tcp(
                    host,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                    cancel_event=scope.cancel_event,
                )
            except TimeoutError as exc:
                raise httpcore.ConnectTimeout(exc) from exc
            except OSError as exc:
                raise httpcore.ConnectError(exc) from exc
            return _TrackedNetworkStream(SyncStream(sock), tracker)

        stream = self._inner.connect_tcp(
            host,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )
        return _TrackedNetworkStream(stream, tracker)

    def connect_unix_socket(self, *args: Any, **kwargs: Any) -> Any:
        active = _ACTIVE_CANCEL_SCOPE.get()
        scope = active.resolve_for_pool(self._pool) if active is not None else None
        if scope is None:
            return self._inner.connect_unix_socket(*args, **kwargs)
        _check_cancelled(scope.cancel_event)
        tracker = _ACTIVE_REQUEST_TRACKER.get() or scope.fallback_tracker
        stream = self._inner.connect_unix_socket(*args, **kwargs)
        return _TrackedNetworkStream(stream, tracker)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


@contextlib.contextmanager
def _cancellable_http(
    client: httpx.Client,
    cancel_event: threading.Event | None,
) -> Iterator[None]:
    """Abort in-flight DNS/TCP/TLS/proxy/HTTP I/O for this scope promptly on cancel."""
    if cancel_event is None:
        yield
        return
    _check_cancelled(cancel_event)
    pools = _iter_client_pools(client)
    existing = _ACTIVE_CANCEL_SCOPE.get()
    if existing is not None and (
        (not pools and existing.cancel_event is cancel_event)
        or (
            bool(pools)
            and all(
                (resolved := existing.resolve_for_pool(p)) is not None
                and resolved.cancel_event is cancel_event
                for p in pools
            )
        )
    ):
        try:
            yield
        except (httpx.HTTPError, OSError):
            _check_cancelled(cancel_event)
            raise
        return

    wrapped_backends: list[tuple[Any, _CancellableNetworkBackend]] = []
    wrapped_assigns: list[tuple[Any, _CancellablePoolAssign]] = []
    wrapped_handlers: list[tuple[Any, _CancellableHandleRequest]] = []
    with _POOL_WRAP_LOCK:
        for pool in pools:
            backend = getattr(pool, "_network_backend", None)
            if backend is not None:
                if not isinstance(backend, _CancellableNetworkBackend):
                    backend = _CancellableNetworkBackend(backend, pool)
                    pool._network_backend = backend
                backend._refcount += 1
                wrapped_backends.append((pool, backend))

            assign_wrapper: _CancellablePoolAssign | None = None
            assign_fn = getattr(pool, "_assign_requests_to_connections", None)
            if (
                assign_fn is not None
                and hasattr(pool, "_connections")
                and hasattr(pool, "_requests")
            ):
                if not isinstance(assign_fn, _CancellablePoolAssign):
                    had_assign_attr = "_assign_requests_to_connections" in getattr(
                        pool, "__dict__", {}
                    )
                    assign_fn = _CancellablePoolAssign(
                        pool, assign_fn, had_instance_attr=had_assign_attr
                    )
                    pool._assign_requests_to_connections = assign_fn
                assign_fn._refcount += 1
                assign_wrapper = assign_fn
                wrapped_assigns.append((pool, assign_fn))

            handler = getattr(pool, "handle_request", None)
            if handler is not None:
                if not isinstance(handler, _CancellableHandleRequest):
                    had_attr = "handle_request" in getattr(pool, "__dict__", {})
                    handler = _CancellableHandleRequest(
                        pool,
                        handler,
                        had_instance_attr=had_attr,
                        assign_wrapper=assign_wrapper,
                    )
                    pool.handle_request = handler
                handler._refcount += 1
                wrapped_handlers.append((pool, handler))

    scope = _CancelScope(cancel_event=cancel_event, pools=tuple(pools), parent=existing)
    token = _ACTIVE_CANCEL_SCOPE.set(scope)
    done = threading.Event()

    def _watch() -> None:
        while not done.is_set():
            if cancel_event.wait(0.05):
                scope.abort_active(pools)
                done.wait(0.05)

    watcher = threading.Thread(target=_watch, name="quicksand-http-cancel", daemon=True)
    watcher.start()
    try:
        yield
    except (httpx.HTTPError, OSError):
        _check_cancelled(cancel_event)
        raise
    finally:
        done.set()
        watcher.join(timeout=1.0)
        _ACTIVE_CANCEL_SCOPE.reset(token)
        with _POOL_WRAP_LOCK:
            for pool, backend in wrapped_backends:
                backend._refcount -= 1
                if backend._refcount <= 0 and getattr(pool, "_network_backend", None) is backend:
                    pool._network_backend = backend._inner
            for pool, handler in wrapped_handlers:
                handler._refcount -= 1
                if handler._refcount <= 0 and getattr(pool, "handle_request", None) is handler:
                    if handler._had_instance_attr:
                        pool.handle_request = handler._orig
                    else:
                        delattr(pool, "handle_request")
            for pool, assign_fn in wrapped_assigns:
                assign_fn._refcount -= 1
                if (
                    assign_fn._refcount <= 0
                    and getattr(pool, "_assign_requests_to_connections", None) is assign_fn
                ):
                    if assign_fn._had_instance_attr:
                        pool._assign_requests_to_connections = assign_fn._orig
                    else:
                        delattr(pool, "_assign_requests_to_connections")


def _is_local_registry(registry: str) -> bool:
    host = registry.rsplit(":", 1)[0].strip("[]").lower()
    return host in ("localhost", "127.0.0.1", "::1")


def _url_origin(url: str) -> tuple[str, str, int | None]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else None
    return (scheme, host, port)


class _OciRegistryClient:
    """Minimal OCI Distribution v2 HTTP client with Bearer auth & safe redirects."""

    def __init__(
        self,
        registry: str,
        *,
        client: httpx.Client | None = None,
        scheme: str | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        self.registry = registry
        self._cancel_event = cancel_event
        if scheme is not None:
            self._scheme = scheme
        elif _is_local_registry(registry) and os.environ.get("QUICKSAND_OCI_INSECURE", "1") != "0":
            self._scheme = "http"
        else:
            self._scheme = "https"
        self._owns_client = client is None
        self._client = client or httpx.Client(
            timeout=httpx.Timeout(connect=30.0, read=120.0, write=30.0, pool=30.0),
            follow_redirects=False,
        )
        self._basic_auth = _load_docker_basic_auth(registry)
        self._token_cache: dict[tuple[str, str, str], str] = {}
        self._registry_origin = _url_origin(self._base_url())
        self._cancel_cm: contextlib.AbstractContextManager[None] | None = None

    def close(self) -> None:
        if self._cancel_cm is not None:
            cm = self._cancel_cm
            self._cancel_cm = None
            cm.__exit__(None, None, None)
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> _OciRegistryClient:
        if self._cancel_event is not None:
            self._cancel_cm = _cancellable_http(self._client, self._cancel_event)
            self._cancel_cm.__enter__()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _base_url(self) -> str:
        return f"{self._scheme}://{self.registry}"

    def _fetch_bearer_token(
        self,
        challenge: dict[str, str],
        *,
        force_refresh: bool = False,
    ) -> str:
        realm = challenge["realm"]
        service = challenge.get("service", "")
        scope = challenge.get("scope", "")
        cache_key = (realm, service, scope)
        if not force_refresh and cache_key in self._token_cache:
            return self._token_cache[cache_key]

        params: dict[str, str] = {}
        if service:
            params["service"] = service
        if scope:
            params["scope"] = scope

        realm_origin = _url_origin(realm)
        if self._scheme == "https" and realm_origin[0] != "https":
            raise RuntimeError(
                f"Refusing insecure OCI bearer token realm {realm!r} for HTTPS registry "
                f"{self.registry!r}"
            )
        headers: dict[str, str] = {}
        if self._basic_auth and (
            realm_origin[0] == "https" or realm_origin == self._registry_origin
        ):
            headers["Authorization"] = self._basic_auth

        full_url = realm
        if params:
            sep = "&" if "?" in realm else "?"
            full_url = f"{realm}{sep}{urllib.parse.urlencode(params)}"
        resp = self._send_following_redirects(
            full_url,
            headers,
            stream=False,
            trusted_origin=realm_origin,
            inherit_client_auth=False,
        )
        try:
            try:
                resp.raise_for_status()
            except httpx.HTTPStatusError as e:
                if e.response.status_code == 429 or e.response.status_code >= 500:
                    raise
                raise _OciAuthError(
                    f"OCI registry authentication failed at {realm} "
                    f"(HTTP {e.response.status_code}); check credentials in ~/.docker/config.json"
                ) from e
            payload = resp.json()
        finally:
            resp.close()
        token = payload.get("token") or payload.get("access_token")
        if not isinstance(token, str) or not token:
            raise RuntimeError(f"OCI auth endpoint {realm} returned no bearer token")
        self._token_cache[cache_key] = token
        return token

    def _request_with_auth(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        stream: bool = False,
    ) -> httpx.Response:
        """Issue GET with Bearer challenge handling and origin-checked redirects."""
        req_headers = dict(headers or {})
        resp = self._send_following_redirects(url, req_headers, stream=stream)
        if resp.status_code == 401 and _url_origin(str(resp.request.url)) == self._registry_origin:
            www_auth = resp.headers.get("www-authenticate", "")
            challenge = _parse_bearer_challenge(www_auth)
            if challenge is not None:
                resp.close()
                cache_key = (
                    challenge["realm"],
                    challenge.get("service", ""),
                    challenge.get("scope", ""),
                )
                had_cached = cache_key in self._token_cache
                token = self._fetch_bearer_token(challenge)
                req_headers["Authorization"] = f"Bearer {token}"
                resp = self._send_following_redirects(url, req_headers, stream=stream)
                # Refresh once if a previously cached bearer token expired mid-pull.
                if (
                    resp.status_code == 401
                    and had_cached
                    and _url_origin(str(resp.request.url)) == self._registry_origin
                ):
                    resp.close()
                    token = self._fetch_bearer_token(challenge, force_refresh=True)
                    req_headers["Authorization"] = f"Bearer {token}"
                    resp = self._send_following_redirects(url, req_headers, stream=stream)
            elif self._basic_auth and "Authorization" not in req_headers:
                resp.close()
                req_headers["Authorization"] = self._basic_auth
                resp = self._send_following_redirects(url, req_headers, stream=stream)
        return resp

    def _send_following_redirects(
        self,
        url: str,
        headers: dict[str, str],
        *,
        stream: bool,
        trusted_origin: tuple[str, str, int | None] | None = None,
        inherit_client_auth: bool = True,
    ) -> httpx.Response:
        origin = trusted_origin if trusted_origin is not None else self._registry_origin
        current_url = url
        current_headers = dict(headers)
        for _ in range(_MAX_REDIRECTS + 1):
            _check_cancelled(self._cancel_event)
            same_origin = _url_origin(current_url) == origin
            req = self._client.build_request("GET", current_url, headers=current_headers)
            send_kwargs: dict[str, Any] = {"stream": stream, "follow_redirects": False}
            if not same_origin:
                # Strip both per-request and client-default Authorization headers/auth.
                req.headers.pop("authorization", None)
                send_kwargs["auth"] = None
            elif not inherit_client_auth:
                # Token exchanges must only send explicitly attached credentials.
                if "Authorization" not in current_headers:
                    req.headers.pop("authorization", None)
                send_kwargs["auth"] = None
            try:
                resp = self._client.send(req, **send_kwargs)
            except (httpx.HTTPError, OSError):
                _check_cancelled(self._cancel_event)
                raise
            try:
                _check_cancelled(self._cancel_event)
            except BaseException:
                resp.close()
                raise
            if resp.status_code not in (301, 302, 303, 307, 308):
                return resp
            location = resp.headers.get("location")
            if not location:
                return resp
            next_url = urllib.parse.urljoin(current_url, location)
            if _url_origin(next_url) != origin:
                current_headers.pop("Authorization", None)
            resp.close()
            current_url = next_url
        raise RuntimeError(f"Too many HTTP redirects while fetching {url}")

    def fetch_manifest(
        self,
        repository: str,
        reference: str,
        *,
        target_arch: str,
        _index_digests: list[str] | None = None,
        _depth_cutoff: list[bool] | None = None,
        _depth: int = 0,
        _request_budget: list[int] | None = None,
        _manifest_cache: dict[str, tuple[dict[str, Any], str, str]] | None = None,
        _failed_subindexes: dict[str, tuple[int, _IndexDepthExceededError | None]] | None = None,
    ) -> tuple[dict[str, Any], str]:
        """Fetch and resolve an OCI/Docker manifest for *target_arch*.

        Returns ``(manifest_dict, platform_manifest_digest)``. Any multi-arch
        OCI index digests traversed on the winning path are appended to
        *_index_digests* if given.
        """
        if _request_budget is None:
            _request_budget = [_MAX_MANIFEST_REQUESTS]
        if _manifest_cache is None:
            _manifest_cache = {}
        if _failed_subindexes is None:
            _failed_subindexes = {}

        cached_entry = _manifest_cache.get(reference) if _DIGEST_RE.match(reference) else None
        if cached_entry is not None:
            doc, doc_media, manifest_digest = cached_entry
        else:
            if _request_budget[0] <= 0:
                raise RuntimeError(
                    f"OCI manifest resolution exceeded {_MAX_MANIFEST_REQUESTS} requests "
                    f"for {repository}:{reference}"
                )
            _request_budget[0] -= 1
            url = f"{self._base_url()}/v2/{repository}/manifests/{reference}"
            resp = self._request_with_auth(url, headers={"Accept": _MANIFEST_ACCEPT}, stream=True)
            try:
                resp.raise_for_status()
                buf = bytearray()
                for chunk in resp.iter_bytes(chunk_size=65536):
                    _check_cancelled(self._cancel_event)
                    buf.extend(chunk)
                    if len(buf) > _MAX_MANIFEST_BYTES:
                        raise RuntimeError(
                            f"OCI manifest for {repository}:{reference} exceeded "
                            f"{_MAX_MANIFEST_BYTES} bytes"
                        )
                _check_cancelled(self._cancel_event)
                raw = bytes(buf)
                header_digest = resp.headers.get("docker-content-digest", "").strip()
                media_type = resp.headers.get("content-type", "").split(";", 1)[0].strip()
            except (httpx.HTTPError, OSError):
                _check_cancelled(self._cancel_event)
                raise
            finally:
                resp.close()

            computed_digest = f"sha256:{hashlib.sha256(raw).hexdigest()}"
            if _DIGEST_RE.match(reference) and computed_digest != reference:
                raise RuntimeError(
                    f"Manifest digest mismatch for {repository}@{reference}: got {computed_digest}"
                )
            manifest_digest = (
                computed_digest
                if not _DIGEST_RE.match(header_digest) or header_digest != computed_digest
                else header_digest
            )

            doc = json.loads(raw)
            doc_media = doc.get("mediaType") or media_type
            _manifest_cache[manifest_digest] = (doc, doc_media, manifest_digest)

        if doc_media in _INDEX_MEDIA_TYPES or "manifests" in doc:
            if _depth >= _MAX_INDEX_DEPTH:
                raise _IndexDepthExceededError(
                    f"OCI image index nesting exceeded {_MAX_INDEX_DEPTH} levels "
                    f"for {repository}:{reference}"
                )
            manifests = doc.get("manifests") or []
            # Try explicitly matching platform descriptors in priority order first,
            # then platform-neutral nested OCI index descriptors (valid per OCI
            # Image Index spec when outer indexes omit platform metadata).
            candidates: list[dict[str, Any]] = _select_platform_manifests(manifests, target_arch)
            for entry in manifests:
                if entry.get("mediaType") not in _INDEX_MEDIA_TYPES:
                    continue
                if entry.get("platform"):
                    continue
                annotations = entry.get("annotations") or {}
                if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
                    continue
                candidates.append(entry)

            depth_error: _IndexDepthExceededError | None = None
            next_depth = _depth + 1
            for entry in candidates:
                sub_digest = entry.get("digest", "")
                if not _DIGEST_RE.match(sub_digest):
                    raise RuntimeError(f"Unsupported platform manifest digest: {sub_digest!r}")
                prev_fail = _failed_subindexes.get(sub_digest)
                if prev_fail is not None and prev_fail[0] <= next_depth:
                    if prev_fail[1] is not None and depth_error is None:
                        depth_error = prev_fail[1]
                    continue
                branch_digests: list[str] = [manifest_digest]
                branch_cutoff: list[bool] = [False]
                try:
                    leaf_doc, leaf_digest = self.fetch_manifest(
                        repository,
                        sub_digest,
                        target_arch=target_arch,
                        _index_digests=branch_digests,
                        _depth_cutoff=branch_cutoff,
                        _depth=next_depth,
                        _request_budget=_request_budget,
                        _manifest_cache=_manifest_cache,
                        _failed_subindexes=_failed_subindexes,
                    )
                except _IndexDepthExceededError as exc:
                    if prev_fail is None or next_depth < prev_fail[0]:
                        _failed_subindexes[sub_digest] = (next_depth, exc)
                    if depth_error is None:
                        depth_error = exc
                    continue
                except _NoMatchingPlatformError:
                    _failed_subindexes[sub_digest] = (0, None)
                    _manifest_cache.pop(sub_digest, None)
                    continue
                if _depth_cutoff is not None and (depth_error is not None or branch_cutoff[0]):
                    _depth_cutoff[0] = True
                if _index_digests is not None:
                    _index_digests.extend(branch_digests)
                return leaf_doc, leaf_digest

            if depth_error is not None:
                raise depth_error

            available = sorted(
                {
                    f"{(m.get('platform') or {}).get('os', '?')}/"
                    f"{(m.get('platform') or {}).get('architecture', '?')}"
                    for m in manifests
                }
            )
            raise _NoMatchingPlatformError(
                f"Image {repository}:{reference} has no linux/{target_arch} manifest "
                f"(available: {', '.join(available) or 'none'})"
            )

        if "config" not in doc or "layers" not in doc:
            raise RuntimeError(
                f"Unsupported OCI manifest format for {repository}:{reference} "
                f"(mediaType={doc_media!r})"
            )
        return doc, manifest_digest

    def download_blob(self, repository: str, digest: str, blobs_dir: Path) -> Path:
        """Download and SHA-256 verify *digest* into content-addressed *blobs_dir*."""
        if not _DIGEST_RE.match(digest):
            raise ValueError(f"Unsupported OCI blob digest: {digest!r}")
        algo, hex_digest = digest.split(":", 1)
        dest_dir = blobs_dir / algo
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / hex_digest
        if dest.is_file():
            return dest

        url = f"{self._base_url()}/v2/{repository}/blobs/{digest}"
        tmp = dest_dir / f".{hex_digest}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
        hasher = hashlib.sha256()
        try:
            resp = self._request_with_auth(url, stream=True)
            try:
                resp.raise_for_status()
                with tmp.open("wb") as fh:
                    for chunk in resp.iter_bytes(chunk_size=65536):
                        _check_cancelled(self._cancel_event)
                        hasher.update(chunk)
                        fh.write(chunk)
                _check_cancelled(self._cancel_event)
            except (httpx.HTTPError, OSError):
                _check_cancelled(self._cancel_event)
                raise
            finally:
                resp.close()

            actual = f"sha256:{hasher.hexdigest()}"
            if actual != digest:
                raise RuntimeError(f"Blob digest mismatch for {repository}@{digest}: got {actual}")
            os.replace(tmp, dest)
            return dest
        except Exception:
            tmp.unlink(missing_ok=True)
            raise


def _select_platform_manifests(
    manifests: list[dict[str, Any]],
    target_arch: str,
) -> list[dict[str, Any]]:
    """Return all ``linux/<target_arch>`` entries in preference order."""
    candidates: list[dict[str, Any]] = []
    for entry in manifests:
        platform = entry.get("platform") or {}
        if platform.get("os") != "linux":
            continue
        if platform.get("architecture") != target_arch:
            continue
        # Skip BuildKit attestation manifests (they set architecture=unknown,
        # but guard on annotations too just in case).
        annotations = entry.get("annotations") or {}
        if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
            continue
        candidates.append(entry)

    if target_arch == "arm64":
        # Prefer v8 or unspecified variant over exotic variants.
        preferred = [
            c for c in candidates if (c.get("platform") or {}).get("variant", "") in ("", "v8")
        ]
        others = [
            c for c in candidates if (c.get("platform") or {}).get("variant", "") not in ("", "v8")
        ]
        return preferred + others
    return candidates


def _select_platform_manifest(
    manifests: list[dict[str, Any]],
    target_arch: str,
) -> dict[str, Any] | None:
    """Pick the best ``linux/<target_arch>`` entry from an OCI index / manifest list."""
    candidates = _select_platform_manifests(manifests, target_arch)
    return candidates[0] if candidates else None


def parse_oci_image_config(raw_config: dict[str, Any]) -> ImageConfig:
    """Extract Quicksand's :class:`ImageConfig` from an OCI/Docker image config JSON."""
    cfg = raw_config.get("config") or {}
    env: dict[str, str] = {}
    for item in cfg.get("Env") or []:
        if isinstance(item, str) and "=" in item:
            key, _, value = item.partition("=")
            env[key] = value
    return ImageConfig(
        env=env,
        workdir=cfg.get("WorkingDir") or None,
        user=cfg.get("User") or None,
        entrypoint=list(cfg.get("Entrypoint") or []),
        cmd=list(cfg.get("Cmd") or []),
    )


# =====================================================================
# Pure-Python OCI layer whiteout merger
# =====================================================================


def _normalize_tar_path(raw: str) -> str:
    """Normalize a tar member path to a clean relative POSIX path.

    Returns ``""`` for the archive root (``"."`` or ``"/"``). Raises
    :class:`ValueError` if any component attempts ``..`` traversal.
    Backslashes are preserved because they are valid POSIX filename characters
    (e.g. systemd escaped unit names).
    """
    parts: list[str] = []
    for seg in raw.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            raise ValueError(f"OCI layer tar entry escapes root: {raw!r}")
        parts.append(seg)
    return "/".join(parts)


class _CancellableReader:
    """Bounded read wrapper that checks *cancel_event* during streaming tar decompression."""

    _MAX_CHUNK = 65536

    def __init__(self, fh: Any, cancel_event: threading.Event | None) -> None:
        self._fh = fh
        self._cancel_event = cancel_event

    def read(self, size: int = -1) -> bytes:
        _check_cancelled(self._cancel_event)
        bounded = self._MAX_CHUNK if (size is None or size < 0 or size > self._MAX_CHUNK) else size
        data = self._fh.read(bounded)
        _check_cancelled(self._cancel_event)
        return data

    def __getattr__(self, name: str) -> Any:
        return getattr(self._fh, name)


@contextlib.contextmanager
def _open_layer_tar(
    blob_path: Path,
    media_type: str = "",
    *,
    cancel_event: threading.Event | None = None,
) -> Iterator[tarfile.TarFile]:
    """Open an OCI layer blob (uncompressed, gzip, or zstd) as a streaming TarFile."""
    with blob_path.open("rb") as probe:
        magic = probe.read(4)

    def _wrap(fh: Any) -> Any:
        return _CancellableReader(fh, cancel_event) if cancel_event is not None else fh

    if magic[:2] == b"\x1f\x8b" or "gzip" in media_type:
        with (
            blob_path.open("rb") as raw_fh,
            gzip.GzipFile(fileobj=_wrap(raw_fh), mode="rb") as gz,
            tarfile.open(fileobj=_wrap(gz), mode="r|") as tf,
        ):
            yield tf
        return

    if magic == b"\x28\xb5\x2f\xfd" or "zstd" in media_type:
        # Support Python 3.14+ stdlib compression.zstd or optional zstandard package.
        try:
            _stdlib_zstd = importlib.import_module("compression.zstd")

            with (
                blob_path.open("rb") as raw_fh,
                _stdlib_zstd.open(_wrap(raw_fh), "rb") as zs,
                tarfile.open(fileobj=_wrap(zs), mode="r|") as tf,
            ):
                yield tf
            return
        except ImportError:
            pass
        try:
            zstandard = importlib.import_module("zstandard")

            dctx = zstandard.ZstdDecompressor()
            with (
                blob_path.open("rb") as raw_fh,
                dctx.stream_reader(_wrap(raw_fh)) as zs,
                tarfile.open(fileobj=_wrap(zs), mode="r|") as tf,
            ):
                yield tf
            return
        except ImportError as e:
            raise RuntimeError(
                f"OCI layer {blob_path.name} is zstd-compressed, which requires Python 3.14+ "
                "or the 'zstandard' package (pip install zstandard)."
            ) from e

    with (
        blob_path.open("rb") as raw_fh,
        tarfile.open(fileobj=_wrap(raw_fh), mode="r|") as tf,
    ):
        yield tf


def merge_oci_layers_to_tar(
    layers: list[tuple[Path, str]],
    out_tar: Path,
    *,
    max_entries: int = _DEFAULT_MAX_OCI_ENTRIES,
    max_uncompressed_bytes: int = _DEFAULT_MAX_OCI_BYTES,
    cancel_event: threading.Event | None = None,
) -> tuple[int, int]:
    """Merge OCI image layers (bottom-to-top) into a single POSIX PAX tar.

    Applies OCI whiteouts (``.wh.<name>`` and ``.wh..wh..opq``) per the OCI
    Image Spec (whiteouts hide lower-layer entries only, never same-layer
    additions) without extracting the layers onto the host filesystem. Preserves
    hardlink payloads across arbitrary link chains even when an upper layer
    whiteouts earlier link targets.

    Returns ``(total_payload_bytes, entry_count)``. Raises ``PullCancelledError``
    if the merge observes that ``cancel_event`` is set.
    """
    # Pass 1: per-layer streaming scan applying whiteouts to lower layers first,
    # then applying this layer's additions in O(N) total time.
    # active_origin[path] = (layer_idx, member_idx) of the concrete tar entry
    # whose payload/metadata backs this path (for hardlinks, follows the chain
    # back to the original regular-file entry).
    active_origin: dict[str, tuple[int, int]] = {}
    is_dir_map: dict[str, bool] = {}
    children_by_parent: dict[str, set[str]] = {}
    # inode_paths[(layer_idx, member_idx)] = surviving paths sharing this entry.
    inode_paths: dict[tuple[int, int], list[str]] = {}

    def _register_parent_links(path: str) -> None:
        cur = path
        while cur:
            parent = cur.rpartition("/")[0]
            kids = children_by_parent.setdefault(parent, set())
            if cur in kids:
                break
            kids.add(cur)
            cur = parent

    def _unlink_single(path: str) -> None:
        origin = active_origin.pop(path, None)
        is_dir_map.pop(path, None)
        parent = path.rpartition("/")[0]
        kids = children_by_parent.get(parent)
        if kids is not None:
            kids.discard(path)
            if not kids:
                children_by_parent.pop(parent, None)
        if origin is not None:
            siblings = inode_paths.get(origin)
            if siblings is not None:
                with contextlib.suppress(ValueError):
                    siblings.remove(path)
                if not siblings:
                    inode_paths.pop(origin, None)

    def _delete_subtree(target: str) -> None:
        """Delete *target* and all active descendants in O(subtree size)."""
        stack = [target]
        while stack:
            cur = stack.pop()
            kids = children_by_parent.pop(cur, None)
            if kids:
                stack.extend(kids)
            if cur in active_origin:
                _unlink_single(cur)

    def _delete_children_of(parent: str) -> None:
        """Delete all active descendants strictly under *parent* (opaque whiteout)."""
        kids = children_by_parent.pop(parent, None)
        if not kids:
            return
        for child in list(kids):
            _delete_subtree(child)

    seen_entries = 0
    seen_payload_bytes = 0
    for layer_idx, (blob_path, media_type) in enumerate(layers):
        _check_cancelled(cancel_event)
        opaque_dirs: list[str] = []
        whiteouts: list[str] = []
        additions: list[tuple[int, str, bool, str | None]] = []

        with _open_layer_tar(blob_path, media_type, cancel_event=cancel_event) as tf:
            for member_idx, member in enumerate(tf):
                if seen_entries % 256 == 0:
                    _check_cancelled(cancel_event)
                seen_entries += 1
                if seen_entries > max_entries:
                    raise ValueError(f"OCI image exceeds maximum entry count ({max_entries})")
                if member.isfile():
                    seen_payload_bytes += member.size
                    if seen_payload_bytes > max_uncompressed_bytes:
                        raise ValueError(
                            f"OCI image exceeds maximum uncompressed size "
                            f"({max_uncompressed_bytes} bytes)"
                        )
                norm = _normalize_tar_path(member.name)
                if not norm:
                    continue
                parent, _, base = norm.rpartition("/")
                if base == ".wh..wh..opq":
                    opaque_dirs.append(parent)
                elif base.startswith(".wh."):
                    target_name = base[4:]
                    if target_name:
                        whiteouts.append(f"{parent}/{target_name}" if parent else target_name)
                else:
                    link_target = _normalize_tar_path(member.linkname) if member.islnk() else None
                    additions.append((member_idx, norm, member.isdir(), link_target))

        # Phase A: apply whiteouts strictly against lower layers.
        for parent in opaque_dirs:
            _delete_children_of(parent)
        for target in whiteouts:
            _delete_subtree(target)

        # Phase B: apply this layer's additions in tar order.
        for member_idx, norm, is_dir, link_target in additions:
            if norm in active_origin:
                if is_dir and is_dir_map.get(norm, False):
                    _unlink_single(norm)
                else:
                    _delete_subtree(norm)

            if link_target is not None and link_target in active_origin:
                origin = active_origin[link_target]
            else:
                origin = (layer_idx, member_idx)

            active_origin[norm] = origin
            is_dir_map[norm] = is_dir
            _register_parent_links(norm)
            inode_paths.setdefault(origin, []).append(norm)

    # Pass 2: stream surviving entries into out_tar. For each surviving inode,
    # the first surviving path is emitted with the real payload and any
    # remaining surviving paths are emitted immediately after as hardlinks to it.
    total_bytes = 0
    entry_count = 0
    with tarfile.open(out_tar, "w", format=tarfile.PAX_FORMAT) as out_tf:
        for layer_idx, (blob_path, media_type) in enumerate(layers):
            _check_cancelled(cancel_event)
            with _open_layer_tar(blob_path, media_type, cancel_event=cancel_event) as tf:
                for member_idx, member in enumerate(tf):
                    if member_idx % 256 == 0:
                        _check_cancelled(cancel_event)
                    out_paths = inode_paths.get((layer_idx, member_idx))
                    if not out_paths:
                        continue

                    primary = out_paths[0]
                    primary_info = _clone_tarinfo(member, primary)
                    if primary_info.islnk():
                        primary_info.linkname = _normalize_tar_path(member.linkname)

                    if primary_info.isfile():
                        extracted = tf.extractfile(member)
                        out_tf.addfile(primary_info, extracted)
                        total_bytes += primary_info.size
                    else:
                        out_tf.addfile(primary_info)
                    entry_count += 1

                    for alias in out_paths[1:]:
                        link_info = _clone_tarinfo(member, alias)
                        link_info.type = tarfile.LNKTYPE
                        link_info.size = 0
                        link_info.linkname = primary
                        out_tf.addfile(link_info)
                        entry_count += 1

    return total_bytes, entry_count


def _clone_tarinfo(src: tarfile.TarInfo, new_name: str) -> tarfile.TarInfo:
    """Copy a TarInfo with a clean normalized name and preserved POSIX metadata."""
    info = tarfile.TarInfo(name=new_name)
    info.size = src.size if src.isfile() else 0
    info.mtime = src.mtime
    info.mode = src.mode & 0o7777
    info.type = src.type
    info.linkname = src.linkname
    info.uid = src.uid
    info.gid = src.gid
    info.uname = src.uname
    info.gname = src.gname
    info.devmajor = src.devmajor
    info.devminor = src.devminor
    return info


# =====================================================================
# One-shot quicksand-kernel mkfs VM (tar -> ext4 qcow2)
# =====================================================================


def _parse_min_disk_size_bytes(raw_config: dict[str, Any]) -> int:
    """Return optional minimum virtual disk size in bytes from OCI image labels."""
    cfg = raw_config.get("config")
    if not isinstance(cfg, dict):
        return 0
    labels = cfg.get("Labels")
    if not isinstance(labels, dict):
        return 0
    raw = labels.get(_MIN_DISK_SIZE_LABEL)
    if raw is None:
        return 0
    try:
        mb = int(str(raw).strip())
    except ValueError:
        logger.warning("Ignoring invalid %s label value: %r", _MIN_DISK_SIZE_LABEL, raw)
        return 0
    if mb <= 0:
        return 0
    return min(mb * 1024 * 1024, _MAX_LABEL_MIN_DISK_BYTES)


def _compute_disk_geometry(
    total_payload_bytes: int,
    entry_count: int,
    *,
    min_disk_bytes: int = 0,
) -> tuple[int, int]:
    """Return ``(virtual_disk_bytes, inode_count)`` for an ext4 rootfs."""
    inodes = max(entry_count * 2 + 8192, 16384)
    # Account for 4 KiB per-file block rounding and 256-byte ext4 inode table overhead.
    block_rounding = entry_count * 4096
    inode_table_bytes = inodes * 256
    raw_bytes = (
        int((total_payload_bytes + block_rounding) * _DISK_HEADROOM_FACTOR)
        + inode_table_bytes
        + _DISK_FIXED_OVERHEAD
    )
    disk_bytes = max(raw_bytes, _MIN_DISK_BYTES, min_disk_bytes)
    rem = disk_bytes % _DISK_ALIGN_BYTES
    if rem:
        disk_bytes += _DISK_ALIGN_BYTES - rem
    if min_disk_bytes > 0:
        # Match ext4's default 16 KiB-per-inode ratio so large label-sized disks
        # (e.g. 5 GiB / 10 GiB) do not exhaust inodes during package installs.
        inodes = max(inodes, disk_bytes // 16384)
    return disk_bytes, inodes


def _resolve_mkfs_kernel(target_arch: str) -> tuple[str, Path, Path, str]:
    """Return ``(vm_arch, kernel_path, initrd_path, kernel_version)`` for the mkfs VM.

    Prefers the **host** architecture's ``quicksand-kernel`` so the one-shot
    ext4 formatting VM always runs at native HVF/KVM/WHPX speed (ext4's on-disk
    format is little-endian and identical for ``amd64`` and ``arm64``). Falls
    back to *target_arch* if only that kernel is installed.
    """
    try:
        from quicksand_kernel import get_kernel
    except ImportError as e:
        raise RuntimeError(
            "Pulling docker:// images without Docker requires the quicksand-kernel package.\n"
            "Install it with:  pip install quicksand-kernel"
        ) from e

    host_arch = str(_detect_architecture())
    tried: list[str] = []
    for candidate_arch in dict.fromkeys([host_arch, target_arch]):
        tried.append(candidate_arch)
        try:
            art = get_kernel(candidate_arch)
            return candidate_arch, art.kernel, art.initrd, art.version
        except FileNotFoundError:
            continue

    raise RuntimeError(
        f"quicksand-kernel is not installed for {', '.join(tried)}.\n"
        "Install it with:  pip install quicksand-kernel"
    )


def _run_cancellable_subprocess(
    cmd: list[str],
    *,
    timeout: float | None = None,
    env: dict[str, str] | None = None,
    cancel_event: threading.Event | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run *cmd* with DEVNULL stdin, honouring *cancel_event* and *timeout*."""
    _check_cancelled(cancel_event)
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        creationflags=NO_WINDOW_CREATIONFLAGS,
    )
    deadline = (time.monotonic() + timeout) if timeout is not None else None
    poll_interval = 0.2
    try:
        while True:
            _check_cancelled(cancel_event)
            step_timeout: float | None
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(cmd, timeout or 0)
                step_timeout = (
                    min(poll_interval, remaining) if cancel_event is not None else remaining
                )
            else:
                step_timeout = poll_interval if cancel_event is not None else None
            try:
                stdout, stderr = proc.communicate(timeout=step_timeout)
                return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)
            except subprocess.TimeoutExpired:
                if deadline is not None and time.monotonic() >= deadline:
                    raise
                continue
    except BaseException:
        if proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.terminate()
            try:
                proc.communicate(timeout=5.0)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    proc.communicate(timeout=5.0)
            except Exception:
                with contextlib.suppress(OSError):
                    proc.kill()
        raise


def _build_ext4_qcow2_via_vm(
    rootfs_tar: Path,
    out_qcow2: Path,
    *,
    disk_bytes: int,
    inodes: int,
    target_arch: str,
    cancel_event: threading.Event | None = None,
) -> str:
    """Format *out_qcow2* as ext4 and extract *rootfs_tar* via ``quicksand-kernel``.

    Returns the ``quicksand-kernel`` version string used.
    """
    _check_cancelled(cancel_event)
    vm_arch, kernel_path, initrd_path, kernel_version = _resolve_mkfs_kernel(target_arch)
    platform_cfg = get_platform_config_for_arch(vm_arch)
    runtime_info = get_runtime(platform_cfg)

    # Create a blank sparse qcow2 image on the host via bundled qemu-img.
    out_qcow2.parent.mkdir(parents=True, exist_ok=True)
    create_res = _run_cancellable_subprocess(
        [
            str(runtime_info.qemu_img),
            "create",
            "-f",
            "qcow2",
            str(out_qcow2),
            str(disk_bytes),
        ],
        cancel_event=cancel_event,
    )
    if create_res.returncode != 0:
        raise RuntimeError(f"qemu-img create failed: {create_res.stderr.strip()}")

    # Determine accelerator (use HW accel only when vm_arch matches host arch).
    host_arch = str(_detect_architecture())
    accel: Accelerator | None = None
    if vm_arch == host_arch:
        accel = platform_cfg.get_accelerator()
    has_hw_accel = accel in (Accelerator.KVM, Accelerator.HVF)

    tar_size = rootfs_tar.stat().st_size
    virtio_blk = platform_cfg.virtio_blk_device

    cmd: list[str] = [
        str(runtime_info.qemu_binary),
        "-nodefaults",
        "-machine",
        platform_cfg.machine_type,
        "-m",
        "512M",
        "-smp",
        "2",
        "-nographic",
        "-vga",
        "none",
    ]
    if runtime_info.data_dir and runtime_info.data_dir.exists():
        cmd.extend(["-L", str(runtime_info.data_dir)])
    cmd.extend(platform_cfg.arch.build_cpu_args(has_hw_accel))
    if accel:
        accel_arg = accel.value
        if accel == Accelerator.WHPX and platform_cfg.arch.arch_type == Architecture.X86_64:
            accel_arg = "whpx,kernel-irqchip=off"
        cmd.extend(["-accel", accel_arg])

    qcow2_escaped = str(out_qcow2).replace(",", ",,")
    tar_escaped = str(rootfs_tar).replace(",", ",,")
    kernel_params = [
        f"console={platform_cfg.console_device}",
        "quiet",
        "loglevel=0",
        "raid=noautodetect",
        *platform_cfg.os.extra_kernel_params,
        "quicksand.mkfs=1",
        f"quicksand.tar_bytes={tar_size}",
        f"quicksand.inodes={inodes}",
    ]
    cmd.extend(
        [
            "-drive",
            f"file={qcow2_escaped},format=qcow2,if=none,id=drive0,cache=unsafe",
            "-device",
            f"{virtio_blk},drive=drive0,serial=qs-root",
            "-drive",
            f"file={tar_escaped},format=raw,readonly=on,if=none,id=drive1",
            "-device",
            f"{virtio_blk},drive=drive1,serial=qs-tar",
            "-serial",
            "stdio",
            "-kernel",
            str(kernel_path),
            "-initrd",
            str(initrd_path),
            "-append",
            " ".join(kernel_params),
        ]
    )

    env = os.environ.copy()
    if runtime_info.module_dir and runtime_info.module_dir.exists():
        env[EnvironmentVariables.QEMU_MODULE_DIR] = str(runtime_info.module_dir)

    logger.debug("Running mkfs VM (%s): %s", vm_arch, " ".join(cmd))
    try:
        proc = _run_cancellable_subprocess(
            cmd,
            timeout=_MKFS_TIMEOUT_SECS,
            env=env,
            cancel_event=cancel_event,
        )
    except subprocess.TimeoutExpired as e:
        raise RuntimeError(
            f"Timed out after {_MKFS_TIMEOUT_SECS}s building ext4 rootfs image"
        ) from e

    stdout = proc.stdout or ""
    lines = [ln.strip() for ln in stdout.splitlines()]
    err_lines = [ln for ln in lines if ln.startswith("QUICKSAND_MKFS_ERR")]
    ok_lines = [ln for ln in lines if ln.startswith("QUICKSAND_MKFS_OK ")]
    if proc.returncode != 0 or err_lines or not ok_lines:
        detail = (
            err_lines[-1]
            if err_lines
            else (proc.stderr or stdout).strip()[-600:] or f"exit code {proc.returncode}"
        )
        raise RuntimeError(f"Failed to build ext4 rootfs via quicksand-kernel: {detail}")

    return kernel_version


# =====================================================================
# Public entry point: pull_oci_image
# =====================================================================


def _image_cache_dir(cache_root: Path, manifest_digest: str) -> Path:
    safe_digest = manifest_digest.replace(":", "-")
    return cache_root / "images" / f"v{_OCI_CONVERTER_VERSION}" / safe_digest


def _legacy_image_cache_dir(cache_root: Path, manifest_digest: str) -> Path:
    """Return the pre-v2 OCI cache path kept intact for existing saves."""
    safe_digest = manifest_digest.replace(":", "-")
    return cache_root / "images" / safe_digest


def _tag_pointer_path(cache_root: Path, canonical_ref: str, target_arch: str) -> Path:
    key = hashlib.sha256(f"{canonical_ref}|{target_arch}".encode()).hexdigest()
    return cache_root / "tags" / f"v{_OCI_CONVERTER_VERSION}" / f"{key}.json"


def _legacy_tag_pointer_path(cache_root: Path, canonical_ref: str, target_arch: str) -> Path:
    """Return the pre-v2 OCI pointer path kept intact for v1 compatibility."""
    key = hashlib.sha256(f"{canonical_ref}|{target_arch}".encode()).hexdigest()
    return cache_root / "tags" / f"{key}.json"


def _read_tag_pointer(
    tag_ptr: Path,
    *,
    expected_ref: str,
    expected_arch: str,
) -> str | None:
    """Read and validate a cached OCI ref->digest pointer file."""
    if not tag_ptr.is_file():
        return None
    try:
        saved = json.loads(tag_ptr.read_text(encoding="utf-8"))
    except (OSError, ValueError) as cache_err:
        logger.debug("Failed to read cached OCI tag pointer %s: %s", tag_ptr, cache_err)
        return None
    if not isinstance(saved, dict):
        return None
    cached_digest = saved.get("digest")
    if (
        saved.get("ref") != expected_ref
        or saved.get("arch") != expected_arch
        or not isinstance(cached_digest, str)
        or not _DIGEST_RE.match(cached_digest)
    ):
        return None
    return cached_digest


def _write_tag_pointer(tag_ptr: Path, canonical_ref: str, target_arch: str, digest: str) -> None:
    _mkdir_private(tag_ptr.parent, parents=True, exist_ok=True)
    tmp = tag_ptr.parent / f".{tag_ptr.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    payload = json.dumps(
        {
            "ref": canonical_ref,
            "arch": target_arch,
            "digest": digest,
        }
    )
    try:
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, tag_ptr)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _is_cached_image_ready(
    image_dir: Path,
    *,
    expected_arch: str | None = None,
    allow_legacy: bool = False,
) -> bool:
    marker_path = image_dir / _COMPLETE_MARKER
    manifest_path = image_dir / FilePatterns.MANIFEST
    if not (
        marker_path.is_file()
        and manifest_path.is_file()
        and (image_dir / FilePatterns.LOCAL_IMAGE_QCOW2).is_file()
    ):
        return False
    if not allow_legacy:
        try:
            marker_val = marker_path.read_text(encoding="utf-8").strip()
        except OSError:
            return False
        if marker_val != _OCI_CONVERTER_VERSION:
            return False
    if expected_arch is None:
        return True
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and data.get("arch") == expected_arch


def pull_oci_image(
    ref: str,
    *,
    arch: str | None = None,
    cache_root: Path | None = None,
    force: bool = False,
    policy: PullPolicy | None = None,
    http_client: httpx.Client | None = None,
    scheme: str | None = None,
    cancel_event: threading.Event | None = None,
) -> Path:
    """Pull an OCI image without Docker and return its cached image dir.

    The returned directory is a standard Quicksand local image directory
    (``manifest.json`` + ``image.qcow2``) cached under
    ``$QUICKSAND_HOME/cache/oci/images/v2/<digest>/``.

    Args:
        ref: OCI image reference, either schemeless (``"alpine:3.23"``,
            ``"ghcr.io/org/app:v1"``) or prefixed with ``docker://`` / ``oci://``.
        arch: Target guest architecture (``"amd64"`` or ``"arm64"``). Defaults
            to the host architecture.
        cache_root: Override cache directory (defaults to
            ``$QUICKSAND_HOME/cache/oci``).
        force: Rebuild even if the resolved digest is already cached. Cannot
            be combined with ``PullPolicy.Never``.
        policy: Apply :class:`PullPolicy` to the OCI cache and registry only,
            without checking named builds. With no policy, refresh tags,
            reuse cached digest pins and allow an offline cache fallback.
        http_client: Optional custom :class:`httpx.Client` (used in tests).
        scheme: Optional URL scheme override (``"http"`` or ``"https"``).
        cancel_event: Set this ``threading.Event`` from another thread to
            request cancellation. The pull raises ``PullCancelledError``
            when it observes the request.
    """
    _check_cancelled(cancel_event)
    if policy is not None:
        policy = PullPolicy(policy)
    if force and policy == PullPolicy.Never:
        raise ValueError("Cannot force a pull with pull=never")
    require_registry = force or policy == PullPolicy.Always
    parsed = parse_oci_ref(ref)
    target_arch = _normalize_target_arch(arch)
    root = Path(cache_root) if cache_root is not None else default_oci_cache_dir()
    blobs_dir = root / "blobs"
    pointer_key = (
        f"{OCI_REF_PREFIX}{parsed.registry}/{parsed.repository}@{parsed.digest}"
        if parsed.digest is not None
        else parsed.canonical
    )
    tag_ptr = _tag_pointer_path(root, pointer_key, target_arch)
    legacy_tag_ptr = _legacy_tag_pointer_path(root, pointer_key, target_arch)
    fallback_pointer_candidates: list[tuple[Path, str, bool]] = [
        (tag_ptr, pointer_key, False),
        (legacy_tag_ptr, pointer_key, True),
    ]
    if pointer_key != parsed.canonical:
        # Backwards compatibility: v1 keyed tag@digest pointers by parsed.canonical.
        fallback_pointer_candidates.append(
            (_legacy_tag_pointer_path(root, parsed.canonical, target_arch), parsed.canonical, True)
        )

    # Tags and multi-arch index digests both point to a platform-specific disk.
    if not require_registry and (parsed.digest is not None or policy is not None):
        if parsed.digest is not None:
            direct_dir = _image_cache_dir(root, parsed.digest)
            if _is_cached_image_ready(direct_dir, expected_arch=target_arch):
                logger.debug("Using cached digest-pinned OCI image: %s", direct_dir)
                return direct_dir
        cached_digest = _read_tag_pointer(
            tag_ptr, expected_ref=pointer_key, expected_arch=target_arch
        )
        if cached_digest is not None:
            indexed_dir = _image_cache_dir(root, cached_digest)
            if _is_cached_image_ready(indexed_dir, expected_arch=target_arch):
                logger.debug("Using cached OCI image: %s -> %s", ref, indexed_dir)
                return indexed_dir
    if policy == PullPolicy.Never:
        raise ImageNotCachedError(ref, target_arch)

    _mkdir_private(root, parents=True, exist_ok=True)
    resolved_index_digests: list[str] = []
    depth_cutoff_hit: list[bool] = [False]

    def _persist_pointers(digest: str) -> None:
        _write_tag_pointer(tag_ptr, pointer_key, target_arch, digest)
        # If a nested branch was skipped due to _MAX_INDEX_DEPTH, only the root
        # index's resolution is guaranteed to match a standalone pull; do not
        # cache inner index pointers whose choice depended on parent depth.
        digests_to_cache = (
            resolved_index_digests[:1] if depth_cutoff_hit[0] else resolved_index_digests
        )
        for idx_digest in digests_to_cache:
            idx_key = f"{OCI_REF_PREFIX}{parsed.registry}/{parsed.repository}@{idx_digest}"
            if idx_key != pointer_key:
                idx_ptr = _tag_pointer_path(root, idx_key, target_arch)
                _write_tag_pointer(idx_ptr, idx_key, target_arch, digest)

    def _find_fallback_cached_image() -> Path | None:
        if parsed.digest is not None:
            legacy_direct = _legacy_image_cache_dir(root, parsed.digest)
            if _is_cached_image_ready(legacy_direct, expected_arch=target_arch, allow_legacy=True):
                return legacy_direct
        for ptr_path, expected_ref, is_legacy in fallback_pointer_candidates:
            cached_digest = _read_tag_pointer(
                ptr_path, expected_ref=expected_ref, expected_arch=target_arch
            )
            if cached_digest is None:
                continue
            for candidate, allow_legacy in (
                (_image_cache_dir(root, cached_digest), False),
                (_legacy_image_cache_dir(root, cached_digest), True),
            ):
                if _is_cached_image_ready(
                    candidate,
                    expected_arch=target_arch,
                    allow_legacy=allow_legacy,
                ):
                    if is_legacy and ptr_path != legacy_tag_ptr and not legacy_tag_ptr.exists():
                        # Normalize legacy tag@digest -> legacy repo@digest without
                        # promoting an unverified v1 pointer into v2's tags/v2/ dir.
                        with contextlib.suppress(OSError):
                            _write_tag_pointer(
                                legacy_tag_ptr, pointer_key, target_arch, cached_digest
                            )
                    return candidate
            if not is_legacy:
                # A verified v2 pointer exists for this ref; do not fall through to
                # a potentially conflicting/older legacy v1 pointer if its disk is missing.
                return None
        return None

    with _OciRegistryClient(
        parsed.registry,
        client=http_client,
        scheme=scheme,
        cancel_event=cancel_event,
    ) as client:
        try:
            manifest, manifest_digest = client.fetch_manifest(
                parsed.repository,
                parsed.reference,
                target_arch=target_arch,
                _index_digests=resolved_index_digests,
                _depth_cutoff=depth_cutoff_hit,
            )
        except httpx.TransportError as e:
            # Offline resilience: only on transport/network errors, reuse a
            # previously resolved cached image (v2 or legacy v1) if complete.
            if not require_registry:
                fallback_cached = _find_fallback_cached_image()
                if fallback_cached is not None:
                    logger.warning(
                        "Registry unreachable for %s (%s); using cached image %s",
                        ref,
                        e,
                        fallback_cached,
                    )
                    return fallback_cached
            raise RuntimeError(f"Failed to fetch OCI manifest for {ref}: {e}") from e
        except _OciAuthError as e:
            if not require_registry and parsed.digest is not None:
                fallback_cached = _find_fallback_cached_image()
                if fallback_cached is not None:
                    logger.warning(
                        "Registry auth failed for %s (%s); using cached image %s",
                        ref,
                        e,
                        fallback_cached,
                    )
                    return fallback_cached
            raise
        except httpx.HTTPStatusError as e:
            status = e.response.status_code
            # Preserve exact digest-pinned cached images across upgrades even if
            # the registry GC'd the manifest (404), rejected expired creds (401/403),
            # or is transiently unavailable (429/5xx).
            if (
                not require_registry
                and parsed.digest is not None
                and (status in {401, 403, 404, 429} or status >= 500)
            ):
                fallback_cached = _find_fallback_cached_image()
                if fallback_cached is not None:
                    logger.warning(
                        "Registry returned HTTP %d for %s; using cached image %s",
                        status,
                        ref,
                        fallback_cached,
                    )
                    return fallback_cached
            if status == 404:
                raise OciImageNotFoundError(
                    f"OCI image not found for {ref}: HTTP 404",
                    status_code=404,
                ) from e
            if status == 401:
                if client._basic_auth is not None:
                    raise RuntimeError(
                        f"OCI registry authentication failed for {ref} (HTTP 401); "
                        "check credentials in ~/.docker/config.json"
                    ) from e
                raise OciImageNotFoundError(
                    f"OCI image not found or requires authentication for {ref}: HTTP 401",
                    status_code=401,
                ) from e
            raise RuntimeError(f"Failed to fetch OCI manifest for {ref}: {e}") from e
        except httpx.HTTPError as e:
            raise RuntimeError(f"Failed to fetch OCI manifest for {ref}: {e}") from e

        # Check digest-pinned cache dir if the manifest was resolved via an index or tag.
        cached_dir = _image_cache_dir(root, manifest_digest)
        if not force and _is_cached_image_ready(cached_dir, expected_arch=target_arch):
            _persist_pointers(manifest_digest)
            logger.info("Using cached OCI image %s (%s)", ref, manifest_digest[:19])
            return cached_dir

        logger.info("Pulling OCI image %s (%s)...", ref, target_arch)

        # Download and validate image config blob and layer blobs. If the exact
        # resolved manifest_digest already has a complete legacy v1 disk on disk,
        # preserve it on transient/404/auth blob download failures too.
        def _legacy_fallback_for_blob_error(exc: Exception) -> Path | None:
            if require_registry:
                return None
            if isinstance(exc, httpx.HTTPStatusError):
                code = exc.response.status_code
                if code in {401, 403}:
                    if parsed.digest is None:
                        return None
                elif not (code == 404 or code == 429 or code >= 500):
                    return None
            elif isinstance(exc, _OciAuthError):
                if parsed.digest is None:
                    return None
            elif not isinstance(exc, httpx.TransportError):
                return None
            legacy_leaf = _legacy_image_cache_dir(root, manifest_digest)
            if _is_cached_image_ready(legacy_leaf, expected_arch=target_arch, allow_legacy=True):
                with contextlib.suppress(OSError):
                    _persist_pointers(manifest_digest)
                return legacy_leaf
            return None

        try:
            config_desc = manifest["config"]
            config_path = client.download_blob(parsed.repository, config_desc["digest"], blobs_dir)
            raw_config = json.loads(config_path.read_text(encoding="utf-8"))
            cfg_os = raw_config.get("os")
            if isinstance(cfg_os, str) and cfg_os and cfg_os.lower() != "linux":
                raise RuntimeError(
                    f"OCI image {ref} targets OS {cfg_os!r}, but Quicksand requires 'linux'"
                )
            cfg_arch = raw_config.get("architecture")
            if isinstance(cfg_arch, str) and cfg_arch:
                actual_arch = _normalize_target_arch(cfg_arch)
                if actual_arch != target_arch:
                    raise RuntimeError(
                        f"OCI image {ref} is built for linux/{actual_arch}, "
                        f"but linux/{target_arch} was requested"
                    )
            image_config = parse_oci_image_config(raw_config)
            label_min_disk_bytes = _parse_min_disk_size_bytes(raw_config)

            # Download layer blobs (content-addressed, shared across images).
            layer_files: list[tuple[Path, str]] = []
            for layer_desc in manifest.get("layers") or []:
                layer_digest = layer_desc["digest"]
                layer_media = layer_desc.get("mediaType", "")
                blob_path = client.download_blob(parsed.repository, layer_digest, blobs_dir)
                layer_files.append((blob_path, layer_media))
        except (httpx.TransportError, httpx.HTTPStatusError, _OciAuthError) as e:
            legacy_cached = _legacy_fallback_for_blob_error(e)
            if legacy_cached is not None:
                err_summary = (
                    f"HTTP {e.response.status_code}"
                    if isinstance(e, httpx.HTTPStatusError)
                    else type(e).__name__
                )
                logger.warning(
                    "Blob download failed for %s (%s); using legacy cached image %s",
                    ref,
                    err_summary,
                    legacy_cached,
                )
                return legacy_cached
            raise

    # Merge layers into a single POSIX tar and build ext4 qcow2 via mkfs VM.
    _mkdir_private(cached_dir.parent, parents=True, exist_ok=True)
    tmp_dir = cached_dir.parent / f".tmp-{cached_dir.name}-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    _mkdir_private(tmp_dir, parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="quicksand-oci-tar-") as tar_tmp:
            merged_tar = Path(tar_tmp) / "rootfs.tar"
            if cancel_event is not None:
                total_bytes, entry_count = merge_oci_layers_to_tar(
                    layer_files, merged_tar, cancel_event=cancel_event
                )
            else:
                total_bytes, entry_count = merge_oci_layers_to_tar(layer_files, merged_tar)
            disk_bytes, inodes = _compute_disk_geometry(
                total_bytes, entry_count, min_disk_bytes=label_min_disk_bytes
            )
            qcow2_path = tmp_dir / FilePatterns.LOCAL_IMAGE_QCOW2
            mkfs_kwargs: dict[str, Any] = {
                "disk_bytes": disk_bytes,
                "inodes": inodes,
                "target_arch": target_arch,
            }
            if cancel_event is not None:
                mkfs_kwargs["cancel_event"] = cancel_event
            kernel_version = _build_ext4_qcow2_via_vm(
                merged_tar,
                qcow2_path,
                **mkfs_kwargs,
            )

        local_manifest = LocalImageManifest(
            version=LOCAL_IMAGE_VERSION,
            name=parsed.display_name,
            arch=target_arch,
            kernel=QUICKSAND_KERNEL,
            kernel_version=kernel_version,
            source=parsed.original,
            digest=manifest_digest,
            created=_dt.datetime.now(_dt.UTC).isoformat(),
            config=image_config,
        )
        (tmp_dir / FilePatterns.MANIFEST).write_text(
            local_manifest.model_dump_json(indent=2),
            encoding="utf-8",
        )
        (tmp_dir / _COMPLETE_MARKER).write_text(f"{_OCI_CONVERTER_VERSION}\n", encoding="utf-8")

        if cached_dir.exists() and (
            force or not _is_cached_image_ready(cached_dir, expected_arch=target_arch)
        ):
            stale = (
                cached_dir.parent / f".stale-{cached_dir.name}-{os.getpid()}-{uuid.uuid4().hex[:8]}"
            )
            with contextlib.suppress(OSError):
                os.rename(cached_dir, stale)
                shutil.rmtree(stale, ignore_errors=True)
        try:
            os.replace(tmp_dir, cached_dir)
        except OSError:
            # Another concurrent process may have published the exact same digest.
            if _is_cached_image_ready(cached_dir, expected_arch=target_arch):
                shutil.rmtree(tmp_dir, ignore_errors=True)
                _persist_pointers(manifest_digest)
                return cached_dir
            raise
    except Exception:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise

    # Advance offline tag pointer only after the target image is complete on disk.
    _persist_pointers(manifest_digest)
    logger.info("Cached OCI image %s at %s", ref, cached_dir)
    return cached_dir
