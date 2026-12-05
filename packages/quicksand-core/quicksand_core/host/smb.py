"""SMB file sharing for host-guest directory mounting.

Provides a base class and platform-specific implementations:
- QuicksandSMBUnixServer: Pure-Python SMB3 server in a per-sandbox child
  subprocess over a private Unix domain socket (macOS/Linux default)
- QuicksandSMBTCPServer: Pure-Python SMB3 server as a loopback TCP listener
  (Windows default; no Administrator required)
- WindowsSMBServer: Windows native SMB via PowerShell (opt-in via
  QUICKSAND_WINDOWS_NATIVE_SMB=1)
- QuicksandSMBServer: Legacy inetd/stdio SMB3 server via QEMU guestfwd

All CIFS mounts (boot-time and dynamic) are relayed through quicksand-net
(10.0.2.100:445).
"""

from __future__ import annotations

import contextlib
import errno
import logging
import os
import secrets
import selectors
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from quicksand_smb import (
    OpenFileBudget,
    ShareConfig,
    SMBConfig,
    config_lock,
    create_server_fd_budget,
)

from ._unix_socket import probe_listening_socket_identity

if TYPE_CHECKING:
    pass

logger = logging.getLogger("quicksand.smb")

# Transient accept() failures that must not permanently retire the SMB listener
# (e.g. temporary host RLIMIT_NOFILE exhaustion or peer reset before accept).
_TRANSIENT_ACCEPT_ERRNOS = frozenset(
    code
    for name in (
        "EMFILE",
        "ENFILE",
        "ENOBUFS",
        "ENOMEM",
        "ECONNABORTED",
        "EAGAIN",
        "EWOULDBLOCK",
        "EINTR",
    )
    if (code := getattr(errno, name, None)) is not None
)


class SMBServer(ABC):
    """Base class for SMB file sharing servers.

    Implementations expose host directories as SMB shares that the guest
    mounts via CIFS relayed through quicksand-net (10.0.2.100:445).
    """

    @abstractmethod
    def start(self) -> None:
        """Start the SMB server."""
        ...

    @abstractmethod
    def stop(self) -> None:
        """Stop the SMB server and clean up all shares."""
        ...

    @abstractmethod
    def add_share(self, host_path: str | os.PathLike[str], readonly: bool = False) -> str:
        """Add an SMB share for a host directory.

        Args:
            host_path: Absolute path to the host directory.
            readonly: Whether the share should be read-only.

        Returns:
            The share name (e.g., "QUICKSAND0") for use in CIFS mount commands.
        """
        ...

    @abstractmethod
    def remove_share(self, share_name: str) -> None:
        """Remove a previously added share."""
        ...

    @property
    @abstractmethod
    def port(self) -> int:
        """The port the SMB server is listening on."""
        ...

    @property
    @abstractmethod
    def credentials(self) -> tuple[str, str]:
        """Returns (username, password) for CIFS mount authentication."""
        ...

    @property
    def supports_byte_range_locks(self) -> bool:
        """Whether the server implements SMB byte-range locking."""
        return True

    @abstractmethod
    def list_shares(self) -> list[dict]:
        """List all active shares.

        Returns:
            List of dicts with keys: share_name, host_path, readonly.
        """
        ...

    def get_guestfwd_cmd(self) -> str | None:
        """Return the guestfwd command for QEMU, or None if not supported.

        Implementations that run as inetd-style servers (spawned by QEMU's
        guestfwd) return the command string. TCP-based implementations
        return None and use the relay script instead.
        """
        return None


class _ConfigBackedSMBServer(SMBServer):
    """Shared base for the pure-Python SMB servers.

    Holds the share state and the JSON config file that ``quicksand_smb`` reads
    (re-read under a shared lock before every SMB operation). Subclasses add
    the transport: ``QuicksandSMBServer`` is spawned per
    connection by QEMU guestfwd; ``QuicksandSMBTCPServer`` runs a persistent
    loopback TCP listener.
    """

    def __init__(self) -> None:
        self._shares: dict[str, ShareConfig] = {}
        self._config_path: Path | None = None
        self._temp_dir: Path | None = None
        self._lock = threading.RLock()

    @property
    def credentials(self) -> tuple[str, str]:
        return ("guest", "")

    @property
    def supports_byte_range_locks(self) -> bool:
        return False

    def start(self) -> None:
        with self._lock:
            self._temp_dir = Path(tempfile.mkdtemp(prefix="quicksand-smb-"))
            self._config_path = self._temp_dir / "smb_config.json"
            self._write_config(self._shares)

    def stop(self) -> None:
        with self._lock:
            self._write_config({})
            self._shares.clear()
            if self._temp_dir is not None and self._temp_dir.exists():
                import shutil

                shutil.rmtree(self._temp_dir, ignore_errors=True)
                self._temp_dir = None
            self._config_path = None

    def add_share(self, host_path: str | os.PathLike[str], readonly: bool = False) -> str:
        resolved_path = Path(os.fspath(host_path)).resolve()
        host_path_str = str(resolved_path)
        share_name = f"QUICKSAND_{secrets.token_hex(8)}"
        resolved_path.mkdir(parents=True, exist_ok=True)
        with self._lock:
            shares = {
                **self._shares,
                share_name: ShareConfig(host_path=host_path_str, readonly=readonly),
            }
            self._write_config(shares)
            self._shares = shares
        logger.info("Added share %s -> %s (readonly=%s)", share_name, host_path_str, readonly)
        return share_name

    def remove_share(self, share_name: str) -> None:
        with self._lock:
            shares = {name: share for name, share in self._shares.items() if name != share_name}
            self._write_config(shares)
            self._shares = shares
        logger.info("Removed share %s", share_name)

    def list_shares(self) -> list[dict]:
        with self._lock:
            return [
                {"share_name": name, "host_path": info.host_path, "readonly": info.readonly}
                for name, info in self._shares.items()
            ]

    def _write_config(self, shares: dict[str, ShareConfig]) -> None:
        """Publish config only after previously authorized SMB operations finish."""
        if self._config_path is None:
            return

        import json

        with config_lock(self._config_path):
            tmp_path = self._config_path.with_suffix(".tmp")
            tmp_path.write_text(json.dumps(SMBConfig(shares=shares).to_dict()))
            os.replace(str(tmp_path), str(self._config_path))


class WindowsSMBServer(SMBServer):
    """Windows native SMB sharing via PowerShell.

    Creates temporary Windows SMB shares using New-SmbShare.
    Shares are auto-cleaned up on stop.
    """

    def __init__(self, username: str, password: str = "") -> None:
        self._username = username
        self._password = password
        self._shares: dict[str, dict] = {}  # share_name → {host_path, readonly}
        self._port_value = 445  # Windows native SMB always uses 445

    def _run_powershell(self, script: str) -> subprocess.CompletedProcess:
        from .._types import NO_WINDOW_CREATIONFLAGS

        return subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            capture_output=True,
            text=True,
            creationflags=NO_WINDOW_CREATIONFLAGS,
        )

    @property
    def port(self) -> int:
        return self._port_value

    @property
    def credentials(self) -> tuple[str, str]:
        return (self._username, self._password)

    def start(self) -> None:
        if sys.platform != "win32":
            raise RuntimeError("WindowsSMBServer is only available on Windows")
        logger.info("Windows SMB server ready")

    def stop(self) -> None:
        for share_name in list(self._shares.keys()):
            self.remove_share(share_name)
        logger.info("Windows SMB shares cleaned up")

    def add_share(self, host_path: str | os.PathLike[str], readonly: bool = False) -> str:
        host_path_str = os.fspath(host_path)
        share_name = f"QUICKSAND_{secrets.token_hex(8)}"

        path = str(Path(host_path_str).resolve())
        Path(path).mkdir(parents=True, exist_ok=True)

        # Remove existing share if present
        self._run_powershell(
            f"Remove-SmbShare -Name '{share_name}' -Force -ErrorAction SilentlyContinue"
        )

        user = self._username
        if readonly:
            script = (
                f"New-SmbShare -Name '{share_name}' -Path '{path}' -ReadAccess '{user}' -Temporary"
            )
        else:
            script = (
                f"New-SmbShare -Name '{share_name}' -Path '{path}' -FullAccess '{user}' -Temporary"
            )

        result = self._run_powershell(script)
        if result.returncode != 0:
            raise RuntimeError(f"Failed to create SMB share: {result.stderr}")

        self._shares[share_name] = {"host_path": host_path_str, "readonly": readonly}
        logger.info("Created SMB share %s -> %s (readonly=%s)", share_name, path, readonly)
        return share_name

    def remove_share(self, share_name: str) -> None:
        result = self._run_powershell(
            f"Remove-SmbShare -Name '{share_name}' -Force -ErrorAction SilentlyContinue"
        )
        if result.returncode == 0:
            logger.info("Removed SMB share %s", share_name)
        self._shares.pop(share_name, None)

    def list_shares(self) -> list[dict]:
        return [
            {"share_name": name, "host_path": info["host_path"], "readonly": info["readonly"]}
            for name, info in self._shares.items()
        ]


class QuicksandSMBServer(_ConfigBackedSMBServer):
    """Pure-Python SMB3 server spawned by QEMU guestfwd (macOS/Linux).

    Does NOT start a background process or open a TCP port. Shares are
    configured in a JSON file; QEMU spawns a new ``python -m quicksand_smb``
    process per guest TCP connection via guestfwd.
    """

    @property
    def port(self) -> int:
        # No real TCP port — guestfwd uses the virtual IP
        return 445

    def start(self) -> None:
        super().start()
        logger.info("QuicksandSMBServer ready (config=%s)", self._config_path)

    def get_guestfwd_cmd(self) -> str:
        """Return the command string for QEMU guestfwd to spawn the SMB server."""
        assert self._config_path is not None
        return (
            f"{shlex.quote(sys.executable)} -m quicksand_smb "
            f"--config {shlex.quote(str(self._config_path))}"
        )


@dataclass(eq=False)
class _SMBServerGeneration:
    """Per-start worker ownership so deferred cleanup survives stop()/start() retries."""

    temp_dir: Path | None = None
    threads: set[threading.Thread] = field(default_factory=set)
    stopped: bool = False


class QuicksandSMBTCPServer(_ConfigBackedSMBServer):
    """Pure-Python SMB3 server listening on an ephemeral loopback TCP port.

    Runs in-process in a daemon thread pool inside the host Python process
    (sharing the host interpreter's memory/FD space rather than spawning a
    separate OS process per connection). Concurrency and file-descriptor
    usage are explicitly bounded via ``max_connections`` and ``max_open_fds``
    (``OpenFileBudget``), and ``quicksand-net`` further caps concurrent SMB
    guest-forward streams so a misbehaving guest cannot exhaust host threads
    or descriptors.

    Used on Windows with ``quicksand-net`` (``10.0.2.100:445 -> 127.0.0.1:<port>``)
    so no host port is exposed beyond loopback and no Administrator rights are
    required.
    """

    MAX_CONNECTIONS = 64

    def __init__(
        self,
        *,
        max_connections: int = MAX_CONNECTIONS,
        max_open_fds: int | None = None,
        exclude_ports: set[int] | frozenset[int] | None = None,
    ) -> None:
        super().__init__()
        self._port_value = 0
        self._max_connections = max_connections
        self._max_open_fds = max_open_fds
        self._exclude_ports = frozenset(exclude_ports or ())
        self._fd_budget: OpenFileBudget | None = None
        self._server_sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._stopping = threading.Event()
        self._conn_lock = threading.Lock()
        self._active_conns: set[socket.socket] = set()
        self._conn_threads: set[threading.Thread] = set()
        self._current_gen: _SMBServerGeneration | None = None
        self._retired_gens: set[_SMBServerGeneration] = set()

    @property
    def _deferred_cleanup(self) -> bool:
        with self._conn_lock:
            return bool(self._retired_gens)

    @property
    def port(self) -> int:
        return self._port_value

    @property
    def socket_path(self) -> Path | None:
        """Unix domain socket path when serving over AF_UNIX, else None."""
        return None

    def _bind_server_socket(self) -> socket.socket:
        held: list[socket.socket] = []
        try:
            for _ in range(64):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                if sys.platform == "win32":
                    exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
                    if exclusive is not None:
                        sock.setsockopt(socket.SOL_SOCKET, exclusive, 1)
                else:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    sock.bind(("127.0.0.1", 0))
                    port = sock.getsockname()[1]
                    if port in self._exclude_ports:
                        held.append(sock)
                        continue
                    sock.listen(8)
                    self._port_value = port
                    return sock
                except BaseException:
                    with contextlib.suppress(OSError):
                        sock.close()
                    raise
            raise RuntimeError(
                f"Failed to bind SMB TCP listener outside excluded ports "
                f"{sorted(self._exclude_ports)}"
            )
        finally:
            for s in held:
                with contextlib.suppress(OSError):
                    s.close()

    def _configure_client_socket(self, conn: socket.socket) -> None:
        # SMB is request/response with small frames; disable Nagle so the
        # guest does not stall waiting on a delayed response (e.g. a WRITE
        # ack), which otherwise shows up as a CIFS request timeout.
        with contextlib.suppress(OSError):
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def _cleanup_server_socket(self) -> None:
        pass

    def _log_started(self) -> None:
        logger.info(
            "QuicksandSMBTCPServer listening on 127.0.0.1:%d (config=%s)",
            self._port_value,
            self._config_path,
        )

    def start(self) -> None:
        super().start()
        self._fd_budget = create_server_fd_budget(self._max_open_fds)
        sock = self._bind_server_socket()
        sock.settimeout(0.2)
        self._server_sock = sock
        self._stopping.clear()
        gen = _SMBServerGeneration(temp_dir=self._temp_dir)
        with self._conn_lock:
            self._current_gen = gen
        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            args=(sock, gen),
            name="quicksand-smb-accept",
            daemon=True,
        )
        self._accept_thread.start()
        self._log_started()

    def stop(self) -> None:
        self._stopping.set()
        if self._server_sock is not None:
            # Shutdown + close wakes accept() on both Linux and macOS/Windows;
            # the short socket timeout guarantees _accept_loop exits promptly.
            with contextlib.suppress(OSError):
                self._server_sock.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                self._server_sock.close()
            self._server_sock = None
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=5)
            self._accept_thread = None

        with self._conn_lock:
            active_conns = list(self._active_conns)
            conn_threads = list(self._conn_threads)
        for conn in active_conns:
            with contextlib.suppress(OSError):
                conn.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                conn.close()
        # Share a single overall deadline across all worker joins so shutdown
        # stays bounded even if multiple workers are blocked on slow host I/O.
        join_deadline = time.monotonic() + 2.0
        for t in conn_threads:
            remaining = join_deadline - time.monotonic()
            if remaining <= 0:
                break
            t.join(timeout=remaining)

        deferred_cleanup = False
        surviving_count = 0
        with self._conn_lock:
            self._active_conns.clear()
            self._conn_threads = {t for t in self._conn_threads if t.is_alive()}
            gen = self._current_gen
            self._current_gen = None
            if gen is not None:
                gen.threads = {t for t in gen.threads if t.is_alive()}
                gen.stopped = True
                if gen.threads:
                    # A stalled worker may still hold config_lock(self._config_path).
                    # Skip synchronous _write_config({}) so Sandbox teardown does not
                    # deadlock waiting on host I/O; the last exiting worker of this
                    # generation removes its temp directory once it unwinds.
                    deferred_cleanup = True
                    surviving_count = len(gen.threads)
                    self._retired_gens.add(gen)
                    # Untrack already-retired workers from _conn_threads so
                    # subsequent stop() calls don't re-wait 2s on old generations.
                    self._conn_threads.difference_update(gen.threads)
                else:
                    gen.temp_dir = None

        self._cleanup_server_socket()
        self._port_value = 0
        if deferred_cleanup:
            logger.warning(
                "%d SMB worker thread(s) still active after stop deadline; "
                "deferring config directory cleanup until workers exit",
                surviving_count,
            )
            with self._lock:
                self._shares.clear()
                self._temp_dir = None
                self._config_path = None
        else:
            super().stop()

    def get_guestfwd_cmd(self) -> None:
        # Reached via the quicksand-net internal SMB guest forward (10.0.2.100:445).
        return None

    def _accept_loop(self, sock: socket.socket, gen: _SMBServerGeneration | None = None) -> None:
        from quicksand_smb import SMBConfig, serve_socket

        active_gen = (
            gen if gen is not None else (self._current_gen or _SMBServerGeneration(temp_dir=None))
        )
        last_transient_log = 0.0
        while not self._stopping.is_set():
            try:
                conn, _addr = sock.accept()
            except TimeoutError:
                continue
            except OSError as exc:
                if self._stopping.is_set():
                    break
                if exc.errno in _TRANSIENT_ACCEPT_ERRNOS:
                    now = time.monotonic()
                    if now - last_transient_log >= 5.0:
                        logger.warning(
                            "SMB server accept() hit transient error (%s); retrying",
                            exc,
                        )
                        last_transient_log = now
                    self._stopping.wait(0.05)
                    continue
                logger.warning("SMB server accept() stopped on error: %s", exc)
                break  # fatal listener error or socket closed during stop()

            with self._conn_lock:
                if self._stopping.is_set() or len(self._active_conns) >= self._max_connections:
                    if not self._stopping.is_set():
                        logger.warning(
                            "SMB server reached max concurrent connections (%d); dropping peer",
                            self._max_connections,
                        )
                    with contextlib.suppress(OSError):
                        conn.close()
                    continue
                self._active_conns.add(conn)

            self._configure_client_socket(conn)
            config_path_str = str(self._config_path) if self._config_path is not None else None

            def _serve(
                conn: socket.socket = conn,
                cfg_path: str | None = config_path_str,
                generation: _SMBServerGeneration = active_gen,
            ) -> None:
                try:
                    if cfg_path is None:
                        return
                    config = SMBConfig.from_json_file(cfg_path)
                    serve_socket(
                        conn,
                        config,
                        config_path=cfg_path,
                        fd_budget=self._fd_budget,
                    )
                except Exception as e:
                    logger.debug("SMB connection handler ended: %s", e)
                finally:
                    with contextlib.suppress(OSError):
                        conn.close()
                    cleanup_dir: Path | None = None
                    with self._conn_lock:
                        cur = threading.current_thread()
                        self._active_conns.discard(conn)
                        self._conn_threads.discard(cur)
                        generation.threads.discard(cur)
                        if generation.stopped and not generation.threads:
                            self._retired_gens.discard(generation)
                            if generation.temp_dir is not None:
                                cleanup_dir = generation.temp_dir
                                generation.temp_dir = None
                    if cleanup_dir is not None:
                        shutil.rmtree(cleanup_dir, ignore_errors=True)

            t = threading.Thread(target=_serve, name="quicksand-smb-conn", daemon=True)
            with self._conn_lock:
                if self._stopping.is_set():
                    self._active_conns.discard(conn)
                    with contextlib.suppress(OSError):
                        conn.close()
                    break
                self._conn_threads.add(t)
                active_gen.threads.add(t)
            try:
                t.start()
            except RuntimeError as exc:
                with self._conn_lock:
                    self._conn_threads.discard(t)
                    active_gen.threads.discard(t)
                    self._active_conns.discard(conn)
                with contextlib.suppress(OSError):
                    conn.close()
                now = time.monotonic()
                if now - last_transient_log >= 5.0:
                    logger.warning(
                        "SMB server failed to start connection worker thread (%s); retrying",
                        exc,
                    )
                    last_transient_log = now
                self._stopping.wait(0.05)
                continue


class QuicksandSMBUnixServer(_ConfigBackedSMBServer):
    """Out-of-process pure-Python SMB3 server on a private mode-0600 Unix socket.

    Used on macOS and Linux with ``quicksand-net``: spawns a dedicated
    ``python -m quicksand_smb --unix-socket ...`` child process per sandbox so
    SMB frame parsing, Python GIL, memory, and open file descriptors stay
    isolated from the host orchestrator process while still opening zero host
    TCP ports. The child monitors stdin EOF as a parent death-pact and exits
    cleanly when ``stop()`` closes stdin or if the parent terminates.
    """

    _STARTUP_TIMEOUT_S = 10.0

    def __init__(
        self,
        *,
        max_connections: int = QuicksandSMBTCPServer.MAX_CONNECTIONS,
        max_open_fds: int | None = None,
    ) -> None:
        super().__init__()
        self._max_connections = max_connections
        self._max_open_fds = max_open_fds
        self._socket_dir: Path | None = None
        self._socket_path: Path | None = None
        self._socket_identity: tuple[int, int] | None = None
        self._proc: subprocess.Popen[bytes] | None = None
        self._stderr_thread: threading.Thread | None = None
        self._stderr_lines: deque[str] = deque(maxlen=32)

    @property
    def port(self) -> int:
        return 0

    @property
    def socket_path(self) -> Path | None:
        return self._socket_path

    @property
    def pid(self) -> int | None:
        """PID of the dedicated SMB child process, or None when stopped."""
        proc = self._proc
        return proc.pid if proc is not None else None

    def get_guestfwd_cmd(self) -> None:
        return None

    def _prepare_socket_dir(self) -> tuple[Path, Path]:
        # Use /tmp when available so sun_path stays well under macOS's 104-byte SUN_LEN.
        short_base = "/tmp" if Path("/tmp").is_dir() else None
        sock_dir = Path(tempfile.mkdtemp(prefix="qs-smb-", dir=short_base))
        sock_path = sock_dir / "s.sock"
        try:
            os.chmod(sock_dir, 0o700)
        except Exception:
            with contextlib.suppress(OSError):
                sock_dir.rmdir()
            raise
        return sock_dir, sock_path

    def _wait_ready(self, proc: subprocess.Popen[bytes], *, timeout: float) -> None:
        assert proc.stdout is not None
        deadline = time.monotonic() + timeout
        buf = bytearray()
        fd = proc.stdout.fileno()
        with selectors.DefaultSelector() as selector:
            selector.register(fd, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    tail = "\n".join(self._stderr_lines)
                    raise TimeoutError(
                        f"quicksand-smb Unix server did not become ready within {timeout:.1f}s"
                        + (f": {tail}" if tail else "")
                    )
                events = selector.select(timeout=min(remaining, 0.2))
                if not events:
                    if proc.poll() is not None:
                        tail = "\n".join(self._stderr_lines)
                        raise RuntimeError(
                            "quicksand-smb Unix server exited during startup "
                            f"(code {proc.returncode})" + (f": {tail}" if tail else "")
                        )
                    continue
                chunk = os.read(fd, 256)
                if not chunk:
                    proc.poll()
                    tail = "\n".join(self._stderr_lines)
                    raise RuntimeError(
                        f"quicksand-smb Unix server closed stdout before READY "
                        f"(code {proc.returncode})" + (f": {tail}" if tail else "")
                    )
                buf.extend(chunk)
                if b"\n" in buf:
                    line = bytes(buf.split(b"\n", 1)[0]).strip()
                    if line != b"READY":
                        raise RuntimeError(
                            f"Unexpected handshake from quicksand-smb Unix server: {line!r}"
                        )
                    return

    @staticmethod
    def _subprocess_env() -> dict[str, str]:
        """Build a child environment immune to untrusted working-directory imports."""
        env = os.environ.copy()
        env["PYTHONSAFEPATH"] = "1"
        env.pop("PYTHONSTARTUP", None)
        env.pop("PYTHONINSPECT", None)
        raw_pythonpath = env.get("PYTHONPATH")
        if raw_pythonpath is not None:
            safe_entries = [
                entry
                for entry in raw_pythonpath.split(os.pathsep)
                if entry and os.path.isabs(entry)
            ]
            if safe_entries:
                env["PYTHONPATH"] = os.pathsep.join(safe_entries)
            else:
                env.pop("PYTHONPATH", None)
        return env

    def start(self) -> None:
        super().start()
        try:
            sock_dir, sock_path = self._prepare_socket_dir()
            self._socket_dir = sock_dir
            self._socket_path = sock_path
            self._socket_identity = None
            self._stderr_lines.clear()
            assert self._config_path is not None
            # Use safe-path mode (-P) and the private 0700 socket directory as
            # cwd so an untrusted caller working directory can never shadow
            # quicksand_smb or stdlib modules when launching the SMB child.
            cmd = [
                sys.executable,
                "-P",
                "-m",
                "quicksand_smb",
                "--config",
                str(self._config_path),
                "--unix-socket",
                str(sock_path),
                "--max-connections",
                str(self._max_connections),
            ]
            if self._max_open_fds is not None:
                cmd.extend(["--max-open-fds", str(self._max_open_fds)])
            proc = subprocess.Popen(
                cmd,
                cwd=str(sock_dir),
                env=self._subprocess_env(),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self._proc = proc

            def _drain_stderr() -> None:
                assert proc.stderr is not None
                try:
                    for raw_line in proc.stderr:
                        text = raw_line.decode("utf-8", errors="replace").rstrip()
                        if text:
                            self._stderr_lines.append(text)
                            logger.debug("quicksand-smb[%d]: %s", proc.pid, text)
                except Exception:
                    logger.debug(
                        "Ignoring error while draining quicksand-smb stderr",
                        exc_info=True,
                    )
                finally:
                    with contextlib.suppress(OSError):
                        proc.stderr.close()

            stderr_thread = threading.Thread(
                target=_drain_stderr,
                name="quicksand-smb-stderr",
                daemon=True,
            )
            stderr_thread.start()
            self._stderr_thread = stderr_thread
            self._wait_ready(proc, timeout=self._STARTUP_TIMEOUT_S)
            with contextlib.suppress(OSError):
                st = os.lstat(sock_path)
                if stat.S_ISSOCK(st.st_mode):
                    self._socket_identity = (st.st_dev, st.st_ino)
            if proc.stdout is not None:
                with contextlib.suppress(OSError):
                    proc.stdout.close()
            logger.info(
                "QuicksandSMBUnixServer started (pid=%d) listening on %s (config=%s)",
                proc.pid,
                self._socket_path,
                self._config_path,
            )
        except BaseException:
            self.stop()
            raise

    def stop(self) -> None:
        proc = self._proc
        self._proc = None
        socket_path = self._socket_path
        socket_identity = self._socket_identity
        socket_dir = self._socket_dir
        self._socket_path = None
        self._socket_identity = None
        self._socket_dir = None
        proc_exited = True
        if proc is not None:
            # If startup timed out or was cancelled after the SMB child bound
            # the Unix socket but before READY recorded its inode, verify
            # ownership via kernel peer credentials while the child is alive so
            # we can safely unlink it afterwards without risking an unverified path.
            proc_pid = getattr(proc, "pid", None)
            if (
                socket_path is not None
                and socket_identity is None
                and isinstance(proc_pid, int)
                and proc.poll() is None
            ):
                socket_identity = probe_listening_socket_identity(socket_path, proc_pid)
            if proc.stdin is not None:
                with contextlib.suppress(OSError):
                    proc.stdin.close()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    proc.terminate()
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(OSError):
                        proc.kill()
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        proc.wait(timeout=2.0)
            proc_exited = proc.poll() is not None
            if proc.stdout is not None:
                with contextlib.suppress(OSError):
                    proc.stdout.close()

        stderr_thread = self._stderr_thread
        self._stderr_thread = None
        if stderr_thread is not None and stderr_thread.ident is not None:
            stderr_thread.join(timeout=1.0)
        if (
            proc is not None
            and proc.stderr is not None
            and (stderr_thread is None or not stderr_thread.is_alive())
        ):
            with contextlib.suppress(OSError):
                proc.stderr.close()

        # Only unlink the exact socket inode we observed at readiness (or
        # verified via peer credentials before teardown) so a replaced path or
        # pre-existing file is never deleted.
        if socket_path is not None and socket_identity is not None:
            with contextlib.suppress(OSError):
                st = os.lstat(socket_path)
                if stat.S_ISSOCK(st.st_mode) and (st.st_dev, st.st_ino) == socket_identity:
                    socket_path.unlink()
        if socket_dir is not None:
            with contextlib.suppress(OSError):
                socket_dir.rmdir()

        if proc_exited:
            super().stop()
        else:
            with self._lock:
                self._shares.clear()
                if self._temp_dir is not None and self._temp_dir.exists():
                    shutil.rmtree(self._temp_dir, ignore_errors=True)
                    self._temp_dir = None
                self._config_path = None


def create_smb_server(
    *,
    for_netstack: bool = False,
    exclude_ports: set[int] | frozenset[int] | None = None,
) -> SMBServer:
    """Factory: returns the appropriate SMBServer for the current platform.

    - Windows: returns the pure-Python ``QuicksandSMBTCPServer`` (loopback TCP
      listener) by default, requiring no Administrator rights. The native
      ``WindowsSMBServer`` (PowerShell ``New-SmbShare`` on port 445) is
      available as an opt-in via ``QUICKSAND_WINDOWS_NATIVE_SMB=1`` in both
      ``for_netstack=True`` (relayed via ``10.0.2.100:445 -> 127.0.0.1:445``)
      and legacy modes.
    - macOS/Linux with ``for_netstack=True``: returns ``QuicksandSMBUnixServer``
      (dedicated per-sandbox child subprocess serving SMB3 over a private
      mode-0600 Unix domain socket, zero host TCP ports), relayed by
      ``quicksand-net``'s SMB guest forward.
    - macOS/Linux with ``for_netstack=False``: returns ``QuicksandSMBServer``
      spawned per connection by QEMU guestfwd (no TCP port).
    """
    if sys.platform == "win32":
        if os.environ.get("QUICKSAND_WINDOWS_NATIVE_SMB") == "1":
            username = os.environ.get("QUICKSAND_SMB_USERNAME", "")
            password = os.environ.get("QUICKSAND_SMB_PASSWORD", "")
            if not username:
                try:
                    username = os.getlogin()
                except OSError:
                    import getpass as _getpass

                    username = _getpass.getuser()
            return WindowsSMBServer(username, password)
        return QuicksandSMBTCPServer(exclude_ports=exclude_ports)

    if for_netstack:
        return QuicksandSMBUnixServer()

    return QuicksandSMBServer()
