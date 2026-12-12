"""Run a command or interactive shell in a sandbox."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import errno
import hashlib
import io
import logging
import math
import os
import queue
import select
import selectors
import signal
import stat
import sys
import threading
import time
import weakref
from collections import deque
from collections.abc import AsyncGenerator, AsyncIterator, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, TextIO

if TYPE_CHECKING:
    from typing import Literal

    from quicksand_core._types import Forward, NetworkPolicy, NetworkRule

GLOBAL_SAVES_DIR = Path.home() / ".quicksand" / "sandboxes"
_STDIN_CHUNK_SIZE = 65536
_CLI_DEFAULT_TIMEOUT = 86400.0  # 24h ceiling so CLI commands aren't cut off at 30s
_CLI_MAX_TIMEOUT = 31_536_000.0  # 1 year ceiling; keeps guest Duration/Instant safe
_BROKEN_PIPE_EXIT_CODE = 128 + getattr(signal, "SIGPIPE", 13)
_SIGTERM_EXIT_CODE = 128 + getattr(signal, "SIGTERM", 15)
_AUTO_STDIN: Any = object()


class _TerminatedError(BaseException):
    """Raised from blocking prompt input or stdio writes when SIGTERM arrives."""


class _PromptOutputInterruptedError(KeyboardInterrupt):
    """Raised when Ctrl+C interrupts writing a redirected prompt to stdout."""


class _SigtermState:
    """Shared SIGTERM state across async execution and blocking stdio calls."""

    def __init__(self) -> None:
        self.terminated = False
        self.in_prompt = False
        self.in_blocking_io = False
        self.cancel_handle: asyncio.Handle | None = None

    def cancel_pending(self) -> None:
        if self.cancel_handle is not None:
            self.cancel_handle.cancel()
            self.cancel_handle = None


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register the run subcommand."""
    parser = subparsers.add_parser(
        "run",
        help="Run a command or interactive shell in a sandbox",
    )
    _add_arguments(parser)


def _add_arguments(parser: argparse.ArgumentParser) -> None:
    """Add run command arguments to the parser."""
    parser.add_argument(
        "image",
        metavar="IMAGE",
        help="Image to boot: OCI ref (python:3.12-slim, oci://..., docker://...), "
        "PyPI image (pypi://quicksand-alpine), local image, save name, or path",
    )
    parser.add_argument(
        "command_args",
        nargs=argparse.REMAINDER,
        metavar="COMMAND",
        help="Optional command and arguments to run instead of an interactive shell "
        "(run options must precede IMAGE)",
    )
    parser.add_argument(
        "--arch",
        default=None,
        help="Target architecture (e.g. amd64, arm64). "
        "Auto-detected if omitted. Forces TCG emulation when cross-arch.",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="NAME_OR_PATH",
        help="Save sandbox state on exit (name or path)",
    )
    parser.add_argument(
        "--memory",
        default="512M",
        help="Memory allocation (default: 512M)",
    )
    parser.add_argument(
        "--cpus",
        type=int,
        default=1,
        help="Number of CPUs (default: 1)",
    )
    parser.add_argument(
        "-v",
        "--mount",
        action="append",
        metavar="HOST:GUEST",
        help="Mount host directory into sandbox (can be repeated)",
    )
    parser.add_argument(
        "-e",
        "--env",
        action="append",
        metavar="KEY[=VALUE]",
        help="Set environment variable (KEY=VALUE, or KEY to inherit from host; can be repeated)",
    )
    parser.add_argument(
        "-w",
        "--workdir",
        default=None,
        metavar="DIR",
        help="Working directory inside the sandbox",
    )
    parser.add_argument(
        "-u",
        "--user",
        default=None,
        metavar="USER",
        help="Run commands as this user (username, UID, or user:group / uid:gid)",
    )
    parser.add_argument(
        "--no-network",
        action="store_true",
        help="Disable the virtual NIC (air-gapped; no CIFS mounts or port forwards; "
        "omit or use --egress deny_all to block internet while keeping mounts/forwards)",
    )
    parser.add_argument(
        "--egress",
        action="append",
        metavar="TARGET",
        help="Outbound egress policy TARGET: 'deny_all' (default), 'public', 'lan', "
        "'allow_all' (public + lan), a domain pattern (e.g. pypi.org, *.example.com), "
        "or an IP/CIDR (can be repeated)",
    )
    parser.add_argument(
        "--ingress",
        action="append",
        metavar="CIDR",
        help="Restrict host->guest (-p) callers to CIDR allowlist (can be repeated; "
        "omitted allows all callers reaching declared -p listeners)",
    )
    parser.add_argument(
        "-p",
        "--port",
        action="append",
        metavar="[HOST_ADDR:]HOST_PORT:[GUEST_ADDR:]GUEST_PORT",
        help="Expose guest port GUEST_PORT on the host at HOST_ADDR:HOST_PORT "
        "(default HOST_ADDR 127.0.0.1; can be repeated)",
    )
    parser.add_argument(
        "-g",
        "--guest-port",
        action="append",
        metavar="[GUEST_ADDR:]GUEST_PORT:[HOST_ADDR:]HOST_PORT",
        help="Expose host port HOST_PORT inside the guest at GUEST_ADDR:GUEST_PORT "
        "(default GUEST_ADDR 10.0.2.101, HOST_ADDR 127.0.0.1; can be repeated). "
        "Works without internet access.",
    )
    parser.add_argument(
        "--boot-timeout",
        type=float,
        default=None,
        help="Boot timeout in seconds",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        metavar="SECONDS",
        help="Per-command timeout in seconds (default: 86400)",
    )
    parser.add_argument(
        "--accel",
        choices=["auto", "kvm", "hvf", "whpx", "tcg", "none"],
        default=None,
        help="Hardware acceleration (default: auto)",
    )
    parser.add_argument(
        "--disk-size",
        default=None,
        help="Resize disk (e.g., '2G', '4G')",
    )
    parser.add_argument(
        "--enable-display",
        action="store_true",
        help="Enable virtual display (VNC) for input injection / screenshots",
    )
    parser.add_argument(
        "--extra-args",
        action="append",
        metavar="ARG",
        help="Extra QEMU argument (can be repeated)",
    )
    parser.add_argument(
        "--log-level",
        choices=["debug", "info", "warning", "error"],
        default="warning",
        help="Log level (default: warning)",
    )

    orig_parse_known_args = parser.parse_known_args

    def _parse_known_args(args=None, namespace=None):
        raw = list(sys.argv[1:] if args is None else args)
        orig_ns_vars = dict(vars(namespace)) if namespace is not None else None
        ns, extras = orig_parse_known_args(args, namespace)
        cmd = list(ns.command_args or [])
        explicit = False
        if cmd and len(raw) > len(cmd) and raw[-len(cmd) - 1] == "--":
            explicit = True
        elif cmd and cmd[0] == "--":
            cmd = cmd[1:]
            explicit = True
        ns.command_args = cmd
        ns._command_explicit = explicit
        if cmd and cmd[0].startswith("-") and not explicit:
            # Preserve pre-COMMAND backwards compatibility for options-only
            # invocations like `quicksand run ubuntu:24.04 --egress public`,
            # unless the user explicitly passed `--` before IMAGE.
            img_idx = len(raw) - len(cmd) - 1
            if img_idx >= 0 and (img_idx == 0 or raw[img_idx - 1] != "--"):
                pre = raw[:img_idx]
                re_args = [*pre, *cmd, "--", raw[img_idx]]
                re_ns_base = (
                    argparse.Namespace(**orig_ns_vars)
                    if orig_ns_vars is not None
                    else argparse.Namespace()
                )
                re_ns, re_extras = orig_parse_known_args(re_args, re_ns_base)
                if not re_extras and not re_ns.command_args and re_ns.image == ns.image:
                    re_ns._command_explicit = False
                    if namespace is not None:
                        vars(namespace).clear()
                        vars(namespace).update(vars(re_ns))
                        return namespace, extras
                    return re_ns, extras
            parser.error(
                f"option {cmd[0]!r} must appear before IMAGE "
                "(or pass '--' before a command starting with '-')"
            )
        return ns, extras

    parser.parse_known_args = _parse_known_args  # type: ignore[method-assign]  # ty: ignore[invalid-assignment]


def _resolve_save_name(name: str) -> Path | None:
    """Resolve a save name to an existing save directory.

    Precedence:
    1. Literal path (if contains /)
    2. Directory in project-local sandboxes
    3. Directory in user-global sandboxes

    Returns None if not found.
    """
    if "/" in name or "\\" in name:
        p = Path(name)
        return p if p.exists() else None

    for base_dir in [Path.cwd() / ".quicksand" / "sandboxes", GLOBAL_SAVES_DIR]:
        candidate = base_dir / name
        if candidate.exists():
            return candidate

    return None


def _save_output_path(name: str) -> Path:
    """Resolve an output save name to a path (for writing).

    Literal paths are used as-is. Plain names go to ~/.quicksand/sandboxes/<name>/.
    """
    if "/" in name or "\\" in name:
        return Path(name)
    return GLOBAL_SAVES_DIR / name


def _parse_forward(spec: str, *, guest_to_host: bool) -> Forward:
    """Parse a ``-p`` or ``-g`` spec into a :class:`Forward`.

    Both flags share one shape, ``[SRC_ADDR:]SRC_PORT:[DST_ADDR:]DST_PORT``.
    ``-p`` reads it as host then guest, ``-g`` as guest then host. Omitted
    addresses take the endpoint defaults.

    Raises ``ValueError`` with a user-facing message on malformed input.
    """
    from quicksand_core._types import Forward, Guest, Host

    parts = spec.split(":")
    try:
        if len(parts) == 2:
            src_addr, src_port, dst_addr, dst_port = None, parts[0], None, parts[1]
        elif len(parts) == 3 and parts[0].isdigit():
            src_addr, src_port, dst_addr, dst_port = None, parts[0], parts[1], parts[2]
        elif len(parts) == 3:
            src_addr, src_port, dst_addr, dst_port = parts[0], parts[1], None, parts[2]
        elif len(parts) == 4:
            src_addr, src_port, dst_addr, dst_port = parts
        else:
            raise ValueError("wrong number of fields")

        if guest_to_host:
            src = Guest(src_addr, int(src_port)) if src_addr else Guest(int(src_port))
            dst = Host(dst_addr, int(dst_port)) if dst_addr else Host(int(dst_port))
        else:
            src = Host(src_addr, int(src_port)) if src_addr else Host(int(src_port))
            dst = Guest(dst_addr, int(dst_port)) if dst_addr else Guest(int(dst_port))
        return Forward(src, dst)
    except ValueError as e:
        raise ValueError(f"{spec} ({e}; expected [SRC_ADDR:]SRC_PORT:[DST_ADDR:]DST_PORT)") from e


def _resolve_network(
    *,
    no_network: bool = False,
    egress: list[str] | None = None,
    ingress: list[str] | None = None,
    has_port_forwards: bool = False,
) -> NetworkPolicy | Literal[False]:
    """Build a ``SandboxConfig.network`` value from CLI network flags."""
    from quicksand_core import LAN, PUBLIC, Egress, Ingress, NetworkPolicy

    egress_specs = egress or []
    ingress_specs = ingress or []

    if no_network:
        conflicts: list[str] = []
        if egress_specs:
            conflicts.append("--egress")
        if ingress_specs:
            conflicts.append("--ingress")
        if has_port_forwards:
            conflicts.append("-p/--port or -g/--guest-port")
        if conflicts:
            raise ValueError(f"--no-network cannot be combined with {', '.join(conflicts)}")
        return False

    rules: list[NetworkRule] = []
    has_deny_all = False
    for raw in egress_specs:
        norm = raw.strip().lower()
        if norm in {"deny_all", "deny-all"}:
            has_deny_all = True
            continue
        if norm in {"allow_all", "allow-all"}:
            rules.append(Egress.allow(PUBLIC, LAN))
        elif norm == "public":
            rules.append(Egress.allow(PUBLIC))
        elif norm == "lan":
            rules.append(Egress.allow(LAN))
        else:
            rules.append(Egress.allow(raw))
    if has_deny_all and rules:
        raise ValueError("--egress deny_all cannot be combined with other --egress targets")
    if ingress_specs:
        rules.append(Ingress.allow(*ingress_specs))
        rules.append(Ingress.deny())
    return NetworkPolicy(rules) if rules else NetworkPolicy.deny_all()


def _parse_env(
    specs: list[str] | None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, str] | None:
    """Parse ``-e`` / ``--env`` specs into a dict for ``Sandbox.execute``.

    Accepts ``KEY=VALUE`` (sets explicit value) or bare ``KEY`` (inherits from
    *environ* if present, omitted if unset). Raises ``ValueError`` on empty keys.
    """
    if not specs:
        return None
    source = os.environ if environ is None else environ
    env: dict[str, str] = {}
    for spec in specs:
        if "=" in spec:
            key, val = spec.split("=", 1)
            if not key:
                raise ValueError(f"{spec!r} (empty variable name)")
            env[key] = val
        else:
            if not spec:
                raise ValueError(f"{spec!r} (empty variable name)")
            if spec in source:
                env[spec] = source[spec]
    return env or None


def _normalize_command_args(raw: list[str] | None) -> list[str]:
    """Normalize trailing ``COMMAND`` args, stripping a leading ``--`` separator."""
    args = list(raw or [])
    if args and args[0] == "--":
        return args[1:]
    return args


def _is_devnull(stream: BinaryIO) -> bool:
    """Return True if *stream* refers to the OS null device (e.g. ``/dev/null``)."""
    try:
        fd = stream.fileno()
        if fd < 0:
            return False
        # Guard with S_ISCHR before sameopenfile: on Windows, pipes and NUL both
        # report st_dev=0, st_ino=0, so sameopenfile alone mistakes pipes for NUL.
        if not stat.S_ISCHR(os.fstat(fd).st_mode):
            return False
        with open(os.devnull, "rb") as devnull:
            return os.path.sameopenfile(fd, devnull.fileno())
    except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
        return False


def _piped_stdin(*, skip_devnull: bool = False) -> AsyncIterator[bytes] | None:
    """Return an async byte iterator for ``sys.stdin`` when stdin is piped."""
    stdin = sys.stdin
    if stdin is None:
        return None
    try:
        if stdin.isatty():
            return None
    except (AttributeError, OSError, ValueError):
        return None
    stream = getattr(stdin, "buffer", None)
    if stream is None:
        return None
    if skip_devnull and _is_devnull(stream):
        return None
    return _iter_piped_stdin(stream)


_WIN_KERNEL32: Any = None


def _win_peek_pipe_ready(fd: int) -> int | None:
    """Return available bytes on a Windows pipe *fd*, 0 if empty, -1 on EOF, or None."""
    if sys.platform != "win32":
        return None
    global _WIN_KERNEL32
    import ctypes
    import ctypes.wintypes
    import msvcrt

    try:
        handle = msvcrt.get_osfhandle(fd)
    except (OSError, ValueError):
        return None
    if _WIN_KERNEL32 is None:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetFileType.argtypes = [ctypes.wintypes.HANDLE]
        kernel32.GetFileType.restype = ctypes.wintypes.DWORD
        kernel32.PeekNamedPipe.argtypes = [
            ctypes.wintypes.HANDLE,
            ctypes.wintypes.LPVOID,
            ctypes.wintypes.DWORD,
            ctypes.wintypes.LPDWORD,
            ctypes.wintypes.LPDWORD,
            ctypes.wintypes.LPDWORD,
        ]
        kernel32.PeekNamedPipe.restype = ctypes.wintypes.BOOL
        _WIN_KERNEL32 = kernel32
    # FILE_TYPE_PIPE == 3
    if _WIN_KERNEL32.GetFileType(handle) != 3:
        return None
    avail = ctypes.wintypes.DWORD(0)
    ok = _WIN_KERNEL32.PeekNamedPipe(handle, None, 0, None, ctypes.byref(avail), None)
    if not ok:
        # ERROR_BROKEN_PIPE (109) / ERROR_PIPE_NOT_CONNECTED (233) -> EOF
        if ctypes.get_last_error() in (109, 233):
            return -1
        return None
    return int(avail.value)


async def _iter_piped_stdin(stream: BinaryIO) -> AsyncGenerator[bytes, None]:
    """Stream chunks from *stream* via a daemon reader so cancellation never blocks.

    Reads from the raw OS file descriptor via ``os.read`` when available so the
    daemon thread never holds ``BufferedReader``'s internal lock at interpreter
    shutdown (which otherwise triggers ``_enter_buffered_busy`` / SIGABRT if the
    upstream pipe stays open after the guest command exits).
    """
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[bytes | Exception | None] = asyncio.Queue(maxsize=8)
    stop = threading.Event()

    fd: int | None = None
    try:
        raw_fd = stream.fileno()
    except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
        raw_fd = None
    if isinstance(raw_fd, int) and raw_fd >= 0:
        fd = raw_fd

    wake_r: int | None = None
    wake_w: int | None = None
    if fd is not None and sys.platform != "win32":
        with contextlib.suppress(OSError):
            wake_r, wake_w = os.pipe()

    if fd is not None:

        def read_fn(size: int) -> bytes:
            while not stop.is_set():
                if sys.platform == "win32":
                    avail = _win_peek_pipe_ready(fd)
                    if avail == -1:
                        return b""
                    if avail == 0:
                        stop.wait(0.02)
                        continue
                    if avail is not None:
                        size = min(size, avail)
                elif wake_r is not None:
                    if hasattr(select, "poll"):
                        poller = select.poll()
                        poller.register(fd, select.POLLIN)
                        poller.register(wake_r, select.POLLIN)
                        try:
                            events = poller.poll()
                        except OSError:
                            return b""
                        if stop.is_set():
                            return b""
                        ready_fds = {ev_fd for ev_fd, _ in events}
                        if wake_r in ready_fds and fd not in ready_fds:
                            return b""
                        if fd not in ready_fds:
                            continue
                    else:
                        try:
                            ready, _, _ = select.select([fd, wake_r], [], [])
                        except (OSError, ValueError):
                            return b""
                        if stop.is_set() or (wake_r in ready and fd not in ready):
                            return b""
                        if fd not in ready:
                            continue
                try:
                    return os.read(fd, size)
                except BlockingIOError:
                    if wake_r is None:
                        try:
                            select.select([fd], [], [], 0.1)
                        except (OSError, ValueError):
                            stop.wait(0.05)
            return b""

    else:
        read_fn = getattr(stream, "read1", None) or stream.read

    def _enqueue(item: bytes | Exception | None) -> None:
        if stop.is_set() or loop.is_closed():
            return
        fut = asyncio.run_coroutine_threadsafe(queue.put(item), loop)
        while not stop.is_set():
            try:
                fut.result(timeout=0.05)
                return
            except TimeoutError:
                continue
            except Exception:
                return
        fut.cancel()

    def _reader() -> None:
        try:
            while not stop.is_set():
                chunk = read_fn(_STDIN_CHUNK_SIZE)
                if not chunk or stop.is_set():
                    break
                _enqueue(chunk)
        except Exception as exc:
            if not stop.is_set():
                _enqueue(exc)
        finally:
            if wake_r is not None:
                with contextlib.suppress(OSError):
                    os.close(wake_r)
            _enqueue(None)

    reader_thread = threading.Thread(target=_reader, name="quicksand-cli-stdin", daemon=True)
    reader_thread.start()
    try:
        while True:
            item = await queue.get()
            if item is None:
                break
            if isinstance(item, Exception):
                raise item
            yield item
    finally:
        stop.set()
        if wake_w is not None:
            with contextlib.suppress(OSError):
                os.write(wake_w, b"x")
            with contextlib.suppress(OSError):
                os.close(wake_w)
            reader_thread.join(timeout=1.0)
        elif fd is not None and sys.platform == "win32":
            reader_thread.join(timeout=1.0)


def _silence_broken_stream(stream: TextIO | None) -> None:
    """Point a broken standard stream fd at ``os.devnull`` to avoid exit-time flush errors."""
    if stream is None or (stream is not sys.__stdout__ and stream is not sys.__stderr__):
        return
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, stream.fileno())
        finally:
            os.close(devnull)
    except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
        pass


def _write_best_effort(text: str, stream: TextIO | None) -> None:
    """Write a short diagnostic without blocking on a full or broken pipe."""
    if stream is None:
        return
    if stream is sys.__stderr__:
        try:
            if not stream.isatty():
                return
        except (AttributeError, OSError, ValueError):
            return
    with contextlib.suppress(BrokenPipeError, OSError):
        stream.write(text)
        stream.flush()


def _stream_fileno(stream: Any) -> int | None:
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
        return None
    return fd if isinstance(fd, int) else None


def _is_pipe_backpressure(exc: BaseException, fd: int | None) -> bool:
    """Return True for nonblocking pipe backpressure, including Win32 Py3.11 ENOSPC."""
    if isinstance(exc, BlockingIOError):
        return True
    if (
        sys.platform == "win32"
        and isinstance(exc, OSError)
        and exc.errno == errno.ENOSPC
        and fd is not None
    ):
        try:
            return stat.S_ISFIFO(os.fstat(fd).st_mode)
        except OSError:
            return False
    return False


class _NonBlockingStreamHandler(logging.Handler):
    """Bounded async stderr log handler so a stalled pipe never blocks worker threads."""

    def __init__(self, stream: TextIO, *, maxsize: int = 4096) -> None:
        super().__init__()
        self._stream = stream
        self._fd: int | None = _stream_fileno(stream)
        self._cond = threading.Condition()
        self._buf: deque[str] = deque()
        self._maxsize = maxsize
        self._in_flight = False
        self._stalled = False
        self._dropped = 0
        self._aborted = False
        self._closed = False
        self._thread = threading.Thread(
            target=self._run,
            name="quicksand-cli-log-writer",
            daemon=True,
        )
        self._thread.start()

    def _wait_for_write(self, deadline: float) -> bool:
        """Wait briefly for stderr to accept bytes; return False if aborted or timed out."""
        remaining = deadline - time.monotonic()
        if remaining <= 0 or self._aborted:
            return False
        if self._fd is not None and sys.platform != "win32":
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(self._fd, selectors.EVENT_WRITE)
                    while not self._aborted:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return False
                        if selector.select(timeout=min(0.01, remaining)):
                            return not self._aborted
                return False
            except (OSError, ValueError):
                pass
        with self._cond:
            if self._aborted:
                return False
            self._cond.wait(min(0.01, remaining))
            return not self._aborted

    def _write_text(self, text: str) -> None:
        deadline = time.monotonic() + 0.05
        if self._fd is not None:
            data = text.encode("utf-8", errors="replace")
            view = memoryview(data)
            offset = 0
            while offset < len(view):
                if self._aborted:
                    return
                try:
                    written = os.write(self._fd, view[offset:])
                except OSError as exc:
                    if not _is_pipe_backpressure(exc, self._fd):
                        raise
                    written = getattr(exc, "characters_written", 0) or 0
                    if written > 0:
                        offset += written
                    if offset < len(view) and not self._wait_for_write(deadline):
                        raise BlockingIOError(errno.EAGAIN, "stderr pipe backpressure") from exc
                    continue
                if written <= 0:
                    raise BrokenPipeError("short write")
                offset += written
            return
        fd = _stream_fileno(self._stream)
        offset = 0
        while offset < len(text):
            if self._aborted:
                return
            try:
                written = self._stream.write(text[offset:])
            except OSError as exc:
                if not _is_pipe_backpressure(exc, fd):
                    raise
                written = getattr(exc, "characters_written", 0) or 0
                if written > 0:
                    offset += written
                if offset < len(text) and not self._wait_for_write(deadline):
                    raise BlockingIOError(errno.EAGAIN, "stderr pipe backpressure") from exc
                continue
            if written is None:
                break
            if written == 0:
                if not self._wait_for_write(deadline):
                    raise BlockingIOError("stderr stream did not accept bytes")
                continue
            offset += written
        while not self._aborted:
            try:
                self._stream.flush()
                return
            except OSError as exc:
                if not _is_pipe_backpressure(exc, fd):
                    raise
                if not self._wait_for_write(deadline):
                    raise BlockingIOError(errno.EAGAIN, "stderr pipe backpressure") from exc

    def _run(self) -> None:
        while True:
            with self._cond:
                while not self._buf and not self._closed and not self._aborted:
                    self._cond.wait()
                if self._aborted or (self._closed and not self._buf):
                    self._in_flight = False
                    self._cond.notify_all()
                    return
                text = self._buf.popleft()
                self._in_flight = True
                if len(self._buf) < self._maxsize:
                    self._cond.notify_all()
            try:
                self._write_text(text)
                with self._cond:
                    self._stalled = False
                    dropped = self._dropped
                    self._dropped = 0
                if dropped:
                    notice = (
                        f"quicksand: [{dropped} log record(s) dropped due to full stderr pipe]\n"
                    )
                    try:
                        self._write_text(notice)
                    except BlockingIOError:
                        with self._cond:
                            self._dropped += dropped
                            self._stalled = True
            except BlockingIOError:
                with self._cond:
                    self._dropped += 1
                    self._stalled = True
            except OSError:
                with self._cond:
                    self._aborted = True
                    self._buf.clear()
                    self._in_flight = False
                    self._cond.notify_all()
                return
            with self._cond:
                self._in_flight = False
                if not self._buf:
                    self._cond.notify_all()

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record) + "\n"
        except Exception:
            self.handleError(record)
            return
        with self._cond:
            if self._aborted or self._closed:
                return
            if len(self._buf) >= self._maxsize and not self._stalled:
                deadline = time.monotonic() + 0.05
                while len(self._buf) >= self._maxsize and not self._aborted and not self._closed:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        self._stalled = True
                        break
                    self._cond.wait(remaining)
            if self._aborted or self._closed:
                return
            if len(self._buf) < self._maxsize:
                self._buf.append(msg)
                self._cond.notify()
            else:
                self._dropped += 1

    def abort(self) -> None:
        with self._cond:
            self._aborted = True
            self._buf.clear()
            self._cond.notify_all()

    def flush(self, timeout: float = 0.5) -> None:
        deadline = time.monotonic() + timeout
        with self._cond:
            while (self._buf or self._in_flight) and not self._aborted:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._cond.wait(remaining)

    def close(self) -> None:
        self.flush()
        with self._cond:
            self._closed = True
            self._cond.notify_all()
        super().close()


def _is_nonblocking_log_target(stream: TextIO) -> bool:
    """Return True for redirected streams that can stall (not TTYs or regular files)."""
    try:
        if stream.isatty():
            return False
    except (AttributeError, OSError, ValueError):
        return False
    try:
        st = os.fstat(stream.fileno())
        if stat.S_ISREG(st.st_mode):
            return False
    except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
        pass
    return True


def _configure_cli_logging(level: int) -> None:
    """Configure CLI logging without allowing a full redirected stderr pipe to block workers."""
    if logging.root.handlers:
        return
    stderr = sys.stderr
    if stderr is not None and _is_nonblocking_log_target(stderr):
        logging.basicConfig(
            level=level,
            format="%(name)s: %(message)s",
            handlers=[_NonBlockingStreamHandler(stderr)],
        )
        return
    logging.basicConfig(level=level, format="%(name)s: %(message)s")


def _abort_cli_log_handlers() -> None:
    """Stop any non-blocking CLI log handlers from waiting on a stalled stderr pipe at exit."""
    for handler in list(logging.root.handlers):
        if isinstance(handler, _NonBlockingStreamHandler):
            handler.abort()


def cmd(args: argparse.Namespace) -> int:
    """Run a command or interactive shell in a sandbox."""
    try:
        return asyncio.run(_cmd_async(args))
    except KeyboardInterrupt:
        _abort_cli_log_handlers()
        _write_best_effort("\nInterrupted.\n", sys.stderr)
        return 130
    except BrokenPipeError:
        _abort_cli_log_handlers()
        _silence_broken_stream(sys.stdout)
        return _BROKEN_PIPE_EXIT_CODE


def _parse_mount(spec: str) -> tuple[str, str]:
    """Split a ``HOST:GUEST`` mount spec, preserving Windows drive prefixes on Windows."""
    has_drive = (
        sys.platform == "win32"
        and len(spec) >= 3
        and spec[0].isalpha()
        and spec[1] == ":"
        and spec[2] in ("\\", "/")
    )
    sep = spec.find(":", 2) if has_drive else spec.find(":")
    if sep <= 0 or sep == len(spec) - 1:
        raise ValueError(f"Invalid mount format: {spec} (expected HOST:GUEST)")
    return spec[:sep], spec[sep + 1 :]


async def _cmd_async(args: argparse.Namespace) -> int:
    """Async implementation of the run command."""
    from quicksand_core import Mount, Sandbox
    from quicksand_core.host import Accelerator

    # Configure logging
    level = getattr(logging, args.log_level.upper())
    _configure_cli_logging(level)

    # Parse mounts
    mounts: list[Mount] = []
    if args.mount:
        for mount_str in args.mount:
            try:
                host_path, guest_path = _parse_mount(mount_str)
            except ValueError as e:
                print(str(e), file=sys.stderr)
                return 1
            mounts.append(Mount(host=host_path, guest=guest_path))

    # Parse environment variables
    try:
        env = _parse_env(args.env)
    except ValueError as e:
        print(f"Invalid -e/--env value: {e}", file=sys.stderr)
        return 1

    # Validate command timeout
    timeout = _CLI_DEFAULT_TIMEOUT
    if args.timeout is not None:
        if not math.isfinite(args.timeout) or args.timeout <= 0 or args.timeout > _CLI_MAX_TIMEOUT:
            print(
                f"Invalid --timeout value: {args.timeout} "
                f"(must be a finite number between 0 and {int(_CLI_MAX_TIMEOUT)})",
                file=sys.stderr,
            )
            return 1
        timeout = args.timeout

    # Parse port forwards (both directions share one list)

    port_forwards: list[Forward] = []
    for flag, specs in (("-p", args.port or []), ("-g", args.guest_port or [])):
        for spec in specs:
            try:
                port_forwards.append(_parse_forward(spec, guest_to_host=(flag == "-g")))
            except ValueError as e:
                print(f"Invalid {flag} forward: {e}", file=sys.stderr)
                return 1

    try:
        network = _resolve_network(
            no_network=args.no_network,
            egress=args.egress,
            ingress=args.ingress,
            has_port_forwards=bool(port_forwards),
        )
    except ValueError as e:
        print(f"Invalid network configuration: {e}", file=sys.stderr)
        return 1

    # Resolve accelerator
    _accel_map = {
        "kvm": Accelerator.KVM,
        "hvf": Accelerator.HVF,
        "whpx": Accelerator.WHPX,
        "tcg": Accelerator.TCG,
    }
    accel: Accelerator | str | None = "auto"
    if args.accel is not None:
        if args.accel == "auto":
            accel = "auto"
        elif args.accel == "none":
            accel = None
        else:
            accel = _accel_map[args.accel]

    # Common config kwargs
    config_kwargs: dict = {
        "memory": args.memory,
        "cpus": args.cpus,
        "mounts": mounts,
        "network": network,
        "port_forwards": port_forwards,
        "extra_qemu_args": args.extra_args or [],
        "accel": accel,
        "enable_display": args.enable_display,
    }
    if args.boot_timeout is not None:
        config_kwargs["boot_timeout"] = args.boot_timeout
    if args.disk_size is not None:
        config_kwargs["disk_size"] = args.disk_size
    if args.arch is not None:
        config_kwargs["arch"] = args.arch

    # Unified image resolution: base name, save name, packaged image, or path
    image = args.image
    if getattr(args, "_command_explicit", False):
        command_args = list(args.command_args or [])
    else:
        command_args = _normalize_command_args(args.command_args)
    sb = Sandbox(image=image, **config_kwargs)

    started = False
    sigterm = _SigtermState()
    loop = asyncio.get_running_loop()
    main_task = asyncio.current_task()
    prev_sigterm: Any = None
    sigterm_installed = False
    if (
        sys.platform != "win32"
        and main_task is not None
        and threading.current_thread() is threading.main_thread()
        and hasattr(signal, "SIGTERM")
    ):
        prev_sigterm = signal.getsignal(signal.SIGTERM)

        def _on_sigterm(_signum: int, _frame: Any) -> None:
            if not sigterm.terminated:
                sigterm.terminated = True
                if prev_sigterm is not None:
                    signal.signal(signal.SIGTERM, prev_sigterm)
                if sigterm.in_prompt or sigterm.in_blocking_io:
                    raise _TerminatedError
                if not loop.is_closed():
                    sigterm.cancel_handle = loop.call_soon_threadsafe(main_task.cancel)

        signal.signal(signal.SIGTERM, _on_sigterm)
        sigterm_installed = True

    try:
        if command_args:
            interrupted = False
            exit_code = 0
            try:
                await sb.start()
                started = True
                exit_code = await _run_command(
                    sb,
                    command_args,
                    cwd=args.workdir,
                    user=args.user,
                    env=env,
                    timeout=timeout,
                    sigterm=sigterm,
                )
            except (KeyboardInterrupt, asyncio.CancelledError, _TerminatedError):
                interrupted = True
                raise
            finally:
                try:
                    if started and args.output and not sigterm.terminated and not interrupted:
                        _safe_print(
                            f"Saving as: {args.output}...",
                            file=sys.stderr,
                            sigterm=sigterm,
                        )
                        await sb.save(args.output)
                        _safe_print(
                            f"Saved: {args.output}",
                            file=sys.stderr,
                            sigterm=sigterm,
                        )
                finally:
                    await sb.stop()
            return _SIGTERM_EXIT_CODE if sigterm.terminated else exit_code

        # Start sandbox and run interactive shell
        label = image
        broken_pipe = False
        interrupted = False
        if not _safe_print(f"Starting {label} sandbox...", sigterm=sigterm):
            return _SIGTERM_EXIT_CODE if sigterm.terminated else _BROKEN_PIPE_EXIT_CODE
        try:
            await sb.start()
            started = True
            if not _safe_print(
                "Welcome to quicksand! Type 'exit' to quit.\n",
                sigterm=sigterm,
            ) or not await _run_interactive_shell(
                sb,
                cwd=args.workdir,
                user=args.user,
                env=env,
                timeout=timeout,
                sigterm=sigterm,
            ):
                broken_pipe = True
        except (KeyboardInterrupt, asyncio.CancelledError, _TerminatedError):
            interrupted = True
            raise
        finally:
            try:
                if started and args.output and not sigterm.terminated and not interrupted:
                    if not broken_pipe and not _safe_print(
                        f"\nSaving as: {args.output}...", sigterm=sigterm
                    ):
                        broken_pipe = True
                    await sb.save(args.output)
                    if not broken_pipe and not _safe_print(
                        f"Saved: {args.output}", sigterm=sigterm
                    ):
                        broken_pipe = True
            finally:
                try:
                    if (
                        not sigterm.terminated
                        and not interrupted
                        and not broken_pipe
                        and not _safe_print("\nStopping sandbox...", sigterm=sigterm)
                    ):
                        broken_pipe = True
                finally:
                    await sb.stop()

        if sigterm.terminated:
            return _SIGTERM_EXIT_CODE
        return _BROKEN_PIPE_EXIT_CODE if broken_pipe else 0
    except _TerminatedError:
        sigterm.terminated = True
        sigterm.cancel_pending()
        return _SIGTERM_EXIT_CODE
    except asyncio.CancelledError:
        if sigterm.terminated:
            return _SIGTERM_EXIT_CODE
        raise
    finally:
        sigterm.cancel_pending()
        if sigterm.terminated:
            _abort_cli_log_handlers()
        if sigterm_installed and not sigterm.terminated and prev_sigterm is not None:
            signal.signal(signal.SIGTERM, prev_sigterm)


def _safe_print(
    *values: object,
    file: TextIO | None = None,
    sigterm: _SigtermState | None = None,
) -> bool:
    """Print and flush a status line, handling BrokenPipeError and SIGTERM/SIGINT."""
    target = file if file is not None else sys.stdout
    try:
        _write_output(target, " ".join(str(v) for v in values) + "\n", sigterm=sigterm)
        return True
    except BrokenPipeError:
        return False


def _wait_writable(stream: Any, *, sigterm: _SigtermState | None = None) -> None:
    """Wait until *stream* is writable without modifying its descriptor flags."""
    if sigterm is not None and sigterm.terminated:
        raise _TerminatedError
    fd = _stream_fileno(stream)
    if fd is not None and sys.platform != "win32":
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(fd, selectors.EVENT_WRITE)
                while True:
                    if sigterm is not None and sigterm.terminated:
                        raise _TerminatedError
                    if selector.select(timeout=0.05):
                        return
        except (OSError, ValueError):
            pass
    time.sleep(0.01)


def _flush_with_retry(target: Any, *, sigterm: _SigtermState | None = None) -> None:
    """Flush *target*, retrying on nonblocking pipe backpressure."""
    fd = _stream_fileno(target)
    while True:
        if sigterm is not None and sigterm.terminated:
            raise _TerminatedError
        try:
            target.flush()
            return
        except OSError as exc:
            if not _is_pipe_backpressure(exc, fd):
                raise
            _wait_writable(target, sigterm=sigterm)


def _write_stream_direct(
    stream: TextIO,
    text: str,
    *,
    sigterm: _SigtermState | None = None,
) -> None:
    """Write and flush *text* to *stream* as UTF-8 bytes when possible.

    Handles short writes, ``None`` returns from nonblocking ``RawIOBase``
    streams (e.g. ``python -u`` with an inherited ``O_NONBLOCK`` pipe), and
    ``BlockingIOError`` without altering the descriptor's flags.
    """
    buf = getattr(stream, "buffer", None)
    if buf is not None:
        _flush_with_retry(stream, sigterm=sigterm)
        fd = _stream_fileno(buf)
        data = text.encode("utf-8", errors="replace")
        view = memoryview(data)
        offset = 0
        is_raw = isinstance(buf, io.RawIOBase)
        while offset < len(view):
            if sigterm is not None and sigterm.terminated:
                raise _TerminatedError
            try:
                written = buf.write(view[offset:])
            except OSError as exc:
                if not _is_pipe_backpressure(exc, fd):
                    raise
                written = getattr(exc, "characters_written", 0) or 0
                if written > 0:
                    offset += written
                if offset < len(view):
                    _wait_writable(buf, sigterm=sigterm)
                continue
            if written is None:
                if is_raw:
                    _wait_writable(buf, sigterm=sigterm)
                    continue
                break
            if written == 0:
                _wait_writable(buf, sigterm=sigterm)
                continue
            offset += written
        _flush_with_retry(buf, sigterm=sigterm)
        return
    fd = _stream_fileno(stream)
    offset = 0
    while offset < len(text):
        if sigterm is not None and sigterm.terminated:
            raise _TerminatedError
        try:
            written = stream.write(text[offset:])
        except OSError as exc:
            if not _is_pipe_backpressure(exc, fd):
                raise
            written = getattr(exc, "characters_written", 0) or 0
            if written > 0:
                offset += written
            if offset < len(text):
                _wait_writable(stream, sigterm=sigterm)
            continue
        if written is None:
            break
        if written == 0:
            _wait_writable(stream, sigterm=sigterm)
            continue
        offset += written
    _flush_with_retry(stream, sigterm=sigterm)


class _WinPipeWriter:
    """Offload redirected fd writes on Windows so Ctrl+C wakes the main thread.

    Writes directly with ``os.write(fd, ...)`` rather than ``BufferedWriter`` so
    a stalled daemon thread never holds the ``BufferedWriter`` lock, avoiding
    ``logging.shutdown()`` hangs and CPython ``_enter_buffered_busy`` aborts at exit.
    """

    def __init__(self) -> None:
        self._queue: queue.Queue[
            tuple[int, bytes, threading.Event, threading.Event, list[BaseException]] | None
        ] = queue.Queue()
        self._stalled = False
        self._thread = threading.Thread(
            target=self._run,
            name="quicksand-win-pipe-writer",
            daemon=True,
        )
        self._thread.start()

    def _run(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            fd, data, done, cancel, err = item
            try:
                view = memoryview(data)
                offset = 0
                while offset < len(view):
                    if cancel.is_set():
                        break
                    try:
                        written = os.write(fd, view[offset:])
                    except OSError as exc:
                        if not _is_pipe_backpressure(exc, fd):
                            raise
                        written = getattr(exc, "characters_written", 0) or 0
                        if written > 0:
                            offset += written
                        if offset < len(view) and cancel.wait(0.01):
                            break
                        continue
                    if written <= 0:
                        raise BrokenPipeError("Short write to output pipe")
                    offset += written
            except BaseException as exc:
                err.append(exc)
            finally:
                done.set()

    def write(self, stream: TextIO, text: str, *, sigterm: _SigtermState | None = None) -> None:
        if self._stalled:
            raise BrokenPipeError("Output pipe stalled after interrupt")
        if sigterm is not None and sigterm.terminated:
            raise _TerminatedError
        _flush_with_retry(stream, sigterm=sigterm)
        fd = stream.fileno()
        data = text.encode("utf-8", errors="replace")
        if not data:
            return
        done = threading.Event()
        cancel = threading.Event()
        err: list[BaseException] = []
        try:
            self._queue.put((fd, data, done, cancel, err))
            while not done.wait(0.05):
                if sigterm is not None and sigterm.terminated:
                    self._stalled = True
                    cancel.set()
                    raise _TerminatedError
        except KeyboardInterrupt:
            self._stalled = True
            cancel.set()
            raise
        if err:
            raise err[0]


_WIN_PIPE_WRITERS: weakref.WeakKeyDictionary[TextIO, _WinPipeWriter] = weakref.WeakKeyDictionary()
_WIN_PIPE_WRITERS_LOCK = threading.Lock()


def _should_use_win_pipe_writer(stream: TextIO) -> bool:
    """Return True for redirected OS-backed streams on Windows."""
    if sys.platform != "win32":
        return False
    try:
        stream.fileno()
        return not stream.isatty()
    except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
        return False


def _get_win_pipe_writer(stream: TextIO) -> _WinPipeWriter | None:
    with _WIN_PIPE_WRITERS_LOCK:
        try:
            writer = _WIN_PIPE_WRITERS.get(stream)
        except TypeError:
            return None
        if writer is None:
            writer = _WinPipeWriter()
            try:
                _WIN_PIPE_WRITERS[stream] = writer
            except TypeError:
                writer._queue.put(None)
                return None
            weakref.finalize(stream, writer._queue.put, None)
        return writer


def _detach_stalled_win_stream(stream: TextIO) -> None:
    """Redirect non-TTY Python stdio and logging handlers away from a stalled Windows pipe."""
    sink = io.StringIO()
    detached: set[int] = {id(stream)}
    for cand in (sys.stdout, sys.stderr, sys.__stdout__, sys.__stderr__):
        if cand is None:
            continue
        if cand is stream or _should_use_win_pipe_writer(cand):
            detached.add(id(cand))
    with _WIN_PIPE_WRITERS_LOCK:
        for tracked_stream, writer in list(_WIN_PIPE_WRITERS.items()):
            if id(tracked_stream) in detached:
                writer._stalled = True
    if sys.stdout is not None and id(sys.stdout) in detached:
        sys.stdout = sink
    if sys.stderr is not None and id(sys.stderr) in detached:
        sys.stderr = sink
    loggers: list[logging.Logger] = [logging.root]
    for obj in list(logging.Logger.manager.loggerDict.values()):
        if isinstance(obj, logging.Logger):
            loggers.append(obj)
    for logger in loggers:
        for handler in list(logger.handlers):
            if isinstance(handler, _NonBlockingStreamHandler):
                handler.abort()
            elif isinstance(handler, logging.StreamHandler) and id(handler.stream) in detached:
                handler.stream = sink


def _write_output(
    stream: TextIO,
    text: str,
    *,
    sigterm: _SigtermState | None = None,
) -> None:
    """Write *text* as UTF-8 bytes when possible to avoid locale/CRLF issues."""
    if sigterm is not None and sigterm.terminated:
        raise _TerminatedError
    is_main = threading.current_thread() is threading.main_thread()
    use_win_writer = is_main and _should_use_win_pipe_writer(stream)
    win_writer = _get_win_pipe_writer(stream) if use_win_writer else None
    restore_int = sigterm is not None and is_main
    prev_int = signal.getsignal(signal.SIGINT) if restore_int else None
    if restore_int:
        signal.signal(signal.SIGINT, signal.default_int_handler)
    if sigterm is not None:
        sigterm.in_blocking_io = True
    try:
        if sigterm is not None and sigterm.terminated:
            raise _TerminatedError
        if win_writer is not None:
            win_writer.write(stream, text, sigterm=sigterm)
            return
        _write_stream_direct(stream, text, sigterm=sigterm)
    except (BrokenPipeError, _TerminatedError, KeyboardInterrupt):
        if win_writer is not None and win_writer._stalled:
            _detach_stalled_win_stream(stream)
        else:
            _silence_broken_stream(stream)
        raise
    finally:
        if sigterm is not None:
            sigterm.in_blocking_io = False
        if restore_int and prev_int is not None:
            signal.signal(signal.SIGINT, prev_int)


def _emit_unstreamed_stderr(
    result_stderr: str,
    *,
    exit_code: int,
    saw_stderr: bool,
    streamed_digest: bytes,
    ended_with_newline: bool,
    sigterm: _SigtermState | None = None,
) -> None:
    """Write *result_stderr* if it was not already streamed to ``sys.stderr``."""
    if not result_stderr:
        return
    if saw_stderr:
        if exit_code >= 0:
            return
        result_digest = hashlib.sha256(result_stderr.encode("utf-8", errors="replace")).digest()
        if result_digest == streamed_digest:
            return
        if not ended_with_newline:
            _write_output(sys.stderr, "\n", sigterm=sigterm)
    _write_output(sys.stderr, result_stderr, sigterm=sigterm)
    if not result_stderr.endswith("\n"):
        _write_output(sys.stderr, "\n", sigterm=sigterm)


def _is_interactive_tty_pair() -> bool:
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def _read_prompt(prompt: str = "$ ", *, sigterm: _SigtermState | None = None) -> str:
    """Read a prompt line with SIGINT/SIGTERM interrupting input() under asyncio.run."""
    if sigterm is not None and sigterm.terminated:
        sigterm.cancel_pending()
        raise _TerminatedError
    use_tty_prompt = _is_interactive_tty_pair()
    if not use_tty_prompt and prompt:
        # Write prompt via _write_output so CPython's input(prompt) flush
        # cannot swallow _TerminatedError on a full redirected stdout pipe;
        # distinguish Ctrl+C on a stalled prompt write from Ctrl+C during input().
        try:
            _write_output(sys.stdout, prompt, sigterm=sigterm)
        except KeyboardInterrupt:
            raise _PromptOutputInterruptedError from None
    is_main = threading.current_thread() is threading.main_thread()
    prev_int = signal.getsignal(signal.SIGINT) if is_main else None
    if is_main:
        signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        if sigterm is not None:
            sigterm.in_prompt = True
            if sigterm.terminated:
                sigterm.cancel_pending()
                raise _TerminatedError
        return input(prompt) if use_tty_prompt else input()
    finally:
        if sigterm is not None:
            sigterm.in_prompt = False
        if is_main and prev_int is not None:
            signal.signal(signal.SIGINT, prev_int)


async def _run_command(
    sb,
    command: list[str],
    *,
    cwd: str | None = None,
    user: str | None = None,
    env: dict[str, str] | None = None,
    stdin: AsyncIterator[bytes] | bytes | None = _AUTO_STDIN,
    timeout: float = _CLI_DEFAULT_TIMEOUT,
    sigterm: _SigtermState | None = None,
) -> int:
    """Execute a single command in the sandbox and return its exit code."""
    supports_stdin = getattr(getattr(sb, "_agent_client", None), "supports_stdin", None)
    if stdin is _AUTO_STDIN:
        stdin = _piped_stdin(skip_devnull=True)
    if stdin is None and supports_stdin is True:
        # Use the stdin_streaming path with immediate EOF for one-shot commands so
        # exiting the command cleans up background descendants (matching `docker run`
        # and piped-stdin runs) instead of hanging until --timeout.
        stdin = b""

    saw_stderr = False
    ended_with_newline = True
    stderr_hash = hashlib.sha256()

    def _on_stdout(chunk: str) -> None:
        _write_output(sys.stdout, chunk, sigterm=sigterm)

    def _on_stderr(chunk: str) -> None:
        nonlocal saw_stderr, ended_with_newline
        if chunk:
            saw_stderr = True
            ended_with_newline = chunk.endswith("\n")
            stderr_hash.update(chunk.encode("utf-8", errors="replace"))
        _write_output(sys.stderr, chunk, sigterm=sigterm)

    try:
        result = await sb.execute(
            command,
            timeout=timeout,
            cwd=cwd,
            user=user,
            env=env,
            stdin=stdin,
            on_stdout=_on_stdout,
            on_stderr=_on_stderr,
            capture_output=False,
        )
        _emit_unstreamed_stderr(
            result.stderr,
            exit_code=result.exit_code,
            saw_stderr=saw_stderr,
            streamed_digest=stderr_hash.digest(),
            ended_with_newline=ended_with_newline,
            sigterm=sigterm,
        )
    except BrokenPipeError:
        return _BROKEN_PIPE_EXIT_CODE
    return result.exit_code if result.exit_code >= 0 else 1


async def _run_interactive_command(
    sb,
    command: str,
    *,
    cwd: str | None = None,
    user: str | None = None,
    env: dict[str, str] | None = None,
    timeout: float = _CLI_DEFAULT_TIMEOUT,
    sigterm: _SigtermState | None = None,
) -> bool:
    """Execute one command entered in the interactive shell.

    Returns False if the output pipe closed (BrokenPipeError).
    """
    saw_stderr = False
    ended_with_newline = True
    stderr_hash = hashlib.sha256()

    def _on_stdout(chunk: str) -> None:
        _write_output(sys.stdout, chunk, sigterm=sigterm)

    def _on_stderr(chunk: str) -> None:
        nonlocal saw_stderr, ended_with_newline
        if chunk:
            saw_stderr = True
            ended_with_newline = chunk.endswith("\n")
            stderr_hash.update(chunk.encode("utf-8", errors="replace"))
        _write_output(sys.stderr, chunk, sigterm=sigterm)

    try:
        result = await sb.execute(
            command,
            timeout=timeout,
            cwd=cwd,
            user=user,
            env=env,
            on_stdout=_on_stdout,
            on_stderr=_on_stderr,
            capture_output=False,
        )
        _emit_unstreamed_stderr(
            result.stderr,
            exit_code=result.exit_code,
            saw_stderr=saw_stderr,
            streamed_digest=stderr_hash.digest(),
            ended_with_newline=ended_with_newline,
            sigterm=sigterm,
        )
    except BrokenPipeError:
        return False
    return True


def _is_stream_writable(stream: TextIO | None) -> bool:
    """Return False if *stream* is a redirected pipe/socket that would block on write."""
    if stream is None:
        return True
    try:
        if stream.isatty():
            return True
    except (AttributeError, OSError, ValueError):
        return True
    try:
        fd = stream.fileno()
        mode = os.fstat(fd).st_mode
    except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
        return True
    if stat.S_ISREG(mode) or stat.S_ISCHR(mode):
        return True
    if sys.platform == "win32":
        # Windows lacks nonblocking pipe-writability poll; unwind on Ctrl+C rather
        # than risk blocking when echoing ^C to a redirected pipe.
        return False
    if not (stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode)) or not hasattr(select, "poll"):
        return True
    try:
        poller = select.poll()
        poller.register(fd, select.POLLOUT)
        events = poller.poll(0)
        if not events:
            return False
        revents = events[0][1]
        return bool(revents & (select.POLLOUT | select.POLLNVAL))
    except OSError:
        return False


async def _run_interactive_shell(
    sb,
    *,
    cwd: str | None = None,
    user: str | None = None,
    env: dict[str, str] | None = None,
    timeout: float = _CLI_DEFAULT_TIMEOUT,
    sigterm: _SigtermState | None = None,
) -> bool:
    """Run an interactive shell loop.

    Returns False if an output pipe closed (BrokenPipeError).
    """
    with contextlib.suppress(ImportError):
        import readline  # noqa: F401 - enables line editing in input()

    while True:
        try:
            command = _read_prompt("$ ", sigterm=sigterm)
        except EOFError:
            # Ctrl+D
            break
        except BrokenPipeError:
            _silence_broken_stream(sys.stdout)
            return False
        except _PromptOutputInterruptedError:
            raise
        except KeyboardInterrupt:
            if not _is_stream_writable(sys.stdout):
                _silence_broken_stream(sys.stdout)
                raise
            if not _safe_print("^C", sigterm=sigterm):
                return False
            continue

        if not command.strip():
            continue

        if command.strip() in ("exit", "quit"):
            break

        if not await _run_interactive_command(
            sb,
            command,
            cwd=cwd,
            user=user,
            env=env,
            timeout=timeout,
            sigterm=sigterm,
        ):
            return False
    return True
