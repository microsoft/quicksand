"""Sandbox class — public API and VM lifecycle orchestration."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self, Unpack

from .._types import (
    BootTiming,
    ExecuteResult,
    ImageConfig,
    PullPolicy,
    QuicksandGuestAgentMethod,
    ResolvedAccelerator,
    ResolvedImage,
    SandboxConfig,
    SandboxConfigParams,
    Timeouts,
    _SandboxConfigKwargs,
)
from ..qemu import OverlayManager, VMProcessManager
from ._checkpoints import _CheckpointMixin
from ._execution import _ExecutionMixin
from ._input import _InputMixin
from ._lifecycle import _LifecycleMixin, _shield_anyio_cancellation, _wait_task_done
from ._mounts import _MountMixin
from ._network import _NetworkMixin
from ._saves import _SaveMixin

if TYPE_CHECKING:
    from ..host.quicksand_guest_agent_client import QuicksandGuestAgentClient
    from ..host.virtio_serial_agent_client import VirtioSerialAgentClient
    from ..qemu.qmp import QMPClient

    AgentClient = QuicksandGuestAgentClient | VirtioSerialAgentClient

logger = logging.getLogger("quicksand.sandbox")


@dataclass
class _StopTaskState:
    started: bool = False
    auto_save: bool = False


_LEGACY_DESKTOP_PACKAGE_IMAGES = frozenset({"alpine-desktop", "ubuntu-desktop"})
_LEGACY_DESKTOP_WHEEL_PACKAGES = frozenset({"quicksand-alpine-desktop", "quicksand-ubuntu-desktop"})
_SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_LEGACY_DESKTOP_BOOT_HOOK_SHA256S: tuple[str, ...] = (
    # quicksand-alpine-desktop v0.10.x stock /etc/quicksand/boot
    "5b9813d842fba65765ca33660886c692050a2f8045dcb2de23741ae817d6aa27",
    # quicksand-ubuntu-desktop v0.10.x stock /etc/quicksand/boot
    "06587fac8becaf8d68d5de11f3a40388ec9d2a8d9c15259106062572c35caf8b",
)


def _is_legacy_desktop_base(image: ResolvedImage | None) -> bool:
    """Return True if *image* originates from a legacy desktop wheel package."""
    if image is None:
        return False
    if image.source == "package":
        if image.name in _LEGACY_DESKTOP_PACKAGE_IMAGES:
            return True
        from ..qemu.pypi import is_pypi_ref, parse_pypi_ref

        if is_pypi_ref(image.name):
            try:
                parsed_ref = parse_pypi_ref(image.name)
                return (
                    parsed_ref.index_url is None
                    and parsed_ref.package in _LEGACY_DESKTOP_WHEEL_PACKAGES
                )
            except ValueError:
                return False
    local_dir = getattr(image, "local_dir", None)
    if image.source == "local" and local_dir is not None:
        from ..qemu.image_resolver import load_local_image_manifest
        from ..qemu.pypi import is_pypi_ref, parse_pypi_ref

        try:
            manifest = load_local_image_manifest(local_dir)
        except Exception:
            return False
        if manifest.source and is_pypi_ref(manifest.source):
            try:
                parsed_ref = parse_pypi_ref(manifest.source)
                return (
                    parsed_ref.index_url is None
                    and parsed_ref.package in _LEGACY_DESKTOP_WHEEL_PACKAGES
                )
            except ValueError:
                return False
    return False


def _is_missing_shell_error(stderr: str) -> bool:
    """Return True when guest-agent stderr indicates `/bin/sh` does not exist."""
    lower = stderr.lower()
    return "no such file or directory" in lower or "enoent" in lower or "not found" in lower


# Re-exported for backwards compatibility — defined in _types.py
__all__ = ["ExecuteResult", "Sandbox", "SandboxConfig"]


async def _run_thread_step(
    fn: Callable[[], Any],
    *,
    on_cancel: Callable[[], None] | None = None,
) -> Any:
    """Run *fn* on the default executor, joining the worker thread even under cancellation."""
    fut = asyncio.get_running_loop().run_in_executor(None, fn)
    try:
        return await asyncio.shield(fut)
    except BaseException:
        if on_cancel is not None:
            on_cancel()
        while not fut.done():
            with contextlib.suppress(BaseException):
                await asyncio.shield(fut)
        with contextlib.suppress(BaseException):
            fut.exception()
        raise


class Sandbox(
    _ExecutionMixin,
    _CheckpointMixin,
    _SaveMixin,
    _InputMixin,
    _LifecycleMixin,
    _MountMixin,
    _NetworkMixin,
):
    """Manages a single VM sandbox.

    ``image`` accepts an OCI reference (``"python:3.12-slim"``, ``"ubuntu"``,
    ``"ghcr.io/org/app:v1"``, ``"docker://..."``, ``"oci://..."``), a PyPI image
    package (``"pypi://quicksand-alpine"``), a locally built image name, or
    an explicit path to an image or save directory.

    By default, a bare name prefers a build in ``$QUICKSAND_HOME/images/``
    before OCI. Names never select saves or search the working directory.
    ``QUICKSAND_HOME`` defaults to ``~/.quicksand``.

    ``pull=PullPolicy.Missing`` pulls only when a local copy is unavailable.
    ``PullPolicy.Always`` skips named builds and checks the remote source;
    ``PullPolicy.Never`` requires a local copy. Explicit paths are always local.

    Start modes:

    - Ephemeral (default): ``Sandbox(image="python:3.12-slim")``
    - Auto-save on stop: ``Sandbox(image="python:3.12-slim", save="my-env")``
    - Resume from save: ``Sandbox.load("my-save")`` (add ``save="next"`` to fork)

    Manual save (VM keeps running)::

        from quicksand_core import Sandbox

        async with Sandbox(image="python:3.12-slim") as sb:
            await sb.execute("echo hello > /tmp/message")
            await sb.save("my-save")

        async with Sandbox.load("my-save") as sb:
            result = await sb.execute("cat /tmp/message")
    """

    def __init__(
        self,
        *,
        image: str,
        pull: PullPolicy = PullPolicy.Missing,
        progress_callback: Callable[[str, int, int], None] | None = None,
        save: str | None = None,
        workspace: str | Path | None = None,
        **kwargs: Unpack[_SandboxConfigKwargs],
    ):
        self.config = SandboxConfig.model_validate({"image": image, "pull": pull, **kwargs})
        self._progress_callback = progress_callback
        self._save_name = save
        self._save_source: str | Path | None = None
        self._workspace = Path(workspace) if workspace else None
        self._is_running = False

        # Resolution outputs (set during start)
        self._image: ResolvedImage | None = None
        self._base_disk_stats: dict[Path, tuple[int, int, int, int]] = {}
        self._accel: ResolvedAccelerator | None = None

        # Runtime state
        self._overlay_path: Path | None = None
        self._temp_dir: Path | None = None
        self._process_manager = VMProcessManager()
        self._smb_server: Any = None
        self._netstack: Any = None
        self._launch_cancelled = threading.Event()
        self._mount_lock = asyncio.Lock()
        self._boot_mounts: list = []
        self._dynamic_mounts: list = []
        self._mount_cleanup_errors: list[tuple[str, Exception]] = []
        self._agent_client: AgentClient | None = None
        self._agent_port: int | None = None
        self._agent_token: str | None = None
        self._agent_socket_path: Path | None = None
        self._agent_socket_port: int | None = None
        self._qmp_client: QMPClient | None = None
        self._qmp_port: int | None = None
        self._qmp_checkpoints: list[str] = []
        self._vnc_port: int | None = None
        self._overlay_manager: OverlayManager | None = None
        self._runtime_info = None
        self._boot_timing: BootTiming | None = None
        self._starting: bool = False
        self._boot_task: asyncio.Task[None] | None = None
        self._boot_stop_requested: threading.Event | None = None
        self._teardown_lock = threading.RLock()
        self._stopping: bool = False
        self._stop_task: asyncio.Task[None] | None = None
        self._stop_task_waiters: dict[asyncio.Task[None], int] = {}
        self._stop_task_states: dict[asyncio.Task[None], _StopTaskState] = {}
        self._inline_cleanup_done: asyncio.Event | None = None
        self._inline_cleanup_loop: asyncio.AbstractEventLoop | None = None
        self._inline_cleanup_thread_done: threading.Event | None = None

    @classmethod
    def load(
        cls,
        source: str | Path,
        *,
        workspace: str | Path | None = None,
        progress_callback: Callable[[str, int, int], None] | None = None,
        save: str | None = None,
        **kwargs: Unpack[SandboxConfigParams],
    ) -> Self:
        """Create a Sandbox configured to resume from a saved state.

        Restore uses the recorded backing disk without pulling. Pass runtime
        settings such as ``mounts`` and ``network`` for the new sandbox.

        Args:
            source: Save name under ``$QUICKSAND_HOME/sandboxes/`` (or
                ``workspace``), or an explicit directory path such as
                ``"./my-env"``. A ``Path`` is always a filesystem path.
            workspace: Optional parent directory containing named saves (and
                named auto-saves). Explicit paths ignore this setting.
            progress_callback: Optional progress callback during boot.
            save: Optional name or explicit path to save to on stop.
            **kwargs: Optional :class:`SandboxConfig` settings (``memory``,
                ``cpus``, ``mounts``, ``network``, ``port_forwards``, etc.).
        """
        sb = cls(
            image=os.fspath(source),
            progress_callback=progress_callback,
            save=save,
            workspace=workspace,
            **kwargs,
        )
        sb._save_source = source
        return sb

    def _finish_boot_task(self, task: asyncio.Task[None]) -> bool:
        """Clear boot ownership only if *task* is still the active boot."""
        if self._boot_task is task:
            self._boot_task = None
            self._boot_stop_requested = None
            self._starting = False
            return True
        return False

    @property
    def is_running(self) -> bool:
        return self._is_running and self._process_manager.is_running

    def _has_active_resources(self) -> bool:
        """Return True if any VM/host resources from a run remain allocated."""
        return bool(
            self._is_running
            or self._process_manager.is_running
            or self._netstack is not None
            or self._smb_server is not None
            or self._agent_client is not None
            or self._qmp_client is not None
            or self._temp_dir is not None
            or self._dynamic_mounts
        )

    async def _run_teardown_body(self, *, auto_save: bool) -> None:
        """Run optional auto-save followed by mandatory ``_cleanup()``."""
        first_cancel: asyncio.CancelledError | None = None
        try:
            if auto_save and self._save_name is not None and self.is_running:
                from ._saves import _AUTO_SAVE_NETWORK_LOCK_TIMEOUT

                token = _AUTO_SAVE_NETWORK_LOCK_TIMEOUT.set(2.0)
                try:
                    await self.save(
                        self._save_name,
                        workspace=self._workspace,
                    )
                except asyncio.CancelledError as exc:
                    first_cancel = exc
                except Exception as e:
                    logger.warning(
                        "Auto-save for '%s' failed: %s",
                        self._save_name,
                        e,
                    )
                finally:
                    _AUTO_SAVE_NETWORK_LOCK_TIMEOUT.reset(token)
        finally:
            try:
                if first_cancel is not None:
                    with _shield_anyio_cancellation():
                        await self._cleanup()
                else:
                    await self._cleanup()
            except asyncio.CancelledError as exc:
                if first_cancel is None:
                    first_cancel = exc
            finally:
                if first_cancel is not None:
                    raise first_cancel

    def _start_stop_task(self, *, auto_save: bool) -> asyncio.Task[None]:
        """Ensure a single shielded teardown task owns cleanup until completion."""
        with self._teardown_lock:
            if self._stop_task is not None and not self._stop_task.done():
                return self._stop_task
            self._stopping = True
            state = _StopTaskState(auto_save=auto_save)

            async def _run() -> None:
                state.started = True
                try:
                    await self._run_teardown_body(auto_save=auto_save)
                finally:
                    with self._teardown_lock:
                        self._stopping = False
                        if self._stop_task is asyncio.current_task():
                            self._stop_task = None

            try:
                task = asyncio.create_task(_run())
            except BaseException:
                self._stopping = False
                raise

            def _on_stop_task_done(done_task: asyncio.Task[None]) -> None:
                with self._teardown_lock:
                    if self._stop_task is done_task:
                        self._stop_task = None
                        has_pending_takeover = (
                            not state.started
                            and self._stop_task_waiters.get(done_task, 0) > 0
                            and self._has_active_resources()
                        )
                        if self._inline_cleanup_done is None and not has_pending_takeover:
                            self._stopping = False
                    if self._stop_task_waiters.get(done_task, 0) <= 0:
                        self._stop_task_states.pop(done_task, None)

            self._stop_task_states[task] = state
            if not task.done():
                self._stop_task = task
            task.add_done_callback(_on_stop_task_done)
            return task

    async def _run_inline_cleanup(
        self,
        *,
        auto_save: bool = False,
        initial_cancel: asyncio.CancelledError | None = None,
    ) -> asyncio.CancelledError | None:
        """Complete mandatory teardown inline when no other teardown owns it.

        Returns the first ``CancelledError`` delivered to this caller while
        completing or joining cleanup, or ``None`` if the caller was not cancelled.
        """
        caller_cancel: asyncio.CancelledError | None = initial_cancel
        current_loop = asyncio.get_running_loop()
        while True:
            evt: asyncio.Event | None = None
            evt_loop: asyncio.AbstractEventLoop | None = None
            thread_evt: threading.Event | None = None
            active: asyncio.Task[None] | None = None
            with self._teardown_lock:
                if self._inline_cleanup_done is not None:
                    evt = self._inline_cleanup_done
                    evt_loop = self._inline_cleanup_loop
                    thread_evt = self._inline_cleanup_thread_done
                elif self._stop_task is not None and not self._stop_task.done():
                    active = self._stop_task
                    self._stop_task_waiters[active] = self._stop_task_waiters.get(active, 0) + 1
                elif not self._has_active_resources():
                    if (
                        self._stop_task is None
                        and self._inline_cleanup_done is None
                        and not self._stop_task_waiters
                    ):
                        self._stopping = False
                    return caller_cancel
                else:
                    evt = asyncio.Event()
                    thread_evt = threading.Event()
                    self._inline_cleanup_done = evt
                    self._inline_cleanup_loop = current_loop
                    self._inline_cleanup_thread_done = thread_evt
                    self._stopping = True
                    if self._stop_task is not None and self._stop_task.done():
                        self._stop_task = None
                    break

            if evt is not None:
                while not evt.is_set():
                    try:
                        if (
                            evt_loop is not None
                            and evt_loop is not current_loop
                            and thread_evt is not None
                        ):
                            if caller_cancel is not None:
                                with _shield_anyio_cancellation():
                                    await asyncio.to_thread(thread_evt.wait)
                            else:
                                await asyncio.to_thread(thread_evt.wait)
                        elif caller_cancel is not None:
                            with _shield_anyio_cancellation():
                                await evt.wait()
                        else:
                            await evt.wait()
                    except asyncio.CancelledError as exc:
                        if caller_cancel is None:
                            caller_cancel = exc
                return caller_cancel

            assert active is not None
            try:
                while not active.done():
                    try:
                        if caller_cancel is not None:
                            with _shield_anyio_cancellation():
                                await _wait_task_done(active)
                        else:
                            await _wait_task_done(active)
                    except asyncio.CancelledError as exc:
                        if caller_cancel is None:
                            caller_cancel = exc
                with contextlib.suppress(BaseException):
                    active.exception()
                with self._teardown_lock:
                    if self._stop_task is active:
                        self._stop_task = None
            finally:
                with self._teardown_lock:
                    rem = self._stop_task_waiters.get(active, 1) - 1
                    if rem <= 0:
                        self._stop_task_waiters.pop(active, None)
                        if active.done():
                            self._stop_task_states.pop(active, None)
                    else:
                        self._stop_task_waiters[active] = rem

        assert evt is not None and thread_evt is not None
        try:
            await self._run_teardown_body(auto_save=auto_save and caller_cancel is None)
        except asyncio.CancelledError as exc:
            if caller_cancel is None:
                caller_cancel = exc
        finally:
            with self._teardown_lock:
                if self._inline_cleanup_done is evt:
                    self._inline_cleanup_done = None
                    self._inline_cleanup_loop = None
                    self._inline_cleanup_thread_done = None
                if self._stop_task is None:
                    self._stopping = False
            thread_evt.set()
            evt.set()
        return caller_cancel

    async def _await_stop_task(
        self,
        task: asyncio.Task[None],
        *,
        always_join: bool = False,
    ) -> None:
        """Await *task*, keeping the last remaining waiter joined on cancellation."""
        with self._teardown_lock:
            self._stop_task_waiters[task] = self._stop_task_waiters.get(task, 0) + 1
        caller_cancel: asyncio.CancelledError | None = None
        try:
            while not task.done():
                try:
                    if caller_cancel is not None:
                        with _shield_anyio_cancellation():
                            await _wait_task_done(task)
                    else:
                        await _wait_task_done(task)
                except asyncio.CancelledError as exc:
                    if caller_cancel is None:
                        caller_cancel = exc
                    with self._teardown_lock:
                        has_other_waiters = self._stop_task_waiters.get(task, 0) > 1
                    if not always_join and not task.done() and has_other_waiters:
                        raise
            with self._teardown_lock:
                if self._stop_task is task:
                    self._stop_task = None
                state = self._stop_task_states.get(task)
            if state is not None and not state.started:
                # _stop_task was cancelled before its first step entered _run(),
                # so neither finally block inside _run() executed. Join any active
                # replacement teardown or finish mandatory teardown inline.
                inline_cancel = await self._run_inline_cleanup(
                    auto_save=state.auto_save,
                    initial_cancel=caller_cancel,
                )
                if inline_cancel is not None and caller_cancel is None:
                    caller_cancel = inline_cancel
            if caller_cancel is not None:
                with contextlib.suppress(BaseException):
                    task.exception()
                raise caller_cancel
            if task.cancelled():
                return
            task.result()
        finally:
            with self._teardown_lock:
                remaining = self._stop_task_waiters.get(task, 1) - 1
                if remaining <= 0:
                    self._stop_task_waiters.pop(task, None)
                    if task.done():
                        self._stop_task_states.pop(task, None)
                    if (
                        self._stop_task is None
                        and self._inline_cleanup_done is None
                        and not self._stop_task_waiters
                    ):
                        self._stopping = False
                else:
                    self._stop_task_waiters[task] = remaining

    @property
    def image_config(self) -> ImageConfig | None:
        """Recorded OCI image config (``env``, ``workdir``, ``user``, ``entrypoint``, ``cmd``)."""
        return self._image.config if self._image is not None else None

    @property
    def accelerator(self):
        """The hardware accelerator in use. None before start()."""
        return self._accel.accel if self._accel else None

    @property
    def boot_timeout(self) -> float:
        """Effective boot timeout. May differ from config if TCG is used."""
        return self._accel.boot_timeout if self._accel else self.config.boot_timeout

    @property
    def qemu_command(self) -> list[str] | None:
        """The QEMU command line used to launch this sandbox. None before start()."""
        return self._process_manager.command

    @property
    def boot_timing(self) -> BootTiming | None:
        """Phase-level boot timing. None before start() completes."""
        return self._boot_timing

    async def start(self) -> None:
        """Start the sandbox VM."""
        if (
            self.is_running
            or self._starting
            or self._stopping
            or self._stop_task is not None
            or self._inline_cleanup_done is not None
        ):
            raise RuntimeError("Sandbox is already running, starting, or stopping")

        self._starting = True
        self._launch_cancelled.clear()
        stop_requested = threading.Event()
        self._boot_stop_requested = stop_requested
        boot_task = asyncio.create_task(self._start_impl())
        self._boot_task = boot_task

        try:
            caught_cancel: asyncio.CancelledError | None = None
            try:
                await asyncio.wait({boot_task})
            except asyncio.CancelledError as exc:
                caught_cancel = exc

            if caught_cancel is None and not boot_task.cancelled() and not stop_requested.is_set():
                boot_task.result()
                return

            # Either the start() caller was cancelled, or boot_task was cancelled
            # (e.g. by stop() before _start_impl() entered its first step).
            # Finish boot ownership and join/run mandatory teardown before raising
            # so no host listeners or sidecars leak.
            stop_task: asyncio.Task[None] | None = None
            if self._boot_task is not boot_task:
                if boot_task.done() and not boot_task.cancelled():
                    boot_task.exception()
                if self._boot_task is None:
                    stop_task = self._stop_task
            else:
                self._launch_cancelled.set()
                if not boot_task.done():
                    boot_task.cancel()
                while not boot_task.done():
                    try:
                        if caught_cancel is not None:
                            with _shield_anyio_cancellation():
                                await _wait_task_done(boot_task)
                        else:
                            await _wait_task_done(boot_task)
                    except asyncio.CancelledError as exc:
                        if caught_cancel is None:
                            caught_cancel = exc
                boot_succeeded = not boot_task.cancelled() and boot_task.exception() is None
                released = self._finish_boot_task(boot_task)
                if self._inline_cleanup_done is None:
                    if released and (
                        boot_succeeded
                        or self._stop_task is not None
                        or self._has_active_resources()
                    ):
                        stop_task = self._start_stop_task(auto_save=False)
                    elif not released and self._boot_task is None:
                        stop_task = self._stop_task

            if stop_task is not None:
                try:
                    if caught_cancel is not None:
                        with _shield_anyio_cancellation():
                            await self._await_stop_task(stop_task, always_join=True)
                    else:
                        await self._await_stop_task(stop_task, always_join=True)
                except asyncio.CancelledError as exc:
                    if caught_cancel is None:
                        caught_cancel = exc
                except Exception:
                    logger.debug(
                        "Ignoring stop cleanup error while aborting start()", exc_info=True
                    )
            elif self._boot_task is None and self._inline_cleanup_done is not None:
                try:
                    inline_cancel = await self._run_inline_cleanup(initial_cancel=caught_cancel)
                    if inline_cancel is not None and caught_cancel is None:
                        caught_cancel = inline_cancel
                except asyncio.CancelledError as exc:
                    if caught_cancel is None:
                        caught_cancel = exc
                except Exception:
                    logger.debug(
                        "Ignoring inline cleanup error while aborting start()", exc_info=True
                    )

            if caught_cancel is not None:
                raise caught_cancel
            if stop_requested.is_set():
                raise RuntimeError("Sandbox was stopped during start()") from None
            boot_task.result()
        finally:
            if boot_task.done():
                self._finish_boot_task(boot_task)

    async def _start_impl(self) -> None:
        """Sandbox-owned boot task body so ``stop()`` cancels only boot, never the caller."""
        timing = BootTiming()
        stop_requested = self._boot_stop_requested

        try:
            # Clean up stale host resources left behind if a previous QEMU
            # process crashed before stop() was called (e.g. sidecar, SMB
            # server, working directory, or bound ingress ports).
            if self._has_active_resources():
                await asyncio.shield(self._start_stop_task(auto_save=False))
            if stop_requested is not None and stop_requested.is_set():
                raise RuntimeError("Sandbox was stopped during start()")
            self._launch_cancelled.clear()

            t = time.perf_counter()
            await _run_thread_step(self._resolve_image, on_cancel=self._launch_cancelled.set)
            timing.resolve_image_s = round(time.perf_counter() - t, 4)

            t = time.perf_counter()
            self._detect_accelerator()
            timing.detect_accelerator_s = round(time.perf_counter() - t, 4)

            t = time.perf_counter()
            await _run_thread_step(self._load_runtime)
            timing.load_runtime_s = round(time.perf_counter() - t, 4)

            t = time.perf_counter()
            await _run_thread_step(self._setup_disk)
            timing.setup_disk_s = round(time.perf_counter() - t, 4)

            t = time.perf_counter()
            launch_fut = asyncio.get_running_loop().run_in_executor(None, self._launch_process)
            try:
                await asyncio.shield(launch_fut)
            except BaseException:
                self._launch_cancelled.set()
                netstack = self._netstack
                if netstack is not None:
                    from ..host.netstack import HostNetStack

                    if isinstance(netstack, HostNetStack):
                        with contextlib.suppress(BaseException):
                            await netstack.astop()
                    else:
                        stop_fut = asyncio.get_running_loop().run_in_executor(None, netstack.stop)
                        while not stop_fut.done():
                            with contextlib.suppress(BaseException):
                                await asyncio.shield(stop_fut)
                        with contextlib.suppress(BaseException):
                            stop_fut.exception()
                while not launch_fut.done():
                    with contextlib.suppress(BaseException):
                        await asyncio.shield(launch_fut)
                with contextlib.suppress(BaseException):
                    launch_fut.exception()
                raise
            timing.launch_process_s = round(time.perf_counter() - t, 4)

            t = time.perf_counter()
            await self._connect_to_guest_agent()
            timing.connect_agent_s = round(time.perf_counter() - t, 4)

            # Parse console log to break down connect_agent into sub-phases.
            timing.console_log = self._get_console_output(max_bytes=16000)
            self._parse_boot_sub_phases(timing)

            t = time.perf_counter()
            await self._connect_to_qmp()
            timing.connect_qmp_s = round(time.perf_counter() - t, 4)

            # Re-verify backing disks AFTER QEMU is booted and has opened drive0
            # so a Windows no-symlink rebuild between reaper spawn and disk-open
            # cannot attach a verified save to different bytes.
            self._verify_live_base_after_boot()

            self._is_running = True

            t = time.perf_counter()
            await self._post_boot_setup()
            if self.config.enable_display and self._image is not None:
                is_legacy_pkg_desktop = (
                    not self._image.is_save
                    and self._image.source == "package"
                    and _is_legacy_desktop_base(self._image)
                )
                await self._wait_for_shipped_desktop(
                    check_boot_hook=not is_legacy_pkg_desktop,
                    allow_legacy_save_hook=_is_legacy_desktop_base(self._image),
                )
            timing.post_boot_s = round(time.perf_counter() - t, 4)

            self._boot_timing = timing
        except BaseException:
            if self._inline_cleanup_done is not None:
                with contextlib.suppress(BaseException):
                    await self._run_inline_cleanup()
            else:
                cleanup_task = self._start_stop_task(auto_save=False)
                with contextlib.suppress(BaseException):
                    await self._await_stop_task(cleanup_task, always_join=True)
            raise

    async def _wait_for_shipped_desktop(
        self,
        timeout: float | None = None,
        *,
        check_boot_hook: bool = False,
        allow_legacy_save_hook: bool | None = None,
    ) -> None:
        """Wait until the guest Xfce desktop session on :0 is ready."""
        budget = float(self.boot_timeout) if timeout is None else float(timeout)
        allow_legacy = (
            _is_legacy_desktop_base(self._image)
            if allow_legacy_save_hook is None
            else allow_legacy_save_hook
        )
        if check_boot_hook:
            # Shipped OCI desktop images write `sha256sum /etc/quicksand/boot`
            # into /etc/quicksand/desktop-readiness, binding readiness opt-in to
            # the exact unmodified boot hook. Restored saves from legacy desktop
            # wheels (which predate that file) match only the exact SHA-256 of
            # the shipped legacy desktop boot hooks. Exit codes:
            #   0 = verified match, 1 = not opted in / modified hook, 2 = checksum tool error.
            probe_script = (
                "if [ -f /etc/quicksand/desktop-readiness ]; then "
                "[ -f /etc/quicksand/boot ] && [ -x /etc/quicksand/boot ] || exit 1; "
                "read -r expected path < /etc/quicksand/desktop-readiness || exit 1; "
                '[ "$path" = "/etc/quicksand/boot" ] || exit 1; '
                'actual=$(sha256sum /etc/quicksand/boot 2>&1) || { echo "$actual" >&2; exit 2; }; '
                'actual="${actual%% *}"; '
                '[ -n "$expected" ] && [ "$actual" = "$expected" ]; exit $?; fi; '
            )
            if allow_legacy:
                legacy_pattern = "|".join(_LEGACY_DESKTOP_BOOT_HOOK_SHA256S)
                probe_script += (
                    "[ -f /etc/quicksand/boot ] && [ -x /etc/quicksand/boot ] || exit 1; "
                    "actual=$(sha256sum /etc/quicksand/boot 2>&1) "
                    '|| { echo "$actual" >&2; exit 2; }; '
                    'actual="${actual%% *}"; '
                    f'case "$actual" in {legacy_pattern}) exit 0;; esac; exit 1'
                )
            else:
                probe_script += "exit 1"
            probe = await self.execute(
                ["/bin/sh", "-c", probe_script],
                timeout=min(30.0, max(10.0, budget)),
                cwd="/",
                env={"PATH": _SYSTEM_PATH},
            )
            if probe.exit_code == 1:
                logger.debug(
                    "Skipped desktop readiness wait "
                    "(image does not declare /etc/quicksand/desktop-readiness)"
                )
                return
            if probe.exit_code == -1 and _is_missing_shell_error(probe.stderr):
                logger.debug("Skipped desktop readiness wait (/bin/sh not present in image)")
                return
            if probe.exit_code != 0:
                detail = f": {probe.stderr.strip()}" if probe.stderr.strip() else ""
                raise RuntimeError(
                    f"Failed to probe desktop boot hook (exit_code={probe.exit_code}){detail}"
                )

        budget_secs = max(1, int(budget))
        ticks = max(1, int(budget * 10))
        # Use a wall-clock deadline when `date +%s` is available (avoiding
        # fork-overhead drift on slow TCG boots) with a tick cap as fallback,
        # and give the guest-agent RPC generous headroom above the shell budget.
        result = await self.execute(
            "now=$(date +%s 2>/dev/null || echo ''); "
            f"if [ -n \"$now\" ]; then deadline=$((now + {budget_secs})); else deadline=''; fi; "
            "i=0; while [ ! -f /run/quicksand/desktop-ready ] "
            "|| [ ! -S /tmp/.X11-unix/X0 ] "
            "|| [ ! -s /home/quicksand/.Xauthority ]; do "
            'if [ -n "$deadline" ]; then '
            '[ "$(date +%s 2>/dev/null || echo 0)" -ge "$deadline" ] && exit 1; '
            f"elif [ $i -ge {ticks} ]; then exit 1; fi; "
            "sleep 0.1; i=$((i + 1)); done",
            timeout=max(15.0, budget + max(30.0, budget * 0.25)),
            cwd="/",
            env={"PATH": _SYSTEM_PATH},
        )
        if result.exit_code != 0:
            detail = f" (stderr: {result.stderr.strip()})" if result.stderr.strip() else ""
            raise TimeoutError(
                f"Guest X11 desktop (:0) did not become ready within {budget:.1f}s{detail} "
                "(check /var/log/quicksand-boot.log and ensure enable_display=True)"
            )

    async def stop(self) -> None:
        """Stop the sandbox VM.

        If ``save`` was provided at construction, save to the explicit path
        or place the named save in ``workspace`` (default
        ``$QUICKSAND_HOME/sandboxes/``) before stopping.

        If ``start()`` is in progress (including crash-recovery cleanup),
        ``stop()`` cancels the sandbox-owned boot task and waits for teardown
        to finish. It remains idempotent without cancelling or waiting on
        the caller task of ``start()``.
        """
        if self._starting:
            boot_task = self._boot_task
            if boot_task is None or boot_task is asyncio.current_task():
                raise RuntimeError("Cannot call stop() synchronously from within start()")
            if self._boot_stop_requested is not None:
                self._boot_stop_requested.set()
            self._launch_cancelled.set()
            boot_loop = boot_task.get_loop()
            if boot_loop is asyncio.get_running_loop():
                boot_task.cancel()
            else:
                with contextlib.suppress(RuntimeError):
                    boot_loop.call_soon_threadsafe(boot_task.cancel)
            await _wait_task_done(boot_task)
            with contextlib.suppress(Exception, asyncio.CancelledError):
                boot_task.result()
            self._finish_boot_task(boot_task)
            if self._boot_task is not None:
                return
            with self._teardown_lock:
                if self._stop_task is not None and not self._stop_task.done():
                    task: asyncio.Task[None] | None = self._stop_task
                elif self._inline_cleanup_done is not None:
                    task = None
                elif not self._has_active_resources():
                    return
                else:
                    task = self._start_stop_task(auto_save=False)
            if task is None:
                inline_cancel = await self._run_inline_cleanup()
                if inline_cancel is not None:
                    raise inline_cancel
                return
            await self._await_stop_task(task)
            return
        with self._teardown_lock:
            if self._stop_task is not None and not self._stop_task.done():
                task = self._stop_task
            elif self._inline_cleanup_done is not None:
                task = None
            elif not self._has_active_resources():
                return
            else:
                task = self._start_stop_task(auto_save=True)
        if task is None:
            inline_cancel = await self._run_inline_cleanup()
            if inline_cancel is not None:
                raise inline_cancel
            return
        await self._await_stop_task(task)

    async def _send_request(
        self,
        method: QuicksandGuestAgentMethod,
        params: dict,
        timeout: float = Timeouts.GUEST_AGENT_REQUEST,
    ) -> dict:
        if self._agent_client is None:
            raise RuntimeError("Not connected to guest agent")
        return await self._agent_client.send_request(method, params, timeout)

    async def __aenter__(self) -> Sandbox:
        await self.start()
        return self

    async def __aexit__(self, _exc_type, _exc_val, _exc_tb) -> None:
        await self.stop()

    # ------------------------------------------------------------------
    # Boot timing helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_boot_sub_phases(timing: BootTiming) -> None:
        """Parse console log to estimate kernel, init, and agent sub-phases.

        Uses kernel timestamps ``[  X.XXXXXX]`` when available, and known
        marker strings to split connect_agent_s into sub-phases.
        """
        import re

        console = timing.console_log or ""
        if not console:
            return

        # Extract kernel timestamps [  0.000000] if present (not suppressed by quiet)
        kernel_ts = [float(m) for m in re.findall(r"\[\s*(\d+\.\d+)\]", console)]

        # Detect key console markers
        lines = console.splitlines()
        init_markers = (
            "is starting up",
            "Welcome to",
            "systemd",
            "OpenRC",
            "quicksand-init starting",
        )
        has_init = any(marker in line for line in lines for marker in init_markers)
        has_agent_start = any(
            marker in line
            for line in lines
            for marker in ("quicksand-guest-agent", "starting guest agent")
        )

        if kernel_ts and has_init:
            # Kernel timestamps give us wall-clock relative to kernel start.
            # kernel_boot = time from kernel start to init (first init marker).
            # We approximate: the last kernel timestamp before the init marker
            # is when the kernel finished.
            max_kernel_ts = max(kernel_ts)

            # Estimate: kernel handed off to init at max_kernel_ts
            timing.kernel_boot_s = round(max_kernel_ts, 4)
            remaining = timing.connect_agent_s - max_kernel_ts

            if has_agent_start and remaining > 0:
                # Split remaining between init and agent roughly.
                # Agent startup is typically fast; init (DHCP etc.) is slow.
                timing.init_system_s = round(remaining * 0.85, 4)
                timing.agent_startup_s = round(remaining * 0.15, 4)
            else:
                timing.init_system_s = round(max(remaining, 0), 4)

        elif has_init:
            # No kernel timestamps (quiet mode). Use marker positions to
            # estimate ratios from line count.
            init_line = 0
            agent_line = len(lines)
            for i, line in enumerate(lines):
                if any(m in line for m in init_markers):
                    init_line = i
                    break
            for i, line in enumerate(lines):
                if "starting guest agent" in line or (
                    "quicksand-guest-agent" in line and "starting" in line.lower()
                ):
                    agent_line = i
                    break

            total_lines = max(len(lines), 1)
            init_frac = init_line / total_lines
            agent_frac = agent_line / total_lines

            timing.kernel_boot_s = round(timing.connect_agent_s * init_frac, 4)
            timing.init_system_s = round(timing.connect_agent_s * (agent_frac - init_frac), 4)
            timing.agent_startup_s = round(timing.connect_agent_s * (1 - agent_frac), 4)
