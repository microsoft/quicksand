"""Sandbox class — public API and VM lifecycle orchestration."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, Unpack

from .._types import (
    BootTiming,
    ExecuteResult,
    ImageConfig,
    QuicksandGuestAgentMethod,
    ResolvedAccelerator,
    ResolvedImage,
    SandboxConfig,
    SandboxConfigParams,
    Timeouts,
)
from ..qemu import OverlayManager, VMProcessManager
from ._checkpoints import _CheckpointMixin
from ._execution import _ExecutionMixin
from ._input import _InputMixin
from ._lifecycle import _LifecycleMixin
from ._mounts import _MountMixin
from ._network import _NetworkMixin
from ._saves import _SaveMixin

if TYPE_CHECKING:
    from ..host.quicksand_guest_agent_client import QuicksandGuestAgentClient
    from ..host.virtio_serial_agent_client import VirtioSerialAgentClient
    from ..qemu.qmp import QMPClient

    AgentClient = QuicksandGuestAgentClient | VirtioSerialAgentClient

logger = logging.getLogger("quicksand.sandbox")

# Re-exported for backwards compatibility — defined in _types.py
__all__ = ["ExecuteResult", "Sandbox", "SandboxConfig"]


async def _run_thread_step(fn: Callable[[], Any]) -> Any:
    """Run *fn* in a worker thread, joining it on cancellation before returning."""
    fut = asyncio.ensure_future(asyncio.to_thread(fn))
    try:
        return await asyncio.shield(fut)
    except BaseException:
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
    """
    Manages a single VM sandbox.

    ``image`` accepts an OCI reference (``"python:3.12-slim"``,
    ``"ghcr.io/org/app:v1"``, ``"docker://..."``, ``"oci://..."``), a PyPI
    image package (``"pypi://quicksand-alpine"``), an installed or local built
    image name (``"alpine"``, ``"ubuntu"``), or a save name/path.

    Start modes:

    - Ephemeral (default): temporary overlay, discarded on stop.
        Sandbox(image="python:3.12-slim")
        Sandbox(image="ubuntu")

    - Named: saves to .quicksand/sandboxes/<name>/ on stop.
        Sandbox(image="ubuntu", save="my-env")

    - From save: set ``image`` to a save name or path.
        Sandbox(image="my-save")

    - Named + from save: auto-save on stop.
        Sandbox(image="my-save", save="next")

    Manual save (VM keeps running)::

        async with Sandbox(image="ubuntu") as sb:
            await sb.execute("apt-get update && apt-get install -y python3")
            await sb.save("my-save")

        async with Sandbox(image="my-save") as sb:
            await sb.execute("python3 --version")
    """

    def __init__(
        self,
        *,
        image: str,
        progress_callback: Callable[[str, int, int], None] | None = None,
        save: str | None = None,
        workspace: str | Path | None = None,
        **kwargs: Unpack[SandboxConfigParams],
    ):
        self.config = SandboxConfig.model_validate({"image": image, **kwargs})
        self._progress_callback = progress_callback
        self._save_name = save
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
        self._port_forward_ids: list[tuple[str | None, Any]] | None = None
        self._launch_cancelled = threading.Event()
        self._dynamic_mounts: list = []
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
        self._stopping: bool = False
        self._stop_task: asyncio.Task[None] | None = None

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

    def _start_stop_task(self, *, auto_save: bool) -> asyncio.Task[None]:
        """Ensure a single shielded teardown task owns cleanup until completion."""
        if self._stop_task is not None:
            return self._stop_task
        self._stopping = True

        async def _run() -> None:
            try:
                if auto_save and self._save_name is not None and self.is_running:
                    try:
                        await self.save(
                            self._save_name,
                            workspace=self._workspace,
                        )
                    except Exception as e:
                        logger.warning(
                            "Auto-save for '%s' failed: %s",
                            self._save_name,
                            e,
                        )
                await self._cleanup()
            finally:
                self._stopping = False
                self._stop_task = None

        try:
            task = asyncio.create_task(_run())
        except BaseException:
            self._stopping = False
            raise
        if not task.done():
            self._stop_task = task
        return task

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
        if self.is_running or self._starting or self._stopping or self._stop_task is not None:
            raise RuntimeError("Sandbox is already running, starting, or stopping")

        self._starting = True
        self._launch_cancelled.clear()
        stop_requested = threading.Event()
        self._boot_stop_requested = stop_requested
        boot_task = asyncio.create_task(self._start_impl())
        self._boot_task = boot_task

        try:
            await asyncio.shield(boot_task)
        except asyncio.CancelledError:
            cur = asyncio.current_task()
            caller_cancelled = cur is not None and cur.cancelling() > 0
            if (
                not caller_cancelled
                and stop_requested.is_set()
                and boot_task.done()
                and boot_task.cancelled()
            ):
                raise RuntimeError("Sandbox was stopped during start()") from None
            # If stop() already finished this boot (and a concurrent retry may
            # already own the sandbox), do not touch shared state; only wait for
            # an in-flight teardown if no new boot has taken ownership.
            if self._boot_task is not boot_task:
                if self._boot_task is None and self._stop_task is not None:
                    stop_task = self._stop_task
                    while not stop_task.done():
                        with contextlib.suppress(BaseException):
                            await asyncio.shield(stop_task)
                    with contextlib.suppress(BaseException):
                        stop_task.exception()
                raise
            # Caller itself was cancelled: cancel the boot task and wait for its
            # cleanup to complete before propagating CancelledError. If boot_task
            # already succeeded before cancellation arrived, tear down the running
            # sandbox before raising so __aenter__ never leaks a live VM.
            self._launch_cancelled.set()
            if not boot_task.done():
                boot_task.cancel()
            while not boot_task.done():
                with contextlib.suppress(BaseException):
                    await asyncio.shield(boot_task)
            boot_succeeded = not boot_task.cancelled() and boot_task.exception() is None
            released = self._finish_boot_task(boot_task)
            if released and (
                boot_succeeded or self._stop_task is not None or self._has_active_resources()
            ):
                stop_task = self._start_stop_task(auto_save=False)
            elif not released and self._boot_task is None and self._stop_task is not None:
                stop_task = self._stop_task
            else:
                stop_task = None
            if stop_task is not None:
                while not stop_task.done():
                    with contextlib.suppress(BaseException):
                        await asyncio.shield(stop_task)
                with contextlib.suppress(BaseException):
                    stop_task.exception()
            raise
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
            await _run_thread_step(self._resolve_image)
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
            launch_fut = asyncio.ensure_future(asyncio.to_thread(self._launch_process))
            try:
                await asyncio.shield(launch_fut)
            except BaseException:
                self._launch_cancelled.set()
                netstack = self._netstack
                if netstack is not None:
                    stop_fut = asyncio.ensure_future(asyncio.to_thread(netstack.stop))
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
            if (
                self.config.enable_display
                and self._image is not None
                and self._image.source == "package"
                and self._image.name in {"ubuntu-desktop", "alpine-desktop"}
            ):
                await self._wait_for_shipped_desktop(check_boot_hook=self._image.is_save)
            timing.post_boot_s = round(time.perf_counter() - t, 4)

            self._boot_timing = timing
        except BaseException:
            cleanup_task = self._start_stop_task(auto_save=False)
            while not cleanup_task.done():
                with contextlib.suppress(asyncio.CancelledError):
                    await asyncio.shield(cleanup_task)
            with contextlib.suppress(BaseException):
                cleanup_task.exception()
            raise

    async def _wait_for_shipped_desktop(
        self, timeout: float | None = None, *, check_boot_hook: bool = False
    ) -> None:
        """Wait until the guest Xfce desktop session on :0 is ready."""
        budget = float(self.boot_timeout) if timeout is None else float(timeout)
        ticks = max(1, int(budget * 10))
        # Restored saves may have disabled (chmod -x) or replaced /etc/quicksand/boot
        # with a custom session that does not emit the stock Xfce marker; only wait
        # when the hook is an executable regular file referencing that marker.
        guard = (
            "[ -f /etc/quicksand/boot ] && [ -x /etc/quicksand/boot ] "
            "&& grep -q /run/quicksand/desktop-ready /etc/quicksand/boot 2>/dev/null "
            "|| { echo __QUICKSAND_DESKTOP_WAIT_SKIPPED__; exit 0; }; "
            if check_boot_hook
            else ""
        )
        result = await self.execute(
            f"{guard}i=0; while [ ! -f /run/quicksand/desktop-ready ] "
            "|| [ ! -S /tmp/.X11-unix/X0 ] "
            "|| [ ! -s /home/quicksand/.Xauthority ]; do "
            f"[ $i -ge {ticks} ] && exit 1; sleep 0.1; i=$((i + 1)); done",
            timeout=max(5.0, budget + 5.0),
        )
        if check_boot_hook and "__QUICKSAND_DESKTOP_WAIT_SKIPPED__" in result.stdout:
            logger.debug(
                "Skipped shipped desktop readiness wait for restored save "
                "(custom or non-executable /etc/quicksand/boot)"
            )
            return
        if result.exit_code != 0:
            raise TimeoutError(
                f"Guest X11 desktop (:0) did not become ready within {budget:.1f}s "
                "(check /var/log/quicksand-boot.log and ensure enable_display=True)"
            )

    async def stop(self) -> None:
        """Stop the sandbox VM.

        If ``save`` was provided at construction, saves to
        ``<workspace>/<save>/`` before stopping. If ``start()`` is currently in
        progress (including crash-recovery cleanup), cancels the sandbox-owned
        boot task and waits for teardown to finish so ``stop()`` remains
        idempotent without cancelling or waiting on the caller task of
        ``start()``.
        """
        if self._starting:
            boot_task = self._boot_task
            if boot_task is None or boot_task is asyncio.current_task():
                raise RuntimeError("Cannot call stop() synchronously from within start()")
            if self._boot_stop_requested is not None:
                self._boot_stop_requested.set()
            self._launch_cancelled.set()
            boot_task.cancel()
            try:
                await asyncio.shield(boot_task)
            except asyncio.CancelledError:
                cur = asyncio.current_task()
                stopper_cancelled = cur is not None and cur.cancelling() > 0
                if stopper_cancelled or not boot_task.done():
                    raise
            except Exception:
                # Boot failed with a non-cancellation error; teardown still runs below.
                pass
            self._finish_boot_task(boot_task)
            if self._boot_task is not None:
                return
            if self._stop_task is not None:
                await asyncio.shield(self._stop_task)
                return
            if not self._has_active_resources():
                return
            task = self._start_stop_task(auto_save=False)
            await asyncio.shield(task)
            return
        if self._stop_task is not None:
            await asyncio.shield(self._stop_task)
            return
        if not self._has_active_resources():
            return
        task = self._start_stop_task(auto_save=True)
        await asyncio.shield(task)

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
