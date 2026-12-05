"""Sandbox class — public API and VM lifecycle orchestration."""

from __future__ import annotations

import asyncio
import logging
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
from ._saves import _SaveMixin

if TYPE_CHECKING:
    from ..host.quicksand_guest_agent_client import QuicksandGuestAgentClient
    from ..host.virtio_serial_agent_client import VirtioSerialAgentClient
    from ..qemu.qmp import QMPClient

    AgentClient = QuicksandGuestAgentClient | VirtioSerialAgentClient

logger = logging.getLogger("quicksand.sandbox")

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


class Sandbox(
    _ExecutionMixin, _CheckpointMixin, _SaveMixin, _InputMixin, _LifecycleMixin, _MountMixin
):
    """
    Manages a single VM sandbox.

    ``image`` accepts an OCI reference (``"python:3.12-slim"``,
    ``"ghcr.io/org/app:v1"``, ``"ubuntu"``, ``"docker://..."``, ``"oci://..."``),
    a PyPI image package (``"pypi://quicksand-alpine"``), a local built image
    name (``"my-app"``), or a save name/path.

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
        self._dns_proxy: Any = None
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

    @property
    def is_running(self) -> bool:
        return self._is_running and self._process_manager.is_running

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
        if self.is_running:
            raise RuntimeError("Sandbox is already running")

        timing = BootTiming()

        try:
            t = time.perf_counter()
            await asyncio.to_thread(self._resolve_image)
            timing.resolve_image_s = round(time.perf_counter() - t, 4)

            t = time.perf_counter()
            self._detect_accelerator()
            timing.detect_accelerator_s = round(time.perf_counter() - t, 4)

            t = time.perf_counter()
            self._load_runtime()
            timing.load_runtime_s = round(time.perf_counter() - t, 4)

            t = time.perf_counter()
            await asyncio.to_thread(self._setup_disk)
            timing.setup_disk_s = round(time.perf_counter() - t, 4)

            t = time.perf_counter()
            self._launch_process()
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
            await self._cleanup()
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

        If ``save`` was provided at construction, saves to
        ``<workspace>/<save>/`` before stopping.
        """
        if not self._is_running:
            return
        if self._save_name is not None:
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
