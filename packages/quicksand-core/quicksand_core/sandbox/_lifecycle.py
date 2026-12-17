"""Lifecycle mixin — VM start, stop, and cleanup methods for the Sandbox class."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import secrets
import shutil
import sys
import tempfile
import warnings
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .._types import (
    EnvironmentVariables,
    FilePatterns,
    NetworkConstants,
    NetworkPolicy,
    ResolvedAccelerator,
    Timeouts,
)
from ..host.quicksand_guest_agent_client import QuicksandGuestAgentClient
from ..qemu import OverlayManager
from ..qemu.platform import (
    check_qemu_stream_netdev,
    get_platform_config,
    get_platform_config_for_arch,
    get_runtime,
)
from ._protocol import _SandboxProtocol

if TYPE_CHECKING:
    from ..qemu.platform import PlatformConfig

logger = logging.getLogger("quicksand.sandbox")


@contextlib.contextmanager
def _shield_anyio_cancellation() -> Iterator[None]:
    """Shield mandatory teardown awaits from AnyIO's per-tick cancel redelivery."""
    anyio_mod = sys.modules.get("anyio")
    cancel_scope_cls = getattr(anyio_mod, "CancelScope", None) if anyio_mod is not None else None
    if cancel_scope_cls is None:
        yield
        return
    with contextlib.ExitStack() as stack:
        with contextlib.suppress(Exception):
            stack.enter_context(cancel_scope_cls(shield=True))
        yield


async def _wait_task_done(task: asyncio.Task[Any]) -> None:
    """Await *task* completion without propagating *task*'s own cancel/exception.

    Bridges thread-safely when *task* belongs to a different event loop.
    """
    if task.done():
        return
    current_loop = asyncio.get_running_loop()
    task_loop = task.get_loop()
    if task_loop is current_loop:
        await asyncio.wait({task})
        return
    done_fut: asyncio.Future[None] = current_loop.create_future()

    def _resolve_local() -> None:
        if not done_fut.done():
            done_fut.set_result(None)

    def _on_remote_done(_t: asyncio.Task[Any]) -> None:
        with contextlib.suppress(RuntimeError):
            current_loop.call_soon_threadsafe(_resolve_local)

    def _attach() -> None:
        if task.done():
            _on_remote_done(task)
        else:
            task.add_done_callback(_on_remote_done)

    try:
        task_loop.call_soon_threadsafe(_attach)
    except RuntimeError:
        if task.done():
            return
        raise
    try:
        await done_fut
    finally:
        if not task.done():
            with contextlib.suppress(RuntimeError):
                task_loop.call_soon_threadsafe(task.remove_done_callback, _on_remote_done)


async def _join_executor_mandatory(
    fn: Callable[[], Any],
) -> tuple[Exception | None, asyncio.CancelledError | None]:
    """Run *fn* on the default executor to completion even under cancellation.

    Returns ``(worker_error, first_caller_cancel)`` so callers can report a
    worker failure without losing a pending cancellation or deadline.
    """
    try:
        fut = asyncio.get_running_loop().run_in_executor(None, fn)
    except RuntimeError:
        try:
            fn()
        except Exception as exc:
            return exc, None
        return None, None
    caller_cancel: asyncio.CancelledError | None = None
    while not fut.done():
        try:
            if caller_cancel is not None:
                with _shield_anyio_cancellation():
                    await asyncio.wait({fut})
            else:
                await asyncio.wait({fut})
        except asyncio.CancelledError as exc:
            if caller_cancel is None:
                caller_cancel = exc
    worker_error: Exception | None = None
    if fut.cancelled():
        try:
            fn()
        except Exception as exc:
            worker_error = exc
    else:
        try:
            fut.result()
        except Exception as exc:
            worker_error = exc
    return worker_error, caller_cancel


class _LifecycleMixin(_SandboxProtocol):
    """Mixin providing VM lifecycle operations: start phases, stop, and cleanup."""

    # ------------------------------------------------------------------
    # start() sub-phases
    # ------------------------------------------------------------------

    def _get_platform_config(self) -> PlatformConfig:
        """Get platform config, using guest arch when loading a cross-arch save."""
        if self._image and self._image.guest_arch:
            return get_platform_config_for_arch(self._image.guest_arch)
        return get_platform_config()

    def _resolve_image(self) -> None:
        """Resolve config.image (or a Sandbox.load() save source) using ImageResolver."""
        from ..qemu.image_resolver import ImageResolver

        if self._save_source is not None:
            self._image = ImageResolver().resolve_save(
                self._save_source,
                workspace=self._workspace,
            )
        else:
            self._image = ImageResolver().resolve(
                self.config.image,
                pull=self.config.pull,
                arch=self.config.arch,
                cancel_event=self._launch_cancelled,
            )

    def _detect_accelerator(self) -> None:
        """Resolve config.accel to a concrete Accelerator and adjust boot timeout."""
        from ..host import Accelerator

        # Cross-arch saves always require TCG (software emulation)
        if self._image and self._image.guest_arch:
            self._accel = ResolvedAccelerator(
                accel=Accelerator.TCG,
                nested_virt=False,
                boot_timeout=Timeouts.BOOT_TCG,
            )
            logger.warning(
                "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n"
                "  WARNING: QEMU is using TCG (pure software emulation).\n"
                "  Hardware acceleration (KVM/HVF) is not available.\n"
                "  Performance will be 10-20x slower than normal.\n"
                "  Boot timeout increased to %ss.\n"
                "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
                Timeouts.BOOT_TCG,
            )
            return

        nested = False
        if self.config.accel == "auto":
            status = self._get_platform_config().detect_accelerator()
            accel = status.accelerator
            nested = status.nested
        elif self.config.accel is None:
            accel = Accelerator.TCG
        else:
            accel = self.config.accel

        boot_timeout = self.config.boot_timeout

        if accel == Accelerator.TCG and boot_timeout == Timeouts.BOOT_DEFAULT:
            boot_timeout = Timeouts.BOOT_TCG
            logger.warning(
                "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n"
                "  WARNING: QEMU is using TCG (pure software emulation).\n"
                "  Hardware acceleration (KVM/HVF) is not available.\n"
                "  Performance will be 10-20x slower than normal.\n"
                "  Boot timeout increased to %ss.\n"
                "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
                boot_timeout,
            )

        if accel == Accelerator.WHPX and boot_timeout == Timeouts.BOOT_DEFAULT:
            boot_timeout = Timeouts.BOOT_WHPX
            logger.info("Using WHPX - increasing boot timeout to %ss", boot_timeout)

        self._accel = ResolvedAccelerator(
            accel=accel,
            nested_virt=nested,
            boot_timeout=boot_timeout,
        )

    def _load_runtime(self) -> None:
        """Fetch the QEMU runtime and validate required backends.

        For cross-arch saves, resolves the QEMU binary for the guest architecture.
        """
        self._runtime_info = get_runtime(self._get_platform_config())
        if self.config.network_enabled:
            check_qemu_stream_netdev(
                self._runtime_info.qemu_binary,
                module_dir=self._runtime_info.module_dir,
            )
        self._overlay_manager = OverlayManager(self._runtime_info.qemu_img)

    def _setup_disk(self) -> None:
        """Create the working directory and qcow2 overlay (fresh or restored from save).

        If ``_image.overlays`` is set (save or overlay package), the
        overlay chain is restored. Otherwise a fresh overlay is created.
        """
        self._temp_dir = Path(tempfile.mkdtemp(prefix="quicksand-"))
        self._overlay_path = self._temp_dir / FilePatterns.OVERLAY
        self._create_overlay()

    def _launch_process(self) -> None:
        """Generate agent credentials, build the VM command, and start QEMU."""
        from ..utils import find_free_port, find_free_vnc_port

        self._check_memory_budget()

        # Reserve any explicitly declared static TCP host_forward host ports so
        # internal QEMU/agent/VNC host listeners never collide with them.
        reserved_tcp_ports: set[int] = {
            f.host.port
            for f in self.config.host_forwards
            if f.protocol == "tcp" and f.host.port > 0
        }
        # _agent_port is also passed as quicksand_port inside the guest (where
        # the HTTP fallback listener binds 0.0.0.0:<port>), so exclude declared
        # TCP host-forward guest ports when allocating it.
        reserved_agent_ports = reserved_tcp_ports | {
            f.guest.port for f in self.config.host_forwards if f.protocol == "tcp"
        }

        self._agent_token = secrets.token_hex(16)
        self._agent_port = find_free_port(exclude=reserved_agent_ports)
        reserved_tcp_ports.add(self._agent_port)

        # Start the SMB server and host-side userspace network stack before
        # choosing internal QEMU/VNC/QMP ports so all static and ephemeral
        # ingress listeners are already bound in the kernel.
        if self.config.network_enabled:
            smb = self._ensure_smb_server(exclude_ports=reserved_tcp_ports)
            if smb.port > 0:
                reserved_tcp_ports.add(smb.port)
            if self.config.host_dns_proxy is True:
                logger.warning(
                    "host_dns_proxy=True is superseded by quicksand-net, which resolves DNS "
                    "on the host via the standard OS/Go resolver."
                )
            self._start_netstack()

        self._qmp_port = find_free_port(exclude=reserved_tcp_ports)
        reserved_tcp_ports.add(self._qmp_port)

        if self.config.enable_display:
            self._vnc_port = find_free_vnc_port(exclude=reserved_tcp_ports)
            reserved_tcp_ports.add(self._vnc_port)

        # Create the virtio-serial agent chardev endpoint. On Linux/macOS this
        # is a Unix domain socket addressed by filesystem path. On Windows,
        # QEMU cannot serve a path-based socket chardev and asyncio has no
        # open_unix_connection, so we use a loopback TCP socket instead.
        assert self._temp_dir is not None
        if sys.platform == "win32":
            self._agent_socket_path = None
            self._agent_socket_port = find_free_port(exclude=reserved_tcp_ports)
        else:
            self._agent_socket_path = self._temp_dir / "agent.sock"
            self._agent_socket_port = None

        cmd = self._build_vm_command()
        logger.debug(
            "Starting VM: port=%s, image=%s",
            self._agent_port,
            self._image.chain[0] if self._image else None,
        )
        logger.debug("QEMU command: %s", " ".join(str(c) for c in cmd))

        env = os.environ.copy()
        if (
            self._runtime_info is not None
            and self._runtime_info.module_dir is not None
            and self._runtime_info.module_dir.exists()
        ):
            env[EnvironmentVariables.QEMU_MODULE_DIR] = str(self._runtime_info.module_dir)

        assert self._temp_dir is not None
        console_log_path = self._temp_dir / FilePatterns.CONSOLE_LOG
        if self._launch_cancelled.is_set():
            raise RuntimeError("Sandbox launch cancelled")
        self._process_manager.start(cmd, env, console_log_path)
        if self._launch_cancelled.is_set():
            self._process_manager.terminate()
            raise RuntimeError("Sandbox launch cancelled")
        if self._netstack is not None:
            reaper_pid = self._process_manager.pid
            if reaper_pid is None:
                self._process_manager.terminate()
                raise RuntimeError("VM reaper process has no PID for quicksand-net peer auth")
            try:
                self._netstack.authorize_qemu_peer(reaper_pid)
            except Exception:
                self._process_manager.terminate()
                raise

        # Re-verify backing disks after QEMU starts so a concurrent rebuild
        # between digest verification and QEMU opening the backing file
        # (including on Windows without symlinks) cannot attach the save to a
        # replaced base.
        if self._image is not None and self._base_disk_stats:
            from ._saves import _verify_live_base_unchanged

            try:
                _verify_live_base_unchanged(self._image, self._base_disk_stats)
            except RuntimeError:
                self._process_manager.terminate()
                raise

    def _start_netstack(self) -> None:
        """Start the ``quicksand-net`` userspace network stack for policy enforcement."""
        assert isinstance(self.config.network, NetworkPolicy)
        assert self._temp_dir is not None
        assert self._agent_port is not None

        from ..host.netstack import HostNetStack

        internal_smb: dict[str, object] | None = None
        if self._smb_server is not None:
            smb_socket_path = getattr(self._smb_server, "socket_path", None)
            if smb_socket_path is not None:
                internal_smb = {
                    "guest_ip": NetworkConstants.GUESTFWD_SMB_IP,
                    "guest_port": NetworkConstants.GUESTFWD_SMB_PORT,
                    "host_addr": f"unix:{smb_socket_path}",
                    "host_port": 0,
                }
            elif self._smb_server.port > 0:
                internal_smb = {
                    "guest_ip": NetworkConstants.GUESTFWD_SMB_IP,
                    "guest_port": NetworkConstants.GUESTFWD_SMB_PORT,
                    "host_addr": NetworkConstants.LOCALHOST,
                    "host_port": self._smb_server.port,
                }

        netstack = HostNetStack(
            self.config.network,
            self._temp_dir,
            agent_port=self._agent_port,
            internal_smb=internal_smb,
            forwards=self.config.port_forwards,
        )
        self._netstack = netstack
        if self._launch_cancelled.is_set():
            netstack.stop()
            raise RuntimeError("Sandbox launch cancelled")
        netstack.start()

    async def _connect_to_guest_agent(self) -> None:
        """Wait for the guest agent; wrap failure with console output."""
        try:
            await self._wait_for_guest_agent()
        except Exception as e:
            console_output = self._get_console_output()
            error_msg = f"Failed to connect to guest agent: {e}"
            if console_output:
                error_msg += f"\n\nConsole output (last 2KB):\n{console_output}"
            raise RuntimeError(error_msg) from e

    async def _connect_to_qmp(self) -> None:
        """Connect the QMP client. Required for checkpointing."""
        from ..qemu.qmp import QMPClient

        assert self._qmp_port is not None
        assert self._accel is not None
        client = QMPClient("127.0.0.1", self._qmp_port)
        await client.connect(timeout=self._accel.boot_timeout)
        self._qmp_client = client
        logger.debug("QMP client connected on port %d", self._qmp_port)

    async def _post_boot_setup(self) -> None:
        """Expand the filesystem (non-fatal) and mount shares (fatal on failure)."""
        if self.config.disk_size:
            try:
                await self._expand_guest_filesystem()
            except Exception as e:
                logger.warning(f"Failed to expand filesystem: {e}")

        if self.config.mounts:
            try:
                await self._mount_shares()
            except Exception as e:
                raise RuntimeError(f"Failed to mount shares: {e}") from e

    # ------------------------------------------------------------------
    # start() helpers
    # ------------------------------------------------------------------

    def _check_memory_budget(self) -> None:
        """Warn if the configured guest RAM is large relative to host RAM.

        Best-effort: silent on platforms where host RAM can't be detected.
        """
        from ..host import get_host_memory_bytes
        from ..utils.memory import format_bytes

        host_total = get_host_memory_bytes()
        if host_total is None:
            return

        configured = self.config.memory_bytes
        ratio = configured / host_total

        if ratio > 1.0:
            logger.warning(
                "Sandbox memory %s exceeds host RAM %s (%.0f%%) — guest will "
                "likely be killed by the host OOM killer once it touches enough pages.",
                format_bytes(configured),
                format_bytes(host_total),
                ratio * 100,
            )
        elif ratio > 0.8:
            logger.warning(
                "Sandbox memory %s is %.0f%% of host RAM (%s) — concurrent "
                "sandboxes or other workloads may push the host into swap.",
                format_bytes(configured),
                ratio * 100,
                format_bytes(host_total),
            )

    @staticmethod
    def _clone_overlay_file(src: Path, dst: Path) -> None:
        """Clone *src* to *dst* using O(1) CoW reflinks when supported, else copy2."""
        if sys.platform == "darwin":
            try:
                import ctypes

                libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
                clonefile = libc.clonefile
                clonefile.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
                clonefile.restype = ctypes.c_int
                if clonefile(os.fsencode(src), os.fsencode(dst), 0) == 0:
                    return
            except Exception:
                pass
        elif sys.platform.startswith("linux"):
            try:
                import fcntl

                ficlone = 0x40049409
                with src.open("rb") as src_fh, dst.open("wb") as dst_fh:
                    fcntl.ioctl(dst_fh.fileno(), ficlone, src_fh.fileno())
                shutil.copystat(src, dst)
                return
            except Exception:
                dst.unlink(missing_ok=True)
        shutil.copy2(src, dst)

    def _verify_live_base_after_boot(self) -> None:
        """Confirm the backing disk is still unchanged after QEMU has opened it."""
        if not self._base_disk_stats or self._image is None:
            return
        from ._saves import _verify_live_base_unchanged

        _verify_live_base_unchanged(self._image, self._base_disk_stats)

    def _create_overlay(self) -> None:
        from ..qemu.image_resolver import _stat_identity

        assert self._overlay_manager is not None
        assert self._image is not None
        assert self._overlay_path is not None
        assert self._temp_dir is not None

        base = self._image.chain[0]
        saved_overlays = self._image.chain[1:]

        # Clone restored save overlays into our private temp dir before rebasing
        # (O(1) CoW reflink on APFS/btrfs/XFS, falling back to copy) so the
        # source save directory stays immutable, re-saving to the same name
        # works cleanly on Windows/Unix, and all prior saved layers are
        # preserved in subsequent saves.
        copied_saved: list[Path] = []
        for idx, overlay in enumerate(saved_overlays):
            dest = self._temp_dir / f"restored-{idx}.qcow2"
            self._clone_overlay_file(overlay, dest)
            copied_saved.append(dest)

        verified_stats = self._image.verified_base_stats
        if verified_stats is not None and base in verified_stats:
            try:
                pre_stat = _stat_identity(base)
            except OSError as e:
                raise RuntimeError(f"Base image disk {base} disappeared before VM start.") from e
            if pre_stat != verified_stats[base]:
                reason = (
                    "refusing to attach the save overlay to a different disk."
                    if saved_overlays
                    else "refusing to boot against a disk that changed after verification."
                )
                raise RuntimeError(f"Base image disk {base} was replaced before VM start; {reason}")

        self._overlay_manager.create_overlay(
            base,
            self._overlay_path,
            restore_chain=copied_saved or None,
            disk_size=self.config.disk_size,
        )

        self._base_disk_stats = {}
        try:
            current_stat = _stat_identity(base)
        except OSError as e:
            logger.debug("Could not stat base disk %s: %s", base, e)
            return
        if (
            verified_stats is not None
            and base in verified_stats
            and current_stat != verified_stats[base]
        ):
            raise RuntimeError(
                f"Base image disk {base} was replaced before VM start; "
                "refusing to attach the save overlay to a different disk."
            )
        self._base_disk_stats[base] = current_stat

    async def _expand_guest_filesystem(self) -> None:
        from .._types import QuicksandGuestAgentMethod

        logger.debug("Expanding guest filesystem")
        response = await self._send_request(
            QuicksandGuestAgentMethod.RESIZE_FS,
            {"mountpoint": "/", "device": "/dev/vda"},
            timeout=60.0,
        )
        if "error" in response:
            raise RuntimeError(f"Filesystem resize failed: {response['error']}")
        logger.debug("Native filesystem resize: %s", response.get("result"))

    def _build_vm_command(self) -> list[str]:
        assert self._runtime_info is not None
        assert self._overlay_path is not None
        assert self._agent_port is not None
        assert self._agent_token is not None
        assert self._accel is not None

        platform = self._get_platform_config()

        return platform.build_qemu_command(
            config=self.config,
            runtime_info=self._runtime_info,
            kernel_path=self._image.kernel if self._image else None,
            initrd_path=self._image.initrd if self._image else None,
            overlay_path=self._overlay_path,
            agent_port=self._agent_port,
            agent_token=self._agent_token,
            accelerator=self._accel.accel,
            nested_virt=self._accel.nested_virt,
            qmp_port=self._qmp_port,
            vnc_port=self._vnc_port,
            agent_socket_path=self._agent_socket_path,
            agent_socket_port=self._agent_socket_port,
            netstack_endpoint=self._netstack.endpoint if self._netstack is not None else None,
        )

    async def _wait_for_guest_agent(self) -> None:
        assert self._agent_port is not None
        assert self._agent_token is not None
        assert self._accel is not None
        assert self._process_manager.is_running

        def check_process() -> tuple[bool, str]:
            exited, error_info = self._process_manager.check_exited()
            if exited:
                return (False, error_info)
            return (True, "")

        # Try virtio-serial first (faster: no guest networking dependency).
        # Fall back to HTTP if the socket endpoint (Unix path or loopback
        # TCP port) can't be connected.
        if self._agent_socket_path is not None or self._agent_socket_port is not None:
            try:
                from ..host.virtio_serial_agent_client import VirtioSerialAgentClient

                client = VirtioSerialAgentClient(
                    self._agent_socket_path,
                    self._agent_token,
                    socket_port=self._agent_socket_port,
                )
                await client.connect(
                    timeout=self._accel.boot_timeout,
                    process_check=check_process,
                )
                self._agent_client = client
                logger.debug("Connected to agent via virtio-serial")
                return
            except (TimeoutError, RuntimeError, OSError, NotImplementedError) as e:
                if not self._process_manager.is_running:
                    raise
                logger.debug("Virtio-serial connection failed, falling back to HTTP: %s", e)

        # Fallback: HTTP via quicksand-net internal ingress forward
        self._agent_client = QuicksandGuestAgentClient(self._agent_port, self._agent_token)

        try:
            await self._agent_client.connect(
                timeout=self._accel.boot_timeout,
                process_check=check_process,
            )
        except TimeoutError as e:
            console_output = self._get_console_output(max_bytes=4000)
            qemu_running = self._process_manager.is_running
            stderr = self._process_manager.get_stderr() if not qemu_running else ""
            raise TimeoutError(
                f"Could not connect to agent within "
                f"{self._accel.boot_timeout}s.\n"
                f"Agent port: {self._agent_port}\n"
                f"QEMU process running: {qemu_running}\n"
                f"Original error: {e}\n"
                f"QEMU stderr: {stderr or '(empty)'}\n"
                f"Console output (last 4KB):\n{console_output or '(empty)'}"
            ) from e

    # ------------------------------------------------------------------
    # stop() helpers
    # ------------------------------------------------------------------

    async def _cleanup(self) -> None:
        """Clean up resources. Logs errors and completes mandatory teardown even if cancelled."""
        prev_stopping = self._stopping
        self._stopping = True
        caller_cancel: asyncio.CancelledError | None = None
        try:
            self._is_running = False
            self._launch_cancelled.set()
            cleanup_errors: list[tuple[str, Exception]] = []

            self._mount_cleanup_errors = []
            try:
                cleanup_errors.extend(await self._cleanup_mounts())
            except asyncio.CancelledError as exc:
                if caller_cancel is None:
                    caller_cancel = exc
                pending_mount_errors = getattr(self, "_mount_cleanup_errors", None)
                if pending_mount_errors:
                    cleanup_errors.extend(pending_mount_errors)
                    self._mount_cleanup_errors = []
                # If _cleanup_mounts() was cancelled before stopping SMB (e.g.
                # during guest unmount or a patched mount cleanup), still ensure
                # the host SMB server stops before continuing teardown.
                if self._smb_server is not None:
                    smb_server = self._smb_server
                    with _shield_anyio_cancellation():
                        worker_err, exec_cancel = await _join_executor_mandatory(smb_server.stop)
                    if exec_cancel is not None and caller_cancel is None:
                        caller_cancel = exec_cancel
                    if worker_err is not None:
                        cleanup_errors.append(("SMB server", worker_err))
                        logger.warning("Failed to stop SMB server: %s", worker_err)
                    if self._smb_server is smb_server:
                        self._smb_server = None

            if self._agent_client:
                agent_client = self._agent_client
                try:
                    if caller_cancel is not None:
                        with _shield_anyio_cancellation():
                            await agent_client.close()
                    else:
                        await agent_client.close()
                except asyncio.CancelledError as exc:
                    if caller_cancel is None:
                        caller_cancel = exc
                except Exception as e:
                    cleanup_errors.append(("agent client", e))
                    logger.warning("Failed to close agent client: %s", e)
                finally:
                    if self._agent_client is agent_client:
                        self._agent_client = None

            if self._qmp_client:
                qmp_client = self._qmp_client
                try:
                    if caller_cancel is not None:
                        with _shield_anyio_cancellation():
                            await qmp_client.close()
                    else:
                        await qmp_client.close()
                except asyncio.CancelledError as exc:
                    if caller_cancel is None:
                        caller_cancel = exc
                except Exception as e:
                    logger.debug("Ignoring QMP client close error during cleanup: %s", e)
                finally:
                    if self._qmp_client is qmp_client:
                        self._qmp_client = None

            process_errors = self._process_manager.terminate()
            cleanup_errors.extend(process_errors)

            if self._netstack is not None:
                from ..host.netstack import HostNetStack

                netstack = self._netstack
                try:
                    if isinstance(netstack, HostNetStack):
                        if caller_cancel is not None:
                            with _shield_anyio_cancellation():
                                await netstack.astop()
                        else:
                            await netstack.astop()
                    else:
                        if caller_cancel is not None:
                            with _shield_anyio_cancellation():
                                worker_err, exec_cancel = await _join_executor_mandatory(
                                    netstack.stop
                                )
                        else:
                            worker_err, exec_cancel = await _join_executor_mandatory(netstack.stop)
                        if exec_cancel is not None and caller_cancel is None:
                            caller_cancel = exec_cancel
                        if worker_err is not None:
                            cleanup_errors.append(("network stack", worker_err))
                            logger.warning("Failed to stop network stack: %s", worker_err)
                except asyncio.CancelledError as exc:
                    if caller_cancel is None:
                        caller_cancel = exc
                    stop_err = getattr(netstack, "_last_stop_error", None)
                    if isinstance(stop_err, Exception):
                        cleanup_errors.append(("network stack", stop_err))
                        logger.warning("Failed to stop network stack: %s", stop_err)
                except Exception as e:
                    cleanup_errors.append(("network stack", e))
                    logger.warning("Failed to stop network stack: %s", e)
                if self._netstack is netstack:
                    self._netstack = None

            temp_dir = self._temp_dir
            self._temp_dir = None
            if temp_dir and temp_dir.exists():
                try:
                    shutil.rmtree(temp_dir)
                except Exception as e:
                    cleanup_errors.append(("temp directory", e))
                    logger.error(
                        "Failed to remove temp directory %s: %s. "
                        "You may need to manually clean up /tmp/quicksand-* directories.",
                        temp_dir,
                        e,
                    )

            self._overlay_path = None
            self._agent_port = None
            self._agent_token = None
            self._agent_socket_path = None
            self._agent_socket_port = None

            try:
                if cleanup_errors:
                    error_summary = "; ".join(
                        f"{resource}: {err}" for resource, err in cleanup_errors
                    )
                    warnings.warn(
                        f"Sandbox cleanup completed with errors: {error_summary}",
                        ResourceWarning,
                        stacklevel=2,
                    )
            finally:
                if caller_cancel is not None:
                    raise caller_cancel
        finally:
            self._stopping = prev_stopping

    async def _guest_sync(self, *, timeout: float = 30.0, trim: bool = False) -> None:
        """Flush guest filesystems through the guest agent.

        With *trim*, also discard freed blocks so the host qcow2 can shrink.
        """
        from .._types import QuicksandGuestAgentMethod

        sync_resp = await self._send_request(QuicksandGuestAgentMethod.SYNC, {}, timeout=timeout)
        if "error" in sync_resp:
            raise RuntimeError(f"Guest sync failed: {sync_resp['error']}")
        if trim:
            trim_resp = await self._send_request(
                QuicksandGuestAgentMethod.FSTRIM, {"mountpoint": "/"}, timeout=timeout
            )
            if "error" in trim_resp:
                err_text = str(trim_resp["error"])
                if any(
                    tok in err_text.lower()
                    for tok in ("not supported", "eopnotsupp", "inappropriate ioctl", "enotty")
                ):
                    logger.debug("Guest fstrim unsupported; continuing without trim: %s", err_text)
                else:
                    raise RuntimeError(f"Guest fstrim failed: {trim_resp['error']}")

    async def _graceful_shutdown(self) -> None:
        if not self._is_running:
            return

        with contextlib.suppress(Exception):
            await self._guest_sync(timeout=Timeouts.MOUNT_OPERATION)

        if self._agent_client is not None:
            with contextlib.suppress(Exception):
                await self._agent_client.close()

        if self._qmp_client is not None:
            with contextlib.suppress(Exception):
                await self._qmp_client.close()
            self._qmp_client = None

        self._process_manager.terminate(graceful_timeout=Timeouts.GRACEFUL_SHUTDOWN)
        self._is_running = False
        self._agent_client = None

    # ------------------------------------------------------------------
    # Utilities
    # ------------------------------------------------------------------

    def _make_progress_cb(self, stage: str) -> Callable[[int, int], None]:
        def cb(downloaded: int, total: int) -> None:
            if self._progress_callback:
                self._progress_callback(stage, downloaded, total)

        return cb

    def _get_console_output(self, max_bytes: int = 2000) -> str:
        return self._process_manager.get_console_output(max_bytes)
