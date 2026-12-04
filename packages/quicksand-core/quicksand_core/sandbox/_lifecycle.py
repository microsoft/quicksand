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
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from .._types import (
    EnvironmentVariables,
    FilePatterns,
    IngressRule,
    NetworkConstants,
    NetworkMode,
    ResolvedAccelerator,
    Timeouts,
)
from ..host.quicksand_guest_agent_client import QuicksandGuestAgentClient
from ..qemu import OverlayManager
from ..qemu.platform import get_platform_config, get_platform_config_for_arch, get_runtime
from ._protocol import _SandboxProtocol

if TYPE_CHECKING:
    from ..qemu.platform import PlatformConfig

logger = logging.getLogger("quicksand.sandbox")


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
        """Resolve config.image to concrete paths using ImageResolver."""
        from ..qemu.image_resolver import ImageResolver

        self._image = ImageResolver().resolve(self.config.image, arch=self.config.arch)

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
        """Fetch the QEMU runtime.

        For cross-arch saves, resolves the QEMU binary for the guest architecture.
        """
        self._runtime_info = get_runtime(self._get_platform_config())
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

        self._agent_token = secrets.token_hex(16)
        self._agent_port = find_free_port()
        self._qmp_port = find_free_port()

        if self.config.enable_display:
            self._vnc_port = find_free_vnc_port()

        # Create the virtio-serial agent chardev endpoint. On Linux/macOS this
        # is a Unix domain socket addressed by filesystem path. On Windows,
        # QEMU cannot serve a path-based socket chardev and asyncio has no
        # open_unix_connection, so we use a loopback TCP socket instead.
        assert self._temp_dir is not None
        if sys.platform == "win32":
            self._agent_socket_path = None
            self._agent_socket_port = find_free_port()
        else:
            self._agent_socket_path = self._temp_dir / "agent.sock"
            self._agent_socket_port = None

        # Start the SMB server early so the guestfwd command can be embedded
        # in the QEMU command line. QuicksandSMBServer uses guestfwd in all
        # modes (no TCP port), so we always start it when mounts are possible.
        if self.config.network_mode in (NetworkMode.MOUNTS_ONLY, NetworkMode.FULL):
            self._ensure_smb_server()

        # Start the host-side userspace network stack when a NetworkPolicy is
        # configured, or fall back to the macOS DNS proxy for stock SLIRP.
        if self.config.network_policy is not None:
            if self.config.host_dns_proxy is True:
                logger.warning(
                    "host_dns_proxy=True is superseded when network_policy is set; "
                    "quicksand-net resolves DNS on the host (OS resolver on macOS/Windows, "
                    "pure-Go /etc/hosts + /etc/resolv.conf resolver on Linux)."
                )
            self._start_netstack()
        else:
            self._maybe_start_dns_proxy()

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

        if self._dns_proxy is not None:
            env[EnvironmentVariables.DNS_PROXY] = str(self._dns_proxy.port)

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

            base_len = (
                self._image.base_chain_len
                if self._image.base_chain_len is not None
                else len(self._image.chain)
            )
            try:
                _verify_live_base_unchanged(
                    self._image,
                    self._base_disk_stats,
                    layers=self._image.chain[:base_len],
                )
            except RuntimeError:
                self._process_manager.terminate()
                raise

    def _start_netstack(self) -> None:
        """Start the ``quicksand-net`` userspace network stack for policy enforcement."""
        assert self.config.network_policy is not None
        assert self._temp_dir is not None
        assert self._agent_port is not None

        from ..host.netstack import HostNetStack

        guest_forwards: list[tuple[str, int, str, int]] = []
        if self._smb_server is not None:
            smb_socket_path = getattr(self._smb_server, "socket_path", None)
            if smb_socket_path is not None:
                guest_forwards.append(
                    (
                        NetworkConstants.GUESTFWD_SMB_IP,
                        NetworkConstants.GUESTFWD_SMB_PORT,
                        f"unix:{smb_socket_path}",
                        0,
                    )
                )
            elif self._smb_server.port > 0:
                guest_forwards.append(
                    (
                        NetworkConstants.GUESTFWD_SMB_IP,
                        NetworkConstants.GUESTFWD_SMB_PORT,
                        NetworkConstants.LOCALHOST,
                        self._smb_server.port,
                    )
                )
        for f in self.config.guest_forwards:
            assert f.guest.address is not None
            guest_forwards.append((f.guest.address, f.guest.port, f.host.address, f.host.port))

        extra_ingress: list[IngressRule] = []
        for idx, f in enumerate(self.config.host_forwards):
            extra_ingress.append(
                IngressRule(
                    id=f"hostfwd-{idx}",
                    host_address=f.host.address,
                    host_port=f.host.port,
                    guest_address=f.guest.address,
                    guest_port=f.guest.port,
                    protocol="tcp",
                )
            )

        netstack = HostNetStack(
            self.config.network_policy,
            self._temp_dir,
            agent_port=self._agent_port,
            guest_forwards=guest_forwards,
            extra_ingress=extra_ingress,
        )
        self._netstack = netstack
        if self._launch_cancelled.is_set():
            netstack.stop()
            raise RuntimeError("Sandbox launch cancelled")
        netstack.start()

    def _maybe_start_dns_proxy(self) -> None:
        """Start the host DNS proxy when appropriate.

        Auto-enabled on macOS hosts with ``network_mode=FULL`` (the only mode
        where the guest reaches the internet). ``config.host_dns_proxy`` forces
        it on or off. The proxy is the host-side endpoint of the patched
        libslirp's DNS redirect; see :mod:`quicksand_core.host.dns_proxy`.
        """
        override = self.config.host_dns_proxy
        if override is False:
            return
        if sys.platform != "darwin":
            if override is True:
                logger.warning("host_dns_proxy is only supported on macOS hosts; ignoring")
            return
        if override is None and self.config.network_mode is not NetworkMode.FULL:
            return

        from ..host.dns_proxy import HostDnsProxy

        proxy = HostDnsProxy()
        proxy.start()
        self._dns_proxy = proxy

    async def _connect_to_guest_agent(self) -> None:
        """Wait for the guest agent; clean up and re-raise on failure."""
        try:
            await self._wait_for_guest_agent()
        except Exception as e:
            console_output = self._get_console_output()
            await self._cleanup()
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
                await self._cleanup()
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
        """Confirm backing disks are still unchanged after QEMU has opened them."""
        if not self._base_disk_stats or self._image is None:
            return
        from ._saves import _verify_live_base_unchanged

        base_len = (
            self._image.base_chain_len
            if self._image.base_chain_len is not None
            else len(self._image.chain)
        )
        _verify_live_base_unchanged(
            self._image,
            self._base_disk_stats,
            layers=self._image.chain[:base_len],
        )

    def _create_overlay(self) -> None:
        from ..qemu.image_resolver import _sha256_disk, _stat_identity

        assert self._overlay_manager is not None
        assert self._image is not None
        assert self._overlay_path is not None
        assert self._temp_dir is not None

        base = self._image.chain[0]
        base_len = (
            self._image.base_chain_len
            if self._image.base_chain_len is not None
            else len(self._image.chain)
        )
        base_layers = self._image.chain[:base_len]
        saved_overlays = self._image.chain[base_len:]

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

        restore_chain = list(base_layers[1:]) + copied_saved

        verified_stats = self._image.verified_base_stats
        verified_digests = self._image.verified_base_digests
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
            restore_chain=restore_chain or None,
            disk_size=self.config.disk_size,
        )

        # Record backing-layer stats AFTER create_overlay so a legitimate
        # first-boot rebase of a packaged overlay doesn't look like an external
        # replacement. If save verification captured expected stats/digests,
        # confirm each layer is still unchanged (or still has the same portable
        # digest after a packaged-overlay header rebase).
        self._base_disk_stats = {}
        for idx, layer in enumerate(base_layers):
            try:
                current_stat = _stat_identity(layer)
            except OSError as e:
                logger.debug("Could not stat base layer %s: %s", layer, e)
                continue
            if (
                verified_stats is not None
                and layer in verified_stats
                and current_stat != verified_stats[layer]
                and not (
                    idx > 0
                    and verified_digests is not None
                    and idx < len(verified_digests)
                    and _sha256_disk(layer) == verified_digests[idx]
                )
            ):
                raise RuntimeError(
                    f"Base image disk {layer} was replaced before VM start; "
                    "refusing to attach the save overlay to a different disk."
                )
            self._base_disk_stats[layer] = current_stat

    async def _expand_guest_filesystem(self) -> None:
        from .._types import AgentCapability, GuestCommands, QuicksandGuestAgentMethod
        from ._capabilities import agent_supports

        logger.debug("Expanding guest filesystem")
        if agent_supports(self._agent_client, AgentCapability.RESIZE_FS):
            # Quicksand disks are whole-disk ext4: the agent grows the root
            # filesystem online with no guest tooling.
            response = await self._send_request(
                QuicksandGuestAgentMethod.RESIZE_FS,
                {"mountpoint": "/", "device": "/dev/vda"},
                timeout=60.0,
            )
            if "error" not in response:
                logger.debug("Native filesystem resize: %s", response.get("result"))
                return
            logger.debug("Native resize failed, trying guest tools: %s", response["error"])
            if self._image is not None and self._image.pristine:
                raise RuntimeError(f"Filesystem resize failed: {response['error']}")

        result = await self.execute(GuestCommands.DETECT_DISK_LAYOUT, timeout=30.0)
        disk_layout = result.stdout.strip()
        logger.debug(f"Disk layout: {disk_layout}")

        if disk_layout == "partitioned":
            result = await self.execute(GuestCommands.GROWPART, timeout=30.0)
            logger.debug(f"growpart output: {result.stdout}")
            await self.execute(GuestCommands.RESIZE_PARTITION, timeout=30.0)
        else:
            result = await self.execute(GuestCommands.RESIZE_WHOLE_DISK, timeout=30.0)

        logger.debug(f"Filesystem resize output: {result.stdout}")

    def _build_vm_command(self) -> list[str]:
        assert self._runtime_info is not None
        assert self._overlay_path is not None
        assert self._agent_port is not None
        assert self._agent_token is not None
        assert self._accel is not None

        platform = self._get_platform_config()

        smb_port = self._smb_server.port if self._smb_server is not None else None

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
            smb_port=smb_port,
            smb_server=self._smb_server,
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

        # Fallback: HTTP via hostfwd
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
        """Clean up resources. Logs errors but continues cleanup."""
        self._is_running = False
        self._launch_cancelled.set()
        cleanup_errors: list[tuple[str, Exception]] = []

        cleanup_errors.extend(await self._cleanup_mounts())

        if self._dns_proxy is not None:
            try:
                self._dns_proxy.stop()
            except Exception as e:
                cleanup_errors.append(("DNS proxy", e))
                logger.warning("Failed to stop DNS proxy: %s", e)
            self._dns_proxy = None

        if self._agent_client:
            try:
                await self._agent_client.close()
            except Exception as e:
                cleanup_errors.append(("agent client", e))
                logger.warning("Failed to close agent client: %s", e)
            finally:
                self._agent_client = None

        if self._qmp_client:
            with contextlib.suppress(Exception):
                await self._qmp_client.close()
            self._qmp_client = None

        process_errors = self._process_manager.terminate()
        cleanup_errors.extend(process_errors)

        if self._netstack is not None:
            netstack = self._netstack
            self._netstack = None
            try:
                await asyncio.to_thread(netstack.stop)
            except Exception as e:
                cleanup_errors.append(("network stack", e))
                logger.warning("Failed to stop network stack: %s", e)

        if self._temp_dir and self._temp_dir.exists():
            try:
                shutil.rmtree(self._temp_dir)
            except Exception as e:
                cleanup_errors.append(("temp directory", e))
                logger.error(
                    "Failed to remove temp directory %s: %s. "
                    "You may need to manually clean up /tmp/quicksand-* directories.",
                    self._temp_dir,
                    e,
                )
            finally:
                self._temp_dir = None

        self._overlay_path = None
        self._agent_port = None
        self._agent_token = None
        self._agent_socket_path = None
        self._agent_socket_port = None

        if cleanup_errors:
            error_summary = "; ".join(f"{resource}: {err}" for resource, err in cleanup_errors)
            warnings.warn(
                f"Sandbox cleanup completed with errors: {error_summary}",
                ResourceWarning,
                stacklevel=2,
            )

    async def _guest_sync(self, *, timeout: float = 30.0, trim: bool = False) -> None:
        """Flush guest filesystems, natively when the agent supports it.

        With *trim*, also discard freed blocks so the host qcow2 can shrink.
        """
        from .._types import AgentCapability, GuestCommands, QuicksandGuestAgentMethod
        from ._capabilities import agent_supports

        if agent_supports(self._agent_client, AgentCapability.SYNC):
            sync_resp = await self._send_request(
                QuicksandGuestAgentMethod.SYNC, {}, timeout=timeout
            )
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
                        logger.debug(
                            "Guest fstrim unsupported; continuing without trim: %s", err_text
                        )
                    else:
                        raise RuntimeError(f"Guest fstrim failed: {trim_resp['error']}")
            return
        await self.execute(GuestCommands.SYNC, timeout=timeout, exclusive=True)
        if trim:
            await self.execute(GuestCommands.FSTRIM, timeout=timeout, exclusive=True)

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
