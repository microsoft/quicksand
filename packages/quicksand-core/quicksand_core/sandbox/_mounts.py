"""Mount mixin & controller — host-guest filesystem mounting for the Sandbox class.

Boot-time mounts support two protocols:
- ``cifs`` (default): CIFS/SMB3 over ``quicksand-net``'s SMB guest forward
  (``10.0.2.100:445``). Hot-pluggable via ``sb.mounts.mount()`` / ``unmount()``.
  Requires a virtual NIC (``network`` must not be ``False``).
- ``9p``: virtio-9p device configured at QEMU startup. No network required;
  works with ``network=False``. Init-time only (not hot-pluggable).

The SMB server is started at boot whenever ``config.network_enabled`` is True
so both boot-time and runtime hot-pluggable mount calls work seamlessly.
"""

from __future__ import annotations

import asyncio
import builtins
import contextlib
import logging
import os

from .._paths import validate_mounts
from .._types import (
    Mount,
    MountHandle,
    MountOptions,
    NetworkConstants,
    QuicksandGuestAgentMethod,
    Timeouts,
)
from ..host.smb import SMBServer, create_smb_server
from ._network import _ScopedMutation
from ._protocol import _SandboxProtocol

logger = logging.getLogger("quicksand.mounts")


class MountController:
    """Live host-to-guest filesystem mount controller (``sb.mounts``)."""

    def __init__(self, mixin: _MountMixin) -> None:
        self._mixin = mixin

    def mount(
        self,
        host: str | os.PathLike[str],
        guest: str,
        readonly: bool = False,
    ) -> _ScopedMutation[MountHandle, MountHandle]:
        """Mount a host directory via CIFS (``await`` or ``async with``).

        Raises ``ValueError`` if the resolved host path overlaps ``QUICKSAND_HOME``
        or conflicts with an active mount's permissions. See :class:`Mount`.
        """

        async def _apply(_scoped: bool) -> tuple[MountHandle, MountHandle]:
            handle = await self._mixin._mount_dynamic(host, guest, readonly=readonly)
            return handle, handle

        async def _revert(handle: MountHandle) -> None:
            if not self._mixin.is_running:
                return
            if handle not in self._mixin._dynamic_mounts:
                return
            await self._mixin.unmount(handle)

        return _ScopedMutation(_apply, _revert)

    async def unmount(self, handle: MountHandle) -> None:
        """Unmount a mounted CIFS directory."""
        await self._mixin.unmount(handle)

    async def list(self) -> builtins.list[MountHandle]:
        """Return currently active mounts (boot-time and dynamic)."""
        boot_mounts: builtins.list[MountHandle] = list(getattr(self._mixin, "_boot_mounts", ()))
        return [*boot_mounts, *self._mixin._dynamic_mounts]


class _MountMixin(_SandboxProtocol):
    """Mixin providing host-guest mount operations via CIFS.

    Supports both boot-time mounts (from config.mounts) and dynamic
    mounts via ``sb.mounts`` (and ``sb.mount()`` / ``sb.unmount()``) on a
    running sandbox.
    """

    _boot_mounts_initialized = False

    @property
    def mounts(self) -> MountController:
        """Runtime controller for host-to-guest filesystem mounts."""
        return MountController(self)

    async def _guest_mount(
        self, source: str, target: str, fstype: str, options: str, readonly: bool
    ) -> tuple[bool, str, bool]:
        """Mount inside the guest through the agent. Returns (ok, error, retryable)."""
        response = await self._send_request(
            QuicksandGuestAgentMethod.MOUNT,
            {
                "source": source,
                "target": target,
                "fstype": fstype,
                "options": options,
                "readonly": readonly,
            },
            timeout=Timeouts.MOUNT_OPERATION,
        )
        if "error" in response:
            err = response["error"]
            retryable = not (isinstance(err, dict) and bool(err.get("ambiguous")))
            msg = err.get("message", err) if isinstance(err, dict) else err
            return False, str(msg), retryable
        return True, "", True

    async def _guest_unmount(self, target: str) -> tuple[bool, str]:
        """Unmount inside the guest through the agent."""
        response = await self._send_request(
            QuicksandGuestAgentMethod.UNMOUNT,
            {"target": target},
            timeout=Timeouts.MOUNT_OPERATION,
        )
        if "error" in response:
            err = response["error"]
            msg = err.get("message", err) if isinstance(err, dict) else err
            return False, str(msg)
        return True, ""

    def _ensure_smb_server(self, *, exclude_ports: set[int] | None = None) -> SMBServer:
        """Start the per-sandbox SMB server if not already running."""
        if self._smb_server is None:
            self._smb_server = create_smb_server(exclude_ports=exclude_ports)
            self._smb_server.start()
        return self._smb_server

    async def _mount_9p_share(self, tag: str, guest_path: str, readonly: bool) -> None:
        """Mount a virtio-9p share inside the guest."""
        ok, error, _ = await self._guest_mount(
            tag, guest_path, "9p", "trans=virtio,version=9p2000.L", readonly
        )
        if not ok:
            raise RuntimeError(f"Failed to mount 9p share {tag} at {guest_path}: {error}")

    async def _mount_cifs_share(self, share_name: str, guest_path: str, readonly: bool) -> None:
        """Mount a single CIFS share inside the guest."""
        assert self._smb_server is not None

        # All networked sandboxes forward guest 10.0.2.100:445 through
        # quicksand-net to the host SMB server (Unix socket on macOS/Linux,
        # loopback TCP on Windows), opening an independent host connection per
        # guest TCP stream on every platform.
        gateway = NetworkConstants.GUESTFWD_SMB_IP
        port = NetworkConstants.GUESTFWD_SMB_PORT

        username, password = self._smb_server.credentials
        cifs_opts = MountOptions.cifs_opts(username, password)
        if not self._smb_server.supports_byte_range_locks:
            cifs_opts += ",nobrl"
        source = f"//{gateway}/{share_name}"
        options = f"{cifs_opts},port={port}"

        last_error = ""
        for attempt in range(MountOptions.MAX_RETRIES):
            ok, last_error, retryable = await self._guest_mount(
                source, guest_path, "cifs", options, readonly
            )
            if ok:
                return
            if not retryable:
                break
            if attempt < MountOptions.MAX_RETRIES - 1:
                logger.debug(
                    "Mount attempt %d/%d failed for %s, retrying in %ss: %s",
                    attempt + 1,
                    MountOptions.MAX_RETRIES,
                    share_name,
                    MountOptions.RETRY_DELAY,
                    last_error,
                )
                await asyncio.sleep(MountOptions.RETRY_DELAY)

        raise RuntimeError(f"Failed to mount CIFS share {share_name}: {last_error}")

    async def _mount_shares(self) -> None:
        """Mount boot-time shares (from config.mounts) using CIFS or 9p."""
        if not self.config.mounts:
            self._boot_mounts_initialized = True
            return

        mounts = list(self.config.mounts)
        hosts = validate_mounts(mounts)
        cifs_mounts = [m for m in mounts if m.type == "cifs"]

        if cifs_mounts and not self.config.network_enabled:
            raise ValueError(
                "CIFS mounts require networking (cannot be used with network=False). "
                "Use type='9p' for mounts with network=False."
            )

        await asyncio.sleep(MountOptions.STABILIZATION_DELAY)

        server = self._ensure_smb_server() if cifs_mounts else None
        mounted_cifs: list[tuple[str, str]] = []  # (share_name, guest_path)
        mounted_9p: list[str] = []  # guest_paths (for rollback umount only)
        boot_handles: list[MountHandle] = []

        p9_idx = 0

        try:
            for mount, host in zip(mounts, hosts, strict=True):
                if mount.type == "cifs":
                    assert server is not None
                    share_name = server.add_share(host, mount.readonly)
                    await self._mount_cifs_share(share_name, mount.guest, mount.readonly)
                    mounted_cifs.append((share_name, mount.guest))
                    boot_handles.append(
                        MountHandle(
                            host=host,
                            guest=mount.guest,
                            readonly=mount.readonly,
                            _share_name=share_name,
                        )
                    )
                elif mount.type == "9p":
                    tag = f"pb9p{p9_idx}"
                    await self._mount_9p_share(tag, mount.guest, mount.readonly)
                    mounted_9p.append(mount.guest)
                    boot_handles.append(
                        MountHandle(
                            host=host,
                            guest=mount.guest,
                            readonly=mount.readonly,
                            _share_name="",
                        )
                    )
                    p9_idx += 1
        except Exception:
            # Rollback: unmount in reverse order
            for guest_path in reversed(mounted_9p):
                with contextlib.suppress(Exception):
                    await self._guest_unmount(guest_path)
            for share_name, guest_path in reversed(mounted_cifs):
                with contextlib.suppress(Exception):
                    await self._guest_unmount(guest_path)
                with contextlib.suppress(Exception):
                    if server is not None:
                        server.remove_share(share_name)
            raise

        if hasattr(self, "_boot_mounts"):
            self._boot_mounts.extend(boot_handles)
        self._boot_mounts_initialized = True

    # ------------------------------------------------------------------
    # Dynamic mount API
    # ------------------------------------------------------------------

    async def _mount_dynamic(
        self, host: str | os.PathLike[str], guest: str, readonly: bool = False
    ) -> MountHandle:
        """Internal implementation for dynamic CIFS mounting."""
        if not self.is_running:
            raise RuntimeError("Sandbox is not running")

        if not self.config.network_enabled:
            raise RuntimeError(
                "Dynamic mounts require networking (cannot be used with network=False). "
                "network=False disables the VM network interface."
            )

        # Keep validation and registration together across the guest mount request.
        async with self._mount_lock:
            boot = self._boot_mounts if self._boot_mounts_initialized else self.config.mounts
            candidate = Mount(os.fspath(host), guest, readonly)
            host_str = validate_mounts([*boot, *self._dynamic_mounts, candidate])[-1]
            server = self._ensure_smb_server()
            share_name = server.add_share(host_str, readonly)
            try:
                await self._mount_cifs_share(share_name, guest, readonly)
            except BaseException:
                server.remove_share(share_name)
                raise

            handle = MountHandle(
                host=host_str,
                guest=guest,
                readonly=readonly,
                _share_name=share_name,
            )
            self._dynamic_mounts.append(handle)
            return handle

    async def mount(
        self, host: str | os.PathLike[str], guest: str, readonly: bool = False
    ) -> MountHandle:
        """Mount a host directory into the running sandbox.

        Equivalent to ``await sb.mounts.mount(host, guest, readonly=readonly)``.
        Prefer ``sb.mounts.mount(...)`` when using ``async with`` for scoped cleanup.
        The same host path and permission rules as :class:`Mount` apply.
        """
        return await self._mount_dynamic(host, guest, readonly=readonly)

    async def unmount(self, handle: MountHandle) -> None:
        """Unmount a previously mounted CIFS directory.

        Args:
            handle: The MountHandle returned by ``mount()`` or ``sb.mounts.list()``.
        """
        if not handle._share_name:
            raise RuntimeError(
                f"Mount at {handle.guest!r} is a boot-time virtio-9p mount and cannot be "
                "unmounted at runtime."
            )

        ok, error = await self._guest_unmount(handle.guest)
        if not ok:
            logger.warning("umount %s failed: %s", handle.guest, error)

        if self._smb_server is not None:
            self._smb_server.remove_share(handle._share_name)

        if handle in self._dynamic_mounts:
            self._dynamic_mounts.remove(handle)
        boot_mounts: list[MountHandle] | None = getattr(self, "_boot_mounts", None)
        if boot_mounts is not None and handle in boot_mounts:
            boot_mounts.remove(handle)

    @property
    def active_mounts(self) -> list[MountHandle]:
        """List currently active dynamic mounts."""
        return list(self._dynamic_mounts)

    # ------------------------------------------------------------------
    # Cleanup
    # ------------------------------------------------------------------

    async def _cleanup_mounts(self) -> list[tuple[str, Exception]]:
        """Stop SMB server if running. Returns list of (component, error) pairs."""
        from ._lifecycle import _join_executor_mandatory

        errors: list[tuple[str, Exception]] = []
        self._mount_cleanup_errors = []
        caller_cancel: asyncio.CancelledError | None = None

        # Unmount dynamic mounts in guest (best-effort; stop early if cancelled
        # because QEMU is about to be terminated anyway).
        for handle in reversed(self._dynamic_mounts):
            try:
                await self._guest_unmount(handle.guest)
            except asyncio.CancelledError as exc:
                if caller_cancel is None:
                    caller_cancel = exc
                break
            except Exception as exc:
                logger.debug(
                    "Ignoring guest unmount error for %s during cleanup: %s",
                    handle.guest,
                    exc,
                )
        self._dynamic_mounts.clear()
        boot_mounts: list[MountHandle] | None = getattr(self, "_boot_mounts", None)
        if boot_mounts is not None:
            boot_mounts.clear()
        self._boot_mounts_initialized = False

        # Stop SMB server off-loop so worker thread joins cannot stall the
        # asyncio event loop for other sandboxes or timers. Use a shielded
        # executor future so direct task cancellation cannot drop SMB teardown.
        if self._smb_server is not None:
            smb_server = self._smb_server
            worker_err, exec_cancel = await _join_executor_mandatory(smb_server.stop)
            if exec_cancel is not None and caller_cancel is None:
                caller_cancel = exec_cancel
            if worker_err is not None:
                errors.append(("SMB server", worker_err))
                logger.warning("Failed to stop SMB server: %s", worker_err)
            if self._smb_server is smb_server:
                self._smb_server = None

        if caller_cancel is not None:
            self._mount_cleanup_errors = list(errors)
            raise caller_cancel
        return errors
