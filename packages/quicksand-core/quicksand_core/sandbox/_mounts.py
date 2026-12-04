"""Mount mixin — host-guest filesystem mounting operations for the Sandbox class.

Boot-time mounts support two protocols:
- ``cifs`` (default): CIFS/SMB3 over ``quicksand-net``'s SMB guest forward
  (``10.0.2.100:445``). Hot-pluggable via mount()/unmount(). Requires an
  enabled ``NetworkPolicy`` (anything other than ``NetworkPolicy.NONE``).
- ``9p``: virtio-9p device configured at QEMU startup. No network required;
  works with ``NetworkPolicy.NONE``. Init-time only (not hot-pluggable).

The SMB server is lazily started only when CIFS mounts are present.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import shlex

from .._types import (
    AgentCapability,
    MountHandle,
    MountOptions,
    NetworkConstants,
    QuicksandGuestAgentMethod,
    Timeouts,
)
from ..host.smb import SMBServer, create_smb_server
from ._capabilities import agent_supports
from ._protocol import _SandboxProtocol

logger = logging.getLogger("quicksand.mounts")


class _MountMixin(_SandboxProtocol):
    """Mixin providing host-guest mount operations via CIFS.

    Supports both boot-time mounts (from config.mounts) and dynamic
    mounts via mount()/unmount() on a running sandbox.
    """

    @property
    def _sudo(self) -> str:
        """``"sudo "`` for packaged images, empty for pristine ones.

        Pristine images (booted with quicksand-kernel) run the agent as root
        and ship no sudo, so mount commands run bare there.
        """
        if self._image is not None and self._image.pristine:
            return ""
        return "sudo "

    @property
    def _native_mounts(self) -> bool:
        """True when the connected agent mounts via syscalls (no guest binaries)."""
        return agent_supports(self._agent_client, AgentCapability.MOUNT)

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
        """Unmount inside the guest, natively when supported, else via umount."""
        if self._native_mounts:
            response = await self._send_request(
                QuicksandGuestAgentMethod.UNMOUNT,
                {"target": target},
                timeout=Timeouts.MOUNT_OPERATION,
            )
            if "error" in response:
                return False, str(response["error"].get("message", response["error"]))
            return True, ""
        result = await self.execute(
            f"{self._sudo}umount {shlex.quote(target)}",
            timeout=Timeouts.MOUNT_OPERATION,
        )
        return result.exit_code == 0, result.stderr or result.stdout

    def _ensure_smb_server(self) -> SMBServer:
        """Lazily start the SMB server on first mount."""
        if self._smb_server is None:
            self._smb_server = create_smb_server(for_netstack=True)
            self._smb_server.start()
        return self._smb_server

    async def _mount_9p_share(self, tag: str, guest_path: str, readonly: bool) -> None:
        """Mount a virtio-9p share inside the guest."""
        if self._native_mounts:
            ok, error, _ = await self._guest_mount(
                tag, guest_path, "9p", "trans=virtio,version=9p2000.L", readonly
            )
            if not ok:
                raise RuntimeError(f"Failed to mount 9p share {tag} at {guest_path}: {error}")
            return
        await self.execute(
            f"{self._sudo}mkdir -p {shlex.quote(guest_path)}",
            timeout=Timeouts.MOUNT_OPERATION,
        )
        ro_opt = ",ro" if readonly else ""
        result = await self.execute(
            f"{self._sudo}mount -t 9p -o trans=virtio,version=9p2000.L{ro_opt}"
            f" {shlex.quote(tag)} {shlex.quote(guest_path)}",
            timeout=Timeouts.MOUNT_OPERATION,
        )
        if result.exit_code != 0:
            raise RuntimeError(
                f"Failed to mount 9p share {tag} at {guest_path}: {result.stderr or result.stdout}"
            )

    async def _mount_cifs_share(self, share_name: str, guest_path: str, readonly: bool) -> None:
        """Mount a single CIFS share inside the guest."""
        assert self._smb_server is not None

        if not self._native_mounts:
            await self.execute(
                f"{self._sudo}mkdir -p {shlex.quote(guest_path)}",
                timeout=Timeouts.MOUNT_OPERATION,
            )

        ro_opt = ",ro" if readonly else ""

        # All networked sandboxes forward guest 10.0.2.100:445 through
        # quicksand-net to the host SMB server (Unix socket on macOS/Linux,
        # loopback TCP on Windows), opening an independent host connection per
        # guest TCP stream on every platform.
        gateway = NetworkConstants.GUESTFWD_SMB_IP
        port = NetworkConstants.GUESTFWD_SMB_PORT

        username, password = self._smb_server.credentials
        cifs_opts = MountOptions.cifs_opts(username, password, share_socket=False)
        if not self._smb_server.supports_byte_range_locks:
            cifs_opts += ",nobrl"
        native = self._native_mounts
        source = f"//{gateway}/{share_name}"
        mount_cmd = (
            f"{self._sudo}mount -t cifs {shlex.quote(source)}"
            f" {shlex.quote(guest_path)}"
            f" -o {shlex.quote(cifs_opts)},port={port}{ro_opt}"
        )

        last_error = ""
        for attempt in range(MountOptions.MAX_RETRIES):
            retryable = True
            if native:
                ok, last_error, retryable = await self._guest_mount(
                    source, guest_path, "cifs", f"{cifs_opts},port={port}", readonly
                )
                if ok:
                    return
            else:
                result = await self.execute(mount_cmd, timeout=Timeouts.MOUNT_OPERATION)
                if result.exit_code == 0:
                    return
                last_error = result.stderr or result.stdout
                # Timeout on a mount command leaves the outcome ambiguous.
                if result.exit_code == -1 and "timed out" in last_error.lower():
                    retryable = False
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
            return

        cifs_mounts = [m for m in self.config.mounts if m.type == "cifs"]

        if cifs_mounts and not self.config.network.enabled:
            raise ValueError(
                "CIFS mounts require networking (cannot be used with NetworkPolicy.NONE). "
                "Use type='9p' for mounts with NetworkPolicy.NONE."
            )

        await asyncio.sleep(MountOptions.STABILIZATION_DELAY)

        server = self._ensure_smb_server() if cifs_mounts else None
        mounted_cifs: list[tuple[str, str]] = []  # (share_name, guest_path)
        mounted_9p: list[str] = []  # guest_paths (for rollback umount only)

        p9_idx = 0

        try:
            for mount in self.config.mounts:
                if mount.type == "cifs":
                    assert server is not None
                    share_name = server.add_share(mount.host, mount.readonly)
                    await self._mount_cifs_share(share_name, mount.guest, mount.readonly)
                    mounted_cifs.append((share_name, mount.guest))
                elif mount.type == "9p":
                    tag = f"pb9p{p9_idx}"
                    await self._mount_9p_share(tag, mount.guest, mount.readonly)
                    mounted_9p.append(mount.guest)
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

    # ------------------------------------------------------------------
    # Dynamic mount API
    # ------------------------------------------------------------------

    async def mount(
        self, host: str | os.PathLike[str], guest: str, readonly: bool = False
    ) -> MountHandle:
        """Mount a host directory into the running sandbox.

        Can be called any time after start(). Uses CIFS over QEMU slirp networking.

        Args:
            host: Absolute path to the host directory.
            guest: Path inside the guest where the directory will be mounted.
            readonly: Whether the mount should be read-only.

        Returns:
            A MountHandle that can be passed to unmount().

        Raises:
            RuntimeError: If the sandbox is not running, network is disabled,
                or the mount fails.
        """
        if not self.is_running:
            raise RuntimeError("Sandbox is not running")

        if not self.config.network.enabled:
            raise RuntimeError(
                "Dynamic mounts require networking (cannot be used with NetworkPolicy.NONE). "
                "NetworkPolicy.NONE disables networking entirely."
            )

        host_str = os.fspath(host)
        server = self._ensure_smb_server()
        share_name = server.add_share(host_str, readonly)

        try:
            await self._mount_cifs_share(share_name, guest, readonly)
        except Exception:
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

    async def unmount(self, handle: MountHandle) -> None:
        """Unmount a previously mounted directory.

        Args:
            handle: The MountHandle returned by mount().
        """
        ok, error = await self._guest_unmount(handle.guest)
        if not ok:
            logger.warning("umount %s failed: %s", handle.guest, error)

        if self._smb_server is not None:
            self._smb_server.remove_share(handle._share_name)

        if handle in self._dynamic_mounts:
            self._dynamic_mounts.remove(handle)

    @property
    def active_mounts(self) -> list[MountHandle]:
        """List currently active dynamic mounts."""
        return list(self._dynamic_mounts)

    # ------------------------------------------------------------------
    # Cleanup
    # ------------------------------------------------------------------

    async def _cleanup_mounts(self) -> list[tuple[str, Exception]]:
        """Stop SMB server if running. Returns list of (component, error) pairs."""
        errors: list[tuple[str, Exception]] = []

        # Unmount dynamic mounts in guest
        for handle in reversed(self._dynamic_mounts):
            with contextlib.suppress(Exception):
                await self._guest_unmount(handle.guest)
        self._dynamic_mounts.clear()

        # Stop SMB server
        if self._smb_server is not None:
            try:
                self._smb_server.stop()
            except Exception as e:
                errors.append(("SMB server", e))
                logger.warning("Failed to stop SMB server: %s", e)
            self._smb_server = None

        return errors
