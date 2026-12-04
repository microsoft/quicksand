"""Persisted save/load operations for the Sandbox class.

Saving uses QMP blockdev-snapshot-sync:
  1. Guest sync via guest agent — flush filesystem buffers.
  2. Flush QEMU block layer — ensure host qcow2 is fully up-to-date.
  3. QMP blockdev-snapshot-sync — QEMU atomically pivots writes to a new
     overlay; the old overlay is left frozen and consistent.
  4. Write the frozen overlay chain to a save directory.

QMP is always started alongside QEMU, so save() is always non-destructive.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from pathlib import Path
from typing import Any

from .._types import (
    FilePatterns,
    Forward,
    NetworkPolicy,
    ResolvedImage,
    SandboxConfig,
    SaveManifest,
)
from ._protocol import _SandboxProtocol

logger = logging.getLogger("quicksand.sandbox")


async def _capture_save_network(
    netstack: Any,
    config: SandboxConfig,
    port_forward_ids: list[tuple[str | None, Forward]] | None,
    *,
    locked: bool,
) -> tuple[NetworkPolicy, list[Forward]]:
    """Snapshot the active network policy and port forwards for a save manifest."""
    if netstack is not None and getattr(netstack, "has_uncertain_extra_ingress", False) is True:
        refresh_fn = (
            netstack._refresh_policy_locked
            if locked and hasattr(netstack, "_refresh_policy_locked")
            else netstack.refresh_policy
        )
        await refresh_fn()
        if getattr(netstack, "has_uncertain_extra_ingress", False) is True:
            raise RuntimeError(
                "Active host port forwards are uncertain after an unacknowledged "
                "remove_ingress(); await sb.network.update(...) or retry "
                "remove_ingress() to fence before saving."
            )
    active_network = netstack.policy if netstack is not None else config.network
    active_extra_ids = (
        getattr(netstack, "active_extra_ingress_ids", None) if netstack is not None else None
    )
    if active_extra_ids is not None and port_forward_ids is not None:
        active_port_forwards = [
            fwd for rid, fwd in port_forward_ids if rid is None or rid in active_extra_ids
        ]
    else:
        active_port_forwards = list(config.port_forwards)
    return active_network, active_port_forwards


def _verify_live_base_unchanged(
    image: ResolvedImage,
    expected_stats: dict[Path, tuple[int, int, int, int]] | tuple[int, int, int, int] | None,
) -> None:
    """Refuse saving if the backing disk the VM booted from was replaced or removed."""
    base = image.chain[0]
    expected_stat = expected_stats.get(base) if isinstance(expected_stats, dict) else expected_stats

    try:
        st = base.stat()
    except OSError as e:
        raise RuntimeError(
            f"Base image disk {base} was removed while this sandbox was running; "
            "refusing to save an overlay whose backing disk is no longer present."
        ) from e

    if expected_stat is not None:
        current_stat = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
        if current_stat != expected_stat:
            raise RuntimeError(
                f"Base image disk {base} was replaced while this sandbox was running; "
                "refusing to save an overlay against a different backing disk."
            )

    if image.local_dir is not None:
        public_qcow2 = image.local_dir / FilePatterns.LOCAL_IMAGE_QCOW2
        if not public_qcow2.exists() or public_qcow2.resolve() != base.resolve():
            raise RuntimeError(
                f"Local image '{image.name}' ({image.local_dir}) was rebuilt or removed while "
                "this sandbox was running; refusing to save an overlay against a replaced base."
            )


class _SaveMixin(_SandboxProtocol):
    """Mixin providing persisted save/load operations."""

    async def save(
        self,
        name: str,
        *,
        workspace: str | Path | None = None,
        compress: bool = False,
        delete_checkpoints: bool = False,
    ) -> SaveManifest:
        """Save the sandbox disk state to a directory.

        The sandbox keeps running after the save (hot save via QMP). Only disk
        state is saved — no RAM state is included. The saved directory can be
        shared and loaded on any machine via ``SandboxConfig(image="save-name")``.

        Args:
            name: Save name (e.g. "my-env"). Written to ``<workspace>/<name>/``.
            workspace: Parent directory for saves. Defaults to ``$CWD/.quicksand/``.
            compress: Compress overlay qcow2 files to reduce save size.
                Slower but produces smaller saves for distribution.
            delete_checkpoints: If True, delete all active in-session checkpoint
                snapshots before saving. If False (default) and snapshots exist,
                raises RuntimeError.

        Returns:
            SaveManifest with details about the saved state.

        Raises:
            RuntimeError: If sandbox is not running, has active checkpoint snapshots
                (when delete_checkpoints=False), or save fails.
        """
        if not self.is_running:
            raise RuntimeError("Cannot save a non-running sandbox")

        if self._qmp_client is None:
            raise RuntimeError(
                "QMP is not connected — cannot save a running sandbox. "
                "This should not happen; QMP is started automatically with the VM."
            )

        if self._qmp_checkpoints and not delete_checkpoints:
            tags = self._qmp_checkpoints
            raise RuntimeError(
                f"save() called with active checkpoint snapshots: {tags}. "
                "These snapshots will not be accessible after the save pivot. "
                "Pass delete_checkpoints=True to delete them before saving."
            )

        ws = Path(workspace) if workspace else None
        return await self._save(name, ws, compress, delete_checkpoints)

    async def _save(
        self,
        name: str,
        workspace: Path | None,
        compress: bool,
        delete_checkpoints: bool,
    ) -> SaveManifest:
        """Save using QMP blockdev-snapshot-sync — VM keeps running."""
        from ..host.arch import Architecture, _detect_architecture
        from ..qemu.image_resolver import SAVE_VERSION, _sha256_disk
        from ..qemu.save import SaveWriter

        assert self._overlay_path is not None
        assert self._temp_dir is not None
        assert self._image is not None

        # Verify the backing disk QEMU booted from is still intact before
        # touching guest state or pivoting the overlay.
        expected_base_stats = getattr(self, "_base_disk_stats", None)
        _verify_live_base_unchanged(self._image, expected_base_stats)

        # Pre-flight check under the netstack mutation lock before touching guest
        # state so a sandbox whose runtime policy or port forwards are already
        # uncertain fails cleanly without running guest sync/TRIM. Release the
        # lock during _guest_sync() so urgent policy updates are not blocked.
        netstack = getattr(self, "_netstack", None)
        preflight_lock = getattr(netstack, "_control_lock", None) if netstack is not None else None
        if isinstance(preflight_lock, asyncio.Lock):
            async with preflight_lock:
                await _capture_save_network(
                    netstack,
                    self.config,
                    getattr(self, "_port_forward_ids", None),
                    locked=True,
                )
        else:
            await _capture_save_network(
                netstack,
                self.config,
                getattr(self, "_port_forward_ids", None),
                locked=False,
            )

        # 1. Sync guest filesystem buffers and TRIM freed blocks so QEMU can
        #    deallocate qcow2 clusters.
        await self._guest_sync(timeout=60.0, trim=True)

        # 2. Delete checkpoint snapshots if requested (kept outside
        #    _control_lock so freeing RAM snapshots does not stall urgent
        #    sb.network.update() calls).
        if self._qmp_client is None:
            raise RuntimeError("QMP disconnected before snapshot pivot")
        if delete_checkpoints:
            for tag in self._qmp_checkpoints:
                logger.debug("Deleting checkpoint snapshot '%s' before save", tag)
                await self._qmp_client.execute(
                    "human-monitor-command",
                    **{"command-line": f"delvm {tag}"},
                )
            self._qmp_checkpoints.clear()

        # Capture the live network policy and port forwards under the netstack
        # mutation lock and hold it across block flush and the QMP disk pivot
        # so concurrent network updates/removals during sync or checkpoint
        # deletion are reflected in the manifest and mutations after capture
        # cannot race ahead of the snapshot pivot.
        netstack = getattr(self, "_netstack", None)
        pivot_lock = getattr(netstack, "_control_lock", None) if netstack is not None else None
        pivot_locked = isinstance(pivot_lock, asyncio.Lock)
        lock_cm: contextlib.AbstractAsyncContextManager[Any] = (
            pivot_lock if pivot_locked else contextlib.nullcontext()
        )
        async with lock_cm:
            active_network, active_port_forwards = await _capture_save_network(
                netstack,
                self.config,
                getattr(self, "_port_forward_ids", None),
                locked=pivot_locked,
            )

            # 3. Flush QEMU block layer.
            if self._qmp_client is None:
                raise RuntimeError("QMP disconnected before snapshot pivot")
            logger.debug("Flushing QEMU block layer for drive0 before snapshot pivot")
            await self._qmp_client.execute(
                "human-monitor-command",
                **{"command-line": 'qemu-io drive0 "flush"'},
            )

            # 4. QMP atomic pivot — VM continues on a new overlay.
            snapshot_overlay = self._overlay_path
            new_overlay = self._temp_dir / f"overlay-{time.time_ns()}.qcow2"

            await self._qmp_client.execute(
                "blockdev-snapshot-sync",
                device="drive0",
                **{"snapshot-file": str(new_overlay)},
                format="qcow2",
                mode="absolute-paths",
            )
            self._overlay_path = new_overlay

        # 5. Collect the overlay chain above the base disk. Track each overlay's
        #    backing file so compress can pass -B to qemu-img convert (preserving
        #    the chain instead of flattening it).
        assert self._overlay_manager is not None
        base = self._image.chain[0]
        chain = self._overlay_manager.get_overlay_chain(snapshot_overlay, base)
        backing_files = [base, *chain[:-1]] if chain else []

        save_config = self.config.model_copy(
            update={
                "image": self._image.name,
                "mounts": [],
                "network": active_network,
                "port_forwards": active_port_forwards,
            }
        )
        save_arch = (
            str(Architecture.from_str(self._image.guest_arch))
            if self._image.guest_arch
            else str(_detect_architecture())
        )
        base_sha256 = await asyncio.to_thread(_sha256_disk, base)
        # Re-check the base disk after hashing so a concurrent rebuild or
        # package replacement during save cannot slip in.
        _verify_live_base_unchanged(self._image, expected_base_stats)

        manifest = SaveManifest(
            version=SAVE_VERSION,
            config=save_config,
            arch=save_arch,
            base_sha256=base_sha256,
            base_source=self._image.source,
            base_path=str(self._image.local_dir) if self._image.local_dir is not None else None,
        )

        writer = SaveWriter(name, workspace=workspace)
        qemu_img = self._overlay_manager._qemu_img if compress else None
        return writer.write(
            overlay_chain=chain,
            manifest=manifest,
            compress=compress,
            qemu_img=qemu_img,
            backing_files=backing_files if compress else None,
        )

    @staticmethod
    def validate_save(path: str | Path) -> SaveManifest:
        """Validate a save without loading it.

        Args:
            path: Path to the save directory.

        Returns:
            SaveManifest if valid.

        Raises:
            FileNotFoundError: If save path doesn't exist.
            ValueError: If save is invalid.
        """
        from ..qemu.image_resolver import ImageResolver

        save_path = Path(path)
        if not save_path.exists():
            raise FileNotFoundError(f"Save not found: {save_path}")

        return ImageResolver().validate_save(save_path)
