"""Persisted save/load operations for the Sandbox class.

Saving uses QMP blockdev-snapshot-sync:
  1. Guest sync via guest agent — flush filesystem buffers.
  2. Flush QEMU block layer — ensure host qcow2 is fully up-to-date.
  3. QMP blockdev-snapshot-sync — QEMU atomically pivots writes to a new
     overlay; the old overlay is left frozen and consistent.
  4. Write the frozen overlay chain to a save directory.

Saving leaves the VM running and replaces any previous save at the destination.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import logging
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any, Literal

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

_AUTO_SAVE_NETWORK_LOCK_TIMEOUT: contextvars.ContextVar[float | None] = contextvars.ContextVar(
    "_auto_save_network_lock_timeout", default=None
)


@contextlib.asynccontextmanager
async def _acquire_network_lock(lock: Any, timeout: float | None) -> AsyncIterator[bool]:
    """Acquire an optional ``asyncio.Lock`` with an optional shutdown timeout."""
    if not isinstance(lock, asyncio.Lock):
        yield False
        return
    if timeout is None:
        async with lock:
            yield True
        return
    acquire_timed = getattr(lock, "acquire_with_timeout", None)
    try:
        if acquire_timed is not None:
            await acquire_timed(timeout)
        else:
            async with asyncio.timeout(timeout):
                await lock.acquire()
    except TimeoutError as exc:
        raise TimeoutError(
            "Timed out waiting for active network mutation to finish before saving"
        ) from exc
    try:
        yield True
    finally:
        lock.release()


async def _capture_save_network(
    netstack: Any,
    config: SandboxConfig,
    *,
    locked: bool,
) -> tuple[NetworkPolicy | Literal[False], list[Forward]]:
    """Snapshot the active network policy and forwards from ``quicksand-net``."""
    if netstack is None:
        return config.network, list(config.port_forwards)
    snapshot_fn = (
        netstack._snapshot_locked
        if locked and hasattr(netstack, "_snapshot_locked")
        else netstack.snapshot
    )
    snap = await snapshot_fn()
    return snap.policy, [b.to_forward() for b in snap.forwards]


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
        state is saved — no RAM state is included. Load the save with
        ``Sandbox.load("save-name")`` on a machine with the same backing image.

        Args:
            name: Single name without a leading dot (e.g. ``"my-env"``) or
                explicit path (e.g. ``"./my-env"``). Saving replaces the
                destination directory.
            workspace: Parent directory for named saves in this call. Defaults
                to ``$QUICKSAND_HOME/sandboxes/``. Ignored for explicit paths.
            compress: Compress overlay qcow2 files to reduce save size.
                Slower but produces smaller saves for distribution.
            delete_checkpoints: If True, delete all active in-session checkpoint
                snapshots before saving. If False (default) and snapshots exist,
                raises RuntimeError.

        Returns:
            SaveManifest with details about the saved state.

        Raises:
            ValueError: If the save name or destination is invalid.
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
        writer = SaveWriter(name, workspace=workspace)

        # Verify the backing disk QEMU booted from is still intact before
        # touching guest state or pivoting the overlay.
        expected_base_stats = getattr(self, "_base_disk_stats", None)
        _verify_live_base_unchanged(self._image, expected_base_stats)

        # Pre-flight check against the sidecar before touching guest state so
        # an unreachable sidecar fails cleanly without running guest sync/TRIM.
        lock_timeout = _AUTO_SAVE_NETWORK_LOCK_TIMEOUT.get()
        netstack = getattr(self, "_netstack", None)
        preflight_lock = getattr(netstack, "_control_lock", None) if netstack is not None else None
        async with _acquire_network_lock(preflight_lock, lock_timeout) as locked:
            await _capture_save_network(netstack, self.config, locked=locked)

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

        # Capture the live network policy and forwards under the netstack
        # mutation lock and hold it across block flush and the QMP disk pivot
        # so concurrent network mutations during sync or checkpoint deletion are
        # reflected in the manifest and mutations after capture cannot race
        # ahead of the snapshot pivot.
        netstack = getattr(self, "_netstack", None)
        pivot_lock = getattr(netstack, "_control_lock", None) if netstack is not None else None
        save_arch = (
            str(Architecture.from_str(self._image.guest_arch))
            if self._image.guest_arch
            else str(_detect_architecture())
        )
        base = self._image.chain[0]
        base_path = str(self._image.local_dir) if self._image.local_dir is not None else None

        async with _acquire_network_lock(pivot_lock, lock_timeout) as pivot_locked:
            active_network, active_port_forwards = await _capture_save_network(
                netstack, self.config, locked=pivot_locked
            )

            # Validate the materialized save config and manifest BEFORE flushing
            # or pivoting the VM disk so validation errors never leave QEMU pivoted.
            save_config = SandboxConfig.model_validate(
                {
                    **{name: getattr(self.config, name) for name in SandboxConfig.model_fields},
                    "image": self._image.name,
                    "mounts": [],
                    "network": active_network,
                    "port_forwards": active_port_forwards,
                }
            )
            draft_manifest = SaveManifest(
                version=SAVE_VERSION,
                config=save_config,
                arch=save_arch,
                base_sha256="0" * 64,
                base_source=self._image.source,
                base_path=base_path,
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
        chain = self._overlay_manager.get_overlay_chain(snapshot_overlay, base)
        backing_files = [base, *chain[:-1]] if chain else []

        base_sha256 = await asyncio.to_thread(_sha256_disk, base)
        # Re-check the base disk after hashing so a concurrent rebuild or
        # package replacement during save cannot slip in.
        _verify_live_base_unchanged(self._image, expected_base_stats)

        manifest = draft_manifest.model_copy(update={"base_sha256": base_sha256})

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
        """Check a save's manifest and overlays without resolving its backing disk.

        Args:
            path: Directory path, not a managed name. For a named save, pass
                ``quicksand_home() / "sandboxes" / name``.

        Returns:
            SaveManifest if valid.

        Raises:
            FileNotFoundError: If save path doesn't exist.
            ValueError: If save is invalid.
        """
        from ..qemu.image_resolver import ImageResolver

        save_path = Path(path).expanduser()
        if not save_path.exists():
            raise FileNotFoundError(f"Save not found: {save_path}")

        return ImageResolver().validate_save(save_path)
