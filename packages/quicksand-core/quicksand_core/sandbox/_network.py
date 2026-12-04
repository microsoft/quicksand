"""Network policy controller & mixin — live policy updates, dynamic ingress, and audit events."""

from __future__ import annotations

import contextlib

from .._types import IngressBinding, IngressRule, NetworkEvent, NetworkPolicy
from ..host.netstack import HostNetStack
from ._protocol import _SandboxProtocol


class NetworkController:
    """Runtime controller for a sandbox's host-enforced network policy (``sb.network``)."""

    def __init__(self, sandbox: _SandboxProtocol) -> None:
        self._sandbox = sandbox

    def _require_netstack(self) -> HostNetStack:
        if not self._sandbox.config.network.enabled:
            raise RuntimeError(
                "Network API is unavailable when network=NetworkPolicy.NONE "
                "(sandbox has no network interface)."
            )
        if self._sandbox._netstack is None or not self._sandbox.is_running:
            raise RuntimeError("Network API requires the sandbox to be running.")
        return self._sandbox._netstack

    def _sync_config_network(self) -> None:
        """Keep ``sandbox.config.network`` and ``port_forwards`` aligned with live state."""
        netstack = self._sandbox._netstack
        if netstack is None:
            return
        updates: dict[str, object] = {}
        with contextlib.suppress(RuntimeError):
            updates["network"] = netstack.policy
        port_forward_ids = getattr(self._sandbox, "_port_forward_ids", None)
        active_extra_ids = getattr(netstack, "active_extra_ingress_ids", None)
        if (
            port_forward_ids is not None
            and active_extra_ids is not None
            and getattr(netstack, "has_uncertain_extra_ingress", False) is not True
        ):
            updates["port_forwards"] = [
                fwd for rid, fwd in port_forward_ids if rid is None or rid in active_extra_ids
            ]
        if updates:
            self._sandbox.config = self._sandbox.config.model_copy(update=updates)

    @property
    def policy(self) -> NetworkPolicy:
        """The currently active :class:`NetworkPolicy`.

        Raises :class:`RuntimeError` if a prior update did not receive a
        definitive response from ``quicksand-net``; await
        :meth:`refresh_policy` or :meth:`update` to reconcile.
        """
        if self._sandbox._netstack is not None:
            return self._sandbox._netstack.policy
        return self._sandbox.config.network

    async def refresh_policy(self) -> NetworkPolicy:
        """Query ``quicksand-net`` and reconcile local policy state (read-only)."""
        try:
            return await self._require_netstack().refresh_policy()
        finally:
            self._sync_config_network()

    async def update(self, policy: NetworkPolicy) -> None:
        """Replace active egress rules (revoking disallowed flows) and reconcile policy ingress.

        Egress rules are swapped atomically first; policy-declared ingress
        changes are reconciled afterward. If an ingress bind or transport step
        fails mid-update, the new egress rules remain active and removed
        listeners are not automatically restored — inspect :meth:`list_ingress`
        or :meth:`refresh_policy` and re-apply :meth:`update` to converge.
        """
        if not policy.enabled:
            raise ValueError(
                "Cannot switch a running sandbox to NetworkPolicy.NONE (the VM NIC cannot be "
                "unplugged at runtime); use NetworkPolicy.MOUNTS_ONLY to block all egress."
            )
        try:
            await self._require_netstack().update_policy(policy)
        finally:
            self._sync_config_network()

    async def add_ingress(self, rule: IngressRule) -> IngressBinding:
        """Bind a new host-to-guest ingress port forward at runtime."""
        try:
            return await self._require_netstack().add_ingress(rule)
        finally:
            self._sync_config_network()

    async def remove_ingress(self, rule_id: str) -> None:
        """Close and remove a dynamic or static ingress listener by ID."""
        try:
            await self._require_netstack().remove_ingress(rule_id)
        finally:
            self._sync_config_network()

    async def list_ingress(self) -> list[IngressBinding]:
        """List active host-to-guest ingress listeners."""
        return await self._require_netstack().list_ingress()

    async def events(self) -> list[NetworkEvent]:
        """Return recent policy decision audit events recorded by ``quicksand-net``."""
        return await self._require_netstack().get_events()


class _NetworkMixin(_SandboxProtocol):
    """Mixin exposing :attr:`Sandbox.network` for runtime network policy control."""

    @property
    def network(self) -> NetworkController:
        """Runtime controller for the sandbox's host-enforced network policy."""
        return NetworkController(self)
