"""Network policy mixin — live policy updates, dynamic ingress, and audit events."""

from __future__ import annotations

from .._types import IngressBinding, IngressRule, NetworkEvent, NetworkPolicy
from ..host.netstack import HostNetStack
from ._protocol import _SandboxProtocol


class _NetworkMixin(_SandboxProtocol):
    """Mixin providing runtime control over a sandbox's host-enforced network policy."""

    def _require_netstack(self) -> HostNetStack:
        if self._netstack is None or not self.is_running:
            raise RuntimeError(
                "Network policy API requires SandboxConfig.network_policy to be set "
                "and the sandbox to be running."
            )
        return self._netstack

    async def update_network_policy(self, policy: NetworkPolicy) -> None:
        """Replace active egress rules (revoking disallowed flows) and reconcile policy ingress."""
        await self._require_netstack().update_policy(policy)

    async def add_ingress(self, rule: IngressRule) -> IngressBinding:
        """Bind a new host-to-guest ingress port forward at runtime."""
        return await self._require_netstack().add_ingress(rule)

    async def remove_ingress(self, rule_id: str) -> None:
        """Close and remove a dynamic or static ingress listener by ID."""
        await self._require_netstack().remove_ingress(rule_id)

    async def list_ingress(self) -> list[IngressBinding]:
        """List active host-to-guest ingress listeners."""
        return await self._require_netstack().list_ingress()

    async def get_network_events(self) -> list[NetworkEvent]:
        """Return recent policy decision audit events recorded by ``quicksand-net``."""
        return await self._require_netstack().get_events()
