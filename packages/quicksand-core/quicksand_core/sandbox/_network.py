"""Network policy controller & mixin — live egress, ingress, forwards, and audit events."""

from __future__ import annotations

import builtins
import contextlib
from collections.abc import Awaitable, Callable, Generator, Sequence
from types import TracebackType
from typing import Generic, Literal, TypeVar, overload

from .._types import (
    Egress,
    Endpoint,
    Forward,
    ForwardBinding,
    Ingress,
    NetworkEvent,
    NetworkPolicy,
    NetworkProtocol,
)
from ..host.netstack import HostNetStack, NetStackSnapshot
from ._protocol import _SandboxProtocol

_T = TypeVar("_T")


class _ScopedMutation(Generic[_T]):
    """Awaitable + async context manager returned by ``allow`` / ``deny`` / ``add``.

    - ``val = await controller.allow(...)`` applies the change permanently (until
      explicitly removed or cleared).
    - ``async with controller.allow(...) as val:`` applies on entry and removes
      on exit (ignoring already-removed entries if the user removed/cleared them
      inside the block).
    """

    def __init__(
        self,
        apply_fn: Callable[[], Awaitable[_T]],
        revert_fn: Callable[[_T], Awaitable[None]],
    ) -> None:
        self._apply = apply_fn
        self._revert = revert_fn
        self._value: _T | None = None

    def __await__(self) -> Generator[object, None, _T]:
        return self._apply().__await__()

    async def __aenter__(self) -> _T:
        self._value = await self._apply()
        return self._value

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._value is not None:
            val = self._value
            self._value = None
            await self._revert(val)


def _remove_first(
    rules: tuple[Egress | Ingress, ...],
    target: Egress | Ingress,
) -> tuple[Egress | Ingress, ...]:
    out = list(rules)
    try:
        out.remove(target)
    except ValueError as exc:
        raise ValueError(f"Rule is not present in policy: {target!r}") from exc
    return tuple(out)


class EgressController:
    """Live outbound firewall controller (``sb.network.egress``)."""

    def __init__(self, require_netstack: Callable[[], HostNetStack]) -> None:
        self._require_netstack = require_netstack

    def _add(self, rule: Egress) -> _ScopedMutation[Egress]:
        async def _apply() -> Egress:
            await self._require_netstack().mutate_policy(
                lambda p: p.model_copy(update={"rules": (rule, *p.rules)})
            )
            return rule

        async def _revert(added: Egress) -> None:
            with contextlib.suppress(ValueError):
                await self.remove(added)

        return _ScopedMutation(_apply, _revert)

    def allow(
        self,
        *targets: str,
        domains: Sequence[str] = (),
        cidrs: Sequence[str] = (),
        ports: int | Sequence[int] = (),
        protocol: NetworkProtocol | Literal["any", "tcp", "udp"] = NetworkProtocol.ANY,
    ) -> _ScopedMutation[Egress]:
        """Allow outbound traffic matching *targets* (supports ``await`` and ``async with``)."""
        rule = Egress.allow(*targets, domains=domains, cidrs=cidrs, ports=ports, protocol=protocol)
        return self._add(rule)

    def deny(
        self,
        *targets: str,
        domains: Sequence[str] = (),
        cidrs: Sequence[str] = (),
        ports: int | Sequence[int] = (),
        protocol: NetworkProtocol | Literal["any", "tcp", "udp"] = NetworkProtocol.ANY,
    ) -> _ScopedMutation[Egress]:
        """Deny outbound traffic matching *targets* (supports ``await`` and ``async with``)."""
        rule = Egress.deny(*targets, domains=domains, cidrs=cidrs, ports=ports, protocol=protocol)
        return self._add(rule)

    async def list(self) -> builtins.list[Egress]:
        """Return currently active :class:`Egress` rules in evaluation order."""
        snap = await self._require_netstack().refresh()
        return builtins.list(snap.policy.egress)

    async def remove(self, rule: Egress) -> None:
        """Remove a matching :class:`Egress` rule by value (raises ``ValueError`` if absent)."""
        if not isinstance(rule, Egress):
            raise TypeError(f"Expected Egress rule, got {type(rule).__name__}")
        await self._require_netstack().mutate_policy(
            lambda p: p.model_copy(update={"rules": _remove_first(p.rules, rule)})
        )

    async def clear(self) -> None:
        """Remove all :class:`Egress` rules while preserving :class:`Ingress` rules."""
        await self._require_netstack().mutate_policy(
            lambda p: p.model_copy(
                update={"rules": tuple(r for r in p.rules if not isinstance(r, Egress))}
            )
        )


class IngressController:
    """Live inbound caller-CIDR firewall controller (``sb.network.ingress``)."""

    def __init__(self, require_netstack: Callable[[], HostNetStack]) -> None:
        self._require_netstack = require_netstack

    def _add(self, rule: Ingress) -> _ScopedMutation[Ingress]:
        async def _apply() -> Ingress:
            await self._require_netstack().mutate_policy(
                lambda p: p.model_copy(update={"rules": (rule, *p.rules)})
            )
            return rule

        async def _revert(added: Ingress) -> None:
            with contextlib.suppress(ValueError):
                await self.remove(added)

        return _ScopedMutation(_apply, _revert)

    def allow(
        self,
        *cidrs: str,
        ports: int | Sequence[int] = (),
        protocol: NetworkProtocol | Literal["any", "tcp", "udp"] = NetworkProtocol.ANY,
    ) -> _ScopedMutation[Ingress]:
        """Allow inbound callers matching *cidrs* (supports ``await`` and ``async with``)."""
        rule = Ingress.allow(*cidrs, ports=ports, protocol=protocol)
        return self._add(rule)

    def deny(
        self,
        *cidrs: str,
        ports: int | Sequence[int] = (),
        protocol: NetworkProtocol | Literal["any", "tcp", "udp"] = NetworkProtocol.ANY,
    ) -> _ScopedMutation[Ingress]:
        """Deny inbound callers matching *cidrs* (supports ``await`` and ``async with``)."""
        rule = Ingress.deny(*cidrs, ports=ports, protocol=protocol)
        return self._add(rule)

    async def list(self) -> builtins.list[Ingress]:
        """Return currently active :class:`Ingress` rules in evaluation order."""
        snap = await self._require_netstack().refresh()
        return builtins.list(snap.policy.ingress)

    async def remove(self, rule: Ingress) -> None:
        """Remove a matching :class:`Ingress` rule by value (raises ``ValueError`` if absent)."""
        if not isinstance(rule, Ingress):
            raise TypeError(f"Expected Ingress rule, got {type(rule).__name__}")
        await self._require_netstack().mutate_policy(
            lambda p: p.model_copy(update={"rules": _remove_first(p.rules, rule)})
        )

    async def clear(self) -> None:
        """Remove all :class:`Ingress` rules while preserving :class:`Egress` rules."""
        await self._require_netstack().mutate_policy(
            lambda p: p.model_copy(
                update={"rules": tuple(r for r in p.rules if not isinstance(r, Ingress))}
            )
        )


class ForwardsController:
    """Live host <-> guest port forwarding controller (``sb.network.forwards``)."""

    def __init__(self, require_netstack: Callable[[], HostNetStack]) -> None:
        self._require_netstack = require_netstack

    def _bind(self, binding: ForwardBinding) -> ForwardBinding:
        return binding._bind_closer(self.remove)

    @overload
    def add(self, forward: Forward, /) -> _ScopedMutation[ForwardBinding]: ...

    @overload
    def add(
        self,
        src: Endpoint,
        dst: Endpoint,
        /,
        *,
        protocol: Literal["tcp", "udp"] = "tcp",
        id: str = "",
    ) -> _ScopedMutation[ForwardBinding]: ...

    def add(
        self,
        first: Forward | Endpoint,
        dst: Endpoint | None = None,
        /,
        *,
        protocol: Literal["tcp", "udp"] = "tcp",
        id: str = "",
    ) -> _ScopedMutation[ForwardBinding]:
        """Add a live host <-> guest port forward (supports ``await`` and ``async with``)."""
        if isinstance(first, Forward):
            if dst is not None:
                raise TypeError("Pass either Forward(...) or (src, dst), not both")
            fwd = first
        else:
            if dst is None:
                raise TypeError("forwards.add(src, dst) requires both src and dst endpoints")
            fwd = Forward(first, dst, protocol=protocol, id=id)

        async def _apply() -> ForwardBinding:
            binding = await self._require_netstack().add_forward(fwd)
            return self._bind(binding)

        async def _revert(added: ForwardBinding) -> None:
            with contextlib.suppress(KeyError):
                await self.remove(added)

        return _ScopedMutation(_apply, _revert)

    async def list(self) -> builtins.list[ForwardBinding]:
        """Return currently active user forwards (both host->guest and guest->host)."""
        bindings = await self._require_netstack().list_forwards()
        return [self._bind(b) for b in bindings]

    async def remove(self, binding_or_id: ForwardBinding | str) -> None:
        """Close and remove a forward by :class:`ForwardBinding` or ID."""
        forward_id = (
            binding_or_id.id if isinstance(binding_or_id, ForwardBinding) else binding_or_id
        )
        await self._require_netstack().remove_forward(forward_id)

    async def clear(self) -> None:
        """Atomically remove all user forwards (preserving internal SMB/agent channels)."""
        await self._require_netstack().clear_forwards()


class NetworkController:
    """Runtime controller for a sandbox's host-enforced networking (``sb.network``)."""

    def __init__(self, sandbox: _SandboxProtocol) -> None:
        self._sandbox = sandbox
        self.egress = EgressController(self._require_netstack)
        self.ingress = IngressController(self._require_netstack)
        self.forwards = ForwardsController(self._require_netstack)

    def _require_netstack(self) -> HostNetStack:
        if not self._sandbox.config.network.enabled:
            raise RuntimeError(
                "Network API is unavailable when network=NetworkPolicy.NONE "
                "(sandbox has no network interface)."
            )
        if self._sandbox._netstack is None or not self._sandbox.is_running:
            raise RuntimeError("Network API requires the sandbox to be running.")
        return self._sandbox._netstack

    @property
    def policy(self) -> NetworkPolicy:
        """The currently active :class:`NetworkPolicy`."""
        if self._sandbox._netstack is not None:
            return self._sandbox._netstack.policy
        return self._sandbox.config.network

    async def refresh(self) -> NetStackSnapshot:
        """Query ``quicksand-net`` and reconcile local policy and forward state."""
        return await self._require_netstack().refresh()

    async def update(self, policy: NetworkPolicy) -> None:
        """Atomically replace active egress and ingress firewall rules."""
        if not policy.enabled:
            raise ValueError(
                "Cannot switch a running sandbox to NetworkPolicy.NONE (the VM NIC cannot be "
                "unplugged at runtime); use NetworkPolicy.MOUNTS_ONLY to block all egress."
            )
        await self._require_netstack().update_policy(policy)

    async def events(self, *, since: int = 0) -> list[NetworkEvent]:
        """Return policy decision audit events with ``seq > since``."""
        return await self._require_netstack().get_events(since=since)


class _NetworkMixin(_SandboxProtocol):
    """Mixin exposing :attr:`Sandbox.network` for runtime network policy control."""

    @property
    def network(self) -> NetworkController:
        """Runtime controller for the sandbox's host-enforced network policy."""
        return NetworkController(self)
