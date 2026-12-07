"""Network policy & port-forwarding controllers and mixin.

Separates two orthogonal runtime surfaces:
- ``sb.network`` (:class:`NetworkController`): live firewall rules
  (``egress``, ``ingress``, ``update``, ``refresh``, ``events``).
- ``sb.port_forwards`` (:class:`PortForwardsController`): live host <-> guest
  port wiring (``add``, ``list``, ``remove``, ``clear``).
"""

from __future__ import annotations

import asyncio
import builtins
import contextlib
from collections.abc import Callable, Coroutine, Generator, Sequence
from types import TracebackType
from typing import Any, Generic, Literal, TypeVar, overload

from .._types import (
    Egress,
    Endpoint,
    Forward,
    ForwardBinding,
    Ingress,
    NetworkEvent,
    NetworkPolicy,
    NetworkProtocol,
    NetworkTarget,
)
from ..host.netstack import HostNetStack, NetStackSnapshot
from ._lifecycle import _shield_anyio_cancellation, _wait_task_done
from ._protocol import _SandboxProtocol

_T = TypeVar("_T")
_H = TypeVar("_H")


async def _await_shielded(
    task: asyncio.Task[Any],
    *,
    initial_cancel: asyncio.CancelledError | None = None,
) -> Any:
    """Await *task* to completion even under AnyIO or repeated cancellations."""
    first_cancel: asyncio.CancelledError | None = initial_cancel
    while not task.done():
        try:
            if first_cancel is not None:
                with _shield_anyio_cancellation():
                    await _wait_task_done(task)
            else:
                await _wait_task_done(task)
        except asyncio.CancelledError as exc:
            if first_cancel is None:
                first_cancel = exc
    if first_cancel is not None:
        with contextlib.suppress(BaseException):
            task.exception()
        raise first_cancel
    return task.result()


class _ScopedMutation(Generic[_T, _H]):
    """Awaitable + async context manager returned by ``allow`` / ``deny`` / ``add``.

    - ``val = await controller.allow(...)`` applies the change permanently (until
      explicitly removed or cleared).
    - ``async with controller.allow(...) as val:`` applies on entry and removes
      only the specific occurrence added on entry (ignoring entries already
      removed/cleared/replaced inside the block). Both entry and exit are
      cancellation-safe so an ``asyncio.CancelledError`` cannot leak a rule or
      forward on the sidecar.
    """

    def __init__(
        self,
        apply_fn: Callable[[bool], Coroutine[Any, Any, tuple[_T, _H]]],
        revert_fn: Callable[[_H], Coroutine[Any, Any, None]],
    ) -> None:
        self._apply = apply_fn
        self._revert = revert_fn
        self._handle: _H | None = None
        self._active = False

    async def _run_permanent(self) -> _T:
        val, _ = await self._apply(False)
        return val

    def __await__(self) -> Generator[object, None, _T]:
        return self._run_permanent().__await__()

    async def __aenter__(self) -> _T:
        if self._active:
            raise RuntimeError(
                "Scoped network mutation is already active; "
                "create a new mutation for nested scopes."
            )
        self._active = True
        apply_task = asyncio.create_task(self._apply(True))
        try:
            await _wait_task_done(apply_task)
            val, handle = apply_task.result()
        except asyncio.CancelledError:

            async def _rollback() -> None:
                try:
                    _, handle = await apply_task
                except (Exception, asyncio.CancelledError):
                    return
                with contextlib.suppress(Exception, asyncio.CancelledError):
                    await self._revert(handle)

            rb_task = asyncio.create_task(_rollback())
            try:
                while not rb_task.done():
                    try:
                        with _shield_anyio_cancellation():
                            await _wait_task_done(rb_task)
                    except asyncio.CancelledError:
                        # Keep waiting until rollback finishes; original cancel re-raises below.
                        continue
                if not rb_task.cancelled():
                    rb_task.exception()
            finally:
                self._active = False
            raise
        except BaseException:
            self._active = False
            raise
        self._handle = handle
        return val

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._handle is None:
            self._active = False
            return
        handle = self._handle
        revert_task = asyncio.create_task(self._revert(handle))
        try:
            await _await_shielded(
                revert_task,
                initial_cancel=exc if isinstance(exc, asyncio.CancelledError) else None,
            )
        finally:
            self._active = False
            if (
                revert_task.done()
                and not revert_task.cancelled()
                and revert_task.exception() is None
            ):
                self._handle = None


class EgressController:
    """Live outbound firewall controller (``sb.network.egress``)."""

    def __init__(
        self,
        require_netstack: Callable[[], HostNetStack],
        current_netstack: Callable[[], HostNetStack | None],
    ) -> None:
        self._require_netstack = require_netstack
        self._current_netstack = current_netstack

    def _add(self, rule: Egress) -> _ScopedMutation[Egress, tuple[object, HostNetStack]]:
        async def _apply(scoped: bool) -> tuple[Egress, tuple[object, HostNetStack]]:
            owner = self._require_netstack()
            token = await owner.prepend_rule(rule, rollback_on_error=scoped)
            return rule, (token, owner)

        async def _revert(entry: tuple[object, HostNetStack]) -> None:
            token, owner = entry
            if self._current_netstack() is not owner:
                return
            await owner.remove_rule_token(token, defer_on_error=True)

        return _ScopedMutation(_apply, _revert)

    def allow(
        self,
        *items: str | NetworkTarget,
        domains: str | Sequence[str] = (),
        cidrs: str | NetworkTarget | Sequence[str | NetworkTarget] = (),
        ports: int | Sequence[int] = (),
        protocol: NetworkProtocol | Literal["any", "tcp", "udp"] = NetworkProtocol.ANY,
    ) -> _ScopedMutation[Egress, tuple[object, HostNetStack]]:
        """Allow outbound traffic matching *items* (supports ``await`` and ``async with``)."""
        rule = Egress.allow(
            *items,
            domains=domains,
            cidrs=cidrs,
            ports=ports,
            protocol=protocol,
        )
        return self._add(rule)

    def deny(
        self,
        *items: str | NetworkTarget,
        domains: str | Sequence[str] = (),
        cidrs: str | NetworkTarget | Sequence[str | NetworkTarget] = (),
        ports: int | Sequence[int] = (),
        protocol: NetworkProtocol | Literal["any", "tcp", "udp"] = NetworkProtocol.ANY,
    ) -> _ScopedMutation[Egress, tuple[object, HostNetStack]]:
        """Deny outbound traffic matching *items* (supports ``await`` and ``async with``)."""
        rule = Egress.deny(
            *items,
            domains=domains,
            cidrs=cidrs,
            ports=ports,
            protocol=protocol,
        )
        return self._add(rule)

    async def list(self) -> builtins.list[Egress]:
        """Return currently active :class:`Egress` rules in evaluation order."""
        snap = await self._require_netstack().refresh()
        return builtins.list(snap.policy.egress)

    async def remove(self, rule: Egress) -> None:
        """Remove a matching :class:`Egress` rule by value (raises ``ValueError`` if absent)."""
        if not isinstance(rule, Egress):
            raise TypeError(f"Expected Egress rule, got {type(rule).__name__}")
        await self._require_netstack().remove_rule(rule)

    async def clear(self) -> None:
        """Remove all :class:`Egress` rules while preserving :class:`Ingress` rules."""
        await self._require_netstack().clear_rules(Egress)


class IngressController:
    """Live inbound caller-CIDR firewall controller (``sb.network.ingress``)."""

    def __init__(
        self,
        require_netstack: Callable[[], HostNetStack],
        current_netstack: Callable[[], HostNetStack | None],
    ) -> None:
        self._require_netstack = require_netstack
        self._current_netstack = current_netstack

    def _add(self, rule: Ingress) -> _ScopedMutation[Ingress, tuple[object, HostNetStack]]:
        async def _apply(scoped: bool) -> tuple[Ingress, tuple[object, HostNetStack]]:
            owner = self._require_netstack()
            token = await owner.prepend_rule(rule, rollback_on_error=scoped)
            return rule, (token, owner)

        async def _revert(entry: tuple[object, HostNetStack]) -> None:
            token, owner = entry
            if self._current_netstack() is not owner:
                return
            await owner.remove_rule_token(token, defer_on_error=True)

        return _ScopedMutation(_apply, _revert)

    def allow(
        self,
        *cidrs: str,
        ports: int | Sequence[int] = (),
        protocol: NetworkProtocol | Literal["any", "tcp", "udp"] = NetworkProtocol.ANY,
    ) -> _ScopedMutation[Ingress, tuple[object, HostNetStack]]:
        """Allow inbound callers matching *cidrs* (supports ``await`` and ``async with``)."""
        rule = Ingress.allow(*cidrs, ports=ports, protocol=protocol)
        return self._add(rule)

    def deny(
        self,
        *cidrs: str,
        ports: int | Sequence[int] = (),
        protocol: NetworkProtocol | Literal["any", "tcp", "udp"] = NetworkProtocol.ANY,
    ) -> _ScopedMutation[Ingress, tuple[object, HostNetStack]]:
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
        await self._require_netstack().remove_rule(rule)

    async def clear(self) -> None:
        """Remove all :class:`Ingress` rules while preserving :class:`Egress` rules."""
        await self._require_netstack().clear_rules(Ingress)


class PortForwardsController:
    """Live host <-> guest port forwarding controller (``sb.port_forwards``)."""

    def __init__(
        self,
        require_netstack: Callable[[], HostNetStack],
        current_netstack: Callable[[], HostNetStack | None],
    ) -> None:
        self._require_netstack = require_netstack
        self._current_netstack = current_netstack

    def _bind(self, binding: ForwardBinding, owner: HostNetStack) -> ForwardBinding:
        async def _close_binding(forward_id: str, token: object | None) -> None:
            if self._current_netstack() is not owner:
                return
            await owner.remove_forward_token(forward_id, token, missing_ok=True)

        return binding._bind_closer(_close_binding)

    @overload
    def add(
        self, forward: Forward, /
    ) -> _ScopedMutation[ForwardBinding, tuple[ForwardBinding, HostNetStack]]:
        pass

    @overload
    def add(
        self,
        src: Endpoint,
        dst: Endpoint,
        /,
        *,
        protocol: Literal["tcp", "udp"] = "tcp",
        id: str = "",
    ) -> _ScopedMutation[ForwardBinding, tuple[ForwardBinding, HostNetStack]]:
        pass

    def add(
        self,
        first: Forward | Endpoint,
        dst: Endpoint | None = None,
        /,
        *,
        protocol: Literal["tcp", "udp"] = "tcp",
        id: str = "",
    ) -> _ScopedMutation[ForwardBinding, tuple[ForwardBinding, HostNetStack]]:
        """Add a live host <-> guest port forward (supports ``await`` and ``async with``)."""
        if isinstance(first, Forward):
            if dst is not None:
                raise TypeError("Pass either Forward(...) or (src, dst), not both")
            fwd = first
        else:
            if dst is None:
                raise TypeError("port_forwards.add(src, dst) requires both src and dst endpoints")
            fwd = Forward(first, dst, protocol=protocol, id=id)

        async def _apply(
            scoped: bool,
        ) -> tuple[ForwardBinding, tuple[ForwardBinding, HostNetStack]]:
            owner = self._require_netstack()
            binding = await owner.add_forward(fwd, rollback_on_error=scoped)
            bound = self._bind(binding, owner)
            return bound, (bound, owner)

        async def _revert(entry: tuple[ForwardBinding, HostNetStack]) -> None:
            added, owner = entry
            if self._current_netstack() is not owner:
                return
            await owner.remove_forward_token(
                added.id, added._token, missing_ok=True, defer_on_error=True
            )

        return _ScopedMutation(_apply, _revert)

    async def list(self) -> builtins.list[ForwardBinding]:
        """Return currently active user forwards (both host->guest and guest->host)."""
        owner = self._require_netstack()
        bindings = await owner.list_forwards()
        return [self._bind(b, owner) for b in bindings]

    async def remove(self, binding_or_id: ForwardBinding | str) -> None:
        """Close and remove a forward by :class:`ForwardBinding` or ID."""
        if isinstance(binding_or_id, ForwardBinding) and binding_or_id._token is not None:
            await self._require_netstack().remove_forward_token(
                binding_or_id.id, binding_or_id._token, missing_ok=False
            )
            return
        forward_id = (
            binding_or_id.id if isinstance(binding_or_id, ForwardBinding) else binding_or_id
        )
        await self._require_netstack().remove_forward(forward_id)

    async def clear(self) -> None:
        """Atomically remove all user forwards (preserving internal SMB/agent channels)."""
        await self._require_netstack().clear_forwards()


def _sandbox_current_netstack(sandbox: _SandboxProtocol) -> HostNetStack | None:
    if not sandbox.config.network_enabled:
        return None
    if sandbox._netstack is None or not sandbox.is_running:
        return None
    return sandbox._netstack


def _sandbox_require_netstack(sandbox: _SandboxProtocol, *, surface: str) -> HostNetStack:
    if not sandbox.config.network_enabled:
        raise RuntimeError(
            f"{surface} is unavailable when network=False (sandbox has no virtual NIC). "
            "Boot with NetworkPolicy.deny_all() (the default) to keep the NIC attached "
            "with all outbound egress denied."
        )
    if sandbox._netstack is None or not sandbox.is_running:
        raise RuntimeError(f"{surface} requires the sandbox to be running.")
    return sandbox._netstack


class NetworkController:
    """Runtime firewall controller for a sandbox (``sb.network``)."""

    def __init__(self, sandbox: _SandboxProtocol) -> None:
        self._sandbox = sandbox
        self.egress = EgressController(self._require_netstack, self._current_netstack)
        self.ingress = IngressController(self._require_netstack, self._current_netstack)

    def _current_netstack(self) -> HostNetStack | None:
        return _sandbox_current_netstack(self._sandbox)

    def _require_netstack(self) -> HostNetStack:
        return _sandbox_require_netstack(self._sandbox, surface="Network API")

    @property
    def policy(self) -> NetworkPolicy | None:
        """The currently active :class:`NetworkPolicy`, or ``None`` when ``network=False``."""
        if not self._sandbox.config.network_enabled:
            return None
        if self._sandbox._netstack is not None:
            return self._sandbox._netstack.policy
        assert isinstance(self._sandbox.config.network, NetworkPolicy)
        return self._sandbox.config.network

    async def refresh(self) -> NetStackSnapshot:
        """Query ``quicksand-net`` and reconcile local policy and forward state."""
        return await self._require_netstack().refresh()

    async def update(self, policy: NetworkPolicy) -> None:
        """Atomically replace active egress and ingress firewall rules."""
        if policy is False:
            raise ValueError(
                "Cannot switch a running sandbox to network=False (the VM NIC cannot be "
                "unplugged at runtime); pass NetworkPolicy.deny_all() to deny all egress."
            )
        if not isinstance(policy, NetworkPolicy):
            raise TypeError(f"Expected NetworkPolicy, got {type(policy).__name__}")
        await self._require_netstack().update_policy(policy)

    async def events(self, *, since: int = 0) -> list[NetworkEvent]:
        """Return policy decision audit events with ``seq > since``."""
        return await self._require_netstack().get_events(since=since)


class _NetworkMixin(_SandboxProtocol):
    """Mixin exposing :attr:`Sandbox.network` and :attr:`Sandbox.port_forwards`."""

    @property
    def network(self) -> NetworkController:
        """Runtime controller for the sandbox's host-enforced firewall policy."""
        return NetworkController(self)

    @property
    def port_forwards(self) -> PortForwardsController:
        """Runtime controller for host <-> guest port forwarding."""
        return PortForwardsController(
            lambda: _sandbox_require_netstack(self, surface="Port forwards API"),
            lambda: _sandbox_current_netstack(self),
        )
