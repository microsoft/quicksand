"""Helpers for gating host behavior on what the connected guest agent supports."""

from __future__ import annotations

from typing import Any


def agent_supports(client: Any, capability: str) -> bool:
    """True if *client* is connected and advertised *capability*.

    Accepts ``None`` (not connected) and clients without a ``supports``
    method (test doubles), both of which mean "use the legacy path".
    """
    if client is None:
        return False
    supports = getattr(client, "supports", None)
    if not callable(supports):
        return False
    try:
        return bool(supports(capability))
    except Exception:
        return False
