"""Shared, backpressured stdin handling for both guest-agent transports."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
from collections.abc import AsyncGenerator, AsyncIterable, Awaitable, Callable, Coroutine, Iterator
from typing import Any

from .._types import QuicksandGuestAgentMethod, StdinSource

logger = logging.getLogger("quicksand.stdin")

STDIN_CHUNK_SIZE = 64 * 1024
STDIN_CAPABILITY = "stdin_streaming"


def parse_capabilities(raw: object) -> frozenset[str]:
    """Normalize the ``capabilities`` field of an authenticate reply."""
    if isinstance(raw, list):
        return frozenset(c for c in raw if isinstance(c, str))
    return frozenset()


STDIN_UNSUPPORTED = (
    "This guest agent does not support streaming stdin (stdin_streaming). "
    "For OCI images, upgrade quicksand-kernel on the host and start a new sandbox."
)
_CANCEL_TIMEOUT = 2.0
_PRODUCER_CLOSE_GRACE = 0.25
_STREAM_STOP = object()

SendRequest = Callable[
    [QuicksandGuestAgentMethod, dict[str, Any], float],
    Awaitable[dict[str, Any]],
]


def validate_stdin(source: StdinSource) -> None:
    if not isinstance(source, (str, bytes, AsyncIterable)):
        raise TypeError("stdin must be str, bytes, or an async iterable of bytes")


@contextlib.contextmanager
def _suppress_stream_stop() -> Iterator[None]:
    try:
        yield
    except asyncio.CancelledError as error:
        if not error.args or error.args[0] is not _STREAM_STOP:
            raise


async def _stdin_chunks(source: StdinSource, closing: asyncio.Event) -> AsyncGenerator[bytes, None]:
    if isinstance(source, str):
        source = source.encode("utf-8")
    if isinstance(source, bytes):
        for offset in range(0, len(source), STDIN_CHUNK_SIZE):
            yield source[offset : offset + STDIN_CHUNK_SIZE]
        return

    iterator = aiter(source)
    try:
        async for chunk in iterator:
            if not isinstance(chunk, bytes):
                raise TypeError("stdin chunks must be bytes")
            for offset in range(0, len(chunk), STDIN_CHUNK_SIZE):
                yield chunk[offset : offset + STDIN_CHUNK_SIZE]
    finally:
        close = getattr(iterator, "aclose", None)
        if close is not None:
            closing.set()
            try:
                # Interrupting a stalled close must not replace a pending read error.
                with _suppress_stream_stop():
                    await close()
            finally:
                closing.clear()


async def _cancel_execution(stdin_id: str, send_request: SendRequest) -> None:
    try:
        response = await asyncio.wait_for(
            send_request(
                QuicksandGuestAgentMethod.CANCEL,
                {"stdin_id": stdin_id},
                _CANCEL_TIMEOUT,
            ),
            timeout=_CANCEL_TIMEOUT,
        )
        if "error" in response:
            logger.warning("Failed to cancel stdin execution: %s", response["error"])
        else:
            result = response.get("result")
            if not isinstance(result, dict) or not isinstance(result.get("cancelled"), bool):
                logger.warning("Invalid cancellation acknowledgement from guest agent")
    except (OSError, RuntimeError, TimeoutError) as error:
        logger.warning("Failed to cancel stdin execution: %s", error)


async def run_with_stdin(
    response: Coroutine[Any, Any, dict[str, Any]],
    source: StdinSource,
    *,
    stdin_id: str,
    ready: asyncio.Event,
    send_request: SendRequest,
    timeout: float,
) -> dict[str, Any]:
    async def send_input(data: bytes | None) -> dict[str, Any]:
        params: dict[str, Any] = {"stdin_id": stdin_id}
        if data is None:
            params["eof"] = True
        else:
            params["data"] = base64.b64encode(data).decode("ascii")
        return await send_request(QuicksandGuestAgentMethod.STDIN, params, timeout)

    loop = asyncio.get_running_loop()
    input_error: asyncio.Future[dict[str, Any]] = loop.create_future()
    closing = asyncio.Event()
    unconfirmed_write = False

    async def feed() -> None:
        nonlocal unconfirmed_write
        await ready.wait()
        async with contextlib.aclosing(_stdin_chunks(source, closing)) as chunks:
            while not output_task.done():
                chunk = await anext(chunks, None)
                if output_task.done():
                    break
                unconfirmed_write = True
                reply = await send_input(chunk)
                if "error" in reply:
                    # Wake the coordinator before the producer's aclose() can block.
                    input_error.set_result({"stream": "stdin", "error": reply["error"]})
                    return
                ack = reply.get("result")
                if not isinstance(ack, dict) or not isinstance(ack.get("closed"), bool):
                    raise RuntimeError("Invalid stdin acknowledgement from guest agent")
                if chunk is None and not ack["closed"]:
                    raise RuntimeError("Guest agent did not acknowledge stdin EOF")
                unconfirmed_write = False
                if ack["closed"]:
                    break

    output_task = asyncio.create_task(response)
    input_task = asyncio.create_task(feed())
    expires_at = loop.time() + timeout
    deadline = asyncio.timeout_at(expires_at)
    result: dict[str, Any] | None = None
    try:
        async with deadline:
            done, _ = await asyncio.wait(
                (output_task, input_task, input_error), return_when=asyncio.FIRST_COMPLETED
            )
            if input_task in done:
                input_task.result()
                if not input_error.done() and not output_task.done():
                    # Keep cancellation of the receiver explicit in the cleanup below.
                    await asyncio.wait({output_task})
            result = input_error.result() if input_error.done() else output_task.result()
        return result
    except TimeoutError:
        if not deadline.expired():
            raise
        result = (
            input_error.result()
            if input_error.done()
            else {"error": {"message": f"Stream timed out after {timeout}s"}}
        )
        return result
    finally:
        output_task.cancel(_STREAM_STOP)
        if not closing.is_set():
            input_task.cancel(_STREAM_STOP)
        close_timeout = None
        if input_error.done():
            close_timeout = _PRODUCER_CLOSE_GRACE
        elif closing.is_set() or (unconfirmed_write and result is not None):
            # A command exit isn't a write failure. Give an in-flight write
            # or finalizer the remaining command budget to clean up.
            close_timeout = max(_PRODUCER_CLOSE_GRACE, expires_at - loop.time())
        try:
            if result is None or "error" in result:
                await _cancel_execution(stdin_id, send_request)
            if close_timeout is not None and not input_task.done():
                await asyncio.wait({input_task}, timeout=close_timeout)
        finally:
            if close_timeout is not None and not input_task.done():
                input_task.cancel(_STREAM_STOP)
            await asyncio.gather(input_task, output_task, return_exceptions=True)
        if result is not None:
            for task in (input_task, output_task):
                with _suppress_stream_stop():
                    task.result()
