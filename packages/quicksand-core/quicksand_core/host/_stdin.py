"""Shared, backpressured stdin handling for both guest-agent transports."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
from collections.abc import (
    AsyncIterable,
    AsyncIterator,
    Awaitable,
    Callable,
    Coroutine,
    Generator,
    Iterator,
)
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
_PRODUCER_CLOSE_GRACE = 0.8

SendRequest = Callable[
    [QuicksandGuestAgentMethod, dict[str, Any], float],
    Awaitable[dict[str, Any]],
]


def validate_stdin(source: StdinSource) -> None:
    if not isinstance(source, (str, bytes, AsyncIterable)):
        raise TypeError("stdin must be str, bytes, or an async iterable of bytes")


class _InputPump(Generator[object, None, None], Coroutine[object, None, None]):
    """Observe the cancellation asyncio actually delivers to the stdin coroutine.

    A gathered read may substitute a sibling's cancellation for Task.cancel's
    message. Forwarding the coroutine protocol lets us identify that exception
    by identity, without guessing from messages or exception chains.
    """

    def __init__(self, feed: Coroutine[object, None, None]) -> None:
        self._feed = feed
        self._waiting: object = None
        self._stopping = False
        self._closing = False
        self._close_timer: asyncio.TimerHandle | None = None
        self._stop_requested = False
        self._stops: list[asyncio.CancelledError] = []

    def __await__(self) -> Generator[object, None, None]:
        return self

    def send(self, value: None, /) -> object:
        self._stop_requested = False
        self._waiting = self._feed.send(value)
        return self._waiting

    def throw(self, error: BaseException | type[BaseException], /, *args: Any) -> object:
        if self._stop_requested and isinstance(error, asyncio.CancelledError):
            # TaskGroup may re-raise the first interruption after a second
            # one arrives while it waits for its children to finish.
            self._stops.append(error)
        self._stop_requested = False
        self._waiting = self._feed.throw(error, *args)
        return self._waiting

    def close(self) -> None:
        self._feed.close()

    def _cancel(self, task: asyncio.Task[None]) -> None:
        self._stop_requested = task.cancel()

    def _limit_close(self, task: asyncio.Task[None]) -> None:
        self._close_timer = asyncio.get_running_loop().call_later(
            _PRODUCER_CLOSE_GRACE, self._cancel, task
        )

    async def stop(self, task: asyncio.Task[None]) -> None:
        if task.done():
            return
        self._stopping = True
        try:
            if self._closing:
                self._limit_close(task)
            else:
                # Deliver a failure that is already queued. A successful
                # queue wakeup, on the other hand, must not consume its item.
                waiter = self._waiting
                if (
                    isinstance(waiter, asyncio.Future)
                    and waiter.done()
                    and (waiter.cancelled() or waiter.exception() is not None)
                ):
                    await asyncio.sleep(0)
                if not self._closing:
                    self._cancel(task)
            if not task.done():
                await asyncio.wait({task}, timeout=_CANCEL_TIMEOUT)
        except asyncio.CancelledError:
            # The caller may have interrupted the wait before we stopped the
            # read. Its first cancellation can start a separate finalizer.
            task.cancel()
            await asyncio.wait({task}, timeout=_PRODUCER_CLOSE_GRACE)
            raise
        finally:
            if not self._closing or self._stops:
                self._cancel(task)

    @contextlib.contextmanager
    def operation(self, *, closing: bool = False) -> Iterator[None]:
        task = asyncio.current_task()
        assert task is not None
        self._closing = closing
        # aclose() can start after even the last read cancellation. Give
        # it its own deadline rather than relying on a pending read timer.
        if closing and self._stopping:
            self._limit_close(task)
        try:
            yield
        except asyncio.CancelledError as error:
            if not any(error is stop for stop in self._stops):
                raise
        finally:
            if self._close_timer is not None:
                self._close_timer.cancel()
                self._close_timer = None
            # A stop belongs only to this operation, never to the read error
            # already propagating through aclose() or a subsequent operation.
            for _ in self._stops:
                task.uncancel()
            self._stops.clear()
            self._closing = False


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
    wait_for_release: Callable[[], Awaitable[None]] | None = None,
) -> dict[str, Any]:
    input_error: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
    cancellation: asyncio.Task[None] | None = None
    stopped_output = False

    def input_stopped() -> bool:
        return stopped_output or output_task.done()

    def cancel_guest() -> None:
        nonlocal cancellation
        if cancellation is None:
            cancellation = asyncio.create_task(_cancel_execution(stdin_id, send_request))

    async def send_input(data: bytes | None) -> bool:
        params: dict[str, Any] = {"stdin_id": stdin_id}
        if data is None:
            params["eof"] = True
        else:
            params["data"] = base64.b64encode(data).decode("ascii")
        reply = await send_request(QuicksandGuestAgentMethod.STDIN, params, timeout)
        if "error" in reply:
            # Neither HTTP release nor a producer's aclose() should delay cancellation.
            cancel_guest()
            input_error.set_result({"stream": "stdin", "error": reply["error"]})
            return True
        ack = reply.get("result")
        if not isinstance(ack, dict) or not isinstance(ack.get("closed"), bool):
            raise RuntimeError("Invalid stdin acknowledgement from guest agent")
        if data is None and not ack["closed"]:
            raise RuntimeError("Guest agent did not acknowledge stdin EOF")
        return ack["closed"]

    async def send_chunk(chunk: bytes) -> bool:
        if not isinstance(chunk, bytes):
            raise TypeError("stdin chunks must be bytes")
        for offset in range(0, len(chunk), STDIN_CHUNK_SIZE):
            if input_stopped() or await send_input(chunk[offset : offset + STDIN_CHUNK_SIZE]):
                return True
        return input_stopped()

    async def feed() -> None:
        iterator: AsyncIterator[bytes] | None = None
        try:
            with pump.operation():
                await ready.wait()
                if input_stopped():
                    return
                if isinstance(source, (str, bytes)):
                    data = source.encode("utf-8") if isinstance(source, str) else source
                    if await send_chunk(data):
                        return
                else:
                    iterator = aiter(source)
                    async for chunk in iterator:
                        if await send_chunk(chunk):
                            return
        finally:
            close = getattr(iterator, "aclose", None)
            if close is not None:
                with pump.operation(closing=True):
                    await close()
        if not input_stopped():
            with pump.operation():
                await send_input(None)

    output_task = asyncio.create_task(response)
    pump = _InputPump(feed())
    input_task = asyncio.create_task(pump)
    deadline = asyncio.timeout(timeout)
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
            if input_error.done():
                result = input_error.result()
            else:
                result = output_task.result()
                if "error" in result:
                    cancel_guest()
                # Preserve in-flight input failures during response release,
                # but never extend a read past the original command deadline.
                if wait_for_release is not None and not input_task.done():
                    await wait_for_release()
    except TimeoutError:
        if not deadline.expired():
            raise
        if result is None:
            result = {"error": {"message": f"Stream timed out after {timeout}s"}}
    finally:
        stopped_output = output_task.cancel()
        if result is None or "error" in result:
            cancel_guest()
        try:
            await pump.stop(input_task)
        finally:
            try:
                await asyncio.gather(input_task, output_task, return_exceptions=True)
            finally:
                if cancellation is not None:
                    await cancellation
    input_task.result()
    if not (stopped_output and output_task.cancelled()):
        output_task.result()
    # A write can report an acknowledgement error while it is being stopped.
    return input_error.result() if input_error.done() else result
