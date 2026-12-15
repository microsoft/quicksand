"""Shared, backpressured stdin handling for both guest-agent transports."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
from collections.abc import AsyncIterable, AsyncIterator, Awaitable, Callable, Coroutine, Iterator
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


class _StreamShutdown:
    def __init__(self) -> None:
        self.closing_input = False
        self._stops: dict[asyncio.Task[Any], object] = {}

    def cancel(self, task: asyncio.Task[Any]) -> None:
        marker = object()
        if task.cancel(marker):
            self._stops[task] = marker

    async def wait_for_input(self, task: asyncio.Task[None], close_timeout: float) -> None:
        # A producer may be unwinding its own timeout. Give it time to finish,
        # but cancelling() can stay nonzero even after cancellation was handled.
        if not self.closing_input and task not in self._stops:
            if task.cancelling():
                await asyncio.wait({task}, timeout=_PRODUCER_CLOSE_GRACE)
            if not self.closing_input:
                self.cancel(task)
        if not task.done():
            await asyncio.wait({task}, timeout=close_timeout)
        if not task.done() and task.cancelling():
            await asyncio.wait({task}, timeout=_PRODUCER_CLOSE_GRACE)

    @contextlib.contextmanager
    def suppress_stop(self, task: asyncio.Task[Any] | None) -> Iterator[None]:
        try:
            yield
        except asyncio.CancelledError as error:
            if task is None or task not in self._stops:
                raise
            # gather() can replace our marker with any child's cancellation
            # message. Only a new exception raised while handling this exact
            # stop is evidence that the producer replaced the cancellation.
            marker = self._stops[task]
            if error.args and error.args[0] is marker:
                return
            previous = error.__context__
            if (
                isinstance(previous, asyncio.CancelledError)
                and previous.args
                and previous.args[0] is marker
            ):
                raise

    async def close_input(self, iterator: AsyncIterator[bytes]) -> None:
        close = getattr(iterator, "aclose", None)
        if close is not None:
            task = asyncio.current_task()
            assert task is not None
            # The interrupted read or write has finished. Its stop request
            # must not carry over to the iterator's separate close operation.
            if task in self._stops:
                del self._stops[task]
                task.uncancel()
            self.closing_input = True
            try:
                # Interrupting a stalled close must not replace a pending read error.
                with self.suppress_stop(task):
                    await close()
            finally:
                self.closing_input = False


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
    loop = asyncio.get_running_loop()
    input_error: asyncio.Future[dict[str, Any]] = loop.create_future()
    shutdown = _StreamShutdown()

    async def send_input(data: bytes | None) -> bool:
        params: dict[str, Any] = {"stdin_id": stdin_id}
        if data is None:
            params["eof"] = True
        else:
            params["data"] = base64.b64encode(data).decode("ascii")
        reply = await send_request(QuicksandGuestAgentMethod.STDIN, params, timeout)
        if "error" in reply:
            # Wake the coordinator before the producer's aclose() can block.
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
            if output_task.done() or await send_input(chunk[offset : offset + STDIN_CHUNK_SIZE]):
                return True
        return output_task.done()

    async def feed() -> None:
        await ready.wait()
        if output_task.done():
            return
        if isinstance(source, (str, bytes)):
            if await send_chunk(source.encode("utf-8") if isinstance(source, str) else source):
                return
        else:
            iterator = aiter(source)
            try:
                with shutdown.suppress_stop(asyncio.current_task()):
                    async for chunk in iterator:
                        if await send_chunk(chunk):
                            return
            finally:
                await shutdown.close_input(iterator)
        if not output_task.done() and not output_task.cancelling():
            await send_input(None)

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
        if input_error.done():
            result = input_error.result()
        else:
            terminal = output_task.result()
            # Let an in-flight read finish while the transport releases its
            # response. The command deadline no longer applies to teardown.
            if wait_for_release is not None and not input_task.done():
                await wait_for_release()
            result = input_error.result() if input_error.done() else terminal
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
        shutdown.cancel(output_task)
        if not shutdown.closing_input and not input_task.cancelling():
            shutdown.cancel(input_task)
        cancel_guest = result is None or "error" in result
        close_timeout = _PRODUCER_CLOSE_GRACE
        if not cancel_guest:
            close_timeout = max(_PRODUCER_CLOSE_GRACE, expires_at - loop.time())
        try:
            if cancel_guest:
                await _cancel_execution(stdin_id, send_request)
            if not input_task.done():
                await shutdown.wait_for_input(input_task, close_timeout)
        except asyncio.CancelledError:
            result = None
            raise
        finally:
            if result is None:
                # A caller abort takes precedence over cooperative read cleanup.
                input_task.cancel()
            else:
                shutdown.cancel(input_task)
            await asyncio.gather(input_task, output_task, return_exceptions=True)
        if result is not None:
            for task in (input_task, output_task):
                with shutdown.suppress_stop(task):
                    task.result()
