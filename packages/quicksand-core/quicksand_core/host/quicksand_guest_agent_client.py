"""Async HTTP client for quicksand guest agent communication."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import random
from collections.abc import AsyncGenerator, AsyncIterator, Callable
from typing import Any, TypeVar
from uuid import uuid4

import httpx

from .._types import NetworkConstants, QuicksandGuestAgentMethod, StdinSource, Timeouts
from ._stdin import (
    STDIN_CAPABILITY,
    STDIN_UNSUPPORTED,
    parse_capabilities,
    run_with_stdin,
    validate_stdin,
)
from ._stream import ExecutionStream, receive_with_timeout

logger = logging.getLogger("quicksand.quicksand_guest_agent")

T = TypeVar("T")


async def _iter_sse_lines(response: httpx.Response) -> AsyncIterator[str]:
    """Yield SSE lines split strictly on CR/LF (never Unicode line separators)."""
    buf = bytearray()
    pending_cr = False
    async for chunk in response.aiter_bytes():
        if not chunk:
            continue
        pos = 0
        if pending_cr:
            pending_cr = False
            if chunk[0] == 0x0A:
                pos = 1
        n = len(chunk)
        while pos < n:
            lf = chunk.find(b"\n", pos)
            cr = chunk.find(b"\r", pos)
            if lf == -1 and cr == -1:
                buf.extend(chunk[pos:])
                break
            if cr != -1 and (lf == -1 or cr < lf):
                buf.extend(chunk[pos:cr])
                yield bytes(buf).decode("utf-8", errors="replace")
                buf.clear()
                if cr + 1 < n:
                    pos = cr + 2 if chunk[cr + 1] == 0x0A else cr + 1
                else:
                    pending_cr = True
                    pos = n
            else:
                buf.extend(chunk[pos:lf])
                yield bytes(buf).decode("utf-8", errors="replace")
                buf.clear()
                pos = lf + 1
    if buf:
        yield bytes(buf).decode("utf-8", errors="replace")


class _GuestStreamError(Exception):
    """Failure of the guest HTTP stream, distinct from errors in caller callbacks."""


async def _retry_on_transient_error(
    func: Callable[[], Any],
    *,
    max_retries: int = 3,
    base_delay: float = 0.1,
    max_delay: float = 2.0,
    retry_exceptions: tuple[type[BaseException], ...] = (
        ConnectionResetError,
        BrokenPipeError,
        httpx.TransportError,
    ),
) -> Any:
    """Retry an async function on transient transport errors with exponential backoff.

    Retries on: ``retry_exceptions`` (default: ConnectionResetError,
    BrokenPipeError, httpx.TransportError).
    Does NOT retry on: httpx.HTTPStatusError (4xx/5xx responses).
    """
    last_exception: BaseException | None = None

    for attempt in range(max_retries + 1):
        try:
            return await func()
        except httpx.HTTPStatusError:
            raise
        except retry_exceptions as e:
            last_exception = e

        if attempt < max_retries:
            delay = min(base_delay * (2**attempt) * (0.5 + random.random()), max_delay)
            logger.debug(
                f"Transient error on attempt {attempt + 1}/{max_retries + 1}, "
                f"retrying in {delay:.2f}s: {last_exception}"
            )
            await asyncio.sleep(delay)

    assert last_exception is not None
    raise last_exception


class QuicksandGuestAgentClient:
    """Async HTTP client for communicating with the quicksand guest agent.

    This class handles all HTTP communication with the guest agent,
    including connection, authentication, and request/response handling.
    """

    def __init__(self, port: int, token: str):
        """Initialize the quicksand guest agent client.

        Args:
            port: The port number where the agent is listening.
            token: Authentication token for the agent.
        """
        self._port = port
        self._token = token
        self._client: httpx.AsyncClient | None = None
        self._supports_stdin = False
        self._capabilities: frozenset[str] = frozenset()
        # Lazy-init: asyncio.Lock() binds to the current event loop at creation
        # time, so we must not create it in __init__ (which may run outside any loop).
        self._lock: asyncio.Lock | None = None

    @property
    def is_connected(self) -> bool:
        """Check if the client is connected to the agent."""
        return self._client is not None

    @property
    def supports_stdin(self) -> bool:
        return self._supports_stdin

    @property
    def capabilities(self) -> frozenset[str]:
        """Capabilities the agent advertised on authentication."""
        return self._capabilities

    def supports(self, capability: str) -> bool:
        return capability in self._capabilities

    async def connect(
        self,
        timeout: float = Timeouts.BOOT_DEFAULT,
        process_check: Callable[[], tuple[bool, str]] | None = None,
    ) -> None:
        """Connect to the agent and authenticate.

        Args:
            timeout: Maximum time to wait for connection.
            process_check: Optional callback that returns (is_running, error_info).
                          Used to detect if the VM process has exited.

        Raises:
            TimeoutError: If connection times out.
            RuntimeError: If authentication fails or VM exits.
        """
        loop = asyncio.get_event_loop()
        deadline = loop.time() + timeout
        base_url = f"http://{NetworkConstants.LOCALHOST}:{self._port}"

        logger.debug(f"Connecting to quicksand guest agent: port={self._port}, timeout={timeout}s")

        self._client = httpx.AsyncClient(
            base_url=base_url,
            timeout=httpx.Timeout(Timeouts.GUEST_AGENT_HTTP, connect=Timeouts.GUEST_AGENT_CONNECT),
            headers={"Authorization": f"Bearer {self._token}"},
        )

        last_error: Exception | None = None
        attempt = 0

        while loop.time() < deadline:
            attempt += 1

            # Check if VM process has exited
            if process_check:
                is_running, error_info = process_check()
                if not is_running:
                    await self._client.aclose()
                    self._client = None
                    raise RuntimeError(error_info)

            try:
                logger.debug(f"Connection attempt {attempt} to {base_url}")
                response = await self._client.post(
                    "/authenticate",
                    json={"token": self._token},
                )
                if response.status_code == 200:
                    data = response.json()
                    if data.get("authenticated"):
                        self._capabilities = parse_capabilities(data.get("capabilities", []))
                        self._supports_stdin = STDIN_CAPABILITY in self._capabilities
                        logger.debug("Quicksand guest agent authentication successful")
                        return  # Success!
                    raise RuntimeError("Authentication rejected by quicksand guest agent")
                raise RuntimeError(f"Authentication failed: HTTP {response.status_code}")

            except (httpx.TransportError, RuntimeError) as e:
                logger.debug(f"Connection attempt {attempt} failed: {e}")
                last_error = e
                await asyncio.sleep(0.5)

        # Timeout
        if self._client:
            await self._client.aclose()
            self._client = None
        raise TimeoutError(
            f"Could not connect to quicksand guest agent within {timeout}s. "
            f"Port: {self._port}, Last error: {last_error}"
        )

    async def close(self) -> None:
        """Close the HTTP client connection."""
        self._supports_stdin = False
        self._capabilities = frozenset()
        if self._client:
            try:
                await self._client.aclose()
            except Exception as e:
                logger.warning(f"Failed to close HTTP client: {e}")
            finally:
                self._client = None

    async def send_request(
        self,
        method: QuicksandGuestAgentMethod,
        params: dict[str, Any],
        timeout: float = Timeouts.GUEST_AGENT_REQUEST,
    ) -> dict[str, Any]:
        """Send a request to the quicksand guest agent.

        Args:
            method: The guest agent method to call.
            params: Parameters for the method.
            timeout: Request timeout in seconds.

        Returns:
            Dict with either "result" or "error" key.
        """
        if self._client is None:
            raise RuntimeError("Not connected to quicksand guest agent")

        if method in (QuicksandGuestAgentMethod.STDIN, QuicksandGuestAgentMethod.CANCEL):
            return await self._send_control_request(method, params, timeout)

        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            endpoint_map = {
                QuicksandGuestAgentMethod.EXECUTE: "/execute",
                QuicksandGuestAgentMethod.PING: "/ping",
                QuicksandGuestAgentMethod.CREATE_USER: "/create_user",
                QuicksandGuestAgentMethod.DELETE_USER: "/delete_user",
                QuicksandGuestAgentMethod.MOUNT: "/mount",
                QuicksandGuestAgentMethod.UNMOUNT: "/unmount",
                QuicksandGuestAgentMethod.RESIZE_FS: "/resize_fs",
                QuicksandGuestAgentMethod.SYNC: "/sync",
                QuicksandGuestAgentMethod.FSTRIM: "/fstrim",
            }

            endpoint = endpoint_map.get(method)
            if endpoint is None:
                return {"error": {"message": f"Unknown method: {method}"}}

            client = self._client

            async def do_request() -> httpx.Response:
                if method == QuicksandGuestAgentMethod.PING:
                    return await client.get(endpoint, timeout=timeout)
                else:
                    return await client.post(endpoint, json=params, timeout=timeout)

            try:
                if method in (
                    QuicksandGuestAgentMethod.MOUNT,
                    QuicksandGuestAgentMethod.UNMOUNT,
                ):
                    # Only retry connect-phase errors for mount/unmount: a read
                    # timeout or lost response after sending could replay an
                    # operation that already succeeded in the guest (stacking
                    # duplicate mounts or detaching an underlying mount).
                    response = await _retry_on_transient_error(
                        do_request,
                        max_retries=3,
                        retry_exceptions=(httpx.ConnectError, httpx.ConnectTimeout),
                    )
                else:
                    response = await _retry_on_transient_error(do_request, max_retries=3)

                if response.status_code == 401:
                    return {"error": {"message": "Authentication failed"}}

                if response.status_code != 200:
                    detail = ""
                    with contextlib.suppress(ValueError):
                        detail = response.json().get("detail", "")
                    message = f"HTTP {response.status_code}" + (f": {detail}" if detail else "")
                    return {"error": {"message": message}}

                return {"result": response.json()}

            except httpx.TransportError as e:
                err: dict[str, Any] = {"message": f"Connection error after retries: {e}"}
                if not isinstance(e, (httpx.ConnectError, httpx.ConnectTimeout)):
                    err["ambiguous"] = True
                return {"error": err}
            except httpx.HTTPStatusError as e:
                return {"error": {"message": str(e)}}

    async def _send_control_request(
        self,
        method: QuicksandGuestAgentMethod,
        params: dict[str, Any],
        timeout: float,
    ) -> dict[str, Any]:
        assert self._client is not None
        # A streaming response holds _lock. Input/cancel requests must bypass it
        # and must never be retried, since replaying a chunk would duplicate bytes.
        try:
            response = await self._client.post(f"/{method.value}", json=params, timeout=timeout)
            if response.status_code != 200:
                if method == QuicksandGuestAgentMethod.STDIN and response.status_code == 500:
                    # Use the same pipe-write diagnostic as the guest's stderr event.
                    with contextlib.suppress(ValueError):
                        body = response.json()
                        detail = body.get("detail") if isinstance(body, dict) else None
                        if isinstance(detail, str) and detail:
                            return {"error": {"message": detail, "code": response.status_code}}
                return {"error": {"message": f"HTTP {response.status_code}: {response.text}"}}
            return {"result": response.json()}
        except (httpx.TransportError, json.JSONDecodeError) as error:
            return {"error": {"message": f"Input connection error: {error}", "ambiguous": True}}

    async def send_stream_request(
        self,
        params: dict[str, Any],
        timeout: float,
        on_stdout: Callable[[str], None] | None = None,
        on_stderr: Callable[[str], None] | None = None,
        *,
        stdin: StdinSource | None = None,
        capture_output: bool = True,
    ) -> dict[str, Any]:
        """POST to /execute_stream and parse SSE events, invoking callbacks.

        Accumulates full stdout/stderr (unless ``capture_output=False`` with
        callbacks) and returns them along with exit_code in the same shape as
        send_request(): {"result": {...}} or {"error": {...}}.
        """
        if self._client is None:
            raise RuntimeError("Not connected to quicksand guest agent")

        stdin_id = None
        ready = None
        if stdin is not None:
            validate_stdin(stdin)
            if not self.supports_stdin:
                return {"error": {"message": STDIN_UNSUPPORTED}}
            stdin_id = uuid4().hex
            ready = asyncio.Event()
            params = {**params, "stdin_id": stdin_id}

        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            stream = ExecutionStream(on_stdout, on_stderr, ready, capture_output=capture_output)
            response_stack = contextlib.AsyncExitStack()
            events = self._stream_events(params, timeout, response_stack)

            async def close_response() -> str | None:
                await events.aclose()
                close_timeout = min(timeout, Timeouts.GUEST_AGENT_HTTP)
                try:
                    async with asyncio.timeout(close_timeout):
                        await response_stack.aclose()
                except (TimeoutError, httpx.TransportError, httpx.HTTPStatusError) as error:
                    return (
                        f"Stream close timed out after {close_timeout}s"
                        if isinstance(error, TimeoutError)
                        else f"Stream connection error: {error}"
                    )
                return None

            closing: asyncio.Task[str | None] | None = None

            async def receive() -> dict[str, Any]:
                nonlocal closing
                try:
                    async for event in events:
                        if stream.feed(event):
                            return event
                except _GuestStreamError as error:
                    return {"error": {"message": str(error)}}
                finally:
                    if stdin is not None:
                        # Even on timeout, release the response independently
                        # of input cleanup, which may itself need the connection.
                        closing = asyncio.create_task(close_response())
                return {"error": {"message": "Guest stream ended without an exit status"}}

            async def wait_for_release() -> None:
                assert closing is not None
                await asyncio.shield(closing)

            terminal = None
            try:
                if stdin is not None:
                    assert stdin_id is not None and ready is not None
                    terminal = await run_with_stdin(
                        receive(),
                        stdin,
                        stdin_id=stdin_id,
                        ready=ready,
                        send_request=self.send_request,
                        timeout=timeout,
                        wait_for_release=wait_for_release,
                    )
                else:
                    terminal = await receive_with_timeout(receive(), timeout)
            finally:
                message = await (closing if closing is not None else close_response())
                if message is not None:
                    if terminal is None or "error" in terminal:
                        logger.warning("Failed to close interrupted guest stream: %s", message)
                    else:
                        terminal = {"error": {"message": message}}
            return stream.finish(terminal)

    async def _stream_events(
        self, params: dict[str, Any], timeout: float, stack: contextlib.AsyncExitStack
    ) -> AsyncGenerator[dict[str, Any], None]:
        assert self._client is not None
        try:
            response = await stack.enter_async_context(
                self._client.stream(
                    "POST",
                    "/execute_stream",
                    json=params,
                    timeout=httpx.Timeout(timeout, connect=Timeouts.GUEST_AGENT_CONNECT),
                )
            )
            if response.status_code == 401:
                raise _GuestStreamError("Authentication failed")
            if response.status_code != 200:
                raise _GuestStreamError(f"HTTP {response.status_code}")

            async for line in _iter_sse_lines(response):
                if not line.startswith("data: "):
                    continue
                try:
                    event = json.loads(line[6:])
                except json.JSONDecodeError as error:
                    if "stdin_id" in params:
                        raise _GuestStreamError("Invalid guest stream event") from error
                    continue
                if not isinstance(event, dict):
                    raise _GuestStreamError("Invalid guest stream event")
                yield event
        except httpx.TransportError as error:
            raise _GuestStreamError(f"Stream connection error: {error}") from error
        except httpx.HTTPStatusError as error:
            raise _GuestStreamError(str(error)) from error


# Alias for backwards compatibility
GuestAgentClient = QuicksandGuestAgentClient
