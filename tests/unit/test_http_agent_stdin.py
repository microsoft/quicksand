"""HTTP stdin controls must run concurrently with the SSE response."""

from __future__ import annotations

import asyncio
import base64
import json
from contextlib import asynccontextmanager
from unittest.mock import MagicMock, patch

import httpx
import pytest
from quicksand_core import Sandbox
from quicksand_core.host.quicksand_guest_agent_client import QuicksandGuestAgentClient


class EventStream(httpx.AsyncByteStream):
    def __init__(self):
        self.events: asyncio.Queue[dict | None] = asyncio.Queue()
        self.closed = False

    async def __aiter__(self):
        while (event := await self.events.get()) is not None:
            yield f"data: {json.dumps(event)}\n\n".encode()

    async def aclose(self):
        self.closed = True


class HttpAgent:
    def __init__(self, *, supports_stdin=True, fail_input=False, omit_exit=False, write_error=None):
        self.supports_stdin = supports_stdin
        self.fail_input = fail_input
        self.omit_exit = omit_exit
        self.write_error = write_error
        self.requests = []
        self.received = bytearray()
        self.stream = EventStream()
        self.stdin_id = None

    async def handle(self, request: httpx.Request):
        self.requests.append(request)
        params = json.loads(request.content)
        assert request.headers["Authorization"] == "Bearer test-token"
        endpoint = request.url.path
        if endpoint == "/authenticate":
            data: dict[str, bool | list[str]] = {"authenticated": True}
            if self.supports_stdin:
                data["capabilities"] = ["stdin_streaming"]
            return httpx.Response(200, json=data)
        if endpoint == "/execute_stream":
            self.stdin_id = params.get("stdin_id")
            if self.stdin_id is None:
                self.stream.events.put_nowait({"stream": "stdout", "data": "legacy"})
                if not self.omit_exit:
                    self.stream.events.put_nowait({"stream": "exit", "exit_code": 0})
            else:
                self.stream.events.put_nowait({"stream": "ready"})
                self.stream.events.put_nowait({"stream": "stdout", "data": "prompt>"})
            if self.omit_exit:
                self.stream.events.put_nowait(None)
            return httpx.Response(200, stream=self.stream)
        assert params["stdin_id"] == self.stdin_id
        if endpoint == "/cancel":
            return httpx.Response(200, json={"cancelled": True})
        assert endpoint == "/stdin"
        if self.fail_input:
            raise httpx.ReadError("lost acknowledgement")
        if self.write_error:
            self.stream.events.put_nowait({"stream": "stderr", "data": self.write_error})
            self.stream.events.put_nowait({"stream": "exit", "exit_code": -1})
            return httpx.Response(500, json={"detail": self.write_error})
        if params.get("eof"):
            self.stream.events.put_nowait({"stream": "exit", "exit_code": 0})
            self.stream.events.put_nowait(None)
            return httpx.Response(200, json={"closed": True})
        self.received.extend(base64.b64decode(params["data"], validate=True))
        self.stream.events.put_nowait({"stream": "stdout", "data": "accepted"})
        return httpx.Response(200, json={"closed": False})


@asynccontextmanager
async def connected_client(agent):
    original = httpx.AsyncClient

    def client_factory(**kwargs):
        return original(transport=httpx.MockTransport(agent.handle), **kwargs)

    client = QuicksandGuestAgentClient(port=1, token="test-token")
    with patch(
        "quicksand_core.host.quicksand_guest_agent_client.httpx.AsyncClient",
        side_effect=client_factory,
    ):
        await client.connect(timeout=2)
    try:
        yield client
    finally:
        await client.close()


async def test_http_stdin_progresses_while_sse_holds_execution_lock():
    agent = HttpAgent()
    prompt = asyncio.Event()
    echoed = asyncio.Event()
    output = []

    async def source():
        await prompt.wait()
        yield b"first"
        await echoed.wait()
        yield b"\x00\xfflast"

    def on_stdout(chunk):
        output.append(chunk)
        if "prompt>" in "".join(output):
            prompt.set()
        if "accepted" in "".join(output):
            echoed.set()

    async with connected_client(agent) as client:
        assert client.supports_stdin
        result = await client.send_stream_request(
            {"command": "cat"}, timeout=2, stdin=source(), on_stdout=on_stdout
        )
    assert result["result"]["stdout"] == "prompt>acceptedaccepted"
    assert agent.received == b"first\x00\xfflast"
    assert agent.stream.closed


async def test_http_legacy_agent_rejects_input_without_consuming_it():
    agent = HttpAgent(supports_stdin=False)
    produced = []

    async def source():
        produced.append(True)
        yield b"unused"

    async with connected_client(agent) as client:
        assert not client.supports_stdin
        result = await client.send_stream_request({"command": "cat"}, timeout=2, stdin=source())
    assert "does not support streaming stdin" in result["error"]["message"]
    assert not produced
    assert [request.url.path for request in agent.requests] == ["/authenticate"]


async def test_http_legacy_output_streaming_is_unchanged():
    agent = HttpAgent(supports_stdin=False)
    async with connected_client(agent) as client:
        result = await client.send_stream_request({"command": "echo legacy"}, timeout=2)
    assert result["result"]["stdout"] == "legacy"
    assert result["result"]["exit_code"] == 0


async def test_http_input_is_never_retried_after_lost_acknowledgement():
    agent = HttpAgent(fail_input=True)
    async with connected_client(agent) as client:
        result = await client.send_stream_request({"command": "cat"}, timeout=2, stdin=b"once")
    assert "lost acknowledgement" in result["error"]["message"]
    assert result["error"]["stdout"] == "prompt>"
    endpoints = [request.url.path for request in agent.requests]
    assert endpoints.count("/stdin") == 1
    assert endpoints.count("/cancel") == 1
    assert agent.stream.closed


@pytest.mark.parametrize("interrupted", [False, True])
@pytest.mark.parametrize(
    "read", ["nested", "handled", "shielded", "cancelled-first", "cancelled-last"]
)
async def test_cancelling_gathered_stdin_reads_preserves_command_result(interrupted, read):
    agent = HttpAgent()
    errors = []

    async def source():
        yield b"first"
        agent.stream.events.put_nowait(None if interrupted else {"stream": "exit", "exit_code": 0})
        pending = asyncio.Event().wait()
        if read == "nested":
            await asyncio.gather(asyncio.gather(pending), return_exceptions=True)
        elif read == "handled":
            previous = asyncio.get_running_loop().create_future()
            previous.cancel("old read")
            try:
                await previous
            except asyncio.CancelledError:
                await asyncio.gather(asyncio.gather(pending), return_exceptions=True)
        elif read == "shielded":
            sibling = asyncio.create_task(asyncio.Event().wait())
            sibling.cancel("unused")
            try:
                await asyncio.shield(sibling)
            except asyncio.CancelledError:
                await asyncio.gather(pending, sibling, return_exceptions=True)
        else:
            auxiliary = asyncio.get_running_loop().create_future()
            auxiliary.cancel("unused")
            reads = (auxiliary, pending) if read == "cancelled-first" else (pending, auxiliary)
            await asyncio.gather(*reads, return_exceptions=True)

    async with connected_client(agent) as client:
        sb = Sandbox(image="alpine")
        sb._is_running = True
        sb._process_manager = MagicMock(is_running=True)
        sb._agent_client = client
        result = await sb.execute("cat", stdin=source(), on_stderr=errors.append)

    assert result.stdout == "prompt>accepted"
    assert result.exit_code == (-1 if interrupted else 0)
    assert errors == (["Guest stream ended without an exit status"] if interrupted else [])
    assert result.stderr == "".join(errors)


@pytest.mark.parametrize("slow_first", [False, True])
async def test_gathered_cleanup_after_interrupted_stdin_read_preserves_error(slow_first):
    agent = HttpAgent()

    async def source():
        try:
            yield b"first"
            agent.stream.events.put_nowait(None)
            await asyncio.Event().wait()
        finally:
            delays = (0.85, 0) if slow_first else (0, 0.85)
            await asyncio.gather(*(asyncio.sleep(d) for d in delays), return_exceptions=True)

    async with connected_client(agent) as client:
        result = await client.send_stream_request({"command": "cat"}, timeout=2, stdin=source())
    assert result["error"]["stdout"] == "prompt>accepted"
    assert "without an exit status" in result["error"]["message"]
    assert agent.stream.closed


async def test_disconnect_does_not_cancel_unwinding_producer_twice():
    agent = HttpAgent()

    async def source():
        try:
            yield b"once"
            agent.stream.events.put_nowait(None)
            await asyncio.Event().wait()
        except asyncio.CancelledError as error:
            raise OSError("producer failed") from error
        finally:
            await asyncio.sleep(0.65)

    async with connected_client(agent) as client:
        with pytest.raises(OSError, match="producer failed"):
            await client.send_stream_request({"command": "cat"}, timeout=2, stdin=source())
    assert agent.stream.closed


@pytest.mark.parametrize("stale_count", [False, True])
async def test_exit_stops_producer_after_it_handles_its_own_cancellation(stale_count):
    agent = HttpAgent()
    exit_frame = {"stream": "exit", "exit_code": 0}

    async def source():
        if stale_count:
            # A handled TaskGroup failure can leave this count nonzero on Python 3.12.
            task = asyncio.current_task()
            assert task is not None
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.sleep(0)
            agent.stream.events.put_nowait(exit_frame)
        else:
            with pytest.raises(TimeoutError):
                async with asyncio.timeout(0):
                    try:
                        await asyncio.Event().wait()
                    finally:
                        agent.stream.events.put_nowait(exit_frame)
                        await asyncio.sleep(0.01)
        await asyncio.Event().wait()
        yield b"unused"

    async with connected_client(agent) as client, asyncio.timeout(1):
        result = await client.send_stream_request({"command": "cat"}, timeout=0.12, stdin=source())
        assert client._lock is not None and not client._lock.locked()
    assert result["result"]["exit_code"] == 0
    assert agent.stream.closed


async def test_stdin_write_failure_preserves_error_from_slow_close():
    async def source():
        try:
            yield b"once"
        finally:
            try:
                raise OSError("flush failed")
            finally:
                await asyncio.sleep(0.7)

    agent = HttpAgent(fail_input=True)
    async with connected_client(agent) as client, asyncio.timeout(1):
        with pytest.raises(OSError, match="flush failed"):
            await client.send_stream_request({"command": "cat"}, timeout=2, stdin=source())
    assert agent.stream.closed


async def test_interrupting_close_does_not_raise_a_handled_timeout():
    async def source():
        try:
            yield b"once"
        finally:
            try:
                async with asyncio.timeout(0):
                    await asyncio.Event().wait()
            except TimeoutError:
                await asyncio.Event().wait()

    agent = HttpAgent(fail_input=True)
    errors = []
    async with connected_client(agent) as client, asyncio.timeout(1):
        sb = Sandbox(image="alpine")
        sb._is_running = True
        sb._process_manager = MagicMock(is_running=True)
        sb._agent_client = client
        result = await sb.execute("cat", stdin=source(), on_stderr=errors.append)
    assert result.exit_code == -1
    assert result.stdout == "prompt>"
    assert "lost acknowledgement" in result.stderr
    assert errors == [result.stderr]


async def test_stdin_write_failure_preserves_producers_own_timeout():
    async def source():
        try:
            yield b"once"
        finally:
            async with asyncio.timeout(0.1):
                try:
                    await asyncio.Event().wait()
                finally:
                    await asyncio.sleep(0.6)

    agent = HttpAgent(fail_input=True)
    async with connected_client(agent) as client:
        with pytest.raises(TimeoutError):
            await client.send_stream_request({"command": "cat"}, timeout=2, stdin=source())
    assert agent.stream.closed


@pytest.mark.parametrize(
    ("wait", "message"),
    [
        ("brief", "producer cancelled"),
        ("direct", "producer cancelled"),
        ("direct", None),
        ("nested", "producer cancelled"),
        ("nested", None),
    ],
)
async def test_lost_acknowledgement_does_not_swallow_producer_cancellation(wait, message):
    async def source():
        try:
            yield b"once"
        finally:
            try:
                if wait == "nested":
                    await asyncio.gather(
                        asyncio.gather(asyncio.Event().wait()), return_exceptions=True
                    )
                elif wait == "direct":
                    await asyncio.Event().wait()
                else:
                    await asyncio.sleep(0.02)
            finally:
                if message is None:
                    raise asyncio.CancelledError
                raise asyncio.CancelledError(message)

    agent = HttpAgent(fail_input=True)
    async with connected_client(agent) as client, asyncio.timeout(1):
        with pytest.raises(asyncio.CancelledError, match=message):
            await client.send_stream_request({"command": "cat"}, timeout=2, stdin=source())
    assert agent.stream.closed
    assert any(request.url.path == "/cancel" for request in agent.requests)


@pytest.mark.parametrize("sibling_first", [False, True])
async def test_close_propagates_upstream_cancellation_after_interrupted_gather(sibling_first):
    async def source():
        try:
            yield b"once"
        finally:
            loop = asyncio.get_running_loop()
            unused = loop.create_future()
            unused.cancel("unused")
            pending = asyncio.Event().wait()
            reads = (unused, pending) if sibling_first else (pending, unused)
            try:
                await asyncio.gather(*reads, return_exceptions=True)
            finally:
                upstream = loop.create_future()
                upstream.cancel("source failed")
                await upstream

    async with connected_client(HttpAgent(fail_input=True)) as client, asyncio.timeout(2):
        with pytest.raises(asyncio.CancelledError, match="source failed"):
            await client.send_stream_request({"command": "cat"}, timeout=2, stdin=source())


@pytest.mark.parametrize("fail_input", [False, True])
async def test_close_draining_cancelled_job_preserves_execution_result(fail_input):
    agent = HttpAgent(fail_input=fail_input)

    class Source:
        def __aiter__(self):
            return self

        async def __anext__(self):
            if fail_input:
                return b"once"
            raise StopAsyncIteration

        async def aclose(self):
            if not fail_input:
                agent.stream.events.put_nowait({"stream": "exit", "exit_code": 0})
            job = asyncio.create_task(asyncio.Event().wait())
            job.cancel("unused")
            try:
                await job
            except asyncio.CancelledError:
                await asyncio.gather(asyncio.Event().wait(), job, return_exceptions=True)

    async with connected_client(agent) as client, asyncio.timeout(2):
        result = await client.send_stream_request({"command": "cat"}, timeout=5, stdin=Source())
    if fail_input:
        assert "lost acknowledgement" in result["error"]["message"]
    else:
        assert result["result"]["exit_code"] == 0


@pytest.mark.parametrize("failed_output", [False, True])
async def test_input_failure_cancels_guest_before_http_release(failed_output):
    closing = asyncio.Event()
    failed = asyncio.Event()
    cancelled = asyncio.Event()

    class Agent(HttpAgent):
        async def handle(self, request):
            if request.url.path == "/stdin":
                terminal = (
                    {"error": {"message": "read failed"}}
                    if failed_output
                    else {"stream": "exit", "exit_code": 0}
                )
                self.stream.events.put_nowait(terminal)
                await closing.wait()
                await asyncio.sleep(0.01)
                failed.set()
                raise httpx.ReadError("lost acknowledgement")
            if request.url.path == "/cancel":
                cancelled.set()
            return await super().handle(request)

    async def close():
        closing.set()
        await failed.wait()
        await cancelled.wait()

    agent = Agent()
    async with connected_client(agent) as client, asyncio.timeout(1):
        with patch.object(agent.stream, "aclose", close):
            result = await client.send_stream_request({"command": "cat"}, timeout=5, stdin=b"x")
    assert "lost acknowledgement" in result["error"]["message"]
    assert [r.url.path for r in agent.requests].count("/cancel") == 1


@pytest.mark.parametrize("capture_output", [True, False])
async def test_http_stdin_write_error_delivered_once_across_both_channels(capture_output):
    message = "Failed to write stdin: I/O error"
    stderr = []
    async with connected_client(HttpAgent(write_error=message)) as client:
        sb = Sandbox(image="alpine")
        sb._is_running = True
        sb._process_manager = MagicMock(is_running=True)
        sb._agent_client = client
        result = await sb.execute(
            "cat", stdin=b"once", on_stderr=stderr.append, capture_output=capture_output
        )

    assert result.exit_code == -1
    assert result.stdout == "prompt>"
    assert stderr == [message]
    assert result.stderr == message


class DelayedAckAgent(HttpAgent):
    async def handle(self, request):
        response = await super().handle(request)
        if request.url.path == "/stdin":
            if not self.write_error:
                self.stream.events.put_nowait({"stream": "exit", "exit_code": 0})
            await asyncio.Event().wait()
        return response


async def test_exit_before_stdin_ack_bounds_producer_cleanup():
    closing = asyncio.Event()

    async def source():
        try:
            yield b"once"
        finally:
            closing.set()
            await asyncio.Event().wait()

    agent = DelayedAckAgent(write_error="failed write")
    async with connected_client(agent) as client, asyncio.timeout(1):
        result = await client.send_stream_request({"command": "cat"}, timeout=0.1, stdin=source())
        assert client._lock is not None and not client._lock.locked()
    assert closing.is_set()
    assert result["result"]["exit_code"] == -1
    assert result["result"]["stderr"] == "failed write"


async def test_callback_failure_during_pending_write_bounds_producer_cleanup():
    async def source():
        try:
            yield b"once"
        finally:
            await asyncio.Event().wait()

    def fail(chunk):
        raise ValueError("sink failed")

    agent = DelayedAckAgent(write_error="failed write")
    async with connected_client(agent) as client, asyncio.timeout(1):
        with pytest.raises(ValueError, match="sink failed"):
            await client.send_stream_request(
                {"command": "cat"}, timeout=5, stdin=source(), on_stderr=fail
            )
        assert client._lock is not None and not client._lock.locked()
        assert agent.stream.closed


async def test_stopping_pending_write_does_not_suppress_cancellation_from_close():
    async def source():
        try:
            yield b"once"
        finally:
            await asyncio.sleep(0)
            raise asyncio.CancelledError

    async with connected_client(DelayedAckAgent()) as client:
        with pytest.raises(asyncio.CancelledError):
            await client.send_stream_request({"command": "cat"}, timeout=2, stdin=source())


@pytest.mark.parametrize("stdin", [None, b""])
async def test_http_callback_failure_is_not_a_transport_error(stdin):
    def fail(chunk):
        raise httpx.ReadTimeout("sink timed out")

    agent = HttpAgent()
    async with connected_client(agent) as client:
        with pytest.raises(httpx.ReadTimeout, match="sink timed out"):
            await client.send_stream_request(
                {"command": "echo"}, timeout=2, on_stdout=fail, stdin=stdin
            )
    assert agent.stream.closed


async def test_http_close_failure_preserves_output():
    agent = HttpAgent()
    async with connected_client(agent) as client:
        with patch.object(agent.stream, "aclose", side_effect=httpx.ReadError("failed to close")):
            result = await client.send_stream_request({"command": "echo legacy"}, timeout=2)
    assert result["error"]["stdout"] == "legacy"
    assert "failed to close" in result["error"]["message"]


@pytest.mark.parametrize(("stdin", "output"), [(b"", "prompt>"), (None, "legacy")])
async def test_http_stalled_close_respects_timeout_and_releases_execution_lock(stdin, output):
    agent = HttpAgent(omit_exit=stdin is None)

    async def close():
        await asyncio.Event().wait()

    async with connected_client(agent) as client, asyncio.timeout(1):
        with patch.object(agent.stream, "aclose", close):
            result = await client.send_stream_request({"command": "cat"}, timeout=0.08, stdin=stdin)
        assert "timed out" in result["error"]["message"]
        assert result["error"]["stdout"] == output
        agent.stream = EventStream()
        agent.omit_exit = False
        next_result = await client.send_stream_request({"command": "echo legacy"}, timeout=0.2)
        assert next_result["result"]["stdout"] == "legacy"


async def test_http_close_after_slow_producer_cleanup_preserves_success():
    agent = HttpAgent()

    async def source():
        try:
            yield b"first"
            agent.stream.events.put_nowait({"stream": "exit", "exit_code": 0})
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0.15)

    async def close():
        await asyncio.sleep(0)
        agent.stream.closed = True

    async with connected_client(agent) as client:
        with patch.object(agent.stream, "aclose", close):
            result = await client.send_stream_request(
                {"command": "cat"}, timeout=0.1, stdin=source()
            )
    assert agent.stream.closed
    assert result["result"]["exit_code"] == 0


async def test_read_failure_during_http_release_propagates():
    agent = HttpAgent()
    closing = asyncio.Event()
    finished = asyncio.Event()

    async def source():
        yield b"first"
        agent.stream.events.put_nowait({"stream": "exit", "exit_code": 0})
        try:
            raise OSError("producer failed")
        finally:
            await closing.wait()
            await asyncio.sleep(0.01)
            finished.set()

    async def close():
        closing.set()
        await finished.wait()
        agent.stream.closed = True

    async with connected_client(agent) as client:
        with (
            patch.object(agent.stream, "aclose", close),
            pytest.raises(OSError, match="producer failed"),
        ):
            await client.send_stream_request({"command": "cat"}, timeout=2, stdin=source())
    assert agent.stream.closed


@pytest.mark.parametrize("cancel_caller", [False, True])
async def test_finished_command_leaves_later_queue_input_for_next_consumer(cancel_caller):
    agent = HttpAgent()
    reading = asyncio.Event()
    released = asyncio.Event()
    queue = asyncio.Queue()

    async def source():
        yield b"first"
        reading.set()
        yield await queue.get()

    async def close():
        released.set()
        agent.stream.closed = True

    async with connected_client(agent) as client, asyncio.timeout(2):
        with patch.object(agent.stream, "aclose", close):
            task = asyncio.create_task(
                client.send_stream_request({"command": "cat"}, timeout=2, stdin=source())
            )
            await reading.wait()
            if cancel_caller:
                task.cancel()
            else:
                agent.stream.events.put_nowait({"stream": "exit", "exit_code": 0})
            await released.wait()
            await asyncio.sleep(0.02)
            queue.put_nowait(b"next command")
            if cancel_caller:
                with pytest.raises(asyncio.CancelledError):
                    await task
            else:
                assert (await task)["result"]["exit_code"] == 0
    assert agent.received == b"first"
    assert queue.get_nowait() == b"next command"


async def test_http_response_release_does_not_extend_the_stdin_read_deadline():
    agent = HttpAgent()
    queue = asyncio.Queue()

    async def source():
        yield b"first"
        await asyncio.sleep(0.18)
        agent.stream.events.put_nowait({"stream": "exit", "exit_code": 0})
        yield await queue.get()

    async def close():
        # The exit arrived on time, but the next input arrives after the
        # command deadline and before the HTTP response is released.
        await asyncio.sleep(0.17)
        queue.put_nowait(b"next command")
        await asyncio.sleep(0.02)
        agent.stream.closed = True

    async with connected_client(agent) as client:
        with patch.object(agent.stream, "aclose", close):
            result = await client.send_stream_request(
                {"command": "cat"}, timeout=0.3, stdin=source()
            )
    assert result["result"]["exit_code"] == 0
    assert agent.stream.closed
    assert agent.received == b"first"
    assert queue.get_nowait() == b"next command"


async def test_upstream_cancellation_scheduled_on_http_release_propagates():
    agent = HttpAgent()
    loop = asyncio.get_running_loop()
    upstream = loop.create_future()

    async def source():
        yield b"first"
        agent.stream.events.put_nowait({"stream": "exit", "exit_code": 0})
        await upstream

    async def close():
        loop.call_soon(upstream.cancel, "upstream abort")
        agent.stream.closed = True

    async with connected_client(agent) as client:
        with (
            patch.object(agent.stream, "aclose", close),
            pytest.raises(asyncio.CancelledError, match="upstream abort"),
        ):
            await client.send_stream_request({"command": "cat"}, timeout=2, stdin=source())
    assert agent.stream.closed


async def test_successful_exit_does_not_wait_out_command_budget_for_close():
    agent = HttpAgent()

    class Source:
        def __aiter__(self):
            return self

        async def __anext__(self):
            raise StopAsyncIteration

        async def aclose(self):
            agent.stream.events.put_nowait({"stream": "exit", "exit_code": 0})
            await asyncio.Event().wait()

    async with connected_client(agent) as client, asyncio.timeout(1.5):
        result = await client.send_stream_request({"command": "cat"}, timeout=35, stdin=Source())
        assert client._lock is not None and not client._lock.locked()
    assert result["result"]["exit_code"] == 0
    assert agent.stream.closed


@pytest.mark.parametrize("during_release", [False, True])
async def test_caller_cancellation_interrupts_cleanup_of_a_stopped_read(during_release):
    agent = HttpAgent()
    released = asyncio.Event()
    closing = asyncio.Event()
    release = asyncio.Event()

    async def source():
        try:
            yield b"first"
            agent.stream.events.put_nowait({"stream": "exit", "exit_code": 0})
            await asyncio.Event().wait()
        finally:
            closing.set()
            await release.wait()

    async def close():
        agent.stream.closed = True
        released.set()

    async with connected_client(agent) as client:
        with patch.object(agent.stream, "aclose", close):
            task = asyncio.create_task(
                client.send_stream_request({"command": "cat"}, timeout=5, stdin=source())
            )
            try:
                if during_release:
                    await asyncio.wait_for(released.wait(), timeout=1)
                    await asyncio.sleep(0)
                else:
                    await asyncio.wait_for(closing.wait(), timeout=1)
                task.cancel("caller stopped")
                done, _ = await asyncio.wait({task}, timeout=2 if during_release else 0.5)
                assert task in done
                with pytest.raises(asyncio.CancelledError, match="caller stopped"):
                    await task
                assert client._lock is not None and not client._lock.locked()
            finally:
                release.set()
                await asyncio.gather(task, return_exceptions=True)
    assert agent.stream.closed


@pytest.mark.parametrize("cancel_caller", [False, True])
async def test_abort_during_producer_close_releases_http_lock_promptly(cancel_caller):
    agent = HttpAgent()
    closing = asyncio.Event()

    class Source:
        def __aiter__(self):
            return self

        async def __anext__(self):
            raise StopAsyncIteration

        async def aclose(self):
            closing.set()
            await asyncio.Event().wait()

    def fail(chunk):
        raise ValueError("sink failed")

    async with connected_client(agent) as client, asyncio.timeout(1):
        task = asyncio.create_task(
            client.send_stream_request(
                {"command": "cat"}, timeout=5, stdin=Source(), on_stderr=fail
            )
        )
        await closing.wait()
        if cancel_caller:
            task.cancel("caller stopped")
            with pytest.raises(asyncio.CancelledError, match="caller stopped"):
                await task
        else:
            agent.stream.events.put_nowait({"stream": "stderr", "data": "warning"})
            with pytest.raises(ValueError, match="sink failed"):
                await task
        assert client._lock is not None and not client._lock.locked()
        assert agent.stream.closed
    assert any(request.url.path == "/cancel" for request in agent.requests)


async def test_http_close_failure_does_not_mask_callback_error():
    chunks = []

    def fail(chunk):
        chunks.append(chunk)
        raise ValueError("sink failed")

    agent = HttpAgent()
    async with connected_client(agent) as client:
        sb = Sandbox(image="alpine")
        sb._is_running = True
        sb._process_manager = MagicMock(is_running=True)
        sb._agent_client = client
        with (
            patch.object(agent.stream, "aclose", side_effect=httpx.ReadError("failed to close")),
            pytest.raises(ValueError, match="sink failed"),
        ):
            await sb.execute("echo legacy", on_stdout=fail, on_stderr=fail)
    assert chunks == ["legacy"]


@pytest.mark.parametrize("error_type", [ValueError, asyncio.CancelledError])
async def test_stdin_failure_during_callback_error_does_not_interrupt_http_close(error_type):
    agent = HttpAgent(write_error="failed write")

    async def source():
        try:
            yield b"once"
        finally:
            await asyncio.sleep(0.1)

    def fail(chunk):
        raise error_type("sink failed")

    async def close():
        await asyncio.sleep(0.03)
        agent.stream.closed = True

    async with connected_client(agent) as client:
        with (
            patch.object(agent.stream, "aclose", close),
            pytest.raises(error_type, match="sink failed"),
        ):
            await client.send_stream_request(
                {"command": "cat"}, timeout=2, stdin=source(), on_stderr=fail
            )
    assert agent.stream.closed


async def test_http_timeout_cancels_command_and_closes_producer():
    agent = HttpAgent()
    closed = asyncio.Event()

    async def source():
        try:
            yield b"first"
            await asyncio.Event().wait()
        finally:
            closed.set()

    async with connected_client(agent) as client:
        result = await client.send_stream_request({"command": "cat"}, timeout=0.1, stdin=source())
    assert "timed out" in result["error"]["message"]
    assert result["error"]["stdout"].startswith("prompt>")
    assert closed.is_set()
    assert any(request.url.path == "/cancel" for request in agent.requests)
    assert agent.stream.closed


async def test_http_timeout_releases_response_before_joining_producer():
    agent = HttpAgent()
    released = asyncio.Event()
    closed = asyncio.Event()

    async def source():
        try:
            yield b"first"
            await asyncio.Event().wait()
        finally:
            await released.wait()
            closed.set()

    async def close():
        agent.stream.closed = True
        released.set()

    async with connected_client(agent) as client, asyncio.timeout(1):
        with patch.object(agent.stream, "aclose", close):
            result = await client.send_stream_request(
                {"command": "cat"}, timeout=0.1, stdin=source()
            )
        assert client._lock is not None and not client._lock.locked()
    assert "timed out" in result["error"]["message"]
    assert result["error"]["stdout"] == "prompt>accepted"
    assert closed.is_set()
    assert agent.stream.closed


@pytest.mark.parametrize("stdin", [None, b"unused"])
async def test_http_missing_exit_status_preserves_partial_output(stdin):
    agent = HttpAgent(omit_exit=True)
    async with connected_client(agent) as client:
        result = await client.send_stream_request({"command": "cat"}, timeout=2, stdin=stdin)
    assert "without an exit status" in result["error"]["message"]
    assert result["error"]["stdout"] == ("prompt>" if stdin is not None else "legacy")
    assert any(request.url.path == "/cancel" for request in agent.requests) == (stdin is not None)


async def test_http_stream_capture_output_false_avoids_buffering():
    agent = HttpAgent()
    stdout_chunks: list[str] = []
    stderr_chunks: list[str] = []
    async with connected_client(agent) as client:
        result = await client.send_stream_request(
            {"command": "cat"},
            timeout=2,
            on_stdout=stdout_chunks.append,
            on_stderr=stderr_chunks.append,
            stdin=b"hello",
            capture_output=False,
        )
    assert "".join(stdout_chunks) == "prompt>accepted"
    assert result == {"result": {"stdout": "", "stderr": "", "exit_code": 0}}


async def test_http_stream_preserves_unicode_line_separators_and_split_crlf():
    """SSE framing must split only on CR/LF, not Unicode U+2028/U+2029 inside JSON strings."""
    payload = "before\u2028middle\u2029nel\u0085after"
    raw_event = f"data: {json.dumps({'stream': 'stdout', 'data': payload}, ensure_ascii=False)}\r\n"
    raw_exit = 'data: {"stream": "exit", "exit_code": 0}\r\n\r\n'
    raw_bytes = raw_event.encode("utf-8") + raw_exit.encode("utf-8")
    # Split right inside the UTF-8 sequence for \u2028 AND between \r and \n.
    sep_idx = raw_bytes.index("\u2028".encode())
    cr_idx = raw_bytes.index(b"\r\n")
    chunks = [
        raw_bytes[: sep_idx + 1],
        raw_bytes[sep_idx + 1 : cr_idx + 1],
        raw_bytes[cr_idx + 1 :],
    ]

    class RawChunkStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            for chunk in chunks:
                yield chunk

    class RawAgent:
        async def handle(self, request: httpx.Request):
            if request.url.path == "/authenticate":
                return httpx.Response(200, json={"authenticated": True})
            return httpx.Response(200, stream=RawChunkStream())

    seen: list[str] = []
    async with connected_client(RawAgent()) as client:
        result = await client.send_stream_request(
            {"command": "echo"},
            timeout=2,
            on_stdout=seen.append,
        )
    assert seen == [payload]
    assert result == {"result": {"stdout": payload, "stderr": "", "exit_code": 0}}
