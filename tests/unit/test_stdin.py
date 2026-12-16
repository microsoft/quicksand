"""Shared stdin flow control and public execute() routing."""

from __future__ import annotations

import asyncio
import base64
from unittest.mock import AsyncMock, MagicMock

import pytest
from quicksand_core import Sandbox
from quicksand_core._types import QuicksandGuestAgentMethod
from quicksand_core.host._stdin import STDIN_CHUNK_SIZE, run_with_stdin
from quicksand_core.host.virtio_serial_agent_client import VirtioSerialAgentClient

_RESULT = {"result": {"stdout": "done", "stderr": "", "exit_code": 0}}


async def test_input_waits_for_acknowledgement_and_bounds_chunks():
    ready = asyncio.Event()
    writing = asyncio.Event()
    release = asyncio.Event()
    finished = asyncio.Event()
    produced = []
    chunks = []
    payload = bytes(range(256)) * 1024

    async def source():
        produced.append(1)
        yield payload
        produced.append(2)
        yield b"last"

    async def response():
        ready.set()
        await finished.wait()
        return _RESULT

    async def send(method, params, timeout):
        assert method == QuicksandGuestAgentMethod.STDIN
        if params.get("eof"):
            finished.set()
            return {"result": {"closed": True}}
        chunk = base64.b64decode(params["data"], validate=True)
        chunks.append(chunk)
        if len(chunks) == 1:
            writing.set()
            await release.wait()
        return {"result": {"closed": False}}

    task = asyncio.create_task(
        run_with_stdin(
            response(), source(), stdin_id="test", ready=ready, send_request=send, timeout=5
        )
    )
    try:
        await asyncio.wait_for(writing.wait(), timeout=2)
        assert produced == [1]
        assert len(chunks) == 1
    finally:
        release.set()
    assert await task == _RESULT
    assert b"".join(chunks) == payload + b"last"
    assert all(len(chunk) <= STDIN_CHUNK_SIZE for chunk in chunks)


@pytest.mark.parametrize(
    ("source", "expected"),
    [(b"", b""), (b"\x00\xff\n", b"\x00\xff\n"), ("hello \u2603", b"hello \xe2\x98\x83")],
)
async def test_static_input_preserves_bytes_and_closes_stdin(source, expected):
    ready = asyncio.Event()
    finished = asyncio.Event()
    requests = []

    async def response():
        ready.set()
        await finished.wait()
        return _RESULT

    async def send(method, params, timeout):
        requests.append(params)
        if params.get("eof"):
            finished.set()
        return {"result": {"closed": params.get("eof", False)}}

    assert (
        await run_with_stdin(
            response(), source, stdin_id="test", ready=ready, send_request=send, timeout=2
        )
        == _RESULT
    )
    assert requests[-1] == {"stdin_id": "test", "eof": True}
    assert b"".join(base64.b64decode(r["data"]) for r in requests if "data" in r) == expected


async def test_exit_before_input_does_not_consume_producer():
    ready = asyncio.Event()
    produced = []
    send = AsyncMock()

    async def source():
        produced.append(True)
        yield b"unused"

    async def response():
        ready.set()
        return _RESULT

    assert (
        await run_with_stdin(
            response(), source(), stdin_id="test", ready=ready, send_request=send, timeout=2
        )
        == _RESULT
    )
    assert not produced
    send.assert_not_awaited()


@pytest.mark.parametrize(("exit_code", "write_first"), [(0, True), (-1, True), (-1, False)])
async def test_exit_without_pending_write_waits_for_producer_cleanup(exit_code, write_first):
    ready = asyncio.Event()
    producing = asyncio.Event()
    closed = asyncio.Event()

    async def source():
        try:
            if write_first:
                yield b"first"
            producing.set()
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0.35)
            closed.set()

    async def response():
        ready.set()
        await producing.wait()
        return {"stream": "exit", "exit_code": exit_code}

    send = AsyncMock(return_value={"result": {"closed": False}})
    result = await run_with_stdin(
        response(), source(), stdin_id="test", ready=ready, send_request=send, timeout=2
    )
    assert result["exit_code"] == exit_code
    assert closed.is_set()
    assert send.await_count == int(write_first)


async def test_exit_during_write_preserves_producer_cleanup_error():
    ready = asyncio.Event()
    writing = asyncio.Event()

    async def source():
        try:
            yield b"once"
        finally:
            await asyncio.sleep(0.35)
            raise RuntimeError("producer cleanup failed")

    async def response():
        ready.set()
        await writing.wait()
        return {"stream": "exit", "exit_code": -1}

    async def send(method, params, timeout):
        writing.set()
        await asyncio.sleep(0.05)
        return {"result": {"closed": True}}

    with pytest.raises(RuntimeError, match="producer cleanup failed"):
        await run_with_stdin(
            response(), source(), stdin_id="test", ready=ready, send_request=send, timeout=2
        )


async def test_exit_preserves_stdin_failure_returned_during_write_shutdown():
    ready = asyncio.Event()
    writing = asyncio.Event()
    methods = []

    async def response():
        ready.set()
        await writing.wait()
        return {"stream": "exit", "exit_code": 0}

    async def send(method, params, timeout):
        methods.append(method)
        if method == QuicksandGuestAgentMethod.CANCEL:
            return {"result": {"cancelled": False}}
        writing.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            return {"error": {"message": "failed to close acknowledgement"}}

    result = await run_with_stdin(
        response(), b"payload", stdin_id="test", ready=ready, send_request=send, timeout=2
    )
    assert result["error"]["message"] == "failed to close acknowledgement"
    assert methods == [QuicksandGuestAgentMethod.STDIN, QuicksandGuestAgentMethod.CANCEL]


@pytest.mark.parametrize("error_type", [OSError, asyncio.CancelledError])
async def test_exit_during_producer_close_preserves_read_error(error_type):
    ready = asyncio.Event()
    closing = asyncio.Event()
    closed = asyncio.Event()

    class Source:
        def __aiter__(self):
            return self

        async def __anext__(self):
            raise error_type("producer read failed")

        async def aclose(self):
            closing.set()
            if error_type is asyncio.CancelledError:
                with pytest.raises(asyncio.CancelledError):
                    await asyncio.Event().wait()
            else:
                await asyncio.sleep(0.02)
            closed.set()

    async def response():
        ready.set()
        await closing.wait()
        return {"stream": "exit", "exit_code": 0}

    with pytest.raises(error_type, match="producer read failed"):
        await run_with_stdin(
            response(), Source(), stdin_id="test", ready=ready, send_request=AsyncMock(), timeout=2
        )
    assert closed.is_set()


async def test_iterator_close_gets_its_own_deadline_after_a_stalled_read(monkeypatch):
    monkeypatch.setattr("quicksand_core.host._stdin._CANCEL_TIMEOUT", 0.1)
    monkeypatch.setattr("quicksand_core.host._stdin._PRODUCER_CLOSE_GRACE", 0.04)
    ready = asyncio.Event()
    reading = asyncio.Event()
    closing = asyncio.Event()

    class Source:
        def __aiter__(self):
            return self

        async def __anext__(self):
            reading.set()
            try:
                await asyncio.Event().wait()
            finally:
                await asyncio.Event().wait()

        async def aclose(self):
            closing.set()
            await asyncio.Event().wait()

    async def response():
        ready.set()
        await reading.wait()
        return _RESULT

    async with asyncio.timeout(1):
        result = await run_with_stdin(
            response(), Source(), stdin_id="test", ready=ready, send_request=AsyncMock(), timeout=2
        )
    assert result == _RESULT
    assert closing.is_set()


@pytest.mark.parametrize("terminal", [_RESULT, {"error": {"message": "connection closed"}}])
async def test_task_group_can_propagate_the_first_of_two_read_interruptions(monkeypatch, terminal):
    monkeypatch.setattr("quicksand_core.host._stdin._CANCEL_TIMEOUT", 0.03)
    ready = asyncio.Event()
    reading = asyncio.Event()

    async def reader():
        reading.set()
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0.08)

    async def source():
        async with asyncio.TaskGroup() as group:
            group.create_task(reader())
            await asyncio.Event().wait()
        yield b"unused"

    async def response():
        ready.set()
        await reading.wait()
        return terminal

    send = AsyncMock(return_value={"result": {"cancelled": True}})
    result = await run_with_stdin(
        response(), source(), stdin_id="test", ready=ready, send_request=send, timeout=2
    )
    assert result == terminal


@pytest.mark.parametrize("command_exits", [False, True])
async def test_lost_stdin_ack_interrupts_blocked_producer_cleanup(command_exits):
    ready = asyncio.Event()
    closing = asyncio.Event()

    async def source():
        try:
            yield b"once"
        finally:
            closing.set()
            await asyncio.Event().wait()

    async def response():
        ready.set()
        await closing.wait()
        if not command_exits:
            await asyncio.Event().wait()
        return {"stream": "exit", "exit_code": 0}

    send = AsyncMock(
        side_effect=[
            {"error": {"message": "lost acknowledgement"}},
            {"result": {"cancelled": False}},
        ]
    )
    async with asyncio.timeout(1):
        result = await run_with_stdin(
            response(), source(), stdin_id="test", ready=ready, send_request=send, timeout=5
        )
    assert result["error"]["message"] == "lost acknowledgement"
    assert [call.args[0] for call in send.await_args_list] == [
        QuicksandGuestAgentMethod.STDIN,
        QuicksandGuestAgentMethod.CANCEL,
    ]


async def test_failed_stdin_write_allows_async_producer_cleanup():
    ready = asyncio.Event()
    cancelled = asyncio.Event()
    closed = asyncio.Event()

    async def source():
        try:
            yield b"once"
        finally:
            await cancelled.wait()
            await asyncio.sleep(0.01)
            closed.set()

    async def response():
        ready.set()
        await asyncio.Event().wait()

    async def send(method, params, timeout):
        if method == QuicksandGuestAgentMethod.CANCEL:
            cancelled.set()
            return {"result": {"cancelled": True}}
        return {"error": {"message": "write failed"}}

    result = await run_with_stdin(
        response(), source(), stdin_id="test", ready=ready, send_request=send, timeout=2
    )
    assert result["error"]["message"] == "write failed"
    assert closed.is_set()


@pytest.mark.parametrize("error_type", [ValueError, TimeoutError, RuntimeError])
async def test_producer_errors_cancel_command_and_propagate(error_type):
    ready = asyncio.Event()
    send = AsyncMock(return_value={"result": {"closed": False}})

    async def source():
        yield b"first"
        raise error_type("producer failed")

    async def response():
        ready.set()
        await asyncio.Event().wait()
        return _RESULT

    with pytest.raises(error_type, match="producer failed"):
        await run_with_stdin(
            response(), source(), stdin_id="test", ready=ready, send_request=send, timeout=2
        )
    assert send.await_args_list[-1].args[:2] == (
        QuicksandGuestAgentMethod.CANCEL,
        {"stdin_id": "test"},
    )


async def test_invalid_producer_chunk_cancels_command():
    ready = asyncio.Event()
    send = AsyncMock(return_value={"result": {"cancelled": True}})

    async def source():
        yield "not bytes"

    async def response():
        ready.set()
        await asyncio.Event().wait()
        return _RESULT

    with pytest.raises(TypeError, match="stdin chunks must be bytes"):
        await run_with_stdin(
            response(), source(), stdin_id="test", ready=ready, send_request=send, timeout=2
        )
    assert send.await_args is not None
    assert send.await_args.args[0] == QuicksandGuestAgentMethod.CANCEL


async def test_cancellation_before_ready_still_cancels_remote_command():
    started = asyncio.Event()
    ready = asyncio.Event()
    send = AsyncMock(return_value={"result": {"cancelled": True}})

    async def response():
        started.set()
        await asyncio.Event().wait()
        return _RESULT

    task = asyncio.create_task(
        run_with_stdin(
            response(), b"unused", stdin_id="test", ready=ready, send_request=send, timeout=2
        )
    )
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert send.await_args is not None
    assert send.await_args.args[0] == QuicksandGuestAgentMethod.CANCEL


async def test_cancelled_execution_does_not_send_a_newly_ready_chunk():
    ready = asyncio.Event()
    producing = asyncio.Event()
    release = asyncio.Event()
    send = AsyncMock(return_value={"result": {"cancelled": True, "closed": False}})

    async def source():
        producing.set()
        await release.wait()
        yield b"late"

    async def response():
        ready.set()
        await asyncio.Event().wait()
        return _RESULT

    task = asyncio.create_task(
        run_with_stdin(
            response(), source(), stdin_id="test", ready=ready, send_request=send, timeout=2
        )
    )
    await producing.wait()
    task.cancel()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert [call.args[0] for call in send.await_args_list] == [QuicksandGuestAgentMethod.CANCEL]


@pytest.mark.parametrize("cancel_caller", [False, True])
async def test_pending_read_does_not_take_input_queued_at_shutdown(cancel_caller):
    ready = asyncio.Event()
    reading = asyncio.Event()
    exiting = asyncio.Event()
    queue = asyncio.Queue()

    async def source():
        reading.set()
        yield await queue.get()

    async def response():
        ready.set()
        await exiting.wait()
        return _RESULT

    send = AsyncMock(return_value={"result": {"cancelled": True}})
    task = asyncio.create_task(
        run_with_stdin(
            response(), source(), stdin_id="test", ready=ready, send_request=send, timeout=2
        )
    )
    await reading.wait()
    if cancel_caller:
        task.cancel()
    else:
        exiting.set()
        # Run the receiver and notify its waiter.
        await asyncio.sleep(0)
        await asyncio.sleep(0)
    queue.put_nowait(b"next")
    if cancel_caller:
        with pytest.raises(asyncio.CancelledError):
            await task
    else:
        assert await task == _RESULT
    assert queue.get_nowait() == b"next"


@pytest.mark.parametrize("stalled_cleanup", [False, True])
async def test_timeout_cancels_command_and_stops_producer(stalled_cleanup):
    ready = asyncio.Event()
    closed = asyncio.Event()
    send = AsyncMock(return_value={"result": {"closed": False}})

    async def source():
        try:
            yield b"first"
            await asyncio.Event().wait()
        finally:
            closed.set()
            if stalled_cleanup:
                await asyncio.Event().wait()

    async def response():
        ready.set()
        await asyncio.Event().wait()
        return _RESULT

    async with asyncio.timeout(2.5):
        result = await run_with_stdin(
            response(), source(), stdin_id="test", ready=ready, send_request=send, timeout=0.1
        )
    assert "timed out" in result["error"]["message"]
    assert closed.is_set()
    assert send.await_args is not None
    assert send.await_args.args[0] == QuicksandGuestAgentMethod.CANCEL


@pytest.mark.parametrize("ack", [{}, {"closed": "false"}, {"closed": False}])
async def test_invalid_eof_acknowledgement_is_not_ignored(ack):
    ready = asyncio.Event()

    async def response():
        ready.set()
        await asyncio.Event().wait()
        return _RESULT

    send = AsyncMock(return_value={"result": ack})
    with pytest.raises(RuntimeError, match="acknowledge"):
        await run_with_stdin(
            response(), b"", stdin_id="test", ready=ready, send_request=send, timeout=2
        )


@pytest.mark.parametrize("stdin", [b"", b"hello", "hello"])
async def test_execute_routes_input_to_streaming_client(stdin):
    sandbox = Sandbox(image="ubuntu")
    sandbox._is_running = True
    sandbox._process_manager = MagicMock(is_running=True)
    client = AsyncMock(spec=VirtioSerialAgentClient)
    client.send_stream_request.return_value = _RESULT
    sandbox._agent_client = client

    result = await sandbox.execute("cat", stdin=stdin)

    assert result.stdout == "done"
    client.send_request.assert_not_awaited()
    assert client.send_stream_request.await_args.kwargs["stdin"] is stdin
    assert "stdin" not in client.send_stream_request.await_args.args[0]


async def test_execute_without_input_retains_request_path():
    sandbox = Sandbox(image="ubuntu")
    sandbox._is_running = True
    sandbox._process_manager = MagicMock(is_running=True)
    client = AsyncMock(spec=VirtioSerialAgentClient)
    client.send_request.return_value = _RESULT
    sandbox._agent_client = client

    result = await sandbox.execute("true")

    assert result.exit_code == 0
    client.send_request.assert_awaited_once()
    client.send_stream_request.assert_not_awaited()
