"""Exercise the AI agent example without an API key, OpenAI SDK, or VM."""

import importlib.util
import json
import sys
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, TextIOWrapper
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from quicksand import ExecuteResult


@pytest.fixture
def agent(monkeypatch):
    path = Path(__file__).resolve().parents[2] / "examples" / "ai_agent.py"
    spec = importlib.util.spec_from_file_location("ai_agent", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "openai", MagicMock())
    spec.loader.exec_module(module)
    return module


def test_long_line_keeps_both_stream_labels_within_budget(agent):
    log = agent.OutputBuffer()
    log.append("stderr", "start" + "x" * 100_000 + "end\n")
    output = agent.format_output(1, log.chunks())

    assert len(output) <= 8_000
    header, head, marker, tail = output.splitlines()
    assert header == "exit_code: 1"
    assert head.startswith("stderr: start")
    assert "truncated" in marker
    assert tail.startswith("stderr: ") and tail.endswith("end")


def test_rolling_log_keeps_late_errors_without_retaining_every_chunk(agent):
    log = agent.OutputBuffer()
    log.append("stdout", "begin\n")
    for _ in range(40_000):
        log.append("stdout", "ok\n")
    log.append("stderr", "timed out")

    chunks = log.chunks()
    assert sum(len(text) for _, text in chunks) <= 3 * agent.MAX_OUTPUT_CHARS
    output = agent.format_output(-1, chunks)
    assert len(output) <= 8_000
    assert output.startswith("exit_code: -1\nstdout: begin\n")
    assert output.endswith("\nstderr: timed out")


async def test_agent_returns_interleaved_output_for_the_matching_call(agent):
    async def execute(command, *, stdin, timeout, on_stdout, on_stderr, **kwargs):
        assert stdin == b""
        assert timeout == 120.0
        on_stdout("fir")
        on_stdout("st\n")
        on_stderr("warning\n")
        on_stdout("last")
        return ExecuteResult(stdout="first\nlast", stderr="warning\n", exit_code=0)

    call = SimpleNamespace(
        type="function_call",
        name="execute",
        call_id="call_1",
        arguments=json.dumps({"command": "test", "timeout": 10**310}),
    )
    client = AsyncMock()
    message = SimpleNamespace(
        type="message", content=[SimpleNamespace(type="output_text", text="done")]
    )
    client.responses.create.side_effect = [
        SimpleNamespace(status="completed", output=[call]),
        SimpleNamespace(status="completed", output=[message], output_text="done"),
    ]
    sb = SimpleNamespace(execute=execute)

    assert await agent.run_agent(client, sb, "task", model="test", max_turns=2) == "done"
    assert client.responses.create.await_args.kwargs["input"] == [
        {"role": "user", "content": "task"},
        call,
        {
            "type": "function_call_output",
            "call_id": "call_1",
            "output": "exit_code: 0\nstdout: first\nstderr: warning\nstdout: last",
        },
    ]


async def test_last_model_turn_does_not_execute_unreportable_command(agent):
    sb = AsyncMock()
    client = AsyncMock()
    client.responses.create.return_value = SimpleNamespace(
        status="completed",
        output=[
            SimpleNamespace(
                type="function_call",
                name="execute",
                call_id="last",
                arguments='{"command":"touch marker"}',
            )
        ],
    )
    with pytest.raises(RuntimeError, match="max_turns"):
        await agent.run_agent(client, sb, "task", model="test", max_turns=1)
    sb.execute.assert_not_awaited()


async def test_console_encoding_does_not_change_tool_output(agent):
    async def execute(command, *, on_stdout, on_stderr, **kwargs):
        on_stdout("\u2713 Passed\n")
        on_stderr("\u2192 Warning\n")
        return ExecuteResult(stdout="\u2713 Passed\n", stderr="\u2192 Warning\n", exit_code=0)

    with (
        TextIOWrapper(BytesIO(), encoding="cp1252") as stdout,
        TextIOWrapper(BytesIO(), encoding="cp1252") as stderr,
        redirect_stdout(stdout),
        redirect_stderr(stderr),
    ):
        output = await agent.run_execute_tool(
            SimpleNamespace(execute=execute), json.dumps({"command": "echo \u2713"})
        )
        stdout.seek(0)
        stderr.seek(0)
        assert "\\u2713 Passed" in stdout.read()
        assert "\\u2192 Warning" in stderr.read()
    assert output == "exit_code: 0\nstdout: \u2713 Passed\nstderr: \u2192 Warning"


async def test_output_limit_stops_the_command_and_reports_both_streams(agent, monkeypatch):
    monkeypatch.setattr(agent, "MAX_STREAM_CHARS", 10_000)

    async def execute(command, *, on_stdout, on_stderr, **kwargs):
        on_stdout("x" * 9_995)
        on_stderr("warn\n")
        on_stdout("!")
        pytest.fail("The command was not interrupted at the combined limit")

    output = await agent.run_execute_tool(SimpleNamespace(execute=execute), '{"command":"test"}')
    assert len(output) <= 8_000
    assert output.startswith("exit_code: -1\nstdout: x")
    assert "\nstderr: warn\nstderr: " in output
    assert "10,000" in output and "cancellation requested" in output


@pytest.mark.parametrize("timeout", ["true", "1e999", "NaN"])
async def test_invalid_timeout_does_not_run_a_command(agent, timeout):
    sb = AsyncMock()
    output = await agent.run_execute_tool(sb, '{"command": "test", "timeout": ' + timeout + "}")

    assert "finite number" in output
    sb.execute.assert_not_awaited()


async def test_misspelled_cwd_does_not_run_in_default_workspace(agent):
    sb = AsyncMock()
    output = await agent.run_execute_tool(sb, '{"command":"make test","workdir":"/tmp/build"}')
    assert output.startswith("Invalid arguments") and "cwd" in output
    sb.execute.assert_not_awaited()


@pytest.mark.parametrize("status", ["failed", "incomplete"])
async def test_unfinished_response_neither_executes_calls_nor_returns_partial_text(agent, status):
    client = AsyncMock()
    sb = AsyncMock()
    client.responses.create.return_value = SimpleNamespace(
        status=status,
        error="provider error" if status == "failed" else None,
        incomplete_details="token limit",
        output=[
            SimpleNamespace(type="function_call", name="execute", arguments='{"command":"ls"}')
        ],
        output_text="partial answer",
    )

    with pytest.raises(
        RuntimeError, match="provider error" if status == "failed" else "token limit"
    ):
        await agent.run_agent(client, sb, "task", model="test")
    sb.execute.assert_not_awaited()


@pytest.mark.parametrize("refusal", ["Cannot complete this task", None])
async def test_no_final_answer_is_reported(agent, refusal):
    client = AsyncMock()
    content = [SimpleNamespace(type="refusal", refusal=refusal)] if refusal else []
    client.responses.create.return_value = SimpleNamespace(
        status="completed",
        output=[SimpleNamespace(type="message", content=content)],
        output_text="" if refusal else "  ",
    )
    with pytest.raises(RuntimeError, match=refusal or "neither a final answer nor a tool call"):
        await agent.run_agent(client, AsyncMock(), "task", model="test")


@pytest.mark.parametrize("final", ["answer", "refusal", "missing"])
async def test_commentary_is_not_a_final_answer(agent, final):
    progress = SimpleNamespace(
        type="message",
        phase="commentary",
        content=[SimpleNamespace(type="output_text", text="I will check.")],
    )
    items = [progress]
    if final != "missing":
        part = (
            SimpleNamespace(type="refusal", refusal="Cannot complete this task")
            if final == "refusal"
            else SimpleNamespace(type="output_text", text="All tests passed.")
        )
        items.append(SimpleNamespace(type="message", phase="final_answer", content=[part]))
    client = AsyncMock()
    client.responses.create.return_value = SimpleNamespace(
        status="completed",
        output=items,
        output_text="I will check." + ("All tests passed." if final == "answer" else ""),
    )
    if final == "answer":
        assert (
            await agent.run_agent(client, AsyncMock(), "task", model="test") == "All tests passed."
        )
    else:
        expected = "Cannot complete" if final == "refusal" else "neither a final answer"
        with pytest.raises(RuntimeError, match=expected):
            await agent.run_agent(client, AsyncMock(), "task", model="test")


@pytest.mark.parametrize(
    ("options", "message"),
    [
        (["--workspace", ".", "--readonly"], "task is required with --workspace"),
        (["--workspace", "."], "task is required with --workspace"),
        (["--workspace", "", "inspect"], "must not be empty"),
        (["--workspace", "missing", "--readonly", "inspect"], "existing directory"),
        (["--readonly"], "--readonly requires --workspace"),
        (["--max-turns", "0"], "--max-turns must be positive"),
    ],
)
async def test_invalid_cli_options_fail_before_sandbox_startup(
    agent, tmp_path, monkeypatch, capsys, options, message
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["ai_agent.py", *options])
    monkeypatch.setattr(agent, "Sandbox", MagicMock())
    with pytest.raises(SystemExit):
        await agent.main()
    assert message in capsys.readouterr().err
    agent.Sandbox.assert_not_called()


async def test_failed_workspace_setup_stops_before_model_request(agent, monkeypatch):
    sb = AsyncMock()
    sb.__aenter__.return_value = sb
    sb.execute.return_value = ExecuteResult(stdout="", stderr="Read-only file system", exit_code=1)
    monkeypatch.setattr(sys, "argv", ["ai_agent.py"])
    monkeypatch.setattr(agent, "Sandbox", MagicMock(return_value=sb))
    monkeypatch.setattr(agent, "run_agent", AsyncMock())

    with pytest.raises(RuntimeError, match="Read-only file system"):
        await agent.main()
    agent.run_agent.assert_not_awaited()
