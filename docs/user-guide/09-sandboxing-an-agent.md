# Sandboxing an AI Agent

Keep the **agent loop and API key on the host** and run the **model's commands inside a Quicksand VM**. The host calls the model API, executes tool requests in the VM, and sends the results back to the model.

```mermaid
graph LR
    subgraph Host["Host Process (trusted)"]
        Loop["Agent Loop<br/>(OPENAI_API_KEY stays here)"]
    end

    API["Model API<br/>(OpenAI / Azure / local)"]

    subgraph VM["Quicksand Linux VM (untrusted)"]
        Tools["execute -> sb.execute()<br/>NetworkPolicy.deny_all()"]
    end

    Loop <-->|"prompts, tool calls & results"| API
    Loop <-->|"commands & stdout/stderr"| Tools
```

With this split:

- **Host-side credentials.** The host reads `OPENAI_API_KEY` without passing it to the guest. Keep credentials out of the image and mounted files too.
- **No direct guest Internet or LAN access by default.** `NetworkPolicy.deny_all()` restricts the VM's network, not the host's API requests. The model provider receives command output, which can include contents of read-only files.
- **Disposable VM-local state.** Exiting `async with Sandbox(...)` discards changes inside the VM. Changes to writable host mounts persist.

## Prerequisites

Install Quicksand and the OpenAI Python SDK, then set your API key. Streaming agent and transport errors requires `quicksand-core` 0.17.1 or later.

```bash
pip install --upgrade quick-sandbox openai
export OPENAI_API_KEY="sk-..."
```

No Docker daemon or root privileges are required.

## A sandboxed coding agent

This example uses the OpenAI Responses API directly (no agent framework required) to give a model an `execute` tool backed by `sb.execute()`, with optional `cwd`, `env`, and `timeout` parameters:

```python
import asyncio
import json
import math
import os
import sys
from collections import deque
from itertools import groupby
from typing import Any

from openai import AsyncOpenAI
from quicksand import Sandbox

MAX_STREAM_CHARS = 1_000_000
MAX_OUTPUT_CHARS = 8_000

TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "name": "execute",
        "strict": False,
        "description": (
            "Execute a shell command inside the isolated Linux VM and return "
            "its exit code, stdout, and stderr. Each call runs in a fresh shell."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Shell command to run inside the sandbox.",
                },
                "cwd": {
                    "type": "string",
                    "description": "Working directory inside the VM (default: /workspace).",
                },
                "env": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "Extra environment variables for this command.",
                },
                "timeout": {
                    "type": "number",
                    "description": "Timeout in seconds (default: 30, max: 120).",
                },
            },
            "required": ["command"],
            "additionalProperties": False,
        },
    },
]


class OutputLimitExceeded(RuntimeError):
    """Stop a command before Quicksand accumulates an unbounded result."""


class OutputBuffer:
    """Keep only the beginning and a rolling end of the log until we add labels."""

    def __init__(self) -> None:
        self._head: list[tuple[str, str]] = []
        self._tail: deque[tuple[str, str]] = deque()
        self._head_left = MAX_OUTPUT_CHARS
        self._tail_size = 0
        self._remaining = MAX_STREAM_CHARS

    def append(self, stream: str, text: str) -> None:
        if len(text) > self._remaining:
            raise OutputLimitExceeded(
                f"Command exceeded {MAX_STREAM_CHARS:,} output characters; cancellation requested."
            )
        self._remaining -= len(text)
        n = min(self._head_left, len(text))
        if n:
            self._head.append((stream, text[:n]))
            self._head_left -= n
        if n == len(text):
            return

        suffix = text[max(n, len(text) - MAX_OUTPUT_CHARS) :]
        self._tail.append((stream, suffix))
        self._tail_size += len(suffix)
        # Drop whole chunks so a series of tiny writes never recopies a long line.
        while self._tail_size - len(self._tail[0][1]) >= MAX_OUTPUT_CHARS:
            self._tail_size -= len(self._tail.popleft()[1])

    def chunks(self) -> list[tuple[str, str]]:
        return [*self._head, *self._tail]


def format_output(
    exit_code: int, chunks: list[tuple[str, str]], max_chars: int = MAX_OUTPUT_CHARS
) -> str:
    header = f"exit_code: {exit_code}"
    lines: list[tuple[str, str]] = []
    for stream, group in groupby(chunks, key=lambda chunk: chunk[0]):
        text = "".join(part for _, part in group)
        label = f"\n{stream}: "
        lines.extend((label, line) for line in text.splitlines())

    if len(header) + sum(len(label) + len(line) for label, line in lines) <= max_chars:
        return header + "".join(label + line for label, line in lines)

    def take(budget: int, *, tail: bool) -> str:
        parts: list[str] = []
        for label, line in reversed(lines) if tail else lines:
            budget -= len(label)
            if budget <= 0:
                break
            fragment = line[-budget:] if tail else line[:budget]
            parts.append(label + fragment)
            budget -= len(fragment)
        return "".join(reversed(parts) if tail else parts)

    marker = "\n... [truncated] ..."
    budget = max_chars - len(header) - len(marker)
    if budget <= 0:
        return (header + marker)[:max_chars]
    head = budget // 4
    return header + take(head, tail=False) + marker + take(budget - head, tail=True)


def write_console(text: str, stream: str = "stdout") -> None:
    dest = sys.stderr if stream == "stderr" else sys.stdout
    try:
        dest.write(text)
    except UnicodeEncodeError:
        dest.write(text.encode(dest.encoding, errors="backslashreplace").decode(dest.encoding))
    dest.flush()


async def run_execute_tool(sb: Sandbox, raw_arguments: str) -> str:
    try:
        args = json.loads(raw_arguments)
    except ValueError as exc:
        return f"Invalid JSON arguments: {exc}"

    if not isinstance(args, dict) or not isinstance(args.get("command"), str):
        return "Invalid arguments: 'command' must be a string."
    fields = TOOLS[0]["parameters"]["properties"]
    if args.keys() - fields.keys():
        return f"Invalid arguments: only {', '.join(fields)} are supported."

    cwd = "/workspace" if args.get("cwd") is None else args["cwd"]
    if not isinstance(cwd, str) or not cwd:
        return "Invalid arguments: 'cwd' must be a non-empty string."

    env = args.get("env")
    if env is not None and (
        not isinstance(env, dict)
        or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items())
    ):
        return "Invalid arguments: 'env' must be an object mapping strings to strings."

    raw_timeout = 30.0 if args.get("timeout") is None else args["timeout"]
    if (
        isinstance(raw_timeout, bool)
        or not isinstance(raw_timeout, (int, float))
        or (isinstance(raw_timeout, float) and not math.isfinite(raw_timeout))
    ):
        return "Invalid arguments: 'timeout' must be a finite number."
    timeout = float(min(max(raw_timeout, 1.0), 120.0))
    _, report = await execute_bounded(sb, args["command"], cwd=cwd, env=env, timeout=timeout)
    return report


async def execute_bounded(
    sb: Sandbox, command: str, *, cwd: str, env: dict[str, str] | None, timeout: float
) -> tuple[int, str]:
    output = OutputBuffer()

    def record(stream: str, chunk: str) -> None:
        if not chunk:
            return
        output.append(stream, chunk)
        write_console(chunk, stream)

    diagnostic = ""
    try:
        result = await sb.execute(
            command,
            cwd=cwd,
            env=env,
            timeout=timeout,
            stdin=b"",  # Send EOF immediately and get process-group cleanup on timeout.
            on_stdout=lambda chunk: record("stdout", chunk),
            on_stderr=lambda chunk: record("stderr", chunk),
        )
        exit_code = result.exit_code
    except OutputLimitExceeded as error:
        exit_code = -1
        diagnostic = f"\nstderr: {error}"
        write_console(f"\n{error}\n", "stderr")

    chunks = output.chunks()
    if not diagnostic and chunks and not chunks[-1][1].endswith("\n"):
        write_console("\n", chunks[-1][0])
    report = format_output(exit_code, chunks, MAX_OUTPUT_CHARS - len(diagnostic)) + diagnostic
    return exit_code, report


async def run_agent(client: AsyncOpenAI, sb: Sandbox, task: str, *, max_turns: int = 15) -> str:
    input_items: list[Any] = [{"role": "user", "content": task}]

    for turn in range(1, max_turns + 1):
        response = await client.responses.create(
            model=os.environ.get("OPENAI_MODEL", "gpt-6.2-sol"),
            instructions="You are a coding assistant in an offline Linux VM. Work in /workspace.",
            tools=TOOLS,
            tool_choice="none" if turn == max_turns else "auto",
            input=input_items,
        )

        if response.status != "completed":
            detail = response.error or response.incomplete_details
            raise RuntimeError(f"Model response {response.status}: {detail}")

        answer_parts: list[str] = []
        for item in response.output:
            if item.type != "message":
                continue
            phase = getattr(item, "phase", None)
            for part in item.content:
                if part.type == "refusal":
                    raise RuntimeError(f"Model refused: {part.refusal}")
                if part.type == "output_text" and phase in (None, "final_answer"):
                    answer_parts.append(part.text)

        tool_calls = [item for item in response.output if item.type == "function_call"]
        if not tool_calls:
            answer = "".join(answer_parts)
            if answer.strip():
                return answer
            raise RuntimeError("Model returned neither a final answer nor a tool call.")

        if turn == max_turns:
            break
        input_items.extend(response.output)
        for call in tool_calls:
            if call.name != "execute":
                output = f"Unknown tool: {call.name}"
            else:
                output = await run_execute_tool(sb, call.arguments)
            input_items.append(
                {
                    "type": "function_call_output",
                    "call_id": call.call_id,
                    "output": output,
                }
            )

    raise RuntimeError(f"Agent reached max_turns ({max_turns}) without finishing.")


async def prepare_workspace(sb: Sandbox) -> None:
    setup = await sb.execute("mkdir -p /workspace", stdin=b"")
    if setup.exit_code != 0:
        raise RuntimeError(f"Cannot create /workspace (exit {setup.exit_code}): {setup.stderr}")


async def main() -> None:
    async with AsyncOpenAI() as client, Sandbox(image="python:3.12-slim") as sb:
        await prepare_workspace(sb)
        answer = await run_agent(
            client,
            sb,
            "Write a Python module and unittest suite for computing primes in /workspace, run the tests, and report the results.",
        )
        write_console(answer + "\n")


asyncio.run(main())
```

A few details worth keeping in any production loop:

- **Validate tool arguments on the host.** This example uses `strict: false` for the optional fields and arbitrary `env` keys. Return argument errors as `function_call_output` strings so the model can correct its request.
- **Check model responses.** Only execute calls from a completed response without a refusal. Read the message parts directly: `response.output_text` also includes intermediate commentary, which isn't a final answer.
- **Stream and interleave output.** `on_stdout` and `on_stderr` print chunks live. The tool result labels lines `stdout:` or `stderr:` in the order the callbacks received them.
- **Clamp `timeout=` on the host.** Each request gets 1–120 seconds. Passing `stdin=b""` sends EOF immediately and selects [stdin-enabled execution](03-running-commands.md#streaming-stdin), so the guest terminates the command's process group on timeout and returns `exit_code == -1`. If the guest lacks `stdin_streaming`, upgrade [quicksand-kernel](../packages/quicksand-kernel.md) on the host and start a new sandbox. That package supplies the guest agent, not the container image.
- **Limit output twice.** Quicksand collects streamed output for `ExecuteResult`, so the callbacks request cancellation if stdout and stderr together exceed 1,000,000 characters. The model gets at most 8,000 characters per command, including the exit code, stream labels, truncation marker, and any cancellation notice. Keeping both ends of the log preserves test summaries and tracebacks.
- **Reserve the last turn for the answer.** Disable tools on that turn and reject any further calls. There would be no turn left to send their results back to the model.
- **Each `execute()` is a fresh shell.** Note in the tool description that each call runs in a fresh shell (so `cd` and shell variables do not persist across calls), and expose `cwd` and `env` on the tool so the model can set them cleanly per command.

## Working on local files

Mount only files you're prepared to share with the model provider. A read-only mount prevents writes, not reads or inclusion in tool output. To share a host directory, mount it into `/workspace` (see [File Exchange](04-file-exchange.md)):

```python
from quicksand import Mount, Sandbox

# Read-only mount for code review, auditing, or log analysis
async with Sandbox(
    image="python:3.12-slim",
    mounts=[Mount("./my-repo", "/workspace", readonly=True)],
) as sb:
    ...

# Read-write mount when you want edits written back to the host
async with Sandbox(
    image="python:3.12-slim",
    mounts=[Mount("./my-repo", "/workspace")],
) as sb:
    ...
```

CIFS mounts work even under the default `NetworkPolicy.deny_all()`, so the agent can read and edit your project without gaining internet access. If the agent runs `git` commands inside a mounted repository, pass `-c core.filemode=false` (for example, `git -c core.filemode=false status`) so synthesized CIFS permissions do not appear as mode-only diffs.

## Rolling back mistakes with checkpoints

If an agent installs broken packages or corrupts the environment mid-task, use `checkpoint()` and `revert()` to snap the entire VM (RAM and disk) back to a clean baseline without rebooting (see [Save and Rollback](05-save-and-rollback.md)):

```python
async def run_verified(client: AsyncOpenAI, task: str) -> str:
    async with Sandbox(image="python:3.12-slim") as sb:
        await prepare_workspace(sb)
        await sb.checkpoint("clean")

        for _ in range(3):
            answer = await run_agent(client, sb, task)
            code, report = await execute_bounded(
                sb, "python3 -m unittest discover", cwd="/workspace", env=None, timeout=30
            )
            if code == 0:
                break
            await sb.revert("clean")
        else:
            raise RuntimeError(f"Verification failed after 3 attempts:\n{report}")
        return answer
```

Note that `revert()` rolls back the VM's disk and RAM, not changes already written through a read-write host `Mount`. For full rollback isolation, copy files into the VM (or mount the host repo `readonly=True` and copy to `/workspace`) before checkpointing.

## Scoping network access

Keep the default `NetworkPolicy.deny_all()` whenever the task can run offline. If the agent needs to install packages or call a specific endpoint, allowlist only the domains it needs instead of opening the full internet (see [Network and Isolation](07-network-and-isolation.md)):

```python
from quicksand import Egress, NetworkPolicy, Sandbox

policy = NetworkPolicy(
    Egress.allow("pypi.org", "*.pythonhosted.org", ports=443),
)

async with Sandbox(image="python:3.12-slim", network=policy) as sb:
    ...
```

All `NetworkPolicy` rules are enforced on the host outside the guest kernel, and block cloud metadata (IMDS), host loopback, and private LAN addresses by default.

## Using other models and agent frameworks

Nothing in Quicksand ties you to OpenAI:

- **Azure OpenAI, Ollama, vLLM, or LiteLLM:** Pass `base_url=` and `api_key=` to `AsyncOpenAI(...)` (or set `OPENAI_BASE_URL`) and change the `model` string.
- **Anthropic Messages API or agent frameworks (OpenAI Agents SDK, PydanticAI, LangGraph, Microsoft Agent Framework):** Expose `run_execute_tool` through your framework's tool interface to keep the same validation, timeout, and output limits. Keep the `async with Sandbox(...) as sb:` lifecycle around the agent run.
- **Pre-built environments:** Use `AgentSandbox()` (`quick-sandbox[agent]`) for Python, `uv`, and build tools, or `CuaSandbox()` (`quick-sandbox[cua]`) for browser automation with Playwright, Chromium, and Xvfb.
- **Desktop control:** Use `UbuntuDesktopSandbox()` or `AlpineDesktopSandbox()` for [screenshots, keyboard, and mouse input](06-desktop-control.md). Both enable the display by default.

## Runnable example

The [CLI example](https://github.com/microsoft/quicksand/blob/main/examples/ai_agent.py) runs the default coding task only inside a disposable workspace. To use `--workspace`, supply an existing host directory and an explicit task. Add `--readonly` to prevent writes to that directory.

```bash
pip install --upgrade quick-sandbox openai
export OPENAI_API_KEY="sk-..."

# Run with the default coding task inside an offline python:3.12-slim VM
python examples/ai_agent.py

# Mount a local project read-only and ask the agent to inspect it
python examples/ai_agent.py --workspace ./my-project --readonly "Summarize the architecture of this codebase"
```
