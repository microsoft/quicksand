# Sandboxing an AI Agent

The safest way to sandbox an AI agent with Quicksand is to keep the **agent loop and API keys on the host** and execute only the **agent's tools inside the VM**.

```mermaid
graph LR
    subgraph Host["Host Process (trusted)"]
        Loop["Agent Loop<br/>(OPENAI_API_KEY stays here)"]
    end

    API["Model API<br/>(OpenAI / Azure / local)"]

    subgraph VM["Quicksand Linux VM (untrusted)"]
        Tools["execute -> sb.execute()<br/>NetworkPolicy.deny_all()"]
    end

    Loop <-->|"prompts & tool calls"| API
    Loop <-->|"commands & stdout/stderr"| Tools
```

With this split:

- **No credentials inside the VM.** Even if the agent runs malicious code or is prompt-injected, `OPENAI_API_KEY` is never in the guest environment.
- **Offline by default.** Sandboxes boot with `NetworkPolicy.deny_all()`, so code executed by the agent cannot exfiltrate data or talk to your LAN.
- **Disposable state.** When the `async with Sandbox(...)` block exits, the VM and everything the agent wrote inside it are gone.

## Prerequisites

Install Quicksand and the OpenAI Python SDK, then set your API key:

```bash
pip install quick-sandbox openai
export OPENAI_API_KEY="sk-..."
```

No Docker daemon or root privileges are required.

## Minimal sandboxed agent

This example uses the OpenAI Responses API directly (no agent framework required) to give a model an `execute` tool backed by `sb.execute()`, with optional `cwd`, `env`, and `timeout` parameters:

```python
import asyncio
import json
import os
import sys
from typing import Any

from openai import AsyncOpenAI
from quicksand import Sandbox

TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "name": "execute",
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


def format_output(exit_code: int, chunks: list[tuple[str, str]], max_chars: int = 8_000) -> str:
    lines = [f"exit_code: {exit_code}"]
    for stream, text in chunks:
        for line in text.splitlines():
            lines.append(f"{stream}: {line}")

    output = "\n".join(lines)
    if len(output) <= max_chars:
        return output
    return f"{output[:max_chars]}\n... [truncated {len(output) - max_chars} chars]"


async def run_agent(client: AsyncOpenAI, sb: Sandbox, task: str, *, max_turns: int = 15) -> str:
    input_items: list[Any] = [{"role": "user", "content": task}]

    for _ in range(max_turns):
        response = await client.responses.create(
            model=os.environ.get("OPENAI_MODEL", "gpt-6.2-sol"),
            instructions="You are a coding assistant in an offline Linux VM. Work in /workspace.",
            tools=TOOLS,
            input=input_items,
        )

        tool_calls = [item for item in response.output if item.type == "function_call"]
        if not tool_calls:
            return response.output_text

        input_items.extend(response.output)
        for call in tool_calls:
            args = json.loads(call.arguments)
            timeout = min(max(float(args.get("timeout", 30)), 1.0), 120.0)
            chunks: list[tuple[str, str]] = []

            def record(stream: str, chunk: str, *, buf: list[tuple[str, str]] = chunks) -> None:
                dest = sys.stderr if stream == "stderr" else sys.stdout
                print(chunk, end="", file=dest, flush=True)
                if buf and buf[-1][0] == stream:
                    buf[-1] = (stream, buf[-1][1] + chunk)
                else:
                    buf.append((stream, chunk))

            result = await sb.execute(
                args["command"],
                cwd=args.get("cwd", "/workspace"),
                env=args.get("env"),
                timeout=timeout,
                on_stdout=lambda chunk: record("stdout", chunk),
                on_stderr=lambda chunk: record("stderr", chunk),
            )
            input_items.append(
                {
                    "type": "function_call_output",
                    "call_id": call.call_id,
                    "output": format_output(result.exit_code, chunks),
                }
            )

    raise RuntimeError(f"Agent reached max_turns ({max_turns}) without finishing.")


async def main() -> None:
    client = AsyncOpenAI()
    # Pulls python:3.12-slim on first run and boots it offline (NetworkPolicy.deny_all()).
    async with Sandbox(image="python:3.12-slim") as sb:
        await sb.execute("mkdir -p /workspace")
        answer = await run_agent(
            client,
            sb,
            "Write a Python module and unittest suite for computing primes in /workspace, run the tests, and report the results.",
        )
        print(answer)


asyncio.run(main())
```

A few details worth keeping in any production loop:

- **Stream and interleave output.** `on_stdout` and `on_stderr` stream chunks live to the host while preserving chronological order between `stdout:` and `stderr:` lines in the tool output returned to the model.
- **Clamp `timeout=` on the host.** Let the model request longer timeouts for slow builds/tests, but enforce a host-side ceiling. `sb.execute()` returns `exit_code == -1` on timeout instead of hanging your agent forever.
- **Truncate `stdout`/`stderr`.** A runaway command (like `find /` or verbose build logs) can otherwise blow past your model's context window.
- **Cap `max_turns`.** Always bound the tool loop on the host side.
- **Each `execute()` is a fresh shell.** Remind the model in `instructions` that `cd` and shell variables do not persist across calls, and expose `cwd` and `env` on the tool so it can set them cleanly per command.

## Working on local files

To let the agent inspect or edit a host directory, mount it into `/workspace` (see [File Exchange](04-file-exchange.md)):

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
async with Sandbox(image="python:3.12-slim") as sb:
    await sb.execute("mkdir -p /workspace")
    await sb.checkpoint("clean")

    for attempt in range(3):
        answer = await run_agent(client, sb, task)
        verify = await sb.execute("python3 -m unittest discover -s /workspace")
        if verify.exit_code == 0:
            break
        await sb.revert("clean")  # Undo all agent changes before retrying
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
- **Anthropic Messages API or agent frameworks (OpenAI Agents SDK, PydanticAI, LangGraph, Microsoft Agent Framework):** Wrap `await sb.execute(command, cwd="/workspace", timeout=30)` as a tool function in your framework of choice and keep the `async with Sandbox(...) as sb:` lifecycle around your agent run.
- **Pre-built environments:** Swap `Sandbox(image="python:3.12-slim")` for `AgentSandbox()` (Python, `uv`, `build-essential`, and common utilities) or `UbuntuDesktopSandbox()` / `CuaSandbox()` if your agent also needs screenshot and mouse/keyboard tools (see [Desktop Control](06-desktop-control.md)).

## Runnable example

A full CLI-configurable version of this example is included in [`examples/ai_agent.py`](https://github.com/microsoft/quicksand/blob/main/examples/ai_agent.py):

```bash
pip install quick-sandbox openai
export OPENAI_API_KEY="sk-..."

# Run with the default coding task inside an offline python:3.12-slim VM
python examples/ai_agent.py

# Mount a local project read-only and ask the agent to inspect it
python examples/ai_agent.py --workspace ./my-project --readonly "Summarize the architecture of this codebase"
```
