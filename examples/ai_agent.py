"""Sandboxed AI agent example using the OpenAI Responses API.

The agent loop and API key stay on the host while every command the model
requests runs inside an isolated, offline Quicksand Linux VM.

Install:
    pip install quick-sandbox openai

Run:
    export OPENAI_API_KEY="sk-..."
    python examples/ai_agent.py
    python examples/ai_agent.py "Write a prime-number script in /workspace and test it"
    python examples/ai_agent.py --workspace ./my-project "Run pytest and summarize any failures"
"""

import argparse
import asyncio
import json
import math
import os
import sys
from pathlib import Path
from typing import Any

from openai import AsyncOpenAI  # ty: ignore[unresolved-import]
from quicksand import Mount, Sandbox

SYSTEM_PROMPT = (
    "You are a careful software engineering assistant with access to an isolated "
    "Linux VM via the execute tool. Your default working directory is /workspace. "
    "The VM has no internet access. Run commands to inspect files, write code, "
    "and verify your work before answering."
)

DEFAULT_COMMAND_TIMEOUT = 30.0
MAX_COMMAND_TIMEOUT = 120.0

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
                    "description": "Shell command to execute inside the sandbox.",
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
                    "description": (
                        f"Timeout in seconds (default: {int(DEFAULT_COMMAND_TIMEOUT)}, "
                        f"max: {int(MAX_COMMAND_TIMEOUT)})."
                    ),
                },
            },
            "required": ["command"],
            "additionalProperties": False,
        },
    },
]

MAX_OUTPUT_CHARS = 8_000


def format_output(
    exit_code: int,
    chunks: list[tuple[str, str]],
    max_chars: int = MAX_OUTPUT_CHARS,
) -> str:
    """Format interleaved stdout/stderr chunks for the model, keeping head and tail."""
    lines = [f"exit_code: {exit_code}"]
    for stream, text in chunks:
        for line in text.splitlines():
            lines.append(f"{stream}: {line}")

    output = "\n".join(lines)
    if len(output) <= max_chars:
        return output
    head = max_chars // 4
    tail = max_chars - head
    omitted = len(output) - max_chars
    return (
        f"{output[:head]}\n... [truncated {omitted} characters] ...\n{output[len(output) - tail :]}"
    )


async def run_execute_tool(
    sb: Sandbox,
    raw_arguments: str,
    *,
    default_cwd: str = "/workspace",
    default_timeout: float = DEFAULT_COMMAND_TIMEOUT,
    max_timeout: float = MAX_COMMAND_TIMEOUT,
    turn: int = 1,
) -> str:
    """Validate tool arguments and execute a command in the sandbox."""
    try:
        args = json.loads(raw_arguments)
    except json.JSONDecodeError as exc:
        return f"Invalid JSON arguments: {exc}"

    if not isinstance(args, dict) or not isinstance(args.get("command"), str):
        return "Invalid arguments: 'command' must be a string."

    command: str = args["command"]

    cwd = default_cwd if args.get("cwd") is None else args["cwd"]
    if not isinstance(cwd, str) or not cwd:
        return "Invalid arguments: 'cwd' must be a non-empty string."

    env = args.get("env")
    if env is not None and (
        not isinstance(env, dict)
        or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items())
    ):
        return "Invalid arguments: 'env' must be an object mapping strings to strings."

    raw_timeout = default_timeout if args.get("timeout") is None else args["timeout"]
    if (
        isinstance(raw_timeout, bool)
        or not isinstance(raw_timeout, (int, float))
        or not math.isfinite(raw_timeout)
    ):
        return "Invalid arguments: 'timeout' must be a finite number."
    timeout = min(max(float(raw_timeout), 1.0), max_timeout)

    chunks: list[tuple[str, str]] = []

    def record(stream: str, chunk: str) -> None:
        dest = sys.stderr if stream == "stderr" else sys.stdout
        print(chunk, end="", file=dest, flush=True)
        if chunks and chunks[-1][0] == stream:
            chunks[-1] = (stream, chunks[-1][1] + chunk)
        else:
            chunks.append((stream, chunk))

    print(f"[turn {turn}] ({cwd}) $ {command}", flush=True)
    result = await sb.execute(
        command,
        cwd=cwd,
        env=env,
        timeout=timeout,
        on_stdout=lambda chunk: record("stdout", chunk),
        on_stderr=lambda chunk: record("stderr", chunk),
    )
    if chunks and chunks[-1][1] and not chunks[-1][1].endswith("\n"):
        dest = sys.stderr if chunks[-1][0] == "stderr" else sys.stdout
        print(file=dest, flush=True)
    print(f"  -> exit_code={result.exit_code}", flush=True)
    return format_output(result.exit_code, chunks)


async def run_agent(
    client: AsyncOpenAI,
    sb: Sandbox,
    task: str,
    *,
    model: str,
    max_turns: int = 15,
    cwd: str = "/workspace",
    command_timeout: float = DEFAULT_COMMAND_TIMEOUT,
) -> str:
    """Run an OpenAI Responses API tool loop against a Quicksand sandbox."""
    input_items: list[Any] = [{"role": "user", "content": task}]

    for turn in range(1, max_turns + 1):
        response = await client.responses.create(
            model=model,
            instructions=SYSTEM_PROMPT,
            tools=TOOLS,
            input=input_items,
        )

        tool_calls = [item for item in response.output if item.type == "function_call"]
        if not tool_calls:
            return response.output_text

        input_items.extend(response.output)

        for call in tool_calls:
            if call.name != "execute":
                output = f"Unknown tool: {call.name}"
            else:
                output = await run_execute_tool(
                    sb,
                    call.arguments,
                    default_cwd=cwd,
                    default_timeout=command_timeout,
                    turn=turn,
                )

            input_items.append(
                {
                    "type": "function_call_output",
                    "call_id": call.call_id,
                    "output": output,
                }
            )

    raise RuntimeError(f"Agent reached max_turns ({max_turns}) without a final answer.")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run an AI agent inside a Quicksand VM.")
    parser.add_argument(
        "task",
        nargs="?",
        default=(
            "Create a small Python module in /workspace/stats.py that computes mean, "
            "median, and standard deviation, write unit tests for it, run them, and "
            "report the results."
        ),
        help="Prompt for the agent.",
    )
    parser.add_argument(
        "--model",
        default=os.environ.get("OPENAI_MODEL", "gpt-6.2-sol"),
        help="OpenAI model name (default: $OPENAI_MODEL or gpt-6.2-sol).",
    )
    parser.add_argument(
        "--image",
        default="python:3.12-slim",
        help="Sandbox image to boot (default: python:3.12-slim).",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="Optional host directory to mount at /workspace inside the VM.",
    )
    parser.add_argument(
        "--readonly",
        action="store_true",
        help="Mount --workspace read-only so the agent cannot modify host files.",
    )
    parser.add_argument(
        "--max-turns",
        type=int,
        default=15,
        help="Maximum model turns before stopping (default: 15).",
    )
    return parser.parse_args()


async def main() -> None:
    args = parse_args()
    client = AsyncOpenAI()

    mounts = []
    if args.workspace is not None:
        workspace = args.workspace.resolve()
        mounts.append(Mount(str(workspace), "/workspace", readonly=args.readonly))

    # Default network policy is NetworkPolicy.deny_all(): the VM has no internet
    # access and never sees OPENAI_API_KEY.
    async with Sandbox(image=args.image, mounts=mounts) as sb:
        if not mounts:
            await sb.execute("mkdir -p /workspace")

        answer = await run_agent(
            client,
            sb,
            args.task,
            model=args.model,
            max_turns=args.max_turns,
        )
        print("\n--- Final Answer ---\n")
        print(answer)


if __name__ == "__main__":
    asyncio.run(main())
