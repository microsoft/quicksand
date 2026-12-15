"""Sandboxed AI agent example using the OpenAI Responses API.

The agent loop and API key stay on the host while every command the model
requests runs inside an isolated, offline Quicksand Linux VM.
Command output goes to the model provider, even for read-only workspaces.
Changes to writable workspaces persist on the host.

Install:
    pip install --upgrade quick-sandbox openai

Run:
    export OPENAI_API_KEY="sk-..."
    python examples/ai_agent.py
    python examples/ai_agent.py "Write a prime-number script in /workspace and test it"
    python examples/ai_agent.py --workspace ./my-project --readonly "Run python -m unittest"
"""

import argparse
import asyncio
import json
import math
import os
import sys
from collections import deque
from itertools import groupby
from pathlib import Path
from typing import Any

from openai import AsyncOpenAI  # ty: ignore[unresolved-import]
from quicksand import Mount, Sandbox

DEFAULT_CWD = "/workspace"
DEFAULT_COMMAND_TIMEOUT = 30.0
MAX_COMMAND_TIMEOUT = 120.0
MAX_STREAM_CHARS = 1_000_000
MAX_OUTPUT_CHARS = 8_000

SYSTEM_PROMPT = (
    "You are a careful software engineering assistant with access to an isolated "
    f"Linux VM via the execute tool. Your default working directory is {DEFAULT_CWD}. "
    "The VM has no internet access. Run commands to inspect files, write code, "
    "and verify your work before answering."
)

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
                    "description": "Shell command to execute inside the sandbox.",
                },
                "cwd": {
                    "type": "string",
                    "description": f"Working directory inside the VM (default: {DEFAULT_CWD}).",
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
    exit_code: int,
    chunks: list[tuple[str, str]],
    max_chars: int = MAX_OUTPUT_CHARS,
) -> str:
    """Keep the start and end of a log without losing the stream labels."""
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


async def run_execute_tool(
    sb: Sandbox,
    raw_arguments: str,
    *,
    turn: int = 1,
) -> str:
    """Validate tool arguments and execute a command in the sandbox."""
    try:
        args = json.loads(raw_arguments)
    except ValueError as exc:
        return f"Invalid JSON arguments: {exc}"

    if not isinstance(args, dict) or not isinstance(args.get("command"), str):
        return "Invalid arguments: 'command' must be a string."
    fields = TOOLS[0]["parameters"]["properties"]
    if args.keys() - fields.keys():
        return f"Invalid arguments: only {', '.join(fields)} are supported."

    command: str = args["command"]

    cwd = DEFAULT_CWD if args.get("cwd") is None else args["cwd"]
    if not isinstance(cwd, str) or not cwd:
        return "Invalid arguments: 'cwd' must be a non-empty string."

    env = args.get("env")
    if env is not None and (
        not isinstance(env, dict)
        or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items())
    ):
        return "Invalid arguments: 'env' must be an object mapping strings to strings."

    raw_timeout = DEFAULT_COMMAND_TIMEOUT if args.get("timeout") is None else args["timeout"]
    if (
        isinstance(raw_timeout, bool)
        or not isinstance(raw_timeout, (int, float))
        or (isinstance(raw_timeout, float) and not math.isfinite(raw_timeout))
    ):
        return "Invalid arguments: 'timeout' must be a finite number."
    timeout = float(min(max(raw_timeout, 1.0), MAX_COMMAND_TIMEOUT))

    output = OutputBuffer()

    def record(stream: str, chunk: str) -> None:
        if not chunk:
            return
        output.append(stream, chunk)
        write_console(chunk, stream)

    write_console(f"[turn {turn}] ({cwd}) $ {command}\n")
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
    write_console(f"  -> exit_code={exit_code}\n")
    return format_output(exit_code, chunks, MAX_OUTPUT_CHARS - len(diagnostic)) + diagnostic


async def run_agent(
    client: AsyncOpenAI,
    sb: Sandbox,
    task: str,
    *,
    model: str,
    max_turns: int = 15,
) -> str:
    """Run an OpenAI Responses API tool loop against a Quicksand sandbox."""
    input_items: list[Any] = [{"role": "user", "content": task}]

    for turn in range(1, max_turns + 1):
        response = await client.responses.create(
            model=model,
            instructions=SYSTEM_PROMPT,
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
                output = await run_execute_tool(sb, call.arguments, turn=turn)

            input_items.append(
                {
                    "type": "function_call_output",
                    "call_id": call.call_id,
                    "output": output,
                }
            )

    raise RuntimeError(f"Agent reached max_turns ({max_turns}) without a final answer.")


def parse_args() -> argparse.Namespace:
    def workspace_dir(value: str) -> Path:
        if not value.strip():
            raise argparse.ArgumentTypeError("workspace path must not be empty")
        path = Path(value)
        if not path.is_dir():
            raise argparse.ArgumentTypeError(f"expected an existing directory: {path}")
        return path.resolve(strict=True)

    parser = argparse.ArgumentParser(description="Run an AI agent's commands in a Quicksand VM.")
    parser.add_argument(
        "task",
        nargs="?",
        help="Prompt for the agent. Required with --workspace.",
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
        type=workspace_dir,
        default=None,
        help=(
            "Mount an existing host directory at /workspace. File contents may reach the "
            "model provider. Changes persist on the host unless you use --readonly."
        ),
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
    args = parser.parse_args()
    if args.max_turns < 1:
        parser.error("--max-turns must be positive")
    if args.readonly and args.workspace is None:
        parser.error("--readonly requires --workspace")
    if args.workspace is not None and args.task is None:
        parser.error("a task is required with --workspace")
    if args.task is None:
        args.task = (
            "Create a small Python module in /workspace/stats.py that computes mean, "
            "median, and standard deviation, write unit tests for it, run them, and "
            "report the results."
        )
    elif not args.task.strip():
        parser.error("task must not be empty")
    return args


async def main() -> None:
    args = parse_args()

    mounts = []
    if args.workspace is not None:
        mounts.append(Mount(str(args.workspace), DEFAULT_CWD, readonly=args.readonly))

    async with Sandbox(image=args.image, mounts=mounts) as sb:
        if not mounts:
            setup = await sb.execute("mkdir -p /workspace", stdin=b"")
            if setup.exit_code != 0:
                raise RuntimeError(
                    f"Cannot create /workspace (exit {setup.exit_code}): {setup.stderr}"
                )

        async with AsyncOpenAI() as client:
            answer = await run_agent(
                client,
                sb,
                args.task,
                model=args.model,
                max_turns=args.max_turns,
            )
        write_console(f"\n--- Final Answer ---\n\n{answer}\n")


if __name__ == "__main__":
    asyncio.run(main())
