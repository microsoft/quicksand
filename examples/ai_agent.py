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
import os
from pathlib import Path
from typing import Any

from openai import AsyncOpenAI  # ty: ignore[unresolved-import]
from quicksand import ExecuteResult, Mount, Sandbox

SYSTEM_PROMPT = (
    "You are a careful software engineering assistant with access to an isolated "
    "Linux VM via the run_command tool. Your working directory is /workspace. "
    "The VM has no internet access. Run commands to inspect files, write code, "
    "and verify your work before answering."
)

TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "name": "run_command",
        "strict": True,
        "description": (
            "Execute a shell command inside the isolated Linux VM and return "
            "its exit code, stdout, and stderr. Each call runs in a fresh shell "
            "in /workspace."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Shell command to execute inside the sandbox.",
                },
            },
            "required": ["command"],
            "additionalProperties": False,
        },
    },
]

MAX_OUTPUT_CHARS = 8_000


def format_result(result: ExecuteResult, max_chars: int = MAX_OUTPUT_CHARS) -> str:
    """Format an ExecuteResult for the model, truncating oversized output."""

    def truncate(text: str) -> str:
        if len(text) <= max_chars:
            return text
        omitted = len(text) - max_chars
        return f"{text[:max_chars]}\n... [truncated {omitted} characters]"

    parts = [f"exit_code: {result.exit_code}"]
    if result.stdout:
        parts.append(f"stdout:\n{truncate(result.stdout)}")
    if result.stderr:
        parts.append(f"stderr:\n{truncate(result.stderr)}")
    return "\n".join(parts)


async def run_agent(
    client: AsyncOpenAI,
    sb: Sandbox,
    task: str,
    *,
    model: str,
    max_turns: int = 15,
    cwd: str = "/workspace",
    command_timeout: float = 30.0,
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
            if call.name != "run_command":
                output = f"Unknown tool: {call.name}"
            else:
                try:
                    command = json.loads(call.arguments)["command"]
                except (json.JSONDecodeError, KeyError, TypeError) as exc:
                    output = f"Invalid arguments: {exc}"
                else:
                    print(f"[turn {turn}] $ {command}")
                    result = await sb.execute(command, cwd=cwd, timeout=command_timeout)
                    output = format_result(result)
                    print(f"  -> exit_code={result.exit_code}")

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
        default=os.environ.get("OPENAI_MODEL", "gpt-5.4"),
        help="OpenAI model name (default: $OPENAI_MODEL or gpt-5.4).",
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
