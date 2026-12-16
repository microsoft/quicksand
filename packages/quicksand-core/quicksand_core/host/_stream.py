"""Output shared by the HTTP and virtio-serial execution streams."""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any


async def receive_with_timeout(
    response: Awaitable[dict[str, Any]], timeout: float
) -> dict[str, Any]:
    deadline = asyncio.timeout(timeout)
    try:
        async with deadline:
            return await response
    except TimeoutError:
        if not deadline.expired():
            raise
        return {"error": {"message": f"Stream timed out after {timeout}s"}}


@dataclass
class ExecutionStream:
    """Keep output outside the receive task so a timeout cannot discard it."""

    on_stdout: Callable[[str], None] | None
    on_stderr: Callable[[str], None] | None
    ready: asyncio.Event | None
    capture_output: bool = True
    _stdout: list[str] = field(default_factory=list, init=False)
    _stderr: list[str] = field(default_factory=list, init=False)
    _last_stderr: str | None = field(default=None, init=False)

    def feed(self, frame: dict[str, Any]) -> bool:
        """Dispatch a frame and report whether it ends the stream."""
        stream = frame.get("stream")
        if "error" in frame or stream == "exit":
            return True
        if stream == "ready" and self.ready is not None:
            self.ready.set()
        elif stream == "stdout":
            data = frame.get("data", "")
            if self.capture_output or self.on_stdout is None:
                self._stdout.append(data)
            if self.on_stdout is not None:
                self.on_stdout(data)
        elif stream == "stderr":
            data = frame.get("data", "")
            self._last_stderr = data
            if self.capture_output or self.on_stderr is None:
                self._stderr.append(data)
            if self.on_stderr is not None:
                self.on_stderr(data)
        return False

    def finish(self, frame: dict[str, Any]) -> dict[str, Any]:
        output = {"stdout": "".join(self._stdout), "stderr": "".join(self._stderr)}
        if "error" in frame:
            error = frame["error"]
            # The guest reports a failed pipe write on both the stdin request and stderr.
            if (
                frame.get("stream") == "stdin"
                and not error.get("ambiguous")
                and self._last_stderr == error["message"]
            ):
                if not self._stderr:
                    output["stderr"] = error["message"]
                return {"result": {**output, "exit_code": -1}}
            return {"error": {**error, **output}}
        return {"result": {**output, "exit_code": frame.get("exit_code", -1)}}
