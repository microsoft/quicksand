"""execute() applies a local image's recorded ENV and WORKDIR, and env= merges over them."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from quicksand_core import Sandbox
from quicksand_core._types import AgentCapability, ImageConfig, ResolvedImage


def _sandbox(send: AsyncMock, capabilities: set[str], config: ImageConfig | None) -> Sandbox:
    sb = Sandbox(image="alpine")
    sb._is_running = True
    sb._process_manager = MagicMock(is_running=True)
    client = MagicMock()
    client.supports = lambda cap: cap in capabilities
    client.send_request = send
    sb._agent_client = client
    sb._image = ResolvedImage(name="x", chain=[Path("/x.qcow2")], config=config)
    return sb


OK = {"result": {"stdout": "", "stderr": "", "exit_code": 0}}


@pytest.mark.asyncio
async def test_image_env_and_workdir_are_defaults():
    send = AsyncMock(return_value=OK)
    cfg = ImageConfig(env={"PATH": "/opt/bin", "LANG": "C.UTF-8"}, workdir="/app")
    sb = _sandbox(send, {AgentCapability.ENV}, cfg)
    await sb.execute("true")
    _, params, *_ = send.call_args.args
    assert params["cwd"] == "/app"
    assert params["env"] == {"PATH": "/opt/bin", "LANG": "C.UTF-8"}


@pytest.mark.asyncio
async def test_explicit_values_override_image_defaults():
    send = AsyncMock(return_value=OK)
    cfg = ImageConfig(env={"PATH": "/opt/bin", "LANG": "C.UTF-8"}, workdir="/app")
    sb = _sandbox(send, {AgentCapability.ENV}, cfg)
    await sb.execute("true", cwd="/tmp", env={"LANG": "en_US.UTF-8", "EXTRA": "1"})
    _, params, *_ = send.call_args.args
    assert params["cwd"] == "/tmp"
    assert params["env"] == {"PATH": "/opt/bin", "LANG": "en_US.UTF-8", "EXTRA": "1"}


@pytest.mark.asyncio
async def test_workdir_not_applied_for_user_scoped_runs():
    send = AsyncMock(return_value=OK)
    sb = _sandbox(send, {AgentCapability.ENV}, ImageConfig(workdir="/app"))
    await sb.execute("true", user="alice")
    _, params, *_ = send.call_args.args
    assert "cwd" not in params  # the agent defaults to the user's home


@pytest.mark.asyncio
async def test_image_env_skipped_silently_on_old_agent():
    send = AsyncMock(return_value=OK)
    sb = _sandbox(send, set(), ImageConfig(env={"PATH": "/opt/bin"}, workdir="/app"))
    await sb.execute("true")
    _, params, *_ = send.call_args.args
    assert "env" not in params
    assert params["cwd"] == "/app"


@pytest.mark.asyncio
async def test_explicit_env_on_old_agent_raises():
    send = AsyncMock(return_value=OK)
    sb = _sandbox(send, set(), None)
    with pytest.raises(RuntimeError, match="env"):
        await sb.execute("true", env={"X": "1"})
    send.assert_not_called()


@pytest.mark.asyncio
async def test_no_image_config_sends_nothing_extra():
    send = AsyncMock(return_value=OK)
    sb = _sandbox(send, {AgentCapability.ENV}, None)
    await sb.execute("true")
    _, params, *_ = send.call_args.args
    assert "env" not in params and "cwd" not in params


@pytest.mark.asyncio
async def test_argv_form_gets_defaults_too():
    send = AsyncMock(return_value=OK)
    cfg = ImageConfig(env={"PYTHONUNBUFFERED": "1"}, workdir="/srv")
    sb = _sandbox(send, {AgentCapability.ENV, AgentCapability.ARGV}, cfg)
    await sb.execute(["/usr/bin/python3", "-V"])
    _, params, *_ = send.call_args.args
    assert params["argv"] == ["/usr/bin/python3", "-V"]
    assert params["cwd"] == "/srv"
    assert params["env"] == {"PYTHONUNBUFFERED": "1"}
