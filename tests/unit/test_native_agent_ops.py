"""Host-side wiring for agent-native operations: argv execute, mounts, resize, sync.

Everything here uses a mocked agent client, so no VM boots. The host must use
the native endpoints only when the agent advertises the matching capability
and fall back to shell commands otherwise.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from quicksand_core import Sandbox
from quicksand_core._types import (
    AgentCapability,
    Mount,
    NetworkMode,
    QuicksandGuestAgentMethod,
    ResolvedImage,
)
from quicksand_core.sandbox._capabilities import agent_supports


def _client(capabilities: set[str], send: AsyncMock) -> MagicMock:
    client = MagicMock()
    client.capabilities = frozenset(capabilities)
    client.supports = lambda cap: cap in capabilities
    client.send_request = send
    return client


def _running_sandbox(send: AsyncMock, capabilities: set[str], *, pristine=False) -> Sandbox:
    sb = Sandbox(image="alpine", network_mode=NetworkMode.FULL)
    sb._is_running = True
    sb._process_manager = MagicMock(is_running=True)
    sb._agent_client = _client(capabilities, send)
    sb._image = ResolvedImage(name="x", chain=[Path("/x.qcow2")], pristine=pristine)
    return sb


class TestAgentSupports:
    def test_none_client(self):
        assert agent_supports(None, "argv") is False

    def test_client_without_supports_method(self):
        assert agent_supports(object(), "argv") is False

    def test_client_reports(self):
        client = _client({"argv"}, AsyncMock())
        assert agent_supports(client, "argv") is True
        assert agent_supports(client, "mount") is False


class TestArgvExecute:
    @pytest.mark.asyncio
    async def test_list_command_sends_argv_without_shell(self):
        send = AsyncMock(return_value={"result": {"stdout": "3.11", "stderr": "", "exit_code": 0}})
        sb = _running_sandbox(send, {AgentCapability.ARGV})

        result = await sb.execute(["/usr/bin/python3", "-c", "print(1)"], cwd="/app")

        assert result.stdout == "3.11"
        method, params, *_ = send.call_args.args
        assert method == QuicksandGuestAgentMethod.EXECUTE
        assert params["argv"] == ["/usr/bin/python3", "-c", "print(1)"]
        assert params["command"] == ""
        assert params["cwd"] == "/app"

    @pytest.mark.asyncio
    async def test_string_command_has_no_argv(self):
        send = AsyncMock(return_value={"result": {"stdout": "", "stderr": "", "exit_code": 0}})
        sb = _running_sandbox(send, {AgentCapability.ARGV})
        await sb.execute("true", shell="/bin/bash")
        _, params, *_ = send.call_args.args
        assert "argv" not in params
        assert params["command"] == "true"
        assert params["shell"] == "/bin/bash"

    @pytest.mark.asyncio
    async def test_list_command_requires_capability(self):
        send = AsyncMock()
        sb = _running_sandbox(send, set())
        with pytest.raises(RuntimeError, match="argv"):
            await sb.execute(["true"])
        send.assert_not_called()

    @pytest.mark.asyncio
    async def test_empty_list_is_rejected(self):
        sb = _running_sandbox(AsyncMock(), {AgentCapability.ARGV})
        with pytest.raises(ValueError):
            await sb.execute([])

    @pytest.mark.asyncio
    async def test_user_scoped_execute_accepts_list(self):
        send = AsyncMock(return_value={"result": {"uid": 1000, "gid": 1000, "home": "/home/a"}})
        sb = _running_sandbox(send, {AgentCapability.ARGV})
        user = await sb.create_user("a")
        send.return_value = {"result": {"stdout": "a", "stderr": "", "exit_code": 0}}
        result = await user.execute(["id", "-un"])
        assert result.stdout == "a"
        _, params, *_ = send.call_args.args
        assert params["argv"] == ["id", "-un"]
        assert params["user"] == "a"


class TestNativeMounts:
    def _server(self):
        server = MagicMock()
        server.add_share.return_value = "SHARE0"
        server.credentials = ("guest", "")
        server.supports_byte_range_locks = False
        server.get_guestfwd_cmd.return_value = "cmd"
        server.port = 445
        return server

    @pytest.mark.asyncio
    async def test_dynamic_mount_and_unmount_use_agent(self, monkeypatch):
        calls: list[tuple] = []

        async def send(method, params, timeout=30.0):
            calls.append((method, params))
            return {"result": {"ok": True}}

        sb = _running_sandbox(AsyncMock(side_effect=send), {AgentCapability.MOUNT}, pristine=True)
        sb._smb_server = self._server()
        monkeypatch.setattr(
            sb, "execute", AsyncMock(side_effect=AssertionError("shell must not be used"))
        )

        handle = await sb.mount("/host/data", "/mnt/data")
        await sb.unmount(handle)

        methods = [m for m, _ in calls]
        assert methods == [QuicksandGuestAgentMethod.MOUNT, QuicksandGuestAgentMethod.UNMOUNT]
        mount_params = calls[0][1]
        assert mount_params["fstype"] == "cifs"
        assert mount_params["target"] == "/mnt/data"
        assert mount_params["source"].startswith("//") and mount_params["source"].endswith(
            "/SHARE0"
        )
        assert "username=guest" in mount_params["options"]
        assert "password" not in mount_params["options"]
        assert "nobrl" in mount_params["options"]
        assert mount_params["readonly"] is False
        assert calls[1][1] == {"target": "/mnt/data"}

    @pytest.mark.asyncio
    async def test_mount_error_from_agent_is_reported(self, monkeypatch):
        monkeypatch.setattr("quicksand_core.sandbox._mounts.asyncio.sleep", AsyncMock())
        send = AsyncMock(return_value={"error": {"message": "mount: No such device"}})
        sb = _running_sandbox(send, {AgentCapability.MOUNT})
        sb._smb_server = self._server()
        with pytest.raises(RuntimeError, match="No such device"):
            await sb.mount("/host/data", "/mnt/data")

    @pytest.mark.asyncio
    async def test_boot_mounts_9p_via_agent(self, monkeypatch):
        calls: list[tuple] = []

        async def send(method, params, timeout=30.0):
            calls.append((method, params))
            return {"result": {}}

        sb = _running_sandbox(AsyncMock(side_effect=send), {AgentCapability.MOUNT})
        sb.config = sb.config.model_copy(
            update={"mounts": [Mount("/host", "/mnt/p9", readonly=True, type="9p")]}
        )
        monkeypatch.setattr(
            sb, "execute", AsyncMock(side_effect=AssertionError("shell must not be used"))
        )
        await sb._mount_shares()
        assert calls == [
            (
                QuicksandGuestAgentMethod.MOUNT,
                {
                    "source": "pb9p0",
                    "target": "/mnt/p9",
                    "fstype": "9p",
                    "options": "trans=virtio,version=9p2000.L",
                    "readonly": True,
                },
            )
        ]

    @pytest.mark.asyncio
    async def test_without_capability_shell_path_is_used(self, monkeypatch):
        send = AsyncMock(side_effect=AssertionError("agent mount must not be used"))
        sb = _running_sandbox(send, set())
        sb._smb_server = self._server()
        commands: list[str] = []

        async def execute(cmd, **kwargs):
            commands.append(cmd)
            return MagicMock(exit_code=0, stdout="", stderr="")

        monkeypatch.setattr(sb, "execute", execute)
        handle = await sb.mount("/host/data", "/mnt/data")
        await sb.unmount(handle)
        assert any(c.startswith("sudo mkdir -p ") for c in commands)
        assert any(c.startswith("sudo mount -t cifs ") for c in commands)
        assert any(c.startswith("sudo umount ") for c in commands)


class TestNativeResizeAndSync:
    @pytest.mark.asyncio
    async def test_resize_uses_agent_when_supported(self, monkeypatch):
        send = AsyncMock(return_value={"result": {"resized": True, "blocks": 10}})
        sb = _running_sandbox(send, {AgentCapability.RESIZE_FS})
        monkeypatch.setattr(
            sb, "execute", AsyncMock(side_effect=AssertionError("shell must not be used"))
        )
        await sb._expand_guest_filesystem()
        method, params, *_ = send.call_args.args
        assert method == QuicksandGuestAgentMethod.RESIZE_FS
        assert params == {"mountpoint": "/", "device": "/dev/vda"}

    @pytest.mark.asyncio
    async def test_resize_failure_on_pristine_image_raises(self):
        send = AsyncMock(return_value={"error": {"message": "EXT4_IOC_RESIZE_FS: EPERM"}})
        sb = _running_sandbox(send, {AgentCapability.RESIZE_FS}, pristine=True)
        with pytest.raises(RuntimeError, match="EPERM"):
            await sb._expand_guest_filesystem()

    @pytest.mark.asyncio
    async def test_resize_failure_on_packaged_image_falls_back_to_tools(self, monkeypatch):
        send = AsyncMock(return_value={"error": {"message": "nope"}})
        sb = _running_sandbox(send, {AgentCapability.RESIZE_FS})
        commands: list[str] = []

        async def execute(cmd, **kwargs):
            commands.append(cmd)
            return MagicMock(exit_code=0, stdout="whole", stderr="")

        monkeypatch.setattr(sb, "execute", execute)
        await sb._expand_guest_filesystem()
        assert any("resize2fs" in c for c in commands)

    @pytest.mark.asyncio
    async def test_sync_and_trim_use_agent(self, monkeypatch):
        send = AsyncMock(return_value={"result": {"synced": True}})
        sb = _running_sandbox(send, {AgentCapability.SYNC})
        monkeypatch.setattr(
            sb, "execute", AsyncMock(side_effect=AssertionError("shell must not be used"))
        )
        await sb._guest_sync(trim=True)
        methods = [c.args[0] for c in send.call_args_list]
        assert methods == [QuicksandGuestAgentMethod.SYNC, QuicksandGuestAgentMethod.FSTRIM]

    @pytest.mark.asyncio
    async def test_sync_without_capability_uses_shell(self, monkeypatch):
        send = AsyncMock(side_effect=AssertionError("agent sync must not be used"))
        sb = _running_sandbox(send, set())
        commands: list[str] = []

        async def execute(cmd, **kwargs):
            commands.append(cmd)
            return MagicMock(exit_code=0, stdout="", stderr="")

        monkeypatch.setattr(sb, "execute", execute)
        await sb._guest_sync(trim=True)
        assert commands[0] == "sync"
        assert commands[1].startswith("fstrim")

    @pytest.mark.asyncio
    async def test_sync_error_from_agent_raises(self):
        send = AsyncMock(return_value={"error": {"message": "exclusive busy"}})
        sb = _running_sandbox(send, {AgentCapability.SYNC})
        with pytest.raises(RuntimeError, match="exclusive busy"):
            await sb._guest_sync()

    @pytest.mark.asyncio
    async def test_unsupported_fstrim_does_not_abort_sync(self):
        send = AsyncMock(
            side_effect=[
                {"result": {"synced": True}},
                {"error": {"message": "FITRIM: Operation not supported (os error 95)"}},
            ]
        )
        sb = _running_sandbox(send, {AgentCapability.SYNC})
        await sb._guest_sync(trim=True)

    @pytest.mark.asyncio
    async def test_non_eopnotsupp_fstrim_error_still_raises(self):
        send = AsyncMock(
            side_effect=[
                {"result": {"synced": True}},
                {"error": {"message": "Exclusive command in progress"}},
            ]
        )
        sb = _running_sandbox(send, {AgentCapability.SYNC})
        with pytest.raises(RuntimeError, match="Exclusive command in progress"):
            await sb._guest_sync(trim=True)
