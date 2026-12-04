"""Host-side wiring for agent-native operations: argv execute, mounts, resize, sync.

Everything here uses a mocked agent client, so no VM boots.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from quicksand_core import Sandbox
from quicksand_core._types import (
    Mount,
    NetworkMode,
    QuicksandGuestAgentMethod,
    ResolvedImage,
)


def _client(send: AsyncMock) -> MagicMock:
    client = MagicMock()
    client.send_request = send
    return client


def _running_sandbox(send: AsyncMock) -> Sandbox:
    sb = Sandbox(image="alpine", network_mode=NetworkMode.FULL)
    sb._is_running = True
    sb._process_manager = MagicMock(is_running=True)
    sb._agent_client = _client(send)
    sb._image = ResolvedImage(name="x", chain=[Path("/x.qcow2")])
    return sb


class TestArgvExecute:
    @pytest.mark.asyncio
    async def test_list_command_sends_argv_without_shell(self):
        send = AsyncMock(return_value={"result": {"stdout": "3.11", "stderr": "", "exit_code": 0}})
        sb = _running_sandbox(send)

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
        sb = _running_sandbox(send)
        await sb.execute("true", shell="/bin/bash")
        _, params, *_ = send.call_args.args
        assert "argv" not in params
        assert params["command"] == "true"
        assert params["shell"] == "/bin/bash"

    @pytest.mark.asyncio
    async def test_empty_list_is_rejected(self):
        sb = _running_sandbox(AsyncMock())
        with pytest.raises(ValueError):
            await sb.execute([])

    @pytest.mark.asyncio
    async def test_user_scoped_execute_accepts_list(self):
        send = AsyncMock(return_value={"result": {"uid": 1000, "gid": 1000, "home": "/home/a"}})
        sb = _running_sandbox(send)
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

        sb = _running_sandbox(AsyncMock(side_effect=send))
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
        sb = _running_sandbox(send)
        sb._smb_server = self._server()
        with pytest.raises(RuntimeError, match="No such device"):
            await sb.mount("/host/data", "/mnt/data")

    @pytest.mark.asyncio
    async def test_boot_mounts_9p_via_agent(self, monkeypatch):
        calls: list[tuple] = []

        async def send(method, params, timeout=30.0):
            calls.append((method, params))
            return {"result": {}}

        sb = _running_sandbox(AsyncMock(side_effect=send))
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


class TestNativeResizeAndSync:
    @pytest.mark.asyncio
    async def test_resize_uses_agent(self, monkeypatch):
        send = AsyncMock(return_value={"result": {"resized": True, "blocks": 10}})
        sb = _running_sandbox(send)
        monkeypatch.setattr(
            sb, "execute", AsyncMock(side_effect=AssertionError("shell must not be used"))
        )
        await sb._expand_guest_filesystem()
        method, params, *_ = send.call_args.args
        assert method == QuicksandGuestAgentMethod.RESIZE_FS
        assert params == {"mountpoint": "/", "device": "/dev/vda"}

    @pytest.mark.asyncio
    async def test_resize_failure_raises(self):
        send = AsyncMock(return_value={"error": {"message": "EXT4_IOC_RESIZE_FS: EPERM"}})
        sb = _running_sandbox(send)
        with pytest.raises(RuntimeError, match="EPERM"):
            await sb._expand_guest_filesystem()

    @pytest.mark.asyncio
    async def test_sync_and_trim_use_agent(self, monkeypatch):
        send = AsyncMock(return_value={"result": {"synced": True}})
        sb = _running_sandbox(send)
        monkeypatch.setattr(
            sb, "execute", AsyncMock(side_effect=AssertionError("shell must not be used"))
        )
        await sb._guest_sync(trim=True)
        methods = [c.args[0] for c in send.call_args_list]
        assert methods == [QuicksandGuestAgentMethod.SYNC, QuicksandGuestAgentMethod.FSTRIM]

    @pytest.mark.asyncio
    async def test_sync_error_from_agent_raises(self):
        send = AsyncMock(return_value={"error": {"message": "exclusive busy"}})
        sb = _running_sandbox(send)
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
        sb = _running_sandbox(send)
        await sb._guest_sync(trim=True)

    @pytest.mark.asyncio
    async def test_non_eopnotsupp_fstrim_error_still_raises(self):
        send = AsyncMock(
            side_effect=[
                {"result": {"synced": True}},
                {"error": {"message": "Exclusive command in progress"}},
            ]
        )
        sb = _running_sandbox(send)
        with pytest.raises(RuntimeError, match="Exclusive command in progress"):
            await sb._guest_sync(trim=True)
