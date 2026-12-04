"""Unit tests for _MountMixin (CIFS-based mounts)."""

from __future__ import annotations

import contextlib
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from quicksand_core._types import (
    Mount,
    MountHandle,
    MountOptions,
    NetworkMode,
    QuicksandGuestAgentMethod,
)
from quicksand_core.host.smb import (
    QuicksandSMBServer,
    QuicksandSMBTCPServer,
    SMBServer,
    WindowsSMBServer,
)
from quicksand_core.sandbox import SandboxConfig
from quicksand_core.sandbox._mounts import _MountMixin


class _MockSandbox(_MountMixin):
    """Minimal concrete sandbox for testing _MountMixin in isolation."""

    def __init__(self, send_fn=None, mounts=(), *, network_mode=NetworkMode.FULL):
        self.config = SandboxConfig(
            image="ubuntu",
            mounts=list(mounts),
            network_mode=network_mode,
        )
        self._smb_server = None
        self._dynamic_mounts: list[MountHandle] = []
        self._qmp_checkpoints: list[str] = []
        self._send_fn = send_fn or (lambda *_: {"result": {}})

    # Protocol requirements (flat fields)
    _is_running = True
    _process_manager = None
    _progress_callback = None
    _overlay_manager = None
    _runtime_info = None
    _image = None
    _accel = None
    _overlay_path = None
    _temp_dir = None
    _agent_client = None
    _agent_port = None
    _agent_token = None
    _qmp_client = None
    _qmp_port = None
    _vnc_port = None
    _save_name = None
    _workspace = None

    @property
    def is_running(self) -> bool:
        return True

    async def execute(
        self,
        command,
        timeout=30,
        cwd=None,
        shell="",
        on_stdout=None,
        on_stderr=None,
        exclusive=False,
        user=None,
        *,
        stdin=None,
        env=None,
    ):
        raise NotImplementedError

    async def _send_request(self, method, params, timeout=30):
        return self._send_fn(method, params, timeout)

    async def _graceful_shutdown(self):
        raise NotImplementedError

    async def save(self, name, *, workspace=None, compress=False, delete_checkpoints=False):
        raise NotImplementedError

    @property
    def vnc_port(self):
        return None

    async def type_text(self, text):
        raise NotImplementedError

    async def press_key(self, *keys):
        raise NotImplementedError

    async def mouse_move(self, x, y):
        raise NotImplementedError

    async def mouse_click(self, button="left", *, double=False):
        raise NotImplementedError

    async def screenshot(self, path):
        raise NotImplementedError

    async def query_display_size(self):
        raise NotImplementedError

    async def query_mouse_position(self):
        raise NotImplementedError


class TestMountShares:
    """Tests for _MountMixin._mount_shares (boot-time CIFS mounts)."""

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    @patch("quicksand_core.sandbox._mounts.asyncio.sleep", new_callable=AsyncMock)
    async def test_mounts_single_share(self, mock_sleep, mock_create_server):
        """Test mounting a single share via CIFS."""
        calls: list[tuple] = []

        def mock_send(method, params, timeout):
            calls.append((method, params))
            return {"result": {}}

        mock_server = MagicMock()
        mock_server.add_share.return_value = "QUICKSAND0"
        mock_server.credentials = ("guest", "")
        mock_server.supports_byte_range_locks = False
        mock_create_server.return_value = mock_server

        mounts = [Mount(host="/host/data", guest="/mnt/data")]
        sb = _MockSandbox(mock_send, mounts)
        await sb._mount_shares()

        mock_server.add_share.assert_called_once_with("/host/data", False)
        assert len(calls) == 1
        method, params = calls[0]
        assert method == QuicksandGuestAgentMethod.MOUNT
        assert params["fstype"] == "cifs"
        assert params["target"] == "/mnt/data"
        assert params["source"].endswith("/QUICKSAND0")
        assert params["readonly"] is False
        assert "nobrl" in params["options"].split(",")

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    @patch("quicksand_core.sandbox._mounts.asyncio.sleep", new_callable=AsyncMock)
    async def test_mounts_readonly_share(self, mock_sleep, mock_create_server):
        """Test mounting a readonly share via CIFS."""
        calls: list[tuple] = []

        def mock_send(method, params, timeout):
            calls.append((method, params))
            return {"result": {}}

        mock_server = MagicMock()
        mock_server.add_share.return_value = "QUICKSAND0"
        mock_server.credentials = ("guest", "")
        mock_create_server.return_value = mock_server

        mounts = [Mount(host="/host/data", guest="/mnt/data", readonly=True)]
        sb = _MockSandbox(mock_send, mounts)
        await sb._mount_shares()

        mock_server.add_share.assert_called_once_with("/host/data", True)
        assert calls[0][1]["readonly"] is True

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    @patch("quicksand_core.sandbox._mounts.asyncio.sleep", new_callable=AsyncMock)
    async def test_retries_on_failure(self, mock_sleep, mock_create_server):
        """Test that mount retries on transient failures."""
        attempt = [0]

        def mock_send(method, params, timeout):
            if method == QuicksandGuestAgentMethod.MOUNT:
                attempt[0] += 1
                if attempt[0] < 3:
                    return {"error": {"message": "mount error"}}
            return {"result": {}}

        mock_server = MagicMock()
        mock_server.add_share.return_value = "QUICKSAND0"
        mock_server.credentials = ("guest", "")
        mock_create_server.return_value = mock_server

        mounts = [Mount(host="/host/data", guest="/mnt/data")]
        sb = _MockSandbox(mock_send, mounts)
        await sb._mount_shares()

        assert attempt[0] == 3

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    @patch("quicksand_core.sandbox._mounts.asyncio.sleep", new_callable=AsyncMock)
    async def test_raises_after_max_retries(self, mock_sleep, mock_create_server):
        """Test that mount raises after exhausting retries."""

        def mock_send(method, params, timeout):
            if method == QuicksandGuestAgentMethod.MOUNT:
                return {"error": {"message": "mount error"}}
            return {"result": {}}

        mock_server = MagicMock()
        mock_server.add_share.return_value = "QUICKSAND0"
        mock_server.credentials = ("guest", "")
        mock_create_server.return_value = mock_server

        mounts = [Mount(host="/host/data", guest="/mnt/data")]
        sb = _MockSandbox(mock_send, mounts)

        with pytest.raises(RuntimeError, match="Failed to mount CIFS share"):
            await sb._mount_shares()

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    @patch("quicksand_core.sandbox._mounts.asyncio.sleep", new_callable=AsyncMock)
    async def test_unmounts_on_failure(self, mock_sleep, mock_create_server):
        """Test that successful mounts are rolled back on failure."""
        calls: list[tuple] = []
        share_counter = [0]

        def mock_send(method, params, timeout):
            calls.append((method, params))
            if method == QuicksandGuestAgentMethod.MOUNT and params["source"].endswith(
                "/QUICKSAND1"
            ):
                return {"error": {"message": "error"}}
            return {"result": {}}

        mock_server = MagicMock()
        mock_server.credentials = ("guest", "")

        def add_share(host_path, readonly):
            name = f"QUICKSAND{share_counter[0]}"
            share_counter[0] += 1
            return name

        mock_server.add_share.side_effect = add_share
        mock_create_server.return_value = mock_server

        mounts = [
            Mount(host="/host/a", guest="/mnt/a"),
            Mount(host="/host/b", guest="/mnt/b"),
        ]
        sb = _MockSandbox(mock_send, mounts)

        with contextlib.suppress(RuntimeError):
            await sb._mount_shares()

        assert (QuicksandGuestAgentMethod.UNMOUNT, {"target": "/mnt/a"}) in calls
        mock_server.remove_share.assert_any_call("QUICKSAND0")

    @pytest.mark.asyncio
    async def test_raises_without_full_network(self):
        """Test that mounts raise without network_mode=FULL or MOUNTS_ONLY."""
        mounts = [Mount(host="/host/data", guest="/mnt/data")]
        sb = _MockSandbox(mounts=mounts, network_mode=NetworkMode.NONE)

        with pytest.raises(ValueError, match="network_mode=FULL or MOUNTS_ONLY"):
            await sb._mount_shares()


class TestDynamicMount:
    """Tests for _MountMixin.mount() and unmount()."""

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    async def test_mount_returns_handle(self, mock_create_server):
        """Test that mount() returns a MountHandle."""
        calls: list[tuple] = []

        def mock_send(method, params, timeout):
            calls.append((method, params))
            return {"result": {}}

        mock_server = MagicMock()
        mock_server.add_share.return_value = "QUICKSAND0"
        mock_server.credentials = ("guest", "")
        mock_server.supports_byte_range_locks = False
        mock_create_server.return_value = mock_server

        sb = _MockSandbox(mock_send)
        handle = await sb.mount("/host/data", "/mnt/data")

        assert isinstance(handle, MountHandle)
        assert handle.host == "/host/data"
        assert handle.guest == "/mnt/data"
        assert handle.readonly is False
        assert handle in sb.active_mounts
        assert "nobrl" in calls[0][1]["options"].split(",")

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    async def test_unmount_removes_handle(self, mock_create_server):
        """Test that unmount() removes the handle from active_mounts."""
        mock_server = MagicMock()
        mock_server.add_share.return_value = "QUICKSAND0"
        mock_server.credentials = ("guest", "")
        mock_create_server.return_value = mock_server

        sb = _MockSandbox()
        handle = await sb.mount("/host/data", "/mnt/data")
        await sb.unmount(handle)

        assert handle not in sb.active_mounts
        mock_server.remove_share.assert_called_once_with("QUICKSAND0")

    @pytest.mark.asyncio
    async def test_mount_raises_with_network_none(self):
        """Test that mount() raises with network_mode=NONE."""
        sb = _MockSandbox(network_mode=NetworkMode.NONE)

        with pytest.raises(RuntimeError, match="network_mode=FULL or MOUNTS_ONLY"):
            await sb.mount("/host/data", "/mnt/data")


class TestCleanupMounts:
    """Tests for _MountMixin._cleanup_mounts."""

    @pytest.mark.asyncio
    async def test_cleanup_no_smb(self):
        """Test cleanup when no SMB server is running."""
        sb = _MockSandbox()
        errors = await _MountMixin._cleanup_mounts(sb)
        assert errors == []

    @pytest.mark.asyncio
    async def test_cleanup_stops_smb_server(self):
        """Test cleanup stops the SMB server."""
        sb = _MockSandbox()
        mock_smb = MagicMock()
        sb._smb_server = mock_smb

        errors = await _MountMixin._cleanup_mounts(sb)
        assert errors == []
        mock_smb.stop.assert_called_once()
        assert sb._smb_server is None

    @pytest.mark.asyncio
    async def test_cleanup_returns_errors(self):
        """Test cleanup returns errors from SMB server stop."""
        sb = _MockSandbox()
        mock_smb = MagicMock()
        sb._smb_server = mock_smb
        mock_smb.stop.side_effect = RuntimeError("stop failed")

        errors = await _MountMixin._cleanup_mounts(sb)
        assert len(errors) == 1
        assert errors[0][0] == "SMB server"


class TestCifsLocking:
    @pytest.mark.parametrize("server", [QuicksandSMBServer(), QuicksandSMBTCPServer()])
    def test_bundled_servers_require_local_locks(self, server):
        assert not server.supports_byte_range_locks

    def test_native_server_keeps_remote_locks(self):
        assert WindowsSMBServer(username="test").supports_byte_range_locks

    @pytest.mark.parametrize("supports_locks", [False, True])
    @pytest.mark.parametrize("readonly", [False, True])
    @pytest.mark.asyncio
    async def test_local_locks_depend_on_server_capability(self, supports_locks, readonly):
        calls: list[tuple] = []

        def mock_send(method, params, timeout):
            calls.append((method, params))
            return {"result": {}}

        server = MagicMock(spec=SMBServer)
        server.credentials = ("guest", "")
        server.supports_byte_range_locks = supports_locks
        server.get_guestfwd_cmd.return_value = "python -m quicksand_smb"

        sb = _MockSandbox(mock_send)
        sb._smb_server = server
        await sb._mount_cifs_share("QUICKSAND0", "/mnt/data", readonly)

        _, params = calls[0]
        options = params["options"].split(",")
        assert ("nobrl" in options) is not supports_locks
        assert params["readonly"] is readonly


class TestCifsOpts:
    """Tests for MountOptions.cifs_opts static method."""

    def test_cifs_opts_authenticated(self):
        """Test that cifs_opts produces NTLMSSP options when password is set."""
        result = MountOptions.cifs_opts("myuser", "mypass")
        assert result == "username=myuser,password=mypass,sec=ntlmssp,vers=3.0,nosharesock"

    def test_cifs_opts_anonymous(self):
        """Anonymous access uses sec=none and omits password= entirely."""
        result = MountOptions.cifs_opts("guest", "")
        assert result == "username=guest,sec=none,vers=3.0,nosharesock"
        assert "password" not in result

    def test_cifs_opts_shared_socket(self):
        """Shared-socket mode omits nosharesock for single-stream chardev tunnels."""
        result = MountOptions.cifs_opts("guest", "", share_socket=True)
        assert result == "username=guest,sec=none,vers=3.0"

    @pytest.mark.parametrize(
        ("platform_name", "network_mode", "expect_nosharesock"),
        [
            ("win32", NetworkMode.MOUNTS_ONLY, False),
            ("win32", NetworkMode.FULL, True),
            ("linux", NetworkMode.MOUNTS_ONLY, True),
        ],
    )
    @pytest.mark.asyncio
    async def test_windows_mounts_only_shares_cifs_socket(
        self, platform_name, network_mode, expect_nosharesock
    ):
        """Only Windows MOUNTS_ONLY over TCP SMB omits nosharesock (#33)."""
        calls: list[tuple] = []

        def mock_send(method, params, timeout):
            calls.append((method, params))
            return {"result": {}}

        server = MagicMock(spec=SMBServer)
        server.credentials = ("guest", "")
        server.port = 54321
        server.supports_byte_range_locks = False
        server.get_guestfwd_cmd.return_value = None

        sb = _MockSandbox(mock_send, network_mode=network_mode)
        sb._smb_server = server
        with patch("quicksand_core.sandbox._mounts.sys.platform", platform_name):
            await sb._mount_cifs_share("QUICKSAND0", "/mnt/data", False)

        options = calls[0][1]["options"].split(",")
        assert ("nosharesock" in options) is expect_nosharesock


_PATHS_WITH_SPECIAL_CHARS = [
    "/sessions/1/mounts/path with whitespace",
    "/sessions/1/mounts/folder (parens)",
    "/sessions/1/mounts/sam's-files",
    "/sessions/1/mounts/日本語",
]


class TestSpecialCharsInPath:
    """Native mount/umount RPCs preserve the guest path verbatim."""

    @pytest.mark.parametrize("path", _PATHS_WITH_SPECIAL_CHARS)
    @pytest.mark.asyncio
    async def test_cifs_mount_preserves_path(self, path):
        calls: list[tuple] = []

        def mock_send(method, params, timeout):
            calls.append((method, params))
            return {"result": {}}

        mock_server = MagicMock()
        mock_server.credentials = ("guest", "")

        sb = _MockSandbox(mock_send)
        sb._smb_server = mock_server

        await sb._mount_cifs_share("QUICKSAND0", path, False)

        assert calls[0][0] == QuicksandGuestAgentMethod.MOUNT
        assert calls[0][1]["target"] == path

    @pytest.mark.parametrize("path", _PATHS_WITH_SPECIAL_CHARS)
    @pytest.mark.asyncio
    async def test_unmount_preserves_path(self, path):
        calls: list[tuple] = []

        def mock_send(method, params, timeout):
            calls.append((method, params))
            return {"result": {}}

        sb = _MockSandbox(mock_send)
        sb._smb_server = MagicMock()

        handle = MountHandle(
            host="/dummy/host",
            guest=path,
            readonly=False,
            _share_name="QUICKSAND0",
        )
        await sb.unmount(handle)

        assert calls == [(QuicksandGuestAgentMethod.UNMOUNT, {"target": path})]

    @pytest.mark.parametrize("path", _PATHS_WITH_SPECIAL_CHARS)
    @pytest.mark.asyncio
    async def test_9p_mount_preserves_path(self, path):
        calls: list[tuple] = []

        def mock_send(method, params, timeout):
            calls.append((method, params))
            return {"result": {}}

        sb = _MockSandbox(mock_send)

        await sb._mount_9p_share("pb9p0", path, False)

        assert calls[0][0] == QuicksandGuestAgentMethod.MOUNT
        assert calls[0][1]["target"] == path
