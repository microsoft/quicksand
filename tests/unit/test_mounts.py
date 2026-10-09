"""Unit tests for _MountMixin (CIFS-based mounts)."""

from __future__ import annotations

import contextlib
import shlex
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from quicksand_core._types import Mount, MountHandle, MountOptions, NetworkMode
from quicksand_core.host.smb import (
    QuicksandSMBServer,
    QuicksandSMBTCPServer,
    SMBServer,
    WindowsSMBServer,
)
from quicksand_core.sandbox import ExecuteResult, SandboxConfig
from quicksand_core.sandbox._mounts import _MountMixin


class _MockSandbox(_MountMixin):
    """Minimal concrete sandbox for testing _MountMixin in isolation."""

    def __init__(self, execute_fn, mounts, *, network_mode=NetworkMode.FULL):
        self.config = SandboxConfig(
            image="ubuntu",
            mounts=mounts,
            network_mode=network_mode,
        )
        self._smb_server = None
        self._dynamic_mounts: list[MountHandle] = []
        self._qmp_checkpoints: list[str] = []
        self._execute_fn = execute_fn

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
        return self._execute_fn(command, timeout)

    async def _send_request(self, method, params, timeout=30):
        raise NotImplementedError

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
        commands = []

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            commands.append(cmd)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        mock_server = MagicMock()
        mock_server.add_share.return_value = "QUICKSAND0"
        mock_server.credentials = ("guest", "")
        mock_server.supports_byte_range_locks = False
        mock_create_server.return_value = mock_server

        mounts = [Mount(host="/host/data", guest="/mnt/data")]
        sb = _MockSandbox(mock_execute, mounts)
        await sb._mount_shares()

        # Should have called add_share on the SMB server
        mock_server.add_share.assert_called_once_with("/host/data", False)
        # Should have mkdir + CIFS mount commands
        assert any("mkdir -p /mnt/data" in c for c in commands)
        assert any("mount -t cifs" in c and "QUICKSAND0" in c for c in commands)
        mount_cmd = next(c for c in commands if "mount -t cifs" in c)
        assert "nobrl" in shlex.split(mount_cmd)[-1].split(",")

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    @patch("quicksand_core.sandbox._mounts.asyncio.sleep", new_callable=AsyncMock)
    async def test_mounts_readonly_share(self, mock_sleep, mock_create_server):
        """Test mounting a readonly share via CIFS."""
        commands = []

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            commands.append(cmd)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        mock_server = MagicMock()
        mock_server.add_share.return_value = "QUICKSAND0"
        mock_server.credentials = ("guest", "")
        mock_create_server.return_value = mock_server

        mounts = [Mount(host="/host/data", guest="/mnt/data", readonly=True)]
        sb = _MockSandbox(mock_execute, mounts)
        await sb._mount_shares()

        mock_server.add_share.assert_called_once_with("/host/data", True)
        mount_cmd = next(c for c in commands if "mount -t cifs" in c)
        assert ",ro" in mount_cmd

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    @patch("quicksand_core.sandbox._mounts.asyncio.sleep", new_callable=AsyncMock)
    async def test_retries_on_failure(self, mock_sleep, mock_create_server):
        """Test that mount retries on transient failures."""
        attempt = [0]

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            if "mount -t cifs" in cmd:
                attempt[0] += 1
                if attempt[0] < 3:
                    return ExecuteResult(stdout="", stderr="mount error", exit_code=1)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        mock_server = MagicMock()
        mock_server.add_share.return_value = "QUICKSAND0"
        mock_server.credentials = ("guest", "")
        mock_create_server.return_value = mock_server

        mounts = [Mount(host="/host/data", guest="/mnt/data")]
        sb = _MockSandbox(mock_execute, mounts)
        await sb._mount_shares()

        assert attempt[0] == 3  # Succeeded on third attempt

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    @patch("quicksand_core.sandbox._mounts.asyncio.sleep", new_callable=AsyncMock)
    async def test_raises_after_max_retries(self, mock_sleep, mock_create_server):
        """Test that mount raises after exhausting retries."""

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            if "mount -t cifs" in cmd:
                return ExecuteResult(stdout="", stderr="mount error", exit_code=1)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        mock_server = MagicMock()
        mock_server.add_share.return_value = "QUICKSAND0"
        mock_server.credentials = ("guest", "")
        mock_create_server.return_value = mock_server

        mounts = [Mount(host="/host/data", guest="/mnt/data")]
        sb = _MockSandbox(mock_execute, mounts)

        with pytest.raises(RuntimeError, match="Failed to mount CIFS share"):
            await sb._mount_shares()

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    @patch("quicksand_core.sandbox._mounts.asyncio.sleep", new_callable=AsyncMock)
    async def test_unmounts_on_failure(self, mock_sleep, mock_create_server):
        """Test that successful mounts are rolled back on failure."""
        commands = []
        share_counter = [0]

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            commands.append(cmd)
            # Second CIFS mount always fails
            if "mount -t cifs" in cmd and "QUICKSAND1" in cmd:
                return ExecuteResult(stdout="", stderr="error", exit_code=1)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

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
        sb = _MockSandbox(mock_execute, mounts)

        with contextlib.suppress(RuntimeError):
            await sb._mount_shares()

        # First mount should have been unmounted during rollback
        assert any("umount /mnt/a" in c for c in commands)
        # SMB share should also be removed
        mock_server.remove_share.assert_any_call("QUICKSAND0")

    @pytest.mark.asyncio
    async def test_raises_without_full_network(self):
        """Test that mounts raise without network_mode=FULL or MOUNTS_ONLY."""

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        mounts = [Mount(host="/host/data", guest="/mnt/data")]
        sb = _MockSandbox(mock_execute, mounts, network_mode=NetworkMode.NONE)

        with pytest.raises(ValueError, match="network_mode=FULL or MOUNTS_ONLY"):
            await sb._mount_shares()


class TestDynamicMount:
    """Tests for _MountMixin.mount() and unmount()."""

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    async def test_mount_returns_handle(self, mock_create_server):
        """Test that mount() returns a MountHandle."""
        commands = []

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            commands.append(cmd)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        mock_server = MagicMock()
        mock_server.add_share.return_value = "QUICKSAND0"
        mock_server.credentials = ("guest", "")
        mock_server.supports_byte_range_locks = False
        mock_create_server.return_value = mock_server

        sb = _MockSandbox(mock_execute, [])
        handle = await sb.mount("/host/data", "/mnt/data")

        assert isinstance(handle, MountHandle)
        assert handle.host == "/host/data"
        assert handle.guest == "/mnt/data"
        assert handle.readonly is False
        assert handle in sb.active_mounts
        mount_cmd = next(c for c in commands if "mount -t cifs" in c)
        assert "nobrl" in shlex.split(mount_cmd)[-1].split(",")

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    async def test_unmount_removes_handle(self, mock_create_server):
        """Test that unmount() removes the handle from active_mounts."""

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        mock_server = MagicMock()
        mock_server.add_share.return_value = "QUICKSAND0"
        mock_server.credentials = ("guest", "")
        mock_create_server.return_value = mock_server

        sb = _MockSandbox(mock_execute, [])
        handle = await sb.mount("/host/data", "/mnt/data")
        await sb.unmount(handle)

        assert handle not in sb.active_mounts
        mock_server.remove_share.assert_called_once_with("QUICKSAND0")

    @pytest.mark.asyncio
    async def test_mount_raises_with_network_none(self):
        """Test that mount() raises with network_mode=NONE."""

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        sb = _MockSandbox(mock_execute, [], network_mode=NetworkMode.NONE)

        with pytest.raises(RuntimeError, match="network_mode=FULL or MOUNTS_ONLY"):
            await sb.mount("/host/data", "/mnt/data")


class TestCleanupMounts:
    """Tests for _MountMixin._cleanup_mounts."""

    @pytest.mark.asyncio
    async def test_cleanup_no_smb(self):
        """Test cleanup when no SMB server is running."""

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        sb = _MockSandbox(mock_execute, [])
        errors = await _MountMixin._cleanup_mounts(sb)
        assert errors == []

    @pytest.mark.asyncio
    async def test_cleanup_stops_smb_server(self):
        """Test cleanup stops the SMB server."""

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        sb = _MockSandbox(mock_execute, [])
        mock_smb = MagicMock()
        sb._smb_server = mock_smb

        errors = await _MountMixin._cleanup_mounts(sb)
        assert errors == []
        mock_smb.stop.assert_called_once()
        assert sb._smb_server is None

    @pytest.mark.asyncio
    async def test_cleanup_returns_errors(self):
        """Test cleanup returns errors from SMB server stop."""

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        sb = _MockSandbox(mock_execute, [])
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
        commands = []

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            commands.append(cmd)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        server = MagicMock(spec=SMBServer)
        server.credentials = ("guest", "")
        server.supports_byte_range_locks = supports_locks
        server.get_guestfwd_cmd.return_value = "python -m quicksand_smb"

        sb = _MockSandbox(mock_execute, [])
        sb._smb_server = server
        await sb._mount_cifs_share("QUICKSAND0", "/mnt/data", readonly)

        mount_cmd = next(c for c in commands if "mount -t cifs" in c)
        options = shlex.split(mount_cmd)[-1].split(",")
        assert ("nobrl" in options) is not supports_locks
        assert ("ro" in options) is readonly


class TestCifsOpts:
    """Tests for MountOptions.cifs_opts static method."""

    def test_cifs_opts_authenticated(self):
        """Test that cifs_opts produces NTLMSSP options when password is set."""
        result = MountOptions.cifs_opts("myuser", "mypass")
        assert result == "username=myuser,password=mypass,sec=ntlmssp,vers=3.0,nosharesock"

    def test_cifs_opts_anonymous(self):
        """Anonymous access uses sec=none and omits password= entirely.

        The kernel rejects an empty ``password=`` ("Bad value for 'password'")
        when no mount.cifs helper strips it, as on pristine images.
        """
        result = MountOptions.cifs_opts("guest", "")
        assert result == "username=guest,sec=none,vers=3.0,nosharesock"
        assert "password" not in result

    def test_cifs_opts_shared_socket(self):
        """Shared-socket mode omits nosharesock for single-stream chardev tunnels."""
        result = MountOptions.cifs_opts("guest", "", share_socket=True)
        assert result == "username=guest,password=,sec=none,vers=3.0"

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
        commands = []

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            commands.append(cmd)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        server = MagicMock(spec=SMBServer)
        server.credentials = ("guest", "")
        server.port = 54321
        server.supports_byte_range_locks = False
        server.get_guestfwd_cmd.return_value = None

        sb = _MockSandbox(mock_execute, [], network_mode=network_mode)
        sb._smb_server = server
        with patch("quicksand_core.sandbox._mounts.sys.platform", platform_name):
            await sb._mount_cifs_share("QUICKSAND0", "/mnt/data", False)

        mount_cmd = next(c for c in commands if "mount -t cifs" in c)
        options = shlex.split(mount_cmd)[-1].split(",")
        assert ("nosharesock" in options) is expect_nosharesock


_PATHS_WITH_SPECIAL_CHARS = [
    "/sessions/1/mounts/path with whitespace",
    "/sessions/1/mounts/folder (parens)",
    "/sessions/1/mounts/sam's-files",
    "/sessions/1/mounts/日本語",
]


class TestSpecialCharsInPath:
    """Mount/umount commands preserve the guest path verbatim, even when it
    contains shell-special characters that would otherwise be split or
    interpreted by the guest shell."""

    @pytest.mark.parametrize("path", _PATHS_WITH_SPECIAL_CHARS)
    @pytest.mark.asyncio
    async def test_cifs_mount_preserves_path(self, path):
        commands = []

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            commands.append(cmd)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        mock_server = MagicMock()
        mock_server.credentials = ("guest", "")

        sb = _MockSandbox(mock_execute, [])
        sb._smb_server = mock_server

        await sb._mount_cifs_share("QUICKSAND0", path, False)

        mount_cmd = next(c for c in commands if "mount -t cifs" in c)
        assert path in shlex.split(mount_cmd), mount_cmd

    @pytest.mark.parametrize("path", _PATHS_WITH_SPECIAL_CHARS)
    @pytest.mark.asyncio
    async def test_cifs_mkdir_preserves_path(self, path):
        commands = []

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            commands.append(cmd)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        mock_server = MagicMock()
        mock_server.credentials = ("guest", "")

        sb = _MockSandbox(mock_execute, [])
        sb._smb_server = mock_server

        await sb._mount_cifs_share("QUICKSAND0", path, False)

        mkdir_cmd = next(c for c in commands if "mkdir -p" in c)
        assert path in shlex.split(mkdir_cmd), mkdir_cmd

    @pytest.mark.parametrize("path", _PATHS_WITH_SPECIAL_CHARS)
    @pytest.mark.asyncio
    async def test_unmount_preserves_path(self, path):
        commands = []

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            commands.append(cmd)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        sb = _MockSandbox(mock_execute, [])
        sb._smb_server = MagicMock()

        handle = MountHandle(
            host="/dummy/host",
            guest=path,
            readonly=False,
            _share_name="QUICKSAND0",
        )
        await sb.unmount(handle)

        umount_cmd = next(c for c in commands if "umount" in c)
        assert path in shlex.split(umount_cmd), umount_cmd

    @pytest.mark.parametrize("path", _PATHS_WITH_SPECIAL_CHARS)
    @pytest.mark.asyncio
    async def test_9p_mount_preserves_path(self, path):
        commands = []

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            commands.append(cmd)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        sb = _MockSandbox(mock_execute, [])

        await sb._mount_9p_share("pb9p0", path, False)

        mount_cmd = next(c for c in commands if "mount -t 9p" in c)
        assert path in shlex.split(mount_cmd), mount_cmd


class TestPristineImagesSkipSudo:
    """Pristine images (quicksand-kernel) run the agent as root and have no sudo."""

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    @patch("quicksand_core.sandbox._mounts.asyncio.sleep", new_callable=AsyncMock)
    async def test_mount_commands_drop_sudo_for_pristine_image(
        self, mock_sleep, mock_create_server
    ):
        from pathlib import Path

        from quicksand_core._types import ResolvedImage

        commands = []

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            commands.append(cmd)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        mock_server = MagicMock()
        mock_server.add_share.return_value = "QUICKSAND0"
        mock_server.credentials = ("guest", "")
        mock_server.supports_byte_range_locks = False
        mock_server.get_guestfwd_cmd.return_value = "cmd"
        mock_create_server.return_value = mock_server

        sb = _MockSandbox(mock_execute, [Mount(host="/host/data", guest="/mnt/data")])
        sb._image = ResolvedImage(name="tiny", chain=[Path("/x.qcow2")], pristine=True)
        await sb._mount_shares()

        assert commands, "expected mkdir and mount commands"
        assert all(not c.startswith("sudo ") for c in commands), commands
        assert any(c.startswith("mkdir -p ") for c in commands)
        assert any(c.startswith("mount -t cifs ") for c in commands)

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    @patch("quicksand_core.sandbox._mounts.asyncio.sleep", new_callable=AsyncMock)
    async def test_mount_commands_keep_sudo_for_packaged_image(
        self, mock_sleep, mock_create_server
    ):
        commands = []

        def mock_execute(cmd: str, timeout: float) -> ExecuteResult:
            commands.append(cmd)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        mock_server = MagicMock()
        mock_server.add_share.return_value = "QUICKSAND0"
        mock_server.credentials = ("guest", "")
        mock_server.supports_byte_range_locks = False
        mock_server.get_guestfwd_cmd.return_value = "cmd"
        mock_create_server.return_value = mock_server

        sb = _MockSandbox(mock_execute, [Mount(host="/host/data", guest="/mnt/data")])
        await sb._mount_shares()

        assert commands and all(c.startswith("sudo ") for c in commands), commands
