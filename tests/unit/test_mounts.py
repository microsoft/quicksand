"""Unit tests for _MountMixin (CIFS-based mounts)."""

from __future__ import annotations

import asyncio
import contextlib
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from quicksand_core._types import (
    Mount,
    MountHandle,
    MountOptions,
    NetworkPolicy,
    QuicksandGuestAgentMethod,
)
from quicksand_core.host.smb import (
    QuicksandSMBTCPServer,
    QuicksandSMBUnixServer,
    SMBServer,
    WindowsSMBServer,
)
from quicksand_core.sandbox import SandboxConfig
from quicksand_core.sandbox._mounts import _MountMixin


class _MockSandbox(_MountMixin):
    """Minimal concrete sandbox for testing _MountMixin in isolation."""

    def __init__(self, send_fn=None, mounts=(), *, network=None):
        self.config = SandboxConfig(
            image="ubuntu",
            mounts=list(mounts),
            network=NetworkPolicy.deny_all() if network is None else network,
        )
        self._smb_server = None
        self._mount_lock = asyncio.Lock()
        self._boot_mounts: list[MountHandle] = []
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
        capture_output=True,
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
    async def test_mounts_single_share(self, mock_sleep, mock_create_server, tmp_path):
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

        mounts = [Mount(host=tmp_path, guest="/mnt/data")]
        sb = _MockSandbox(mock_send, mounts)
        await sb._mount_shares()

        mock_server.add_share.assert_called_once_with(str(tmp_path.resolve()), False)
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
    async def test_mounts_readonly_share(self, mock_sleep, mock_create_server, tmp_path):
        """Test mounting a readonly share via CIFS."""
        calls: list[tuple] = []

        def mock_send(method, params, timeout):
            calls.append((method, params))
            return {"result": {}}

        mock_server = MagicMock()
        mock_server.add_share.return_value = "QUICKSAND0"
        mock_server.credentials = ("guest", "")
        mock_create_server.return_value = mock_server

        mounts = [Mount(host=tmp_path, guest="/mnt/data", readonly=True)]
        sb = _MockSandbox(mock_send, mounts)
        await sb._mount_shares()

        mock_server.add_share.assert_called_once_with(str(tmp_path.resolve()), True)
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
    async def test_raises_without_network(self):
        """Test that boot-time CIFS mounts raise when network=False."""
        mounts = [Mount(host="/host/data", guest="/mnt/data")]
        with pytest.raises(ValueError, match=r"network=False"):
            _MockSandbox(mounts=mounts, network=False)

        # Defense-in-depth inside _mount_shares even if config is bypassed.
        sb = _MockSandbox(network=False)
        sb.config = sb.config.model_construct(image="ubuntu", mounts=mounts, network=False)
        with pytest.raises(ValueError, match=r"network=False"):
            await sb._mount_shares()


class TestDynamicMount:
    """Tests for _MountMixin.mount(), unmount(), and sb.mounts controller."""

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    async def test_mount_returns_handle(self, mock_create_server, tmp_path):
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
        handle = await sb.mount(tmp_path, "/mnt/data")

        assert isinstance(handle, MountHandle)
        assert handle.host == str(tmp_path.resolve())
        assert handle.guest == "/mnt/data"
        assert handle.readonly is False
        assert handle in sb.active_mounts
        assert await sb.mounts.list() == [handle]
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
        assert await sb.mounts.list() == []
        mock_server.remove_share.assert_called_once_with("QUICKSAND0")

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    async def test_mounts_controller_await_async_with_and_boot_list(self, mock_create_server):
        """sb.mounts supports await, async with scoped unmount, and lists boot+dynamic mounts."""
        share_counter = [0]
        mock_server = MagicMock()
        mock_server.credentials = ("guest", "")
        mock_server.supports_byte_range_locks = False

        def _add_share(host_path, readonly):
            name = f"QUICKSAND{share_counter[0]}"
            share_counter[0] += 1
            return name

        mock_server.add_share.side_effect = _add_share
        mock_create_server.return_value = mock_server

        sb = _MockSandbox(
            mounts=[
                Mount(host="/host/boot-cifs", guest="/mnt/boot-cifs"),
                Mount(host="/host/boot-9p", guest="/mnt/boot-9p", type="9p"),
            ]
        )
        await sb._mount_shares()
        boot_list = await sb.mounts.list()
        assert [m.guest for m in boot_list] == ["/mnt/boot-cifs", "/mnt/boot-9p"]

        # Boot 9p mount cannot be unmounted at runtime.
        with pytest.raises(RuntimeError, match="virtio-9p"):
            await sb.mounts.unmount(boot_list[1])

        # Scoped dynamic mount auto-unmounts on block exit.
        async with sb.mounts.mount("/host/tmp", "/mnt/tmp", readonly=True) as scoped:
            assert scoped.readonly is True
            assert [m.guest for m in await sb.mounts.list()] == [
                "/mnt/boot-cifs",
                "/mnt/boot-9p",
                "/mnt/tmp",
            ]
        assert [m.guest for m in await sb.mounts.list()] == ["/mnt/boot-cifs", "/mnt/boot-9p"]

        # Persistent dynamic mount via await + explicit sb.mounts.unmount().
        persisted = await sb.mounts.mount("/host/persist", "/mnt/persist")
        assert persisted in await sb.mounts.list()
        await sb.mounts.unmount(persisted)
        assert persisted not in await sb.mounts.list()

    @pytest.mark.asyncio
    async def test_mount_raises_with_network_false(self):
        """Test that mount() and sb.mounts.mount() raise with network=False."""
        sb = _MockSandbox(network=False)

        with pytest.raises(RuntimeError, match=r"network=False"):
            await sb.mount("/host/data", "/mnt/data")
        with pytest.raises(RuntimeError, match=r"network=False"):
            await sb.mounts.mount("/host/data", "/mnt/data")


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
    @pytest.mark.parametrize("server", [QuicksandSMBUnixServer(), QuicksandSMBTCPServer()])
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

    @pytest.mark.parametrize("network", [NetworkPolicy.deny_all(), NetworkPolicy.public()])
    @pytest.mark.asyncio
    async def test_cifs_always_uses_netstack_gateway_and_nosharesock(self, network):
        """All networked modes mount CIFS via quicksand-net at 10.0.2.100:445 with nosharesock."""
        calls: list[tuple] = []

        def mock_send(method, params, timeout):
            calls.append((method, params))
            return {"result": {}}

        server = MagicMock(spec=SMBServer)
        server.credentials = ("guest", "")
        server.port = 54321
        server.supports_byte_range_locks = False

        sb = _MockSandbox(mock_send, network=network)
        sb._smb_server = server
        await sb._mount_cifs_share("QUICKSAND0", "/mnt/data", False)

        assert calls[0][1]["source"] == "//10.0.2.100/QUICKSAND0"
        options = calls[0][1]["options"].split(",")
        assert "port=445" in options
        assert "nosharesock" in options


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


class TestMountValidation:
    """Tests for QUICKSAND_HOME overlap and contradictory mount permission checks."""

    def test_rejects_mounts_overlapping_quicksand_home(self, tmp_path, monkeypatch):
        home_dir = tmp_path / "userhome"
        qs_home = home_dir / ".quicksand"
        child_dir = qs_home / "cache" / "oci"
        child_dir.mkdir(parents=True)
        outside = tmp_path / "project"
        outside.mkdir()
        link_to_cache = outside / "sneaky"
        link_to_cache.symlink_to(child_dir, target_is_directory=True)

        monkeypatch.delenv("QUICKSAND_HOME", raising=False)
        monkeypatch.setattr("pathlib.Path.home", classmethod(lambda cls: home_dir))

        for host_path, readonly in [
            (qs_home, False),
            (qs_home, True),
            (child_dir, False),
            (child_dir, True),
            (home_dir, False),
            (home_dir, True),
            (link_to_cache, False),
        ]:
            m = Mount(host=str(host_path), guest="/mnt/x", readonly=readonly)
            with pytest.raises(ValueError) as exc_info:
                SandboxConfig(image="ubuntu", mounts=[m])
            msg = str(exc_info.value)
            assert repr(str(host_path)) in msg
            assert "/mnt/x" in msg
            assert str(qs_home.resolve()) in msg
            assert "QUICKSAND_HOME=" in msg

        # Moving QUICKSAND_HOME elsewhere allows mounting home_dir while rejecting the new home.
        alt_home = tmp_path / "alt-qs"
        alt_home.mkdir()
        monkeypatch.setenv("QUICKSAND_HOME", str(alt_home))

        cfg = SandboxConfig(image="ubuntu", mounts=[Mount(host=str(home_dir), guest="/mnt/home")])
        assert len(cfg.mounts) == 1

        with pytest.raises(ValueError, match="QUICKSAND_HOME="):
            SandboxConfig(image="ubuntu", mounts=[Mount(host=str(alt_home), guest="/mnt/alt")])

    def test_rejects_contradictory_mount_permissions_and_allows_ro_parent_rw_child(
        self, tmp_path, monkeypatch
    ):
        qs_home = tmp_path / "qs-home"
        qs_home.mkdir()
        monkeypatch.setenv("QUICKSAND_HOME", str(qs_home))

        parent = tmp_path / "repo"
        child = parent / "secrets"
        sibling = tmp_path / "other"
        child.mkdir(parents=True)
        sibling.mkdir()

        # Parent rw + child ro -> contradictory, must reject (regardless of ordering).
        with pytest.raises(ValueError, match="Contradictory mount permissions"):
            SandboxConfig(
                image="ubuntu",
                mounts=[
                    Mount(host=str(parent), guest="/mnt/repo", readonly=False),
                    Mount(host=str(child), guest="/mnt/secrets", readonly=True),
                ],
            )
        with pytest.raises(ValueError, match="Contradictory mount permissions"):
            SandboxConfig(
                image="ubuntu",
                mounts=[
                    Mount(host=str(child), guest="/mnt/secrets", readonly=True),
                    Mount(host=str(parent), guest="/mnt/repo", readonly=False),
                ],
            )

        # Same host path mounted both rw and ro -> contradictory, must reject.
        with pytest.raises(ValueError, match="Contradictory mount permissions"):
            SandboxConfig(
                image="ubuntu",
                mounts=[
                    Mount(host=str(parent), guest="/mnt/a", readonly=False),
                    Mount(host=str(parent), guest="/mnt/b", readonly=True),
                ],
            )

        # Parent ro + child rw -> legal.
        cfg = SandboxConfig(
            image="ubuntu",
            mounts=[
                Mount(host=str(parent), guest="/mnt/repo", readonly=True),
                Mount(host=str(child), guest="/mnt/out", readonly=False),
            ],
        )
        assert len(cfg.mounts) == 2

        # Sibling mounts with mixed permissions -> legal.
        cfg2 = SandboxConfig(
            image="ubuntu",
            mounts=[
                Mount(host=str(parent), guest="/mnt/repo", readonly=False),
                Mount(host=str(sibling), guest="/mnt/other", readonly=True),
            ],
        )
        assert len(cfg2.mounts) == 2

    @pytest.mark.asyncio
    @patch("quicksand_core.sandbox._mounts.create_smb_server")
    @patch("quicksand_core.sandbox._mounts.asyncio.sleep", new_callable=AsyncMock)
    async def test_dynamic_mount_validation_and_post_unmount_recheck(
        self, mock_sleep, mock_create_server, tmp_path, monkeypatch
    ):
        qs_home = tmp_path / "qs-home"
        qs_home.mkdir()
        monkeypatch.setenv("QUICKSAND_HOME", str(qs_home))

        parent = tmp_path / "workspace"
        child = parent / "sub"
        child.mkdir(parents=True)

        mock_server = MagicMock()
        share_counter = 0

        def add_share(host, readonly):
            nonlocal share_counter
            share_counter += 1
            return f"QUICKSAND{share_counter}"

        mock_server.add_share.side_effect = add_share
        mock_server.credentials = ("guest", "")
        mock_server.supports_byte_range_locks = False
        mock_create_server.return_value = mock_server

        sb = _MockSandbox(
            mounts=[Mount(host=str(parent), guest="/mnt/ws", readonly=False)],
        )
        await sb._mount_shares()

        # Dynamic mount overlapping QUICKSAND_HOME -> rejected before touching SMB server.
        with pytest.raises(ValueError, match="QUICKSAND_HOME="):
            await sb.mount(str(qs_home), "/mnt/qs")

        # Dynamic ro child while rw parent is active -> rejected.
        with pytest.raises(ValueError, match="Contradictory mount permissions"):
            await sb.mount(str(child), "/mnt/sub", readonly=True)

        # Unmounting the rw parent clears the conflict; ro child can then be mounted,
        # and adding a dynamic rw parent on top of the active ro child is rejected.
        await sb.unmount(sb._boot_mounts[0])
        child_handle = await sb.mount(str(child), "/mnt/sub", readonly=True)
        with pytest.raises(ValueError, match="Contradictory mount permissions"):
            await sb.mount(str(parent), "/mnt/ws", readonly=False)

        # Adding an ro parent while an rw child is active is legal.
        await sb.unmount(child_handle)
        await sb.mount(str(child), "/mnt/sub", readonly=False)
        ro_parent_handle = await sb.mount(str(parent), "/mnt/ws", readonly=True)
        assert ro_parent_handle.readonly is True

    @pytest.mark.asyncio
    async def test_concurrent_mounts_cannot_register_conflicting_shares(
        self, tmp_path, monkeypatch
    ):
        async def mount_share(*args):
            await asyncio.sleep(0)

        sb = _MockSandbox()
        server = MagicMock()
        sb._smb_server = server
        monkeypatch.setattr(sb, "_mount_cifs_share", mount_share)
        first, second = await asyncio.gather(
            sb.mount(tmp_path, "/mnt/work"),
            sb.mount(tmp_path / "sub", "/mnt/sub", readonly=True),
            return_exceptions=True,
        )
        assert isinstance(first, MountHandle)
        assert isinstance(second, ValueError) and "Contradictory mount permissions" in str(second)
        server.add_share.assert_called_once_with(str(tmp_path.resolve()), False)

    @pytest.mark.asyncio
    async def test_dynamic_share_keeps_the_validated_symlink_target(self, tmp_path):
        work = tmp_path / "work"
        work.mkdir()
        alias = tmp_path / "alias"
        alias.symlink_to(work, target_is_directory=True)
        sb = _MockSandbox()
        server = MagicMock()
        server.credentials = ("guest", "")
        sb._smb_server = server
        await sb.mount(alias, "/mnt/work")
        server.add_share.assert_called_once_with(str(work.resolve()), False)
        alias.unlink()
        with pytest.raises(ValueError, match="Contradictory mount permissions"):
            await sb.mount(work / "sub", "/mnt/sub", readonly=True)

    def test_9p_builder_rejects_overlapping_or_contradictory_mounts(self, tmp_path, monkeypatch):
        from quicksand_core.qemu.platform import PlatformConfig

        qs_home = tmp_path / "qs-home"
        qs_home.mkdir()
        monkeypatch.setenv("QUICKSAND_HOME", str(qs_home))

        cfg = SandboxConfig(image="ubuntu", mounts=[])
        # Simulate mutated config bypassing SandboxConfig.__post_init__.
        cfg.mounts.append(Mount(host=str(qs_home), guest="/mnt/qs", type="9p"))
        platform = PlatformConfig()
        with pytest.raises(ValueError, match="QUICKSAND_HOME="):
            platform._build_9p_args(cfg)
