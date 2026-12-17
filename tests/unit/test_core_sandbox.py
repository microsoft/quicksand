"""Unit tests for quicksand_core Sandbox class."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from quicksand_core import Mount, NetworkPolicy, Sandbox, SandboxConfig
from quicksand_core.host import Accelerator, LinuxConfig, WindowsConfig
from quicksand_core.host.netstack import NetStackEndpoint
from quicksand_core.host.quicksand_guest_agent_client import _retry_on_transient_error
from quicksand_core.qemu.arch import ARM64Config, X86_64Config
from quicksand_core.qemu.platform import PlatformConfig, RuntimeInfo
from quicksand_core.qemu.process import VMProcessManager


class TestSandboxInit:
    """Tests for Sandbox initialization."""

    def test_create_sandbox_with_config(self, fake_qcow2):
        """Test creating a Sandbox with a config."""
        sandbox = Sandbox(image="ubuntu")

        assert sandbox.config.image == "ubuntu"
        assert sandbox.is_running is False

    def test_sandbox_requires_image(self):
        """Test that Sandbox requires an image kwarg."""
        with pytest.raises(TypeError, match="image"):
            Sandbox()  # ty: ignore[missing-argument]

    def test_sandbox_with_progress_callback(self, fake_qcow2):
        """Test Sandbox with progress callback."""
        callback = MagicMock()
        sandbox = Sandbox(image="ubuntu", progress_callback=callback)

        assert sandbox._progress_callback == callback


class TestSandboxVMCommand:
    """Tests for VM command building."""

    def test_build_basic_command(self, fake_image_set, mock_runtime):
        """Test building basic VM command."""
        from quicksand_core._types import ResolvedAccelerator, ResolvedImage
        from quicksand_core.host import Accelerator

        sandbox = Sandbox(image="ubuntu")
        sandbox._runtime_info = mock_runtime
        sandbox._image = ResolvedImage(
            name="ubuntu",
            chain=[fake_image_set["qcow2"]],
        )
        sandbox._accel = ResolvedAccelerator(accel=Accelerator.HVF)
        sandbox._overlay_path = Path("/tmp/overlay.qcow2")
        sandbox._agent_port = 12345
        sandbox._agent_token = "testtoken123"
        sandbox._netstack = MagicMock(endpoint=NetStackEndpoint("unix", "/tmp/net.sock"))

        cmd = sandbox._build_vm_command()

        assert str(mock_runtime.qemu_binary) in cmd
        assert "-m" in cmd
        assert "512M" in cmd
        assert "-smp" in cmd
        assert "1" in cmd

    def test_command_includes_kernel(self, fake_image_set, mock_runtime):
        """Test that command includes -kernel when kernel is available."""
        from quicksand_core._types import ResolvedAccelerator, ResolvedImage
        from quicksand_core.host import Accelerator

        sandbox = Sandbox(image="ubuntu")
        sandbox._runtime_info = mock_runtime
        sandbox._image = ResolvedImage(
            name="ubuntu",
            chain=[fake_image_set["qcow2"]],
            kernel=fake_image_set["kernel"],
            initrd=fake_image_set["initrd"],
        )
        sandbox._accel = ResolvedAccelerator(accel=Accelerator.HVF)
        sandbox._overlay_path = Path("/tmp/overlay.qcow2")
        sandbox._agent_port = 12345
        sandbox._agent_token = "testtoken123"
        sandbox._netstack = MagicMock(endpoint=NetStackEndpoint("unix", "/tmp/net.sock"))

        cmd = sandbox._build_vm_command()

        assert "-kernel" in cmd
        assert str(fake_image_set["kernel"]) in cmd
        assert "-initrd" in cmd
        assert str(fake_image_set["initrd"]) in cmd
        assert "-append" in cmd


def _create_test_platform_config() -> PlatformConfig:
    """Helper to create a PlatformConfig for testing (x86_64 Linux)."""
    return PlatformConfig(arch=X86_64Config(), os=LinuxConfig())


class TestSandboxNetworkArgs:
    """Tests for network argument building (quicksand-net stream vs -nic none)."""

    def test_network_disabled(self, fake_qcow2):
        """Test network disabled config."""
        config = SandboxConfig(
            image="ubuntu",
            network=False,
        )
        platform_config = _create_test_platform_config()

        args = platform_config._build_network_args(config)
        assert args == ["-nic", "none"]

    def test_network_enabled_requires_netstack_endpoint(self, fake_qcow2):
        """All enabled network policies fail closed without a netstack endpoint."""
        platform_config = _create_test_platform_config()
        for policy in (NetworkPolicy.deny_all(), NetworkPolicy.public()):
            config = SandboxConfig(image="ubuntu", network=policy)
            with pytest.raises(ValueError, match="netstack_endpoint is required"):
                platform_config._build_network_args(config)

    def test_network_stream_unix_endpoint(self, fake_qcow2):
        """Unix socket netstack endpoint emits -netdev stream with comma escaping."""
        config = SandboxConfig(image="ubuntu", network=NetworkPolicy.deny_all())
        platform_config = _create_test_platform_config()

        args = platform_config._build_network_args(
            config,
            netstack_endpoint=NetStackEndpoint("unix", "/tmp/a,b/net.sock"),
        )
        assert args == [
            "-netdev",
            "stream,id=net0,addr.type=unix,addr.path=/tmp/a,,b/net.sock",
            "-device",
            "virtio-net-pci,netdev=net0",
        ]

    def test_network_stream_inet_endpoint(self, fake_qcow2):
        """TCP netstack endpoint (Windows) emits -netdev stream with inet host/port."""
        config = SandboxConfig(image="ubuntu", network=NetworkPolicy.public())
        platform_config = PlatformConfig(arch=X86_64Config(), os=WindowsConfig())

        args = platform_config._build_network_args(
            config,
            netstack_endpoint=NetStackEndpoint("tcp", "127.0.0.1:41234"),
        )
        assert args == [
            "-netdev",
            "stream,id=net0,addr.type=inet,addr.host=127.0.0.1,addr.port=41234",
            "-device",
            "virtio-net-pci,netdev=net0",
        ]


class TestSandboxMountConfig:
    """Tests for mount configuration validation."""

    def test_no_mounts_no_qemu_args(self, fake_qcow2):
        """Test that mounts don't add QEMU args (CIFS is handled at runtime)."""
        config = SandboxConfig(image="ubuntu")
        platform_config = _create_test_platform_config()
        # CIFS mounts don't require any QEMU-level args
        cmd = platform_config.build_qemu_command(
            config=config,
            runtime_info=RuntimeInfo(
                qemu_binary=Path("/usr/bin/qemu-system-aarch64"),
                qemu_img=Path("/usr/bin/qemu-img"),
                runtime_dir=Path("/usr"),
            ),
            kernel_path=None,
            initrd_path=None,
            overlay_path=Path(str(fake_qcow2)),
            agent_port=12345,
            agent_token="test_token",
            accelerator=None,
            netstack_endpoint=NetStackEndpoint("unix", "/tmp/net.sock"),
        )
        # No -fsdev or virtio-9p args should be present
        assert "-fsdev" not in cmd
        assert "virtio-9p" not in str(cmd)


class TestWhpxAccelerator:
    """Regression: x86_64 WHPX must always get kernel-irqchip=off.

    WHPX's in-kernel irqchip + the guest's noapic boot param delivers device
    interrupts unreliably (CIFS mounts hang). kernel-irqchip=off fixes it on
    x86_64. This was previously gated on nested_virt (baseboard == Microsoft),
    but bare-metal Windows x86_64 hosts need it too. Arm WHPX accepts only
    kernel-irqchip=on, so other architectures keep a bare accel argument.
    """

    def _build(
        self,
        fake_qcow2,
        *,
        nested_virt: bool,
        arch=None,
        accelerator: Accelerator | None = Accelerator.WHPX,
        qemu_binary: str = "/usr/bin/qemu-system-x86_64",
    ):
        from quicksand_core.host import WindowsConfig
        from quicksand_core.qemu.arch import X86_64Config

        if arch is None:
            arch = X86_64Config()
        platform_config = PlatformConfig(arch=arch, os=WindowsConfig())
        return platform_config.build_qemu_command(
            config=SandboxConfig(image="ubuntu"),
            runtime_info=RuntimeInfo(
                qemu_binary=Path(qemu_binary),
                qemu_img=Path("/usr/bin/qemu-img"),
                runtime_dir=Path("/usr"),
            ),
            kernel_path=None,
            initrd_path=None,
            overlay_path=Path(str(fake_qcow2)),
            agent_port=12345,
            agent_token="test_token",
            accelerator=accelerator,
            nested_virt=nested_virt,
            netstack_endpoint=NetStackEndpoint("tcp", "127.0.0.1:41234"),
        )

    def test_whpx_kernel_irqchip_off_bare_metal(self, fake_qcow2):
        cmd = self._build(fake_qcow2, nested_virt=False)
        assert "-accel" in cmd
        accel_val = cmd[cmd.index("-accel") + 1]
        assert accel_val == "whpx,kernel-irqchip=off"

    def test_whpx_kernel_irqchip_off_nested(self, fake_qcow2):
        cmd = self._build(fake_qcow2, nested_virt=True)
        accel_val = cmd[cmd.index("-accel") + 1]
        assert accel_val == "whpx,kernel-irqchip=off"

    def test_arm64_whpx_omits_kernel_irqchip(self, fake_qcow2):
        """ARM64 WHPX (qemu-system-aarch64) rejects kernel-irqchip=off."""
        from quicksand_core.qemu.arch import ARM64Config

        for nested_virt in (False, True):
            cmd = self._build(
                fake_qcow2,
                nested_virt=nested_virt,
                arch=ARM64Config(),
                accelerator=Accelerator.WHPX,
                qemu_binary="/usr/bin/qemu-system-aarch64",
            )
            accel_val = cmd[cmd.index("-accel") + 1]
            assert accel_val == "whpx"
            assert "kernel-irqchip" not in " ".join(cmd)

    def test_other_accelerators_stay_bare(self, fake_qcow2):
        """KVM, HVF, and TCG stay bare; accelerator=None omits -accel."""
        from quicksand_core.qemu.arch import ARM64Config, X86_64Config

        cases = (
            (X86_64Config(), "/usr/bin/qemu-system-x86_64"),
            (ARM64Config(), "/usr/bin/qemu-system-aarch64"),
        )
        for arch, qemu_binary in cases:
            for accel in (Accelerator.KVM, Accelerator.HVF, Accelerator.TCG):
                cmd = self._build(
                    fake_qcow2,
                    nested_virt=False,
                    arch=arch,
                    accelerator=accel,
                    qemu_binary=qemu_binary,
                )
                accel_val = cmd[cmd.index("-accel") + 1]
                assert accel_val == accel.value
                assert "irqchip" not in " ".join(cmd)

            cmd = self._build(
                fake_qcow2,
                nested_virt=False,
                arch=arch,
                accelerator=None,
                qemu_binary=qemu_binary,
            )
            assert "-accel" not in cmd


class TestSandboxContextManager:
    """Tests for async context manager interface."""

    @pytest.mark.asyncio
    async def test_context_manager_calls_start_stop(self, fake_qcow2):
        """Test that context manager calls start and stop."""
        sandbox = Sandbox(image="ubuntu")

        with (
            patch.object(sandbox, "start", new_callable=AsyncMock) as mock_start,
            patch.object(sandbox, "stop", new_callable=AsyncMock) as mock_stop,
        ):
            async with sandbox:
                mock_start.assert_called_once()
            mock_stop.assert_called_once()

    @pytest.mark.asyncio
    async def test_context_manager_stops_on_exception(self, fake_qcow2):
        """Test that context manager stops even on exception."""
        sandbox = Sandbox(image="ubuntu")

        with (
            patch.object(sandbox, "start", new_callable=AsyncMock),
            patch.object(sandbox, "stop", new_callable=AsyncMock) as mock_stop,
        ):
            with pytest.raises(ValueError):
                async with sandbox:
                    raise ValueError("test error")
            mock_stop.assert_called_once()


class TestRetryLogic:
    """Tests for transient error retry logic."""

    @pytest.mark.asyncio
    async def test_retry_on_connection_reset(self):
        """Test that ConnectionResetError triggers retry."""
        call_count = 0

        async def flaky_func():
            nonlocal call_count
            call_count += 1
            if call_count < 3:
                raise ConnectionResetError(54, "Connection reset by peer")
            return "success"

        result = await _retry_on_transient_error(flaky_func, max_retries=3, base_delay=0.01)
        assert result == "success"
        assert call_count == 3

    @pytest.mark.asyncio
    async def test_retry_on_read_error(self):
        """Test that httpx.ReadError triggers retry."""
        call_count = 0

        async def flaky_func():
            nonlocal call_count
            call_count += 1
            if call_count < 2:
                raise httpx.ReadError("Connection reset")
            return "success"

        result = await _retry_on_transient_error(flaky_func, max_retries=3, base_delay=0.01)
        assert result == "success"
        assert call_count == 2

    @pytest.mark.asyncio
    async def test_retry_on_connect_error(self):
        """Test that httpx.ConnectError triggers retry."""
        call_count = 0

        async def flaky_func():
            nonlocal call_count
            call_count += 1
            if call_count < 2:
                raise httpx.ConnectError("Connection refused")
            return "success"

        result = await _retry_on_transient_error(flaky_func, max_retries=3, base_delay=0.01)
        assert result == "success"
        assert call_count == 2

    @pytest.mark.asyncio
    async def test_no_retry_on_http_status_error(self):
        """Test that HTTPStatusError does NOT trigger retry."""
        call_count = 0

        async def auth_error():
            nonlocal call_count
            call_count += 1
            request = httpx.Request("POST", "http://test")
            response = httpx.Response(401, request=request)
            raise httpx.HTTPStatusError("Unauthorized", request=request, response=response)

        with pytest.raises(httpx.HTTPStatusError):
            await _retry_on_transient_error(auth_error, max_retries=3, base_delay=0.01)

        assert call_count == 1  # No retries

    @pytest.mark.asyncio
    async def test_max_retries_exhausted(self):
        """Test that exception is raised after max retries."""
        call_count = 0

        async def always_fails():
            nonlocal call_count
            call_count += 1
            raise httpx.ConnectError("Connection refused")

        with pytest.raises(httpx.ConnectError):
            await _retry_on_transient_error(always_fails, max_retries=2, base_delay=0.01)

        assert call_count == 3  # Initial + 2 retries

    @pytest.mark.asyncio
    async def test_success_on_first_try(self):
        """Test that successful first try returns immediately."""
        call_count = 0

        async def success_func():
            nonlocal call_count
            call_count += 1
            return "success"

        result = await _retry_on_transient_error(success_func, max_retries=3, base_delay=0.01)
        assert result == "success"
        assert call_count == 1

    @pytest.mark.asyncio
    async def test_retry_on_broken_pipe(self):
        """Test that BrokenPipeError triggers retry."""
        call_count = 0

        async def flaky_func():
            nonlocal call_count
            call_count += 1
            if call_count < 2:
                raise BrokenPipeError("Broken pipe")
            return "success"

        result = await _retry_on_transient_error(flaky_func, max_retries=3, base_delay=0.01)
        assert result == "success"
        assert call_count == 2


class TestPlatformFixes:
    """Focused tests for platform command generation and process diagnostics."""

    def test_vnc_passes_explicit_keymap_when_bundled(self, tmp_path):
        """Passing -k <abs>/keymaps/en-us prevents CWD 'en-us' dir shadowing (#71)."""
        data_dir = tmp_path / "share" / "qemu"
        keymap = data_dir / "keymaps" / "en-us"
        keymap.parent.mkdir(parents=True)
        keymap.write_text("# test keymap\n")

        runtime = RuntimeInfo(
            qemu_binary=tmp_path / "qemu-system-aarch64.exe",
            qemu_img=tmp_path / "qemu-img.exe",
            runtime_dir=tmp_path,
            data_dir=data_dir,
        )
        platform_config = PlatformConfig(arch=ARM64Config(), os=WindowsConfig())
        cmd = platform_config.build_qemu_command(
            runtime_info=runtime,
            overlay_path=tmp_path / "overlay.qcow2",
            kernel_path=None,
            initrd_path=None,
            config=SandboxConfig(image="alpine", enable_display=True),
            agent_port=12345,
            agent_token="tok",
            accelerator=Accelerator.TCG,
            vnc_port=5901,
            netstack_endpoint=NetStackEndpoint("tcp", "127.0.0.1:41234"),
        )

        k_idx = cmd.index("-k")
        assert cmd[k_idx + 1] == str(keymap)

    def test_windows_rejects_9p_mounts(self, tmp_path):
        """9p mounts fail fast on Windows with guidance to use CIFS (#32)."""
        config = SandboxConfig(
            image="alpine",
            network=False,
            mounts=[Mount(host=str(tmp_path), guest="/mnt/data", type="9p")],
        )
        platform_config = PlatformConfig(arch=X86_64Config(), os=WindowsConfig())

        with pytest.raises(ValueError, match="not supported on Windows"):
            platform_config._build_9p_args(config)

    def test_process_manager_caches_stderr_across_calls(self):
        """Repeated check_exited/get_stderr calls retain QEMU stderr (#72)."""
        import io

        pm = VMProcessManager()
        fake_proc = MagicMock()
        fake_proc.poll.return_value = 1
        fake_proc.returncode = 1
        fake_proc.stderr = io.BytesIO(b"qemu: 'virtio-vga' is not a valid device\n")
        pm._process = fake_proc

        exited1, msg1 = pm.check_exited()
        exited2, msg2 = pm.check_exited()
        assert exited1 is True
        assert exited2 is True
        assert "virtio-vga" in msg1
        assert "virtio-vga" in msg2
        assert "virtio-vga" in pm.get_stderr()

    @pytest.mark.asyncio
    async def test_wait_for_guest_agent_does_not_fallback_after_qemu_exit(self, tmp_path):
        """If QEMU exits during virtio-serial wait, raise instead of HTTP fallback (#72)."""
        from quicksand_core._types import ResolvedAccelerator

        sb = Sandbox(image="alpine")
        sb._agent_port = 12345
        sb._agent_token = "tok"
        sb._accel = ResolvedAccelerator(accel=Accelerator.TCG)
        sb._agent_socket_path = tmp_path / "agent.sock"

        # Process appears running at entry, then exits while virtio-serial connects.
        running_states = iter([True, False])
        pm = MagicMock()
        type(pm).is_running = property(lambda _self: next(running_states))
        sb._process_manager = pm

        with (
            patch(
                "quicksand_core.host.virtio_serial_agent_client.VirtioSerialAgentClient.connect",
                new_callable=AsyncMock,
                side_effect=RuntimeError("VM process exited unexpectedly: virtio-vga"),
            ),
            patch(
                "quicksand_core.sandbox._lifecycle.QuicksandGuestAgentClient",
            ) as mock_http_cls,
            pytest.raises(RuntimeError, match="virtio-vga"),
        ):
            await sb._wait_for_guest_agent()

        mock_http_cls.assert_not_called()

    @pytest.mark.asyncio
    async def test_concurrent_sandbox_start_rejected_synchronously(self):
        """Overlapping Sandbox.start() calls fail fast before the first await completes."""
        import asyncio
        import threading

        sb = Sandbox(image="alpine")
        entered = threading.Event()
        release = threading.Event()

        def _slow_resolve_image() -> None:
            entered.set()
            release.wait(timeout=5.0)
            raise RuntimeError("abort start")

        with (
            patch.object(sb, "_resolve_image", side_effect=_slow_resolve_image),
            patch.object(sb, "_cleanup", new_callable=AsyncMock),
        ):
            t1 = asyncio.create_task(sb.start())
            await asyncio.to_thread(entered.wait, 5.0)
            assert sb._starting is True

            with pytest.raises(RuntimeError, match="already running, starting, or stopping"):
                await sb.start()

            release.set()
            with pytest.raises(RuntimeError, match="abort start"):
                await t1

        assert sb._starting is False

    @pytest.mark.asyncio
    async def test_start_rejected_while_stop_in_progress_and_concurrent_stop_waits(
        self, tmp_path: Path
    ):
        """Overlapping start() during stop() is rejected and concurrent stop() awaits cleanup."""
        import asyncio
        import threading

        sb = Sandbox(image="alpine")
        old_temp = tmp_path / "old-sandbox"
        old_temp.mkdir()
        (old_temp / "overlay.qcow2").write_bytes(b"old")
        sb._is_running = True
        sb._temp_dir = old_temp

        stop_entered = threading.Event()
        release_stop = threading.Event()

        def _slow_stop() -> None:
            stop_entered.set()
            release_stop.wait(timeout=5.0)

        sb._netstack = MagicMock(stop=_slow_stop)

        t_stop1 = asyncio.create_task(sb.stop())
        await asyncio.to_thread(stop_entered.wait, 5.0)
        assert sb._stopping is True

        # Overlapping start() must fail fast instead of creating a new temp_dir
        # that the still-running cleanup would delete.
        with pytest.raises(RuntimeError, match="already running, starting, or stopping"):
            await sb.start()

        # Concurrent stop() must wait for cleanup rather than returning prematurely.
        t_stop2 = asyncio.create_task(sb.stop())
        await asyncio.sleep(0.02)
        assert not t_stop2.done()

        release_stop.set()
        await asyncio.gather(t_stop1, t_stop2)

        assert sb._stopping is False
        assert sb._temp_dir is None
        assert not old_temp.exists()

    @pytest.mark.asyncio
    async def test_cancelled_stop_keeps_teardown_running_and_concurrent_stop_waits(
        self, tmp_path: Path
    ):
        """Cancelling one stop() caller must not abort teardown or unblock another caller."""
        import asyncio
        import threading

        sb = Sandbox(image="alpine")
        old_temp = tmp_path / "cancel-stop"
        old_temp.mkdir()
        (old_temp / "overlay.qcow2").write_bytes(b"old")
        sb._is_running = True
        sb._temp_dir = old_temp

        stop_entered = threading.Event()
        release_stop = threading.Event()
        stop_finished = threading.Event()

        def _slow_stop() -> None:
            stop_entered.set()
            release_stop.wait(timeout=5.0)
            stop_finished.set()

        sb._netstack = MagicMock(stop=_slow_stop)

        t_stop1 = asyncio.create_task(sb.stop())
        await asyncio.to_thread(stop_entered.wait, 5.0)

        t_stop2 = asyncio.create_task(sb.stop())
        await asyncio.sleep(0.02)
        assert not t_stop2.done()

        # Cancel caller 1: teardown must keep running and caller 2 must stay blocked.
        t_stop1.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t_stop1

        await asyncio.sleep(0.02)
        assert not t_stop2.done()
        assert sb._stopping is True
        with pytest.raises(RuntimeError, match="already running, starting, or stopping"):
            await sb.start()

        release_stop.set()
        await t_stop2

        assert stop_finished.is_set()
        assert sb._stopping is False
        assert sb._stop_task is None
        assert sb._temp_dir is None
        assert not old_temp.exists()

    @pytest.mark.asyncio
    async def test_cancelled_start_joins_thread_worker_before_cleanup(self, tmp_path: Path):
        """Cancelling start() during a threaded setup step joins the worker before cleanup."""
        import asyncio
        import threading

        sb = Sandbox(image="alpine")
        step_entered = threading.Event()
        release_step = threading.Event()
        events: list[str] = []

        def _slow_setup_disk() -> None:
            events.append("setup_disk_enter")
            step_entered.set()
            release_step.wait(timeout=5.0)
            work = tmp_path / "created-by-worker"
            work.mkdir(exist_ok=True)
            sb._temp_dir = work
            events.append("setup_disk_exit")

        orig_cleanup = sb._cleanup

        async def _tracking_cleanup() -> None:
            events.append("cleanup_enter")
            await orig_cleanup()
            events.append("cleanup_exit")

        with (
            patch.object(sb, "_resolve_image"),
            patch.object(sb, "_detect_accelerator"),
            patch.object(sb, "_load_runtime"),
            patch.object(sb, "_setup_disk", side_effect=_slow_setup_disk),
            patch.object(sb, "_cleanup", side_effect=_tracking_cleanup),
        ):
            t_start = asyncio.create_task(sb.start())
            await asyncio.to_thread(step_entered.wait, 5.0)

            t_start.cancel()
            await asyncio.sleep(0.02)
            # Cleanup must not have begun while the setup_disk worker is still executing.
            assert "cleanup_enter" not in events

            release_step.set()
            with pytest.raises(asyncio.CancelledError):
                await t_start

        assert events == [
            "setup_disk_enter",
            "setup_disk_exit",
            "cleanup_enter",
            "cleanup_exit",
        ]
        assert sb._starting is False
        assert sb._temp_dir is None
        assert not (tmp_path / "created-by-worker").exists()

    @pytest.mark.asyncio
    async def test_restart_after_qemu_crash_cleans_stale_resources(self, tmp_path: Path):
        """Starting a Sandbox after a QEMU crash cleans stale resources off the event loop."""
        import threading

        sb = Sandbox(image="alpine")
        stale_dir = tmp_path / "stale-crash"
        stale_dir.mkdir()
        (stale_dir / "overlay.qcow2").write_bytes(b"stale")

        # Simulate QEMU having exited unexpectedly while host resources remain attached.
        sb._is_running = True
        assert sb.is_running is False
        sb._temp_dir = stale_dir
        sb._launch_cancelled.set()

        netstack_stopped = False
        smb_stop_thread_ident: list[int] = []
        main_thread_ident = threading.get_ident()

        def _stop_netstack() -> None:
            nonlocal netstack_stopped
            netstack_stopped = True

        def _stop_smb() -> None:
            smb_stop_thread_ident.append(threading.get_ident())

        sb._netstack = MagicMock(stop=_stop_netstack)
        sb._smb_server = MagicMock(stop=_stop_smb)

        launch_cancelled_at_resolve: list[bool] = []

        def _abort_after_cleanup() -> None:
            launch_cancelled_at_resolve.append(sb._launch_cancelled.is_set())
            raise RuntimeError("stop after stale cleanup check")

        with (
            patch.object(sb, "_resolve_image", side_effect=_abort_after_cleanup),
            pytest.raises(RuntimeError, match="stop after stale cleanup check"),
        ):
            await sb.start()

        assert netstack_stopped is True
        assert smb_stop_thread_ident and smb_stop_thread_ident[0] != main_thread_ident
        assert not stale_dir.exists()
        assert launch_cancelled_at_resolve == [False]
        assert sb._netstack is None
        assert sb._smb_server is None
        assert sb._starting is False

    @pytest.mark.asyncio
    async def test_stop_during_start_cancels_boot_and_cleans_up(self, tmp_path: Path):
        """Calling stop() concurrently with start() cancels boot and cleans up idempotently."""
        import asyncio
        import threading

        sb = Sandbox(image="alpine")
        step_entered = threading.Event()
        release_step = threading.Event()
        events: list[str] = []

        def _slow_setup_disk() -> None:
            events.append("setup_enter")
            step_entered.set()
            release_step.wait(timeout=5.0)
            work = tmp_path / "boot-in-flight"
            work.mkdir(exist_ok=True)
            sb._temp_dir = work
            events.append("setup_exit")

        orig_cleanup = sb._cleanup

        async def _tracking_cleanup() -> None:
            events.append("cleanup_enter")
            await orig_cleanup()
            events.append("cleanup_exit")

        with (
            patch.object(sb, "_resolve_image"),
            patch.object(sb, "_detect_accelerator"),
            patch.object(sb, "_load_runtime"),
            patch.object(sb, "_setup_disk", side_effect=_slow_setup_disk),
            patch.object(sb, "_cleanup", side_effect=_tracking_cleanup),
        ):
            t_start = asyncio.create_task(sb.start())
            await asyncio.to_thread(step_entered.wait, 5.0)

            t_stop = asyncio.create_task(sb.stop())
            await asyncio.sleep(0.02)
            assert sb._launch_cancelled.is_set()
            assert not t_stop.done()

            release_step.set()
            await t_stop
            with pytest.raises(RuntimeError, match="stopped during start"):
                await t_start

        assert events == ["setup_enter", "setup_exit", "cleanup_enter", "cleanup_exit"]
        assert sb._starting is False
        assert sb._boot_task is None
        assert sb._temp_dir is None
        assert not (tmp_path / "boot-in-flight").exists()

    @pytest.mark.asyncio
    async def test_stop_during_start_does_not_cancel_caller_or_deadlock_watchdog(
        self, tmp_path: Path
    ):
        """stop() cancels only boot task; caller can await watchdog without deadlock."""
        import asyncio
        import threading

        sb = Sandbox(image="alpine")
        step_entered = threading.Event()
        release_step = threading.Event()

        def _slow_setup_disk() -> None:
            step_entered.set()
            release_step.wait(timeout=5.0)
            work = tmp_path / "watchdog-boot"
            work.mkdir(exist_ok=True)
            sb._temp_dir = work

        async def _watchdog() -> None:
            await asyncio.to_thread(step_entered.wait, 5.0)
            loop = asyncio.get_running_loop()
            loop.call_later(0.02, release_step.set)
            await sb.stop()

        with (
            patch.object(sb, "_resolve_image"),
            patch.object(sb, "_detect_accelerator"),
            patch.object(sb, "_load_runtime"),
            patch.object(sb, "_setup_disk", side_effect=_slow_setup_disk),
        ):
            watchdog = asyncio.create_task(_watchdog())
            try:
                with pytest.raises(RuntimeError, match="stopped during start"):
                    await sb.start()
                cur = asyncio.current_task()
                caller_cancelling = cur.cancelling() if cur is not None else -1
            finally:
                await asyncio.wait_for(watchdog, timeout=2.0)

        assert caller_cancelling == 0
        assert sb._starting is False
        assert sb._boot_task is None
        assert not (tmp_path / "watchdog-boot").exists()

    @pytest.mark.asyncio
    async def test_stop_during_boot_failure_runs_smb_and_netstack_stop_on_busy_executor(
        self, tmp_path: Path
    ):
        """Concurrent stop() during boot failure must not drop SMB/netstack teardown."""
        import asyncio
        import concurrent.futures
        import threading

        sb = Sandbox(image="alpine")
        loop = asyncio.get_running_loop()
        busy_entered = threading.Event()
        release_busy = threading.Event()
        smb_stopped = threading.Event()
        netstack_stopped = threading.Event()

        work = tmp_path / "busy-exec-cleanup"
        work.mkdir()

        def _fake_launch() -> None:
            sb._smb_server = MagicMock(stop=smb_stopped.set)
            sb._netstack = MagicMock(stop=netstack_stopped.set)
            sb._temp_dir = work

        executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        prev_executor = getattr(loop, "_default_executor", None)
        loop.set_default_executor(executor)
        try:
            # Occupy the sole default-executor worker so queued to_thread() stops wait.
            blocker = executor.submit(lambda: (busy_entered.set(), release_busy.wait(timeout=5.0)))
            assert busy_entered.wait(timeout=5.0)

            agent_failed = asyncio.Event()

            async def _failing_wait_for_agent() -> None:
                agent_failed.set()
                raise TimeoutError("agent connect timed out")

            with (
                patch.object(sb, "_resolve_image"),
                patch.object(sb, "_detect_accelerator"),
                patch.object(sb, "_load_runtime"),
                patch.object(sb, "_setup_disk"),
                patch.object(sb, "_launch_process", side_effect=_fake_launch),
                patch.object(sb, "_wait_for_guest_agent", side_effect=_failing_wait_for_agent),
            ):
                # Bypass _run_thread_step's executor usage for the early sync steps by
                # intercepting run_in_executor only for non-stop callables while letting
                # cleanup's run_in_executor(smb.stop / netstack.stop) queue behind blocker.
                real_run_in_executor = loop.run_in_executor

                def _selective_run_in_executor(exec_, func, *args):
                    if func in (
                        sb._resolve_image,
                        sb._load_runtime,
                        sb._setup_disk,
                        sb._launch_process,
                    ):
                        fut = loop.create_future()
                        try:
                            fut.set_result(func(*args))
                        except BaseException as exc:
                            fut.set_exception(exc)
                        return fut
                    return real_run_in_executor(exec_, func, *args)

                with patch.object(loop, "run_in_executor", side_effect=_selective_run_in_executor):
                    t_start = asyncio.create_task(sb.start())
                    await agent_failed.wait()
                    await asyncio.sleep(0.02)

                    # Concurrent stop() cancels boot_task while cleanup's to_thread is queued.
                    t_stop = asyncio.create_task(sb.stop())
                    await asyncio.sleep(0.02)
                    assert not t_stop.done()

                    release_busy.set()
                    await t_stop
                    with pytest.raises((RuntimeError, asyncio.CancelledError)):
                        await t_start

            blocker.result(timeout=5.0)
        finally:
            from typing import Any, cast

            release_busy.set()
            if prev_executor is not None:
                loop.set_default_executor(prev_executor)
            else:
                cast(Any, loop)._default_executor = None
            executor.shutdown(wait=True)

        assert smb_stopped.is_set()
        assert netstack_stopped.is_set()
        assert sb._smb_server is None
        assert sb._netstack is None
        assert sb._stop_task is None
        assert sb._stopping is False

    @pytest.mark.asyncio
    async def test_eager_task_factory_early_boot_failure_allows_restart(self):
        """With asyncio.eager_task_factory, synchronous early cleanup must not stick _stop_task."""
        import asyncio

        if not hasattr(asyncio, "eager_task_factory"):
            pytest.skip("asyncio.eager_task_factory requires Python 3.12+")

        loop = asyncio.get_running_loop()
        prev_factory = loop.get_task_factory()
        loop.set_task_factory(asyncio.eager_task_factory)
        try:
            sb = Sandbox(image="alpine")
            attempts = 0

            async def _fail_once(_func, *_args, **_kwargs):
                nonlocal attempts
                attempts += 1
                raise RuntimeError(f"early resolve failure #{attempts}")

            with patch("quicksand_core.sandbox._sandbox._run_thread_step", side_effect=_fail_once):
                with pytest.raises(RuntimeError, match="early resolve failure #1"):
                    await sb.start()

                assert sb._stop_task is None
                assert sb._stopping is False
                assert sb._starting is False

                # A second start() must execute cleanly instead of failing as "already stopping".
                with pytest.raises(RuntimeError, match="early resolve failure #2"):
                    await sb.start()
        finally:
            loop.set_task_factory(prev_factory)

    @pytest.mark.asyncio
    async def test_stop_during_start_propagates_stopper_cancellation(self):
        """Cancelling a task awaiting stop() propagates CancelledError instead of returning."""
        import asyncio
        import threading

        sb = Sandbox(image="alpine")
        step_entered = threading.Event()
        release_step = threading.Event()

        def _slow_setup_disk() -> None:
            step_entered.set()
            release_step.wait(timeout=5.0)

        with (
            patch.object(sb, "_resolve_image"),
            patch.object(sb, "_detect_accelerator"),
            patch.object(sb, "_load_runtime"),
            patch.object(sb, "_setup_disk", side_effect=_slow_setup_disk),
        ):
            t_start = asyncio.create_task(sb.start())
            await asyncio.to_thread(step_entered.wait, 5.0)

            t_stop = asyncio.create_task(sb.stop())
            await asyncio.sleep(0.02)
            assert not t_stop.done()

            t_stop.cancel()
            with pytest.raises(asyncio.CancelledError):
                await t_stop

            release_step.set()
            with pytest.raises(RuntimeError, match="stopped during start"):
                await t_start

        assert sb._starting is False
        assert sb._boot_task is None

    @pytest.mark.asyncio
    async def test_stop_during_crash_recovery_stale_cleanup_aborts_boot(self, tmp_path: Path):
        """stop() during start()'s stale crash-recovery cleanup prevents launching a new VM."""
        import asyncio

        sb = Sandbox(image="alpine")
        stale_dir = tmp_path / "stale-prev-run"
        stale_dir.mkdir()
        sb._temp_dir = stale_dir

        cleanup_entered = asyncio.Event()
        release_cleanup = asyncio.Event()
        orig_cleanup = sb._cleanup

        async def _slow_cleanup() -> None:
            cleanup_entered.set()
            await release_cleanup.wait()
            await orig_cleanup()

        resolve_called = False

        def _unexpected_resolve() -> None:
            nonlocal resolve_called
            resolve_called = True

        with (
            patch.object(sb, "_cleanup", side_effect=_slow_cleanup),
            patch.object(sb, "_resolve_image", side_effect=_unexpected_resolve),
        ):
            t_start = asyncio.create_task(sb.start())
            await cleanup_entered.wait()
            assert sb._starting is True
            assert sb._stop_task is not None

            t_stop = asyncio.create_task(sb.stop())
            await asyncio.sleep(0.02)
            assert not t_stop.done()

            release_cleanup.set()
            await asyncio.wait_for(t_stop, timeout=2.0)
            with pytest.raises(RuntimeError, match="stopped during start"):
                await t_start

        assert resolve_called is False
        assert sb._starting is False
        assert sb._boot_task is None
        assert sb._stop_task is None
        assert not stale_dir.exists()

    @pytest.mark.asyncio
    async def test_start_cancellation_after_boot_succeeds_tears_down_sandbox(self, tmp_path: Path):
        """Cancelling start() right as boot_task succeeds tears down the VM instead of leaking."""
        import asyncio

        sb = Sandbox(image="alpine")
        work_dir = tmp_path / "booted-run"
        work_dir.mkdir()
        cleanup_calls = 0

        caller = asyncio.current_task()
        assert caller is not None

        async def _fake_start_impl() -> None:
            sb._temp_dir = work_dir
            sb._is_running = True
            boot_task = sb._boot_task
            assert boot_task is not None

            def _on_boot_ready(_fut: asyncio.Task[None]) -> None:
                # Cancel the caller right after boot_task resolves, before
                # await asyncio.wait({boot_task}) resumes inside start().
                caller.cancel()

            boot_task.add_done_callback(_on_boot_ready)

        async def _fake_cleanup() -> None:
            nonlocal cleanup_calls
            cleanup_calls += 1
            sb._is_running = False
            sb._temp_dir = None

        with (
            patch.object(sb, "_start_impl", side_effect=_fake_start_impl),
            patch.object(sb, "_cleanup", side_effect=_fake_cleanup),
            pytest.raises(asyncio.CancelledError),
        ):
            async with sb:
                pytest.fail("body must not execute when start() is cancelled")

        assert cleanup_calls == 1
        assert sb._is_running is False
        assert sb._starting is False
        assert sb._boot_task is None
        assert sb._stop_task is None
        assert sb._temp_dir is None

    @pytest.mark.asyncio
    async def test_failed_boot_cleanup_does_not_clear_concurrent_retry_starting_guard(self):
        """Only the active boot task may clear _starting when a retry overlaps old boot unwind."""
        import asyncio
        import threading

        sb = Sandbox(image="alpine")
        attempt = 0
        retry_in_flight = threading.Event()
        release_retry = threading.Event()

        def _fake_resolve_image() -> None:
            nonlocal attempt
            attempt += 1
            if attempt == 1:
                raise RuntimeError("transient boot failure")
            retry_in_flight.set()
            release_retry.wait(timeout=5.0)
            raise RuntimeError("retry aborted for test")

        t2: asyncio.Task[None] | None = None
        callback_ran = False

        def _on_first_boot_done(_fut: asyncio.Task[None]) -> None:
            nonlocal t2, callback_ran
            callback_ran = True
            # Simulate a retry that starts right as the old boot finishes,
            # before start() #1's finally/unwind runs.
            if t2 is None and sb._starting is False:
                t2 = asyncio.create_task(sb.start())

        async def _fake_cleanup() -> None:
            if attempt == 1:
                boot1 = sb._boot_task
                assert boot1 is not None
                boot1.add_done_callback(_on_first_boot_done)

        with (
            patch.object(sb, "_resolve_image", side_effect=_fake_resolve_image),
            patch.object(sb, "_cleanup", side_effect=_fake_cleanup),
        ):
            t1 = asyncio.create_task(sb.start())
            with pytest.raises(RuntimeError, match="transient boot failure"):
                await t1

            # Old boot must NOT have released _starting until start() #1 unwound,
            # so t2 could not race in prematurely.
            assert callback_ran is True
            assert t2 is None
            assert sb._starting is False
            assert sb._boot_task is None

            # Now start retry #2 and verify a stale old-boot _finish_boot_task
            # cannot clear retry #2's guard or admit a concurrent 3rd start().
            t2 = asyncio.create_task(sb.start())
            assert await asyncio.to_thread(retry_in_flight.wait, 5.0)
            boot2 = sb._boot_task
            assert boot2 is not None
            assert sb._starting is True

            # Stale finish call from an earlier task must be a complete no-op.
            stale_task = asyncio.create_task(asyncio.sleep(0))
            await stale_task
            assert sb._finish_boot_task(stale_task) is False
            assert sb._starting is True
            assert sb._boot_task is boot2

            with pytest.raises(RuntimeError, match="already running, starting, or stopping"):
                await sb.start()

            release_retry.set()
            with pytest.raises(RuntimeError, match="retry aborted for test"):
                await t2

        assert sb._starting is False
        assert sb._boot_task is None

    @pytest.mark.asyncio
    async def test_stop_resuming_after_retry_does_not_clear_retry_guard_or_resources(
        self, tmp_path: Path
    ):
        """A stop() returning after a retry already started must not clobber the retry."""
        import asyncio
        import threading

        sb = Sandbox(image="alpine")
        boot1_started = threading.Event()
        boot2_started = threading.Event()
        release_boot2 = threading.Event()
        boot2_dir = tmp_path / "boot2"
        boot2_dir.mkdir()
        attempt = 0

        def _fake_resolve_image() -> None:
            nonlocal attempt
            attempt += 1
            if attempt == 1:
                boot1_started.set()
                sb._launch_cancelled.wait(timeout=5.0)
                return
            sb._temp_dir = boot2_dir
            boot2_started.set()
            release_boot2.wait(timeout=5.0)
            raise RuntimeError("finish boot2")

        async def _fake_cleanup() -> None:
            sb._temp_dir = None

        with (
            patch.object(sb, "_resolve_image", side_effect=_fake_resolve_image),
            patch.object(sb, "_cleanup", side_effect=_fake_cleanup),
        ):
            t_start1 = asyncio.create_task(sb.start())
            assert await asyncio.to_thread(boot1_started.wait, 5.0)

            t_stop1 = asyncio.create_task(sb.stop())
            # t_start1 raises as soon as boot1 finishes; immediately launch retry #2
            # before t_stop1 finishes resuming from await asyncio.shield(boot_task).
            with pytest.raises(RuntimeError, match="stopped during start"):
                await t_start1

            t_start2 = asyncio.create_task(sb.start())
            assert await asyncio.to_thread(boot2_started.wait, 5.0)
            boot2 = sb._boot_task
            assert boot2 is not None

            await asyncio.wait_for(t_stop1, timeout=2.0)
            # t_stop1 must NOT have cleared boot2's _starting, _boot_task, or _temp_dir.
            assert sb._starting is True
            assert sb._boot_task is boot2
            assert sb._temp_dir == boot2_dir
            with pytest.raises(RuntimeError, match="already running, starting, or stopping"):
                await sb.start()

            release_boot2.set()
            with pytest.raises(RuntimeError, match="finish boot2"):
                await t_start2

        assert sb._starting is False
        assert sb._boot_task is None

    def test_agent_port_allocation_excludes_tcp_host_forward_ports(self, tmp_path: Path):
        """_agent_port must not collide with declared TCP host-forward host or guest ports."""
        from quicksand_core._types import Forward, Guest, Host

        sb = Sandbox(
            image="alpine",
            port_forwards=[
                Forward(Host(0), Guest(8080), protocol="tcp"),
                Forward(Host(0), Guest(9090), protocol="udp"),
                Forward(Host(18081), Guest(8081)),
            ],
        )
        sb._temp_dir = tmp_path

        seen_excludes: list[set[int]] = []

        class _StopAfterAgentPort(Exception):
            pass

        def _fake_find_free_port(*, exclude: set[int] | None = None) -> int:
            seen_excludes.append(set(exclude or ()))
            return 45678

        with (
            patch.object(sb, "_check_memory_budget"),
            patch.object(sb, "_ensure_smb_server", side_effect=_StopAfterAgentPort),
            patch(
                "quicksand_core.utils.find_free_port",
                side_effect=_fake_find_free_port,
            ),
            pytest.raises(_StopAfterAgentPort),
        ):
            sb._launch_process()

        assert sb._agent_port == 45678
        assert len(seen_excludes) == 1
        assert {8080, 8081, 18081}.issubset(seen_excludes[0])
        assert 9090 not in seen_excludes[0]

    def test_posix_subprocesses_isolate_process_group(self, tmp_path: Path):
        """QEMU, netstack, and SMB helpers start in their own POSIX session to survive SIGINT."""
        import sys

        from quicksand_core.host.netstack import NetStackProcess
        from quicksand_core.host.smb import QuicksandSMBUnixServer

        expected_session = sys.platform != "win32"

        class _Captured(Exception):
            pass

        def _capture_popen(recorded: list[bool | None]):
            def _popen(*_args, **kwargs):
                recorded.append(kwargs.get("start_new_session"))
                raise _Captured

            return _popen

        # 1. VMProcessManager.start
        pm_sessions: list[bool | None] = []
        pm = VMProcessManager()
        with (
            patch(
                "quicksand_core.qemu.process.subprocess.Popen",
                side_effect=_capture_popen(pm_sessions),
            ),
            pytest.raises(_Captured),
        ):
            pm.start(
                ["qemu-system-aarch64", "-version"],
                env={},
                console_log_path=tmp_path / "c.log",
            )
        assert pm_sessions == [expected_session]

        # 2. NetStackProcess.start
        net_sessions: list[bool | None] = []
        netstack = NetStackProcess(tmp_path, binary_path=tmp_path / "quicksand-net")
        with (
            patch(
                "quicksand_core.host.netstack.subprocess.Popen",
                side_effect=_capture_popen(net_sessions),
            ),
            pytest.raises(_Captured),
        ):
            netstack.start(config={"policy": {}}, timeout=1.0)
        assert net_sessions == [expected_session]

        # 3. QuicksandSMBUnixServer.start
        smb_sessions: list[bool | None] = []
        smb = QuicksandSMBUnixServer()
        with (
            patch(
                "quicksand_core.host.smb.subprocess.Popen",
                side_effect=_capture_popen(smb_sessions),
            ),
            pytest.raises(_Captured),
        ):
            smb.start()
        assert smb_sessions == [expected_session]

    @pytest.mark.asyncio
    async def test_cancelled_start_signals_resolve_image_cancel_event(self):
        """Cancelling Sandbox.start() during _resolve_image sets _launch_cancelled."""
        import asyncio
        import threading

        from quicksand_core.qemu.oci import PullCancelledError

        sb = Sandbox(image="docker://alpine:3.23")
        entered = threading.Event()
        seen_event: list[threading.Event | None] = []

        def _blocking_resolve(_image, *, arch, pull, cancel_event=None):
            seen_event.append(cancel_event)
            entered.set()
            assert cancel_event is not None
            if cancel_event.wait(timeout=5.0):
                raise PullCancelledError("cancelled")
            raise AssertionError("cancel_event was never set")

        with patch(
            "quicksand_core.qemu.image_resolver.ImageResolver.resolve",
            side_effect=_blocking_resolve,
        ):
            task = asyncio.create_task(sb.start())
            assert await asyncio.to_thread(entered.wait, 5.0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=2.0)

        assert seen_event == [sb._launch_cancelled]
        assert sb._launch_cancelled.is_set()
        assert sb._starting is False

    @pytest.mark.asyncio
    async def test_sandbox_user_execute_omits_capture_output_by_default(self):
        """SandboxUser.execute() stays compatible with legacy Sandbox.execute() overrides."""
        from typing import Any, cast

        from quicksand_core._types import ExecuteResult
        from quicksand_core.sandbox._execution import SandboxUser

        seen: list[dict[str, object]] = []

        class _LegacySandbox:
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
                seen.append({"command": command, "user": user})
                return ExecuteResult(stdout="ok", stderr="", exit_code=0)

        user = SandboxUser(
            cast(Any, _LegacySandbox()), name="alice", uid=1000, gid=1000, home="/home/alice"
        )
        res = await user.execute("echo hi")
        assert res.stdout == "ok"
        assert seen == [{"command": "echo hi", "user": "alice"}]


class TestSandboxExecuteErrorStreaming:
    """Tests that agent/transport error responses match on_stderr streaming."""

    @staticmethod
    def _running_sandbox(error_message: str) -> Sandbox:
        from quicksand_core.host.virtio_serial_agent_client import VirtioSerialAgentClient

        sb = Sandbox(image="alpine")
        sb._is_running = True
        sb._process_manager = MagicMock(is_running=True)
        client = AsyncMock(spec=VirtioSerialAgentClient)
        client.send_stream_request.return_value = {"error": {"message": error_message}}
        client.send_request.return_value = {"error": {"message": error_message, "ambiguous": True}}
        sb._agent_client = client
        return sb

    @pytest.mark.asyncio
    async def test_non_streaming_timeout_accepts_transport_metadata(self):
        sb = self._running_sandbox("Request timed out after 35s")

        result = await sb.execute("sleep 60")

        assert result.exit_code == -1
        assert result.stderr == "Request timed out after 35s"

    @pytest.mark.asyncio
    async def test_execute_error_response_invokes_on_stderr(self):
        sb = self._running_sandbox("Stream timed out after 35s")
        stderr_chunks: list[str] = []

        result = await sb.execute("sleep 60", on_stderr=stderr_chunks.append)

        assert result.exit_code == -1
        assert result.stdout == ""
        assert result.stderr == "Stream timed out after 35s"
        assert stderr_chunks == ["Stream timed out after 35s"]

    @pytest.mark.asyncio
    async def test_execute_empty_error_message_does_not_invoke_on_stderr(self):
        sb = self._running_sandbox("")
        stderr_chunks: list[str] = []

        result = await sb.execute("true", on_stderr=stderr_chunks.append)

        assert result.exit_code == -1
        assert result.stderr == ""
        assert stderr_chunks == []

    @pytest.mark.asyncio
    async def test_sandbox_user_execute_error_response_invokes_on_stderr(self):
        from quicksand_core import SandboxUser

        sb = self._running_sandbox("User 'alice' does not exist")
        user = SandboxUser(sb, "alice", uid=1000, gid=1000, home="/home/alice")
        stderr_chunks: list[str] = []

        result = await user.execute("whoami", on_stderr=stderr_chunks.append)

        assert result.exit_code == -1
        assert result.stderr == "User 'alice' does not exist"
        assert stderr_chunks == ["User 'alice' does not exist"]
