"""Unit tests for quicksand package exports."""

from __future__ import annotations


class TestQuicksandExports:
    """Tests for quicksand package exports."""

    def test_core_exports(self):
        """Test core classes are exported."""
        import quicksand
        from quicksand import (
            EgressRule,
            ExecuteResult,
            IngressBinding,
            IngressRule,
            Mount,
            NetworkController,
            NetworkEvent,
            NetworkPolicy,
            NetworkProtocol,
            NetworkRule,
            RuleAction,
            Sandbox,
            SandboxConfig,
        )

        assert Sandbox is not None
        assert SandboxConfig is not None
        assert Mount is not None
        assert ExecuteResult is not None
        assert NetworkController is not None
        assert NetworkPolicy is not None
        assert NetworkRule is not None
        assert EgressRule is not None
        assert IngressRule is not None
        assert IngressBinding is not None
        assert NetworkEvent is not None
        assert RuleAction is not None
        assert NetworkProtocol is not None
        assert not hasattr(quicksand, "NetworkMode")

    def test_runtime_exports(self):
        """Test runtime functions are exported."""
        from quicksand import (
            RuntimeInfo,
            get_accelerator,
            get_machine_type,
            get_runtime,
            is_runtime_available,
        )

        assert get_runtime is not None
        assert RuntimeInfo is not None
        assert is_runtime_available is not None
        assert get_accelerator is not None
        assert get_machine_type is not None

    def test_platform_exports(self):
        """Test platform functions are exported."""
        from quicksand import (
            PlatformConfig,
            get_platform_config,
        )

        assert get_platform_config is not None
        assert PlatformConfig is not None

    def test_accelerator_exports(self):
        """Test accelerator functions are exported."""
        from quicksand import AcceleratorStatus, detect_accelerator

        assert detect_accelerator is not None
        assert AcceleratorStatus is not None

    def test_ubuntu_exports_when_installed(self):
        """Test Ubuntu exports are available when installed."""
        from quicksand import UbuntuSandbox

        # These should not be None since quicksand-ubuntu is installed
        assert UbuntuSandbox is not None

    def test_version(self):
        """Test version is available."""
        import quicksand

        assert hasattr(quicksand, "__version__")
        assert isinstance(quicksand.__version__, str)
        assert len(quicksand.__version__) > 0


class TestQuickSandboxPackaging:
    """Tests for quick-sandbox default dependencies and platform markers."""

    def test_kernel_and_qemu_are_required_defaults(self):
        """Require quicksand-kernel everywhere and quicksand-qemu on supported platforms."""
        import tomllib
        from pathlib import Path

        from packaging.requirements import Requirement

        pyproject = Path(__file__).parents[2] / "packages" / "quicksand" / "pyproject.toml"
        data = tomllib.loads(pyproject.read_text())
        deps = [Requirement(r) for r in data["project"]["dependencies"]]
        by_name = {r.name: r for r in deps}

        assert "quicksand-core" in by_name
        assert "quicksand-kernel" in by_name
        assert by_name["quicksand-kernel"].marker is None

        assert "quicksand-net" in by_name
        net_marker = by_name["quicksand-net"].marker
        assert net_marker is not None

        assert "quicksand-qemu" in by_name
        qemu_marker = by_name["quicksand-qemu"].marker
        assert qemu_marker is not None

        supported = [
            ("darwin", "arm64"),
            ("linux", "x86_64"),
            ("linux", "aarch64"),
            ("win32", "AMD64"),
            ("win32", "ARM64"),
        ]
        unsupported = [
            ("darwin", "x86_64"),
            ("linux", "riscv64"),
            ("win32", "x86"),
        ]
        for plat, mach in supported:
            assert qemu_marker.evaluate({"sys_platform": plat, "platform_machine": mach})
            assert net_marker.evaluate({"sys_platform": plat, "platform_machine": mach})
        for plat, mach in unsupported:
            assert not qemu_marker.evaluate({"sys_platform": plat, "platform_machine": mach})
            assert not net_marker.evaluate({"sys_platform": plat, "platform_machine": mach})

        extras = data["project"]["optional-dependencies"]
        assert "qemu" in extras
        assert "kernel" in extras
        assert "net" in extras
