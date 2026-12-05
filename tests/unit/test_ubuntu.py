"""Unit tests for quicksand_ubuntu package."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from quicksand_core.sandbox import Sandbox
from quicksand_ubuntu import UbuntuSandbox


class TestUbuntuImageProvider:
    """Tests for the quicksand_ubuntu.image PackagedImageProvider."""

    def test_resolve_raises_when_no_image(self, tmp_path, monkeypatch):
        """Test that resolve raises FileNotFoundError when image is not built."""
        from quicksand_core import PackagedImageProvider

        monkeypatch.setenv("QUICKSAND_AUTO_INSTALL", "0")
        provider = PackagedImageProvider("ubuntu", "quicksand-ubuntu", tmp_path)
        with pytest.raises(FileNotFoundError):
            provider.resolve(arch="x86_64")

    def test_resolve_returns_resolved_image(self):
        """Test that resolve returns a ResolvedImage with correct fields."""
        from quicksand_core import ImageProvider, PackagedImageProvider
        from quicksand_core._types import ResolvedImage
        from quicksand_ubuntu import image

        assert isinstance(image, PackagedImageProvider)
        assert isinstance(image, ImageProvider)
        try:
            result = image.resolve()
            assert isinstance(result, ResolvedImage)
            assert result.name == "ubuntu"
            assert result.chain is not None and len(result.chain) > 0
        except FileNotFoundError:
            pytest.skip("Ubuntu image not built/installed")


class TestUbuntuSandbox:
    """Tests for UbuntuSandbox class."""

    def test_is_sandbox_subclass(self):
        """Test that UbuntuSandbox is a Sandbox subclass."""
        assert issubclass(UbuntuSandbox, Sandbox)

    def test_creates_sandbox_with_default_config(self):
        """Test that UbuntuSandbox creates a Sandbox with default config."""
        sandbox = UbuntuSandbox()
        assert isinstance(sandbox, Sandbox)
        assert sandbox.config is not None
        assert sandbox.config.image == "pypi://quicksand-ubuntu"

    def test_creates_sandbox_with_custom_kwargs(self):
        """Test that UbuntuSandbox accepts custom kwargs."""
        sandbox = UbuntuSandbox(memory="4G", cpus=2)
        assert sandbox.config.memory == "4G"
        assert sandbox.config.cpus == 2

    def test_is_running_property(self):
        """Test is_running property."""
        sandbox = UbuntuSandbox()
        assert sandbox.is_running is False

    @pytest.mark.asyncio
    async def test_context_manager(self):
        """Test context manager interface."""
        sandbox = UbuntuSandbox()
        with (
            patch.object(sandbox, "start", new_callable=AsyncMock) as mock_start,
            patch.object(sandbox, "stop", new_callable=AsyncMock) as mock_stop,
        ):
            async with sandbox:
                mock_start.assert_called_once()
            mock_stop.assert_called_once()


class TestSymmetricContribSandboxes:
    """Tests for ghcr_image_ref, all 6 contrib Sandbox subclasses, and quicksand exports."""

    @pytest.mark.parametrize(
        ("version", "expected_tag"),
        [
            ("0.6.0", "0.6.0"),
            ("0.6.0a1", "0.6.0a1"),
            ("0.6.0rc2", "0.6.0rc2"),
            ("0.6.0.post1", "0.6.0.post1"),
            ("0.6.0.dev0", "0.6.0.dev0"),
            ("0.6.0+local", "latest"),
            ("0.0.0", "latest"),
            ("", "latest"),
        ],
    )
    def test_ghcr_image_ref_version_pinning(self, version, expected_tag):
        from quicksand_core import ghcr_image_ref

        expected = f"ghcr.io/microsoft/quicksand/agent:{expected_tag}"
        assert ghcr_image_ref("agent", version) == expected

    def test_ghcr_image_ref_editable_dev_falls_back_to_latest(self, monkeypatch):
        from quicksand_core import ghcr_image_ref

        monkeypatch.setattr(
            "quicksand_core.qemu.oci._is_editable_distribution",
            lambda pkg: pkg == "quicksand-agent",
        )
        # Editable .devN checkout falls back to :latest; published .devN wheel pins to :0.6.0.dev0
        assert (
            ghcr_image_ref("agent", "0.6.0.dev0", package_name="quicksand-agent")
            == "ghcr.io/microsoft/quicksand/agent:latest"
        )
        assert (
            ghcr_image_ref("agent", "0.6.0.dev0", package_name="quicksand-cua")
            == "ghcr.io/microsoft/quicksand/agent:0.6.0.dev0"
        )
        # Non-dev releases stay pinned even if editable
        assert (
            ghcr_image_ref("agent", "0.6.0", package_name="quicksand-agent")
            == "ghcr.io/microsoft/quicksand/agent:0.6.0"
        )

    def test_incompatible_legacy_bundled_and_ghcr_sandboxes_raise_upgrade_hint(self, monkeypatch):
        import importlib
        import sys
        from types import ModuleType

        import quicksand
        from quicksand import _IncompatibleOptionalSandbox

        stub = _IncompatibleOptionalSandbox(
            "alpine", "quicksand-alpine", "AlpineSandbox", "pypi://"
        )
        with pytest.raises(ImportError, match=r"quick-sandbox\[alpine\]"):
            stub()

        # Legacy GHCR-migrated wrapper without DEFAULT_IMAGE starting with ghcr.io/
        # must be rejected at re-export instead of pulling from Docker Hub.
        legacy_mod = ModuleType("quicksand_ubuntu_desktop")

        class _LegacyUbuntuDesktop:
            pass

        monkeypatch.setattr(legacy_mod, "UbuntuDesktopSandbox", _LegacyUbuntuDesktop, raising=False)
        monkeypatch.setitem(sys.modules, "quicksand_ubuntu_desktop", legacy_mod)
        try:
            reloaded = importlib.reload(quicksand)
            assert isinstance(reloaded.UbuntuDesktopSandbox, reloaded._IncompatibleOptionalSandbox)
            with pytest.raises(ImportError, match=r"quick-sandbox\[ubuntu-desktop\]"):
                reloaded.UbuntuDesktopSandbox()
        finally:
            monkeypatch.undo()
            importlib.reload(quicksand)

    def test_all_six_contrib_sandboxes_and_reexports(self):
        import quicksand
        from quicksand_agent import AgentSandbox
        from quicksand_alpine import AlpineSandbox
        from quicksand_alpine_desktop import AlpineDesktopSandbox
        from quicksand_core import NetworkMode
        from quicksand_cua import CuaSandbox
        from quicksand_ubuntu import UbuntuSandbox
        from quicksand_ubuntu_desktop import UbuntuDesktopSandbox

        assert quicksand.AlpineSandbox is AlpineSandbox
        assert quicksand.UbuntuSandbox is UbuntuSandbox
        assert quicksand.AlpineDesktopSandbox is AlpineDesktopSandbox
        assert quicksand.UbuntuDesktopSandbox is UbuntuDesktopSandbox
        assert quicksand.AgentSandbox is AgentSandbox
        assert quicksand.CuaSandbox is CuaSandbox

        assert AlpineSandbox().config.image == "pypi://quicksand-alpine"
        assert UbuntuSandbox().config.image == "pypi://quicksand-ubuntu"

        alpine_desk = AlpineDesktopSandbox()
        assert alpine_desk.config.image.startswith("ghcr.io/microsoft/quicksand/alpine-desktop:")
        assert alpine_desk.config.enable_display is True
        assert alpine_desk.config.memory == "1G"

        ubuntu_desk = UbuntuDesktopSandbox()
        assert ubuntu_desk.config.image.startswith("ghcr.io/microsoft/quicksand/ubuntu-desktop:")
        assert ubuntu_desk.config.enable_display is True
        assert ubuntu_desk.config.memory == "1G"

        agent = AgentSandbox()
        assert agent.config.image.startswith("ghcr.io/microsoft/quicksand/agent:")
        assert agent.config.network_mode == NetworkMode.MOUNTS_ONLY

        cua = CuaSandbox()
        assert cua.config.image.startswith("ghcr.io/microsoft/quicksand/cua:")
        assert cua.config.network_mode == NetworkMode.MOUNTS_ONLY

        # Explicit image= override works on GHCR sandboxes too
        assert AgentSandbox(image="custom:latest").config.image == "custom:latest"
