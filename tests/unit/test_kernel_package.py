"""Unit tests for the quicksand-kernel package (no Docker required)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import quicksand_kernel
from quicksand_core.host.arch import _detect_architecture
from quicksand_kernel import KernelArtifacts, get_kernel

HOST_ARCH = _detect_architecture().image_arch
OTHER_ARCH = "amd64" if HOST_ARCH == "arm64" else "arm64"


def _write_artifacts(
    images_dir: Path,
    arch: str,
    version: str = "6.18.55-0-virt",
    *,
    buildhash: str | None = None,
    licenses_dir: Path | None = None,
) -> None:
    images_dir.mkdir(parents=True, exist_ok=True)
    (images_dir / f"quicksand-{arch}.kernel").write_bytes(b"vmlinuz")
    (images_dir / f"quicksand-{arch}.initrd").write_bytes(b"cpio")
    (images_dir / f"quicksand-{arch}.version").write_text(version + "\n")
    if buildhash is not None:
        (images_dir / f"quicksand-{arch}.buildhash").write_text(buildhash + "\n")
    if licenses_dir is not None:
        licenses_dir.mkdir(parents=True, exist_ok=True)
        (licenses_dir / "COPYING").write_text("GNU GENERAL PUBLIC LICENSE Version 2\n")
        (licenses_dir / "SOURCES.md").write_text(
            "| Component | Version | License | Source URL |\n"
            "| --- | --- | --- | --- |\n"
            "| Linux kernel | 6.18.55-0-virt | GPL-2.0-only | https://cdn.kernel.org/ |\n"
        )


@pytest.fixture
def images_dir(tmp_path, monkeypatch):
    d = tmp_path / "images"
    monkeypatch.setattr(quicksand_kernel, "_IMAGES_DIR", d)
    monkeypatch.setattr("quicksand_core._auto_install.auto_install_images", lambda *a, **k: False)
    return d


class TestGetKernel:
    def test_defaults_to_host_arch(self, images_dir):
        _write_artifacts(images_dir, HOST_ARCH)
        k = get_kernel()
        assert isinstance(k, KernelArtifacts)
        assert k.arch == HOST_ARCH
        assert k.kernel == images_dir / f"quicksand-{HOST_ARCH}.kernel"
        assert k.initrd == images_dir / f"quicksand-{HOST_ARCH}.initrd"
        assert k.version == "6.18.55-0-virt"

    @pytest.mark.parametrize("alias", ["amd64", "x86_64", "x64"])
    def test_arch_aliases_normalize(self, images_dir, alias):
        _write_artifacts(images_dir, "amd64")
        assert get_kernel(alias).arch == "amd64"

    def test_missing_arch_lists_available_without_auto_install(self, images_dir, monkeypatch):
        _write_artifacts(images_dir, HOST_ARCH)
        called = []
        monkeypatch.setattr(
            "quicksand_core._auto_install.auto_install_images",
            lambda *a, **k: called.append(a),
        )
        with pytest.raises(FileNotFoundError, match=f"quicksand-{HOST_ARCH}.kernel"):
            get_kernel(OTHER_ARCH)
        assert called == []

    def test_sources_md_links_linux_lts_apkbuild_with_package_revision(self):
        assemble_path = (
            Path(__file__).parents[2]
            / "packages"
            / "quicksand-kernel"
            / "quicksand_kernel"
            / "docker"
            / "assemble_initramfs.py"
        )
        spec = importlib.util.spec_from_file_location("assemble_initramfs_mod", assemble_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        md = mod._format_sources_md(
            kver="6.18.66-0-virt",
            alpine_version="3.23",
            arch="arm64",
            apk_pkg="linux-virt-6.18.66-r0",
            apk_origin="linux-lts",
        )
        assert "3.23-stable/main/linux-lts/APKBUILD" in md
        assert "linux-virt-6.18.66-r0" in md

    def test_nothing_installed(self, images_dir):
        with pytest.raises(FileNotFoundError, match="quicksand install kernel"):
            get_kernel()

    def test_unknown_arch(self, images_dir):
        with pytest.raises(ValueError):
            get_kernel("riscv")

    def test_version_unknown_when_file_missing(self, images_dir):
        _write_artifacts(images_dir, HOST_ARCH)
        (images_dir / f"quicksand-{HOST_ARCH}.version").unlink()
        assert get_kernel().version == "unknown"


def _load_hook_module():
    hook_path = Path(__file__).parents[2] / "packages" / "quicksand-kernel" / "hatch_build.py"
    spec = importlib.util.spec_from_file_location("kernel_build_hook", hook_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestBuildHook:
    def _make_hook(self, module, tmp_path):
        package_dir = tmp_path / "quicksand_kernel"
        (package_dir / "docker").mkdir(parents=True)
        (package_dir / "__init__.py").write_text('ALPINE_VERSION = "3.23"\n')
        hook = module.KernelBuildHook(
            root=str(tmp_path),
            config={},
            build_config=MagicMock(),
            metadata=MagicMock(),
            directory=str(tmp_path),
            target_name="wheel",
            app=MagicMock(),
        )
        return package_dir, hook

    def test_skips_build_when_artifacts_fresh(self, tmp_path, monkeypatch):
        module = _load_hook_module()
        monkeypatch.delenv("QUICKSAND_REBUILD_IMAGES", raising=False)
        package_dir, hook = self._make_hook(module, tmp_path)
        _write_artifacts(
            package_dir / "images",
            "arm64",
            buildhash="abc123",
            licenses_dir=package_dir / "licenses",
        )
        with (
            patch("quicksand_image_tools.build_utils.set_platform_wheel_tag", return_value=True),
            patch("quicksand_image_tools.build_utils.get_image_arch", return_value="arm64"),
            patch.object(module, "_compute_build_hash", return_value="abc123"),
            patch.object(hook, "_build") as build,
        ):
            hook.initialize("standard", {})
        build.assert_not_called()

    def test_rebuilds_when_inputs_changed(self, tmp_path, monkeypatch):
        module = _load_hook_module()
        monkeypatch.delenv("QUICKSAND_REBUILD_IMAGES", raising=False)
        package_dir, hook = self._make_hook(module, tmp_path)
        _write_artifacts(
            package_dir / "images",
            "arm64",
            buildhash="oldhash",
            licenses_dir=package_dir / "licenses",
        )
        with (
            patch("quicksand_image_tools.build_utils.set_platform_wheel_tag", return_value=True),
            patch("quicksand_image_tools.build_utils.get_image_arch", return_value="arm64"),
            patch.object(module, "_compute_build_hash", return_value="newhash"),
            patch.object(hook, "_build") as build,
        ):
            hook.initialize("standard", {})
        build.assert_called_once_with(
            package_dir / "docker",
            package_dir / "images",
            "arm64",
            "3.23",
            licenses_dir=package_dir / "licenses",
            force=False,
        )

    def test_rebuilds_when_forced_by_env(self, tmp_path, monkeypatch):
        module = _load_hook_module()
        monkeypatch.setenv("QUICKSAND_REBUILD_IMAGES", "1")
        package_dir, hook = self._make_hook(module, tmp_path)
        _write_artifacts(
            package_dir / "images",
            "arm64",
            buildhash="abc123",
            licenses_dir=package_dir / "licenses",
        )
        with (
            patch("quicksand_image_tools.build_utils.set_platform_wheel_tag", return_value=True),
            patch("quicksand_image_tools.build_utils.get_image_arch", return_value="arm64"),
            patch.object(module, "_compute_build_hash", return_value="abc123"),
            patch.object(hook, "_build") as build,
        ):
            hook.initialize("standard", {})
        build.assert_called_once_with(
            package_dir / "docker",
            package_dir / "images",
            "arm64",
            "3.23",
            licenses_dir=package_dir / "licenses",
            force=True,
        )

    def test_builds_when_artifacts_missing(self, tmp_path, monkeypatch):
        module = _load_hook_module()
        monkeypatch.delenv("QUICKSAND_REBUILD_IMAGES", raising=False)
        package_dir, hook = self._make_hook(module, tmp_path)
        with (
            patch("quicksand_image_tools.build_utils.set_platform_wheel_tag", return_value=True),
            patch("quicksand_image_tools.build_utils.get_image_arch", return_value="amd64"),
            patch.object(module, "_compute_build_hash", return_value="abc123"),
            patch.object(hook, "_build") as build,
        ):
            hook.initialize("standard", {})
        build.assert_called_once_with(
            package_dir / "docker",
            package_dir / "images",
            "amd64",
            "3.23",
            licenses_dir=package_dir / "licenses",
            force=False,
        )

    def test_build_kernel_requires_docker(self, tmp_path):
        module = _load_hook_module()
        with (
            patch("shutil.which", return_value=None),
            pytest.raises(RuntimeError, match="Docker is required"),
        ):
            module.build_kernel(tmp_path, tmp_path / "images", "arm64", alpine_version="3.23")

    def test_build_kernel_copies_artifacts_licenses_and_cleans_agent(self, tmp_path, monkeypatch):
        module = _load_hook_module()
        docker_dir = tmp_path / "docker"
        docker_dir.mkdir()
        images_dir = tmp_path / "images"
        licenses_dir = tmp_path / "licenses"
        agent_src = tmp_path / "agent-src"
        (agent_src / "src").mkdir(parents=True)
        (agent_src / "Cargo.toml").write_text("[package]\n")
        monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/docker")
        monkeypatch.setattr("quicksand_image_tools.get_agent_source_dir", lambda: agent_src)
        monkeypatch.delenv("QUICKSAND_REBUILD_IMAGES", raising=False)

        class FakeProc:
            def __init__(self, cmd, **kwargs):
                out_dir = Path(cmd[cmd.index("-o") + 1])
                ctx_dir = Path(cmd[-1])
                assert ctx_dir != docker_dir, "build must use private staging context"
                assert (ctx_dir / "agent" / "Cargo.toml").exists(), "agent not in context"
                assert not (docker_dir / "agent").exists(), "docker_dir must remain untouched"
                assert "--platform" in cmd and cmd[cmd.index("--platform") + 1] == "linux/arm64"
                for suffix in (".kernel", ".initrd", ".version"):
                    (out_dir / f"quicksand-arm64{suffix}").write_text("x")
                (out_dir / "licenses").mkdir()
                (out_dir / "licenses" / "COPYING").write_text("GPL-2.0\n")
                (out_dir / "licenses" / "SOURCES.md").write_text(
                    "| Linux | 6.18 | GPL-2.0 | url |\n"
                )
                self.stdout = iter(["building\n"])

            def wait(self):
                return 0

        monkeypatch.setattr("subprocess.Popen", FakeProc)
        kernel = module.build_kernel(
            docker_dir,
            images_dir,
            "arm64",
            alpine_version="3.23",
            licenses_dir=licenses_dir,
        )
        assert kernel == images_dir / "quicksand-arm64.kernel"
        assert (images_dir / "quicksand-arm64.initrd").exists()
        assert (images_dir / "quicksand-arm64.version").exists()
        assert (images_dir / "quicksand-arm64.buildhash").exists()
        assert (licenses_dir / "COPYING").exists()
        assert (licenses_dir / "SOURCES.md").exists()
        assert not (docker_dir / "agent").exists()


class TestVerifyKernelLicenses:
    def test_verify_kernel_wheel_checks_copying_and_sources(self, tmp_path):
        import zipfile

        script_path = Path(__file__).parents[2] / "scripts" / "ci" / "verify_licenses.py"
        spec = importlib.util.spec_from_file_location("verify_licenses", script_path)
        assert spec is not None and spec.loader is not None
        verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify)

        good = tmp_path / "quicksand_kernel-0.1.0-py3-none-manylinux_2_17_x86_64.whl"
        with zipfile.ZipFile(good, "w") as zf:
            zf.writestr("quicksand_kernel/licenses/COPYING", "GPL-2.0-only\n")
            zf.writestr(
                "quicksand_kernel/licenses/SOURCES.md",
                "| Component | Version | License | Source URL |\n"
                "| --- | --- | --- | --- |\n"
                "| Linux kernel | 6.18.66-0-virt | GPL-2.0-only | https://cdn.kernel.org/ |\n",
            )
        assert verify.verify_kernel_wheel(good) is True

        bad = tmp_path / "quicksand_kernel-0.1.0-py3-none-win_amd64.whl"
        with zipfile.ZipFile(bad, "w") as zf:
            zf.writestr("quicksand_kernel/__init__.py", "")
        assert verify.verify_kernel_wheel(bad) is False
