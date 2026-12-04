"""Unit tests for quicksand package exports."""

from __future__ import annotations


class TestQuicksandExports:
    """Tests for quicksand package exports."""

    def test_core_exports(self):
        """Test core classes are exported."""
        import quicksand

        assert quicksand.Sandbox is not None
        assert quicksand.SandboxConfig is not None
        assert quicksand.Mount is not None
        assert quicksand.ExecuteResult is not None
        assert quicksand.NetworkController is not None
        assert quicksand.NetworkPolicy is not None
        assert quicksand.NetworkRule is not None
        assert quicksand.EgressRule is not None
        assert quicksand.IngressRule is not None
        assert quicksand.IngressBinding is not None
        assert quicksand.NetworkEvent is not None
        assert quicksand.RuleAction is not None
        assert quicksand.NetworkProtocol is not None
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
        assert "0.15.0" not in by_name["quicksand-core"].specifier
        assert "0.16.0" not in by_name["quicksand-core"].specifier
        assert "0.16.1" not in by_name["quicksand-core"].specifier
        assert "0.17.0" in by_name["quicksand-core"].specifier
        assert "0.18.0" not in by_name["quicksand-core"].specifier
        assert "quicksand-kernel" in by_name
        assert by_name["quicksand-kernel"].marker is None

        assert "quicksand-net" in by_name
        assert "0.1.0" in by_name["quicksand-net"].specifier
        assert "0.2.0" not in by_name["quicksand-net"].specifier
        net_marker = by_name["quicksand-net"].marker
        assert net_marker is not None

        assert "quicksand-qemu" in by_name
        qemu_marker = by_name["quicksand-qemu"].marker
        assert qemu_marker is not None

        core_pyproject = (
            Path(__file__).parents[2] / "packages" / "quicksand-core" / "pyproject.toml"
        )
        core_data = tomllib.loads(core_pyproject.read_text())
        core_by_name = {
            r.name: r for r in (Requirement(d) for d in core_data["project"]["dependencies"])
        }
        assert "dnslib" not in core_by_name
        assert "quicksand-net" in core_by_name
        assert "0.1.0" in core_by_name["quicksand-net"].specifier
        assert "0.2.0" not in core_by_name["quicksand-net"].specifier
        core_net_marker = core_by_name["quicksand-net"].marker
        assert core_net_marker is not None

        supported_both = [
            ("darwin", "arm64", "22.0.0"),
            ("darwin", "arm64", "24.6.0"),
            ("linux", "x86_64", "6.8.0-45-generic"),
            ("linux", "aarch64", "6.8.0"),
            ("win32", "AMD64", "10"),
            ("win32", "ARM64", "11"),
        ]
        unsupported_both = [
            ("linux", "riscv64", "6.8.0"),
            ("win32", "x86", "10"),
        ]
        for plat, mach, rel in supported_both:
            env = {"sys_platform": plat, "platform_machine": mach, "platform_release": rel}
            assert qemu_marker.evaluate(env)
            assert net_marker.evaluate(env)
            assert core_net_marker.evaluate(env)
        # Intel macOS 13+ (Darwin 22+) is supported by quicksand-net's universal2 wheel
        # (quicksand-qemu remains arm64-only).
        for rel in ("22.0.0", "24.6.0"):
            env_intel = {
                "sys_platform": "darwin",
                "platform_machine": "x86_64",
                "platform_release": rel,
            }
            assert not qemu_marker.evaluate(env_intel)
            assert net_marker.evaluate(env_intel)
            assert core_net_marker.evaluate(env_intel)
        # macOS 12 and earlier (Darwin < 22) cannot install the macosx_13_0_universal2 wheel,
        # so both manifests omit quicksand-net to keep NetworkPolicy.NONE installs working.
        for mach in ("arm64", "x86_64"):
            for rel in ("20.6.0", "21.6.0"):
                env_old_mac = {
                    "sys_platform": "darwin",
                    "platform_machine": mach,
                    "platform_release": rel,
                }
                assert not net_marker.evaluate(env_old_mac)
                assert not core_net_marker.evaluate(env_old_mac)
        for plat, mach, rel in unsupported_both:
            env = {"sys_platform": plat, "platform_machine": mach, "platform_release": rel}
            assert not qemu_marker.evaluate(env)
            assert not net_marker.evaluate(env)
            assert not core_net_marker.evaluate(env)

        extras = data["project"]["optional-dependencies"]
        assert "qemu" in extras
        assert "kernel" in extras
        assert "net" in extras

    def test_quicksand_net_linux_static_elf_and_platform_filter(self, tmp_path):
        """Static Linux wheels get compound manylinux+musllinux tags and pass release filtering."""
        import importlib.util
        import struct
        from pathlib import Path

        import pytest

        repo_root = Path(__file__).parents[2]
        hb_spec = importlib.util.spec_from_file_location(
            "quicksand_net_hatch_build",
            repo_root / "packages" / "quicksand-net" / "hatch_build.py",
        )
        assert hb_spec is not None and hb_spec.loader is not None
        hb = importlib.util.module_from_spec(hb_spec)
        hb_spec.loader.exec_module(hb)

        def _make_elf(path: Path, e_machine: int, p_types: list[int]) -> Path:
            phoff = 64
            phentsize = 56
            header = bytearray(64)
            header[0:4] = b"\x7fELF"
            header[4] = 2  # ELFCLASS64
            header[5] = 1  # ELFDATA2LSB
            struct.pack_into("<H", header, 18, e_machine)
            struct.pack_into("<Q", header, 32, phoff)
            struct.pack_into("<HH", header, 54, phentsize, len(p_types))
            phdrs = bytearray()
            for pt in p_types:
                entry = bytearray(phentsize)
                struct.pack_into("<I", entry, 0, pt)
                phdrs.extend(entry)
            path.write_bytes(bytes(header) + bytes(phdrs))
            return path

        static_x64 = _make_elf(tmp_path / "static-x64", 62, [1])
        bd: dict[str, object] = {}
        hb._adjust_linux_wheel_tag(static_x64, "amd64", bd)
        assert bd["tag"] == "py3-none-manylinux_2_17_x86_64.musllinux_1_1_x86_64"

        static_arm = _make_elf(tmp_path / "static-arm64", 183, [1])
        bd_arm: dict[str, object] = {}
        hb._adjust_linux_wheel_tag(static_arm, "arm64", bd_arm)
        assert bd_arm["tag"] == "py3-none-manylinux_2_17_aarch64.musllinux_1_1_aarch64"

        dyn_interp = _make_elf(tmp_path / "dyn-interp", 62, [1, 3])
        with pytest.raises(RuntimeError, match="PT_INTERP"):
            hb._adjust_linux_wheel_tag(dyn_interp, "amd64", {})

        dyn_table = _make_elf(tmp_path / "dyn-table", 62, [1, 2])
        with pytest.raises(RuntimeError, match="PT_DYNAMIC"):
            hb._adjust_linux_wheel_tag(dyn_table, "amd64", {})

        # Verify scripts/ci/filter_deps_platform.py validates full interpreter/platform
        # tag compatibility and never lets an incompatible platform wheel delete an `any` stub.
        fp_spec = importlib.util.spec_from_file_location(
            "filter_deps_platform",
            repo_root / "scripts" / "ci" / "filter_deps_platform.py",
        )
        assert fp_spec is not None and fp_spec.loader is not None
        fp = importlib.util.module_from_spec(fp_spec)
        fp_spec.loader.exec_module(fp)

        # Glibc Linux x86_64: compound manylinux+musllinux kept; musllinux-only & aarch64 rejected.
        glibc_x64_tags = frozenset(
            {
                ("py3", "none", "manylinux_2_17_x86_64"),
                ("py3", "none", "linux_x86_64"),
                ("py3", "none", "any"),
            }
        )
        assert fp._wheel_is_compatible(
            "py3",
            "none",
            "manylinux_2_17_x86_64.musllinux_1_1_x86_64",
            supported_tags=glibc_x64_tags,
        )
        assert not fp._wheel_is_compatible(
            "py3",
            "none",
            "manylinux_2_17_aarch64.musllinux_1_1_aarch64",
            supported_tags=glibc_x64_tags,
        )
        assert not fp._wheel_is_compatible(
            "py3", "none", "musllinux_1_1_x86_64", supported_tags=glibc_x64_tags
        )

        # Fallback matcher (when `packaging` is absent) also rejects musl-on-glibc and newer macOS.
        assert fp._fallback_platform_matches(
            "manylinux_2_17_x86_64.musllinux_1_1_x86_64",
            system="Linux",
            machine="x86_64",
            linux_libc=("glibc", (2, 35)),
        )
        assert not fp._fallback_platform_matches(
            "musllinux_1_1_x86_64",
            system="Linux",
            machine="x86_64",
            linux_libc=("glibc", (2, 35)),
        )
        assert fp._fallback_platform_matches(
            "macosx_12_0_arm64",
            system="Darwin",
            machine="arm64",
            darwin_version=(15, 0),
        )
        assert not fp._fallback_platform_matches(
            "macosx_26_0_arm64",
            system="Darwin",
            machine="arm64",
            darwin_version=(15, 0),
        )
        assert not fp._fallback_platform_matches(
            "macosx_10_13_x86_64",
            system="Darwin",
            machine="arm64",
            darwin_version=(15, 0),
        )

        # End-to-end directory filter: an incompatible newer macOS wheel or musllinux-only
        # wheel must be removed and MUST preserve the compatible `any` fallback wheel.
        mac_deps = tmp_path / "mac_deps"
        mac_deps.mkdir()
        (mac_deps / "pkg_future-1.0.0-py3-none-macosx_26_0_arm64.whl").write_bytes(b"")
        (mac_deps / "pkg_future-1.0.0-py3-none-any.whl").write_bytes(b"")
        (mac_deps / "pkg_ok-1.0.0-py3-none-macosx_12_0_arm64.whl").write_bytes(b"")
        (mac_deps / "pkg_ok-1.0.0-py3-none-any.whl").write_bytes(b"")
        mac15_tags = frozenset(
            {
                ("py3", "none", "macosx_12_0_arm64"),
                ("py3", "none", "macosx_15_0_arm64"),
                ("py3", "none", "any"),
            }
        )
        fp.filter_deps_dir(mac_deps, supported_tags=mac15_tags)
        assert sorted(p.name for p in mac_deps.glob("*.whl")) == [
            "pkg_future-1.0.0-py3-none-any.whl",
            "pkg_ok-1.0.0-py3-none-macosx_12_0_arm64.whl",
        ]

        glibc_deps = tmp_path / "glibc_deps"
        glibc_deps.mkdir()
        (glibc_deps / "pkg_musl-1.0.0-py3-none-musllinux_1_1_x86_64.whl").write_bytes(b"")
        (glibc_deps / "pkg_musl-1.0.0-py3-none-any.whl").write_bytes(b"")
        fp.filter_deps_dir(glibc_deps, supported_tags=glibc_x64_tags)
        assert sorted(p.name for p in glibc_deps.glob("*.whl")) == [
            "pkg_musl-1.0.0-py3-none-any.whl",
        ]

        # No-packaging fallback must validate py/abi tags and universal2 host arch.
        assert fp._wheel_is_compatible(
            "py3",
            "none",
            "macosx_12_0_universal2",
            system="Darwin",
            machine="x86_64",
            darwin_version=(15, 0),
            py_version=(3, 13),
            impl_name="cpython",
            gil_disabled=False,
        )
        assert not fp._wheel_is_compatible(
            "py3",
            "none",
            "macosx_12_0_universal2",
            system="Darwin",
            machine="ppc64",
            darwin_version=(15, 0),
            py_version=(3, 13),
            impl_name="cpython",
            gil_disabled=False,
        )
        assert not fp._wheel_is_compatible(
            "cp311",
            "cp311",
            "macosx_12_0_arm64",
            system="Darwin",
            machine="arm64",
            darwin_version=(15, 0),
            py_version=(3, 13),
            impl_name="cpython",
            gil_disabled=False,
        )
        assert fp._wheel_is_compatible(
            "cp39",
            "abi3",
            "macosx_12_0_arm64",
            system="Darwin",
            machine="arm64",
            darwin_version=(15, 0),
            py_version=(3, 13),
            impl_name="cpython",
            gil_disabled=False,
        )
        assert fp._wheel_is_compatible(
            "cp313",
            "cp313",
            "macosx_12_0_arm64",
            system="Darwin",
            machine="arm64",
            darwin_version=(15, 0),
            py_version=(3, 13),
            impl_name="cpython",
            gil_disabled=False,
        )
