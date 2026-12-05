"""Tests for quicksand.cli.install (pip-backed installer)."""

from __future__ import annotations

import sys
from unittest.mock import patch

import pytest
from packaging.requirements import Requirement
from quicksand.cli.install import (
    _collect,
    _expand_requirement,
    _install_packages,
    _run_pip_install,
    install,
)


class TestExpandRequirement:
    def test_bare_alias(self):
        out = _expand_requirement("ubuntu")
        assert [str(r) for r in out] == ["quicksand-ubuntu"]

    def test_net_alias(self):
        assert [str(r) for r in _expand_requirement("net")] == ["quicksand-net"]
        assert [str(r) for r in _expand_requirement("net==0.1.0")] == ["quicksand-net==0.1.0"]

    def test_alias_with_specifier(self):
        out = _expand_requirement("qemu==0.5.9")
        assert [str(r) for r in out] == ["quicksand-qemu==0.5.9"]

    def test_range_specifier(self):
        out = _expand_requirement("ubuntu>=0.4,<0.5")
        assert len(out) == 1
        assert out[0].name == "quicksand-ubuntu"
        assert "0.4" in str(out[0].specifier) and "0.5" in str(out[0].specifier)

    def test_literal_pypi_name_unchanged(self):
        out = _expand_requirement("quicksand-qemu==0.5.9")
        assert [str(r) for r in out] == ["quicksand-qemu==0.5.9"]

    def test_dev_alias_expands_to_multiple(self):
        out = _expand_requirement("dev")
        assert {r.name for r in out} == {
            "quicksand-image-tools",
            "quicksand-kernel",
        }

    def test_dev_alias_propagates_specifier(self):
        out = _expand_requirement("dev>=0.3")
        for r in out:
            assert ">=0.3" in str(r.specifier)

    @pytest.mark.parametrize(
        ("retired", "expected_ref"),
        [
            ("agent", "ghcr.io/microsoft/quicksand/agent"),
            ("Agent", "ghcr.io/microsoft/quicksand/agent"),
            ("cua==0.4.0", "ghcr.io/microsoft/quicksand/cua"),
            ("CuA", "ghcr.io/microsoft/quicksand/cua"),
            ("alpine-desktop", "ghcr.io/microsoft/quicksand/alpine-desktop"),
            ("ALPINE_DESKTOP", "ghcr.io/microsoft/quicksand/alpine-desktop"),
            ("ubuntu-desktop", "ghcr.io/microsoft/quicksand/ubuntu-desktop"),
            ("Ubuntu.Desktop", "ghcr.io/microsoft/quicksand/ubuntu-desktop"),
        ],
    )
    def test_retired_oci_aliases_raise_actionable_error(self, retired, expected_ref):
        with pytest.raises(ValueError, match=expected_ref):
            _expand_requirement(retired)

    def test_explicit_legacy_package_name_still_passes_through(self):
        out = _expand_requirement("quicksand-agent==0.4.0")
        assert [str(r) for r in out] == ["quicksand-agent==0.4.0"]

    def test_active_aliases_canonicalize_case(self):
        assert [str(r) for r in _expand_requirement("QEMU==0.5.9")] == ["quicksand-qemu==0.5.9"]


class TestUninstallLegacyAliases:
    @pytest.mark.parametrize(
        ("alias", "expected_pkg"),
        [
            ("agent", "quicksand-agent"),
            ("Agent", "quicksand-agent"),
            ("cua", "quicksand-cua"),
            ("CuA", "quicksand-cua"),
            ("alpine-desktop", "quicksand-alpine-desktop"),
            ("ALPINE_DESKTOP", "quicksand-alpine-desktop"),
            ("ubuntu-desktop", "quicksand-ubuntu-desktop"),
            ("Ubuntu.Desktop", "quicksand-ubuntu-desktop"),
        ],
    )
    def test_uninstall_resolves_legacy_aliases(self, alias, expected_pkg):
        from quicksand.cli.uninstall import _resolve

        assert _resolve([alias]) == [expected_pkg]


class TestCollect:
    def test_dedupes_after_alias_expansion(self):
        # ``qemu`` and ``quicksand-qemu`` resolve to the same requirement.
        out = _collect(["qemu", "quicksand-qemu"])
        assert [str(r) for r in out] == ["quicksand-qemu"]

    def test_preserves_order(self):
        out = _collect(["ubuntu", "qemu"])
        assert [r.name for r in out] == ["quicksand-ubuntu", "quicksand-qemu"]


class _DummyCompleted:
    def __init__(self, returncode: int = 0) -> None:
        self.returncode = returncode


class TestRunPipInstall:
    def test_builds_pip_argv(self):
        captured: dict = {}

        def fake_run(argv, *_args, **_kwargs):
            captured["argv"] = argv
            return _DummyCompleted(0)

        reqs = [Requirement("quicksand-qemu"), Requirement("quicksand-ubuntu")]
        with patch("quicksand.cli.install.subprocess.run", side_effect=fake_run):
            rc = _run_pip_install(reqs)

        assert rc == 0
        argv = captured["argv"]
        assert argv[:4] == [sys.executable, "-m", "pip", "install"]
        assert "--upgrade" in argv
        idx = argv.index("--index-url")
        assert argv[idx + 1] == "https://microsoft.github.io/quicksand/simple/"
        eidx = argv.index("--extra-index-url")
        assert argv[eidx + 1] == "https://pypi.org/simple/"
        assert argv[-2:] == ["quicksand-qemu", "quicksand-ubuntu"]

    def test_forwards_specifiers(self):
        captured: dict = {}

        def fake_run(argv, *_args, **_kwargs):
            captured["argv"] = argv
            return _DummyCompleted(0)

        reqs = [Requirement("quicksand-qemu==0.5.9"), Requirement("quicksand-ubuntu>=0.4")]
        with patch("quicksand.cli.install.subprocess.run", side_effect=fake_run):
            _run_pip_install(reqs)

        assert "quicksand-qemu==0.5.9" in captured["argv"]
        assert "quicksand-ubuntu>=0.4" in captured["argv"]


class TestInstall:
    def test_pip_failure_raises(self):
        with (
            patch(
                "quicksand.cli.install.subprocess.run",
                return_value=_DummyCompleted(1),
            ),
            pytest.raises(RuntimeError, match="pip install failed"),
        ):
            install("qemu")

    def test_no_requirements_raises(self):
        with pytest.raises(ValueError):
            install()

    def test_install_packages_returns_pip_exit_code(self):
        with patch(
            "quicksand.cli.install.subprocess.run",
            return_value=_DummyCompleted(2),
        ):
            assert _install_packages([Requirement("quicksand-ubuntu")]) == 2

    def test_install_packages_succeeds(self):
        with patch(
            "quicksand.cli.install.subprocess.run",
            return_value=_DummyCompleted(0),
        ):
            assert _install_packages([Requirement("quicksand-ubuntu")]) == 0


class TestListExtras:
    def test_list_all_includes_net_alias(self, capsys):
        import argparse

        from quicksand.cli import list_extras

        with (
            patch.object(list_extras, "_print_local_images"),
            patch.object(
                list_extras,
                "_pkg_version",
                side_effect=lambda pkg: "0.1.0" if pkg == "quicksand-net" else None,
            ),
        ):
            rc = list_extras.cmd(argparse.Namespace(all=True))

        assert rc == 0
        out = capsys.readouterr().out
        assert "net" in out
        assert "quicksand-net 0.1.0" in out
