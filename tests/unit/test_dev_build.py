"""Unit tests for quicksand_image_tools build and release hooks."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from quicksand_image_tools.build import _context_hash, build_image


class TestBuildImage:
    """Tests for pristine build_image function."""

    def test_dockerfile_path_input_uses_cache(self, tmp_dir, cache_dir):
        """Test reusing cached qcow2 when context hash matches."""
        src_dir = tmp_dir / "src"
        src_dir.mkdir()
        dockerfile_path = src_dir / "Dockerfile"
        dockerfile_path.write_text("FROM alpine:3.23\n")

        content_hash = _context_hash(src_dir, dockerfile=dockerfile_path)
        cached_image = cache_dir / f"custom-{content_hash}.qcow2"
        cached_image.touch()
        cached_image.with_name(cached_image.name + ".buildhash").write_text(content_hash)

        with (
            patch("shutil.which", return_value="/usr/bin/docker"),
            patch(
                "quicksand_image_tools.build._run_docker_build",
                side_effect=AssertionError("cache hit should not invoke docker build"),
            ),
        ):
            result = build_image(dockerfile_path, cache_dir=cache_dir)
            assert result == cached_image


@pytest.mark.parametrize("use_environment", [False, True])
def test_forced_build_refreshes_parent_images_and_docker_layers(
    tmp_path, monkeypatch, use_environment
):
    monkeypatch.delenv("QUICKSAND_REBUILD_IMAGES", raising=False)
    if use_environment:
        monkeypatch.setenv("QUICKSAND_REBUILD_IMAGES", "1")
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM alpine:3.23\n")
    output = tmp_path / "image.qcow2"
    manifest = tmp_path / "manifest.json"
    output.write_bytes(b"cached")
    output.with_name("image.qcow2.buildhash").write_text(
        _context_hash(tmp_path, dockerfile=dockerfile)
    )

    with (
        patch("quicksand_image_tools.build.shutil.which", return_value="/usr/bin/docker"),
        patch("quicksand_image_tools.build.subprocess.Popen") as popen,
        patch("quicksand_image_tools.build._create_and_export_container"),
        patch("quicksand_image_tools.build._remove_docker_image"),
        patch("quicksand_image_tools.build._inspect_oci_config", return_value=None),
        patch(
            "quicksand_image_tools.build.rootfs_tar_to_qcow2",
            side_effect=lambda tar, path, **kwargs: path.write_bytes(b"rebuilt"),
        ),
    ):
        popen.return_value.stdout = ["building\n"]
        popen.return_value.wait.return_value = 0
        build_image(
            dockerfile,
            output_path=output,
            manifest_path=manifest,
            force=not use_environment,
        )

    assert output.read_bytes() == b"rebuilt"
    assert manifest.exists()
    command = popen.call_args.args[0]
    assert "--pull" in command
    assert "--no-cache" in command


def test_build_image_writes_extra_context_files_and_oci_manifest(tmp_path):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM alpine:3.23\n")
    output = tmp_path / "image.qcow2"
    manifest = tmp_path / "manifest.json"
    seen_extra: dict[str, bytes] = {}

    def fake_popen(cmd, **kwargs):
        ctx = Path(cmd[-1])
        policy = ctx / "quicksand-ca-distrust.json"
        if policy.exists():
            seen_extra["policy"] = policy.read_bytes()
        proc = MagicMock()
        proc.stdout = ["ok\n"]
        proc.wait.return_value = 0
        return proc

    cfg = {"env": {"DISPLAY": ":0"}, "workdir": "/app"}
    with (
        patch("quicksand_image_tools.build.shutil.which", return_value="/usr/bin/docker"),
        patch("quicksand_image_tools.build.subprocess.Popen", side_effect=fake_popen),
        patch("quicksand_image_tools.build._create_and_export_container"),
        patch("quicksand_image_tools.build._remove_docker_image"),
        patch("quicksand_image_tools.build._inspect_oci_config", return_value=cfg),
        patch(
            "quicksand_image_tools.build.rootfs_tar_to_qcow2",
            side_effect=lambda tar, path, **kwargs: path.write_bytes(b"qcow2"),
        ),
    ):
        build_image(
            dockerfile,
            output_path=output,
            manifest_path=manifest,
            extra_context_files={"quicksand-ca-distrust.json": b'{"ok": true}'},
        )

    assert seen_extra == {"policy": b'{"ok": true}'}
    data = json.loads(manifest.read_text())
    assert data["config"]["env"] == {"DISPLAY": ":0"}
    assert data["config"]["workdir"] == "/app"


def test_resolve_packaged_image_uses_quicksand_kernel_and_manifest_config(tmp_path, monkeypatch):
    import sys
    import types

    from quicksand_core import resolve_packaged_image

    images_dir = tmp_path / "images"
    images_dir.mkdir()
    qcow2 = images_dir / "demo-arm64.qcow2"
    qcow2.write_bytes(b"qcow2")
    (images_dir / "manifest.json").write_text(
        json.dumps({"config": {"env": {"FOO": "bar"}, "workdir": "/work"}})
    )

    kernel_path = tmp_path / "vmlinuz"
    initrd_path = tmp_path / "initrd"
    kernel_path.touch()
    initrd_path.touch()

    fake_kernel = types.SimpleNamespace(
        kernel=kernel_path,
        initrd=initrd_path,
        version="6.18.55-0-virt",
    )
    monkeypatch.setitem(
        sys.modules,
        "quicksand_kernel",
        types.SimpleNamespace(get_kernel=lambda arch=None: fake_kernel),
    )

    resolved = resolve_packaged_image("demo", "quicksand-demo", images_dir, arch="arm64")
    assert resolved.name == "demo"
    assert resolved.chain == [qcow2]
    assert resolved.kernel == kernel_path
    assert resolved.initrd == initrd_path
    assert resolved.pristine is True
    assert resolved.config is not None
    assert resolved.config.env == {"FOO": "bar"}
    assert resolved.config.workdir == "/work"


def test_scaffold_creates_pristine_image_package(tmp_path):
    from quicksand_image_tools import scaffold

    pkg_dir = scaffold("quicksand-demo", base_image="alpine:3.23", output_dir=tmp_path / "demo")
    assert (pkg_dir / "pyproject.toml").exists()
    assert not (pkg_dir / "hatch_build.py").exists()
    assert (pkg_dir / "quicksand_demo" / "__init__.py").exists()
    assert "FROM alpine:3.23" in (pkg_dir / "quicksand_demo" / "docker" / "Dockerfile").read_text()
    pyproject_text = (pkg_dir / "pyproject.toml").read_text()
    assert "quicksand-kernel" in pyproject_text
    assert "[tool.hatch.build.hooks.quicksand-image]" in pyproject_text
    assert "resolve_packaged_image" in (pkg_dir / "quicksand_demo" / "__init__.py").read_text()


@pytest.mark.parametrize(
    ("runner", "retag_expected", "pure_expected"),
    [
        (["ubuntu-24.04"], True, True),
        (["ubuntu-24.04-arm"], True, False),
        (["self-hosted", "macos", "arm64"], False, False),
        (["macos-15"], False, False),
        (["windows-2025"], False, False),
        (["windows-11-arm"], False, False),
    ],
)
def test_release_wheel_hooks_follow_the_build_runner(
    monkeypatch, runner, retag_expected, pure_expected
):
    import uvr_hooks

    monkeypatch.setenv("UVR_RUNNER", json.dumps(runner))
    with (
        patch.object(uvr_hooks, "_retag_wheels") as retag,
        patch.object(uvr_hooks, "_build_pure_wheels") as pure,
    ):
        uvr_hooks.Hooks().post_build()

    if retag_expected:
        retag.assert_called_once_with(Path("dist"))
    else:
        retag.assert_not_called()
    if pure_expected:
        pure.assert_called_once_with(Path("dist"))
    else:
        pure.assert_not_called()


@pytest.mark.parametrize(
    ("released", "skip_test", "skip_licenses"),
    [
        (["quicksand-kernel"], False, False),
        (["quicksand-qemu"], False, False),
        (["quicksand-net"], False, False),
        (["quicksand-core"], False, True),
        (["quicksand-build-tools"], True, True),
    ],
)
def test_post_plan_skips_test_and_license_jobs_by_released_packages(
    released, skip_test, skip_licenses
):
    from types import SimpleNamespace

    import uvr_hooks

    fake_plan = MagicMock()
    fake_plan.releases = [SimpleNamespace(name=n) for n in released]
    fake_plan.skip = []
    fake_plan.jobs = []
    fake_plan.model_copy.side_effect = lambda *, update: fake_plan

    plan = uvr_hooks.Hooks().post_plan(Path("."), "release", fake_plan)
    assert ("test" in plan.skip) is skip_test
    assert ("verify-licenses" in plan.skip) is skip_licenses


@pytest.mark.parametrize(
    ("pkg_name", "config", "expected_min_fs", "expected_forward", "expected_ca_file"),
    [
        ("quicksand-alpine", {}, None, False, None),
        ("quicksand-ubuntu", {}, None, False, None),
        (
            "quicksand-alpine-desktop",
            {"min-fs-size-mb": 5120, "browser-ca-distrust": "chromium"},
            5120,
            False,
            "quicksand-ca-distrust.json",
        ),
        (
            "quicksand-ubuntu-desktop",
            {"min-fs-size-mb": 5120, "browser-ca-distrust": "firefox"},
            5120,
            False,
            "quicksand-ca-distrust.cfg",
        ),
        (
            "quicksand-cua",
            {
                "min-fs-size-mb": 10240,
                "forward-python-indexes": True,
                "browser-ca-distrust": "chromium",
            },
            10240,
            True,
            "quicksand-ca-distrust.json",
        ),
    ],
)
def test_quicksand_image_hatch_hook_stages_arch_layout_and_options(
    tmp_path, pkg_name, config, expected_min_fs, expected_forward, expected_ca_file
):
    from quicksand_image_tools.hatch_plugin import QuicksandImageBuildHook

    pkg_under = pkg_name.replace("-", "_")
    package_dir = tmp_path / pkg_under
    (package_dir / "docker").mkdir(parents=True)
    (package_dir / "docker" / "Dockerfile").write_text("FROM scratch\n")

    build_config = MagicMock()
    build_config.target_config = {}
    build_config.default_exclude.return_value = []
    metadata = MagicMock()
    metadata.name = pkg_name

    hook = QuicksandImageBuildHook(
        root=str(tmp_path),
        config=config,
        build_config=build_config,
        metadata=metadata,
        directory=str(tmp_path),
        target_name="wheel",
        app=MagicMock(),
    )

    build_data: dict[str, object] = {}
    snap_dir = tmp_path / "snap"
    snap_dir.mkdir()
    with (
        patch("quicksand_image_tools.build_utils.set_platform_wheel_tag", return_value=True),
        patch("quicksand_image_tools.build_utils.get_image_arch", return_value="arm64"),
        patch(
            "quicksand_image_tools.build_utils.stage_wheel_image", return_value=snap_dir
        ) as stage,
    ):
        hook.initialize("standard", build_data)

    stage.assert_called_once()
    kwargs = stage.call_args.kwargs
    assert kwargs["dockerfile"] == package_dir / "docker" / "Dockerfile"
    assert kwargs["image_path"] == package_dir / "images" / "arm64" / "image.qcow2"
    assert kwargs["manifest_path"] == package_dir / "images" / "arm64" / "manifest.json"
    assert kwargs["platform"] == "linux/arm64"
    assert kwargs["arch"] == "arm64"
    assert kwargs["pkg_under"] == pkg_under
    assert kwargs["min_fs_size_mb"] == expected_min_fs
    assert kwargs["forward_python_indexes"] is expected_forward
    if expected_ca_file is None:
        assert kwargs["extra_context_files"] is None
    else:
        assert expected_ca_file in kwargs["extra_context_files"]
    assert f"{pkg_under}/docker" in build_config.target_config["exclude"]
    assert f"{pkg_under}/images" in build_config.target_config["exclude"]

    hook.finalize("standard", build_data, "dummy.whl")
    assert not snap_dir.exists()

    pure_build_config = MagicMock()
    pure_build_config.target_config = {}
    pure_build_config.default_exclude.return_value = []
    pure_hook = QuicksandImageBuildHook(
        root=str(tmp_path),
        config=config,
        build_config=pure_build_config,
        metadata=metadata,
        directory=str(tmp_path),
        target_name="wheel",
        app=MagicMock(),
    )
    pure_build_data: dict[str, object] = {}
    with (
        patch("quicksand_image_tools.build_utils.set_platform_wheel_tag", return_value=False),
        patch("quicksand_image_tools.build_utils.stage_wheel_image") as pure_stage,
    ):
        pure_hook.initialize("standard", pure_build_data)

    pure_stage.assert_not_called()
    assert "force_include" not in pure_build_data
    assert f"{pkg_under}/docker" in pure_build_config.target_config["exclude"]
    assert f"{pkg_under}/images" in pure_build_config.target_config["exclude"]


def test_quicksand_image_hatch_hook_rejects_invalid_config(tmp_path):
    from quicksand_image_tools.hatch_plugin import QuicksandImageBuildHook

    def _make(cfg: dict) -> QuicksandImageBuildHook:
        build_config = MagicMock()
        build_config.target_config = {}
        build_config.default_exclude.return_value = []
        metadata = MagicMock()
        metadata.name = "quicksand-demo"
        return QuicksandImageBuildHook(
            root=str(tmp_path),
            config=cfg,
            build_config=build_config,
            metadata=metadata,
            directory=str(tmp_path),
            target_name="wheel",
            app=MagicMock(),
        )

    with (
        patch("quicksand_image_tools.build_utils.set_platform_wheel_tag", return_value=True),
        patch("quicksand_image_tools.build_utils.get_image_arch", return_value="amd64"),
    ):
        with pytest.raises(ValueError, match="browser-ca-distrust"):
            _make({"browser-ca-distrust": "safari"}).initialize("standard", {})
        with pytest.raises(ValueError, match="min-fs-size-mb"):
            _make({"min-fs-size-mb": 0}).initialize("standard", {})
        with pytest.raises(ValueError, match="forward-python-indexes"):
            _make({"forward-python-indexes": "yes"}).initialize("standard", {})


def test_quicksand_image_hatch_hook_warns_on_large_wheel(tmp_path):
    from quicksand_image_tools.hatch_plugin import (
        _PYPI_WHEEL_SIZE_LIMIT_BYTES,
        QuicksandImageBuildHook,
    )

    def _make(target_name: str = "wheel") -> tuple[QuicksandImageBuildHook, MagicMock]:
        app = MagicMock()
        build_config = MagicMock()
        build_config.target_config = {}
        build_config.default_exclude.return_value = []
        metadata = MagicMock()
        metadata.name = "quicksand-demo"
        hook = QuicksandImageBuildHook(
            root=str(tmp_path),
            config={},
            build_config=build_config,
            metadata=metadata,
            directory=str(tmp_path),
            target_name=target_name,
            app=app,
        )
        return hook, app

    # Just under 100 MiB -> no warning
    small_whl = tmp_path / "small.whl"
    small_whl.touch()
    os.truncate(small_whl, _PYPI_WHEEL_SIZE_LIMIT_BYTES - 1)
    hook, app = _make("wheel")
    hook.finalize("standard", {}, str(small_whl))
    app.display_warning.assert_not_called()

    # Exactly 100 MiB -> warns about PyPI and container registry
    large_whl = tmp_path / "large.whl"
    large_whl.touch()
    os.truncate(large_whl, _PYPI_WHEEL_SIZE_LIMIT_BYTES)
    hook, app = _make("wheel")
    hook.finalize("standard", {}, str(large_whl))
    app.display_warning.assert_called_once()
    msg = app.display_warning.call_args.args[0]
    assert "PyPI" in msg
    assert "container registry" in msg

    # Editable wheel and sdist -> no warning
    hook, app = _make("wheel")
    hook.finalize("editable", {}, str(large_whl))
    app.display_warning.assert_not_called()

    hook, app = _make("sdist")
    hook.finalize("standard", {}, str(large_whl))
    app.display_warning.assert_not_called()


def test_discover_contrib_packages_finds_all_six_image_packages():
    import uvr_hooks

    found = uvr_hooks._discover_contrib_packages()
    expected = {
        "quicksand_alpine",
        "quicksand_ubuntu",
        "quicksand_alpine_desktop",
        "quicksand_ubuntu_desktop",
        "quicksand_agent",
        "quicksand_cua",
    }
    assert expected.issubset(found.keys())


def test_context_hash_tracks_dockerfile_and_file_mode(tmp_path):
    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df_a = ctx / "Dockerfile.a"
    df_b = ctx / "Dockerfile.b"
    df_a.write_text("FROM alpine:3.23\n")
    df_b.write_text("FROM alpine:3.23\n")
    boot = ctx / "boot"
    boot.write_text("#!/bin/sh\n")
    boot.chmod(0o644)

    h_a = _context_hash(ctx, dockerfile=df_a)
    h_b = _context_hash(ctx, dockerfile=df_b)
    assert h_a != h_b

    # Empty directory addition changes hash
    (ctx / "empty_dir").mkdir()
    h_dir = _context_hash(ctx, dockerfile=df_a)
    assert h_dir != h_a

    # .dockerignore excludes matching directories and files from the hash
    (ctx / ".dockerignore").write_text("ignored_dir/\n*.tmp\n")
    h_with_ignore = _context_hash(ctx, dockerfile=df_a)
    (ctx / "ignored_dir").mkdir()
    (ctx / "ignored_dir" / "big.bin").write_bytes(b"should not be hashed")
    (ctx / "scratch.tmp").write_bytes(b"ignored")
    assert _context_hash(ctx, dockerfile=df_a) == h_with_ignore

    # Dockerfile-specific <dockerfile>.dockerignore overrides .dockerignore
    (ctx / "Dockerfile.a.dockerignore").write_text("")
    h_specific = _context_hash(ctx, dockerfile=df_a)
    assert h_specific != h_with_ignore
    (ctx / "ignored_dir" / "big.bin").write_bytes(b"now included by specific ignore")
    assert _context_hash(ctx, dockerfile=df_a) != h_specific
    (ctx / "Dockerfile.a.dockerignore").unlink()

    # min_fs_size_mb changes cache hash
    assert _context_hash(ctx, dockerfile=df_a, min_fs_size_mb=5120) != h_with_ignore

    if os.name != "nt":
        boot.chmod(0o755)
        h_mode = _context_hash(ctx, dockerfile=df_a)
        assert h_mode != h_with_ignore

        # Switching a symlink between two equal-content files changes hash
        (ctx / "one.txt").write_text("same")
        (ctx / "two.txt").write_text("same")
        link = ctx / "current"
        link.symlink_to("one.txt")
        h_link1 = _context_hash(ctx, dockerfile=df_a)
        link.unlink()
        link.symlink_to("two.txt")
        assert _context_hash(ctx, dockerfile=df_a) != h_link1


def test_build_image_staging_preserves_symlinks_and_rejects_escape(tmp_path):
    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM alpine:3.23\n")
    if os.name != "nt":
        (ctx / "dangling").symlink_to("/nonexistent/target")
        (ctx / "dirlink").symlink_to(tmp_path)
    out = tmp_path / "out.qcow2"

    seen_symlink: list[bool] = []

    def fake_popen(cmd, **kwargs):
        staged = Path(cmd[-1])
        if os.name != "nt":
            seen_symlink.append((staged / "dangling").is_symlink())
        proc = MagicMock()
        proc.stdout = ["ok\n"]
        proc.wait.return_value = 0
        return proc

    with (
        patch("quicksand_image_tools.build.shutil.which", return_value="/usr/bin/docker"),
        patch("quicksand_image_tools.build.subprocess.Popen", side_effect=fake_popen),
        patch("quicksand_image_tools.build._create_and_export_container"),
        patch("quicksand_image_tools.build._remove_docker_image"),
        patch(
            "quicksand_image_tools.build.rootfs_tar_to_qcow2",
            side_effect=lambda tar, path, **kwargs: path.write_bytes(b"qcow2"),
        ),
    ):
        build_image(df, output_path=out, extra_context_files={"safe.txt": b"ok"})
        if os.name != "nt":
            assert seen_symlink == [True]

        with pytest.raises(ValueError, match="Invalid extra context path"):
            build_image(df, output_path=out, force=True, extra_context_files={"../escape": b"x"})

        if os.name != "nt":
            with pytest.raises(ValueError, match="symlink"):
                build_image(
                    df, output_path=out, force=True, extra_context_files={"dirlink/escape": b"x"}
                )


def test_inspect_oci_config_raises_on_docker_failure():
    from quicksand_image_tools.build import _inspect_oci_config

    failed = MagicMock(returncode=1, stdout="", stderr="no such image")
    with (
        patch("quicksand_image_tools.build.subprocess.run", return_value=failed),
        pytest.raises(RuntimeError, match="Failed to inspect OCI config"),
    ):
        _inspect_oci_config("quicksand-missing:latest")


def test_build_image_forwards_python_indexes_as_buildkit_secret(tmp_path, monkeypatch):
    monkeypatch.setenv("PIP_INDEX_URL", "https://mirror.example/simple")
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM alpine:3.23\n")
    output = tmp_path / "image.qcow2"
    manifest = tmp_path / "manifest.json"
    captured_cmd: list[str] = []
    captured_env: dict[str, str] = {}
    captured_secret = b""

    def fake_popen(cmd, **kwargs):
        nonlocal captured_secret
        captured_cmd.extend(cmd)
        captured_env.update(kwargs.get("env") or {})
        for i, arg in enumerate(cmd):
            if arg == "--secret" and i + 1 < len(cmd):
                spec = cmd[i + 1]
                secret_src = Path(spec.split("src=", 1)[1])
                captured_secret = secret_src.read_bytes()
        proc = MagicMock()
        proc.stdout = ["ok\n"]
        proc.wait.return_value = 0
        return proc

    with (
        patch("quicksand_image_tools.build.shutil.which", return_value="/usr/bin/docker"),
        patch("quicksand_image_tools.build.subprocess.Popen", side_effect=fake_popen),
        patch("quicksand_image_tools.build._create_and_export_container"),
        patch("quicksand_image_tools.build._remove_docker_image"),
        patch("quicksand_image_tools.build._inspect_oci_config", return_value=None),
        patch(
            "quicksand_image_tools.build.rootfs_tar_to_qcow2",
            side_effect=lambda tar, path, **kwargs: path.write_bytes(b"qcow2"),
        ),
    ):
        build_image(
            dockerfile,
            output_path=output,
            manifest_path=manifest,
            forward_python_indexes=True,
        )

    assert "--secret" in captured_cmd
    assert captured_env["DOCKER_BUILDKIT"] == "1"
    assert b"\r" not in captured_secret
    assert b"export PIP_INDEX_URL=https://mirror.example/simple\n" in captured_secret

    # forward_python_indexes=True still forces DOCKER_BUILDKIT=1 when no index env vars are set
    for var in (
        "PIP_INDEX_URL",
        "PIP_EXTRA_INDEX_URL",
        "UV_DEFAULT_INDEX",
        "UV_INDEX_URL",
        "UV_EXTRA_INDEX_URL",
    ):
        monkeypatch.delenv(var, raising=False)
    captured_cmd.clear()
    captured_env.clear()
    with (
        patch("quicksand_image_tools.build.shutil.which", return_value="/usr/bin/docker"),
        patch("quicksand_image_tools.build.subprocess.Popen", side_effect=fake_popen),
        patch("quicksand_image_tools.build._create_and_export_container"),
        patch("quicksand_image_tools.build._remove_docker_image"),
        patch("quicksand_image_tools.build._inspect_oci_config", return_value=None),
        patch(
            "quicksand_image_tools.build.rootfs_tar_to_qcow2",
            side_effect=lambda tar, path, **kwargs: path.write_bytes(b"qcow2"),
        ),
    ):
        build_image(
            dockerfile,
            output_path=output,
            manifest_path=manifest,
            force=True,
            forward_python_indexes=True,
        )
    assert "--secret" not in captured_cmd
    assert captured_env["DOCKER_BUILDKIT"] == "1"


def test_ext4_sizing_honors_min_fs_size_mb():
    from quicksand_image_tools.build import _ext4_sizing

    default_mb, _ = _ext4_sizing(100 * 1024 * 1024, entry_count=1000)
    assert default_mb == 1024
    sized_mb, _ = _ext4_sizing(100 * 1024 * 1024, entry_count=1000, min_fs_size_mb=10 * 1024)
    assert sized_mb == 10 * 1024


def test_resolve_packaged_image_honors_explicit_filename(tmp_path, monkeypatch):
    import sys
    import types

    from quicksand_core import resolve_packaged_image

    images_dir = tmp_path / "images"
    images_dir.mkdir()
    old_qcow2 = images_dir / "ubuntu-22.04-arm64.qcow2"
    new_qcow2 = images_dir / "ubuntu-24.04-arm64.qcow2"
    old_qcow2.write_bytes(b"old")
    new_qcow2.write_bytes(b"new")

    kernel_path = tmp_path / "vmlinuz"
    initrd_path = tmp_path / "initrd"
    kernel_path.touch()
    initrd_path.touch()
    monkeypatch.setitem(
        sys.modules,
        "quicksand_kernel",
        types.SimpleNamespace(
            get_kernel=lambda arch=None: types.SimpleNamespace(
                kernel=kernel_path, initrd=initrd_path, version="6.18.55-0-virt"
            )
        ),
    )

    resolved = resolve_packaged_image(
        "ubuntu",
        "quicksand-ubuntu",
        images_dir,
        arch="arm64",
        filename="ubuntu-24.04-{arch}.qcow2",
    )
    assert resolved.chain == [new_qcow2]


def test_resolve_packaged_image_loads_wheel_and_editable_manifests(tmp_path, monkeypatch):
    import sys
    import types

    from quicksand_core import resolve_packaged_image

    images_dir = tmp_path / "images"
    images_dir.mkdir()
    (images_dir / "cua-amd64.qcow2").write_bytes(b"amd64")
    (images_dir / "cua-arm64.qcow2").write_bytes(b"arm64")

    kernel_path = tmp_path / "vmlinuz"
    initrd_path = tmp_path / "initrd"
    kernel_path.touch()
    initrd_path.touch()
    monkeypatch.setitem(
        sys.modules,
        "quicksand_kernel",
        types.SimpleNamespace(
            get_kernel=lambda arch=None: types.SimpleNamespace(
                kernel=kernel_path, initrd=initrd_path, version="6.18.55-0-virt"
            )
        ),
    )

    # Wheel layout: manifest.json
    (images_dir / "manifest.json").write_text(
        json.dumps({"env": {"PLAYWRIGHT_NODEJS_PATH": "/usr/bin/node"}, "workdir": "/app"})
    )
    wheel_resolved = resolve_packaged_image("cua", "quicksand-cua", images_dir, arch="amd64")
    assert wheel_resolved.chain == [images_dir / "cua-amd64.qcow2"]
    assert wheel_resolved.config is not None
    assert wheel_resolved.config.env == {"PLAYWRIGHT_NODEJS_PATH": "/usr/bin/node"}
    assert wheel_resolved.config.workdir == "/app"

    # Editable layout: manifest-<arch>.json takes precedence for matching arch
    (images_dir / "manifest-arm64.json").write_text(
        json.dumps({"config": {"env": {"ARCH_ENV": "arm64"}, "workdir": "/arm"}})
    )
    editable_resolved = resolve_packaged_image("cua", "quicksand-cua", images_dir, arch="arm64")
    assert editable_resolved.chain == [images_dir / "cua-arm64.qcow2"]
    assert editable_resolved.config is not None
    assert editable_resolved.config.env == {"ARCH_ENV": "arm64"}
    assert editable_resolved.config.workdir == "/arm"


def test_resolve_packaged_image_errors_on_missing_image_or_kernel(tmp_path, monkeypatch):
    import sys
    import types

    from quicksand_core import resolve_packaged_image

    monkeypatch.setenv("QUICKSAND_AUTO_INSTALL", "0")
    images_dir = tmp_path / "images"
    images_dir.mkdir()

    # Missing qcow2
    with pytest.raises(FileNotFoundError, match="quicksand-demo"):
        resolve_packaged_image("demo", "quicksand-demo", images_dir, arch="arm64")

    # Missing quicksand-kernel
    (images_dir / "demo-arm64.qcow2").write_bytes(b"img")

    def _missing_kernel(arch=None):
        raise FileNotFoundError("no kernel")

    monkeypatch.setitem(
        sys.modules,
        "quicksand_kernel",
        types.SimpleNamespace(get_kernel=_missing_kernel),
    )
    with pytest.raises(RuntimeError, match="no kernel"):
        resolve_packaged_image("demo", "quicksand-demo", images_dir, arch="arm64")


def test_image_resolver_preserves_missing_kernel_error(monkeypatch):
    """ImageResolver.resolve() surfaces missing-kernel RuntimeError instead of 'Image not found'."""
    from quicksand_core.qemu import image_resolver as resolver_mod
    from quicksand_core.qemu.image_resolver import ImageResolver

    class _Provider:
        @staticmethod
        def resolve(arch=None):
            raise RuntimeError("Image 'demo' needs quicksand-kernel for arm64")

    class _EP:
        name = "demo"

        @staticmethod
        def load():
            return _Provider

    monkeypatch.setattr(resolver_mod, "entry_points", lambda group: [_EP()])
    with pytest.raises(RuntimeError, match="needs quicksand-kernel"):
        ImageResolver().resolve("demo")


def test_dockerignore_glob_does_not_cross_slashes():
    """Docker `.dockerignore` `*` must not match `/` across nested directories."""
    from quicksand_image_tools.build import _is_dockerignored

    rules = [
        (False, "assets/*.txt"),
        (True, "assets/keep.txt"),
        (False, "**/*.log"),
    ]
    assert _is_dockerignored("assets/top.txt", rules) is True
    assert _is_dockerignored("assets/keep.txt", rules) is False
    assert _is_dockerignored("assets/nested/data.txt", rules) is False
    assert _is_dockerignored("a/b/debug.log", rules) is True
    assert _is_dockerignored("debug.log", rules) is True


def test_context_hash_includes_qcow2_inputs_and_staging_honors_negations(tmp_path):
    """Non-output `.qcow2` inputs affect hash; staging skips ignored files even with `!`."""
    from quicksand_image_tools.build import _context_hash, _stage_build_context

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY appliance.qcow2 /opt/appliance.qcow2\n")
    (ctx / ".dockerignore").write_text("run/\n*.log\n!keep.log\n")
    appliance = ctx / "appliance.qcow2"
    appliance.write_bytes(b"v1")
    (ctx / "drop.log").write_text("ignored")
    (ctx / "keep.log").write_text("kept")
    (ctx / "run").mkdir()
    (ctx / "run" / "daemon.sock").write_text("should-not-stage")

    h1 = _context_hash(ctx, dockerfile=df)
    appliance.write_bytes(b"v2")
    h2 = _context_hash(ctx, dockerfile=df)
    assert h1 != h2

    staged = tmp_path / "staged"
    _stage_build_context(
        ctx,
        staged,
        dockerfile=df,
        extra_context_files={"extra.txt": b"hello"},
    )
    assert (staged / "appliance.qcow2").read_bytes() == b"v2"
    assert (staged / "keep.log").read_text() == "kept"
    assert (staged / "extra.txt").read_bytes() == b"hello"
    assert not (staged / "drop.log").exists()
    assert not (staged / "run" / "daemon.sock").exists()


def test_dockerignore_dot_slash_negation_and_dir_modes_in_staging(tmp_path):
    """`!./app.py` is normalized per Docker semantics and staged dirs preserve POSIX modes."""
    import os
    import stat

    from quicksand_image_tools.build import _context_hash, _stage_build_context

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY . /app\n")
    (ctx / ".dockerignore").write_text("*\n!./app.py\n!./secret/key\n")
    app = ctx / "app.py"
    app.write_text("v1\n")
    secret = ctx / "secret"
    secret.mkdir()
    (secret / "key").write_text("k\n")
    if os.name == "posix":
        secret.chmod(0o700)

    h1 = _context_hash(ctx, dockerfile=df)
    app.write_text("v2\n")
    h2 = _context_hash(ctx, dockerfile=df)
    assert h1 != h2

    staged = tmp_path / "staged"
    _stage_build_context(ctx, staged, dockerfile=df, extra_context_files={"extra": b"1"})
    assert (staged / "app.py").read_text() == "v2\n"
    assert (staged / "secret" / "key").read_text() == "k\n"
    if os.name == "posix":
        assert stat.S_IMODE((staged / "secret").stat().st_mode) == 0o700
        secret.chmod(0o755)
        assert _context_hash(ctx, dockerfile=df) != h2


def test_build_image_excludes_in_context_cache_dir(tmp_path, monkeypatch):
    """In-context cache_dir is excluded from both hashing and Docker context (no rebuild loop)."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY . /app\n")
    cache = ctx / "cache"

    docker_builds: list[Path] = []

    def _fake_docker_build(df_p, build_ctx, tag, **kw):
        assert not (build_ctx / "cache").exists()
        docker_builds.append(build_ctx)

    monkeypatch.setattr(build_mod.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(build_mod, "_run_docker_build", _fake_docker_build)
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, out, log=None, **kw: out.write_bytes(b"qcow2"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    out1 = build_mod.build_image(df, cache_dir=cache)
    out2 = build_mod.build_image(df, cache_dir=cache)
    assert out1 == out2
    assert len(docker_builds) == 1


def test_dockerignore_char_class_matches_go_semantics(tmp_path):
    """Go/Docker `[!a]*.txt` matches `!` or `a`, NOT `b.txt` (`^` negates, not `!`)."""
    from quicksand_image_tools.build import _context_hash, _is_dockerignored, _stage_build_context

    rules = [(False, "[!a]*.txt")]
    assert _is_dockerignored("a.txt", rules) is True
    assert _is_dockerignored("!x.txt", rules) is True
    assert _is_dockerignored("b.txt", rules) is False

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY b.txt /app/\n")
    (ctx / ".dockerignore").write_text("[!a]*.txt\n")
    (ctx / "a.txt").write_text("ignored")
    b = ctx / "b.txt"
    b.write_text("v1")

    h1 = _context_hash(ctx, dockerfile=df)
    b.write_text("v2")
    h2 = _context_hash(ctx, dockerfile=df)
    assert h1 != h2

    staged = tmp_path / "staged"
    _stage_build_context(ctx, staged, dockerfile=df, extra_context_files={"extra": b"1"})
    assert (staged / "b.txt").read_text() == "v2"
    assert not (staged / "a.txt").exists()


def test_build_image_restores_cached_manifest_on_cache_hit(tmp_path, monkeypatch):
    """A -> B -> A with fixed manifest_path restores A's OCI config on cache hit."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    cache = tmp_path / "cache"
    manifest = tmp_path / "out" / "manifest.json"
    builds: list[str] = []

    def _fake_docker_build(df_p, build_ctx, tag, **kw):
        builds.append(df_p.read_text().strip())

    def _fake_inspect(tag, platform=None):
        mode = "a" if "MODE=a" in df.read_text() else "b"
        return {"env": {"MODE": mode}}

    monkeypatch.setattr(build_mod.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(build_mod, "_run_docker_build", _fake_docker_build)
    monkeypatch.setattr(build_mod, "_inspect_oci_config", _fake_inspect)
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, out, log=None, **kw: out.write_bytes(b"qcow2"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    df.write_text("FROM scratch\nENV MODE=a\n")
    out_a1 = build_mod.build_image(df, cache_dir=cache, manifest_path=manifest)
    assert json.loads(manifest.read_text())["config"]["env"] == {"MODE": "a"}

    df.write_text("FROM scratch\nENV MODE=b\n")
    build_mod.build_image(df, cache_dir=cache, manifest_path=manifest)
    assert json.loads(manifest.read_text())["config"]["env"] == {"MODE": "b"}

    df.write_text("FROM scratch\nENV MODE=a\n")
    out_a2 = build_mod.build_image(df, cache_dir=cache, manifest_path=manifest)
    assert out_a2 == out_a1
    assert len(builds) == 2
    assert json.loads(manifest.read_text())["config"]["env"] == {"MODE": "a"}


def test_resolve_packaged_image_skips_auto_install_for_foreign_arch(tmp_path, monkeypatch):
    """Cross-arch request with native qcow2 present does not trigger auto-install."""
    from quicksand_core import resolve_packaged_image
    from quicksand_core.host.arch import Architecture

    images_dir = tmp_path / "images"
    images_dir.mkdir()
    (images_dir / "agent-arm64.qcow2").write_bytes(b"arm64")

    auto_called = False

    def _fail_if_called(*args, **kwargs):
        nonlocal auto_called
        auto_called = True
        return False

    monkeypatch.setattr(
        "quicksand_core.qemu.platform.get_platform_config",
        lambda: MagicMock(arch=MagicMock(arch_type=Architecture.ARM64)),
    )
    monkeypatch.setattr("quicksand_core._auto_install.auto_install_images", _fail_if_called)

    with pytest.raises(FileNotFoundError, match=r"for amd64 not found.*agent-arm64\.qcow2"):
        resolve_packaged_image("agent", "quicksand-agent", images_dir, arch="amd64")
    assert auto_called is False


def test_dockerignore_unix_backslash_escape(tmp_path):
    """On POSIX, `file\\*.txt` escapes `*` rather than acting as a path separator."""
    import os

    from quicksand_image_tools.build import _context_hash, _stage_build_context

    if os.name == "nt":
        pytest.skip("POSIX backslash escape semantics")

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY file/data.txt /app/\n")
    (ctx / ".dockerignore").write_text("file\\*.txt\n")
    (ctx / "file").mkdir()
    data = ctx / "file" / "data.txt"
    data.write_text("v1")
    (ctx / "file*.txt").write_text("literal-star")

    h1 = _context_hash(ctx, dockerfile=df)
    data.write_text("v2")
    h2 = _context_hash(ctx, dockerfile=df)
    assert h1 != h2

    staged = tmp_path / "staged"
    _stage_build_context(ctx, staged, dockerfile=df, extra_context_files={"extra": b"1"})
    assert (staged / "file" / "data.txt").read_text() == "v2"
    assert not (staged / "file*.txt").exists()


def test_build_image_rejects_cache_dir_equal_to_context_root(tmp_path, monkeypatch):
    """`--cache-dir .` (equal to build context root) is rejected."""
    from quicksand_image_tools.build import build_image

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\n")
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/docker")

    with pytest.raises(ValueError, match="cannot be the Docker build context root"):
        build_image(df, cache_dir=ctx)


def test_build_image_fixed_output_invalidates_stale_manifest_and_leaves_no_extra_sidecar(
    tmp_path, monkeypatch
):
    """Rebuilding fixed output_path without manifest invalidates old config; no extra sidecar."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    out_dir = tmp_path / "images"
    out_qcow2 = out_dir / "demo-arm64.qcow2"
    manifest = out_dir / "manifest-arm64.json"
    builds: list[str] = []

    def _fake_docker_build(df_p, build_ctx, tag, **kw):
        builds.append(df_p.read_text().strip())

    def _fake_inspect(tag, platform=None):
        mode = "a" if "MODE=a" in df.read_text() else "b"
        return {"env": {"MODE": mode}}

    monkeypatch.setattr(build_mod.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(build_mod, "_run_docker_build", _fake_docker_build)
    monkeypatch.setattr(build_mod, "_inspect_oci_config", _fake_inspect)
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, out, log=None, **kw: out.write_bytes(b"qcow2"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    # 1. Build A with manifest
    df.write_text("FROM scratch\nENV MODE=a\n")
    build_mod.build_image(df, output_path=out_qcow2, manifest_path=manifest)
    assert json.loads(manifest.read_text())["config"]["env"] == {"MODE": "a"}
    assert not out_qcow2.with_name(out_qcow2.name + ".manifest.json").exists()

    # 2. Rebuild B at same output_path WITHOUT manifest
    df.write_text("FROM scratch\nENV MODE=b\n")
    build_mod.build_image(df, output_path=out_qcow2)
    assert len(builds) == 2

    # 3. Request B WITH manifest: must rebuild and write B's config, NOT A's stale config
    build_mod.build_image(df, output_path=out_qcow2, manifest_path=manifest)
    assert len(builds) == 3
    assert json.loads(manifest.read_text())["config"]["env"] == {"MODE": "b"}
    assert not out_qcow2.with_name(out_qcow2.name + ".manifest.json").exists()


def test_dockerignore_mid_pattern_double_star_matches_moby(tmp_path):
    """Moby translates mid-pattern `**` to `(?:.*/)?`, so `build**.txt` keeps `build-notes.txt`."""
    from quicksand_image_tools.build import _context_hash, _is_dockerignored, _stage_build_context

    rules = [(False, "build**.txt")]
    assert _is_dockerignored("build-notes.txt", rules) is False
    assert _is_dockerignored("build.txt", rules) is True
    assert _is_dockerignored("build/sub/.txt", rules) is True

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY build-notes.txt /notes\n")
    (ctx / ".dockerignore").write_text("build**.txt\n")
    notes = ctx / "build-notes.txt"
    notes.write_text("v1")
    (ctx / "build.txt").write_text("ignored")

    h1 = _context_hash(ctx, dockerfile=df)
    notes.write_text("v2")
    h2 = _context_hash(ctx, dockerfile=df)
    assert h1 != h2

    staged = tmp_path / "staged"
    _stage_build_context(ctx, staged, dockerfile=df, extra_context_files={"extra": b"1"})
    assert (staged / "build-notes.txt").read_text() == "v2"
    assert not (staged / "build.txt").exists()


def test_build_image_serializes_concurrent_publication_for_same_output(tmp_path, monkeypatch):
    """Concurrent builds targeting the same output_path never interleave disk and .buildhash."""
    import threading
    import time

    from quicksand_image_tools import build as build_mod

    ctx_a = tmp_path / "a"
    ctx_b = tmp_path / "b"
    ctx_a.mkdir()
    ctx_b.mkdir()
    df_a = ctx_a / "Dockerfile"
    df_b = ctx_b / "Dockerfile"
    df_a.write_text("FROM scratch\nENV ID=a\n")
    df_b.write_text("FROM scratch\nENV ID=b\n")
    hash_a = build_mod._context_hash(ctx_a, dockerfile=df_a)
    hash_b = build_mod._context_hash(ctx_b, dockerfile=df_b)

    out_qcow2 = tmp_path / "out" / "shared.qcow2"
    in_flight = 0
    max_concurrent = 0
    state_lock = threading.Lock()
    first_published = threading.Event()
    tag_to_id: dict[str, str] = {}

    def _fake_docker_build(df_p, build_ctx, tag, **kw):
        nonlocal in_flight, max_concurrent
        with state_lock:
            in_flight += 1
            max_concurrent = max(max_concurrent, in_flight)
            tag_to_id[tag] = "a" if "ID=a" in df_p.read_text() else "b"

    def _fake_export(tag, tmpdir, platform=None):
        (tmpdir / "rootfs.tar").write_bytes(tag_to_id[tag].encode())

    def _fake_to_qcow2(tar, out, log=None, **kw):
        out.write_bytes(tar.read_bytes())
        first_published.set()
        # Pause between disk publication and sidecar write to expose any lock gap
        time.sleep(0.05)

    def _fake_remove(tag):
        nonlocal in_flight
        with state_lock:
            in_flight -= 1

    monkeypatch.setattr(build_mod.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(build_mod, "_run_docker_build", _fake_docker_build)
    monkeypatch.setattr(build_mod, "_create_and_export_container", _fake_export)
    monkeypatch.setattr(build_mod, "rootfs_tar_to_qcow2", _fake_to_qcow2)
    monkeypatch.setattr(build_mod, "_remove_docker_image", _fake_remove)

    t1 = threading.Thread(target=build_mod.build_image, args=(df_a, out_qcow2))
    t2 = threading.Thread(target=build_mod.build_image, args=(df_b, out_qcow2))
    t1.start()
    first_published.wait(timeout=5)
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)

    assert max_concurrent == 1
    final_disk = out_qcow2.read_bytes().decode()
    final_hash, _, _ = build_mod._read_buildhash(out_qcow2.with_name(out_qcow2.name + ".buildhash"))
    expected_hash = hash_a if final_disk == "a" else hash_b
    assert final_hash == expected_hash


def test_dockerignore_leading_double_star_suffix_allowlist(tmp_path):
    """`*` followed by `!**.py` includes top-level and nested `.py` files per Moby semantics."""
    from quicksand_image_tools.build import _context_hash, _is_dockerignored, _stage_build_context

    rules = [(False, "*"), (True, "**.py")]
    assert _is_dockerignored("app.py", rules) is False
    assert _is_dockerignored("pkg/mod.py", rules) is False
    assert _is_dockerignored("README.md", rules) is True

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY app.py /app/\n")
    (ctx / ".dockerignore").write_text("*\n!**.py\n")
    app = ctx / "app.py"
    app.write_text("v1\n")
    (ctx / "README.md").write_text("ignored\n")

    h1 = _context_hash(ctx, dockerfile=df)
    app.write_text("v2\n")
    h2 = _context_hash(ctx, dockerfile=df)
    assert h1 != h2

    staged = tmp_path / "staged"
    _stage_build_context(ctx, staged, dockerfile=df, extra_context_files={"extra": b"1"})
    assert (staged / "app.py").read_text() == "v2\n"
    assert not (staged / "README.md").exists()


def test_dockerignore_leading_double_star_with_later_wildcard_matches_moby(tmp_path):
    """`**test*.py` switches to Moby regex mode (`(?:.*/)?test[^/]*\\.py`), keeping `contest.py`."""
    from quicksand_image_tools.build import _context_hash, _is_dockerignored, _stage_build_context

    rules = [(False, "**test*.py")]
    assert _is_dockerignored("test_api.py", rules) is True
    assert _is_dockerignored("sub/test_api.py", rules) is True
    assert _is_dockerignored("contest.py", rules) is False

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY . /app\n")
    (ctx / ".dockerignore").write_text("**test*.py\n")
    contest = ctx / "contest.py"
    contest.write_text("v1\n")
    (ctx / "test_api.py").write_text("ignored\n")

    h1 = _context_hash(ctx, dockerfile=df)
    contest.write_text("v2\n")
    h2 = _context_hash(ctx, dockerfile=df)
    assert h1 != h2

    staged = tmp_path / "staged"
    _stage_build_context(ctx, staged, dockerfile=df, extra_context_files={"extra": b"1"})
    assert (staged / "contest.py").read_text() == "v2\n"
    assert not (staged / "test_api.py").exists()


def test_dockerignore_leading_double_star_slash_literal_suffix_matches_moby(tmp_path):
    """`*` followed by `!**foo/bar.txt` allows `appfoo/bar.txt` while `**/foo/bar.txt` does not."""
    from quicksand_image_tools.build import _context_hash, _is_dockerignored, _stage_build_context

    rules = [(False, "*"), (True, "**foo/bar.txt")]
    assert _is_dockerignored("appfoo/bar.txt", rules) is False
    assert _is_dockerignored("foo/bar.txt", rules) is False
    assert _is_dockerignored("a/bfoo/bar.txt", rules) is False
    assert _is_dockerignored("other.txt", rules) is True

    # `**/` still requires a segment boundary before `foo/bar.txt`.
    seg_rules = [(False, "*"), (True, "**/foo/bar.txt")]
    assert _is_dockerignored("appfoo/bar.txt", seg_rules) is True
    assert _is_dockerignored("foo/bar.txt", seg_rules) is False

    ctx = tmp_path / "ctx"
    (ctx / "appfoo").mkdir(parents=True)
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY appfoo/bar.txt /proof\n")
    (ctx / ".dockerignore").write_text("*\n!**foo/bar.txt\n")
    target = ctx / "appfoo" / "bar.txt"
    target.write_text("v1\n")

    h1 = _context_hash(ctx, dockerfile=df)
    target.write_text("v2\n")
    h2 = _context_hash(ctx, dockerfile=df)
    assert h1 != h2

    staged = tmp_path / "staged"
    _stage_build_context(ctx, staged, dockerfile=df, extra_context_files={"extra": b"1"})
    assert (staged / "appfoo" / "bar.txt").read_text() == "v2\n"


def test_stage_and_hash_preserve_hard_links(tmp_path):
    """Hard links are preserved in staged contexts and detected by _context_hash."""
    import os

    from quicksand_image_tools.build import _context_hash, _stage_build_context

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY a b /app/\n")
    a = ctx / "a"
    b = ctx / "b"
    a.write_text("shared\n")
    os.link(a, b)

    h_linked = _context_hash(ctx, dockerfile=df)
    staged = tmp_path / "staged"
    _stage_build_context(ctx, staged, dockerfile=df, extra_context_files={"extra": b"1"})
    st_a = (staged / "a").lstat()
    st_b = (staged / "b").lstat()
    assert (st_a.st_dev, st_a.st_ino) == (st_b.st_dev, st_b.st_ino)

    # Replacing one hard link with an independent identical file changes the hash.
    b.unlink()
    b.write_text("shared\n")
    h_unlinked = _context_hash(ctx, dockerfile=df)
    assert h_linked != h_unlinked


def test_stage_and_hash_preserve_fifo(tmp_path):
    """Named pipes (FIFOs) affect _context_hash and are recreated in staged contexts."""
    import os
    import stat

    if not hasattr(os, "mkfifo"):
        pytest.skip("os.mkfifo not available on this platform")

    from quicksand_image_tools.build import _context_hash, _stage_build_context

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY . /app/\n")

    h_before = _context_hash(ctx, dockerfile=df)
    fifo = ctx / "pipe"
    os.mkfifo(fifo, 0o640)
    h_after = _context_hash(ctx, dockerfile=df)
    assert h_before != h_after

    staged = tmp_path / "staged"
    _stage_build_context(ctx, staged, dockerfile=df, extra_context_files={"extra": b"1"})
    st = (staged / "pipe").lstat()
    assert stat.S_ISFIFO(st.st_mode)
    assert stat.S_IMODE(st.st_mode) == stat.S_IMODE(fifo.lstat().st_mode)


def test_stage_and_hash_preserve_symlinked_ignored_dockerfile(tmp_path):
    """A symlinked Dockerfile ignored in .dockerignore is still staged at its lexical path."""
    import os

    from quicksand_image_tools.build import _context_hash, _stage_build_context

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    recipe = ctx / "shared.recipe"
    recipe.write_text("FROM scratch\n")
    df = ctx / "Dockerfile"
    os.symlink("shared.recipe", df)
    (ctx / ".dockerignore").write_text("Dockerfile\n")

    h1 = _context_hash(ctx, dockerfile=df)
    recipe.write_text("FROM scratch\nENV A=1\n")
    h2 = _context_hash(ctx, dockerfile=df)
    assert h1 != h2

    staged = tmp_path / "staged"
    _stage_build_context(ctx, staged, dockerfile=df, extra_context_files={"extra": b"1"})
    assert (staged / "Dockerfile").is_symlink()
    assert os.readlink(staged / "Dockerfile") == "shared.recipe"
    assert (staged / "shared.recipe").read_text() == "FROM scratch\nENV A=1\n"


def test_walk_prunes_unreadable_excluded_dir_with_unrelated_negation(tmp_path):
    """An unrelated `!` rule does not descend into an unreadable excluded directory."""
    import os

    from quicksand_image_tools.build import _context_hash, _walk_context_entries

    ctx = tmp_path / "ctx"
    (ctx / "pgdata").mkdir(parents=True)
    (ctx / "docs").mkdir(parents=True)
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY . /app\n")
    (ctx / ".dockerignore").write_text("pgdata\ndocs\n!docs/keep.md\n")
    (ctx / "docs" / "keep.md").write_text("keep\n")
    (ctx / "pgdata" / "secret").write_text("secret\n")

    pgdata = ctx / "pgdata"
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        pgdata.chmod(0o000)
    try:
        entries = _walk_context_entries(ctx, dockerfile=df)
        rels = {p.relative_to(ctx).as_posix() for p in entries}
        assert "docs/keep.md" in rels
        assert "pgdata" not in rels
        assert _context_hash(ctx, dockerfile=df)
    finally:
        pgdata.chmod(0o755)


def test_forward_python_indexes_invalidates_cache_without_leaking_credentials(
    tmp_path, monkeypatch
):
    """Toggling forward_python_indexes or changing mirror URL rebuilds without storing creds."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM alpine:3.23\n")
    out = tmp_path / "out.qcow2"
    builds: list[bool | None] = []

    def _fake_docker_build(df_p, build_ctx, tag, no_cache=None, **kw):
        builds.append(no_cache)

    monkeypatch.setattr(build_mod.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(build_mod, "_run_docker_build", _fake_docker_build)
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, out_p, log=None, **kw: out_p.write_bytes(b"qcow2"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    monkeypatch.delenv("PIP_INDEX_URL", raising=False)
    build_mod.build_image(df, out, forward_python_indexes=False)
    assert len(builds) == 1

    monkeypatch.setenv("PIP_INDEX_URL", "https://mirror.example.com/simple")
    build_mod.build_image(df, out, forward_python_indexes=True)
    assert len(builds) == 2
    assert builds[1] is True
    sidecar_path = out.with_name(out.name + ".buildhash")
    assert sidecar_path.exists()

    monkeypatch.setenv("PIP_INDEX_URL", "https://user:supersecret@mirror.example.com/simple")
    build_mod.build_image(df, out, forward_python_indexes=True)
    assert len(builds) == 3
    assert builds[2] is True
    assert not sidecar_path.exists()


def test_concurrent_context_edit_during_build_skips_buildhash_certification(tmp_path, monkeypatch):
    """If the build context changes mid-build, .buildhash is not written for the stale hash."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY data.txt /\n")
    data = ctx / "data.txt"
    data.write_text("A\n")
    out = tmp_path / "out.qcow2"

    def _mutating_docker_build(df_p, build_ctx, tag, **kw):
        data.write_text("B\n")

    monkeypatch.setattr(build_mod.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(build_mod, "_run_docker_build", _mutating_docker_build)
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, out_p, log=None, **kw: out_p.write_bytes(b"qcow2"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    build_mod.build_image(df, out)
    assert out.exists()
    assert not out.with_name(out.name + ".buildhash").exists()


def test_find_packaged_qcow2_rejects_unqualified_fallback_for_foreign_arch(tmp_path):
    """Generic image.qcow2 does not match a foreign architecture request."""
    from quicksand_core.qemu.image_resolver import _find_packaged_qcow2

    (tmp_path / "image.qcow2").write_bytes(b"qcow2")
    assert _find_packaged_qcow2(tmp_path, "custom", "arm64", host_arch="arm64") is not None
    assert _find_packaged_qcow2(tmp_path, "custom", "amd64", host_arch="arm64") is None

    (tmp_path / "manifest.json").write_text('{"arch": "amd64"}\n')
    assert _find_packaged_qcow2(tmp_path, "custom", "amd64", host_arch="arm64") is not None
    assert _find_packaged_qcow2(tmp_path, "custom", "arm64", host_arch="arm64") is None


def test_python_index_cache_key_handles_multi_url_lists(monkeypatch):
    """Multi-URL PIP_EXTRA_INDEX_URL lists with ports, queries, and creds fingerprint cleanly."""
    from quicksand_image_tools import build as build_mod

    for var in build_mod._PYTHON_INDEX_VARIABLES:
        monkeypatch.delenv(var, raising=False)

    monkeypatch.setenv(
        "PIP_EXTRA_INDEX_URL",
        "https://user:secret@mirror1.example:8443/simple?tok=1 https://mirror2.example:443/pkg",
    )
    k1 = build_mod._python_index_cache_key()
    assert "secret" not in k1
    assert "tok=1" not in k1
    assert "mirror1.example:8443/simple" in k1
    assert "mirror2.example:443/pkg" in k1

    monkeypatch.setenv(
        "PIP_EXTRA_INDEX_URL",
        "https://user:secret@mirror1.example:8443/simple?tok=1 https://mirror3.example:443/pkg",
    )
    k2 = build_mod._python_index_cache_key()
    assert k1 != k2


def test_hash_named_build_retries_when_context_changes_before_lock(tmp_path, monkeypatch):
    """If context changes before acquiring _output_lock, retry under the new hash path."""
    import contextlib

    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY data.txt /\n")
    data = ctx / "data.txt"
    data.write_text("A\n")
    cache = tmp_path / "cache"
    hash_a = build_mod._context_hash(ctx, dockerfile=df, exclude_paths=set())
    mutated = {"done": False}

    @contextlib.contextmanager
    def _mutating_lock(path, **kw):
        if not mutated["done"]:
            mutated["done"] = True
            data.write_text("B\n")
        yield

    monkeypatch.setattr(build_mod.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(build_mod, "_output_lock", _mutating_lock)
    monkeypatch.setattr(build_mod, "_run_docker_build", lambda *a, **kw: None)
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, out_p, log=None, **kw: out_p.write_bytes(b"B"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    out = build_mod.build_image(df, cache_dir=cache)
    hash_b = build_mod._context_hash(ctx, dockerfile=df, exclude_paths=set())
    assert out == cache / f"custom-{hash_b}.qcow2"
    assert not (cache / f"custom-{hash_a}.qcow2").exists()


def test_python_index_secret_disables_buildkit_layer_cache_on_switch_back(tmp_path, monkeypatch):
    """Switching from forwarded indexes back to off still disables BuildKit layer cache."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM alpine:3.23\nRUN --mount=type=secret,id=python_indexes true\n")
    cache = tmp_path / "cache"
    no_cache_flags: list[bool | None] = []

    monkeypatch.setattr(build_mod.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(
        build_mod,
        "_run_docker_build",
        lambda *a, no_cache=None, **kw: no_cache_flags.append(no_cache),
    )
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, out_p, log=None, **kw: out_p.write_bytes(b"qcow2"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    monkeypatch.setenv("PIP_INDEX_URL", "https://mirror1.example/simple")
    build_mod.build_image(df, cache_dir=cache, forward_python_indexes=True)
    build_mod.build_image(df, cache_dir=cache, forward_python_indexes=False)
    assert no_cache_flags == [True, True]


def test_dockerignore_posix_character_class_allowlist(tmp_path):
    """`*` followed by `!file[[:digit:]].txt` includes `file1.txt` and ignores `filea.txt`."""
    from quicksand_image_tools.build import _context_hash, _is_dockerignored, _stage_build_context

    rules = [(False, "*"), (True, "file[[:digit:]].txt")]
    assert _is_dockerignored("file1.txt", rules) is False
    assert _is_dockerignored("filea.txt", rules) is True

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY file1.txt /result\n")
    (ctx / ".dockerignore").write_text("*\n!file[[:digit:]].txt\n")
    f1 = ctx / "file1.txt"
    f1.write_text("v1\n")
    (ctx / "filea.txt").write_text("ignored\n")

    h1 = _context_hash(ctx, dockerfile=df)
    f1.write_text("v2\n")
    h2 = _context_hash(ctx, dockerfile=df)
    assert h1 != h2

    staged = tmp_path / "staged"
    _stage_build_context(ctx, staged, dockerfile=df, extra_context_files={"extra": b"1"})
    assert (staged / "file1.txt").read_text() == "v2\n"
    assert not (staged / "filea.txt").exists()


def test_build_image_keeps_scratch_and_locks_outside_context_when_tmpdir_is_inside_context(
    tmp_path, monkeypatch
):
    """When TMPDIR is inside context, scratch/secrets/locks stay outside and cache hits work."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    inner_tmp = ctx / "tmp"
    inner_tmp.mkdir(parents=True)
    cache = tmp_path / "cache"
    df = ctx / "Dockerfile"
    df.write_text("FROM alpine:3.23\nCOPY . /app\n")
    seen_secrets: list[dict[str, Path] | None] = []
    seen_platforms: list[str | None] = []

    def _fake_docker_build(df_p, build_ctx, tag, platform=None, secrets=None, **kw):
        seen_secrets.append(secrets)
        seen_platforms.append(platform)
        assert not list(build_ctx.rglob("python_indexes.env"))
        assert list(inner_tmp.iterdir()) == []
        assert secrets is not None
        for secret_path in secrets.values():
            assert not secret_path.resolve().is_relative_to(ctx.resolve())

    monkeypatch.setattr(build_mod.tempfile, "tempdir", str(inner_tmp))
    monkeypatch.delenv("DOCKER_DEFAULT_PLATFORM", raising=False)
    monkeypatch.setenv("PIP_INDEX_URL", "https://mirror.example/simple")
    monkeypatch.setattr(build_mod.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(build_mod, "_run_docker_build", _fake_docker_build)
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, out_p, log=None, **kw: out_p.write_bytes(b"qcow2"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    out1 = build_mod.build_image(df, cache_dir=cache, forward_python_indexes=True)
    out2 = build_mod.build_image(df, cache_dir=cache, forward_python_indexes=True)
    assert out1 == out2
    assert len(seen_secrets) == 1
    assert list(inner_tmp.iterdir()) == []
    assert not list(cache.glob("*.lock"))
    assert seen_platforms == [build_mod._default_host_platform()]


def test_build_image_bypasses_disk_cache_for_credentialed_python_index(tmp_path, monkeypatch):
    """Credentialed or query-bearing Python index URLs bypass disk-cache reuse."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM alpine:3.23\n")
    out = tmp_path / "out.qcow2"
    builds = 0

    def _fake_docker_build(*a, **kw):
        nonlocal builds
        builds += 1

    monkeypatch.setenv("PIP_INDEX_URL", "https://alice:tok1@mirror.example/simple")
    monkeypatch.setattr(build_mod.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(build_mod, "_run_docker_build", _fake_docker_build)
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, out_p, log=None, **kw: out_p.write_bytes(b"qcow2"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    build_mod.build_image(df, out, forward_python_indexes=True)
    monkeypatch.setenv("PIP_INDEX_URL", "https://bob:tok2@mirror.example/simple")
    build_mod.build_image(df, out, forward_python_indexes=True)
    assert builds == 2

    # Default (hash-named) outputs for credentialed builds get distinct paths so
    # a second account does not overwrite the first account's returned image.
    cache = tmp_path / "cache"
    monkeypatch.setenv("PIP_INDEX_URL", "https://alice:tok1@mirror.example/simple")
    out1 = build_mod.build_image(df, cache_dir=cache, forward_python_indexes=True)
    monkeypatch.setenv("PIP_INDEX_URL", "https://bob:tok2@mirror.example/simple")
    out2 = build_mod.build_image(df, cache_dir=cache, forward_python_indexes=True)
    assert out1 != out2
    assert out1.exists() and out2.exists()

    # UV_INDEX supports optional name=url syntax and is sanitized/checked for credentials.
    for var in build_mod._PYTHON_INDEX_VARIABLES:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("UV_INDEX", "corp=https://carol:tok3@mirror.example/simple?env=prod")
    assert build_mod._has_sensitive_python_index() is True
    assert build_mod._python_index_cache_key() == "UV_INDEX=corp=https://mirror.example/simple"


def test_context_hash_and_staging_follow_external_dockerfile_symlink(tmp_path):
    """Editing an external symlinked Dockerfile invalidates hash and stages resolved bytes."""
    from quicksand_image_tools.build import _context_hash, _stage_build_context

    shared = tmp_path / "shared.Dockerfile"
    shared.write_text("FROM scratch\nENV V=1\n")
    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.symlink_to(Path("..") / "shared.Dockerfile")

    h1 = _context_hash(ctx, dockerfile=df)
    shared.write_text("FROM scratch\nENV V=2\n")
    h2 = _context_hash(ctx, dockerfile=df)
    assert h1 != h2

    staged = tmp_path / "deep" / "staged"
    _stage_build_context(ctx, staged, dockerfile=df, extra_context_files={})
    staged_df = staged / "Dockerfile"
    assert not staged_df.is_symlink()
    assert staged_df.read_text() == "FROM scratch\nENV V=2\n"


def test_context_hash_includes_xattrs(tmp_path, monkeypatch):
    """Changing security.capability or user.* xattrs invalidates _context_hash."""
    import os

    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY bin /bin\n")
    target = ctx / "bin"
    target.write_bytes(b"ELF")

    # Exercise real xattrs on Linux filesystems that support them, otherwise simulate.
    setxattr = getattr(os, "setxattr", None)
    removexattr = getattr(os, "removexattr", None)
    used_real = False
    if setxattr is not None and removexattr is not None:
        try:
            setxattr(target, "user.quicksand_test", b"v1")
            used_real = True
        except OSError:
            used_real = False

    if used_real and setxattr is not None and removexattr is not None:
        h1 = build_mod._context_hash(ctx, dockerfile=df)
        setxattr(target, "user.quicksand_test", b"v2")
        h2 = build_mod._context_hash(ctx, dockerfile=df)
        removexattr(target, "user.quicksand_test")
        h3 = build_mod._context_hash(ctx, dockerfile=df)
        assert len({h1, h2, h3}) == 3
    else:
        caps = {"val": b"\x01"}
        monkeypatch.setattr(
            os,
            "listxattr",
            lambda p, follow_symlinks=False: (
                ["security.capability"] if Path(p) == target and caps["val"] else []
            ),
            raising=False,
        )
        monkeypatch.setattr(
            os,
            "getxattr",
            lambda p, name, follow_symlinks=False: caps["val"],
            raising=False,
        )
        h1 = build_mod._context_hash(ctx, dockerfile=df)
        caps["val"] = b""
        h2 = build_mod._context_hash(ctx, dockerfile=df)
        assert h1 != h2


def test_default_lock_dir_falls_back_when_home_cache_is_unwritable(tmp_path, monkeypatch):
    """When ~/.cache/quicksand cannot be written, _default_lock_dir falls back cleanly."""
    from quicksand_image_tools import build as build_mod

    # Point DEFAULT_CACHE_DIR inside a regular file so mkdir() raises OSError.
    blocker = tmp_path / "ro_file"
    blocker.write_text("not a dir")
    monkeypatch.setattr(build_mod, "DEFAULT_CACHE_DIR", blocker / "quicksand" / "images")

    lock_dir = build_mod._default_lock_dir()
    assert lock_dir.is_dir()
    assert lock_dir != blocker / "quicksand" / "locks"


def test_run_docker_build_redacts_python_index_query_tokens(tmp_path, monkeypatch, caplog):
    """_run_docker_build scrubs query tokens and passwords from streamed build logs."""
    import io
    import logging

    from quicksand_image_tools import build as build_mod

    secret_file = tmp_path / "python_indexes.env"
    secret_file.write_text("export PIP_INDEX_URL=...\n")
    monkeypatch.setenv(
        "PIP_INDEX_URL", "https://user:s3cr3tpass@mirror.example/simple?tok=qsecret99"
    )

    class _FakeProc:
        stdout = io.StringIO(
            "Looking in indexes: https://user:****@mirror.example/simple?tok=qsecret99\n"
            "Using https://user:s3cr3tpass@mirror.example/simple?tok=qsecret99\n"
        )

        def wait(self):
            return 0

    monkeypatch.setattr(build_mod.subprocess, "Popen", lambda *a, **kw: _FakeProc())
    test_log = logging.getLogger("test.redact")
    with caplog.at_level(logging.INFO, logger="test.redact"):
        build_mod._run_docker_build(
            tmp_path / "Dockerfile",
            tmp_path,
            "tag:latest",
            log=test_log,
            secrets={"python_indexes": secret_file},
        )
    joined = "\n".join(rec.getMessage() for rec in caplog.records)
    assert "qsecret99" not in joined
    assert "s3cr3tpass" not in joined
    assert "mirror.example/simple" in joined


def test_stage_preserves_ignored_intermediate_dockerfile_symlink_chain(tmp_path):
    """Staging keeps intermediate file and directory links even when listed in .dockerignore."""
    from quicksand_image_tools.build import _stage_build_context

    # 1. File-symlink chain: Dockerfile -> current -> recipes/v1
    ctx = tmp_path / "ctx_file"
    (ctx / "recipes").mkdir(parents=True)
    (ctx / "recipes" / "v1").write_text("FROM scratch\n")
    (ctx / "current").symlink_to(Path("recipes") / "v1")
    df = ctx / "Dockerfile"
    df.symlink_to("current")
    (ctx / ".dockerignore").write_text("current\n")
    assert df.read_text() == "FROM scratch\n"

    staged = tmp_path / "staged_file"
    _stage_build_context(ctx, staged, dockerfile=df, extra_context_files={"extra": b"1"})
    assert (staged / "Dockerfile").read_text() == "FROM scratch\n"

    # 2. Directory-symlink hop: Dockerfile -> current/Dockerfile, current -> recipes/v1
    ctx2 = tmp_path / "ctx_dir"
    (ctx2 / "recipes" / "v1").mkdir(parents=True)
    (ctx2 / "recipes" / "v1" / "Dockerfile").write_text("FROM scratch\nENV DIR=1\n")
    (ctx2 / "current").symlink_to(Path("recipes") / "v1", target_is_directory=True)
    df2 = ctx2 / "Dockerfile"
    df2.symlink_to(Path("current") / "Dockerfile")
    (ctx2 / ".dockerignore").write_text("current\n")
    assert df2.read_text() == "FROM scratch\nENV DIR=1\n"

    staged2 = tmp_path / "staged_dir"
    _stage_build_context(ctx2, staged2, dockerfile=df2, extra_context_files={"extra": b"1"})
    assert (staged2 / "Dockerfile").read_text() == "FROM scratch\nENV DIR=1\n"


def test_find_packaged_qcow2_checks_arch_for_fixed_filename(tmp_path):
    """Fixed filename='image.qcow2' respects manifest/host architecture guard."""
    from quicksand_core.qemu.image_resolver import _find_packaged_qcow2

    images_dir = tmp_path / "images"
    images_dir.mkdir()
    img = images_dir / "image.qcow2"
    img.write_bytes(b"qcow2")
    (images_dir / "manifest.json").write_text(json.dumps({"arch": "amd64"}))

    assert (
        _find_packaged_qcow2(
            images_dir, "demo", "amd64", filename="image.qcow2", filename_has_arch=False
        )
        == img
    )
    assert (
        _find_packaged_qcow2(
            images_dir, "demo", "arm64", filename="image.qcow2", filename_has_arch=False
        )
        is None
    )

    # An explicitly unsupported arch (e.g. s390x) must NOT fall back to host_arch.
    (images_dir / "manifest.json").write_text(json.dumps({"arch": "s390x"}))
    assert _find_packaged_qcow2(images_dir, "demo", "arm64", host_arch="arm64") is None
    assert _find_packaged_qcow2(images_dir, "demo", "amd64", host_arch="amd64") is None


def test_build_image_writes_arch_to_manifest_on_fresh_and_cached_builds(tmp_path, monkeypatch):
    """build_image records top-level arch in manifest.json on both fresh and cached runs."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    (ctx / "Dockerfile").write_text("FROM scratch\n")
    out = tmp_path / "out" / "image.qcow2"
    manifest = tmp_path / "out" / "manifest.json"

    monkeypatch.setattr(build_mod, "_run_docker_build", lambda *a, **kw: None)
    monkeypatch.setattr(
        build_mod, "_inspect_oci_config", lambda *a, **kw: {"WorkingDir": "/workspace"}
    )
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, target, log=None, min_fs_size_mb=None: target.write_bytes(b"qcow2"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    build_mod.build_image(ctx, output_path=out, manifest_path=manifest, platform="linux/arm64")
    fresh_data = json.loads(manifest.read_text())
    assert fresh_data["arch"] == "arm64"
    assert fresh_data["config"] == {"WorkingDir": "/workspace"}

    manifest.unlink()
    build_mod.build_image(ctx, output_path=out, manifest_path=manifest, platform="linux/arm64")
    cached_data = json.loads(manifest.read_text())
    assert cached_data["arch"] == "arm64"
    assert cached_data["config"] == {"WorkingDir": "/workspace"}


def test_build_image_default_cache_retries_on_mid_build_context_change(tmp_path, monkeypatch):
    """Default-cache mode removes stale hash-named qcow2 and retries on mid-build context change."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    (ctx / "Dockerfile").write_text("FROM scratch\n")
    data_file = ctx / "data.txt"
    data_file.write_text("v1")
    cache_dir = tmp_path / "cache"

    build_calls = 0

    def _fake_docker_build(*a, **kw):
        nonlocal build_calls
        build_calls += 1
        if build_calls == 1:
            data_file.write_text("v2")

    monkeypatch.setattr(build_mod, "_run_docker_build", _fake_docker_build)
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, target, log=None, min_fs_size_mb=None: target.write_bytes(b"qcow2"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    result = build_mod.build_image(ctx, cache_dir=cache_dir, platform="linux/amd64")
    assert build_calls == 2
    assert result.exists()
    # Only the final, certified hash-named qcow2 should remain in cache_dir.
    assert list(cache_dir.glob("custom-*.qcow2")) == [result]
    assert result.with_name(result.name + ".buildhash").exists()


def test_build_image_bounds_pre_build_context_change_retries(tmp_path, monkeypatch):
    """Pre-build context mutation counts toward max_content_retries instead of looping forever."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    (ctx / "Dockerfile").write_text("FROM scratch\n")
    cache_dir = tmp_path / "cache"

    counter = 0

    def _changing_hash(*a, **kw):
        nonlocal counter
        counter += 1
        return f"{counter:016x}"

    monkeypatch.setattr(build_mod, "_context_hash", _changing_hash)

    with pytest.raises(RuntimeError, match="Build context kept changing"):
        build_mod.build_image(ctx, cache_dir=cache_dir, platform="linux/amd64")
    # 3 attempts * 2 hashes each (initial_hash + under-lock content_hash).
    assert counter == 6


def test_load_packaged_image_config_ignores_mismatched_generic_manifest_arch(tmp_path):
    """Generic manifest.json declaring arm64 is ignored when resolving amd64."""
    from quicksand_core.qemu.image_resolver import _load_packaged_image_config

    images_dir = tmp_path / "images"
    images_dir.mkdir()
    (images_dir / "manifest.json").write_text(
        json.dumps(
            {
                "arch": "arm64",
                "config": {"env": {"ARCH_PATH": "/opt/arm64"}, "workdir": "/arm64"},
            }
        )
    )

    arm_cfg = _load_packaged_image_config(images_dir, arch="arm64")
    assert arm_cfg.workdir == "/arm64"
    assert arm_cfg.env == {"ARCH_PATH": "/opt/arm64"}

    amd_cfg = _load_packaged_image_config(images_dir, arch="amd64")
    assert amd_cfg.workdir is None
    assert amd_cfg.env == {}

    (images_dir / "manifest.json").write_text(
        json.dumps({"arch": "AMD64", "config": {"workdir": "/amd64"}})
    )
    assert _load_packaged_image_config(images_dir, arch="amd64").workdir == "/amd64"


def test_dockerignore_utf8_bom_first_rule(tmp_path):
    """A UTF-8 BOM at the start of .dockerignore does not break the first ignore rule."""
    from quicksand_image_tools.build import _load_dockerignore_rules

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    (ctx / ".dockerignore").write_bytes(b"\xef\xbb\xbfpgdata\n*.log\n")
    _, rules = _load_dockerignore_rules(ctx)
    assert rules == [(False, "pgdata"), (False, "*.log")]


def test_python_index_redactions_scrubs_pip_masked_token_usernames(monkeypatch):
    """Token usernames in pip's already-masked https://TOKEN:****@host form are redacted."""
    from quicksand_image_tools.build import _python_index_redactions

    monkeypatch.setenv("PIP_INDEX_URL", "https://tok123456789:dummy@private.example.com/simple")
    monkeypatch.setenv("UV_INDEX_URL", "https://tok:dummy@private.example.com/simple")
    redactions = _python_index_redactions()

    def _scrub(line: str) -> str:
        for secret, repl in redactions:
            line = line.replace(secret, repl)
        return line

    long_scrubbed = _scrub(
        "Looking in indexes: https://tok123456789:****@private.example.com/simple"
    )
    assert "tok123456789" not in long_scrubbed

    short_scrubbed = _scrub("Looking in indexes: https://tok:****@private.example.com/simple")
    assert "//tok:" not in short_scrubbed


def test_scaffold_rejects_reserved_shipped_image_name(tmp_path):
    """Scaffolding a package whose name or derived image name conflicts raises."""
    from quicksand_image_tools.scaffold import scaffold

    with pytest.raises(ValueError, match="conflicts with a reserved or shipped"):
        scaffold("quicksand-ubuntu", output_dir=tmp_path / "out")

    with pytest.raises(ValueError, match="conflicts with a reserved or dependency"):
        scaffold("quicksand-core", output_dir=tmp_path / "out-core")

    with pytest.raises(ValueError, match="conflicts with a reserved or dependency"):
        scaffold("hatchling", output_dir=tmp_path / "out-hatch")

    with pytest.raises(ValueError, match="conflicts with a reserved or dependency"):
        scaffold("quick-sandbox", output_dir=tmp_path / "out-qs")

    with pytest.raises(ValueError, match="empty sandbox class prefix"):
        scaffold("sandbox", output_dir=tmp_path / "out-sb")


def test_desktop_boot_hooks_avoid_cookie_in_argv_and_signal_ready():
    """Desktop boot hooks pass X11 cookie via stdin, clear machine-id, and signal desktop-ready."""
    repo_root = Path(__file__).resolve().parents[2]
    for pkg in ("quicksand-alpine-desktop", "quicksand-ubuntu-desktop"):
        mod = pkg.replace("-", "_")
        boot = (repo_root / "packages/contrib" / pkg / mod / "docker/boot").read_text()
        dockerfile = (repo_root / "packages/contrib" / pkg / mod / "docker/Dockerfile").read_text()
        assert 'xauth -f "$XAUTH_FILE" source -' in boot
        assert 'xauth -f "$XAUTH_FILE" add' not in boot
        assert 'grep -q "$COOKIE"' not in boot
        assert "/run/quicksand/desktop-ready" in boot
        assert "probe_desktop" in boot
        assert "dbus-uuidgen --ensure=/etc/machine-id" in boot
        assert "/etc/machine-id" in dockerfile
        assert "/var/lib/dbus/machine-id" in dockerfile


@pytest.mark.asyncio
async def test_desktop_sandboxes_wait_for_desktop_and_cleanup_without_saving(monkeypatch):
    """Generic Sandbox and desktop subclasses wait for desktop readiness and clean up safely."""
    from types import SimpleNamespace

    from quicksand_alpine_desktop import AlpineDesktopSandbox
    from quicksand_core import Sandbox
    from quicksand_ubuntu_desktop import UbuntuDesktopSandbox

    def _wire_fake_boot(sb, resolved_name: str, source: str, *, pristine: bool = True):
        async def _noop(*a, **kw):
            pass

        def _fake_resolve():
            sb._image = SimpleNamespace(
                name=resolved_name, source=source, pristine=pristine, base_chain_len=None
            )

        monkeypatch.setattr(sb, "_resolve_image", _fake_resolve)
        monkeypatch.setattr(sb, "_detect_accelerator", lambda: None)
        monkeypatch.setattr(sb, "_load_runtime", lambda: None)
        monkeypatch.setattr(sb, "_setup_disk", lambda: None)
        monkeypatch.setattr(sb, "_launch_process", lambda: None)
        monkeypatch.setattr(sb, "_connect_to_guest_agent", _noop)
        monkeypatch.setattr(sb, "_get_console_output", lambda **kw: "")
        monkeypatch.setattr(sb, "_parse_boot_sub_phases", lambda timing: None)
        monkeypatch.setattr(sb, "_connect_to_qmp", _noop)
        monkeypatch.setattr(sb, "_verify_live_base_after_boot", lambda: None)
        monkeypatch.setattr(sb, "_post_boot_setup", _noop)

    for sb, expected_name in (
        (UbuntuDesktopSandbox(image="saved-gui", save="existing"), "ubuntu-desktop"),
        (AlpineDesktopSandbox(image="saved-gui", save="existing"), "alpine-desktop"),
        (Sandbox(image="ubuntu-desktop", enable_display=True), "ubuntu-desktop"),
        (Sandbox(image="alpine-desktop", enable_display=True), "alpine-desktop"),
    ):
        _wire_fake_boot(sb, expected_name, "package")
        cleaned_up = False
        saved = False

        async def _fake_cleanup():
            nonlocal cleaned_up
            cleaned_up = True

        async def _fake_save(*a, **kw):
            nonlocal saved
            saved = True

        seen_timeouts: list[float] = []

        async def _fake_exec_ok(cmd, _timeouts=seen_timeouts, **kwargs):
            assert "/run/quicksand/desktop-ready" in cmd
            _timeouts.append(kwargs["timeout"])
            return SimpleNamespace(exit_code=0, stdout="", stderr="")

        monkeypatch.setattr(type(sb), "boot_timeout", property(lambda self: 600.0))
        monkeypatch.setattr(sb, "_cleanup", _fake_cleanup)
        monkeypatch.setattr(sb, "save", _fake_save)
        monkeypatch.setattr(sb, "execute", _fake_exec_ok)
        await sb.start()
        assert not cleaned_up
        assert not saved
        assert seen_timeouts == [605.0]

        sb._is_running = False

        async def _fake_exec_fail(cmd, **kwargs):
            return SimpleNamespace(exit_code=1, stdout="", stderr="")

        monkeypatch.setattr(sb, "execute", _fake_exec_fail)
        with pytest.raises(TimeoutError, match=r"600\.0s"):
            await sb.start()
        assert cleaned_up
        assert not saved

    # Local shadows and pre-pristine legacy desktop wheels must not require the shipped sentinel.
    for source, pristine in (("local", True), ("package", False)):
        skip_sb = UbuntuDesktopSandbox()
        _wire_fake_boot(skip_sb, "ubuntu-desktop", source, pristine=pristine)
        exec_called = False

        async def _unexpected_exec(*a, **kw):
            nonlocal exec_called
            exec_called = True
            return SimpleNamespace(exit_code=0, stdout="", stderr="")

        monkeypatch.setattr(skip_sb, "execute", _unexpected_exec)
        await skip_sb.start()
        assert not exec_called


def test_find_packaged_qcow2_rejects_ambiguous_arch_matches(tmp_path, monkeypatch):
    """Multiple non-exact *-<arch>.qcow2 files raise ValueError through _resolve_package_by_name."""
    from types import SimpleNamespace

    from quicksand_core.qemu import image_resolver as ir

    images_dir = tmp_path / "images"
    images_dir.mkdir()
    (images_dir / "demo-1.0-amd64.qcow2").write_bytes(b"old")
    (images_dir / "demo-2.0-amd64.qcow2").write_bytes(b"new")

    with pytest.raises(ValueError, match="Ambiguous packaged images"):
        ir._find_packaged_qcow2(images_dir, "demo", "amd64")

    class _FakeProvider:
        def resolve(self, arch=None):
            return ir.resolve_packaged_image("demo", "quicksand-demo", images_dir, arch="amd64")

    fake_ep = SimpleNamespace(name="demo", load=lambda: _FakeProvider())
    monkeypatch.setattr(ir, "entry_points", lambda group: [fake_ep])

    with pytest.raises(ValueError, match="Ambiguous packaged images"):
        ir.ImageResolver._resolve_package_by_name("demo", arch="amd64")


def test_build_image_in_context_new_output_dir_hits_cache_on_second_run(tmp_path, monkeypatch):
    """Creating an in-context output subdir does not invalidate the first build's .buildhash."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    (ctx / "Dockerfile").write_text("FROM scratch\n")
    out = ctx / "dist" / "image.qcow2"

    build_calls = 0

    def _fake_docker_build(*a, **kw):
        nonlocal build_calls
        build_calls += 1

    monkeypatch.setattr(build_mod, "_run_docker_build", _fake_docker_build)
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, target, log=None, min_fs_size_mb=None: target.write_bytes(b"qcow2"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    build_mod.build_image(ctx, output_path=out, platform="linux/amd64")
    assert out.with_name(out.name + ".buildhash").exists()
    build_mod.build_image(ctx, output_path=out, platform="linux/amd64")
    assert build_calls == 1


def test_scaffold_excludes_generated_disks_from_sdist_and_wheels(tmp_path, monkeypatch):
    """Plugin excludes built disks from sdists and docker/images from wheels."""
    import shutil
    import tarfile
    import zipfile

    from hatchling.builders.sdist import SdistBuilder
    from hatchling.builders.wheel import WheelBuilder
    from quicksand_image_tools import build as build_mod
    from quicksand_image_tools.scaffold import scaffold

    dest = scaffold("quicksand-demo", output_dir=tmp_path / "quicksand-demo")
    # Also verify global [tool.hatch.build] exclude is preserved when the hook appends excludes.
    pyproject = dest / "pyproject.toml"
    pyproject.write_text(
        pyproject.read_text() + '\n[tool.hatch.build]\nexclude = ["secret.txt"]\n',
        encoding="utf-8",
    )
    (dest / "secret.txt").write_text("do-not-ship")
    # Remove .gitignore so exclusions must come from the hatch plugin itself.
    (dest / "quicksand_demo" / "images" / ".gitignore").unlink()
    stale_arch = dest / "quicksand_demo" / "images" / "amd64"
    stale_arch.mkdir(parents=True, exist_ok=True)
    (stale_arch / "image.qcow2").write_bytes(b"stale-amd64")
    (stale_arch / "manifest.json").write_text("{}")
    (stale_arch / ".image.qcow2.abc.tmp").write_bytes(b"partial-build")
    (dest / "quicksand_demo" / "images" / "old.qcow2").write_bytes(b"stale-flat")
    (dest / "quicksand_demo" / "images" / ".old.qcow2.abc.tmp").write_bytes(b"partial-flat")
    snap_dir = dest / ".quicksand-wheel-snapshots" / "quicksand_demo-1234"
    snap_dir.mkdir(parents=True)
    (snap_dir / "image.qcow2").write_bytes(b"cross-device-snap")

    sdist_path = next(SdistBuilder(str(dest)).build(directory=str(tmp_path / "sdist")))
    with tarfile.open(sdist_path) as tf:
        sdist_names = tf.getnames()
    assert any(n.endswith("quicksand_demo/docker/Dockerfile") for n in sdist_names)
    assert not any(
        n.endswith((".qcow2", ".tmp", "manifest.json", "secret.txt"))
        or ".quicksand-wheel-snapshots" in n
        for n in sdist_names
    )

    monkeypatch.setenv("QUICKSAND_PURE_WHEEL", "1")
    pure_whl = next(WheelBuilder(str(dest)).build(directory=str(tmp_path / "pure")))
    assert "py3-none-any.whl" in pure_whl
    with zipfile.ZipFile(pure_whl) as zf:
        pure_names = zf.namelist()
    assert not any("/docker/" in n or "/images/" in n for n in pure_names)

    monkeypatch.delenv("QUICKSAND_PURE_WHEEL")

    def _fake_build(dockerfile, *, output_path, manifest_path, snapshot_dir, **kwargs):
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(b"fresh-disk")
        manifest_path.write_text('{"config": {}}')
        shutil.copy2(output_path, snapshot_dir / output_path.name)
        shutil.copy2(manifest_path, snapshot_dir / manifest_path.name)

    monkeypatch.setattr(build_mod, "build_image", _fake_build)
    fat_whl = next(WheelBuilder(str(dest)).build(directory=str(tmp_path / "fat")))
    with zipfile.ZipFile(fat_whl) as zf:
        fat_names = zf.namelist()
    assert not any("/docker/" in n for n in fat_names)
    assert not any("old.qcow2" in n for n in fat_names)
    assert any(n.endswith("/image.qcow2") for n in fat_names)
    assert any(n.endswith("/manifest.json") for n in fat_names)


def test_resolve_packaged_image_supports_arch_subdir_layout(tmp_path, monkeypatch):
    """resolve_packaged_image prefers images/{arch}/image.qcow2 + manifest.json per arch."""
    import hashlib
    import struct

    from quicksand_core.qemu.image_resolver import resolve_packaged_image

    images_dir = tmp_path / "images"
    qcow2_header = struct.pack(">4sIIQ", b"QFI\xfb", 3, 0, 0) + b"\x00" * 64
    for arch, marker in (("arm64", b"arm64-disk"), ("amd64", b"amd64-disk")):
        arch_dir = images_dir / arch
        arch_dir.mkdir(parents=True)
        disk = arch_dir / "image.qcow2"
        disk.write_bytes(qcow2_header + marker)
        sha = hashlib.sha256(disk.read_bytes()).hexdigest()
        (arch_dir / "manifest.json").write_text(
            json.dumps({"arch": arch, "image_sha256": sha, "config": {"env": {"ARCH": arch}}})
        )

    fake_kernel = tmp_path / "vmlinuz"
    fake_initrd = tmp_path / "initrd"
    fake_kernel.touch()
    fake_initrd.touch()
    monkeypatch.setattr(
        "quicksand_core.qemu.image_resolver._get_quicksand_kernel",
        lambda name, arch, expected_version=None: (fake_kernel, fake_initrd),
    )

    arm_res = resolve_packaged_image(
        "demo", "quicksand-demo", images_dir, arch="arm64", require_manifest=True
    )
    assert arm_res.chain == [images_dir / "arm64" / "image.qcow2"]
    assert arm_res.config is not None
    assert arm_res.config.env == {"ARCH": "arm64"}

    amd_res = resolve_packaged_image(
        "demo", "quicksand-demo", images_dir, arch="amd64", require_manifest=True
    )
    assert amd_res.chain == [images_dir / "amd64" / "image.qcow2"]
    assert amd_res.config is not None
    assert amd_res.config.env == {"ARCH": "amd64"}

    # Layout isolation: a flat disk ignores a stale subdir manifest, and a subdir disk
    # ignores a stale root manifest.
    flat_disk = images_dir / "demo-arm64.qcow2"
    flat_disk.write_bytes(qcow2_header + b"flat-arm64")
    flat_sha = hashlib.sha256(flat_disk.read_bytes()).hexdigest()
    (images_dir / "manifest-arm64.json").write_text(
        json.dumps({"arch": "arm64", "image_sha256": flat_sha, "config": {"env": {"L": "flat"}}})
    )
    flat_res = resolve_packaged_image(
        "demo",
        "quicksand-demo",
        images_dir,
        filename="demo-{arch}.qcow2",
        arch="arm64",
        require_manifest=True,
    )
    assert flat_res.chain == [flat_disk]
    assert flat_res.config is not None
    assert flat_res.config.env == {"L": "flat"}

    (images_dir / "arm64" / "manifest.json").unlink()
    with pytest.raises(RuntimeError, match=r"missing its manifest\.json"):
        resolve_packaged_image(
            "demo", "quicksand-demo", images_dir, arch="arm64", require_manifest=True
        )


def test_dockerignore_char_class_escaping_and_unknown_posix_class():
    """Literal specials in [...] don't emit FutureWarning and unknown [:class:] raises."""
    import warnings

    from quicksand_image_tools.build import _dockerignore_pattern_to_regex

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert _dockerignore_pattern_to_regex("x[[]").match("x[")
        assert _dockerignore_pattern_to_regex("x[&&]").match("x&")
        assert _dockerignore_pattern_to_regex("x[--]").match("x-")
        assert _dockerignore_pattern_to_regex("x[~~]").match("x~")
        assert _dockerignore_pattern_to_regex("x[||]").match("x|")
        assert _dockerignore_pattern_to_regex("x[a-z]").match("xm")
    assert caught == []

    with pytest.raises(ValueError, match="Unsupported POSIX character class"):
        _dockerignore_pattern_to_regex("x[[:bogus:]]")


def test_from_docker_defers_implicit_platform_kernel_check_until_after_inspect(
    tmp_path, monkeypatch
):
    """Importing a pre-pulled foreign-arch tag without --platform checks that tag's arch kernel."""
    from quicksand_image_tools import from_docker as fd

    checked_platforms: list[str | None] = []

    def _fake_require_kernel(platform: str | None) -> str | None:
        checked_platforms.append(platform)
        if platform == "linux/amd64":
            return "0.1.0"
        raise FileNotFoundError("arm64 kernel not installed")

    monkeypatch.setattr(fd, "_require_docker", lambda: None)
    monkeypatch.setattr(fd, "_require_quicksand_kernel_package", lambda: lambda arch=None: None)
    monkeypatch.setattr(fd, "_require_quicksand_kernel", _fake_require_kernel)
    monkeypatch.setattr(fd, "_ensure_pulled", lambda *a, **kw: None)
    monkeypatch.setattr(fd, "_docker_image_id", lambda *a, **kw: "sha256:abc123")
    monkeypatch.setattr(fd, "_docker_image_arch", lambda *a, **kw: "amd64")
    monkeypatch.setattr(fd, "_docker_image_config", lambda *a, **kw: fd.ImageConfig())
    monkeypatch.setattr(
        fd,
        "_create_and_export_container",
        lambda ref, tmp, platform=None: (tmp / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        fd, "rootfs_tar_to_qcow2", lambda tar, out, log=None: out.write_bytes(b"qcow2")
    )
    monkeypatch.setattr(fd, "_is_up_to_date", lambda *a, **kw: False)

    @fd.contextlib.contextmanager
    def _fake_pin(ref, owned=False):
        yield ref

    monkeypatch.setattr(fd, "_pinned_docker_ref", _fake_pin)

    out = fd.build_image_from_docker("my-amd64-tag:latest", name="myamd64", workspace=tmp_path)
    assert out.exists()
    assert checked_platforms == ["linux/amd64"]


def test_write_text_atomic_replaces_via_temp_file(tmp_path, monkeypatch):
    """_write_text_atomic publishes via os.replace rather than truncating in-place."""
    from quicksand_image_tools import build as build_mod

    target = tmp_path / "manifest.json"
    target.write_text('{"config": {"old": true}}\n')

    replaced: list[tuple[str, str]] = []
    real_replace = build_mod.os.replace

    def _spy_replace(src, dst):
        replaced.append((str(src), str(dst)))
        return real_replace(src, dst)

    monkeypatch.setattr(build_mod.os, "replace", _spy_replace)
    build_mod._write_text_atomic(target, '{"config": {"new": true}}\n')

    assert len(replaced) == 1
    assert replaced[0][1] == str(target)
    assert replaced[0][0] != str(target)
    assert target.read_text() == '{"config": {"new": true}}\n'


def test_build_image_cache_key_honors_docker_default_platform(tmp_path, monkeypatch):
    """Changing DOCKER_DEFAULT_PLATFORM invalidates cache when platform=None."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM alpine:3.23\n")
    cache = tmp_path / "cache"
    platforms_built: list[str | None] = []

    def _fake_docker_build(df_p, build_ctx, tag, platform=None, **kw):
        platforms_built.append(platform)

    monkeypatch.setattr(build_mod.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(build_mod, "_run_docker_build", _fake_docker_build)
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, out, log=None, **kw: out.write_bytes(b"qcow2"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    monkeypatch.setenv("DOCKER_DEFAULT_PLATFORM", "linux/amd64")
    out_amd64 = build_mod.build_image(df, cache_dir=cache)

    monkeypatch.setenv("DOCKER_DEFAULT_PLATFORM", "linux/arm64")
    out_arm64 = build_mod.build_image(df, cache_dir=cache)

    assert out_amd64 != out_arm64
    assert platforms_built == ["linux/amd64", "linux/arm64"]


def test_output_lock_retries_windows_lock_contention(tmp_path, monkeypatch):
    """Windows _output_lock retries EACCES/EDEADLK contention instead of failing after 10s."""
    import errno
    import sys
    import types

    from quicksand_image_tools import build as build_mod

    attempts = {"lock": 0, "unlock": 0}

    def _fake_locking(fd, mode, nbytes):
        if mode == 2:  # LK_NBLCK
            attempts["lock"] += 1
            if attempts["lock"] < 3:
                raise OSError(errno.EACCES, "locked by another process")
        elif mode == 0:  # LK_UNLCK
            attempts["unlock"] += 1

    fake_msvcrt = types.SimpleNamespace(LK_NBLCK=2, LK_UNLCK=0, locking=_fake_locking)
    cm = build_mod._output_lock(tmp_path / "img.qcow2")
    monkeypatch.setattr(build_mod.os, "name", "nt")
    monkeypatch.setitem(sys.modules, "msvcrt", fake_msvcrt)
    monkeypatch.setattr("time.sleep", lambda _: None)

    with cm:
        pass

    assert attempts["lock"] == 3
    assert attempts["unlock"] == 1


def test_agent_source_hash_ignores_ancestor_target_directory(tmp_path, monkeypatch):
    """_agent_source_hash only excludes `target/` relative to agent_dir, not ancestor dirs."""
    from quicksand_image_tools import build as build_mod

    agent_dir = tmp_path / "target" / "quicksand-guest-agent"
    (agent_dir / "src").mkdir(parents=True)
    (agent_dir / "target").mkdir(parents=True)
    main_rs = agent_dir / "src" / "main.rs"
    main_rs.write_text("fn main() {}\n")
    (agent_dir / "target" / "ignored.o").write_bytes(b"obj")

    monkeypatch.setattr("quicksand_image_tools.get_agent_source_dir", lambda: agent_dir)
    h1 = build_mod._agent_source_hash()
    main_rs.write_text('fn main() { println!("hi"); }\n')
    h2 = build_mod._agent_source_hash()
    assert h1 != h2


@pytest.mark.parametrize("bad_name", ["my.tools", "123app", "class", "foo--bar", ""])
def test_scaffold_rejects_invalid_package_names(tmp_path, bad_name):
    from quicksand_image_tools import scaffold

    with pytest.raises(ValueError):
        scaffold(bad_name, output_dir=tmp_path / "out")


def test_qemu_hook_bundles_x86_vgabios_and_linux_display_modules(tmp_path):
    """x86_64 builds bundle vgabios-virtio.bin and Linux virtio display modules (#72)."""
    hook_path = Path(__file__).parents[2] / "packages" / "quicksand-qemu" / "hatch_build.py"
    spec = importlib.util.spec_from_file_location("qemu_build_hook", hook_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    hook = module.RuntimeBuildHook(
        root=str(tmp_path),
        config={},
        build_config=MagicMock(),
        metadata=MagicMock(),
        directory=str(tmp_path),
        target_name="wheel",
        app=MagicMock(),
    )

    fake_prefix = tmp_path / "usr"
    fake_qemu = fake_prefix / "bin" / "qemu-system-x86_64"
    fake_qemu.parent.mkdir(parents=True)
    fake_qemu.touch()

    share_dir = fake_prefix / "share" / "qemu"
    (share_dir / "keymaps").mkdir(parents=True)
    (share_dir / "keymaps" / "en-us").write_text("# keymap\n")
    for rom in ("bios-256k.bin", "linuxboot_dma.bin", "vgabios-virtio.bin"):
        (share_dir / rom).write_bytes(b"rom")

    src_modules = fake_prefix / "lib" / "x86_64-linux-gnu" / "qemu"
    src_modules.mkdir(parents=True)
    for mod in (
        "accel-tcg-x86_64.so",
        "hw-display-virtio-gpu.so",
        "hw-display-virtio-gpu-pci.so",
        "hw-display-virtio-vga.so",
        "hw-display-virtio-gpu-gl.so",
    ):
        (src_modules / mod).write_bytes(b"\x7fELF")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    bundler = MagicMock()

    with (
        patch.object(module, "_detect_native_machine", return_value="x86_64"),
        patch.object(module.platform, "system", return_value="Linux"),
    ):
        hook._bundle_qemu_data_files(bin_dir, str(fake_qemu))
        hook._bundle_qemu_modules(bin_dir, str(fake_qemu), bundler)

    assert (bin_dir / "share" / "qemu" / "vgabios-virtio.bin").is_file()
    bundled_modules = sorted(p.name for p in (bin_dir / "lib" / "qemu").glob("*.so"))
    assert bundled_modules == [
        "accel-tcg-x86_64.so",
        "hw-display-virtio-gpu-pci.so",
        "hw-display-virtio-gpu.so",
        "hw-display-virtio-vga.so",
    ]
    assert bundler.bundle_linux_module.call_count == 4


def test_build_image_rolls_back_disk_when_manifest_publish_fails(tmp_path, monkeypatch):
    """If publishing manifest_path fails, the prior qcow2 + manifest pair is preserved."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    (ctx / "Dockerfile").write_text("FROM scratch\n")
    out = tmp_path / "out" / "image.qcow2"
    manifest = tmp_path / "out" / "manifest.json"
    out.parent.mkdir()
    out.write_bytes(b"old-qcow2")
    manifest.write_text('{"arch": "amd64", "config": {"env": ["OLD=1"]}}\n')

    monkeypatch.setattr(build_mod, "_run_docker_build", lambda *a, **kw: None)
    monkeypatch.setattr(build_mod, "_inspect_oci_config", lambda *a, **kw: {"env": ["NEW=1"]})
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, target, log=None, min_fs_size_mb=None: target.write_bytes(b"new-qcow2"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    real_replace = build_mod.os.replace

    def _fail_manifest_replace(src, dst):
        if Path(dst) == manifest:
            raise OSError("simulated manifest publish failure")
        return real_replace(src, dst)

    monkeypatch.setattr(build_mod.os, "replace", _fail_manifest_replace)

    with pytest.raises(OSError, match="simulated manifest publish failure"):
        build_mod.build_image(
            ctx,
            output_path=out,
            manifest_path=manifest,
            platform="linux/amd64",
            force=True,
        )

    assert out.read_bytes() == b"old-qcow2"
    assert '"OLD=1"' in manifest.read_text()
    assert sorted(p.name for p in out.parent.iterdir()) == ["image.qcow2", "manifest.json"]


def test_stage_build_context_copies_directory_xattrs_before_chmod(tmp_path, monkeypatch):
    """_stage_build_context preserves user.* directory xattrs bottom-up before applying modes."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    sub = ctx / "dir"
    sub.mkdir(parents=True)
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\n")
    (sub / "f.txt").write_text("hi\n")

    recorded: list[tuple[Path, str, bytes]] = []
    monkeypatch.setattr(
        build_mod.os,
        "listxattr",
        lambda p, follow_symlinks=False: ["user.tag", "system.ignored"] if Path(p) == sub else [],
        raising=False,
    )
    monkeypatch.setattr(
        build_mod.os,
        "getxattr",
        lambda p, name, follow_symlinks=False: b"val",
        raising=False,
    )
    monkeypatch.setattr(
        build_mod.os,
        "setxattr",
        lambda p, name, val, follow_symlinks=False: recorded.append((Path(p), name, val)),
        raising=False,
    )

    dest = tmp_path / "staged"
    build_mod._stage_build_context(ctx, dest, dockerfile=df, extra_context_files={})
    assert recorded == [(dest / "dir", "user.tag", b"val")]


def test_build_image_rejects_overlapping_manifest_path(tmp_path):
    """manifest_path overlapping output_path or its .buildhash raises without modifying files."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    (ctx / "Dockerfile").write_text("FROM scratch\n")
    out = tmp_path / "out" / "image.qcow2"
    sidecar = out.with_name(out.name + ".buildhash")
    out.parent.mkdir()
    out.write_bytes(b"real-qcow2")
    sidecar.write_text("cached-hash\n")

    for bad_manifest in (out, sidecar):
        with pytest.raises(ValueError, match="must not overlap"):
            build_mod.build_image(
                ctx, output_path=out, manifest_path=bad_manifest, platform="linux/amd64"
            )

    assert out.read_bytes() == b"real-qcow2"
    assert sidecar.read_text() == "cached-hash\n"


def test_parse_boot_sub_phases_recognizes_quicksand_init():
    """Sandbox._parse_boot_sub_phases populates kernel/init breakdown for quicksand-init logs."""
    from quicksand_core import Sandbox
    from quicksand_core.sandbox._sandbox import BootTiming

    timing = BootTiming(
        connect_agent_s=1.5,
        console_log=(
            "[    0.400000] Run /init as init process\n"
            "quicksand-init starting\n"
            "starting guest agent\n"
        ),
    )
    Sandbox._parse_boot_sub_phases(timing)
    assert timing.kernel_boot_s == 0.4
    assert timing.agent_startup_s is not None


def test_python_index_redactions_scrub_path_tokenized_urls(monkeypatch):
    """Forwarded index URLs with path tokens (no userinfo/query) are redacted to host-only."""
    from quicksand_image_tools import build as build_mod

    for var in build_mod._PYTHON_INDEX_VARIABLES:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv(
        "PIP_EXTRA_INDEX_URL",
        "https://dl.cloudsmith.io/SECRET_ENTITLEMENT_TOKEN/org/repo/python/simple/",
    )

    redactions = build_mod._python_index_redactions()
    for line in (
        "Looking in indexes: https://pypi.org/simple, "
        "https://dl.cloudsmith.io/SECRET_ENTITLEMENT_TOKEN/org/repo/python/simple",
        "Retrying (Retry(total=4)) after connection broken: "
        "/SECRET_ENTITLEMENT_TOKEN/org/repo/python/simple/pkg/",
        "Downloading https://dl.cloudsmith.io/SECRET_ENTITLEMENT_TOKEN/org/repo/python/files/pkg.whl",
    ):
        for secret, repl in redactions:
            line = line.replace(secret, repl)
        assert "SECRET_ENTITLEMENT_TOKEN" not in line


def test_stage_build_context_rejects_dockerignore_override(tmp_path):
    """extra_context_files cannot override .dockerignore or <dockerfile>.dockerignore."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\n")

    for bad_name in (".dockerignore", "Dockerfile.dockerignore"):
        with pytest.raises(ValueError, match="cannot override the active ignore file"):
            build_mod._stage_build_context(
                ctx, tmp_path / "out", dockerfile=df, extra_context_files={bad_name: b""}
            )


def test_resolve_packaged_image_checks_standalone_qcow2_and_manifest_sha256(tmp_path, monkeypatch):
    """resolve_packaged_image rejects backing-file qcow2s and disk/manifest sha256 mismatches."""
    import json
    import struct

    from quicksand_core.qemu import image_resolver as ir

    images_dir = tmp_path / "images"
    images_dir.mkdir()
    disk = images_dir / "demo-amd64.qcow2"
    # Minimal valid standalone qcow2 header (no backing file, no external data file).
    standalone_hdr = bytearray(104)
    standalone_hdr[0:4] = b"QFI\xfb"
    struct.pack_into(">I", standalone_hdr, 4, 3)  # version 3
    disk.write_bytes(bytes(standalone_hdr))
    (images_dir / "manifest.json").write_text(
        json.dumps({"arch": "amd64", "image_sha256": "0" * 64, "config": {}})
    )

    monkeypatch.setattr(
        ir, "_get_quicksand_kernel", lambda name, arch: (tmp_path / "vmlinuz", tmp_path / "initrd")
    )

    with pytest.raises(RuntimeError, match="does not match manifest"):
        ir.resolve_packaged_image("demo", "quicksand-demo", images_dir, arch="amd64")

    # Write a qcow2 header with a non-zero backing_file_offset -> rejected before manifest check.
    backing_hdr = bytearray(standalone_hdr)
    struct.pack_into(">Q", backing_hdr, 8, 104)  # backing_file_offset
    struct.pack_into(">I", backing_hdr, 16, 4)  # backing_file_size
    disk.write_bytes(bytes(backing_hdr) + b"base")

    with pytest.raises(ValueError, match="backing"):
        ir.resolve_packaged_image("demo", "quicksand-demo", images_dir, arch="amd64")

    # OSError during sha256 verification must propagate, not fall back to empty config.
    disk.write_bytes(bytes(standalone_hdr))
    monkeypatch.setattr(
        ir,
        "_verify_packaged_image_sha256",
        lambda *a, **kw: (_ for _ in ()).throw(OSError("disk I/O error")),
    )
    with pytest.raises(OSError, match="disk I/O error"):
        ir.resolve_packaged_image("demo", "quicksand-demo", images_dir, arch="amd64")


def test_build_image_rebuilds_when_cached_disk_bytes_are_replaced(tmp_path, monkeypatch):
    """Replacing a cached qcow2 while keeping .buildhash rebuilds instead of blessing it."""
    import json

    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    (ctx / "Dockerfile").write_text("FROM scratch\n")
    out = tmp_path / "out" / "image.qcow2"
    manifest = tmp_path / "out" / "manifest.json"
    build_calls = 0

    def _fake_docker_build(*a, **kw):
        nonlocal build_calls
        build_calls += 1

    monkeypatch.setattr(build_mod, "_run_docker_build", _fake_docker_build)
    monkeypatch.setattr(build_mod, "_inspect_oci_config", lambda *a, **kw: {"env": ["OK=1"]})
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, target, log=None, min_fs_size_mb=None: target.write_bytes(b"good-qcow2"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    build_mod.build_image(ctx, output_path=out, manifest_path=manifest, platform="linux/amd64")
    assert build_calls == 1
    orig_sha = json.loads(manifest.read_text())["image_sha256"]

    # Tamper with the cached qcow2 while leaving .buildhash and manifest intact.
    out.write_bytes(b"tampered-qcow2")
    build_mod.build_image(ctx, output_path=out, manifest_path=manifest, platform="linux/amd64")
    assert build_calls == 2
    assert out.read_bytes() == b"good-qcow2"
    assert json.loads(manifest.read_text())["image_sha256"] == orig_sha


def test_resolve_packaged_image_verifies_sha256_even_with_malformed_oci_config(
    tmp_path, monkeypatch
):
    """A malformed OCI config in manifest.json cannot bypass image_sha256 verification."""
    import json
    import struct

    from quicksand_core.qemu import image_resolver as ir

    images_dir = tmp_path / "images"
    images_dir.mkdir()
    disk = images_dir / "demo-amd64.qcow2"
    hdr = bytearray(104)
    hdr[0:4] = b"QFI\xfb"
    struct.pack_into(">I", hdr, 4, 3)
    disk.write_bytes(bytes(hdr))
    (images_dir / "manifest.json").write_text(
        json.dumps({"arch": "amd64", "image_sha256": "0" * 64, "config": {"env": 12345}})
    )

    monkeypatch.setattr(
        ir, "_get_quicksand_kernel", lambda name, arch: (tmp_path / "vmlinuz", tmp_path / "initrd")
    )
    with pytest.raises(RuntimeError, match="does not match manifest"):
        ir.resolve_packaged_image("demo", "quicksand-demo", images_dir, arch="amd64")


def test_scaffold_rejects_stdlib_and_legacy_subcommand_names(tmp_path):
    """scaffold() rejects stdlib module names (e.g. email) and legacy base/overlay names."""
    from quicksand_image_tools.scaffold import scaffold

    with pytest.raises(ValueError, match="standard library"):
        scaffold("email", output_dir=tmp_path / "email")
    for legacy in ("base", "overlay"):
        with pytest.raises(ValueError, match="removed"):
            scaffold(legacy, output_dir=tmp_path / legacy)


def test_reject_ignore_file_overrides_handles_symlinked_dockerfile(tmp_path):
    """Symlinked Dockerfile -> recipes/base blocks both lexical and resolved ignore files."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    (ctx / "recipes").mkdir(parents=True)
    target = ctx / "recipes" / "base"
    target.write_text("FROM scratch\n")
    link = ctx / "Dockerfile"
    link.symlink_to(target)

    for blocked in ("Dockerfile.dockerignore", "recipes/base.dockerignore"):
        with pytest.raises(ValueError, match="cannot override the active ignore file"):
            build_mod._reject_ignore_file_overrides(ctx, link, {blocked: b""})


def test_build_image_in_context_manifest_with_default_cache_does_not_false_mutate(
    tmp_path, monkeypatch
):
    """Staging an in-context manifest does not trigger mid-build mutation retries."""
    import json

    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\n")
    cache_dir = tmp_path / "cache"
    manifest = ctx / "manifest.json"
    build_calls = 0

    def _fake_docker_build(*a, **kw):
        nonlocal build_calls
        build_calls += 1

    monkeypatch.setattr(build_mod, "_run_docker_build", _fake_docker_build)
    monkeypatch.setattr(build_mod, "_inspect_oci_config", lambda *a, **kw: {"env": ["A=1"]})
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, target, log=None, min_fs_size_mb=None: target.write_bytes(b"qcow2"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    out = build_mod.build_image(
        df, cache_dir=cache_dir, manifest_path=manifest, platform="linux/amd64"
    )
    assert build_calls == 1
    assert out.is_file()
    assert json.loads(manifest.read_text())["config"]["env"] == ["A=1"]


def test_build_image_rejects_unsupported_guest_platforms(tmp_path, monkeypatch):
    """Raw build_image() rejects unsupported OS/arch platforms before invoking Docker."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\n")
    monkeypatch.setattr(build_mod.shutil, "which", lambda cmd: "/usr/bin/docker")
    monkeypatch.setattr(
        build_mod,
        "_run_docker_build",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("Docker must not be invoked")),
    )

    for bad_platform in ("linux/s390x", "windows/amd64", "darwin/arm64"):
        with pytest.raises(ValueError, match="Unsupported guest"):
            build_mod.build_image(df, cache_dir=tmp_path / "cache", platform=bad_platform)

    monkeypatch.setenv("DOCKER_DEFAULT_PLATFORM", "linux/s390x")
    with pytest.raises(ValueError, match="Unsupported guest"):
        build_mod.build_image(df, cache_dir=tmp_path / "cache")


def test_load_packaged_image_config_retries_full_manifest_on_concurrent_swap(tmp_path, monkeypatch):
    """Concurrent publish swap reloads both digest and OCI config from the new manifest."""
    import hashlib
    import json

    from quicksand_core.qemu import image_resolver as ir

    ir._VERIFIED_PACKAGED_DIGESTS.clear()
    images_dir = tmp_path / "images"
    images_dir.mkdir()
    disk = images_dir / "demo-amd64.qcow2"
    disk.write_bytes(b"new-generation-disk")
    new_sha = hashlib.sha256(b"new-generation-disk").hexdigest()

    manifest = images_dir / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "arch": "amd64",
                "image_sha256": "0" * 64,
                "config": {"env": {"GEN": "old"}, "workdir": "/old"},
            }
        )
    )

    orig_verify = ir._verify_packaged_image_sha256
    calls = 0

    def _swap_during_first_verify(image_path, expected_sha):
        nonlocal calls
        calls += 1
        actual = orig_verify(image_path, expected_sha)
        if calls == 1:
            manifest.write_text(
                json.dumps(
                    {
                        "arch": "amd64",
                        "image_sha256": new_sha,
                        "config": {"env": {"GEN": "new"}, "workdir": "/new"},
                    }
                )
            )
        return actual

    monkeypatch.setattr(ir, "_verify_packaged_image_sha256", _swap_during_first_verify)
    cfg = ir._load_packaged_image_config(images_dir, arch="amd64", image_path=disk)
    assert calls == 2
    assert cfg.env == {"GEN": "new"}
    assert cfg.workdir == "/new"


def test_resolve_packaged_image_caches_verified_sha256_until_file_changes(tmp_path, monkeypatch):
    """Second resolve of an unchanged packaged qcow2 does not re-hash; modifying it does."""
    import hashlib
    import json
    import struct

    from quicksand_core.qemu import image_resolver as ir

    ir._VERIFIED_PACKAGED_DIGESTS.clear()
    images_dir = tmp_path / "images"
    images_dir.mkdir()
    disk = images_dir / "demo-amd64.qcow2"
    hdr = bytearray(104)
    hdr[0:4] = b"QFI\xfb"
    struct.pack_into(">I", hdr, 4, 3)
    disk.write_bytes(bytes(hdr))
    sha = hashlib.sha256(bytes(hdr)).hexdigest()
    (images_dir / "manifest.json").write_text(
        json.dumps({"arch": "amd64", "image_sha256": sha, "config": {}})
    )
    monkeypatch.setattr(
        ir, "_get_quicksand_kernel", lambda name, arch: (tmp_path / "vmlinuz", tmp_path / "initrd")
    )

    hash_calls = 0
    orig_file_digest = hashlib.file_digest

    def _counting_digest(fileobj, digest):
        nonlocal hash_calls
        hash_calls += 1
        return orig_file_digest(fileobj, digest)

    monkeypatch.setattr(ir.hashlib, "file_digest", _counting_digest)

    ir.resolve_packaged_image("demo", "quicksand-demo", images_dir, arch="amd64")
    ir.resolve_packaged_image("demo", "quicksand-demo", images_dir, arch="amd64")
    assert hash_calls == 1

    # Modifying the disk changes its stat identity and must trigger re-hashing.
    disk.write_bytes(bytes(hdr) + b"extra")
    with pytest.raises(RuntimeError, match="does not match manifest"):
        ir.resolve_packaged_image("demo", "quicksand-demo", images_dir, arch="amd64")
    assert hash_calls >= 2


@pytest.mark.asyncio
async def test_sandbox_start_guards_shipped_desktop_wait_for_restored_save(tmp_path, monkeypatch):
    """Restoring a desktop save waits for Xfce only when /etc/quicksand/boot emits the marker."""
    from types import SimpleNamespace

    from quicksand_core._types import ResolvedImage
    from quicksand_core.sandbox._sandbox import Sandbox

    sb = Sandbox(image="ubuntu-desktop", enable_display=True)
    save_resolved = ResolvedImage(
        name="ubuntu-desktop",
        chain=[tmp_path / "base.qcow2", tmp_path / "overlay-001.qcow2"],
        kernel=tmp_path / "vmlinuz",
        initrd=tmp_path / "initrd",
        pristine=True,
        source="package",
        base_chain_len=1,
    )

    monkeypatch.setattr(sb, "_resolve_image", lambda: setattr(sb, "_image", save_resolved))
    monkeypatch.setattr(sb, "_detect_accelerator", lambda: None)
    monkeypatch.setattr(sb, "_load_runtime", lambda: None)
    monkeypatch.setattr(sb, "_setup_disk", lambda: None)
    monkeypatch.setattr(sb, "_launch_process", lambda: None)

    async def _noop(*a, **kw):
        return None

    monkeypatch.setattr(sb, "_connect_to_guest_agent", _noop)
    monkeypatch.setattr(sb, "_get_console_output", lambda max_bytes=16000: "")
    monkeypatch.setattr(sb, "_parse_boot_sub_phases", lambda timing: None)
    monkeypatch.setattr(sb, "_connect_to_qmp", _noop)
    monkeypatch.setattr(sb, "_verify_live_base_after_boot", lambda: None)
    monkeypatch.setattr(sb, "_post_boot_setup", _noop)

    seen_cmds: list[str] = []

    async def _capture_exec(cmd, *a, **kw):
        seen_cmds.append(cmd)
        return SimpleNamespace(exit_code=0, stdout="", stderr="")

    monkeypatch.setattr(sb, "execute", _capture_exec)
    await sb.start()
    assert len(seen_cmds) == 1
    assert "[ -f /etc/quicksand/boot ] && [ -x /etc/quicksand/boot ]" in seen_cmds[0]
    assert "grep -q /run/quicksand/desktop-ready /etc/quicksand/boot" in seen_cmds[0]
    assert "__QUICKSAND_DESKTOP_WAIT_SKIPPED__" in seen_cmds[0]
    assert "while [ ! -f /run/quicksand/desktop-ready ]" in seen_cmds[0]


def test_resolve_packaged_image_retries_when_disk_replaced_mid_hash(tmp_path, monkeypatch):
    """Disk replacement mid-hash triggers a full retry and records verified stats."""
    import hashlib
    import json
    import struct

    from quicksand_core.qemu import image_resolver as ir

    ir._VERIFIED_PACKAGED_DIGESTS.clear()
    images_dir = tmp_path / "images"
    images_dir.mkdir()
    disk = images_dir / "demo-amd64.qcow2"
    hdr1 = bytearray(104)
    hdr1[0:4] = b"QFI\xfb"
    struct.pack_into(">I", hdr1, 4, 3)
    hdr2 = bytes(hdr1) + b"gen2"
    disk.write_bytes(bytes(hdr1))
    sha1 = hashlib.sha256(bytes(hdr1)).hexdigest()
    sha2 = hashlib.sha256(hdr2).hexdigest()
    manifest = images_dir / "manifest.json"
    manifest.write_text(
        json.dumps({"arch": "amd64", "image_sha256": sha1, "config": {"env": {"GEN": "1"}}})
    )
    monkeypatch.setattr(
        ir, "_get_quicksand_kernel", lambda name, arch: (tmp_path / "vmlinuz", tmp_path / "initrd")
    )

    orig_digest = hashlib.file_digest
    swapped = False

    def _swap_after_first_read(fh, alg):
        nonlocal swapped
        res = orig_digest(fh, alg)
        if not swapped:
            swapped = True
            disk.write_bytes(hdr2)
            manifest.write_text(
                json.dumps({"arch": "amd64", "image_sha256": sha2, "config": {"env": {"GEN": "2"}}})
            )
        return res

    monkeypatch.setattr(ir.hashlib, "file_digest", _swap_after_first_read)
    resolved = ir.resolve_packaged_image("demo", "quicksand-demo", images_dir, arch="amd64")
    assert swapped
    assert resolved.config is not None
    assert resolved.config.env == {"GEN": "2"}
    assert resolved.verified_base_stats is not None
    assert disk in resolved.verified_base_stats


def test_resolve_packaged_image_require_manifest_rejects_legacy_disk(tmp_path, monkeypatch):
    """require_manifest=True rejects a disk without manifest.json (legacy pre-pristine artifact)."""
    import struct

    from quicksand_core.qemu import image_resolver as ir

    images_dir = tmp_path / "images"
    images_dir.mkdir()
    disk = images_dir / "ubuntu-24.04-amd64.qcow2"
    hdr = bytearray(104)
    hdr[0:4] = b"QFI\xfb"
    struct.pack_into(">I", hdr, 4, 3)
    disk.write_bytes(bytes(hdr))
    monkeypatch.setattr(
        ir, "_get_quicksand_kernel", lambda name, arch: (tmp_path / "vmlinuz", tmp_path / "initrd")
    )

    with pytest.raises(RuntimeError, match=r"missing its manifest\.json"):
        ir.resolve_packaged_image(
            "ubuntu",
            "quicksand-ubuntu",
            images_dir,
            arch="amd64",
            filename="ubuntu-24.04-{arch}.qcow2",
            require_manifest=True,
        )

    # Custom providers (require_manifest=False default) still succeed without a manifest.
    resolved = ir.resolve_packaged_image(
        "ubuntu",
        "quicksand-ubuntu",
        images_dir,
        arch="amd64",
        filename="ubuntu-24.04-{arch}.qcow2",
    )
    assert resolved.chain == [disk]


def test_stage_wheel_image_isolates_snapshot_from_subsequent_overwrites(tmp_path, monkeypatch):
    """stage_wheel_image captures an isolated pair so later overwrites cannot mix disk/manifest."""
    import json
    import logging
    import shutil

    from quicksand_image_tools import build as build_mod
    from quicksand_image_tools.build_utils import stage_wheel_image

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\n")
    images_dir = tmp_path / "pkg" / "images"
    image_path = images_dir / "demo-amd64.qcow2"
    manifest_path = images_dir / "manifest-amd64.json"

    monkeypatch.setattr(build_mod, "_run_docker_build", lambda *a, **kw: None)
    monkeypatch.setattr(build_mod, "_inspect_oci_config", lambda *a, **kw: {"env": {"V": "1"}})
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, target, log=None, min_fs_size_mb=None: target.write_bytes(b"gen1-qcow2"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

    build_data: dict = {}
    snap_dir = stage_wheel_image(
        build_data,
        pkg_under="quicksand_demo",
        dockerfile=df,
        image_path=image_path,
        manifest_path=manifest_path,
        platform="linux/amd64",
        log=logging.getLogger("test"),
    )
    try:
        force_include = build_data["force_include"]
        snap_paths = {v: Path(k) for k, v in force_include.items()}
        snap_disk = snap_paths["quicksand_demo/images/demo-amd64.qcow2"]
        snap_manifest = snap_paths["quicksand_demo/images/manifest.json"]
        assert snap_disk.parent == snap_dir
        assert snap_manifest.parent == snap_dir

        # Simulate a concurrent overlapping rebuild replacing the live outputs via atomic replace.
        tmp_new_disk = image_path.with_suffix(".new")
        tmp_new_disk.write_bytes(b"gen2-qcow2")
        tmp_new_disk.replace(image_path)
        tmp_new_manifest = manifest_path.with_suffix(".new")
        tmp_new_manifest.write_text(json.dumps({"image_sha256": "f" * 64, "config": {}}))
        tmp_new_manifest.replace(manifest_path)

        # Snapshot still has the exact consistent gen1 pair!
        assert snap_disk.read_bytes() == b"gen1-qcow2"
        assert json.loads(snap_manifest.read_text())["config"]["env"] == {"V": "1"}
    finally:
        shutil.rmtree(snap_dir, ignore_errors=True)


def test_stage_build_context_materializes_external_dockerignore_symlink(tmp_path):
    """External .dockerignore symlink is materialized in staging and hashed by bytes."""
    from quicksand_image_tools import build as build_mod

    outside = tmp_path / "shared.dockerignore"
    outside.write_text("secret.txt\n")
    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\n")
    link = ctx / ".dockerignore"
    link.symlink_to(Path("..") / "shared.dockerignore")
    assert link.read_text() == "secret.txt\n"

    h1 = build_mod._context_hash(ctx, dockerfile=df, platform="linux/amd64")
    outside.write_text("# comment edit leaving selected files unchanged\nsecret.txt\n")
    h2 = build_mod._context_hash(ctx, dockerfile=df, platform="linux/amd64")
    assert h1 != h2

    staged = tmp_path / "staged"
    build_mod._stage_build_context(
        ctx, staged, dockerfile=df, extra_context_files={"secret.txt": b"x"}
    )
    staged_ignore = staged / ".dockerignore"
    assert not staged_ignore.is_symlink()
    assert (
        staged_ignore.read_text() == "# comment edit leaving selected files unchanged\nsecret.txt\n"
    )


def test_scaffold_strips_local_and_dev_version_suffixes(tmp_path, monkeypatch):
    """scaffold() emits valid PEP 440 ranges that satisfy installed prereleases and strip +local."""
    import importlib.metadata

    from quicksand_image_tools.scaffold import scaffold

    fake_versions = {
        "quicksand-core": "0.14.4+g1a2b3c",
        "quicksand-kernel": "0.1.0.dev0",
        "quicksand-image-tools": "1.2.3rc1",
    }
    monkeypatch.setattr(importlib.metadata, "version", lambda name: fake_versions[name])
    dest = scaffold("quicksand-demo", output_dir=tmp_path / "quicksand-demo")
    pyproject = (dest / "pyproject.toml").read_text()
    assert '"quicksand-core>=0.14.4,<0.15.0"' in pyproject
    assert '"quicksand-kernel>=0.1.0.dev0,<0.2.0"' in pyproject
    assert '"quicksand-image-tools>=1.2.3.dev0,<2.0.0"' in pyproject


def test_build_image_rejects_overlapping_snapshot_dir_without_deleting_output(
    tmp_path, monkeypatch
):
    """snapshot_dir overlapping output_path or manifest_path fails before touching artifacts."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\n")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    out = out_dir / "image.qcow2"
    manifest = out_dir / "manifest.json"
    out.write_bytes(b"existing-disk")
    manifest.write_text('{"config": {}}')

    monkeypatch.setattr(build_mod.shutil, "which", lambda cmd: "/usr/bin/docker")
    with pytest.raises(ValueError, match="snapshot_dir"):
        build_mod.build_image(
            df,
            output_path=out,
            manifest_path=manifest,
            snapshot_dir=out_dir,
            platform="linux/amd64",
        )
    assert out.read_bytes() == b"existing-disk"
    assert manifest.read_text() == '{"config": {}}'


def test_require_manifest_rejects_corrupt_wrong_arch_and_missing_digest(tmp_path, monkeypatch):
    """require_manifest=True fails on truncated JSON, wrong arch, or missing image_sha256."""
    import json
    import struct

    from quicksand_core.qemu import image_resolver as ir

    images_dir = tmp_path / "images"
    images_dir.mkdir()
    disk = images_dir / "demo-amd64.qcow2"
    hdr = bytearray(104)
    hdr[0:4] = b"QFI\xfb"
    struct.pack_into(">I", hdr, 4, 3)
    disk.write_bytes(bytes(hdr))
    manifest = images_dir / "manifest.json"
    monkeypatch.setattr(
        ir, "_get_quicksand_kernel", lambda name, arch: (tmp_path / "vmlinuz", tmp_path / "initrd")
    )

    manifest.write_text("{truncated")
    with pytest.raises(RuntimeError, match="unreadable or corrupt"):
        ir.resolve_packaged_image(
            "demo", "quicksand-demo", images_dir, arch="amd64", require_manifest=True
        )

    manifest.write_text(json.dumps({"arch": "arm64", "image_sha256": "0" * 64, "config": {}}))
    with pytest.raises(RuntimeError, match="declared for arch"):
        ir.resolve_packaged_image(
            "demo", "quicksand-demo", images_dir, arch="amd64", require_manifest=True
        )

    manifest.write_text(json.dumps({"arch": "amd64", "config": {}}))
    with pytest.raises(RuntimeError, match="missing required image_sha256"):
        ir.resolve_packaged_image(
            "demo", "quicksand-demo", images_dir, arch="amd64", require_manifest=True
        )

    # Non-dict "config" (e.g. list) with matching digest must fail strict validation.
    import hashlib

    good_sha = hashlib.sha256(bytes(hdr)).hexdigest()
    manifest.write_text(json.dumps({"arch": "amd64", "image_sha256": good_sha, "config": []}))
    with pytest.raises(RuntimeError, match="missing a valid 'config' object"):
        ir.resolve_packaged_image(
            "demo", "quicksand-demo", images_dir, arch="amd64", require_manifest=True
        )

    # Missing "config" key entirely must also fail strict validation.
    manifest.write_text(json.dumps({"arch": "amd64", "image_sha256": good_sha}))
    with pytest.raises(RuntimeError, match="missing a valid 'config' object"):
        ir.resolve_packaged_image(
            "demo", "quicksand-demo", images_dir, arch="amd64", require_manifest=True
        )

    # qcow2 with backing_file header must fail during digest verification on the same open fd.
    backing_hdr = bytearray(hdr)
    struct.pack_into(">QI", backing_hdr, 8, 1024, 16)
    disk.write_bytes(bytes(backing_hdr))
    backing_sha = hashlib.sha256(bytes(backing_hdr)).hexdigest()
    manifest.write_text(json.dumps({"arch": "amd64", "image_sha256": backing_sha, "config": {}}))
    with pytest.raises(ValueError, match="backing_file"):
        ir.resolve_packaged_image(
            "demo", "quicksand-demo", images_dir, arch="amd64", require_manifest=True
        )
    disk.write_bytes(bytes(hdr))

    # Arch-specific manifest-arm64.json declaring wrong arch must also fail.
    manifest.unlink()
    arm_disk = images_dir / "demo-arm64.qcow2"
    arm_disk.write_bytes(bytes(hdr))
    (images_dir / "manifest-arm64.json").write_text(
        json.dumps({"arch": "amd64", "image_sha256": good_sha, "config": {}})
    )
    with pytest.raises(RuntimeError, match="declared for arch"):
        ir.resolve_packaged_image(
            "demo", "quicksand-demo", images_dir, arch="arm64", require_manifest=True
        )


def test_scaffold_rejects_windows_reserved_names_and_requires_manifest(tmp_path):
    """scaffold() rejects Windows device names and enables require_manifest=True."""
    from quicksand_image_tools.scaffold import scaffold

    for reserved in ("con", "aux", "prn", "nul", "com1", "lpt9"):
        with pytest.raises(ValueError, match="Windows-reserved"):
            scaffold(reserved, output_dir=tmp_path / f"out-{reserved}")

    dest = scaffold("quicksand-demo", output_dir=tmp_path / "quicksand-demo")
    init_text = (dest / "quicksand_demo" / "__init__.py").read_text()
    assert "require_manifest=True" in init_text


def test_build_image_snapshot_uses_own_manifest_payload_under_shared_manifest_path(
    tmp_path, monkeypatch
):
    """snapshot_dir gets THIS build's manifest even if another build overwrites manifest_path."""
    import hashlib
    import json

    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\n")
    out_a = tmp_path / "out-amd64.qcow2"
    shared_manifest = tmp_path / "manifest.json"
    snap_a = tmp_path / "snap-a"

    monkeypatch.setattr(build_mod.shutil, "which", lambda cmd: "/usr/bin/docker")
    monkeypatch.setattr(build_mod, "_run_docker_build", lambda *a, **kw: None)
    monkeypatch.setattr(build_mod, "_inspect_oci_config", lambda *a, **kw: {"env": {"ARCH": "a"}})
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, **kw: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)
    monkeypatch.setattr(
        build_mod,
        "rootfs_tar_to_qcow2",
        lambda tar, out, **kw: out.write_bytes(b"disk-a-bytes"),
    )

    orig_replace = build_mod.os.replace

    def _clobber_shared_manifest(src, dst):
        orig_replace(src, dst)
        if Path(dst) == shared_manifest:
            # Simulate concurrent build B overwriting the shared manifest_path before A snapshots.
            shared_manifest.write_text(
                json.dumps(
                    {"arch": "arm64", "image_sha256": "b" * 64, "config": {"env": {"B": "1"}}}
                )
            )

    monkeypatch.setattr(build_mod.os, "replace", _clobber_shared_manifest)

    build_mod.build_image(
        df,
        output_path=out_a,
        manifest_path=shared_manifest,
        snapshot_dir=snap_a,
        platform="linux/amd64",
    )
    snap_manifest = json.loads((snap_a / "manifest.json").read_text())
    expected_sha = hashlib.sha256(b"disk-a-bytes").hexdigest()
    assert snap_manifest["arch"] == "amd64"
    assert snap_manifest["image_sha256"] == expected_sha
    assert snap_manifest["config"] == {"env": {"ARCH": "a"}}


def test_uvr_hooks_validate_wheel_sizes_rejects_oversized_github_asset(tmp_path):
    """_validate_wheel_sizes fails before publication when a wheel meets/exceeds the asset limit."""
    import uvr_hooks

    ok_whl = tmp_path / "quicksand_alpine-0.1.0-py3-none-manylinux_2_17_x86_64.whl"
    ok_whl.write_bytes(b"x" * 100)
    uvr_hooks._validate_wheel_sizes(tmp_path, max_bytes=1024)

    big_whl = tmp_path / "quicksand_cua-0.1.0-py3-none-manylinux_2_17_x86_64.whl"
    big_whl.write_bytes(b"x" * 1024)
    with pytest.raises(RuntimeError, match="exceed GitHub Release asset limit"):
        uvr_hooks._validate_wheel_sizes(tmp_path, max_bytes=1024)


def test_canonical_lock_key_and_overlap_guard_handle_case_aliases(tmp_path, monkeypatch):
    """_canonical_lock_key and _same_path_or_entry coalesce case-aliased paths."""
    from quicksand_image_tools import build as build_mod

    lower_dir = tmp_path / "images"
    lower_dir.mkdir()
    disk = lower_dir / "root.qcow2"
    disk.write_bytes(b"cached-disk")
    upper_alias = tmp_path / "IMAGES" / "root.qcow2"

    # On case-insensitive FS (default macOS/Windows), upper_alias refers to the exact same file.
    if upper_alias.exists() and build_mod.os.path.samefile(disk, upper_alias):
        assert build_mod._canonical_lock_key(disk) == build_mod._canonical_lock_key(upper_alias)
        assert build_mod._same_path_or_entry(disk, upper_alias)
        # Also before a file exists under the same directory:
        assert build_mod._canonical_lock_key(lower_dir / "new.qcow2") == (
            build_mod._canonical_lock_key(tmp_path / "IMAGES" / "NEW.qcow2")
        )
    else:
        # On case-sensitive Linux, verify Darwin canonicalization logic directly.
        monkeypatch.setattr(build_mod.sys, "platform", "darwin")
        assert build_mod._canonical_lock_key(lower_dir / "new.qcow2") == (
            build_mod._canonical_lock_key(lower_dir / "NEW.qcow2")
        )
        assert build_mod._same_path_or_entry(lower_dir / "new.qcow2", lower_dir / "NEW.qcow2")


def test_build_image_reusing_snapshot_dir_with_hardlink_succeeds(tmp_path, monkeypatch):
    """Reusing a distinct snapshot_dir whose entry is hard-linked to output_path succeeds."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\n")
    out = tmp_path / "out" / "image.qcow2"
    manifest = tmp_path / "out" / "manifest.json"
    snap = tmp_path / "snap"

    monkeypatch.setattr(build_mod.shutil, "which", lambda cmd: "/usr/bin/docker")
    monkeypatch.setattr(build_mod, "_run_docker_build", lambda *a, **kw: None)
    monkeypatch.setattr(build_mod, "_inspect_oci_config", lambda *a, **kw: {"env": {"V": "1"}})
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, **kw: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)
    gen = {"n": 0}

    def _fake_qcow2(tar, dst, **kw):
        gen["n"] += 1
        dst.write_bytes(f"gen-{gen['n']}".encode())

    monkeypatch.setattr(build_mod, "rootfs_tar_to_qcow2", _fake_qcow2)

    # First build creates hard link snap/image.qcow2 -> out/image.qcow2.
    build_mod.build_image(
        df, output_path=out, manifest_path=manifest, snapshot_dir=snap, platform="linux/amd64"
    )
    assert (snap / "image.qcow2").read_bytes() == b"gen-1"

    # Second build (cache hit) reusing the same distinct snapshot_dir must NOT fail overlap check.
    build_mod.build_image(
        df, output_path=out, manifest_path=manifest, snapshot_dir=snap, platform="linux/amd64"
    )
    assert (snap / "image.qcow2").read_bytes() == b"gen-1"

    # Forced rebuild reusing the same distinct snapshot_dir must also succeed and refresh snapshot.
    build_mod.build_image(
        df,
        output_path=out,
        manifest_path=manifest,
        snapshot_dir=snap,
        platform="linux/amd64",
        force=True,
    )
    assert (snap / "image.qcow2").read_bytes() == b"gen-2"


def test_build_image_excludes_in_context_cache_dir_even_with_explicit_output(tmp_path, monkeypatch):
    """In-context --cache-dir is excluded from staged Docker context even when -o is passed."""
    from quicksand_image_tools import build as build_mod

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    df = ctx / "Dockerfile"
    df.write_text("FROM scratch\nCOPY . /app\n")
    cache_dir = ctx / "cache"
    cache_dir.mkdir()
    (cache_dir / "old-cached.qcow2").write_bytes(b"stale-cached-disk")
    out = tmp_path / "out.qcow2"

    seen_context_files: list[str] = []

    def _capture_docker_build(eff_df, build_ctx, tag, **kw):
        seen_context_files.extend(
            p.relative_to(build_ctx).as_posix() for p in build_ctx.rglob("*") if p.is_file()
        )

    monkeypatch.setattr(build_mod.shutil, "which", lambda cmd: "/usr/bin/docker")
    monkeypatch.setattr(build_mod, "_run_docker_build", _capture_docker_build)
    monkeypatch.setattr(
        build_mod,
        "_create_and_export_container",
        lambda tag, tmpdir, **kw: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
    )
    monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)
    monkeypatch.setattr(
        build_mod, "rootfs_tar_to_qcow2", lambda tar, dst, **kw: dst.write_bytes(b"new-disk")
    )

    build_mod.build_image(df, output_path=out, cache_dir=cache_dir, platform="linux/amd64")
    assert "Dockerfile" in seen_context_files
    assert not any(f.startswith("cache/") for f in seen_context_files)
