"""Unit tests for quicksand_image_tools.from_docker (no Docker required)."""

from __future__ import annotations

import contextlib
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from quicksand_core._types import FilePatterns, ImageConfig, LocalImageManifest
from quicksand_core.qemu.image_resolver import LOCAL_IMAGE_VERSION
from quicksand_image_tools import from_docker
from quicksand_image_tools.from_docker import (
    PROVISION_DIR,
    build_image_from_docker,
    generate_wrapper_dockerfile,
    is_dockerfile_source,
    validate_image_name,
)


class TestValidateImageName:
    @pytest.mark.parametrize("name", ["py312", "my-tool", "a.b_c", "X1"])
    def test_accepts_valid_names(self, name):
        assert validate_image_name(name) == name

    @pytest.mark.parametrize("name", ["", "-lead", "has space", "a/b", "..", "dev"])
    def test_rejects_invalid_names(self, name):
        with pytest.raises(ValueError):
            validate_image_name(name)


class TestSourceClassification:
    def test_existing_file_is_dockerfile(self, tmp_path):
        dockerfile = tmp_path / "Dockerfile"
        dockerfile.write_text("FROM alpine\n")
        assert is_dockerfile_source(dockerfile)
        assert is_dockerfile_source(str(dockerfile))

    def test_tag_is_not_dockerfile(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        assert not is_dockerfile_source("python:3.12")
        assert not is_dockerfile_source("ghcr.io/org/img@sha256:abc")


class TestWrapperDockerfile:
    def test_wraps_source_and_provisions(self):
        text = generate_wrapper_dockerfile("python:3.12", digest="sha256:abc")
        assert "FROM rust:alpine AS quicksand-agent-builder" in text
        assert "\nFROM python:3.12\n" in text
        assert "USER root" in text
        assert "COPY provision/ /tmp/quicksand-provision/" in text
        assert "sh /tmp/quicksand-provision/provision.sh" in text
        assert "COPY --from=quicksand-agent-builder" in text
        assert 'CMD ["/sbin/init"]' in text
        assert "sha256:abc" in text

    def test_digest_changes_content(self):
        a = generate_wrapper_dockerfile("python:3.12", digest="sha256:a")
        b = generate_wrapper_dockerfile("python:3.12", digest="sha256:b")
        assert a != b

    def test_provision_files_are_packaged(self):
        names = {p.name for p in PROVISION_DIR.iterdir()}
        assert "provision.sh" in names
        # Files referenced by provision.sh must ship alongside it.
        script = (PROVISION_DIR / "provision.sh").read_text()
        for ref in (
            "quicksand-sudoers",
            "resolv.conf",
            "hostname",
            "hosts",
            "interfaces",
            "80-dhcp.network",
            "quicksand-guest-agent.service",
            "tmpfiles-resolv.conf",
            "tmpfiles-hosts.conf",
        ):
            assert ref in names, f"{ref} missing from provision/"
            assert f'$HERE/{ref}"' in script, f"provision.sh does not use {ref}"


@pytest.fixture
def fake_docker(monkeypatch):
    """Stub every docker interaction in from_docker and record calls."""
    calls: dict[str, list] = {
        "pull": [],
        "build": [],
        "image_build": [],
        "export": [],
        "pristine_convert": [],
    }
    state = {"exists": True, "id": "sha256:111", "arch": "arm64"}

    monkeypatch.setattr(from_docker, "_require_docker", lambda: None)

    @contextlib.contextmanager
    def fake_pinned(ref, *, owned: bool = False):
        yield ref

    monkeypatch.setattr(from_docker, "_pinned_docker_ref", fake_pinned)
    monkeypatch.setattr(
        from_docker, "_docker_image_exists", lambda ref, *, platform=None: state["exists"]
    )
    monkeypatch.setattr(from_docker, "_docker_image_id", lambda ref, *, platform=None: state["id"])
    monkeypatch.setattr(
        from_docker, "_docker_image_arch", lambda ref, *, platform=None: state["arch"]
    )
    monkeypatch.setattr(
        from_docker,
        "_docker_image_config",
        lambda ref, *, platform=None: ImageConfig(
            env={"PATH": "/usr/bin"}, workdir="/app", cmd=["python3"]
        ),
    )
    monkeypatch.setattr(from_docker, "_require_quicksand_kernel", lambda platform: "6.18.55-0-virt")

    def fake_export(ref, tmpdir, platform=None):
        calls["export"].append((ref, platform))
        (Path(tmpdir) / "rootfs.tar").write_bytes(b"tar")

    def fake_rootfs_to_qcow2(tar_path, qcow2_path, log=None):
        calls["pristine_convert"].append(Path(tar_path).read_bytes())
        Path(qcow2_path).write_bytes(b"qcow2-pristine")

    monkeypatch.setattr(from_docker, "_create_and_export_container", fake_export)
    monkeypatch.setattr(from_docker, "rootfs_tar_to_qcow2", fake_rootfs_to_qcow2)

    def fake_pull(ref, *, platform, force, log):
        if force or not state["exists"]:
            calls["pull"].append((ref, platform))
            if platform:
                parsed = from_docker._parse_platform_arch(platform)
                if parsed:
                    state["arch"] = parsed

    def fake_user_build(dockerfile, *, platform, pull=False, log):
        calls["build"].append((dockerfile, platform))
        return "quicksand-source:deadbeef"

    def fake_build_image(dockerfile, output_path=None, **kwargs):
        assert output_path is not None
        calls["image_build"].append((Path(dockerfile).read_text(), output_path, kwargs))
        output_path.write_bytes(b"qcow2")
        output_path.with_suffix(FilePatterns.KERNEL_SUFFIX).write_bytes(b"kernel")
        output_path.with_suffix(FilePatterns.INITRD_SUFFIX).write_bytes(b"initrd")
        return output_path

    monkeypatch.setattr(from_docker, "_ensure_pulled", fake_pull)
    monkeypatch.setattr(from_docker, "_build_user_dockerfile", fake_user_build)
    monkeypatch.setattr(from_docker, "build_image", fake_build_image)
    return calls, state


class TestBuildImageFromDocker:
    def test_builds_from_tag_into_workspace_store(self, tmp_path, fake_docker):
        calls, _ = fake_docker
        image_dir = build_image_from_docker(
            "python:3.12", "py312", workspace=tmp_path, pristine=False
        )

        assert image_dir == tmp_path / ".quicksand" / "images" / "py312"
        assert (image_dir / "image.qcow2").read_bytes() == b"qcow2"
        assert (image_dir / "image.kernel").exists()
        assert (image_dir / "image.initrd").exists()

        manifest = LocalImageManifest.model_validate_json(
            (image_dir / FilePatterns.MANIFEST).read_text()
        )
        assert manifest.version == LOCAL_IMAGE_VERSION
        assert manifest.name == "py312"
        assert manifest.source == "python:3.12"
        assert manifest.digest == "sha256:111"
        assert manifest.arch == "arm64"
        assert manifest.kernel is None
        assert manifest.config is not None
        assert manifest.config.workdir == "/app"
        assert manifest.config.env == {"PATH": "/usr/bin"}

        # The wrapper Dockerfile was built with the provision dir in context.
        assert len(calls["image_build"]) == 1
        dockerfile_text, output_path, kwargs = calls["image_build"][0]
        assert "\nFROM python:3.12\n" in dockerfile_text
        assert output_path.name == "image.qcow2"
        assert kwargs["force"] is True
        assert calls["build"] == []
        assert calls["pull"] == []  # already present locally

    def test_pulls_when_missing_locally(self, tmp_path, fake_docker):
        calls, state = fake_docker
        state["exists"] = False
        build_image_from_docker(
            "python:3.12", "py312", workspace=tmp_path, platform="linux/amd64", pristine=False
        )
        assert calls["pull"] == [("python:3.12", "linux/amd64")]
        _, _, kwargs = calls["image_build"][0]
        assert kwargs["platform"] == "linux/amd64"

    def test_dockerfile_source_is_built_first(self, tmp_path, fake_docker):
        calls, _ = fake_docker
        dockerfile = tmp_path / "Dockerfile"
        dockerfile.write_text("FROM debian:bookworm-slim\nRUN echo hi\n")
        image_dir = build_image_from_docker(
            dockerfile, "mytool", workspace=tmp_path, pristine=False
        )

        assert calls["build"] == [(dockerfile.resolve(), None)]
        dockerfile_text, _, _ = calls["image_build"][0]
        assert "\nFROM quicksand-source:deadbeef\n" in dockerfile_text
        manifest = json.loads((image_dir / FilePatterns.MANIFEST).read_text())
        assert manifest["source"] == str(dockerfile.resolve())

    def test_skips_rebuild_when_digest_matches(self, tmp_path, fake_docker):
        calls, _ = fake_docker
        build_image_from_docker("python:3.12", "py312", workspace=tmp_path, pristine=False)
        build_image_from_docker("python:3.12", "py312", workspace=tmp_path, pristine=False)
        assert len(calls["image_build"]) == 1

    def test_rebuilds_when_digest_changes(self, tmp_path, fake_docker):
        calls, state = fake_docker
        build_image_from_docker("python:3.12", "py312", workspace=tmp_path, pristine=False)
        state["id"] = "sha256:222"
        image_dir = build_image_from_docker(
            "python:3.12", "py312", workspace=tmp_path, pristine=False
        )
        assert len(calls["image_build"]) == 2
        manifest = json.loads((image_dir / FilePatterns.MANIFEST).read_text())
        assert manifest["digest"] == "sha256:222"

    def test_rebuild_flag_forces_pull_and_build(self, tmp_path, fake_docker):
        calls, _ = fake_docker
        build_image_from_docker("python:3.12", "py312", workspace=tmp_path, pristine=False)
        build_image_from_docker(
            "python:3.12", "py312", workspace=tmp_path, rebuild=True, pristine=False
        )
        assert len(calls["image_build"]) == 2
        assert calls["pull"] == [("python:3.12", None)]

    def test_failed_build_leaves_previous_image_intact(self, tmp_path, fake_docker):
        _, state = fake_docker
        image_dir = build_image_from_docker(
            "python:3.12", "py312", workspace=tmp_path, pristine=False
        )
        state["id"] = "sha256:333"

        def boom(*args, **kwargs):
            raise RuntimeError("docker exploded")

        with (
            patch.object(from_docker, "build_image", boom),
            pytest.raises(RuntimeError, match="docker exploded"),
        ):
            build_image_from_docker("python:3.12", "py312", workspace=tmp_path, pristine=False)

        assert (image_dir / "image.qcow2").exists()
        manifest = json.loads((image_dir / FilePatterns.MANIFEST).read_text())
        assert manifest["digest"] == "sha256:111"
        assert not image_dir.with_name("py312.building").exists()

    def test_invalid_name_is_rejected_before_docker(self, tmp_path, fake_docker):
        calls, _ = fake_docker
        with pytest.raises(ValueError, match="Invalid image name"):
            build_image_from_docker("python:3.12", "bad name", workspace=tmp_path, pristine=False)
        assert calls["image_build"] == []

    def test_requires_docker(self, tmp_path, monkeypatch):
        monkeypatch.setattr("shutil.which", lambda name: None)
        with pytest.raises(RuntimeError, match="Docker is required"):
            build_image_from_docker("python:3.12", "py312", workspace=tmp_path, pristine=False)


class TestDefaultMode:
    """Without an explicit choice, pristine is used when quicksand-kernel is available."""

    def test_defaults_to_pristine_when_kernel_available(self, tmp_path, fake_docker):
        calls, _ = fake_docker
        image_dir = build_image_from_docker("alpine:3.21", "auto", workspace=tmp_path)
        assert calls["image_build"] == []
        assert calls["pristine_convert"]
        manifest = json.loads((image_dir / FilePatterns.MANIFEST).read_text())
        assert manifest["kernel"] == "quicksand-kernel"

    def test_defaults_to_provisioning_without_kernel(self, tmp_path, fake_docker, monkeypatch):
        calls, _ = fake_docker

        def missing(platform):
            raise RuntimeError("not installed")

        monkeypatch.setattr(from_docker, "_require_quicksand_kernel", missing)
        image_dir = build_image_from_docker("alpine:3.21", "auto", workspace=tmp_path)
        assert len(calls["image_build"]) == 1
        assert calls["pristine_convert"] == []
        manifest = json.loads((image_dir / FilePatterns.MANIFEST).read_text())
        assert manifest["kernel"] is None

    def test_explicit_pristine_without_kernel_fails(self, tmp_path, fake_docker, monkeypatch):
        def missing(platform):
            raise RuntimeError("quicksand install kernel")

        monkeypatch.setattr(from_docker, "_require_quicksand_kernel", missing)
        with pytest.raises(RuntimeError, match="quicksand install kernel"):
            build_image_from_docker("alpine:3.21", "auto", workspace=tmp_path, pristine=True)

    def test_cli_flags_map_to_tristate(self, tmp_path, monkeypatch):
        import argparse

        from quicksand.cli import dev

        seen = []

        def fake_build(source, name, *, workspace, platform, rebuild, pristine):
            seen.append(pristine)
            return tmp_path / name

        monkeypatch.setattr(from_docker, "build_image_from_docker", fake_build)
        parser = argparse.ArgumentParser()
        dev.register(parser.add_subparsers(dest="command"))
        for extra in ([], ["--pristine"], ["--provision"]):
            args = parser.parse_args(["dev", "build-image", "x:1", "--name", "x", *extra])
            assert dev.cmd(args) == 0
        assert seen == [None, True, False]


class TestPristineMode:
    def test_pristine_stores_unmodified_rootfs_and_points_at_kernel_package(
        self, tmp_path, fake_docker
    ):
        calls, _ = fake_docker
        image_dir = build_image_from_docker(
            "gcr.io/distroless/static", "tiny", workspace=tmp_path, pristine=True
        )

        # No wrapper Dockerfile build, no provisioning; the export was converted as is.
        assert calls["image_build"] == []
        assert calls["export"] == [("gcr.io/distroless/static", "linux/arm64")]
        assert calls["pristine_convert"] == [b"tar"]
        assert (image_dir / "image.qcow2").read_bytes() == b"qcow2-pristine"
        assert not (image_dir / "image.kernel").exists()
        assert not (image_dir / "image.initrd").exists()

        manifest = LocalImageManifest.model_validate_json(
            (image_dir / FilePatterns.MANIFEST).read_text()
        )
        assert manifest.kernel == "quicksand-kernel"
        assert manifest.kernel_version == "6.18.55-0-virt"
        assert manifest.config is not None
        assert manifest.config.cmd == ["python3"]

    def test_pristine_passes_platform_to_export(self, tmp_path, fake_docker):
        calls, state = fake_docker
        state["exists"] = False
        build_image_from_docker(
            "alpine:3.21", "alp", workspace=tmp_path, pristine=True, platform="linux/amd64"
        )
        assert calls["pull"] == [("alpine:3.21", "linux/amd64")]
        assert calls["export"] == [("alpine:3.21", "linux/amd64")]

    def test_pristine_requires_kernel_package(self, tmp_path, fake_docker, monkeypatch):
        calls, _ = fake_docker

        def missing(platform):
            raise RuntimeError("quicksand install kernel")

        monkeypatch.setattr(from_docker, "_require_quicksand_kernel", missing)
        with pytest.raises(RuntimeError, match="quicksand install kernel"):
            build_image_from_docker("alpine:3.21", "alp", workspace=tmp_path, pristine=True)
        assert calls["export"] == []

    def test_require_quicksand_kernel_reads_platform_arch(self, monkeypatch):
        import sys
        import types

        seen = {}

        def get_kernel(arch=None):
            seen["arch"] = arch
            return types.SimpleNamespace(version="6.18.55-0-virt")

        monkeypatch.setitem(
            sys.modules, "quicksand_kernel", types.SimpleNamespace(get_kernel=get_kernel)
        )
        assert from_docker._require_quicksand_kernel("linux/amd64") == "6.18.55-0-virt"
        assert seen["arch"] == "amd64"
        assert from_docker._require_quicksand_kernel("linux/arm64/v8") == "6.18.55-0-virt"
        assert seen["arch"] == "arm64"
        assert from_docker._require_quicksand_kernel(None) == "6.18.55-0-virt"
        assert seen["arch"] is None

    def test_provision_passes_pull_false_so_local_bases_work(self, tmp_path, fake_docker):
        calls, _ = fake_docker
        dockerfile = tmp_path / "Dockerfile"
        dockerfile.write_text("FROM alpine:3.21\n")
        build_image_from_docker(dockerfile, "custom", workspace=tmp_path, pristine=False)
        assert len(calls["image_build"]) == 1
        _, _, kwargs = calls["image_build"][0]
        assert kwargs["pull"] is False

    def test_switching_pristine_and_provision_rebuilds(self, tmp_path, fake_docker):
        calls, _ = fake_docker
        build_image_from_docker("alpine:3.21", "alp", workspace=tmp_path, pristine=True)
        assert len(calls["pristine_convert"]) == 1
        assert len(calls["image_build"]) == 0

        # Switching to --provision with the same digest must NOT be treated as up-to-date.
        build_image_from_docker("alpine:3.21", "alp", workspace=tmp_path, pristine=False)
        assert len(calls["image_build"]) == 1

        # Switching back to --pristine must also rebuild.
        build_image_from_docker("alpine:3.21", "alp", workspace=tmp_path, pristine=True)
        assert len(calls["pristine_convert"]) == 2

    def test_ensure_pulled_pulls_when_local_arch_differs_from_platform(self, monkeypatch):
        import logging

        pulled: list[list[str]] = []

        class _FakeProc:
            stdout = iter([])

            def wait(self) -> int:
                return 0

        def fake_popen(cmd, **kwargs):
            pulled.append(cmd)
            return _FakeProc()

        monkeypatch.setattr(from_docker, "_docker_image_exists", lambda ref, *, platform=None: True)
        monkeypatch.setattr(
            from_docker, "_docker_image_arch", lambda ref, *, platform=None: "arm64"
        )
        monkeypatch.setattr(from_docker.subprocess, "Popen", fake_popen)

        from_docker._ensure_pulled(
            "alpine:3.21",
            platform="linux/amd64",
            force=False,
            log=logging.getLogger("test"),
        )
        assert pulled == [["docker", "pull", "--platform", "linux/amd64", "alpine:3.21"]]

    def test_tar_unpacked_stats_reads_headers_without_extracting(self, tmp_path):
        import io
        import tarfile

        from quicksand_image_tools.build import _tar_unpacked_stats

        tar_path = tmp_path / "rootfs.tar"
        with tarfile.open(tar_path, "w") as tf:
            data = b"hello world"
            info = tarfile.TarInfo("etc/hello")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
            link = tarfile.TarInfo("etc/dangling")
            link.type = tarfile.SYMTYPE
            link.linkname = "../nonexistent"
            tf.addfile(link)

        assert _tar_unpacked_stats(tar_path) == (len(data), 2)

    def test_image_config_parsing(self, monkeypatch):
        raw = (
            '{"Env":["PATH=/usr/bin","LANG=C.UTF-8"],"WorkingDir":"/app","User":"",'
            '"Entrypoint":["python3"],"Cmd":null}'
        )
        monkeypatch.setattr(from_docker, "_docker", lambda args, error: raw)
        cfg = from_docker._docker_image_config("x")
        assert cfg is not None
        assert cfg.env == {"PATH": "/usr/bin", "LANG": "C.UTF-8"}
        assert cfg.workdir == "/app"
        assert cfg.user is None
        assert cfg.entrypoint == ["python3"]
        assert cfg.cmd == []


class TestQuicksandDevCli:
    def test_build_image_routes_to_from_docker(self, tmp_path, monkeypatch, capsys):
        import argparse

        from quicksand.cli import dev

        recorded = {}

        def fake_build(source, name, *, workspace, platform, rebuild, pristine):
            recorded.update(
                source=source,
                name=name,
                workspace=workspace,
                platform=platform,
                rebuild=rebuild,
                pristine=pristine,
            )
            return tmp_path / "py312"

        monkeypatch.setattr(from_docker, "build_image_from_docker", fake_build)

        parser = argparse.ArgumentParser()
        dev.register(parser.add_subparsers(dest="command"))
        args = parser.parse_args(
            ["dev", "build-image", "python:3.12", "--name", "py312", "--rebuild", "--pristine"]
        )
        assert dev.cmd(args) == 0
        assert recorded == {
            "source": "python:3.12",
            "name": "py312",
            "workspace": None,
            "platform": None,
            "rebuild": True,
            "pristine": True,
        }
        out = capsys.readouterr().out
        assert "quicksand run py312" in out

    def test_build_image_reports_errors(self, monkeypatch, capsys):
        import argparse

        from quicksand.cli import dev

        def fail(*args, **kwargs):
            raise RuntimeError("no docker here")

        monkeypatch.setattr(from_docker, "build_image_from_docker", fail)
        parser = argparse.ArgumentParser()
        dev.register(parser.add_subparsers(dest="command"))
        args = parser.parse_args(["dev", "build-image", "python:3.12", "--name", "py312"])
        assert dev.cmd(args) == 1
        assert "no docker here" in capsys.readouterr().err

    def test_image_tools_cli_named_mode(self, tmp_path, monkeypatch, capsys):
        from quicksand_image_tools import cli

        def fake_build(source, name, *, workspace, platform, rebuild, pristine):
            return tmp_path / name

        monkeypatch.setattr(from_docker, "build_image_from_docker", fake_build)
        monkeypatch.setattr(
            "sys.argv", ["quicksand-image-tools", "build-image", "python:3.12", "--name", "py312"]
        )
        assert cli.main() == 0
        assert "Built image 'py312'" in capsys.readouterr().out

    def test_image_tools_cli_raw_mode_needs_dockerfile(self, tmp_path, monkeypatch, capsys):
        from quicksand_image_tools import cli

        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("sys.argv", ["quicksand-image-tools", "build-image", "python:3.12"])
        assert cli.main() == 1
        assert "--name" in capsys.readouterr().err


class TestDockerBuildHardening:
    def test_building_app_does_not_delete_sibling_building_or_old_images(
        self, tmp_path, fake_docker, monkeypatch
    ):
        monkeypatch.setattr(from_docker, "_quicksand_kernel_version", lambda platform: "0.1.0")
        monkeypatch.setattr(from_docker, "_require_quicksand_kernel", lambda platform: "0.1.0")
        monkeypatch.setattr(
            from_docker,
            "_create_and_export_container",
            lambda ref, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
        )
        monkeypatch.setattr(
            from_docker,
            "rootfs_tar_to_qcow2",
            lambda tar, qcow2, log=None: qcow2.write_bytes(b"qcow2"),
        )

        images_root = tmp_path / ".quicksand" / "images"
        sibling_building = images_root / "app.building"
        sibling_old = images_root / "app.old"
        sibling_building.mkdir(parents=True)
        sibling_old.mkdir(parents=True)
        (sibling_building / "keep").write_text("do not delete")
        (sibling_old / "keep").write_text("do not delete")

        from_docker.build_image_from_docker("alpine:3.23", "app", workspace=tmp_path)
        from_docker.build_image_from_docker("alpine:3.23", "app", workspace=tmp_path, rebuild=True)

        assert (sibling_building / "keep").read_text() == "do not delete"
        assert (sibling_old / "keep").read_text() == "do not delete"

    def test_cross_arch_provisioned_forwards_effective_platform(
        self, tmp_path, fake_docker, monkeypatch
    ):
        _, state = fake_docker
        state["arch"] = "amd64"
        seen_platform: list[str | None] = []

        def fake_build_image(dockerfile, output_path=None, **kwargs):
            seen_platform.append(kwargs.get("platform"))
            assert output_path is not None
            output_path.write_bytes(b"qcow2")
            output_path.with_suffix(".kernel").write_bytes(b"k")
            return output_path

        monkeypatch.setattr(from_docker, "build_image", fake_build_image)
        from_docker.build_image_from_docker(
            "alpine:3.23", "cross", workspace=tmp_path, pristine=False
        )
        assert seen_platform == ["linux/amd64"]

    def test_unsupported_docker_arch_raises(self, monkeypatch):
        monkeypatch.setattr(from_docker, "_docker", lambda args, error: "riscv64")
        with pytest.raises(RuntimeError, match="Unsupported Docker image architecture"):
            from_docker._docker_image_arch("riscv-img:latest")

    def test_dockerfile_rebuild_passes_pull(self, tmp_path, monkeypatch):
        df = tmp_path / "Dockerfile"
        df.write_text("FROM alpine:3.23\n")
        cmds: list[list[str]] = []

        class _Proc:
            stdout = iter([])

            def wait(self):
                return 0

        def fake_popen(cmd, **kwargs):
            cmds.append(list(cmd))
            return _Proc()

        monkeypatch.setattr(from_docker.subprocess, "Popen", fake_popen)
        tag1 = from_docker._build_user_dockerfile(
            df, platform=None, pull=True, log=from_docker.logger
        )
        tag2 = from_docker._build_user_dockerfile(
            df, platform=None, pull=False, log=from_docker.logger
        )
        assert "--pull" in cmds[0]
        assert "--pull" not in cmds[1]
        assert tag1 != tag2

    def test_export_uses_placeholder_command_and_removes_volumes(self, tmp_path, monkeypatch):
        from quicksand_image_tools import build as build_mod

        calls: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            out = "cid123\n" if cmd[:2] == ["docker", "create"] else ""
            return MagicMock(returncode=0, stdout=out, stderr="")

        monkeypatch.setattr(build_mod.subprocess, "run", fake_run)
        build_mod._create_and_export_container("scratch:img", tmp_path, platform="linux/amd64")
        assert calls[0] == [
            "docker",
            "create",
            "--platform",
            "linux/amd64",
            "scratch:img",
            "/quicksand-noop",
        ]
        assert calls[-1] == ["docker", "rm", "-f", "-v", "cid123"]

    def test_build_image_preserves_positional_log_and_platform_cache_key(
        self, tmp_path, monkeypatch
    ):
        import logging

        from quicksand_image_tools import build as build_mod

        df = tmp_path / "Dockerfile"
        df.write_text("FROM alpine:3.23\n")
        cache = tmp_path / "cache"
        custom_log = logging.getLogger("test.positional.log")
        recorded: list[tuple[object, object, object]] = []

        monkeypatch.setattr(build_mod.shutil, "which", lambda name: "/usr/bin/docker")
        monkeypatch.setattr(build_mod, "_agent_source_hash", lambda: "abc")
        monkeypatch.setattr(
            build_mod,
            "_run_docker_build",
            lambda df_p, ctx, tag, platform=None, log=None, force=False, pull=None, no_cache=None: (
                recorded.append((platform, log, pull))
            ),
        )
        monkeypatch.setattr(
            build_mod,
            "_create_and_export_container",
            lambda tag, tmpdir, platform=None: (tmpdir / "rootfs.tar").write_bytes(b"tar"),
        )
        monkeypatch.setattr(
            build_mod,
            "_tar_to_qcow2",
            lambda tar, out, log=None: out.write_bytes(b"qcow2"),
        )
        monkeypatch.setattr(build_mod, "_remove_docker_image", lambda tag: None)

        out_default = build_mod.build_image(df, None, cache, False, custom_log)
        out_amd64 = build_mod.build_image(
            df, None, cache, False, custom_log, platform="linux/amd64"
        )
        out_arm64 = build_mod.build_image(
            df, None, cache, False, custom_log, platform="linux/arm64"
        )

        assert len({out_default, out_amd64, out_arm64}) == 3
        assert recorded[0] == (None, custom_log, False)
        assert recorded[1] == ("linux/amd64", custom_log, False)
        assert recorded[2] == ("linux/arm64", custom_log, False)

    def test_ext4_sizing_handles_many_small_files(self):
        from quicksand_image_tools import build as build_mod

        size_mb, inodes = build_mod._ext4_sizing(10 * 1024 * 1024, entry_count=100_000)
        assert size_mb >= 1024
        assert inodes is not None and inodes >= 150_000

        # 400,000 one-byte files need >1,562 MiB in 4 KiB ext4 data blocks alone
        # plus inode table and journal overhead.
        tiny_mb, tiny_inodes = build_mod._ext4_sizing(400_000, entry_count=400_000)
        assert tiny_mb >= 2048
        assert tiny_inodes is not None and tiny_inodes >= 600_000

        small_mb, small_inodes = build_mod._ext4_sizing(5 * 1024 * 1024, entry_count=1_000)
        assert small_mb == 1024
        assert small_inodes is None

    def test_docker_inspect_passes_platform_and_falls_back_on_unknown_flag(self, monkeypatch):
        seen: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            seen.append(list(cmd))
            if "--platform" in cmd:
                return MagicMock(returncode=125, stdout="", stderr="unknown flag: --platform")
            return MagicMock(returncode=0, stdout="amd64\n", stderr="")

        monkeypatch.setattr(from_docker.subprocess, "run", fake_run)
        assert from_docker._docker_image_arch("multi:latest", platform="linux/amd64") == "amd64"
        assert "--platform" in seen[0]
        assert "--platform" not in seen[1]

    def test_ensure_pulled_uses_local_matching_platform_variant(self, monkeypatch):
        monkeypatch.setattr(from_docker, "_docker_image_exists", lambda ref, *, platform=None: True)
        monkeypatch.setattr(
            from_docker, "_docker_image_arch", lambda ref, *, platform=None: "amd64"
        )
        monkeypatch.setattr(
            from_docker.subprocess,
            "Popen",
            lambda *a, **kw: (_ for _ in ()).throw(AssertionError("should not pull")),
        )
        from_docker._ensure_pulled(
            "local-multi:tag", platform="linux/amd64", force=False, log=from_docker.logger
        )

    def test_atomic_generation_rebuild_replaces_symlink_and_cleans_old_gen(
        self, tmp_path, fake_docker
    ):
        _, state = fake_docker
        first = from_docker.build_image_from_docker(
            "alpine:3.23", "atomic-img", workspace=tmp_path, pristine=True
        )
        assert first.is_symlink()
        gen1 = first.resolve()
        assert gen1.parent == (tmp_path / ".quicksand" / "images" / ".generations").resolve()

        state["id"] = "sha256:222"
        second = from_docker.build_image_from_docker(
            "alpine:3.23", "atomic-img", workspace=tmp_path, pristine=True
        )
        assert second == first
        assert second.is_symlink()
        gen2 = second.resolve()
        assert gen2 != gen1
        assert gen2.exists()
        assert not gen1.exists()

    def test_publish_generation_windows_symlink_replace_fallback(self, tmp_path, monkeypatch):
        """When os.replace raises PermissionError on an existing directory symlink
        (Windows WinError 5), _publish_generation falls back to a locked backup swap."""
        images_root = tmp_path / "images"
        gen_root = images_root / ".generations"
        gen1 = gen_root / "img.1"
        gen2 = gen_root / "img.2"
        gen1.mkdir(parents=True)
        gen2.mkdir(parents=True)
        (gen1 / "image.qcow2").write_bytes(b"v1")
        (gen2 / "image.qcow2").write_bytes(b"v2")

        target = images_root / "img"
        from_docker._publish_generation(gen1, target, generations_root=gen_root)
        assert target.is_symlink()
        assert (target / "image.qcow2").read_bytes() == b"v1"

        real_replace = from_docker.os.replace

        def win_like_replace(src, dst):
            if Path(dst) == target and Path(dst).is_symlink():
                raise PermissionError(13, "Access is denied")
            return real_replace(src, dst)

        monkeypatch.setattr(from_docker.os, "replace", win_like_replace)
        from_docker._publish_generation(gen2, target, generations_root=gen_root)

        assert target.is_symlink()
        assert (target / "image.qcow2").read_bytes() == b"v2"
        assert not gen1.exists()

    def test_publish_generation_no_symlink_privilege_fallback(self, tmp_path, monkeypatch):
        """When creating symlinks fails (Windows without Developer Mode),
        _publish_generation falls back to a locked directory swap."""
        images_root = tmp_path / "images"
        gen_root = images_root / ".generations"
        gen1 = gen_root / "img.1"
        gen2 = gen_root / "img.2"
        gen1.mkdir(parents=True)
        gen2.mkdir(parents=True)
        (gen1 / "image.qcow2").write_bytes(b"v1")
        (gen2 / "image.qcow2").write_bytes(b"v2")

        def deny_symlink(self, *args, **kwargs):
            raise OSError("privilege not held")

        monkeypatch.setattr(Path, "symlink_to", deny_symlink)
        target = images_root / "img"
        from_docker._publish_generation(gen1, target, generations_root=gen_root)
        assert target.is_dir() and not target.is_symlink()
        assert (target / "image.qcow2").read_bytes() == b"v1"

        from_docker._publish_generation(gen2, target, generations_root=gen_root)
        assert target.is_dir() and not target.is_symlink()
        assert (target / "image.qcow2").read_bytes() == b"v2"

    def test_docker_inspect_falls_back_on_old_daemon_api_version(self, monkeypatch):
        seen: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            seen.append(list(cmd))
            if "--platform" in cmd:
                return MagicMock(
                    returncode=1,
                    stdout="",
                    stderr='Error response from daemon: "--platform" requires API version 1.49, '
                    "but the Docker daemon API version is 1.48",
                )
            return MagicMock(returncode=0, stdout="amd64\n", stderr="")

        monkeypatch.setattr(from_docker.subprocess, "run", fake_run)
        assert from_docker._docker_image_exists("multi:latest", platform="linux/amd64") is True
        assert from_docker._docker_image_arch("multi:latest", platform="linux/amd64") == "amd64"
        assert any("--platform" in c for c in seen)
        assert any("--platform" not in c for c in seen)

    def test_provision_and_store_rejects_mismatched_arch_after_fallback(
        self, tmp_path, fake_docker
    ):
        _, state = fake_docker
        state["arch"] = "arm64"
        with pytest.raises(RuntimeError, match="resolved to arm64, not requested platform"):
            from_docker.build_image_from_docker(
                "alpine:3.23",
                "wrong-arch",
                workspace=tmp_path,
                platform="linux/amd64",
                pristine=True,
            )

    def test_pinned_docker_ref_tags_and_cleans_up(self, monkeypatch):
        docker_calls: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            docker_calls.append(list(cmd))
            return MagicMock(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(from_docker.subprocess, "run", fake_run)
        with from_docker._pinned_docker_ref("python:3.12") as pinned:
            assert pinned.startswith("quicksand-pinned:")
            assert docker_calls[0] == ["docker", "tag", "python:3.12", pinned]

        assert docker_calls[1] == ["docker", "rmi", "-f", pinned]

        # Caller-supplied quicksand-source:* tags must ALSO be pinned (owned=False).
        docker_calls.clear()
        with from_docker._pinned_docker_ref("quicksand-source:latest") as pinned2:
            assert pinned2.startswith("quicksand-pinned:")
            assert docker_calls[0] == ["docker", "tag", "quicksand-source:latest", pinned2]
        assert docker_calls[1] == ["docker", "rmi", "-f", pinned2]

        # Internally owned ephemeral Dockerfile tags skip re-tagging.
        docker_calls.clear()
        with from_docker._pinned_docker_ref("quicksand-source:abc123", owned=True) as pinned3:
            assert pinned3 == "quicksand-source:abc123"
        assert docker_calls == []

    def test_publish_generation_preserves_sibling_alias_backing_generation(self, tmp_path):
        """Rebuilding an alias symlink (alias -> app -> .generations/app.1) must not
        delete app's generation."""
        images_root = tmp_path / "images"
        gen_root = images_root / ".generations"
        app_gen = gen_root / "app.1"
        alias_new_gen = gen_root / "alias.2"
        app_gen.mkdir(parents=True)
        alias_new_gen.mkdir(parents=True)
        (app_gen / "image.qcow2").write_bytes(b"app-disk")
        (alias_new_gen / "image.qcow2").write_bytes(b"alias-disk")

        app_link = images_root / "app"
        from_docker._publish_generation(app_gen, app_link, generations_root=gen_root)

        # User creates alias -> app
        alias_link = images_root / "alias"
        alias_link.symlink_to("app", target_is_directory=True)

        # Publishing a new build under 'alias' replaces alias without harming app's generation.
        from_docker._publish_generation(alias_new_gen, alias_link, generations_root=gen_root)
        assert app_gen.exists()
        assert (app_link / "image.qcow2").read_bytes() == b"app-disk"
        assert (alias_link / "image.qcow2").read_bytes() == b"alias-disk"

        # Direct sibling alias pointing at the same generation is also protected.
        gen_shared = gen_root / "shared.1"
        gen_next = gen_root / "shared.2"
        gen_shared.mkdir(parents=True)
        gen_next.mkdir(parents=True)
        (gen_shared / "image.qcow2").write_bytes(b"shared")
        (gen_next / "image.qcow2").write_bytes(b"next")
        s1 = images_root / "s1"
        s2 = images_root / "s2"
        from_docker._publish_generation(gen_shared, s1, generations_root=gen_root)
        s2.symlink_to(Path(".generations") / gen_shared.name, target_is_directory=True)
        from_docker._publish_generation(gen_next, s1, generations_root=gen_root)
        assert gen_shared.exists()
        assert (s2 / "image.qcow2").read_bytes() == b"shared"

    def test_raw_mode_cli_forwards_rebuild_and_rejects_named_only_flags(
        self, tmp_path, monkeypatch
    ):
        from quicksand_image_tools import cli as tools_cli

        df = tmp_path / "Dockerfile"
        df.write_text("FROM quicksand/ubuntu-base:24.04.0\n")
        out = tmp_path / "out.qcow2"
        captured: dict = {}

        def fake_build(dockerfile, **kwargs):
            captured["dockerfile"] = dockerfile
            captured.update(kwargs)
            return out

        monkeypatch.setattr(tools_cli, "build_image", fake_build)
        monkeypatch.setattr(
            "sys.argv",
            ["quicksand-image-tools", "build-image", str(df), "-o", str(out), "--rebuild"],
        )
        assert tools_cli.main() == 0
        assert captured["force"] is True

        for bad_flag in (["--pristine"], ["--provision"], ["--workspace", str(tmp_path)]):
            monkeypatch.setattr(
                "sys.argv",
                ["quicksand-image-tools", "build-image", str(df), "-o", str(out), *bad_flag],
            )
            assert tools_cli.main() == 1

    @pytest.mark.parametrize("bad_name", ["app.", "CON", "con", "nul.1", "COM1", "LPT9.img"])
    def test_validate_image_name_rejects_windows_reserved_and_trailing_dot(self, bad_name):
        with pytest.raises(ValueError):
            from_docker.validate_image_name(bad_name)

    def test_extract_boot_artifacts_from_tar_rejects_host_symlink_escape(self, tmp_path):
        """A tar member /boot/vmlinuz -> /etc/passwd must NOT copy a host file."""
        import io
        import tarfile

        from quicksand_image_tools.build import _extract_boot_artifacts_from_tar

        host_secret = tmp_path / "host_secret.txt"
        host_secret.write_bytes(b"SECRET_HOST_DATA")

        tar_path = tmp_path / "malicious.tar"
        with tarfile.open(tar_path, "w") as tf:
            link = tarfile.TarInfo("boot/vmlinuz-6.1")
            link.type = tarfile.SYMTYPE
            link.linkname = str(host_secret)
            tf.addfile(link)

        kernel_dst = tmp_path / "out.kernel"
        initrd_dst = tmp_path / "out.initrd"
        with pytest.raises(RuntimeError, match="No kernel found"):
            _extract_boot_artifacts_from_tar(tar_path, kernel_dst, initrd_dst)
        assert not kernel_dst.exists()

        # In-archive symlink pointing to a real regular file inside the tar succeeds.
        good_tar = tmp_path / "good.tar"
        with tarfile.open(good_tar, "w") as tf:
            payload = b"REAL_KERNEL_BYTES"
            real_k = tarfile.TarInfo("boot/vmlinuz-real")
            real_k.size = len(payload)
            tf.addfile(real_k, io.BytesIO(payload))
            link = tarfile.TarInfo("boot/vmlinuz")
            link.type = tarfile.SYMTYPE
            link.linkname = "/boot/vmlinuz-real"
            tf.addfile(link)

        _extract_boot_artifacts_from_tar(good_tar, kernel_dst, initrd_dst)
        assert kernel_dst.read_bytes() == b"REAL_KERNEL_BYTES"

    def test_publish_generation_refuses_unmanaged_directory(self, tmp_path):
        """Publishing must refuse to overwrite an unmanaged non-image directory."""
        images_root = tmp_path / "images"
        gen_root = images_root / ".generations"
        gen = gen_root / "app.1"
        gen.mkdir(parents=True)
        (gen / "image.qcow2").write_bytes(b"disk")

        unmanaged = images_root / "app"
        unmanaged.mkdir(parents=True)
        (unmanaged / "notes.txt").write_text("do not delete")

        with pytest.raises(ValueError, match="unmanaged"):
            from_docker._publish_generation(gen, unmanaged, generations_root=gen_root)
        assert (unmanaged / "notes.txt").read_text() == "do not delete"
