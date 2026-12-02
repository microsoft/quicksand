"""Unit tests for quicksand_image_tools.from_docker (no Docker required)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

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
    monkeypatch.setattr(from_docker, "_docker_image_exists", lambda ref: state["exists"])
    monkeypatch.setattr(from_docker, "_docker_image_id", lambda ref: state["id"])
    monkeypatch.setattr(from_docker, "_docker_image_arch", lambda ref: state["arch"])
    monkeypatch.setattr(
        from_docker,
        "_docker_image_config",
        lambda ref: ImageConfig(env={"PATH": "/usr/bin"}, workdir="/app", cmd=["python3"]),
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

    def fake_user_build(dockerfile, *, platform, log):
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
        assert calls["export"] == [("gcr.io/distroless/static", None)]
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

        monkeypatch.setattr(from_docker, "_docker_image_exists", lambda ref: True)
        monkeypatch.setattr(from_docker, "_docker_image_arch", lambda ref: "arm64")
        monkeypatch.setattr(from_docker.subprocess, "Popen", fake_popen)

        from_docker._ensure_pulled(
            "alpine:3.21",
            platform="linux/amd64",
            force=False,
            log=logging.getLogger("test"),
        )
        assert pulled == [["docker", "pull", "--platform", "linux/amd64", "alpine:3.21"]]

    def test_tar_unpacked_size_reads_headers_without_extracting(self, tmp_path):
        import io
        import tarfile

        from quicksand_image_tools.build import _tar_unpacked_size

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

        assert _tar_unpacked_size(tar_path) == len(data)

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
