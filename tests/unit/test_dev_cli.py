"""Unit tests for quicksand_image_tools CLI module."""

from __future__ import annotations

import argparse
from pathlib import Path
from unittest.mock import patch

from quicksand_image_tools.cli import (
    cmd_build_image,
    cmd_package_init,
    main,
)


class TestCmdBuildImage:
    """Tests for cmd_build_image function."""

    def test_builds_image_successfully(self, tmp_dir):
        """Test successful image build."""
        dockerfile = tmp_dir / "Dockerfile"
        dockerfile.write_text("FROM ubuntu:24.04\n")

        args = argparse.Namespace(
            source=dockerfile, name=None, platform=None, output=None, cache_dir=tmp_dir / "cache"
        )

        with patch("quicksand_image_tools.cli.build_image") as mock_build:
            mock_build.return_value = tmp_dir / "output.qcow2"

            result = cmd_build_image(args)

            assert result == 0
            mock_build.assert_called_once_with(
                dockerfile,
                output_path=None,
                cache_dir=tmp_dir / "cache",
                force=False,
                platform=None,
            )

    def test_error_when_dockerfile_not_found(self, tmp_dir, capsys):
        """Test error when Dockerfile doesn't exist."""
        dockerfile = tmp_dir / "nonexistent" / "Dockerfile"
        args = argparse.Namespace(
            source=dockerfile, name=None, platform=None, output=None, cache_dir=None
        )

        result = cmd_build_image(args)

        assert result == 1
        captured = capsys.readouterr()
        assert "Dockerfile not found" in captured.err

    def test_returns_error_on_build_failure(self, tmp_dir, capsys):
        """Test returns error when build fails."""
        dockerfile = tmp_dir / "Dockerfile"
        dockerfile.write_text("FROM ubuntu:24.04\n")

        args = argparse.Namespace(
            source=dockerfile, name=None, platform=None, output=None, cache_dir=tmp_dir / "cache"
        )

        with patch("quicksand_image_tools.cli.build_image", side_effect=Exception("Build failed")):
            result = cmd_build_image(args)

            assert result == 1
            captured = capsys.readouterr()
            assert "Build failed" in captured.err

    def test_passes_output_path(self, tmp_dir):
        """Test that output path is passed to build_image."""
        dockerfile = tmp_dir / "Dockerfile"
        dockerfile.write_text("FROM ubuntu:24.04\n")
        output = tmp_dir / "custom.qcow2"

        args = argparse.Namespace(
            source=dockerfile, name=None, platform=None, output=output, cache_dir=None
        )

        with patch("quicksand_image_tools.cli.build_image") as mock_build:
            mock_build.return_value = output

            cmd_build_image(args)

            mock_build.assert_called_once_with(
                dockerfile,
                output_path=output,
                cache_dir=None,
                force=False,
                platform=None,
            )


class TestCmdPackageInit:
    """Tests for cmd_package_init function."""

    def test_scaffolds_package(self, tmp_dir):
        out = tmp_dir / "mylinux"
        args = argparse.Namespace(
            name="quicksand-mylinux", base_image="alpine:3.23", output_dir=out
        )
        assert cmd_package_init(args) == 0
        assert (out / "pyproject.toml").exists()
        assert (
            "FROM alpine:3.23" in (out / "quicksand_mylinux" / "docker" / "Dockerfile").read_text()
        )


class TestMainArgumentParsing:
    """Tests for main() CLI argument parsing."""

    def test_build_image_with_output(self):
        """Test parsing build-image with output option."""
        with (
            patch("quicksand_image_tools.cli.cmd_build_image", return_value=0) as mock_build,
            patch(
                "sys.argv",
                ["quicksand-image-tools", "build-image", "Dockerfile", "-o", "out.qcow2"],
            ),
        ):
            main()

            args = mock_build.call_args[0][0]
            assert args.source == "Dockerfile"
            assert args.name is None
            assert args.output == Path("out.qcow2")

    def test_verbose_flag(self):
        """Test verbose flag is parsed."""
        with (
            patch("quicksand_image_tools.cli.cmd_build_image", return_value=0),
            patch("quicksand_image_tools.cli._setup_logging") as mock_logging,
            patch("sys.argv", ["quicksand-image-tools", "-v", "build-image", "Dockerfile"]),
        ):
            main()

            mock_logging.assert_called_with(True)

    def test_package_init_parsed(self):
        """Test parsing package init command."""
        with (
            patch("quicksand_image_tools.cli.cmd_package_init", return_value=0) as mock_pkg_init,
            patch("sys.argv", ["quicksand-image-tools", "package", "init", "quicksand-mylinux"]),
        ):
            result = main()

            assert result == 0
            args = mock_pkg_init.call_args[0][0]
            assert args.name == "quicksand-mylinux"
            assert args.base_image == "ubuntu:24.04"
            assert args.output_dir is None

    def test_package_init_with_from_and_output_dir(self):
        """Test parsing package init with --from and --output-dir/-o."""
        for flag in ("--output-dir", "-o"):
            with (
                patch(
                    "quicksand_image_tools.cli.cmd_package_init", return_value=0
                ) as mock_pkg_init,
                patch(
                    "sys.argv",
                    [
                        "quicksand-image-tools",
                        "package",
                        "init",
                        "quicksand-mylinux",
                        "--from",
                        "alpine:3.23",
                        flag,
                        "/tmp/pkg",
                    ],
                ),
            ):
                main()

                args = mock_pkg_init.call_args[0][0]
                assert args.base_image == "alpine:3.23"
                assert args.output_dir == Path("/tmp/pkg")
