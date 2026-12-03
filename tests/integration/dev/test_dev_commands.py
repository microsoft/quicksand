"""Integration tests for quicksand-image-tools CLI commands.

These tests require Docker to be installed and running.
"""

from __future__ import annotations

import subprocess

import pytest

from tests.conftest import skip_no_docker


@pytest.mark.docker
@pytest.mark.integration
@pytest.mark.slow
@skip_no_docker
class TestBuildImage:
    """Integration tests for build-image command."""

    def test_build_image_simple(self, build_dir):
        """Test building a simple pristine custom image from a standard Dockerfile."""
        dockerfile = build_dir / "Dockerfile"
        dockerfile.write_text('FROM alpine:3.23\nRUN echo "test" > /tmp/test.txt\n')

        output_path = build_dir / "test-image.qcow2"

        result = subprocess.run(
            ["quicksand-image-tools", "build-image", str(dockerfile), "-o", str(output_path)],
            capture_output=True,
            text=True,
            timeout=600,
        )

        assert result.returncode == 0, f"build-image failed: {result.stderr}"
        assert output_path.exists()
        assert output_path.stat().st_size > 0

    def test_build_image_with_cache(self, build_dir):
        """Test that build-image uses cache directory."""
        dockerfile = build_dir / "Dockerfile"
        dockerfile.write_text("FROM alpine:3.23\n")

        cache_dir = build_dir / "cache"
        output_path = build_dir / "test-image.qcow2"

        result = subprocess.run(
            [
                "quicksand-image-tools",
                "build-image",
                str(dockerfile),
                "-o",
                str(output_path),
                "--cache-dir",
                str(cache_dir),
            ],
            capture_output=True,
            text=True,
            timeout=600,
        )

        assert result.returncode == 0, f"build-image failed: {result.stderr}"
        assert output_path.exists()


@pytest.mark.docker
@pytest.mark.integration
@skip_no_docker
class TestEndToEndWorkflow:
    """End-to-end workflow tests."""

    def test_full_workflow_scaffold_and_build(self, build_dir):
        """Test the complete workflow: package init -> customize -> build-image."""
        pkg_dir = build_dir / "quicksand-demo"
        result = subprocess.run(
            [
                "quicksand-image-tools",
                "package",
                "init",
                "quicksand-demo",
                "--from",
                "alpine:3.23",
                "-o",
                str(pkg_dir),
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, f"package init failed: {result.stderr}"

        dockerfile = pkg_dir / "quicksand_demo" / "docker" / "Dockerfile"
        dockerfile.write_text(
            dockerfile.read_text() + "\nRUN echo 'customized' > /customized.txt\n"
        )

        output_path = build_dir / "custom.qcow2"
        result = subprocess.run(
            ["quicksand-image-tools", "build-image", str(dockerfile), "-o", str(output_path)],
            capture_output=True,
            text=True,
            timeout=600,
        )
        assert result.returncode == 0, f"build failed: {result.stderr}"
        assert output_path.exists()
