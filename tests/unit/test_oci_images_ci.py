"""Unit tests for GHCR OCI image build/publish helpers and release hooks."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

_SCRIPT_PATH = Path(__file__).resolve().parents[2] / "scripts" / "ci" / "build_oci_image.py"
_SPEC = importlib.util.spec_from_file_location("build_oci_image", _SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
build_oci_image = importlib.util.module_from_spec(_SPEC)
sys.modules["build_oci_image"] = build_oci_image
_SPEC.loader.exec_module(build_oci_image)


@pytest.mark.parametrize(
    ("name", "expected_files"),
    [
        ("alpine-desktop", {"Dockerfile", "boot", "xorg.conf", "quicksand-ca-distrust.json"}),
        (
            "ubuntu-desktop",
            {
                "Dockerfile",
                "boot",
                "xorg.conf",
                "quicksand-ca-distrust.cfg",
                "quicksand-ca-distrust.js",
            },
        ),
        ("agent", {"Dockerfile"}),
        ("cua", {"Dockerfile", "boot", "quicksand-ca-distrust.json"}),
    ],
)
def test_stage_context_includes_dockerfile_and_browser_ca_distrust(tmp_path, name, expected_files):
    dest = build_oci_image.stage_context(name, tmp_path / name)
    staged_names = {p.name for p in dest.iterdir()}
    assert expected_files.issubset(staged_names)


def test_stage_context_normalizes_boot_crlf_and_executable_mode(tmp_path):
    dest = build_oci_image.stage_context("ubuntu-desktop", tmp_path / "ubuntu-desktop")
    boot = dest / "boot"
    assert b"\r\n" not in boot.read_bytes()
    assert boot.stat().st_mode & 0o111

    # Simulate a CRLF-checked-out boot file in a fake image dir and verify LF normalization.
    fake_src = tmp_path / "fake-img"
    fake_src.mkdir()
    (fake_src / "Dockerfile").write_text("FROM scratch\n")
    (fake_src / "boot").write_bytes(b"#!/bin/sh\r\necho hi\r\n")
    fake_spec = build_oci_image.OciImageSpec(
        name="fake",
        context_dir=fake_src,
        description="Fake test image",
    )
    with patch.dict(build_oci_image.OCI_IMAGES, {"fake": fake_spec}):
        staged = build_oci_image.stage_context("fake", tmp_path / "staged-fake")
    assert (staged / "boot").read_bytes() == b"#!/bin/sh\necho hi\n"
    assert (staged / "boot").stat().st_mode & 0o111


def test_build_image_oci_push_by_digest_forwards_indexes_and_records_digest(tmp_path, monkeypatch):
    digest = "sha256:" + "a" * 64
    digest_file = tmp_path / "cua-amd64.digest"
    monkeypatch.setenv("PIP_INDEX_URL", "https://mirror.example/simple/")

    captured_cmd: list[str] = []

    def _fake_run(cmd, *, check):
        assert check is True
        captured_cmd.extend(cmd)
        meta_idx = cmd.index("--metadata-file") + 1
        Path(cmd[meta_idx]).write_text(json.dumps({"containerimage.digest": digest}))
        secret_arg = next(arg for arg in cmd if arg.startswith("id=python_indexes,src="))
        secret_path = Path(secret_arg.split("src=", 1)[1])
        assert "PIP_INDEX_URL=https://mirror.example/simple/" in secret_path.read_text()
        return subprocess.CompletedProcess(cmd, 0)

    with patch.object(build_oci_image.subprocess, "run", side_effect=_fake_run):
        got = build_oci_image.build_image_oci(
            name="cua",
            platform="linux/amd64",
            registry="ghcr.io/Microsoft/Quicksand",
            push_by_digest=True,
            digest_file=digest_file,
            revision="deadbeef",
            version="0.16.0",
        )

    assert got == digest
    assert digest_file.read_text().strip() == digest
    assert (
        "type=image,name=ghcr.io/microsoft/quicksand/cua,push-by-digest=true,name-canonical=true,push=true"
        in captured_cmd
    )
    assert "org.opencontainers.image.revision=deadbeef" in captured_cmd
    assert "org.opencontainers.image.version=0.16.0" in captured_cmd


def test_merge_image_digests_invokes_imagetools_create(tmp_path):
    d_amd64 = "sha256:" + "1" * 64
    d_arm64 = "sha256:" + "2" * 64
    (tmp_path / "agent-amd64.digest").write_text(f"{d_amd64}\n")
    (tmp_path / "agent-arm64.digest").write_text(f"{d_arm64}\n")

    with patch.object(build_oci_image.subprocess, "run") as mock_run:
        refs = build_oci_image.merge_image_digests(
            names=["agent"],
            digest_dir=tmp_path,
            tags=["0.16.0", "sha-abc1234", "latest"],
            registry="ghcr.io/Microsoft/Quicksand",
        )

    assert refs == [
        "ghcr.io/microsoft/quicksand/agent:0.16.0",
        "ghcr.io/microsoft/quicksand/agent:sha-abc1234",
        "ghcr.io/microsoft/quicksand/agent:latest",
    ]
    cmd = mock_run.call_args.args[0]
    assert cmd[:4] == ["docker", "buildx", "imagetools", "create"]
    assert f"ghcr.io/microsoft/quicksand/agent@{d_amd64}" in cmd
    assert f"ghcr.io/microsoft/quicksand/agent@{d_arm64}" in cmd


def test_merge_image_digests_rejects_malformed_digest(tmp_path):
    (tmp_path / "agent-amd64.digest").write_text("not-a-digest\n")
    (tmp_path / "agent-arm64.digest").write_text("sha256:" + "2" * 64 + "\n")
    with pytest.raises(ValueError, match="Invalid digest"):
        build_oci_image.merge_image_digests(names=["agent"], digest_dir=tmp_path, tags=["latest"])


def test_merge_image_digests_requires_both_architectures(tmp_path):
    (tmp_path / "agent-amd64.digest").write_text("sha256:" + "1" * 64 + "\n")
    with pytest.raises(FileNotFoundError, match="Missing arm64 digest file"):
        build_oci_image.merge_image_digests(names=["agent"], digest_dir=tmp_path, tags=["latest"])


def test_merge_image_digests_rejects_duplicate_arch_digests(tmp_path):
    same = "sha256:" + "3" * 64 + "\n"
    (tmp_path / "agent-amd64.digest").write_text(same)
    (tmp_path / "agent-arm64.digest").write_text(same)
    with pytest.raises(ValueError, match="Duplicate digest"):
        build_oci_image.merge_image_digests(names=["agent"], digest_dir=tmp_path, tags=["latest"])


def test_merge_all_validates_every_image_before_pushing(tmp_path):
    for name in ("agent", "alpine-desktop", "cua"):
        (tmp_path / f"{name}-amd64.digest").write_text("sha256:" + "1" * 64 + "\n")
        (tmp_path / f"{name}-arm64.digest").write_text("sha256:" + "2" * 64 + "\n")
    # ubuntu-desktop is missing arm64 — no imagetools create call should run for any image.
    (tmp_path / "ubuntu-desktop-amd64.digest").write_text("sha256:" + "1" * 64 + "\n")

    with (
        patch.object(build_oci_image.subprocess, "run") as mock_run,
        pytest.raises(FileNotFoundError, match="ubuntu-desktop"),
    ):
        build_oci_image.main(
            [
                "merge",
                "--all",
                "--digest-dir",
                str(tmp_path),
                "--tag",
                "0.16.0",
                "--tag",
                "latest",
            ]
        )
    mock_run.assert_not_called()


def _make_real_uvr_plan(releases: list[tuple[str, str]]) -> dict:
    """Serialize a real uv-release Plan so schema mismatches fail immediately."""
    from uv_release.dependencies.release.plan import Plan
    from uv_release.types.release import Release
    from uv_release.types.version import Version

    plan = Plan(
        releases=[
            Release(
                name=name,
                current_version=Version.parse(ver),
                release_version=Version.parse(ver),
                next_version=Version.parse(ver),
            )
            for name, ver in releases
        ]
    )
    return json.loads(plan.model_dump_json())


@pytest.mark.parametrize(
    ("releases", "sha", "expected_version", "expected_stable", "expected_tags"),
    [
        (
            [("quick-sandbox", "0.16.0")],
            "abcdef1234567890",
            "0.16.0",
            True,
            ["0.16.0", "sha-abcdef1", "latest"],
        ),
        (
            [("quick-sandbox", "0.16.0a1")],
            "abcdef1234567890",
            "0.16.0a1",
            False,
            ["0.16.0a1", "sha-abcdef1"],
        ),
        (
            [("quicksand-core", "0.17.0")],
            "1234567890abcdef",
            "sha-1234567",
            True,
            ["sha-1234567", "latest"],
        ),
        (
            [("quicksand-core", "0.17.0.dev0")],
            "1234567890abcdef",
            "sha-1234567",
            False,
            ["sha-1234567"],
        ),
    ],
)
def test_resolve_release_plan_from_real_uvr_plan(
    releases, sha, expected_version, expected_stable, expected_tags
):
    plan = _make_real_uvr_plan(releases)
    resolved = build_oci_image.resolve_release_plan(plan, git_sha=sha)
    assert resolved["version"] == expected_version
    assert resolved["is_stable"] is expected_stable
    assert resolved["tags"] == expected_tags


def test_resolve_release_plan_rejects_malformed_release_or_sha():
    with pytest.raises(ValueError, match="Invalid git SHA"):
        build_oci_image.resolve_release_plan({"releases": []}, git_sha="not-a-sha!")
    with pytest.raises(ValueError, match=r"missing 'release_version\.raw'"):
        build_oci_image.resolve_release_plan(
            {"releases": [{"name": "quick-sandbox"}]},
            git_sha="abcdef1234567890",
        )
    with pytest.raises(ValueError, match="Invalid PEP 440"):
        build_oci_image.resolve_release_plan(
            {"releases": [{"name": "quick-sandbox", "release_version": {"raw": "$(id)"}}]},
            git_sha="abcdef1234567890",
        )


def test_resolve_dispatch_tags_validates_tags():
    resolved = build_oci_image.resolve_dispatch_tags(
        git_sha="abcdef1234567890",
        extra_tags=["0.16.0-rc1"],
        push_latest=True,
    )
    assert resolved["tags"] == ["sha-abcdef1", "0.16.0-rc1", "latest"]
    assert resolved["is_stable"] is True

    with pytest.raises(ValueError, match="Invalid OCI tag"):
        build_oci_image.resolve_dispatch_tags(
            git_sha="abcdef1234567890",
            extra_tags=["bad;tag"],
            push_latest=False,
        )


@pytest.mark.parametrize(
    ("released", "oci_changed", "expect_skip"),
    [
        (["quick-sandbox"], False, False),
        (["quicksand-smb"], True, False),
        (["quicksand-smb"], False, True),
    ],
)
def test_post_plan_skips_oci_jobs_unless_needed(released, oci_changed, expect_skip):
    import uvr_hooks

    fake_plan = MagicMock()
    fake_plan.releases = [SimpleNamespace(name=n) for n in released]
    fake_plan.skip = []
    fake_plan.jobs = []
    fake_plan.model_copy.side_effect = lambda *, update: fake_plan

    with patch.object(uvr_hooks, "_oci_images_changed", return_value=oci_changed):
        plan = uvr_hooks.Hooks().post_plan(Path("."), "release", fake_plan)

    for job in ("plan-oci", "build-oci", "publish-oci"):
        assert (job in plan.skip) is expect_skip
