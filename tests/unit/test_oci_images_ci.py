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
            name="agent",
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
    with pytest.raises(ValueError, match="Invalid digest"):
        build_oci_image.merge_image_digests(name="agent", digest_dir=tmp_path, tags=["latest"])


@pytest.mark.parametrize(
    ("plan", "sha", "expected_stable", "expected_tags"),
    [
        (
            {"releases": [{"name": "quick-sandbox", "version": "0.16.0"}]},
            "abcdef1234567890",
            True,
            ["0.16.0", "sha-abcdef1", "latest"],
        ),
        (
            {"releases": [{"name": "quick-sandbox", "version": "0.16.0a1"}]},
            "abcdef1234567890",
            False,
            ["0.16.0a1", "sha-abcdef1"],
        ),
        (
            {"releases": [{"name": "quicksand-core", "version": "0.17.0"}]},
            "1234567890abcdef",
            True,
            ["sha-1234567", "latest"],
        ),
    ],
)
def test_resolve_release_plan_tags_and_stability(plan, sha, expected_stable, expected_tags):
    resolved = build_oci_image.resolve_release_plan(plan, git_sha=sha)
    assert resolved["is_stable"] is expected_stable
    assert resolved["tags"] == expected_tags


@pytest.mark.parametrize(
    ("released", "oci_changed", "expect_skip"),
    [
        (["quick-sandbox"], False, False),
        (["quicksand-smb"], True, False),
        (["quicksand-smb"], False, True),
    ],
)
def test_post_plan_skips_publish_oci_unless_needed(released, oci_changed, expect_skip):
    import uvr_hooks

    fake_plan = MagicMock()
    fake_plan.releases = [SimpleNamespace(name=n) for n in released]
    fake_plan.skip = []
    fake_plan.jobs = []
    fake_plan.model_copy.side_effect = lambda *, update: fake_plan

    with patch.object(uvr_hooks, "_oci_images_changed", return_value=oci_changed):
        plan = uvr_hooks.Hooks().post_plan(Path("."), "release", fake_plan)

    assert ("publish-oci" in plan.skip) is expect_skip
