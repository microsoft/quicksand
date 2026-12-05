"""Unit tests for GHCR OCI image build/publish helpers and release hooks."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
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
    if sys.platform != "win32":
        assert boot.stat().st_mode & 0o111

    # Simulate a CRLF-checked-out boot file in a fake image dir and verify LF normalization.
    fake_src = tmp_path / "fake-img"
    fake_src.mkdir()
    (fake_src / "Dockerfile").write_text("FROM scratch\n")
    (fake_src / "boot").write_bytes(b"#!/bin/sh\r\necho hi\r\n")
    fake_spec = build_oci_image.OciImageSpec(
        name="fake",
        package_name="quicksand-fake",
        context_dir=str(fake_src),
        description="Fake test image",
    )
    with patch.dict(build_oci_image.OCI_IMAGES, {"fake": fake_spec}):
        staged = build_oci_image.stage_context("fake", tmp_path / "staged-fake")
    assert (staged / "boot").read_bytes() == b"#!/bin/sh\necho hi\n"
    if sys.platform != "win32":
        assert (staged / "boot").stat().st_mode & 0o111


def test_build_image_oci_push_by_digest_forwards_indexes_and_records_digest(tmp_path, monkeypatch):
    digest = "sha256:" + "a" * 64
    digest_file = tmp_path / "cua-amd64.digest"
    monkeypatch.setenv("PIP_INDEX_URL", "https://mirror.example/simple/")

    captured_cmd: list[str] = []

    class _FakePopen:
        def __init__(self, cmd, **kwargs):
            captured_cmd.extend(cmd)
            meta_idx = cmd.index("--metadata-file") + 1
            Path(cmd[meta_idx]).write_text(json.dumps({"containerimage.digest": digest}))
            secret_arg = next(arg for arg in cmd if arg.startswith("id=python_indexes,src="))
            secret_path = Path(secret_arg.split("src=", 1)[1])
            assert "PIP_INDEX_URL=https://mirror.example/simple/" in secret_path.read_text()
            self.stdout = iter([])

        def wait(self) -> int:
            return 0

    with patch.object(build_oci_image.subprocess, "Popen", _FakePopen):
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
    ("releases", "sha", "expected_plan"),
    [
        (
            [("quick-sandbox", "0.16.0")],
            "abcdef1234567890",
            [],
        ),
        (
            [("quicksand-agent", "0.6.0")],
            "abcdef1234567890",
            [
                {
                    "name": "agent",
                    "package_name": "quicksand-agent",
                    "version": "0.6.0",
                    "is_stable": True,
                    "tags": ["0.6.0", "sha-abcdef1", "latest"],
                }
            ],
        ),
        (
            [("quicksand-agent", "0.6.0"), ("quicksand-cua", "0.5.0a1")],
            "abcdef1234567890",
            [
                {
                    "name": "agent",
                    "package_name": "quicksand-agent",
                    "version": "0.6.0",
                    "is_stable": True,
                    "tags": ["0.6.0", "sha-abcdef1", "latest"],
                },
                {
                    "name": "cua",
                    "package_name": "quicksand-cua",
                    "version": "0.5.0a1",
                    "is_stable": False,
                    "tags": ["0.5.0a1", "sha-abcdef1"],
                },
            ],
        ),
        (
            [("quicksand-alpine-desktop", "0.11.0.dev0")],
            "1234567890abcdef",
            [
                {
                    "name": "alpine-desktop",
                    "package_name": "quicksand-alpine-desktop",
                    "version": "0.11.0.dev0",
                    "is_stable": False,
                    "tags": ["0.11.0.dev0", "sha-1234567"],
                }
            ],
        ),
    ],
)
def test_resolve_release_plan_from_real_uvr_plan(releases, sha, expected_plan):
    plan = _make_real_uvr_plan(releases)
    resolved = build_oci_image.resolve_release_plan(plan, git_sha=sha)
    assert resolved["plan"] == expected_plan
    assert resolved["has_images"] is bool(expected_plan)
    assert resolved["images"] == [entry["name"] for entry in expected_plan]
    expected_matrix = [
        {"image": entry["name"], "arch": arch, "version": entry["version"]}
        for entry in expected_plan
        for arch in ("amd64", "arm64")
    ]
    assert resolved["matrix"] == {"include": expected_matrix}


def test_merge_planned_images_uses_per_image_tags(tmp_path):
    for name in ("agent", "cua"):
        (tmp_path / f"{name}-amd64.digest").write_text("sha256:" + "1" * 64 + "\n")
        (tmp_path / f"{name}-arm64.digest").write_text("sha256:" + "2" * 64 + "\n")
    plan = [
        {
            "name": "agent",
            "package_name": "quicksand-agent",
            "version": "0.6.0",
            "is_stable": True,
            "tags": ["0.6.0", "sha-abc1234", "latest"],
        },
        {
            "name": "cua",
            "package_name": "quicksand-cua",
            "version": "0.5.0a1",
            "is_stable": False,
            "tags": ["0.5.0a1", "sha-abc1234"],
        },
    ]
    with (
        patch.object(
            build_oci_image,
            "_validate_planned_source_digests",
            side_effect=lambda *, digests_by_arch, **_kw: dict(digests_by_arch),
        ),
        patch.object(build_oci_image, "_resolve_ref_platform_digests", return_value=None),
        patch.object(build_oci_image.subprocess, "run") as mock_run,
    ):
        published = build_oci_image.merge_planned_images(
            plan=plan,
            digest_dir=tmp_path,
            registry="ghcr.io/microsoft/quicksand",
        )
    assert published == [
        "ghcr.io/microsoft/quicksand/agent:0.6.0",
        "ghcr.io/microsoft/quicksand/agent:sha-abc1234",
        "ghcr.io/microsoft/quicksand/agent:latest",
        "ghcr.io/microsoft/quicksand/cua:0.5.0a1",
        "ghcr.io/microsoft/quicksand/cua:sha-abc1234",
    ]
    assert mock_run.call_count == 2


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
        extra_tags=["canary"],
        push_latest=True,
    )
    assert resolved["tags"] == ["sha-abcdef1", "canary", "latest"]
    assert resolved["is_stable"] is True

    with pytest.raises(ValueError, match="Invalid OCI tag"):
        build_oci_image.resolve_dispatch_tags(
            git_sha="abcdef1234567890",
            extra_tags=["bad;tag"],
            push_latest=False,
        )

    for reserved in ("latest", "LATEST", "sha-deadbee", "SHA-1234567"):
        with pytest.raises(ValueError, match="Reserved tag"):
            build_oci_image.resolve_dispatch_tags(
                git_sha="abcdef1234567890",
                extra_tags=[reserved],
                push_latest=False,
            )

    for version_tag in ("0.15.0", "v0.16.0", "0.16.0a1", "0.16.0.dev0"):
        with pytest.raises(ValueError, match="Release-version tag"):
            build_oci_image.resolve_dispatch_tags(
                git_sha="abcdef1234567890",
                extra_tags=[version_tag],
                push_latest=False,
            )


def test_filter_stale_latest_tags_prevents_rollback():
    tags = ["0.16.0", "sha-aaa1111", "latest"]
    head_sha = "a" * 40
    older_sha = "1" * 40
    diverged_sha = "2" * 40

    def _run_factory(*, ancestor_ok: bool = True, tag_stdout: str = "oci-images/sha-aaa1111\n"):
        def _fake_run(cmd, **kwargs):
            if cmd[:2] == ["git", "rev-parse"]:
                return subprocess.CompletedProcess(cmd, 0, stdout=f"{head_sha}\n", stderr="")
            if cmd[:2] == ["git", "merge-base"]:
                rc = 0 if ancestor_ok else 1
                return subprocess.CompletedProcess(cmd, rc, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout=tag_stdout, stderr="")

        return _fake_run

    # Only our own marker + older ancestor serving :latest -> allow promotion.
    with (
        patch.object(build_oci_image.subprocess, "run", side_effect=_run_factory(ancestor_ok=True)),
        patch.object(
            build_oci_image, "_get_published_latest_revisions", return_value=({older_sha}, [])
        ),
    ):
        out_tags, promote = build_oci_image.filter_stale_latest_tags(
            tags=tags, sha_tag="sha-aaa1111", registry="ghcr.io/microsoft/quicksand"
        )
    assert out_tags == tags
    assert promote is True

    # Diverged or newer commit currently serving :latest -> strip latest even without Git marker.
    with (
        patch.object(
            build_oci_image.subprocess, "run", side_effect=_run_factory(ancestor_ok=False)
        ),
        patch.object(
            build_oci_image, "_get_published_latest_revisions", return_value=({diverged_sha}, [])
        ),
    ):
        out_tags, promote = build_oci_image.filter_stale_latest_tags(
            tags=tags, sha_tag="sha-aaa1111", registry="ghcr.io/microsoft/quicksand"
        )
    assert out_tags == ["0.16.0", "sha-aaa1111"]
    assert promote is False

    # Existing :latest with unverifiable revision (missing/malformed label) -> strip latest.
    with (
        patch.object(build_oci_image.subprocess, "run", side_effect=_run_factory(ancestor_ok=True)),
        patch.object(
            build_oci_image,
            "_get_published_latest_revisions",
            return_value=(set(), ["ghcr.io/microsoft/quicksand/agent:latest"]),
        ),
    ):
        out_tags, promote = build_oci_image.filter_stale_latest_tags(
            tags=tags, sha_tag="sha-aaa1111", registry="ghcr.io/microsoft/quicksand"
        )
    assert out_tags == ["0.16.0", "sha-aaa1111"]
    assert promote is False

    # A newer descendant commit already has an oci-images/sha-* tag -> strip latest.
    with (
        patch.object(
            build_oci_image.subprocess,
            "run",
            side_effect=_run_factory(
                ancestor_ok=True,
                tag_stdout="oci-images/sha-bbb2222\noci-images/sha-aaa1111\n",
            ),
        ),
        patch.object(build_oci_image, "_get_published_latest_revisions", return_value=(set(), [])),
    ):
        out_tags, promote = build_oci_image.filter_stale_latest_tags(
            tags=tags, sha_tag="sha-aaa1111", registry="ghcr.io/microsoft/quicksand"
        )
    assert out_tags == ["0.16.0", "sha-aaa1111"]
    assert promote is False

    # Non-latest publishes return promote=False without touching registry.
    out_tags, promote = build_oci_image.filter_stale_latest_tags(
        tags=["0.16.0a1", "sha-aaa1111"],
        sha_tag="sha-aaa1111",
        registry="ghcr.io/microsoft/quicksand",
    )
    assert out_tags == ["0.16.0a1", "sha-aaa1111"]
    assert promote is False


def test_get_published_latest_revisions_skips_attestations_and_flags_unlabeled():
    class _FakeResp:
        def __init__(self, body: dict) -> None:
            self._body = json.dumps(body).encode()

        def read(self) -> bytes:
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    att_digest = "sha256:" + "1" * 64
    amd_digest = "sha256:" + "2" * 64
    arm_digest = "sha256:" + "4" * 64
    cfg_digest = "sha256:" + "3" * 64
    cfg_arm_digest = "sha256:" + "5" * 64
    valid_rev = "a" * 40

    def _index_with_attestation_first(req, *, timeout=30.0):
        url = req if isinstance(req, str) else req.full_url
        if "/token?" in url:
            return _FakeResp({"token": "tok"})
        if url.endswith("/manifests/latest"):
            return _FakeResp(
                {
                    "manifests": [
                        {
                            "digest": att_digest,
                            "platform": {"os": "unknown", "architecture": "unknown"},
                        },
                        {
                            "digest": amd_digest,
                            "platform": {"os": "linux", "architecture": "amd64"},
                        },
                        {
                            "digest": arm_digest,
                            "platform": {"os": "linux", "architecture": "arm64"},
                        },
                    ]
                }
            )
        if amd_digest in url:
            return _FakeResp({"config": {"digest": cfg_digest}})
        if arm_digest in url:
            return _FakeResp({"config": {"digest": cfg_arm_digest}})
        if cfg_digest in url:
            return _FakeResp(
                {"config": {"Labels": {"org.opencontainers.image.revision": valid_rev}}}
            )
        if cfg_arm_digest in url:
            if "/agent/" in url:
                return _FakeResp({"config": {"Labels": {}}})  # one arch missing revision!
            return _FakeResp(
                {"config": {"Labels": {"org.opencontainers.image.revision": valid_rev}}}
            )
        raise AssertionError(f"Unexpected URL: {url}")

    with patch.object(build_oci_image, "_urlopen", side_effect=_index_with_attestation_first):
        revs, unverified = build_oci_image._get_published_latest_revisions()
    assert revs == {valid_rev}
    assert unverified == ["ghcr.io/microsoft/quicksand/agent:latest"]


def test_same_origin_auth_redirect_handler_protects_credentials():
    import email.message
    import urllib.error
    import urllib.request

    handler = build_oci_image._SameOriginAuthRedirectHandler()
    req = urllib.request.Request(
        "https://ghcr.io/v2/microsoft/quicksand/agent/blobs/sha256:abc",
        headers={"Authorization": "Bearer secret-tok"},
    )
    headers = email.message.Message()

    # Cross-origin HTTPS redirect strips Authorization.
    cross = handler.redirect_request(
        req, None, 307, "Temporary Redirect", headers, "https://storage.example.test/blob?sig=1"
    )
    assert cross is not None
    assert not any(k.lower() == "authorization" for k, _ in cross.header_items())

    # Same-origin HTTPS redirect keeps Authorization.
    same = handler.redirect_request(
        req, None, 307, "Temporary Redirect", headers, "https://ghcr.io/v2/other"
    )
    assert same is not None
    assert same.get_header("Authorization") == "Bearer secret-tok"

    # HTTPS -> HTTP downgrade is rejected directly and on later hops after auth is stripped.
    with pytest.raises(urllib.error.HTTPError, match="HTTPS-to-HTTP"):
        handler.redirect_request(
            req, None, 307, "Temporary Redirect", headers, "http://storage.example.test/blob"
        )
    with pytest.raises(urllib.error.HTTPError, match="HTTPS-to-HTTP"):
        handler.redirect_request(
            cross, None, 307, "Temporary Redirect", headers, "http://cdn.example.test/blob?sig=1"
        )


def test_build_image_oci_error_redacts_secret_path(monkeypatch):
    monkeypatch.setenv("PIP_INDEX_URL", "https://user:pass@example.test/simple/")

    class _FailPopen:
        def __init__(self, cmd, **kwargs):
            self.stdout = iter([])

        def wait(self) -> int:
            return 1

    with (
        patch.object(build_oci_image.subprocess, "Popen", _FailPopen),
        pytest.raises(RuntimeError) as exc_info,
    ):
        build_oci_image.build_image_oci(name="agent", platform="linux/amd64")
    msg = str(exc_info.value)
    assert "Docker buildx build failed" in msg
    assert "python_indexes" not in msg
    assert "--secret" not in msg


def test_release_workflow_skip_to_build_oci_preserves_release_and_publish():
    import yaml

    workflow_path = build_oci_image.REPO_ROOT / ".github" / "workflows" / "release.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    job_names = list(workflow["jobs"].keys())
    assert job_names.index("plan-oci") < job_names.index("build-oci")
    assert job_names.index("build-oci") < job_names.index("publish-oci")
    assert job_names.index("publish-oci") < job_names.index("release")
    assert job_names.index("release") < job_names.index("publish")
    assert job_names.index("publish") < job_names.index("bump")

    # Resuming at build-oci or publish-oci keeps release, publish, and bump intact,
    # and release runs after publish-oci so a GHCR failure creates no git tags.
    for target in ("build-oci", "publish-oci"):
        skipped = set(job_names[: job_names.index(target)])
        assert "release" not in skipped
        assert "publish" not in skipped
        assert "publish-oci" not in skipped
        assert "bump" not in skipped

    # Validate checks reused wheel matrix completeness before release when build is skipped.
    validate_steps = workflow["jobs"]["validate"]["steps"]
    wheel_check = [
        s for s in validate_steps if s.get("name") == "Verify reused run has all wheel artifacts"
    ]
    assert len(wheel_check) == 1
    assert "build_matrix" in wheel_check[0]["run"] or "BUILD_MATRIX" in wheel_check[0]["run"]
    assert "wheels-" in wheel_check[0]["run"]

    # Verify-licenses downloads from reuse_run when build is skipped and verifies planned wheels.
    verify_steps = workflow["jobs"]["verify-licenses"]["steps"]
    reused_dl = [s for s in verify_steps if s.get("name") == "Download wheels from reused run"]
    assert len(reused_dl) == 1
    assert "needs.build.result == 'skipped'" in reused_dl[0]["if"]
    assert "reuse_run" in reused_dl[0]["with"]["run-id"]
    check_step = [
        s for s in verify_steps if s.get("name") == "Verify planned wheels and GPL licenses"
    ]
    assert len(check_step) == 1
    assert "verify_licenses.py" in check_step[0]["run"]
    assert "Missing built wheels" in check_step[0]["run"]


def test_verify_public_images_checks_anonymous_manifest_access():
    import email.message
    import urllib.error

    class _FakeResp:
        def __init__(self, body: bytes = b"", status: int = 200) -> None:
            self._body = body
            self.status = status

        def read(self) -> bytes:
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def _ok_urlopen(req, *, timeout=30.0):
        url = req if isinstance(req, str) else req.full_url
        if "/token?" in url:
            return _FakeResp(json.dumps({"token": "anon-tok"}).encode())
        assert req.get_method() == "HEAD"
        assert req.get_header("Authorization") == "Bearer anon-tok"
        return _FakeResp(status=200)

    with patch.object(build_oci_image, "_urlopen", side_effect=_ok_urlopen):
        refs = build_oci_image.verify_public_images(names=["agent", "cua"], tag="sha-abcdef1")
    assert refs == [
        "ghcr.io/microsoft/quicksand/agent:sha-abcdef1",
        "ghcr.io/microsoft/quicksand/cua:sha-abcdef1",
    ]

    def _private_urlopen(req, *, timeout=30.0):
        url = req if isinstance(req, str) else req.full_url
        if "/token?" in url:
            return _FakeResp(json.dumps({"token": "anon-tok"}).encode())
        raise urllib.error.HTTPError(url, 401, "Unauthorized", email.message.Message(), None)

    with (
        patch.object(build_oci_image, "_urlopen", side_effect=_private_urlopen),
        pytest.raises(RuntimeError, match="Public visibility"),
    ):
        build_oci_image.verify_public_images(names=["agent"], tag="sha-abcdef1")


def test_oci_image_packages_match_uvr_hooks():
    import uvr_hooks

    assert set(build_oci_image.PACKAGE_TO_OCI_IMAGE) == uvr_hooks._OCI_IMAGE_PACKAGES
    browser_pkgs = {
        spec.package_name
        for spec in build_oci_image.OCI_IMAGES.values()
        if spec.browser_ca_distrust is not None
    }
    assert browser_pkgs == set(uvr_hooks._OCI_BROWSER_TRUST_PACKAGES)


def test_uvr_hooks_fails_when_browser_trust_changed_without_browser_packages(tmp_path):
    import uvr_hooks

    def _fake_run(cmd, **kwargs):
        if cmd[:3] == ["git", "rev-parse", "--git-dir"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=".git\n", stderr="")
        if cmd[:2] == ["git", "tag"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="quicksand-cua/v0.5.0\n", stderr="")
        if cmd[:3] == ["git", "diff", "--name-only"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "packages/dev/quicksand-image-tools/"
                    "quicksand_image_tools/compromised_ca_certificates.json\n"
                ),
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    with patch.object(uvr_hooks.subprocess, "run", side_effect=_fake_run):
        with pytest.raises(RuntimeError, match="quicksand-cua"):
            uvr_hooks._check_shared_oci_inputs(tmp_path, {"quicksand-image-tools"})

        # Succeeds once all affected browser packages are in the plan.
        uvr_hooks._check_shared_oci_inputs(
            tmp_path,
            {"quicksand-alpine-desktop", "quicksand-ubuntu-desktop", "quicksand-cua"},
        )

    # PEP 440 ordering: stable v0.10.0 must be selected ahead of prerelease v0.10.0a3,
    # and versions above pyproject.toml's target release version are excluded.
    def _fake_pep440_tags(cmd, **kwargs):
        if cmd[:2] == ["git", "tag"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="quicksand-cua/v0.10.0a3\nquicksand-cua/v0.10.0\nquicksand-cua/v0.9.0\n",
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    with patch.object(uvr_hooks.subprocess, "run", side_effect=_fake_pep440_tags):
        assert (
            uvr_hooks._find_package_baseline_ref(tmp_path, "quicksand-cua")
            == "quicksand-cua/v0.10.0"
        )
        cua_dir = tmp_path / "packages" / "contrib" / "quicksand-cua"
        cua_dir.mkdir(parents=True)
        (cua_dir / "pyproject.toml").write_text(
            '[project]\nname = "quicksand-cua"\nversion = "0.10.0a4.dev0"\n',
            encoding="utf-8",
        )
        assert (
            uvr_hooks._find_package_baseline_ref(tmp_path, "quicksand-cua")
            == "quicksand-cua/v0.10.0a3"
        )


def test_merge_planned_images_enforces_immutable_version_tags(tmp_path):
    idx_amd = "sha256:" + "a" * 64
    idx_arm = "sha256:" + "b" * 64
    leaf_amd = "sha256:" + "1" * 64
    leaf_arm = "sha256:" + "2" * 64
    other_leaf = "sha256:" + "c" * 64
    (tmp_path / "agent-amd64.digest").write_text(f"{idx_amd}\n", encoding="utf-8")
    (tmp_path / "agent-arm64.digest").write_text(f"{idx_arm}\n", encoding="utf-8")

    plan = [
        {
            "name": "agent",
            "package_name": "quicksand-agent",
            "version": "0.6.0",
            "is_stable": True,
            "tags": ["0.6.0", "sha-abc1234", "latest"],
        }
    ]

    # Buildx exports single-arch indexes (containing platform manifest + provenance
    # attestation) that `imagetools create` flattens to child platform digests.
    # Comparing strict {arch: digest} maps must match on retry and fail on drift or arch swap.
    with (
        patch.object(
            build_oci_image,
            "_validate_planned_source_digests",
            return_value={"amd64": leaf_amd, "arm64": leaf_arm},
        ),
        patch.object(
            build_oci_image,
            "_resolve_ref_platform_digests",
            return_value={"amd64": other_leaf, "arm64": leaf_arm},
        ),
        patch.object(build_oci_image.subprocess, "run") as mock_run,
        pytest.raises(RuntimeError, match="Refusing to overwrite existing immutable OCI version"),
    ):
        build_oci_image.merge_planned_images(plan=plan, digest_dir=tmp_path)
    mock_run.assert_not_called()

    # Swapped amd64/arm64 digests on existing tag must also be rejected.
    with (
        patch.object(
            build_oci_image,
            "_validate_planned_source_digests",
            return_value={"amd64": leaf_amd, "arm64": leaf_arm},
        ),
        patch.object(
            build_oci_image,
            "_resolve_ref_platform_digests",
            return_value={"amd64": leaf_arm, "arm64": leaf_amd},
        ),
        patch.object(build_oci_image.subprocess, "run") as mock_run,
        pytest.raises(RuntimeError, match="Refusing to overwrite existing immutable OCI version"),
    ):
        build_oci_image.merge_planned_images(plan=plan, digest_dir=tmp_path)
    mock_run.assert_not_called()

    with (
        patch.object(
            build_oci_image,
            "_validate_planned_source_digests",
            return_value={"amd64": leaf_amd, "arm64": leaf_arm},
        ),
        patch.object(
            build_oci_image,
            "_resolve_ref_platform_digests",
            return_value={"amd64": leaf_amd, "arm64": leaf_arm},
        ),
        patch.object(build_oci_image.subprocess, "run") as mock_run,
    ):
        published = build_oci_image.merge_planned_images(plan=plan, digest_dir=tmp_path)
    mock_run.assert_called_once()
    cmd = mock_run.call_args.args[0]
    assert "ghcr.io/microsoft/quicksand/agent:0.6.0" not in cmd
    assert "ghcr.io/microsoft/quicksand/agent:sha-abc1234" in cmd
    assert "ghcr.io/microsoft/quicksand/agent:latest" in cmd
    assert "ghcr.io/microsoft/quicksand/agent:0.6.0" in published

    # Pre-push validation rejects mismatched OCI version/revision/arch BEFORE
    # writing any immutable version tag (e.g. accidental reuse of a standalone
    # oci-images.yml build whose version label is sha-abc1234 instead of 0.6.0).
    import email.message
    import urllib.error

    attestation = "sha256:" + "9" * 64
    cfg_amd = "sha256:" + "d" * 64
    cfg_arm = "sha256:" + "e" * 64

    class _IndexResp:
        def __init__(self, payload: dict) -> None:
            self.headers: dict[str, str] = {}
            self._data = json.dumps(payload).encode()

        def read(self) -> bytes:
            return self._data

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def _make_prepush_open(*, version_label: str = "0.6.0", revision_label: str = "abc1234"):
        def _open(req, *, timeout=30.0):
            url = req if isinstance(req, str) else req.full_url
            if "/token?" in url:
                return _IndexResp({"token": "tok"})
            if url.endswith(f"/manifests/{idx_amd}"):
                return _IndexResp(
                    {
                        "manifests": [
                            {
                                "digest": leaf_amd,
                                "platform": {"os": "linux", "architecture": "amd64"},
                            },
                            {
                                "digest": attestation,
                                "platform": {"os": "unknown", "architecture": "unknown"},
                            },
                        ]
                    }
                )
            if url.endswith(f"/manifests/{idx_arm}"):
                return _IndexResp(
                    {
                        "manifests": [
                            {
                                "digest": leaf_arm,
                                "platform": {"os": "linux", "architecture": "arm64"},
                            }
                        ]
                    }
                )
            if url.endswith(f"/manifests/{leaf_amd}"):
                return _IndexResp({"config": {"digest": cfg_amd}})
            if url.endswith(f"/manifests/{leaf_arm}"):
                return _IndexResp({"config": {"digest": cfg_arm}})
            if url.endswith(f"/blobs/{cfg_amd}"):
                return _IndexResp(
                    {
                        "os": "linux",
                        "architecture": "amd64",
                        "config": {
                            "Labels": {
                                "org.opencontainers.image.version": version_label,
                                "org.opencontainers.image.revision": revision_label,
                            }
                        },
                    }
                )
            if url.endswith(f"/blobs/{cfg_arm}"):
                return _IndexResp(
                    {
                        "os": "linux",
                        "architecture": "arm64",
                        "config": {
                            "Labels": {
                                "org.opencontainers.image.version": version_label,
                                "org.opencontainers.image.revision": revision_label,
                            }
                        },
                    }
                )
            raise urllib.error.HTTPError(url, 404, "Not Found", email.message.Message(), None)

        return _open

    with (
        patch.object(
            build_oci_image, "_urlopen", side_effect=_make_prepush_open(version_label="sha-abc1234")
        ),
        patch.object(build_oci_image.subprocess, "run") as mock_run,
        pytest.raises(RuntimeError, match=r"org\.opencontainers\.image\.version"),
    ):
        build_oci_image.merge_planned_images(
            plan=plan, digest_dir=tmp_path, expected_revision="abc1234"
        )
    mock_run.assert_not_called()

    with (
        patch.object(
            build_oci_image, "_urlopen", side_effect=_make_prepush_open(revision_label="deadbeef")
        ),
        patch.object(build_oci_image.subprocess, "run") as mock_run,
        pytest.raises(RuntimeError, match=r"org\.opencontainers\.image\.revision"),
    ):
        build_oci_image.merge_planned_images(
            plan=plan, digest_dir=tmp_path, expected_revision="abc1234"
        )
    mock_run.assert_not_called()

    # Source index carrying an extra unexpected runnable platform must be rejected
    # before writing any immutable tag.
    def _extra_platform_open(req, *, timeout=30.0):
        url = req if isinstance(req, str) else req.full_url
        if url.endswith(f"/manifests/{idx_amd}"):
            return _IndexResp(
                {
                    "manifests": [
                        {
                            "digest": leaf_amd,
                            "platform": {"os": "linux", "architecture": "amd64"},
                        },
                        {
                            "digest": other_leaf,
                            "platform": {"os": "linux", "architecture": "arm64"},
                        },
                    ]
                }
            )
        return _make_prepush_open()(req, timeout=timeout)

    with (
        patch.object(build_oci_image, "_urlopen", side_effect=_extra_platform_open),
        patch.object(build_oci_image.subprocess, "run") as mock_run,
        pytest.raises(RuntimeError, match="unexpected runnable platforms"),
    ):
        build_oci_image.merge_planned_images(
            plan=plan, digest_dir=tmp_path, expected_revision="abc1234"
        )
    mock_run.assert_not_called()

    # Valid labels + Buildx attestation index -> succeeds and publishes all tags.
    with (
        patch.object(build_oci_image, "_urlopen", side_effect=_make_prepush_open()),
        patch.object(build_oci_image.subprocess, "run") as mock_run,
    ):
        published_fresh = build_oci_image.merge_planned_images(
            plan=plan, digest_dir=tmp_path, expected_revision="abc1234"
        )
    mock_run.assert_called_once()
    assert "ghcr.io/microsoft/quicksand/agent:0.6.0" in published_fresh

    # Verify _resolve_ref_platform_digests itself unpacks a Buildx single-arch
    # index with an unknown/unknown provenance attestation manifest into a strict
    # {arch: digest} map and rejects unexpected/duplicate runnable platforms.
    with patch.object(build_oci_image, "_urlopen", side_effect=_make_prepush_open()):
        assert build_oci_image._resolve_ref_platform_digests(
            registry="ghcr.io/microsoft/quicksand",
            name="agent",
            reference=idx_amd,
        ) == {"amd64": leaf_amd}

    def _bad_existing_index(req, *, timeout=30.0):
        url = req if isinstance(req, str) else req.full_url
        if "/token?" in url:
            return _IndexResp({"token": "tok"})
        return _IndexResp(
            {
                "manifests": [
                    {"digest": leaf_amd, "platform": {"os": "linux", "architecture": "amd64"}},
                    {"digest": leaf_arm, "platform": {"os": "linux", "architecture": "arm64"}},
                    {"digest": other_leaf, "platform": {"os": "linux", "architecture": "ppc64le"}},
                ]
            }
        )

    with (
        patch.object(build_oci_image, "_urlopen", side_effect=_bad_existing_index),
        pytest.raises(RuntimeError, match="unexpected runnable platform linux/ppc64le"),
    ):
        build_oci_image._resolve_ref_platform_digests(
            registry="ghcr.io/microsoft/quicksand",
            name="agent",
            reference="0.6.0",
        )


def test_verify_plan_from_uvr_plan_recovery_guard(monkeypatch):
    calls: list[tuple[list[dict], str | None]] = []

    def _fake_verify_planned(*, plan, registry, timeout=30.0, expected_revision=None):
        calls.append((plan, expected_revision))
        return [f"{registry}/{e['name']}:{e['version']}" for e in plan]

    monkeypatch.setattr(build_oci_image, "verify_planned_images", _fake_verify_planned)
    monkeypatch.setenv("GITHUB_SHA", "deadbeef" * 5)

    # No GHCR packages -> exits 0 without calling registry.
    monkeypatch.setenv(
        "UVR_PLAN",
        json.dumps(
            {"releases": [{"name": "quicksand-core", "release_version": {"raw": "0.17.0"}}]}
        ),
    )
    assert build_oci_image.main(["verify-plan", "--from-uvr-plan"]) == 0
    assert calls == []

    # GHCR package present -> verifies exact version tag + GITHUB_SHA revision.
    monkeypatch.setenv(
        "UVR_PLAN",
        json.dumps(
            {"releases": [{"name": "quicksand-agent", "release_version": {"raw": "0.6.0"}}]}
        ),
    )
    assert build_oci_image.main(["verify-plan", "--from-uvr-plan"]) == 0
    assert len(calls) == 1
    assert calls[0][0][0]["name"] == "agent"
    assert calls[0][0][0]["tags"] == ["0.6.0"]
    assert calls[0][1] == "deadbeef" * 5


def test_verify_public_images_checks_arches_and_revision_labels():
    amd_digest = "sha256:" + "a" * 64
    arm_digest = "sha256:" + "b" * 64
    cfg_amd = "sha256:" + "1" * 64
    cfg_arm = "sha256:" + "2" * 64

    class _Resp:
        def __init__(self, payload: dict) -> None:
            self.status = 200
            self._data = json.dumps(payload).encode()

        def read(self) -> bytes:
            return self._data

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def _make_urlopen(
        *, include_arm: bool = True, revision: str = "abc123", version: str = "0.6.0"
    ):
        manifests = [
            {
                "digest": amd_digest,
                "platform": {"os": "linux", "architecture": "amd64"},
            }
        ]
        if include_arm:
            manifests.append(
                {
                    "digest": arm_digest,
                    "platform": {"os": "linux", "architecture": "arm64"},
                }
            )

        def _fake(req, *, timeout=30.0):
            url = req if isinstance(req, str) else req.full_url
            if "/token?" in url:
                return _Resp({"token": "anon"})
            if url.endswith("/manifests/0.6.0"):
                return _Resp({"manifests": manifests})
            if url.endswith(f"/manifests/{amd_digest}"):
                return _Resp({"config": {"digest": cfg_amd}})
            if url.endswith(f"/manifests/{arm_digest}"):
                return _Resp({"config": {"digest": cfg_arm}})
            if url.endswith(f"/blobs/{cfg_amd}"):
                return _Resp(
                    {
                        "os": "linux",
                        "architecture": "amd64",
                        "config": {
                            "Labels": {
                                "org.opencontainers.image.revision": revision,
                                "org.opencontainers.image.version": version,
                            }
                        },
                    }
                )
            if url.endswith(f"/blobs/{cfg_arm}"):
                return _Resp(
                    {
                        "os": "linux",
                        "architecture": "arm64",
                        "config": {
                            "Labels": {
                                "org.opencontainers.image.revision": revision,
                                "org.opencontainers.image.version": version,
                            }
                        },
                    }
                )
            raise AssertionError(f"Unexpected URL: {url}")

        return _fake

    with patch.object(build_oci_image, "_urlopen", side_effect=_make_urlopen()):
        verified = build_oci_image.verify_public_images(
            names=["agent"],
            tag="0.6.0",
            require_all_arches=True,
            expected_revision="abc123",
            expected_version="0.6.0",
        )
    assert verified == ["ghcr.io/microsoft/quicksand/agent:0.6.0"]

    with (
        patch.object(build_oci_image, "_urlopen", side_effect=_make_urlopen(include_arm=False)),
        pytest.raises(RuntimeError, match="missing required architectures"),
    ):
        build_oci_image.verify_public_images(names=["agent"], tag="0.6.0", require_all_arches=True)

    with (
        patch.object(build_oci_image, "_urlopen", side_effect=_make_urlopen(revision="wrong")),
        pytest.raises(RuntimeError, match="revision"),
    ):
        build_oci_image.verify_public_images(
            names=["agent"], tag="0.6.0", require_all_arches=True, expected_revision="abc123"
        )

    with (
        patch.object(build_oci_image, "_urlopen", side_effect=_make_urlopen(version="0.5.0")),
        pytest.raises(RuntimeError, match="version"),
    ):
        build_oci_image.verify_public_images(
            names=["agent"], tag="0.6.0", require_all_arches=True, expected_version="0.6.0"
        )

    # Duplicate runnable arch descriptor in the published index must fail verification.
    dup_arm = "sha256:" + "f" * 64

    def _dup_arch_open(req, *, timeout=30.0):
        url = req if isinstance(req, str) else req.full_url
        if url.endswith("/manifests/0.6.0"):
            return _Resp(
                {
                    "manifests": [
                        {
                            "digest": amd_digest,
                            "platform": {"os": "linux", "architecture": "amd64"},
                        },
                        {
                            "digest": dup_arm,
                            "platform": {"os": "linux", "architecture": "arm64"},
                        },
                        {
                            "digest": arm_digest,
                            "platform": {"os": "linux", "architecture": "arm64"},
                        },
                    ]
                }
            )
        return _make_urlopen()(req, timeout=timeout)

    with (
        patch.object(build_oci_image, "_urlopen", side_effect=_dup_arch_open),
        pytest.raises(RuntimeError, match="duplicate linux/arm64"),
    ):
        build_oci_image.verify_public_images(names=["agent"], tag="0.6.0", require_all_arches=True)

    # Swapped leaf config architecture must fail even when no label checks are requested.
    def _swapped_cfg_open(req, *, timeout=30.0):
        url = req if isinstance(req, str) else req.full_url
        if url.endswith(f"/blobs/{cfg_arm}"):
            return _Resp({"os": "linux", "architecture": "amd64", "config": {"Labels": {}}})
        return _make_urlopen()(req, timeout=timeout)

    with (
        patch.object(build_oci_image, "_urlopen", side_effect=_swapped_cfg_open),
        pytest.raises(RuntimeError, match="arm64 manifest config declares linux/amd64"),
    ):
        build_oci_image.verify_public_images(names=["agent"], tag="0.6.0", require_all_arches=True)


def test_filter_release_plan_tags_guards_latest_per_image():
    plan = [
        {
            "name": "agent",
            "package_name": "quicksand-agent",
            "version": "0.6.0",
            "is_stable": True,
            "tags": ["0.6.0", "sha-abc1234", "latest"],
        },
        {
            "name": "cua",
            "package_name": "quicksand-cua",
            "version": "0.5.0",
            "is_stable": True,
            "tags": ["0.5.0", "sha-abc1234", "latest"],
        },
    ]

    def _fake_filter(*, tags, sha_tag, names=None, **kwargs):
        if names == ["agent"]:
            return [t for t in tags if t != "latest"], False
        return list(tags), True

    with patch.object(build_oci_image, "filter_stale_latest_tags", side_effect=_fake_filter):
        filtered, promoted = build_oci_image.filter_release_plan_tags(
            plan=plan, sha_tag="sha-abc1234"
        )

    assert filtered[0]["tags"] == ["0.6.0", "sha-abc1234"]
    assert filtered[1]["tags"] == ["0.5.0", "sha-abc1234", "latest"]
    assert promoted == ["cua"]


def test_verify_planned_images_checks_each_planned_image_version_tag():
    plan = [
        {
            "name": "agent",
            "package_name": "quicksand-agent",
            "version": "0.6.0",
            "is_stable": True,
            "tags": ["0.6.0", "sha-abc1234", "latest"],
        },
        {
            "name": "cua",
            "package_name": "quicksand-cua",
            "version": "0.5.0a1",
            "is_stable": False,
            "tags": ["0.5.0a1", "sha-abc1234"],
        },
    ]
    calls: list[tuple[list[str], str, str, bool, str | None, str | None]] = []

    def _fake_verify(
        *,
        names,
        tag,
        registry,
        timeout=30.0,
        require_all_arches=False,
        expected_revision=None,
        expected_version=None,
    ):
        calls.append(
            (list(names), tag, registry, require_all_arches, expected_revision, expected_version)
        )
        return [f"{registry}/{names[0]}:{tag}"]

    with patch.object(build_oci_image, "verify_public_images", side_effect=_fake_verify):
        verified = build_oci_image.verify_planned_images(
            plan=plan,
            registry="ghcr.io/microsoft/quicksand",
            expected_revision="abc1234",
        )

    assert calls == [
        (["agent"], "0.6.0", "ghcr.io/microsoft/quicksand", True, "abc1234", "0.6.0"),
        (["cua"], "0.5.0a1", "ghcr.io/microsoft/quicksand", True, "abc1234", "0.5.0a1"),
    ]
    assert verified == [
        "ghcr.io/microsoft/quicksand/agent:0.6.0",
        "ghcr.io/microsoft/quicksand/cua:0.5.0a1",
    ]


def test_shipped_oci_dockerfiles_declare_min_disk_size_label():
    expected = {
        "agent": "10240",
        "cua": "10240",
        "alpine-desktop": "5120",
        "ubuntu-desktop": "5120",
    }
    for name, mb in expected.items():
        text = (
            build_oci_image.REPO_ROOT / build_oci_image.OCI_IMAGES[name].context_dir / "Dockerfile"
        ).read_text(encoding="utf-8")
        assert f'LABEL io.quicksand.min-disk-size-mb="{mb}"' in text


def test_oci_min_disk_size_label_is_applied_and_capped():
    from quicksand_core.qemu.oci import _compute_disk_geometry, _parse_min_disk_size_bytes

    assert _parse_min_disk_size_bytes({}) == 0
    assert _parse_min_disk_size_bytes({"config": {"Labels": {}}}) == 0
    assert (
        _parse_min_disk_size_bytes(
            {"config": {"Labels": {"io.quicksand.min-disk-size-mb": "invalid"}}}
        )
        == 0
    )
    assert (
        _parse_min_disk_size_bytes({"config": {"Labels": {"io.quicksand.min-disk-size-mb": "-5"}}})
        == 0
    )

    five_gib = _parse_min_disk_size_bytes(
        {"config": {"Labels": {"io.quicksand.min-disk-size-mb": "5120"}}}
    )
    assert five_gib == 5120 * 1024 * 1024
    disk_bytes, inodes = _compute_disk_geometry(100 * 1024 * 1024, 500, min_disk_bytes=five_gib)
    assert disk_bytes == five_gib
    assert inodes >= five_gib // 16384

    ten_gib = _parse_min_disk_size_bytes(
        {"config": {"Labels": {"io.quicksand.min-disk-size-mb": "10240"}}}
    )
    disk_10, inodes_10 = _compute_disk_geometry(200 * 1024 * 1024, 1000, min_disk_bytes=ten_gib)
    assert disk_10 == ten_gib
    assert inodes_10 >= ten_gib // 16384

    huge = _parse_min_disk_size_bytes(
        {"config": {"Labels": {"io.quicksand.min-disk-size-mb": "999999999"}}}
    )
    assert huge == 256 * 1024 * 1024 * 1024


def test_oci_cache_readiness_invalidates_legacy_converter_marker(tmp_path):
    import httpx
    from quicksand_core.qemu.oci import (
        _COMPLETE_MARKER,
        _OCI_CONVERTER_VERSION,
        _image_cache_dir,
        _is_cached_image_ready,
        _legacy_image_cache_dir,
        pull_oci_image,
    )

    digest = "sha256:" + "a" * 64
    v2_dir = _image_cache_dir(tmp_path, digest)
    legacy_dir = _legacy_image_cache_dir(tmp_path, digest)
    assert v2_dir != legacy_dir
    assert f"v{_OCI_CONVERTER_VERSION}" in v2_dir.parts

    legacy_dir.mkdir(parents=True)
    (legacy_dir / "image.qcow2").write_bytes(b"legacy-qcow2")
    (legacy_dir / "manifest.json").write_text('{"arch": "amd64"}', encoding="utf-8")
    (legacy_dir / _COMPLETE_MARKER).write_text("ok\n", encoding="utf-8")

    # Legacy ("ok") disk triggers online v2 rebuild while staying usable offline.
    assert _is_cached_image_ready(legacy_dir, expected_arch="amd64") is False
    assert _is_cached_image_ready(legacy_dir, expected_arch="amd64", allow_legacy=True) is True

    # Offline fallback for a digest-pinned ref first pulled by tag (no tag pointer for @sha256:...)
    # must find the legacy cache directory.
    def _offline_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline", request=request)

    with httpx.Client(transport=httpx.MockTransport(_offline_handler)) as offline_client:
        result = pull_oci_image(
            f"ghcr.io/microsoft/quicksand/agent@{digest}",
            arch="amd64",
            cache_root=tmp_path,
            http_client=offline_client,
        )
    assert result == legacy_dir
    assert (legacy_dir / "image.qcow2").read_bytes() == b"legacy-qcow2"

    v2_dir.mkdir(parents=True)
    (v2_dir / "image.qcow2").write_bytes(b"v2-qcow2")
    (v2_dir / "manifest.json").write_text('{"arch": "amd64"}', encoding="utf-8")
    (v2_dir / _COMPLETE_MARKER).write_text(f"{_OCI_CONVERTER_VERSION}\n", encoding="utf-8")
    assert _is_cached_image_ready(v2_dir, expected_arch="amd64") is True
    assert _is_cached_image_ready(v2_dir, expected_arch="arm64") is False


@pytest.mark.asyncio
async def test_legacy_desktop_wheel_and_save_readiness_behavior(tmp_path, monkeypatch):
    from typing import Any, Literal

    from quicksand_core._types import ResolvedImage
    from quicksand_core.sandbox import Sandbox

    disk = tmp_path / "image.qcow2"
    disk.write_bytes(b"disk")
    overlay = tmp_path / "overlay.qcow2"
    overlay.write_bytes(b"overlay")

    async def _noop(*a, **kw):
        return None

    def _make_sb(
        source: Literal["local", "package"] | None,
        name: str,
        chain: list[Path],
        *,
        is_save: bool = False,
    ) -> Sandbox:
        sb = Sandbox(image=name, enable_display=True)
        sb._image = ResolvedImage(name=name, chain=chain, source=source, is_save=is_save)
        monkeypatch.setattr(sb, "_resolve_image", lambda: None)
        monkeypatch.setattr(sb, "_detect_accelerator", lambda: None)
        monkeypatch.setattr(sb, "_load_runtime", lambda: None)
        monkeypatch.setattr(sb, "_setup_disk", lambda: None)
        monkeypatch.setattr(sb, "_launch_process", lambda: None)
        monkeypatch.setattr(sb, "_connect_to_guest_agent", _noop)
        monkeypatch.setattr(sb, "_get_console_output", lambda max_bytes=16000: "")
        monkeypatch.setattr(sb, "_parse_boot_sub_phases", lambda timing: None)
        monkeypatch.setattr(sb, "_connect_to_qmp", _noop)
        monkeypatch.setattr(sb, "_verify_live_base_after_boot", lambda: None)
        monkeypatch.setattr(sb, "_post_boot_setup", _noop)
        return sb

    # 1. Legacy installed desktop wheel (bare or canonical pypi:// ref) waits
    # directly without opt-in probe.
    for legacy_name in ("ubuntu-desktop", "pypi://quicksand-ubuntu-desktop==0.10.1"):
        pkg_sb = _make_sb("package", legacy_name, [disk])
        pkg_cmds: list[object] = []

        async def _pkg_exec(cmd, *a, _cmds=pkg_cmds, **kw):
            _cmds.append(cmd)
            return SimpleNamespace(exit_code=0, stdout="", stderr="")

        monkeypatch.setattr(pkg_sb, "execute", _pkg_exec)
        await pkg_sb.start()
        assert len(pkg_cmds) == 1
        assert isinstance(pkg_cmds[0], str)
        assert "while [ ! -f /run/quicksand/desktop-ready ]" in pkg_cmds[0]

    # 2. Restored save from a legacy desktop package (bare or canonical pypi:// ref)
    # verifies /etc/quicksand/desktop-readiness if present and falls back to exact
    # shipped legacy desktop boot-hook SHA-256 digests when absent. Both probe
    # and wait run with cwd="/" and an explicit system PATH.
    legacy_save_sb = _make_sb(
        "package", "pypi://quicksand-ubuntu-desktop==0.10.1", [disk, overlay], is_save=True
    )
    save_calls: list[tuple[object, dict[str, Any]]] = []

    async def _save_exec(cmd, *a, **kw):
        save_calls.append((cmd, kw))
        return SimpleNamespace(exit_code=0, stdout="", stderr="")

    monkeypatch.setattr(legacy_save_sb, "execute", _save_exec)
    await legacy_save_sb.start()
    assert len(save_calls) == 2
    probe, probe_kw = save_calls[0]
    _wait, wait_kw = save_calls[1]
    assert isinstance(probe, list) and probe[:2] == ["/bin/sh", "-c"]
    assert "/etc/quicksand/desktop-readiness" in str(probe[2])
    assert "sha256sum" in str(probe[2])
    assert "06587fac8becaf8d68d5de11f3a40388ec9d2a8d9c15259106062572c35caf8b" in str(probe[2])
    assert probe_kw["cwd"] == "/"
    assert isinstance(probe_kw["env"], dict) and "/usr/bin" in str(probe_kw["env"].get("PATH"))
    assert wait_kw["cwd"] == "/"
    assert isinstance(wait_kw["env"], dict) and "/usr/bin" in str(wait_kw["env"].get("PATH"))

    # 3. Direct call from a legacy wheel wrapper (check_boot_hook=True, default
    # allow_legacy_save_hook) derives allow_legacy_save_hook from the legacy base.
    save_calls.clear()
    await legacy_save_sb._wait_for_shipped_desktop(30.0, check_boot_hook=True)
    assert len(save_calls) == 2
    save_probe = save_calls[0][0]
    assert isinstance(save_probe, list)
    assert "5b9813d842fba65765ca33660886c692050a2f8045dcb2de23741ae817d6aa27" in str(save_probe[2])

    # 4. Restored save from a non-legacy OCI/local image does NOT get the legacy
    # fallback: removing /etc/quicksand/desktop-readiness disables waiting.
    oci_save_sb = _make_sb("local", "my-oci-save", [disk, overlay], is_save=True)
    oci_save_cmds: list[object] = []

    async def _oci_save_exec(cmd, *a, **kw):
        oci_save_cmds.append(cmd)
        return SimpleNamespace(exit_code=1, stdout="", stderr="")

    monkeypatch.setattr(oci_save_sb, "execute", _oci_save_exec)
    await oci_save_sb.start()
    assert len(oci_save_cmds) == 1
    oci_save_probe = oci_save_cmds[0]
    assert isinstance(oci_save_probe, list)
    assert "/etc/quicksand/desktop-readiness" in str(oci_save_probe[2])
    assert "5b9813d842fba65765ca33660886c692050a2f8045dcb2de23741ae817d6aa27" not in str(
        oci_save_probe[2]
    )

    # 5. Fresh OCI/custom image requires /etc/quicksand/desktop-readiness matching
    # the SHA-256 of /etc/quicksand/boot (no legacy fallback).
    fresh_sb = _make_sb("local", "custom-oci", [disk], is_save=False)
    fresh_cmds: list[object] = []

    async def _fresh_exec(cmd, *a, **kw):
        fresh_cmds.append(cmd)
        return SimpleNamespace(exit_code=1, stdout="", stderr="")

    monkeypatch.setattr(fresh_sb, "execute", _fresh_exec)
    await fresh_sb._wait_for_shipped_desktop(30.0, check_boot_hook=True)
    assert len(fresh_cmds) == 1
    fresh_probe = fresh_cmds[0]
    assert isinstance(fresh_probe, list)
    assert "/etc/quicksand/desktop-readiness" in str(fresh_probe[2])
    assert "5b9813d842fba65765ca33660886c692050a2f8045dcb2de23741ae817d6aa27" not in str(
        fresh_probe[2]
    )

    # 6. Checksum-tool failure (exit_code=2) raises RuntimeError rather than
    # silently skipping the wait.
    async def _tool_err_exec(cmd, *a, **kw):
        return SimpleNamespace(exit_code=2, stdout="", stderr="sha256sum: not found\n")

    monkeypatch.setattr(fresh_sb, "execute", _tool_err_exec)
    with pytest.raises(RuntimeError, match="exit_code=2"):
        await fresh_sb._wait_for_shipped_desktop(30.0, check_boot_hook=True)

    # 7. Execute the real probe logic in /bin/sh when sha256sum is available.
    if Path("/bin/sh").exists() and shutil.which("sha256sum"):
        etc_dir = tmp_path / "etc-quicksand"
        etc_dir.mkdir()
        marker = etc_dir / "desktop-readiness"
        hook = etc_dir / "boot"

        def _run_probe(script: str, *, env: dict[str, str] | None = None) -> int:
            localized = script.replace("/etc/quicksand/desktop-readiness", str(marker)).replace(
                "/etc/quicksand/boot", str(hook)
            )
            return subprocess.run(["/bin/sh", "-c", localized], check=False, env=env).returncode

        # a) Shipped OCI desktop boot hooks with matching SHA-256 marker -> 0.
        for name in ("alpine-desktop", "ubuntu-desktop"):
            real_hook = (
                build_oci_image.REPO_ROOT / build_oci_image.OCI_IMAGES[name].context_dir / "boot"
            ).read_text(encoding="utf-8")
            real_sha = hashlib.sha256(real_hook.encode()).hexdigest()
            hook.write_text(real_hook, encoding="utf-8")
            hook.chmod(0o755)
            marker.write_text(f"{real_sha}  {hook}\n", encoding="utf-8")
            assert _run_probe(str(fresh_probe[2])) == 0
            assert _run_probe(str(oci_save_probe[2])) == 0
            assert _run_probe(str(save_probe[2])) == 0

            # Missing sha256sum returns exit_code=2 (tool error, not exit_code=1).
            assert _run_probe(str(fresh_probe[2]), env={"PATH": str(tmp_path)}) == 2

            # Without marker: only legacy desktop save matches unmodified stock hook;
            # non-legacy OCI save and fresh image both skip (exit 1).
            marker.unlink()
            assert _run_probe(str(save_probe[2])) == 0
            assert _run_probe(str(oci_save_probe[2])) == 1
            assert _run_probe(str(fresh_probe[2])) == 1

            # Inserting an early `exit 0` into the stock hook invalidates the
            # legacy digest too (no text-scanning false positive).
            disabled_stock = real_hook.replace("#!/bin/sh\n", "#!/bin/sh\nexit 0\n", 1)
            hook.write_text(disabled_stock, encoding="utf-8")
            hook.chmod(0o755)
            assert _run_probe(str(save_probe[2])) == 1
            assert _run_probe(str(oci_save_probe[2])) == 1

        # b) Any modified/replaced boot hook fails the marker digest check -> 1.
        stock_hook = (
            "#!/bin/sh\n    mkdir -p /run/quicksand && touch /run/quicksand/desktop-ready\n"
        )
        stock_sha = hashlib.sha256(stock_hook.encode()).hexdigest()
        marker.write_text(f"{stock_sha}  {hook}\n", encoding="utf-8")
        for bad_hook in (
            "#!/bin/sh\nexit 0\n",
            "#!/bin/sh\n# touch /run/quicksand/desktop-ready\n",
            "#!/bin/sh\ntouch /run/quicksand/desktop-ready.old\n",
            "#!/bin/sh\necho 'disabled: touch /run/quicksand/desktop-ready not needed'\n",
        ):
            hook.write_text(bad_hook, encoding="utf-8")
            hook.chmod(0o755)
            assert _run_probe(str(fresh_probe[2])) == 1, f"Fresh matched {bad_hook!r}"
            assert _run_probe(str(save_probe[2])) == 1, f"Save matched {bad_hook!r}"


@pytest.mark.parametrize(
    ("parent_name", "expected_dist"),
    [
        ("ubuntu-desktop", "quicksand-ubuntu-desktop"),
        ("alpine-desktop", "quicksand-alpine-desktop"),
        ("quicksand-agent", "quicksand-agent"),
        ("quicksand-cua", "quicksand-cua"),
    ],
)
def test_missing_retired_save_parent_recommends_distribution_name(
    tmp_path, parent_name, expected_dist
):
    """Missing retired wheel parent for a save recommends the pinned distribution wheel name."""
    from quicksand_core._types import FilePatterns, SandboxConfig, SaveManifest
    from quicksand_core.qemu.image_resolver import ImageResolver

    save_dir = tmp_path / f"old-{parent_name}-save"
    overlays_dir = save_dir / FilePatterns.OVERLAYS_DIR
    overlays_dir.mkdir(parents=True)
    (overlays_dir / "0.qcow2").write_bytes(b"overlay")
    manifest = SaveManifest(
        version=1,
        config=SandboxConfig(image=parent_name),
        base_source="package",
        base_sha256="a" * 64,
    )
    (save_dir / FilePatterns.MANIFEST).write_text(manifest.model_dump_json(), encoding="utf-8")

    resolver = ImageResolver()
    with (
        patch.object(resolver, "_resolve_package_by_name", return_value=None),
        pytest.raises(RuntimeError) as exc_info,
    ):
        resolver._resolve_save(save_dir)

    msg = str(exc_info.value)
    assert f"quicksand install {expected_dist}==<version>" in msg
    assert f"quicksand install {parent_name}\n" not in msg


def test_missing_local_save_parent_named_like_retired_package_does_not_suggest_wheel(tmp_path):
    """A missing local save named 'ubuntu-desktop' reports base_path, not wheel install."""
    from quicksand_core._types import FilePatterns, SandboxConfig, SaveManifest
    from quicksand_core.qemu.image_resolver import ImageResolver

    save_dir = tmp_path / "local-desktop-save"
    overlays_dir = save_dir / FilePatterns.OVERLAYS_DIR
    overlays_dir.mkdir(parents=True)
    (overlays_dir / "0.qcow2").write_bytes(b"overlay")
    recorded_path = str(tmp_path / "missing-local-base" / "image.qcow2")
    manifest = SaveManifest(
        version=1,
        config=SandboxConfig(image="ubuntu-desktop"),
        base_source="local",
        base_path=recorded_path,
        base_sha256="b" * 64,
    )
    (save_dir / FilePatterns.MANIFEST).write_text(manifest.model_dump_json(), encoding="utf-8")

    resolver = ImageResolver()
    with (
        patch.object(resolver, "_resolve_save_parent", return_value=(None, {}, None)),
        pytest.raises(RuntimeError) as exc_info,
    ):
        resolver._resolve_save(save_dir)

    msg = str(exc_info.value)
    assert recorded_path in msg
    assert "Restore the matching local backing disk" in msg
    assert "quicksand install" not in msg


def test_build_image_oci_disables_cache_and_redacts_python_index_logs(
    tmp_path, monkeypatch, capsys
):
    """Agent/CUA builds pass --no-cache and scrub forwarded index credentials from build logs."""
    monkeypatch.setenv(
        "PIP_INDEX_URL",
        "https://sample%2Fname%2bpart:SECRETPASS88@private.example/TOKENPATH77/simple/",
    )
    captured_cmd: list[str] = []

    class _FakePopen:
        def __init__(self, cmd, **kwargs):
            captured_cmd.extend(cmd)
            self.stdout = iter(
                [
                    # pip renders %2F as / and uppercases %2b -> %2B while masking only password.
                    "Looking in indexes: https://sample/name%2Bpart:****@private.example/TOKENPATH77/simple/\n",
                    "Looking in indexes: https://sample/name%2Bpart@private.example/simple/\n",
                    "Downloading https://private.example/TOKENPATH77/pkg.whl\n",
                ]
            )

        def wait(self) -> int:
            return 0

    with patch.object(build_oci_image.subprocess, "Popen", _FakePopen):
        build_oci_image.build_image_oci(name="agent", platform="linux/amd64", load=True)

    assert "--no-cache" in captured_cmd
    assert any(arg.startswith("id=python_indexes,src=") for arg in captured_cmd)
    out = capsys.readouterr().out
    assert "sample/name%2Bpart" not in out
    assert "sample%2Fname%2bpart" not in out
    assert "SECRETPASS88" not in out
    assert "TOKENPATH77" not in out
    assert "<redacted>" in out

    # Even without configured mirror env vars, agent/cua still pass --no-cache so
    # switching back to default indexes never reuses a cached mirror layer.
    monkeypatch.delenv("PIP_INDEX_URL", raising=False)
    for var in build_oci_image._PYTHON_INDEX_VARIABLES:
        monkeypatch.delenv(var, raising=False)
    default_cmd: list[str] = []

    def _fake_run(cmd, **kwargs):
        default_cmd.extend(cmd)
        return SimpleNamespace(returncode=0)

    with patch.object(build_oci_image.subprocess, "run", _fake_run):
        build_oci_image.build_image_oci(name="agent", platform="linux/amd64", load=True)

    assert "--no-cache" in default_cmd


def test_release_workflow_publish_waits_for_publish_oci():
    """Both release and publish jobs wait for publish-oci unless publish-oci is skipped."""
    import yaml

    wf = yaml.safe_load(
        (build_oci_image.REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
    )
    assert "release" not in wf["jobs"]["publish-oci"]["needs"]
    for job_name in ("release", "publish"):
        job = wf["jobs"][job_name]
        assert "publish-oci" in job["needs"]
        cond = job["if"]
        assert "needs.publish-oci.result == 'success'" in cond
        assert "contains(fromJSON(inputs.plan).skip, 'publish-oci')" in cond


def test_is_legacy_desktop_base_ignores_oci_display_name_spoofing(tmp_path):
    """OCI images named quicksand-ubuntu-desktop-* are NOT treated as legacy desktop wheels."""
    from quicksand_core._types import FilePatterns, LocalImageManifest, ResolvedImage
    from quicksand_core.sandbox._sandbox import _is_legacy_desktop_base

    oci_dir = tmp_path / "oci"
    oci_dir.mkdir()
    (oci_dir / FilePatterns.MANIFEST).write_text(
        LocalImageManifest(
            version=1,
            name="quicksand-ubuntu-desktop-custom",
            arch="amd64",
            kernel="quicksand-kernel",
            source="example.org/quicksand-ubuntu-desktop:custom",
            created="2026-01-01T00:00:00Z",
        ).model_dump_json(),
        encoding="utf-8",
    )
    oci_img = ResolvedImage(
        name="quicksand-ubuntu-desktop-custom",
        chain=[oci_dir / "image.qcow2"],
        source="local",
        local_dir=oci_dir,
        is_save=True,
    )
    assert _is_legacy_desktop_base(oci_img) is False

    pypi_dir = tmp_path / "pypi"
    pypi_dir.mkdir()
    (pypi_dir / FilePatterns.MANIFEST).write_text(
        LocalImageManifest(
            version=1,
            name="quicksand-ubuntu-desktop-0.10.1",
            arch="amd64",
            kernel="quicksand-kernel",
            source="pypi://quicksand-ubuntu-desktop==0.10.1",
            created="2026-01-01T00:00:00Z",
        ).model_dump_json(),
        encoding="utf-8",
    )
    pypi_img = ResolvedImage(
        name="quicksand-ubuntu-desktop-0.10.1",
        chain=[pypi_dir / "image.qcow2"],
        source="local",
        local_dir=pypi_dir,
        is_save=True,
    )
    assert _is_legacy_desktop_base(pypi_img) is True


def test_cua_dockerfile_unlinks_playwright_node_in_install_layer():
    """Playwright's bundled Node binary is unlinked in the same RUN layer that installs it."""
    text = (
        build_oci_image.REPO_ROOT / build_oci_image.OCI_IMAGES["cua"].context_dir / "Dockerfile"
    ).read_text(encoding="utf-8")
    run_blocks = text.split("\nRUN ")
    install_blocks = [b for b in run_blocks if "playwright" in b and "pip install" in b]
    assert len(install_blocks) == 1
    assert '"driver" / "node").unlink()' in install_blocks[0]


def test_pull_oci_image_multi_arch_index_digest_zero_network_on_warm_cache(tmp_path):
    """Pinning a multi-arch OCI index digest hits the warm cache with zero HTTP calls."""
    import httpx
    from quicksand_core.qemu import oci

    child_manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": "sha256:" + "1" * 64,
                "size": 2,
            },
            "layers": [],
        }
    ).encode()
    child_digest = "sha256:" + hashlib.sha256(child_manifest).hexdigest()

    index_doc = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": child_digest,
                    "size": len(child_manifest),
                    "platform": {"os": "linux", "architecture": "amd64"},
                }
            ],
        }
    ).encode()
    index_digest = "sha256:" + hashlib.sha256(index_doc).hexdigest()

    # Pre-populate the built child image directory in v2 cache.
    child_dir = oci._image_cache_dir(tmp_path, child_digest)
    child_dir.mkdir(parents=True)
    (child_dir / "image.qcow2").write_bytes(b"qcow2")
    (child_dir / "manifest.json").write_text(
        json.dumps(
            {
                "version": 1,
                "name": "agent",
                "arch": "amd64",
                "kernel": "quicksand-kernel",
                "kernel_version": "0.1.0",
                "source": f"ghcr.io/microsoft/quicksand/agent@{index_digest}",
                "digest": child_digest,
                "created": "2026-01-01T00:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    (child_dir / oci._COMPLETE_MARKER).write_text(
        f"{oci._OCI_CONVERTER_VERSION}\n", encoding="utf-8"
    )

    requests_made: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requests_made.append(str(request.url))
        if request.url.path.endswith(f"/manifests/{index_digest}"):
            return httpx.Response(
                200,
                content=index_doc,
                headers={"Content-Type": "application/vnd.oci.image.index.v1+json"},
            )
        if request.url.path.endswith(f"/manifests/{child_digest}"):
            return httpx.Response(
                200,
                content=child_manifest,
                headers={"Content-Type": "application/vnd.oci.image.manifest.v1+json"},
            )
        return httpx.Response(404)

    ref = f"ghcr.io/microsoft/quicksand/agent@{index_digest}"
    with httpx.Client(transport=httpx.MockTransport(_handler)) as client:
        first = oci.pull_oci_image(ref, arch="amd64", cache_root=tmp_path, http_client=client)
    assert first == child_dir
    assert len(requests_made) == 2

    # Second call (bare digest AND decorative tag + digest) makes ZERO network calls.
    def _fail_handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"Unexpected network request on warm index digest: {request.url}")

    with httpx.Client(transport=httpx.MockTransport(_fail_handler)) as fail_client:
        second = oci.pull_oci_image(ref, arch="amd64", cache_root=tmp_path, http_client=fail_client)
        third = oci.pull_oci_image(
            f"ghcr.io/microsoft/quicksand/agent:v0.15.0@{index_digest}",
            arch="amd64",
            cache_root=tmp_path,
            http_client=fail_client,
        )
    assert second == child_dir
    assert third == child_dir

    # Tag-first pull warms the multi-arch index digest pointer too, so switching
    # from `:stable` to `@sha256:<index>` offline succeeds with zero HTTP calls.
    tag_first_root = tmp_path / "tag-first-cache"
    tf_child_dir = oci._image_cache_dir(tag_first_root, child_digest)
    tf_child_dir.mkdir(parents=True)
    (tf_child_dir / "image.qcow2").write_bytes(b"qcow2")
    (tf_child_dir / "manifest.json").write_text(
        (child_dir / "manifest.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (tf_child_dir / oci._COMPLETE_MARKER).write_text(
        f"{oci._OCI_CONVERTER_VERSION}\n", encoding="utf-8"
    )

    def _tag_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/manifests/stable"):
            return httpx.Response(
                200,
                content=index_doc,
                headers={"Content-Type": "application/vnd.oci.image.index.v1+json"},
            )
        if request.url.path.endswith(f"/manifests/{child_digest}"):
            return httpx.Response(
                200,
                content=child_manifest,
                headers={"Content-Type": "application/vnd.oci.image.manifest.v1+json"},
            )
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(_tag_handler)) as tag_client:
        warmed = oci.pull_oci_image(
            "ghcr.io/microsoft/quicksand/agent:stable",
            arch="amd64",
            cache_root=tag_first_root,
            http_client=tag_client,
        )
    assert warmed == tf_child_dir

    with httpx.Client(transport=httpx.MockTransport(_fail_handler)) as fail_client:
        pinned_after_tag = oci.pull_oci_image(
            ref, arch="amd64", cache_root=tag_first_root, http_client=fail_client
        )
    assert pinned_after_tag == tf_child_dir

    # Offline backwards compatibility: a v1 cache keyed by parsed.canonical for
    # tag@index-digest still resolves offline and migrates to the normalized pointer,
    # while a pointer with a mismatched ref is rejected offline.
    v1_root = tmp_path / "v1-cache"
    v1_child_dir = oci._legacy_image_cache_dir(v1_root, child_digest)
    v1_child_dir.mkdir(parents=True)
    (v1_child_dir / "image.qcow2").write_bytes(b"qcow2")
    (v1_child_dir / "manifest.json").write_text(
        (child_dir / "manifest.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (v1_child_dir / oci._COMPLETE_MARKER).write_text("1\n", encoding="utf-8")

    tagged_ref = f"ghcr.io/microsoft/quicksand/agent:v0.15.0@{index_digest}"
    tagged_parsed = oci.parse_oci_ref(tagged_ref)
    v1_ptr = oci._legacy_tag_pointer_path(v1_root, tagged_parsed.canonical, "amd64")
    oci._write_tag_pointer(v1_ptr, tagged_parsed.canonical, "amd64", child_digest)

    def _offline_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline", request=request)

    with httpx.Client(transport=httpx.MockTransport(_offline_handler)) as offline_client:
        recovered = oci.pull_oci_image(
            tagged_ref, arch="amd64", cache_root=v1_root, http_client=offline_client
        )
        # Subsequent bare repo@digest offline pull also succeeds via legacy normalization
        # without promoting the unverified v1 pointer into v2's tags/v2/ directory.
        recovered_bare = oci.pull_oci_image(
            ref, arch="amd64", cache_root=v1_root, http_client=offline_client
        )
    assert recovered == v1_child_dir
    assert recovered_bare == v1_child_dir
    bare_key = f"docker://ghcr.io/microsoft/quicksand/agent@{index_digest}"
    assert not oci._tag_pointer_path(v1_root, bare_key, "amd64").exists()
    assert oci._legacy_tag_pointer_path(v1_root, bare_key, "amd64").is_file()

    # Tampered/mismatched pointer ref must be rejected on offline fallback too.
    bad_root = tmp_path / "bad-cache"
    bad_child_dir = oci._image_cache_dir(bad_root, child_digest)
    bad_child_dir.mkdir(parents=True)
    (bad_child_dir / "image.qcow2").write_bytes(b"qcow2")
    (bad_child_dir / "manifest.json").write_text(
        (child_dir / "manifest.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (bad_child_dir / oci._COMPLETE_MARKER).write_text(
        f"{oci._OCI_CONVERTER_VERSION}\n", encoding="utf-8"
    )
    bad_key = f"docker://ghcr.io/microsoft/quicksand/agent@{index_digest}"
    bad_ptr = oci._tag_pointer_path(bad_root, bad_key, "amd64")
    oci._write_tag_pointer(bad_ptr, "docker://evil/other@sha256:" + "9" * 64, "amd64", child_digest)

    with (
        httpx.Client(transport=httpx.MockTransport(_offline_handler)) as offline_client,
        pytest.raises(RuntimeError, match="Failed to fetch OCI manifest"),
    ):
        oci.pull_oci_image(ref, arch="amd64", cache_root=bad_root, http_client=offline_client)


def test_pull_oci_image_legacy_v1_digest_survives_registry_404(tmp_path):
    """Upgrading to v2 cache does not strand a complete v1 digest-pinned image on HTTP 404."""
    import httpx
    from quicksand_core.qemu import oci

    platform_digest = "sha256:" + "a" * 64
    v1_dir = oci._legacy_image_cache_dir(tmp_path, platform_digest)
    v1_dir.mkdir(parents=True)
    (v1_dir / "image.qcow2").write_bytes(b"qcow2")
    (v1_dir / "manifest.json").write_text(
        json.dumps(
            {
                "version": 1,
                "name": "agent",
                "arch": "amd64",
                "kernel": "quicksand-kernel",
                "kernel_version": "0.1.0",
                "source": f"ghcr.io/microsoft/quicksand/agent@{platform_digest}",
                "digest": platform_digest,
                "created": "2026-01-01T00:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    (v1_dir / oci._COMPLETE_MARKER).write_text("1\n", encoding="utf-8")

    for status_code in (401, 403, 404, 429, 503):

        def _err_handler(request: httpx.Request, code: int = status_code) -> httpx.Response:
            return httpx.Response(code, request=request)

        with httpx.Client(transport=httpx.MockTransport(_err_handler)) as client:
            recovered = oci.pull_oci_image(
                f"ghcr.io/microsoft/quicksand/agent@{platform_digest}",
                arch="amd64",
                cache_root=tmp_path,
                http_client=client,
            )
            assert recovered == v1_dir

    # Bearer token endpoint returning auth failure (401/403) or transient 429/503
    # also falls back to exact digest-pinned legacy v1 cache (while mutable tags still fail).
    for token_code in (401, 403, 429, 503):

        def _bearer_outage(request: httpx.Request, code: int = token_code) -> httpx.Response:
            if request.url.path == "/token":
                return httpx.Response(code, request=request)
            return httpx.Response(
                401,
                headers={
                    "WWW-Authenticate": (
                        'Bearer realm="https://ghcr.io/token",service="ghcr.io",'
                        'scope="repository:microsoft/quicksand/agent:pull"'
                    )
                },
                request=request,
            )

        with httpx.Client(transport=httpx.MockTransport(_bearer_outage)) as client:
            recovered = oci.pull_oci_image(
                f"ghcr.io/microsoft/quicksand/agent@{platform_digest}",
                arch="amd64",
                cache_root=tmp_path,
                http_client=client,
            )
            assert recovered == v1_dir

    # Manifest HTTP 200 followed by config blob 404/429/503 also falls back to legacy v1 cache.
    leaf_body = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": "sha256:" + "f" * 64,
                "size": 2,
            },
            "layers": [],
        }
    ).encode()
    leaf_digest = "sha256:" + hashlib.sha256(leaf_body).hexdigest()
    v1_leaf_dir = oci._legacy_image_cache_dir(tmp_path, leaf_digest)
    v1_leaf_dir.mkdir(parents=True)
    (v1_leaf_dir / "image.qcow2").write_bytes(b"qcow2")
    (v1_leaf_dir / "manifest.json").write_text(
        (v1_dir / "manifest.json")
        .read_text(encoding="utf-8")
        .replace(platform_digest, leaf_digest),
        encoding="utf-8",
    )
    (v1_leaf_dir / oci._COMPLETE_MARKER).write_text("1\n", encoding="utf-8")

    for blob_code in (404, 429, 503):

        def _blob_fail(request: httpx.Request, code: int = blob_code) -> httpx.Response:
            if f"/manifests/{leaf_digest}" in request.url.path:
                return httpx.Response(
                    200,
                    content=leaf_body,
                    headers={"Content-Type": "application/vnd.oci.image.manifest.v1+json"},
                    request=request,
                )
            return httpx.Response(code, request=request)

        with httpx.Client(transport=httpx.MockTransport(_blob_fail)) as client:
            recovered = oci.pull_oci_image(
                f"ghcr.io/microsoft/quicksand/agent@{leaf_digest}",
                arch="amd64",
                cache_root=tmp_path,
                http_client=client,
            )
            assert recovered == v1_leaf_dir

    # Index-pinned pull that resolves leaf_digest, hits blob 503, and falls back to
    # v1_leaf_dir persists the verified index->leaf pointer so an offline retry succeeds.
    idx_for_v1 = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": leaf_digest,
                    "size": len(leaf_body),
                    "platform": {"os": "linux", "architecture": "amd64"},
                }
            ],
        }
    ).encode()
    idx_for_v1_digest = "sha256:" + hashlib.sha256(idx_for_v1).hexdigest()

    def _idx_blob_503(request: httpx.Request) -> httpx.Response:
        if f"/manifests/{idx_for_v1_digest}" in request.url.path:
            return httpx.Response(
                200,
                content=idx_for_v1,
                headers={"Content-Type": "application/vnd.oci.image.index.v1+json"},
                request=request,
            )
        if f"/manifests/{leaf_digest}" in request.url.path:
            return httpx.Response(
                200,
                content=leaf_body,
                headers={"Content-Type": "application/vnd.oci.image.manifest.v1+json"},
                request=request,
            )
        return httpx.Response(503, request=request)

    with httpx.Client(transport=httpx.MockTransport(_idx_blob_503)) as client:
        assert (
            oci.pull_oci_image(
                f"ghcr.io/microsoft/quicksand/agent@{idx_for_v1_digest}",
                arch="amd64",
                cache_root=tmp_path,
                http_client=client,
            )
            == v1_leaf_dir
        )

    def _offline_retry(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline", request=request)

    with httpx.Client(transport=httpx.MockTransport(_offline_retry)) as offline_client:
        assert (
            oci.pull_oci_image(
                f"ghcr.io/microsoft/quicksand/agent@{idx_for_v1_digest}",
                arch="amd64",
                cache_root=tmp_path,
                http_client=offline_client,
            )
            == v1_leaf_dir
        )

    # Mutable tags returning 404 still fail with OciImageNotFoundError.
    with (
        httpx.Client(
            transport=httpx.MockTransport(lambda req: httpx.Response(404, request=req))
        ) as client,
        pytest.raises(oci.OciImageNotFoundError),
    ):
        oci.pull_oci_image(
            "ghcr.io/microsoft/quicksand/agent:nonexistent",
            arch="amd64",
            cache_root=tmp_path,
            http_client=client,
        )


def test_pull_oci_image_traverses_platform_neutral_nested_index(tmp_path, caplog):
    """Outer OCI indexes with platform-neutral inner indexes resolve and cache the winning chain."""
    import httpx
    from quicksand_core.qemu import oci

    amd64_leaf = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": "sha256:" + "2" * 64,
                "size": 2,
            },
            "layers": [],
        }
    ).encode()
    amd64_leaf_digest = "sha256:" + hashlib.sha256(amd64_leaf).hexdigest()

    arm64_inner = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": "sha256:" + "3" * 64,
                    "size": 10,
                    "platform": {"os": "linux", "architecture": "arm64"},
                }
            ],
        }
    ).encode()
    arm64_inner_digest = "sha256:" + hashlib.sha256(arm64_inner).hexdigest()

    amd64_inner = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": amd64_leaf_digest,
                    "size": len(amd64_leaf),
                    "platform": {"os": "linux", "architecture": "amd64"},
                }
            ],
        }
    ).encode()
    amd64_inner_digest = "sha256:" + hashlib.sha256(amd64_inner).hexdigest()

    outer_index = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "digest": arm64_inner_digest,
                    "size": len(arm64_inner),
                },
                {
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "digest": amd64_inner_digest,
                    "size": len(amd64_inner),
                },
            ],
        }
    ).encode()
    outer_digest = "sha256:" + hashlib.sha256(outer_index).hexdigest()

    child_dir = oci._image_cache_dir(tmp_path, amd64_leaf_digest)
    child_dir.mkdir(parents=True)
    (child_dir / "image.qcow2").write_bytes(b"qcow2")
    (child_dir / "manifest.json").write_text(
        json.dumps(
            {
                "version": 1,
                "name": "agent",
                "arch": "amd64",
                "kernel": "quicksand-kernel",
                "kernel_version": "0.1.0",
                "source": "ghcr.io/microsoft/quicksand/agent:nested",
                "digest": amd64_leaf_digest,
                "created": "2026-01-01T00:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    (child_dir / oci._COMPLETE_MARKER).write_text(
        f"{oci._OCI_CONVERTER_VERSION}\n", encoding="utf-8"
    )

    by_ref = {
        "nested": (outer_index, "application/vnd.oci.image.index.v1+json"),
        arm64_inner_digest: (arm64_inner, "application/vnd.oci.image.index.v1+json"),
        amd64_inner_digest: (amd64_inner, "application/vnd.oci.image.index.v1+json"),
        amd64_leaf_digest: (amd64_leaf, "application/vnd.oci.image.manifest.v1+json"),
    }

    def _handler(request: httpx.Request) -> httpx.Response:
        ref_part = request.url.path.rsplit("/manifests/", 1)[-1]
        if ref_part in by_ref:
            body, ctype = by_ref[ref_part]
            return httpx.Response(200, content=body, headers={"Content-Type": ctype})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(_handler)) as client:
        resolved = oci.pull_oci_image(
            "ghcr.io/microsoft/quicksand/agent:nested",
            arch="amd64",
            cache_root=tmp_path,
            http_client=client,
        )
    assert resolved == child_dir

    # Winning outer + inner index pointers resolve offline; non-matching sibling does NOT.
    def _fail_handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"Unexpected HTTP call: {request.url}")

    with httpx.Client(transport=httpx.MockTransport(_fail_handler)) as fail_client:
        assert (
            oci.pull_oci_image(
                f"ghcr.io/microsoft/quicksand/agent@{outer_digest}",
                arch="amd64",
                cache_root=tmp_path,
                http_client=fail_client,
            )
            == child_dir
        )
        assert (
            oci.pull_oci_image(
                f"ghcr.io/microsoft/quicksand/agent@{amd64_inner_digest}",
                arch="amd64",
                cache_root=tmp_path,
                http_client=fail_client,
            )
            == child_dir
        )
    sibling_key = f"docker://ghcr.io/microsoft/quicksand/agent@{arm64_inner_digest}"
    assert not oci._tag_pointer_path(tmp_path, sibling_key, "amd64").exists()

    # A deep non-matching sibling branch hitting _MAX_INDEX_DEPTH must not mask a
    # valid shallow sibling branch.
    deep_chain: dict[str, tuple[bytes, str]] = {}
    prev_digest = arm64_inner_digest
    prev_size = len(arm64_inner)
    for _ in range(oci._MAX_INDEX_DEPTH + 1):
        node = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.index.v1+json",
                        "digest": prev_digest,
                        "size": prev_size,
                    }
                ],
            }
        ).encode()
        prev_digest = "sha256:" + hashlib.sha256(node).hexdigest()
        prev_size = len(node)
        deep_chain[prev_digest] = (node, "application/vnd.oci.image.index.v1+json")

    deep_then_shallow = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "digest": prev_digest,
                    "size": prev_size,
                },
                {
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "digest": amd64_inner_digest,
                    "size": len(amd64_inner),
                },
            ],
        }
    ).encode()
    by_ref_deep = {
        **by_ref,
        **deep_chain,
        "deep-sibling": (deep_then_shallow, "application/vnd.oci.image.index.v1+json"),
    }

    def _deep_handler(request: httpx.Request) -> httpx.Response:
        ref_part = request.url.path.rsplit("/manifests/", 1)[-1]
        if ref_part in by_ref_deep:
            body, ctype = by_ref_deep[ref_part]
            return httpx.Response(200, content=body, headers={"Content-Type": ctype})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(_deep_handler)) as deep_client:
        assert (
            oci.pull_oci_image(
                "ghcr.io/microsoft/quicksand/agent:deep-sibling",
                arch="amd64",
                cache_root=tmp_path,
                http_client=deep_client,
            )
            == child_dir
        )

    # Platform-labelled deep linux/amd64 index followed by a shallow linux/amd64 leaf
    # also falls through to the valid shallow sibling.
    labelled_deep_then_shallow = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "digest": prev_digest,
                    "size": prev_size,
                    "platform": {"os": "linux", "architecture": "amd64"},
                },
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": amd64_leaf_digest,
                    "size": len(amd64_leaf),
                    "platform": {"os": "linux", "architecture": "amd64"},
                },
            ],
        }
    ).encode()
    by_ref_labelled = {
        **by_ref_deep,
        "labelled-deep": (labelled_deep_then_shallow, "application/vnd.oci.image.index.v1+json"),
    }

    def _labelled_handler(request: httpx.Request) -> httpx.Response:
        ref_part = request.url.path.rsplit("/manifests/", 1)[-1]
        if ref_part in by_ref_labelled:
            body, ctype = by_ref_labelled[ref_part]
            return httpx.Response(200, content=body, headers={"Content-Type": ctype})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(_labelled_handler)) as labelled_client:
        assert (
            oci.pull_oci_image(
                "ghcr.io/microsoft/quicksand/agent:labelled-deep",
                arch="amd64",
                cache_root=tmp_path,
                http_client=labelled_client,
            )
            == child_dir
        )

    # Depth-cutoff fallback inside a nested inner index must NOT cache a standalone
    # pointer for that inner index (a direct pull of inner has an extra depth level
    # and resolves its preferred deeper leaf A instead of shallow fallback leaf B).
    leaf_a = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": "sha256:" + "5" * 64,
                "size": 2,
            },
            "layers": [],
        }
    ).encode()
    leaf_a_digest = "sha256:" + hashlib.sha256(leaf_a).hexdigest()
    leaf_a_dir = oci._image_cache_dir(tmp_path, leaf_a_digest)
    leaf_a_dir.mkdir(parents=True)
    (leaf_a_dir / "image.qcow2").write_bytes(b"qcow2-a")
    (leaf_a_dir / "manifest.json").write_text(
        (child_dir / "manifest.json")
        .read_text(encoding="utf-8")
        .replace(amd64_leaf_digest, leaf_a_digest),
        encoding="utf-8",
    )
    (leaf_a_dir / oci._COMPLETE_MARKER).write_text(
        f"{oci._OCI_CONVERTER_VERSION}\n", encoding="utf-8"
    )

    # Build a chain of depth (_MAX_INDEX_DEPTH - 1) leading to leaf_a so that
    # pulling inner directly (depth 0 -> _MAX_INDEX_DEPTH) resolves leaf_a, while
    # pulling parent -> inner (depth 1 -> _MAX_INDEX_DEPTH + 1) hits cutoff and
    # falls back to amd64_leaf_digest (leaf B).
    a_chain: dict[str, tuple[bytes, str]] = {
        leaf_a_digest: (leaf_a, "application/vnd.oci.image.manifest.v1+json")
    }
    cur_d = leaf_a_digest
    cur_sz = len(leaf_a)
    cur_media = "application/vnd.oci.image.manifest.v1+json"
    for _ in range(oci._MAX_INDEX_DEPTH - 1):
        node = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": cur_media,
                        "digest": cur_d,
                        "size": cur_sz,
                        "platform": {"os": "linux", "architecture": "amd64"},
                    }
                ],
            }
        ).encode()
        cur_d = "sha256:" + hashlib.sha256(node).hexdigest()
        cur_sz = len(node)
        cur_media = "application/vnd.oci.image.index.v1+json"
        a_chain[cur_d] = (node, cur_media)

    inner_ab = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "digest": cur_d,
                    "size": cur_sz,
                    "platform": {"os": "linux", "architecture": "amd64"},
                },
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": amd64_leaf_digest,
                    "size": len(amd64_leaf),
                    "platform": {"os": "linux", "architecture": "amd64"},
                },
            ],
        }
    ).encode()
    inner_ab_digest = "sha256:" + hashlib.sha256(inner_ab).hexdigest()
    parent_ab = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "digest": inner_ab_digest,
                    "size": len(inner_ab),
                }
            ],
        }
    ).encode()
    parent_ab_digest = "sha256:" + hashlib.sha256(parent_ab).hexdigest()

    ab_refs = {
        **by_ref,
        **a_chain,
        inner_ab_digest: (inner_ab, "application/vnd.oci.image.index.v1+json"),
        parent_ab_digest: (parent_ab, "application/vnd.oci.image.index.v1+json"),
    }

    def _ab_handler(request: httpx.Request) -> httpx.Response:
        ref_part = request.url.path.rsplit("/manifests/", 1)[-1]
        if ref_part in ab_refs:
            body, ctype = ab_refs[ref_part]
            return httpx.Response(200, content=body, headers={"Content-Type": ctype})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(_ab_handler)) as ab_client:
        # Pulling parent hits depth cutoff inside inner_ab -> resolves shallow leaf B.
        assert (
            oci.pull_oci_image(
                f"ghcr.io/microsoft/quicksand/agent@{parent_ab_digest}",
                arch="amd64",
                cache_root=tmp_path,
                http_client=ab_client,
            )
            == child_dir
        )
        # Pulling inner_ab directly must still resolve preferred deeper leaf A.
        assert (
            oci.pull_oci_image(
                f"ghcr.io/microsoft/quicksand/agent@{inner_ab_digest}",
                arch="amd64",
                cache_root=tmp_path,
                http_client=ab_client,
            )
            == leaf_a_dir
        )

    # A stale legacy v1 index pointer (pointing to leaf A) must NOT bypass
    # v2 resolution on the fast path AND must NOT hijack a blob-503 fallback after
    # v2 resolved the index to leaf B; v1 pointers also live in tags/ (separate from
    # tags/v2/) so v1 and v2 clients sharing a cache cannot overwrite each other.
    stale_root = tmp_path / "stale-v1-ptr"
    stale_leaf_a_v2 = oci._image_cache_dir(stale_root, leaf_a_digest)
    stale_leaf_a_v2.mkdir(parents=True)
    (stale_leaf_a_v2 / "image.qcow2").write_bytes(b"qcow2-a-v2")
    (stale_leaf_a_v2 / "manifest.json").write_text(
        (leaf_a_dir / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (stale_leaf_a_v2 / oci._COMPLETE_MARKER).write_text(
        f"{oci._OCI_CONVERTER_VERSION}\n", encoding="utf-8"
    )
    stale_leaf_a_v1 = oci._legacy_image_cache_dir(stale_root, leaf_a_digest)
    stale_leaf_a_v1.mkdir(parents=True)
    (stale_leaf_a_v1 / "image.qcow2").write_bytes(b"qcow2-a-v1")
    (stale_leaf_a_v1 / "manifest.json").write_text(
        (leaf_a_dir / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (stale_leaf_a_v1 / oci._COMPLETE_MARKER).write_text("1\n", encoding="utf-8")

    stale_key = f"docker://ghcr.io/microsoft/quicksand/agent@{parent_ab_digest}"
    stale_ptr = oci._legacy_tag_pointer_path(stale_root, stale_key, "amd64")
    oci._write_tag_pointer(stale_ptr, stale_key, "amd64", leaf_a_digest)

    def _ab_blob_503(request: httpx.Request) -> httpx.Response:
        if "/manifests/" in request.url.path:
            ref_part = request.url.path.rsplit("/manifests/", 1)[-1]
            if ref_part in ab_refs:
                body, ctype = ab_refs[ref_part]
                return httpx.Response(
                    200, content=body, headers={"Content-Type": ctype}, request=request
                )
        return httpx.Response(503, request=request)

    with (
        httpx.Client(transport=httpx.MockTransport(_ab_blob_503)) as client,
        pytest.raises(httpx.HTTPStatusError),
    ):
        # Fast path ignores legacy v1 pointer, v2 resolves parent_ab -> leaf B,
        # leaf B's config blob returns 503, and fallback must NOT return stale leaf A.
        oci.pull_oci_image(
            f"ghcr.io/microsoft/quicksand/agent@{parent_ab_digest}",
            arch="amd64",
            cache_root=stale_root,
            http_client=client,
        )

    # On a manifest HTTP 503 for a pinned digest, fallback checks v2 disk before v1
    # without promoting the legacy pointer to tags/v2/.
    def _manifest_503(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, request=request)

    with httpx.Client(transport=httpx.MockTransport(_manifest_503)) as client:
        assert (
            oci.pull_oci_image(
                f"ghcr.io/microsoft/quicksand/agent@{parent_ab_digest}",
                arch="amd64",
                cache_root=stale_root,
                http_client=client,
            )
            == stale_leaf_a_v2
        )
    assert not oci._tag_pointer_path(stale_root, stale_key, "amd64").exists()

    # Once a verified v2 pointer exists for a pinned index (pointing to leaf B),
    # a missing disk for leaf B must NOT fall through to a conflicting legacy v1
    # pointer (leaf A) during an outage.
    v2_ptr = oci._tag_pointer_path(stale_root, stale_key, "amd64")
    oci._write_tag_pointer(v2_ptr, stale_key, "amd64", amd64_leaf_digest)
    with (
        httpx.Client(transport=httpx.MockTransport(_manifest_503)) as client,
        pytest.raises(RuntimeError, match="Failed to fetch OCI manifest"),
    ):
        oci.pull_oci_image(
            f"ghcr.io/microsoft/quicksand/agent@{parent_ab_digest}",
            arch="amd64",
            cache_root=stale_root,
            http_client=client,
        )

    # Same rule for mutable tags offline: if v2 recorded :stable -> missing B,
    # offline fallback must NOT roll back to legacy v1's older :stable -> A.
    tag_key = "docker://ghcr.io/microsoft/quicksand/agent:stable"
    oci._write_tag_pointer(
        oci._legacy_tag_pointer_path(stale_root, tag_key, "amd64"), tag_key, "amd64", leaf_a_digest
    )
    oci._write_tag_pointer(
        oci._tag_pointer_path(stale_root, tag_key, "amd64"), tag_key, "amd64", amd64_leaf_digest
    )

    def _offline_err(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline", request=request)

    with (
        httpx.Client(transport=httpx.MockTransport(_offline_err)) as client,
        pytest.raises(RuntimeError, match="Failed to fetch OCI manifest"),
    ):
        oci.pull_oci_image(
            "ghcr.io/microsoft/quicksand/agent:stable",
            arch="amd64",
            cache_root=stale_root,
            http_client=client,
        )

    # A tag pull that resolves to a leaf digest with an exact legacy v1 disk
    # recovers that exact disk on a blob HTTP 503.
    tag_blob_root = tmp_path / "tag-blob-503"
    tag_blob_v1 = oci._legacy_image_cache_dir(tag_blob_root, leaf_a_digest)
    tag_blob_v1.mkdir(parents=True)
    (tag_blob_v1 / "image.qcow2").write_bytes(b"qcow2-a-v1")
    (tag_blob_v1 / "manifest.json").write_text(
        (leaf_a_dir / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (tag_blob_v1 / oci._COMPLETE_MARKER).write_text("1\n", encoding="utf-8")

    def _tag_blob_503(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/manifests/stable"):
            return httpx.Response(
                200,
                content=leaf_a,
                headers={"Content-Type": "application/vnd.oci.image.manifest.v1+json"},
                request=request,
            )
        if request.url.host == "ghcr.io":
            return httpx.Response(
                307,
                headers={"Location": "https://storage.example.com/blob?sig=TOPSECRET_SAS"},
                request=request,
            )
        return httpx.Response(503, request=request)

    caplog.clear()
    with (
        caplog.at_level("WARNING", logger="quicksand.oci"),
        httpx.Client(transport=httpx.MockTransport(_tag_blob_503)) as client,
    ):
        assert (
            oci.pull_oci_image(
                "ghcr.io/microsoft/quicksand/agent:stable",
                arch="amd64",
                cache_root=tag_blob_root,
                http_client=client,
            )
            == tag_blob_v1
        )
    assert "TOPSECRET_SAS" not in caplog.text
    assert "HTTP 503" in caplog.text

    # Mutable-tag pulls must NOT swallow blob authorization denials (401/403).
    for auth_code in (401, 403):

        def _tag_blob_auth_err(request: httpx.Request, code: int = auth_code) -> httpx.Response:
            if request.url.path.endswith("/manifests/stable"):
                return httpx.Response(
                    200,
                    content=leaf_a,
                    headers={"Content-Type": "application/vnd.oci.image.manifest.v1+json"},
                    request=request,
                )
            return httpx.Response(code, request=request)

        with (
            httpx.Client(transport=httpx.MockTransport(_tag_blob_auth_err)) as client,
            pytest.raises(httpx.HTTPStatusError),
        ):
            oci.pull_oci_image(
                "ghcr.io/microsoft/quicksand/agent:stable",
                arch="amd64",
                cache_root=tag_blob_root,
                http_client=client,
            )

    # Oversized manifest response (> _MAX_MANIFEST_BYTES) aborts cleanly.
    def _huge_manifest(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content=b"x" * (oci._MAX_MANIFEST_BYTES + 1),
            headers={"Content-Type": "application/vnd.oci.image.manifest.v1+json"},
            request=request,
        )

    with (
        httpx.Client(transport=httpx.MockTransport(_huge_manifest)) as client,
        pytest.raises(RuntimeError, match=r"exceeded .* bytes"),
    ):
        oci.pull_oci_image(
            "ghcr.io/microsoft/quicksand/agent:huge",
            arch="amd64",
            cache_root=tmp_path,
            http_client=client,
        )

    # Shared non-matching subindexes are fetched at most once, and wide indexes
    # exceeding _MAX_MANIFEST_REQUESTS abort cleanly.
    arm_only = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": "sha256:" + "d" * 64,
                    "size": 10,
                    "platform": {"os": "linux", "architecture": "arm64"},
                }
            ],
        }
    ).encode()
    arm_only_digest = "sha256:" + hashlib.sha256(arm_only).hexdigest()
    dup_root = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "digest": arm_only_digest,
                    "size": len(arm_only),
                },
                {
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "digest": arm_only_digest,
                    "size": len(arm_only),
                },
                {
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "digest": amd64_inner_digest,
                    "size": len(amd64_inner),
                },
            ],
        }
    ).encode()
    fetched_arm_only = 0

    def _dup_handler(request: httpx.Request) -> httpx.Response:
        nonlocal fetched_arm_only
        ref_part = request.url.path.rsplit("/manifests/", 1)[-1]
        if ref_part == "dup":
            return httpx.Response(
                200,
                content=dup_root,
                headers={"Content-Type": "application/vnd.oci.image.index.v1+json"},
            )
        if ref_part == arm_only_digest:
            fetched_arm_only += 1
            return httpx.Response(
                200,
                content=arm_only,
                headers={"Content-Type": "application/vnd.oci.image.index.v1+json"},
            )
        if ref_part == amd64_inner_digest:
            return httpx.Response(
                200,
                content=amd64_inner,
                headers={"Content-Type": "application/vnd.oci.image.index.v1+json"},
            )
        if ref_part == amd64_leaf_digest:
            return httpx.Response(
                200,
                content=amd64_leaf,
                headers={"Content-Type": "application/vnd.oci.image.manifest.v1+json"},
            )
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(_dup_handler)) as client:
        assert (
            oci.pull_oci_image(
                "ghcr.io/microsoft/quicksand/agent:dup",
                arch="amd64",
                cache_root=tmp_path,
                http_client=client,
            )
            == child_dir
        )
    assert fetched_arm_only == 1

    # Exceeding _MAX_MANIFEST_REQUESTS with distinct non-matching subindexes aborts.
    wide_entries = []
    wide_map: dict[str, bytes] = {}
    for i in range(oci._MAX_MANIFEST_REQUESTS + 5):
        sub = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "annotations": {"id": str(i)},
                "manifests": [],
            }
        ).encode()
        d = "sha256:" + hashlib.sha256(sub).hexdigest()
        wide_map[d] = sub
        wide_entries.append(
            {
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "digest": d,
                "size": len(sub),
            }
        )
    wide_root = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": wide_entries,
        }
    ).encode()
    wide_requests = 0

    def _wide_handler(request: httpx.Request) -> httpx.Response:
        nonlocal wide_requests
        wide_requests += 1
        ref_part = request.url.path.rsplit("/manifests/", 1)[-1]
        if ref_part == "wide":
            return httpx.Response(
                200,
                content=wide_root,
                headers={"Content-Type": "application/vnd.oci.image.index.v1+json"},
            )
        if ref_part in wide_map:
            return httpx.Response(
                200,
                content=wide_map[ref_part],
                headers={"Content-Type": "application/vnd.oci.image.index.v1+json"},
            )
        return httpx.Response(404)

    with (
        httpx.Client(transport=httpx.MockTransport(_wide_handler)) as client,
        pytest.raises(RuntimeError, match=r"exceeded .* requests"),
    ):
        oci.pull_oci_image(
            "ghcr.io/microsoft/quicksand/agent:wide",
            arch="amd64",
            cache_root=tmp_path,
            http_client=client,
        )
    assert wide_requests == oci._MAX_MANIFEST_REQUESTS


def test_desktop_dockerfiles_opt_in_to_desktop_readiness():
    for name in ("alpine-desktop", "ubuntu-desktop"):
        text = (
            build_oci_image.REPO_ROOT / build_oci_image.OCI_IMAGES[name].context_dir / "Dockerfile"
        ).read_text(encoding="utf-8")
        assert "sha256sum /etc/quicksand/boot > /etc/quicksand/desktop-readiness" in text
    for name in ("agent", "cua"):
        text = (
            build_oci_image.REPO_ROOT / build_oci_image.OCI_IMAGES[name].context_dir / "Dockerfile"
        ).read_text(encoding="utf-8")
        assert "/etc/quicksand/desktop-readiness" not in text


@pytest.mark.parametrize(
    ("released", "expect_skip"),
    [
        (["quick-sandbox"], True),
        (["quicksand-smb"], True),
        (["quicksand-alpine"], True),
        (["quicksand-agent"], False),
        (["quicksand-cua"], False),
        (["quicksand-alpine-desktop"], False),
        (["quicksand-ubuntu-desktop"], False),
        (["quick-sandbox", "quicksand-agent"], False),
    ],
)
def test_post_plan_skips_oci_jobs_unless_needed(released, expect_skip):
    import uvr_hooks

    fake_plan = MagicMock()
    fake_plan.releases = [SimpleNamespace(name=n) for n in released]
    fake_plan.skip = []
    fake_plan.jobs = []
    fake_plan.model_copy.side_effect = lambda *, update: fake_plan

    plan = uvr_hooks.Hooks().post_plan(Path("."), "release", fake_plan)

    for job in ("plan-oci", "build-oci", "publish-oci"):
        assert (job in plan.skip) is expect_skip
