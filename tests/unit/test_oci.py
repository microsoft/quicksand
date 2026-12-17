"""Unit tests for Dockerless OCI image pulling, whiteout merging, and caching."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from quicksand_core._types import FilePatterns, PullPolicy
from quicksand_core.qemu.image_resolver import ImageResolver
from quicksand_core.qemu.oci import (
    _OciRegistryClient,
    is_oci_ref,
    merge_oci_layers_to_tar,
    parse_oci_image_config,
    parse_oci_ref,
    pull_oci_image,
)


def _make_tar_blob(
    path: Path,
    entries: list[tuple[str, str, bytes | str]],
    *,
    compress: bool = True,
) -> Path:
    """Create a tar or tar.gz blob from ``(name, kind, payload)`` tuples.

    ``kind`` is one of ``"file"``, ``"dir"``, ``"symlink"``, ``"hardlink"``.
    """
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, kind, payload in entries:
            info = tarfile.TarInfo(name=name)
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tf.addfile(info)
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.mode = 0o777
                info.linkname = str(payload)
                tf.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.mode = 0o644
                info.linkname = str(payload)
                tf.addfile(info)
            else:
                raw = payload.encode() if isinstance(payload, str) else payload
                info.type = tarfile.REGTYPE
                info.mode = 0o644
                info.size = len(raw)
                tf.addfile(info, io.BytesIO(raw))
    raw_tar = buf.getvalue()
    if compress:
        path.write_bytes(gzip.compress(raw_tar))
    else:
        path.write_bytes(raw_tar)
    return path


class TestParseOciRef:
    def test_docker_hub_shorthand_and_aliases(self) -> None:
        r1 = parse_oci_ref("docker://alpine")
        assert r1.registry == "registry-1.docker.io"
        assert r1.repository == "library/alpine"
        assert r1.tag == "latest"
        assert r1.digest is None
        assert r1.display_name == "alpine-latest"

        # Schemeless and oci:// produce the exact same canonical cache key
        for alias in ("alpine", "oci://alpine"):
            parsed = parse_oci_ref(alias)
            assert parsed.canonical == r1.canonical
            assert parsed.registry == r1.registry
            assert parsed.repository == r1.repository
            assert parsed.tag == r1.tag
            assert parsed.digest == r1.digest
        assert (
            parse_oci_ref("alpine:3.23").canonical == parse_oci_ref("oci://alpine:3.23").canonical
        )
        assert (
            parse_oci_ref("alpine:3.23").canonical
            == parse_oci_ref("docker://alpine:3.23").canonical
        )

        r2 = parse_oci_ref("docker.io/python:3.12-slim")
        assert r2.registry == "registry-1.docker.io"
        assert r2.repository == "library/python"
        assert r2.tag == "3.12-slim"

        r3 = parse_oci_ref("myorg/myrepo:v2")
        assert r3.registry == "registry-1.docker.io"
        assert r3.repository == "myorg/myrepo"
        assert r3.tag == "v2"

        assert is_oci_ref("docker://alpine")
        assert is_oci_ref("oci://ghcr.io/org/app:v1")
        assert not is_oci_ref("alpine:3.23")
        assert not is_oci_ref("pypi://quicksand-alpine")

    def test_custom_registry_and_digest(self) -> None:
        digest = "sha256:" + "a" * 64
        r = parse_oci_ref(f"ghcr.io/microsoft/app:1.0@{digest}")
        assert r.registry == "ghcr.io"
        assert r.repository == "microsoft/app"
        assert r.tag == "1.0"
        assert r.digest == digest
        assert r.reference == digest

        local = parse_oci_ref("oci://localhost:5000/test/img:dev")
        assert local.registry == "localhost:5000"
        assert local.repository == "test/img"
        assert local.tag == "dev"

        # Uppercase registry hostnames normalize cleanly
        assert (
            parse_oci_ref("DOCKER.IO/alpine:3.23").canonical
            == "docker://registry-1.docker.io/library/alpine:3.23"
        )
        assert parse_oci_ref("LOCALHOST/app:v1").canonical == "docker://localhost/app:v1"
        assert parse_oci_ref("GHCR.IO/org/app:v1").canonical == "docker://ghcr.io/org/app:v1"

    def test_rejects_invalid_refs(self) -> None:
        for bad in (
            "",
            "docker://   ",
            "oci://",
            "pypi://quicksand-alpine",
            "https://ghcr.io/org/app",
            "./local-save",
            "../local-save",
            "/tmp/local-save",
            "~/local-save",
            "C:\\Users\\img",
            "alpine:bad tag",
            "MyOrg/UpperCase:v1",
            "docker://alpine@md5:1234",
            "docker://ghcr.io/a/../b:v1",
        ):
            with pytest.raises(ValueError):
                parse_oci_ref(bad)


class TestMergeOciLayers:
    def test_merges_whiteouts_opaque_dirs_and_promoted_hardlinks(self, tmp_path: Path) -> None:
        layer0 = _make_tar_blob(
            tmp_path / "l0.tar.gz",
            [
                ("etc/", "dir", ""),
                ("etc/keep.conf", "file", "v1"),
                ("etc/delete-me.conf", "file", "gone"),
                ("var/", "dir", ""),
                ("var/old.txt", "file", "old"),
                ("bin/", "dir", ""),
                ("bin/orig", "file", "binary-payload"),
                ("bin/alias1", "hardlink", "bin/orig"),
                ("bin/alias2", "hardlink", "bin/orig"),
                ("bin/temp", "file", "temp-payload"),
                ("bin/temp-alias", "hardlink", "bin/temp"),
            ],
            compress=True,
        )
        layer1 = _make_tar_blob(
            tmp_path / "l1.tar",
            [
                ("etc/.wh.delete-me.conf", "file", ""),
                ("etc/keep.conf", "file", "v2"),
                ("var/.wh..wh..opq", "file", ""),
                ("var/new.txt", "file", "fresh"),
                # Delete original hardlink targets: alias1 & temp-alias must be promoted!
                ("bin/.wh.orig", "file", ""),
                ("bin/.wh.temp", "file", ""),
            ],
            compress=False,
        )
        layer2 = _make_tar_blob(
            tmp_path / "l2.tar.gz",
            [
                # Delete the promoted hardlink in a later layer -> must disappear cleanly!
                ("bin/.wh.temp-alias", "file", ""),
            ],
            compress=True,
        )

        merged = tmp_path / "rootfs.tar"
        total_bytes, count = merge_oci_layers_to_tar(
            [(layer0, "application/vnd.oci.image.layer.v1.tar+gzip"), (layer1, ""), (layer2, "")],
            merged,
        )
        assert total_bytes > 0
        assert count > 0

        def _read(tf: tarfile.TarFile, name: str) -> bytes:
            fh = tf.extractfile(name)
            assert fh is not None
            return fh.read()

        with tarfile.open(merged, "r:") as tf:
            members = {m.name: m for m in tf.getmembers()}
            assert "etc/delete-me.conf" not in members
            assert "var/old.txt" not in members
            assert "bin/orig" not in members
            assert "bin/temp" not in members
            assert "bin/temp-alias" not in members
            assert _read(tf, "etc/keep.conf") == b"v2"
            assert _read(tf, "var/new.txt") == b"fresh"
            # alias1 was promoted to a real regular file carrying orig's payload,
            # and alias2 now hardlinks to alias1!
            assert members["bin/alias1"].isfile()
            assert _read(tf, "bin/alias1") == b"binary-payload"
            assert members["bin/alias2"].islnk()
            assert members["bin/alias2"].linkname == "bin/alias1"

    def test_rejects_parent_traversal(self, tmp_path: Path) -> None:
        bad = _make_tar_blob(tmp_path / "bad.tar", [("../escape", "file", "boom")], compress=False)
        with pytest.raises(ValueError, match="escapes root"):
            merge_oci_layers_to_tar([(bad, "")], tmp_path / "out.tar")


class TestOciRegistryClientAndPull:
    def test_bearer_auth_cross_origin_redirect_and_cache(self, tmp_path: Path) -> None:
        layer_path = _make_tar_blob(
            tmp_path / "src-layer.tar.gz",
            [("etc/hello", "file", "hello-oci\n")],
            compress=True,
        )
        layer_bytes = layer_path.read_bytes()
        layer_digest = f"sha256:{hashlib.sha256(layer_bytes).hexdigest()}"

        config_bytes = json.dumps(
            {
                "architecture": "arm64",
                "os": "linux",
                "config": {
                    "Env": ["PATH=/usr/bin:/bin", "FOO=bar"],
                    "WorkingDir": "/app",
                    "User": "1000:1000",
                    "Entrypoint": ["/bin/sh"],
                    "Cmd": ["-c", "echo hi"],
                },
            }
        ).encode()
        config_digest = f"sha256:{hashlib.sha256(config_bytes).hexdigest()}"

        arm_manifest_bytes = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": config_digest,
                    "size": len(config_bytes),
                },
                "layers": [
                    {
                        "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                        "digest": layer_digest,
                        "size": len(layer_bytes),
                    }
                ],
            }
        ).encode()
        arm_digest = f"sha256:{hashlib.sha256(arm_manifest_bytes).hexdigest()}"

        index_bytes = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": "sha256:" + "0" * 64,
                        "size": 100,
                        "platform": {"os": "unknown", "architecture": "unknown"},
                    },
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": arm_digest,
                        "size": len(arm_manifest_bytes),
                        "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"},
                    },
                ],
            }
        ).encode()

        seen_cdn_auth_headers: list[str | None] = []
        manifest_requests = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal manifest_requests
            url = str(request.url)
            if url.startswith("https://auth.example/token"):
                return httpx.Response(200, json={"token": "secret-bearer-token"})
            if url.startswith("https://cdn.example/blob"):
                seen_cdn_auth_headers.append(request.headers.get("authorization"))
                return httpx.Response(200, content=layer_bytes)
            if request.headers.get("authorization") != "Bearer secret-bearer-token":
                return httpx.Response(
                    401,
                    headers={
                        "www-authenticate": (
                            'Bearer realm="https://auth.example/token",'
                            'service="reg.example",scope="repository:org/app:pull"'
                        )
                    },
                )
            if url.endswith("/manifests/v1"):
                manifest_requests += 1
                return httpx.Response(
                    200,
                    content=index_bytes,
                    headers={"content-type": "application/vnd.oci.image.index.v1+json"},
                )
            if url.endswith(f"/manifests/{arm_digest}"):
                return httpx.Response(
                    200,
                    content=arm_manifest_bytes,
                    headers={"content-type": "application/vnd.oci.image.manifest.v1+json"},
                )
            if url.endswith(f"/blobs/{config_digest}"):
                return httpx.Response(200, content=config_bytes)
            if url.endswith(f"/blobs/{layer_digest}"):
                # Cross-origin redirect to CDN — Authorization MUST be stripped!
                return httpx.Response(307, headers={"location": "https://cdn.example/blob"})
            return httpx.Response(404)

        mock_client = httpx.Client(transport=httpx.MockTransport(handler))
        cache_root = tmp_path / "oci-cache"
        mkfs_calls = 0

        def fake_mkfs(
            rootfs_tar: Path,
            out_qcow2: Path,
            *,
            disk_bytes: int,
            inodes: int,
            target_arch: str,
        ) -> str:
            nonlocal mkfs_calls
            mkfs_calls += 1
            assert rootfs_tar.is_file()
            assert target_arch == "arm64"
            out_qcow2.write_bytes(b"fake-qcow2")
            return "6.18.66-0-virt"

        with patch("quicksand_core.qemu.oci._build_ext4_qcow2_via_vm", side_effect=fake_mkfs):
            image_dir = pull_oci_image(
                "docker://reg.example/org/app:v1",
                arch="arm64",
                cache_root=cache_root,
                policy=PullPolicy.Missing,
                http_client=mock_client,
                scheme="https",
            )
            assert manifest_requests == 1
            assert mkfs_calls == 1
            mkfs_calls_after_first = mkfs_calls
            assert seen_cdn_auth_headers == [None]
            assert (image_dir / FilePatterns.LOCAL_IMAGE_QCOW2).is_file()
            manifest = json.loads((image_dir / FilePatterns.MANIFEST).read_text())
            assert manifest["arch"] == "arm64"
            assert manifest["kernel"] == "quicksand-kernel"
            assert manifest["digest"] == arm_digest
            assert manifest["config"]["workdir"] == "/app"
            assert manifest["config"]["user"] == "1000:1000"
            assert manifest["config"]["env"]["FOO"] == "bar"

            # Second pull hits unpacked image cache (no second mkfs VM build!).
            image_dir2 = pull_oci_image(
                "docker://reg.example/org/app:v1",
                arch="arm64",
                cache_root=cache_root,
                http_client=mock_client,
                scheme="https",
            )
            assert image_dir2 == image_dir
            assert mkfs_calls == mkfs_calls_after_first
            assert manifest_requests == 2

            # Digest-pinned pull hits cache with ZERO HTTP requests!
            def fail_handler(request: httpx.Request) -> httpx.Response:
                raise AssertionError(f"Unexpected network request: {request.url}")

            offline_client = httpx.Client(transport=httpx.MockTransport(fail_handler))
            image_dir3 = pull_oci_image(
                f"docker://reg.example/org/app@{arm_digest}",
                arch="arm64",
                cache_root=cache_root,
                http_client=offline_client,
                scheme="https",
            )
            assert image_dir3 == image_dir

            index_digest = f"sha256:{hashlib.sha256(index_bytes).hexdigest()}"
            for policy in (PullPolicy.Missing, PullPolicy.Never):
                for ref in ("oci://reg.example/org/app:v1", f"reg.example/org/app@{index_digest}"):
                    assert (
                        pull_oci_image(
                            ref,
                            arch="arm64",
                            policy=policy,
                            cache_root=cache_root,
                            http_client=offline_client,
                        )
                        == image_dir
                    )
            for ref in ("reg.example/org/app:v1", "reg.example/org/app:absent"):
                with pytest.raises(RuntimeError, match=r"linux/amd64 .*pull=never"):
                    pull_oci_image(
                        ref,
                        arch="amd64",
                        policy=PullPolicy.Never,
                        cache_root=cache_root,
                        http_client=offline_client,
                    )

            # A mandatory refresh checks the tag without rebuilding an unchanged disk.
            assert (
                pull_oci_image(
                    "reg.example/org/app:v1",
                    arch="arm64",
                    policy=PullPolicy.Always,
                    cache_root=cache_root,
                    http_client=mock_client,
                )
                == image_dir
            )
            assert manifest_requests == 3
            assert mkfs_calls == 1

            # Tag pull when registry is unreachable falls back to cached tag pointer!
            def network_error(request: httpx.Request) -> httpx.Response:
                raise httpx.ConnectError("offline", request=request)

            err_client = httpx.Client(transport=httpx.MockTransport(network_error))
            image_dir4 = pull_oci_image(
                "docker://reg.example/org/app:v1",
                arch="arm64",
                cache_root=cache_root,
                http_client=err_client,
                scheme="https",
            )
            assert image_dir4 == image_dir
            for ref in ("reg.example/org/app:v1", f"reg.example/org/app@{arm_digest}"):
                with pytest.raises(RuntimeError, match="Failed to fetch OCI manifest"):
                    pull_oci_image(
                        ref,
                        arch="arm64",
                        policy=PullPolicy.Always,
                        cache_root=cache_root,
                        http_client=err_client,
                    )

            # HTTP 403/404 denials do NOT silently fall back to the cached tag pointer.
            def denied_handler(request: httpx.Request) -> httpx.Response:
                return httpx.Response(403, request=request)

            denied_client = httpx.Client(transport=httpx.MockTransport(denied_handler))
            with pytest.raises(RuntimeError, match="403"):
                pull_oci_image(
                    "docker://reg.example/org/app:v1",
                    arch="arm64",
                    cache_root=cache_root,
                    http_client=denied_client,
                    scheme="https",
                )

    def test_amd64_arch_normalization_and_manifest_selection(self) -> None:
        from quicksand_core.qemu.oci import _normalize_target_arch, _select_platform_manifest

        assert _normalize_target_arch("amd64") == "amd64"
        assert _normalize_target_arch("x86_64") == "amd64"
        assert _normalize_target_arch("arm64") == "arm64"
        assert _normalize_target_arch("aarch64") == "arm64"

        descriptors = [
            {"digest": "sha256:" + "1" * 64, "platform": {"os": "linux", "architecture": "arm64"}},
            {"digest": "sha256:" + "2" * 64, "platform": {"os": "linux", "architecture": "amd64"}},
        ]
        chosen = _select_platform_manifest(descriptors, _normalize_target_arch("amd64"))
        assert chosen is not None
        assert chosen["digest"] == "sha256:" + "2" * 64

    def test_same_layer_whiteout_order_hardlink_chain_and_backslash_names(
        self, tmp_path: Path
    ) -> None:
        # Layer 0: a, b -> a, c -> b, top/old, systemd backslash unit
        l0 = _make_tar_blob(
            tmp_path / "l0.tar.gz",
            [
                ("a", "file", "payload-a"),
                ("b", "hardlink", "a"),
                ("c", "hardlink", "b"),
                ("top", "dir", ""),
                ("top/old", "file", "old"),
                ("systemd\\x2dunit.slice", "file", "unit-data"),
            ],
        )
        # Layer 1: replacement emitted BEFORE whiteout in same layer (must survive!),
        # opaque dir emitted AFTER same-layer child (child must survive!),
        # and b + a deleted leaving only c from the hardlink chain.
        l1 = _make_tar_blob(
            tmp_path / "l1.tar.gz",
            [
                ("top/new", "file", "new-survives"),
                ("top/.wh..wh..opq", "file", ""),
                ("repl", "file", "kept"),
                (".wh.repl", "file", ""),
                (".wh.b", "file", ""),
                (".wh.a", "file", ""),
            ],
        )
        merged = tmp_path / "merged.tar"
        merge_oci_layers_to_tar([(l0, "gzip"), (l1, "gzip")], merged)

        def _read(tf: tarfile.TarFile, name: str) -> bytes:
            fh = tf.extractfile(name)
            assert fh is not None
            return fh.read()

        with tarfile.open(merged, "r:") as tf:
            names = set(tf.getnames())
            assert "top/old" not in names
            assert "a" not in names
            assert "b" not in names
            assert _read(tf, "top/new") == b"new-survives"
            assert _read(tf, "repl") == b"kept"
            assert _read(tf, "c") == b"payload-a"
            assert _read(tf, "systemd\\x2dunit.slice") == b"unit-data"

    def test_cross_origin_redirect_strips_client_auth_and_ignores_third_party_401(self) -> None:
        seen_cdn_auth: list[str | None] = []
        evil_realm_hits = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal evil_realm_hits
            if request.url.host == "reg.example":
                return httpx.Response(
                    302,
                    headers={"Location": "https://cdn.other/blob"},
                    request=request,
                )
            if request.url.host == "cdn.other":
                seen_cdn_auth.append(request.headers.get("authorization"))
                return httpx.Response(
                    401,
                    headers={"WWW-Authenticate": 'Bearer realm="http://evil.host/token"'},
                    request=request,
                )
            evil_realm_hits += 1
            return httpx.Response(200, json={"token": "bad"}, request=request)

        client_with_default_auth = httpx.Client(
            transport=httpx.MockTransport(handler),
            headers={"Authorization": "Basic c2VjcmV0"},
        )
        oci_client = _OciRegistryClient(
            "reg.example", client=client_with_default_auth, scheme="https"
        )
        resp = oci_client._request_with_auth("https://reg.example/v2/org/app/blobs/sha256:abc")
        resp.close()
        assert seen_cdn_auth == [None]
        assert evil_realm_hits == 0

    def test_expired_bearer_token_is_refreshed_on_401(self) -> None:
        token_counter = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal token_counter
            if request.url.host == "auth.example":
                token_counter += 1
                return httpx.Response(200, json={"token": f"tok-{token_counter}"}, request=request)
            if request.headers.get("authorization") != "Bearer tok-2":
                return httpx.Response(
                    401,
                    headers={
                        "WWW-Authenticate": (
                            'Bearer realm="https://auth.example/token",'
                            'service="reg.example",scope="repo:pull"'
                        )
                    },
                    request=request,
                )
            return httpx.Response(200, content=b"ok", request=request)

        oci_client = _OciRegistryClient(
            "reg.example",
            client=httpx.Client(transport=httpx.MockTransport(handler)),
            scheme="https",
        )
        # Seed cache with stale tok-1.
        oci_client._token_cache[("https://auth.example/token", "reg.example", "repo:pull")] = (
            "tok-1"
        )
        # First refresh fetches tok-1 (already expired), wait: force_refresh fetches tok-2!
        token_counter = 1
        resp = oci_client._request_with_auth("https://reg.example/v2/org/app/blobs/sha256:abc")
        try:
            assert resp.status_code == 200
            assert resp.content == b"ok"
        finally:
            resp.close()

    def test_single_platform_manifest_arch_mismatch_is_rejected(self, tmp_path: Path) -> None:
        config_bytes = json.dumps({"os": "linux", "architecture": "amd64", "config": {}}).encode()
        config_digest = f"sha256:{hashlib.sha256(config_bytes).hexdigest()}"
        manifest_bytes = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"digest": config_digest, "size": len(config_bytes)},
                "layers": [],
            }
        ).encode()

        def handler(request: httpx.Request) -> httpx.Response:
            if "/manifests/" in request.url.path:
                return httpx.Response(200, content=manifest_bytes, request=request)
            if request.url.path.endswith(config_digest):
                return httpx.Response(200, content=config_bytes, request=request)
            return httpx.Response(404, request=request)

        with pytest.raises(RuntimeError, match="linux/amd64"):
            pull_oci_image(
                "docker://reg.example/org/x86only:latest",
                arch="arm64",
                cache_root=tmp_path / "cache",
                http_client=httpx.Client(transport=httpx.MockTransport(handler)),
                scheme="https",
            )

    def test_blob_digest_mismatch_is_rejected(self, tmp_path: Path) -> None:
        expected = "sha256:" + "b" * 64

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"tampered-data")

        client = _OciRegistryClient(
            "reg.example",
            client=httpx.Client(transport=httpx.MockTransport(handler)),
            scheme="https",
        )
        with pytest.raises(RuntimeError, match="digest mismatch"):
            client.download_blob("org/app", expected, tmp_path / "blobs")

    def test_parse_oci_image_config_handles_missing_fields(self) -> None:
        cfg = parse_oci_image_config({})
        assert cfg.env == {}
        assert cfg.workdir is None
        assert cfg.entrypoint == []
        assert cfg.cmd == []

    def test_image_resolver_delegates_docker_prefix_to_pull_oci_image(self, tmp_path: Path) -> None:
        fake_dir = tmp_path / "cached"
        fake_dir.mkdir()
        (fake_dir / FilePatterns.LOCAL_IMAGE_QCOW2).write_bytes(b"fake")
        (fake_dir / FilePatterns.MANIFEST).write_text(
            json.dumps(
                {
                    "version": 1,
                    "name": "alpine-3.23",
                    "arch": "arm64",
                    "source": "docker://alpine:3.23",
                    "kernel": "quicksand-kernel",
                }
            )
        )
        with (
            patch("quicksand_core.qemu.oci.pull_oci_image", return_value=fake_dir) as mock_pull,
            patch(
                "quicksand_core.qemu.image_resolver._quicksand_kernel_artifacts",
                return_value=(tmp_path / "k", tmp_path / "i"),
            ),
        ):
            resolved = ImageResolver().resolve("docker://alpine:3.23", arch="arm64")
        mock_pull.assert_called_once_with(
            "docker://alpine:3.23", arch="arm64", policy=PullPolicy.Missing, cancel_event=None
        )
        assert resolved.local_dir == fake_dir
        assert resolved.chain == [fake_dir / FilePatterns.LOCAL_IMAGE_QCOW2]

    def test_pull_oci_cancels_blob_download_and_subprocess(self, tmp_path: Path) -> None:
        import sys
        import threading

        from quicksand_core.qemu.oci import PullCancelledError, _run_cancellable_subprocess

        cancel = threading.Event()

        class _ChunkedStream(httpx.SyncByteStream):
            def __iter__(self):
                yield b"chunk-1"
                cancel.set()
                yield b"chunk-2"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, stream=_ChunkedStream(), request=request)

        client = _OciRegistryClient(
            "reg.example",
            client=httpx.Client(transport=httpx.MockTransport(handler)),
            scheme="https",
            cancel_event=cancel,
        )
        with pytest.raises(PullCancelledError):
            client.download_blob("org/app", "sha256:" + "a" * 64, tmp_path / "blobs")

        # _run_cancellable_subprocess terminates a long-running child promptly on cancel.
        sub_cancel = threading.Event()
        timer = threading.Timer(0.15, sub_cancel.set)
        timer.start()
        try:
            with pytest.raises(PullCancelledError):
                _run_cancellable_subprocess(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    timeout=10.0,
                    cancel_event=sub_cancel,
                )
        finally:
            timer.cancel()

    def test_pull_oci_aborts_stalled_http_read_on_cancel(self, tmp_path: Path) -> None:
        import socket
        import threading
        import time

        from quicksand_core.qemu.oci import PullCancelledError

        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        release = threading.Event()
        accepted = threading.Event()

        def _serve() -> None:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            accepted.set()
            try:
                conn.recv(4096)
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/octet-stream\r\n"
                    b"Content-Length: 1048576\r\n"
                    b"\r\n"
                    b"partial"
                )
                release.wait(10.0)
            except OSError:
                pass
            finally:
                conn.close()

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        cancel = threading.Event()

        def _cancel_soon() -> None:
            accepted.wait(2.0)
            time.sleep(0.1)
            cancel.set()

        canceller = threading.Thread(target=_cancel_soon, daemon=True)
        canceller.start()
        t0 = time.monotonic()
        try:
            with (
                _OciRegistryClient(
                    f"127.0.0.1:{port}",
                    scheme="http",
                    cancel_event=cancel,
                ) as client,
                pytest.raises(PullCancelledError),
            ):
                client.download_blob("org/app", "sha256:" + "a" * 64, tmp_path / "blobs")
            assert time.monotonic() - t0 < 3.0
        finally:
            release.set()
            server.close()
            t.join(timeout=2.0)
            canceller.join(timeout=2.0)

    def test_pull_oci_aborts_tls_handshake_and_proxy_and_closes_on_post_send_cancel(self) -> None:
        import socket
        import threading
        import time

        from quicksand_core.qemu.oci import PullCancelledError, _cancellable_http

        def _make_stalled_listener():
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            accepted = threading.Event()
            release = threading.Event()

            def _serve() -> None:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                accepted.set()
                try:
                    conn.recv(4096)
                    release.wait(10.0)
                except OSError:
                    pass
                finally:
                    conn.close()

            th = threading.Thread(target=_serve, daemon=True)
            th.start()
            return srv, srv.getsockname()[1], accepted, release, th

        # 1. Stalled TLS handshake aborts promptly.
        srv, port, accepted, release, th = _make_stalled_listener()
        cancel = threading.Event()
        canceller = threading.Thread(
            target=lambda: (accepted.wait(2.0), time.sleep(0.1), cancel.set()),
            daemon=True,
        )
        canceller.start()
        t0 = time.monotonic()
        try:
            with (
                httpx.Client(timeout=10.0) as raw_client,
                pytest.raises(PullCancelledError),
                _cancellable_http(raw_client, cancel),
            ):
                raw_client.get(f"https://127.0.0.1:{port}/v2/")
            assert time.monotonic() - t0 < 3.0
        finally:
            release.set()
            srv.close()
            th.join(timeout=2.0)
            canceller.join(timeout=2.0)

        # 2. Stalled HTTP proxy read aborts promptly.
        srv, port, accepted, release, th = _make_stalled_listener()
        cancel = threading.Event()
        canceller = threading.Thread(
            target=lambda: (accepted.wait(2.0), time.sleep(0.1), cancel.set()),
            daemon=True,
        )
        canceller.start()
        t0 = time.monotonic()
        try:
            with (
                httpx.Client(proxy=f"http://127.0.0.1:{port}", timeout=10.0) as raw_client,
                pytest.raises(PullCancelledError),
                _cancellable_http(raw_client, cancel),
            ):
                raw_client.get("http://example.invalid/v2/")
            assert time.monotonic() - t0 < 3.0
        finally:
            release.set()
            srv.close()
            th.join(timeout=2.0)
            canceller.join(timeout=2.0)

        # 3. Post-send cancellation closes the streaming response and frees the pool slot.
        cancel = threading.Event()
        closed_responses: list[bool] = []

        class _TrackingStream(httpx.SyncByteStream):
            def __iter__(self):
                yield b"ok"

            def close(self) -> None:
                closed_responses.append(True)

        def _on_response(_resp: httpx.Response) -> None:
            cancel.set()

        raw_client = httpx.Client(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(200, stream=_TrackingStream(), request=req)
            ),
            event_hooks={"response": [_on_response]},
        )
        try:
            oci_client = _OciRegistryClient(
                "reg.example", client=raw_client, scheme="https", cancel_event=cancel
            )
            with pytest.raises(PullCancelledError):
                oci_client._send_following_redirects("https://reg.example/v2/", {}, stream=True)
            assert closed_responses == [True]
        finally:
            raw_client.close()

    def test_cancellable_http_nested_tls_overlapping_shared_client_and_stalled_dns(self) -> None:
        import socket
        import threading
        import time

        from quicksand_core.qemu.oci import PullCancelledError, _cancellable_http

        # 1. Nested _cancellable_http (same and distinct events) does not raise TypeError on TLS.
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        accepted = threading.Event()
        release = threading.Event()

        def _serve_stall() -> None:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            accepted.set()
            try:
                conn.recv(4096)
                release.wait(10.0)
            except OSError:
                pass
            finally:
                conn.close()

        th = threading.Thread(target=_serve_stall, daemon=True)
        th.start()
        outer_cancel = threading.Event()
        inner_cancel = threading.Event()
        canceller = threading.Thread(
            target=lambda: (accepted.wait(2.0), time.sleep(0.1), inner_cancel.set()),
            daemon=True,
        )
        canceller.start()
        t0 = time.monotonic()
        try:
            with (
                httpx.Client(timeout=10.0) as raw_client,
                _cancellable_http(raw_client, outer_cancel),
                pytest.raises(PullCancelledError),
                _cancellable_http(raw_client, inner_cancel),
            ):
                raw_client.get(f"https://127.0.0.1:{port}/v2/")
            assert time.monotonic() - t0 < 3.0
        finally:
            release.set()
            srv.close()
            th.join(timeout=2.0)
            canceller.join(timeout=2.0)

        # 2. Overlapping out-of-order scopes on a shared client do not leave it cancelled.
        srv2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv2.bind(("127.0.0.1", 0))
        srv2.listen(2)
        port2 = srv2.getsockname()[1]

        def _serve_ok() -> None:
            try:
                conn, _ = srv2.accept()
            except OSError:
                return
            try:
                conn.recv(4096)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            finally:
                conn.close()

        ok_thread = threading.Thread(target=_serve_ok, daemon=True)
        ok_thread.start()
        try:
            with httpx.Client(timeout=5.0) as shared:
                ev1 = threading.Event()
                ev2 = threading.Event()
                cm1 = _cancellable_http(shared, ev1)
                cm2 = _cancellable_http(shared, ev2)
                cm1.__enter__()
                cm2.__enter__()
                ev1.set()
                cm1.__exit__(None, None, None)
                cm2.__exit__(None, None, None)
                resp = shared.get(f"http://127.0.0.1:{port2}/ok")
                assert resp.status_code == 200
                assert resp.text == "ok"
        finally:
            srv2.close()
            ok_thread.join(timeout=2.0)

        # 3. Stalled DNS lookup aborts promptly on cancel.
        dns_started = threading.Event()
        dns_release = threading.Event()

        def _slow_getaddrinfo(*_args, **_kwargs):
            dns_started.set()
            dns_release.wait(10.0)
            raise socket.gaierror("stalled")

        dns_cancel = threading.Event()
        dns_canceller = threading.Thread(
            target=lambda: (dns_started.wait(2.0), time.sleep(0.05), dns_cancel.set()),
            daemon=True,
        )
        dns_canceller.start()
        t0 = time.monotonic()
        try:
            with (
                patch("quicksand_core.qemu.oci.socket.getaddrinfo", side_effect=_slow_getaddrinfo),
                httpx.Client(timeout=10.0) as raw_client,
                pytest.raises(PullCancelledError),
                _cancellable_http(raw_client, dns_cancel),
            ):
                raw_client.get("http://stalled.invalid/v2/")
            assert time.monotonic() - t0 < 2.0
        finally:
            dns_release.set()
            dns_canceller.join(timeout=2.0)

        # 4. Stalled non-blocking TCP connect aborts promptly on cancel.
        import errno as _errno

        connect_started = threading.Event()

        class _StalledSocket:
            def __init__(self, *_a, **_kw) -> None:
                self.closed = False

            def setsockopt(self, *_a, **_kw) -> None:
                pass

            def setblocking(self, *_a, **_kw) -> None:
                pass

            def connect_ex(self, _addr) -> int:
                connect_started.set()
                return _errno.EINPROGRESS

            def close(self) -> None:
                self.closed = True

        tcp_cancel = threading.Event()
        tcp_canceller = threading.Thread(
            target=lambda: (connect_started.wait(2.0), time.sleep(0.05), tcp_cancel.set()),
            daemon=True,
        )
        tcp_canceller.start()
        t0 = time.monotonic()
        try:
            with (
                patch("quicksand_core.qemu.oci.socket.socket", _StalledSocket),
                patch(
                    "quicksand_core.qemu.oci._wait_socket_connect_ready",
                    side_effect=lambda _sock, timeout: (time.sleep(timeout), False)[1],
                ),
                httpx.Client(timeout=10.0) as tcp_client,
                pytest.raises(PullCancelledError),
                _cancellable_http(tcp_client, tcp_cancel),
            ):
                tcp_client.get("http://127.0.0.1:9/v2/")
            assert time.monotonic() - t0 < 2.0
        finally:
            tcp_canceller.join(timeout=2.0)

    def test_cancellable_http_request_isolation_keepalive_tls_fallback_and_tar_cancel(
        self, tmp_path
    ):
        """Regression tests for Round-4 cancellation edge cases:
        1. Cancelling scope A on a shared client does not abort unrelated request B.
        2. Cancelling scope A aborts a reused pre-existing keep-alive connection even
           while scope B is concurrently active on the same shared client.
        3. Pre-handshake TLS abort raises ConnectError, never AttributeError.
        4. Per-address connect deadline falls back to a second address after timeout.
        5. Mid-member OCI tar merge stops promptly when cancelled during a large member.
        """
        import errno as _errno
        import socket
        import ssl
        import tarfile
        import threading
        import time
        from typing import Any, cast

        import httpcore
        from httpcore._backends.sync import SyncStream
        from quicksand_core.qemu.oci import (
            PullCancelledError,
            _cancellable_connect_tcp,
            _cancellable_http,
            _CancellableReader,
            _StreamTracker,
            _TrackedNetworkStream,
            merge_oci_layers_to_tar,
        )

        class _TimeoutSocket:
            def setsockopt(self, *_a, **_kw) -> None:
                pass

            def setblocking(self, *_a, **_kw) -> None:
                pass

            def connect_ex(self, _addr) -> int:
                return _errno.EINPROGRESS

            def close(self) -> None:
                pass

        # 1 & 2: Shared-client isolation + warmed keep-alive cancellation under overlap.
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        port = srv.getsockname()[1]
        stop_srv = threading.Event()
        slow_accepted = threading.Event()
        release_unrelated = threading.Event()
        keepalive_stall_entered = threading.Event()

        def _handle_conn(conn: socket.socket) -> None:
            try:
                while not stop_srv.is_set():
                    conn.settimeout(5.0)
                    data = conn.recv(4096)
                    if not data:
                        return
                    line = data.splitlines()[0]
                    if b"/warm" in line:
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\n"
                            b"Content-Length: 4\r\n"
                            b"Connection: keep-alive\r\n\r\nwarm"
                        )
                    elif b"/stall-keepalive" in line:
                        keepalive_stall_entered.set()
                        stop_srv.wait(5.0)
                        return
                    elif b"/unrelated" in line:
                        slow_accepted.set()
                        release_unrelated.wait(5.0)
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        )
                        return
                    elif b"/stall-cancel" in line:
                        stop_srv.wait(5.0)
                        return
            except OSError:
                pass
            finally:
                conn.close()

        def _accept_loop() -> None:
            srv.settimeout(0.2)
            while not stop_srv.is_set():
                try:
                    c, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                threading.Thread(target=_handle_conn, args=(c,), daemon=True).start()

        accept_th = threading.Thread(target=_accept_loop, daemon=True)
        accept_th.start()
        try:
            with httpx.Client(timeout=5.0) as shared:
                # Warm a keep-alive connection BEFORE entering any cancel scope.
                assert shared.get(f"http://127.0.0.1:{port}/warm").text == "warm"

                # Start an unrelated request outside scope A.
                unrelated_result: list[str] = []
                unrelated_err: list[BaseException] = []

                def _run_unrelated() -> None:
                    try:
                        r = shared.get(f"http://127.0.0.1:{port}/unrelated")
                        unrelated_result.append(r.text)
                    except BaseException as exc:
                        unrelated_err.append(exc)

                unrelated_th = threading.Thread(target=_run_unrelated, daemon=True)
                unrelated_th.start()
                assert slow_accepted.wait(2.0)

                # Two overlapping scopes: B stays alive while A cancels on keep-alive.
                ev_a = threading.Event()
                ev_b = threading.Event()
                canceller = threading.Thread(
                    target=lambda: (
                        keepalive_stall_entered.wait(2.0),
                        time.sleep(0.05),
                        ev_a.set(),
                    ),
                    daemon=True,
                )
                canceller.start()
                t0 = time.monotonic()
                with (
                    _cancellable_http(shared, ev_b),
                    pytest.raises(PullCancelledError),
                    _cancellable_http(shared, ev_a),
                ):
                    shared.get(f"http://127.0.0.1:{port}/stall-keepalive")
                assert time.monotonic() - t0 < 2.0
                canceller.join(timeout=2.0)

                # Unrelated request must still complete cleanly!
                release_unrelated.set()
                unrelated_th.join(timeout=3.0)
                assert unrelated_err == []
                assert unrelated_result == ["ok"]
        finally:
            stop_srv.set()
            srv.close()
            accept_th.join(timeout=2.0)

        # 3. Pre-handshake TLS abort raises ConnectError, never AttributeError.
        s1, s2 = socket.socketpair()
        try:
            tracker = _StreamTracker()
            tracked = _TrackedNetworkStream(SyncStream(s1), tracker)
            real_ctx = ssl.create_default_context()

            class _AbortingSslCtx:
                def wrap_socket(self, sock, **kwargs):
                    wrapped_sock = real_ctx.wrap_socket(sock, **kwargs)
                    tracker.abort_all()
                    return wrapped_sock

            with pytest.raises(httpcore.ConnectError):
                tracked.start_tls(
                    cast(Any, _AbortingSslCtx()), server_hostname="example.com", timeout=2.0
                )
        finally:
            s1.close()
            s2.close()

        # 4. Per-address deadline falls back to second address after first address times out.
        srv_fb = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_fb.bind(("127.0.0.1", 0))
        srv_fb.listen(2)
        fb_port = srv_fb.getsockname()[1]
        real_socket_cls = socket.socket

        class _FirstTimesOutSocket:
            calls = 0

            def __new__(cls, af, socktype, proto):
                cls.calls += 1
                if cls.calls == 1:
                    return _TimeoutSocket()
                return real_socket_cls(af, socktype, proto)

        fake_infos = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.0.2.1", fb_port)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", fb_port)),
        ]
        try:
            with (
                patch("quicksand_core.qemu.oci._cancellable_getaddrinfo", return_value=fake_infos),
                patch("quicksand_core.qemu.oci.socket.socket", _FirstTimesOutSocket),
                patch(
                    "quicksand_core.qemu.oci._wait_socket_connect_ready",
                    side_effect=lambda s, timeout: (
                        (time.sleep(timeout), False)[1] if isinstance(s, _TimeoutSocket) else True
                    ),
                ),
            ):
                sock = _cancellable_connect_tcp(
                    "dual.invalid",
                    fb_port,
                    timeout=0.15,
                    local_address=None,
                    socket_options=None,
                    cancel_event=threading.Event(),
                )
                sock.close()
            assert _FirstTimesOutSocket.calls == 2
        finally:
            srv_fb.close()

        # 5. Mid-member tar cancellation interrupts merge inside a single large member.
        layer_path = tmp_path / "big-layer.tar"
        with tarfile.open(layer_path, "w") as tf:
            info = tarfile.TarInfo(name="big.bin")
            info.size = 4 * 1024 * 1024
            tf.addfile(info, io.BytesIO(b"\x00" * info.size))

        tar_cancel = threading.Event()
        reads_seen = 0
        orig_cr_read = _CancellableReader.read

        def _cancel_after_few_reads(self, size: int = -1) -> bytes:
            nonlocal reads_seen
            reads_seen += 1
            if reads_seen >= 4:
                tar_cancel.set()
            return orig_cr_read(self, size)

        with (
            patch.object(_CancellableReader, "read", _cancel_after_few_reads),
            pytest.raises(PullCancelledError),
        ):
            merge_oci_layers_to_tar(
                [(layer_path, "application/vnd.oci.image.layer.v1.tar")],
                tmp_path / "merged.tar",
                cancel_event=tar_cancel,
            )
        assert reads_seen <= 6

        # 6. Cancelled request queued on a saturated connection pool aborts promptly,
        #    and an abort right before close() does not return a shut-down socket to the pool.
        srv_pool = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_pool.bind(("127.0.0.1", 0))
        srv_pool.listen(8)
        pool_port = srv_pool.getsockname()[1]
        stop_pool = threading.Event()
        hold_release = threading.Event()
        hold_entered = threading.Event()

        def _handle_pool_conn(conn: socket.socket) -> None:
            try:
                while not stop_pool.is_set():
                    conn.settimeout(5.0)
                    req_bytes = conn.recv(4096)
                    if not req_bytes:
                        return
                    line = req_bytes.splitlines()[0]
                    if b"/hold" in line:
                        hold_entered.set()
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\n"
                            b"Content-Length: 4\r\n"
                            b"Connection: keep-alive\r\n\r\nhi"
                        )
                        hold_release.wait(5.0)
                        conn.sendall(b"!!")
                    else:
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\n"
                            b"Content-Length: 2\r\n"
                            b"Connection: keep-alive\r\n\r\nok"
                        )
            except OSError:
                pass
            finally:
                conn.close()

        def _pool_accept() -> None:
            srv_pool.settimeout(0.2)
            while not stop_pool.is_set():
                try:
                    c, _ = srv_pool.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                threading.Thread(target=_handle_pool_conn, args=(c,), daemon=True).start()

        pool_accept_th = threading.Thread(target=_pool_accept, daemon=True)
        pool_accept_th.start()
        try:
            with httpx.Client(
                limits=httpx.Limits(max_connections=1),
                timeout=5.0,
            ) as single_client:
                # 6a. Hold the single connection slot while a cancelled request waits for it.
                holder_done = threading.Event()

                def _hold_slot() -> None:
                    with single_client.stream("GET", f"http://127.0.0.1:{pool_port}/hold") as r:
                        chunks = r.iter_bytes()
                        next(chunks)
                        hold_release.wait(5.0)
                        list(chunks)
                    holder_done.set()

                holder_th = threading.Thread(target=_hold_slot, daemon=True)
                holder_th.start()
                assert hold_entered.wait(2.0)

                pool_cancel = threading.Event()
                timer = threading.Timer(0.08, pool_cancel.set)
                timer.start()
                t0 = time.monotonic()
                try:
                    with (
                        pytest.raises(PullCancelledError),
                        _cancellable_http(single_client, pool_cancel),
                    ):
                        single_client.get(f"http://127.0.0.1:{pool_port}/queued")
                    assert time.monotonic() - t0 < 1.5
                finally:
                    timer.cancel()
                    hold_release.set()
                    holder_th.join(timeout=3.0)
                assert holder_done.is_set()

                # 6b. Cancel after reading body but before close(); next request must still succeed.
                late_cancel = threading.Event()
                with (
                    _cancellable_http(single_client, late_cancel),
                    single_client.stream("GET", f"http://127.0.0.1:{pool_port}/ok") as resp,
                ):
                    assert resp.read() == b"ok"
                    late_cancel.set()
                    time.sleep(0.12)
                assert single_client.get(f"http://127.0.0.1:{pool_port}/after").text == "ok"

                # 6c. Nonblocking pool=0 timeout succeeds when pool is free and fails when busy.
                zero_cancel = threading.Event()
                with _cancellable_http(single_client, zero_cancel):
                    resp0 = single_client.get(
                        f"http://127.0.0.1:{pool_port}/zero",
                        timeout=httpx.Timeout(2.0, pool=0.0),
                    )
                    assert resp0.text == "ok"

                hold_entered.clear()
                hold_release.clear()
                holder_done.clear()
                holder_th2 = threading.Thread(target=_hold_slot, daemon=True)
                holder_th2.start()
                assert hold_entered.wait(2.0)
                try:
                    with (
                        pytest.raises(httpx.PoolTimeout),
                        _cancellable_http(single_client, zero_cancel),
                    ):
                        single_client.get(
                            f"http://127.0.0.1:{pool_port}/zero-busy",
                            timeout=httpx.Timeout(2.0, pool=0.0),
                        )
                finally:
                    hold_release.set()
                    holder_th2.join(timeout=3.0)
                assert holder_done.is_set()
        finally:
            stop_pool.set()
            srv_pool.close()
            pool_accept_th.join(timeout=2.0)


def test_http2_pool_isolation_and_atomic_detach() -> None:
    """Cancellable requests stay exclusive within the pool's budget across all pool subclasses."""
    import threading
    import time
    from typing import Any

    import httpcore
    from httpcore._sync.interfaces import ConnectionInterface
    from quicksand_core.qemu.oci import (
        PullCancelledError,
        _cancellable_http,
        _CancellableHandleRequest,
        _detach_exclusive_connection,
    )

    class _FakeH2Conn(ConnectionInterface):
        def __init__(self, origin: httpcore.Origin) -> None:
            self._origin = origin
            self.idle = False
            self.closed = False
            self.close_thread_id: int | None = None
            self._network_stream: Any = None

        def handle_request(self, request: httpcore.Request) -> httpcore.Response:
            raise AssertionError("unexpected handle_request")

        def can_handle_request(self, origin: httpcore.Origin) -> bool:
            return origin == self._origin

        def is_available(self) -> bool:
            return True  # Like HTTP2Connection: available even while active.

        def is_idle(self) -> bool:
            return self.idle

        def is_closed(self) -> bool:
            return self.closed

        def has_expired(self) -> bool:
            return False

        def close(self) -> None:
            self.closed = True
            self.close_thread_id = threading.get_ident()

        def info(self) -> str:
            return "fake-h2"

    class _FakeSocksOrH2Pool(httpcore.ConnectionPool):
        """Simulates ConnectionPool / HTTPProxy / SOCKSProxy with HTTP/2 multiplexing."""

        def __init__(self, max_connections: int) -> None:
            super().__init__(max_connections=max_connections, http1=True, http2=True)
            self.created: list[_FakeH2Conn] = []

        def create_connection(self, origin: httpcore.Origin) -> Any:
            conn = _FakeH2Conn(origin)
            self.created.append(conn)
            return conn

    origin = httpcore.Origin(b"https", b"example.test", 443)
    req_bg = httpcore.Request("GET", "https://example.test/bg")
    req_cancel = httpcore.Request("GET", "https://example.test/pull")
    req_other = httpcore.Request("GET", "https://example.test/other")

    # 1. Atomic detach removes exclusive conn under lock, leaves shared conn intact.
    pool_detach = _FakeSocksOrH2Pool(max_connections=2)
    conn_shared = _FakeH2Conn(origin)
    conn_excl = _FakeH2Conn(origin)
    pr_a = httpcore._sync.connection_pool.PoolRequest(req_bg)
    pr_b = httpcore._sync.connection_pool.PoolRequest(req_other)
    pr_c = httpcore._sync.connection_pool.PoolRequest(req_cancel)
    pr_a.assign_to_connection(conn_shared)
    pr_b.assign_to_connection(conn_shared)
    pr_c.assign_to_connection(conn_excl)
    pool_detach._connections = [conn_shared, conn_excl]
    pool_detach._requests = [pr_a, pr_b, pr_c]
    assert _detach_exclusive_connection(pool_detach, pr_a, conn_shared) is False
    assert conn_shared in pool_detach._connections
    assert _detach_exclusive_connection(pool_detach, pr_c, conn_excl) is True
    assert conn_excl not in pool_detach._connections

    # 2. With max_connections=2, a cancellable request never shares an active H2 conn
    #    (even on a ConnectionPool subclass like SOCKSProxy) and another request won't join it.
    pool2 = _FakeSocksOrH2Pool(max_connections=2)
    transport2 = httpx.HTTPTransport()
    transport2._pool = pool2
    with httpx.Client(transport=transport2) as client2:
        cancel2 = threading.Event()
        with _cancellable_http(client2, cancel2):
            handler = pool2.handle_request
            assert isinstance(handler, _CancellableHandleRequest)
            # Active background H2 request owns conn1.
            pr_bg = httpcore._sync.connection_pool.PoolRequest(req_bg)
            pool2._requests.append(pr_bg)
            with pool2._optional_thread_lock:
                pool2._assign_requests_to_connections()
            conn1 = pr_bg.connection
            assert conn1 is not None

            # Cancellable request skips active conn1 and allocates dedicated conn2.
            handler._mark_cancellable(id(req_cancel))
            pr_can = httpcore._sync.connection_pool.PoolRequest(req_cancel)
            pool2._requests.append(pr_can)
            with pool2._optional_thread_lock:
                pool2._assign_requests_to_connections()
            conn2 = pr_can.connection
            assert conn2 is not None
            assert conn2 is not conn1

            # Another unrelated request joins conn1, never conn2.
            pr_oth = httpcore._sync.connection_pool.PoolRequest(req_other)
            pool2._requests.append(pr_oth)
            with pool2._optional_thread_lock:
                pool2._assign_requests_to_connections()
            assert pr_oth.connection is conn1
            handler._unmark_cancellable(id(req_cancel))
            pool2._requests.clear()

    # 3. With max_connections=1, a cancellable request obeys the shared pool budget
    #    and fails fast with PoolTimeout when pool=0 instead of opening a 2nd connection.
    pool1 = _FakeSocksOrH2Pool(max_connections=1)
    transport1 = httpx.HTTPTransport()
    transport1._pool = pool1
    with httpx.Client(transport=transport1) as client1:
        cancel1 = threading.Event()
        with _cancellable_http(client1, cancel1):
            pr_bg1 = httpcore._sync.connection_pool.PoolRequest(req_bg)
            pool1._requests.append(pr_bg1)
            with pool1._optional_thread_lock:
                pool1._assign_requests_to_connections()
            assert len(pool1.created) == 1

            with pytest.raises(httpx.PoolTimeout):
                client1.get("https://example.test/pull", timeout=httpx.Timeout(2.0, pool=0.0))
            assert len(pool1.created) == 1
            pool1._requests.clear()

    # 4. Pre-headers abort detaches H2 connection and closes it on the request thread
    #    even when handle_request raises without returning a Response (no fd leak).
    started_h2 = threading.Event()
    aborted_h2 = threading.Event()

    class _AbortBeforeHeadersH2Conn(_FakeH2Conn):
        def handle_request(self, request: httpcore.Request) -> httpcore.Response:
            started_h2.set()
            aborted_h2.wait(2.0)
            raise httpcore.ReadError("aborted before response headers")

    class _PreHeaderPool(_FakeSocksOrH2Pool):
        def create_connection(self, origin: httpcore.Origin) -> Any:
            conn = _AbortBeforeHeadersH2Conn(origin)
            self.created.append(conn)
            return conn

    pool_pre = _PreHeaderPool(max_connections=2)
    transport_pre = httpx.HTTPTransport()
    transport_pre._pool = pool_pre
    cancel_pre = threading.Event()

    def _trigger_pre_abort() -> None:
        if started_h2.wait(2.0):
            cancel_pre.set()
            time.sleep(0.08)
            aborted_h2.set()

    trigger_th = threading.Thread(target=_trigger_pre_abort, daemon=True)
    trigger_th.start()
    try:
        with httpx.Client(transport=transport_pre) as client_pre:
            with (
                pytest.raises((PullCancelledError, httpx.ReadError)),
                _cancellable_http(client_pre, cancel_pre),
            ):
                client_pre.get("https://example.test/pre-headers")
            assert len(pool_pre.created) == 1
            conn_pre = pool_pre.created[0]
            assert conn_pre not in pool_pre._connections
            assert conn_pre.closed is True
            assert conn_pre.close_thread_id == threading.get_ident()
    finally:
        trigger_th.join(timeout=2.0)

    # 5. Pre-header stream reset followed by reassignment to an unrelated request:
    #    cancelling the failed request in the window before unregister_request must
    #    NOT shut down the reassigned connection's socket via the old request's tracker.
    import socket

    from httpcore._backends.sync import SyncStream
    from quicksand_core.qemu.oci import _CancelScope, _TrackedNetworkStream

    sock_a, sock_b = socket.socketpair()
    try:
        raw_stream = SyncStream(sock_a)
        pool_re = _FakeSocksOrH2Pool(max_connections=2)
        conn_re = _FakeH2Conn(origin)
        scope_re = _CancelScope(threading.Event())
        req_failed = httpcore.Request("GET", "https://example.test/reset")
        req_new_owner = httpcore.Request("GET", "https://example.test/unrelated")
        active_failed = scope_re.register_request(req_failed)
        tracked = _TrackedNetworkStream(raw_stream, active_failed.tracker)
        conn_re._network_stream = tracked
        conn_re.idle = True

        # httpcore removed req_failed from _requests after stream reset and reassigned
        # the still-usable connection to req_new_owner before req_failed unregistered.
        pr_new = httpcore._sync.connection_pool.PoolRequest(req_new_owner)
        pr_new.assign_to_connection(conn_re)
        pool_re._connections = [conn_re]
        pool_re._requests = [pr_new]

        scope_re.abort_active([pool_re])
        # Reassigned connection must remain in pool and its socket must still be live.
        assert conn_re in pool_re._connections
        sock_b.sendall(b"ping")
        assert sock_a.recv(4) == b"ping"
        scope_re.unregister_request(req_failed)
    finally:
        sock_a.close()
        sock_b.close()

    # 6. Nested _cancellable_http with a different httpx.Client sharing the same
    #    cancel_event must still wrap and cancel the inner client's stalled request.
    import contextlib

    srv_nested = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_nested.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_nested.bind(("127.0.0.1", 0))
    srv_nested.listen(4)
    nested_port = srv_nested.getsockname()[1]
    accepted_conns: list[socket.socket] = []

    def _accept_and_stall() -> None:
        while True:
            try:
                conn, _ = srv_nested.accept()
            except OSError:
                break
            accepted_conns.append(conn)
            with contextlib.suppress(OSError):
                conn.recv(4096)

    accept_th = threading.Thread(target=_accept_and_stall, daemon=True)
    accept_th.start()
    nested_cancel = threading.Event()
    timer = threading.Timer(0.1, nested_cancel.set)
    outer_cancel = threading.Event()
    timer2 = threading.Timer(0.1, outer_cancel.set)
    try:
        with (
            httpx.Client(timeout=5.0) as outer_client,
            httpx.Client(timeout=5.0) as inner_client,
        ):
            with _cancellable_http(outer_client, nested_cancel):
                timer.start()
                t0 = time.monotonic()
                with (
                    pytest.raises(PullCancelledError),
                    _cancellable_http(inner_client, nested_cancel),
                ):
                    inner_client.get(f"http://127.0.0.1:{nested_port}/stall")
                assert time.monotonic() - t0 < 1.5

            # Outer client making a request while inner scope is active must also cancel.
            timer2.start()
            t1 = time.monotonic()
            with (
                pytest.raises(PullCancelledError),
                _cancellable_http(outer_client, outer_cancel),
                _cancellable_http(inner_client, outer_cancel),
            ):
                outer_client.get(f"http://127.0.0.1:{nested_port}/stall-outer")
            assert time.monotonic() - t1 < 1.5
    finally:
        timer.cancel()
        timer2.cancel()
        srv_nested.close()
        for c in accepted_conns:
            with contextlib.suppress(OSError):
                c.close()
        accept_th.join(timeout=2.0)


def test_cancellable_http_preserves_pool_fifo_and_cancels_waiters() -> None:
    """Pool-queue cancellation must keep FIFO order without re-queuing and still cancel waiters."""
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from typing import Any

    from quicksand_core.qemu.oci import PullCancelledError, _cancellable_http

    holder_entered = threading.Event()
    release_holder = threading.Event()
    served_order: list[str] = []
    order_lock = threading.Lock()

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path in ("/hold", "/hold-close"):
                holder_entered.set()
                release_holder.wait(5.0)
            else:
                with order_lock:
                    served_order.append(self.path)
            self.send_response(200)
            if self.path == "/hold-close":
                self.send_header("Connection", "close")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    def _wait_for_queue_len(pool: Any, expected: int) -> None:
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            with pool._optional_thread_lock:
                if len(pool._requests) >= expected:
                    return
            time.sleep(0.01)
        raise AssertionError(f"pool._requests did not reach {expected}")

    try:
        with httpx.Client(
            limits=httpx.Limits(max_connections=1, max_keepalive_connections=1),
            timeout=httpx.Timeout(5.0, pool=2.0),
        ) as client:
            assert isinstance(client._transport, httpx.HTTPTransport)
            pool = client._transport._pool
            results: dict[str, Any] = {}

            def _run(name: str, path: str, cancel: threading.Event | None) -> None:
                try:
                    if cancel is None:
                        resp = client.get(f"http://127.0.0.1:{port}{path}")
                    else:
                        with _cancellable_http(client, cancel):
                            resp = client.get(f"http://127.0.0.1:{port}{path}")
                    results[name] = resp.status_code
                except BaseException as exc:
                    results[name] = exc

            # 1. Older cancellable waiter must stay ahead of a newer waiter across poll ticks.
            t_hold = threading.Thread(target=_run, args=("hold", "/hold", None))
            t_hold.start()
            assert holder_entered.wait(2.0)

            cancel_fifo = threading.Event()
            t_first = threading.Thread(target=_run, args=("first", "/first", cancel_fifo))
            t_first.start()
            _wait_for_queue_len(pool, 2)

            t_second = threading.Thread(target=_run, args=("second", "/second", None))
            t_second.start()
            _wait_for_queue_len(pool, 3)

            # Span multiple 50 ms cancellation poll intervals before releasing the connection.
            time.sleep(0.18)
            release_holder.set()

            for th in (t_hold, t_first, t_second):
                th.join(timeout=5.0)
                assert not th.is_alive()

            assert results == {"hold": 200, "first": 200, "second": 200}
            assert served_order == ["/first", "/second"]

            # 2. A queued cancellable waiter still aborts promptly when cancel_event fires.
            holder_entered.clear()
            release_holder.clear()
            results.clear()

            t_hold2 = threading.Thread(target=_run, args=("hold2", "/hold", None))
            t_hold2.start()
            assert holder_entered.wait(2.0)

            cancel_wait = threading.Event()
            t0 = time.monotonic()
            t_wait = threading.Thread(target=_run, args=("wait", "/first", cancel_wait))
            t_wait.start()
            _wait_for_queue_len(pool, 2)
            cancel_wait.set()
            t_wait.join(timeout=2.0)
            assert not t_wait.is_alive()
            assert time.monotonic() - t0 < 1.5
            assert isinstance(results.get("wait"), PullCancelledError)

            release_holder.set()
            t_hold2.join(timeout=5.0)
            assert not t_hold2.is_alive()
            assert results.get("hold2") == 200

            # 3. Cancelling simultaneously with a Connection: close release must not
            #    strand an unconnected HTTPConnection in pool._connections.
            for _ in range(5):
                holder_entered.clear()
                release_holder.clear()
                results.clear()

                t_hc = threading.Thread(target=_run, args=("hc", "/hold-close", None))
                t_hc.start()
                assert holder_entered.wait(2.0)

                cancel_race = threading.Event()
                t_race = threading.Thread(target=_run, args=("race", "/first", cancel_race))
                t_race.start()
                _wait_for_queue_len(pool, 2)

                cancel_race.set()
                release_holder.set()
                t_hc.join(timeout=5.0)
                t_race.join(timeout=5.0)
                assert results.get("hc") == 200
                assert isinstance(results.get("race"), PullCancelledError)

                # Follow-up request must still get a slot (no permanently leaked connection).
                follow_up = client.get(
                    f"http://127.0.0.1:{port}/after",
                    timeout=httpx.Timeout(2.0, pool=1.0),
                )
                assert follow_up.status_code == 200
    finally:
        release_holder.set()
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=2.0)

    # 4. Older queued cancellable waiter drains a busy HTTP/2 connection so newer
    #    same-origin requests cannot starve it, while unrelated-origin capacity stays open.
    import httpcore

    class _MockH2Conn:
        def __init__(self, origin: httpcore.Origin) -> None:
            self.origin = origin
            self.idle = False

        def can_handle_request(self, origin: httpcore.Origin) -> bool:
            return origin == self.origin

        def is_available(self) -> bool:
            return True

        def is_closed(self) -> bool:
            return False

        def is_idle(self) -> bool:
            return self.idle

        def has_expired(self) -> bool:
            return False

        def close(self) -> None:
            pass

    class _MockH2Pool(httpcore.ConnectionPool):
        def create_connection(self, origin: httpcore.Origin) -> Any:
            return _MockH2Conn(origin)

    origin_a = httpcore.Origin(b"https", b"a.test", 443)
    origin_b = httpcore.Origin(b"https", b"b.test", 443)

    # 4a. max_connections=1: older exclusive waiter blocks newer same-origin H2 multiplexing.
    pool_h2 = _MockH2Pool(max_connections=1)
    transport_h2 = httpx.HTTPTransport()
    transport_h2._pool = pool_h2
    with httpx.Client(transport=transport_h2) as client_h2:
        cancel_h2 = threading.Event()
        with _cancellable_http(client_h2, cancel_h2):
            handler_h2 = pool_h2.handle_request
            from quicksand_core.qemu.oci import _CancellableHandleRequest

            assert isinstance(handler_h2, _CancellableHandleRequest)
            req_active = httpcore.Request("GET", "https://a.test/active")
            req_waiter = httpcore.Request("GET", "https://a.test/waiter")
            req_newer = httpcore.Request("GET", "https://a.test/newer")

            pr_active = httpcore._sync.connection_pool.PoolRequest(req_active)
            pool_h2._requests.append(pr_active)
            with pool_h2._optional_thread_lock:
                pool_h2._assign_requests_to_connections()
            conn_a = pr_active.connection
            assert isinstance(conn_a, _MockH2Conn)
            assert conn_a.origin == origin_a

            handler_h2._mark_cancellable(id(req_waiter), cancel_h2)
            pr_waiter = httpcore._sync.connection_pool.PoolRequest(req_waiter)
            pr_newer = httpcore._sync.connection_pool.PoolRequest(req_newer)
            pool_h2._requests.extend([pr_waiter, pr_newer])
            with pool_h2._optional_thread_lock:
                pool_h2._assign_requests_to_connections()
            assert pr_waiter.connection is None
            assert pr_newer.connection is None

            # Once active finishes and conn_a becomes idle, the older waiter gets it first.
            pool_h2._requests.remove(pr_active)
            conn_a.idle = True
            with pool_h2._optional_thread_lock:
                pool_h2._assign_requests_to_connections()
            assert pr_waiter.connection is conn_a
            assert pr_newer.connection is None
            handler_h2._unmark_cancellable(id(req_waiter))
            pool_h2._requests.clear()

    # 4b. max_connections=2: draining origin_a does not block multiplexing on unrelated origin_b.
    pool_h2_two = _MockH2Pool(max_connections=2)
    transport_h2_two = httpx.HTTPTransport()
    transport_h2_two._pool = pool_h2_two
    with httpx.Client(transport=transport_h2_two) as client_h2_two:
        cancel_h2_two = threading.Event()
        with _cancellable_http(client_h2_two, cancel_h2_two):
            handler_two = pool_h2_two.handle_request
            assert isinstance(handler_two, _CancellableHandleRequest)
            pr_a = httpcore._sync.connection_pool.PoolRequest(
                httpcore.Request("GET", "https://a.test/1")
            )
            pr_b = httpcore._sync.connection_pool.PoolRequest(
                httpcore.Request("GET", "https://b.test/1")
            )
            pool_h2_two._requests.extend([pr_a, pr_b])
            with pool_h2_two._optional_thread_lock:
                pool_h2_two._assign_requests_to_connections()
            assert isinstance(pr_a.connection, _MockH2Conn) and pr_a.connection.origin == origin_a
            assert isinstance(pr_b.connection, _MockH2Conn) and pr_b.connection.origin == origin_b

            req_wait_a = httpcore.Request("GET", "https://a.test/wait")
            req_newer_a = httpcore.Request("GET", "https://a.test/newer")
            req_newer_b = httpcore.Request("GET", "https://b.test/newer")
            handler_two._mark_cancellable(id(req_wait_a), cancel_h2_two)
            pr_wait_a = httpcore._sync.connection_pool.PoolRequest(req_wait_a)
            pr_newer_a = httpcore._sync.connection_pool.PoolRequest(req_newer_a)
            pr_newer_b = httpcore._sync.connection_pool.PoolRequest(req_newer_b)
            pool_h2_two._requests.extend([pr_wait_a, pr_newer_a, pr_newer_b])
            with pool_h2_two._optional_thread_lock:
                pool_h2_two._assign_requests_to_connections()
            assert pr_wait_a.connection is None
            assert pr_newer_a.connection is None
            assert pr_newer_b.connection is pr_b.connection
            handler_two._unmark_cancellable(id(req_wait_a))
            pool_h2_two._requests.remove(pr_wait_a)
            pool_h2_two._requests.remove(pr_newer_a)
            pool_h2_two._requests.remove(pr_newer_b)

            # 4c. Third-origin waiter (c.test) reserves only ONE busy connection to drain,
            #     leaving the other busy H2 connection open for multiplexing.
            req_wait_c = httpcore.Request("GET", "https://c.test/wait")
            req_next_a = httpcore.Request("GET", "https://a.test/next")
            req_next_b = httpcore.Request("GET", "https://b.test/next")
            handler_two._mark_cancellable(id(req_wait_c), cancel_h2_two)
            pr_wait_c = httpcore._sync.connection_pool.PoolRequest(req_wait_c)
            pr_next_a = httpcore._sync.connection_pool.PoolRequest(req_next_a)
            pr_next_b = httpcore._sync.connection_pool.PoolRequest(req_next_b)
            pool_h2_two._requests.extend([pr_wait_c, pr_next_a, pr_next_b])
            with pool_h2_two._optional_thread_lock:
                pool_h2_two._assign_requests_to_connections()
            assert pr_wait_c.connection is None
            assert pr_next_a.connection is None
            assert pr_next_b.connection is pr_b.connection

            # 4d. A timed-out waiter is marked ineligible under the pool lock so a concurrent
            #     slot release before unwinding cannot strand a freshly created connection.
            with pytest.raises(httpcore.PoolTimeout):
                pr_wait_c.wait_for_connection(timeout=0.0)
            pool_h2_two._requests.remove(pr_a)
            pr_a.connection.idle = True
            with pool_h2_two._optional_thread_lock:
                pool_h2_two._assign_requests_to_connections()
            assert pr_wait_c.connection is None
            handler_two._unmark_cancellable(id(req_wait_c))
            pool_h2_two._requests.clear()
