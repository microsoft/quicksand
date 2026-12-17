"""Unit tests for pypi:// image wheel parsing, fetching, validation, and caching."""

from __future__ import annotations

import hashlib
import json
import struct
import zipfile
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from quicksand_core._types import FilePatterns, PullPolicy, ResolvedImage
from quicksand_core.qemu.image_resolver import ImageResolver
from quicksand_core.qemu.pypi import (
    is_pypi_ref,
    parse_pypi_ref,
    pull_pypi_image,
)


def _make_standalone_qcow2() -> bytes:
    """Build a minimal valid standalone qcow2 v3 header (no backing file)."""
    header = bytearray(104)
    struct.pack_into(">4sIQIIQQIIQ", header, 0, b"QFI\xfb", 3, 0, 0, 16, 65536, 0, 0, 0, 0)
    return bytes(header)


def _make_image_wheel(
    path: Path,
    *,
    pkg_dir: str = "quicksand_alpine",
    arch: str = "arm64",
    qcow2_bytes: bytes | None = None,
    include_image: bool = True,
    corrupt_sha: bool = False,
    evil_member: str | None = None,
) -> tuple[Path, str]:
    """Create a synthetic wheel zip containing ``<pkg_dir>/images/<arch>/``."""
    data = qcow2_bytes if qcow2_bytes is not None else _make_standalone_qcow2()
    digest = hashlib.sha256(data).hexdigest()
    if corrupt_sha:
        digest = "0" * 64
    manifest = {
        "config": {"cmd": ["/bin/sh"], "workdir": "/"},
        "image_sha256": digest,
    }
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(f"{pkg_dir}/__init__.py", "")
        if include_image:
            zf.writestr(f"{pkg_dir}/images/{arch}/image.qcow2", data)
            zf.writestr(f"{pkg_dir}/images/{arch}/manifest.json", json.dumps(manifest))
        if evil_member is not None:
            zf.writestr(evil_member, b"evil")
    wheel_sha = hashlib.sha256(path.read_bytes()).hexdigest()
    return path, wheel_sha


class TestParsePypiRef:
    def test_valid_refs_and_normalization(self) -> None:
        assert is_pypi_ref("pypi://quicksand-alpine")
        assert not is_pypi_ref("docker://alpine")
        assert not is_pypi_ref("alpine")

        r1 = parse_pypi_ref("pypi://Quicksand_Alpine")
        assert r1.package == "quicksand-alpine"
        assert r1.version is None
        assert r1.canonical == "pypi://quicksand-alpine"

        r2 = parse_pypi_ref("pypi://quicksand-alpine==0.11.1")
        assert r2.package == "quicksand-alpine"
        assert r2.version == "0.11.1"
        assert r2.index_url is None
        assert r2.canonical == "pypi://quicksand-alpine==0.11.1"

    def test_custom_index_refs_and_canonical_roundtrip(self) -> None:
        r1 = parse_pypi_ref("pypi://My-Pypi.Example.com/simple/Quicksand_Alpine")
        assert r1.package == "quicksand-alpine"
        assert r1.version is None
        assert r1.index_url == "https://my-pypi.example.com/simple/"
        assert r1.canonical == "pypi://my-pypi.example.com/simple/quicksand-alpine"
        r1_rt = parse_pypi_ref(r1.canonical)
        assert (r1_rt.package, r1_rt.version, r1_rt.index_url, r1_rt.canonical) == (
            r1.package,
            r1.version,
            r1.index_url,
            r1.canonical,
        )

        r2 = parse_pypi_ref(
            "pypi://pkgs.dev.azure.com/org/_packaging/feed/pypi/simple/quicksand-alpine==0.11.1"
        )
        assert r2.package == "quicksand-alpine"
        assert r2.version == "0.11.1"
        assert r2.index_url == "https://pkgs.dev.azure.com/org/_packaging/feed/pypi/simple/"
        assert (
            r2.canonical
            == "pypi://pkgs.dev.azure.com/org/_packaging/feed/pypi/simple/quicksand-alpine==0.11.1"
        )

        r3 = parse_pypi_ref("pypi://my-index.example.com/my-pkg")
        assert r3.index_url == "https://my-index.example.com/"
        assert r3.package == "my-pkg"
        assert r3.canonical == "pypi://my-index.example.com/my-pkg"

        for host in ("localhost:8080", "127.0.0.1:8080", "[::1]:8080"):
            loop = parse_pypi_ref(f"pypi://{host}/simple/my-pkg==1.0.0")
            assert loop.index_url == f"http://{host}/simple/"
            assert loop.canonical == f"pypi://{host}/simple/my-pkg==1.0.0"

    def test_rejects_invalid_refs(self) -> None:
        for bad in (
            "quicksand-alpine",
            "pypi://",
            "pypi://   ",
            "pypi://../evil",
            "pypi://quicksand-alpine>=0.11",
            "pypi://quicksand-alpine==not a version!",
            "pypi://quicksand-alpine==",
            "pypi://https://example.com/simple/quicksand-alpine",
            "pypi://user:pass@example.com/simple/quicksand-alpine",
            "pypi://example.com/simple/",
            "pypi:///quicksand-alpine",
            "pypi://example.com/simple/../quicksand-alpine",
            "pypi://example.com//simple/quicksand-alpine",
            "pypi://example.com/simple/quicksand-alpine?token=secret",
            "pypi://example.com:99999/simple/quicksand-alpine",
            "pypi://example.com:0/simple/quicksand-alpine",
        ):
            with pytest.raises(ValueError):
                parse_pypi_ref(bad)


class TestPullPypiImage:
    def test_prefers_platform_wheel_over_any_stub_and_caches(self, tmp_path: Path) -> None:
        stub_whl, stub_sha = _make_image_wheel(
            tmp_path / "quicksand_alpine-0.11.1-py3-none-any.whl",
            include_image=False,
        )
        fat_whl, fat_sha = _make_image_wheel(
            tmp_path / "quicksand_alpine-0.11.1-py3-none-macosx_11_0_arm64.whl",
            arch="arm64",
            include_image=True,
        )
        # Also include a yanked newer version and a prerelease that must be ignored
        pypi_html = (
            "<html><body>"
            f'<a href="https://files.example/quicksand_alpine-0.11.1-py3-none-any.whl'
            f'#sha256={stub_sha}">stub</a>'
            '<a href="https://files.example/'
            'quicksand_alpine-0.12.0a1-py3-none-macosx_11_0_arm64.whl">pre</a>'
            '<a href="https://files.example/'
            'quicksand_alpine-0.12.0-py3-none-macosx_11_0_arm64.whl" '
            'data-yanked="broken">yanked</a>'
            "</body></html>"
        )
        extra_html = (
            "<html><body>"
            '<a href="https://cdn.example/'
            f'quicksand_alpine-0.11.1-py3-none-macosx_11_0_arm64.whl#sha256={fat_sha}">fat</a>'
            "</body></html>"
        )
        requests: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            requests.append(url)
            if url == "https://pypi.example/simple/quicksand-alpine/":
                return httpx.Response(200, text=pypi_html, request=request)
            if url == "https://extra.example/simple/quicksand-alpine/":
                return httpx.Response(200, text=extra_html, request=request)
            if url == "https://cdn.example/quicksand_alpine-0.11.1-py3-none-macosx_11_0_arm64.whl":
                return httpx.Response(200, content=fat_whl.read_bytes(), request=request)
            if url == "https://files.example/quicksand_alpine-0.11.1-py3-none-any.whl":
                return httpx.Response(200, content=stub_whl.read_bytes(), request=request)
            return httpx.Response(404, request=request)

        cache_root = tmp_path / "cache"
        client = httpx.Client(transport=httpx.MockTransport(handler))
        indexes = ["https://pypi.example/simple/", "https://extra.example/simple/"]

        image_dir = pull_pypi_image(
            "pypi://quicksand-alpine",
            arch="arm64",
            cache_root=cache_root,
            index_urls=indexes,
            http_client=client,
        )
        assert (image_dir / FilePatterns.LOCAL_IMAGE_QCOW2).is_file()
        assert (image_dir / FilePatterns.MANIFEST).is_file()
        manifest = json.loads((image_dir / FilePatterns.MANIFEST).read_text())
        assert manifest["arch"] == "arm64"
        assert manifest["kernel"] == "quicksand-kernel"
        # Platform wheel was chosen first, stub was never downloaded
        assert not any("py3-none-any" in r for r in requests)

        # Pinned version hits cache with zero HTTP calls
        def fail_handler(request: httpx.Request) -> httpx.Response:
            raise AssertionError(f"Unexpected HTTP request: {request.url}")

        cached_dir = pull_pypi_image(
            "pypi://quicksand-alpine==0.11.1",
            arch="arm64",
            cache_root=cache_root,
            index_urls=indexes,
            http_client=httpx.Client(transport=httpx.MockTransport(fail_handler)),
        )
        assert cached_dir == image_dir

        with httpx.Client(transport=httpx.MockTransport(fail_handler)) as no_network:
            for policy in (PullPolicy.Missing, PullPolicy.Never):
                assert (
                    pull_pypi_image(
                        "pypi://quicksand-alpine",
                        arch="arm64",
                        cache_root=cache_root,
                        policy=policy,
                        http_client=no_network,
                    )
                    == image_dir
                )
            with pytest.raises(RuntimeError, match="pull=never"):
                pull_pypi_image(
                    "pypi://quicksand-alpine==0.12.0",
                    arch="arm64",
                    cache_root=cache_root,
                    policy=PullPolicy.Never,
                    http_client=no_network,
                )

        # Unpinned offline fallback uses latest-arm64.json pointer
        def offline_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("offline", request=request)

        offline_dir = pull_pypi_image(
            "pypi://quicksand-alpine",
            arch="arm64",
            cache_root=cache_root,
            index_urls=indexes,
            http_client=httpx.Client(transport=httpx.MockTransport(offline_handler)),
        )
        assert offline_dir == image_dir
        with pytest.raises(RuntimeError, match="Failed to query package index"):
            pull_pypi_image(
                "pypi://quicksand-alpine",
                arch="arm64",
                cache_root=cache_root,
                policy=PullPolicy.Always,
                index_urls=indexes,
                http_client=httpx.Client(transport=httpx.MockTransport(offline_handler)),
            )

    def test_rejects_corrupt_wheel_and_zip_traversal(self, tmp_path: Path) -> None:
        bad_whl, _ = _make_image_wheel(tmp_path / "pkg-1.0.0-py3-none-any.whl", arch="arm64")
        html = (
            '<html><a href="https://files.example/pkg-1.0.0-py3-none-any.whl#sha256='
            + "f" * 64
            + '">whl</a></html>'
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/pkg/"):
                return httpx.Response(200, text=html, request=request)
            return httpx.Response(200, content=bad_whl.read_bytes(), request=request)

        with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
            pull_pypi_image(
                "pypi://pkg==1.0.0",
                arch="arm64",
                cache_root=tmp_path / "cache1",
                index_urls=["https://pypi.example/simple/"],
                http_client=httpx.Client(transport=httpx.MockTransport(handler)),
            )

        evil_whl, evil_sha = _make_image_wheel(
            tmp_path / "evil-1.0.0-py3-none-any.whl",
            arch="arm64",
            evil_member="../escape.txt",
        )
        evil_html = (
            f'<a href="https://files.example/evil-1.0.0-py3-none-any.whl#sha256={evil_sha}">w</a>'
        )

        def evil_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/evil/"):
                return httpx.Response(200, text=evil_html, request=request)
            return httpx.Response(200, content=evil_whl.read_bytes(), request=request)

        with pytest.raises(RuntimeError, match="Unsafe path"):
            pull_pypi_image(
                "pypi://evil==1.0.0",
                arch="arm64",
                cache_root=tmp_path / "cache2",
                index_urls=["https://pypi.example/simple/"],
                http_client=httpx.Client(transport=httpx.MockTransport(evil_handler)),
            )

    def test_rejects_traversal_versions_and_https_downgrade_redirects(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from quicksand_core.qemu.pypi import _default_index_urls

        # QUICKSAND_PYPI_INDEX_URL replaces public defaults (no dependency confusion)
        monkeypatch.setenv("QUICKSAND_PYPI_INDEX_URL", "https://corp.example/simple/")
        assert _default_index_urls() == ["https://corp.example/simple/"]

        # Malicious traversal wheel filenames in index HTML are ignored
        traversal_html = (
            '<a href="https://files.example/pkg-..-py3-none-arm64.whl">dotdot</a>'
            '<a href="https://files.example/pkg-..%2F..%2Fpwn-py3-none-arm64.whl">enc</a>'
            '<a href="https://files.example/pkg-%2Ftmp%2Fpwn-py3-none-arm64.whl">abs</a>'
        )
        with pytest.raises(RuntimeError, match="No compatible wheel"):
            pull_pypi_image(
                "pypi://pkg",
                arch="arm64",
                cache_root=tmp_path / "cache_trav",
                index_urls=["https://pypi.example/simple/"],
                http_client=httpx.Client(
                    transport=httpx.MockTransport(
                        lambda req: httpx.Response(200, text=traversal_html, request=req)
                    )
                ),
            )

        # HTTPS -> HTTP redirect is rejected BEFORE issuing the HTTP request
        seen_hosts: list[str] = []

        def redirect_handler(request: httpx.Request) -> httpx.Response:
            seen_hosts.append(str(request.url))
            if request.url.host == "pypi.example":
                return httpx.Response(
                    302,
                    headers={"Location": "http://169.254.169.254/latest/meta-data"},
                    request=request,
                )
            raise AssertionError(f"Should never connect to insecure redirect target: {request.url}")

        with pytest.raises(RuntimeError, match="Refusing insecure URL"):
            pull_pypi_image(
                "pypi://pkg",
                arch="arm64",
                cache_root=tmp_path / "cache_redir",
                index_urls=["https://pypi.example/simple/"],
                http_client=httpx.Client(transport=httpx.MockTransport(redirect_handler)),
            )
        assert seen_hosts == ["https://pypi.example/simple/pkg/"]

    def test_recovers_incomplete_cache_and_falls_back_from_newer_stub(self, tmp_path: Path) -> None:
        newer_stub, stub_sha = _make_image_wheel(
            tmp_path / "quicksand_alpine-0.12.0-py3-none-any.whl",
            include_image=False,
        )
        older_fat, fat_sha = _make_image_wheel(
            tmp_path / "quicksand_alpine-0.11.1-py3-none-macosx_11_0_arm64.whl",
            arch="arm64",
            include_image=True,
        )
        html = (
            f'<a href="https://cdn.example/quicksand_alpine-0.12.0-py3-none-any.whl'
            f'#sha256={stub_sha}">stub</a>'
            f'<a href="https://cdn.example/quicksand_alpine-0.11.1-py3-none-macosx_11_0_arm64.whl'
            f'#sha256={fat_sha}">fat</a>'
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/quicksand-alpine/"):
                return httpx.Response(200, text=html, request=request)
            if "0.12.0" in request.url.path:
                return httpx.Response(200, content=newer_stub.read_bytes(), request=request)
            return httpx.Response(200, content=older_fat.read_bytes(), request=request)

        # Pre-seed an incomplete/corrupt cache dir (missing .complete) for 0.11.1
        cache_root = tmp_path / "cache"
        corrupt = cache_root / "quicksand-alpine" / "0.11.1" / "arm64"
        corrupt.mkdir(parents=True)
        (corrupt / FilePatterns.LOCAL_IMAGE_QCOW2).write_bytes(b"corrupt")

        result = pull_pypi_image(
            "pypi://quicksand-alpine",
            arch="arm64",
            cache_root=cache_root,
            index_urls=["https://cdn.example/simple/"],
            http_client=httpx.Client(transport=httpx.MockTransport(handler)),
        )
        assert result == corrupt
        assert (result / ".complete").is_file()

    def test_strips_client_auth_cross_origin_and_blocks_https_to_localhost_href(
        self, tmp_path: Path
    ) -> None:
        whl, sha = _make_image_wheel(tmp_path / "pkg-1.0.0-py3-none-arm64.whl", arch="arm64")
        seen_auth: dict[str, str | None] = {}

        def auth_handler(request: httpx.Request) -> httpx.Response:
            seen_auth[request.url.host] = request.headers.get("authorization")
            if request.url.host == "private.example":
                return httpx.Response(
                    200,
                    text=(
                        f'<a href="https://cdn.other/pkg-1.0.0-py3-none-arm64.whl'
                        f'#sha256={sha}">whl</a>'
                    ),
                    request=request,
                )
            return httpx.Response(200, content=whl.read_bytes(), request=request)

        client = httpx.Client(
            auth=("alice", "secret"),
            transport=httpx.MockTransport(auth_handler),
        )
        pull_pypi_image(
            "pypi://pkg==1.0.0",
            arch="arm64",
            cache_root=tmp_path / "cache_auth",
            index_urls=["https://private.example/simple/"],
            http_client=client,
        )
        assert seen_auth["private.example"] is not None
        assert seen_auth["cdn.other"] is None

        # HTTPS index cannot point a wheel href at http://127.0.0.1
        def downgrade_handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "pypi.example":
                return httpx.Response(
                    200,
                    text='<a href="http://127.0.0.1:9999/pkg-1.0.0-py3-none-arm64.whl">whl</a>',
                    request=request,
                )
            raise AssertionError(f"Should not connect to localhost HTTP: {request.url}")

        with pytest.raises(RuntimeError, match="Refusing insecure URL"):
            pull_pypi_image(
                "pypi://pkg==1.0.0",
                arch="arm64",
                cache_root=tmp_path / "cache_down",
                index_urls=["https://pypi.example/simple/"],
                http_client=httpx.Client(transport=httpx.MockTransport(downgrade_handler)),
            )

    def test_pull_pypi_image_cancels_mid_download(self, tmp_path: Path) -> None:
        import threading

        from quicksand_core.qemu.oci import PullCancelledError

        cancel = threading.Event()

        class _SlowWheelStream(httpx.SyncByteStream):
            def __iter__(self):
                yield b"part-1"
                cancel.set()
                yield b"part-2"

        html = '<a href="https://files.example/pkg-1.0.0-py3-none-arm64.whl">whl</a>'

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/pkg/"):
                return httpx.Response(200, text=html, request=request)
            return httpx.Response(200, stream=_SlowWheelStream(), request=request)

        with pytest.raises(PullCancelledError):
            pull_pypi_image(
                "pypi://pkg==1.0.0",
                arch="arm64",
                cache_root=tmp_path / "cache_cancel",
                index_urls=["https://pypi.example/simple/"],
                http_client=httpx.Client(transport=httpx.MockTransport(handler)),
                cancel_event=cancel,
            )
        assert not (tmp_path / "cache_cancel" / "pkg" / "1.0.0" / "arm64" / ".complete").exists()


class TestImageResolverPypi:
    def test_uses_installed_package_first_and_falls_back_on_version_mismatch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        installed_disk = tmp_path / "installed.qcow2"
        installed_disk.write_bytes(_make_standalone_qcow2())
        kernel = tmp_path / "quicksand.kernel"
        kernel.write_bytes(b"kernel")
        fake_resolved = ResolvedImage(
            name="alpine",
            chain=[installed_disk],
            kernel=kernel,
            initrd=None,
            source="package",
        )

        class _Provider:
            def resolve(self, arch: str | None = None) -> ResolvedImage:
                return fake_resolved

        fake_ep = SimpleNamespace(
            name="alpine",
            dist=SimpleNamespace(name="quicksand-alpine", version="0.11.1"),
            load=lambda: _Provider(),
        )
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver.entry_points",
            lambda group="": [fake_ep] if group == "quicksand.images" else [],
        )

        pulled: list[str] = []

        def _fake_pull(ref: str, **kwargs):
            pulled.append(ref)
            cache_dir = tmp_path / "pulled"
            cache_dir.mkdir(exist_ok=True)
            (cache_dir / FilePatterns.LOCAL_IMAGE_QCOW2).write_bytes(_make_standalone_qcow2())
            from quicksand_core._types import LocalImageManifest
            from quicksand_core.host.arch import _detect_architecture

            arch = _detect_architecture().image_arch
            digest = hashlib.sha256(
                (cache_dir / FilePatterns.LOCAL_IMAGE_QCOW2).read_bytes()
            ).hexdigest()
            (cache_dir / FilePatterns.MANIFEST).write_text(
                LocalImageManifest(
                    version=1,
                    name="quicksand-alpine-0.10.0",
                    kernel="quicksand-kernel",
                    arch=arch,
                    source=ref,
                    digest=f"sha256:{digest}",
                ).model_dump_json()
            )
            return cache_dir

        monkeypatch.setattr("quicksand_core.qemu.pypi.pull_pypi_image", _fake_pull)
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver._quicksand_kernel_artifacts",
            lambda manifest, arch: (kernel, None),
        )

        # Unpinned or matching pin uses installed entry point directly (no pull)
        r1 = ImageResolver().resolve("pypi://quicksand-alpine")
        assert r1.chain == [installed_disk]
        r2 = ImageResolver().resolve("pypi://quicksand-alpine==0.11.1", pull=PullPolicy.Never)
        assert r2.chain == [installed_disk]
        assert pulled == []

        # Different pinned version downloads wheel into cache without mutating venv
        r3 = ImageResolver().resolve("pypi://quicksand-alpine==0.10.0")
        assert r3.chain == [tmp_path / "pulled" / FilePatterns.LOCAL_IMAGE_QCOW2]
        assert pulled == ["pypi://quicksand-alpine==0.10.0"]

        refreshed = ImageResolver().resolve("pypi://quicksand-alpine", pull=PullPolicy.Always)
        assert refreshed.chain == r3.chain
        assert pulled[-1] == "pypi://quicksand-alpine"

    def test_installed_stub_does_not_trigger_auto_install(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from quicksand_core.qemu.image_resolver import PackagedImageProvider

        empty_images = tmp_path / "stub_images"
        empty_images.mkdir()
        stub_provider = PackagedImageProvider("alpine", "quicksand-alpine", empty_images)
        fake_ep = SimpleNamespace(
            name="alpine",
            dist=SimpleNamespace(name="quicksand-alpine", version="0.11.1"),
            load=lambda: stub_provider,
        )
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver.entry_points",
            lambda group="": [fake_ep] if group == "quicksand.images" else [],
        )

        kernel = tmp_path / "quicksand.kernel"
        kernel.write_bytes(b"kernel")
        cache_dir = tmp_path / "cached_stub_fallback"
        cache_dir.mkdir()
        (cache_dir / FilePatterns.LOCAL_IMAGE_QCOW2).write_bytes(_make_standalone_qcow2())
        from quicksand_core._types import LocalImageManifest
        from quicksand_core.host.arch import _detect_architecture

        arch = _detect_architecture().image_arch
        digest = hashlib.sha256(
            (cache_dir / FilePatterns.LOCAL_IMAGE_QCOW2).read_bytes()
        ).hexdigest()
        (cache_dir / FilePatterns.MANIFEST).write_text(
            LocalImageManifest(
                version=1,
                name="quicksand-alpine-0.11.1",
                kernel="quicksand-kernel",
                arch=arch,
                source="pypi://quicksand-alpine",
                digest=f"sha256:{digest}",
            ).model_dump_json()
        )
        monkeypatch.setattr("quicksand_core.qemu.pypi.pull_pypi_image", lambda ref, **kw: cache_dir)
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver._quicksand_kernel_artifacts",
            lambda manifest, arch: (kernel, None),
        )

        resolved = ImageResolver().resolve("pypi://quicksand-alpine")
        assert resolved.chain == [cache_dir / FilePatterns.LOCAL_IMAGE_QCOW2]

    def test_bare_names_resolve_to_oci_while_pypi_scheme_uses_installed_package(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from quicksand_core.qemu.image_resolver import ResolvedImage

        disk = tmp_path / "installed.qcow2"
        disk.write_bytes(_make_standalone_qcow2())
        kernel = tmp_path / "quicksand.kernel"
        kernel.write_bytes(b"kernel")

        fake_ep = SimpleNamespace(
            name="alpine",
            dist=SimpleNamespace(name="quicksand-alpine", version="0.11.1"),
            load=lambda: SimpleNamespace(
                resolve=lambda arch=None: ResolvedImage(
                    name="alpine", chain=[disk], kernel=kernel, source="package"
                )
            ),
        )
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver.entry_points",
            lambda group="": [fake_ep] if group == "quicksand.images" else [],
        )
        pulled_oci: list[str] = []
        monkeypatch.setattr(
            "quicksand_core.qemu.oci.pull_oci_image",
            lambda ref, **kw: (pulled_oci.append(ref), (_ for _ in ()).throw(RuntimeError("oci")))[
                1
            ],
        )

        # Explicit pypi:// resolves the installed package offline without hitting OCI.
        r1 = ImageResolver().resolve("pypi://quicksand-alpine")
        r2 = ImageResolver().resolve("pypi://quicksand_alpine")
        assert r1.chain == [disk]
        assert r2.chain == [disk]
        assert r2.name == "pypi://quicksand-alpine==0.11.1"
        assert r2.source == "package"
        assert pulled_oci == []

        # Bare names are unambiguous OCI references and never intercept installed entry points.
        for bare in ("alpine", "quicksand-alpine"):
            with pytest.raises(RuntimeError, match="oci"):
                ImageResolver().resolve(bare)
        assert pulled_oci == ["alpine", "quicksand-alpine"]

    def test_save_restoration_resolves_pypi_and_legacy_package_parents(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import hashlib

        from quicksand_core._types import SandboxConfig, SaveManifest
        from quicksand_core.qemu.image_resolver import ResolvedImage

        disk = tmp_path / "base.qcow2"
        disk.write_bytes(_make_standalone_qcow2())
        disk_sha = "sha256:" + hashlib.sha256(disk.read_bytes()).hexdigest()
        kernel = tmp_path / "quicksand.kernel"
        kernel.write_bytes(b"kernel")

        fake_ep = SimpleNamespace(
            name="alpine",
            dist=SimpleNamespace(name="quicksand-alpine", version="0.11.1"),
            load=lambda: SimpleNamespace(
                resolve=lambda arch=None: ResolvedImage(
                    name="alpine", chain=[disk], kernel=kernel, source="package"
                )
            ),
        )
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver.entry_points",
            lambda group="": [fake_ep] if group == "quicksand.images" else [],
        )

        for idx, parent_ref in enumerate(("pypi://quicksand-alpine", "alpine")):
            save_dir = tmp_path / f"save-{idx}"
            overlays = save_dir / "overlays"
            overlays.mkdir(parents=True)
            overlay = overlays / "001.qcow2"
            overlay.write_bytes(_make_standalone_qcow2())
            manifest = SaveManifest(
                version=2,
                config=SandboxConfig(image=parent_ref, memory="512M", cpus=2),
                base_sha256=disk_sha,
                base_source="package",
            )
            (save_dir / "manifest.json").write_text(manifest.model_dump_json(), encoding="utf-8")

            resolved = ImageResolver().resolve_save(str(save_dir))
            assert resolved.is_save is True
            assert resolved.chain == [disk, overlay]
            assert resolved.kernel == kernel

    def test_save_restoration_falls_back_to_cached_pypi_wheel_after_upgrade(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import hashlib

        from quicksand_core._types import (
            FilePatterns,
            LocalImageManifest,
            SandboxConfig,
            SaveManifest,
        )
        from quicksand_core.host.arch import _detect_architecture
        from quicksand_core.qemu.image_resolver import (
            LOCAL_IMAGE_VERSION,
            QUICKSAND_KERNEL,
            ResolvedImage,
        )

        host_arch = _detect_architecture().image_arch
        orig_disk = tmp_path / "orig.qcow2"
        orig_disk.write_bytes(_make_standalone_qcow2() + b"\x01" * 64)
        orig_sha = "sha256:" + hashlib.sha256(orig_disk.read_bytes()).hexdigest()

        upgraded_disk = tmp_path / "upgraded.qcow2"
        upgraded_disk.write_bytes(_make_standalone_qcow2() + b"\x02" * 64)

        kernel = tmp_path / "quicksand.kernel"
        kernel.write_bytes(b"kernel")
        initrd = tmp_path / "quicksand.initrd"
        initrd.write_bytes(b"initrd")

        # 1. Boot from installed quicksand-alpine==0.11.1 and record its ResolvedImage.name.
        ep_v1 = SimpleNamespace(
            name="alpine",
            dist=SimpleNamespace(name="quicksand-alpine", version="0.11.1"),
            load=lambda: SimpleNamespace(
                resolve=lambda arch=None: ResolvedImage(
                    name="alpine", chain=[orig_disk], kernel=kernel, source="package"
                )
            ),
        )
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver.entry_points",
            lambda group="": [ep_v1] if group == "quicksand.images" else [],
        )
        booted = ImageResolver().resolve("pypi://quicksand-alpine")
        assert booted.name == "pypi://quicksand-alpine==0.11.1"

        save_dir = tmp_path / "saved"
        overlays = save_dir / "overlays"
        overlays.mkdir(parents=True)
        overlay = overlays / "001.qcow2"
        overlay.write_bytes(_make_standalone_qcow2())
        save_manifest = SaveManifest(
            version=2,
            config=SandboxConfig(image=booted.name, memory="512M", cpus=2),
            arch=host_arch,
            base_sha256=orig_sha,
            base_source="package",
        )
        (save_dir / "manifest.json").write_text(save_manifest.model_dump_json(), encoding="utf-8")

        # 2. Simulate upgrading installed quicksand-alpine to 0.12.0 while 0.11.1 is cached.
        ep_v2 = SimpleNamespace(
            name="alpine",
            dist=SimpleNamespace(name="quicksand-alpine", version="0.12.0"),
            load=lambda: SimpleNamespace(
                resolve=lambda arch=None: ResolvedImage(
                    name="alpine", chain=[upgraded_disk], kernel=kernel, source="package"
                )
            ),
        )
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver.entry_points",
            lambda group="": [ep_v2] if group == "quicksand.images" else [],
        )

        cache_root = tmp_path / "pypi-cache"
        cached_dir = cache_root / "quicksand-alpine" / "0.11.1" / host_arch
        cached_dir.mkdir(parents=True)
        cached_disk = cached_dir / FilePatterns.LOCAL_IMAGE_QCOW2
        cached_disk.write_bytes(orig_disk.read_bytes())
        (cached_dir / FilePatterns.MANIFEST).write_text(
            LocalImageManifest(
                version=LOCAL_IMAGE_VERSION,
                name="quicksand-alpine",
                source="pypi://quicksand-alpine==0.11.1",
                arch=host_arch,
                kernel=QUICKSAND_KERNEL,
            ).model_dump_json(),
            encoding="utf-8",
        )
        (cached_dir / ".complete").write_text("ok", encoding="utf-8")
        monkeypatch.setattr("quicksand_core.qemu.pypi.default_pypi_cache_dir", lambda: cache_root)
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver._quicksand_kernel_artifacts",
            lambda manifest, arch: (kernel, initrd),
        )

        # Restore finds the exact matching 0.11.1 disk in the PyPI cache offline,
        # preserving package source + pinned PyPI ref (portable across cache paths).
        restored = ImageResolver().resolve_save(str(save_dir))
        assert restored.is_save is True
        assert restored.chain == [cached_disk, overlay]
        assert restored.source == "package"
        assert restored.local_dir is None
        assert restored.name == "pypi://quicksand-alpine==0.11.1"

        # A corrupt installed package provider (raising RuntimeError) still falls
        # back to a digest-matching offline cached wheel.
        ep_corrupt = SimpleNamespace(
            name="alpine",
            dist=SimpleNamespace(name="quicksand-alpine", version="0.11.1"),
            load=lambda: SimpleNamespace(
                resolve=lambda arch=None: (_ for _ in ()).throw(RuntimeError("corrupt disk"))
            ),
        )
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver.entry_points",
            lambda group="": [ep_corrupt] if group == "quicksand.images" else [],
        )
        restored_corrupt = ImageResolver().resolve_save(str(save_dir))
        assert restored_corrupt.chain == [cached_disk, overlay]
        assert restored_corrupt.source == "package"

        # Fresh PyPI resolution via cache (not installed in venv) must ALSO
        # produce a portable package identity (source="package", local_dir=None,
        # pinned pypi:// ref) so saves created from it do not hardcode a machine's
        # cache directory.
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver.entry_points",
            lambda group="": [],
        )
        monkeypatch.setattr(
            "quicksand_core.qemu.pypi.pull_pypi_image",
            lambda ref, arch=None, **kw: cached_dir,
        )
        fresh_cached = ImageResolver().resolve("pypi://quicksand-alpine")
        assert fresh_cached.source == "package"
        assert fresh_cached.local_dir is None
        assert fresh_cached.name == "pypi://quicksand-alpine==0.11.1"
        assert fresh_cached.chain == [cached_disk]

        # Restore back to upgraded 0.12.0; if the cached 0.11.1 disk is gone,
        # restore fails with a clear mismatch against 0.12.0.
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver.entry_points",
            lambda group="": [ep_v2] if group == "quicksand.images" else [],
        )
        cached_disk.unlink()
        with pytest.raises(RuntimeError, match="does not match"):
            ImageResolver().resolve_save(str(save_dir))

    def test_bare_distribution_name_ignored_when_multiple_entry_points(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from quicksand_core.qemu.image_resolver import ResolvedImage

        disk = tmp_path / "installed.qcow2"
        disk.write_bytes(_make_standalone_qcow2())
        kernel = tmp_path / "quicksand.kernel"
        kernel.write_bytes(b"kernel")

        eps = [
            SimpleNamespace(
                name="first",
                dist=SimpleNamespace(name="multi-pkg", version="1.0.0"),
                load=lambda: SimpleNamespace(
                    resolve=lambda arch=None: ResolvedImage(
                        name="first", chain=[disk], kernel=kernel, source="package"
                    )
                ),
            ),
            SimpleNamespace(
                name="second",
                dist=SimpleNamespace(name="multi-pkg", version="1.0.0"),
                load=lambda: SimpleNamespace(
                    resolve=lambda arch=None: ResolvedImage(
                        name="second", chain=[disk], kernel=kernel, source="package"
                    )
                ),
            ),
        ]
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver.entry_points",
            lambda group="": eps if group == "quicksand.images" else [],
        )

        # Both bare dist name and pypi:// refuse to pick arbitrarily or fall through to OCI
        with pytest.raises(RuntimeError, match="Ambiguous installed package"):
            ImageResolver._resolve_package_by_name("multi-pkg")
        assert ImageResolver._resolve_package_by_name("first") is not None

        with pytest.raises(RuntimeError, match="Ambiguous installed package"):
            ImageResolver().resolve("pypi://multi-pkg")

    def test_broken_installed_entry_point_propagates_error_for_pypi_scheme(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _broken_load():
            raise ImportError("corrupted install")

        fake_ep = SimpleNamespace(
            name="alpine",
            dist=SimpleNamespace(name="quicksand-alpine", version="0.11.1"),
            load=_broken_load,
        )
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver.entry_points",
            lambda group="": [fake_ep] if group == "quicksand.images" else [],
        )
        monkeypatch.setattr(
            "quicksand_core.qemu.pypi.pull_pypi_image",
            lambda *args, **kwargs: (_ for _ in ()).throw(
                AssertionError("must not fall back to PyPI when installed package fails to load")
            ),
        )

        with pytest.raises(ImportError, match="corrupted install"):
            ImageResolver().resolve("pypi://quicksand-alpine")

    def test_fallback_pep440_prerelease_without_packaging(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import sys

        from quicksand_core.qemu.pypi import _is_prerelease, _version_sort_key

        monkeypatch.setitem(sys.modules, "packaging", None)
        monkeypatch.setitem(sys.modules, "packaging.version", None)

        assert _is_prerelease("1.0rc1") is True
        assert _is_prerelease("1.0a1") is True
        assert _is_prerelease("1.0.dev0") is True
        assert _is_prerelease("1.0") is False
        assert _is_prerelease("1.0.post1") is False

        ordered = sorted(
            [
                "1.0",
                "1.0rc1",
                "1.0rc1.post1.dev1",
                "1.0rc1.post1",
                "1.0b2",
                "1.0a1",
                "1.0.dev0",
                "1.0.post1",
                "1.0+build.10",
                "1.0+build.2",
            ],
            key=_version_sort_key,
        )
        assert ordered == [
            "1.0.dev0",
            "1.0a1",
            "1.0b2",
            "1.0rc1",
            "1.0rc1.post1.dev1",
            "1.0rc1.post1",
            "1.0",
            "1.0+build.2",
            "1.0+build.10",
            "1.0.post1",
        ]

    def test_unrelated_dist_with_missing_name_does_not_break_resolution(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _KeyErrorDist:
            @property
            def name(self) -> str:
                raise KeyError("Name")

            @property
            def version(self) -> str:
                raise KeyError("Version")

        class _MissingVersionDist:
            name = "quicksand-alpine"

            @property
            def version(self) -> str:
                raise KeyError("Version")

        class _MissingMetadataDist:
            @property
            def name(self) -> str:
                raise FileNotFoundError("METADATA")

        broken_eps = [
            SimpleNamespace(
                name="other-none",
                dist=SimpleNamespace(name=None, version="1.0.0"),
                load=lambda: None,
            ),
            SimpleNamespace(
                name="other-keyerror",
                dist=_KeyErrorDist(),
                load=lambda: None,
            ),
            SimpleNamespace(
                name="other-missing-metadata",
                dist=_MissingMetadataDist(),
                load=lambda: None,
            ),
            SimpleNamespace(
                name="alpine-missing-ver",
                dist=_MissingVersionDist(),
                load=lambda: None,
            ),
        ]
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver.entry_points",
            lambda group="": broken_eps if group == "quicksand.images" else [],
        )
        assert ImageResolver._resolve_package_by_name("quicksand-ubuntu") is None
        assert (
            ImageResolver._resolve_installed_pypi_package("quicksand-alpine", version="1.0.0")
            is None
        )

    def test_installed_pypi_load_file_not_found_propagates(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _broken_load() -> None:
            raise FileNotFoundError("broken entry point import")

        ep = SimpleNamespace(
            name="alpine",
            dist=SimpleNamespace(name="quicksand-alpine", version="0.11.1"),
            load=_broken_load,
        )
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver.entry_points",
            lambda group="": [ep] if group == "quicksand.images" else [],
        )
        with pytest.raises(FileNotFoundError, match="broken entry point import"):
            ImageResolver._resolve_installed_pypi_package("quicksand-alpine")

    def test_inline_custom_index_pulls_only_configured_index_and_isolates_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from quicksand_core._types import SandboxConfig, SaveManifest
        from quicksand_core.host.arch import _detect_architecture

        arch = _detect_architecture().image_arch
        plat = "macosx_11_0_arm64" if arch == "arm64" else "manylinux_2_17_x86_64"
        corp_disk = _make_standalone_qcow2() + b"\xaa" * 64
        corp_whl, corp_sha = _make_image_wheel(
            tmp_path / f"quicksand_alpine-0.11.1-py3-none-{plat}.whl",
            arch=arch,
            qcow2_bytes=corp_disk,
        )
        pypi_disk = _make_standalone_qcow2() + b"\xbb" * 64
        pypi_whl, pypi_sha = _make_image_wheel(
            tmp_path / f"pypi_quicksand_alpine-0.11.1-py3-none-{plat}.whl",
            arch=arch,
            qcow2_bytes=pypi_disk,
        )

        requested_urls: list[str] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            requested_urls.append(url)
            if url == "https://corp.example.com/simple/quicksand-alpine/":
                html = (
                    f'<a href="https://corp.example.com/files/'
                    f'quicksand_alpine-0.11.1-py3-none-{plat}.whl#sha256={corp_sha}">w</a>'
                )
                return httpx.Response(200, text=html)
            if url.startswith("https://corp.example.com/files/"):
                return httpx.Response(200, content=corp_whl.read_bytes())
            if url == "https://pypi.org/simple/quicksand-alpine/":
                html = (
                    f'<a href="https://files.pythonhosted.org/'
                    f'quicksand_alpine-0.11.1-py3-none-{plat}.whl#sha256={pypi_sha}">w</a>'
                )
                return httpx.Response(200, text=html)
            if url.startswith("https://files.pythonhosted.org/"):
                return httpx.Response(200, content=pypi_whl.read_bytes())
            return httpx.Response(404)

        cache_root = tmp_path / "pypi-cache"
        client = httpx.Client(transport=httpx.MockTransport(_handler))

        corp_dir = pull_pypi_image(
            "pypi://corp.example.com/simple/quicksand-alpine==0.11.1",
            arch=arch,
            cache_root=cache_root,
            http_client=client,
        )
        # Never leaked package name to public PyPI.
        assert all("pypi.org" not in u for u in requested_urls)
        assert "_indexes" in corp_dir.parts

        # Pulling the same package+version from default PyPI does not collide.
        pypi_dir = pull_pypi_image(
            "pypi://quicksand-alpine==0.11.1",
            arch=arch,
            cache_root=cache_root,
            http_client=client,
        )
        assert corp_dir != pypi_dir
        assert (corp_dir / FilePatterns.LOCAL_IMAGE_QCOW2).read_bytes() == corp_disk
        assert (pypi_dir / FilePatterns.LOCAL_IMAGE_QCOW2).read_bytes() == pypi_disk

        # ImageResolver skips locally installed venv package when inline index is given,
        # preserves full canonical ref + package source, and restores saves offline.
        fake_ep = SimpleNamespace(
            name="alpine",
            dist=SimpleNamespace(name="quicksand-alpine", version="0.11.1"),
            load=lambda: (_ for _ in ()).throw(
                AssertionError("inline custom index must not load installed venv package")
            ),
        )
        kernel = tmp_path / "quicksand.kernel"
        kernel.write_bytes(b"kernel")
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver.entry_points",
            lambda group="": [fake_ep] if group == "quicksand.images" else [],
        )
        monkeypatch.setattr("quicksand_core.qemu.pypi.default_pypi_cache_dir", lambda: cache_root)
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver._quicksand_kernel_artifacts",
            lambda manifest, a: (kernel, None),
        )
        monkeypatch.setattr(
            "quicksand_core.qemu.pypi.pull_pypi_image",
            lambda ref, **kw: corp_dir,
        )

        resolved = ImageResolver().resolve("pypi://corp.example.com/simple/quicksand-alpine")
        assert resolved.name == "pypi://corp.example.com/simple/quicksand-alpine==0.11.1"
        assert resolved.source == "package"
        assert resolved.local_dir is None
        assert resolved.chain == [corp_dir / FilePatterns.LOCAL_IMAGE_QCOW2]

        save_dir = tmp_path / "corp-save"
        overlays = save_dir / "overlays"
        overlays.mkdir(parents=True)
        overlay = overlays / "001.qcow2"
        overlay.write_bytes(_make_standalone_qcow2())
        save_manifest = SaveManifest(
            version=7,
            config=SandboxConfig(image=resolved.name, memory="512M", cpus=2),
            arch=arch,
            base_sha256="sha256:" + hashlib.sha256(corp_disk).hexdigest(),
            base_source="package",
        )
        (save_dir / "manifest.json").write_text(save_manifest.model_dump_json(), encoding="utf-8")

        restored = ImageResolver().resolve_save(str(save_dir))
        assert restored.is_save is True
        assert restored.name == "pypi://corp.example.com/simple/quicksand-alpine==0.11.1"
        assert restored.chain == [corp_dir / FilePatterns.LOCAL_IMAGE_QCOW2, overlay]

    def test_malformed_cache_json_does_not_mask_transport_error(self, tmp_path: Path) -> None:
        from quicksand_core.qemu.pypi import _is_cached_pypi_dir_ready

        cache_root = tmp_path / "cache"
        pkg_dir = cache_root / "quicksand-alpine"
        pkg_dir.mkdir(parents=True)

        bad_version_dir = pkg_dir / "0.11.1" / "arm64"
        bad_version_dir.mkdir(parents=True)
        (bad_version_dir / ".complete").write_text("", encoding="utf-8")
        (bad_version_dir / "image.qcow2").write_bytes(b"q")

        # Non-object, schema-incomplete, wrong-version, and missing-kernel manifests
        # must all be rejected.
        for bad_manifest in (
            "[]",
            json.dumps({"arch": "arm64"}),
            json.dumps(
                {
                    "version": 2,
                    "name": "quicksand-alpine",
                    "source": "pypi://quicksand-alpine",
                    "arch": "arm64",
                    "kernel": "quicksand-kernel",
                }
            ),
            json.dumps(
                {
                    "version": 1,
                    "name": "quicksand-alpine",
                    "source": "pypi://quicksand-alpine",
                    "arch": "arm64",
                }
            ),
        ):
            (bad_version_dir / "manifest.json").write_text(bad_manifest, encoding="utf-8")
            assert _is_cached_pypi_dir_ready(bad_version_dir, expected_arch="arm64") is False

        def _offline(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("offline")

        # Both a non-dict latest pointer and a pointer to an incomplete cached dir
        # must propagate the transport error instead of returning a broken cache dir.
        for pointer_payload in ("null", '{"version": "0.11.1"}'):
            (pkg_dir / "latest-arm64.json").write_text(pointer_payload, encoding="utf-8")
            client = httpx.Client(transport=httpx.MockTransport(_offline), follow_redirects=False)
            try:
                with pytest.raises(RuntimeError, match="pull=never"):
                    pull_pypi_image(
                        "pypi://quicksand-alpine",
                        arch="arm64",
                        cache_root=cache_root,
                        policy=PullPolicy.Never,
                        http_client=client,
                    )
                with pytest.raises(RuntimeError, match="Failed to query package index"):
                    pull_pypi_image(
                        "pypi://quicksand-alpine",
                        arch="arm64",
                        cache_root=cache_root,
                        index_urls=["https://pypi.example/simple/"],
                        http_client=client,
                    )
            finally:
                client.close()

    def test_pep440_epoch_version_pinned_and_unpinned(self, tmp_path: Path) -> None:
        ref = parse_pypi_ref("pypi://quicksand-alpine==1!1.0")
        assert ref.version == "1!1.0"

        old_wheel, old_sha = _make_image_wheel(
            tmp_path / "quicksand_alpine-2.0.0-py3-none-linux_aarch64.whl",
            pkg_dir="quicksand_alpine",
            arch="arm64",
        )
        epoch_wheel, epoch_sha = _make_image_wheel(
            tmp_path / "quicksand_alpine-1!1.0-py3-none-linux_aarch64.whl",
            pkg_dir="quicksand_alpine",
            arch="arm64",
        )
        old_bytes = old_wheel.read_bytes()
        epoch_bytes = epoch_wheel.read_bytes()

        def _handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("/simple/quicksand-alpine/"):
                return httpx.Response(
                    200,
                    text=(
                        f'<a href="{old_wheel.name}#sha256={old_sha}">old</a>'
                        f'<a href="{epoch_wheel.name}#sha256={epoch_sha}">epoch</a>'
                    ),
                )
            if url.endswith(epoch_wheel.name):
                return httpx.Response(200, content=epoch_bytes)
            if url.endswith(old_wheel.name):
                return httpx.Response(200, content=old_bytes)
            return httpx.Response(404)

        client = httpx.Client(transport=httpx.MockTransport(_handler), follow_redirects=False)
        try:
            out = pull_pypi_image(
                "pypi://quicksand-alpine",
                arch="arm64",
                cache_root=tmp_path / "cache",
                index_urls=["https://pypi.example/simple/"],
                http_client=client,
            )
            assert out.parent.name == "1!1.0"
        finally:
            client.close()

    def test_wheel_manifest_arch_mismatch_rejected(self, tmp_path: Path) -> None:
        from quicksand_core.qemu.pypi import _extract_wheel_image

        qcow2 = _make_standalone_qcow2()
        wheel = tmp_path / "quicksand_alpine-0.11.1-py3-none-linux_aarch64.whl"
        with zipfile.ZipFile(wheel, "w") as zf:
            zf.writestr("quicksand_alpine/images/arm64/image.qcow2", qcow2)
            zf.writestr(
                "quicksand_alpine/images/arm64/manifest.json",
                json.dumps(
                    {
                        "arch": "amd64",
                        "image_sha256": hashlib.sha256(qcow2).hexdigest(),
                    }
                ),
            )

        out = tmp_path / "out"
        out.mkdir()
        with pytest.raises(RuntimeError, match="Architecture mismatch"):
            _extract_wheel_image(
                wheel,
                out,
                parsed=parse_pypi_ref("pypi://quicksand-alpine==0.11.1"),
                resolved_version="0.11.1",
                target_arch="arm64",
            )

    def test_cross_origin_index_redirect_does_not_leak_auth_on_wheel_download(
        self, tmp_path: Path
    ) -> None:
        wheel_path, wheel_sha = _make_image_wheel(
            tmp_path / "quicksand_alpine-0.11.1-py3-none-linux_aarch64.whl",
            pkg_dir="quicksand_alpine",
            arch="arm64",
        )
        wheel_bytes = wheel_path.read_bytes()
        seen_auth: list[tuple[str, str | None]] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            seen_auth.append((str(request.url), request.headers.get("authorization")))
            if str(request.url) == "https://private.example/simple/quicksand-alpine/":
                return httpx.Response(
                    302,
                    headers={"Location": "https://cdn.other/simple/quicksand-alpine/"},
                )
            if str(request.url) == "https://cdn.other/simple/quicksand-alpine/":
                return httpx.Response(
                    200,
                    text=(
                        f'<a href="quicksand_alpine-0.11.1-py3-none-linux_aarch64.whl'
                        f'#sha256={wheel_sha}">wheel</a>'
                    ),
                )
            if (
                str(request.url) == "https://cdn.other/simple/quicksand-alpine/"
                "quicksand_alpine-0.11.1-py3-none-linux_aarch64.whl"
            ):
                return httpx.Response(200, content=wheel_bytes)
            return httpx.Response(404)

        client = httpx.Client(
            transport=httpx.MockTransport(_handler),
            auth=("alice", "secret"),
            follow_redirects=False,
        )
        try:
            cached = pull_pypi_image(
                "pypi://quicksand-alpine",
                arch="arm64",
                cache_root=tmp_path / "cache",
                index_urls=["https://private.example/simple/"],
                http_client=client,
            )
            assert (cached / FilePatterns.LOCAL_IMAGE_QCOW2).is_file()
        finally:
            client.close()

        assert seen_auth[0][0] == "https://private.example/simple/quicksand-alpine/"
        assert seen_auth[0][1] is not None
        for url, auth_header in seen_auth[1:]:
            assert url.startswith("https://cdn.other/")
            assert auth_header is None

    def test_partial_index_outage_falls_back_to_cache_or_raises_transport_error(
        self, tmp_path: Path
    ) -> None:
        stub_path, stub_sha = _make_image_wheel(
            tmp_path / "quicksand_agent-0.6.0-py3-none-any.whl",
            pkg_dir="quicksand_agent",
            arch="arm64",
            include_image=False,
        )
        stub_bytes = stub_path.read_bytes()

        def _handler(request: httpx.Request) -> httpx.Response:
            if str(request.url) == "https://pypi.example/simple/quicksand-agent/":
                return httpx.Response(
                    200,
                    text=(
                        f'<a href="https://pypi.example/files/'
                        f'quicksand_agent-0.6.0-py3-none-any.whl#sha256={stub_sha}">stub</a>'
                    ),
                )
            if (
                str(request.url)
                == "https://pypi.example/files/quicksand_agent-0.6.0-py3-none-any.whl"
            ):
                return httpx.Response(200, content=stub_bytes)
            raise httpx.ConnectError("quicksand index unreachable")

        client = httpx.Client(transport=httpx.MockTransport(_handler), follow_redirects=False)
        try:
            with pytest.raises(RuntimeError, match="Failed to query package index"):
                pull_pypi_image(
                    "pypi://quicksand-agent",
                    arch="arm64",
                    cache_root=tmp_path / "empty-cache",
                    index_urls=["https://pypi.example/simple/", "https://releases.example/simple/"],
                    http_client=client,
                )
        finally:
            client.close()

    def test_bare_names_never_hijack_via_entry_points(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from quicksand_core.qemu.image_resolver import ResolvedImage

        disk = tmp_path / "installed.qcow2"
        disk.write_bytes(_make_standalone_qcow2())
        kernel = tmp_path / "quicksand.kernel"
        kernel.write_bytes(b"kernel")

        fake_ep = SimpleNamespace(
            name="custom-ep",
            dist=SimpleNamespace(name="quicksand-python", version="1.0.0"),
            load=lambda: SimpleNamespace(
                resolve=lambda arch=None: ResolvedImage(
                    name="custom-ep", chain=[disk], kernel=kernel, source="package"
                )
            ),
        )
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver.entry_points",
            lambda group="": [fake_ep] if group == "quicksand.images" else [],
        )
        pulled: list[str] = []
        monkeypatch.setattr(
            "quicksand_core.qemu.oci.pull_oci_image",
            lambda ref, **kw: (pulled.append(ref), (_ for _ in ()).throw(RuntimeError("oci")))[1],
        )

        # Bare names never resolve installed packages; valid OCI refs go straight to OCI.
        for bad in ("python", "quicksand-python", "PYTHON", ".python", "-python", "_python"):
            with pytest.raises(RuntimeError):
                ImageResolver().resolve(bad)
        assert "python" in pulled
        assert "quicksand-python" in pulled

        # Explicit pypi:// resolves the installed distribution offline.
        assert ImageResolver().resolve("pypi://quicksand-python").chain == [disk]

    def test_installed_pypi_propagates_runtime_error_without_pulling(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _raise_missing_kernel(arch=None):
            raise RuntimeError("quicksand-kernel is not installed")

        fake_ep = SimpleNamespace(
            name="alpine",
            dist=SimpleNamespace(name="quicksand-alpine", version="0.11.1"),
            load=lambda: SimpleNamespace(resolve=_raise_missing_kernel),
        )
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver.entry_points",
            lambda group="": [fake_ep] if group == "quicksand.images" else [],
        )
        monkeypatch.setattr(
            "quicksand_core.qemu.pypi.pull_pypi_image",
            lambda *args, **kwargs: (_ for _ in ()).throw(
                AssertionError("must not fall back to PyPI on RuntimeError")
            ),
        )

        with pytest.raises(RuntimeError, match="quicksand-kernel is not installed"):
            ImageResolver().resolve("pypi://quicksand-alpine")

    def test_inline_index_and_explicit_index_urls_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="inline custom index"):
            pull_pypi_image(
                "pypi://corp.example.com/simple/quicksand-alpine==0.11.1",
                arch="arm64",
                cache_root=tmp_path / "cache",
                index_urls=["https://other.example.com/simple/"],
            )

    def test_corrupt_wheel_raises_runtime_error(self, tmp_path: Path) -> None:
        bad_bytes = b"not a valid zip file"
        bad_sha = hashlib.sha256(bad_bytes).hexdigest()

        def _handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url == "https://corp.example.com/simple/quicksand-alpine/":
                return httpx.Response(
                    200,
                    text=(
                        f'<a href="https://corp.example.com/files/'
                        f'quicksand_alpine-0.11.1-py3-none-any.whl#sha256={bad_sha}">w</a>'
                    ),
                )
            return httpx.Response(200, content=bad_bytes)

        client = httpx.Client(transport=httpx.MockTransport(_handler))
        try:
            with pytest.raises(RuntimeError, match="Corrupt wheel archive"):
                pull_pypi_image(
                    "pypi://corp.example.com/simple/quicksand-alpine==0.11.1",
                    arch="arm64",
                    cache_root=tmp_path / "cache",
                    http_client=client,
                )
        finally:
            client.close()

        # Also catch BadZipFile raised while reading a member with a corrupt CRC.
        crc_whl = tmp_path / "bad_crc.whl"
        qcow2 = _make_standalone_qcow2()
        manifest_bytes = json.dumps(
            {"arch": "arm64", "image_sha256": hashlib.sha256(qcow2).hexdigest()}
        ).encode("utf-8")
        with zipfile.ZipFile(crc_whl, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("quicksand_alpine/images/arm64/image.qcow2", qcow2)
            zf.writestr("quicksand_alpine/images/arm64/manifest.json", manifest_bytes)
        raw = bytearray(crc_whl.read_bytes())
        idx = raw.find(b'"arm64"')
        assert idx != -1
        raw[idx + 2] ^= 0xFF
        crc_whl.write_bytes(bytes(raw))
        out = tmp_path / "crc-out"
        out.mkdir()
        from quicksand_core.qemu.pypi import _extract_wheel_image

        with pytest.raises(RuntimeError, match="Corrupt wheel archive"):
            _extract_wheel_image(
                crc_whl,
                out,
                parsed=parse_pypi_ref("pypi://quicksand-alpine==0.11.1"),
                resolved_version="0.11.1",
                target_arch="arm64",
            )

    def test_legacy_named_save_restores_from_pypi_cache_by_digest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from quicksand_core._types import SandboxConfig, SaveManifest
        from quicksand_core.host.arch import _detect_architecture

        arch = _detect_architecture().image_arch
        plat = "macosx_11_0_arm64" if arch == "arm64" else "manylinux_2_17_x86_64"
        legacy_disk = _make_standalone_qcow2() + b"\xcc" * 64
        whl, sha = _make_image_wheel(
            tmp_path / f"quicksand_ubuntu_desktop-0.10.0-py3-none-{plat}.whl",
            pkg_dir="quicksand_ubuntu_desktop",
            arch=arch,
            qcow2_bytes=legacy_disk,
        )

        def _handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url == "https://pypi.org/simple/quicksand-ubuntu-desktop/":
                return httpx.Response(
                    200,
                    text=(
                        f'<a href="https://files.pythonhosted.org/'
                        f'quicksand_ubuntu_desktop-0.10.0-py3-none-{plat}.whl#sha256={sha}">w</a>'
                    ),
                )
            if url.startswith("https://files.pythonhosted.org/"):
                return httpx.Response(200, content=whl.read_bytes())
            return httpx.Response(404)

        cache_root = tmp_path / "pypi-cache"
        client = httpx.Client(transport=httpx.MockTransport(_handler))
        try:
            cached_dir = pull_pypi_image(
                "pypi://quicksand-ubuntu-desktop==0.10.0",
                arch=arch,
                cache_root=cache_root,
                http_client=client,
            )
        finally:
            client.close()

        kernel = tmp_path / "quicksand.kernel"
        kernel.write_bytes(b"kernel")
        monkeypatch.setattr("quicksand_core.qemu.image_resolver.entry_points", lambda group="": [])
        monkeypatch.setattr("quicksand_core.qemu.pypi.default_pypi_cache_dir", lambda: cache_root)
        monkeypatch.setattr(
            "quicksand_core.qemu.image_resolver._quicksand_kernel_artifacts",
            lambda manifest, a: (kernel, None),
        )

        save_dir = tmp_path / "legacy-save"
        overlays = save_dir / "overlays"
        overlays.mkdir(parents=True)
        overlay = overlays / "001.qcow2"
        overlay.write_bytes(_make_standalone_qcow2())
        save_manifest = SaveManifest(
            version=7,
            config=SandboxConfig(image="ubuntu-desktop", memory="512M", cpus=2),
            arch=arch,
            base_sha256="sha256:" + hashlib.sha256(legacy_disk).hexdigest(),
            base_source="package",
        )
        (save_dir / "manifest.json").write_text(save_manifest.model_dump_json(), encoding="utf-8")

        restored = ImageResolver().resolve_save(str(save_dir))
        assert restored.is_save is True
        assert restored.source == "package"
        assert restored.name == "ubuntu-desktop"
        assert restored.chain == [cached_dir / FilePatterns.LOCAL_IMAGE_QCOW2, overlay]

        # Even if an installed provider raises a validation or import error, a
        # digest-matching cached wheel must still recover the legacy save.
        for broken_ep in (
            SimpleNamespace(
                name="ubuntu-desktop",
                dist=SimpleNamespace(name="quicksand-ubuntu-desktop", version="0.11.0"),
                load=lambda: SimpleNamespace(
                    resolve=lambda arch=None: (_ for _ in ()).throw(
                        RuntimeError("corrupt installed wheel")
                    )
                ),
            ),
            SimpleNamespace(
                name="ubuntu-desktop",
                dist=SimpleNamespace(name="quicksand-ubuntu-desktop", version="0.11.0"),
                load=lambda: (_ for _ in ()).throw(ImportError("broken provider module")),
            ),
        ):
            monkeypatch.setattr(
                "quicksand_core.qemu.image_resolver.entry_points",
                lambda group="", _ep=broken_ep: [_ep] if group == "quicksand.images" else [],
            )
            restored_over_broken = ImageResolver().resolve_save(str(save_dir))
            assert restored_over_broken.chain == [
                cached_dir / FilePatterns.LOCAL_IMAGE_QCOW2,
                overlay,
            ]

        # A mismatched digest must still be rejected.
        bad_manifest = SaveManifest(
            version=7,
            config=SandboxConfig(image="ubuntu-desktop", memory="512M", cpus=2),
            arch=arch,
            base_sha256="sha256:" + "0" * 64,
            base_source="package",
        )
        (save_dir / "manifest.json").write_text(bad_manifest.model_dump_json(), encoding="utf-8")
        with pytest.raises(RuntimeError, match="does not match the base disk"):
            ImageResolver().resolve_save(str(save_dir))

    def test_pull_pypi_aborts_stalled_http_read_on_cancel(self, tmp_path: Path) -> None:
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
            with pytest.raises(PullCancelledError):
                pull_pypi_image(
                    "pypi://quicksand-alpine",
                    arch="arm64",
                    cache_root=tmp_path / "cache",
                    index_urls=[f"http://127.0.0.1:{port}/simple/"],
                    cancel_event=cancel,
                )
            assert time.monotonic() - t0 < 3.0
        finally:
            release.set()
            server.close()
            t.join(timeout=2.0)
            canceller.join(timeout=2.0)

    def test_pull_pypi_post_send_cancel_closes_streaming_response(self) -> None:
        import threading

        from quicksand_core.qemu.oci import PullCancelledError
        from quicksand_core.qemu.pypi import _send_following_redirects

        cancel = threading.Event()
        closed_responses: list[bool] = []

        class _TrackingStream(httpx.SyncByteStream):
            def __iter__(self):
                yield b"wheel"

            def close(self) -> None:
                closed_responses.append(True)

        client = httpx.Client(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(200, stream=_TrackingStream(), request=req)
            ),
            event_hooks={"response": [lambda _resp: cancel.set()]},
        )
        try:
            with pytest.raises(PullCancelledError):
                _send_following_redirects(
                    client,
                    "https://pypi.example/files/pkg.whl",
                    stream=True,
                    cancel_event=cancel,
                )
            assert closed_responses == [True]
        finally:
            client.close()
