"""Unit tests for single-file portable Quicksand images (.qsi)."""

from __future__ import annotations

import json
import stat
import struct
import zipfile
from pathlib import Path

import pytest
from quicksand_core._types import (
    FilePatterns,
    ImageConfig,
    LocalImageManifest,
    SandboxConfig,
    SaveManifest,
)
from quicksand_core.host.arch import _detect_architecture
from quicksand_core.qemu import qsi
from quicksand_core.qemu.image_resolver import (
    LOCAL_IMAGE_VERSION,
    QUICKSAND_KERNEL,
    SAVE_VERSION,
    ImageResolver,
    _sha256_disk,
)
from quicksand_core.qemu.qsi import inspect_qsi, is_qsi_path, pack_qsi, unpack_qsi

HOST_ARCH = _detect_architecture().image_arch


def _make_qcow2_bytes(
    *, backing_offset: int = 0, backing_size: int = 0, incompat: int = 0
) -> bytes:
    """Build a minimal valid qcow2 v3 header for unit tests."""
    hdr = bytearray(128)
    hdr[0:4] = b"QFI\xfb"
    struct.pack_into(">I", hdr, 4, 3)
    struct.pack_into(">Q", hdr, 8, backing_offset)
    struct.pack_into(">I", hdr, 16, backing_size)
    struct.pack_into(">Q", hdr, 72, incompat)
    return bytes(hdr)


def _write_local_image(
    root: Path,
    name: str,
    *,
    pristine: bool = False,
    qcow2_bytes: bytes | None = None,
) -> Path:
    img_dir = root / name
    img_dir.mkdir(parents=True, exist_ok=True)
    (img_dir / FilePatterns.LOCAL_IMAGE_QCOW2).write_bytes(
        qcow2_bytes if qcow2_bytes is not None else _make_qcow2_bytes()
    )
    if not pristine:
        (img_dir / "image.kernel").write_bytes(b"KERNEL")
        (img_dir / "image.initrd").write_bytes(b"INITRD")
    manifest = LocalImageManifest(
        version=LOCAL_IMAGE_VERSION,
        name=name,
        source="alpine:3.23",
        arch=HOST_ARCH,
        kernel=QUICKSAND_KERNEL if pristine else None,
        config=ImageConfig(workdir="/app") if pristine else None,
    )
    (img_dir / FilePatterns.MANIFEST).write_text(json.dumps(manifest.model_dump()))
    return img_dir


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    ws = tmp_path / "ws"
    home.mkdir()
    ws.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.chdir(ws)
    return home, ws


class TestPackInspectUnpack:
    def test_pack_inspect_and_unpack_provisioned_roundtrip(self, tmp_path):
        img_dir = _write_local_image(tmp_path / "src", "myapp", pristine=False)
        out = tmp_path / "myapp.qsi"

        result = pack_qsi(img_dir, out)
        assert result == out
        assert out.is_file()
        assert is_qsi_path(out)

        # Stored uncompressed (ZIP_STORED) and containing expected members
        with zipfile.ZipFile(out, "r") as zf:
            names = [i.filename for i in zf.infolist()]
            assert names == ["manifest.json", "image.qcow2", "image.kernel", "image.initrd"]
            assert all(i.compress_type == zipfile.ZIP_STORED for i in zf.infolist())

        manifest = inspect_qsi(out)
        assert manifest.name == "myapp"
        assert manifest.source == "alpine:3.23"

        cache_root = tmp_path / "cache"
        unpacked = unpack_qsi(out, cache_root=cache_root)
        assert unpacked.parent == cache_root
        assert (unpacked / "manifest.json").is_file()
        assert (unpacked / "image.qcow2").read_bytes() == _make_qcow2_bytes()
        assert (unpacked / "image.kernel").read_bytes() == b"KERNEL"
        assert (unpacked / "image.initrd").read_bytes() == b"INITRD"

        # Second unpack hits cache without re-extracting
        marker = unpacked / ".complete"
        mtime_before = marker.stat().st_mtime_ns
        unpacked_again = unpack_qsi(out, cache_root=cache_root)
        assert unpacked_again == unpacked
        assert marker.stat().st_mtime_ns == mtime_before

    def test_pack_and_unpack_pristine_image_without_kernel_or_initrd(self, tmp_path):
        img_dir = _write_local_image(tmp_path / "src", "pristine-app", pristine=True)
        out = tmp_path / "pristine-app.qsi"

        pack_qsi(img_dir, out)
        with zipfile.ZipFile(out, "r") as zf:
            assert [i.filename for i in zf.infolist()] == ["manifest.json", "image.qcow2"]

        manifest = inspect_qsi(out)
        assert manifest.kernel == QUICKSAND_KERNEL
        assert manifest.config is not None
        assert manifest.config.workdir == "/app"

        unpacked = unpack_qsi(out, cache_root=tmp_path / "cache")
        assert not (unpacked / "image.kernel").exists()
        assert (unpacked / "image.qcow2").is_file()

    def test_pack_refuses_overwrite_without_flag_and_replaces_with_flag(self, tmp_path):
        img_dir = _write_local_image(tmp_path / "src", "app")
        out = tmp_path / "app.qsi"
        pack_qsi(img_dir, out)

        with pytest.raises(FileExistsError):
            pack_qsi(img_dir, out, overwrite=False)

        pack_qsi(img_dir, out, overwrite=True)
        assert out.is_file()

    def test_unpack_replaces_stale_incomplete_cache_dir(self, tmp_path):
        img_dir = _write_local_image(tmp_path / "src", "app")
        out = tmp_path / "app.qsi"
        pack_qsi(img_dir, out)

        cache_root = tmp_path / "cache"
        digest = qsi._sha256_file(out)
        stale_dir = cache_root / digest
        stale_dir.mkdir(parents=True)
        (stale_dir / "partial.tmp").write_bytes(b"incomplete")

        unpacked = unpack_qsi(out, cache_root=cache_root)
        assert unpacked == stale_dir
        assert (unpacked / ".complete").is_file()
        assert not (unpacked / "partial.tmp").exists()


class TestQsiSecurityValidation:
    def _write_raw_zip(self, path: Path, entries: list[tuple[str, bytes, int]]) -> None:
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as zf:
            for name, data, mode in entries:
                zi = zipfile.ZipInfo(name)
                zi.external_attr = mode << 16
                zf.writestr(zi, data)

    def test_rejects_path_traversal_and_unexpected_members(self, tmp_path):
        manifest_bytes = (
            LocalImageManifest(
                version=LOCAL_IMAGE_VERSION, name="x", source="alpine", arch=HOST_ARCH
            )
            .model_dump_json()
            .encode()
        )
        bad_qsi = tmp_path / "evil.qsi"
        self._write_raw_zip(
            bad_qsi,
            [
                ("manifest.json", manifest_bytes, stat.S_IFREG | 0o644),
                ("image.qcow2", _make_qcow2_bytes(), stat.S_IFREG | 0o644),
                ("../pwned.txt", b"nope", stat.S_IFREG | 0o644),
            ],
        )
        with pytest.raises(ValueError, match="Invalid member"):
            inspect_qsi(bad_qsi)
        with pytest.raises(ValueError, match="Invalid member"):
            unpack_qsi(bad_qsi, cache_root=tmp_path / "cache")

    def test_rejects_duplicate_and_symlink_members(self, tmp_path):
        manifest_bytes = (
            LocalImageManifest(
                version=LOCAL_IMAGE_VERSION, name="x", source="alpine", arch=HOST_ARCH
            )
            .model_dump_json()
            .encode()
        )

        dup_qsi = tmp_path / "dup.qsi"
        self._write_raw_zip(
            dup_qsi,
            [
                ("manifest.json", manifest_bytes, stat.S_IFREG | 0o644),
                ("manifest.json", manifest_bytes, stat.S_IFREG | 0o644),
                ("image.qcow2", _make_qcow2_bytes(), stat.S_IFREG | 0o644),
            ],
        )
        with pytest.raises(ValueError, match="Duplicate member"):
            inspect_qsi(dup_qsi)

        sym_qsi = tmp_path / "sym.qsi"
        self._write_raw_zip(
            sym_qsi,
            [
                ("manifest.json", manifest_bytes, stat.S_IFREG | 0o644),
                ("image.qcow2", b"/etc/passwd", stat.S_IFLNK | 0o777),
            ],
        )
        with pytest.raises(ValueError, match="Non-regular file member"):
            unpack_qsi(sym_qsi, cache_root=tmp_path / "cache")

    def test_rejects_non_standalone_qcow2_on_pack_and_unpack(self, tmp_path):
        backing_qcow2 = _make_qcow2_bytes(backing_offset=104, backing_size=12)
        img_dir = _write_local_image(tmp_path / "src", "evil", qcow2_bytes=backing_qcow2)
        with pytest.raises(ValueError, match="must be standalone"):
            pack_qsi(img_dir, tmp_path / "evil.qsi")

        # Crafted archive containing external data_file qcow2
        manifest_bytes = (
            LocalImageManifest(
                version=LOCAL_IMAGE_VERSION, name="x", source="alpine", arch=HOST_ARCH
            )
            .model_dump_json()
            .encode()
        )
        crafted = tmp_path / "crafted.qsi"
        self._write_raw_zip(
            crafted,
            [
                ("manifest.json", manifest_bytes, stat.S_IFREG | 0o644),
                ("image.qcow2", _make_qcow2_bytes(incompat=1 << 2), stat.S_IFREG | 0o644),
            ],
        )
        with pytest.raises(ValueError, match="external qcow2 data_file"):
            unpack_qsi(crafted, cache_root=tmp_path / "cache")


class TestQsiImageResolverAndCli:
    def test_image_resolver_resolves_qsi_and_recovers_save_after_cache_clear(self, isolated_env):
        home, ws = isolated_env
        img_dir = _write_local_image(ws / "src", "portable", pristine=False)
        qsi_file = ws / "portable.qsi"
        pack_qsi(img_dir, qsi_file)

        resolved = ImageResolver().resolve(str(qsi_file))
        assert resolved.source == "local"
        assert resolved.local_dir == qsi_file.resolve()
        assert resolved.chain[0].is_relative_to(home / ".quicksand" / "cache" / "qsi")
        assert resolved.kernel is not None and resolved.kernel.is_file()

        # Simulate a save created from this .qsi image (matching save()'s real shape:
        # config.image is the manifest name, base_path points to the .qsi file)
        disk_digest = _sha256_disk(resolved.chain[0])
        save_dir = ws / ".quicksand" / "sandboxes" / "from-qsi"
        ov_dir = save_dir / FilePatterns.OVERLAYS_DIR
        ov_dir.mkdir(parents=True)
        (ov_dir / "0.qcow2").write_bytes(b"overlay-delta")
        (save_dir / FilePatterns.MANIFEST).write_text(
            SaveManifest(
                version=SAVE_VERSION,
                config=SandboxConfig(image="portable"),
                arch=HOST_ARCH,
                base_sha256=disk_digest,
                base_layer_sha256s=[disk_digest],
                base_source="local",
                base_path=str(resolved.local_dir),
            ).model_dump_json()
        )

        # Wipe the .qsi cache completely; save restore should re-unpack from portable.qsi
        import shutil

        shutil.rmtree(home / ".quicksand" / "cache" / "qsi")
        restored = ImageResolver().resolve("from-qsi")
        assert len(restored.chain) == 2
        assert restored.chain[0].is_file()
        assert restored.chain[1].name == "0.qcow2"

        # Moving the save and .qsi together to a new directory also restores via sibling fallback.
        moved_dir = ws / "shared-bundle"
        moved_dir.mkdir()
        moved_save = moved_dir / "moved-save"
        shutil.copytree(save_dir, moved_save)
        shutil.move(str(qsi_file), str(moved_dir / qsi_file.name))
        shutil.rmtree(home / ".quicksand" / "cache" / "qsi")
        restored_moved = ImageResolver().resolve(str(moved_save))
        assert len(restored_moved.chain) == 2
        assert restored_moved.chain[0].is_file()

    def test_missing_qsi_does_not_fall_through_to_named_store(self, isolated_env):
        del isolated_env
        with pytest.raises(RuntimeError, match="Image not found"):
            ImageResolver().resolve("missing.qsi")

    def test_rejects_compressed_qsi_member(self, tmp_path):
        bad = tmp_path / "bomb.qsi"
        manifest = LocalImageManifest(
            version=LOCAL_IMAGE_VERSION,
            name="bomb",
            source="docker:alpine",
            arch=HOST_ARCH,
        )
        with zipfile.ZipFile(bad, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", manifest.model_dump_json())
            zf.writestr("image.qcow2", b"\x00" * 65536)

        with pytest.raises(ValueError, match="ZIP_STORED"):
            inspect_qsi(bad)
        with pytest.raises(ValueError, match="ZIP_STORED"):
            unpack_qsi(bad, cache_root=tmp_path / "cache")

    def test_unpack_repairs_partially_deleted_cache_entry(self, tmp_path):
        img_dir = _write_local_image(tmp_path / "store", "repairable", pristine=False)
        qsi_file = pack_qsi(img_dir, tmp_path / "repairable.qsi")
        cache = tmp_path / "cache"
        first = unpack_qsi(qsi_file, cache_root=cache)
        # Simulate missing disk while .complete remains.
        (first / FilePatterns.LOCAL_IMAGE_QCOW2).unlink()
        repaired = unpack_qsi(qsi_file, cache_root=cache)
        assert repaired == first
        assert (repaired / FilePatterns.LOCAL_IMAGE_QCOW2).is_file()

    def test_export_image_path_does_not_fall_back_to_named_store(self, isolated_env, monkeypatch):
        import sys

        from quicksand.cli import main as cli_main

        _home, ws = isolated_env
        local_store = ws / ".quicksand" / FilePatterns.LOCAL_IMAGES_DIR
        _write_local_image(local_store, "release", pristine=False)

        out_qsi = ws / "out.qsi"
        monkeypatch.setattr(
            sys,
            "argv",
            ["quicksand", "dev", "export-image", "./release", "-o", str(out_qsi)],
        )
        assert cli_main() == 1
        assert not out_qsi.exists()

    def test_cli_export_image_and_build_image_to_qsi(self, isolated_env, monkeypatch):
        import sys

        from quicksand.cli import main as cli_main

        _home, ws = isolated_env
        local_store = ws / ".quicksand" / FilePatterns.LOCAL_IMAGES_DIR
        built_dir = _write_local_image(local_store, "demo-img", pristine=False)

        exported = ws / "demo-img.qsi"
        monkeypatch.setattr(
            sys, "argv", ["quicksand", "dev", "export-image", "demo-img", "-o", str(exported)]
        )
        rc = cli_main()
        assert rc == 0
        assert exported.is_file()
        assert inspect_qsi(exported).name == "demo-img"

        # Test build-image -o <file.qsi> without --name
        import quicksand_image_tools.from_docker as from_docker_mod

        def fake_build(source, name, *, workspace=None, **kwargs):
            assert workspace is not None
            return _write_local_image(
                workspace / ".quicksand" / FilePatterns.LOCAL_IMAGES_DIR,
                name,
                pristine=False,
            )

        monkeypatch.setattr(from_docker_mod, "build_image_from_docker", fake_build)
        out_qsi = ws / "direct.qsi"
        monkeypatch.setattr(
            sys, "argv", ["quicksand", "dev", "build-image", "alpine:3.23", "-o", str(out_qsi)]
        )
        rc2 = cli_main()
        assert rc2 == 0
        assert out_qsi.is_file()
        assert inspect_qsi(out_qsi).name == "direct"
        # Existing file refused without --force
        monkeypatch.setattr(
            sys, "argv", ["quicksand", "dev", "build-image", "alpine:3.23", "-o", str(out_qsi)]
        )
        rc3 = cli_main()
        assert rc3 == 1
        assert built_dir.is_dir()
