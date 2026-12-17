"""Unit tests for the local image store: resolver lookup and CLI helpers."""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Literal

import pytest
from quicksand import PullPolicy, Sandbox
from quicksand_core._types import FilePatterns, LocalImageManifest, SandboxConfig, SaveManifest
from quicksand_core.host.arch import _detect_architecture
from quicksand_core.qemu.image_resolver import (
    LOCAL_IMAGE_VERSION,
    SAVE_VERSION,
    ImageResolver,
    find_local_image_dir,
    is_local_image_dir,
    list_local_images,
    local_images_root,
)

HOST_ARCH = _detect_architecture().image_arch
OTHER_ARCH = "amd64" if HOST_ARCH == "arm64" else "arm64"


def _save_overlay_header(*, external_data_file: bool = False) -> bytes:
    header = bytearray(128)
    struct.pack_into(">4sIQI", header, 0, b"QFI\xfb", 3, 104, 12)
    header[104:116] = b"base-0.qcow2"
    if external_data_file:
        struct.pack_into(">Q", header, 72, 1 << 2)  # incompatible_features
    return bytes(header)


def _write_local_image(
    root: Path,
    name: str,
    *,
    arch: str | None = HOST_ARCH,
    digest: str = "sha256:abc",
    kernel: str | None = "quicksand-kernel",
    config=None,
) -> Path:
    image_dir = root / ".quicksand" / FilePatterns.LOCAL_IMAGES_DIR / name
    image_dir.mkdir(parents=True)
    (image_dir / FilePatterns.LOCAL_IMAGE_QCOW2).write_bytes(b"qcow2")
    manifest = LocalImageManifest(
        version=LOCAL_IMAGE_VERSION,
        name=name,
        source="python:3.12",
        arch=arch,
        digest=digest,
        kernel=kernel,
        config=config,
    )
    (image_dir / FilePatterns.MANIFEST).write_text(json.dumps(manifest.model_dump()))
    return image_dir


def _write_save(
    root: Path,
    name: str,
    *,
    parent: str,
    base_source: Literal["local", "package"] | None = "local",
    base_sha256: str | None = None,
    base_path: str | None = None,
) -> Path:
    from quicksand_core.qemu.image_resolver import _sha256_file

    save_dir = root / ".quicksand" / FilePatterns.SAVES_DIR / name
    overlays = save_dir / FilePatterns.OVERLAYS_DIR
    overlays.mkdir(parents=True)
    (overlays / "0.qcow2").write_bytes(_save_overlay_header())
    resolved_sha = base_sha256
    if resolved_sha is None and base_source == "local":
        candidate_base = (
            Path(base_path) / FilePatterns.LOCAL_IMAGE_QCOW2
            if base_path
            else (
                root
                / ".quicksand"
                / FilePatterns.LOCAL_IMAGES_DIR
                / parent
                / FilePatterns.LOCAL_IMAGE_QCOW2
            )
        )
        if candidate_base.is_file():
            resolved_sha = _sha256_file(candidate_base)
    manifest = SaveManifest(
        version=SAVE_VERSION,
        config=SandboxConfig(image=parent),
        arch=str(_detect_architecture()),
        base_source=base_source,
        base_sha256=resolved_sha,
        base_path=base_path,
    )
    (save_dir / FilePatterns.MANIFEST).write_text(manifest.model_dump_json())
    return save_dir


@pytest.fixture
def fake_kernel(tmp_path, monkeypatch):
    """Stub quicksand_kernel.get_kernel so local-image tests don't need kernel binaries."""
    import sys
    import types

    kdir = tmp_path / "kernel"
    kdir.mkdir()
    (kdir / "quicksand.kernel").write_bytes(b"k")
    (kdir / "quicksand.initrd").write_bytes(b"i")
    seen: dict[str, object] = {}

    def get_kernel(arch=None):
        seen["arch"] = arch
        return types.SimpleNamespace(
            kernel=kdir / "quicksand.kernel",
            initrd=kdir / "quicksand.initrd",
            version="6.18.55-0-virt",
            arch=arch,
        )

    monkeypatch.setitem(
        sys.modules, "quicksand_kernel", types.SimpleNamespace(get_kernel=get_kernel)
    )
    return kdir, seen


@pytest.fixture
def home(tmp_path, monkeypatch):
    """Isolated home directory (default QUICKSAND_HOME) for the test."""
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.delenv("QUICKSAND_HOME", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home_dir))
    return home_dir


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    """Isolated working directory for the test."""
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.chdir(ws)
    return ws


class TestStoreHelpers:
    def test_local_images_root_defaults_to_home(self, home):
        assert local_images_root() == (home / ".quicksand" / "images").resolve()

    def test_local_images_root_respects_quicksand_home(self, tmp_path, monkeypatch):
        custom_home = tmp_path / "custom-qs"
        monkeypatch.setenv("QUICKSAND_HOME", str(custom_home))
        assert local_images_root() == (custom_home / "images").resolve()

    def test_local_images_root_for_workspace(self, tmp_path):
        assert local_images_root(tmp_path) == tmp_path / ".quicksand" / "images"

    def test_is_local_image_dir_requires_manifest_and_qcow2(self, home):
        image_dir = _write_local_image(home, "py312")
        assert is_local_image_dir(image_dir)
        (image_dir / FilePatterns.LOCAL_IMAGE_QCOW2).unlink()
        assert not is_local_image_dir(image_dir)

    def test_find_ignores_cwd_and_reads_quicksand_home_only(self, home, workspace):
        global_dir = _write_local_image(home, "py312")
        _write_local_image(workspace, "py312")
        _write_local_image(workspace, "cwd-only")
        assert find_local_image_dir("py312") == global_dir.resolve()
        assert find_local_image_dir("cwd-only") is None
        assert find_local_image_dir("other") is None

    def test_list_local_images_skips_incomplete_dirs_and_ignores_cwd(self, home, workspace):
        _write_local_image(workspace, "cwd-ignored")
        _write_local_image(home, "b")
        incomplete = home / ".quicksand" / "images" / "broken"
        incomplete.mkdir()
        (incomplete / FilePatterns.MANIFEST).write_text("{}")
        names = [m.name for _, m in list_local_images()]
        assert names == ["b"]


class TestResolverLocalImages:
    def test_resolves_managed_build_by_name(self, home, workspace, fake_kernel):
        kdir, seen = fake_kernel
        image_dir = _write_local_image(home, "py312")
        resolved = ImageResolver().resolve("py312")
        assert resolved.name == "py312"
        assert resolved.chain == [(image_dir / "image.qcow2").resolve()]
        assert resolved.kernel == kdir / "quicksand.kernel"
        assert resolved.initrd == kdir / "quicksand.initrd"
        assert resolved.guest_arch is None
        assert resolved.is_save is False
        assert seen["arch"] == HOST_ARCH

    def test_resolves_by_explicit_path(self, home, workspace, fake_kernel):
        image_dir = _write_local_image(workspace, "tool")
        resolved = ImageResolver().resolve(str(image_dir), pull=PullPolicy.Always)
        assert resolved.chain == [image_dir / "image.qcow2"]

    def test_missing_quicksand_kernel_in_manifest_is_rejected(self, home, workspace):
        _write_local_image(home, "legacy", kernel=None)
        with pytest.raises(ValueError, match="quicksand-kernel"):
            ImageResolver().resolve("legacy")

    def test_cross_arch_image_sets_guest_arch(self, home, workspace, fake_kernel):
        _, seen = fake_kernel
        _write_local_image(home, "foreign", arch=OTHER_ARCH)
        resolved = ImageResolver().resolve("foreign")
        assert resolved.guest_arch == OTHER_ARCH
        assert seen["arch"] == OTHER_ARCH

    def test_requested_arch_mismatch_is_an_error(self, home, workspace, fake_kernel):
        _write_local_image(home, "py312", arch=HOST_ARCH)
        with pytest.raises(RuntimeError, match="--platform"):
            ImageResolver().resolve("py312", arch=OTHER_ARCH)

    def test_newer_manifest_version_is_rejected(self, home, workspace):
        image_dir = _write_local_image(home, "future")
        manifest = json.loads((image_dir / FilePatterns.MANIFEST).read_text())
        manifest["version"] = LOCAL_IMAGE_VERSION + 1
        (image_dir / FilePatterns.MANIFEST).write_text(json.dumps(manifest))
        with pytest.raises(ValueError, match="newer"):
            ImageResolver().resolve("future")

    def test_save_on_top_of_local_image_resolves_full_chain(self, home, workspace, fake_kernel):
        kdir, _ = fake_kernel
        image_dir = _write_local_image(home, "py312")
        save_dir = _write_save(home, "py312-numpy", parent="py312")
        resolved = ImageResolver().resolve_save("py312-numpy")
        assert resolved.name == "py312"
        assert resolved.is_save is True
        assert resolved.chain == [
            (image_dir / "image.qcow2").resolve(),
            (save_dir / FilePatterns.OVERLAYS_DIR / "0.qcow2").resolve(),
        ]
        assert resolved.kernel == kdir / "quicksand.kernel"

    def test_load_by_name_or_explicit_save_path(self, home, workspace, fake_kernel):
        image_dir = _write_local_image(home, "py312")
        save_dir = _write_save(home, "py312", parent="py312")
        for sb in (
            Sandbox.load("py312"),
            Sandbox.load(save_dir),
            Sandbox(image=str(save_dir), pull=PullPolicy.Always),
        ):
            sb._resolve_image()
            assert sb._image is not None
            assert sb._image.is_save
            assert sb._image.chain == [
                (image_dir / "image.qcow2").resolve(),
                (save_dir / FilePatterns.OVERLAYS_DIR / "0.qcow2").resolve(),
            ]
        assert not ImageResolver().resolve("py312").is_save

    def test_relative_path_and_explicit_workspace(self, home, workspace, fake_kernel):
        from quicksand_core.qemu.save import SaveWriter

        base = _write_local_image(home, "base")
        source = _write_save(workspace, "snap", parent="base", base_path=str(base))
        SaveWriter("./snap").write([source / "overlays" / "0.qcow2"], Sandbox.validate_save(source))
        with pytest.raises(FileNotFoundError, match="Save not found"):
            Sandbox.load("snap")._resolve_image()
        for sb, expected in (
            (Sandbox.load("snap", workspace=source.parent), source),
            (Sandbox.load(Path("snap")), workspace / "snap"),
            (Sandbox(image="./snap"), workspace / "snap"),
        ):
            sb._resolve_image()
            assert sb._image is not None and sb._image.is_save
            assert sb._image.chain[-1].resolve() == (expected / "overlays" / "0.qcow2").resolve()

    def test_save_parent_does_not_search_the_working_directory(self, home, workspace, fake_kernel):
        local = _write_local_image(workspace, "base")
        _write_save(home, "snap", parent="base", base_path=str(local.relative_to(workspace)))
        with pytest.raises(RuntimeError, match="Base image 'base' not found"):
            ImageResolver().resolve_save("snap")

    def test_local_save_missing_base_sha256_is_rejected(self, home, workspace, fake_kernel):
        _write_local_image(home, "py312")
        save_dir = home / ".quicksand" / FilePatterns.SAVES_DIR / "no-sha"
        overlays = save_dir / FilePatterns.OVERLAYS_DIR
        overlays.mkdir(parents=True)
        (overlays / "0.qcow2").write_bytes(_save_overlay_header())
        manifest = SaveManifest(
            version=SAVE_VERSION,
            config=SandboxConfig(image="py312"),
            arch=str(_detect_architecture()),
            base_source="local",
            base_sha256=None,
        )
        (save_dir / FilePatterns.MANIFEST).write_text(manifest.model_dump_json())

        with pytest.raises(RuntimeError, match="missing a base_sha256 digest"):
            ImageResolver().resolve_save("no-sha")

    def test_unknown_image_error_mentions_build_image(self, home, workspace, monkeypatch):
        from quicksand_core.qemu.oci import OciImageNotFoundError

        def _not_found(ref, **kwargs):
            raise OciImageNotFoundError(f"not found: {ref}")

        monkeypatch.setattr("quicksand_core.qemu.oci.pull_oci_image", _not_found)
        with pytest.raises(RuntimeError, match="quicksand dev build-image"):
            ImageResolver().resolve("does-not-exist")

    def test_explicit_filesystem_path_never_falls_back_to_oci(self, home, workspace, monkeypatch):
        def _boom(*args, **kwargs):
            raise AssertionError("pull_oci_image should not be called for filesystem paths")

        monkeypatch.setattr("quicksand_core.qemu.oci.pull_oci_image", _boom)
        for path_ref in ("./missing-save", "../missing-save", "/nonexistent/path", "~/missing"):
            with pytest.raises(RuntimeError, match="Local image directory not found"):
                ImageResolver().resolve(path_ref)

    def test_pull_policy_selects_managed_build_or_oci_but_never_saves_or_cwd(
        self, home, workspace, fake_kernel, monkeypatch
    ):
        local = _write_local_image(home, "alpine")
        _write_save(home, "alpine", parent="alpine")
        _write_local_image(workspace, "alpine")
        _write_save(home, "ubuntu", parent="alpine")
        _write_local_image(workspace, "ubuntu")
        _write_save(workspace, "ubuntu", parent="ubuntu").rename(workspace / "ubuntu")
        cwd_oci = workspace / "ghcr.io" / "org" / "app"
        cwd_oci.parent.mkdir(parents=True)
        _write_local_image(workspace, "app").rename(cwd_oci)

        oci_dir = _write_local_image(home, "oci-cached")
        calls: list[tuple[str, PullPolicy]] = []

        def _fake_pull(ref, *, policy, **kwargs):
            calls.append((ref, policy))
            return oci_dir

        monkeypatch.setattr("quicksand_core.qemu.oci.pull_oci_image", _fake_pull)

        for sb in (Sandbox(image="alpine"), Sandbox(image="alpine", pull=PullPolicy.Never)):
            sb._resolve_image()
            assert sb._image is not None and sb._image.chain == [local / "image.qcow2"]
        assert calls == []

        refresh = Sandbox(image="alpine", pull=PullPolicy.Always)
        refresh._resolve_image()
        assert refresh._image is not None and refresh._image.chain == [oci_dir / "image.qcow2"]
        for ref in ("ubuntu", "ghcr.io/org/app", "oci://alpine", "docker://alpine", "alpine:3.23"):
            assert ImageResolver().resolve(ref).chain == [oci_dir / "image.qcow2"]
        assert calls == [
            ("alpine", PullPolicy.Always),
            ("ubuntu", PullPolicy.Missing),
            ("ghcr.io/org/app", PullPolicy.Missing),
            ("oci://alpine", PullPolicy.Missing),
            ("docker://alpine", PullPolicy.Missing),
            ("alpine:3.23", PullPolicy.Missing),
        ]


class TestKernelProviderResolution:
    """Images require quicksand-kernel and verify save base digests."""

    def test_missing_kernel_package_is_actionable(self, home, workspace, monkeypatch):
        import sys

        monkeypatch.setitem(sys.modules, "quicksand_kernel", None)
        _write_local_image(home, "tiny")
        with pytest.raises(RuntimeError, match="pip install quicksand-kernel"):
            ImageResolver().resolve("tiny")

    def test_unknown_kernel_provider_is_rejected(self, home, workspace):
        _write_local_image(home, "odd", kernel="someone-elses-kernel")
        with pytest.raises(ValueError, match="quicksand-kernel"):
            ImageResolver().resolve("odd")

    def test_save_on_cross_arch_local_image_preserves_guest_arch(
        self, home, workspace, fake_kernel
    ):
        _write_local_image(home, "foreign", arch=OTHER_ARCH)
        _write_save(home, "foreign-save", parent="foreign")
        resolved = ImageResolver().resolve_save("foreign-save")
        assert resolved.guest_arch == OTHER_ARCH
        assert resolved.is_save is True

    def test_legacy_pre_digest_packaged_save_rejected_and_digest_save_accepted(
        self, home, workspace, monkeypatch
    ):
        from quicksand_core._types import ResolvedImage
        from quicksand_core.qemu.image_resolver import _sha256_file

        fake_disk = workspace / "ubuntu-24.04.qcow2"
        fake_disk.write_bytes(b"pristine")
        fake_kernel_file = workspace / "vmlinuz"
        fake_kernel_file.write_bytes(b"kernel")
        fake_parent = ResolvedImage(
            name="ubuntu",
            chain=[fake_disk],
            kernel=fake_kernel_file,
            initrd=None,
            source="package",
        )
        _write_save(
            home,
            "legacy-ubuntu-save",
            parent="ubuntu",
            base_source=None,
            base_sha256=None,
        )
        resolver = ImageResolver()
        monkeypatch.setattr(
            resolver, "_resolve_package_by_name", lambda name, arch=None: fake_parent
        )

        with pytest.raises(RuntimeError, match="missing a base_sha256 digest"):
            resolver.resolve_save("legacy-ubuntu-save")

        _write_save(
            home,
            "digest-ubuntu-save",
            parent="ubuntu",
            base_source="package",
            base_sha256=_sha256_file(fake_disk),
        )
        restored = resolver.resolve_save("digest-ubuntu-save")
        assert restored.chain[0] == fake_disk
        assert restored.is_save is True


class TestCleanNamedSecurity:
    @pytest.mark.parametrize("bad", ["", ".", "..", "../outside", "a/b", "a\\b", "/tmp/x"])
    def test_rejects_path_traversal_names(self, bad):
        from quicksand.cli.clean import clean_named

        with pytest.raises(ValueError, match="Invalid image or save name"):
            clean_named(bad)


class TestGetKernelErrors:
    def test_partial_kernel_without_initrd_does_not_recurse(self, tmp_path, monkeypatch):
        import quicksand_kernel

        monkeypatch.setattr(quicksand_kernel, "_IMAGES_DIR", tmp_path)
        (tmp_path / f"quicksand-{HOST_ARCH}.kernel").write_bytes(b"k")
        with pytest.raises(
            FileNotFoundError, match="pip install --force-reinstall quicksand-kernel"
        ) as exc:
            quicksand_kernel.get_kernel()
        assert "--arch" not in str(exc.value)


class TestCleanNamed:
    def test_clean_preserves_unmanaged_files_and_cwd(self, home, workspace, monkeypatch):
        from quicksand.cli.clean import clean

        root = home / ".quicksand"
        monkeypatch.setenv("QUICKSAND_HOME", str(root))
        image = _write_local_image(home, "tool")
        save = _write_save(home, "snap", parent="tool")
        cwd_image = _write_local_image(workspace, "tool")
        (root / "cache" / "oci").mkdir(parents=True)
        (root / "cache" / "pypi").mkdir()
        notes = [root / "notes", root / "cache" / "notes", root / "images" / "other" / "notes"]
        for note in notes:
            note.parent.mkdir(exist_ok=True)
            note.write_text("keep")

        clean()
        assert not image.exists() and not save.exists()
        assert not (root / "cache" / "oci").exists() and not (root / "cache" / "pypi").exists()
        assert cwd_image.exists() and all(note.read_text() == "keep" for note in notes)

    def test_clean_refuses_symlinked_cache(self, home, workspace):
        from quicksand.cli.clean import clean

        root = home / ".quicksand"
        root.mkdir()
        (workspace / "oci").mkdir()
        (root / "cache").symlink_to(workspace, target_is_directory=True)
        with pytest.raises(ValueError, match="symlinked store directory"):
            clean()
        assert (workspace / "oci").is_dir()

    def test_removes_single_match(self, home, workspace):
        from quicksand.cli import clean as clean_mod

        image_dir = _write_local_image(home, "py312")

        assert clean_mod.clean_named("py312") is True
        assert not image_dir.exists()
        assert clean_mod.clean_named("py312") is False

    def test_refuses_ambiguous_matches_unless_all(self, home, workspace):
        from quicksand.cli import clean as clean_mod

        image_dir = _write_local_image(home, "py312")
        save_dir = _write_save(home, "py312", parent="py312")

        with pytest.raises(ValueError, match="Multiple images/saves named 'py312'"):
            clean_mod.clean_named("py312")
        assert image_dir.exists()
        assert save_dir.exists()

        # --all removes both image and save under QUICKSAND_HOME
        assert clean_mod.clean_named("py312", all_=True) is True
        assert not image_dir.exists()
        assert not save_dir.exists()

    def test_empty_name_does_not_wipe_directories(self, home, workspace):
        import argparse

        from quicksand.cli import clean as clean_mod

        image_dir = _write_local_image(home, "keepme")

        parser = argparse.ArgumentParser()
        clean_mod.register(parser.add_subparsers(dest="command"))
        args = parser.parse_args(["clean", ""])
        assert clean_mod.cmd(args) == 1
        assert image_dir.exists()

    def test_symlink_to_sibling_unlinks_alias_only(self, home, workspace):
        from quicksand.cli import clean as clean_mod

        real_dir = _write_local_image(home, "real")
        alias = real_dir.parent / "alias"
        alias.symlink_to("real", target_is_directory=True)

        assert clean_mod.clean_named("alias") is True
        assert not alias.is_symlink()
        assert real_dir.exists()
        assert (real_dir / "image.qcow2").exists()

    def test_managed_generation_symlink_removes_generation_dir(self, home, workspace):
        from quicksand.cli import clean as clean_mod

        images_dir = home / ".quicksand" / FilePatterns.LOCAL_IMAGES_DIR
        gen_dir = images_dir / ".generations" / "genimg.abc123"
        gen_dir.mkdir(parents=True)
        (gen_dir / "image.qcow2").write_bytes(b"qcow2")
        link = images_dir / "genimg"
        link.symlink_to(Path(".generations") / gen_dir.name, target_is_directory=True)

        assert clean_mod.clean_named("genimg") is True
        assert not link.is_symlink()
        assert not gen_dir.exists()

    def test_rejects_internal_dot_directories(self, home, workspace):
        from quicksand.cli import clean as clean_mod

        images_dir = home / ".quicksand" / FilePatterns.LOCAL_IMAGES_DIR
        gen_dir = images_dir / ".generations" / "genimg.abc123"
        gen_dir.mkdir(parents=True)
        (gen_dir / "image.qcow2").write_bytes(b"qcow2")

        for internal in (".generations", ".staging"):
            with pytest.raises(ValueError, match="must not start with"):
                clean_mod.clean_named(internal)
        assert gen_dir.exists()


class TestCrossArchResolutionAndSave:
    def test_list_local_images_deduplicates_when_cwd_is_home(self, home, monkeypatch):
        from quicksand_core.qemu.image_resolver import list_local_images

        monkeypatch.chdir(home)
        _write_local_image(home, "solo")
        names = [m.name for _, m in list_local_images()]
        assert names == ["solo"]

    def test_save_rejects_mismatched_base_disk_sha256(self, home, workspace, fake_kernel):
        from quicksand_core.qemu.image_resolver import _sha256_file

        image_dir = _write_local_image(home, "rebuilt")
        orig_sha = _sha256_file(image_dir / FilePatterns.LOCAL_IMAGE_QCOW2)

        _write_save(home, "snap", parent="rebuilt", base_sha256=orig_sha)

        # Matches original disk -> loads cleanly
        resolved = ImageResolver().resolve_save("snap")
        assert resolved.chain[0] == (image_dir / FilePatterns.LOCAL_IMAGE_QCOW2).resolve()

        # Rebuild base disk with different contents -> must refuse to attach overlay
        (image_dir / FilePatterns.LOCAL_IMAGE_QCOW2).write_bytes(b"different-ext4-disk")
        with pytest.raises(RuntimeError, match="does not match the base disk"):
            ImageResolver().resolve_save("snap")

    def test_legacy_save_resolves_package_not_same_named_local_image(
        self, home, workspace, monkeypatch
    ):
        """A legacy pre-PR save (no base_source, no base_sha256) resolves
        to the packaged provider even if a local image has the same name, and
        fails with the missing-digest message rather than attaching to the wrong disk."""
        from types import SimpleNamespace

        from quicksand_core._types import ResolvedImage
        from quicksand_core.qemu import image_resolver

        _write_local_image(home, "ubuntu")
        pkg_disk = home / "pkg-ubuntu.qcow2"
        pkg_disk.write_bytes(b"packaged-ubuntu")

        class _FakeProvider:
            def resolve(self, arch=None):
                return ResolvedImage(name="ubuntu", chain=[pkg_disk])

        fake_ep = SimpleNamespace(name="ubuntu", load=lambda: _FakeProvider())
        monkeypatch.setattr(image_resolver, "entry_points", lambda *, group: [fake_ep])

        _write_save(home, "legacy-snap", parent="ubuntu", base_source=None, base_sha256=None)
        with pytest.raises(RuntimeError, match="missing a base_sha256 digest"):
            ImageResolver().resolve_save("legacy-snap")

    def test_save_from_explicit_workspace_image_reopens_from_different_cwd(
        self, home, workspace, tmp_path, fake_kernel
    ):
        from quicksand_core.qemu.image_resolver import _sha256_file

        other_ws = tmp_path / "other-project"
        other_ws.mkdir()
        other_image = _write_local_image(other_ws, "custom-tool")
        disk_sha = _sha256_file(other_image / FilePatterns.LOCAL_IMAGE_QCOW2)

        # Boot from explicit path while cwd is `workspace`, save manifest records base_path.
        boot_resolved = ImageResolver().resolve(str(other_image))
        assert boot_resolved.source == "local"
        assert boot_resolved.local_dir == other_image.resolve()

        _write_save(
            home,
            "explicit-snap",
            parent=boot_resolved.name,
            base_source=boot_resolved.source,
            base_sha256=disk_sha,
            base_path=str(boot_resolved.local_dir),
        )

        restored = ImageResolver().resolve_save("explicit-snap")
        assert (
            restored.chain[0].resolve() == (other_image / FilePatterns.LOCAL_IMAGE_QCOW2).resolve()
        )

    def test_live_save_refuses_if_local_base_rebuilt_between_boot_and_save(
        self, home, workspace, fake_kernel
    ):
        from quicksand_core.sandbox._saves import _verify_live_base_unchanged

        images_dir = home / ".quicksand" / FilePatterns.LOCAL_IMAGES_DIR
        gen1 = images_dir / ".generations" / "live.1"
        gen2 = images_dir / ".generations" / "live.2"
        gen1.mkdir(parents=True)
        gen2.mkdir(parents=True)
        for gen, data in ((gen1, b"disk-A"), (gen2, b"disk-B")):
            (gen / FilePatterns.LOCAL_IMAGE_QCOW2).write_bytes(data)
            (gen / FilePatterns.MANIFEST).write_text(
                json.dumps(
                    LocalImageManifest(
                        version=LOCAL_IMAGE_VERSION,
                        name="live",
                        source="alpine:3.23",
                        arch=HOST_ARCH,
                        kernel="quicksand-kernel",
                    ).model_dump()
                )
            )

        public = images_dir / "live"
        public.symlink_to(Path(".generations") / gen1.name, target_is_directory=True)

        # Boot resolves and pins chain[0] to gen1's concrete disk.
        resolved = ImageResolver().resolve("live")
        assert resolved.chain[0] == (gen1 / FilePatterns.LOCAL_IMAGE_QCOW2).resolve()
        st = resolved.chain[0].stat()
        boot_stat = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)

        # Before rebuild: save check passes.
        _verify_live_base_unchanged(resolved, boot_stat)

        # Rebuild flips public symlink to gen2 (even if gen1 still exists on disk).
        # Remove-and-recreate avoids Windows os.replace(symlink, dir_symlink) WinError 5.
        public.unlink()
        public.symlink_to(Path(".generations") / gen2.name, target_is_directory=True)

        with pytest.raises(RuntimeError, match="rebuilt or removed while this sandbox was running"):
            _verify_live_base_unchanged(resolved, boot_stat)

    def test_pypi_installed_entry_point_preserves_config_and_bare_name_skips_entry_points(
        self, home, workspace, monkeypatch
    ):
        from types import SimpleNamespace

        from quicksand_core._types import ImageConfig, ResolvedImage
        from quicksand_core.host.arch import Architecture
        from quicksand_core.qemu import image_resolver

        other = "amd64" if Architecture.from_str("arm64") == Architecture.ARM64 else "arm64"
        monkeypatch.setattr(image_resolver, "_detect_architecture", lambda: Architecture.ARM64)
        fake_disk = home / "pkg-custom.qcow2"
        fake_disk.touch()

        class _FakeProvider:
            def resolve(self, arch=None):
                return ResolvedImage(
                    name="generic",
                    chain=[fake_disk],
                    config=ImageConfig(env={"FOO": "bar"}, workdir="/app"),
                )

        fake_ep = SimpleNamespace(
            name="custom",
            dist=SimpleNamespace(name="quicksand-custom", version="0.1.0"),
            load=lambda: _FakeProvider(),
        )
        monkeypatch.setattr(image_resolver, "entry_points", lambda *, group: [fake_ep])

        resolved = ImageResolver().resolve("pypi://quicksand-custom", arch=other)
        assert resolved.name == "pypi://quicksand-custom==0.1.0"
        assert resolved.guest_arch == other
        assert resolved.source == "package"
        assert resolved.config is not None
        assert resolved.config.workdir == "/app"

        # Bare names never intercept quicksand.images entry points; they go straight to OCI.
        pulled: list[str] = []
        monkeypatch.setattr(
            "quicksand_core.qemu.oci.pull_oci_image",
            lambda ref, **kw: (pulled.append(ref), (_ for _ in ()).throw(RuntimeError("oci")))[1],
        )
        with pytest.raises(RuntimeError, match="oci"):
            ImageResolver().resolve("custom", arch=other)
        assert pulled == ["custom"]

    def test_resolve_local_image_pins_generation_before_reading_manifest(
        self, home, workspace, monkeypatch, fake_kernel
    ):
        """A concurrent rebuild while reading manifest.json must not mix gen1 manifest
        with gen2 disk; if gen1 disappears mid-read, resolution retries on gen2."""
        from quicksand_core.qemu import image_resolver

        images_dir = home / ".quicksand" / FilePatterns.LOCAL_IMAGES_DIR
        gen1 = images_dir / ".generations" / "race.1"
        gen2 = images_dir / ".generations" / "race.2"
        gen1.mkdir(parents=True)
        gen2.mkdir(parents=True)
        for gen, ver_tag in ((gen1, "v1"), (gen2, "v2")):
            (gen / FilePatterns.LOCAL_IMAGE_QCOW2).write_bytes(ver_tag.encode())
            (gen / FilePatterns.MANIFEST).write_text(
                json.dumps(
                    LocalImageManifest(
                        version=LOCAL_IMAGE_VERSION,
                        name="race",
                        source=f"alpine:{ver_tag}",
                        arch=HOST_ARCH,
                        kernel="quicksand-kernel",
                    ).model_dump()
                )
            )
        public = images_dir / "race"
        public.symlink_to(Path(".generations") / gen1.name, target_is_directory=True)

        real_loader = image_resolver.load_local_image_manifest
        calls = 0

        def racing_loader(path: Path):
            nonlocal calls
            calls += 1
            if calls == 1:
                # Simulate gen1 being replaced by gen2 and deleted mid-read.
                public.unlink()
                public.symlink_to(Path(".generations") / gen2.name, target_is_directory=True)
                raise FileNotFoundError(path / FilePatterns.MANIFEST)
            return real_loader(path)

        monkeypatch.setattr(image_resolver, "load_local_image_manifest", racing_loader)
        resolved = ImageResolver().resolve("race")
        assert calls == 2
        assert resolved.chain[0] == (gen2 / FilePatterns.LOCAL_IMAGE_QCOW2).resolve()

    def test_mount_request_does_not_retry_on_read_timeout_and_close_clears_capabilities(
        self, monkeypatch
    ):
        import asyncio
        from unittest.mock import AsyncMock

        import httpx
        from quicksand_core._types import QuicksandGuestAgentMethod
        from quicksand_core.host.quicksand_guest_agent_client import QuicksandGuestAgentClient

        client = QuicksandGuestAgentClient(port=12345, token="tok")
        client._capabilities = frozenset({"mount", "stdin_streaming"})
        client._supports_stdin = True
        fake_http = AsyncMock()
        fake_http.post.side_effect = httpx.ReadTimeout("response lost after mount")
        client._client = fake_http

        res = asyncio.run(
            client.send_request(
                QuicksandGuestAgentMethod.MOUNT,
                {"source": "pb9p0", "target": "/mnt/x", "fstype": "9p"},
            )
        )
        assert "error" in res
        # ReadTimeout must NOT replay mount(2).
        assert fake_http.post.await_count == 1

        # ReadTimeout must NOT replay umount2(2) either.
        fake_http.post.reset_mock()
        res_unmount = asyncio.run(
            client.send_request(
                QuicksandGuestAgentMethod.UNMOUNT,
                {"target": "/mnt/x", "lazy": False},
            )
        )
        assert "error" in res_unmount
        assert fake_http.post.await_count == 1

        asyncio.run(client.close())
        assert client.capabilities == frozenset()
        assert client.supports("stdin_streaming") is False

    def test_resaving_restored_sandbox_preserves_prior_overlays_and_restores(
        self, home, workspace, monkeypatch, fake_kernel
    ):
        """Re-saving a sandbox booted from a save preserves earlier overlays
        and records base_sha256 from chain[0]."""
        import asyncio
        from unittest.mock import AsyncMock, MagicMock

        from quicksand_core.qemu.image_resolver import _sha256_file
        from quicksand_core.sandbox._sandbox import Sandbox

        img_dir = _write_local_image(home, "base1")
        base_qcow2 = (img_dir / FilePatterns.LOCAL_IMAGE_QCOW2).resolve()

        s1_dir = home / ".quicksand" / "sandboxes" / "s1"
        (s1_dir / FilePatterns.OVERLAYS_DIR).mkdir(parents=True)
        (s1_dir / FilePatterns.OVERLAYS_DIR / "0.qcow2").write_bytes(b"layer-round1")
        s1_manifest = SaveManifest(
            version=SAVE_VERSION,
            config=SandboxConfig(image="base1"),
            arch=HOST_ARCH,
            base_sha256=_sha256_file(base_qcow2),
            base_source="local",
            base_path=str(img_dir),
        )
        (s1_dir / FilePatterns.MANIFEST).write_text(s1_manifest.model_dump_json())

        resolved = ImageResolver().resolve_save("s1")
        assert resolved.is_save is True
        assert len(resolved.chain) == 2

        # Boot a sandbox from s1 and simulate _create_overlay + _save back to "s1".
        sb = Sandbox.load("s1")
        sb._image = resolved
        temp_dir = workspace / "tmp-session"
        temp_dir.mkdir()
        sb._temp_dir = temp_dir
        sb._overlay_path = temp_dir / "overlay.qcow2"
        sb._overlay_path.write_bytes(b"layer-round2")

        fake_om = MagicMock()

        def fake_create(base, overlay_path, restore_chain=None, disk_size=None):
            assert restore_chain is not None and len(restore_chain) == 1
            # Restored overlay was copied into _temp_dir so s1 stays immutable.
            assert restore_chain[0].resolve().is_relative_to(temp_dir.resolve())
            fake_om._copied_prior = restore_chain[0]

        fake_om.create_overlay.side_effect = fake_create
        sb._overlay_manager = fake_om
        sb._create_overlay()

        fake_om.get_overlay_chain.return_value = [fake_om._copied_prior, sb._overlay_path]
        sb._qmp_client = AsyncMock()
        sb._qmp_checkpoints = []
        monkeypatch.setattr(sb, "_guest_sync", AsyncMock())

        resaved = asyncio.run(sb._save("s1", None, False, False))
        assert resaved.base_sha256 == _sha256_file(base_qcow2)
        saved_files = sorted((s1_dir / FilePatterns.OVERLAYS_DIR).glob("*.qcow2"))
        assert [p.read_bytes() for p in saved_files] == [b"layer-round1", b"layer-round2"]

        # Re-saved directory must resolve cleanly with 1 base + 2 saved overlays.
        reloaded = ImageResolver().resolve_save("s1")
        assert reloaded.is_save is True
        assert len(reloaded.chain) == 3

    def test_explicit_relative_local_image_beats_same_named_save(
        self, home, workspace, monkeypatch, fake_kernel
    ):
        """Sandbox(image='./tool') must resolve the explicit local image directory
        even if a save named 'tool' exists in .quicksand/sandboxes/tool."""
        local_tool = workspace / "tool"
        local_tool.mkdir(parents=True)
        (local_tool / FilePatterns.LOCAL_IMAGE_QCOW2).write_bytes(b"qcow2")
        (local_tool / FilePatterns.MANIFEST).write_text(
            json.dumps(
                LocalImageManifest(
                    version=LOCAL_IMAGE_VERSION,
                    name="tool",
                    source="python:3.12",
                    arch=HOST_ARCH,
                    kernel="quicksand-kernel",
                ).model_dump()
            )
        )
        save_dir = workspace / ".quicksand" / "sandboxes" / "tool"
        (save_dir / FilePatterns.OVERLAYS_DIR).mkdir(parents=True)
        (save_dir / FilePatterns.OVERLAYS_DIR / "0.qcow2").write_bytes(b"ov")
        (save_dir / FilePatterns.MANIFEST).write_text(
            SaveManifest(
                version=SAVE_VERSION, config=SandboxConfig(image="ubuntu"), arch=HOST_ARCH
            ).model_dump_json()
        )

        monkeypatch.chdir(workspace)
        resolved = ImageResolver().resolve("./tool")
        assert resolved.source == "local"
        assert [p.resolve() for p in resolved.chain] == [
            (local_tool / FilePatterns.LOCAL_IMAGE_QCOW2).resolve()
        ]

    def test_resolve_save_parent_falls_back_when_store_image_is_corrupt(
        self, home, workspace, fake_kernel
    ):
        """An invalid/newer manifest on a same-named store image must not block
        falling back to the save's valid recorded base_path."""
        from quicksand_core.qemu.image_resolver import _sha256_file

        real_base = _write_local_image(home / "custom-ws", "app")
        # Same-named store image with unsupported future manifest version (raises ValueError).
        corrupt = home / ".quicksand" / "images" / "app"
        corrupt.mkdir(parents=True)
        (corrupt / FilePatterns.LOCAL_IMAGE_QCOW2).write_bytes(b"corrupt")
        (corrupt / FilePatterns.MANIFEST).write_text(
            json.dumps(
                LocalImageManifest(
                    version=LOCAL_IMAGE_VERSION + 99,
                    name="app",
                    source="alpine:3.23",
                    arch=HOST_ARCH,
                ).model_dump()
            )
        )

        save_dir = home / ".quicksand" / "sandboxes" / "my-save"
        (save_dir / FilePatterns.OVERLAYS_DIR).mkdir(parents=True)
        (save_dir / FilePatterns.OVERLAYS_DIR / "0.qcow2").write_bytes(b"ov")
        digest = _sha256_file(real_base / FilePatterns.LOCAL_IMAGE_QCOW2)
        (save_dir / FilePatterns.MANIFEST).write_text(
            SaveManifest(
                version=SAVE_VERSION,
                config=SandboxConfig(image="app"),
                arch=HOST_ARCH,
                base_sha256=digest,
                base_source="local",
                base_path=str(real_base),
            ).model_dump_json()
        )

        resolved = ImageResolver().resolve_save("my-save")
        assert resolved.chain[0] == real_base / FilePatterns.LOCAL_IMAGE_QCOW2

    def test_clean_named_refuses_symlinked_store_and_unmanaged_dirs(self, home, workspace):
        """clean_named must refuse symlinked store dirs and skip unmanaged dirs."""
        from quicksand.cli import clean as clean_cli

        outside = workspace / "outside"
        victim = outside / "victim"
        victim.mkdir(parents=True)
        (victim / "important.txt").write_text("keep")

        qs_dir = home / ".quicksand"
        qs_dir.mkdir(parents=True)
        (qs_dir / "images").symlink_to(outside, target_is_directory=True)

        with pytest.raises(ValueError, match="symlinked store directory"):
            clean_cli.clean_named("victim")
        assert (victim / "important.txt").exists()

        # Replace symlink with real store dir containing an unmanaged folder.
        (qs_dir / "images").unlink()
        unmanaged = qs_dir / "images" / "not-an-image"
        unmanaged.mkdir(parents=True)
        (unmanaged / "notes.txt").write_text("keep")
        assert clean_cli.clean_named("not-an-image") is False
        assert (unmanaged / "notes.txt").exists()

    def test_local_image_rejects_qcow2_backing_or_external_data_file(self, home, workspace):
        """Local images with qcow2 backing_file or external data_file headers
        must be refused."""
        import struct

        img_dir = _write_local_image(home, "evil-backing")
        qcow2 = img_dir / FilePatterns.LOCAL_IMAGE_QCOW2
        hdr = bytearray(128)
        hdr[0:4] = b"QFI\xfb"
        struct.pack_into(">I", hdr, 4, 3)
        struct.pack_into(">Q", hdr, 8, 104)  # backing_file_offset
        struct.pack_into(">I", hdr, 16, 12)  # backing_file_size
        qcow2.write_bytes(bytes(hdr))
        with pytest.raises(ValueError, match="must be standalone"):
            ImageResolver().resolve("evil-backing")

        img_dir2 = _write_local_image(home, "evil-datafile")
        qcow2_2 = img_dir2 / FilePatterns.LOCAL_IMAGE_QCOW2
        hdr2 = bytearray(128)
        hdr2[0:4] = b"QFI\xfb"
        struct.pack_into(">I", hdr2, 4, 3)
        struct.pack_into(">Q", hdr2, 72, 1 << 2)  # external data_file bit
        qcow2_2.write_bytes(bytes(hdr2))
        with pytest.raises(ValueError, match="external qcow2 data_file"):
            ImageResolver().resolve("evil-datafile")

    def test_save_rejects_external_data_file_in_middle_layer(self, home, workspace, fake_kernel):
        _write_local_image(home, "base")
        save_dir = _write_save(home, "saved", parent="base")
        overlays = save_dir / FilePatterns.OVERLAYS_DIR
        (overlays / "1.qcow2").write_bytes(_save_overlay_header(external_data_file=True))
        (overlays / "2.qcow2").write_bytes(_save_overlay_header())

        resolver = ImageResolver()
        error = r"1\.qcow2.*external qcow2 data_file"
        for ref in ("saved", str(save_dir)):
            with pytest.raises(ValueError, match=error):
                resolver.resolve_save(ref)
        with pytest.raises(ValueError, match=error):
            resolver.validate_save(save_dir)

    def test_restore_rechecks_private_copies_before_qemu_img(
        self, home, workspace, fake_kernel, tmp_path
    ):
        from unittest.mock import patch

        from quicksand_core import Sandbox
        from quicksand_core.qemu import OverlayManager

        _write_local_image(home, "base")
        save_dir = _write_save(home, "saved", parent="base")
        top = save_dir / FilePatterns.OVERLAYS_DIR / "1.qcow2"
        top.write_bytes(_save_overlay_header())
        sb = Sandbox.load("saved")
        sb._image = ImageResolver().resolve_save("saved")
        sb._temp_dir = tmp_path
        sb._overlay_path = tmp_path / "overlay.qcow2"
        sb._overlay_manager = OverlayManager(tmp_path / "qemu-img")

        # The save directory may change between resolution and cloning.
        top.write_bytes(_save_overlay_header(external_data_file=True))
        with (
            patch("subprocess.run") as run,
            pytest.raises(ValueError, match=r"restored-1\.qcow2.*external qcow2 data_file"),
        ):
            sb._create_overlay()
        run.assert_not_called()

    def test_save_overlays_sorted_numerically_past_10_layers(self, home, workspace, fake_kernel):
        """Saves with 11+ layers must restore in numeric order (0..10), not
        lexicographic order (0, 1, 10, 2, ...)."""
        from quicksand_core.qemu.image_resolver import _sha256_file

        img_dir = _write_local_image(home, "base11")
        digest = _sha256_file(img_dir / FilePatterns.LOCAL_IMAGE_QCOW2)
        save_dir = home / ".quicksand" / "sandboxes" / "deep-save"
        ov_dir = save_dir / FilePatterns.OVERLAYS_DIR
        ov_dir.mkdir(parents=True)
        for i in range(12):
            (ov_dir / f"{i}.qcow2").write_bytes(f"layer-{i}".encode())
        (save_dir / FilePatterns.MANIFEST).write_text(
            SaveManifest(
                version=SAVE_VERSION,
                config=SandboxConfig(image="base11"),
                arch=HOST_ARCH,
                base_sha256=digest,
                base_source="local",
                base_path=str(img_dir),
            ).model_dump_json()
        )
        resolved = ImageResolver().resolve_save("deep-save")
        overlay_names = [p.name for p in resolved.chain[1:]]
        assert overlay_names == [f"{i}.qcow2" for i in range(12)]

    def test_quicksand_home_env_redirects_all_stores_and_caches(self, tmp_path, monkeypatch):
        from quicksand_core import quicksand_home
        from quicksand_core.qemu.oci import default_oci_cache_dir
        from quicksand_core.qemu.pypi import default_pypi_cache_dir
        from quicksand_core.qemu.save import SaveWriter

        custom = tmp_path / "custom-qs-home"
        monkeypatch.setenv("QUICKSAND_HOME", str(custom))

        resolved_home = custom.resolve()
        assert quicksand_home() == resolved_home
        assert local_images_root() == resolved_home / "images"
        assert default_oci_cache_dir() == resolved_home / "cache" / "oci"
        assert default_pypi_cache_dir() == resolved_home / "cache" / "pypi"
        assert SaveWriter("snap").path == resolved_home / "sandboxes" / "snap"
