"""Unit tests for the local image store: resolver lookup and CLI helpers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

import pytest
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


def _write_local_image(
    root: Path,
    name: str,
    *,
    arch: str | None = HOST_ARCH,
    initrd: bool = True,
    digest: str = "sha256:abc",
    kernel: str | None = None,
    config=None,
) -> Path:
    image_dir = root / ".quicksand" / FilePatterns.LOCAL_IMAGES_DIR / name
    image_dir.mkdir(parents=True)
    (image_dir / FilePatterns.LOCAL_IMAGE_QCOW2).write_bytes(b"qcow2")
    if kernel is None:
        (image_dir / "image.kernel").write_bytes(b"kernel")
        if initrd:
            (image_dir / "image.initrd").write_bytes(b"initrd")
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
    base_layer_sha256s: list[str] | None = None,
    base_path: str | None = None,
) -> Path:
    save_dir = root / ".quicksand" / FilePatterns.SAVES_DIR / name
    overlays = save_dir / FilePatterns.OVERLAYS_DIR
    overlays.mkdir(parents=True)
    (overlays / "0.qcow2").write_bytes(b"overlay")
    manifest = SaveManifest(
        version=SAVE_VERSION,
        config=SandboxConfig(image=parent),
        arch=str(_detect_architecture()),
        base_source=base_source,
        base_sha256=base_sha256,
        base_layer_sha256s=base_layer_sha256s,
        base_path=base_path,
    )
    (save_dir / FilePatterns.MANIFEST).write_text(manifest.model_dump_json())
    return save_dir


@pytest.fixture
def home(tmp_path, monkeypatch):
    """Isolated home directory (global store) for the test."""
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home_dir))
    return home_dir


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    """Isolated working directory (workspace store) for the test."""
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.chdir(ws)
    return ws


class TestStoreHelpers:
    def test_local_images_root_defaults_to_home(self, home):
        assert local_images_root() == home / ".quicksand" / "images"

    def test_local_images_root_for_workspace(self, tmp_path):
        assert local_images_root(tmp_path) == tmp_path / ".quicksand" / "images"

    def test_is_local_image_dir_requires_manifest_and_qcow2(self, home):
        image_dir = _write_local_image(home, "py312")
        assert is_local_image_dir(image_dir)
        (image_dir / FilePatterns.LOCAL_IMAGE_QCOW2).unlink()
        assert not is_local_image_dir(image_dir)

    def test_find_prefers_workspace_over_global(self, home, workspace):
        global_dir = _write_local_image(home, "py312")
        local_dir = _write_local_image(workspace, "py312")
        assert find_local_image_dir("py312") == local_dir
        assert find_local_image_dir("other") is None
        assert global_dir != local_dir

    def test_list_local_images_skips_incomplete_dirs(self, home, workspace):
        _write_local_image(workspace, "a")
        _write_local_image(home, "b")
        incomplete = home / ".quicksand" / "images" / "broken"
        incomplete.mkdir()
        (incomplete / FilePatterns.MANIFEST).write_text("{}")
        names = [m.name for _, m in list_local_images()]
        assert names == ["a", "b"]


class TestResolverLocalImages:
    def test_resolves_by_name_from_global_store(self, home, workspace):
        image_dir = _write_local_image(home, "py312")
        resolved = ImageResolver().resolve("py312")
        assert resolved.name == "py312"
        assert resolved.chain == [image_dir / "image.qcow2"]
        assert resolved.kernel == image_dir / "image.kernel"
        assert resolved.initrd == image_dir / "image.initrd"
        assert resolved.guest_arch is None

    def test_resolves_by_explicit_path(self, home, workspace):
        image_dir = _write_local_image(workspace, "tool")
        resolved = ImageResolver().resolve(str(image_dir))
        assert resolved.chain == [image_dir / "image.qcow2"]

    def test_missing_initrd_is_optional(self, home, workspace):
        _write_local_image(home, "noinitrd", initrd=False)
        resolved = ImageResolver().resolve("noinitrd")
        assert resolved.initrd is None

    def test_missing_kernel_is_an_error(self, home, workspace):
        image_dir = _write_local_image(home, "nokernel")
        (image_dir / "image.kernel").unlink()
        with pytest.raises(ValueError, match="kernel"):
            ImageResolver().resolve("nokernel")

    def test_cross_arch_image_sets_guest_arch(self, home, workspace):
        _write_local_image(home, "foreign", arch=OTHER_ARCH)
        resolved = ImageResolver().resolve("foreign")
        assert resolved.guest_arch == OTHER_ARCH

    def test_requested_arch_mismatch_is_an_error(self, home, workspace):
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

    def test_save_on_top_of_local_image_resolves_full_chain(self, home, workspace):
        image_dir = _write_local_image(home, "py312")
        save_dir = _write_save(workspace, "py312-numpy", parent="py312")
        resolved = ImageResolver().resolve("py312-numpy")
        assert resolved.name == "py312"
        assert resolved.chain == [
            image_dir / "image.qcow2",
            save_dir / FilePatterns.OVERLAYS_DIR / "0.qcow2",
        ]
        assert resolved.kernel == image_dir / "image.kernel"

    def test_save_dir_is_not_mistaken_for_an_image(self, home, workspace):
        # A save and an image with the same name: the save wins, and the
        # resolver still finds its parent image.
        image_dir = _write_local_image(home, "py312")
        save_dir = _write_save(home, "py312", parent="py312")
        resolved = ImageResolver().resolve("py312")
        assert resolved.chain[-1] == save_dir / FilePatterns.OVERLAYS_DIR / "0.qcow2"
        assert resolved.chain[0] == image_dir / "image.qcow2"

    def test_unknown_image_error_mentions_build_image(self, home, workspace):
        with pytest.raises(RuntimeError, match="quicksand dev build-image"):
            ImageResolver().resolve("does-not-exist")


class TestPristineLocalImages:
    """Images whose manifest names quicksand-kernel take their kernel from that package."""

    @pytest.fixture
    def fake_kernel(self, tmp_path, monkeypatch):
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

    def _write_pristine(self, root: Path, name: str, **extra) -> Path:
        image_dir = _write_local_image(root, name, initrd=False)
        (image_dir / "image.kernel").unlink()
        manifest = json.loads((image_dir / FilePatterns.MANIFEST).read_text())
        manifest.update({"kernel": "quicksand-kernel", "kernel_version": "6.18.55-0-virt", **extra})
        (image_dir / FilePatterns.MANIFEST).write_text(json.dumps(manifest))
        return image_dir

    def test_resolves_kernel_from_package(self, home, workspace, fake_kernel):
        kdir, seen = fake_kernel
        image_dir = self._write_pristine(home, "tiny")
        resolved = ImageResolver().resolve("tiny")
        assert resolved.pristine is True
        assert resolved.chain == [image_dir / "image.qcow2"]
        assert resolved.kernel == kdir / "quicksand.kernel"
        assert resolved.initrd == kdir / "quicksand.initrd"
        assert seen["arch"] == HOST_ARCH

    def test_cross_arch_pristine_requests_matching_kernel(self, home, workspace, fake_kernel):
        _, seen = fake_kernel
        self._write_pristine(home, "foreign", arch=OTHER_ARCH)
        resolved = ImageResolver().resolve("foreign")
        assert resolved.guest_arch == OTHER_ARCH
        assert seen["arch"] == OTHER_ARCH

    def test_missing_kernel_package_is_actionable(self, home, workspace, monkeypatch):
        import sys

        monkeypatch.setitem(sys.modules, "quicksand_kernel", None)
        self._write_pristine(home, "tiny")
        with pytest.raises(RuntimeError, match="quicksand install kernel"):
            ImageResolver().resolve("tiny")

    def test_unknown_kernel_provider_is_rejected(self, home, workspace):
        self._write_pristine(home, "odd", kernel="someone-elses-kernel")
        with pytest.raises(ValueError, match="unknown kernel provider"):
            ImageResolver().resolve("odd")

    def test_save_on_pristine_image_stays_pristine(self, home, workspace, fake_kernel):
        kdir, _ = fake_kernel
        self._write_pristine(home, "tiny")
        save_dir = _write_save(workspace, "tiny-plus", parent="tiny")
        resolved = ImageResolver().resolve("tiny-plus")
        assert resolved.pristine is True
        assert resolved.kernel == kdir / "quicksand.kernel"
        assert resolved.chain[-1] == save_dir / FilePatterns.OVERLAYS_DIR / "0.qcow2"

    def test_packaged_image_is_not_pristine(self, home, workspace):
        _write_local_image(home, "py312")
        assert ImageResolver().resolve("py312").pristine is False

    def test_save_on_cross_arch_local_image_preserves_guest_arch(self, home, workspace):
        _write_local_image(home, "foreign", arch=OTHER_ARCH)
        _write_save(workspace, "foreign-save", parent="foreign")
        resolved = ImageResolver().resolve("foreign-save")
        assert resolved.guest_arch == OTHER_ARCH

    def test_legacy_pre_digest_packaged_save_rejected_for_pristine_package(
        self, home, workspace, monkeypatch
    ):
        from quicksand_core._types import ResolvedImage

        fake_disk = workspace / "ubuntu-24.04.qcow2"
        fake_disk.write_bytes(b"pristine")
        fake_kernel = workspace / "vmlinuz"
        fake_kernel.write_bytes(b"kernel")
        fake_parent = ResolvedImage(
            name="ubuntu",
            chain=[fake_disk],
            kernel=fake_kernel,
            initrd=None,
            pristine=True,
            source="package",
        )
        _write_save(
            workspace,
            "legacy-ubuntu-save",
            parent="ubuntu",
            base_source=None,
            base_sha256=None,
        )
        resolver = ImageResolver()
        monkeypatch.setattr(
            resolver, "_resolve_package_by_name", lambda name, arch=None: fake_parent
        )

        with pytest.raises(RuntimeError, match="older pre-digest 'ubuntu' image package"):
            resolver.resolve("legacy-ubuntu-save")

        # A save with matching base_layer_sha256s (and no base_sha256) is valid and must load
        from quicksand_core.qemu.image_resolver import _sha256_disk

        _write_save(
            workspace,
            "layer-digest-ubuntu-save",
            parent="ubuntu",
            base_source="package",
            base_sha256=None,
            base_layer_sha256s=[_sha256_disk(fake_disk)],
        )
        restored = resolver.resolve("layer-digest-ubuntu-save")
        assert restored.chain[0] == fake_disk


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
        monkeypatch.setattr(
            "quicksand_core._auto_install.auto_install_images", lambda *a, **kw: True
        )
        with pytest.raises(FileNotFoundError, match="quicksand install kernel") as exc:
            quicksand_kernel.get_kernel()
        assert "--arch" not in str(exc.value)


class TestCleanNamed:
    def test_removes_single_match(self, home, workspace, monkeypatch):
        from quicksand.cli import clean as clean_mod

        monkeypatch.setattr(clean_mod, "LOCAL_DIR", workspace / ".quicksand")
        monkeypatch.setattr(clean_mod, "GLOBAL_DIR", home / ".quicksand")
        image_dir = _write_local_image(home, "py312")

        assert clean_mod.clean_named("py312") is True
        assert not image_dir.exists()
        assert clean_mod.clean_named("py312") is False

    def test_refuses_ambiguous_matches_unless_global_or_all(self, home, workspace, monkeypatch):
        from quicksand.cli import clean as clean_mod

        monkeypatch.setattr(clean_mod, "LOCAL_DIR", workspace / ".quicksand")
        monkeypatch.setattr(clean_mod, "GLOBAL_DIR", home / ".quicksand")
        image_dir = _write_local_image(home, "py312")
        save_dir = _write_save(workspace, "py312", parent="py312")

        with pytest.raises(ValueError, match="Multiple images/saves named 'py312'"):
            clean_mod.clean_named("py312")
        assert image_dir.exists()
        assert save_dir.exists()

        # --global narrows to ~/.quicksand/ only
        assert clean_mod.clean_named("py312", global_=True) is True
        assert not image_dir.exists()
        assert save_dir.exists()

        # Recreate global image and remove both with --all
        image_dir = _write_local_image(home, "py312")
        assert clean_mod.clean_named("py312", all_=True) is True
        assert not image_dir.exists()
        assert not save_dir.exists()

    def test_empty_name_does_not_wipe_directories(self, home, workspace, monkeypatch):
        import argparse

        from quicksand.cli import clean as clean_mod

        monkeypatch.setattr(clean_mod, "LOCAL_DIR", workspace / ".quicksand")
        monkeypatch.setattr(clean_mod, "GLOBAL_DIR", home / ".quicksand")
        image_dir = _write_local_image(workspace, "keepme")

        parser = argparse.ArgumentParser()
        clean_mod.register(parser.add_subparsers(dest="command"))
        args = parser.parse_args(["clean", ""])
        assert clean_mod.cmd(args) == 1
        assert image_dir.exists()

    def test_symlink_to_sibling_unlinks_alias_only(self, home, workspace, monkeypatch):
        from quicksand.cli import clean as clean_mod

        monkeypatch.setattr(clean_mod, "LOCAL_DIR", workspace / ".quicksand")
        monkeypatch.setattr(clean_mod, "GLOBAL_DIR", home / ".quicksand")
        real_dir = _write_local_image(workspace, "real")
        alias = real_dir.parent / "alias"
        alias.symlink_to("real", target_is_directory=True)

        assert clean_mod.clean_named("alias") is True
        assert not alias.is_symlink()
        assert real_dir.exists()
        assert (real_dir / "image.qcow2").exists()

    def test_managed_generation_symlink_removes_generation_dir(self, home, workspace, monkeypatch):
        from quicksand.cli import clean as clean_mod

        monkeypatch.setattr(clean_mod, "LOCAL_DIR", workspace / ".quicksand")
        monkeypatch.setattr(clean_mod, "GLOBAL_DIR", home / ".quicksand")
        images_dir = workspace / ".quicksand" / FilePatterns.LOCAL_IMAGES_DIR
        gen_dir = images_dir / ".generations" / "genimg.abc123"
        gen_dir.mkdir(parents=True)
        (gen_dir / "image.qcow2").write_bytes(b"qcow2")
        link = images_dir / "genimg"
        link.symlink_to(Path(".generations") / gen_dir.name, target_is_directory=True)

        assert clean_mod.clean_named("genimg") is True
        assert not link.is_symlink()
        assert not gen_dir.exists()

    def test_rejects_internal_dot_directories(self, home, workspace, monkeypatch):
        from quicksand.cli import clean as clean_mod

        monkeypatch.setattr(clean_mod, "LOCAL_DIR", workspace / ".quicksand")
        monkeypatch.setattr(clean_mod, "GLOBAL_DIR", home / ".quicksand")
        images_dir = workspace / ".quicksand" / FilePatterns.LOCAL_IMAGES_DIR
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

    def test_save_rejects_mismatched_base_disk_sha256(self, home, workspace):
        from quicksand_core.qemu.image_resolver import _sha256_file

        image_dir = _write_local_image(workspace, "rebuilt")
        orig_sha = _sha256_file(image_dir / FilePatterns.LOCAL_IMAGE_QCOW2)

        _write_save(workspace, "snap", parent="rebuilt", base_sha256=orig_sha)

        # Matches original disk -> loads cleanly
        resolved = ImageResolver().resolve("snap")
        assert resolved.chain[0] == image_dir / FilePatterns.LOCAL_IMAGE_QCOW2

        # Rebuild base disk with different contents -> must refuse to attach overlay
        (image_dir / FilePatterns.LOCAL_IMAGE_QCOW2).write_bytes(b"different-ext4-disk")
        with pytest.raises(RuntimeError, match="does not match the base disk"):
            ImageResolver().resolve("snap")

    def test_legacy_save_resolves_package_not_same_named_local_image(
        self, home, workspace, monkeypatch
    ):
        """A legacy pre-PR save (no base_source, no base_sha256) must resolve
        to the packaged provider even if a local image has the same name."""
        from types import SimpleNamespace

        from quicksand_core._types import ResolvedImage
        from quicksand_core.qemu import image_resolver

        _write_local_image(workspace, "ubuntu")
        pkg_disk = home / "pkg-ubuntu.qcow2"
        pkg_disk.write_bytes(b"packaged-ubuntu")

        class _FakeProvider:
            def resolve(self, arch=None):
                return ResolvedImage(name="ubuntu", chain=[pkg_disk])

        fake_ep = SimpleNamespace(name="ubuntu", load=lambda: _FakeProvider())
        monkeypatch.setattr(image_resolver, "entry_points", lambda *, group: [fake_ep])

        _write_save(workspace, "legacy-snap", parent="ubuntu", base_source=None, base_sha256=None)
        resolved = ImageResolver().resolve("legacy-snap")
        assert resolved.chain[0] == pkg_disk
        assert resolved.source == "package"

    def test_save_from_explicit_workspace_image_reopens_from_different_cwd(
        self, home, workspace, tmp_path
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
            workspace,
            "explicit-snap",
            parent=boot_resolved.name,
            base_source=boot_resolved.source,
            base_sha256=disk_sha,
            base_path=str(boot_resolved.local_dir),
        )

        restored = ImageResolver().resolve("explicit-snap")
        assert (
            restored.chain[0].resolve() == (other_image / FilePatterns.LOCAL_IMAGE_QCOW2).resolve()
        )

    def test_live_save_refuses_if_local_base_rebuilt_between_boot_and_save(self, home, workspace):
        from quicksand_core.sandbox._saves import _verify_live_base_unchanged

        images_dir = workspace / ".quicksand" / FilePatterns.LOCAL_IMAGES_DIR
        gen1 = images_dir / ".generations" / "live.1"
        gen2 = images_dir / ".generations" / "live.2"
        gen1.mkdir(parents=True)
        gen2.mkdir(parents=True)
        for gen, data in ((gen1, b"disk-A"), (gen2, b"disk-B")):
            (gen / FilePatterns.LOCAL_IMAGE_QCOW2).write_bytes(data)
            (gen / "image.kernel").write_bytes(b"kernel")
            (gen / FilePatterns.MANIFEST).write_text(
                json.dumps(
                    LocalImageManifest(
                        version=LOCAL_IMAGE_VERSION,
                        name="live",
                        source="alpine:3.23",
                        arch=HOST_ARCH,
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

    def test_step6_and_aliased_entry_point_preserve_pristine_and_config(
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
                    pristine=True,
                    config=ImageConfig(env={"FOO": "bar"}, workdir="/app"),
                )

        fake_ep = SimpleNamespace(name="quicksand-custom", load=lambda: _FakeProvider())
        monkeypatch.setattr(image_resolver, "entry_points", lambda *, group: [fake_ep])

        resolved = ImageResolver().resolve("custom", arch=other)
        assert resolved.name == "quicksand-custom"
        assert resolved.guest_arch == other
        assert resolved.pristine is True
        assert resolved.source == "package"
        assert resolved.config is not None
        assert resolved.config.workdir == "/app"

    def test_save_verifies_packaged_overlay_layers_not_just_base(
        self, home, workspace, monkeypatch
    ):
        """Updating a packaged overlay layer (chain[1]) while base (chain[0]) stays unchanged
        must be rejected on restore via base_layer_sha256s."""
        from types import SimpleNamespace

        from quicksand_core._types import ResolvedImage
        from quicksand_core.qemu import image_resolver
        from quicksand_core.qemu.image_resolver import _sha256_file

        base_disk = home / "ubuntu.qcow2"
        desktop_overlay = home / "ubuntu-desktop.qcow2"
        base_disk.write_bytes(b"ubuntu-base-v1")
        desktop_overlay.write_bytes(b"desktop-overlay-v1")

        class _FakeDesktopProvider:
            def resolve(self, arch=None):
                return ResolvedImage(name="ubuntu-desktop", chain=[base_disk, desktop_overlay])

        fake_ep = SimpleNamespace(name="ubuntu-desktop", load=lambda: _FakeDesktopProvider())
        monkeypatch.setattr(image_resolver, "entry_points", lambda *, group: [fake_ep])

        save_dir = workspace / ".quicksand" / "sandboxes" / "desktop-save"
        overlays = save_dir / FilePatterns.OVERLAYS_DIR
        overlays.mkdir(parents=True)
        (overlays / "0.qcow2").write_bytes(b"user-delta")
        manifest = SaveManifest(
            version=SAVE_VERSION,
            config=SandboxConfig(image="ubuntu-desktop"),
            arch=HOST_ARCH,
            base_sha256=_sha256_file(base_disk),
            base_layer_sha256s=[_sha256_file(base_disk), _sha256_file(desktop_overlay)],
            base_source="package",
        )
        (save_dir / FilePatterns.MANIFEST).write_text(manifest.model_dump_json())

        # Matches before overlay changes.
        assert SAVE_VERSION == 7
        resolved = ImageResolver().resolve("desktop-save")
        assert resolved.chain[:2] == [base_disk, desktop_overlay]

        # Substitute only the packaged overlay layer while base_disk is untouched.
        desktop_overlay.write_bytes(b"desktop-overlay-v2-DIFFERENT")
        with pytest.raises(RuntimeError, match="layer 1"):
            ImageResolver().resolve("desktop-save")

    def test_resolve_local_image_pins_generation_before_reading_manifest(
        self, home, workspace, monkeypatch
    ):
        """A concurrent rebuild while reading manifest.json must not mix gen1 manifest
        with gen2 disk; if gen1 disappears mid-read, resolution retries on gen2."""
        from quicksand_core.qemu import image_resolver

        images_dir = workspace / ".quicksand" / FilePatterns.LOCAL_IMAGES_DIR
        gen1 = images_dir / ".generations" / "race.1"
        gen2 = images_dir / ".generations" / "race.2"
        gen1.mkdir(parents=True)
        gen2.mkdir(parents=True)
        for gen, ver_tag in ((gen1, "v1"), (gen2, "v2")):
            (gen / FilePatterns.LOCAL_IMAGE_QCOW2).write_bytes(ver_tag.encode())
            (gen / "image.kernel").write_bytes(b"kernel")
            (gen / FilePatterns.MANIFEST).write_text(
                json.dumps(
                    LocalImageManifest(
                        version=LOCAL_IMAGE_VERSION,
                        name="race",
                        source=f"alpine:{ver_tag}",
                        arch=HOST_ARCH,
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
        self, home, workspace, monkeypatch
    ):
        """Re-saving a sandbox booted from a save must preserve earlier overlays
        and only record base provider layers in base_layer_sha256s."""
        import asyncio
        from unittest.mock import AsyncMock, MagicMock

        from quicksand_core.sandbox._sandbox import Sandbox

        img_dir = _write_local_image(workspace, "base1")
        base_qcow2 = (img_dir / FilePatterns.LOCAL_IMAGE_QCOW2).resolve()

        # Create initial save "s1" from base1.
        from quicksand_core.qemu.image_resolver import _sha256_disk

        s1_dir = workspace / ".quicksand" / "sandboxes" / "s1"
        (s1_dir / FilePatterns.OVERLAYS_DIR).mkdir(parents=True)
        (s1_dir / FilePatterns.OVERLAYS_DIR / "0.qcow2").write_bytes(b"layer-round1")
        s1_manifest = SaveManifest(
            version=SAVE_VERSION,
            config=SandboxConfig(image="base1"),
            arch=HOST_ARCH,
            base_sha256=_sha256_disk(base_qcow2),
            base_layer_sha256s=[_sha256_disk(base_qcow2)],
            base_source="local",
            base_path=str(img_dir),
        )
        (s1_dir / FilePatterns.MANIFEST).write_text(s1_manifest.model_dump_json())

        resolved = ImageResolver().resolve("s1")
        assert resolved.base_chain_len == 1
        assert len(resolved.chain) == 2

        # Boot a sandbox from s1 and simulate _create_overlay + _save back to "s1".
        sb = Sandbox(image="s1")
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

        resaved = asyncio.run(sb._save("s1", workspace / ".quicksand" / "sandboxes", False, False))
        assert resaved.base_layer_sha256s == [_sha256_disk(base_qcow2)]
        saved_files = sorted((s1_dir / FilePatterns.OVERLAYS_DIR).glob("*.qcow2"))
        assert [p.read_bytes() for p in saved_files] == [b"layer-round1", b"layer-round2"]

        # Re-saved directory must resolve cleanly with 1 base + 2 saved overlays.
        reloaded = ImageResolver().resolve("s1")
        assert reloaded.base_chain_len == 1
        assert len(reloaded.chain) == 3

    def test_sha256_disk_invariant_across_qcow2_backing_path_rebase(self, tmp_path):
        """Rewriting a qcow2 overlay's installation-specific backing path in cluster 0
        must not change its portable digest, while changing data clusters must."""
        import struct

        from quicksand_core.qemu.image_resolver import _sha256_disk

        def make_qcow2_overlay(backing_path: bytes, payload: bytes) -> bytes:
            cluster_bits = 12  # 4096-byte clusters
            cluster_size = 1 << cluster_bits
            hdr = bytearray(cluster_size)
            hdr[0:4] = b"QFI\xfb"
            struct.pack_into(">I", hdr, 4, 3)  # version 3
            struct.pack_into(">Q", hdr, 8, 104)  # backing_file_offset
            struct.pack_into(">I", hdr, 16, len(backing_path))
            struct.pack_into(">I", hdr, 20, cluster_bits)
            struct.pack_into(">Q", hdr, 24, 1024 * 1024)  # virtual size
            hdr[104 : 104 + len(backing_path)] = backing_path
            return bytes(hdr) + payload

        ov_a = tmp_path / "venv_a.qcow2"
        ov_b = tmp_path / "venv_b.qcow2"
        ov_c = tmp_path / "modified.qcow2"
        ov_a.write_bytes(make_qcow2_overlay(b"/venv/a/ubuntu.qcow2", b"cluster1-data"))
        ov_b.write_bytes(
            make_qcow2_overlay(b"/different/very/long/venv/b/ubuntu.qcow2", b"cluster1-data")
        )
        ov_c.write_bytes(make_qcow2_overlay(b"/venv/a/ubuntu.qcow2", b"cluster1-CHANGED"))

        assert _sha256_disk(ov_a) == _sha256_disk(ov_b)
        assert _sha256_disk(ov_a) != _sha256_disk(ov_c)

    def test_explicit_relative_local_image_beats_same_named_save(
        self, home, workspace, monkeypatch
    ):
        """Sandbox(image='./tool') must resolve the explicit local image directory
        even if a save named 'tool' exists in .quicksand/sandboxes/tool."""
        local_tool = workspace / "tool"
        local_tool.mkdir(parents=True)
        (local_tool / FilePatterns.LOCAL_IMAGE_QCOW2).write_bytes(b"qcow2")
        (local_tool / "image.kernel").write_bytes(b"kernel")
        (local_tool / "image.initrd").write_bytes(b"initrd")
        (local_tool / FilePatterns.MANIFEST).write_text(
            json.dumps(
                LocalImageManifest(
                    version=LOCAL_IMAGE_VERSION,
                    name="tool",
                    source="python:3.12",
                    arch=HOST_ARCH,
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

    def test_resolve_save_parent_falls_back_when_workspace_image_is_corrupt(self, home, workspace):
        """An invalid/newer manifest on a same-named workspace image must not block
        falling back to the save's valid recorded base_path."""
        from quicksand_core.qemu.image_resolver import _sha256_disk

        real_base = _write_local_image(home / "custom-ws", "app")
        # Same-named workspace image with unsupported future manifest version (raises ValueError).
        corrupt = workspace / ".quicksand" / "images" / "app"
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

        save_dir = workspace / ".quicksand" / "sandboxes" / "my-save"
        (save_dir / FilePatterns.OVERLAYS_DIR).mkdir(parents=True)
        (save_dir / FilePatterns.OVERLAYS_DIR / "0.qcow2").write_bytes(b"ov")
        digest = _sha256_disk(real_base / FilePatterns.LOCAL_IMAGE_QCOW2)
        (save_dir / FilePatterns.MANIFEST).write_text(
            SaveManifest(
                version=SAVE_VERSION,
                config=SandboxConfig(image="app"),
                arch=HOST_ARCH,
                base_sha256=digest,
                base_layer_sha256s=[digest],
                base_source="local",
                base_path=str(real_base),
            ).model_dump_json()
        )

        resolved = ImageResolver().resolve("my-save")
        assert resolved.chain[0] == real_base / FilePatterns.LOCAL_IMAGE_QCOW2

    def test_clean_named_refuses_symlinked_store_and_unmanaged_dirs(
        self, home, workspace, monkeypatch
    ):
        """clean_named must refuse symlinked store dirs and skip unmanaged dirs."""
        from quicksand.cli import clean as clean_cli

        outside = workspace / "outside"
        victim = outside / "victim"
        victim.mkdir(parents=True)
        (victim / "important.txt").write_text("keep")

        qs_dir = workspace / ".quicksand"
        qs_dir.mkdir(parents=True)
        (qs_dir / "images").symlink_to(outside, target_is_directory=True)

        monkeypatch.setattr(clean_cli, "LOCAL_DIR", qs_dir)
        monkeypatch.setattr(clean_cli, "GLOBAL_DIR", home / ".quicksand")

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
        must be refused so a cloned repo cannot read arbitrary host files."""
        import struct

        img_dir = _write_local_image(workspace, "evil-backing")
        qcow2 = img_dir / FilePatterns.LOCAL_IMAGE_QCOW2
        hdr = bytearray(128)
        hdr[0:4] = b"QFI\xfb"
        struct.pack_into(">I", hdr, 4, 3)
        struct.pack_into(">Q", hdr, 8, 104)  # backing_file_offset
        struct.pack_into(">I", hdr, 16, 12)  # backing_file_size
        qcow2.write_bytes(bytes(hdr))
        with pytest.raises(ValueError, match="must be standalone"):
            ImageResolver().resolve("evil-backing")

        img_dir2 = _write_local_image(workspace, "evil-datafile")
        qcow2_2 = img_dir2 / FilePatterns.LOCAL_IMAGE_QCOW2
        hdr2 = bytearray(128)
        hdr2[0:4] = b"QFI\xfb"
        struct.pack_into(">I", hdr2, 4, 3)
        struct.pack_into(">Q", hdr2, 72, 1 << 2)  # external data_file bit
        qcow2_2.write_bytes(bytes(hdr2))
        with pytest.raises(ValueError, match="external qcow2 data_file"):
            ImageResolver().resolve("evil-datafile")

    def test_save_overlays_sorted_numerically_past_10_layers(self, home, workspace):
        """Saves with 11+ layers must restore in numeric order (0..10), not
        lexicographic order (0, 1, 10, 2, ...)."""
        from quicksand_core.qemu.image_resolver import _sha256_disk

        img_dir = _write_local_image(workspace, "base11")
        digest = _sha256_disk(img_dir / FilePatterns.LOCAL_IMAGE_QCOW2)
        save_dir = workspace / ".quicksand" / "sandboxes" / "deep-save"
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
                base_layer_sha256s=[digest],
                base_source="local",
                base_path=str(img_dir),
            ).model_dump_json()
        )
        resolved = ImageResolver().resolve("deep-save")
        overlay_names = [p.name for p in resolved.chain[1:]]
        assert overlay_names == [f"{i}.qcow2" for i in range(12)]
