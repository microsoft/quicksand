"""Hatch build hook to compile and bundle the static quicksand-net Go binary."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface
from quicksand_build_tools import BinaryBundler

_LICENSE_PREFIXES = ("LICENSE", "COPYING", "NOTICE", "PATENTS")


def _detect_windows_native_arch() -> str:
    """Return the native Windows CPU architecture even when running under x64 emulation."""
    try:
        import winreg

        key = winreg.OpenKey(  # ty: ignore[unresolved-attribute]
            winreg.HKEY_LOCAL_MACHINE,  # ty: ignore[unresolved-attribute]
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        )
        try:
            native, _ = winreg.QueryValueEx(key, "PROCESSOR_ARCHITECTURE")  # ty: ignore[unresolved-attribute]
        finally:
            winreg.CloseKey(key)  # ty: ignore[unresolved-attribute]
        return str(native).lower()
    except Exception:
        return platform.machine().lower()


def _target_goos_goarch() -> tuple[str, str]:
    """Return ``(GOOS, GOARCH)`` matching the platform wheel tag."""
    if sys.platform == "darwin":
        goos = "darwin"
        machine = platform.machine().lower()
    elif sys.platform == "linux":
        goos = "linux"
        machine = platform.machine().lower()
    elif sys.platform == "win32":
        goos = "windows"
        machine = _detect_windows_native_arch()
    else:
        raise RuntimeError(f"Unsupported build platform for quicksand-net: {sys.platform}")

    if machine in ("arm64", "aarch64"):
        return goos, "arm64"
    if machine in ("x86_64", "amd64", "x64"):
        return goos, "amd64"
    raise RuntimeError(f"Unsupported CPU architecture for quicksand-net: {machine!r}")


def _detect_spdx_hint(license_dir: Path) -> str:
    """Infer a short SPDX license identifier from the module's bundled LICENSE file."""
    for candidate in sorted(license_dir.iterdir()):
        if not candidate.is_file():
            continue
        text = candidate.read_text(encoding="utf-8", errors="replace")[:4000]
        if "Apache License" in text and "Version 2.0" in text:
            return "Apache-2.0"
        if "Redistribution and use in source and binary forms" in text:
            if "Neither the name of" in text or "names of its contributors" in text:
                return "BSD-3-Clause"
            return "BSD-2-Clause"
        if "Permission is hereby granted, free of charge" in text:
            return "MIT"
    return "See bundled license file"


def _copy_license_files(src_dir: Path, dst_dir: Path) -> list[Path]:
    """Copy top-level license/notice/patent files from ``src_dir`` into ``dst_dir``."""
    copied: list[Path] = []
    if not src_dir.is_dir():
        return copied
    for entry in sorted(src_dir.iterdir()):
        if not entry.is_file():
            continue
        upper = entry.name.upper()
        if any(
            upper == prefix or upper.startswith((f"{prefix}.", f"{prefix}-"))
            for prefix in _LICENSE_PREFIXES
        ):
            dst_dir.mkdir(parents=True, exist_ok=True)
            target = dst_dir / entry.name
            shutil.copy2(entry, target)
            copied.append(target)
    return copied


def _collect_go_licenses(
    go_bin: str,
    root: Path,
    licenses_dir: Path,
    envs: list[dict[str, str]],
) -> None:
    """Bundle Go stdlib and compiled third-party module licenses plus SOURCES.md."""
    if licenses_dir.exists():
        shutil.rmtree(licenses_dir)
    licenses_dir.mkdir(parents=True, exist_ok=True)

    rows: list[tuple[str, str, str, str]] = []
    primary_env = envs[0]

    goroot = subprocess.run(
        [go_bin, "env", "GOROOT"],
        cwd=root,
        env=primary_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    ).stdout.strip()
    go_ver_out = subprocess.run(
        [go_bin, "version"],
        cwd=root,
        env=primary_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    ).stdout.strip()
    go_ver = go_ver_out.split()[2] if len(go_ver_out.split()) >= 3 else go_ver_out

    go_lic_dir = licenses_dir / "go"
    copied_go = _copy_license_files(Path(goroot), go_lic_dir)
    if not copied_go:
        raise RuntimeError(
            f"Could not find Go standard library LICENSE files under GOROOT={goroot}"
        )
    rows.append(("Go", go_ver, _detect_spdx_hint(go_lic_dir), "https://go.dev/dl/"))

    decoder = json.JSONDecoder()
    modules: dict[str, tuple[str, Path]] = {}
    for env in envs:
        deps_out = subprocess.run(
            [go_bin, "list", "-deps", "-json", "./cmd/quicksand-net"],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        ).stdout
        idx = 0
        while idx < len(deps_out):
            while idx < len(deps_out) and deps_out[idx].isspace():
                idx += 1
            if idx >= len(deps_out):
                break
            pkg, idx = decoder.raw_decode(deps_out, idx)
            mod = pkg.get("Module")
            if not mod or mod.get("Main"):
                continue
            mod_path = mod.get("Path")
            mod_dir = mod.get("Dir")
            mod_ver = mod.get("Version", "")
            if mod_path and mod_dir and mod_path not in modules:
                modules[mod_path] = (mod_ver, Path(mod_dir))

    for mod_path in sorted(modules):
        mod_ver, mod_dir = modules[mod_path]
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", mod_path)
        dst_dir = licenses_dir / safe_name
        copied = _copy_license_files(mod_dir, dst_dir)
        if not copied:
            raise RuntimeError(
                f"No LICENSE/COPYING/NOTICE files found in Go module {mod_path} ({mod_dir})"
            )
        spdx = _detect_spdx_hint(dst_dir)
        source_url = (
            f"https://pkg.go.dev/{mod_path}@{mod_ver}"
            if mod_ver
            else f"https://pkg.go.dev/{mod_path}"
        )
        rows.append((mod_path, mod_ver or "unknown", spdx, source_url))

    lines = [
        "# Third-Party Licenses",
        "",
        "The `quicksand-net` binary statically links the Go runtime/standard library and",
        "third-party Go modules listed below. Full license and notice texts are bundled",
        "in subdirectories alongside this file.",
        "",
        "| Component | Version | License | Source |",
        "| --- | --- | --- | --- |",
    ]
    for name, ver, lic, src in rows:
        lines.append(f"| {name} | {ver} | {lic} | {src} |")
    lines.append("")
    (licenses_dir / "SOURCES.md").write_text("\n".join(lines), encoding="utf-8")


def _parse_macos_binary_info(binary: Path) -> tuple[str, tuple[int, int]]:
    """Inspect a macOS Mach-O binary (thin or universal2) for arch and minimum OS version."""
    archs = (
        subprocess.run(
            ["lipo", "-archs", str(binary)],
            capture_output=True,
            text=True,
            check=True,
        )
        .stdout.strip()
        .split()
    )
    arch_set = set(archs)
    if arch_set == {"arm64", "x86_64"}:
        wheel_arch = "universal2"
    elif len(archs) == 1 and archs[0] in ("arm64", "x86_64"):
        wheel_arch = archs[0]
    else:
        raise RuntimeError(f"Unexpected Mach-O architectures for {binary}: {archs!r}")

    eff_minos: tuple[int, int] | None = None
    for slice_arch in archs:
        otool_out = subprocess.run(
            ["otool", "-l", "-arch", slice_arch, str(binary)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        minos_match = re.search(
            r"cmd LC_BUILD_VERSION\b.*?\bminos\s+(\d+)\.(\d+)",
            otool_out,
            re.DOTALL,
        )
        if not minos_match:
            minos_match = re.search(
                r"cmd LC_VERSION_MIN_MACOSX\b.*?\bversion\s+(\d+)\.(\d+)",
                otool_out,
                re.DOTALL,
            )
        if not minos_match:
            raise RuntimeError(
                f"Could not determine macOS deployment target (LC_BUILD_VERSION minos) "
                f"for slice {slice_arch} of {binary}"
            )
        slice_minos = (int(minos_match.group(1)), int(minos_match.group(2)))
        eff_minos = slice_minos if eff_minos is None else max(eff_minos, slice_minos)

    assert eff_minos is not None
    return wheel_arch, eff_minos


def _adjust_macos_wheel_tag(binary: Path, build_data: dict) -> None:
    """Ensure the macOS wheel tag reflects the built Mach-O arch and deployment floor."""
    arch, minos = _parse_macos_binary_info(binary)
    tag = build_data.get("tag", "")
    match = re.fullmatch(r"py3-none-macosx_(\d+)_(\d+)_(\w+)", tag)
    if match:
        tag_ver = (int(match.group(1)), int(match.group(2)))
        eff_ver = max(tag_ver, minos)
    else:
        eff_ver = minos
    build_data["tag"] = f"py3-none-macosx_{eff_ver[0]}_{eff_ver[1]}_{arch}"


_ELF_ARCH_BY_MACHINE = {
    62: "x86_64",  # EM_X86_64
    183: "aarch64",  # EM_AARCH64
}
_GOARCH_TO_ELF_ARCH = {
    "amd64": "x86_64",
    "arm64": "aarch64",
}
_PT_LOAD = 1
_PT_DYNAMIC = 2
_PT_INTERP = 3


def _verify_static_linux_elf(binary: Path, expected_goarch: str) -> str:
    """Verify ``binary`` is a purely static Linux ELF64 executable and return its wheel arch."""
    data = binary.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise RuntimeError(f"Expected ELF binary at {binary}")
    ei_class, ei_data = data[4], data[5]
    if ei_class != 2 or ei_data != 1:
        raise RuntimeError(
            f"Expected little-endian ELF64 binary at {binary} (class={ei_class}, data={ei_data})"
        )
    e_machine = struct.unpack_from("<H", data, 18)[0]
    elf_arch = _ELF_ARCH_BY_MACHINE.get(e_machine)
    expected_arch = _GOARCH_TO_ELF_ARCH.get(expected_goarch)
    if elf_arch is None or elf_arch != expected_arch:
        raise RuntimeError(
            f"ELF machine {e_machine} ({elf_arch!r}) does not match GOARCH={expected_goarch!r}"
        )

    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    if e_phnum == 0 or e_phentsize < 4:
        raise RuntimeError(f"ELF binary at {binary} has no program headers")

    has_load = False
    for idx in range(e_phnum):
        offset = e_phoff + idx * e_phentsize
        if offset + 4 > len(data):
            raise RuntimeError(f"Truncated ELF program header table in {binary}")
        p_type = struct.unpack_from("<I", data, offset)[0]
        if p_type == _PT_INTERP:
            raise RuntimeError(
                f"Expected static CGO_ENABLED=0 binary at {binary}, found PT_INTERP dynamic linker"
            )
        if p_type == _PT_DYNAMIC:
            raise RuntimeError(
                f"Expected static CGO_ENABLED=0 binary at {binary}, found PT_DYNAMIC section"
            )
        if p_type == _PT_LOAD:
            has_load = True
    if not has_load:
        raise RuntimeError(f"ELF binary at {binary} has no PT_LOAD segments")
    return elf_arch


def _adjust_linux_wheel_tag(binary: Path, goarch: str, build_data: dict) -> None:
    """Tag static Linux wheels for both glibc (manylinux) and musl (musllinux / Alpine)."""
    elf_arch = _verify_static_linux_elf(binary, goarch)
    build_data["tag"] = f"py3-none-manylinux_2_17_{elf_arch}.musllinux_1_1_{elf_arch}"


class CustomBuildHook(BuildHookInterface):
    """Build the Go userspace network stack binary and mark the wheel platform-specific."""

    def initialize(self, version: str, build_data: dict) -> None:
        if self.target_name != "wheel" or version == "editable":
            return

        go_bin = shutil.which("go")
        if not go_bin:
            raise RuntimeError(
                "Go toolchain not found on PATH; install Go to build the quicksand-net wheel."
            )

        goos, goarch = _target_goos_goarch()
        root = Path(self.root)
        bin_dir = root / "quicksand_net" / "bin"
        if bin_dir.exists():
            shutil.rmtree(bin_dir)
        bin_dir.mkdir(parents=True, exist_ok=True)
        licenses_dir = root / "quicksand_net" / "licenses"

        binary_name = "quicksand-net.exe" if goos == "windows" else "quicksand-net"
        dest = bin_dir / binary_name

        env = {
            **os.environ,
            "CGO_ENABLED": "0",
            "GOOS": goos,
            "GOARCH": goarch,
            "GOTOOLCHAIN": "auto",
        }
        license_envs: list[dict[str, str]]
        if goos == "darwin":
            # Build a universal2 Mach-O binary combining darwin/arm64 and
            # darwin/amd64 so both Apple Silicon and Intel macOS hosts are
            # supported from a single macOS release wheel.
            arm64_slice = bin_dir / f".{binary_name}.arm64"
            amd64_slice = bin_dir / f".{binary_name}.amd64"
            license_envs = [{**env, "GOARCH": "arm64"}, {**env, "GOARCH": "amd64"}]
            try:
                for slice_arch, slice_path in (("arm64", arm64_slice), ("amd64", amd64_slice)):
                    self.app.display_info(
                        f"Building {binary_name} (darwin/{slice_arch}, CGO_ENABLED=0)..."
                    )
                    subprocess.run(
                        [
                            go_bin,
                            "build",
                            "-trimpath",
                            "-ldflags=-s -w",
                            "-o",
                            str(slice_path),
                            "./cmd/quicksand-net",
                        ],
                        cwd=root,
                        env={**env, "GOARCH": slice_arch},
                        check=True,
                    )
                subprocess.run(
                    ["lipo", "-create", "-output", str(dest), str(arm64_slice), str(amd64_slice)],
                    check=True,
                )
            finally:
                for slice_path in (arm64_slice, amd64_slice):
                    if slice_path.exists():
                        slice_path.unlink()
        else:
            license_envs = [env]
            self.app.display_info(f"Building {binary_name} ({goos}/{goarch}, CGO_ENABLED=0)...")
            subprocess.run(
                [
                    go_bin,
                    "build",
                    "-trimpath",
                    "-ldflags=-s -w",
                    "-o",
                    str(dest),
                    "./cmd/quicksand-net",
                ],
                cwd=root,
                env=env,
                check=True,
            )

        self.app.display_info("Collecting third-party Go licenses...")
        _collect_go_licenses(go_bin, root, licenses_dir, license_envs)

        bundler = BinaryBundler(self.app)
        bundler.make_executable(bin_dir)
        bundler.force_include_bin_dir(bin_dir, root, build_data)
        bundler.force_include_bin_dir(licenses_dir, root, build_data)
        bundler.set_platform_wheel_tag(build_data, bin_dir=bin_dir)

        if goos == "darwin":
            _adjust_macos_wheel_tag(dest, build_data)
            self.app.display_info(f"Adjusted macOS wheel tag from Mach-O: {build_data['tag']}")
        elif goos == "linux":
            _adjust_linux_wheel_tag(dest, goarch, build_data)
            self.app.display_info(f"Set static Linux wheel tag: {build_data['tag']}")
