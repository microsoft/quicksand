"""Hatch build hook to compile and bundle the static quicksand-net Go binary."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface
from quicksand_build_tools import BinaryBundler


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

        root = Path(self.root)
        bin_dir = root / "quicksand_net" / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)

        binary_name = "quicksand-net.exe" if sys.platform == "win32" else "quicksand-net"
        dest = bin_dir / binary_name

        env = {**os.environ, "CGO_ENABLED": "0", "GOTOOLCHAIN": "auto"}
        self.app.display_info(f"Building {binary_name} with CGO_ENABLED=0...")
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

        bundler = BinaryBundler(self.app)
        bundler.make_executable(bin_dir)
        bundler.force_include_bin_dir(bin_dir, root, build_data)
        bundler.set_platform_wheel_tag(build_data, bin_dir=bin_dir)
