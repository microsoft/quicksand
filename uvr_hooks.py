"""UVR release hooks for quicksand."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

from uv_release.dependencies.release.plan import Plan
from uv_release.dependencies.shared.hooks import Hooks as ReleaseHook

# Canonical runner per architecture — retag only runs on these.
# All image packages build via Docker on hosted Linux x64 and arm64 runners.
RETAG_RUNNERS: list[list[str]] = [
    ["ubuntu-24.04"],
    ["ubuntu-24.04-arm"],
]

_WHEEL_RE = re.compile(
    r"^(?P<name>.+?)-(?P<version>.+?)-(?P<python>\w+)-(?P<abi>\w+)-(?P<platform>.+)\.whl$"
)
_ARCH_RE = re.compile(r"(?:x86_64|aarch64|arm64|amd64)$")

# Architecture -> all platform tags the wheel should be available for.
_ARCH_TARGETS: dict[str, list[str]] = {
    "x86_64": ["manylinux_2_17_x86_64", "macosx_10_13_x86_64", "win_amd64"],
    "amd64": ["manylinux_2_17_x86_64", "macosx_10_13_x86_64", "win_amd64"],
    "aarch64": ["manylinux_2_17_aarch64", "macosx_11_0_arm64", "win_arm64"],
    "arm64": ["manylinux_2_17_aarch64", "macosx_11_0_arm64", "win_arm64"],
}

# Packages that are natively built per-platform (not retagged).
_SKIP = {"quicksand_qemu", "quicksand_net"}


def _retag_wheels(dist: Path) -> None:
    """Rebuild each image wheel under every supported host platform tag.

    Uses ``wheel tags`` rather than copying the file byte-for-byte. PyPI
    rejects any upload whose content digest matches an already-published
    file, so identical copies under different filenames can never all be
    published — rewriting the WHEEL tag gives each variant a unique digest.
    """
    import sys

    for whl in sorted(dist.glob("*.whl")):
        m = _WHEEL_RE.match(whl.name)
        if not m:
            continue
        parts = m.groupdict()
        if parts["name"] in _SKIP:
            continue
        arch_m = _ARCH_RE.search(parts["platform"])
        if not arch_m:
            continue

        for target in _ARCH_TARGETS[arch_m.group()]:
            if target == parts["platform"]:
                continue
            new_name = f"{parts['name']}-{parts['version']}-py3-none-{target}.whl"
            dest = dist / new_name
            if dest.exists():
                continue
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "wheel",
                    "tags",
                    "--platform-tag",
                    target,
                    str(whl),
                ],
                check=True,
                capture_output=True,
            )
            print(f"  {whl.name} -> {new_name}")


# PyPI per-file size limit (100 MiB). Larger images belong on ghcr.io, not PyPI.
_PYPI_MAX_SIZE = 100 * 1024 * 1024


def _validate_wheel_sizes(dist: Path, *, max_bytes: int = _PYPI_MAX_SIZE) -> None:
    """Report built wheel sizes and fail before release publication if any exceed *max_bytes*."""
    oversized: list[tuple[str, int]] = []
    for whl in sorted(dist.glob("*.whl")):
        size = whl.stat().st_size
        print(f"  {whl.name}: {size / (1024 * 1024):.1f} MiB")
        if size >= max_bytes:
            oversized.append((whl.name, size))
    if oversized:
        details = ", ".join(f"{name} ({sz / (1024 * 1024):.1f} MiB)" for name, sz in oversized)
        limit_mib = max_bytes / (1024 * 1024)
        raise RuntimeError(
            f"Release wheel(s) exceed PyPI per-file limit ({limit_mib:.0f} MiB): {details}. "
            "Publish >100 MB images to ghcr.io as pure-Python wrapper packages instead of "
            "bundling disks in PyPI wheels."
        )


# Packages whose changes require integration tests.
_TEST_PACKAGES = {
    "quicksand",
    "quicksand-ubuntu",
    "quicksand-alpine",
    "quicksand-core",
    "quicksand-kernel",
    "quicksand-net",
    "quicksand-qemu",
    "quicksand-smb",
}

# Packages that bundle GPL/LGPL or third-party binary artifacts checked by verify_licenses.py.
_LICENSE_VERIFIED_PACKAGES = {"quicksand-qemu", "quicksand-kernel", "quicksand-net"}

# Pure-Python packages backed by multi-arch GHCR OCI images built in release.yml.
_OCI_IMAGE_PACKAGES = {
    "quicksand-alpine-desktop",
    "quicksand-ubuntu-desktop",
    "quicksand-agent",
    "quicksand-cua",
}

# Shared browser CA distrust inputs baked into the browser OCI images during build.
# Because these files live outside the contrib wrapper package directories, uvr's
# per-package path diff does not automatically mark the browser wrappers changed.
_OCI_BROWSER_TRUST_PATHS: tuple[str, ...] = (
    "packages/dev/quicksand-image-tools/quicksand_image_tools/browser_trust.py",
    "packages/dev/quicksand-image-tools/quicksand_image_tools/compromised_ca_certificates.json",
)
_OCI_BROWSER_TRUST_PACKAGES: tuple[str, ...] = (
    "quicksand-alpine-desktop",
    "quicksand-ubuntu-desktop",
    "quicksand-cua",
)


def _find_package_baseline_ref(root: Path, pkg_name: str) -> str | None:
    """Return the git baseline tag for *pkg_name* (matching uvr's diff anchor)."""
    import tomllib

    from packaging.version import InvalidVersion, Version

    pyproject = root / "packages" / "contrib" / pkg_name / "pyproject.toml"
    target_version: Version | None = None
    if pyproject.is_file():
        try:
            ver_str = str(
                tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["version"]
            )
            parsed = Version(ver_str)
            base = ver_str.split(".dev", 1)[0]
            target_version = Version(base) if parsed.is_devrelease else parsed
            baseline_tag = f"{pkg_name}/v{base}.dev0-base"
            probe = subprocess.run(
                ["git", "rev-parse", "--verify", "--quiet", f"refs/tags/{baseline_tag}"],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
            )
            if probe.returncode == 0 and probe.stdout.strip():
                return baseline_tag
        except (OSError, KeyError, ValueError, InvalidVersion):
            pass

    tags = subprocess.run(
        ["git", "tag", "--list", f"{pkg_name}/v*", "--merged", "HEAD"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if tags.returncode != 0:
        return None
    prefix = f"{pkg_name}/v"
    candidates: list[tuple[Version, str]] = []
    for raw_tag in tags.stdout.splitlines():
        tag = raw_tag.strip()
        if not tag or tag.endswith("-base") or not tag.startswith(prefix):
            continue
        try:
            parsed_tag = Version(tag[len(prefix) :])
        except InvalidVersion:
            continue
        if target_version is not None and parsed_tag >= target_version:
            continue
        candidates.append((parsed_tag, tag))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def _check_shared_oci_inputs(root: Path, changed: set[str]) -> None:
    """Fail if browser-trust inputs changed without releasing affected OCI packages."""
    probe = subprocess.run(
        ["git", "rev-parse", "--git-dir"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode != 0:
        return

    missing: list[tuple[str, list[str]]] = []
    for pkg in _OCI_BROWSER_TRUST_PACKAGES:
        if pkg in changed:
            continue
        baseline = _find_package_baseline_ref(root, pkg)
        if baseline is None:
            continue
        diff = subprocess.run(
            ["git", "diff", "--name-only", f"{baseline}..HEAD", "--", *_OCI_BROWSER_TRUST_PATHS],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        if diff.returncode != 0:
            continue
        touched = [line.strip() for line in diff.stdout.splitlines() if line.strip()]
        if touched:
            missing.append((pkg, touched))

    if missing:
        details = "; ".join(f"{pkg} ({', '.join(files)})" for pkg, files in missing)
        pkgs_arg = " ".join(pkg for pkg, _ in missing)
        raise RuntimeError(
            "Shared browser CA distrust inputs changed since the last release of "
            f"{details}, but those GHCR-backed packages are not in the release plan. "
            f"Include them in the release (e.g. bump them or pass --packages {pkgs_arg})."
        )


class Hooks(ReleaseHook):
    def post_plan(self, root: Path, command: str, plan: Plan) -> Plan:
        """Customize the release plan."""
        changed = {r.name for r in plan.releases}
        _check_shared_oci_inputs(root, changed)
        if "test" not in plan.skip and not (changed & _TEST_PACKAGES):
            plan.skip.append("test")
        if "verify-licenses" not in plan.skip and not (changed & _LICENSE_VERIFIED_PACKAGES):
            plan.skip.append("verify-licenses")
        if "publish-oci" not in plan.skip and not (changed & _OCI_IMAGE_PACKAGES):
            for job_name in ("plan-oci", "build-oci", "publish-oci"):
                if job_name not in plan.skip:
                    plan.skip.append(job_name)

        # Inject a platform-filter command after dep downloads.  uv
        # incorrectly picks linux_aarch64 over macosx_arm64 from find-links
        # when both are present, so we remove non-native wheels after download.
        from uv_release.commands import ShellCommand

        new_jobs = []
        for job in plan.jobs:
            if job.name == "build":
                new_cmds = []
                for cmd in job.commands:
                    new_cmds.append(cmd)
                    if getattr(cmd, "type", None) == "download_wheels":
                        new_cmds.append(
                            ShellCommand(
                                label="Remove non-native wheels from deps",
                                check=False,
                                args=[
                                    "python",
                                    "scripts/ci/filter_deps_platform.py",
                                    "deps",
                                ],
                            )
                        )
                job = job.model_copy(update={"commands": new_cmds})
            new_jobs.append(job)
        plan = plan.model_copy(update={"jobs": new_jobs})

        return plan

    def ensure_gh(self) -> None:
        """Ensure gh CLI is available (not pre-installed on all runners)."""
        import platform

        if shutil.which("gh"):
            return
        system = platform.system().lower()
        if system == "linux":
            print("Installing gh CLI...")
            install_cmd = (
                "curl -fsSL https://cli.github.com/packages/"
                "githubcli-archive-keyring.gpg"
                " | sudo dd of=/usr/share/keyrings/"
                "githubcli-archive-keyring.gpg"
                " && echo 'deb [arch=amd64 signed-by="
                "/usr/share/keyrings/githubcli-archive-keyring.gpg]"
                " https://cli.github.com/packages stable main'"
                " | sudo tee /etc/apt/sources.list.d/github-cli.list"
                " > /dev/null"
                " && sudo apt-get update -qq"
                " && sudo apt-get install -y -qq gh"
            )
            subprocess.run(["bash", "-c", install_cmd], check=True)
        elif system == "windows":
            self._install_gh_windows()

    def _install_gh_windows(self) -> None:
        """Install gh CLI on Windows via zip download."""
        import os
        import platform
        import urllib.request
        import zipfile

        print("Installing gh CLI for Windows...")
        machine = platform.machine().lower()
        arch = "arm64" if machine in ("arm64", "aarch64") else "amd64"
        url = f"https://github.com/cli/cli/releases/download/v2.74.0/gh_2.74.0_windows_{arch}.zip"
        zip_path = Path("gh_cli.zip")
        gh_dir = Path("gh_cli")
        try:
            urllib.request.urlretrieve(url, zip_path)
            with zipfile.ZipFile(zip_path, "r") as zf:
                zf.extractall(gh_dir)
            zip_path.unlink(missing_ok=True)
            for candidate in gh_dir.rglob("gh.exe"):
                os.environ["PATH"] = str(candidate.parent) + os.pathsep + os.environ.get("PATH", "")
                print(f"Installed gh CLI: {candidate}")
                return
            print("Warning: gh.exe not found in zip archive")
        except Exception as e:
            print(f"Warning: failed to install gh CLI: {e}")

    def pre_build(self) -> None:
        """Ensure gh CLI is available before building (needed by some runners)."""
        self.ensure_gh()

    def retag(self) -> None:
        """Validate wheel sizes and retag platform-specific wheels for cross-OS distribution."""
        import json
        import os

        dist = Path("dist")
        if dist.is_dir():
            print("Checking built wheel sizes against PyPI per-file limit...")
            _validate_wheel_sizes(dist)

        runner_json = os.environ.get("UVR_RUNNER")
        if not runner_json:
            return
        runner = json.loads(runner_json)
        if runner not in RETAG_RUNNERS:
            return
        print(f"Retagging wheels for cross-platform (runner: {runner})")
        _retag_wheels(dist)

        if dist.is_dir():
            print("Verifying final wheel sizes against PyPI per-file limit...")
            _validate_wheel_sizes(dist)

    def post_build(self) -> None:
        """Local builds — delegate to retag."""
        self.retag()
