"""Build and publish Quicksand's large (>100 MB) multi-arch OCI images to GHCR.

Images that exceed PyPI's 100 MB wheel limit live under ``images/<name>/`` and
are published as multi-arch (``linux/amd64``, ``linux/arm64``) OCI images at
``ghcr.io/microsoft/quicksand/<name>``.

Subcommands:
    build         Build a single-arch image (push-by-digest for CI or --load locally).
    merge         Combine per-arch digests into a multi-arch OCI manifest list.
    resolve-plan  Extract OCI version/stability/tags from a uvr release plan JSON.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import TypedDict

from packaging.version import InvalidVersion, Version

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REGISTRY = "ghcr.io/microsoft/quicksand"
REPO_SOURCE_URL = "https://github.com/microsoft/quicksand"

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_PYTHON_INDEX_VARIABLES = (
    "PIP_INDEX_URL",
    "PIP_EXTRA_INDEX_URL",
    "UV_DEFAULT_INDEX",
    "UV_INDEX",
    "UV_INDEX_URL",
    "UV_EXTRA_INDEX_URL",
)


@dataclasses.dataclass(frozen=True)
class OciImageSpec:
    """Build specification for a GHCR-published Quicksand OCI image."""

    name: str
    context_dir: str
    description: str
    browser_ca_distrust: str | None = None
    forward_python_indexes: bool = False


OCI_IMAGES: dict[str, OciImageSpec] = {
    "alpine-desktop": OciImageSpec(
        name="alpine-desktop",
        context_dir="images/alpine-desktop",
        description="Minimal Alpine Linux 3.23 desktop VM (Xfce4 + Chromium) for Quicksand",
        browser_ca_distrust="chromium",
    ),
    "ubuntu-desktop": OciImageSpec(
        name="ubuntu-desktop",
        context_dir="images/ubuntu-desktop",
        description="Ubuntu 24.04 desktop VM (Xfce4 + Firefox ESR) for Quicksand",
        browser_ca_distrust="firefox",
    ),
    "agent": OciImageSpec(
        name="agent",
        context_dir="images/agent",
        description="Ubuntu 24.04 Python 3.12 agent VM for Quicksand",
        forward_python_indexes=True,
    ),
    "cua": OciImageSpec(
        name="cua",
        context_dir="images/cua",
        description=(
            "Ubuntu 24.04 browser automation (CUA) VM with Playwright and Chromium for Quicksand"
        ),
        browser_ca_distrust="chromium",
        forward_python_indexes=True,
    ),
}


def _extra_context_files(spec: OciImageSpec) -> dict[str, bytes]:
    """Return generated build-context files (browser CA distrust policies) for *spec*."""
    if spec.browser_ca_distrust is None:
        return {}
    from quicksand_image_tools.browser_trust import (
        chromium_ca_distrust_files,
        firefox_ca_distrust_files,
    )

    if spec.browser_ca_distrust == "chromium":
        return chromium_ca_distrust_files()
    if spec.browser_ca_distrust == "firefox":
        return firefox_ca_distrust_files()
    raise ValueError(f"Unsupported browser_ca_distrust value: {spec.browser_ca_distrust!r}")


def stage_context(name: str, dest: Path, *, repo_root: Path = REPO_ROOT) -> Path:
    """Copy ``images/<name>/`` and any generated policy files into *dest*."""
    spec = OCI_IMAGES[name]
    src = repo_root / spec.context_dir
    if not (src / "Dockerfile").is_file():
        raise FileNotFoundError(f"Dockerfile not found at {src / 'Dockerfile'}")

    shutil.copytree(src, dest, dirs_exist_ok=True)
    for rel_path, content in _extra_context_files(spec).items():
        target = dest / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return dest


def write_python_index_secret(tmpdir: Path) -> Path | None:
    """Write configured host Python index variables to a 0600 BuildKit secret file."""
    lines = [
        f"export {var}={shlex.quote(os.environ[var])}"
        for var in _PYTHON_INDEX_VARIABLES
        if os.environ.get(var)
    ]
    if not lines:
        return None
    secret_path = tmpdir / "python_indexes.env"
    secret_path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    secret_path.chmod(0o600)
    return secret_path


def build_image_oci(
    *,
    name: str,
    platform: str,
    registry: str = DEFAULT_REGISTRY,
    push_by_digest: bool = False,
    digest_file: Path | None = None,
    load: bool = False,
    tags: list[str] | None = None,
    revision: str | None = None,
    version: str | None = None,
    repo_root: Path = REPO_ROOT,
) -> str | None:
    """Build a single-platform OCI image via ``docker buildx build``.

    Returns the pushed manifest digest when *push_by_digest* is True.
    """
    if name not in OCI_IMAGES:
        raise ValueError(f"Unknown OCI image {name!r}; expected one of {sorted(OCI_IMAGES)}")
    if push_by_digest and load:
        raise ValueError("Cannot pass both --push-by-digest and --load")

    spec = OCI_IMAGES[name]
    image_repo = f"{registry.strip().rstrip('/').lower()}/{name}"

    with tempfile.TemporaryDirectory(prefix=f"quicksand-oci-{name}-") as tmp:
        tmp_path = Path(tmp)
        ctx_dir = tmp_path / "context"
        stage_context(name, ctx_dir, repo_root=repo_root)

        cmd = [
            "docker",
            "buildx",
            "build",
            "--platform",
            platform,
            "--label",
            f"org.opencontainers.image.source={REPO_SOURCE_URL}",
            "--label",
            f"org.opencontainers.image.description={spec.description}",
            "--label",
            "org.opencontainers.image.licenses=MIT",
            "--label",
            f"org.opencontainers.image.title=quicksand/{name}",
        ]
        if revision:
            cmd.extend(["--label", f"org.opencontainers.image.revision={revision}"])
        if version:
            cmd.extend(["--label", f"org.opencontainers.image.version={version}"])

        if spec.forward_python_indexes:
            secret_path = write_python_index_secret(tmp_path)
            if secret_path is not None:
                cmd.extend(["--secret", f"id=python_indexes,src={secret_path}"])

        metadata_file = tmp_path / "metadata.json"
        if push_by_digest:
            cmd.extend(
                [
                    "--output",
                    f"type=image,name={image_repo},push-by-digest=true,name-canonical=true,push=true",
                    "--metadata-file",
                    str(metadata_file),
                ]
            )
        else:
            for tag in tags or ["local"]:
                cmd.extend(["-t", f"{image_repo}:{tag}"])
            if load:
                cmd.append("--load")

        cmd.append(str(ctx_dir))
        print(f"Running: {' '.join(shlex.quote(arg) for arg in cmd)}", flush=True)
        subprocess.run(cmd, check=True)

        if not push_by_digest:
            return None

        metadata = json.loads(metadata_file.read_text(encoding="utf-8"))
        digest = metadata.get("containerimage.digest", "").strip()
        if not _DIGEST_RE.match(digest):
            raise RuntimeError(f"Unexpected containerimage.digest in buildx metadata: {digest!r}")
        if digest_file is not None:
            digest_file.parent.mkdir(parents=True, exist_ok=True)
            digest_file.write_text(f"{digest}\n", encoding="utf-8")
        return digest


def merge_image_digests(
    *,
    name: str,
    digest_dir: Path,
    tags: list[str],
    registry: str = DEFAULT_REGISTRY,
) -> list[str]:
    """Assemble a multi-arch OCI manifest list on *registry* from per-arch digest files."""
    if name not in OCI_IMAGES:
        raise ValueError(f"Unknown OCI image {name!r}; expected one of {sorted(OCI_IMAGES)}")
    if not tags:
        raise ValueError("At least one tag is required for merge")

    image_repo = f"{registry.strip().rstrip('/').lower()}/{name}"
    digest_files = sorted(digest_dir.glob(f"{name}-*.digest"))
    if not digest_files:
        raise FileNotFoundError(f"No digest files matching {name}-*.digest in {digest_dir}")

    sources: list[str] = []
    for path in digest_files:
        digest = path.read_text(encoding="utf-8").strip()
        if not _DIGEST_RE.match(digest):
            raise ValueError(f"Invalid digest {digest!r} in {path}")
        sources.append(f"{image_repo}@{digest}")

    cmd = ["docker", "buildx", "imagetools", "create"]
    for tag in tags:
        cmd.extend(["-t", f"{image_repo}:{tag}"])
    cmd.extend(sources)

    print(f"Running: {' '.join(shlex.quote(arg) for arg in cmd)}", flush=True)
    subprocess.run(cmd, check=True)
    return [f"{image_repo}:{tag}" for tag in tags]


class ReleasePlanResolution(TypedDict):
    version: str
    sha_tag: str
    is_stable: bool
    tags: list[str]
    images: list[str]


def resolve_release_plan(
    plan: dict,
    *,
    git_sha: str,
) -> ReleasePlanResolution:
    """Derive OCI image version, stability flag, and tags from a uvr release plan."""
    releases = plan.get("releases") or []
    short_sha = git_sha.strip()[:7] if git_sha.strip() else ""
    sha_tag = f"sha-{short_sha}" if short_sha else ""

    quick_sandbox_version: str | None = None
    is_stable = True
    for rel in releases:
        ver_str = str(rel.get("version", "")).strip()
        if rel.get("name") == "quick-sandbox" and ver_str:
            quick_sandbox_version = ver_str
        if ver_str:
            try:
                parsed = Version(ver_str)
                if parsed.is_prerelease or parsed.is_devrelease:
                    is_stable = False
            except InvalidVersion:
                is_stable = False

    tags: list[str] = []
    if quick_sandbox_version:
        tags.append(quick_sandbox_version)
    if sha_tag and sha_tag not in tags:
        tags.append(sha_tag)
    if is_stable:
        tags.append("latest")

    return {
        "version": quick_sandbox_version or sha_tag or "latest",
        "sha_tag": sha_tag,
        "is_stable": is_stable,
        "tags": tags,
        "images": sorted(OCI_IMAGES),
    }


def _cmd_build(args: argparse.Namespace) -> int:
    digest = build_image_oci(
        name=args.name,
        platform=args.platform,
        registry=args.registry,
        push_by_digest=args.push_by_digest,
        digest_file=Path(args.digest_file) if args.digest_file else None,
        load=args.load,
        tags=args.tag,
        revision=args.revision,
        version=args.version,
    )
    if digest:
        print(f"Pushed {args.name} ({args.platform}): {digest}")
    return 0


def _cmd_merge(args: argparse.Namespace) -> int:
    published = merge_image_digests(
        name=args.name,
        digest_dir=Path(args.digest_dir),
        tags=args.tag,
        registry=args.registry,
    )
    for ref in published:
        print(f"Published {ref}")
    return 0


def _cmd_resolve_plan(args: argparse.Namespace) -> int:
    raw_plan = args.plan_json if args.plan_json is not None else os.environ.get("UVR_PLAN", "{}")
    plan = json.loads(raw_plan)
    sha = args.sha if args.sha is not None else os.environ.get("GITHUB_SHA", "")
    resolved = resolve_release_plan(plan, git_sha=sha)

    if args.github_output:
        out_path = Path(args.github_output)
        with out_path.open("a", encoding="utf-8") as fh:
            fh.write(f"version={resolved['version']}\n")
            fh.write(f"sha_tag={resolved['sha_tag']}\n")
            fh.write(f"is_stable={'true' if resolved['is_stable'] else 'false'}\n")
            fh.write(f"tags={' '.join(resolved['tags'])}\n")
            fh.write(f"images_json={json.dumps(resolved['images'])}\n")
    else:
        print(json.dumps(resolved, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build and publish Quicksand GHCR OCI images.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_build = subparsers.add_parser("build", help="Build a single-platform OCI image")
    p_build.add_argument("--name", required=True, choices=sorted(OCI_IMAGES))
    p_build.add_argument("--platform", required=True, help="Target platform (e.g. linux/amd64)")
    p_build.add_argument("--registry", default=DEFAULT_REGISTRY)
    p_build.add_argument("--push-by-digest", action="store_true")
    p_build.add_argument("--digest-file", help="Path to write the pushed manifest digest")
    p_build.add_argument("--load", action="store_true", help="Load into local Docker daemon")
    p_build.add_argument("--tag", action="append", help="Tag for non-digest builds")
    p_build.add_argument("--revision", help="Git commit SHA for OCI revision label")
    p_build.add_argument("--version", help="Version string for OCI version label")
    p_build.set_defaults(func=_cmd_build)

    p_merge = subparsers.add_parser("merge", help="Merge per-arch digests into a multi-arch index")
    p_merge.add_argument("--name", required=True, choices=sorted(OCI_IMAGES))
    p_merge.add_argument("--digest-dir", required=True)
    p_merge.add_argument("--tag", action="append", required=True)
    p_merge.add_argument("--registry", default=DEFAULT_REGISTRY)
    p_merge.set_defaults(func=_cmd_merge)

    p_plan = subparsers.add_parser("resolve-plan", help="Resolve OCI release tags from UVR_PLAN")
    p_plan.add_argument("--plan-json", default=None)
    p_plan.add_argument("--sha", default=None)
    p_plan.add_argument("--github-output", default=None)
    p_plan.set_defaults(func=_cmd_resolve_plan)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
