"""Build and publish Quicksand's large (>100 MB) multi-arch OCI images to GHCR.

Large environments ship as pure-Python packages under
``packages/contrib/quicksand-<name>/`` whose Dockerfiles live in
``packages/contrib/quicksand-<name>/docker/`` and whose multi-arch
(``linux/amd64``, ``linux/arm64``) OCI images are published to
``ghcr.io/microsoft/quicksand/<name>``.

Subcommands:
    build             Build a single-arch image (push-by-digest for CI or --load locally).
    merge             Combine per-arch digests into a multi-arch OCI manifest list.
    merge-plan        Validate and merge per-image tags from a resolved release plan.
    resolve-plan      Extract per-package OCI build/publish plan from a uvr release plan JSON.
    resolve-dispatch  Extract OCI tags for standalone workflow_dispatch runs.
    filter-tags       Guard against stale :latest rollback for uniform tag lists.
    filter-plan       Guard against stale :latest rollback per image in a release plan.
    verify-public     Verify published GHCR images are anonymously pullable.
    verify-plan       Verify all images in a resolved release plan are anonymously pullable.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, TypedDict

from packaging.version import InvalidVersion, Version

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REGISTRY = "ghcr.io/microsoft/quicksand"
REPO_SOURCE_URL = "https://github.com/microsoft/quicksand"

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_OCI_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
_GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
REQUIRED_ARCHES: tuple[str, ...] = ("amd64", "arm64")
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
    package_name: str
    context_dir: str
    description: str
    browser_ca_distrust: str | None = None
    forward_python_indexes: bool = False


OCI_IMAGES: dict[str, OciImageSpec] = {
    "alpine-desktop": OciImageSpec(
        name="alpine-desktop",
        package_name="quicksand-alpine-desktop",
        context_dir="packages/contrib/quicksand-alpine-desktop/docker",
        description="Minimal Alpine Linux 3.23 desktop VM (Xfce4 + Chromium) for Quicksand",
        browser_ca_distrust="chromium",
    ),
    "ubuntu-desktop": OciImageSpec(
        name="ubuntu-desktop",
        package_name="quicksand-ubuntu-desktop",
        context_dir="packages/contrib/quicksand-ubuntu-desktop/docker",
        description="Ubuntu 24.04 desktop VM (Xfce4 + Firefox ESR) for Quicksand",
        browser_ca_distrust="firefox",
    ),
    "agent": OciImageSpec(
        name="agent",
        package_name="quicksand-agent",
        context_dir="packages/contrib/quicksand-agent/docker",
        description="Ubuntu 24.04 Python 3.12 agent VM for Quicksand",
        forward_python_indexes=True,
    ),
    "cua": OciImageSpec(
        name="cua",
        package_name="quicksand-cua",
        context_dir="packages/contrib/quicksand-cua/docker",
        description=(
            "Ubuntu 24.04 browser automation (CUA) VM with Playwright and Chromium for Quicksand"
        ),
        browser_ca_distrust="chromium",
        forward_python_indexes=True,
    ),
}

PACKAGE_TO_OCI_IMAGE: dict[str, str] = {
    spec.package_name: spec.name for spec in OCI_IMAGES.values()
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
    """Copy a package's ``docker/`` build context and generated policy files into *dest*."""
    spec = OCI_IMAGES[name]
    src = repo_root / spec.context_dir
    if not (src / "Dockerfile").is_file():
        raise FileNotFoundError(f"Dockerfile not found at {src / 'Dockerfile'}")

    shutil.copytree(src, dest, dirs_exist_ok=True)
    # Normalize CRLF -> LF on guest boot hooks so a Windows checkout cannot
    # break the Linux `#!/bin/sh` shebang inside the image.
    boot_hook = dest / "boot"
    if boot_hook.is_file():
        raw = boot_hook.read_bytes()
        normalized = raw.replace(b"\r\n", b"\n")
        if normalized != raw:
            boot_hook.write_bytes(normalized)
        boot_hook.chmod(0o755)
    for rel_path, content in _extra_context_files(spec).items():
        target = dest / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return dest


def _split_named_index_token(tok: str) -> tuple[str, str]:
    """Split an optional ``name=url`` uv index token into ``(name, url)``."""
    if "=" in tok:
        prefix, rest = tok.split("=", 1)
        if "://" not in prefix and "://" in rest:
            return prefix, rest
    return "", tok


def _credential_variants(value: str | None) -> list[str]:
    """Return raw, decoded, and pip-normalized variants of a URL credential."""
    from urllib.parse import quote, unquote

    if not value:
        return []
    decoded = unquote(value)
    # pip's redact_auth_from_url re-quotes userinfo with safe="/" (rendering %2F as /
    # and uppercasing hex escapes like %2b -> %2B).
    candidates = [
        value,
        decoded,
        quote(decoded, safe="/"),
        quote(decoded, safe=""),
    ]
    seen: set[str] = set()
    result: list[str] = []
    for item in candidates:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _python_index_redactions(
    env: dict[str, str] | None = None,
) -> tuple[list[tuple[str, str]], list[re.Pattern[str]]]:
    """Return literal secret replacements and host-scoped userinfo patterns."""
    from urllib.parse import unquote, urlsplit

    source = os.environ if env is None else env
    pairs: list[tuple[str, str]] = []
    host_ports: set[str] = set()
    generic_segments = {
        "simple",
        "pypi",
        "packages",
        "python",
        "legacy",
        "upload",
        "repository",
        "artifactory",
        "api",
        "v1",
        "v2",
        "files",
        "public",
        "private",
    }
    for name in _PYTHON_INDEX_VARIABLES:
        raw = source.get(name, "").strip()
        if not raw:
            continue
        for tok in raw.split():
            _, url = _split_named_index_token(tok)
            parsed = urlsplit(url)
            if not parsed.scheme:
                continue
            host = parsed.hostname or ""
            try:
                port = f":{parsed.port}" if parsed.port else ""
            except ValueError:
                port = ""
            if host:
                host_ports.add(f"{host}{port}")
            host_only = f"{parsed.scheme}://{host}{port}/<redacted>"
            pairs.append((url, host_only))
            if url.endswith("/"):
                pairs.append((url.rstrip("/"), host_only))
            raw_path = parsed.path or ""
            stripped_path = raw_path.strip("/")
            if stripped_path and stripped_path not in ("simple", "pypi", "packages"):
                pairs.append((raw_path, "/<redacted>"))
                if raw_path.endswith("/"):
                    pairs.append((raw_path.rstrip("/"), "/<redacted>"))
                for seg in stripped_path.split("/"):
                    for candidate in (seg, unquote(seg)):
                        if len(candidate) >= 8 and candidate.lower() not in generic_segments:
                            pairs.append((candidate, "<redacted>"))
            if parsed.username is not None or parsed.password is not None or parsed.query:
                if parsed.query:
                    pairs.append((f"?{parsed.query}", "?<redacted>"))
                for raw_pw in _credential_variants(parsed.password):
                    pairs.append((f":{raw_pw}@", ":<redacted>@"))
                    if len(raw_pw) >= 8:
                        pairs.append((raw_pw, "<redacted>"))
                for raw_user in _credential_variants(parsed.username):
                    pairs.append((f"//{raw_user}:", "//<redacted>:"))
                    pairs.append((f"{raw_user}@", "<redacted>@"))
                    if len(raw_user) >= 8:
                        pairs.append((raw_user, "<redacted>"))
    pairs.sort(key=lambda item: len(item[0]), reverse=True)
    host_patterns = [
        re.compile(rf"(?i)(https?://)[^\s\"'<>]+@({re.escape(hp)})(?=[/:?\s\"'<>]|$)")
        for hp in sorted(host_ports, key=lambda h: len(h), reverse=True)
    ]
    return pairs, host_patterns


_URL_USERINFO_RE = re.compile(r"(?i)(https?://)[^\s/@\"'<>]+@")


def _redact_text(
    text: str,
    redactions: list[tuple[str, str]],
    host_patterns: list[re.Pattern[str]] | tuple[re.Pattern[str], ...] = (),
) -> str:
    for secret_val, replacement in redactions:
        text = text.replace(secret_val, replacement)
    for pattern in host_patterns:
        text = pattern.sub(r"\1<redacted>@\2", text)
    if redactions or host_patterns:
        # Also strip any HTTP(S) URL userinfo (e.g. when pip/uv re-encodes
        # percent-encoded usernames like %2b -> %2B in banner output).
        text = _URL_USERINFO_RE.sub(r"\1<redacted>@", text)
    return text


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

        redactions: list[tuple[str, str]] = []
        host_patterns: list[re.Pattern[str]] = []
        if spec.forward_python_indexes:
            # BuildKit excludes --secret contents from layer cache keys; always
            # disable layer caching for images mounting python_indexes so
            # switching mirrors (or back to defaults) never reuses a stale layer.
            cmd.append("--no-cache")
            secret_path = write_python_index_secret(tmp_path)
            if secret_path is not None:
                cmd.extend(["--secret", f"id=python_indexes,src={secret_path}"])
                redactions, host_patterns = _python_index_redactions()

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
        print(f"Building {image_repo} ({platform})...", flush=True)
        if redactions or host_patterns:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
            )
            assert proc.stdout is not None
            for line in proc.stdout:
                print(_redact_text(line.rstrip("\r\n"), redactions, host_patterns), flush=True)
            returncode = proc.wait()
        else:
            returncode = subprocess.run(cmd, check=False).returncode
        if returncode != 0:
            raise RuntimeError(
                f"Docker buildx build failed for {image_repo} ({platform}) "
                f"with exit code {returncode}"
            )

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


def _validate_oci_tag(tag: str) -> str:
    """Ensure *tag* is a valid single-line OCI tag safe for registry and GITHUB_OUTPUT."""
    if not _OCI_TAG_RE.match(tag):
        raise ValueError(f"Invalid OCI tag {tag!r}")
    return tag


def collect_image_digests(
    *,
    name: str,
    digest_dir: Path,
    required_arches: tuple[str, ...] = REQUIRED_ARCHES,
) -> list[str]:
    """Read and validate the required per-architecture digests for *name*."""
    if name not in OCI_IMAGES:
        raise ValueError(f"Unknown OCI image {name!r}; expected one of {sorted(OCI_IMAGES)}")

    digests: list[str] = []
    seen: set[str] = set()
    for arch in required_arches:
        path = digest_dir / f"{name}-{arch}.digest"
        if not path.is_file():
            raise FileNotFoundError(f"Missing {arch} digest file for {name}: {path}")
        digest = path.read_text(encoding="utf-8").strip()
        if not _DIGEST_RE.match(digest):
            raise ValueError(f"Invalid digest {digest!r} in {path}")
        if digest in seen:
            raise ValueError(f"Duplicate digest {digest!r} across architectures for {name}")
        seen.add(digest)
        digests.append(digest)
    return digests


def merge_image_digests(
    *,
    names: list[str],
    digest_dir: Path,
    tags: list[str],
    registry: str = DEFAULT_REGISTRY,
    required_arches: tuple[str, ...] = REQUIRED_ARCHES,
) -> list[str]:
    """Assemble multi-arch OCI manifest lists on *registry* for *names*.

    Validates all required per-arch digests and tags for every requested image
    before publishing any manifest tag, preventing partial updates.
    """
    if not names:
        raise ValueError("At least one image name is required for merge")
    if not tags:
        raise ValueError("At least one tag is required for merge")
    validated_tags = [_validate_oci_tag(t) for t in tags]

    base_registry = registry.strip().rstrip("/").lower()
    planned: list[tuple[str, list[str]]] = []
    for name in names:
        digests = collect_image_digests(
            name=name,
            digest_dir=digest_dir,
            required_arches=required_arches,
        )
        image_repo = f"{base_registry}/{name}"
        planned.append((image_repo, [f"{image_repo}@{d}" for d in digests]))

    published: list[str] = []
    for image_repo, sources in planned:
        cmd = ["docker", "buildx", "imagetools", "create"]
        for tag in validated_tags:
            cmd.extend(["-t", f"{image_repo}:{tag}"])
        cmd.extend(sources)

        print(f"Running: {' '.join(shlex.quote(arg) for arg in cmd)}", flush=True)
        subprocess.run(cmd, check=True)
        published.extend(f"{image_repo}:{tag}" for tag in validated_tags)
    return published


class PlannedOciImage(TypedDict):
    name: str
    package_name: str
    version: str
    is_stable: bool
    tags: list[str]


class ReleasePlanResolution(TypedDict):
    sha_tag: str
    has_images: bool
    images: list[str]
    plan: list[PlannedOciImage]
    matrix: dict[str, list[dict[str, str]]]


class DispatchPlanResolution(TypedDict):
    version: str
    sha_tag: str
    is_stable: bool
    tags: list[str]
    images: list[str]


def _extract_release_version(rel: Any) -> str:
    """Extract and validate the PEP 440 release version string from a uvr Release entry."""
    if not isinstance(rel, dict):
        raise ValueError(f"Malformed release entry in plan: {rel!r}")
    name = rel.get("name")
    rv = rel.get("release_version")
    if isinstance(rv, dict):
        raw = rv.get("raw")
    elif isinstance(rv, str):
        raw = rv
    else:
        raise ValueError(f"Release entry for {name!r} is missing 'release_version.raw': {rel!r}")
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"Empty release_version for {name!r}: {rel!r}")
    ver_str = raw.strip()
    try:
        Version(ver_str)
    except InvalidVersion as exc:
        raise ValueError(f"Invalid PEP 440 version {ver_str!r} for {name!r}") from exc
    return ver_str


def resolve_release_plan(
    plan: dict,
    *,
    git_sha: str,
) -> ReleasePlanResolution:
    """Derive per-package OCI build/publish entries from a uvr release plan.

    Only GHCR-backed packages present in ``plan["releases"]`` are scheduled,
    and each image is tagged with its own package's release version (plus
    ``sha-<7>``, plus ``latest`` when that package's release is stable).
    """
    releases = plan.get("releases") or []
    if not isinstance(releases, list):
        raise ValueError(f"Plan 'releases' must be a list, got {type(releases).__name__}")

    sha_clean = git_sha.strip()
    if sha_clean and not _GIT_SHA_RE.match(sha_clean):
        raise ValueError(f"Invalid git SHA {git_sha!r}")
    sha_tag = _validate_oci_tag(f"sha-{sha_clean[:7].lower()}") if sha_clean else ""

    planned_by_name: dict[str, PlannedOciImage] = {}
    for rel in releases:
        ver_str = _extract_release_version(rel)
        pkg_name = rel.get("name")
        if pkg_name not in PACKAGE_TO_OCI_IMAGE:
            continue
        img_name = PACKAGE_TO_OCI_IMAGE[pkg_name]
        parsed = Version(ver_str)
        img_version = _validate_oci_tag(str(parsed))
        img_stable = not (parsed.is_prerelease or parsed.is_devrelease)
        tags: list[str] = [img_version]
        if sha_tag and sha_tag not in tags:
            tags.append(sha_tag)
        if img_stable and "latest" not in tags:
            tags.append("latest")
        for tag in tags:
            _validate_oci_tag(tag)
        planned_by_name[img_name] = {
            "name": img_name,
            "package_name": pkg_name,
            "version": img_version,
            "is_stable": img_stable,
            "tags": tags,
        }

    images = sorted(planned_by_name)
    planned = [planned_by_name[name] for name in images]
    matrix_include = [
        {"image": entry["name"], "arch": arch, "version": entry["version"]}
        for entry in planned
        for arch in REQUIRED_ARCHES
    ]
    return {
        "sha_tag": sha_tag,
        "has_images": bool(planned),
        "images": images,
        "plan": planned,
        "matrix": {"include": matrix_include},
    }


def _fetch_registry_bearer_token(
    *,
    host: str,
    repo: str,
    auth_user: str | None = None,
    auth_credential: str | None = None,
    timeout: float = 30.0,
) -> str:
    """Acquire a registry pull bearer token for *host*/*repo*."""
    token_headers: dict[str, str] = {}
    if auth_user and auth_credential:
        encoded = base64.b64encode(f"{auth_user}:{auth_credential}".encode()).decode("ascii")
        token_headers["Authorization"] = f"Basic {encoded}"

    token_url = (
        f"https://{host}/token?service={urllib.parse.quote(host, safe='')}"
        f"&scope={urllib.parse.quote(f'repository:{repo}:pull', safe='')}"
    )
    with _urlopen(
        urllib.request.Request(token_url, headers=token_headers), timeout=timeout
    ) as resp:
        token_data = json.loads(resp.read().decode("utf-8"))
    bearer = token_data.get("token") or token_data.get("access_token")
    if not isinstance(bearer, str) or not bearer:
        raise RuntimeError(f"Failed to acquire registry pull token for {host}/{repo}")
    return bearer


def _resolve_ref_platform_digests(
    *,
    registry: str,
    name: str,
    reference: str,
    auth_user: str | None = None,
    auth_credential: str | None = None,
    timeout: float = 30.0,
) -> dict[str, str] | None:
    """Resolve a tag or digest to a strict ``{arch: digest}`` map of runnable manifests.

    Returns ``None`` if *reference* returns HTTP 404. Rejects unexpected
    runnable platforms and duplicate descriptors for the same architecture
    while ignoring ``unknown/unknown`` BuildKit attestation entries.
    """
    host, _, namespace = registry.strip().rstrip("/").partition("/")
    if not host or not namespace:
        raise ValueError(f"Invalid OCI registry {registry!r}; expected '<host>/<namespace>'")

    repo = f"{namespace}/{name}".lower()
    bearer = _fetch_registry_bearer_token(
        host=host,
        repo=repo,
        auth_user=auth_user,
        auth_credential=auth_credential,
        timeout=timeout,
    )

    quoted_ref = urllib.parse.quote(reference, safe=":")
    manifest_url = f"https://{host}/v2/{repo}/manifests/{quoted_ref}"
    req = urllib.request.Request(
        manifest_url,
        headers={
            "Authorization": f"Bearer {bearer}",
            "Accept": _MANIFEST_ACCEPT,
        },
    )
    try:
        with _urlopen(req, timeout=timeout) as resp:
            manifest = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise RuntimeError(
            f"Failed to inspect {host}/{repo}:{reference} (HTTP {exc.code})"
        ) from exc

    entries = manifest.get("manifests")
    if not isinstance(entries, list):
        raise RuntimeError(
            f"Existing {host}/{repo}:{reference} is not a multi-arch OCI manifest index"
        )

    by_arch: dict[str, str] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        plat = entry.get("platform") or {}
        entry_os = str(plat.get("os") or "").strip().lower()
        entry_arch = str(plat.get("architecture") or "").strip().lower()
        if entry_os == "unknown" and entry_arch == "unknown":
            continue
        if entry_os != "linux" or entry_arch not in REQUIRED_ARCHES:
            raise RuntimeError(
                f"Existing {host}/{repo}:{reference} contains unexpected runnable platform "
                f"{entry_os or '?'}/{entry_arch or '?'}"
            )
        sub_digest = str(entry.get("digest", ""))
        if not _DIGEST_RE.match(sub_digest):
            raise RuntimeError(
                f"Existing {host}/{repo}:{reference} has invalid digest for linux/{entry_arch}"
            )
        if entry_arch in by_arch:
            raise RuntimeError(
                f"Existing {host}/{repo}:{reference} contains duplicate linux/{entry_arch} "
                "manifest descriptors"
            )
        by_arch[entry_arch] = sub_digest
    return by_arch


def _validate_planned_source_digests(
    *,
    registry: str,
    name: str,
    digests_by_arch: dict[str, str],
    expected_version: str | None = None,
    expected_revision: str | None = None,
    auth_user: str | None = None,
    auth_credential: str | None = None,
    timeout: float = 30.0,
) -> dict[str, str]:
    """Validate each planned per-arch source digest before writing any tags.

    Verifies that every digest exists on *registry*, resolves to a runnable
    ``linux/<arch>`` manifest matching its expected architecture, and carries
    matching ``org.opencontainers.image.version`` / ``revision`` labels.
    Returns a strict ``{arch: leaf_digest}`` map of validated runnable manifests.
    """
    host, _, namespace = registry.strip().rstrip("/").partition("/")
    if not host or not namespace:
        raise ValueError(f"Invalid OCI registry {registry!r}; expected '<host>/<namespace>'")

    repo = f"{namespace}/{name}".lower()
    bearer = _fetch_registry_bearer_token(
        host=host,
        repo=repo,
        auth_user=auth_user,
        auth_credential=auth_credential,
        timeout=timeout,
    )
    auth_headers = {
        "Authorization": f"Bearer {bearer}",
        "Accept": _MANIFEST_ACCEPT,
    }
    expected_rev_clean = expected_revision.strip().lower() if expected_revision else None
    platform_digests: dict[str, str] = {}

    for arch, src_digest in digests_by_arch.items():
        manifest_url = (
            f"https://{host}/v2/{repo}/manifests/{urllib.parse.quote(src_digest, safe=':')}"
        )
        try:
            with _urlopen(
                urllib.request.Request(manifest_url, headers=auth_headers),
                timeout=timeout,
            ) as resp:
                manifest = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise RuntimeError(
                f"Planned source digest {host}/{repo}@{src_digest} ({arch}) "
                f"is unavailable (HTTP {exc.code})"
            ) from exc

        leaf = manifest
        leaf_digest = src_digest
        if isinstance(manifest.get("manifests"), list):
            matching: list[str] = []
            unexpected_platforms: list[str] = []
            for entry in manifest["manifests"]:
                if not isinstance(entry, dict):
                    continue
                plat = entry.get("platform") or {}
                entry_os = str(plat.get("os") or "").strip().lower()
                entry_arch = str(plat.get("architecture") or "").strip().lower()
                # Ignore BuildKit provenance / SBOM attestation descriptors.
                if entry_os == "unknown" and entry_arch == "unknown":
                    continue
                if (
                    entry_os == "linux"
                    and entry_arch == arch
                    and _DIGEST_RE.match(str(entry.get("digest", "")))
                ):
                    matching.append(str(entry["digest"]))
                else:
                    unexpected_platforms.append(f"{entry_os or '?'}/{entry_arch or '?'}")
            if unexpected_platforms:
                raise RuntimeError(
                    f"Planned source digest {host}/{repo}@{src_digest} ({arch}) contains "
                    f"unexpected runnable platforms: {unexpected_platforms}"
                )
            if len(matching) != 1:
                raise RuntimeError(
                    f"Planned source digest {host}/{repo}@{src_digest} must contain exactly one "
                    f"linux/{arch} manifest (found {len(matching)})"
                )
            leaf_digest = matching[0]
            sub_url = (
                f"https://{host}/v2/{repo}/manifests/{urllib.parse.quote(leaf_digest, safe=':')}"
            )
            with _urlopen(
                urllib.request.Request(sub_url, headers=auth_headers),
                timeout=timeout,
            ) as resp:
                leaf = json.loads(resp.read().decode("utf-8"))

        cfg_digest = (leaf.get("config") or {}).get("digest", "")
        if not _DIGEST_RE.match(cfg_digest):
            raise RuntimeError(
                f"Planned {arch} manifest {host}/{repo}@{leaf_digest} missing config digest"
            )
        blob_url = f"https://{host}/v2/{repo}/blobs/{urllib.parse.quote(cfg_digest, safe=':')}"
        with _urlopen(
            urllib.request.Request(blob_url, headers={"Authorization": f"Bearer {bearer}"}),
            timeout=timeout,
        ) as resp:
            cfg = json.loads(resp.read().decode("utf-8"))

        cfg_os = str(cfg.get("os") or "").strip().lower()
        cfg_arch = str(cfg.get("architecture") or "").strip().lower()
        if cfg_os != "linux":
            raise RuntimeError(
                f"Planned {arch} manifest {host}/{repo}@{leaf_digest} has os={cfg_os!r}, "
                "expected 'linux'"
            )
        if cfg_arch != arch:
            raise RuntimeError(
                f"Planned {arch} manifest {host}/{repo}@{leaf_digest} has "
                f"architecture={cfg_arch!r}, expected {arch!r}"
            )

        labels = (cfg.get("config") or {}).get("Labels") or {}
        if expected_version is not None:
            actual_ver = str(labels.get("org.opencontainers.image.version") or "").strip()
            if actual_ver != expected_version:
                raise RuntimeError(
                    f"Refusing to publish {host}/{repo}:{expected_version}: planned {arch} "
                    f"manifest {leaf_digest} has org.opencontainers.image.version="
                    f"{actual_ver!r} != {expected_version!r}"
                )
        if expected_rev_clean is not None:
            actual_rev = str(labels.get("org.opencontainers.image.revision") or "").strip().lower()
            if actual_rev != expected_rev_clean:
                raise RuntimeError(
                    f"Refusing to publish {host}/{repo}: planned {arch} manifest {leaf_digest} "
                    f"has org.opencontainers.image.revision={actual_rev!r} != "
                    f"{expected_rev_clean!r}"
                )
        platform_digests[arch] = leaf_digest

    return platform_digests


def merge_planned_images(
    *,
    plan: list[PlannedOciImage],
    digest_dir: Path,
    registry: str = DEFAULT_REGISTRY,
    required_arches: tuple[str, ...] = REQUIRED_ARCHES,
    auth_user: str | None = None,
    auth_credential: str | None = None,
    expected_revision: str | None = None,
) -> list[str]:
    """Validate all digests/tags for *plan* and publish each image's multi-arch index.

    Before writing any tags, verifies every planned per-arch source digest
    matches its expected ``linux/<arch>`` platform and OCI version/revision
    labels. Package-version tags are immutable: if ``<registry>/<name>:<version>``
    already exists on the registry with different runnable platform digests
    than the planned Buildx exports, this refuses to overwrite it before
    publishing any tags. If it already points to the exact same runnable
    platform digests (an idempotent retry), the version tag is preserved
    without re-pushing.
    """
    if not plan:
        raise ValueError("Release OCI plan is empty")

    base_registry = registry.strip().rstrip("/").lower()
    validated: list[tuple[str, list[str], list[str], list[str]]] = []
    for entry in plan:
        name = entry["name"]
        tags = [_validate_oci_tag(t) for t in entry["tags"]]
        if not tags:
            raise ValueError(f"No tags configured for planned image {name!r}")
        digests = collect_image_digests(
            name=name,
            digest_dir=digest_dir,
            required_arches=required_arches,
        )
        digests_by_arch = dict(zip(required_arches, digests, strict=True))
        image_repo = f"{base_registry}/{name}"
        tags_to_push = list(tags)
        version_tag = entry.get("version")

        planned_platform_digests = _validate_planned_source_digests(
            registry=base_registry,
            name=name,
            digests_by_arch=digests_by_arch,
            expected_version=version_tag,
            expected_revision=expected_revision,
            auth_user=auth_user,
            auth_credential=auth_credential,
        )

        if version_tag and version_tag in tags_to_push:
            existing_digests = _resolve_ref_platform_digests(
                registry=base_registry,
                name=name,
                reference=version_tag,
                auth_user=auth_user,
                auth_credential=auth_credential,
            )
            if existing_digests is not None:
                if existing_digests != planned_platform_digests:
                    raise RuntimeError(
                        f"Refusing to overwrite existing immutable OCI version tag "
                        f"{image_repo}:{version_tag} "
                        f"(existing digests {sorted(existing_digests.items())} != "
                        f"planned digests {sorted(planned_platform_digests.items())}). "
                        "Bump the package version or reuse the original build run."
                    )
                print(
                    f"Version tag {image_repo}:{version_tag} already points to the exact "
                    "planned digests; keeping existing manifest.",
                    flush=True,
                )
                tags_to_push.remove(version_tag)

        validated.append((image_repo, tags, tags_to_push, [f"{image_repo}@{d}" for d in digests]))

    published: list[str] = []
    for image_repo, all_tags, tags_to_push, sources in validated:
        if tags_to_push:
            cmd = ["docker", "buildx", "imagetools", "create"]
            for tag in tags_to_push:
                cmd.extend(["-t", f"{image_repo}:{tag}"])
            cmd.extend(sources)

            print(f"Running: {' '.join(shlex.quote(arg) for arg in cmd)}", flush=True)
            subprocess.run(cmd, check=True)
        published.extend(f"{image_repo}:{tag}" for tag in all_tags)
    return published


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
    names = sorted(OCI_IMAGES) if args.all else list(args.name)
    published = merge_image_digests(
        names=names,
        digest_dir=Path(args.digest_dir),
        tags=args.tag,
        registry=args.registry,
    )
    for ref in published:
        print(f"Published {ref}")
    return 0


_MANIFEST_ACCEPT = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)


def _url_origin(url: str) -> tuple[str, str, int]:
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    if port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else 0
    return scheme, host, port


class _SameOriginAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip ``Authorization`` across origins and reject HTTPS downgrades."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        old_origin = _url_origin(req.full_url)
        new_origin = _url_origin(newurl)
        if old_origin[0] == "https" and new_origin[0] != "https":
            raise urllib.error.HTTPError(
                newurl,
                code,
                "Refusing HTTPS-to-HTTP redirect",
                headers,
                fp,
            )
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None and new_origin != old_origin:
            for hdr_map in (new_req.headers, new_req.unredirected_hdrs):
                for key in [k for k in hdr_map if k.lower() == "authorization"]:
                    del hdr_map[key]
        return new_req


_HTTP_OPENER = urllib.request.build_opener(_SameOriginAuthRedirectHandler())


def _urlopen(req: str | urllib.request.Request, *, timeout: float = 30.0) -> Any:
    return _HTTP_OPENER.open(req, timeout=timeout)


def verify_public_images(
    *,
    names: list[str],
    tag: str,
    registry: str = DEFAULT_REGISTRY,
    timeout: float = 30.0,
    require_all_arches: bool = False,
    expected_revision: str | None = None,
    expected_version: str | None = None,
) -> list[str]:
    """Verify each image/tag is anonymously pullable from GHCR (public visibility).

    When *require_all_arches* is ``True`` (or *expected_revision* /
    *expected_version* is provided), fetches the manifest anonymously via
    ``GET``, verifies runnable ``linux/{amd64,arm64}`` manifests exist, and
    checks each platform's OCI revision/version labels.
    """
    _validate_oci_tag(tag)
    reg_clean = registry.strip().rstrip("/").lower()
    if "/" not in reg_clean:
        raise ValueError(f"Expected '<host>/<namespace>' registry, got {registry!r}")
    host, namespace = reg_clean.split("/", 1)
    need_inspect = (
        require_all_arches or expected_revision is not None or expected_version is not None
    )
    expected_rev_clean = expected_revision.strip().lower() if expected_revision else None
    verified: list[str] = []
    failed: list[str] = []
    for name in names:
        if name not in OCI_IMAGES:
            raise ValueError(f"Unknown OCI image {name!r}; expected one of {sorted(OCI_IMAGES)}")
        repo = f"{namespace}/{name}"
        ref = f"{host}/{repo}:{tag}"
        token_url = f"https://{host}/token?" + urllib.parse.urlencode(
            {"service": host, "scope": f"repository:{repo}:pull"}
        )
        try:
            with _urlopen(token_url, timeout=timeout) as resp:
                token_data = json.loads(resp.read().decode("utf-8"))
            token = token_data.get("token") or token_data.get("access_token")
            if not isinstance(token, str) or not token:
                raise RuntimeError("empty anonymous bearer token")
            auth_headers = {
                "Authorization": f"Bearer {token}",
                "Accept": _MANIFEST_ACCEPT,
            }
            manifest_url = f"https://{host}/v2/{repo}/manifests/{urllib.parse.quote(tag, safe='')}"
            if not need_inspect:
                req = urllib.request.Request(manifest_url, method="HEAD", headers=auth_headers)
                with _urlopen(req, timeout=timeout) as resp:
                    if resp.status != 200:
                        raise RuntimeError(f"HTTP {resp.status}")
            else:
                req = urllib.request.Request(manifest_url, headers=auth_headers)
                with _urlopen(req, timeout=timeout) as resp:
                    if resp.status != 200:
                        raise RuntimeError(f"HTTP {resp.status}")
                    manifest = json.loads(resp.read().decode("utf-8"))
                entries = manifest.get("manifests")
                if not isinstance(entries, list):
                    raise RuntimeError("expected a multi-arch OCI manifest index")
                by_arch: dict[str, str] = {}
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    plat = entry.get("platform") or {}
                    entry_os = str(plat.get("os") or "").strip().lower()
                    entry_arch = str(plat.get("architecture") or "").strip().lower()
                    if entry_os == "unknown" and entry_arch == "unknown":
                        continue
                    if entry_os != "linux" or entry_arch not in REQUIRED_ARCHES:
                        raise RuntimeError(
                            f"unexpected runnable platform {entry_os or '?'}/{entry_arch or '?'}"
                        )
                    digest = str(entry.get("digest", ""))
                    if not _DIGEST_RE.match(digest):
                        raise RuntimeError(f"invalid digest for linux/{entry_arch}: {digest!r}")
                    if entry_arch in by_arch:
                        raise RuntimeError(f"duplicate linux/{entry_arch} manifest in index")
                    by_arch[entry_arch] = digest
                missing_arches = [a for a in REQUIRED_ARCHES if a not in by_arch]
                if missing_arches:
                    raise RuntimeError(f"missing required architectures: {missing_arches}")
                for arch in REQUIRED_ARCHES:
                    sub_url = (
                        f"https://{host}/v2/{repo}/manifests/"
                        f"{urllib.parse.quote(by_arch[arch], safe=':')}"
                    )
                    with _urlopen(
                        urllib.request.Request(sub_url, headers=auth_headers),
                        timeout=timeout,
                    ) as resp:
                        leaf = json.loads(resp.read().decode("utf-8"))
                    cfg_digest = (leaf.get("config") or {}).get("digest", "")
                    if not _DIGEST_RE.match(cfg_digest):
                        raise RuntimeError(f"{arch} manifest missing config digest")
                    blob_url = (
                        f"https://{host}/v2/{repo}/blobs/{urllib.parse.quote(cfg_digest, safe=':')}"
                    )
                    with _urlopen(
                        urllib.request.Request(
                            blob_url, headers={"Authorization": f"Bearer {token}"}
                        ),
                        timeout=timeout,
                    ) as resp:
                        cfg = json.loads(resp.read().decode("utf-8"))
                    cfg_os = str(cfg.get("os") or "").strip().lower()
                    cfg_arch = str(cfg.get("architecture") or "").strip().lower()
                    if cfg_os != "linux" or cfg_arch != arch:
                        raise RuntimeError(
                            f"{arch} manifest config declares {cfg_os or '?'}/{cfg_arch or '?'}"
                        )
                    labels = (cfg.get("config") or {}).get("Labels") or {}
                    if expected_rev_clean is not None:
                        actual_rev = (
                            str(labels.get("org.opencontainers.image.revision") or "")
                            .strip()
                            .lower()
                        )
                        if actual_rev != expected_rev_clean:
                            raise RuntimeError(
                                f"{arch} revision {actual_rev!r} != expected {expected_rev_clean!r}"
                            )
                    if expected_version is not None:
                        actual_ver = str(
                            labels.get("org.opencontainers.image.version") or ""
                        ).strip()
                        if actual_ver != expected_version:
                            raise RuntimeError(
                                f"{arch} version {actual_ver!r} != expected {expected_version!r}"
                            )
            verified.append(ref)
        except (urllib.error.HTTPError, urllib.error.URLError, RuntimeError, ValueError) as exc:
            failed.append(f"{ref} ({exc})")
    if failed:
        joined = "; ".join(failed)
        raise RuntimeError(
            "Anonymous GHCR pull check failed — ensure every GHCR package is set to Public "
            f"visibility in GitHub Package Settings: {joined}"
        )
    return verified


def resolve_dispatch_tags(
    *,
    git_sha: str,
    extra_tags: list[str] | None = None,
    push_latest: bool = False,
) -> DispatchPlanResolution:
    """Resolve and validate OCI tags for standalone ``oci-images.yml`` dispatches."""
    sha_clean = git_sha.strip()
    if not _GIT_SHA_RE.match(sha_clean):
        raise ValueError(f"Invalid git SHA {git_sha!r}")
    sha_tag = _validate_oci_tag(f"sha-{sha_clean[:7].lower()}")

    tags: list[str] = [sha_tag]
    for raw in extra_tags or []:
        tag = _validate_oci_tag(raw.strip())
        lowered = tag.lower()
        if lowered == "latest" or lowered.startswith("sha-"):
            raise ValueError(
                f"Reserved tag {tag!r} cannot be passed via extra_tags "
                "(use push_latest for 'latest'; 'sha-*' tags are generated automatically)"
            )
        try:
            Version(tag)
        except InvalidVersion:
            pass
        else:
            raise ValueError(
                f"Release-version tag {tag!r} is reserved for release.yml and cannot be passed "
                "via extra_tags"
            )
        if tag not in tags:
            tags.append(tag)
    if push_latest and "latest" not in tags:
        tags.append("latest")

    return {
        "version": sha_tag,
        "sha_tag": sha_tag,
        "is_stable": push_latest,
        "tags": tags,
        "images": sorted(OCI_IMAGES),
    }


def _get_published_latest_revisions(
    *,
    registry: str = DEFAULT_REGISTRY,
    names: list[str] | None = None,
    auth_user: str | None = None,
    auth_credential: str | None = None,
    timeout: float = 30.0,
) -> tuple[set[str], list[str]]:
    """Query GHCR for the ``org.opencontainers.image.revision`` currently serving ``:latest``.

    Returns ``(revisions, unverified_images)`` across the selected Quicksand
    OCI images (all images when *names* is ``None``). Images whose ``:latest``
    tag does not yet exist (HTTP 404) are skipped (bootstrap). If an image's
    ``:latest`` tag exists (HTTP 200) but its runnable platform manifests have
    no valid ``org.opencontainers.image.revision`` label, that image is reported
    in ``unverified_images`` so callers refuse to overwrite ``:latest`` without
    proving ancestry.
    """
    host, _, namespace = registry.strip().rstrip("/").partition("/")
    if not host or not namespace:
        raise ValueError(f"Invalid OCI registry {registry!r}; expected '<host>/<namespace>'")

    target_names = sorted(OCI_IMAGES) if names is None else list(names)
    for name in target_names:
        if name not in OCI_IMAGES:
            raise ValueError(f"Unknown OCI image {name!r}; expected one of {sorted(OCI_IMAGES)}")

    token_headers: dict[str, str] = {}
    if auth_user and auth_credential:
        encoded = base64.b64encode(f"{auth_user}:{auth_credential}".encode()).decode("ascii")
        token_headers["Authorization"] = f"Basic {encoded}"

    revisions: set[str] = set()
    unverified: list[str] = []
    for name in target_names:
        repo = f"{namespace}/{name}".lower()
        token_url = (
            f"https://{host}/token?service={urllib.parse.quote(host, safe='')}"
            f"&scope={urllib.parse.quote(f'repository:{repo}:pull', safe='')}"
        )
        token_req = urllib.request.Request(token_url, headers=token_headers)
        with _urlopen(token_req, timeout=timeout) as resp:
            token_data = json.loads(resp.read().decode("utf-8"))
        bearer = token_data.get("token") or token_data.get("access_token")
        if not isinstance(bearer, str) or not bearer:
            raise RuntimeError(f"Failed to acquire registry pull token for {host}/{repo}")

        auth_headers = {
            "Authorization": f"Bearer {bearer}",
            "Accept": _MANIFEST_ACCEPT,
        }
        manifest_url = f"https://{host}/v2/{repo}/manifests/latest"
        try:
            with _urlopen(
                urllib.request.Request(manifest_url, headers=auth_headers), timeout=timeout
            ) as resp:
                manifest = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                continue
            raise RuntimeError(f"Failed to inspect {host}/{repo}:latest (HTTP {exc.code})") from exc

        leaf_manifests: list[dict[str, Any]] = []
        image_verified = True
        if isinstance(manifest.get("manifests"), list):
            runnable = [
                entry
                for entry in manifest["manifests"]
                if isinstance(entry, dict)
                and (entry.get("platform") or {}).get("os") == "linux"
                and (entry.get("platform") or {}).get("architecture") in REQUIRED_ARCHES
            ]
            if not runnable:
                image_verified = False
            for entry in runnable:
                sub_digest = entry.get("digest", "")
                if not _DIGEST_RE.match(sub_digest):
                    image_verified = False
                    break
                quoted_sub = urllib.parse.quote(sub_digest, safe=":")
                sub_url = f"https://{host}/v2/{repo}/manifests/{quoted_sub}"
                with _urlopen(
                    urllib.request.Request(sub_url, headers=auth_headers), timeout=timeout
                ) as resp:
                    leaf_manifests.append(json.loads(resp.read().decode("utf-8")))
        else:
            leaf_manifests.append(manifest)

        image_revs: set[str] = set()
        if image_verified:
            for leaf in leaf_manifests:
                config_digest = (leaf.get("config") or {}).get("digest", "")
                if not _DIGEST_RE.match(config_digest):
                    image_verified = False
                    break
                quoted_cfg = urllib.parse.quote(config_digest, safe=":")
                blob_url = f"https://{host}/v2/{repo}/blobs/{quoted_cfg}"
                with _urlopen(
                    urllib.request.Request(blob_url, headers={"Authorization": f"Bearer {bearer}"}),
                    timeout=timeout,
                ) as resp:
                    config = json.loads(resp.read().decode("utf-8"))
                labels = (config.get("config") or {}).get("Labels") or {}
                rev = str(labels.get("org.opencontainers.image.revision") or "").strip().lower()
                if not _GIT_SHA_RE.match(rev):
                    image_verified = False
                    break
                image_revs.add(rev)

        if not image_verified or not image_revs:
            unverified.append(f"{host}/{repo}:latest")
        else:
            revisions.update(image_revs)

    return revisions, unverified


def filter_stale_latest_tags(
    *,
    tags: list[str],
    sha_tag: str,
    names: list[str] | None = None,
    repo_root: Path = REPO_ROOT,
    registry: str | None = None,
    auth_user: str | None = None,
    auth_credential: str | None = None,
) -> tuple[list[str], bool]:
    """Prevent an older or diverged build from rolling ``latest`` backwards.

    1. When *registry* is provided, inspects the revision currently serving
       ``:latest`` on GHCR across runnable platform manifests for *names* (or
       all images when ``None``) and verifies it is an ancestor of ``HEAD``
       (``git merge-base --is-ancestor <rev> HEAD``). If an existing ``:latest``
       tag's revision cannot be established, ``latest`` is stripped rather than
       overwritten blindly.
    2. Also checks ``git tag --contains HEAD`` against ``oci-images/sha-*`` and
       per-image ``oci-images/<name>/sha-*`` as defense in depth against newer
       descendant markers.

    If either check fails, strips ``latest`` from *tags* and returns
    ``(filtered_tags, False)``.
    """
    _validate_oci_tag(sha_tag)
    if "latest" not in tags:
        return list(tags), False

    head_sha = (
        subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=True,
        )
        .stdout.strip()
        .lower()
    )

    if registry:
        published_revs, unverified = _get_published_latest_revisions(
            registry=registry,
            names=names,
            auth_user=auth_user,
            auth_credential=auth_credential,
        )
        if unverified:
            filtered = [t for t in tags if t != "latest"]
            return filtered, False
        for rev in sorted(published_revs):
            if rev == head_sha:
                continue
            anc = subprocess.run(
                ["git", "merge-base", "--is-ancestor", rev, "HEAD"],
                cwd=repo_root,
                capture_output=True,
                text=True,
                check=False,
            )
            if anc.returncode != 0:
                filtered = [t for t in tags if t != "latest"]
                return filtered, False

    patterns = ["oci-images/sha-*"]
    own_markers = {f"oci-images/{sha_tag}"}
    for name in sorted(OCI_IMAGES) if names is None else names:
        patterns.append(f"oci-images/{name}/sha-*")
        own_markers.add(f"oci-images/{name}/{sha_tag}")
    proc = subprocess.run(
        ["git", "tag", "--contains", "HEAD", "--list", *patterns],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=True,
    )
    newer_markers = [
        t.strip() for t in proc.stdout.splitlines() if t.strip() and t.strip() not in own_markers
    ]
    if newer_markers:
        filtered = [t for t in tags if t != "latest"]
        return filtered, False
    return list(tags), True


def filter_release_plan_tags(
    *,
    plan: list[PlannedOciImage],
    sha_tag: str,
    repo_root: Path = REPO_ROOT,
    registry: str | None = None,
    auth_user: str | None = None,
    auth_credential: str | None = None,
) -> tuple[list[PlannedOciImage], list[str]]:
    """Run stale-``latest`` filtering independently for each image in *plan*."""
    filtered_plan: list[PlannedOciImage] = []
    promoted: list[str] = []
    for entry in plan:
        filtered_tags, promote = filter_stale_latest_tags(
            tags=list(entry["tags"]),
            sha_tag=sha_tag,
            names=[entry["name"]],
            repo_root=repo_root,
            registry=registry,
            auth_user=auth_user,
            auth_credential=auth_credential,
        )
        filtered_plan.append({**entry, "tags": filtered_tags})
        if promote:
            promoted.append(entry["name"])
    return filtered_plan, promoted


def verify_planned_images(
    *,
    plan: list[PlannedOciImage],
    registry: str = DEFAULT_REGISTRY,
    timeout: float = 30.0,
    expected_revision: str | None = None,
) -> list[str]:
    """Verify every planned image's version tag is publicly pullable with both arches."""
    verified: list[str] = []
    for entry in plan:
        verified.extend(
            verify_public_images(
                names=[entry["name"]],
                tag=entry["version"],
                registry=registry,
                timeout=timeout,
                require_all_arches=True,
                expected_revision=expected_revision,
                expected_version=entry["version"],
            )
        )
    return verified


def _cmd_filter_tags(args: argparse.Namespace) -> int:
    tags = str(args.tags or "").split()
    filtered, promote = filter_stale_latest_tags(
        tags=tags,
        sha_tag=args.sha_tag,
        repo_root=Path(args.repo_root),
        registry=args.registry,
        auth_user=os.environ.get("GHCR_ACTOR") or None,
        auth_credential=os.environ.get("GHCR_TOKEN") or None,
    )
    if "latest" in tags and not promote:
        print(
            "Existing :latest revision or oci-images/sha-* marker is newer or diverged from HEAD; "
            f"publishing without 'latest': {filtered}",
            file=sys.stderr,
        )
    if args.github_output:
        with Path(args.github_output).open("a", encoding="utf-8") as fh:
            fh.write(f"tags={' '.join(filtered)}\n")
            fh.write(f"promote={'true' if promote else 'false'}\n")
    else:
        print(json.dumps({"tags": filtered, "promote": promote}, indent=2))
    return 0


def _cmd_verify_public(args: argparse.Namespace) -> int:
    names = sorted(OCI_IMAGES) if args.all else list(args.name)
    verified = verify_public_images(
        names=names,
        tag=args.tag,
        registry=args.registry,
    )
    for ref in verified:
        print(f"Verified public pull: {ref}")
    return 0


def _cmd_filter_plan(args: argparse.Namespace) -> int:
    plan: list[PlannedOciImage] = json.loads(args.plan_json)
    filtered_plan, promoted = filter_release_plan_tags(
        plan=plan,
        sha_tag=args.sha_tag,
        repo_root=Path(args.repo_root),
        registry=args.registry,
        auth_user=os.environ.get("GHCR_ACTOR") or None,
        auth_credential=os.environ.get("GHCR_TOKEN") or None,
    )
    for orig, filt in zip(plan, filtered_plan, strict=True):
        if "latest" in orig["tags"] and "latest" not in filt["tags"]:
            print(
                f"Existing :latest revision or marker for {orig['name']} is newer or diverged "
                f"from HEAD; publishing without 'latest': {filt['tags']}",
                file=sys.stderr,
            )
    if args.github_output:
        with Path(args.github_output).open("a", encoding="utf-8") as fh:
            fh.write(f"plan_json={json.dumps(filtered_plan)}\n")
            fh.write(f"promoted_images_json={json.dumps(promoted)}\n")
    else:
        print(json.dumps({"plan": filtered_plan, "promoted": promoted}, indent=2))
    return 0


def _cmd_merge_plan(args: argparse.Namespace) -> int:
    plan: list[PlannedOciImage] = json.loads(args.plan_json)
    expected_revision = (
        args.expected_revision
        if args.expected_revision is not None
        else (os.environ.get("GITHUB_SHA") or None)
    )
    published = merge_planned_images(
        plan=plan,
        digest_dir=Path(args.digest_dir),
        registry=args.registry,
        auth_user=os.environ.get("GHCR_ACTOR") or None,
        auth_credential=os.environ.get("GHCR_TOKEN") or None,
        expected_revision=expected_revision,
    )
    for ref in published:
        print(f"Published {ref}")
    return 0


def _cmd_verify_plan(args: argparse.Namespace) -> int:
    expected_revision = (
        args.expected_revision
        if args.expected_revision is not None
        else (os.environ.get("GITHUB_SHA") or None)
    )
    if args.from_uvr_plan:
        raw_plan = os.environ.get("UVR_PLAN", "{}")
        resolved = resolve_release_plan(
            json.loads(raw_plan),
            git_sha=expected_revision or "",
        )
        if not resolved["has_images"]:
            print("No GHCR OCI images in release plan; skipping verification.")
            return 0
        # For skipped-OCI recovery runs, verify every planned package's exact
        # version tag exists with both arches and matches the release commit.
        plan: list[PlannedOciImage] = [
            {**entry, "tags": [entry["version"]]} for entry in resolved["plan"]
        ]
    else:
        plan = json.loads(args.plan_json)
    verified = verify_planned_images(
        plan=plan,
        registry=args.registry,
        expected_revision=expected_revision,
    )
    for ref in verified:
        print(f"Verified public pull: {ref}")
    return 0


def _write_release_plan_output(out_path: Path, resolved: ReleasePlanResolution) -> None:
    with out_path.open("a", encoding="utf-8") as fh:
        fh.write(f"sha_tag={resolved['sha_tag']}\n")
        fh.write(f"has_images={'true' if resolved['has_images'] else 'false'}\n")
        fh.write(f"images_json={json.dumps(resolved['images'])}\n")
        fh.write(f"plan_json={json.dumps(resolved['plan'])}\n")
        fh.write(f"matrix_json={json.dumps(resolved['matrix'])}\n")


def _write_dispatch_output(out_path: Path, resolved: DispatchPlanResolution) -> None:
    with out_path.open("a", encoding="utf-8") as fh:
        fh.write(f"version={resolved['version']}\n")
        fh.write(f"sha_tag={resolved['sha_tag']}\n")
        fh.write(f"is_stable={'true' if resolved['is_stable'] else 'false'}\n")
        fh.write(f"tags={' '.join(resolved['tags'])}\n")
        fh.write(f"images_json={json.dumps(resolved['images'])}\n")


def _cmd_resolve_plan(args: argparse.Namespace) -> int:
    raw_plan = args.plan_json if args.plan_json is not None else os.environ.get("UVR_PLAN", "{}")
    plan = json.loads(raw_plan)
    sha = args.sha if args.sha is not None else os.environ.get("GITHUB_SHA", "")
    resolved = resolve_release_plan(plan, git_sha=sha)

    if args.github_output:
        _write_release_plan_output(Path(args.github_output), resolved)
    else:
        print(json.dumps(resolved, indent=2))
    return 0


def _cmd_resolve_dispatch(args: argparse.Namespace) -> int:
    sha = args.sha if args.sha is not None else os.environ.get("GITHUB_SHA", "")
    extra = str(args.extra_tags or "").split()
    resolved = resolve_dispatch_tags(
        git_sha=sha,
        extra_tags=extra,
        push_latest=args.push_latest,
    )
    if args.github_output:
        _write_dispatch_output(Path(args.github_output), resolved)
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
    merge_target = p_merge.add_mutually_exclusive_group(required=True)
    merge_target.add_argument("--name", action="append", choices=sorted(OCI_IMAGES))
    merge_target.add_argument(
        "--all", action="store_true", help="Validate and merge all OCI images"
    )
    p_merge.add_argument("--digest-dir", required=True)
    p_merge.add_argument("--tag", action="append", required=True)
    p_merge.add_argument("--registry", default=DEFAULT_REGISTRY)
    p_merge.set_defaults(func=_cmd_merge)

    p_plan = subparsers.add_parser("resolve-plan", help="Resolve OCI release tags from UVR_PLAN")
    p_plan.add_argument("--plan-json", default=None)
    p_plan.add_argument("--sha", default=None)
    p_plan.add_argument("--github-output", default=None)
    p_plan.set_defaults(func=_cmd_resolve_plan)

    p_dispatch = subparsers.add_parser(
        "resolve-dispatch", help="Resolve OCI tags for standalone workflow_dispatch runs"
    )
    p_dispatch.add_argument("--sha", default=None)
    p_dispatch.add_argument("--extra-tags", default="")
    p_dispatch.add_argument("--push-latest", action="store_true")
    p_dispatch.add_argument("--github-output", default=None)
    p_dispatch.set_defaults(func=_cmd_resolve_dispatch)

    p_verify = subparsers.add_parser(
        "verify-public", help="Verify published GHCR images are anonymously pullable"
    )
    verify_target = p_verify.add_mutually_exclusive_group(required=True)
    verify_target.add_argument("--name", action="append", choices=sorted(OCI_IMAGES))
    verify_target.add_argument("--all", action="store_true", help="Verify all published OCI images")
    p_verify.add_argument("--tag", required=True)
    p_verify.add_argument("--registry", default=DEFAULT_REGISTRY)
    p_verify.set_defaults(func=_cmd_verify_public)

    p_filter = subparsers.add_parser(
        "filter-tags",
        help="Drop 'latest' if a newer or diverged commit is already serving :latest",
    )
    p_filter.add_argument("--sha-tag", required=True)
    p_filter.add_argument("--tags", required=True)
    p_filter.add_argument("--registry", default=None)
    p_filter.add_argument("--repo-root", default=str(REPO_ROOT))
    p_filter.add_argument("--github-output", default=None)
    p_filter.set_defaults(func=_cmd_filter_tags)

    p_filter_plan = subparsers.add_parser(
        "filter-plan",
        help="Drop 'latest' per image in a release plan if a newer commit serves :latest",
    )
    p_filter_plan.add_argument("--plan-json", required=True)
    p_filter_plan.add_argument("--sha-tag", required=True)
    p_filter_plan.add_argument("--registry", default=None)
    p_filter_plan.add_argument("--repo-root", default=str(REPO_ROOT))
    p_filter_plan.add_argument("--github-output", default=None)
    p_filter_plan.set_defaults(func=_cmd_filter_plan)

    p_merge_plan = subparsers.add_parser(
        "merge-plan",
        help="Merge per-arch digests for every image in a resolved release plan",
    )
    p_merge_plan.add_argument("--plan-json", required=True)
    p_merge_plan.add_argument("--digest-dir", required=True)
    p_merge_plan.add_argument("--registry", default=DEFAULT_REGISTRY)
    p_merge_plan.add_argument(
        "--expected-revision",
        default=None,
        help="Require org.opencontainers.image.revision to match this SHA (defaults to GITHUB_SHA)",
    )
    p_merge_plan.set_defaults(func=_cmd_merge_plan)

    p_verify_plan = subparsers.add_parser(
        "verify-plan",
        help="Verify every image in a resolved release plan is anonymously pullable",
    )
    verify_plan_source = p_verify_plan.add_mutually_exclusive_group(required=True)
    verify_plan_source.add_argument("--plan-json", default=None)
    verify_plan_source.add_argument(
        "--from-uvr-plan",
        action="store_true",
        help="Read UVR_PLAN from environment and verify each planned package's version tag",
    )
    p_verify_plan.add_argument("--registry", default=DEFAULT_REGISTRY)
    p_verify_plan.add_argument(
        "--expected-revision",
        default=None,
        help="Require org.opencontainers.image.revision to match this SHA (defaults to GITHUB_SHA)",
    )
    p_verify_plan.set_defaults(func=_cmd_verify_plan)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
