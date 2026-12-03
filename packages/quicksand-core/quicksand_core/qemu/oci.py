"""Dockerless OCI image pulling and ext4 disk creation.

Pulls container images directly from any OCI Distribution v2 registry
(Docker Hub, GHCR, MCR, ECR, local registries, etc.) using ``httpx``, merges
the tar layers in pure Python (applying OCI whiteouts without touching host
filesystem semantics), and formats a real ext4 ``image.qcow2`` inside a brief
one-shot ``quicksand-kernel`` VM (``quicksand.mkfs=1``).

Works identically on macOS, Linux, and Windows with **zero Docker dependency**.
"""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import datetime as _dt
import gzip
import hashlib
import importlib
import io
import json
import logging
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.parse
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx

from .._types import (
    NO_WINDOW_CREATIONFLAGS,
    EnvironmentVariables,
    FilePatterns,
    ImageConfig,
    LocalImageManifest,
)
from ..host.arch import Architecture, _detect_architecture
from ..host.os_ import Accelerator
from .image_resolver import LOCAL_IMAGE_VERSION, QUICKSAND_KERNEL
from .platform import get_platform_config_for_arch, get_runtime

logger = logging.getLogger("quicksand.oci")

OCI_REF_PREFIX = "docker://"

_DOCKER_HUB_REGISTRY = "registry-1.docker.io"
_DOCKER_HUB_ALIASES = frozenset({"docker.io", "index.docker.io", _DOCKER_HUB_REGISTRY})
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_WWW_AUTH_PARAM_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_-]*)="((?:\\.|[^"\\])*)"')

_MEDIA_OCI_INDEX = "application/vnd.oci.image.index.v1+json"
_MEDIA_DOCKER_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
_MEDIA_OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_MEDIA_DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"

_MANIFEST_ACCEPT = ", ".join(
    [_MEDIA_OCI_INDEX, _MEDIA_DOCKER_LIST, _MEDIA_OCI_MANIFEST, _MEDIA_DOCKER_MANIFEST]
)
_INDEX_MEDIA_TYPES = frozenset({_MEDIA_OCI_INDEX, _MEDIA_DOCKER_LIST})

_COMPLETE_MARKER = ".complete"
_MIN_DISK_BYTES = 256 * 1024 * 1024  # 256 MiB virtual sparse ext4
_DISK_ALIGN_BYTES = 64 * 1024 * 1024  # round up to 64 MiB increments
_DISK_HEADROOM_FACTOR = 1.45
_DISK_FIXED_OVERHEAD = 64 * 1024 * 1024
_MKFS_TIMEOUT_SECS = 180
_MAX_REDIRECTS = 10


# =====================================================================
# Reference parsing & cache paths
# =====================================================================


def is_oci_ref(image: str) -> bool:
    """Return True if *image* is a ``docker://...`` OCI image reference."""
    return image.startswith(OCI_REF_PREFIX)


def default_oci_cache_dir() -> Path:
    """Return the default OCI cache root (``~/.quicksand/cache/oci``)."""
    return Path.home() / ".quicksand" / "cache" / "oci"


@dataclasses.dataclass(frozen=True)
class OciImageRef:
    """Parsed OCI image reference."""

    original: str
    registry: str
    repository: str
    tag: str | None
    digest: str | None

    @property
    def reference(self) -> str:
        """Manifest reference segment (digest takes precedence over tag)."""
        if self.digest:
            return self.digest
        return self.tag or "latest"

    @property
    def canonical(self) -> str:
        """Canonical ``docker://<registry>/<repository>[:<tag>][@<digest>]`` string."""
        ref = f"{OCI_REF_PREFIX}{self.registry}/{self.repository}"
        if self.tag:
            ref += f":{self.tag}"
        if self.digest:
            ref += f"@{self.digest}"
        return ref

    @property
    def display_name(self) -> str:
        """Short filesystem-safe display name for ``LocalImageManifest.name``."""
        repo = self.repository
        if self.registry == _DOCKER_HUB_REGISTRY and repo.startswith("library/"):
            repo = repo[len("library/") :]
        suffix = self.tag or (self.digest.split(":", 1)[1][:12] if self.digest else "latest")
        raw = f"{repo}-{suffix}"
        cleaned = _SAFE_NAME_RE.sub("-", raw).strip(".-")
        return (cleaned or "oci-image")[:120]


def parse_oci_ref(ref: str) -> OciImageRef:
    """Parse a ``docker://...`` image reference into registry, repo, tag, digest.

    Follows Docker / OCI canonicalization rules:

    - ``docker://alpine:3.23`` -> ``registry-1.docker.io``, ``library/alpine``, ``3.23``
    - ``docker://alpine`` -> ``registry-1.docker.io``, ``library/alpine``, ``latest``
    - ``docker://ghcr.io/org/app:v1`` -> ``ghcr.io``, ``org/app``, ``v1``
    - ``docker://localhost:5000/img@sha256:...`` -> ``localhost:5000``, ``img``, digest
    """
    if not is_oci_ref(ref):
        raise ValueError(f"Expected a '{OCI_REF_PREFIX}' image reference, got {ref!r}")
    body = ref[len(OCI_REF_PREFIX) :].strip()
    if not body:
        raise ValueError(f"Empty OCI image reference: {ref!r}")

    digest: str | None = None
    if "@" in body:
        body, digest = body.rsplit("@", 1)
        if not _DIGEST_RE.match(digest):
            raise ValueError(
                f"Unsupported or malformed OCI digest {digest!r} in {ref!r} "
                "(expected 'sha256:<64 hex chars>')"
            )

    # Split optional registry from repository[:tag]. The first path segment is a
    # registry hostname if it contains '.', ':', or equals 'localhost'.
    if "/" in body:
        first, rest = body.split("/", 1)
        if "." in first or ":" in first or first == "localhost":
            registry = first
            repo_and_tag = rest
        else:
            registry = _DOCKER_HUB_REGISTRY
            repo_and_tag = body
    else:
        registry = _DOCKER_HUB_REGISTRY
        repo_and_tag = body

    if registry in _DOCKER_HUB_ALIASES:
        registry = _DOCKER_HUB_REGISTRY

    tag: str | None = None
    if ":" in repo_and_tag:
        repository, tag = repo_and_tag.rsplit(":", 1)
        if not tag or "/" in tag:
            raise ValueError(f"Invalid tag in OCI image reference: {ref!r}")
    else:
        repository = repo_and_tag
        if digest is None:
            tag = "latest"

    repository = repository.strip("/")
    if not repository or ".." in repository.split("/"):
        raise ValueError(f"Invalid repository in OCI image reference: {ref!r}")

    if registry == _DOCKER_HUB_REGISTRY and "/" not in repository:
        repository = f"library/{repository}"

    return OciImageRef(
        original=ref,
        registry=registry,
        repository=repository,
        tag=tag,
        digest=digest,
    )


def _normalize_target_arch(arch: str | None) -> str:
    """Return ``'amd64'`` or ``'arm64'`` for *arch* (defaults to host arch)."""
    if arch is None:
        return str(_detect_architecture())
    norm = arch.lower()
    if norm in ("amd64", "x86_64"):
        return str(Architecture.X86_64)
    if norm in ("arm64", "aarch64"):
        return str(Architecture.ARM64)
    raise ValueError(f"Unsupported architecture {arch!r}; expected 'amd64' or 'arm64'")


# =====================================================================
# Docker config credentials & OCI Distribution v2 client
# =====================================================================


def _load_docker_basic_auth(registry: str) -> str | None:
    """Return a ``Basic <b64>`` header value from ``~/.docker/config.json``, if present."""
    docker_dir = Path(os.environ.get("DOCKER_CONFIG", str(Path.home() / ".docker")))
    config_path = docker_dir / "config.json"
    if not config_path.is_file():
        return None
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    auths = data.get("auths")
    if not isinstance(auths, dict):
        return None

    candidates = [registry, f"https://{registry}", f"https://{registry}/v2/"]
    if registry == _DOCKER_HUB_REGISTRY:
        candidates.extend(
            [
                "https://index.docker.io/v1/",
                "https://index.docker.io/v2/",
                "index.docker.io",
                "docker.io",
            ]
        )

    for key in candidates:
        entry = auths.get(key)
        if not isinstance(entry, dict):
            continue
        raw_auth = entry.get("auth")
        if isinstance(raw_auth, str) and raw_auth.strip():
            return f"Basic {raw_auth.strip()}"
        username = entry.get("username")
        password = entry.get("password")
        if isinstance(username, str) and isinstance(password, str):
            token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
            return f"Basic {token}"
    return None


def _parse_bearer_challenge(header: str) -> dict[str, str] | None:
    """Parse ``WWW-Authenticate: Bearer realm="...",service="...",scope="..."``."""
    stripped = header.strip()
    if not stripped.lower().startswith("bearer "):
        return None
    params: dict[str, str] = {}
    for match in _WWW_AUTH_PARAM_RE.finditer(stripped[7:]):
        params[match.group(1).lower()] = match.group(2).replace('\\"', '"')
    if "realm" not in params:
        return None
    return params


def _is_local_registry(registry: str) -> bool:
    host = registry.rsplit(":", 1)[0].strip("[]").lower()
    return host in ("localhost", "127.0.0.1", "::1")


def _url_origin(url: str) -> tuple[str, str, int | None]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else None
    return (scheme, host, port)


class _OciRegistryClient:
    """Minimal OCI Distribution v2 HTTP client with Bearer auth & safe redirects."""

    def __init__(
        self,
        registry: str,
        *,
        client: httpx.Client | None = None,
        scheme: str | None = None,
    ) -> None:
        self.registry = registry
        if scheme is not None:
            self._scheme = scheme
        elif _is_local_registry(registry) and os.environ.get("QUICKSAND_OCI_INSECURE", "1") != "0":
            self._scheme = "http"
        else:
            self._scheme = "https"
        self._owns_client = client is None
        self._client = client or httpx.Client(
            timeout=httpx.Timeout(connect=30.0, read=120.0, write=30.0, pool=30.0),
            follow_redirects=False,
        )
        self._basic_auth = _load_docker_basic_auth(registry)
        self._token_cache: dict[tuple[str, str, str], str] = {}

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> _OciRegistryClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _base_url(self) -> str:
        return f"{self._scheme}://{self.registry}"

    def _fetch_bearer_token(self, challenge: dict[str, str]) -> str:
        realm = challenge["realm"]
        service = challenge.get("service", "")
        scope = challenge.get("scope", "")
        cache_key = (realm, service, scope)
        if cache_key in self._token_cache:
            return self._token_cache[cache_key]

        params: dict[str, str] = {}
        if service:
            params["service"] = service
        if scope:
            params["scope"] = scope

        headers: dict[str, str] = {}
        if self._basic_auth:
            headers["Authorization"] = self._basic_auth

        resp = self._client.get(realm, params=params, headers=headers, follow_redirects=True)
        resp.raise_for_status()
        payload = resp.json()
        token = payload.get("token") or payload.get("access_token")
        if not isinstance(token, str) or not token:
            raise RuntimeError(f"OCI auth endpoint {realm} returned no bearer token")
        self._token_cache[cache_key] = token
        return token

    def _request_with_auth(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        stream: bool = False,
    ) -> httpx.Response:
        """Issue GET with Bearer challenge handling and origin-checked redirects."""
        req_headers = dict(headers or {})
        resp = self._send_following_redirects(url, req_headers, stream=stream)
        if resp.status_code == 401:
            www_auth = resp.headers.get("www-authenticate", "")
            challenge = _parse_bearer_challenge(www_auth)
            if challenge is not None:
                resp.close()
                token = self._fetch_bearer_token(challenge)
                req_headers["Authorization"] = f"Bearer {token}"
                resp = self._send_following_redirects(url, req_headers, stream=stream)
            elif self._basic_auth and "Authorization" not in req_headers:
                resp.close()
                req_headers["Authorization"] = self._basic_auth
                resp = self._send_following_redirects(url, req_headers, stream=stream)
        return resp

    def _send_following_redirects(
        self,
        url: str,
        headers: dict[str, str],
        *,
        stream: bool,
    ) -> httpx.Response:
        current_url = url
        current_headers = dict(headers)
        for _ in range(_MAX_REDIRECTS + 1):
            req = self._client.build_request("GET", current_url, headers=current_headers)
            resp = self._client.send(req, stream=stream, follow_redirects=False)
            if resp.status_code not in (301, 302, 303, 307, 308):
                return resp
            location = resp.headers.get("location")
            if not location:
                return resp
            next_url = urllib.parse.urljoin(current_url, location)
            # Strip Authorization on cross-origin redirects (e.g. registry -> CDN/S3).
            if _url_origin(next_url) != _url_origin(current_url):
                current_headers.pop("Authorization", None)
            resp.close()
            current_url = next_url
        raise RuntimeError(f"Too many HTTP redirects while fetching {url}")

    def fetch_manifest(
        self,
        repository: str,
        reference: str,
        *,
        target_arch: str,
    ) -> tuple[dict[str, Any], str]:
        """Fetch and resolve an OCI/Docker manifest for *target_arch*.

        Returns ``(manifest_dict, platform_manifest_digest)``.
        """
        url = f"{self._base_url()}/v2/{repository}/manifests/{reference}"
        resp = self._request_with_auth(url, headers={"Accept": _MANIFEST_ACCEPT})
        try:
            resp.raise_for_status()
            raw = resp.content
            header_digest = resp.headers.get("docker-content-digest", "").strip()
            media_type = resp.headers.get("content-type", "").split(";", 1)[0].strip()
        finally:
            resp.close()

        computed_digest = f"sha256:{hashlib.sha256(raw).hexdigest()}"
        if _DIGEST_RE.match(reference) and computed_digest != reference:
            raise RuntimeError(
                f"Manifest digest mismatch for {repository}@{reference}: got {computed_digest}"
            )
        manifest_digest = (
            computed_digest
            if not _DIGEST_RE.match(header_digest) or header_digest != computed_digest
            else header_digest
        )

        doc = json.loads(raw)
        doc_media = doc.get("mediaType") or media_type

        if doc_media in _INDEX_MEDIA_TYPES or "manifests" in doc:
            chosen = _select_platform_manifest(doc.get("manifests") or [], target_arch)
            if chosen is None:
                available = sorted(
                    {
                        f"{(m.get('platform') or {}).get('os', '?')}/"
                        f"{(m.get('platform') or {}).get('architecture', '?')}"
                        for m in (doc.get("manifests") or [])
                    }
                )
                raise RuntimeError(
                    f"Image {repository}:{reference} has no linux/{target_arch} manifest "
                    f"(available: {', '.join(available) or 'none'})"
                )
            sub_digest = chosen["digest"]
            if not _DIGEST_RE.match(sub_digest):
                raise RuntimeError(f"Unsupported platform manifest digest: {sub_digest!r}")
            return self.fetch_manifest(repository, sub_digest, target_arch=target_arch)

        if "config" not in doc or "layers" not in doc:
            raise RuntimeError(
                f"Unsupported OCI manifest format for {repository}:{reference} "
                f"(mediaType={doc_media!r})"
            )
        return doc, manifest_digest

    def download_blob(self, repository: str, digest: str, blobs_dir: Path) -> Path:
        """Download and SHA-256 verify *digest* into content-addressed *blobs_dir*."""
        if not _DIGEST_RE.match(digest):
            raise ValueError(f"Unsupported OCI blob digest: {digest!r}")
        algo, hex_digest = digest.split(":", 1)
        dest_dir = blobs_dir / algo
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / hex_digest
        if dest.is_file():
            return dest

        url = f"{self._base_url()}/v2/{repository}/blobs/{digest}"
        tmp = dest_dir / f".{hex_digest}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
        hasher = hashlib.sha256()
        try:
            resp = self._request_with_auth(url, stream=True)
            try:
                resp.raise_for_status()
                with tmp.open("wb") as fh:
                    for chunk in resp.iter_bytes(chunk_size=1024 * 1024):
                        hasher.update(chunk)
                        fh.write(chunk)
            finally:
                resp.close()

            actual = f"sha256:{hasher.hexdigest()}"
            if actual != digest:
                raise RuntimeError(f"Blob digest mismatch for {repository}@{digest}: got {actual}")
            os.replace(tmp, dest)
            return dest
        except Exception:
            tmp.unlink(missing_ok=True)
            raise


def _select_platform_manifest(
    manifests: list[dict[str, Any]],
    target_arch: str,
) -> dict[str, Any] | None:
    """Pick the best ``linux/<target_arch>`` entry from an OCI index / manifest list."""
    candidates: list[dict[str, Any]] = []
    for entry in manifests:
        platform = entry.get("platform") or {}
        if platform.get("os") != "linux":
            continue
        if platform.get("architecture") != target_arch:
            continue
        # Skip BuildKit attestation manifests (they set architecture=unknown,
        # but guard on annotations too just in case).
        annotations = entry.get("annotations") or {}
        if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
            continue
        candidates.append(entry)

    if not candidates:
        return None
    if target_arch == "arm64":
        # Prefer v8 or unspecified variant over exotic variants.
        for c in candidates:
            variant = (c.get("platform") or {}).get("variant", "")
            if variant in ("", "v8"):
                return c
    return candidates[0]


def parse_oci_image_config(raw_config: dict[str, Any]) -> ImageConfig:
    """Extract Quicksand's :class:`ImageConfig` from an OCI/Docker image config JSON."""
    cfg = raw_config.get("config") or {}
    env: dict[str, str] = {}
    for item in cfg.get("Env") or []:
        if isinstance(item, str) and "=" in item:
            key, _, value = item.partition("=")
            env[key] = value
    return ImageConfig(
        env=env,
        workdir=cfg.get("WorkingDir") or None,
        user=cfg.get("User") or None,
        entrypoint=list(cfg.get("Entrypoint") or []),
        cmd=list(cfg.get("Cmd") or []),
    )


# =====================================================================
# Pure-Python OCI layer whiteout merger
# =====================================================================


def _normalize_tar_path(raw: str) -> str:
    """Normalize a tar member path to a clean relative POSIX path.

    Returns ``""`` for the archive root (``"."`` or ``"/"``). Raises
    :class:`ValueError` if any component attempts ``..`` traversal.
    """
    parts: list[str] = []
    for seg in raw.replace("\\", "/").split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            raise ValueError(f"OCI layer tar entry escapes root: {raw!r}")
        parts.append(seg)
    return "/".join(parts)


@contextlib.contextmanager
def _open_layer_tar(blob_path: Path, media_type: str = "") -> Iterator[tarfile.TarFile]:
    """Open an OCI layer blob (uncompressed, gzip, or zstd) as a streaming TarFile."""
    with blob_path.open("rb") as probe:
        magic = probe.read(4)

    if magic[:2] == b"\x1f\x8b" or "gzip" in media_type:
        with gzip.open(blob_path, "rb") as gz, tarfile.open(fileobj=gz, mode="r|") as tf:
            yield tf
        return

    if magic == b"\x28\xb5\x2f\xfd" or "zstd" in media_type:
        # Support Python 3.14+ stdlib compression.zstd or optional zstandard package.
        try:
            _stdlib_zstd = importlib.import_module("compression.zstd")

            with (
                _stdlib_zstd.open(blob_path, "rb") as zs,
                tarfile.open(fileobj=zs, mode="r|") as tf,
            ):
                yield tf
            return
        except ImportError:
            pass
        try:
            zstandard = importlib.import_module("zstandard")

            dctx = zstandard.ZstdDecompressor()
            with (
                blob_path.open("rb") as raw_fh,
                dctx.stream_reader(raw_fh) as zs,
                tarfile.open(fileobj=zs, mode="r|") as tf,
            ):
                yield tf
            return
        except ImportError as e:
            raise RuntimeError(
                f"OCI layer {blob_path.name} is zstd-compressed, which requires Python 3.14+ "
                "or the 'zstandard' package (pip install zstandard)."
            ) from e

    with tarfile.open(blob_path, mode="r|") as tf:
        yield tf


def merge_oci_layers_to_tar(
    layers: list[tuple[Path, str]],
    out_tar: Path,
) -> tuple[int, int]:
    """Merge OCI image layers (bottom-to-top) into a single POSIX PAX tar.

    Applies OCI whiteouts (``.wh.<name>`` and ``.wh..wh..opq``) purely in
    memory without ever extracting Linux files onto the host filesystem.
    Preserves hardlink payloads even when an upper layer whiteouts the
    original hardlink target.

    Returns ``(total_payload_bytes, entry_count)``.
    """
    # Pass 1: single streaming scan per layer to compute winning entries after
    # all overwrites and OCI whiteouts.
    # active_paths[path] = (layer_idx, member_idx) whose payload/metadata backs path.
    active_paths: dict[str, tuple[int, int]] = {}
    is_dir_map: dict[str, bool] = {}
    # hardlinks[path] = normalized target path (only for non-promoted hardlinks).
    hardlinks: dict[str, str] = {}

    def _delete_path(target: str) -> None:
        """Remove *target* (and descendants if a directory), promoting surviving hardlinks."""
        prefix = target + "/"
        to_remove = [p for p in list(active_paths) if p == target or p.startswith(prefix)]
        removed_set = set(to_remove)
        for p in to_remove:
            orig_key = active_paths.pop(p, None)
            is_dir_map.pop(p, None)
            hardlinks.pop(p, None)

            if orig_key is None:
                continue
            # If any surviving hardlink outside the deleted subtree pointed to p,
            # promote the first survivor to carry p's payload and repoint the rest.
            dependents = [hl for hl, tgt in hardlinks.items() if tgt == p and hl not in removed_set]
            if dependents:
                promoted = dependents[0]
                hardlinks.pop(promoted, None)
                active_paths[promoted] = orig_key
                for sibling in dependents[1:]:
                    hardlinks[sibling] = promoted

    for layer_idx, (blob_path, media_type) in enumerate(layers):
        with _open_layer_tar(blob_path, media_type) as tf:
            for member_idx, member in enumerate(tf):
                norm = _normalize_tar_path(member.name)
                if not norm:
                    continue
                parent, _, base = norm.rpartition("/")

                if base == ".wh..wh..opq":
                    # Opaque directory: drop earlier-layer entries strictly under parent.
                    dir_prefix = (parent + "/") if parent else ""
                    stale = [
                        p
                        for p, (l_idx, _) in list(active_paths.items())
                        if l_idx < layer_idx and (not dir_prefix or p.startswith(dir_prefix))
                    ]
                    for p in stale:
                        _delete_path(p)
                    continue

                if base.startswith(".wh."):
                    target_name = base[4:]
                    if not target_name:
                        continue
                    target = f"{parent}/{target_name}" if parent else target_name
                    _delete_path(target)
                    continue

                # Overwriting an existing entry: if directory <-> non-directory
                # type changes (or replacing a file with a new file), remove old
                # state cleanly so surviving hardlinks are promoted.
                if norm in active_paths:
                    was_dir = is_dir_map.get(norm, False)
                    now_dir = member.isdir()
                    if not (was_dir and now_dir):
                        _delete_path(norm)

                active_paths[norm] = (layer_idx, member_idx)
                is_dir_map[norm] = member.isdir()
                if member.islnk():
                    hardlinks[norm] = _normalize_tar_path(member.linkname)
                else:
                    hardlinks.pop(norm, None)

    # Reverse index: (layer_idx, member_idx) -> list of surviving paths backed by it.
    key_to_paths: dict[tuple[int, int], list[str]] = {}
    for path, key in active_paths.items():
        key_to_paths.setdefault(key, []).append(path)

    # Pass 2: stream surviving entries (including promoted hardlinks) into out_tar.
    total_bytes = 0
    entry_count = 0
    with tarfile.open(out_tar, "w", format=tarfile.PAX_FORMAT) as out_tf:
        for layer_idx, (blob_path, media_type) in enumerate(layers):
            with _open_layer_tar(blob_path, media_type) as tf:
                for member_idx, member in enumerate(tf):
                    out_paths = key_to_paths.get((layer_idx, member_idx))
                    if not out_paths:
                        continue

                    data_bytes: bytes | None = None
                    extracted = tf.extractfile(member) if member.isfile() else None
                    if extracted is not None and len(out_paths) > 1:
                        data_bytes = extracted.read()

                    for out_path in out_paths:
                        info = _clone_tarinfo(member, out_path)
                        if info.islnk():
                            info.linkname = hardlinks.get(
                                out_path, _normalize_tar_path(info.linkname)
                            )
                        if info.isfile():
                            if data_bytes is not None:
                                out_tf.addfile(info, io.BytesIO(data_bytes))
                            else:
                                out_tf.addfile(info, extracted)
                            total_bytes += info.size
                        else:
                            out_tf.addfile(info)
                        entry_count += 1

    return total_bytes, entry_count


def _clone_tarinfo(src: tarfile.TarInfo, new_name: str) -> tarfile.TarInfo:
    """Copy a TarInfo with a clean normalized name and preserved POSIX metadata."""
    info = tarfile.TarInfo(name=new_name)
    info.size = src.size if src.isfile() else 0
    info.mtime = src.mtime
    info.mode = src.mode & 0o7777
    info.type = src.type
    info.linkname = src.linkname
    info.uid = src.uid
    info.gid = src.gid
    info.uname = src.uname
    info.gname = src.gname
    info.devmajor = src.devmajor
    info.devminor = src.devminor
    return info


# =====================================================================
# One-shot quicksand-kernel mkfs VM (tar -> ext4 qcow2)
# =====================================================================


def _compute_disk_geometry(total_payload_bytes: int, entry_count: int) -> tuple[int, int]:
    """Return ``(virtual_disk_bytes, inode_count)`` for an ext4 rootfs."""
    raw_bytes = int(total_payload_bytes * _DISK_HEADROOM_FACTOR) + _DISK_FIXED_OVERHEAD
    disk_bytes = max(raw_bytes, _MIN_DISK_BYTES)
    rem = disk_bytes % _DISK_ALIGN_BYTES
    if rem:
        disk_bytes += _DISK_ALIGN_BYTES - rem
    inodes = max(entry_count * 2 + 8192, 16384)
    return disk_bytes, inodes


def _resolve_mkfs_kernel(target_arch: str) -> tuple[str, Path, Path, str]:
    """Return ``(vm_arch, kernel_path, initrd_path, kernel_version)`` for the mkfs VM.

    Prefers the **host** architecture's ``quicksand-kernel`` so the one-shot
    ext4 formatting VM always runs at native HVF/KVM/WHPX speed (ext4's on-disk
    format is little-endian and identical for ``amd64`` and ``arm64``). Falls
    back to *target_arch* if only that kernel is installed.
    """
    try:
        from quicksand_kernel import get_kernel
    except ImportError as e:
        raise RuntimeError(
            "Pulling docker:// images without Docker requires the quicksand-kernel package.\n"
            "Install it with:  quicksand install kernel"
        ) from e

    host_arch = str(_detect_architecture())
    tried: list[str] = []
    for candidate_arch in dict.fromkeys([host_arch, target_arch]):
        tried.append(candidate_arch)
        try:
            art = get_kernel(candidate_arch)
            return candidate_arch, art.kernel, art.initrd, art.version
        except FileNotFoundError:
            continue

    raise RuntimeError(
        f"quicksand-kernel is not installed for {', '.join(tried)}.\n"
        "Install it with:  quicksand install kernel"
    )


def _build_ext4_qcow2_via_vm(
    rootfs_tar: Path,
    out_qcow2: Path,
    *,
    disk_bytes: int,
    inodes: int,
    target_arch: str,
) -> str:
    """Format *out_qcow2* as ext4 and extract *rootfs_tar* via ``quicksand-kernel``.

    Returns the ``quicksand-kernel`` version string used.
    """
    vm_arch, kernel_path, initrd_path, kernel_version = _resolve_mkfs_kernel(target_arch)
    platform_cfg = get_platform_config_for_arch(vm_arch)
    runtime_info = get_runtime(platform_cfg)

    # Create a blank sparse qcow2 image on the host via bundled qemu-img.
    out_qcow2.parent.mkdir(parents=True, exist_ok=True)
    create_res = subprocess.run(
        [
            str(runtime_info.qemu_img),
            "create",
            "-f",
            "qcow2",
            str(out_qcow2),
            str(disk_bytes),
        ],
        capture_output=True,
        text=True,
        creationflags=NO_WINDOW_CREATIONFLAGS,
    )
    if create_res.returncode != 0:
        raise RuntimeError(f"qemu-img create failed: {create_res.stderr.strip()}")

    # Determine accelerator (use HW accel only when vm_arch matches host arch).
    host_arch = str(_detect_architecture())
    accel: Accelerator | None = None
    if vm_arch == host_arch:
        accel = platform_cfg.get_accelerator()
    has_hw_accel = accel in (Accelerator.KVM, Accelerator.HVF)

    tar_size = rootfs_tar.stat().st_size
    virtio_blk = platform_cfg.virtio_blk_device

    cmd: list[str] = [
        str(runtime_info.qemu_binary),
        "-nodefaults",
        "-machine",
        platform_cfg.machine_type,
        "-m",
        "512M",
        "-smp",
        "2",
        "-nographic",
        "-vga",
        "none",
    ]
    if runtime_info.data_dir and runtime_info.data_dir.exists():
        cmd.extend(["-L", str(runtime_info.data_dir)])
    cmd.extend(platform_cfg.arch.build_cpu_args(has_hw_accel))
    if accel:
        accel_arg = accel.value
        if accel == Accelerator.WHPX and platform_cfg.arch.arch_type == Architecture.X86_64:
            accel_arg = "whpx,kernel-irqchip=off"
        cmd.extend(["-accel", accel_arg])

    qcow2_escaped = str(out_qcow2).replace(",", ",,")
    tar_escaped = str(rootfs_tar).replace(",", ",,")
    cmd.extend(
        [
            "-drive",
            f"file={qcow2_escaped},format=qcow2,if=none,id=drive0,cache=unsafe",
            "-device",
            f"{virtio_blk},drive=drive0,serial=qs-root",
            "-drive",
            f"file={tar_escaped},format=raw,readonly=on,if=none,id=drive1",
            "-device",
            f"{virtio_blk},drive=drive1,serial=qs-tar",
            "-serial",
            "stdio",
            "-kernel",
            str(kernel_path),
            "-initrd",
            str(initrd_path),
            "-append",
            (
                f"console={platform_cfg.console_device} quiet loglevel=0 raid=noautodetect "
                f"quicksand.mkfs=1 quicksand.tar_bytes={tar_size} quicksand.inodes={inodes}"
            ),
        ]
    )

    env = os.environ.copy()
    if runtime_info.module_dir and runtime_info.module_dir.exists():
        env[EnvironmentVariables.QEMU_MODULE_DIR] = str(runtime_info.module_dir)

    logger.debug("Running mkfs VM (%s): %s", vm_arch, " ".join(cmd))
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=_MKFS_TIMEOUT_SECS,
            env=env,
            creationflags=NO_WINDOW_CREATIONFLAGS,
        )
    except subprocess.TimeoutExpired as e:
        raise RuntimeError(
            f"Timed out after {_MKFS_TIMEOUT_SECS}s building ext4 rootfs image"
        ) from e

    stdout = proc.stdout or ""
    if "QUICKSAND_MKFS_OK" not in stdout:
        err_lines = [ln for ln in stdout.splitlines() if "QUICKSAND_MKFS_ERR" in ln]
        detail = (
            err_lines[-1]
            if err_lines
            else (proc.stderr or stdout).strip()[-600:] or f"exit code {proc.returncode}"
        )
        raise RuntimeError(f"Failed to build ext4 rootfs via quicksand-kernel: {detail}")

    return kernel_version


# =====================================================================
# Public entry point: pull_oci_image
# =====================================================================


def _image_cache_dir(cache_root: Path, manifest_digest: str) -> Path:
    safe_digest = manifest_digest.replace(":", "-")
    return cache_root / "images" / safe_digest


def _tag_pointer_path(cache_root: Path, canonical_ref: str, target_arch: str) -> Path:
    key = hashlib.sha256(f"{canonical_ref}|{target_arch}".encode()).hexdigest()
    return cache_root / "tags" / f"{key}.json"


def _is_cached_image_ready(image_dir: Path) -> bool:
    return (
        (image_dir / _COMPLETE_MARKER).is_file()
        and (image_dir / FilePatterns.MANIFEST).is_file()
        and (image_dir / FilePatterns.LOCAL_IMAGE_QCOW2).is_file()
    )


def pull_oci_image(
    ref: str,
    *,
    arch: str | None = None,
    cache_root: Path | None = None,
    force: bool = False,
    http_client: httpx.Client | None = None,
    scheme: str | None = None,
) -> Path:
    """Pull a ``docker://...`` OCI image without Docker and return its cached image dir.

    The returned directory is a standard Quicksand local image directory
    (``manifest.json`` + ``image.qcow2``) cached under
    ``~/.quicksand/cache/oci/images/<digest>/`` so subsequent launches and
    ``save()``/``restore()`` are instant.

    Args:
        ref: OCI image reference starting with ``docker://`` (for example
            ``"docker://alpine:3.23"`` or ``"docker://ghcr.io/org/app:v1"``).
        arch: Target guest architecture (``"amd64"`` or ``"arm64"``). Defaults
            to the host architecture.
        cache_root: Override cache directory (defaults to
            ``~/.quicksand/cache/oci``).
        force: Rebuild even if the resolved digest is already cached.
        http_client: Optional custom :class:`httpx.Client` (used in tests).
        scheme: Optional URL scheme override (``"http"`` or ``"https"``).
    """
    parsed = parse_oci_ref(ref)
    target_arch = _normalize_target_arch(arch)
    root = Path(cache_root) if cache_root is not None else default_oci_cache_dir()
    blobs_dir = root / "blobs"
    tag_ptr = _tag_pointer_path(root, parsed.canonical, target_arch)

    # Fast path: digest-pinned reference already cached -> zero network calls.
    if not force and parsed.digest is not None:
        direct_dir = _image_cache_dir(root, parsed.digest)
        if _is_cached_image_ready(direct_dir):
            logger.debug("Using cached digest-pinned OCI image: %s", direct_dir)
            return direct_dir

    with _OciRegistryClient(parsed.registry, client=http_client, scheme=scheme) as client:
        try:
            manifest, manifest_digest = client.fetch_manifest(
                parsed.repository,
                parsed.reference,
                target_arch=target_arch,
            )
        except httpx.HTTPError as e:
            # Offline resilience: if we previously resolved this tag and the
            # unpacked image is still cached, reuse it with a warning.
            if not force and tag_ptr.is_file():
                try:
                    saved = json.loads(tag_ptr.read_text(encoding="utf-8"))
                    cached_digest = saved.get("digest")
                    if isinstance(cached_digest, str):
                        fallback_dir = _image_cache_dir(root, cached_digest)
                        if _is_cached_image_ready(fallback_dir):
                            logger.warning(
                                "Registry unreachable for %s (%s); using cached image %s",
                                ref,
                                e,
                                cached_digest,
                            )
                            return fallback_dir
                except (OSError, ValueError):
                    pass
            raise RuntimeError(f"Failed to fetch OCI manifest for {ref}: {e}") from e

        # Record tag -> digest mapping for offline resilience.
        tag_ptr.parent.mkdir(parents=True, exist_ok=True)
        tag_ptr.write_text(
            json.dumps({"ref": parsed.canonical, "arch": target_arch, "digest": manifest_digest}),
            encoding="utf-8",
        )

        # Also check digest-pinned cache dir if the manifest was resolved via an index.
        cached_dir = _image_cache_dir(root, manifest_digest)
        if not force and _is_cached_image_ready(cached_dir):
            logger.info("Using cached OCI image %s (%s)", ref, manifest_digest[:19])
            return cached_dir

        logger.info("Pulling OCI image %s (%s)...", ref, target_arch)

        # Download image config blob.
        config_desc = manifest["config"]
        config_path = client.download_blob(parsed.repository, config_desc["digest"], blobs_dir)
        raw_config = json.loads(config_path.read_text(encoding="utf-8"))
        image_config = parse_oci_image_config(raw_config)

        # Download layer blobs (content-addressed, shared across images).
        layer_files: list[tuple[Path, str]] = []
        for layer_desc in manifest.get("layers") or []:
            layer_digest = layer_desc["digest"]
            layer_media = layer_desc.get("mediaType", "")
            blob_path = client.download_blob(parsed.repository, layer_digest, blobs_dir)
            layer_files.append((blob_path, layer_media))

    # Merge layers into a single POSIX tar and build ext4 qcow2 via mkfs VM.
    cached_dir.parent.mkdir(parents=True, exist_ok=True)
    tmp_dir = cached_dir.parent / f".tmp-{cached_dir.name}-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="quicksand-oci-tar-") as tar_tmp:
            merged_tar = Path(tar_tmp) / "rootfs.tar"
            total_bytes, entry_count = merge_oci_layers_to_tar(layer_files, merged_tar)
            disk_bytes, inodes = _compute_disk_geometry(total_bytes, entry_count)
            qcow2_path = tmp_dir / FilePatterns.LOCAL_IMAGE_QCOW2
            kernel_version = _build_ext4_qcow2_via_vm(
                merged_tar,
                qcow2_path,
                disk_bytes=disk_bytes,
                inodes=inodes,
                target_arch=target_arch,
            )

        local_manifest = LocalImageManifest(
            version=LOCAL_IMAGE_VERSION,
            name=parsed.display_name,
            arch=target_arch,
            kernel=QUICKSAND_KERNEL,
            kernel_version=kernel_version,
            source=parsed.original,
            digest=manifest_digest,
            created=_dt.datetime.now(_dt.UTC).isoformat(),
            config=image_config,
        )
        (tmp_dir / FilePatterns.MANIFEST).write_text(
            local_manifest.model_dump_json(indent=2),
            encoding="utf-8",
        )
        (tmp_dir / _COMPLETE_MARKER).write_text("ok\n", encoding="utf-8")

        if force and cached_dir.exists():
            shutil.rmtree(cached_dir, ignore_errors=True)
        try:
            os.replace(tmp_dir, cached_dir)
        except OSError:
            # Another concurrent process may have published the exact same digest.
            if _is_cached_image_ready(cached_dir):
                shutil.rmtree(tmp_dir, ignore_errors=True)
                return cached_dir
            raise
    except Exception:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise

    logger.info("Cached OCI image %s at %s", ref, cached_dir)
    return cached_dir
