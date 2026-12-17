"""Download and cache PyPI-packaged Quicksand VM images without mutating the venv.

Resolves ``pypi://[<host>[/<index-path>]/]<package>[==<version>]`` references
by querying PEP 503 simple indexes (PyPI and the Quicksand index by default, or
an explicit custom index URL), downloading the matching wheel for the target
guest architecture, verifying SHA-256 and standalone qcow2 integrity, and
extracting ``image.qcow2`` + ``manifest.json`` into
``$QUICKSAND_HOME/cache/pypi/<package>/<version>/<arch>/`` (or
``$QUICKSAND_HOME/cache/pypi/_indexes/<hash>/<package>/<version>/<arch>/`` for
inline custom indexes).
"""

from __future__ import annotations

import contextlib
import dataclasses
import datetime as _dt
import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import stat
import tempfile
import threading
import urllib.parse
import uuid
import zipfile
import zlib
from collections.abc import Sequence
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import httpx

from .._index import PYPI_INDEX_URL, QUICKSAND_INDEX_URL
from .._paths import quicksand_pypi_cache_dir
from .._types import FilePatterns, ImageConfig, LocalImageManifest, PullPolicy
from ..host.arch import Architecture, _detect_architecture
from .image_resolver import (
    LOCAL_IMAGE_VERSION,
    QUICKSAND_KERNEL,
    ImageNotCachedError,
    _validate_standalone_qcow2,
)
from .oci import _cancellable_http, _check_cancelled

logger = logging.getLogger("quicksand.pypi")

PYPI_REF_PREFIX = "pypi://"

_COMPLETE_MARKER = ".complete"
_PKG_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_VERSION_RE = re.compile(r"^(?:\d+!)?[A-Za-z0-9][A-Za-z0-9._+-]*$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_WHEEL_RE = re.compile(
    r"^(?P<dist>[^-]+)-(?P<ver>[^-]+)(?:-(?P<build>[0-9][^-]*))?"
    r"-(?P<py>[^-]+)-(?P<abi>[^-]+)-(?P<plat>[^-]+)\.whl$"
)
_PEP440_FALLBACK_RE = re.compile(
    r"^\s*v?(?:(?P<epoch>\d+)!)?"
    r"(?P<release>\d+(?:\.\d+)*)"
    r"(?:[._-]?(?P<pre_l>a|alpha|b|beta|c|rc|pre|preview)[._-]?(?P<pre_n>\d*))?"
    r"(?:(?:-(?P<post_n1>\d+))|(?:[._-]?(?P<post_l>post|rev|r)[._-]?(?P<post_n2>\d*)))?"
    r"(?:[._-]?dev[._-]?(?P<dev_n>\d*))?"
    r"(?:\+(?P<local>[A-Za-z0-9._-]+))?\s*$",
    re.IGNORECASE,
)
_PRE_LABEL_ORDER = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}
_PRE_RE = re.compile(r"(?:a|alpha|b|beta|c|rc|pre|preview|dev)\d*", re.IGNORECASE)
_DEFAULT_MAX_WHEEL_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB compressed wheel cap
_DEFAULT_MAX_UNCOMPRESSED_BYTES = 16 * 1024 * 1024 * 1024  # 16 GiB extracted qcow2 cap
_MAX_MANIFEST_BYTES = 1 * 1024 * 1024  # 1 MiB manifest.json cap
_MAX_REDIRECTS = 10
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


def is_pypi_ref(image: str) -> bool:
    """Return True if *image* is a ``pypi://...`` package image reference."""
    return image.startswith(PYPI_REF_PREFIX)


def default_pypi_cache_dir() -> Path:
    """Return the default PyPI image cache root (``$QUICKSAND_HOME/cache/pypi``)."""
    return quicksand_pypi_cache_dir()


def _normalize_package_name(name: str) -> str:
    """PEP 503 normalization: lowercase with runs of ``-_.`` collapsed to ``-``."""
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclasses.dataclass(frozen=True)
class PypiImageRef:
    """Parsed ``pypi://[<host>[/<index-path>]/]<package>[==<version>]`` image reference."""

    original: str
    package: str
    version: str | None = None
    index_url: str | None = None

    @property
    def canonical(self) -> str:
        """Canonical ``pypi://[<index>/]<normalized-package>[==<version>]`` string."""
        pkg = f"{self.package}=={self.version}" if self.version else self.package
        if self.index_url:
            parts = urllib.parse.urlsplit(self.index_url)
            prefix = parts.netloc + parts.path.rstrip("/")
            return f"{PYPI_REF_PREFIX}{prefix}/{pkg}"
        return f"{PYPI_REF_PREFIX}{pkg}"


def _parse_inline_index_url(index_part: str) -> str:
    """Validate ``<host>[:<port>][/<index-path>]`` and return a PEP 503 base URL."""
    if "@" in index_part:
        raise ValueError("Inline credentials are not allowed in a PyPI image reference.")
    if not index_part or "?" in index_part or "#" in index_part:
        raise ValueError(
            "Invalid custom index in PyPI image reference "
            "(query strings and fragments are not allowed)."
        )

    parsed = urllib.parse.urlsplit(f"https://{index_part}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Inline credentials are not allowed in a PyPI image reference.")

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise ValueError("Invalid custom index host in PyPI image reference.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid custom index port in PyPI image reference.") from exc
    if port == 0:
        raise ValueError("Invalid custom index port in PyPI image reference.")

    if ":" in hostname:
        try:
            ipaddress.ip_address(hostname)
        except ValueError as exc:
            raise ValueError("Invalid custom index host in PyPI image reference.") from exc
    elif not _HOST_LABEL_RE.match(hostname) or ".." in hostname:
        raise ValueError("Invalid custom index host in PyPI image reference.")

    raw_path = parsed.path
    if raw_path:
        segments = raw_path[1:].split("/")
        if any(seg in ("", ".", "..") for seg in segments):
            raise ValueError("Invalid custom index path in PyPI image reference.")
        norm_path = "/" + "/".join(segments) + "/"
    else:
        norm_path = "/"

    host_fmt = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{host_fmt}:{port}" if port is not None else host_fmt
    scheme = "http" if hostname in _LOOPBACK_HOSTS else "https"
    return f"{scheme}://{netloc}{norm_path}"


def parse_pypi_ref(ref: str) -> PypiImageRef:
    """Parse a ``pypi://[<host>[/<index-path>]/]<package>[==<version>]`` reference.

    Accepts either default-index refs (``pypi://quicksand-alpine``,
    ``pypi://quicksand-alpine==0.11.1``) or custom PEP 503 index refs
    (``pypi://my-index.example.com/simple/quicksand-alpine==0.11.1``,
    ``pypi://localhost:8080/simple/my-image``). Custom indexes use HTTPS by
    default and HTTP for loopback hosts (``localhost``, ``127.0.0.1``, ``::1``).
    """
    if not ref.startswith(PYPI_REF_PREFIX):
        raise ValueError(f"Expected a {PYPI_REF_PREFIX} reference.")
    body = ref[len(PYPI_REF_PREFIX) :].strip()
    if not body:
        raise ValueError("Empty PyPI image reference.")
    if "://" in body:
        raise ValueError(
            "Unsupported scheme in PyPI image reference "
            "(omit 'https://' and use pypi://<host>/<path>/<package>)."
        )
    if any(ch.isspace() for ch in body) or "\\" in body:
        raise ValueError(
            "Invalid PyPI image reference: whitespace and backslashes are not allowed."
        )

    index_url: str | None = None
    if "/" in body:
        index_part, pkg_part = body.rsplit("/", 1)
        if not index_part or not pkg_part:
            raise ValueError(
                "Invalid PyPI image reference: expected "
                "pypi://[<host>[/<index-path>]/]<package>[==<version>]."
            )
        index_url = _parse_inline_index_url(index_part)
    else:
        pkg_part = body

    version: str | None = None
    if "==" in pkg_part:
        raw_name, version = pkg_part.split("==", 1)
        if not version or "==" in version or ".." in version or not _VERSION_RE.match(version):
            raise ValueError("Invalid version pin in PyPI image reference.")
    else:
        raw_name = pkg_part

    if not _PKG_NAME_RE.match(raw_name):
        raise ValueError("Invalid package name in PyPI image reference.")

    return PypiImageRef(
        original=ref,
        package=_normalize_package_name(raw_name),
        version=version,
        index_url=index_url,
    )


def _normalize_target_arch(arch: str | None) -> str:
    if arch is None:
        return _detect_architecture().image_arch
    try:
        return Architecture.from_str(arch).image_arch
    except ValueError as e:
        raise ValueError(f"Unsupported architecture {arch!r}; expected 'amd64' or 'arm64'") from e


def _mkdir_private(path: Path, *, parents: bool = True, exist_ok: bool = True) -> None:
    path.mkdir(mode=0o700, parents=parents, exist_ok=exist_ok)
    if os.name != "nt":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o700)


@dataclasses.dataclass(frozen=True)
class _WheelLink:
    filename: str
    url: str
    dist: str
    version: str
    plat: str
    sha256: str | None
    yanked: bool
    source_origin: tuple[str, str, int]
    from_https_index: bool


class _SimpleIndexParser(HTMLParser):
    def __init__(
        self,
        base_url: str,
        *,
        source_origin: tuple[str, str, int] | None = None,
        from_https_index: bool | None = None,
    ) -> None:
        super().__init__()
        self._base_url = base_url
        self._source_origin = source_origin if source_origin is not None else _url_origin(base_url)
        self._from_https_index = (
            from_https_index
            if from_https_index is not None
            else (self._source_origin[0] == "https")
        )
        self.links: list[_WheelLink] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        attr_map = {k.lower(): v for k, v in attrs}
        href = attr_map.get("href")
        if not href:
            return
        resolved = urllib.parse.urljoin(self._base_url, href)
        parts = urllib.parse.urlsplit(resolved)
        filename = urllib.parse.unquote(parts.path.rsplit("/", 1)[-1])
        if not filename or "/" in filename or "\\" in filename or not filename.endswith(".whl"):
            return
        match = _WHEEL_RE.match(filename)
        if not match:
            return
        ver = match.group("ver")
        if ".." in ver or not _VERSION_RE.match(ver):
            return
        sha256: str | None = None
        if parts.fragment:
            for item in parts.fragment.split("&"):
                if item.lower().startswith("sha256="):
                    candidate = item.split("=", 1)[1].lower()
                    if _SHA256_HEX_RE.match(candidate):
                        sha256 = candidate
        clean_url = urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path, parts.query, "")
        )
        self.links.append(
            _WheelLink(
                filename=filename,
                url=clean_url,
                dist=_normalize_package_name(match.group("dist")),
                version=ver,
                plat=match.group("plat").lower(),
                sha256=sha256,
                yanked="data-yanked" in attr_map,
                source_origin=self._source_origin,
                from_https_index=self._from_https_index,
            )
        )


def _fallback_pep440_key(ver: str) -> tuple[Any, ...]:
    """PEP 440 ordering key used when ``packaging`` is not installed."""
    m = _PEP440_FALLBACK_RE.match(ver)
    if m:
        epoch = int(m.group("epoch") or 0)
        release = tuple(int(p) for p in m.group("release").split("."))
        # Strip trailing zeros so 1.0 == 1.0.0 per PEP 440
        while len(release) > 1 and release[-1] == 0:
            release = release[:-1]
        pre_l = m.group("pre_l")
        post_n = m.group("post_n1") or m.group("post_n2")
        has_post = post_n is not None or m.group("post_l") is not None
        dev_n = m.group("dev_n")
        has_dev = dev_n is not None

        # PEP 440 order within a release:
        # dev < pre-dev < pre < pre-post-dev < pre-post < final < post-dev < post
        if pre_l is None and not has_post and has_dev:
            stage = (0, 0, 0, 0, 0, 0, int(dev_n or 0))
        elif pre_l is not None:
            pre_rank = _PRE_LABEL_ORDER[pre_l.lower()]
            pre_num = int(m.group("pre_n") or 0)
            if has_post:
                stage = (
                    1,
                    pre_rank,
                    pre_num,
                    1,
                    int(post_n or 0),
                    0 if has_dev else 1,
                    int(dev_n or 0) if has_dev else 0,
                )
            elif has_dev:
                stage = (1, pre_rank, pre_num, -1, 0, 0, int(dev_n or 0))
            else:
                stage = (1, pre_rank, pre_num, 0, 0, 1, 0)
        elif has_post:
            stage = (3, int(post_n or 0), 0 if has_dev else 1, int(dev_n or 0) if has_dev else 0)
        else:
            stage = (2, 0, 0, 0)
        raw_local = m.group("local")
        if raw_local:
            local_key: tuple[Any, ...] = (
                1,
                tuple(
                    (1, int(seg)) if seg.isdigit() else (0, seg.lower())
                    for seg in re.split(r"[._-]", raw_local)
                ),
            )
        else:
            local_key = (0, ())
        return (1, epoch, release, stage, local_key)

    parts = re.split(r"(\d+)", ver)
    return (0, tuple((0, int(p)) if p.isdigit() else (1, p.lower()) for p in parts))


def _version_sort_key(ver: str) -> tuple[int, Any]:
    try:
        from packaging.version import Version

        return (1, Version(ver))
    except Exception:
        return (0, _fallback_pep440_key(ver))


def _is_prerelease(ver: str) -> bool:
    try:
        from packaging.version import Version

        return Version(ver).is_prerelease or Version(ver).is_devrelease
    except Exception:
        m = _PEP440_FALLBACK_RE.match(ver)
        if m:
            return m.group("pre_l") is not None or m.group("dev_n") is not None
        return bool(_PRE_RE.search(ver))


def _plat_arch_priority(plat: str, target_arch: str) -> int | None:
    """Return priority for *plat* on *target_arch* (higher is better), or None."""
    tokens = [p for p in plat.split(".") if p]
    if target_arch == "arm64":
        if any("arm64" in t or "aarch64" in t for t in tokens):
            return 2
    elif target_arch == "amd64" and any("x86_64" in t or "amd64" in t for t in tokens):
        return 2
    if plat == "any":
        return 1
    return None


def _select_candidate_wheels(
    links: Sequence[_WheelLink],
    *,
    package: str,
    version: str | None,
    target_arch: str,
) -> list[_WheelLink]:
    """Return candidate wheels ordered best-first.

    When *version* is None, versions are ordered newest-first (stable before
    prereleases), and within each version arch-specific fat wheels come before
    pure-Python ``any`` wheels so stubs on PyPI never shadow platform wheels on
    ``QUICKSAND_INDEX_URL`` — and if the newest version only has an image-less
    stub for *target_arch*, callers automatically fall through to the previous
    version's fat wheel.
    """
    matching: list[tuple[int, _WheelLink]] = []
    for link in links:
        if link.dist != package:
            continue
        if link.yanked and version is None:
            continue
        if version is not None and link.version != version:
            continue
        prio = _plat_arch_priority(link.plat, target_arch)
        if prio is None:
            continue
        matching.append((prio, link))

    if not matching:
        return []

    if version is None:
        versions = {link.version for _, link in matching}
        stable = {v for v in versions if not _is_prerelease(v)}
        allowed = stable or versions
        matching = [(prio, link) for prio, link in matching if link.version in allowed]
        matching.sort(
            key=lambda item: (
                _version_sort_key(item[1].version),
                item[0],
                1 if item[1].sha256 else 0,
            ),
            reverse=True,
        )
    else:
        matching.sort(key=lambda item: (item[0], 1 if item[1].sha256 else 0), reverse=True)
    return [link for _, link in matching]


def _default_index_urls() -> list[str]:
    override = os.environ.get("QUICKSAND_PYPI_INDEX_URL", "").strip()
    if override:
        # Explicit override replaces public defaults (prevents dependency
        # confusion and leaking private package names to public PyPI).
        return [u for u in re.split(r"[\s,]+", override) if u]
    return [PYPI_INDEX_URL, QUICKSAND_INDEX_URL]


def _package_cache_root(cache_root: Path, package: str, index_url: str | None = None) -> Path:
    """Return the per-package cache directory, namespaced when an inline index is used."""
    if index_url is None:
        return cache_root / package
    digest = hashlib.sha256(index_url.encode("utf-8")).hexdigest()[:16]
    return cache_root / "_indexes" / digest / package


def _safe_cached_dir(
    root: Path,
    package: str,
    version: str,
    target_arch: str,
    *,
    index_url: str | None = None,
) -> Path:
    """Resolve and validate ``<pkg-cache-root>/<version>/<target_arch>`` inside *root*."""
    if not version or ".." in version or not _VERSION_RE.match(version):
        raise RuntimeError(f"Invalid wheel version {version!r} for package {package!r}")
    pkg_dir = _package_cache_root(root, package, index_url)
    pkg_root = pkg_dir.resolve()
    candidate = (pkg_root / version / target_arch).resolve()
    if not candidate.is_relative_to(pkg_root):
        raise RuntimeError(
            f"Refusing cache path outside {pkg_root}: {candidate} (version={version!r})"
        )
    return pkg_dir / version / target_arch


def _is_cached_pypi_dir_ready(image_dir: Path, *, expected_arch: str) -> bool:
    from pydantic import ValidationError

    from .._types import LocalImageManifest

    manifest_path = image_dir / FilePatterns.MANIFEST
    if not (
        (image_dir / _COMPLETE_MARKER).is_file()
        and manifest_path.is_file()
        and (image_dir / FilePatterns.LOCAL_IMAGE_QCOW2).is_file()
    ):
        return False
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest = LocalImageManifest.model_validate(data)
    except (OSError, ValueError, ValidationError):
        return False
    return (
        manifest.version == LOCAL_IMAGE_VERSION
        and manifest.arch == expected_arch
        and manifest.kernel == QUICKSAND_KERNEL
    )


def _latest_pointer_path(
    cache_root: Path, package: str, target_arch: str, *, index_url: str | None = None
) -> Path:
    return _package_cache_root(cache_root, package, index_url) / f"latest-{target_arch}.json"


def find_cached_pypi_dirs(
    package: str,
    *,
    version: str | None = None,
    arch: str | None = None,
    cache_dir: Path | None = None,
    index_url: str | None = None,
) -> list[Path]:
    """Return already-extracted PyPI cache directories for *package* without hitting the network."""
    norm_pkg = _normalize_package_name(package)
    if not _PKG_NAME_RE.match(norm_pkg):
        return []
    target_arch = _normalize_target_arch(arch)
    root = cache_dir if cache_dir is not None else default_pypi_cache_dir()
    pkg_dir = _package_cache_root(root, norm_pkg, index_url)
    if not pkg_dir.is_dir():
        return []

    if version is not None:
        try:
            candidate = _safe_cached_dir(root, norm_pkg, version, target_arch, index_url=index_url)
        except RuntimeError:
            return []
        return (
            [candidate] if _is_cached_pypi_dir_ready(candidate, expected_arch=target_arch) else []
        )

    ready: list[Path] = []
    seen: set[Path] = set()
    ptr = _latest_pointer_path(root, norm_pkg, target_arch, index_url=index_url)
    if ptr.is_file():
        try:
            data = json.loads(ptr.read_text(encoding="utf-8"))
            pinned = data.get("version") if isinstance(data, dict) else None
            if isinstance(pinned, str) and pinned:
                candidate = _safe_cached_dir(
                    root, norm_pkg, pinned, target_arch, index_url=index_url
                )
                if _is_cached_pypi_dir_ready(candidate, expected_arch=target_arch):
                    ready.append(candidate)
                    seen.add(candidate.resolve())
        except (OSError, ValueError, RuntimeError):
            pass

    ver_dirs = [d for d in pkg_dir.iterdir() if d.is_dir() and not d.name.startswith(".")]
    ver_dirs.sort(key=lambda d: _version_sort_key(d.name), reverse=True)
    for ver_dir in ver_dirs:
        try:
            candidate = _safe_cached_dir(
                root, norm_pkg, ver_dir.name, target_arch, index_url=index_url
            )
        except RuntimeError:
            continue
        if not _is_cached_pypi_dir_ready(candidate, expected_arch=target_arch):
            continue
        resolved = candidate.resolve()
        if resolved not in seen:
            ready.append(candidate)
            seen.add(resolved)
    return ready


def _write_latest_pointer(ptr: Path, version: str) -> None:
    _mkdir_private(ptr.parent, parents=True, exist_ok=True)
    tmp = ptr.parent / f".{ptr.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        tmp.write_text(json.dumps({"version": version}), encoding="utf-8")
        os.replace(tmp, ptr)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _url_origin(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    return (scheme, host, port)


def _check_safe_url(url: str, *, allow_http_localhost: bool = True) -> None:
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https":
        return
    if (
        allow_http_localhost
        and parsed.scheme == "http"
        and host in ("localhost", "127.0.0.1", "::1")
    ):
        return
    raise RuntimeError(f"Refusing insecure URL while fetching PyPI wheel: {url!r}")


def _send_following_redirects(
    client: httpx.Client,
    url: str,
    *,
    stream: bool,
    trusted_origin: tuple[str, str, int] | None = None,
    allow_http_localhost: bool = True,
    cancel_event: threading.Event | None = None,
) -> httpx.Response:
    """Issue a GET request validating every redirect hop before connecting."""
    _check_safe_url(url, allow_http_localhost=allow_http_localhost)
    initial_is_https = urllib.parse.urlsplit(url).scheme.lower() == "https"
    allow_hop_http_localhost = allow_http_localhost and not initial_is_https
    auth_origin = trusted_origin if trusted_origin is not None else _url_origin(url)
    current = url
    headers: dict[str, str] = {}

    for _ in range(_MAX_REDIRECTS + 1):
        _check_cancelled(cancel_event)
        req = client.build_request("GET", current, headers=headers)
        same_origin = _url_origin(current) == auth_origin
        if not same_origin:
            req.headers.pop("authorization", None)
            req.headers.pop("cookie", None)
        # Explicitly pass auth=None on cross-origin requests so httpx does not
        # attach client.auth to redirected or third-party CDN hosts.
        send_auth = httpx.USE_CLIENT_DEFAULT if same_origin else None
        try:
            resp = client.send(req, stream=stream, follow_redirects=False, auth=send_auth)
        except (httpx.HTTPError, OSError):
            _check_cancelled(cancel_event)
            raise
        try:
            _check_cancelled(cancel_event)
        except BaseException:
            resp.close()
            raise
        if resp.status_code not in _REDIRECT_STATUSES:
            return resp
        location = resp.headers.get("location")
        resp.close()
        if not location:
            raise RuntimeError(f"Redirect response missing Location header for {current!r}")
        next_url = urllib.parse.urljoin(current, location)
        # Never allow an HTTPS request to downgrade to HTTP (even to localhost).
        _check_safe_url(next_url, allow_http_localhost=allow_hop_http_localhost)
        current = next_url

    raise RuntimeError(f"Too many redirects (>{_MAX_REDIRECTS}) while fetching {url!r}")


def _download_wheel(
    client: httpx.Client,
    link: _WheelLink,
    dest: Path,
    *,
    max_bytes: int,
    cancel_event: threading.Event | None = None,
) -> None:
    hasher = hashlib.sha256()
    total = 0
    with _cancellable_http(client, cancel_event):
        try:
            resp = _send_following_redirects(
                client,
                link.url,
                stream=True,
                trusted_origin=link.source_origin,
                allow_http_localhost=not link.from_https_index,
                cancel_event=cancel_event,
            )
        except httpx.TransportError as exc:
            _check_cancelled(cancel_event)
            raise RuntimeError(
                f"Failed to download {link.filename}: {exc.__class__.__name__}"
            ) from exc
        try:
            try:
                resp.raise_for_status()
            except httpx.HTTPStatusError as exc:
                raise RuntimeError(
                    f"Failed to download {link.filename}: HTTP {exc.response.status_code}"
                ) from exc
            try:
                with dest.open("wb") as fh:
                    for chunk in resp.iter_bytes(chunk_size=65536):
                        _check_cancelled(cancel_event)
                        total += len(chunk)
                        if total > max_bytes:
                            raise RuntimeError(
                                f"Wheel {link.filename} exceeds maximum allowed size "
                                f"({max_bytes} bytes)"
                            )
                        hasher.update(chunk)
                        fh.write(chunk)
                _check_cancelled(cancel_event)
            except (httpx.TransportError, OSError) as exc:
                _check_cancelled(cancel_event)
                raise RuntimeError(
                    f"Failed to download {link.filename}: {exc.__class__.__name__}"
                ) from exc
        finally:
            resp.close()
    actual = hasher.hexdigest()
    if link.sha256 and actual != link.sha256:
        raise RuntimeError(
            f"SHA-256 mismatch for {link.filename}: expected {link.sha256}, got {actual}"
        )


def _extract_wheel_image(
    wheel_path: Path,
    dest_dir: Path,
    *,
    parsed: PypiImageRef,
    resolved_version: str,
    target_arch: str,
    max_uncompressed_bytes: int = _DEFAULT_MAX_UNCOMPRESSED_BYTES,
    cancel_event: threading.Event | None = None,
) -> bool:
    """Extract ``*/images/<target_arch>/image.qcow2`` and ``manifest.json`` from *wheel_path*.

    Returns False if the wheel contains no image for *target_arch* (for example,
    a pure-Python PyPI stub whose fat wheel lives on another index).
    """
    try:
        return _extract_wheel_image_unwrapped(
            wheel_path,
            dest_dir,
            parsed=parsed,
            resolved_version=resolved_version,
            target_arch=target_arch,
            max_uncompressed_bytes=max_uncompressed_bytes,
            cancel_event=cancel_event,
        )
    except (zipfile.BadZipFile, zlib.error) as exc:
        raise RuntimeError(f"Corrupt wheel archive {wheel_path.name}: {exc}") from exc


def _extract_wheel_image_unwrapped(
    wheel_path: Path,
    dest_dir: Path,
    *,
    parsed: PypiImageRef,
    resolved_version: str,
    target_arch: str,
    max_uncompressed_bytes: int = _DEFAULT_MAX_UNCOMPRESSED_BYTES,
    cancel_event: threading.Event | None = None,
) -> bool:
    target_suffix = f"/images/{target_arch}/{FilePatterns.LOCAL_IMAGE_QCOW2}"
    with zipfile.ZipFile(wheel_path, "r") as zf:
        qcow2_infos: list[zipfile.ZipInfo] = []
        for info in zf.infolist():
            name = info.filename
            if name.startswith("/") or "\\" in name or ".." in name.split("/"):
                raise RuntimeError(f"Unsafe path {name!r} inside wheel {wheel_path.name}")
            # Reject symlinks inside wheels.
            if stat.S_ISLNK(info.external_attr >> 16):
                continue
            if name.endswith(target_suffix) and not info.is_dir():
                qcow2_infos.append(info)

        if not qcow2_infos:
            return False
        if len(qcow2_infos) > 1:
            names = ", ".join(sorted(i.filename for i in qcow2_infos))
            raise RuntimeError(
                f"Ambiguous image layout in {wheel_path.name}: "
                f"multiple {target_arch} disks ({names})"
            )

        qcow2_info = qcow2_infos[0]
        manifest_member = qcow2_info.filename.rsplit("/", 1)[0] + "/" + FilePatterns.MANIFEST

        raw_manifest_data: dict[str, object] = {}
        try:
            manifest_info = zf.getinfo(manifest_member)
        except KeyError as e:
            raise RuntimeError(
                f"Wheel {wheel_path.name} contains {qcow2_info.filename} but is missing "
                f"{manifest_member}."
            ) from e
        if stat.S_ISLNK(manifest_info.external_attr >> 16):
            raise RuntimeError(
                f"Refusing symlink manifest {manifest_member!r} in {wheel_path.name}"
            )
        if manifest_info.file_size > _MAX_MANIFEST_BYTES:
            raise RuntimeError(
                f"manifest.json in {wheel_path.name} exceeds {_MAX_MANIFEST_BYTES} bytes"
            )
        with zf.open(manifest_info, "r") as mfh:
            raw_manifest_bytes = mfh.read(_MAX_MANIFEST_BYTES + 1)
        if len(raw_manifest_bytes) > _MAX_MANIFEST_BYTES:
            raise RuntimeError(
                f"manifest.json in {wheel_path.name} exceeds {_MAX_MANIFEST_BYTES} bytes"
            )
        raw_manifest_data = json.loads(raw_manifest_bytes.decode("utf-8"))
        if not isinstance(raw_manifest_data, dict):
            raise RuntimeError(f"Invalid manifest.json in {wheel_path.name}")

        declared_arch = raw_manifest_data.get("arch")
        if declared_arch is not None:
            if not isinstance(declared_arch, str):
                raise RuntimeError(
                    f"Invalid arch {declared_arch!r} in {wheel_path.name} manifest.json"
                )
            try:
                normalized_declared = Architecture.from_str(declared_arch).image_arch
            except ValueError as e:
                raise RuntimeError(
                    f"Unsupported arch {declared_arch!r} in {wheel_path.name} manifest.json"
                ) from e
            if normalized_declared != target_arch:
                raise RuntimeError(
                    f"Architecture mismatch in {wheel_path.name}: manifest declares "
                    f"{normalized_declared!r}, expected {target_arch!r}."
                )

        if qcow2_info.file_size > max_uncompressed_bytes:
            raise RuntimeError(
                f"{qcow2_info.filename} in {wheel_path.name} exceeds maximum allowed "
                f"uncompressed size ({max_uncompressed_bytes} bytes)"
            )
        qcow2_dest = dest_dir / FilePatterns.LOCAL_IMAGE_QCOW2
        hasher = hashlib.sha256()
        extracted_bytes = 0
        with zf.open(qcow2_info, "r") as src, qcow2_dest.open("wb") as dst:
            while True:
                _check_cancelled(cancel_event)
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                extracted_bytes += len(chunk)
                if extracted_bytes > max_uncompressed_bytes:
                    raise RuntimeError(
                        f"{qcow2_info.filename} in {wheel_path.name} exceeds maximum allowed "
                        f"uncompressed size ({max_uncompressed_bytes} bytes)"
                    )
                hasher.update(chunk)
                dst.write(chunk)

    actual_sha256 = hasher.hexdigest()
    expected_sha256 = raw_manifest_data.get("image_sha256")
    if (
        isinstance(expected_sha256, str)
        and expected_sha256
        and actual_sha256 != expected_sha256.lower()
    ):
        raise RuntimeError(
            f"Image SHA-256 mismatch in {wheel_path.name}: "
            f"expected {expected_sha256}, got {actual_sha256}"
        )

    _validate_standalone_qcow2(qcow2_dest)

    raw_cfg = raw_manifest_data.get("config")
    image_config = (
        ImageConfig.model_validate(raw_cfg) if isinstance(raw_cfg, dict) else ImageConfig()
    )
    local_manifest = LocalImageManifest(
        version=LOCAL_IMAGE_VERSION,
        name=f"{parsed.package}-{resolved_version}",
        arch=target_arch,
        kernel=QUICKSAND_KERNEL,
        source=parsed.original,
        digest=f"sha256:{actual_sha256}",
        created=_dt.datetime.now(_dt.UTC).isoformat(),
        config=image_config,
    )
    (dest_dir / FilePatterns.MANIFEST).write_text(
        local_manifest.model_dump_json(indent=2),
        encoding="utf-8",
    )
    (dest_dir / _COMPLETE_MARKER).write_text("ok\n", encoding="utf-8")
    return True


def pull_pypi_image(
    ref: str,
    *,
    arch: str | None = None,
    cache_root: Path | None = None,
    force: bool = False,
    policy: PullPolicy | None = None,
    index_urls: Sequence[str] | None = None,
    http_client: httpx.Client | None = None,
    cancel_event: threading.Event | None = None,
) -> Path:
    """Download and cache a ``pypi://[<host>[/<index-path>]/]<package>[==<version>]`` image wheel.

    Returns a standard local image directory containing ``image.qcow2`` and
    ``manifest.json`` under ``$QUICKSAND_HOME/cache/pypi/``. Does not mutate the
    active Python environment.

    Args:
        ref: PyPI image reference, optionally including an index and version.
        arch: Target guest architecture. Defaults to the host architecture.
        cache_root: Override the image cache directory.
        force: Download and extract the wheel even if already cached. Cannot
            be combined with ``PullPolicy.Never``.
        policy: Apply :class:`PullPolicy` to the wheel cache and index only,
            without checking installed packages. With no policy, refresh
            unpinned versions and allow an offline cache fallback.
        index_urls: Package indexes to query instead of the defaults. Cannot
            be combined with an index in ``ref``.
        http_client: Optional caller-owned ``httpx.Client``.
        cancel_event: Set this ``threading.Event`` from another thread to
            request cancellation. The pull raises ``PullCancelledError``
            when it observes the request.
    """
    _check_cancelled(cancel_event)
    if policy is not None:
        policy = PullPolicy(policy)
    if force and policy == PullPolicy.Never:
        raise ValueError("Cannot force a pull with pull=never")
    require_index = force or policy == PullPolicy.Always
    parsed = parse_pypi_ref(ref)
    if parsed.index_url is not None and index_urls is not None:
        raise ValueError(
            "Cannot specify both an inline custom index in the pypi:// reference "
            "and explicit index_urls=."
        )
    target_arch = _normalize_target_arch(arch)
    root = Path(cache_root) if cache_root is not None else default_pypi_cache_dir()
    if not require_index and (parsed.version is not None or policy is not None):
        cached = find_cached_pypi_dirs(
            parsed.package,
            version=parsed.version,
            arch=target_arch,
            cache_dir=root,
            index_url=parsed.index_url,
        )
        if cached:
            logger.debug("Using cached PyPI image: %s", cached[0])
            return cached[0]
    if policy == PullPolicy.Never:
        raise ImageNotCachedError(ref, target_arch)

    _mkdir_private(root, parents=True, exist_ok=True)
    latest_ptr = _latest_pointer_path(root, parsed.package, target_arch, index_url=parsed.index_url)
    if index_urls is not None:
        indexes = list(index_urls)
    elif parsed.index_url is not None:
        indexes = [parsed.index_url]
    else:
        indexes = _default_index_urls()
    max_wheel_bytes = int(
        os.environ.get("QUICKSAND_MAX_PYPI_WHEEL_BYTES", _DEFAULT_MAX_WHEEL_BYTES)
    )
    max_uncompressed_bytes = int(
        os.environ.get("QUICKSAND_MAX_PYPI_UNCOMPRESSED_BYTES", _DEFAULT_MAX_UNCOMPRESSED_BYTES)
    )

    owns_client = http_client is None
    client = http_client or httpx.Client(
        timeout=httpx.Timeout(connect=30.0, read=120.0, write=30.0, pool=30.0),
        follow_redirects=False,
    )
    try:
        with _cancellable_http(client, cancel_event):
            all_links: list[_WheelLink] = []
            transport_errors: list[Exception] = []
            for idx_url in indexes:
                _check_cancelled(cancel_event)
                base = idx_url.rstrip("/") + "/" + parsed.package + "/"
                configured_origin = _url_origin(base)
                try:
                    resp = _send_following_redirects(
                        client, base, stream=False, cancel_event=cancel_event
                    )
                except httpx.TransportError as e:
                    _check_cancelled(cancel_event)
                    transport_errors.append(e)
                    continue
                try:
                    if resp.status_code == 404:
                        continue
                    try:
                        resp.raise_for_status()
                    except httpx.HTTPError as e:
                        _check_cancelled(cancel_event)
                        transport_errors.append(e)
                        continue
                    parser = _SimpleIndexParser(
                        str(resp.url),
                        source_origin=configured_origin,
                        from_https_index=(
                            configured_origin[0] == "https"
                            or _url_origin(str(resp.url))[0] == "https"
                        ),
                    )
                    parser.feed(resp.text)
                    all_links.extend(parser.links)
                finally:
                    resp.close()

        def _fallback_or_raise_transport_error() -> Path:
            if not require_index and parsed.version is None and latest_ptr.is_file():
                try:
                    ptr_data = json.loads(latest_ptr.read_text(encoding="utf-8"))
                    saved_ver = ptr_data.get("version") if isinstance(ptr_data, dict) else None
                    if isinstance(saved_ver, str):
                        fallback_dir = _safe_cached_dir(
                            root,
                            parsed.package,
                            saved_ver,
                            target_arch,
                            index_url=parsed.index_url,
                        )
                        if _is_cached_pypi_dir_ready(fallback_dir, expected_arch=target_arch):
                            logger.warning(
                                "PyPI index unreachable for %s (%s); using cached version %s",
                                ref,
                                transport_errors[0],
                                saved_ver,
                            )
                            return fallback_dir
                except (OSError, ValueError, RuntimeError) as exc:
                    logger.debug(
                        "Offline cache fallback unavailable for %s (%s); raising transport error",
                        ref,
                        exc,
                    )
            raise RuntimeError(
                f"Failed to query package index for {ref}: {transport_errors[0]}"
            ) from transport_errors[0]

        if not all_links and transport_errors:
            return _fallback_or_raise_transport_error()

        candidates = _select_candidate_wheels(
            all_links,
            package=parsed.package,
            version=parsed.version,
            target_arch=target_arch,
        )
        if not candidates:
            if transport_errors:
                return _fallback_or_raise_transport_error()
            ver_hint = f"=={parsed.version}" if parsed.version else ""
            raise RuntimeError(
                f"No compatible wheel found for {parsed.package}{ver_hint} ({target_arch})."
            )

        for candidate in candidates:
            resolved_version = candidate.version
            cached_dir = _safe_cached_dir(
                root, parsed.package, resolved_version, target_arch, index_url=parsed.index_url
            )
            if not force and _is_cached_pypi_dir_ready(cached_dir, expected_arch=target_arch):
                if parsed.version is None:
                    _write_latest_pointer(latest_ptr, resolved_version)
                logger.info("Using cached PyPI image %s (%s)", ref, resolved_version)
                return cached_dir

            logger.info("Downloading PyPI image wheel %s...", candidate.filename)
            _mkdir_private(cached_dir.parent, parents=True, exist_ok=True)
            tmp_dir = (
                cached_dir.parent / f".tmp-{cached_dir.name}-{os.getpid()}-{uuid.uuid4().hex[:8]}"
            )
            _mkdir_private(tmp_dir, parents=True, exist_ok=True)
            try:
                with tempfile.TemporaryDirectory(prefix="quicksand-pypi-whl-") as whl_tmp:
                    whl_path = Path(whl_tmp) / "wheel.whl"
                    _download_wheel(
                        client,
                        candidate,
                        whl_path,
                        max_bytes=max_wheel_bytes,
                        cancel_event=cancel_event,
                    )
                    extracted = _extract_wheel_image(
                        whl_path,
                        tmp_dir,
                        parsed=parsed,
                        resolved_version=resolved_version,
                        target_arch=target_arch,
                        max_uncompressed_bytes=max_uncompressed_bytes,
                        cancel_event=cancel_event,
                    )
                if not extracted:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                    logger.debug(
                        "Wheel %s has no images/%s/image.qcow2 (stub); trying next candidate",
                        candidate.filename,
                        target_arch,
                    )
                    continue

                if cached_dir.exists() and (
                    force or not _is_cached_pypi_dir_ready(cached_dir, expected_arch=target_arch)
                ):
                    stale = (
                        cached_dir.parent
                        / f".stale-{cached_dir.name}-{os.getpid()}-{uuid.uuid4().hex[:8]}"
                    )
                    with contextlib.suppress(OSError):
                        os.rename(cached_dir, stale)
                        shutil.rmtree(stale, ignore_errors=True)
                try:
                    os.replace(tmp_dir, cached_dir)
                except OSError:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                    if not _is_cached_pypi_dir_ready(cached_dir, expected_arch=target_arch):
                        raise

                if parsed.version is None:
                    _write_latest_pointer(latest_ptr, resolved_version)
                return cached_dir
            except Exception:
                shutil.rmtree(tmp_dir, ignore_errors=True)
                raise

        if transport_errors:
            return _fallback_or_raise_transport_error()

        ver_hint = f"=={parsed.version}" if parsed.version else ""
        raise RuntimeError(
            f"Package {parsed.package}{ver_hint} has no bundled "
            f"images/{target_arch}/image.qcow2 in any published wheel."
        )
    finally:
        if owns_client:
            client.close()
