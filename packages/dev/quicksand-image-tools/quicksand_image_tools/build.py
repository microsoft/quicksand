"""Build custom VM images from Dockerfiles."""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import uuid
from pathlib import Path

logger = logging.getLogger(__name__)

# Path to the Rust agent source directory in this package
AGENT_SOURCE_DIR = Path(__file__).parent / "quicksand-guest-agent"

# Default cache directory
DEFAULT_CACHE_DIR = Path.home() / ".cache/quicksand/images"


def get_agent_source_dir() -> Path:
    """Return the Rust guest agent and init sources used to build ``quicksand-kernel``."""
    if not AGENT_SOURCE_DIR.exists():
        raise RuntimeError(f"Agent source directory not found at {AGENT_SOURCE_DIR}")
    return AGENT_SOURCE_DIR


def _resolve_dockerignore_file(context_dir: Path, dockerfile: Path | None = None) -> Path | None:
    """Return the active dockerignore file for *dockerfile* (Docker spec precedence)."""
    if dockerfile is not None:
        specific = Path(f"{dockerfile}.dockerignore")
        if specific.is_file():
            return specific
    default = context_dir / ".dockerignore"
    return default if default.is_file() else None


def _load_dockerignore_rules(
    context_dir: Path, *, dockerfile: Path | None = None
) -> tuple[Path | None, list[tuple[bool, str]]]:
    """Parse active dockerignore into ``(ignore_file, [(negated, pattern), ...])``."""
    import posixpath

    ignore_file = _resolve_dockerignore_file(context_dir, dockerfile)
    if ignore_file is None:
        return None, []
    rules: list[tuple[bool, str]] = []
    for raw in ignore_file.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:].strip()
        if not line:
            continue
        if os.name == "nt":
            line = line.replace("\\", "/")
        cleaned = posixpath.normpath(line).lstrip("/")
        if cleaned and cleaned != ".":
            rules.append((negated, cleaned))
    return ignore_file, rules


_POSIX_CHAR_CLASSES: dict[str, str] = {
    "alnum": "0-9A-Za-z",
    "alpha": "A-Za-z",
    "ascii": r"\x00-\x7f",
    "blank": " \t",
    "cntrl": r"\x00-\x1f\x7f",
    "digit": "0-9",
    "graph": r"\x21-\x7e",
    "lower": "a-z",
    "print": r"\x20-\x7e",
    "punct": r"""!"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~""",
    "space": r"\t\n\v\f\r ",
    "upper": "A-Z",
    "word": "0-9A-Za-z_",
    "xdigit": "0-9A-Fa-f",
}


def _dockerignore_pattern_to_regex(pattern: str):
    """Compile a Docker `.dockerignore` glob pattern to an anchored regex.

    Unlike Python's ``fnmatch``, Docker's ``*`` and ``?`` do not cross ``/``,
    while ``**`` matches zero or more path segments. On POSIX, ``\\`` escapes
    the following character per Go's ``filepath.Match``.
    """
    import re

    # Moby's suffix optimization: leading `**` (not `**/`) followed purely by
    # a literal suffix (no wildcards or POSIX escapes; `/` is allowed, e.g.
    # `**foo/bar.txt` matches `appfoo/bar.txt`) matches `.*<literal>`.
    if pattern.startswith("**") and len(pattern) > 2:
        rest = pattern[2:]
        if (
            not rest.startswith("/")
            and not any(ch in rest for ch in ("*", "?", "["))
            and (os.name == "nt" or "\\" not in rest)
        ):
            return re.compile(f"^.*{re.escape(rest)}$")

    out: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        c = pattern[i]
        if c == "\\" and os.name != "nt" and i + 1 < n:
            out.append(re.escape(pattern[i + 1]))
            i += 2
        elif c == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                i += 2
                if i < n and pattern[i] == "/":
                    i += 1
                out.append(".*" if i == n else "(?:.*/)?")
            else:
                out.append("[^/]*")
                i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        elif c == "[":
            j = i + 1
            cls_parts: list[str] = []
            if j < n and pattern[j] == "^":
                cls_parts.append("^")
                j += 1
            if j < n and pattern[j] == "]":
                cls_parts.append(r"\]")
                j += 1
            while j < n and pattern[j] != "]":
                if pattern[j : j + 2] == "[:":
                    end = pattern.find(":]", j + 2)
                    if end != -1:
                        cls_name = pattern[j + 2 : end]
                        if cls_name not in _POSIX_CHAR_CLASSES:
                            raise ValueError(
                                f"Unsupported POSIX character class '[:{cls_name}:]' "
                                f"in .dockerignore pattern {pattern!r}"
                            )
                        cls_parts.append(_POSIX_CHAR_CLASSES[cls_name])
                        j = end + 2
                        continue
                if pattern[j] == "\\" and os.name != "nt" and j + 1 < n:
                    cls_parts.append(re.escape(pattern[j + 1]))
                    j += 2
                    continue
                ch = pattern[j]
                if ch == "-":
                    is_first = not cls_parts or (len(cls_parts) == 1 and cls_parts[0] == "^")
                    is_last = j + 1 < n and pattern[j + 1] == "]"
                    follows_dash = bool(cls_parts) and cls_parts[-1] == "-"
                    cls_parts.append(r"\-" if (is_first or is_last or follows_dash) else "-")
                else:
                    cls_parts.append(re.escape(ch))
                j += 1
            if j >= n:
                out.append(re.escape(c))
                i += 1
            else:
                out.append("[" + "".join(cls_parts) + "]")
                i = j + 1
        else:
            out.append(re.escape(c))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def _is_dockerignored(rel_posix: str, rules: list[tuple[bool, str]]) -> bool:
    """Return True if *rel_posix* is excluded by ``.dockerignore`` *rules*."""
    if not rules:
        return False

    ignored = False
    parts = rel_posix.split("/")
    prefixes = ["/".join(parts[: i + 1]) for i in range(len(parts))]
    for negated, pattern in rules:
        rx = _dockerignore_pattern_to_regex(pattern)
        if any(rx.match(prefix) for prefix in prefixes):
            ignored = not negated
    return ignored


_IMAGE_RECIPE_VERSION = "ext4-qcow2-v1"


def _negation_can_match_under(dir_rel: str, pattern: str) -> bool:
    """Return True if a `.dockerignore` negation *pattern* could match a descendant of *dir_rel*."""
    dir_parts = dir_rel.split("/")
    pat_parts = pattern.split("/")
    for i, dir_part in enumerate(dir_parts):
        if i >= len(pat_parts):
            return False
        pat_part = pat_parts[i]
        if "**" in pat_part:
            return True
        if _dockerignore_pattern_to_regex(pat_part).match(dir_part) is None:
            return False
    return len(pat_parts) > len(dir_parts)


def _walk_context_entries(
    context_dir: Path,
    *,
    dockerfile: Path | None = None,
    exclude_paths: set[Path] | None = None,
) -> list[Path]:
    """Return non-ignored entries under *context_dir* in deterministic order.

    Honors ``<dockerfile>.dockerignore`` / ``.dockerignore`` including ``!``
    negations: ignored directories are descended only when an applicable
    negation rule (or a kept Dockerfile / ignore file path) can match a
    descendant, and ignored entries are yielded only as ancestor directories
    of re-included descendants.
    """
    resolved_ctx = context_dir.resolve()
    keep_always_rels: set[str] = set()

    def _add_keep_paths(path: Path | None) -> None:
        if path is None:
            return
        seen: set[Path] = set()

        def _record_chain(p: Path) -> None:
            if p in seen:
                return
            seen.add(p)
            with contextlib.suppress(ValueError):
                keep_always_rels.add(p.resolve().relative_to(resolved_ctx).as_posix())
            # Walk lexical components from context_dir downward so intermediate
            # file AND directory symlinks (e.g. Dockerfile -> current/Dockerfile
            # where current -> recipes/v1) are kept and followed.
            rel_parts: tuple[str, ...] = ()
            for root in (context_dir, resolved_ctx):
                try:
                    rel_parts = p.relative_to(root).parts
                    break
                except ValueError:
                    continue
            if rel_parts:
                cur = context_dir
                for idx, part in enumerate(rel_parts):
                    cur = cur / part
                    keep_always_rels.add(Path(*rel_parts[: idx + 1]).as_posix())
                    if cur.is_symlink():
                        try:
                            raw_target = Path(os.readlink(cur))
                        except OSError:
                            break
                        resolved_target = (
                            raw_target
                            if raw_target.is_absolute()
                            else Path(os.path.normpath(cur.parent / raw_target))
                        )
                        _record_chain(resolved_target)
                        rest = rel_parts[idx + 1 :]
                        if rest:
                            _record_chain(resolved_target.joinpath(*rest))
                        break
            elif p.is_symlink():
                with contextlib.suppress(OSError):
                    raw_target = Path(os.readlink(p))
                    next_p = (
                        raw_target
                        if raw_target.is_absolute()
                        else Path(os.path.normpath(p.parent / raw_target))
                    )
                    _record_chain(next_p)

        _record_chain(path)

    _add_keep_paths(dockerfile)

    ignore_file, ignore_rules = _load_dockerignore_rules(context_dir, dockerfile=dockerfile)
    _add_keep_paths(ignore_file)
    negation_patterns = [pat for neg, pat in ignore_rules if neg]

    excluded_rels: set[str] = set()
    for p in exclude_paths or ():
        with contextlib.suppress(ValueError):
            excluded_rels.add(p.resolve().relative_to(resolved_ctx).as_posix())

    def _can_reinclude_under(dir_rel: str) -> bool:
        prefix = f"{dir_rel}/"
        if any(rel.startswith(prefix) for rel in keep_always_rels):
            return True
        return any(_negation_can_match_under(dir_rel, pat) for pat in negation_patterns)

    def _walk(directory: Path) -> list[Path]:
        entries: list[Path] = []
        for entry in sorted(directory.iterdir(), key=lambda p: p.name):
            rel = entry.relative_to(context_dir)
            rel_posix = rel.as_posix()
            if rel_posix in excluded_rels:
                continue
            keep_always = rel_posix in keep_always_rels
            ignored = not keep_always and _is_dockerignored(rel_posix, ignore_rules)
            st = entry.lstat()
            if not ignored:
                entries.append(entry)
            if stat.S_ISDIR(st.st_mode) and (not ignored or _can_reinclude_under(rel_posix)):
                sub = _walk(entry)
                if ignored and sub:
                    entries.append(entry)
                entries.extend(sub)
        return entries

    return _walk(context_dir)


def _copy_xattrs(src: Path, dst: Path) -> None:
    """Copy ``security.capability`` and ``user.*`` extended attributes from *src* to *dst*."""
    listxattr = getattr(os, "listxattr", None)
    getxattr = getattr(os, "getxattr", None)
    setxattr = getattr(os, "setxattr", None)
    if listxattr is None or getxattr is None or setxattr is None:
        return
    try:
        names = listxattr(src, follow_symlinks=False)
    except OSError:
        return
    for name in sorted(names):
        if name != "security.capability" and not name.startswith("user."):
            continue
        try:
            value = getxattr(src, name, follow_symlinks=False)
            setxattr(dst, name, value, follow_symlinks=False)
        except OSError:
            continue


def _reject_ignore_file_overrides(
    context_dir: Path,
    dockerfile: Path,
    extra_context_files: dict[str, bytes] | None,
) -> None:
    """Reject ``extra_context_files`` entries that would override the active ``.dockerignore``."""
    if not extra_context_files:
        return
    import posixpath
    import sys

    case_insensitive = os.name == "nt" or sys.platform == "darwin"

    def _key(p: str) -> str:
        norm = posixpath.normpath(p.replace("\\", "/")).lstrip("/")
        return norm.lower() if case_insensitive else norm

    blocked = {_key(".dockerignore")}
    for df_cand, ctx_cand in (
        (dockerfile, context_dir),
        (dockerfile.resolve(), context_dir.resolve()),
    ):
        try:
            df_rel = df_cand.relative_to(ctx_cand).as_posix()
            blocked.add(_key(f"{df_rel}.dockerignore"))
        except ValueError:
            # Dockerfile lives outside context_dir; only root .dockerignore applies.
            pass
    for rel_path in extra_context_files:
        if _key(rel_path) in blocked:
            raise ValueError(
                f"extra_context_files cannot override the active ignore file {rel_path!r}; "
                "edit the ignore file in the build context directly."
            )


def _stage_build_context(
    context_dir: Path,
    dest_dir: Path,
    *,
    dockerfile: Path,
    extra_context_files: dict[str, bytes],
    exclude_paths: set[Path] | None = None,
) -> None:
    """Copy non-ignored build-context entries to *dest_dir* and overlay *extra_context_files*."""
    _reject_ignore_file_overrides(context_dir, dockerfile, extra_context_files)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dir_meta: list[tuple[Path, Path, int]] = []
    seen_inodes: dict[tuple[int, int], Path] = {}
    resolved_ctx = context_dir.resolve()
    active_ignore = _resolve_dockerignore_file(context_dir, dockerfile)
    for src in _walk_context_entries(
        context_dir, dockerfile=dockerfile, exclude_paths=exclude_paths
    ):
        rel = src.relative_to(context_dir)
        dst = dest_dir / rel
        st = src.lstat()
        if stat.S_ISLNK(st.st_mode):
            dst.parent.mkdir(parents=True, exist_ok=True)
            if src == active_ignore and src.is_file():
                # Materialize a symlinked active ignore file so relative/external links
                # never dangle in the staged tree.
                shutil.copy2(src.resolve(), dst)
            elif (
                src == dockerfile
                and src.is_file()
                and not src.resolve().is_relative_to(resolved_ctx)
            ):
                # Materialize an out-of-context symlinked Dockerfile so relative links never dangle.
                shutil.copy2(src.resolve(), dst)
            else:
                os.symlink(os.readlink(src), dst, target_is_directory=src.is_dir())
        elif stat.S_ISDIR(st.st_mode):
            dst.mkdir(parents=True, exist_ok=True)
            dir_meta.append((src, dst, stat.S_IMODE(st.st_mode)))
        elif stat.S_ISFIFO(st.st_mode) and hasattr(os, "mkfifo"):
            dst.parent.mkdir(parents=True, exist_ok=True)
            mode = stat.S_IMODE(st.st_mode)
            os.mkfifo(dst, mode)
            os.chmod(dst, mode)
        elif stat.S_ISREG(st.st_mode):
            dst.parent.mkdir(parents=True, exist_ok=True)
            inode_key = (st.st_dev, st.st_ino) if st.st_nlink > 1 and st.st_ino != 0 else None
            if inode_key is not None and inode_key in seen_inodes:
                os.link(seen_inodes[inode_key], dst)
            else:
                shutil.copy2(src, dst)
                if inode_key is not None:
                    seen_inodes[inode_key] = dst

    resolved_root = dest_dir.resolve()
    for rel_path, content in extra_context_files.items():
        rel = Path(rel_path)
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError(f"Invalid extra context path: {rel_path!r}")
        cur = dest_dir
        for part in rel.parts[:-1]:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(
                    f"Refusing to stage extra context file through symlink: {rel_path!r}"
                )
            cur.mkdir(exist_ok=True)
        dest = cur / rel.name
        if dest.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink in staged context: {rel_path!r}")
        if not dest.parent.resolve().is_relative_to(resolved_root):
            raise ValueError(f"Extra context path escapes build context: {rel_path!r}")
        if dest.exists():
            dest.unlink()
        dest.write_bytes(content)

    # Restore original directory xattrs and modes bottom-up after populating all files.
    for src, dst, mode in reversed(dir_meta):
        _copy_xattrs(src, dst)
        dst.chmod(mode)


def _split_named_index_token(token: str) -> tuple[str | None, str]:
    """Split optional ``name=url`` prefix (used by ``UV_INDEX``) from an index token."""
    if "=" in token:
        prefix, rest = token.split("=", 1)
        if "://" in rest and "://" not in prefix:
            return prefix, rest
    return None, token


def _sanitize_index_url(token: str) -> str:
    """Strip credentials and query parameters from a single Python index URL."""
    from urllib.parse import urlsplit

    name, url = _split_named_index_token(token)
    parsed = urlsplit(url)
    if not parsed.scheme:
        return token
    host = parsed.hostname or ""
    try:
        port = f":{parsed.port}" if parsed.port else ""
    except ValueError:
        port = ""
    sanitized = f"{parsed.scheme}://{host}{port}{parsed.path}"
    return f"{name}={sanitized}" if name is not None else sanitized


def _python_index_cache_key() -> str:
    """Return a non-secret fingerprint of configured host Python index URLs."""
    parts: list[str] = []
    for name in _PYTHON_INDEX_VARIABLES:
        raw = os.environ.get(name)
        if not raw:
            continue
        tokens = [_sanitize_index_url(tok) for tok in raw.split()]
        if tokens:
            parts.append(f"{name}={' '.join(tokens)}")
    return ";".join(parts)


def _has_sensitive_python_index() -> bool:
    """Return True if any configured Python index URL contains credentials or query params."""
    from urllib.parse import urlsplit

    for name in _PYTHON_INDEX_VARIABLES:
        raw = os.environ.get(name)
        if not raw:
            continue
        for tok in raw.split():
            _, url = _split_named_index_token(tok)
            parsed = urlsplit(url)
            if parsed.username is not None or parsed.password is not None or parsed.query:
                return True
    return False


def _hash_xattrs(h, path: Path) -> None:
    """Mix ``security.capability`` and ``user.*`` extended attributes into *h* (Linux)."""
    listxattr = getattr(os, "listxattr", None)
    getxattr = getattr(os, "getxattr", None)
    if listxattr is None or getxattr is None:
        return
    try:
        names = listxattr(path, follow_symlinks=False)
    except OSError:
        return
    for name in sorted(names):
        if name != "security.capability" and not name.startswith("user."):
            continue
        try:
            value = getxattr(path, name, follow_symlinks=False)
        except OSError:
            continue
        h.update(b"xattr:" + os.fsencode(name) + b"=" + value + b"\0")


def _context_hash(
    context_dir: Path,
    *,
    dockerfile: Path | None = None,
    extra_files: dict[str, bytes] | None = None,
    platform: str | None = None,
    min_fs_size_mb: int | None = None,
    exclude_paths: set[Path] | None = None,
    forward_python_indexes: bool = False,
) -> str:
    """Hash all build-context files, modes, selected Dockerfile, extra files, and platform."""
    h = hashlib.sha256()
    if dockerfile is not None:
        try:
            df_rel = dockerfile.resolve().relative_to(context_dir.resolve()).as_posix()
        except ValueError:
            df_rel = dockerfile.name
        h.update(b"dockerfile=" + os.fsencode(df_rel) + b"\0")
        if dockerfile.is_file():
            h.update(b"dockerfile_bytes:")
            with dockerfile.open("rb") as fh:
                while chunk := fh.read(65536):
                    h.update(chunk)
            h.update(b"\0")

    active_ignore = _resolve_dockerignore_file(context_dir, dockerfile)
    if active_ignore is not None and active_ignore.is_symlink() and active_ignore.is_file():
        h.update(b"dockerignore_bytes:")
        with active_ignore.open("rb") as fh:
            while chunk := fh.read(65536):
                h.update(chunk)
        h.update(b"\0")

    seen_inodes: dict[tuple[int, int], bytes] = {}
    for p in _walk_context_entries(context_dir, dockerfile=dockerfile, exclude_paths=exclude_paths):
        rel_bytes = os.fsencode(p.relative_to(context_dir).as_posix())
        st = p.lstat()
        mode = stat.S_IMODE(st.st_mode)
        mode_bytes = f"\0mode={mode:04o}\0".encode()
        if stat.S_ISLNK(st.st_mode):
            target_bytes = os.fsencode(os.readlink(p))
            h.update(b"link:" + rel_bytes + mode_bytes + b"target=" + target_bytes + b"\0")
        elif stat.S_ISDIR(st.st_mode):
            h.update(b"dir:" + rel_bytes + mode_bytes)
            _hash_xattrs(h, p)
        elif stat.S_ISFIFO(st.st_mode):
            h.update(b"fifo:" + rel_bytes + mode_bytes)
            _hash_xattrs(h, p)
        elif stat.S_ISREG(st.st_mode):
            inode_key = (st.st_dev, st.st_ino) if st.st_nlink > 1 and st.st_ino != 0 else None
            if inode_key is not None and inode_key in seen_inodes:
                h.update(b"hardlink:" + rel_bytes + b"\0target=" + seen_inodes[inode_key] + b"\0")
                continue
            if inode_key is not None:
                seen_inodes[inode_key] = rel_bytes
            h.update(b"file:" + rel_bytes + mode_bytes)
            _hash_xattrs(h, p)
            with p.open("rb") as fh:
                while chunk := fh.read(65536):
                    h.update(chunk)
            h.update(b"\0")
    if extra_files:
        for name in sorted(extra_files):
            h.update(b"extra:")
            h.update(name.encode())
            h.update(b"\0")
            h.update(extra_files[name])
            h.update(b"\0")
    resolved_platform = (
        platform or os.environ.get("DOCKER_DEFAULT_PLATFORM") or ""
    ).strip() or _default_host_platform()
    h.update(f"\0platform={resolved_platform}".encode())
    if min_fs_size_mb is not None:
        h.update(f"\0min_fs_size_mb={min_fs_size_mb}".encode())
    if forward_python_indexes:
        h.update(f"\0python_indexes={_python_index_cache_key()}".encode())
    h.update(f"\0recipe={_IMAGE_RECIPE_VERSION}".encode())
    return h.hexdigest()[:16]


def _agent_source_hash() -> str:
    """Hash the bundled Rust guest agent source tree for cache invalidation."""
    from . import get_agent_source_dir

    agent_dir = get_agent_source_dir()
    h = hashlib.sha256()
    for rel in sorted(
        rel
        for p in agent_dir.rglob("*")
        if p.is_file() and "target" not in (rel := p.relative_to(agent_dir)).parts
    ):
        h.update(rel.as_posix().encode())
        h.update(b"\0")
        h.update((agent_dir / rel).read_bytes())
        h.update(b"\0")
    return h.hexdigest()[:16]


def _inspect_oci_config(tag: str, *, platform: str | None = None) -> dict:
    """Extract OCI runtime config (env, workdir, user, entrypoint, cmd) from *tag*."""
    import json

    cmd = ["docker", "image", "inspect", "--format", "{{json .Config}}"]
    if platform:
        cmd.extend(["--platform", platform])
    cmd.append(tag)
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0 and platform:
        result = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{json .Config}}", tag],
            capture_output=True,
            text=True,
        )
    if result.returncode != 0:
        raise RuntimeError(
            f"Failed to inspect OCI config for {tag}: {result.stderr.strip() or 'unknown error'}"
        )
    cfg = json.loads(result.stdout) or {}
    env: dict[str, str] = {}
    for item in cfg.get("Env") or []:
        key, _, value = item.partition("=")
        env[key] = value
    return {
        "env": env,
        "workdir": cfg.get("WorkingDir") or None,
        "user": cfg.get("User") or None,
        "entrypoint": list(cfg.get("Entrypoint") or []),
        "cmd": list(cfg.get("Cmd") or []),
    }


_PYTHON_INDEX_VARIABLES = (
    "PIP_INDEX_URL",
    "PIP_EXTRA_INDEX_URL",
    "UV_DEFAULT_INDEX",
    "UV_INDEX",
    "UV_INDEX_URL",
    "UV_EXTRA_INDEX_URL",
)


def _write_python_index_secret(tmpdir: Path) -> Path | None:
    """Write configured host Python index variables to a BuildKit secret file."""
    lines = [
        f"export {name}={shlex.quote(os.environ[name])}"
        for name in _PYTHON_INDEX_VARIABLES
        if name in os.environ
    ]
    if not lines:
        return None
    secret_path = tmpdir / "python_indexes.env"
    secret_path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    secret_path.chmod(0o600)
    return secret_path


_OUTPUT_LOCKS_GUARD = threading.Lock()
_OUTPUT_LOCKS: dict[str, threading.Lock] = {}


def _get_thread_lock(key: str) -> threading.Lock:
    with _OUTPUT_LOCKS_GUARD:
        lock = _OUTPUT_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _OUTPUT_LOCKS[key] = lock
        return lock


def _write_text_atomic(path: Path, text: str) -> None:
    """Atomically write *text* to *path* via a sibling temporary file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp_path.write_text(text)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _validate_guest_platform(platform_str: str) -> str:
    """Validate *platform_str* as a supported Linux guest platform and return its image arch."""
    from quicksand_core.host.arch import Architecture

    parts = [p.strip().lower() for p in platform_str.split("/") if p.strip()]
    if not parts or len(parts) > 3:
        raise ValueError(
            f"Unsupported guest platform {platform_str!r}: expected linux/amd64 or linux/arm64"
        )
    if len(parts) >= 2:
        os_name, arch_part = parts[0], parts[1]
        if os_name != "linux":
            raise ValueError(
                f"Unsupported guest OS {os_name!r} in platform {platform_str!r}: "
                "quicksand only supports Linux guests (linux/amd64, linux/arm64)"
            )
    else:
        arch_part = parts[0]
    try:
        return Architecture.from_str(arch_part).image_arch
    except ValueError as exc:
        raise ValueError(
            f"Unsupported guest architecture {arch_part!r} in platform {platform_str!r}: "
            "quicksand supports linux/amd64 and linux/arm64"
        ) from exc


def _default_host_platform() -> str:
    """Return the concrete Linux Docker platform for the current native host."""
    from quicksand_core.host.arch import _detect_architecture

    return f"linux/{_detect_architecture().image_arch}"


def _default_lock_dir() -> Path:
    """Return a writable, per-user lock directory independent of TMPDIR and cache_dir."""
    primary = DEFAULT_CACHE_DIR.parent / "locks"
    candidates: list[tuple[Path, bool]] = [(primary, False)]
    getuid = getattr(os, "getuid", None)
    if os.name != "nt" and getuid is not None:
        uid = getuid()
        candidates.append((Path("/tmp") / f"quicksand-locks-{uid}", True))
        candidates.append((Path("/var/tmp") / f"quicksand-locks-{uid}", True))
    candidates.append((Path(tempfile.gettempdir()) / "quicksand-locks", False))

    for candidate, require_owner in candidates:
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            if require_owner and getuid is not None:
                st = candidate.lstat()
                if not stat.S_ISDIR(st.st_mode) or st.st_uid != getuid():
                    continue
                with contextlib.suppress(OSError):
                    candidate.chmod(0o700)
            if candidate.is_dir() and os.access(candidate, os.W_OK | os.X_OK):
                return candidate
        except OSError:
            continue
    return primary


def _select_scratch_parent(resolved_ctx: Path, preferred: Path | None = None) -> Path:
    """Return a writable directory strictly outside *resolved_ctx* for build scratch/secrets."""
    user_tmp = DEFAULT_CACHE_DIR.parent / "tmp"
    candidates: list[Path] = [Path(tempfile.gettempdir())]
    if os.name != "nt":
        candidates.extend([Path("/tmp"), Path("/var/tmp")])
    candidates.append(user_tmp)
    if preferred is not None:
        candidates.append(preferred)

    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved.is_relative_to(resolved_ctx):
            continue
        try:
            if candidate in (user_tmp, preferred) and not resolved.exists():
                resolved.mkdir(parents=True, exist_ok=True)
            if resolved.is_dir() and os.access(resolved, os.W_OK | os.X_OK):
                return resolved
        except OSError:
            continue
    raise RuntimeError(
        f"Cannot allocate build scratch directory outside Docker build context "
        f"{resolved_ctx}; set TMPDIR to a directory outside the build context."
    )


def _canonical_lock_key(path: Path) -> str:
    """Return a stable, filesystem-canonical lock key for *path*.

    Uses ``Path.resolve()`` (so symlinks normalize) and case-folds on macOS and
    Windows so differently cased spellings on case-insensitive filesystems
    (e.g. ``IMAGES/a`` vs ``images/a``) serialize on the exact same lock both
    before and after the target directory or file is created.
    """
    resolved = str(path.resolve())
    if os.name == "nt":
        resolved = os.path.normcase(resolved)
    elif sys.platform == "darwin":
        resolved = resolved.lower()
    return hashlib.sha256(resolved.encode("utf-8", errors="surrogatepass")).hexdigest()[:16]


def _same_path_or_entry(a: Path, b: Path) -> bool:
    """Return True if *a* and *b* refer to the same directory entry.

    Compares parent directory identity plus filename (rather than file inode
    identity) so hard links in distinct directories (e.g. a reused
    ``snapshot_dir``) are not mistaken for an overlapping output path, while
    differently cased spellings in the same directory on case-insensitive
    filesystems (APFS/NTFS) are still caught.
    """
    ra, rb = a.resolve(), b.resolve()
    if ra == rb:
        return True
    same_parent = ra.parent == rb.parent
    if not same_parent:
        try:
            if ra.parent.exists() and rb.parent.exists() and os.path.samefile(ra.parent, rb.parent):
                same_parent = True
        except OSError:
            pass
    if not same_parent:
        if os.name == "nt":
            same_parent = os.path.normcase(str(ra.parent)) == os.path.normcase(str(rb.parent))
        elif sys.platform == "darwin":
            same_parent = str(ra.parent).lower() == str(rb.parent).lower()
    if not same_parent:
        return False
    if os.name == "nt":
        return os.path.normcase(ra.name) == os.path.normcase(rb.name)
    if sys.platform == "darwin":
        return ra.name.lower() == rb.name.lower()
    if ra.name == rb.name:
        return True
    try:
        return ra.exists() and rb.exists() and os.path.samefile(ra, rb)
    except OSError:
        return False


def _output_lock(output_path: Path):
    """Serialize cache checks and artifact publication per canonical *output_path*."""
    import contextlib

    key = _canonical_lock_key(output_path)
    lock_file = _default_lock_dir() / f"quicksand-build-{key}.lock"

    @contextlib.contextmanager
    def _cm():
        thread_lock = _get_thread_lock(key)
        with thread_lock:
            lock_file.parent.mkdir(parents=True, exist_ok=True)
            fh = lock_file.open("a+b")
            try:
                if os.name == "nt":
                    import errno
                    import msvcrt
                    import time

                    while True:
                        try:
                            fh.seek(0)
                            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                            break
                        except OSError as exc:
                            if exc.errno not in (errno.EACCES, errno.EDEADLK):
                                raise
                            time.sleep(0.1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    if os.name == "nt":
                        import msvcrt

                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            finally:
                fh.close()

    return _cm()


def _read_buildhash(path: Path) -> tuple[str | None, dict | None, str | None]:
    """Read ``(content_hash, cached_oci_config, image_sha256)`` from a ``.buildhash`` sidecar."""
    import json

    if not path.is_file():
        return None, None, None
    raw = path.read_text().strip()
    if not raw:
        return None, None, None
    if raw.startswith("{"):
        try:
            data = json.loads(raw)
        except ValueError:
            return None, None, None
        if isinstance(data, dict):
            h = data.get("hash")
            cfg = data.get("config")
            sha = data.get("image_sha256")
            return (
                h if isinstance(h, str) else None,
                cfg if isinstance(cfg, dict) else None,
                sha if isinstance(sha, str) and sha else None,
            )
        return None, None, None
    return raw, None, None


def _write_buildhash(
    path: Path,
    content_hash: str,
    oci_config: dict | None = None,
    image_sha256: str | None = None,
) -> None:
    """Atomically write ``.buildhash`` with build hash, image digest, and optional OCI config."""
    import json

    payload: dict[str, object] = {"hash": content_hash}
    if oci_config is not None:
        payload["config"] = oci_config
    if image_sha256 is not None:
        payload["image_sha256"] = image_sha256
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.stem}.{uuid.uuid4().hex[:8]}{path.suffix}")
    try:
        tmp.write_text(json.dumps(payload, indent=2) + "\n")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def build_image(
    dockerfile: str | Path,
    output_path: Path | None = None,
    cache_dir: Path | None = None,
    force: bool = False,
    log: logging.Logger | None = None,
    *,
    platform: str | None = None,
    pull: bool | None = None,
    no_cache: bool | None = None,
    manifest_path: Path | None = None,
    extra_context_files: dict[str, bytes] | None = None,
    forward_python_indexes: bool = False,
    min_fs_size_mb: int | None = None,
    snapshot_dir: Path | None = None,
) -> Path:
    """Build a pristine VM rootfs qcow2 image from a Dockerfile.

    The resulting qcow2 contains only the exported container root filesystem
    and boots with the shared ``quicksand-kernel`` package (no kernel or guest
    agent needs to be installed in the Dockerfile).

    Args:
        dockerfile: Path to a Dockerfile.
        output_path: Where to save the resulting qcow2 image.
                    If None, saves to cache directory with a hash-based name.
        cache_dir: Directory for cached images. Defaults to ~/.cache/quicksand/images/
        force: Rebuild the qcow2 even on a cache hit. Also enabled by
               ``QUICKSAND_REBUILD_IMAGES=1``.
        log: Optional logger for progress output.
        platform: Docker platform for the build (e.g. ``linux/amd64``).
                  Defaults to ``DOCKER_DEFAULT_PLATFORM`` or the host platform.
        pull: Whether to pass ``--pull`` to ``docker build`` (defaults to *force*).
        no_cache: Whether to pass ``--no-cache`` to Docker. Defaults to true for
            forced builds, forwarded Python indexes, or Dockerfiles using
            ``id=python_indexes``. Does not force a qcow2 rebuild.
        manifest_path: Optional path for the architecture, OCI config, and disk SHA-256.
        extra_context_files: Optional mapping of relative paths to file bytes staged
            in a temporary copy of the Dockerfile's build context.
        forward_python_indexes: Forward host Python index settings as a BuildKit
            secret named ``python_indexes``.
        min_fs_size_mb: Minimum ext4 filesystem size in MiB, with a 1 GiB floor.
        snapshot_dir: Also stage the disk and any requested manifest in this
            separate directory while holding the output lock.

    Returns:
        Path to the built qcow2 image.

    Raises:
        RuntimeError: If Docker is not available or build fails.
        ValueError: If output, manifest, or snapshot paths conflict.
    """
    import json

    log = log or logger
    force = force or os.environ.get("QUICKSAND_REBUILD_IMAGES", "").strip() == "1"

    if not shutil.which("docker"):
        raise RuntimeError(
            "Docker is required to build custom images. "
            "Install Docker from https://docs.docker.com/get-docker/"
        )

    cache = cache_dir or DEFAULT_CACHE_DIR
    cache.mkdir(parents=True, exist_ok=True)

    dockerfile_path = Path(dockerfile)
    if not dockerfile_path.exists():
        raise RuntimeError(f"Dockerfile not found: {dockerfile_path}")

    context_dir = dockerfile_path.parent
    resolved_ctx = context_dir.resolve()
    explicit_output = output_path is not None
    if not explicit_output and cache.resolve() == resolved_ctx:
        raise ValueError(
            f"cache_dir ({cache}) cannot be the Docker build context root ({context_dir}); "
            "use a subdirectory or a directory outside the context."
        )
    exclude_paths: set[Path] = set()
    if output_path is not None:
        exclude_paths.add(output_path)
        exclude_paths.add(output_path.with_name(output_path.name + ".buildhash"))
    if cache.resolve() != resolved_ctx:
        exclude_paths.add(cache)
    if manifest_path is not None:
        exclude_paths.add(manifest_path)
    if snapshot_dir is not None:
        exclude_paths.add(snapshot_dir)
    exclude_paths.add(_default_lock_dir())

    if output_path is not None and output_path.parent.resolve().is_relative_to(resolved_ctx):
        output_path.parent.mkdir(parents=True, exist_ok=True)
    if manifest_path is not None and manifest_path.parent.resolve().is_relative_to(resolved_ctx):
        manifest_path.parent.mkdir(parents=True, exist_ok=True)

    in_context_excludes = {p for p in exclude_paths if p.resolve().is_relative_to(resolved_ctx)}
    scratch_parent = _select_scratch_parent(
        resolved_ctx, preferred=cache if not explicit_output else output_path.parent
    )
    sensitive_python_index = forward_python_indexes and _has_sensitive_python_index()

    effective_platform = (
        platform or os.environ.get("DOCKER_DEFAULT_PLATFORM") or ""
    ).strip() or _default_host_platform()
    target_arch = _validate_guest_platform(effective_platform)

    def _file_sha256(path: Path) -> str:
        with path.open("rb") as f:
            return hashlib.file_digest(f, "sha256").hexdigest()

    def _snapshot_outputs(disk_path: Path, manifest_text: str | None = None) -> None:
        if snapshot_dir is None:
            return
        snapshot_dir.mkdir(parents=True, exist_ok=True)
        if disk_path.exists():
            dst = snapshot_dir / disk_path.name
            if _same_path_or_entry(dst, disk_path):
                raise ValueError(
                    f"snapshot_dir ({snapshot_dir}) must not overlap output file ({disk_path})"
                )
            dst.unlink(missing_ok=True)
            try:
                os.link(disk_path, dst)
            except OSError:
                log.debug("Hard-linking %s to %s failed; falling back to copy", disk_path, dst)
                shutil.copy2(disk_path, dst)
        if manifest_path is not None and manifest_text is not None:
            dst_manifest = snapshot_dir / manifest_path.name
            if _same_path_or_entry(dst_manifest, manifest_path):
                raise ValueError(
                    f"snapshot_dir ({snapshot_dir}) must not overlap output file ({manifest_path})"
                )
            _write_text_atomic(dst_manifest, manifest_text)

    def _manifest_payload(cfg: dict, *, image_sha256: str | None = None) -> str:
        payload: dict[str, object] = {"config": cfg}
        if target_arch is not None:
            payload["arch"] = target_arch
        if image_sha256 is not None:
            payload["image_sha256"] = image_sha256
        return json.dumps(payload, indent=2) + "\n"

    _reject_ignore_file_overrides(context_dir, dockerfile_path, extra_context_files)

    def _compute_hash() -> str:
        return _context_hash(
            context_dir,
            dockerfile=dockerfile_path,
            extra_files=extra_context_files,
            platform=effective_platform,
            min_fs_size_mb=min_fs_size_mb,
            exclude_paths=in_context_excludes,
            forward_python_indexes=forward_python_indexes,
        )

    max_content_retries = 3
    content_retries = 0
    while True:
        if not explicit_output:
            initial_hash: str | None = _compute_hash()
            if sensitive_python_index:
                # Uncached per-invocation path so credentialed/query indexes never collide
                # or reuse stale disks. Callers wanting repeatable builds should pass output_path.
                target_output = cache / f"custom-{initial_hash}-{uuid.uuid4().hex[:8]}.qcow2"
            else:
                target_output = cache / f"custom-{initial_hash}.qcow2"
        else:
            assert output_path is not None
            initial_hash = None
            target_output = output_path

        hash_sidecar = target_output.with_name(target_output.name + ".buildhash")
        if manifest_path is not None and (
            _same_path_or_entry(manifest_path, target_output)
            or _same_path_or_entry(manifest_path, hash_sidecar)
        ):
            raise ValueError(
                f"manifest_path ({manifest_path}) must not overlap output_path "
                f"({target_output}) or its .buildhash sidecar ({hash_sidecar})"
            )
        if snapshot_dir is not None:
            if _same_path_or_entry(snapshot_dir / target_output.name, target_output):
                raise ValueError(
                    f"snapshot_dir ({snapshot_dir}) must not overlap output_path ({target_output})"
                )
            if manifest_path is not None and _same_path_or_entry(
                snapshot_dir / manifest_path.name, manifest_path
            ):
                raise ValueError(
                    f"snapshot_dir ({snapshot_dir}) must not overlap manifest_path "
                    f"({manifest_path})"
                )

        with _output_lock(target_output):
            # Compute hash under the lock so concurrent context edits while waiting
            # cannot certify a newly built disk under a pre-wait hash.
            content_hash = _compute_hash()
            if not explicit_output and content_hash != initial_hash:
                # Context changed while waiting for initial_hash's lock; retry
                # under the new hash's filename and lock instead of overwriting
                # custom-<initial_hash>.qcow2 with different contents.
                content_retries += 1
                if content_retries >= max_content_retries:
                    raise RuntimeError(
                        "Build context kept changing during build after "
                        f"{max_content_retries} attempts"
                    )
                log.warning(
                    "Build context changed before build started; retrying under updated cache key"
                )
                continue

            # Check cache: require matching .buildhash (and cached OCI config/digest if requested).
            # Credentialed/query Python indexes bypass disk-cache reuse so switching
            # accounts or query parameters on the same mirror cannot return stale packages.
            if target_output.exists():
                cached_hash, cached_config, cached_sha256 = _read_buildhash(hash_sidecar)
                manifest_ok = manifest_path is None or (
                    cached_config is not None and cached_sha256 is not None
                )
                disk_ok = cached_sha256 is None or _file_sha256(target_output) == cached_sha256
                stale = (
                    sensitive_python_index
                    or cached_hash != content_hash
                    or not manifest_ok
                    or not disk_ok
                )
                if force or stale:
                    reason = (
                        "forced"
                        if force
                        else (
                            "credentialed python index"
                            if sensitive_python_index
                            else ("output disk changed" if not disk_ok else "inputs changed")
                        )
                    )
                    log.info("Rebuilding image (%s): %s", reason, target_output)
                else:
                    cached_manifest_text = (
                        _manifest_payload(cached_config or {}, image_sha256=cached_sha256)
                        if manifest_path is not None
                        else None
                    )
                    if manifest_path is not None and cached_manifest_text is not None:
                        _write_text_atomic(manifest_path, cached_manifest_text)
                    _snapshot_outputs(target_output, manifest_text=cached_manifest_text)
                    log.info("Using cached image: %s", target_output)
                    return target_output

            log.info("[1/5] Building Docker image...")

            with tempfile.TemporaryDirectory(
                prefix="quicksand-build-", dir=scratch_parent, ignore_cleanup_errors=True
            ) as tmpdir:
                tmpdir_path = Path(tmpdir)

                if extra_context_files or in_context_excludes:
                    build_context = tmpdir_path / "context"
                    _stage_build_context(
                        context_dir,
                        build_context,
                        dockerfile=dockerfile_path,
                        extra_context_files=extra_context_files or {},
                        exclude_paths=in_context_excludes,
                    )
                    effective_dockerfile = build_context / dockerfile_path.name
                else:
                    build_context = context_dir
                    effective_dockerfile = dockerfile_path

                secrets: dict[str, Path] | None = None
                if forward_python_indexes:
                    secret_file = _write_python_index_secret(tmpdir_path)
                    if secret_file is not None:
                        secrets = {"python_indexes": secret_file}

                # BuildKit does not include mounted secret contents in its layer
                # cache key; disable layer cache when building with forwarded
                # Python indexes or a Dockerfile referencing id=python_indexes
                # unless the caller explicitly passed no_cache.
                try:
                    uses_python_index_secret = (
                        "id=python_indexes" in effective_dockerfile.read_text(errors="ignore")
                    )
                except OSError:
                    uses_python_index_secret = False
                effective_no_cache = (
                    no_cache
                    if no_cache is not None
                    else (force or forward_python_indexes or uses_python_index_secret)
                )

                tag = f"quicksand-build:{content_hash}-{uuid.uuid4().hex[:8]}"
                _run_docker_build(
                    effective_dockerfile,
                    build_context,
                    tag,
                    platform=effective_platform,
                    log=log,
                    force=force,
                    pull=force if pull is None else pull,
                    no_cache=effective_no_cache,
                    secrets=secrets,
                    buildkit=forward_python_indexes or bool(secrets),
                )

                try:
                    oci_config = (
                        _inspect_oci_config(tag, platform=effective_platform)
                        if manifest_path is not None
                        else None
                    )

                    log.info("[2/5] Exporting filesystem...")
                    _create_and_export_container(tag, tmpdir_path, platform=effective_platform)

                    log.info("[3/5] Converting to VM image...")
                    tar_path = tmpdir_path / "rootfs.tar"
                    target_output.parent.mkdir(parents=True, exist_ok=True)
                    # Stage the new qcow2 (and optional manifest) as sibling temp files before
                    # publishing so a conversion or manifest-write failure never leaves a newly
                    # replaced disk paired with a stale manifest.
                    nonce = uuid.uuid4().hex[:8]
                    staged_output = target_output.with_name(f".{target_output.name}.{nonce}.tmp")
                    staged_manifest: Path | None = None
                    backup_output: Path | None = None
                    keep_backup = False
                    built_sha256: str | None = None
                    built_manifest_text: str | None = None
                    context_mutated_before_publish = False
                    try:
                        rootfs_tar_to_qcow2(
                            tar_path, staged_output, log=log, min_fs_size_mb=min_fs_size_mb
                        )

                        # Check whether the context mutated mid-build BEFORE staging an
                        # in-context manifest or publishing so we neither hash our own
                        # temporary manifest file nor expose a stale disk or manifest.
                        if (
                            not sensitive_python_index
                            and not explicit_output
                            and _compute_hash() != content_hash
                        ):
                            context_mutated_before_publish = True
                        else:
                            built_sha256 = _file_sha256(staged_output)
                            if manifest_path is not None:
                                manifest_path.parent.mkdir(parents=True, exist_ok=True)
                                staged_manifest = manifest_path.with_name(
                                    f".{manifest_path.name}.{nonce}.tmp"
                                )
                                built_manifest_text = _manifest_payload(
                                    oci_config or {}, image_sha256=built_sha256
                                )
                                staged_manifest.write_text(built_manifest_text)

                            # Invalidate any prior sidecar before publishing the new disk/manifest
                            # pair so a crash before recertification cannot certify the new disk
                            # under the old hash/config.
                            hash_sidecar.unlink(missing_ok=True)

                            if staged_manifest is not None and target_output.exists():
                                backup_output = target_output.with_name(
                                    f".{target_output.name}.{nonce}.bak"
                                )
                                try:
                                    os.link(target_output, backup_output)
                                except OSError:
                                    shutil.copy2(target_output, backup_output)

                            published_output = False
                            try:
                                os.replace(staged_output, target_output)
                                published_output = True
                                if staged_manifest is not None and manifest_path is not None:
                                    os.replace(staged_manifest, manifest_path)
                            except BaseException:
                                if published_output and staged_manifest is not None:
                                    try:
                                        if backup_output is not None and backup_output.exists():
                                            os.replace(backup_output, target_output)
                                        else:
                                            target_output.unlink(missing_ok=True)
                                    except BaseException:
                                        keep_backup = True
                                raise
                    finally:
                        staged_output.unlink(missing_ok=True)
                        if staged_manifest is not None:
                            staged_manifest.unlink(missing_ok=True)
                        if backup_output is not None and not keep_backup:
                            backup_output.unlink(missing_ok=True)

                finally:
                    log.info("[4/5] Cleaning up...")
                    _remove_docker_image(tag)

            if context_mutated_before_publish:
                content_retries += 1
                if content_retries >= max_content_retries:
                    raise RuntimeError(
                        "Build context kept changing during build after "
                        f"{max_content_retries} attempts"
                    )
                log.warning("Build context changed during build; retrying under updated cache key")
                continue

            log.info("[5/5] Done!")
            if sensitive_python_index:
                log.debug(
                    "Skipping cache certification for %s (credentialed/query python index)",
                    target_output,
                )
            elif _compute_hash() == content_hash:
                _write_buildhash(
                    hash_sidecar,
                    content_hash,
                    oci_config=(oci_config or {}) if manifest_path is not None else None,
                    image_sha256=built_sha256,
                )
            elif not explicit_output:
                target_output.unlink(missing_ok=True)
                hash_sidecar.unlink(missing_ok=True)
                content_retries += 1
                if content_retries >= max_content_retries:
                    raise RuntimeError(
                        "Build context kept changing during build after "
                        f"{max_content_retries} attempts"
                    )
                log.warning("Build context changed during build; retrying under updated cache key")
                continue
            else:
                log.warning(
                    "Build context changed during build; skipping cache certification for %s",
                    target_output,
                )
            final_size_mb = target_output.stat().st_size / (1024 * 1024)
            _snapshot_outputs(target_output, manifest_text=built_manifest_text)
            log.info("Output: %s (%.1f MB)", target_output, final_size_mb)
            return target_output


def _python_index_redactions() -> list[tuple[str, str]]:
    """Return ``(secret_text, replacement)`` pairs to scrub forwarded index URLs from logs."""
    from urllib.parse import unquote, urlsplit

    pairs: list[tuple[str, str]] = []
    for name in _PYTHON_INDEX_VARIABLES:
        raw = os.environ.get(name)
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
            # Always redact the full URL, relative path, and non-generic path segments
            # (for path-tokenized indexes like Cloudsmith in pip retry/download logs).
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
                _generic_segments = {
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
                for seg in stripped_path.split("/"):
                    for candidate in (seg, unquote(seg)):
                        if len(candidate) >= 8 and candidate.lower() not in _generic_segments:
                            pairs.append((candidate, "<redacted>"))
            if parsed.username is not None or parsed.password is not None or parsed.query:
                if parsed.query:
                    pairs.append((f"?{parsed.query}", "?<redacted>"))
                for raw_pw in (
                    parsed.password,
                    unquote(parsed.password) if parsed.password else None,
                ):
                    if raw_pw:
                        pairs.append((f":{raw_pw}@", ":<redacted>@"))
                        if len(raw_pw) >= 8:
                            pairs.append((raw_pw, "<redacted>"))
                for raw_user in (
                    parsed.username,
                    unquote(parsed.username) if parsed.username else None,
                ):
                    if raw_user:
                        pairs.append((f"//{raw_user}:", "//<redacted>:"))
                        pairs.append((f"{raw_user}@", "<redacted>@"))
                        if len(raw_user) >= 8:
                            pairs.append((raw_user, "<redacted>"))
    pairs.sort(key=lambda item: len(item[0]), reverse=True)
    return pairs


def _run_docker_build(
    dockerfile: Path,
    context: Path,
    tag: str,
    platform: str | None = None,
    log: logging.Logger = logger,
    *,
    force: bool = False,
    pull: bool | None = None,
    no_cache: bool | None = None,
    secrets: dict[str, Path] | None = None,
    buildkit: bool = False,
) -> None:
    """Build a Docker image, streaming output to the caller's logger."""
    cmd = ["docker", "build"]
    if force if pull is None else pull:
        cmd.append("--pull")
    if force if no_cache is None else no_cache:
        cmd.append("--no-cache")
    cmd.extend(["-f", str(dockerfile), "-t", tag])
    if platform:
        cmd.extend(["--platform", platform])
    env: dict[str, str] | None = None
    if secrets:
        for secret_id, secret_path in sorted(secrets.items()):
            cmd.extend(["--secret", f"id={secret_id},src={secret_path}"])
    if buildkit or secrets:
        env = {**os.environ, "DOCKER_BUILDKIT": "1"}
    cmd.append(str(context))

    redactions = _python_index_redactions() if (secrets and "python_indexes" in secrets) else []
    popen_kwargs: dict = {"stdout": subprocess.PIPE, "stderr": subprocess.STDOUT, "text": True}
    if env is not None:
        popen_kwargs["env"] = env
    process = subprocess.Popen(cmd, **popen_kwargs)
    assert process.stdout is not None
    for line in process.stdout:
        text = line.rstrip()
        for secret_val, replacement in redactions:
            text = text.replace(secret_val, replacement)
        log.info("%s", text)
    returncode = process.wait()
    if returncode != 0:
        raise RuntimeError(f"Docker build failed (exit code {returncode})")


def _create_and_export_container(image_tag: str, tmpdir: Path, platform: str | None = None) -> str:
    """Create a container and export its filesystem to ``tmpdir/rootfs.tar``.

    *platform* selects the variant of a multi-arch tag (``linux/amd64``);
    without it Docker picks the host's. Supplies a placeholder command so
    filesystem-only images without ``CMD`` or ``ENTRYPOINT`` can be created.
    """
    cmd = ["docker", "create"]
    if platform:
        cmd += ["--platform", platform]
    cmd.extend([image_tag, "/quicksand-noop"])
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"Failed to create container: {result.stderr}")

    container_id = result.stdout.strip()

    try:
        # Export filesystem
        tar_path = tmpdir / "rootfs.tar"
        with open(tar_path, "wb") as f:
            result = subprocess.run(
                ["docker", "export", container_id],
                stdout=f,
                stderr=subprocess.PIPE,
            )
        if result.returncode != 0:
            raise RuntimeError(f"Failed to export container: {result.stderr.decode()}")
    finally:
        # Remove container and any anonymous volumes declared by VOLUME.
        subprocess.run(["docker", "rm", "-f", "-v", container_id], capture_output=True)

    return container_id


def _remove_docker_image(tag: str) -> None:
    """Remove a Docker image."""
    subprocess.run(["docker", "rmi", "-f", tag], capture_output=True)


def _tar_unpacked_stats(tar_path: Path) -> tuple[int, int]:
    """Return ``(regular_file_bytes, entry_count)`` from tar headers without extracting."""
    total_bytes = 0
    entry_count = 0
    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf:
            entry_count += 1
            if member.isfile():
                total_bytes += member.size
    return total_bytes, entry_count


def rootfs_tar_to_qcow2(
    tar_path: Path,
    qcow2_path: Path,
    log: logging.Logger | None = None,
    *,
    min_fs_size_mb: int | None = None,
) -> None:
    """Convert a rootfs tar to a qcow2 disk as is, extracting no kernel.

    Used for pristine images that boot with the quicksand-kernel package, so
    the tar may contain no ``/boot`` at all. Sizes the filesystem directly from
    the tar headers without extracting Linux files onto the host filesystem.
    """
    log = log or logger
    rootfs_size, entry_count = _tar_unpacked_stats(tar_path)
    _rootfs_size_to_qcow2(
        tar_path,
        rootfs_size,
        qcow2_path,
        entry_count=entry_count,
        min_fs_size_mb=min_fs_size_mb,
        log=log,
    )


def _ext4_sizing(
    rootfs_size: int, entry_count: int = 0, *, min_fs_size_mb: int | None = None
) -> tuple[int, int | None]:
    """Return ``(fs_size_mb, explicit_inodes)`` for an ext4 rootfs image.

    Accounts for file payload, 4 KiB ext4 block rounding per entry, inode table
    overhead, and journal/reserved blocks so small-file-heavy images exhaust
    neither inodes nor data blocks during ``mke2fs -d``.
    """
    min_inodes = max(65536, int(entry_count * 1.5) + 4096)
    # Each non-empty file occupies at least one 4 KiB block on ext4; add
    # per-inode metadata (256 B inode + bitmaps/dirs/xattrs) and journal room.
    block_padded_data = rootfs_size + entry_count * 4096
    inode_and_meta = min_inodes * 512 + 64 * 1024 * 1024
    estimated_bytes = max(int(rootfs_size * 1.5), int(block_padded_data * 1.35)) + inode_and_meta
    floor_bytes = max(1024 * 1024 * 1024, (min_fs_size_mb or 0) * 1024 * 1024)
    fs_size_bytes = max(estimated_bytes, floor_bytes)
    fs_size_bytes = ((fs_size_bytes + 256 * 1024 * 1024 - 1) // (256 * 1024 * 1024)) * (
        256 * 1024 * 1024
    )
    default_inodes = fs_size_bytes // 16384
    explicit_inodes = min_inodes if min_inodes > default_inodes else None
    return fs_size_bytes // (1024 * 1024), explicit_inodes


def _rootfs_size_to_qcow2(
    tar_path: Path,
    rootfs_size: int,
    qcow2_path: Path,
    *,
    entry_count: int = 0,
    min_fs_size_mb: int | None = None,
    log: logging.Logger = logger,
) -> None:
    """Build ext4 and compressed qcow2 in Docker so large sparse disks never hit host disk raw."""
    fs_size_mb, explicit_inodes = _ext4_sizing(
        rootfs_size, entry_count, min_fs_size_mb=min_fs_size_mb
    )
    _create_ext4_in_docker(
        tar_path,
        qcow2_path,
        fs_size_mb,
        inodes=explicit_inodes,
        output_format="qcow2",
        log=log,
    )


def _create_ext4_in_docker(
    tar_path: Path,
    output_path: Path,
    size_mb: int,
    *,
    inodes: int | None = None,
    output_format: str = "raw",
    log: logging.Logger = logger,
) -> None:
    """Create an ext4 (or compressed qcow2) filesystem image from a tar file using Docker.

    Uses docker cp instead of volume mounts for Docker-in-Docker compatibility.
    Volume mounts fail in Docker-in-Docker because paths inside the outer container
    don't exist on the Docker host where the daemon runs.
    """
    builder_image = "ubuntu:24.04"
    container_name = f"quicksand-builder-{uuid.uuid4().hex[:12]}"
    inode_flag = f"-N {inodes} " if inodes is not None else ""
    extra_pkgs = " qemu-utils" if output_format == "qcow2" else ""
    container_output = "/tmp/rootfs.qcow2" if output_format == "qcow2" else "/tmp/rootfs.ext4"
    convert_step = (
        "qemu-img convert -f raw -O qcow2 -c /tmp/rootfs.ext4 /tmp/rootfs.qcow2\n"
        "rm -f /tmp/rootfs.ext4\n"
        if output_format == "qcow2"
        else ""
    )

    # Use /tmp which always exists in the container
    build_script = f"""#!/bin/bash
set -e
apt-get update -qq
apt-get install -y -qq e2fsprogs zerofree{extra_pkgs} >/dev/null
mkdir -p /rootfs
tar --xattrs --xattrs-include='*' --xattrs-exclude='security.selinux' \\
  --xattrs-exclude='trusted.*' -xf /tmp/rootfs.tar -C /rootfs
mke2fs -q -t ext4 {inode_flag}-d /rootfs -L rootfs \\
  -O ^metadata_csum,^64bit /tmp/rootfs.ext4 {size_mb}M
zerofree /tmp/rootfs.ext4
{convert_step}"""

    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Create container (but don't start it yet)
    result = subprocess.run(
        ["docker", "create", "--name", container_name, builder_image, "bash", "-c", build_script],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"Failed to create Docker container:\n{result.stderr or result.stdout}")

    try:
        # Copy tar file into container (use /tmp which always exists)
        result = subprocess.run(
            ["docker", "cp", str(tar_path), f"{container_name}:/tmp/rootfs.tar"],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise RuntimeError(f"Failed to copy tar into container:\n{result.stderr}")

        # Start container and wait for completion, streaming output
        process = subprocess.Popen(
            ["docker", "start", "-a", container_name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        assert process.stdout is not None
        for line in process.stdout:
            log.info("%s", line.rstrip())
        returncode = process.wait()
        if returncode != 0:
            raise RuntimeError(f"Failed to create ext4 image in Docker (exit code {returncode})")

        # Copy image file out of container to a sibling temp file, then atomically replace.
        # Keep the same suffix so existing *.qcow2 ignore/exclude patterns catch orphaned temps.
        tmp_output = output_path.with_name(
            f".{output_path.stem}.{uuid.uuid4().hex[:8]}{output_path.suffix}"
        )
        try:
            result = subprocess.run(
                ["docker", "cp", f"{container_name}:{container_output}", str(tmp_output)],
                capture_output=True,
                text=True,
            )
            if result.returncode != 0:
                raise RuntimeError(f"Failed to copy image from container:\n{result.stderr}")
            os.replace(tmp_output, output_path)
        finally:
            tmp_output.unlink(missing_ok=True)

    finally:
        # Always clean up the container and any anonymous volumes
        subprocess.run(["docker", "rm", "-f", "-v", container_name], capture_output=True)

    if not output_path.exists():
        raise RuntimeError(f"Docker build completed but output file not found: {output_path}")
