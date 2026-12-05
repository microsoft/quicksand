"""CREATE, CLOSE, READ, WRITE, and FLUSH command handlers.

Manages file handles (FileId ↔ OS file descriptor) and performs I/O.
Path traversal is checked on every CREATE to prevent sandbox escapes.

Reference: [MS-SMB2] Sections 2.2.13-2.2.20.
"""

from __future__ import annotations

import contextlib
import errno
import logging
import os
import stat as stat_mod
import struct
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import fcntl as _fcntl_mod

    _fcntl: Any = _fcntl_mod
except ImportError:
    _fcntl = None

from ._negotiate import MAX_READ_SIZE, MAX_WRITE_SIZE
from ._protocol import SMBRequest, build_error_response, build_response_header
from ._status import (
    STATUS_ACCESS_DENIED,
    STATUS_END_OF_FILE,
    STATUS_FILE_IS_A_DIRECTORY,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER,
    STATUS_NO_SUCH_FILE,
    STATUS_NOT_A_DIRECTORY,
    STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_SUCCESS,
    STATUS_TOO_MANY_OPENED_FILES,
)

# Positional file I/O. ``os.pread``/``os.pwrite`` are atomic (no seek) but
# POSIX-only; Windows has neither, so fall back to ``lseek`` + ``read``/``write``.
# Each open handle is only touched by its own connection thread, so the
# non-atomic fallback is safe here.
if hasattr(os, "pread"):

    def _pread(fd: int, length: int, offset: int) -> bytes:
        return os.pread(fd, length, offset)

    def _pwrite(fd: int, data: bytes, offset: int) -> int:
        return os.pwrite(fd, data, offset)

else:

    def _pread(fd: int, length: int, offset: int) -> bytes:
        os.lseek(fd, offset, os.SEEK_SET)
        return os.read(fd, length)

    def _pwrite(fd: int, data: bytes, offset: int) -> int:
        os.lseek(fd, offset, os.SEEK_SET)
        return os.write(fd, data)


# Open in binary mode on Windows so the OS does no CRLF/EOF translation;
# os.O_BINARY does not exist on POSIX (where all I/O is already binary).
_O_BINARY = getattr(os, "O_BINARY", 0)
# Open non-blocking on POSIX so a concurrent TOCTOU swap to a FIFO cannot block
# the host SMB thread holding config_lock.
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


# CreateDisposition values
FILE_SUPERSEDE = 0x00000000
FILE_OPEN = 0x00000001
FILE_CREATE = 0x00000002
FILE_OPEN_IF = 0x00000003
FILE_OVERWRITE = 0x00000004
FILE_OVERWRITE_IF = 0x00000005

# CreateOptions flags
FILE_DIRECTORY_FILE = 0x00000001
FILE_NON_DIRECTORY_FILE = 0x00000040
FILE_DELETE_ON_CLOSE = 0x00001000

# File attribute constants
FILE_ATTRIBUTE_READONLY = 0x00000001
FILE_ATTRIBUTE_DIRECTORY = 0x00000010
FILE_ATTRIBUTE_ARCHIVE = 0x00000020
FILE_ATTRIBUTE_NORMAL = 0x00000080

# DesiredAccess flags (simplified)
FILE_READ_DATA = 0x00000001
FILE_LIST_DIRECTORY = FILE_READ_DATA  # 0x00000001 (MS-SMB2 directory access mask)
FILE_WRITE_DATA = 0x00000002
FILE_APPEND_DATA = 0x00000004
FILE_READ_EA = 0x00000008
FILE_WRITE_EA = 0x00000010
FILE_EXECUTE = 0x00000020
FILE_DELETE_CHILD = 0x00000040
FILE_READ_ATTRIBUTES = 0x00000080
FILE_WRITE_ATTRIBUTES = 0x00000100
DELETE = 0x00010000
READ_CONTROL = 0x00020000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
SYNCHRONIZE = 0x00100000
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
GENERIC_EXECUTE = 0x20000000
GENERIC_ALL = 0x10000000
MAXIMUM_ALLOWED = 0x02000000

FILE_GENERIC_READ = (
    READ_CONTROL | FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_READ_EA | SYNCHRONIZE
)
FILE_GENERIC_WRITE = (
    READ_CONTROL
    | FILE_WRITE_DATA
    | FILE_WRITE_ATTRIBUTES
    | FILE_WRITE_EA
    | FILE_APPEND_DATA
    | SYNCHRONIZE
)
FILE_GENERIC_EXECUTE = READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_EXECUTE | SYNCHRONIZE
FILE_ALL_ACCESS = 0x001F01FF

_READ_ACCESS_MASK = FILE_READ_DATA | GENERIC_READ | GENERIC_ALL
_EXECUTE_ACCESS_MASK = FILE_EXECUTE | GENERIC_EXECUTE | GENERIC_ALL
_ARBITRARY_WRITE_ACCESS_MASK = FILE_WRITE_DATA | GENERIC_WRITE | GENERIC_ALL
_FD_WRITE_ACCESS_MASK = _ARBITRARY_WRITE_ACCESS_MASK | FILE_APPEND_DATA
_AUX_WRITE_METADATA_MASK = FILE_WRITE_EA | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER
_WRITE_ACCESS_MASK = (
    _FD_WRITE_ACCESS_MASK | _AUX_WRITE_METADATA_MASK | FILE_WRITE_ATTRIBUTES | DELETE
)
_VALID_DISPOSITIONS = frozenset(
    {
        FILE_SUPERSEDE,
        FILE_OPEN,
        FILE_CREATE,
        FILE_OPEN_IF,
        FILE_OVERWRITE,
        FILE_OVERWRITE_IF,
    }
)
_MUTATING_DISPOSITIONS = frozenset(
    {
        FILE_SUPERSEDE,
        FILE_CREATE,
        FILE_OVERWRITE,
        FILE_OVERWRITE_IF,
    }
)

# CreateAction values (returned in response)
FILE_OPENED = 0x00000001
FILE_CREATED = 0x00000002
FILE_OVERWRITTEN = 0x00000003


_DEFAULT_GLOBAL_MAX_OPEN_FDS_CAP = 2048
_DEFAULT_SERVER_MAX_OPEN_FDS_CAP = 256
DEFAULT_MAX_HANDLES_PER_SESSION = 1024


def _default_max_open_fds() -> int:
    """Compute a process-wide SMB open-FD budget leaving >=50% headroom for the host."""
    try:
        import resource

        soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft > 0 and soft != resource.RLIM_INFINITY:
            # Strictly reserve at least 50% of the finite soft limit for host
            # application I/O without mutating process-wide RLIMIT_NOFILE.
            return min(_DEFAULT_GLOBAL_MAX_OPEN_FDS_CAP, max(1, soft // 2))
    except (ImportError, OSError, ValueError):
        # RLIMIT_NOFILE is unavailable on Windows or restricted platforms; fall back to default cap.
        return _DEFAULT_GLOBAL_MAX_OPEN_FDS_CAP
    return _DEFAULT_GLOBAL_MAX_OPEN_FDS_CAP


def _default_server_max_open_fds() -> int:
    """Compute a per-sandbox SMB open-FD cap so one sandbox cannot starve peers."""
    global_cap = _default_max_open_fds()
    return min(_DEFAULT_SERVER_MAX_OPEN_FDS_CAP, max(1, global_cap // 2))


class OpenFileBudget:
    """Thread-safe open-FD cap supporting hierarchical (per-sandbox -> global) limits."""

    def __init__(
        self,
        limit: int | None = None,
        *,
        parent: OpenFileBudget | None = None,
        limit_fn: Callable[[], int] | None = None,
    ) -> None:
        self._explicit_limit = None if limit is None else max(1, limit)
        self._limit_fn = _default_max_open_fds if limit_fn is None else limit_fn
        self._parent = parent
        self._in_use = 0
        self._lock = threading.Lock()

    @property
    def limit(self) -> int:
        if self._explicit_limit is not None:
            return self._explicit_limit
        return max(1, self._limit_fn())

    @property
    def in_use(self) -> int:
        with self._lock:
            return self._in_use

    def acquire(self) -> bool:
        cap = self.limit
        with self._lock:
            if self._in_use >= cap:
                return False
            self._in_use += 1
        if self._parent is not None and not self._parent.acquire():
            with self._lock:
                if self._in_use > 0:
                    self._in_use -= 1
            return False
        return True

    def release(self) -> None:
        released = False
        with self._lock:
            if self._in_use > 0:
                self._in_use -= 1
                released = True
        if released and self._parent is not None:
            self._parent.release()


_GLOBAL_FD_BUDGET = OpenFileBudget()


def create_server_fd_budget(limit: int | None = None) -> OpenFileBudget:
    """Create a per-sandbox FD budget bounded by both its own cap and the global budget."""
    return OpenFileBudget(
        limit=limit,
        parent=_GLOBAL_FD_BUDGET,
        limit_fn=_default_server_max_open_fds,
    )


@dataclass
class HandleInfo:
    """State for an open file handle."""

    fd: int  # OS file descriptor (-1 for directories)
    path: Path
    is_dir: bool
    tree_id: int
    readonly: bool
    can_read: bool = True
    can_execute: bool = False
    can_write: bool = False
    can_append: bool = False
    can_delete: bool = False
    can_write_attributes: bool = False
    access_mask: int = FILE_ALL_ACCESS
    delete_on_close: bool = False
    dir_scan_started: bool = False
    dir_dot_idx: int = 0
    dir_iter: Any = None  # streaming os.ScandirIterator bounded by HandleManager.fd_budget
    dir_pending: Any = None  # single peeked os.DirEntry that did not fit on prior page
    dir_exhausted: bool = False
    dir_failed_status: int | None = None


@dataclass
class HandleManager:
    """Maps 16-byte FileIds to HandleInfo."""

    handles: dict[bytes, HandleInfo] = field(default_factory=dict)
    _counter: int = 0
    fd_budget: OpenFileBudget = field(default_factory=lambda: _GLOBAL_FD_BUDGET)
    max_handles: int = DEFAULT_MAX_HANDLES_PER_SESSION

    def allocate(self, info: HandleInfo) -> bytes:
        """Allocate a new FileId and store the handle."""
        self._counter += 1
        # FileId: 8 bytes persistent + 8 bytes volatile
        file_id = struct.pack("<QQ", 0, self._counter)
        self.handles[file_id] = info
        return file_id

    def get(self, file_id: bytes) -> HandleInfo | None:
        return self.handles.get(file_id)

    def remove(self, file_id: bytes) -> HandleInfo | None:
        return self.handles.pop(file_id, None)

    def close_dir_iter(self, info: HandleInfo) -> None:
        """Close *info*'s streaming directory iterator (if any) and return its budget slot."""
        it = info.dir_iter
        info.dir_iter = None
        info.dir_pending = None
        if it is not None:
            try:
                it.close()
            except OSError as exc:
                logging.getLogger("quicksand.smb").warning(
                    "Cannot close SMB directory iterator: %s", exc
                )
            finally:
                self.fd_budget.release()

    def close_fd(self, info: HandleInfo) -> None:
        """Close *info*'s OS file descriptor / directory iterator and return budget slots."""
        self.close_dir_iter(info)
        if info.fd >= 0:
            fd = info.fd
            info.fd = -1
            try:
                os.close(fd)
            except OSError as exc:
                logging.getLogger("quicksand.smb").warning("Cannot close SMB handle: %s", exc)
            finally:
                self.fd_budget.release()

    def close_all(self, tree_id: int | None = None) -> None:
        """Release handles, optionally for one tree, without delete-on-close effects."""
        for file_id, info in list(self.handles.items()):
            if tree_id is not None and info.tree_id != tree_id:
                continue
            del self.handles[file_id]
            self.close_fd(info)


def _reopen_regular_fd(path: str, flags: int) -> int:
    """Open an existing regular file non-blockingly and verify it is S_ISREG."""
    fd = os.open(path, flags | _O_BINARY | _O_NONBLOCK)
    try:
        fd_st = os.fstat(fd)
        if not stat_mod.S_ISREG(fd_st.st_mode):
            raise OSError(errno.EACCES, "not a regular file")
        if _O_NONBLOCK and _fcntl is not None:
            with contextlib.suppress(OSError):
                cur_flags = _fcntl.fcntl(fd, _fcntl.F_GETFL)
                _fcntl.fcntl(fd, _fcntl.F_SETFL, cur_flags & ~_O_NONBLOCK)
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    return fd


def _resolve_path(share_root: Path, filename: str) -> Path | None:
    """Resolve a guest-requested filename to a host path, with traversal checks.

    Returns None if the path escapes the share root.
    """
    # Normalize: strip leading separators, convert backslash
    filename = filename.replace("\\", "/").lstrip("/")
    if not filename:
        return share_root

    target = (share_root / filename).resolve()
    share_resolved = share_root.resolve()

    # Verify the resolved path is within the share
    try:
        target.relative_to(share_resolved)
    except ValueError:
        return None

    return target


def _stat_to_attrs(st: os.stat_result, is_dir: bool) -> int:
    """Convert os.stat mode to SMB file attributes."""
    attrs = 0
    if is_dir:
        attrs |= FILE_ATTRIBUTE_DIRECTORY
    else:
        attrs |= FILE_ATTRIBUTE_ARCHIVE
    if not os.access(str(is_dir), os.W_OK):
        attrs |= FILE_ATTRIBUTE_READONLY
    return attrs or FILE_ATTRIBUTE_NORMAL


def _filetime(t: float) -> int:
    """Convert Unix timestamp to Windows FILETIME."""
    return int((t + 11644473600) * 10_000_000)


def _filetime_now() -> int:
    return _filetime(time.time())


def _effective_access_mask(
    desired_access: int,
    *,
    readonly: bool,
    can_read: bool,
    can_execute: bool,
    can_write: bool,
    aux_write_mask: int,
    can_append: bool,
    can_delete: bool,
    can_write_attributes: bool,
) -> int:
    """Compute the concrete granted access mask exposed by FileAccessInformation."""
    mask = desired_access & FILE_ALL_ACCESS
    if desired_access & (GENERIC_ALL | MAXIMUM_ALLOWED):
        mask |= FILE_ALL_ACCESS
    if desired_access & GENERIC_READ:
        mask |= FILE_GENERIC_READ
    if desired_access & GENERIC_WRITE:
        mask |= FILE_GENERIC_WRITE
    if desired_access & GENERIC_EXECUTE:
        mask |= FILE_GENERIC_EXECUTE

    if readonly:
        mask &= ~(_WRITE_ACCESS_MASK & FILE_ALL_ACCESS)
    if not can_read:
        mask &= ~FILE_READ_DATA
    if not can_execute:
        mask &= ~FILE_EXECUTE
    if not can_write:
        mask &= ~FILE_WRITE_DATA
    mask &= ~(_AUX_WRITE_METADATA_MASK & ~aux_write_mask)
    if not can_append:
        mask &= ~FILE_APPEND_DATA
    if not can_delete:
        mask &= ~DELETE
    if not can_write_attributes:
        mask &= ~FILE_WRITE_ATTRIBUTES
    return mask


def handle_create(
    req: SMBRequest,
    share_root: Path,
    share_readonly: bool,
    handles: HandleManager,
    tree_id: int,
) -> bytes:
    """Handle CREATE (open/create file or directory)."""
    payload = req.payload

    # CREATE request body (57 bytes fixed):
    # StructureSize(57)(2), SecurityFlags(1), RequestedOplockLevel(1),
    # ImpersonationLevel(4), SmbCreateFlags(8), Reserved(8),
    # DesiredAccess(4), FileAttributes(4), ShareAccess(4),
    # CreateDisposition(4), CreateOptions(4),
    # NameOffset(2), NameLength(2),
    # CreateContextsOffset(4), CreateContextsLength(4)
    if len(payload) < 56:
        return build_error_response(req.header, STATUS_INVALID_PARAMETER)

    (
        _struct_size,
        _sec_flags,
        _oplock_level,
        _impersonation,
        _smb_create_flags,
        _reserved,
        desired_access,
        _file_attributes,
        _share_access,
        create_disposition,
        create_options,
        name_offset,
        name_length,
        _ctx_offset,
        _ctx_length,
    ) = struct.unpack_from("<HBBIqQIIIIIHHII", payload)

    # Extract filename
    name_start = name_offset - 64  # offset from header start
    if name_start < 0:
        name_start = 56  # fallback: right after fixed part
    if name_length > 0 and name_start + name_length <= len(payload):
        filename = payload[name_start : name_start + name_length].decode(
            "utf-16-le", errors="replace"
        )
    else:
        filename = ""

    # Resolve and validate path
    target = _resolve_path(share_root, filename)
    if target is None:
        return build_error_response(req.header, STATUS_ACCESS_DENIED)

    if create_disposition not in _VALID_DISPOSITIONS:
        return build_error_response(req.header, STATUS_INVALID_PARAMETER)

    is_dir_request = bool(create_options & FILE_DIRECTORY_FILE)
    is_nondir_request = bool(create_options & FILE_NON_DIRECTORY_FILE)
    delete_on_close = bool(create_options & FILE_DELETE_ON_CLOSE)

    # MS-FSA 2.1.5.1: FILE_DIRECTORY_FILE and FILE_NON_DIRECTORY_FILE are
    # mutually exclusive, and directories cannot be opened/created with
    # FILE_SUPERSEDE, FILE_OVERWRITE, or FILE_OVERWRITE_IF.
    if is_dir_request and is_nondir_request:
        return build_error_response(req.header, STATUS_INVALID_PARAMETER)
    if is_dir_request and create_disposition not in (FILE_CREATE, FILE_OPEN, FILE_OPEN_IF):
        return build_error_response(req.header, STATUS_INVALID_PARAMETER)

    # Check readonly before any filesystem side effects
    wants_write = desired_access & _WRITE_ACCESS_MASK
    if share_readonly and (
        wants_write or delete_on_close or create_disposition in _MUTATING_DISPOSITIONS
    ):
        return build_error_response(req.header, STATUS_ACCESS_DENIED)

    explicit_read = bool(desired_access & _READ_ACCESS_MASK)
    explicit_execute = bool(desired_access & _EXECUTE_ACCESS_MASK)
    explicit_write = bool(desired_access & _ARBITRARY_WRITE_ACCESS_MASK)
    explicit_aux_write_mask = desired_access & _AUX_WRITE_METADATA_MASK
    explicit_append = bool(desired_access & FILE_APPEND_DATA)
    explicit_delete = bool(desired_access & (DELETE | GENERIC_ALL))
    explicit_write_attributes = bool(
        desired_access & (FILE_WRITE_ATTRIBUTES | GENERIC_WRITE | GENERIC_ALL)
    )
    has_max_allowed = bool(desired_access & MAXIMUM_ALLOWED)
    maximum_allowed_only = (
        not share_readonly and has_max_allowed and not explicit_write and not explicit_append
    )
    can_read = explicit_read or has_max_allowed
    can_execute = explicit_execute or has_max_allowed
    can_write = (not share_readonly) and (explicit_write or has_max_allowed)
    aux_write_mask = (
        0
        if share_readonly
        else (
            _AUX_WRITE_METADATA_MASK
            if (has_max_allowed or (desired_access & (GENERIC_WRITE | GENERIC_ALL)))
            else explicit_aux_write_mask
        )
    )
    can_append = (not share_readonly) and (explicit_append or can_write)
    can_delete = (not share_readonly) and (explicit_delete or has_max_allowed)
    can_write_attributes = (not share_readonly) and (explicit_write_attributes or has_max_allowed)
    if delete_on_close and not can_delete:
        return build_error_response(req.header, STATUS_ACCESS_DENIED)

    try:
        target_st: os.stat_result | None = os.stat(str(target))
    except FileNotFoundError:
        target_st = None
    except PermissionError:
        return build_error_response(req.header, STATUS_ACCESS_DENIED)
    except OSError as exc:
        if exc.errno == errno.ENOTDIR:
            return build_error_response(req.header, STATUS_OBJECT_PATH_NOT_FOUND)
        return build_error_response(req.header, STATUS_NO_SUCH_FILE)

    target_exists = target_st is not None
    target_is_dir = stat_mod.S_ISDIR(target_st.st_mode) if target_st is not None else False
    if target_st is not None and not target_is_dir and not stat_mod.S_ISREG(target_st.st_mode):
        # Reject FIFOs, device nodes, sockets, and other special files before
        # any disposition side effects so a mounted FIFO cannot hang the server.
        return build_error_response(req.header, STATUS_ACCESS_DENIED)

    if share_readonly and create_disposition == FILE_OPEN_IF and not target_exists:
        return build_error_response(req.header, STATUS_ACCESS_DENIED)

    # Validate directory constraints
    if target_exists:
        if is_dir_request and not target_is_dir:
            return build_error_response(req.header, STATUS_NOT_A_DIRECTORY)
        if is_nondir_request and target_is_dir:
            return build_error_response(req.header, STATUS_FILE_IS_A_DIRECTORY)
        if target_is_dir and create_disposition not in (FILE_CREATE, FILE_OPEN, FILE_OPEN_IF):
            return build_error_response(req.header, STATUS_INVALID_PARAMETER)

    if len(handles.handles) >= handles.max_handles:
        return build_error_response(req.header, STATUS_TOO_MANY_OPENED_FILES)

    # Check existence and overwrite/supersede preconditions before acquiring FD
    # slots or mutating disk. Per MS-FSA, FILE_OVERWRITE_IF and FILE_SUPERSEDE on
    # an absent target perform a create rather than an overwrite.
    if create_disposition in (FILE_OPEN, FILE_OVERWRITE) and not target_exists:
        return build_error_response(req.header, STATUS_OBJECT_NAME_NOT_FOUND)
    if create_disposition == FILE_CREATE and target_exists:
        return build_error_response(req.header, STATUS_OBJECT_NAME_COLLISION)
    if (
        target_exists
        and create_disposition in (FILE_OVERWRITE, FILE_OVERWRITE_IF)
        and not can_write
    ):
        return build_error_response(req.header, STATUS_ACCESS_DENIED)
    if target_exists and create_disposition == FILE_SUPERSEDE and not (can_write or can_delete):
        return build_error_response(req.header, STATUS_ACCESS_DENIED)

    # When creating via FILE_OVERWRITE_IF / FILE_SUPERSEDE without rights to
    # overwrite/supersede an existing target, force an atomic exclusive create
    # (O_CREAT | O_EXCL, no truncate) so a concurrent creator fails with
    # STATUS_ACCESS_DENIED instead of unauthorized truncation.
    exclusive_create_only = (create_disposition == FILE_OVERWRITE_IF and not can_write) or (
        create_disposition == FILE_SUPERSEDE and not (can_write or can_delete)
    )

    want_dir = target_is_dir or (
        not target_exists and is_dir_request and create_disposition in (FILE_CREATE, FILE_OPEN_IF)
    )

    # Reserve an aggregate FD budget slot before creating or opening a regular
    # file so a guest cannot create files or exhaust host RLIMIT_NOFILE.
    fd = -1
    fd_reserved = False
    if not want_dir:
        if not handles.fd_budget.acquire():
            return build_error_response(req.header, STATUS_TOO_MANY_OPENED_FILES)
        fd_reserved = True

    try:
        action = FILE_OPENED
        st: os.stat_result | None = None
        if want_dir:
            try:
                if not target_exists:
                    if create_disposition == FILE_CREATE:
                        target.mkdir(parents=False, exist_ok=False)
                    else:
                        target.mkdir(parents=False, exist_ok=True)
                    action = FILE_CREATED
            except PermissionError:
                return build_error_response(req.header, STATUS_ACCESS_DENIED)
            except FileExistsError:
                return build_error_response(
                    req.header,
                    STATUS_ACCESS_DENIED if exclusive_create_only else STATUS_OBJECT_NAME_COLLISION,
                )
            except FileNotFoundError:
                return build_error_response(req.header, STATUS_OBJECT_PATH_NOT_FOUND)
            except OSError as exc:
                if exc.errno in (errno.EMFILE, errno.ENFILE):
                    return build_error_response(req.header, STATUS_TOO_MANY_OPENED_FILES)
                return build_error_response(req.header, STATUS_NO_SUCH_FILE)
            is_dir = True
            try:
                st = target.stat()
            except OSError:
                st = None
        else:
            needs_truncate = (
                create_disposition in (FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_SUPERSEDE)
                and not exclusive_create_only
            )
            needs_read_fd = can_read or can_execute
            needs_write_fd = can_write or can_append or (not share_readonly and needs_truncate)
            if needs_write_fd:
                access_flags = os.O_RDWR if needs_read_fd else os.O_WRONLY
                if can_append and not can_write:
                    access_flags |= os.O_APPEND
            else:
                access_flags = os.O_RDONLY

            create_flags = 0
            if create_disposition == FILE_CREATE or exclusive_create_only:
                create_flags = os.O_CREAT | os.O_EXCL
                action = FILE_CREATED
            elif create_disposition in (FILE_OPEN_IF, FILE_OVERWRITE_IF, FILE_SUPERSEDE):
                if not share_readonly:
                    create_flags = os.O_CREAT
                if not target_exists:
                    action = FILE_CREATED
                elif needs_truncate:
                    action = FILE_OVERWRITTEN
            elif create_disposition == FILE_OVERWRITE:
                action = FILE_OVERWRITTEN
            flags = access_flags | create_flags

            try:
                # Open with O_NONBLOCK on POSIX so a concurrent TOCTOU swap to a
                # FIFO cannot block the host SMB thread holding config_lock.
                fd = os.open(str(target), flags | _O_BINARY | _O_NONBLOCK, 0o666)
            except OSError as exc:
                perm_denied = isinstance(exc, PermissionError) or exc.errno in (
                    errno.EACCES,
                    errno.EPERM,
                )
                can_fallback_ro = (
                    maximum_allowed_only
                    and create_disposition in (FILE_OPEN, FILE_OPEN_IF)
                    and (
                        (perm_denied and not (delete_on_close and not explicit_delete))
                        or (
                            exc.errno == errno.EROFS
                            and not delete_on_close
                            and not explicit_delete
                            and not explicit_write_attributes
                            and not explicit_aux_write_mask
                        )
                    )
                )
                if can_fallback_ro:
                    # MAXIMUM_ALLOWED grants the highest rights the host permits:
                    # try O_RDONLY first (when a readable file on a writable share
                    # is not host-writable), preserving explicitly requested
                    # DELETE / FILE_WRITE_ATTRIBUTES / metadata-write bits on
                    # EACCES/EPERM, then try O_WRONLY when no explicit read/execute
                    # right was requested (e.g. a mode-0200 write-only host file).
                    try:
                        fd = os.open(str(target), os.O_RDONLY | _O_BINARY | _O_NONBLOCK)
                        can_read = True
                        can_execute = True
                        can_write = False
                        aux_write_mask = explicit_aux_write_mask if perm_denied else 0
                        can_append = False
                        can_delete = explicit_delete if perm_denied else False
                        can_write_attributes = explicit_write_attributes if perm_denied else False
                    except FileNotFoundError:
                        # Original O_RDWR|O_CREAT failed with permission denied
                        # on a non-existent file (e.g. non-writable directory).
                        return build_error_response(req.header, STATUS_ACCESS_DENIED)
                    except IsADirectoryError:
                        return build_error_response(req.header, STATUS_FILE_IS_A_DIRECTORY)
                    except OSError as ro_exc:
                        if ro_exc.errno in (errno.EMFILE, errno.ENFILE):
                            return build_error_response(req.header, STATUS_TOO_MANY_OPENED_FILES)
                        ro_perm_denied = isinstance(ro_exc, PermissionError) or ro_exc.errno in (
                            errno.EACCES,
                            errno.EPERM,
                        )
                        if ro_perm_denied and not explicit_read and not explicit_execute:
                            try:
                                fd = os.open(str(target), os.O_WRONLY | _O_BINARY | _O_NONBLOCK)
                                can_read = False
                                can_execute = False
                                can_write = True
                                aux_write_mask = _AUX_WRITE_METADATA_MASK
                                can_append = True
                                can_delete = True
                                can_write_attributes = True
                            except PermissionError:
                                return build_error_response(req.header, STATUS_ACCESS_DENIED)
                            except FileNotFoundError:
                                return build_error_response(req.header, STATUS_ACCESS_DENIED)
                            except IsADirectoryError:
                                return build_error_response(req.header, STATUS_FILE_IS_A_DIRECTORY)
                            except OSError as wo_exc:
                                if wo_exc.errno in (errno.EMFILE, errno.ENFILE):
                                    return build_error_response(
                                        req.header, STATUS_TOO_MANY_OPENED_FILES
                                    )
                                if wo_exc.errno in (
                                    errno.EACCES,
                                    errno.EPERM,
                                    errno.EROFS,
                                    errno.ENXIO,
                                ):
                                    return build_error_response(req.header, STATUS_ACCESS_DENIED)
                                return build_error_response(req.header, STATUS_NO_SUCH_FILE)
                        elif ro_perm_denied or ro_exc.errno in (errno.EROFS, errno.ENXIO):
                            return build_error_response(req.header, STATUS_ACCESS_DENIED)
                        else:
                            return build_error_response(req.header, STATUS_NO_SUCH_FILE)
                elif (
                    not share_readonly
                    and has_max_allowed
                    and not explicit_read
                    and not explicit_execute
                    and perm_denied
                ):
                    # MAXIMUM_ALLOWED (including with explicit write/append or a
                    # mutating disposition) tried O_RDWR first; fall back to
                    # O_WRONLY on write-only host files (e.g. mode 0200).
                    try:
                        fd = os.open(
                            str(target),
                            os.O_WRONLY | create_flags | _O_BINARY | _O_NONBLOCK,
                            0o666,
                        )
                        can_read = False
                        can_execute = False
                    except PermissionError:
                        return build_error_response(req.header, STATUS_ACCESS_DENIED)
                    except FileExistsError:
                        return build_error_response(req.header, STATUS_OBJECT_NAME_COLLISION)
                    except FileNotFoundError:
                        if create_disposition in (FILE_OPEN, FILE_OVERWRITE):
                            return build_error_response(req.header, STATUS_OBJECT_NAME_NOT_FOUND)
                        return build_error_response(req.header, STATUS_ACCESS_DENIED)
                    except IsADirectoryError:
                        return build_error_response(req.header, STATUS_FILE_IS_A_DIRECTORY)
                    except OSError as wo_exc:
                        if wo_exc.errno in (errno.EMFILE, errno.ENFILE):
                            return build_error_response(req.header, STATUS_TOO_MANY_OPENED_FILES)
                        if wo_exc.errno in (
                            errno.EACCES,
                            errno.EPERM,
                            errno.EROFS,
                            errno.ENXIO,
                        ):
                            return build_error_response(req.header, STATUS_ACCESS_DENIED)
                        return build_error_response(req.header, STATUS_NO_SUCH_FILE)
                elif perm_denied or exc.errno == errno.EROFS:
                    return build_error_response(req.header, STATUS_ACCESS_DENIED)
                elif isinstance(exc, FileExistsError):
                    return build_error_response(
                        req.header,
                        STATUS_ACCESS_DENIED
                        if exclusive_create_only
                        else STATUS_OBJECT_NAME_COLLISION,
                    )
                elif isinstance(exc, FileNotFoundError):
                    if create_disposition == FILE_OPEN_IF and share_readonly:
                        return build_error_response(req.header, STATUS_ACCESS_DENIED)
                    if create_disposition in (FILE_OPEN, FILE_OVERWRITE):
                        return build_error_response(req.header, STATUS_OBJECT_NAME_NOT_FOUND)
                    return build_error_response(req.header, STATUS_OBJECT_PATH_NOT_FOUND)
                elif isinstance(exc, IsADirectoryError):
                    return build_error_response(req.header, STATUS_FILE_IS_A_DIRECTORY)
                elif exc.errno in (errno.EMFILE, errno.ENFILE):
                    return build_error_response(req.header, STATUS_TOO_MANY_OPENED_FILES)
                elif exc.errno == errno.ENXIO:
                    return build_error_response(req.header, STATUS_ACCESS_DENIED)
                else:
                    return build_error_response(req.header, STATUS_NO_SUCH_FILE)

            try:
                fd_st = os.fstat(fd)
            except OSError:
                return build_error_response(req.header, STATUS_ACCESS_DENIED)

            if not stat_mod.S_ISREG(fd_st.st_mode):
                if stat_mod.S_ISDIR(fd_st.st_mode):
                    return build_error_response(req.header, STATUS_FILE_IS_A_DIRECTORY)
                return build_error_response(req.header, STATUS_ACCESS_DENIED)

            if _O_NONBLOCK and _fcntl is not None:
                with contextlib.suppress(OSError):
                    cur_flags = _fcntl.fcntl(fd, _fcntl.F_GETFL)
                    _fcntl.fcntl(fd, _fcntl.F_SETFL, cur_flags & ~_O_NONBLOCK)

            if needs_truncate:
                # Retain the already-open fd rather than reopening after
                # ftruncate so CREATE never truncates before a fallible second
                # open; READ/WRITE/SET_INFO enforce can_read/can_write/can_append.
                try:
                    os.ftruncate(fd, 0)
                    fd_st = os.fstat(fd)
                except PermissionError:
                    return build_error_response(req.header, STATUS_ACCESS_DENIED)
                except OSError:
                    return build_error_response(req.header, STATUS_NO_SUCH_FILE)

            is_dir = False
            st = fd_st

        granted_access = _effective_access_mask(
            desired_access,
            readonly=share_readonly,
            can_read=can_read,
            can_execute=can_execute,
            can_write=can_write,
            aux_write_mask=aux_write_mask,
            can_append=can_append,
            can_delete=can_delete,
            can_write_attributes=can_write_attributes,
        )
        handle_info = HandleInfo(
            fd=fd,
            path=target,
            is_dir=is_dir,
            tree_id=tree_id,
            readonly=share_readonly,
            can_read=can_read,
            can_execute=can_execute,
            can_write=can_write,
            can_append=can_append,
            can_delete=can_delete,
            can_write_attributes=can_write_attributes,
            access_mask=granted_access,
            delete_on_close=delete_on_close,
        )
        file_id = handles.allocate(handle_info)
        # Descriptor and budget-slot ownership transferred to HandleInfo / HandleManager.
        fd = -1
        fd_reserved = False
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if fd_reserved:
            handles.fd_budget.release()

    creation_time = _filetime(st.st_ctime) if st else _filetime_now()
    last_access_time = _filetime(st.st_atime) if st else _filetime_now()
    last_write_time = _filetime(st.st_mtime) if st else _filetime_now()
    change_time = last_write_time
    file_attrs = FILE_ATTRIBUTE_DIRECTORY if is_dir else FILE_ATTRIBUTE_ARCHIVE
    alloc_size = ((st.st_size + 4095) // 4096 * 4096) if st else 0
    end_of_file = st.st_size if st and not is_dir else 0

    # CREATE response (89 bytes fixed):
    # StructureSize(89), OplockLevel(1), Flags(1), CreateAction(4),
    # CreationTime(8), LastAccessTime(8), LastWriteTime(8), ChangeTime(8),
    # AllocationSize(8), EndOfFile(8), FileAttributes(4), Reserved2(4),
    # FileId(16), CreateContextsOffset(4), CreateContextsLength(4)
    body = struct.pack(
        "<H"  # StructureSize (89)
        "B"  # OplockLevel (none)
        "B"  # Flags
        "I"  # CreateAction
        "Q"  # CreationTime
        "Q"  # LastAccessTime
        "Q"  # LastWriteTime
        "Q"  # ChangeTime
        "Q"  # AllocationSize
        "Q"  # EndOfFile
        "I"  # FileAttributes
        "I"  # Reserved2
        "16s"  # FileId
        "I"  # CreateContextsOffset
        "I",  # CreateContextsLength
        89,
        0,  # OplockLevel: none
        0,  # Flags
        action,
        creation_time,
        last_access_time,
        last_write_time,
        change_time,
        alloc_size,
        end_of_file,
        file_attrs,
        0,  # Reserved2
        file_id,
        0,  # No create contexts
        0,
    )

    header = build_response_header(req.header, STATUS_SUCCESS, len(body))
    return header + body


def handle_close(req: SMBRequest, handles: HandleManager) -> bytes:
    """Handle CLOSE request."""
    payload = req.payload

    # CLOSE request: StructureSize(24), Flags(2), Reserved(4), FileId(16)
    if len(payload) < 24:
        return build_error_response(req.header, STATUS_INVALID_PARAMETER)

    _struct_size, flags = struct.unpack_from("<HH", payload)
    file_id = payload[8:24]

    info = handles.remove(file_id)
    if info is None:
        return build_error_response(req.header, STATUS_INVALID_HANDLE)

    # Close the fd and return its aggregate budget slot
    handles.close_fd(info)

    # Delete on close
    if info.delete_on_close and info.can_delete and not info.readonly:
        try:
            if info.is_dir:
                info.path.rmdir()
            else:
                info.path.unlink()
        except OSError:
            pass

    # Stat for response (if flags request it)
    if flags & 0x0001 and info.path.exists():  # SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB
        st = info.path.stat()
        response_flags = 0x0001
        creation_time = _filetime(st.st_ctime)
        last_access_time = _filetime(st.st_atime)
        last_write_time = _filetime(st.st_mtime)
        change_time = last_write_time
        alloc_size = (st.st_size + 4095) // 4096 * 4096
        end_of_file = st.st_size
        file_attrs = FILE_ATTRIBUTE_DIRECTORY if info.is_dir else FILE_ATTRIBUTE_ARCHIVE
    else:
        response_flags = 0
        creation_time = last_access_time = last_write_time = change_time = 0
        alloc_size = end_of_file = 0
        file_attrs = 0

    # CLOSE response: StructureSize(60), Flags(2), Reserved(4),
    # CreationTime(8), LastAccessTime(8), LastWriteTime(8), ChangeTime(8),
    # AllocationSize(8), EndOfFile(8), FileAttributes(4)
    body = struct.pack(
        "<HHI"  # StructureSize, Flags, Reserved
        "QQQQ"  # timestamps
        "QQ"  # sizes
        "I",  # FileAttributes
        60,
        response_flags,
        0,
        creation_time,
        last_access_time,
        last_write_time,
        change_time,
        alloc_size,
        end_of_file,
        file_attrs,
    )

    header = build_response_header(req.header, STATUS_SUCCESS, len(body))
    return header + body


def handle_read(req: SMBRequest, handles: HandleManager) -> bytes:
    """Handle READ request."""
    payload = req.payload

    # READ request: StructureSize(49), Padding(1), Flags(1), Length(4),
    # Offset(8), FileId(16), MinimumCount(4), Channel(4),
    # RemainingBytes(4), ReadChannelInfoOffset(2), ReadChannelInfoLength(2)
    if len(payload) < 48:
        return build_error_response(req.header, STATUS_INVALID_PARAMETER)

    _struct_size, _padding, _flags, length, offset = struct.unpack_from("<HBBIQ", payload)
    file_id = payload[16:32]

    info = handles.get(file_id)
    if info is None:
        return build_error_response(req.header, STATUS_INVALID_HANDLE)

    if info.is_dir:
        return build_error_response(req.header, STATUS_FILE_IS_A_DIRECTORY)

    # MS-SMB2 §3.3.5.12: READ is permitted when granted FILE_READ_DATA or FILE_EXECUTE.
    if info.fd < 0 or not (info.can_read or info.can_execute):
        return build_error_response(req.header, STATUS_ACCESS_DENIED)

    if length > MAX_READ_SIZE:
        return build_error_response(req.header, STATUS_INVALID_PARAMETER)

    try:
        data = _pread(info.fd, length, offset)
    except OSError as exc:
        if exc.errno == errno.EBADF:
            return build_error_response(req.header, STATUS_ACCESS_DENIED)
        return build_error_response(req.header, STATUS_END_OF_FILE)

    if not data:
        return build_error_response(req.header, STATUS_END_OF_FILE)

    # READ response: StructureSize(17), DataOffset(1), Reserved(4),
    # DataLength(4), DataRemaining(4), Reserved2(4), Data(variable)
    data_offset = 64 + 16  # header + fixed body (16 bytes, StructureSize=17)

    body = struct.pack(
        "<H"  # StructureSize (17)
        "B"  # DataOffset
        "x"  # Reserved (1 byte padding)
        "I"  # DataLength
        "I"  # DataRemaining
        "I",  # Reserved2
        17,
        data_offset,
        len(data),
        0,  # DataRemaining
        0,  # Reserved2
    )

    header = build_response_header(req.header, STATUS_SUCCESS, len(body) + len(data))
    return header + body + data


def handle_write(req: SMBRequest, handles: HandleManager) -> bytes:
    """Handle WRITE request."""
    payload = req.payload

    # WRITE request: StructureSize(49), DataOffset(2), Length(4),
    # Offset(8), FileId(16), Channel(4), RemainingBytes(4),
    # WriteChannelInfoOffset(2), WriteChannelInfoLength(2), Flags(4)
    if len(payload) < 48:
        return build_error_response(req.header, STATUS_INVALID_PARAMETER)

    _struct_size, data_offset_field, length, offset = struct.unpack_from("<HHIQ", payload)
    file_id = payload[16:32]

    info = handles.get(file_id)
    if info is None:
        return build_error_response(req.header, STATUS_INVALID_HANDLE)

    if info.is_dir:
        return build_error_response(req.header, STATUS_FILE_IS_A_DIRECTORY)

    if info.readonly or (not info.can_write and not info.can_append) or info.fd < 0:
        return build_error_response(req.header, STATUS_ACCESS_DENIED)

    if length > MAX_WRITE_SIZE:
        return build_error_response(req.header, STATUS_INVALID_PARAMETER)

    # Data starts at data_offset_field relative to header start
    data_start = data_offset_field - 64
    if data_start < 0:
        data_start = 48  # fallback after fixed part
    if data_start + length > len(payload):
        return build_error_response(req.header, STATUS_INVALID_PARAMETER)
    write_data = payload[data_start : data_start + length]

    try:
        if info.can_write:
            written = _pwrite(info.fd, write_data, offset)
        else:
            # Append-only handle (FILE_APPEND_DATA without FILE_WRITE_DATA):
            # ignore client-supplied random offset and always append at EOF.
            os.lseek(info.fd, 0, os.SEEK_END)
            written = os.write(info.fd, write_data)
    except OSError:
        return build_error_response(req.header, STATUS_ACCESS_DENIED)

    # WRITE response: StructureSize(17), Reserved(2), Count(4),
    # Remaining(4), WriteChannelInfoOffset(2), WriteChannelInfoLength(2)
    body = struct.pack(
        "<H"  # StructureSize (17)
        "H"  # Reserved
        "I"  # Count
        "I"  # Remaining
        "H"  # WriteChannelInfoOffset
        "H",  # WriteChannelInfoLength
        17,
        0,
        written,
        0,
        0,
        0,
    )

    header = build_response_header(req.header, STATUS_SUCCESS, len(body))
    return header + body


def handle_flush(req: SMBRequest, handles: HandleManager) -> bytes:
    """Handle FLUSH request."""
    payload = req.payload

    if len(payload) < 24:
        return build_error_response(req.header, STATUS_INVALID_PARAMETER)

    # FLUSH request: StructureSize(24), Reserved1(2), Reserved2(4), FileId(16)
    file_id = payload[8:24]

    info = handles.get(file_id)
    if info is None:
        return build_error_response(req.header, STATUS_INVALID_HANDLE)

    if not info.is_dir and info.fd < 0:
        return build_error_response(req.header, STATUS_ACCESS_DENIED)

    if info.fd >= 0:
        with contextlib.suppress(OSError):
            os.fsync(info.fd)

    # FLUSH response: StructureSize(4), Reserved(2)
    body = struct.pack("<HH", 4, 0)
    header = build_response_header(req.header, STATUS_SUCCESS, len(body))
    return header + body
