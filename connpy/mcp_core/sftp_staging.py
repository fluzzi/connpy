"""Opt-in staging sandbox and anti-LFI/TOCTOU primitives for MCP SFTP transfers."""

from __future__ import annotations

import contextlib
import datetime
import errno
import fcntl
import hashlib
import os
import posixpath
import pwd
import re
import secrets
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from connpy.services.exceptions import ConnpyError, InvalidConfigurationError
from connpy.services.sftp_service import SFTP_CHUNK_SIZE

_UTC = datetime.timezone.utc  # noqa: UP017

_DISALLOWED_CTRL_BIDI_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)
_SAFE_USER_CHAR_RE = re.compile(r"[^A-Za-z0-9._-]")
_STAGING_TEMP_MARKER = ".connpy-stg-"
MAX_STAGING_PATH_LENGTH = 1024
MAX_STAGING_SEGMENT_BYTES = 255
MAX_STAGING_USER_LENGTH = 64

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


class StagingSandboxError(ConnpyError):
    """Base error for fail-closed MCP SFTP staging sandbox violations."""


class StagingDisabledError(StagingSandboxError):
    """Raised when sftp_staging_dir is not enabled (default None)."""


class StagingPathError(StagingSandboxError):
    """Raised on unsafe, invalid, or out-of-sandbox staging paths."""


class StagingSymlinkEscapeError(StagingSandboxError):
    """Raised when a symlink or escaped realpath is encountered in staging."""


class StagingCollisionError(StagingSandboxError):
    """Raised when a staged destination exists and overwrite is False."""


class StagingNotFoundError(StagingSandboxError):
    """Raised when a requested staged source file does not exist."""


class StagingIntegrityError(StagingSandboxError):
    """Raised when a staged file is truncated or modified concurrently (TOCTOU)."""


def normalize_sftp_staging_dir_config(raw: Any) -> str | None:
    """Validate and canonicalize ``sftp_staging_dir``; None disables staging fail-closed."""
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise InvalidConfigurationError(
            f"Invalid sftp_staging_dir: expected non-empty path string or None, got {type(raw).__name__}"
        )
    if "\x00" in raw or _DISALLOWED_CTRL_BIDI_RE.search(raw):
        raise InvalidConfigurationError(
            "Invalid sftp_staging_dir: must not contain NUL, control, or BiDi characters"
        )
    stripped = raw.strip()
    if not stripped:
        raise InvalidConfigurationError(
            "Invalid sftp_staging_dir: must be a non-empty path string or None"
        )
    expanded = os.path.abspath(os.path.expanduser(stripped))
    if expanded == os.sep:
        raise InvalidConfigurationError("Refusing filesystem root '/' as sftp_staging_dir")
    return expanded


def sanitize_staging_user(raw_user: Any) -> str:
    """Map an authenticated user identifier onto a safe single path segment."""
    if not isinstance(raw_user, str):
        raise StagingPathError("Authenticated user identity must be a non-empty string")
    if "\x00" in raw_user or _DISALLOWED_CTRL_BIDI_RE.search(raw_user):
        raise StagingPathError("Authenticated user identity contains disallowed characters")
    stripped = raw_user.strip()
    if not stripped:
        raise StagingPathError("Authenticated user identity cannot be empty")
    sanitized = _SAFE_USER_CHAR_RE.sub("_", stripped).lstrip(".-")[:MAX_STAGING_USER_LENGTH]
    if not sanitized or sanitized in (".", "..") or _STAGING_TEMP_MARKER in sanitized:
        raise StagingPathError(
            f"Authenticated user identity cannot be represented safely in staging: {raw_user!r}"
        )
    return sanitized


def _is_mock_object(obj: Any) -> bool:
    return obj is not None and "unittest.mock" in type(obj).__module__


def _extract_nonempty_str(val: Any) -> str | None:
    if isinstance(val, str):
        cleaned = val.strip()
        if cleaned and cleaned.lower() not in ("anonymous", "anon", "unauthenticated"):
            return cleaned
    return None


def _extract_user_from_principal(principal: Any) -> str | None:
    if principal is None or _is_mock_object(principal):
        return None
    direct = _extract_nonempty_str(principal)
    if direct is not None:
        return direct
    is_auth = getattr(principal, "is_authenticated", None)
    if is_auth is False:
        return None
    for attr in ("identity", "username", "user", "sub", "display_name", "name"):
        cand = getattr(principal, attr, None)
        extracted = _extract_nonempty_str(cand)
        if extracted is not None:
            return extracted
    return None


def _safe_getattr(obj: Any, attr: str) -> Any:
    """Safely read an attribute or property that may raise outside a request context."""
    with contextlib.suppress(AttributeError, ValueError, LookupError, TypeError):
        return getattr(obj, attr, None)
    return None


def resolve_trusted_staging_user(
    ctx: Any = None,
    config: Any = None,
    services: Any = None,
) -> str:
    """Derive staging user strictly from authenticated runtime identity (never LLM args)."""
    del config  # Reserved for future identity bindings; never read untrusted config fields.

    if ctx is not None and not _is_mock_object(ctx):
        req_ctx = _safe_getattr(ctx, "request_context")
        req = _safe_getattr(req_ctx, "request") if (req_ctx is not None and not _is_mock_object(req_ctx)) else None
        if req is None:
            req = _safe_getattr(ctx, "request")
        if req is not None and not _is_mock_object(req):
            found = _extract_user_from_principal(_safe_getattr(req, "user"))
            if found is not None:
                return sanitize_staging_user(found)
            req_state = _safe_getattr(req, "state")
            if req_state is not None and not _is_mock_object(req_state):
                for attr in ("authenticated_user", "user", "principal"):
                    found = _extract_user_from_principal(_safe_getattr(req_state, attr))
                    if found is not None:
                        return sanitize_staging_user(found)
        for attr in ("authenticated_user",):
            found = _extract_user_from_principal(_safe_getattr(ctx, attr))
            if found is not None:
                return sanitize_staging_user(found)

    if (
        services is not None
        and not _is_mock_object(services)
        and getattr(services, "mode", None) == "remote"
    ):
        for attr in ("authenticated_user", "auth_user", "username", "current_user"):
            found = _extract_user_from_principal(getattr(services, attr, None))
            if found is not None:
                return sanitize_staging_user(found)

    try:
        pw_name = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        pw_name = ""
    fallback = _extract_nonempty_str(pw_name) or f"uid_{os.getuid()}"
    return sanitize_staging_user(fallback)


@dataclass
class PinnedUploadSource:
    """Descriptor-pinned regular staging file verified prior to elicitation/streaming."""

    fd: int
    rel_path: str
    size_bytes: int
    sha256: str
    st_dev: int
    st_ino: int
    st_mtime_ns: int

    def close(self) -> None:
        if self.fd >= 0:
            fd = self.fd
            self.fd = -1
            with contextlib.suppress(OSError):
                os.close(fd)


class SftpStagingSandbox:
    """Confined POSIX staging sandbox enforcing O_NOFOLLOW and atomic writes."""

    def __init__(self, base_dir: str | None, *, per_user: bool = False) -> None:
        self._base_dir = normalize_sftp_staging_dir_config(base_dir)
        if type(per_user) is not bool:
            raise InvalidConfigurationError(
                f"Invalid sftp_staging_per_user: expected bool, got {type(per_user).__name__}"
            )
        self._per_user = per_user

    @property
    def enabled(self) -> bool:
        return self._base_dir is not None

    @property
    def per_user(self) -> bool:
        return self._per_user

    @property
    def base_dir(self) -> str | None:
        return self._base_dir

    def verify_startup_root(self) -> str | None:
        """Verify or initialize the configured staging root fail-closed at startup."""
        if self._base_dir is None:
            raise StagingDisabledError(
                "SFTP staging directory is disabled (set --sftp-staging-dir or CONNPY_MCP_SFTP_STAGING_DIR)"
            )
        fd, canon_base = self._open_verified_base_fd(create=True)
        os.close(fd)
        return canon_base

    def _ensure_enabled(self) -> str:
        if self._base_dir is None:
            raise StagingDisabledError(
                "SFTP staging directory is disabled (opt-in required via --sftp-staging-dir)"
            )
        return self._base_dir

    @staticmethod
    def _get_overflow_uid() -> int:
        try:
            with open("/proc/sys/kernel/overflowuid", encoding="ascii") as fp:
                return int(fp.read().strip())
        except (OSError, ValueError):
            return 65534

    @staticmethod
    def _is_symlink_dir_entry(dir_fd: int, name: str) -> bool:
        try:
            st = os.lstat(name, dir_fd=dir_fd)
        except OSError:
            return False
        return stat.S_ISLNK(st.st_mode)

    @classmethod
    def _classify_dir_open_os_error(
        cls,
        dir_fd: int,
        name: str,
        exc: OSError,
        *,
        symlink_msg: str,
        notdir_msg: str,
        other_msg: str,
        missing_msg: str | None = None,
    ) -> StagingSandboxError:
        # Linux returns ENOTDIR (not ELOOP) for O_DIRECTORY | O_NOFOLLOW on a symlink.
        if exc.errno == errno.ELOOP or (
            exc.errno == errno.ENOTDIR and cls._is_symlink_dir_entry(dir_fd, name)
        ):
            return StagingSymlinkEscapeError(symlink_msg)
        if exc.errno == errno.ENOENT and missing_msg is not None:
            return StagingNotFoundError(missing_msg)
        if exc.errno == errno.ENOTDIR:
            return StagingPathError(notdir_msg)
        return StagingPathError(f"{other_msg}: {exc}")

    def _open_verified_base_fd(self, *, create: bool = True) -> tuple[int, str]:
        base_dir = self._ensure_enabled()
        parent_raw = os.path.dirname(base_dir)
        leaf_name = os.path.basename(base_dir)
        if not leaf_name or leaf_name in (".", "..") or base_dir == os.sep:
            raise StagingPathError(f"Invalid staging root directory: {base_dir!r}")

        parent_real = os.path.realpath(parent_raw)
        if not parent_real:
            raise StagingPathError(f"Invalid staging parent directory: {parent_raw!r}")

        my_uid = os.getuid()
        try:
            parent_fd = os.open(parent_real, os.O_RDONLY | _O_DIRECTORY)
        except OSError as exc:
            raise StagingPathError(
                f"Staging parent directory does not exist or is inaccessible: {exc}"
            ) from exc

        try:
            pst = os.fstat(parent_fd)
            if not stat.S_ISDIR(pst.st_mode):
                raise StagingPathError("Staging parent path is not a directory")
            sys_sticky_roots = {os.path.realpath(p) for p in ("/tmp", "/var/tmp")}
            is_sticky_sys_tmp = (
                parent_real in sys_sticky_roots
                and bool(pst.st_mode & stat.S_ISVTX)
                and pst.st_uid in (0, self._get_overflow_uid())
            )
            parent_ok = (
                pst.st_uid == my_uid
                or is_sticky_sys_tmp
                or (
                    pst.st_uid == 0
                    and (bool(pst.st_mode & stat.S_ISVTX) or (pst.st_mode & 0o022) == 0)
                )
            )
            if not parent_ok:
                raise StagingPathError(
                    "Staging parent directory has unsafe ownership or writable non-sticky permissions"
                )

            if create:
                try:
                    os.mkdir(leaf_name, 0o700, dir_fd=parent_fd)
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise StagingPathError(
                        f"Failed to create staging root directory: {exc}"
                    ) from exc

            try:
                leaf_fd = os.open(
                    leaf_name,
                    os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW,
                    dir_fd=parent_fd,
                )
            except OSError as exc:
                raise self._classify_dir_open_os_error(
                    parent_fd,
                    leaf_name,
                    exc,
                    symlink_msg="Refusing symlink as sftp_staging_dir",
                    notdir_msg="sftp_staging_dir exists and is not a directory",
                    other_msg="Cannot open sftp_staging_dir",
                    missing_msg="Staging root directory does not exist" if not create else None,
                ) from exc

            try:
                lst = os.fstat(leaf_fd)
                if not stat.S_ISDIR(lst.st_mode):
                    raise StagingPathError("sftp_staging_dir is not a directory")
                if lst.st_uid != my_uid:
                    raise StagingPathError(
                        "Refusing sftp_staging_dir owned by another user"
                    )
                if (lst.st_mode & 0o077) != 0:
                    os.fchmod(leaf_fd, 0o700)
                canon_base = os.path.join(parent_real, leaf_name)
                if canon_base == os.sep:
                    raise StagingPathError("Refusing filesystem root '/' as sftp_staging_dir")
                return leaf_fd, canon_base
            except BaseException:
                with contextlib.suppress(OSError):
                    os.close(leaf_fd)
                raise
        finally:
            with contextlib.suppress(OSError):
                os.close(parent_fd)

    def _open_verified_effective_root(
        self,
        user: str | None,
        *,
        create_base: bool = True,
        create_user_dir: bool = True,
    ) -> tuple[int, str]:
        base_fd, canon_base = self._open_verified_base_fd(create=create_base)
        if not self._per_user:
            return base_fd, canon_base

        try:
            if user is None:
                raise StagingPathError(
                    "Authenticated user identity is required when sftp_staging_per_user is enabled"
                )
            safe_user = sanitize_staging_user(user)
            if create_user_dir:
                try:
                    os.mkdir(safe_user, 0o700, dir_fd=base_fd)
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise StagingPathError(
                        f"Failed to create per-user staging directory: {exc}"
                    ) from exc

            try:
                user_fd = os.open(
                    safe_user,
                    os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW,
                    dir_fd=base_fd,
                )
            except OSError as exc:
                raise self._classify_dir_open_os_error(
                    base_fd,
                    safe_user,
                    exc,
                    symlink_msg="Refusing symlink as per-user staging directory",
                    notdir_msg="Per-user staging path exists and is not a directory",
                    other_msg="Cannot open per-user staging directory",
                    missing_msg=(
                        "Per-user staging directory has no staged files yet"
                        if not create_user_dir
                        else None
                    ),
                ) from exc

            try:
                ust = os.fstat(user_fd)
                if not stat.S_ISDIR(ust.st_mode):
                    raise StagingPathError("Per-user staging path is not a directory")
                if ust.st_uid != os.getuid():
                    raise StagingPathError(
                        "Refusing per-user staging directory owned by another user"
                    )
                if (ust.st_mode & 0o077) != 0:
                    os.fchmod(user_fd, 0o700)
                return user_fd, os.path.join(canon_base, safe_user)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.close(user_fd)
                raise
        finally:
            with contextlib.suppress(OSError):
                os.close(base_fd)

    def _parse_relative_path(
        self,
        raw_path: str,
        *,
        effective_root: str,
    ) -> tuple[str, list[str], str]:
        if not isinstance(raw_path, str):
            raise StagingPathError("Staging path must be a string")
        if "\x00" in raw_path or _DISALLOWED_CTRL_BIDI_RE.search(raw_path):
            raise StagingPathError("Staging path contains NUL, control, or BiDi characters")
        if "\\" in raw_path:
            raise StagingPathError("Backslashes are not permitted in staging paths")
        if len(raw_path) > MAX_STAGING_PATH_LENGTH:
            raise StagingPathError(
                f"Staging path exceeds maximum length ({MAX_STAGING_PATH_LENGTH})"
            )

        cleaned = raw_path.strip()
        if not cleaned or cleaned in (".", ".."):
            raise StagingPathError("Staging path cannot be empty or '.'")
        if cleaned.endswith("/"):
            raise StagingPathError("Staging path must name a file, not end with '/'")

        if cleaned.startswith("/"):
            raw_abs_parts = [p for p in cleaned.split("/") if p]
            if any(part in (".", "..") for part in raw_abs_parts):
                raise StagingPathError(
                    "Path traversal segments ('.' / '..') are not permitted in staging paths"
                )
            norm_abs = posixpath.normpath(cleaned)
            try:
                common = os.path.commonpath([effective_root, norm_abs])
            except ValueError as exc:
                raise StagingPathError("Staging path escapes configured staging root") from exc
            if common != effective_root or norm_abs == effective_root:
                raise StagingPathError(
                    "Absolute staging path escapes configured staging sandbox"
                )
            rel_candidate = os.path.relpath(norm_abs, effective_root)
        else:
            rel_candidate = cleaned

        raw_segments = rel_candidate.split("/")
        segments: list[str] = []
        for seg in raw_segments:
            if seg == "":
                raise StagingPathError("Empty path segments are not permitted in staging paths")
            if seg in (".", ".."):
                raise StagingPathError(
                    "Path traversal segments ('.' / '..') are not permitted in staging paths"
                )
            if _STAGING_TEMP_MARKER in seg:
                raise StagingPathError(
                    f"Reserved staging temporary file name rejected: {seg!r}"
                )
            if len(seg.encode("utf-8")) > MAX_STAGING_SEGMENT_BYTES:
                raise StagingPathError(
                    f"Staging path segment exceeds {MAX_STAGING_SEGMENT_BYTES} bytes"
                )
            segments.append(seg)

        if not segments:
            raise StagingPathError("Staging path must include a filename")
        return "/".join(segments), segments[:-1], segments[-1]

    def _walk_parent_dir_fd(
        self,
        root_fd: int,
        effective_root: str,
        dirs: list[str],
        *,
        create_dirs: bool,
    ) -> tuple[int | None, str]:
        cur_fd = os.dup(root_fd)
        cur_path = effective_root
        try:
            for seg in dirs:
                try:
                    next_fd = os.open(
                        seg,
                        os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW,
                        dir_fd=cur_fd,
                    )
                except FileNotFoundError:
                    if not create_dirs:
                        return None, ""
                    try:
                        os.mkdir(seg, 0o700, dir_fd=cur_fd)
                    except FileExistsError:
                        pass
                    except OSError as mk_exc:
                        raise StagingPathError(
                            f"Failed to create staging subdirectory '{seg}': {mk_exc}"
                        ) from mk_exc
                    try:
                        next_fd = os.open(
                            seg,
                            os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW,
                            dir_fd=cur_fd,
                        )
                    except OSError as open_exc:
                        raise self._classify_dir_open_os_error(
                            cur_fd,
                            seg,
                            open_exc,
                            symlink_msg=f"Refusing symlink along staging path segment '{seg}'",
                            notdir_msg=f"Staging path segment '{seg}' is not a directory",
                            other_msg=f"Cannot traverse staging directory '{seg}'",
                        ) from open_exc
                except OSError as exc:
                    raise self._classify_dir_open_os_error(
                        cur_fd,
                        seg,
                        exc,
                        symlink_msg=f"Refusing symlink along staging path segment '{seg}'",
                        notdir_msg=f"Staging path segment '{seg}' is not a directory",
                        other_msg=f"Cannot traverse staging directory '{seg}'",
                    ) from exc

                os.close(cur_fd)
                cur_fd = next_fd
                cur_path = os.path.join(cur_path, seg)
                real_seg = os.path.realpath(cur_path)
                if os.path.commonpath([effective_root, real_seg]) != effective_root:
                    raise StagingSymlinkEscapeError(
                        "Resolved staging directory escapes sandbox root"
                    )

            real_parent = os.path.realpath(cur_path)
            if os.path.commonpath([effective_root, real_parent]) != effective_root:
                raise StagingSymlinkEscapeError(
                    "Resolved staging parent escapes sandbox root"
                )
            ret_fd = cur_fd
            cur_fd = -1
            return ret_fd, real_parent
        finally:
            if cur_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(cur_fd)

    @staticmethod
    def _check_existing_download_leaf(
        parent_fd: int,
        leaf: str,
        rel_path: str,
        *,
        overwrite: bool,
    ) -> None:
        try:
            st = os.lstat(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode):
            raise StagingSymlinkEscapeError(
                f"Refusing symlink at staging target path: {rel_path}"
            )
        if stat.S_ISDIR(st.st_mode):
            raise StagingPathError(
                f"Staging target path is an existing directory: {rel_path}"
            )
        if not overwrite:
            raise StagingCollisionError(
                f"Staged file already exists and overwrite is False: {rel_path}"
            )

    def prepare_download(
        self,
        staging_relative_path: str,
        *,
        overwrite: bool = False,
        user: str | None = None,
    ) -> str:
        """Pre-validate staging destination without creating new subdirectories."""
        base_fd, canon_base = self._open_verified_base_fd(create=True)
        root_fd = -1
        parent_fd: int | None = None
        try:
            if self._per_user:
                if user is None:
                    raise StagingPathError(
                        "Authenticated user identity is required when sftp_staging_per_user is enabled"
                    )
                safe_user = sanitize_staging_user(user)
                effective_root = os.path.join(canon_base, safe_user)
                norm_rel, dirs, leaf = self._parse_relative_path(
                    staging_relative_path,
                    effective_root=effective_root,
                )
                try:
                    root_fd = os.open(
                        safe_user,
                        os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW,
                        dir_fd=base_fd,
                    )
                except FileNotFoundError:
                    return norm_rel
                except OSError as exc:
                    raise self._classify_dir_open_os_error(
                        base_fd,
                        safe_user,
                        exc,
                        symlink_msg="Refusing symlink as per-user staging directory",
                        notdir_msg="Per-user staging path exists and is not a directory",
                        other_msg="Cannot inspect per-user staging directory",
                    ) from exc

                ust = os.fstat(root_fd)
                if ust.st_uid != os.getuid():
                    raise StagingPathError(
                        "Refusing per-user staging directory owned by another user"
                    )
            else:
                effective_root = canon_base
                norm_rel, dirs, leaf = self._parse_relative_path(
                    staging_relative_path,
                    effective_root=effective_root,
                )
                root_fd = base_fd
                base_fd = -1

            parent_fd, _ = self._walk_parent_dir_fd(
                root_fd,
                effective_root,
                dirs,
                create_dirs=False,
            )
            if parent_fd is not None:
                self._check_existing_download_leaf(
                    parent_fd,
                    leaf,
                    norm_rel,
                    overwrite=overwrite,
                )
            return norm_rel
        finally:
            if parent_fd is not None and parent_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(parent_fd)
            if root_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(root_fd)
            if base_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(base_fd)

    @staticmethod
    def _write_all_fd(fd: int, data: bytes) -> None:
        mv = memoryview(data)
        offset = 0
        while offset < len(mv):
            written = os.write(fd, mv[offset:])
            if written <= 0:
                raise StagingIntegrityError("Short write to staging temporary file")
            offset += written

    def write_stream_atomic(
        self,
        staging_relative_path: str,
        first_chunk: dict[str, Any],
        rest_iter: Iterator[dict[str, Any]],
        *,
        overwrite: bool = False,
        user: str | None = None,
        max_bytes: int | None = None,
    ) -> dict[str, Any]:
        """Atomically write streamed SFTP download chunks inside the verified sandbox."""
        root_fd, effective_root = self._open_verified_effective_root(
            user,
            create_base=True,
            create_user_dir=True,
        )
        parent_fd: int | None = None
        tmp_fd = -1
        tmp_name = ""
        committed = False

        try:
            norm_rel, dirs, leaf = self._parse_relative_path(
                staging_relative_path,
                effective_root=effective_root,
            )
            parent_fd, real_parent = self._walk_parent_dir_fd(
                root_fd,
                effective_root,
                dirs,
                create_dirs=True,
            )
            assert parent_fd is not None
            self._check_existing_download_leaf(parent_fd, leaf, norm_rel, overwrite=overwrite)

            target_real_check = os.path.realpath(os.path.join(real_parent, leaf))
            if os.path.commonpath([effective_root, target_real_check]) != effective_root:
                raise StagingSymlinkEscapeError("Staging target escapes sandbox root")

            tmp_name = f".{leaf}{_STAGING_TEMP_MARKER}{secrets.token_hex(8)}"
            tmp_fd = os.open(
                tmp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW,
                0o600,
                dir_fd=parent_fd,
            )

            hasher = hashlib.sha256()
            bytes_written = 0
            seen_eof = bool(first_chunk.get("eof", False))

            first_data = bytes(first_chunk.get("data") or b"")
            if first_data:
                if max_bytes is not None and len(first_data) > max_bytes:
                    raise StagingIntegrityError(
                        f"Downloaded file exceeds max_bytes limit ({max_bytes})"
                    )
                self._write_all_fd(tmp_fd, first_data)
                hasher.update(first_data)
                bytes_written += len(first_data)

            for chunk in rest_iter:
                data = bytes(chunk.get("data") or b"")
                if data:
                    if max_bytes is not None and bytes_written + len(data) > max_bytes:
                        raise StagingIntegrityError(
                            f"Downloaded file exceeds max_bytes limit ({max_bytes})"
                        )
                    self._write_all_fd(tmp_fd, data)
                    hasher.update(data)
                    bytes_written += len(data)
                if chunk.get("eof"):
                    seen_eof = True

            if not seen_eof:
                raise StagingIntegrityError("Truncated SFTP download stream (missing EOF)")

            os.fsync(tmp_fd)
            os.close(tmp_fd)
            tmp_fd = -1

            self._check_existing_download_leaf(parent_fd, leaf, norm_rel, overwrite=overwrite)
            if not overwrite:
                try:
                    os.link(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                except FileExistsError as exc:
                    raise StagingCollisionError(
                        f"Staged file already exists: {norm_rel}"
                    ) from exc
                except OSError as exc:
                    if exc.errno not in (errno.EXDEV, errno.EPERM, errno.ENOSYS):
                        raise
                    self._check_existing_download_leaf(
                        parent_fd,
                        leaf,
                        norm_rel,
                        overwrite=False,
                    )
                    os.replace(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                else:
                    os.unlink(tmp_name, dir_fd=parent_fd)
            else:
                os.replace(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)

            committed = True
            return {
                "staging_relative_path": norm_rel,
                "size_bytes": bytes_written,
                "sha256": hasher.hexdigest(),
            }
        finally:
            if tmp_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(tmp_fd)
            if not committed and tmp_name and parent_fd is not None and parent_fd >= 0:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_name, dir_fd=parent_fd)
            if parent_fd is not None and parent_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(parent_fd)
            if root_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(root_fd)

    def open_verified_upload_source(
        self,
        staging_relative_path: str,
        *,
        user: str | None = None,
        max_bytes: int | None = None,
    ) -> PinnedUploadSource:
        """Open a staged regular file with O_NOFOLLOW, verify containment, and pre-hash it."""
        root_fd, effective_root = self._open_verified_effective_root(
            user,
            create_base=False,
            create_user_dir=False,
        )
        parent_fd: int | None = None
        fd = -1

        try:
            norm_rel, dirs, leaf = self._parse_relative_path(
                staging_relative_path,
                effective_root=effective_root,
            )
            parent_fd, real_parent = self._walk_parent_dir_fd(
                root_fd,
                effective_root,
                dirs,
                create_dirs=False,
            )
            if parent_fd is None:
                raise StagingNotFoundError(f"Staged file not found: {norm_rel}")

            target_real_check = os.path.realpath(os.path.join(real_parent, leaf))
            if os.path.commonpath([effective_root, target_real_check]) != effective_root:
                raise StagingSymlinkEscapeError("Staging upload path escapes sandbox root")

            try:
                fd = os.open(
                    leaf,
                    os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK,
                    dir_fd=parent_fd,
                )
            except FileNotFoundError as exc:
                raise StagingNotFoundError(f"Staged file not found: {norm_rel}") from exc
            except IsADirectoryError as exc:
                raise StagingPathError(f"Staging upload source is a directory: {norm_rel}") from exc
            except OSError as exc:
                if exc.errno == errno.ELOOP or (
                    exc.errno == errno.ENOTDIR and self._is_symlink_dir_entry(parent_fd, leaf)
                ):
                    raise StagingSymlinkEscapeError(
                        f"Refusing symlink as staging upload source: {norm_rel}"
                    ) from exc
                raise StagingPathError(f"Cannot open staged file '{norm_rel}': {exc}") from exc

            if _O_NONBLOCK:
                flags = fcntl.fcntl(fd, fcntl.F_GETFL)
                if flags & _O_NONBLOCK:
                    fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~_O_NONBLOCK)

            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                raise StagingPathError(f"Staging upload source is a directory: {norm_rel}")
            if not stat.S_ISREG(st.st_mode):
                raise StagingPathError(
                    f"Staging upload source must be a regular file: {norm_rel}"
                )
            if max_bytes is not None and st.st_size > max_bytes:
                raise StagingIntegrityError(
                    f"Staged file size ({st.st_size} bytes) exceeds limit ({max_bytes})"
                )

            hasher = hashlib.sha256()
            total_read = 0
            while True:
                buf = os.read(fd, SFTP_CHUNK_SIZE)
                if not buf:
                    break
                total_read += len(buf)
                if max_bytes is not None and total_read > max_bytes:
                    raise StagingIntegrityError(
                        f"Staged file grew beyond limit ({max_bytes})"
                    )
                hasher.update(buf)

            st_after = os.fstat(fd)
            if (
                total_read != st.st_size
                or st_after.st_size != total_read
                or st_after.st_dev != st.st_dev
                or st_after.st_ino != st.st_ino
            ):
                raise StagingIntegrityError(
                    "Staged file changed while computing verification digest"
                )

            os.lseek(fd, 0, os.SEEK_SET)
            pinned = PinnedUploadSource(
                fd=fd,
                rel_path=norm_rel,
                size_bytes=total_read,
                sha256=hasher.hexdigest(),
                st_dev=st_after.st_dev,
                st_ino=st_after.st_ino,
                st_mtime_ns=st_after.st_mtime_ns,
            )
            fd = -1
            return pinned
        finally:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
            if parent_fd is not None and parent_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(parent_fd)
            if root_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(root_fd)

    @staticmethod
    def verify_pinned_unchanged(pinned: PinnedUploadSource) -> None:
        """Fail closed if a pinned staging file was unlinked or modified."""
        if pinned.fd < 0:
            raise StagingIntegrityError("Pinned staging file descriptor is closed")
        st = os.fstat(pinned.fd)
        if not stat.S_ISREG(st.st_mode):
            raise StagingIntegrityError("Pinned staging source is no longer a regular file")
        if st.st_nlink == 0:
            raise StagingIntegrityError("Pinned staging file was deleted before upload")
        if (
            st.st_dev != pinned.st_dev
            or st.st_ino != pinned.st_ino
            or st.st_size != pinned.size_bytes
            or st.st_mtime_ns != pinned.st_mtime_ns
        ):
            raise StagingIntegrityError(
                "Pinned staging file was modified after verification (anti-TOCTOU abort)"
            )

    def iter_verified_upload_chunks(
        self,
        pinned: PinnedUploadSource,
        *,
        chunk_size: int = SFTP_CHUNK_SIZE,
        abort_holder: list[BaseException] | None = None,
    ) -> Iterator[bytes]:
        """Yield 64 KiB chunks with 1-chunk lookahead, size, and SHA-256 verification."""
        try:
            self.verify_pinned_unchanged(pinned)
            fd = pinned.fd
            os.lseek(fd, 0, os.SEEK_SET)

            if pinned.size_bytes == 0:
                probe = os.read(fd, 1)
                if probe:
                    raise StagingIntegrityError("Staged 0-byte file grew before upload")
                self.verify_pinned_unchanged(pinned)
                return

            cur_buf = os.read(fd, chunk_size)
            if not cur_buf:
                raise StagingIntegrityError("Staged file shrank to 0 bytes during upload")

            hasher = hashlib.sha256()
            bytes_sent = 0
            while True:
                bytes_sent += len(cur_buf)
                hasher.update(cur_buf)
                if bytes_sent > pinned.size_bytes:
                    raise StagingIntegrityError("Staged file grew during upload")

                next_buf = os.read(fd, chunk_size)
                if next_buf:
                    if bytes_sent + len(next_buf) > pinned.size_bytes:
                        raise StagingIntegrityError(
                            "Staged file grew past verified size during upload"
                        )
                    yield cur_buf
                    cur_buf = next_buf
                else:
                    self.verify_pinned_unchanged(pinned)
                    if bytes_sent != pinned.size_bytes:
                        raise StagingIntegrityError(
                            f"Staged file byte count mismatch: expected {pinned.size_bytes}, read {bytes_sent}"
                        )
                    if hasher.hexdigest() != pinned.sha256:
                        raise StagingIntegrityError(
                            "Staged file content modified during upload (SHA-256 mismatch)"
                        )
                    yield cur_buf
                    break
        except BaseException as exc:
            if abort_holder is not None and not abort_holder:
                abort_holder.append(exc)
            raise
