"""Non-interactive scriptable ``conn sftp`` CLI handler."""

from __future__ import annotations

import contextlib
import datetime
import errno
import fcntl
import hashlib
import os
import posixpath
import re
import secrets
import stat
import sys
from collections.abc import Iterator
from typing import Any

from rich.markup import escape as rich_escape
from rich.progress import (
    BarColumn,
    DownloadColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeRemainingColumn,
    TransferSpeedColumn,
)

from .. import printer
from ..auth_utils import sanitize_log_message
from ..services.exceptions import (
    InvalidConfigurationError,
    KeybagLockedError,
    NodeNotFoundError,
    SecretStoreError,
)
from ..services.sftp_service import (
    DEFAULT_SEARCH_MAX_DEPTH,
    DEFAULT_SEARCH_MAX_RESULTS,
    DEFAULT_SEARCH_TIMEOUT_SECONDS,
    MAX_SEARCH_MAX_DEPTH,
    MAX_SEARCH_MAX_RESULTS,
    MAX_SEARCH_QUERY_BYTES,
    MAX_SEARCH_TIMEOUT_SECONDS,
    SFTP_CHUNK_SIZE,
    SFTP_COLLISION_CREATE_COPY,
    SFTP_COLLISION_FAIL_IF_EXISTS,
    SFTP_COLLISION_OVERWRITE,
    SftpAlreadyExistsError,
    SftpCancelledError,
    SftpDeadlineExceededError,
    SftpFailedPreconditionError,
    SftpHostKeyChangedError,
    SftpInvalidArgumentError,
    SftpNotFoundError,
    SftpPermissionDeniedError,
    SftpResourceExhaustedError,
    SftpTransportError,
    validate_sftp_path_syntax,
)

_UTC = datetime.timezone.utc  # noqa: UP017

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_OCTAL_MODE_RE = re.compile(r"\A(?:0[oO])?([0-7]{1,4})\Z", re.ASCII)
_STRICT_POS_INT_RE = re.compile(r"\A[0-9]+\Z", re.ASCII)
_DISALLOWED_NODE_CTRL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)

_COLLISION_MODE_LABELS = {
    SFTP_COLLISION_FAIL_IF_EXISTS: "FAIL_IF_EXISTS",
    SFTP_COLLISION_OVERWRITE: "OVERWRITE",
    SFTP_COLLISION_CREATE_COPY: "CREATE_COPY",
}

_GRPC_ERROR_MAP: dict[str, tuple[int, str]] = {
    "INVALID_ARGUMENT": (2, "INVALID_ARGUMENT"),
    "NOT_FOUND": (3, "NOT_FOUND"),
    "PERMISSION_DENIED": (4, "PERMISSION_DENIED"),
    "UNAUTHENTICATED": (4, "PERMISSION_DENIED"),
    "ALREADY_EXISTS": (5, "ALREADY_EXISTS"),
    "FAILED_PRECONDITION": (6, "FAILED_PRECONDITION"),
    "UNIMPLEMENTED": (6, "FAILED_PRECONDITION"),
    "RESOURCE_EXHAUSTED": (7, "RESOURCE_EXHAUSTED"),
    "DEADLINE_EXCEEDED": (8, "DEADLINE_EXCEEDED"),
    "UNAVAILABLE": (9, "TRANSPORT_ERROR"),
    "CANCELLED": (130, "CANCELLED"),
}


def parse_octal_mode(raw: Any) -> int:
    """Parse strict POSIX octal mode in 0001..0777; None/'' yields umask sentinel 0."""
    if raw is None or raw == "":
        return 0
    if not isinstance(raw, str):
        raise SftpInvalidArgumentError(f"Invalid octal mode: {raw!r}")
    if "\x00" in raw or _DISALLOWED_NODE_CTRL_RE.search(raw):
        raise SftpInvalidArgumentError("Invalid octal mode contains disallowed control characters")
    cleaned = raw.strip()
    if not cleaned:
        raise SftpInvalidArgumentError(
            "Invalid octal mode: whitespace-only value is not permitted"
        )
    match = _OCTAL_MODE_RE.fullmatch(cleaned)
    if match is None:
        raise SftpInvalidArgumentError(
            f"Invalid octal mode {raw!r}: expected 1 to 4 octal digits in 0001..0777"
        )
    val = int(match.group(1), 8)
    if val == 0:
        raise SftpInvalidArgumentError(
            "Explicit octal mode 0000 is not supported (0 is reserved for default remote umask); specify permissions in 0001..0777"
        )
    if val > 0o777:
        raise SftpInvalidArgumentError(
            f"Invalid octal mode {raw!r}: permissions must be in 0001..0777"
        )
    return val


def _parse_strict_positive_int(raw: Any, name: str, *, lo: int, hi: int) -> int:
    if isinstance(raw, (bool, float)):
        raise SftpInvalidArgumentError(
            f"{name} must be an integer between {lo} and {hi}, got {raw!r}"
        )
    if type(raw) is int:
        val = raw
    elif isinstance(raw, str):
        s = raw.strip()
        if not _STRICT_POS_INT_RE.fullmatch(s):
            raise SftpInvalidArgumentError(
                f"{name} must be an integer between {lo} and {hi}, got {raw!r}"
            )
        val = int(s)
    else:
        raise SftpInvalidArgumentError(
            f"{name} must be an integer between {lo} and {hi}, got {raw!r}"
        )
    if val < lo or val > hi:
        raise SftpInvalidArgumentError(
            f"{name} must be an integer between {lo} and {hi}, got {val}"
        )
    return val


def classify_sftp_cli_error(exc: BaseException) -> tuple[int, str]:
    """Map local exceptions and remote gRPC StatusCodes to deterministic CLI exit codes."""
    if isinstance(exc, (KeyboardInterrupt, SftpCancelledError)):
        return 130, "CANCELLED"
    if isinstance(exc, (SftpInvalidArgumentError, InvalidConfigurationError, ValueError)):
        return 2, "INVALID_ARGUMENT"
    if isinstance(exc, (SftpNotFoundError, NodeNotFoundError, FileNotFoundError)):
        return 3, "NOT_FOUND"
    if isinstance(exc, (SftpPermissionDeniedError, PermissionError)):
        return 4, "PERMISSION_DENIED"
    if isinstance(exc, (SftpAlreadyExistsError, FileExistsError)):
        return 5, "ALREADY_EXISTS"
    if isinstance(
        exc,
        (
            SftpFailedPreconditionError,
            KeybagLockedError,
            SecretStoreError,
            IsADirectoryError,
            NotADirectoryError,
        ),
    ):
        return 6, "FAILED_PRECONDITION"
    if isinstance(exc, SftpResourceExhaustedError):
        return 7, "RESOURCE_EXHAUSTED"
    if isinstance(exc, (SftpDeadlineExceededError, TimeoutError)):
        return 8, "DEADLINE_EXCEEDED"
    if isinstance(exc, SftpHostKeyChangedError) or "[HOST_KEY_CHANGED]" in str(exc):
        return 9, "HOST_KEY_CHANGED"
    if isinstance(exc, (SftpTransportError, ConnectionError)):
        return 9, "TRANSPORT_ERROR"

    grpc_code = getattr(exc, "grpc_code", None)
    if grpc_code is None and callable(getattr(exc, "code", None)):
        with contextlib.suppress(Exception):
            grpc_code = exc.code()
    if grpc_code is not None:
        code_name = str(getattr(grpc_code, "name", "") or grpc_code).upper()
        if code_name in _GRPC_ERROR_MAP:
            return _GRPC_ERROR_MAP[code_name]

    return 1, "INTERNAL_ERROR"


def _sanitize_single_line(text: Any) -> str:
    cleaned = sanitize_log_message("" if text is None else str(text))
    return cleaned.replace("\r", " ").replace("\n", " ").strip()


def _fmt_display(text: Any) -> str:
    return rich_escape(_sanitize_single_line(text))


def _format_mode_str(raw_mode: Any) -> str:
    if isinstance(raw_mode, int) and not isinstance(raw_mode, bool) and raw_mode >= 0:
        return f"{raw_mode & 0o7777:04o}"
    return "-"


def _format_mtime(raw_mtime: Any) -> str:
    if isinstance(raw_mtime, (int, float)) and not isinstance(raw_mtime, bool) and raw_mtime > 0:
        return datetime.datetime.fromtimestamp(float(raw_mtime), tz=_UTC).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    return "-"


def _entry_kind(entry: dict[str, Any]) -> str:
    if entry.get("is_symlink"):
        return "symlink"
    if entry.get("is_dir"):
        return "dir"
    return "file"


def _null_context() -> Any:
    return contextlib.nullcontext(None)


def _read_fd_chunk(fd: int, size: int) -> bytes:
    """Read up to ``size`` bytes from file descriptor ``fd``."""
    return os.read(fd, size)


def _create_stderr_progress(description: str, total: int | None, *, enabled: bool) -> Any:
    if not enabled:
        return _null_context()
    err_con = printer._get_err_console()
    progress = Progress(
        SpinnerColumn(),
        TextColumn("{task.description}"),
        BarColumn(),
        DownloadColumn(),
        TransferSpeedColumn(),
        TimeRemainingColumn(),
        console=err_con,
        transient=True,
    )

    @contextlib.contextmanager
    def _runner() -> Iterator[tuple[Progress, Any]]:
        with progress:
            task_id = progress.add_task(description, total=total)
            yield progress, task_id

    return _runner()


class SftpHandler:
    """Implements non-interactive ``conn sftp <subcmd>`` CLI commands."""

    def __init__(self, app: Any) -> None:
        self.app = app

    def _resolve_single_node(self, node_query: Any) -> str:
        if not isinstance(node_query, str) or not node_query.strip():
            raise SftpInvalidArgumentError("Target node identifier cannot be empty")
        if "\x00" in node_query or _DISALLOWED_NODE_CTRL_RE.search(node_query):
            raise SftpInvalidArgumentError("Target node identifier contains disallowed characters")
        query = node_query.strip()
        if query.startswith("@") or any(ch in query for ch in "*?[]"):
            raise SftpInvalidArgumentError(
                "conn sftp requires a single concrete node identifier (wildcards and @folder targets are not permitted)"
            )

        cfg = getattr(self.app, "config", None)
        cfg_dict = getattr(cfg, "config", None) if cfg is not None else None
        case_sensitive = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False

        candidates = list(self.app.services.nodes.list_nodes() or [])
        if case_sensitive:
            exact = [c for c in candidates if c == query]
        else:
            q_low = query.lower()
            exact = [c for c in candidates if c.lower() == q_low]

        if len(exact) == 1:
            return exact[0]
        if len(exact) > 1:
            sample = ", ".join(sorted(exact)[:5])
            raise SftpInvalidArgumentError(
                f"Ambiguous node '{query}' matches multiple inventory entries: {sample}; specify full node@folder"
            )

        if "@" not in query:
            if case_sensitive:
                short_matches = [c for c in candidates if c.split("@", 1)[0] == query]
            else:
                q_low = query.lower()
                short_matches = [c for c in candidates if c.split("@", 1)[0].lower() == q_low]
            if len(short_matches) == 1:
                return short_matches[0]
            if len(short_matches) > 1:
                sample = ", ".join(sorted(short_matches)[:5])
                raise SftpInvalidArgumentError(
                    f"Ambiguous node '{query}' matches multiple inventory entries: {sample}; specify full node@folder"
                )

        raise NodeNotFoundError(f"Node '{query}' not found in active inventory context")

    def dispatch(self, args: Any) -> None:
        action = str(getattr(args, "sftp_action", "") or "").strip()
        json_output = bool(getattr(args, "json_output", False))
        raw_node = str(getattr(args, "node", "") or "")

        ctx_mgr = printer.redirect_stdout_to_stderr() if json_output else contextlib.nullcontext()
        with ctx_mgr:
            try:
                handler_map = {
                    "ls": self._handle_ls,
                    "stat": self._handle_stat,
                    "get": self._handle_get,
                    "put": self._handle_put,
                    "find": self._handle_find,
                    "mkdir": self._handle_mkdir,
                    "rm": self._handle_rm,
                    "mv": self._handle_mv,
                }
                fn = handler_map.get(action)
                if fn is None:
                    raise SftpInvalidArgumentError(f"Unknown SFTP subcommand: {action!r}")
                payload = fn(args)
            except KeyboardInterrupt as exc:
                self._exit_with_error(exc, action=action, raw_node=raw_node, json_output=json_output)
            except Exception as exc:  # noqa: BLE001
                self._exit_with_error(exc, action=action, raw_node=raw_node, json_output=json_output)

        if json_output:
            printer.write_json_stdout(payload)

    @staticmethod
    def _exit_with_error(
        exc: BaseException,
        *,
        action: str,
        raw_node: str,
        json_output: bool,
    ) -> None:
        exit_code, error_code = classify_sftp_cli_error(exc)
        safe_msg = _sanitize_single_line(exc) or error_code
        printer.error(rich_escape(safe_msg))
        if json_output:
            printer.write_json_stdout(
                {
                    "status": "error",
                    "success": False,
                    "action": action,
                    "node": _sanitize_single_line(raw_node),
                    "error_code": error_code,
                    "exit_code": exit_code,
                    "error": safe_msg,
                }
            )
        sys.exit(exit_code)

    def _handle_ls(self, args: Any) -> dict[str, Any]:
        node = self._resolve_single_node(args.node)
        remote_path = str(getattr(args, "remote_path", "") or "")
        include_hidden = bool(getattr(args, "hidden", False))
        validate_sftp_path_syntax(remote_path, allow_empty=True, forbid_root_or_dot=False)

        res = self.app.services.sftp.list_dir(
            node,
            path=remote_path,
            include_hidden=include_hidden,
        )
        entries = list(res.get("entries") or [])
        canon_path = str(res.get("canonical_path") or remote_path)
        payload = {
            "status": "success",
            "success": True,
            "action": "ls",
            "node": node,
            "canonical_path": canon_path,
            "count": len(entries),
            "entries": entries,
        }
        if not getattr(args, "json_output", False):
            if not entries:
                printer.info(f"Directory {_fmt_display(canon_path)} is empty.")
            else:
                rows = [
                    [
                        _fmt_display(_entry_kind(e)),
                        _fmt_display(e.get("size", 0)),
                        _fmt_display(_format_mode_str(e.get("mode"))),
                        _fmt_display(_format_mtime(e.get("mtime"))),
                        _fmt_display(e.get("name") or ""),
                    ]
                    for e in entries
                ]
                printer.table(
                    f"SFTP ls: {_fmt_display(node)}:{_fmt_display(canon_path)}",
                    ["Type", "Size", "Mode", "Modified", "Name"],
                    rows,
                )
        return payload

    def _handle_stat(self, args: Any) -> dict[str, Any]:
        node = self._resolve_single_node(args.node)
        remote_path = str(getattr(args, "remote_path", "") or "")
        follow_symlinks = not bool(getattr(args, "no_follow", False))
        validate_sftp_path_syntax(remote_path, allow_empty=True, forbid_root_or_dot=False)

        res = self.app.services.sftp.stat(
            node,
            path=remote_path,
            follow_symlinks=follow_symlinks,
        )
        entry = dict(res.get("entry") or {})
        canon_path = str(res.get("canonical_path") or remote_path)
        payload = {
            "status": "success",
            "success": True,
            "action": "stat",
            "node": node,
            "canonical_path": canon_path,
            "entry": entry,
        }
        if not getattr(args, "json_output", False):
            rows = [
                ["Path", _fmt_display(canon_path)],
                ["Type", _fmt_display(_entry_kind(entry))],
                ["Size", _fmt_display(entry.get("size", 0))],
                ["Mode", _fmt_display(_format_mode_str(entry.get("mode")))],
                ["UID / GID", _fmt_display(f"{entry.get('uid', '-')}:{entry.get('gid', '-')}")],
                ["Modified", _fmt_display(_format_mtime(entry.get("mtime")))],
            ]
            printer.table(
                f"SFTP stat: {_fmt_display(node)}",
                ["Field", "Value"],
                rows,
            )
        return payload

    @staticmethod
    def _resolve_get_dest_path(remote_path: str, local_path: str | None) -> str:
        validate_sftp_path_syntax(remote_path, allow_empty=False, forbid_root_or_dot=True)
        remote_base = posixpath.basename(remote_path.rstrip("/"))
        if not remote_base or remote_base in (".", ".."):
            raise SftpInvalidArgumentError(
                f"Cannot derive local filename from remote path: {remote_path!r}"
            )

        if local_path is None or local_path == "":
            return os.path.abspath(os.path.join(os.getcwd(), remote_base))

        if "\x00" in local_path or _DISALLOWED_NODE_CTRL_RE.search(local_path):
            raise SftpInvalidArgumentError("Local path contains disallowed control characters")
        expanded = os.path.abspath(os.path.expanduser(local_path))

        has_dir_suffix = local_path.endswith("/") or (
            os.sep != "/" and local_path.endswith(os.sep)
        )
        if has_dir_suffix:
            if not os.path.isdir(expanded):
                raise SftpNotFoundError(f"Local destination directory does not exist: {local_path}")
            return os.path.join(expanded, remote_base)

        if os.path.isdir(expanded):
            return os.path.join(expanded, remote_base)

        parent = os.path.dirname(expanded) or os.getcwd()
        if not os.path.isdir(parent):
            raise SftpNotFoundError(f"Local parent directory does not exist: {parent}")
        return expanded

    @staticmethod
    def _write_all_fd(fd: int, data: bytes) -> None:
        mv = memoryview(data)
        pos = 0
        while pos < len(mv):
            written = os.write(fd, mv[pos:])
            if written <= 0:
                raise OSError("Short write to local download temporary file")
            pos += written

    def _handle_get(self, args: Any) -> dict[str, Any]:
        node = self._resolve_single_node(args.node)
        remote_path = str(getattr(args, "remote_path", "") or "")
        local_path = getattr(args, "local_path", None)
        overwrite = bool(getattr(args, "overwrite", False))
        quiet = bool(getattr(args, "quiet", False))
        json_output = bool(getattr(args, "json_output", False))

        dest_path = self._resolve_get_dest_path(remote_path, local_path)
        if os.path.lexists(dest_path):
            if os.path.isdir(dest_path) and not os.path.islink(dest_path):
                raise SftpFailedPreconditionError(
                    f"Local destination path is an existing directory: {dest_path}"
                )
            if not overwrite:
                raise SftpAlreadyExistsError(
                    f"Local destination file already exists: {dest_path}"
                )

        iter_stream = iter(self.app.services.sftp.download(node, path=remote_path))
        first_chunk = next(iter_stream, None)
        if first_chunk is None:
            raise SftpTransportError("Empty SFTP download stream")

        meta = first_chunk.get("metadata") or {}
        raw_expected = meta.get("size")
        expected_size = (
            int(raw_expected)
            if isinstance(raw_expected, int) and not isinstance(raw_expected, bool) and raw_expected >= 0
            else None
        )
        remote_canon = str((meta.get("path") if isinstance(meta, dict) else None) or remote_path)

        parent_dir = os.path.dirname(dest_path)
        base_name = os.path.basename(dest_path)
        tmp_path = os.path.join(parent_dir, f".{base_name}.connpy-dl-{secrets.token_hex(8)}")
        fd = -1
        committed = False
        bytes_transferred = 0
        hasher = hashlib.sha256()
        seen_eof = bool(first_chunk.get("eof", False))

        try:
            fd = os.open(
                tmp_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW,
                0o600,
            )
            show_progress = not json_output and not quiet
            with _create_stderr_progress(
                f"Downloading {rich_escape(base_name)}",
                expected_size,
                enabled=show_progress,
            ) as prog_ctx:
                first_data = bytes(first_chunk.get("data") or b"")
                if first_data:
                    self._write_all_fd(fd, first_data)
                    hasher.update(first_data)
                    bytes_transferred += len(first_data)
                    if prog_ctx is not None:
                        prog, tid = prog_ctx
                        prog.update(tid, advance=len(first_data))

                for chunk in iter_stream:
                    data = bytes(chunk.get("data") or b"")
                    if data:
                        self._write_all_fd(fd, data)
                        hasher.update(data)
                        bytes_transferred += len(data)
                        if prog_ctx is not None:
                            prog, tid = prog_ctx
                            prog.update(tid, advance=len(data))
                    if chunk.get("eof"):
                        seen_eof = True

            if not seen_eof:
                raise SftpTransportError("Truncated SFTP download stream (missing EOF)")

            os.fsync(fd)
            os.close(fd)
            fd = -1

            if os.path.lexists(dest_path) and os.path.isdir(dest_path) and not os.path.islink(dest_path):
                raise SftpFailedPreconditionError(
                    f"Local destination path became a directory: {dest_path}"
                )

            if not overwrite:
                try:
                    os.link(tmp_path, dest_path)
                except FileExistsError as exc:
                    raise SftpAlreadyExistsError(
                        f"Local destination file already exists: {dest_path}"
                    ) from exc
                except OSError as exc:
                    if exc.errno not in (errno.EXDEV, errno.EPERM, errno.ENOSYS):
                        raise
                    if os.path.lexists(dest_path):
                        raise SftpAlreadyExistsError(
                            f"Local destination file already exists: {dest_path}"
                        ) from exc
                    os.replace(tmp_path, dest_path)
                else:
                    os.unlink(tmp_path)
            else:
                os.replace(tmp_path, dest_path)

            committed = True
        finally:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
            if not committed:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)

        sha_hex = hasher.hexdigest()
        payload = {
            "status": "success",
            "success": True,
            "action": "get",
            "node": node,
            "remote_path": remote_canon,
            "local_path": dest_path,
            "bytes_transferred": bytes_transferred,
            "sha256": sha_hex,
        }
        if not json_output and not quiet:
            printer.success(
                f"Downloaded {_fmt_display(remote_canon)} -> {_fmt_display(dest_path)} ({bytes_transferred} bytes, sha256={sha_hex[:12]}...)"
            )
        return payload

    def _handle_put(self, args: Any) -> dict[str, Any]:
        node = self._resolve_single_node(args.node)
        local_raw = str(getattr(args, "local_path", "") or "")
        remote_path = str(getattr(args, "remote_path", "") or "")
        quiet = bool(getattr(args, "quiet", False))
        json_output = bool(getattr(args, "json_output", False))

        if not local_raw or "\x00" in local_raw or _DISALLOWED_NODE_CTRL_RE.search(local_raw):
            raise SftpInvalidArgumentError("Invalid local source path")
        validate_sftp_path_syntax(remote_path, allow_empty=False, forbid_root_or_dot=True)
        mode = parse_octal_mode(getattr(args, "mode", None))

        if getattr(args, "overwrite", False):
            collision_mode = SFTP_COLLISION_OVERWRITE
        elif getattr(args, "create_copy", False):
            collision_mode = SFTP_COLLISION_CREATE_COPY
        else:
            collision_mode = SFTP_COLLISION_FAIL_IF_EXISTS

        local_abs = os.path.abspath(os.path.expanduser(local_raw))
        try:
            fd = os.open(local_abs, os.O_RDONLY | _O_NONBLOCK)
        except FileNotFoundError:
            raise
        except IsADirectoryError as exc:
            raise SftpFailedPreconditionError(
                f"Local upload source is a directory: {local_abs}"
            ) from exc

        hasher = hashlib.sha256()
        abort_holder: list[BaseException] = []
        try:
            if _O_NONBLOCK:
                flags = fcntl.fcntl(fd, fcntl.F_GETFL)
                if flags & _O_NONBLOCK:
                    fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~_O_NONBLOCK)

            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                raise SftpFailedPreconditionError(
                    f"Local upload source is a directory: {local_abs}"
                )
            if not stat.S_ISREG(st.st_mode):
                raise SftpInvalidArgumentError(
                    f"Local upload source must be a regular file: {local_abs}"
                )
            total_bytes = int(st.st_size)

            show_progress = not json_output and not quiet
            with _create_stderr_progress(
                f"Uploading {rich_escape(os.path.basename(local_abs))}",
                total_bytes,
                enabled=show_progress,
            ) as prog_ctx:
                def _upload_chunks() -> Iterator[bytes]:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        if total_bytes == 0:
                            probe = _read_fd_chunk(fd, 1)
                            if probe or os.fstat(fd).st_size != 0:
                                raise SftpFailedPreconditionError(
                                    "Local 0-byte file changed during upload"
                                )
                            return

                        cur_buf = _read_fd_chunk(fd, SFTP_CHUNK_SIZE)
                        if not cur_buf:
                            raise SftpFailedPreconditionError(
                                "Local file shrank to 0 bytes during upload"
                            )
                        bytes_sent = 0
                        while True:
                            bytes_sent += len(cur_buf)
                            hasher.update(cur_buf)
                            if bytes_sent > total_bytes:
                                raise SftpFailedPreconditionError(
                                    "Local file grew during upload"
                                )
                            next_buf = _read_fd_chunk(fd, SFTP_CHUNK_SIZE)
                            if next_buf:
                                if bytes_sent + len(next_buf) > total_bytes:
                                    raise SftpFailedPreconditionError(
                                        "Local file grew past expected size during upload"
                                    )
                                yield cur_buf
                                if prog_ctx is not None:
                                    prog, tid = prog_ctx
                                    prog.update(tid, advance=len(cur_buf))
                                cur_buf = next_buf
                            else:
                                st_now = os.fstat(fd)
                                if bytes_sent != total_bytes or st_now.st_size != total_bytes:
                                    raise SftpFailedPreconditionError(
                                        "Local file size changed during upload"
                                    )
                                yield cur_buf
                                if prog_ctx is not None:
                                    prog, tid = prog_ctx
                                    prog.update(tid, advance=len(cur_buf))
                                break
                    except BaseException as exc:
                        if not abort_holder:
                            abort_holder.append(exc)
                        raise

                upload_iter = _upload_chunks()
                try:
                    # Prime first yielded chunk before opening gRPC StreamUnary so 0-byte and
                    # <= 64 KiB boundary growth errors fail synchronously on the caller thread.
                    first_chunk = next(upload_iter, None)

                    def _stream_chunks() -> Iterator[bytes]:
                        if first_chunk is not None:
                            yield first_chunk
                        yield from upload_iter

                    res = self.app.services.sftp.upload(
                        node,
                        remote_path,
                        _stream_chunks(),
                        collision_mode=collision_mode,
                        expected_size=total_bytes,
                        mode=mode,
                    )
                except Exception as exc:
                    if abort_holder:
                        raise abort_holder[0] from exc
                    raise
                finally:
                    with contextlib.suppress(Exception):
                        upload_iter.close()
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)

        final_path = str(res.get("final_path") or remote_path)
        bytes_written = int(res.get("bytes_written", total_bytes))
        overwritten = bool(res.get("overwritten", False))
        sha_hex = hasher.hexdigest()
        mode_label = _COLLISION_MODE_LABELS.get(collision_mode, "FAIL_IF_EXISTS")
        payload = {
            "status": "success",
            "success": True,
            "action": "put",
            "node": node,
            "local_path": local_abs,
            "final_path": final_path,
            "bytes_written": bytes_written,
            "overwritten": overwritten,
            "sha256": sha_hex,
            "collision_mode": mode_label,
        }
        if not json_output and not quiet:
            printer.success(
                f"Uploaded {_fmt_display(local_abs)} -> {_fmt_display(final_path)} ({bytes_written} bytes, sha256={sha_hex[:12]}...)"
            )
        return payload

    def _handle_find(self, args: Any) -> dict[str, Any]:
        node = self._resolve_single_node(args.node)
        find_args = list(getattr(args, "find_args", []) or [])
        if len(find_args) == 1:
            root_path = ""
            query = str(find_args[0])
        elif len(find_args) == 2:
            root_path = str(find_args[0])
            query = str(find_args[1])
        else:
            raise SftpInvalidArgumentError(
                "Usage: connpy sftp find <node> [root_path] <query>"
            )

        validate_sftp_path_syntax(root_path, allow_empty=True, forbid_root_or_dot=False)
        if not query or "\x00" in query or "/" in query or _DISALLOWED_NODE_CTRL_RE.search(query):
            raise SftpInvalidArgumentError(
                "Search query must be a non-empty filename pattern without '/' or control characters"
            )
        if len(query.encode("utf-8")) > MAX_SEARCH_QUERY_BYTES:
            raise SftpInvalidArgumentError(
                f"Search query exceeds {MAX_SEARCH_QUERY_BYTES} bytes"
            )

        raw_depth = getattr(args, "max_depth", DEFAULT_SEARCH_MAX_DEPTH)
        raw_results = getattr(args, "max_results", DEFAULT_SEARCH_MAX_RESULTS)
        raw_timeout = getattr(args, "timeout", DEFAULT_SEARCH_TIMEOUT_SECONDS)

        max_depth = _parse_strict_positive_int(
            raw_depth,
            "--max-depth",
            lo=1,
            hi=MAX_SEARCH_MAX_DEPTH,
        )
        max_results = _parse_strict_positive_int(
            raw_results,
            "--max-results",
            lo=1,
            hi=MAX_SEARCH_MAX_RESULTS,
        )
        timeout_seconds = _parse_strict_positive_int(
            raw_timeout,
            "--timeout",
            lo=1,
            hi=MAX_SEARCH_TIMEOUT_SECONDS,
        )
        include_hidden = bool(getattr(args, "hidden", False))

        res = self.app.services.sftp.search(
            node,
            root_path=root_path,
            query=query,
            max_depth=max_depth,
            max_results=max_results,
            timeout_seconds=timeout_seconds,
            include_hidden=include_hidden,
        )
        entries = list(res.get("entries") or [])
        canon_root = str(res.get("canonical_root") or root_path)
        truncated = bool(res.get("truncated", False))
        payload = {
            "status": "success",
            "success": True,
            "action": "find",
            "node": node,
            "canonical_root": canon_root,
            "query": query,
            "count": len(entries),
            "truncated": truncated,
            "entries": entries,
        }
        if not getattr(args, "json_output", False):
            if not entries:
                printer.info(
                    f"No matches for {_fmt_display(query)} under {_fmt_display(canon_root)}."
                )
            else:
                rows = [
                    [
                        _fmt_display(_entry_kind(e)),
                        _fmt_display(e.get("size", 0)),
                        _fmt_display(e.get("path") or e.get("name") or ""),
                    ]
                    for e in entries
                ]
                title = f"SFTP find: {_fmt_display(node)}:{_fmt_display(canon_root)}"
                if truncated:
                    title += " (truncated)"
                printer.table(title, ["Type", "Size", "Path"], rows)
        return payload

    def _handle_mkdir(self, args: Any) -> dict[str, Any]:
        node = self._resolve_single_node(args.node)
        remote_path = str(getattr(args, "remote_path", "") or "")
        parents = bool(getattr(args, "parents", False))
        mode = parse_octal_mode(getattr(args, "mode", None))
        validate_sftp_path_syntax(remote_path, allow_empty=False, forbid_root_or_dot=True)

        res = self.app.services.sftp.mkdir(
            node,
            path=remote_path,
            parents=parents,
            mode=mode,
        )
        canon_path = str(res.get("canonical_path") or remote_path)
        payload = {
            "status": "success",
            "success": True,
            "action": "mkdir",
            "node": node,
            "canonical_path": canon_path,
            "parents": parents,
            "mode": mode,
        }
        if not getattr(args, "json_output", False):
            printer.success(f"Created directory {_fmt_display(node)}:{_fmt_display(canon_path)}")
        return payload

    def _handle_rm(self, args: Any) -> dict[str, Any]:
        node = self._resolve_single_node(args.node)
        remote_path = str(getattr(args, "remote_path", "") or "")
        recursive = bool(getattr(args, "recursive", False))
        validate_sftp_path_syntax(
            remote_path,
            allow_empty=False,
            forbid_root_or_dot=True,
            forbid_home=True,
        )

        res = self.app.services.sftp.remove(
            node,
            path=remote_path,
            recursive=recursive,
        )
        removed_path = str(res.get("removed_path") or remote_path)
        removed_count = int(res.get("removed_count", 1))
        payload = {
            "status": "success",
            "success": True,
            "action": "rm",
            "node": node,
            "removed_path": removed_path,
            "removed_count": removed_count,
            "recursive": recursive,
        }
        if not getattr(args, "json_output", False):
            printer.success(
                f"Removed {_fmt_display(node)}:{_fmt_display(removed_path)} ({removed_count} item(s))"
            )
        return payload

    def _handle_mv(self, args: Any) -> dict[str, Any]:
        node = self._resolve_single_node(args.node)
        old_path = str(getattr(args, "old_path", "") or "")
        new_path = str(getattr(args, "new_path", "") or "")
        overwrite = bool(getattr(args, "overwrite", False))
        validate_sftp_path_syntax(
            old_path,
            allow_empty=False,
            forbid_root_or_dot=True,
            forbid_home=True,
        )
        validate_sftp_path_syntax(new_path, allow_empty=False, forbid_root_or_dot=True)

        res = self.app.services.sftp.rename(
            node,
            old_path=old_path,
            new_path=new_path,
            overwrite=overwrite,
        )
        final_path = str(res.get("final_path") or new_path)
        overwritten = bool(res.get("overwritten", False))
        payload = {
            "status": "success",
            "success": True,
            "action": "mv",
            "node": node,
            "old_path": old_path,
            "final_path": final_path,
            "overwritten": overwritten,
        }
        if not getattr(args, "json_output", False):
            printer.success(
                f"Moved {_fmt_display(node)}:{_fmt_display(old_path)} -> {_fmt_display(final_path)}"
            )
        return payload
