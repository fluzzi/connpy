"""POSIX-safe, redacted JSONL audit logger with stderr K8s sink and 64 KiB valid-JSON cap."""

from __future__ import annotations

import contextlib
import json
import os
import stat
import tempfile
import threading
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

from connpy import printer
from connpy.auth_utils import mask_node_secrets, sanitize_log_message

from .redactor import redact_output

MAX_AUDIT_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_AUDIT_RECORD_BYTES = 65_536  # 64 KiB


def _utc_iso_ms() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _reject_symlink_ancestors(target_dir: str) -> None:
    """Reject any symlink component along target_dir from filesystem root downward."""
    abs_dir = os.path.abspath(target_dir)
    if abs_dir == os.sep:
        return
    parts = [p for p in abs_dir.split(os.sep) if p]
    cur = os.sep
    for part in parts:
        cur = os.path.join(cur, part)
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise OSError(f"Refusing symlink in audit log path: {cur}")


def _verify_and_secure_audit_dir_fd(dir_fd: int, path_label: str) -> None:
    st = os.fstat(dir_fd)
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(f"Audit log directory is not a directory: {path_label}")
    uid = os.getuid()
    if st.st_uid not in (uid, 0):
        raise OSError(
            f"Refusing audit directory with unexpected uid {st.st_uid} (expected {uid}): {path_label}"
        )
    if st.st_uid == uid:
        if (st.st_mode & 0o077) != 0:
            try:
                os.fchmod(dir_fd, 0o700)
            except (AttributeError, OSError):
                os.chmod(path_label, 0o700)
    elif (st.st_mode & 0o002) != 0:
        raise OSError(f"Refusing world-writable root audit directory: {path_label}")


def _scrub_value(
    value: Any,
    *,
    known_secrets: Iterable[str] = (),
) -> Any:
    masked = mask_node_secrets(value)

    def _walk(item: Any) -> Any:
        if isinstance(item, str):
            redacted, _ = redact_output(item, known_secrets=known_secrets, enabled=True)
            return sanitize_log_message(redacted, secrets=known_secrets)
        if isinstance(item, list):
            return [_walk(v) for v in item]
        if isinstance(item, tuple):
            return [_walk(v) for v in item]
        if isinstance(item, dict):
            return {str(k): _walk(v) for k, v in item.items()}
        return item

    return _walk(masked)


def _trim_utf8_str(text: str, max_bytes: int) -> str:
    if max_bytes <= 0:
        return ""
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return text
    suffix = "..."
    budget = max(0, max_bytes - len(suffix))
    trimmed = raw[:budget].decode("utf-8", errors="ignore")
    return trimmed + suffix if budget > 0 else ""


def _encode_capped_record(
    record: dict[str, Any],
    max_bytes: int = MAX_AUDIT_RECORD_BYTES,
) -> bytes:
    """Serialize record into a valid compact JSONL line <= max_bytes UTF-8 bytes."""
    encoded = (
        json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
    ).encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return encoded

    work = dict(record)
    work["record_truncated"] = True

    cmd_cap = max(1, len(work.get("commands") or []))
    tgt_cap = max(1, len(work.get("targets") or []))
    oid_cap = max(1, len(work.get("output_ids") or []))
    str_cap = 2048

    for _ in range(16):
        if isinstance(work.get("commands"), list):
            work["commands"] = [
                _trim_utf8_str(str(c), str_cap) for c in work["commands"][:cmd_cap]
            ]
        if isinstance(work.get("targets"), list):
            work["targets"] = [
                _trim_utf8_str(str(t), str_cap) for t in work["targets"][:tgt_cap]
            ]
        if isinstance(work.get("output_ids"), list):
            work["output_ids"] = [
                _trim_utf8_str(str(o), min(str_cap, 128)) for o in work["output_ids"][:oid_cap]
            ]
        if isinstance(work.get("reason"), str):
            work["reason"] = _trim_utf8_str(work["reason"], str_cap)

        encoded = (
            json.dumps(work, ensure_ascii=False, separators=(",", ":")) + "\n"
        ).encode("utf-8", errors="replace")
        if len(encoded) <= max_bytes:
            return encoded

        cmd_cap = max(0, cmd_cap // 2)
        tgt_cap = max(0, tgt_cap // 2)
        oid_cap = max(0, oid_cap // 2)
        str_cap = max(32, str_cap // 2)

    work["commands"] = []
    work["targets"] = []
    work["output_ids"] = []
    work["reason"] = _trim_utf8_str(str(work.get("reason", "")), 256)
    encoded = (
        json.dumps(work, ensure_ascii=False, separators=(",", ":")) + "\n"
    ).encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return encoded

    minimal = {
        "ts": work.get("ts", ""),
        "event_type": str(work.get("event_type", "error"))[:32],
        "tool": str(work.get("tool", ""))[:64],
        "decision": str(work.get("decision", "error"))[:32],
        "status": str(work.get("status", "error"))[:32],
        "record_truncated": True,
    }
    return (
        json.dumps(minimal, ensure_ascii=False, separators=(",", ":")) + "\n"
    ).encode("utf-8", errors="replace")


class AuditLogger:
    """Thread-safe JSONL audit trail supporting private POSIX dirs and K8s stderr sink."""

    def __init__(
        self,
        *,
        audit_log_path: str | None = None,
        fail_closed: bool = False,
        max_file_bytes: int = MAX_AUDIT_FILE_BYTES,
    ) -> None:
        self._lock = threading.Lock()
        self.fail_closed = bool(fail_closed)
        self.max_file_bytes = max(1024, int(max_file_bytes))
        self.writable = False

        raw = str(audit_log_path).strip() if audit_log_path is not None else ""
        if raw.lower() == "stderr":
            self.is_stderr = True
            self.path = "stderr"
            self.writable = True
        else:
            self.is_stderr = False
            if not raw:
                default_dir = os.path.join(
                    os.path.realpath(tempfile.gettempdir()),
                    f"connpy_mcp_audit_{os.getuid()}",
                )
                self.path = os.path.join(default_dir, "audit.jsonl")
            else:
                self.path = os.path.abspath(raw)

    @contextlib.contextmanager
    def _open_verified_dir_fd(self):
        target_dir = os.path.dirname(self.path)
        _reject_symlink_ancestors(target_dir)
        os.makedirs(target_dir, mode=0o700, exist_ok=True)
        _reject_symlink_ancestors(target_dir)
        open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        dir_fd = os.open(target_dir, open_flags)
        try:
            _verify_and_secure_audit_dir_fd(dir_fd, target_dir)
            yield dir_fd
        finally:
            os.close(dir_fd)

    def _open_verified_leaf_fd(self, dir_fd: int, leaf_name: str) -> int:
        open_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_APPEND
            | getattr(os, "O_NOFOLLOW", 0)
        )
        fd = os.open(leaf_name, open_flags, 0o600, dir_fd=dir_fd)
        fd_owned = True
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(f"Audit log leaf is not a regular file: {self.path}")
            if st.st_uid != os.getuid():
                raise OSError(
                    f"Refusing audit log file with unexpected uid {st.st_uid}: {self.path}"
                )
            if (st.st_mode & 0o077) != 0:
                try:
                    os.fchmod(fd, 0o600)
                except (AttributeError, OSError):
                    os.chmod(self.path, 0o600)
            fd_owned = False
            return fd
        finally:
            if fd_owned:
                with contextlib.suppress(OSError):
                    os.close(fd)

    def verify_writable(self) -> bool:
        """Verify that the audit sink can be safely opened for appending."""
        if self.is_stderr:
            self.writable = True
            return True

        with self._lock:
            try:
                leaf_name = os.path.basename(self.path)
                if not leaf_name:
                    raise OSError(f"Invalid audit log file path: {self.path}")
                with self._open_verified_dir_fd() as dir_fd:
                    fd = self._open_verified_leaf_fd(dir_fd, leaf_name)
                    os.close(fd)
                self.writable = True
                return True
            except OSError:
                self.writable = False
                raise

    def log(
        self,
        *,
        event_type: str,
        tool: str,
        decision: str,
        reason: str = "",
        policy_mode: str = "native_2axis",
        policy_hash: str = "",
        device_mode: str = "readonly",
        inventory_mode: str = "readonly",
        inventory_hash: str = "",
        revision: int = 0,
        stale: bool = False,
        targets: Iterable[str] = (),
        commands: Iterable[str] = (),
        status: str = "success",
        duration_ms: int = 0,
        output_ids: Iterable[str] = (),
        proposal_id: str | None = None,
        decided_by: str | None = None,
        known_secrets: Iterable[str] = (),
        confirm_authorized: bool | None = None,
        confirmations_sent: int | None = None,
    ) -> None:
        """Scrub, cap to 64 KiB valid JSON, and append one JSONL audit event."""
        secrets_list = [s for s in known_secrets if isinstance(s, str) and s]
        record: dict[str, Any] = {
            "ts": _utc_iso_ms(),
            "event_type": str(event_type),
            "tool": str(tool),
            "decision": str(decision),
            "reason": _scrub_value(str(reason or ""), known_secrets=secrets_list),
            "policy_mode": str(policy_mode),
            "policy_hash": str(policy_hash),
            "device_mode": str(device_mode),
            "inventory_mode": str(inventory_mode),
            "inventory_hash": str(inventory_hash),
            "revision": int(revision),
            "stale": bool(stale),
            "targets": _scrub_value(list(targets), known_secrets=secrets_list),
            "commands": _scrub_value(list(commands), known_secrets=secrets_list),
            "status": str(status),
            "duration_ms": max(0, int(duration_ms)),
            "output_ids": _scrub_value(list(output_ids), known_secrets=secrets_list),
            "proposal_id": _scrub_value(proposal_id, known_secrets=secrets_list)
            if proposal_id is not None
            else None,
            "decided_by": _scrub_value(decided_by, known_secrets=secrets_list)
            if decided_by is not None
            else None,
            "record_truncated": False,
        }
        if confirm_authorized is not None:
            record["confirm_authorized"] = bool(confirm_authorized)
        if confirmations_sent is not None:
            record["confirmations_sent"] = max(0, int(confirmations_sent))
        line_bytes = _encode_capped_record(record, MAX_AUDIT_RECORD_BYTES)

        if self.is_stderr:
            line_text = line_bytes.decode("utf-8", errors="replace")
            with self._lock:
                stream = printer.get_original_stderr()
                buf = getattr(stream, "buffer", None)
                if buf is not None:
                    buf.write(line_bytes)
                    buf.flush()
                else:
                    stream.write(line_text)
                    stream.flush()
            self.writable = True
            return

        with self._lock:
            leaf_name = os.path.basename(self.path)
            try:
                with self._open_verified_dir_fd() as dir_fd:
                    try:
                        cur_st = os.stat(leaf_name, dir_fd=dir_fd, follow_symlinks=False)
                        if stat.S_ISLNK(cur_st.st_mode):
                            raise OSError(f"Refusing symlink audit log leaf: {self.path}")
                        if cur_st.st_size >= self.max_file_bytes:
                            rot_name = f"{leaf_name}.1"
                            with contextlib.suppress(FileNotFoundError):
                                rot_st = os.stat(rot_name, dir_fd=dir_fd, follow_symlinks=False)
                                if stat.S_ISLNK(rot_st.st_mode):
                                    raise OSError(
                                        f"Refusing symlink audit rotation target: {rot_name}"
                                    )
                            os.replace(
                                leaf_name,
                                rot_name,
                                src_dir_fd=dir_fd,
                                dst_dir_fd=dir_fd,
                            )
                    except FileNotFoundError:
                        pass

                    fd = self._open_verified_leaf_fd(dir_fd, leaf_name)
                    with os.fdopen(fd, "ab", closefd=True) as fp:
                        fp.write(line_bytes)
                        fp.flush()
                self.writable = True
            except OSError:
                self.writable = False
                raise
