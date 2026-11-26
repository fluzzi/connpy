"""POSIX-safe ephemeral OutputCache with head+tail truncation, query_output, and diff_outputs."""

from __future__ import annotations

import contextlib
import difflib
import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import suppress
from typing import Any

from .models import OutputConfig, validate_safe_regex

_OUTPUT_ID_RE = re.compile(r"^out_[A-Za-z0-9_-]{16,32}$", re.ASCII)
_CACHE_CAP_MARKER = "\n[CACHE_CAPPED_AT_MAX_FILE_BYTES]\n"
_DIFF_MAX_BYTES = 2_097_152
_DIFF_MAX_LINES = 2_000
_QUERY_DEADLINE_SECONDS = 0.5
_DIFF_DEADLINE_SECONDS = 0.5


class _DiffDeadline(Exception):
    """Internal exception raised when SequenceMatcher exceeds its CPU deadline."""


class _DeadlineSequenceMatcher(difflib.SequenceMatcher):
    """SequenceMatcher subclass enforcing a strict monotonic wall-clock deadline."""

    def __init__(
        self,
        isjunk: Any,
        a: list[str],
        b: list[str],
        autojunk: bool = True,
        *,
        deadline: float,
    ) -> None:
        self._deadline = deadline
        super().__init__(isjunk, a, b, autojunk=autojunk)

    def find_longest_match(
        self,
        alo: int = 0,
        ahi: int | None = None,
        blo: int = 0,
        bhi: int | None = None,
    ) -> difflib.Match:
        if time.monotonic() > self._deadline:
            raise _DiffDeadline()
        return super().find_longest_match(alo, ahi, blo, bhi)


def _format_range_unified(start: int, stop: int) -> str:
    beginning = start + 1
    length = stop - start
    if length == 1:
        return str(beginning)
    if not length:
        beginning -= 1
    return f"{beginning},{length}"


def _format_unified_diff(
    opcodes_groups: Any,
    disp_a: list[str],
    disp_b: list[str],
    label_a: str,
    label_b: str,
    deadline: float,
) -> list[str]:
    """Format grouped opcodes into unified diff lines using truncated display views."""
    diff_lines: list[str] = []
    started = False
    for group in opcodes_groups:
        if time.monotonic() > deadline:
            raise _DiffDeadline()
        if not started:
            diff_lines.append(f"--- {label_a}")
            diff_lines.append(f"+++ {label_b}")
            started = True
        first, last = group[0], group[-1]
        range_a = _format_range_unified(first[1], last[2])
        range_b = _format_range_unified(first[3], last[4])
        diff_lines.append(f"@@ -{range_a} +{range_b} @@")
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                diff_lines.extend(f" {line}" for line in disp_a[i1:i2])
            if tag in ("replace", "delete"):
                diff_lines.extend(f"-{line}" for line in disp_a[i1:i2])
            if tag in ("replace", "insert"):
                diff_lines.extend(f"+{line}" for line in disp_b[j1:j2])
    return diff_lines


def _is_strict_int(value: Any) -> bool:
    """Return True iff value is an int and not a bool subclass."""
    return isinstance(value, int) and not isinstance(value, bool)


def _normalize_target_dir(path: str) -> str:
    norm = os.path.normpath(path)
    return norm if norm else os.sep


def _verify_and_secure_dir_fd(fd: int, path_label: str) -> None:
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(f"Cache path is not a directory: {path_label}")
    if st.st_uid != os.getuid():
        raise OSError(
            f"Refusing cache directory with unexpected uid {st.st_uid} "
            f"(expected {os.getuid()}): {path_label}"
        )
    if (st.st_mode & 0o077) != 0:
        try:
            os.fchmod(fd, 0o700)
        except (AttributeError, OSError):
            os.chmod(path_label, 0o700)


class OutputCache:
    """Thread-safe ephemeral output cache with POSIX dir_fd pinning and head+tail truncation."""

    def __init__(
        self,
        config: OutputConfig,
        default_base_dir: str | None = None,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self._default_base_dir = default_base_dir
        self._clock = clock
        self._lock = threading.Lock()

        if config.cache_dir is not None:
            raw_dir = config.cache_dir
        else:
            raw_dir = os.path.join(
                os.path.realpath(tempfile.gettempdir()),
                f"connpy_mcp_cache_{os.getuid()}",
            )

        target_dir = _normalize_target_dir(raw_dir)
        if os.path.islink(target_dir):
            raise OSError(f"Refusing symlink cache directory: {target_dir}")

        os.makedirs(target_dir, mode=0o700, exist_ok=True)
        open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target_dir, open_flags)
        try:
            _verify_and_secure_dir_fd(fd, target_dir)
        finally:
            os.close(fd)

        self._target_cache_dir = target_dir
        self._real_cache_dir = os.path.realpath(target_dir)

        with self._lock, self._open_cache_dir_fd() as dir_fd:
            self._purge_unlocked(dir_fd)

    def close(self) -> None:
        """No-op lifecycle hook (OutputCache retains no persistent file descriptors)."""

    @contextlib.contextmanager
    def _open_cache_dir_fd(self) -> Iterator[int]:
        """Open and verify ownership/permissions on the cache directory fd per operation."""
        open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        if os.path.islink(self._real_cache_dir):
            raise OSError(f"Refusing symlink cache directory: {self._real_cache_dir}")
        try:
            dir_fd = os.open(self._real_cache_dir, open_flags)
        except FileNotFoundError:
            if os.path.islink(self._target_cache_dir):
                raise OSError(f"Refusing symlink cache directory: {self._target_cache_dir}") from None
            os.makedirs(self._target_cache_dir, mode=0o700, exist_ok=True)
            real_dir = os.path.realpath(self._target_cache_dir)
            if os.path.islink(real_dir):
                raise OSError(f"Refusing symlink cache directory: {real_dir}") from None
            self._real_cache_dir = real_dir
            dir_fd = os.open(self._real_cache_dir, open_flags)

        try:
            _verify_and_secure_dir_fd(dir_fd, self._real_cache_dir)
            yield dir_fd
        finally:
            os.close(dir_fd)

    @staticmethod
    def _write_atomic_dir_fd(dir_fd: int, final_name: str, data_bytes: bytes) -> None:
        tmp_name = f"{final_name}.part.{secrets.token_hex(6)}"
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp_name, open_flags, 0o600, dir_fd=dir_fd)
        try:
            with os.fdopen(fd, "wb") as fp:
                fp.write(data_bytes)
                fp.flush()
                with suppress(AttributeError, OSError):
                    os.fchmod(fp.fileno(), 0o600)
                os.fsync(fp.fileno())
            os.replace(tmp_name, final_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            with suppress(OSError):
                os.unlink(tmp_name, dir_fd=dir_fd)
            raise

    @staticmethod
    def _read_meta_dir_fd(dir_fd: int, output_id: str) -> dict[str, Any] | None:
        meta_name = f"{output_id}.meta.json"
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(meta_name, open_flags, dir_fd=dir_fd)
        except OSError:
            return None
        try:
            with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fp:
                data = json.load(fp)
            return data if isinstance(data, dict) else None
        except (OSError, ValueError, TypeError):
            return None

    def _purge_unlocked(self, dir_fd: int, *, preserve_id: str | None = None) -> None:
        """Remove orphan .part files, expired TTL entries, and oldest entries over quota."""
        now = float(self._clock())
        txt_entries: list[tuple[str, float, int]] = []
        meta_ids: set[str] = set()
        live_ids: set[str] = set()
        total_bytes = 0

        with os.scandir(dir_fd) as it:
            for entry in it:
                name = entry.name
                try:
                    st = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue

                if stat.S_ISLNK(st.st_mode):
                    continue

                if name.startswith("out_") and (
                    ".txt.part." in name or ".meta.json.part." in name
                ):
                    if (now - st.st_mtime) > 60:
                        with suppress(FileNotFoundError, OSError):
                            os.unlink(name, dir_fd=dir_fd)
                    continue

                if name.endswith(".txt"):
                    oid = name[:-4]
                    if not _OUTPUT_ID_RE.fullmatch(oid):
                        continue
                    meta = self._read_meta_dir_fd(dir_fd, oid)
                    created_at = st.st_mtime
                    if meta is not None and isinstance(meta.get("created_at"), (int, float)):
                        created_at = float(meta["created_at"])

                    if oid != preserve_id and (now - created_at) > self.config.cache_ttl_seconds:
                        with suppress(FileNotFoundError, OSError):
                            os.unlink(name, dir_fd=dir_fd)
                        with suppress(FileNotFoundError, OSError):
                            os.unlink(f"{oid}.meta.json", dir_fd=dir_fd)
                        continue

                    live_ids.add(oid)
                    meta_size = 0
                    with suppress(FileNotFoundError, OSError):
                        meta_st = os.stat(
                            f"{oid}.meta.json",
                            dir_fd=dir_fd,
                            follow_symlinks=False,
                        )
                        meta_size = int(meta_st.st_size)
                    entry_bytes = int(st.st_size) + meta_size
                    total_bytes += entry_bytes
                    if oid != preserve_id:
                        txt_entries.append((oid, created_at, entry_bytes))
                elif name.endswith(".meta.json"):
                    oid = name[:-10]
                    if _OUTPUT_ID_RE.fullmatch(oid):
                        meta_ids.add(oid)

        for orphan_oid in meta_ids - live_ids:
            if orphan_oid != preserve_id:
                with suppress(FileNotFoundError, OSError):
                    os.unlink(f"{orphan_oid}.meta.json", dir_fd=dir_fd)

        if total_bytes > self.config.max_total_cache_bytes:
            txt_entries.sort(key=lambda item: item[1])
            for oid, _, entry_bytes in txt_entries:
                if total_bytes <= self.config.max_total_cache_bytes:
                    break
                with suppress(FileNotFoundError, OSError):
                    os.unlink(f"{oid}.txt", dir_fd=dir_fd)
                with suppress(FileNotFoundError, OSError):
                    os.unlink(f"{oid}.meta.json", dir_fd=dir_fd)
                total_bytes -= entry_bytes

    def store_and_format(
        self,
        text: str,
        *,
        max_inline_chars: int,
        node_name: str = "",
        principal_id: str | None = None,
        context_name: str | None = None,
        orig_total_chars: int | None = None,
        orig_total_lines: int | None = None,
        pre_capped: bool = False,
    ) -> dict[str, Any]:
        """Persist redacted output atomically and produce bounded head+tail inline text."""
        total_chars = orig_total_chars if orig_total_chars is not None else len(text)
        total_lines = orig_total_lines if orig_total_lines is not None else len(text.splitlines())

        disk_text = text
        byte_capped = False
        if not pre_capped:
            encoded = disk_text.encode("utf-8", errors="replace")
            if len(encoded) > self.config.max_file_bytes:
                byte_capped = True
                marker_bytes = len(_CACHE_CAP_MARKER.encode("utf-8"))
                budget = max(0, self.config.max_file_bytes - marker_bytes)
                chunk = encoded[:budget]
                nl_idx = chunk.rfind(b"\n")
                if nl_idx != -1:
                    disk_text = chunk[:nl_idx].decode("utf-8", errors="replace") + _CACHE_CAP_MARKER
                else:
                    disk_text = chunk.decode("utf-8", errors="ignore") + _CACHE_CAP_MARKER

        output_id: str | None = None
        cached_truncated = False
        cached_total_lines: int | None = None

        try:
            oid = f"out_{secrets.token_urlsafe(16)}"
            cached_trunc = bool(pre_capped or byte_capped)
            cached_lines = len(disk_text.splitlines())
            meta = {
                "output_id": oid,
                "principal_id": principal_id,
                "context_name": context_name,
                "nodes": [node_name] if node_name else [],
                "created_at": float(self._clock()),
                "cached_truncated": cached_trunc,
                "cached_total_lines": cached_lines,
            }
            txt_bytes = disk_text.encode("utf-8", errors="replace")
            meta_bytes = json.dumps(meta, ensure_ascii=False, indent=2).encode("utf-8")

            with self._lock, self._open_cache_dir_fd() as dir_fd:
                self._write_atomic_dir_fd(dir_fd, f"{oid}.txt", txt_bytes)
                self._write_atomic_dir_fd(dir_fd, f"{oid}.meta.json", meta_bytes)
                self._purge_unlocked(dir_fd, preserve_id=oid)

            output_id = oid
            cached_truncated = cached_trunc
            cached_total_lines = cached_lines
        except OSError:
            output_id = None
            cached_truncated = False
            cached_total_lines = None

        if output_id is not None:
            marker_tpl = (
                "\n... [TRUNCATED: {omitted} chars omitted | total_lines={lines} | "
                "output_id={oid} | use query_output()] ...\n"
            )
        else:
            marker_tpl = (
                "\n... [TRUNCATED: {omitted} chars omitted | total_lines={lines} | "
                "cache_unavailable] ...\n"
            )

        # Branch A: Fits inline and was not pre-capped
        if len(text) <= max_inline_chars and not pre_capped:
            return {
                "output_id": output_id,
                "inline_text": text,
                "total_chars": total_chars,
                "total_lines": total_lines,
                "truncated": False,
                "cached_truncated": cached_truncated,
                "cached_total_lines": cached_total_lines,
            }

        # Branch B: Pre-capped text fits inline with cap marker without trimming or duplicating
        if pre_capped and len(text) <= max_inline_chars:
            omitted_b = max(0, total_chars - len(text))
            cap_marker = marker_tpl.format(omitted=omitted_b, lines=total_lines, oid=output_id)
            if len(text) + len(cap_marker) <= max_inline_chars:
                return {
                    "output_id": output_id,
                    "inline_text": text + cap_marker,
                    "total_chars": total_chars,
                    "total_lines": total_lines,
                    "truncated": True,
                    "cached_truncated": cached_truncated,
                    "cached_total_lines": cached_total_lines,
                }

        # Branch C: Head + tail truncation (75% head / 25% tail)
        marker_0 = marker_tpl.format(omitted=total_chars, lines=total_lines, oid=output_id)
        avail_0 = min(len(text), max(0, max_inline_chars - len(marker_0)))
        omitted_1 = max(0, total_chars - avail_0)
        marker = marker_tpl.format(omitted=omitted_1, lines=total_lines, oid=output_id)

        if max_inline_chars < len(marker):
            inline_text = marker[:max_inline_chars]
        else:
            avail = min(len(text), max(0, max_inline_chars - len(marker)))
            if avail >= len(text):
                inline_text = text + marker
            else:
                head_len = int(avail * 0.75)
                tail_len = avail - head_len
                omitted_2 = max(0, total_chars - (head_len + tail_len))
                marker_2 = marker_tpl.format(omitted=omitted_2, lines=total_lines, oid=output_id)
                if len(marker_2) != len(marker):
                    marker = marker_2
                    if max_inline_chars < len(marker):
                        inline_text = marker[:max_inline_chars]
                    else:
                        avail = min(len(text), max(0, max_inline_chars - len(marker)))
                        head_len = min(head_len, avail)
                        tail_len = max(0, min(len(text) - head_len, avail - head_len))
                        tail_part = text[-tail_len:] if tail_len > 0 else ""
                        inline_text = text[:head_len] + marker + tail_part
                else:
                    tail_part = text[-tail_len:] if tail_len > 0 else ""
                    inline_text = text[:head_len] + marker + tail_part

        return {
            "output_id": output_id,
            "inline_text": inline_text,
            "total_chars": total_chars,
            "total_lines": total_lines,
            "truncated": True,
            "cached_truncated": cached_truncated,
            "cached_total_lines": cached_total_lines,
        }

    def _read_cached_text_unlocked(
        self,
        dir_fd: int,
        output_id: str,
        *,
        max_bytes: int | None = None,
    ) -> tuple[str | None, bool, str | None]:
        """Read cached text and cached_truncated flag verifying existence, TTL, and size."""
        txt_name = f"{output_id}.txt"
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(txt_name, open_flags, dir_fd=dir_fd)
        except OSError:
            return None, False, "Output not found or expired"

        try:
            st = os.fstat(fd)
            if max_bytes is not None and st.st_size > max_bytes:
                return (
                    None,
                    False,
                    "Output exceeds diff limits (max 2000 lines / 2 MiB); use query_output instead",
                )
            meta = self._read_meta_dir_fd(dir_fd, output_id)
            created_at = st.st_mtime
            cached_truncated = False
            if meta is not None:
                if isinstance(meta.get("created_at"), (int, float)):
                    created_at = float(meta["created_at"])
                cached_truncated = bool(meta.get("cached_truncated", False))

            now = float(self._clock())
            if (now - created_at) > self.config.cache_ttl_seconds:
                with suppress(FileNotFoundError, OSError):
                    os.unlink(txt_name, dir_fd=dir_fd)
                with suppress(FileNotFoundError, OSError):
                    os.unlink(f"{output_id}.meta.json", dir_fd=dir_fd)
                return None, False, "Output not found or expired"

            with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fp:
                fd = -1
                return fp.read(), cached_truncated, None
        finally:
            if fd != -1:
                with suppress(OSError):
                    os.close(fd)

    def query_output(
        self,
        output_id: str,
        grep: str | None = None,
        ignore_case: bool = True,
        invert_match: bool = False,
        fixed_strings: bool = False,
        start_line: int = 1,
        max_lines: int = 200,
        max_chars: int | None = None,
    ) -> dict[str, Any]:
        """Search and paginate a cached execution output within strict time and char budgets."""
        if not isinstance(output_id, str) or not _OUTPUT_ID_RE.fullmatch(output_id):
            return {"success": False, "error": "Invalid output_id"}
        if not _is_strict_int(start_line) or start_line < 1:
            return {"success": False, "error": "start_line must be an integer >= 1"}
        if not _is_strict_int(max_lines) or max_lines < 1:
            return {"success": False, "error": "max_lines must be an integer >= 1"}
        eff_max_lines = min(max_lines, 1000)

        for flag_name, flag_val in (
            ("ignore_case", ignore_case),
            ("invert_match", invert_match),
            ("fixed_strings", fixed_strings),
        ):
            if not isinstance(flag_val, bool):
                return {"success": False, "error": f"{flag_name} must be a boolean"}

        if max_chars is None:
            eff_max_chars = min(262_144, self.config.max_inline_chars)
        elif not _is_strict_int(max_chars) or max_chars < 1:
            return {"success": False, "error": "max_chars must be an integer >= 1"}
        else:
            eff_max_chars = max(512, min(max_chars, 262_144))

        compiled_re: re.Pattern[str] | None = None
        needle = ""
        has_grep = grep is not None and grep != ""
        if has_grep:
            if not isinstance(grep, str):
                return {"success": False, "error": "grep must be a string"}
            if fixed_strings:
                needle = grep.lower() if ignore_case else grep
            else:
                try:
                    rx_flags = re.IGNORECASE if ignore_case else 0
                    compiled_re = validate_safe_regex(grep, flags=rx_flags)
                except ValueError as exc:
                    return {"success": False, "error": str(exc)}

        try:
            with self._lock, self._open_cache_dir_fd() as dir_fd:
                raw_text, cached_truncated, err = self._read_cached_text_unlocked(dir_fd, output_id)
        except OSError:
            return {"success": False, "error": "Output not found or expired"}

        if err is not None or raw_text is None:
            return {"success": False, "error": err or "Output not found or expired"}

        all_lines = raw_text.splitlines()
        total_lines = len(all_lines)
        t0 = time.monotonic()

        all_matches: list[dict[str, Any]] = []
        matching_from_start: list[dict[str, Any]] = []

        for line_no, raw_line in enumerate(all_lines, start=1):
            if (time.monotonic() - t0) > _QUERY_DEADLINE_SECONDS:
                return {"success": False, "error": "query_output timed out"}
            line_truncated = len(raw_line) > 4096
            line_window = raw_line[:4096]
            if has_grep:
                if fixed_strings:
                    haystack = line_window.lower() if ignore_case else line_window
                    matched = needle in haystack
                else:
                    assert compiled_re is not None
                    matched = compiled_re.search(line_window) is not None
                if invert_match:
                    matched = not matched
            else:
                matched = True

            if matched:
                entry = {
                    "line": line_no,
                    "text": line_window,
                    "line_truncated": line_truncated,
                }
                all_matches.append(entry)
                if line_no >= start_line:
                    matching_from_start.append(entry)

        matched_lines = len(all_matches)
        returned: list[dict[str, Any]] = []
        used_chars = 0

        for item in matching_from_start[:eff_max_lines]:
            formatted = f"{item['line']}: {item['text']}"
            if not returned and len(formatted) > eff_max_chars:
                prefix = f"{item['line']}: "
                avail_txt = max(0, eff_max_chars - len(prefix))
                trimmed = {
                    "line": item["line"],
                    "text": item["text"][:avail_txt],
                    "line_truncated": True,
                }
                returned.append(trimmed)
                break
            add_len = len(formatted) if not returned else len(formatted) + 1
            if (used_chars + add_len) > eff_max_chars:
                break
            returned.append(item)
            used_chars += add_len

        returned_count = len(returned)
        has_more = returned_count < len(matching_from_start)
        next_start_line = (returned[-1]["line"] + 1) if (has_more and returned) else None
        content = "\n".join(f"{it['line']}: {it['text']}" for it in returned)

        return {
            "success": True,
            "output_id": output_id,
            "total_lines": total_lines,
            "matched_lines": matched_lines,
            "returned_count": returned_count,
            "start_line": start_line,
            "has_more": has_more,
            "next_start_line": next_start_line,
            "cached_truncated": cached_truncated,
            "lines": returned,
            "content": content,
        }

    def diff_outputs(
        self,
        output_id_a: str,
        output_id_b: str,
        context_lines: int = 3,
        max_lines: int = 200,
    ) -> dict[str, Any]:
        """Compute a bounded unified diff between two cached execution outputs."""
        if (
            not isinstance(output_id_a, str)
            or not _OUTPUT_ID_RE.fullmatch(output_id_a)
            or not isinstance(output_id_b, str)
            or not _OUTPUT_ID_RE.fullmatch(output_id_b)
        ):
            return {"success": False, "error": "Invalid output_id"}
        if not _is_strict_int(context_lines) or context_lines < 0 or context_lines > 20:
            return {"success": False, "error": "context_lines must be an integer in [0, 20]"}
        if not _is_strict_int(max_lines) or max_lines < 1:
            return {"success": False, "error": "max_lines must be an integer >= 1"}
        eff_max_lines = min(max_lines, 1000)

        try:
            with self._lock, self._open_cache_dir_fd() as dir_fd:
                raw_a, _, err_a = self._read_cached_text_unlocked(
                    dir_fd, output_id_a, max_bytes=_DIFF_MAX_BYTES
                )
                if err_a is not None or raw_a is None:
                    return {"success": False, "error": err_a or "Output not found or expired"}
                raw_b, _, err_b = self._read_cached_text_unlocked(
                    dir_fd, output_id_b, max_bytes=_DIFF_MAX_BYTES
                )
                if err_b is not None or raw_b is None:
                    return {"success": False, "error": err_b or "Output not found or expired"}
        except OSError:
            return {"success": False, "error": "Output not found or expired"}

        raw_lines_a = raw_a.splitlines()
        raw_lines_b = raw_b.splitlines()
        if len(raw_lines_a) > _DIFF_MAX_LINES or len(raw_lines_b) > _DIFF_MAX_LINES:
            return {
                "success": False,
                "error": "Output exceeds diff limits (max 2000 lines / 2 MiB); use query_output instead",
            }

        if raw_a == raw_b or raw_lines_a == raw_lines_b:
            return {
                "success": True,
                "output_id_a": output_id_a,
                "output_id_b": output_id_b,
                "identical": True,
                "total_diff_lines": 0,
                "truncated": False,
                "lines_truncated": False,
                "diff": "",
            }

        lines_truncated = any(len(ln) > 4096 for ln in raw_lines_a) or any(
            len(ln) > 4096 for ln in raw_lines_b
        )
        disp_a = [ln[:4096] for ln in raw_lines_a]
        disp_b = [ln[:4096] for ln in raw_lines_b]

        def _line_key(line: str) -> str:
            if len(line) <= 4096:
                return line
            digest = hashlib.sha256(line.encode("utf-8", errors="replace")).hexdigest()
            return f"{line[:4096]}\x00{digest}"

        keys_a = [_line_key(ln) for ln in raw_lines_a]
        keys_b = [_line_key(ln) for ln in raw_lines_b]

        deadline = time.monotonic() + _DIFF_DEADLINE_SECONDS
        try:
            matcher = _DeadlineSequenceMatcher(
                None,
                keys_a,
                keys_b,
                autojunk=True,
                deadline=deadline,
            )
            diff_lines = _format_unified_diff(
                matcher.get_grouped_opcodes(context_lines),
                disp_a,
                disp_b,
                output_id_a,
                output_id_b,
                deadline,
            )
        except _DiffDeadline:
            return {"success": False, "error": "Diff computation timed out"}

        return {
            "success": True,
            "output_id_a": output_id_a,
            "output_id_b": output_id_b,
            "identical": False,
            "total_diff_lines": len(diff_lines),
            "truncated": len(diff_lines) > eff_max_lines,
            "lines_truncated": lines_truncated,
            "diff": "\n".join(diff_lines[:eff_max_lines]),
        }
