from __future__ import annotations

import asyncio
import codecs
import contextlib
import datetime
import errno
import fcntl
import os
import re
import sys
import termios
import time
import tty
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from prompt_toolkit import PromptSession
from prompt_toolkit.filters import has_completions
from prompt_toolkit.formatted_text import HTML
from prompt_toolkit.history import InMemoryHistory
from prompt_toolkit.key_binding import KeyBindings
from rich.console import Console
from rich.panel import Panel

from connpy.utils import log_cleaner

from ..printer import connpy_theme
from .hud_mux import display_width, sanitize_hud_text, truncate_to_width

_UTC = datetime.timezone.utc  # noqa: UP017

_SLASH_COMMANDS: tuple[str, ...] = (
    "/os",
    "/prompt",
    "/architect",
    "/engineer",
    "/trust",
    "/untrust",
    "/memorize",
    "/clear",
    "/mission",
    "/cancel",
)
_SPINNER_FRAMES: tuple[str, ...] = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
_POSIX_OS_NAMES: frozenset[str] = frozenset({
    "linux",
    "ubuntu",
    "debian",
    "alpine",
    "rhel",
    "centos",
    "fedora",
    "arch",
    "macos",
    "darwin",
    "unix",
    "posix",
    "bash",
    "zsh",
    "sh",
})
_BRACKETED_PASTE_START = b"\x1b[200~"
_BRACKETED_PASTE_END = b"\x1b[201~"
_HUD_BG_SGR = "\x1b[48;5;236m"
_HUD_BCE_TAIL = b"\x1b[48;5;236m\x1b[K\x1b[0m"
_ESC_SEQ_TIMEOUT_SECONDS = 0.025


def count_captured_command_blocks(
    blocks: list | None,
    raw_bytes: bytes | None = None,
) -> int:
    """Count authoritative VALID_CMD context blocks excluding the live current prompt."""
    if not blocks:
        return 0
    if raw_bytes is not None:
        last_nl = raw_bytes.rfind(b"\n")
        cur_prompt_pos = (last_nl + 1) if last_nl != -1 else 0
        count = 0
        for block in blocks:
            try:
                start_pos = int(block[0])
                end_pos = int(block[1])
                label = str(block[2])
            except (IndexError, TypeError, ValueError):
                continue
            if start_pos < cur_prompt_pos or (
                start_pos == cur_prompt_pos
                and end_pos == cur_prompt_pos
                and label != "CURRENT CONTEXT"
            ):
                count += 1
        return count
    return max(0, len(blocks) - 1)


def format_insert_without_enter(
    commands: list[str] | None,
    node_info: dict | None = None,
) -> tuple[str, str]:
    """Return (single_line_cmd_without_cr_lf, transient_note) for [i] insert-without-enter."""
    clean = [
        str(c).replace("\r", "").replace("\n", "").strip()
        for c in (commands or [])
        if str(c).replace("\r", "").replace("\n", "").strip()
    ]
    if not clean:
        return "", ""
    if len(clean) == 1:
        return clean[0], ""
    info = node_info if isinstance(node_info, dict) else {}
    proto = str(info.get("protocol") or "").strip().lower()
    os_name = str(info.get("os") or "").strip().lower()
    os_tokens = {tok for tok in re.split(r"[^a-z0-9]+", os_name) if tok}
    if proto == "local" or bool(os_tokens & _POSIX_OS_NAMES):
        return " && ".join(clean), ""
    return clean[0], f"✓ Inserted 1/{len(clean)} commands (use [e] for multi-line)"


@dataclass(frozen=True)
class KeyEvent:
    kind: str
    text: str = ""


class AsyncRawStdinReader:
    """Single turn-scoped raw-TTY asyncio stdin reader with incremental UTF-8 and EOF guard."""

    def __init__(
        self,
        stdin_fd: int,
        loop: asyncio.AbstractEventLoop | None = None,
        *,
        esc_timeout: float = _ESC_SEQ_TIMEOUT_SECONDS,
    ) -> None:
        self.stdin_fd = stdin_fd
        self._loop = loop
        self._esc_timeout = esc_timeout
        self._queue: asyncio.Queue[bytes] = asyncio.Queue()
        self._pending_buf = bytearray()
        self._unconsumed_events: deque[KeyEvent] = deque()
        self._utf8_decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._reader_attached = False
        self._eof = False
        self._orig_fl: int | None = None
        self._orig_termios: list | None = None

    def __enter__(self) -> AsyncRawStdinReader:  # noqa: PYI034
        if self._loop is None:
            self._loop = asyncio.get_running_loop()
        with contextlib.suppress(OSError, ValueError):
            self._orig_fl = fcntl.fcntl(self.stdin_fd, fcntl.F_GETFL)
            fcntl.fcntl(self.stdin_fd, fcntl.F_SETFL, self._orig_fl | os.O_NONBLOCK)
        is_tty = False
        with contextlib.suppress(OSError, ValueError):
            is_tty = os.isatty(self.stdin_fd)
        if is_tty:
            with contextlib.suppress(OSError, termios.error, ValueError):
                self._orig_termios = termios.tcgetattr(self.stdin_fd)
                tty.setraw(self.stdin_fd, when=termios.TCSANOW)
        self._loop.add_reader(self.stdin_fd, self._on_read_ready)
        self._reader_attached = True
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def close(self) -> None:
        if self._reader_attached and self._loop is not None:
            with contextlib.suppress(Exception):
                self._loop.remove_reader(self.stdin_fd)
            self._reader_attached = False
        if self._orig_fl is not None:
            with contextlib.suppress(OSError, ValueError):
                fcntl.fcntl(self.stdin_fd, fcntl.F_SETFL, self._orig_fl)
            self._orig_fl = None
        if self._orig_termios is not None:
            with contextlib.suppress(OSError, termios.error, ValueError):
                termios.tcsetattr(self.stdin_fd, termios.TCSANOW, self._orig_termios)
            self._orig_termios = None

    def _detach_reader_eof(self) -> None:
        self._eof = True
        if self._reader_attached and self._loop is not None:
            with contextlib.suppress(Exception):
                self._loop.remove_reader(self.stdin_fd)
            self._reader_attached = False

    def _on_read_ready(self) -> None:
        try:
            data = os.read(self.stdin_fd, 1024)
        except BlockingIOError:
            return
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                return
            data = b""
        if not data:
            self._detach_reader_eof()
            self._queue.put_nowait(b"")
            return
        self._queue.put_nowait(data)

    def _drain_queue_nowait(self) -> None:
        while True:
            try:
                chunk = self._queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            if not chunk:
                self._eof = True
            else:
                self._pending_buf.extend(chunk)

    @staticmethod
    def _classify_esc_sequence(seq: bytes) -> KeyEvent | None:
        exact: dict[bytes, str] = {
            b"\x1b\r": "newline",
            b"\x1b\n": "newline",
            b"\x1b[13u": "enter",
            b"\x1b[13;1u": "enter",
            b"\x1b[10;5u": "newline",
            b"\x1b[13;2u": "newline",
            b"\x1b[27u": "escape",
            b"\x1b[27;1u": "escape",
            b"\x1b[9u": "tab",
            b"\x1b[9;1u": "tab",
            b"\x1b[1;5A": "c-up",
            b"\x1b[5A": "c-up",
            b"\x1b[1;5B": "c-down",
            b"\x1b[5B": "c-down",
            b"\x1b[A": "up",
            b"\x1bOA": "up",
            b"\x1b[B": "down",
            b"\x1bOB": "down",
            b"\x1b[C": "right",
            b"\x1bOC": "right",
            b"\x1b[D": "left",
            b"\x1bOD": "left",
            b"\x1b[H": "home",
            b"\x1bOH": "home",
            b"\x1b[1~": "home",
            b"\x1b[7~": "home",
            b"\x1b[F": "end",
            b"\x1bOF": "end",
            b"\x1b[4~": "end",
            b"\x1b[8~": "end",
            b"\x1b[3~": "delete",
        }
        kind = exact.get(seq)
        return KeyEvent(kind) if kind is not None else None

    @staticmethod
    def _inspect_esc_prefix(buf: bytearray) -> tuple[str, int]:
        """Return (status, length): 'complete', 'incomplete', or 'paste_start'."""
        n = len(buf)
        if n == 0:
            return "incomplete", 0
        if n == 1:
            return "incomplete", 1
        second = buf[1]
        if second == 0x1B:
            return "complete", 1
        if second == ord("["):
            if buf.startswith(_BRACKETED_PASTE_START):
                return "paste_start", len(_BRACKETED_PASTE_START)
            if n < len(_BRACKETED_PASTE_START) and _BRACKETED_PASTE_START.startswith(buf):
                return "incomplete", n
            j = 2
            while j < n and 0x20 <= buf[j] <= 0x3F:
                j += 1
            if j >= n:
                return ("incomplete", n) if n < 64 else ("complete", n)
            return "complete", j + 1
        if second == ord("O"):
            return ("incomplete", n) if n < 3 else ("complete", 3)
        if second == ord("]"):
            bel = buf.find(b"\x07", 2)
            st = buf.find(b"\x1b\\", 2)
            if bel != -1 and (st == -1 or bel < st):
                return "complete", bel + 1
            if st != -1:
                return "complete", st + 2
            return ("incomplete", n) if n < 128 else ("complete", n)
        return "complete", 2

    def _flush_pending_utf8(self) -> KeyEvent | None:
        flushed = self._utf8_decoder.decode(b"", final=True)
        self._utf8_decoder.reset()
        if flushed:
            return KeyEvent("char", flushed)
        return None

    async def _read_next_wire_key(self) -> KeyEvent:
        """Read strictly fresh wire events without popping _unconsumed_events."""
        while True:
            self._drain_queue_nowait()

            if not self._pending_buf:
                if self._eof:
                    flushed = self._flush_pending_utf8()
                    if flushed is not None:
                        return flushed
                    return KeyEvent("eof")
                chunk = await self._queue.get()
                if not chunk:
                    self._eof = True
                else:
                    self._pending_buf.extend(chunk)
                continue

            b = self._pending_buf[0]
            if b < 0x20 or b == 0x7F:
                flushed = self._flush_pending_utf8()
                if flushed is not None:
                    return flushed

            if b == 0x1B:
                status, seq_len = self._inspect_esc_prefix(self._pending_buf)
                if status == "incomplete":
                    if self._eof:
                        raw_esc = bytes(self._pending_buf)
                        self._pending_buf.clear()
                        return KeyEvent("escape") if len(raw_esc) == 1 else (
                            self._classify_esc_sequence(raw_esc) or KeyEvent("escape")
                        )
                    # Keep partial ESC bytes intact in _pending_buf across cancellation.
                    try:
                        chunk = await asyncio.wait_for(
                            self._queue.get(),
                            timeout=self._esc_timeout,
                        )
                    except (asyncio.TimeoutError, TimeoutError):  # noqa: UP041
                        raw_esc = bytes(self._pending_buf)
                        self._pending_buf.clear()
                        if raw_esc == b"\x1b":
                            return KeyEvent("escape")
                        ev = self._classify_esc_sequence(raw_esc)
                        if ev is not None:
                            return ev
                        continue
                    if not chunk:
                        self._eof = True
                    else:
                        self._pending_buf.extend(chunk)
                    continue

                if status == "paste_start":
                    del self._pending_buf[:seq_len]
                    paste_bytes = bytearray()
                    while True:
                        self._drain_queue_nowait()
                        end_pos = self._pending_buf.find(_BRACKETED_PASTE_END)
                        if end_pos != -1:
                            paste_bytes.extend(self._pending_buf[:end_pos])
                            del self._pending_buf[: end_pos + len(_BRACKETED_PASTE_END)]
                            break
                        if self._eof:
                            paste_bytes.extend(self._pending_buf)
                            self._pending_buf.clear()
                            break
                        keep = min(len(self._pending_buf), len(_BRACKETED_PASTE_END) - 1)
                        if keep < len(self._pending_buf):
                            paste_bytes.extend(self._pending_buf[:-keep])
                            del self._pending_buf[:-keep]
                        chunk = await self._queue.get()
                        if not chunk:
                            self._eof = True
                        else:
                            self._pending_buf.extend(chunk)
                    return KeyEvent("paste", paste_bytes.decode("utf-8", errors="replace"))

                seq = bytes(self._pending_buf[:seq_len])
                del self._pending_buf[:seq_len]
                ev = self._classify_esc_sequence(seq)
                if ev is not None:
                    return ev
                continue

            if b == 0x0D:
                del self._pending_buf[0]
                return KeyEvent("enter")
            if b == 0x0A:
                del self._pending_buf[0]
                return KeyEvent("newline")
            if b == 0x03:
                del self._pending_buf[0]
                return KeyEvent("c-c")
            if b == 0x09:
                del self._pending_buf[0]
                return KeyEvent("tab")
            if b in (0x7F, 0x08):
                del self._pending_buf[0]
                return KeyEvent("backspace")
            if b == 0x01:
                del self._pending_buf[0]
                return KeyEvent("home")
            if b == 0x05:
                del self._pending_buf[0]
                return KeyEvent("end")
            if b == 0x15:
                del self._pending_buf[0]
                return KeyEvent("c-u")
            if b == 0x17:
                del self._pending_buf[0]
                return KeyEvent("c-w")
            if b == 0x0B:
                del self._pending_buf[0]
                return KeyEvent("c-k")
            if b < 0x20:
                del self._pending_buf[0]
                continue

            # Printable / UTF-8 byte: decode incrementally one byte at a time
            del self._pending_buf[0]
            decoded = self._utf8_decoder.decode(bytes([b]), final=False)
            if decoded:
                return KeyEvent("char", decoded)

    async def read_key(self) -> KeyEvent:
        if self._unconsumed_events:
            return self._unconsumed_events.popleft()
        return await self._read_next_wire_key()

    async def wait_cancel_key(self) -> bool:
        """Await fresh wire input for Esc/Ctrl+C/EOF while queuing pipelined non-cancel keys."""
        while True:
            ev = await self._read_next_wire_key()
            if ev.kind in ("escape", "c-c", "eof"):
                self._unconsumed_events.clear()
                return True
            self._unconsumed_events.append(ev)


class _HudScrollRegionWriter:
    """File-like writer normalizing CRLF across split boundaries into scroll region 1..R-1."""

    def __init__(self, hud_mux: Any) -> None:
        self._hud_mux = hud_mux
        self._started = False
        self._pending_cr = False

    def write(self, text: str) -> int:
        if not text:
            return 0
        buf = ("\r" + text) if self._pending_cr else text
        self._pending_cr = False
        if buf.endswith("\r"):
            self._pending_cr = True
            buf = buf[:-1]
        if buf:
            norm = re.sub(r"\r?\n", "\r\n", buf)
            if not self._started:
                self._started = True
                norm = "\r\n" + norm
            self._hud_mux.write_scroll_region_output(norm.encode("utf-8"))
        return len(text)

    def flush(self) -> None:
        if self._pending_cr:
            self._pending_cr = False
            payload = "\r"
            if not self._started:
                self._started = True
                payload = "\r\n" + payload
            self._hud_mux.write_scroll_region_output(payload.encode("utf-8"))

    def isatty(self) -> bool:
        return True


def _render_static_overlay(text: str, cols: int, *, fg_ansi: str = "\x1b[36m") -> bytes:
    max_vis = max(1, cols - 1)
    clean = sanitize_hud_text(text)
    fit = truncate_to_width(clean, max_vis)
    pad = max(0, max_vis - display_width(fit))
    return f"{_HUD_BG_SGR}{fg_ansi}{fit}\x1b[22;39m{' ' * pad}".encode() + _HUD_BCE_TAIL


def _render_confirm_bar(cols: int, risk: str) -> bytes:
    max_vis = max(1, cols - 1)
    full_text = "[y] Ejecutar · [i] Insertar sin Enter · [e] Editar · [n] Volver"
    if display_width(full_text) <= max_vis:
        text = full_text
    else:
        med_text = "[y] Ejec · [i] Ins · [e] Edit · [n] Volver"
        text = med_text if display_width(med_text) <= max_vis else "[y] [i] [e] [n]"
    fg = "\x1b[1;31m" if risk == "destructive" else "\x1b[1;33m" if risk == "high" else "\x1b[1;32m"
    return _render_static_overlay(text, cols, fg_ansi=fg)


def _render_sliding_line_overlay(
    prefix: str,
    text: str,
    cursor_pos: int,
    cols: int,
    *,
    prefix_ansi: str = "\x1b[1;36m",
    show_newline_glyph: bool = False,
) -> bytes:
    max_vis = max(1, cols - 1)
    safe_prefix = sanitize_hud_text(prefix)
    if display_width(safe_prefix) > max(1, max_vis - 4):
        safe_prefix = truncate_to_width(safe_prefix, max(1, max_vis - 4))
    prefix_w = display_width(safe_prefix)
    avail = max(1, max_vis - prefix_w)

    disp_chars = [
        ("⏎" if show_newline_glyph else " ")
        if ch == "\n"
        else (" " if (ord(ch) < 32 or ord(ch) == 0x7F) else ch)
        for ch in text
    ]
    n = len(disp_chars)
    cur = max(0, min(cursor_pos, n))
    cur_ch = disp_chars[cur] if cur < n else "█"
    cur_w = max(1, display_width(cur_ch))

    left = 0
    before_w = sum(display_width(ch) for ch in disp_chars[:cur])
    while left < cur and before_w + cur_w > avail:
        before_w -= display_width(disp_chars[left])
        left += 1

    right = cur + 1 if cur < n else cur
    used_w = before_w + cur_w
    while right < n:
        ch_w = display_width(disp_chars[right])
        if used_w + ch_w > avail:
            break
        used_w += ch_w
        right += 1

    before_s = "".join(disp_chars[left:cur])
    if cur < n:
        cur_s = f"\x1b[7m{disp_chars[cur]}\x1b[27m"
        after_s = "".join(disp_chars[cur + 1 : right])
    else:
        cur_s = "█"
        after_s = ""

    pad = max(0, max_vis - prefix_w - used_w)
    line = (
        f"{_HUD_BG_SGR}{prefix_ansi}{safe_prefix}\x1b[22;39m"
        f"{before_s}{cur_s}{after_s}{' ' * pad}"
    )
    return line.encode("utf-8") + _HUD_BCE_TAIL

class CopilotInterface:
    def __init__(self, config, history=None, pt_input=None, pt_output=None, rich_file=None, session_state=None):
        from ..services.ai_service import AIService
        self.config = config
        self.history = history or InMemoryHistory()
        self.pt_input = pt_input
        self.pt_output = pt_output
        self.rich_file = rich_file
        self.ai_service = AIService(config)
        self.mode_range, self.mode_single, self.mode_lines = 0, 1, 2 

        self.session_state = session_state if session_state is not None else {}
        self.session_state.setdefault('persona', 'engineer')
        self.session_state.setdefault('trust_mode', False)
        self.session_state.setdefault('memories', [])
        self.session_state.setdefault('copilot_chat_history', [])
        self.session_state.setdefault('os', None)
        self.session_state.setdefault('prompt', None)
        self.session_state.setdefault('context_mode', self.mode_range)
        self.session_state.setdefault('context_cmd', 1)
        self.session_state.setdefault('context_lines', 50)
        self.session_state.setdefault('last_total_cmds', None)
        self.session_state.setdefault('last_total_lines', None)

        if rich_file:
            self.console = Console(theme=connpy_theme, force_terminal=True, file=rich_file)
        else:
            self.console = Console(theme=connpy_theme)

    def _sync_session_context(self, state: dict):
        """Persist current context mode, depth, total commands, and total lines into session_state."""
        self.session_state['context_mode'] = state['context_mode']
        self.session_state['context_cmd'] = state['context_cmd']
        self.session_state['context_lines'] = state['context_lines']
        self.session_state['last_total_cmds'] = state['total_cmds']
        self.session_state['last_total_lines'] = state['total_lines']

    def _get_theme_color(self, style_name: str, fallback: str = "white") -> str:
        """Extract Hex or ANSI color name from the active rich theme."""
        try:
            style = connpy_theme.styles.get(style_name)
            if style and style.color:
                # If it's a standard color like 'green', Rich might return its hex triplet
                if style.color.is_default: return fallback
                return style.color.triplet.hex if style.color.triplet else style.color.name
        except: pass
        return fallback

    def _init_context_state(
        self,
        raw_bytes: bytes,
        node_info: dict,
        cmd_byte_positions: list[tuple] | None = None,
        blocks: list[tuple] | None = None,
    ) -> tuple[str, list[tuple], dict[str, Any]]:
        buffer = log_cleaner(raw_bytes.decode(errors="replace"))
        if blocks is None:
            last_line = buffer.split("\n")[-1].strip() if buffer.strip() else "(prompt)"
            blocks = self.ai_service.build_context_blocks(
                raw_bytes, cmd_byte_positions, node_info, last_line=last_line
            )

        total_cmds = len(blocks)
        total_lines = len(buffer.split("\n"))

        saved_mode = self.session_state.get("context_mode", self.mode_range)
        saved_cmd = self.session_state.get("context_cmd", 1)
        saved_lines = self.session_state.get("context_lines", min(50, total_lines))
        last_total_cmds = self.session_state.get("last_total_cmds", None)
        last_total_lines = self.session_state.get("last_total_lines", None)

        is_range = saved_mode in (self.mode_range, 0, "RANGE", "range")
        is_lines = saved_mode in (self.mode_lines, 2, "LINES", "lines")
        is_single = saved_mode in (self.mode_single, 1, "SINGLE", "single")

        if is_range or is_single:
            is_mission = self.session_state.get("mission", {}).get("active", False)
            if last_total_cmds is not None and total_cmds > last_total_cmds and (saved_cmd > 1 or is_mission):
                initial_cmd = saved_cmd + (total_cmds - last_total_cmds)
            else:
                initial_cmd = saved_cmd
            initial_lines = saved_lines
        elif is_lines:
            if last_total_lines is not None and total_lines > last_total_lines and saved_lines > 50:
                initial_lines = saved_lines + (total_lines - last_total_lines)
            else:
                initial_lines = saved_lines
            initial_cmd = saved_cmd
        else:
            initial_cmd = saved_cmd
            initial_lines = saved_lines

        state: dict[str, Any] = {
            "context_cmd": min(max(1, initial_cmd), max(1, total_cmds)),
            "total_cmds": total_cmds,
            "total_lines": total_lines,
            "context_lines": min(max(1, initial_lines), max(1, total_lines)),
            "context_mode": saved_mode,
            "cancelled": False,
            "toolbar_msg": "",
            "msg_expiry": 0,
        }
        self.session_state["context_mode"] = saved_mode
        self.session_state["context_cmd"] = max(1, initial_cmd)
        self.session_state["context_lines"] = max(1, initial_lines)
        self.session_state["last_total_cmds"] = total_cmds
        self.session_state["last_total_lines"] = total_lines
        return buffer, blocks, state

    def _adjust_context(self, state: dict[str, Any], delta: int) -> None:
        if state["context_mode"] == self.mode_lines:
            if delta > 0:
                state["context_lines"] = min(state["context_lines"] + 50, state["total_lines"])
            else:
                state["context_lines"] = max(state["context_lines"] - 50, min(50, state["total_lines"]))
        else:
            if delta > 0:
                state["context_cmd"] = min(state["context_cmd"] + 1, state["total_cmds"])
            else:
                state["context_cmd"] = max(state["context_cmd"] - 1, 1)
        self._sync_session_context(state)

    def _cycle_context_mode(self, state: dict[str, Any]) -> None:
        state["context_mode"] = (state["context_mode"] + 1) % 3
        self._sync_session_context(state)

    def _get_active_context_buffer(
        self,
        raw_bytes: bytes,
        buffer: str,
        blocks: list[tuple],
        state: dict[str, Any],
    ) -> str:
        if state["context_mode"] == self.mode_lines:
            return "\n".join(buffer.split("\n")[-state["context_lines"] :])
        if not blocks:
            return buffer
        idx = max(0, state["total_cmds"] - state["context_cmd"])
        start, end, preview = blocks[idx]
        if state["context_mode"] == self.mode_single:
            active_raw = raw_bytes[start:end]
        else:
            active_raw = b"".join(raw_bytes[b[0] : b[1]] for b in blocks[idx:])
        return preview + "\n" + log_cleaner(active_raw.decode(errors="replace"))

    def _format_prompt_prefix(
        self,
        raw_bytes: bytes,
        buffer: str,
        blocks: list[tuple],
        state: dict[str, Any],
    ) -> str:
        if state["context_mode"] == self.mode_lines:
            return f"Ask [Ctx: {state['context_lines']}/{state['total_lines']}L]: "
        active = self._get_active_context_buffer(raw_bytes, buffer, blocks, state)
        lines_count = len(active.split("\n"))
        mode_str = {self.mode_range: "Range", self.mode_single: "Cmd"}[state["context_mode"]]
        return f"Ask [{mode_str} {state['context_cmd']} ~{lines_count}L]: "

    async def _run_hud_session(
        self,
        *,
        raw_bytes: bytes,
        node_info: dict,
        on_ai_call: Callable,
        cmd_byte_positions: list[tuple] | None = None,
        blocks: list[tuple] | None = None,
        hud_mux: Any,
        stdin_fd: int,
    ):
        from rich.markdown import Markdown
        from rich.rule import Rule

        from connpy.printer import IncrementalMarkdownParser

        buffer, blocks, state = self._init_context_state(
            raw_bytes, node_info, cmd_byte_positions=cmd_byte_positions, blocks=blocks
        )
        loop = asyncio.get_running_loop()
        scroll_writer = _HudScrollRegionWriter(hud_mux)
        scroll_console = Console(
            theme=connpy_theme,
            force_terminal=True,
            file=scroll_writer,
            width=max(20, hud_mux.cols - 1),
        )

        def _finalize_mission_hud(reason: str = "completed", final_guide: str = "") -> None:
            mission = self.session_state.get("mission", {})
            if not isinstance(mission, dict) or not mission.get("active", False):
                return
            mission["active"] = False
            mission["paused"] = False
            if reason == "completed":
                self.session_state["last_hud_status_msg"] = "✓ Mission Completed"
            elif reason == "user_cancelled":
                self.session_state["last_hud_status_msg"] = ""
            elif reason == "limit_reached":
                self.session_state["last_hud_status_msg"] = "⚠ Mission step limit reached"
            final_notes = "\n".join(mission.get("scratchpad_notes", []))
            guide = final_guide or mission.get("last_guide", "")
            asst_msg = f"Notes: {final_notes}\nGuide: {guide}" if final_notes else guide
            hist = self.session_state.setdefault("copilot_chat_history", [])
            hist.append({"role": "user", "content": f"/mission {mission.get('goal', '')}"})
            hist.append({"role": "assistant", "content": asst_msg})
            self.session_state["copilot_chat_history"] = hist[-10:]

        return_action = "silent_cancel"
        try:
            with AsyncRawStdinReader(stdin_fd, loop) as reader:
                pending_summary_prompt: str | None = None
                while True:
                    overrides: dict[str, Any] = {}
                    mission = self.session_state.get("mission", {})
                    is_mission = (
                        isinstance(mission, dict)
                        and mission.get("active", False)
                        and not mission.get("paused", False)
                    )

                    if is_mission:
                        state["context_mode"] = self.mode_range
                        self.session_state["context_mode"] = self.mode_range
                        if mission.get("start_block_idx") is None:
                            mission["start_block_idx"] = state["total_cmds"]
                        start_idx = mission.get("start_block_idx", state["total_cmds"])
                        cmds_since_start = max(1, (state["total_cmds"] - start_idx) + 1)
                        state["context_cmd"] = max(state.get("context_cmd", 1), cmds_since_start)
                        self.session_state["context_cmd"] = state["context_cmd"]

                        step = mission.get("step", 1)
                        max_steps = mission.get("max_steps", 10)
                        if step > max_steps:
                            limit_msg = f"[Mission Limit ({max_steps})] Extend +10? [y/n]: "
                            hud_mux.set_row_overlay(
                                lambda c, _m=limit_msg: _render_static_overlay(_m, c, fg_ansi="\x1b[1;33m")
                            )
                            ev = await reader.read_key()
                            if ev.kind in ("enter", "newline") or (
                                ev.kind == "char" and ev.text.lower() == "y"
                            ):
                                mission["max_steps"] = max_steps + 10
                            else:
                                goal = mission.get("goal", "")
                                pending_summary_prompt = (
                                    f"[MISSION SUMMARY]: Step limit reached ({max_steps} steps). "
                                    f"Provide a concise summary of all findings and current status for: {goal}"
                                )
                                mission["active"] = False
                                mission["paused"] = False
                                is_mission = False

                    if is_mission:
                        goal = mission.get("goal", "")
                        step = mission.get("step", 1)
                        clean_question = f"[MISSION STEP {step}]: Continue analysis of: {goal}"
                        scratchpad = mission.get("scratchpad_notes", [])
                        if scratchpad:
                            notes_text = "\n".join(f"- {n}" for n in scratchpad)
                            clean_question += f"\n\nPast Mission Notes:\n{notes_text}"
                    elif pending_summary_prompt is not None:
                        clean_question = pending_summary_prompt
                        pending_summary_prompt = None
                    else:
                        # Step 1: In-place Row-R micro-prompt
                        buf = ""
                        cursor_pos = 0
                        hist_items = list(self.history.get_strings())
                        hist_idx: int | None = None
                        saved_draft = ""
                        tab_matches: list[str] = []
                        tab_idx = 0

                        def _paint_prompt(cur_buf: str, cur_pos: int) -> None:
                            prefix = self._format_prompt_prefix(raw_bytes, buffer, blocks, state)

                            def _render_prompt(
                                cols: int,
                                _p: str = prefix,
                                _b: str = cur_buf,
                                _pos: int = cur_pos,
                            ) -> bytes:
                                return _render_sliding_line_overlay(_p, _b, _pos, cols)

                            hud_mux.set_row_overlay(_render_prompt)

                        _paint_prompt(buf, cursor_pos)
                        submitted: str | None = None
                        while True:
                            ev = await reader.read_key()
                            if ev.kind in ("escape", "c-c", "eof"):
                                state["cancelled"] = True
                                break
                            if ev.kind in ("enter", "newline"):
                                submitted = buf
                                break
                            if ev.kind == "c-up":
                                self._adjust_context(state, 1)
                                _paint_prompt(buf, cursor_pos)
                                continue
                            if ev.kind == "c-down":
                                self._adjust_context(state, -1)
                                _paint_prompt(buf, cursor_pos)
                                continue
                            if ev.kind == "tab":
                                if buf.startswith("/") and " " not in buf:
                                    if tab_matches and buf == tab_matches[tab_idx]:
                                        tab_idx = (tab_idx + 1) % len(tab_matches)
                                    else:
                                        tab_matches = [
                                            cmd for cmd in _SLASH_COMMANDS if cmd.startswith(buf.lower())
                                        ]
                                        tab_idx = 0
                                    if tab_matches:
                                        buf = tab_matches[tab_idx]
                                        cursor_pos = len(buf)
                                else:
                                    tab_matches = []
                                    self._cycle_context_mode(state)
                                _paint_prompt(buf, cursor_pos)
                                continue
                            if ev.kind == "up":
                                tab_matches = []
                                if hist_items:
                                    if hist_idx is None:
                                        saved_draft = buf
                                        hist_idx = len(hist_items) - 1
                                    elif hist_idx > 0:
                                        hist_idx -= 1
                                    buf = hist_items[hist_idx]
                                    cursor_pos = len(buf)
                                _paint_prompt(buf, cursor_pos)
                                continue
                            if ev.kind == "down":
                                tab_matches = []
                                if hist_idx is not None:
                                    if hist_idx < len(hist_items) - 1:
                                        hist_idx += 1
                                        buf = hist_items[hist_idx]
                                    else:
                                        hist_idx = None
                                        buf = saved_draft
                                    cursor_pos = len(buf)
                                _paint_prompt(buf, cursor_pos)
                                continue
                            if ev.kind == "left":
                                tab_matches = []
                                if cursor_pos > 0:
                                    cursor_pos -= 1
                                _paint_prompt(buf, cursor_pos)
                                continue
                            if ev.kind == "right":
                                tab_matches = []
                                if cursor_pos < len(buf):
                                    cursor_pos += 1
                                _paint_prompt(buf, cursor_pos)
                                continue
                            if ev.kind == "home":
                                tab_matches = []
                                cursor_pos = 0
                                _paint_prompt(buf, cursor_pos)
                                continue
                            if ev.kind == "end":
                                tab_matches = []
                                cursor_pos = len(buf)
                                _paint_prompt(buf, cursor_pos)
                                continue
                            if ev.kind == "backspace":
                                tab_matches = []
                                if cursor_pos > 0:
                                    buf = buf[: cursor_pos - 1] + buf[cursor_pos:]
                                    cursor_pos -= 1
                                _paint_prompt(buf, cursor_pos)
                                continue
                            if ev.kind == "delete":
                                tab_matches = []
                                if cursor_pos < len(buf):
                                    buf = buf[:cursor_pos] + buf[cursor_pos + 1 :]
                                _paint_prompt(buf, cursor_pos)
                                continue
                            if ev.kind == "c-u":
                                tab_matches = []
                                buf = buf[cursor_pos:]
                                cursor_pos = 0
                                _paint_prompt(buf, cursor_pos)
                                continue
                            if ev.kind == "c-k":
                                tab_matches = []
                                buf = buf[:cursor_pos]
                                _paint_prompt(buf, cursor_pos)
                                continue
                            if ev.kind == "c-w":
                                tab_matches = []
                                if cursor_pos > 0:
                                    before = buf[:cursor_pos].rstrip(" \t")
                                    cut = max(before.rfind(" "), before.rfind("\t")) + 1
                                    buf = buf[:cut] + buf[cursor_pos:]
                                    cursor_pos = cut
                                _paint_prompt(buf, cursor_pos)
                                continue
                            if ev.kind == "paste":
                                tab_matches = []
                                flat = re.sub(r"[\r\n]+", " ", ev.text)
                                buf = buf[:cursor_pos] + flat + buf[cursor_pos:]
                                cursor_pos += len(flat)
                                _paint_prompt(buf, cursor_pos)
                                continue
                            if ev.kind == "char":
                                tab_matches = []
                                buf = buf[:cursor_pos] + ev.text + buf[cursor_pos:]
                                cursor_pos += len(ev.text)
                                _paint_prompt(buf, cursor_pos)

                        if (
                            state["cancelled"]
                            or submitted is None
                            or not submitted.strip()
                            or submitted.strip().lower() in ("cancel", "exit", "quit")
                        ):
                            _finalize_mission_hud("user_cancelled")
                            self.session_state["last_hud_status_msg"] = ""
                            return_action = "silent_cancel"
                            return "silent_cancel", None, None

                        question = submitted
                        self.history.append_string(question)
                        directive = self.ai_service.process_copilot_input(question, self.session_state)

                        if directive["action"] in ("state_update", "mission_cancel"):
                            msg = str(directive.get("message") or "")
                            if msg:
                                prefix_icon = "⚠ " if msg.startswith("Usage:") else "✓ "
                                self.session_state["last_hud_status_msg"] = f"{prefix_icon}{msg}"
                            else:
                                self.session_state["last_hud_status_msg"] = ""
                            return_action = "silent_cancel"
                            return "silent_cancel", None, None

                        if directive["action"] == "mission_start":
                            mission = self.session_state.get("mission", {})
                            mission["start_block_idx"] = state["total_cmds"]
                            state["context_mode"] = self.mode_range
                            self.session_state["context_mode"] = self.mode_range
                            state["context_cmd"] = 1
                            self.session_state["context_cmd"] = 1
                            clean_question = f"[MISSION STEP 1]: {directive['clean_prompt']}"
                            overrides = directive.get("overrides", {})
                        else:
                            if isinstance(mission, dict) and mission.get("active", False):
                                mission["paused"] = False
                                step = mission.get("step", 1)
                                goal = mission.get("goal", "")
                                clean_question = (
                                    f"[MISSION FEEDBACK (Step {step})]: User provided guidance: "
                                    f"{question}. Continue the mission for goal: {goal}"
                                )
                            else:
                                clean_question = directive.get("clean_prompt", question)
                            overrides = directive.get("overrides", {})

                    # Step 2: AI execution with active-only spinner + cursor-preserving scroll output
                    merged_node_info = node_info.copy()
                    if self.session_state["os"]:
                        merged_node_info["os"] = self.session_state["os"]
                    if self.session_state["prompt"]:
                        merged_node_info["prompt"] = self.session_state["prompt"]
                    merged_node_info["persona"] = self.session_state["persona"]
                    merged_node_info["trust"] = self.session_state["trust_mode"]
                    merged_node_info["memories"] = list(self.session_state["memories"])
                    merged_node_info["chat_history"] = list(
                        self.session_state.get("copilot_chat_history", [])
                    )
                    for k, v in overrides.items():
                        merged_node_info[k] = v

                    active_persona = merged_node_info.get(
                        "persona", self.session_state.get("persona", "engineer")
                    )
                    persona_color = self._get_theme_color(active_persona, fallback="cyan")
                    persona_title = (
                        "Network Architect" if active_persona == "architect" else "Network Engineer"
                    )
                    role_label = "Architect" if active_persona == "architect" else "Engineer"
                    active_buffer = self._get_active_context_buffer(raw_bytes, buffer, blocks, state)

                    first_chunk = True
                    md_parser = IncrementalMarkdownParser(console=scroll_console)

                    def on_chunk(
                        text: str,
                        _p_color: str = persona_color,
                        _p_title: str = persona_title,
                        _md: Any = md_parser,
                    ) -> None:
                        nonlocal first_chunk
                        if not text:
                            return
                        if first_chunk:
                            scroll_console.print(
                                Rule(
                                    f"[bold {_p_color}]{_p_title}[/bold {_p_color}]",
                                    style=_p_color,
                                )
                            )
                            first_chunk = False
                        _md.feed(text)

                    spinner_stop = asyncio.Event()

                    async def _spinner_loop(
                        _stop: asyncio.Event = spinner_stop,
                        _role: str = role_label,
                    ) -> None:
                        idx = 0
                        while not _stop.is_set():
                            frame = _SPINNER_FRAMES[idx % len(_SPINNER_FRAMES)]
                            idx += 1
                            msg = f"{frame} 🤖 {_role}: Thinking... (Esc cancel)"

                            def _render_spin(cols: int, _m: str = msg) -> bytes:
                                return _render_static_overlay(_m, cols, fg_ansi="\x1b[1;36m")

                            hud_mux.set_row_overlay(_render_spin)
                            try:
                                await asyncio.wait_for(_stop.wait(), timeout=0.08)
                            except (asyncio.TimeoutError, TimeoutError):  # noqa: UP041
                                continue

                    spinner_task = asyncio.create_task(_spinner_loop())
                    cancel_watch_task = asyncio.create_task(reader.wait_cancel_key())
                    ai_task = asyncio.create_task(
                        on_ai_call(active_buffer, clean_question, on_chunk, merged_node_info)
                    )
                    cancelled_during_ai = False
                    result = None
                    try:
                        done, _pending = await asyncio.wait(
                            [ai_task, cancel_watch_task],
                            return_when=asyncio.FIRST_COMPLETED,
                        )
                        if cancel_watch_task in done and not ai_task.done():
                            cancelled_during_ai = True
                            ai_task.cancel()
                            with contextlib.suppress(asyncio.CancelledError, Exception):
                                await ai_task
                        else:
                            result = await ai_task
                    except asyncio.CancelledError:
                        cancelled_during_ai = True
                        ai_task.cancel()
                        with contextlib.suppress(asyncio.CancelledError, Exception):
                            await ai_task
                        raise
                    finally:
                        spinner_stop.set()
                        spinner_task.cancel()
                        cancel_watch_task.cancel()
                        with contextlib.suppress(asyncio.CancelledError, Exception):
                            await spinner_task
                        with contextlib.suppress(asyncio.CancelledError, Exception):
                            await cancel_watch_task
                        if not first_chunk:
                            with contextlib.suppress(Exception):
                                md_parser.flush()
                        with contextlib.suppress(Exception):
                            scroll_writer.flush()

                    if cancelled_during_ai:
                        _finalize_mission_hud("user_cancelled")
                        self.session_state["last_hud_status_msg"] = ""
                        return_action = "silent_cancel"
                        return "silent_cancel", None, None

                    if not first_chunk:
                        scroll_console.print(Rule(style=persona_color))
                        scroll_writer.flush()

                    if not result or result.get("error"):
                        if result and result.get("error"):
                            scroll_console.print(f"[red]Error: {result['error']}[/red]")
                            scroll_writer.flush()
                            self.session_state["last_hud_status_msg"] = f"⚠ {result['error']}"
                        _finalize_mission_hud("user_cancelled")
                        return_action = "silent_cancel"
                        return "silent_cancel", None, None

                    if first_chunk and result.get("guide"):
                        scroll_console.print(
                            Panel(
                                Markdown(result["guide"]),
                                title=f"[bold {persona_color}]{persona_title}[/bold {persona_color}]",
                                border_style=persona_color,
                            )
                        )
                        scroll_writer.flush()

                    guide = result.get("guide", "")
                    notes = result.get("notes", "")
                    mission = self.session_state.get("mission", {})
                    if isinstance(mission, dict) and mission.get("active", False):
                        if notes:
                            mission.setdefault("scratchpad_notes", []).append(notes)
                        if guide:
                            mission["last_guide"] = guide
                    elif guide or notes:
                        asst_msg = f"Notes: {notes}\nGuide: {guide}" if notes else guide
                        hist = self.session_state.setdefault("copilot_chat_history", [])
                        hist.append({"role": "user", "content": clean_question})
                        hist.append({"role": "assistant", "content": asst_msg})
                        self.session_state["copilot_chat_history"] = hist[-10:]

                    commands = result.get("commands", [])
                    if not commands:
                        if isinstance(mission, dict) and mission.get("active", False):
                            _finalize_mission_hud("completed", guide)
                        return_action = "continue"
                        return "continue", None, None

                    risk = result.get("risk_level", "low")
                    risk_style = {"low": "success", "high": "warning", "destructive": "error"}.get(
                        risk, "success"
                    )
                    style_color = self._get_theme_color(risk_style, fallback="green")
                    cmd_text = "\n".join(f"  {i + 1}. {c}" for i, c in enumerate(commands))
                    scroll_console.print(
                        Panel(
                            cmd_text,
                            title=f"[bold {style_color}]Suggested Commands [{risk.upper()}][/bold {style_color}]",
                            border_style=f"bold {style_color}",
                        )
                    )
                    scroll_writer.flush()

                    if merged_node_info.get("trust", False) and risk != "destructive":
                        if isinstance(mission, dict) and mission.get("active", False):
                            mission["step"] = mission.get("step", 1) + 1
                        return_action = "send_all"
                        return "send_all", commands, None

                    # Quick bar confirmation: [y] / [i] / [e] / [n]
                    while True:
                        hud_mux.set_row_overlay(
                            lambda c, _r=risk: _render_confirm_bar(c, _r)
                        )
                        ev = await reader.read_key()
                        if ev.kind in ("escape", "c-c", "eof"):
                            if isinstance(mission, dict) and mission.get("active", False):
                                mission["paused"] = True
                            return_action = "cancel"
                            return "cancel", None, None
                        if ev.kind != "char":
                            continue
                        ch = ev.text.lower()
                        if ch == "y":
                            if isinstance(mission, dict) and mission.get("active", False):
                                mission["step"] = mission.get("step", 1) + 1
                            return_action = "send_all"
                            return "send_all", commands, None
                        if ch == "i":
                            if isinstance(mission, dict) and mission.get("active", False):
                                mission["paused"] = True
                            return_action = "insert"
                            return "insert", commands, None
                        if ch == "n":
                            if isinstance(mission, dict) and mission.get("active", False):
                                mission["paused"] = True
                            return_action = "cancel"
                            return "cancel", None, None
                        if ch == "e":
                            ebuf = "\n".join(commands)
                            ecur = len(ebuf)

                            def _paint_edit(cur_buf: str, cur_pos: int) -> None:
                                eprefix = "Edit [Enter ok · ^J ⏎]: " if hud_mux.cols >= 55 else "Edit: "

                                def _render_edit(
                                    cols: int,
                                    _p: str = eprefix,
                                    _b: str = cur_buf,
                                    _pos: int = cur_pos,
                                ) -> bytes:
                                    return _render_sliding_line_overlay(
                                        _p,
                                        _b,
                                        _pos,
                                        cols,
                                        prefix_ansi="\x1b[1;33m",
                                        show_newline_glyph=True,
                                    )

                                hud_mux.set_row_overlay(_render_edit)

                            _paint_edit(ebuf, ecur)
                            while True:
                                eev = await reader.read_key()
                                if eev.kind == "eof":
                                    if isinstance(mission, dict) and mission.get("active", False):
                                        mission["paused"] = True
                                    return_action = "cancel"
                                    return "cancel", None, None
                                if eev.kind in ("escape", "c-c"):
                                    break
                                if eev.kind == "newline":
                                    ebuf = ebuf[:ecur] + "\n" + ebuf[ecur:]
                                    ecur += 1
                                    _paint_edit(ebuf, ecur)
                                    continue
                                if eev.kind == "enter":
                                    edited_lines = [
                                        ln.strip() for ln in ebuf.split("\n") if ln.strip()
                                    ]
                                    if edited_lines:
                                        if isinstance(mission, dict) and mission.get("active", False):
                                            mission["step"] = mission.get("step", 1) + 1
                                        return_action = "custom"
                                        return "custom", None, edited_lines
                                    break
                                if eev.kind == "left":
                                    if ecur > 0:
                                        ecur -= 1
                                    _paint_edit(ebuf, ecur)
                                    continue
                                if eev.kind == "right":
                                    if ecur < len(ebuf):
                                        ecur += 1
                                    _paint_edit(ebuf, ecur)
                                    continue
                                if eev.kind == "home":
                                    ecur = 0
                                    _paint_edit(ebuf, ecur)
                                    continue
                                if eev.kind == "end":
                                    ecur = len(ebuf)
                                    _paint_edit(ebuf, ecur)
                                    continue
                                if eev.kind == "backspace":
                                    if ecur > 0:
                                        ebuf = ebuf[: ecur - 1] + ebuf[ecur:]
                                        ecur -= 1
                                    _paint_edit(ebuf, ecur)
                                    continue
                                if eev.kind == "delete":
                                    if ecur < len(ebuf):
                                        ebuf = ebuf[:ecur] + ebuf[ecur + 1 :]
                                    _paint_edit(ebuf, ecur)
                                    continue
                                if eev.kind == "c-u":
                                    ebuf = ebuf[ecur:]
                                    ecur = 0
                                    _paint_edit(ebuf, ecur)
                                    continue
                                if eev.kind == "c-k":
                                    ebuf = ebuf[:ecur]
                                    _paint_edit(ebuf, ecur)
                                    continue
                                if eev.kind == "c-w":
                                    if ecur > 0:
                                        before = ebuf[:ecur].rstrip(" \t\n")
                                        cut = max(
                                            before.rfind(" "),
                                            before.rfind("\t"),
                                            before.rfind("\n"),
                                        ) + 1
                                        ebuf = ebuf[:cut] + ebuf[ecur:]
                                        ecur = cut
                                    _paint_edit(ebuf, ecur)
                                    continue
                                if eev.kind == "paste":
                                    norm_p = eev.text.replace("\r\n", "\n").replace("\r", "\n")
                                    ebuf = ebuf[:ecur] + norm_p + ebuf[ecur:]
                                    ecur += len(norm_p)
                                    _paint_edit(ebuf, ecur)
                                    continue
                                if eev.kind == "char":
                                    ebuf = ebuf[:ecur] + eev.text + ebuf[ecur:]
                                    ecur += len(eev.text)
                                    _paint_edit(ebuf, ecur)
        finally:
            state["cancelled"] = True
            with contextlib.suppress(Exception):
                scroll_writer.flush()
            if return_action not in ("send_all", "custom"):
                with contextlib.suppress(Exception):
                    hud_mux.set_row_overlay(None)

    async def run_session(self, 
                          raw_bytes: bytes, 
                          node_info: dict,
                          on_ai_call: Callable,
                          cmd_byte_positions: list[tuple] | None = None,
                          blocks: list[tuple] | None = None,
                          *,
                          hud_mux: Any = None,
                          stdin_fd: int | None = None):
        """
        Runs the interactive Copilot session.
        on_ai_call: async function(active_buffer, question) -> result_dict
        """
        if hud_mux is not None and getattr(hud_mux, "active", False):
            eff_fd = stdin_fd
            if eff_fd is None:
                try:
                    eff_fd = sys.stdin.fileno()
                except (OSError, ValueError, AttributeError):
                    eff_fd = None
            if eff_fd is not None:
                return await self._run_hud_session(
                    raw_bytes=raw_bytes,
                    node_info=node_info,
                    on_ai_call=on_ai_call,
                    cmd_byte_positions=cmd_byte_positions,
                    blocks=blocks,
                    hud_mux=hud_mux,
                    stdin_fd=eff_fd,
                )

        from rich.rule import Rule
        
        try:
            # Prepare UI state
            buffer, blocks, state = self._init_context_state(
                raw_bytes, node_info, cmd_byte_positions=cmd_byte_positions, blocks=blocks
            )
            
            # 1. Visual Separation (Only show help banner on initial entry)
            self.console.print("") # Real line break
            self.console.print(Rule(title="[bold cyan] AI TERMINAL COPILOT [/bold cyan]", style="cyan"))
            if not self.session_state.get('banner_shown', False):
                self.console.print(Panel(
                    "[dim]Type your question. Enter to send, Escape/Ctrl+C to cancel. Type / for commands.\n"
                    "Tab to change context mode. Ctrl+\u2191/\u2193 to adjust context. \u2191\u2193 for question history.[/dim]",
                    border_style="cyan"
                ))
                self.session_state['banner_shown'] = True
            self.console.print("") # Small space before the copilot prompt

            bindings = KeyBindings()
            @bindings.add('c-up')
            def _(event):
                if state['context_mode'] == self.mode_lines:
                    state['context_lines'] = min(state['context_lines'] + 50, state['total_lines'])
                else:
                    state['context_cmd'] = min(state['context_cmd'] + 1, state['total_cmds'])
                self._sync_session_context(state)
                event.app.invalidate()
            @bindings.add('c-down')
            def _(event):
                if state['context_mode'] == self.mode_lines:
                    state['context_lines'] = max(state['context_lines'] - 50, min(50, state['total_lines']))
                else:
                    state['context_cmd'] = max(state['context_cmd'] - 1, 1)
                self._sync_session_context(state)
                event.app.invalidate()
            @bindings.add('tab')
            def _(event):
                buf = event.current_buffer
                # If typing a slash command (no spaces yet), use tab to autocomplete inline
                if buf.text.startswith('/') and ' ' not in buf.text:
                    buf.complete_next()
                else:
                    state['context_mode'] = (state['context_mode'] + 1) % 3
                    self._sync_session_context(state)
                    event.app.invalidate()
            @bindings.add('escape', eager=True)
            @bindings.add('c-c')
            def _(event):
                state['cancelled'] = True
                event.app.exit(result='')

            # Multiline keybindings: Enter to submit, Ctrl+Enter (c-j) or Alt+Enter to add a newline
            @bindings.add('enter', filter=~has_completions)
            def _(event):
                event.current_buffer.validate_and_handle()

            @bindings.add('c-j')
            @bindings.add('escape', 'enter')
            def _(event):
                event.current_buffer.insert_text('\n')

            def get_active_buffer():
                if state['context_mode'] == self.mode_lines:
                    return '\n'.join(buffer.split('\n')[-state['context_lines']:])
                idx = max(0, state['total_cmds'] - state['context_cmd'])
                start, end, preview = blocks[idx]
                if state['context_mode'] == self.mode_single:
                    active_raw = raw_bytes[start:end]
                else:
                    # Concat only the bytes of valid blocks to skip intermediate empty/cancelled prompt noise
                    active_raw = b"".join(raw_bytes[b[0]:b[1]] for b in blocks[idx:])
                return preview + "\n" + log_cleaner(active_raw.decode(errors='replace'))

            def get_prompt_text():
                import html
                # Always use user_prompt color for the Ask prompt
                color = self._get_theme_color("user_prompt", "cyan")
                
                if state['context_mode'] == self.mode_lines:
                    text = html.escape(f"Ask [Ctx: {state['context_lines']}/{state['total_lines']}L]: ")
                    return HTML(f'<style fg="{color}">{text}</style>')
                active = get_active_buffer()
                lines_count = len(active.split('\n'))
                mode_str = {self.mode_range: "Range", self.mode_single: "Cmd"}[state['context_mode']]
                text = html.escape(f"Ask [{mode_str} {state['context_cmd']} ~{lines_count}L]: ")
                return HTML(f'<style fg="{color}">{text}</style>')

            from prompt_toolkit.application.current import get_app

            def get_toolbar():
                import html
                app = get_app()
                c_warning = self._get_theme_color("warning", "yellow")
                
                if app and app.current_buffer:
                    text = app.current_buffer.text
                    # Only show command help if typing the first command and there are no spaces
                    if text.startswith('/') and ' ' not in text:
                        commands = ['/os', '/prompt', '/architect', '/engineer', '/trust', '/untrust', '/memorize', '/clear', '/mission', '/cancel']
                        matches = [c for c in commands if c.startswith(text.lower())]
                        if matches:
                            m_text = html.escape(f"Available: {' '.join(matches)}")
                            return HTML(f'<style fg="{c_warning}">{m_text}</style>' + " " * 20)

                m_label = {self.mode_range: "RANGE", self.mode_single: "SINGLE", self.mode_lines: "LINES"}[state['context_mode']]
                if state['context_mode'] == self.mode_lines:
                    base_str = f'\u25b6 [Tab: {m_label}] {state["context_lines"]}/{state["total_lines"]}L (Ctrl+\u2191/\u2193 adjusts lines)'
                else:
                    idx = max(0, state['total_cmds'] - state['context_cmd'])
                    
                    def clean_preview(text):
                        # Clean newlines and the initial prompt (all up to #, > or $) to leave only the command
                        original = text.strip().replace('\r', '').replace('\n', ' ')
                        cleaned = re.sub(r'^.*?[#>\$]\s*', '', original)
                        # If cleaning the prompt leaves us with an empty string (e.g. it was just "iol#"), return the original
                        return cleaned if cleaned else original

                    if state['context_mode'] == self.mode_range:
                        range_blocks = blocks[idx:]
                        # If there is more than one block, the last one is always the empty/current prompt. We omit it visually.
                        if len(range_blocks) > 1:
                            range_blocks = range_blocks[:-1]
                            
                        # Clean and truncate very long commands so they don't break the UI
                        previews = []
                        for b in range_blocks:
                            p = clean_preview(b[2])
                            if p:
                                # Truncar comandos individuales largos
                                if len(p) > 25: p = p[:22].rstrip(' .,-_') + "..."
                                previews.append(p)
                        
                        if not previews:
                            desc = clean_preview(blocks[idx][2])
                        elif len(previews) <= 3:
                            desc = " + ".join(previews)
                        else:
                            desc = f"{previews[0]} + {previews[1]} + {previews[2]} (+{len(previews)-3})"
                    else:
                        # Modo SINGLE original
                        desc = clean_preview(blocks[idx][2])
                        
                    base_str = f'\u25b6 [Tab: {m_label}] {desc}'
                
                # Wrap base_str in a style to maintain consistency and avoid glitches
                # The fg color will be inherited from bottom-toolbar global style if not specified here
                base_html = f'<span>{html.escape(base_str)}</span>'
                
                res_html = base_html
                if state.get('toolbar_msg'):
                    if time.time() < state.get('msg_expiry', 0):
                        msg = html.escape(state['toolbar_msg'])
                        res_html = f'<style fg="{c_warning}">⚙️ {msg}</style> | ' + base_html
                    else:
                        state['toolbar_msg'] = ''
                
                # Pad with spaces to ensure the line is cleared when the message disappears
                return HTML(res_html + " " * 20)

            from prompt_toolkit.completion import Completer, Completion
            class SlashCommandCompleter(Completer):
                def get_completions(self, document, complete_event):
                    text = document.text_before_cursor
                    if text.startswith('/'):
                        parts = text.split()
                        # Only autocomplete the first word
                        if len(parts) <= 1 or (len(parts) == 1 and not text.endswith(' ')):
                            cmd_part = parts[0] if parts else text
                            commands = [
                                ('/os', 'Set device OS (e.g. cisco_ios)'),
                                ('/prompt', 'Override prompt regex'),
                                ('/architect', 'Switch to Architect persona'),
                                ('/engineer', 'Switch to Engineer persona'),
                                ('/trust', 'Enable auto-execute'),
                                ('/untrust', 'Disable auto-execute'),
                                ('/memorize', 'Add fact to memory'),
                                ('/clear', 'Clear memory'),
                                ('/mission', 'Start autonomous mission'),
                                ('/cancel', 'Cancel active mission')
                            ]
                            for cmd, desc in commands:
                                if cmd.startswith(cmd_part.lower()):
                                    yield Completion(cmd, start_position=-len(cmd_part), display_meta=desc)

            copilot_completer = SlashCommandCompleter()

            def _finalize_mission(reason="completed", final_guide=""):
                mission = self.session_state.get('mission', {})
                if not mission or not mission.get('active', False):
                    return
                mission['active'] = False
                if reason == "completed":
                    self.console.print("\n[bold green]🎉 Mission Completed[/bold green]")
                elif reason == "user_cancelled":
                    self.console.print("\n[yellow]Mission cancelled by user.[/yellow]")
                elif reason == "limit_reached":
                    self.console.print("\n[yellow]Mission step limit reached.[/yellow]")

                final_notes = "\n".join(mission.get('scratchpad_notes', []))
                guide = final_guide or mission.get('last_guide', '')
                asst_msg = f"Notes: {final_notes}\nGuide: {guide}" if final_notes else guide
                hist = self.session_state.setdefault("copilot_chat_history", [])
                hist.append({"role": "user", "content": f"/mission {mission.get('goal', '')}"})
                hist.append({"role": "assistant", "content": asst_msg})
                self.session_state["copilot_chat_history"] = hist[-10:]

            while True:
                overrides = {}
                # Check for active mission auto-looping
                mission = self.session_state.get('mission', {})
                is_mission = mission.get('active', False) and not mission.get('paused', False)

                if is_mission:
                    # Force mode_range for mission mode
                    state['context_mode'] = self.mode_range
                    self.session_state['context_mode'] = self.mode_range

                    if mission.get('start_block_idx') is None:
                        mission['start_block_idx'] = state['total_cmds']

                    start_idx = mission.get('start_block_idx', state['total_cmds'])
                    cmds_since_start = max(1, (state['total_cmds'] - start_idx) + 1)
                    state['context_cmd'] = max(state.get('context_cmd', 1), cmds_since_start)
                    self.session_state['context_cmd'] = state['context_cmd']

                    step = mission.get('step', 1)
                    max_steps = mission.get('max_steps', 10)

                    if step > max_steps:
                        ext_session = PromptSession(input=self.pt_input, output=self.pt_output)
                        c_warn = self._get_theme_color("warning", "yellow")
                        import html
                        p_warn = html.escape(f"[Mission Limit Reached ({max_steps} steps)] Extend mission for 10 more steps? (y/n) [y]: ")
                        try:
                            ext_ans = await ext_session.prompt_async(HTML(f'<style fg="{c_warn}" bold="true">{p_warn}</style>'))
                        except (KeyboardInterrupt, EOFError):
                            ext_ans = 'n'

                        if (ext_ans or 'y').lower().strip() in ('y', 'yes'):
                            mission['max_steps'] += 10
                        else:
                            goal = mission.get('goal', '')
                            question = f"[MISSION SUMMARY]: Step limit reached ({max_steps} steps). Provide a concise summary of all findings and current status for: {goal}"
                            clean_question = question
                            mission['active'] = False
                            is_mission = False
                            self.console.print(f"\n[bold cyan]🤖 Generating Final Mission Summary ({max_steps} steps reached)...[/bold cyan]")

                if is_mission:
                    goal = mission.get('goal', '')
                    step = mission.get('step', 1)
                    question = f"[MISSION STEP {step}]: Continue analysis of: {goal}"
                    
                    scratchpad = mission.get('scratchpad_notes', [])
                    if scratchpad:
                        notes_text = "\n".join(f"- {n}" for n in scratchpad)
                        question += f"\n\nPast Mission Notes:\n{notes_text}"
                        
                    clean_question = question
                    self.console.print(f"\n[bold cyan]🤖 Executing Mission Step {step}: {goal}[/bold cyan]")
                elif not is_mission and 'clean_question' in locals() and clean_question.startswith("[MISSION SUMMARY]"):
                    # Pass-through to AI execution for generating final summary
                    pass
                else:
                    # 2. Ask question
                    from prompt_toolkit.styles import Style
                    c_contrast = self._get_theme_color("contrast", "gray")
                    ui_style = Style.from_dict({
                        'bottom-toolbar': f'fg:{c_contrast}',
                    })
                    
                    session = PromptSession(
                        history=self.history, 
                        input=self.pt_input, 
                        output=self.pt_output,
                        completer=copilot_completer,
                        reserve_space_for_menu=0,
                        style=ui_style
                    )
                    try:
                        question = await session.prompt_async(
                            get_prompt_text, 
                            key_bindings=bindings, 
                            bottom_toolbar=get_toolbar,
                            multiline=True
                        )
                    except (KeyboardInterrupt, EOFError):
                        state['cancelled'] = True
                        question = ""
                    
                    if state['cancelled'] or not question.strip() or question.strip().lower() in ['cancel', 'exit', 'quit']:
                        _finalize_mission("user_cancelled")
                        return "cancel", None, None

                    # 3. Process Input via AIService
                    directive = self.ai_service.process_copilot_input(question, self.session_state)
                    
                    if directive["action"] == "mission_start":
                        mission = self.session_state.get('mission', {})
                        mission['start_block_idx'] = state['total_cmds']
                        state['context_mode'] = self.mode_range
                        self.session_state['context_mode'] = self.mode_range
                        state['context_cmd'] = 1
                        self.session_state['context_cmd'] = 1
                        clean_question = f"[MISSION STEP 1]: {directive['clean_prompt']}"
                        overrides = directive.get("overrides", {})
                        self.console.print(f"\n[bold cyan]🤖 Starting Mission: {directive['clean_prompt']}[/bold cyan]")
                    elif directive["action"] == "mission_cancel":
                        _finalize_mission("user_cancelled")
                        state['toolbar_msg'] = 'Mission cancelled'
                        continue
                    elif directive["action"] == "state_update":
                        msg = directive['message']
                        state['toolbar_msg'] = msg
                        state['msg_expiry'] = time.time() + 3 # 3 seconds timeout
                        
                        async def delayed_refresh():
                            await asyncio.sleep(3.1)
                            if state.get('toolbar_msg') == msg:
                                state['toolbar_msg'] = ''
                                try:
                                    from prompt_toolkit.application.current import get_app
                                    app = get_app()
                                    if app: app.invalidate()
                                except: pass
                        asyncio.create_task(delayed_refresh())

                        sys.stdout.write('\x1b[1A\x1b[2K')
                        sys.stdout.flush()
                        continue
                    else:
                        state['toolbar_msg'] = ''
                        if mission.get('active', False):
                            mission['paused'] = False
                            step = mission.get('step', 1)
                            goal = mission.get('goal', '')
                            clean_question = f"[MISSION FEEDBACK (Step {step})]: User provided guidance: {question}. Continue the mission for goal: {goal}"
                            self.console.print(f"\n[bold cyan]🤖 Continuing Mission with User Feedback: {question}[/bold cyan]")
                            overrides = directive.get("overrides", {})
                        else:
                            clean_question = directive.get("clean_prompt", question)
                            overrides = directive.get("overrides", {})
                
                # Merge node_info with session_state and overrides
                merged_node_info = node_info.copy()
                if self.session_state['os']: merged_node_info['os'] = self.session_state['os']
                if self.session_state['prompt']: merged_node_info['prompt'] = self.session_state['prompt']
                merged_node_info['persona'] = self.session_state['persona']
                merged_node_info['trust'] = self.session_state['trust_mode']
                merged_node_info['memories'] = list(self.session_state['memories'])
                merged_node_info['chat_history'] = list(self.session_state.get('copilot_chat_history', []))
                
                for k, v in overrides.items():
                    merged_node_info[k] = v

                # 3. AI Execution
                active_persona = merged_node_info.get('persona', self.session_state.get('persona', 'engineer'))
                persona_color = self._get_theme_color(active_persona, fallback="cyan")
                persona_title = "Network Architect" if active_persona == "architect" else "Network Engineer"
                
                active_buffer = get_active_buffer()
                
                live_text = ""
                first_chunk = True
                
                from rich.rule import Rule
                from rich.status import Status
                from connpy.printer import IncrementalMarkdownParser
                
                md_parser = IncrementalMarkdownParser(console=self.console)
                
                status_spinner = Status(
                    f"[bold {persona_color}]{persona_title}:[/bold {persona_color}] [dim]Thinking...[/dim]",
                    console=self.console,
                    spinner="dots"
                )
                status_spinner.start()
                
                def on_chunk(text):
                    nonlocal live_text, first_chunk
                    if first_chunk:
                        status_spinner.stop()
                        self.console.print(Rule(
                            f"[bold {persona_color}]{persona_title}[/bold {persona_color}]",
                            style=persona_color
                        ))
                        first_chunk = False
                    live_text += text
                    md_parser.feed(text)
                
                ai_task = asyncio.create_task(on_ai_call(active_buffer, clean_question, on_chunk, merged_node_info))
                
                try:
                    while not ai_task.done():
                        await asyncio.sleep(0.05)
                    result = await ai_task
                except asyncio.CancelledError:
                    from contextlib import suppress

                    ai_task.cancel()
                    with suppress(asyncio.CancelledError, Exception):
                        await ai_task
                    status_spinner.stop()
                    _finalize_mission("user_cancelled")
                    return "cancel", None, None
                
                if first_chunk:
                    status_spinner.stop()

                if not first_chunk:
                    md_parser.flush()
                    self.console.print(Rule(style=persona_color))
                
                if not result or result.get("error"):
                    if result and result.get("error"):
                        self.console.print(f"[red]Error: {result['error']}[/red]")
                    _finalize_mission("user_cancelled")
                    return "cancel", None, None

                if first_chunk and result and result.get("guide"):
                    from rich.markdown import Markdown
                    self.console.print(Panel(Markdown(result["guide"]), title=f"[bold {persona_color}]{persona_title}[/bold {persona_color}]", border_style=persona_color))

                # Update copilot_chat_history or mission scratchpad
                if result and not result.get("error"):
                    guide = result.get("guide", "")
                    notes = result.get("notes", "")
                    mission = self.session_state.get('mission', {})
                    if mission.get('active', False):
                        if notes:
                            mission.setdefault('scratchpad_notes', []).append(notes)
                        if guide:
                            mission['last_guide'] = guide
                    else:
                        if guide or notes:
                            asst_msg = f"Notes: {notes}\nGuide: {guide}" if notes else guide
                            hist = self.session_state.setdefault("copilot_chat_history", [])
                            hist.append({"role": "user", "content": clean_question})
                            hist.append({"role": "assistant", "content": asst_msg})
                            self.session_state["copilot_chat_history"] = hist[-10:]
                commands = result.get("commands", [])
                mission = self.session_state.get('mission', {})
                if not commands:
                    if mission.get('active', False):
                        _finalize_mission("completed", result.get("guide", ""))
                    self.console.print("")
                    return "continue", None, None

                risk = result.get("risk_level", "low")
                risk_style = {"low": "success", "high": "warning", "destructive": "error"}.get(risk, "success")
                style_color = self._get_theme_color(risk_style, fallback="green")
                
                cmd_text = "\n".join(f"  {i+1}. {c}" for i, c in enumerate(commands))
                self.console.print(Panel(cmd_text, title=f"[bold {style_color}]Suggested Commands [{risk.upper()}][/bold {style_color}]", border_style=f"bold {style_color}"))

                if merged_node_info.get('trust', False) and risk != "destructive":
                    self.console.print(f"[dim]⚙️ Auto-executing (Trust Mode)[/dim]")
                    if mission.get('active', False):
                        mission['step'] = mission.get('step', 1) + 1
                    return "send_all", commands, None

                confirm_session = PromptSession(input=self.pt_input, output=self.pt_output)
                c_bindings = KeyBindings()
                @c_bindings.add('escape', eager=True)
                @c_bindings.add('c-c')
                def _(ev): ev.app.exit(result='n')
                
                import html
                try:
                    p_text = html.escape(f"Send? (y/n/e/range) [n]: ")
                    action = await confirm_session.prompt_async(HTML(f'<style fg="{style_color}" bold="true">{p_text}</style>'), key_bindings=c_bindings)
                except (KeyboardInterrupt, EOFError):
                    _finalize_mission("user_cancelled", result.get("guide", ""))
                    self.console.print("")
                    return "continue", None, None

                def parse_indices(text, max_len):
                    indices = []
                    parts = text.replace(',', ' ').split()
                    for part in parts:
                        if '-' in part:
                            try:
                                start, end = map(int, part.split('-'))
                                indices.extend(range(start-1, end))
                            except: continue
                        elif part.isdigit():
                            indices.append(int(part)-1)
                    return [i for i in sorted(set(indices)) if 0 <= i < max_len]

                action_l = (action or "n").lower().strip()
                if action_l in ('y', 'yes', 'all'):
                    if mission.get('active', False):
                        mission['step'] = mission.get('step', 1) + 1
                    return "send_all", commands, None
                
                if re.match(r'^[0-9,\-\s]+$', action_l):
                    selected_idxs = parse_indices(action_l, len(commands))
                    if selected_idxs:
                        if mission.get('active', False):
                            mission['step'] = mission.get('step', 1) + 1
                        return "send_all", [commands[i] for i in selected_idxs], None

                elif action_l.startswith('e'):
                    selection_str = action_l[1:].strip()
                    if selection_str:
                        idxs = parse_indices(selection_str, len(commands))
                        cmds_to_edit = [commands[i] for i in idxs] if idxs else commands
                    else:
                        cmds_to_edit = commands

                    target = "\n".join(cmds_to_edit)
                    e_bindings = KeyBindings()
                    @e_bindings.add('c-j')
                    def _(ev): ev.app.exit(result=ev.app.current_buffer.text)
                    @e_bindings.add('escape', 'enter')
                    def _(ev): ev.app.exit(result=ev.app.current_buffer.text)
                    @e_bindings.add('escape')
                    def _(ev): ev.app.exit(result='')
                    
                    c_edit = self._get_theme_color("user_prompt", "cyan")
                    import html
                    e_text = html.escape("Edit (Ctrl+Enter or Esc+Enter to submit):\n")
                    try:
                        edited = await confirm_session.prompt_async(
                            HTML(f'<style fg="{c_edit}">{e_text}</style>'),
                            default=target, multiline=True, key_bindings=e_bindings
                        )
                    except (KeyboardInterrupt, EOFError):
                        if mission.get('active', False):
                            mission['paused'] = True
                            self.console.print("\n[yellow]⏸️  Mission Paused — Provide feedback to redirect, or type /cancel to abort.[/yellow]")
                        self.console.print("")
                        return "continue", None, None

                    if edited and edited.strip():
                        lines = [l.strip() for l in edited.split('\n') if l.strip()]
                        if mission.get('active', False):
                            mission['step'] = mission.get('step', 1) + 1
                        return "custom", None, lines

                # User rejected/cancelled the commands
                if mission.get('active', False):
                    mission['paused'] = True
                    self.console.print("\n[yellow]⏸️  Mission Paused — Provide feedback to redirect, or type /cancel to abort.[/yellow]")
                    
                self.console.print("")
                return "continue", None, None
            
            return "cancel", None, None

        finally:
            state['cancelled'] = True

