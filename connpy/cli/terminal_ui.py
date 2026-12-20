from __future__ import annotations

import asyncio
import contextlib
import copy
import datetime
import re
import sys
import time
from collections.abc import Callable
from typing import Any

from prompt_toolkit import PromptSession
from prompt_toolkit.filters import has_completions
from prompt_toolkit.formatted_text import HTML
from prompt_toolkit.history import InMemoryHistory
from prompt_toolkit.key_binding import KeyBindings
from rich.console import Console
from rich.panel import Panel
from rich.style import Style
from rich.theme import Theme

from connpy.utils import log_cleaner

from .. import printer as _printer_mod
from ..printer import connpy_theme, get_active_styles
from .hud_mux import (
    AsyncRawStdinReader,
    HudPalette,
    KeyEvent,
    compile_hud_palette,
    display_width,
    sanitize_hud_text,
    truncate_to_width,
)

__all__ = [
    "AsyncRawStdinReader",
    "CopilotInterface",
    "KeyEvent",
    "count_captured_command_blocks",
    "format_insert_without_enter",
]

_UTC = datetime.timezone.utc  # noqa: UP017
_INITIAL_CONNPY_THEME = connpy_theme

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


def _extract_color_hex_or_name(style: Style | None, fallback: str) -> str:
    if style and style.color and not style.color.is_default:
        return style.color.triplet.hex if style.color.triplet else style.color.name
    return fallback


def _build_active_rich_theme(config: Any = None) -> Theme:
    # Tier 1: Explicit test monkeypatch on terminal_ui.connpy_theme
    if connpy_theme is not _INITIAL_CONNPY_THEME:
        return connpy_theme
    # Tier 2: Runtime printer.apply_theme(...) active on thread
    with contextlib.suppress(Exception):
        local_theme = getattr(_printer_mod._get_local(), "theme", None)
        if isinstance(local_theme, Theme) and local_theme is not _INITIAL_CONNPY_THEME:
            return local_theme
    # Tier 3: Per-instance config['theme'] or _global_active_styles
    with contextlib.suppress(Exception):
        active = get_active_styles(config)
        if isinstance(active, dict):
            valid_styles: dict[str, str] = {}
            for k, v in active.items():
                if isinstance(k, str) and isinstance(v, str) and v.strip():
                    with contextlib.suppress(Exception):
                        Style.parse(v.strip())
                        valid_styles[k] = v.strip()
            if valid_styles:
                return Theme(valid_styles)
    # Tier 4: Default connpy_theme
    return connpy_theme


def _resolve_palette(hud_mux: Any = None, config: Any = None) -> HudPalette:
    if hud_mux is not None and isinstance(getattr(hud_mux, "palette", None), HudPalette):
        return hud_mux.palette
    return compile_hud_palette(get_active_styles(config))


def _parse_command_indices(text: str, max_len: int) -> list[int]:
    """Parse 1-based command indices/ranges (e.g. '1-3,5') into sorted 0-based indices."""
    if max_len <= 0 or not text:
        return []
    cleaned = text.strip()
    if not cleaned or not re.match(r"^[0-9,\-\s]+$", cleaned):
        return []
    indices: list[int] = []
    for part in cleaned.replace(",", " ").split():
        if "-" in part:
            bounds = part.split("-")
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                return []
            start_i, end_i = int(bounds[0]), int(bounds[1])
            if start_i > end_i or start_i < 1:
                return []
            indices.extend(range(start_i - 1, end_i))
        elif part.isdigit():
            val = int(part)
            if val < 1:
                return []
            indices.append(val - 1)
        else:
            return []
    return [i for i in sorted(set(indices)) if 0 <= i < max_len]


def _format_slash_hint(matches: list[str], budget: int) -> str:
    if not matches or budget <= 0:
        return ""
    full = "Available: " + " ".join(matches)
    if display_width(full) <= budget:
        return full
    fitted: list[str] = []
    cur_prefix = "Available: "
    for idx, cmd in enumerate(matches):
        rem_cnt = len(matches) - idx - 1
        tail = f" (+{rem_cnt})" if rem_cnt > 0 else ""
        candidate = cur_prefix + (" " if fitted else "") + cmd + tail
        if display_width(candidate) <= budget:
            fitted.append(cmd)
            cur_prefix += (" " if len(fitted) > 1 else "") + cmd
        else:
            break
    if fitted:
        rem = len(matches) - len(fitted)
        return f"Available: {' '.join(fitted)}" + (f" (+{rem})" if rem > 0 else "")
    return truncate_to_width(full, budget)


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


def _render_static_overlay(
    text: str,
    cols: int,
    *,
    fg_ansi: str = "",
    palette: HudPalette | None = None,
) -> bytes:
    pal = palette if palette is not None else compile_hud_palette(get_active_styles())
    eff_fg = fg_ansi or pal.info_sgr
    max_vis = max(1, cols - 1)
    clean = sanitize_hud_text(text)
    fit = truncate_to_width(clean, max_vis)
    pad = max(0, max_vis - display_width(fit))
    return (
        f"{pal.bg_sgr}{pal.fg_sgr}{eff_fg}{fit}{pal.reset_span_sgr}{' ' * pad}".encode()
        + pal.bce_tail
    )


def _render_confirm_bar(
    cols: int,
    risk: str,
    *,
    allow_range: bool = False,
    notice: str = "",
    palette: HudPalette | None = None,
) -> bytes:
    pal = palette if palette is not None else compile_hud_palette(get_active_styles())
    max_vis = max(1, cols - 1)
    if allow_range:
        full_text = "[y] Ejecutar · [i] Insertar · [e] Editar · [1-N] Rango · [n] Volver"
        text = full_text if display_width(full_text) <= max_vis else "[y] [i] [e] [1-N] [n]"
    else:
        full_text = "[y] Ejecutar · [i] Insertar sin Enter · [e] Editar · [n] Volver"
        if display_width(full_text) <= max_vis:
            text = full_text
        else:
            med_text = "[y] Ejec · [i] Ins · [e] Edit · [n] Volver"
            text = med_text if display_width(med_text) <= max_vis else "[y] [i] [e] [n]"
    if notice:
        clean_notice = sanitize_hud_text(notice)
        combined = f"{clean_notice} · {text}"
        if display_width(combined) <= max_vis:
            fit_bar = text
            pad = max(0, max_vis - display_width(clean_notice) - 3 - display_width(fit_bar))
            fg = (
                pal.bold_error_sgr
                if risk == "destructive"
                else pal.bold_warning_sgr
                if risk == "high"
                else pal.bold_success_sgr
            )
            return (
                f"{pal.bg_sgr}{pal.fg_sgr}{pal.bold_warning_sgr}{clean_notice}{pal.reset_span_sgr}"
                f"{pal.dim_sgr} · {pal.reset_span_sgr}{fg}{fit_bar}{pal.reset_span_sgr}{' ' * pad}"
            ).encode() + pal.bce_tail
        return _render_static_overlay(clean_notice, cols, fg_ansi=pal.bold_warning_sgr, palette=pal)
    fg = (
        pal.bold_error_sgr
        if risk == "destructive"
        else pal.bold_warning_sgr
        if risk == "high"
        else pal.bold_success_sgr
    )
    return _render_static_overlay(text, cols, fg_ansi=fg, palette=pal)


def _render_sliding_line_overlay(
    prefix: str,
    text: str,
    cursor_pos: int,
    cols: int,
    *,
    prefix_ansi: str = "",
    prefix_formatted: str = "",
    show_newline_glyph: bool = False,
    suffix: str = "",
    suffix_ansi: str = "",
    prioritize_suffix: bool = False,
    palette: HudPalette | None = None,
) -> bytes:
    pal = palette if palette is not None else compile_hud_palette(get_active_styles())
    eff_prefix_ansi = prefix_ansi or pal.bold_info_sgr
    eff_suffix_ansi = suffix_ansi or pal.dim_sgr
    max_vis = max(1, cols - 1)
    suffix_text = sanitize_hud_text(suffix)

    raw_safe_prefix = sanitize_hud_text(prefix)
    max_prefix_w = (
        max(4, max_vis - 18) if (suffix_text and max_vis >= 22) else max(1, max_vis - 4)
    )
    if display_width(raw_safe_prefix) > max_prefix_w:
        safe_prefix = truncate_to_width(raw_safe_prefix, max_prefix_w)
        rendered_prefix = f"{eff_prefix_ansi}{safe_prefix}{pal.reset_span_sgr}"
    else:
        safe_prefix = raw_safe_prefix
        rendered_prefix = (
            prefix_formatted
            if prefix_formatted
            else f"{eff_prefix_ansi}{safe_prefix}{pal.reset_span_sgr}"
        )

    prefix_w = display_width(safe_prefix)
    if prefix_w >= max_vis:
        trimmed = truncate_to_width(safe_prefix, max_vis)
        pad_tail = max(0, max_vis - display_width(trimmed))
        return (
            f"{pal.bg_sgr}{pal.fg_sgr}{eff_prefix_ansi}{trimmed}{pal.reset_span_sgr}{' ' * pad_tail}"
        ).encode() + pal.bce_tail

    body_avail = max(1, max_vis - prefix_w)
    sep = " │ " if cols >= 60 else " "
    sep_w = display_width(sep)

    disp_chars = [
        ("⏎" if show_newline_glyph else " ")
        if ch == "\n"
        else (" " if (ord(ch) < 32 or ord(ch) == 0x7F) else ch)
        for ch in text
    ]
    n = len(disp_chars)
    cur = max(0, min(cursor_pos, n))
    nat_input_w = sum(display_width(ch) for ch in disp_chars) + (1 if cur >= n else 0)

    if not suffix_text or body_avail < 18:
        eff_sep = ""
        eff_suffix = ""
        input_avail = body_avail
    elif nat_input_w + sep_w + display_width(suffix_text) <= body_avail:
        eff_sep = sep
        eff_suffix = suffix_text
        input_avail = body_avail - sep_w - display_width(eff_suffix)
    elif prioritize_suffix:
        min_input_w = max(8, min(18, body_avail * 2 // 5))
        suffix_budget = body_avail - min_input_w - sep_w
        if suffix_budget >= 6:
            eff_suffix = truncate_to_width(suffix_text, suffix_budget)
            eff_sep = sep
            input_avail = body_avail - sep_w - display_width(eff_suffix)
        else:
            eff_sep = ""
            eff_suffix = ""
            input_avail = body_avail
    else:
        suffix_budget = (
            min(22, body_avail // 4, body_avail - 12 - sep_w)
            if (cols >= 64 and body_avail >= 32)
            else 0
        )
        if suffix_budget >= 6:
            eff_suffix = truncate_to_width(suffix_text, suffix_budget)
            eff_sep = sep
            input_avail = body_avail - sep_w - display_width(eff_suffix)
        else:
            eff_sep = ""
            eff_suffix = ""
            input_avail = body_avail

    cur_ch = disp_chars[cur] if cur < n else "█"
    cur_w = max(1, display_width(cur_ch))
    left = 0
    before_w = sum(display_width(ch) for ch in disp_chars[:cur])
    while left < cur and before_w + cur_w > input_avail:
        before_w -= display_width(disp_chars[left])
        left += 1

    if cur_w > input_avail and cur < n:
        clipped_cur = truncate_to_width(disp_chars[cur], input_avail)
        cur_s = f"\x1b[7m{clipped_cur}\x1b[27m"
        before_s = ""
        after_s = ""
        used_w = display_width(clipped_cur)
    else:
        right = cur + 1 if cur < n else cur
        used_w = before_w + cur_w
        while right < n:
            ch_w = display_width(disp_chars[right])
            if used_w + ch_w > input_avail:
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

    pad_mid = max(
        0,
        max_vis - prefix_w - used_w - display_width(eff_sep) - display_width(eff_suffix),
    )
    tail_s = ""
    if eff_suffix:
        tail_s = (
            f"{pal.dim_sgr}{eff_sep}{pal.reset_span_sgr}"
            f"{eff_suffix_ansi}{eff_suffix}{pal.reset_span_sgr}"
        )
    line = (
        f"{pal.bg_sgr}{pal.fg_sgr}{rendered_prefix}"
        f"{before_s}{cur_s}{after_s}{' ' * pad_mid}{tail_s}"
    )
    return line.encode("utf-8") + pal.bce_tail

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

        active_theme = _build_active_rich_theme(config)
        if rich_file:
            self.console = Console(theme=active_theme, force_terminal=True, file=rich_file)
        else:
            self.console = Console(theme=active_theme)

    def _sync_session_context(self, state: dict):
        """Persist current context mode, depth, total commands, and total lines into session_state."""
        self.session_state['context_mode'] = state['context_mode']
        self.session_state['context_cmd'] = state['context_cmd']
        self.session_state['context_lines'] = state['context_lines']
        self.session_state['last_total_cmds'] = state['total_cmds']
        self.session_state['last_total_lines'] = state['total_lines']

    def _get_theme_color(self, style_name: str, fallback: str = "white") -> str:
        """Extract Hex or ANSI color name from the active rich theme using 4-tier precedence."""
        try:
            # Tier 1: Explicit test monkeypatch on terminal_ui.connpy_theme
            if connpy_theme is not _INITIAL_CONNPY_THEME:
                style = connpy_theme.styles.get(style_name)
                if style is not None:
                    return _extract_color_hex_or_name(style, fallback)
                return fallback
            # Tier 2: Runtime printer.apply_theme(...) active on thread
            local_theme = getattr(_printer_mod._get_local(), "theme", None)
            if isinstance(local_theme, Theme) and local_theme is not _INITIAL_CONNPY_THEME:
                style = local_theme.styles.get(style_name)
                if style is not None:
                    return _extract_color_hex_or_name(style, fallback)
            # Tier 3: Per-instance self.config["theme"] or _global_active_styles
            active = get_active_styles(getattr(self, "config", None))
            spec = active.get(style_name) if isinstance(active, dict) else None
            if isinstance(spec, str) and spec.strip():
                try:
                    style = Style.parse(spec.strip())
                except Exception:  # noqa: BLE001
                    style = None
                if style is not None:
                    return _extract_color_hex_or_name(style, fallback)
            # Tier 4: Default connpy_theme / fallback
            style = connpy_theme.styles.get(style_name)
            return _extract_color_hex_or_name(style, fallback)
        except Exception:  # noqa: BLE001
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

    def _format_prompt_segments(
        self,
        raw_bytes: bytes,
        buffer: str,
        blocks: list[tuple],
        state: dict[str, Any],
        cols: int,
        palette: HudPalette,
    ) -> tuple[str, str]:
        """Return (plain_prefix, ansi_prefix) bounded for narrow terminals (C3)."""
        max_vis = max(1, cols - 1)
        is_arch = str(self.session_state.get("persona") or "engineer").lower().startswith("arch")
        role_tag = "Arch" if is_arch else "Eng"
        role_sgr = palette.bold_architect_sgr if is_arch else palette.bold_engineer_sgr
        trust_on = bool(self.session_state.get("trust_mode", False))

        if cols >= 60:
            trust_plain = " ⚡TRUST" if trust_on else ""
            if state["context_mode"] == self.mode_lines:
                ctx_plain = f" [Ctx: {state['context_lines']}/{state['total_lines']}L]: "
            else:
                active = self._get_active_context_buffer(raw_bytes, buffer, blocks, state)
                lines_count = len(active.split("\n"))
                mode_str = {self.mode_range: "Range", self.mode_single: "Cmd"}.get(
                    state["context_mode"], "Range"
                )
                ctx_plain = f" [{mode_str} {state['context_cmd']} ~{lines_count}L]: "
        else:
            trust_plain = "⚡" if trust_on else ""
            if state["context_mode"] == self.mode_lines:
                ctx_plain = f"[{state['context_lines']}L]: "
            else:
                mode_char = "R" if state["context_mode"] == self.mode_range else "C"
                ctx_plain = f"[{mode_char}{state['context_cmd']}]: "

        max_prefix_w = max(4, max_vis - 18) if max_vis >= 22 else max(1, max_vis - 4)
        total_w = display_width(role_tag) + display_width(trust_plain) + display_width(ctx_plain)
        if total_w > max_prefix_w:
            rem = max(0, max_prefix_w - display_width(role_tag) - display_width(trust_plain))
            if rem >= 2 and ctx_plain.endswith(": "):
                ctx_plain = truncate_to_width(ctx_plain[:-2], rem - 2) + ": "
            else:
                ctx_plain = truncate_to_width(ctx_plain, rem)
            if display_width(role_tag) + display_width(trust_plain) + display_width(ctx_plain) > max_prefix_w:
                full_plain = truncate_to_width(role_tag + trust_plain + ctx_plain, max_prefix_w)
                return full_plain, f"{role_sgr}{full_plain}{palette.reset_span_sgr}"

        plain_prefix = f"{role_tag}{trust_plain}{ctx_plain}"
        rst = palette.reset_span_sgr
        ansi_parts = [f"{role_sgr}{role_tag}{rst}"]
        if trust_plain:
            ansi_parts.append(f"{palette.bold_warning_sgr}{trust_plain}{rst}")
        if ctx_plain:
            ansi_parts.append(f"{palette.user_prompt_sgr}{ctx_plain}{rst}")
        return plain_prefix, "".join(ansi_parts)

    def _format_context_preview(
        self,
        blocks: list[tuple],
        state: dict[str, Any],
        *,
        compact: bool = False,
    ) -> str:
        """Format prompt-cleaned live context preview for RANGE, SINGLE, or LINES mode."""
        if state["context_mode"] == self.mode_lines:
            if compact:
                return f"▶ {state['context_lines']}/{state['total_lines']}L"
            return f"▶ [Tab: LINES] {state['context_lines']}/{state['total_lines']}L"
        if not blocks:
            return "▶ (empty)" if compact else "▶ [Tab: RANGE] (empty)"

        m_label = {self.mode_range: "RANGE", self.mode_single: "SINGLE"}.get(
            state["context_mode"], "RANGE"
        )
        idx = max(0, min(len(blocks) - 1, state["total_cmds"] - state["context_cmd"]))

        def _clean_preview(text: str) -> str:
            original = str(text).strip().replace("\r", "").replace("\n", " ")
            cleaned = re.sub(r"^.*?[#>$%]\s*", "", original)
            return cleaned if cleaned else original

        if state["context_mode"] == self.mode_range:
            range_blocks = blocks[idx:]
            if len(range_blocks) > 1:
                range_blocks = range_blocks[:-1]
            previews: list[str] = []
            for blk in range_blocks:
                p = _clean_preview(blk[2])
                if p:
                    if len(p) > 25:
                        p = p[:22].rstrip(" .,-_") + "…"
                    previews.append(p)
            if not previews:
                desc = _clean_preview(blocks[idx][2])
            elif len(previews) <= 3:
                desc = " + ".join(previews)
            else:
                desc = f"{previews[0]} + {previews[1]} + {previews[2]} (+{len(previews) - 3})"
        else:
            desc = _clean_preview(blocks[idx][2])

        return f"▶ {desc}" if compact else f"▶ [Tab: {m_label}] {desc}"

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
        on_os_change: Callable[[str], None] | None = None,
    ):
        from rich.markdown import Markdown
        from rich.rule import Rule

        from connpy.printer import IncrementalMarkdownParser

        def _cur_pal() -> HudPalette:
            return _resolve_palette(hud_mux, self.config)

        buffer, blocks, state = self._init_context_state(
            raw_bytes, node_info, cmd_byte_positions=cmd_byte_positions, blocks=blocks
        )
        loop = asyncio.get_running_loop()
        scroll_writer = _HudScrollRegionWriter(hud_mux)
        scroll_console = Console(
            theme=_build_active_rich_theme(self.config),
            force_terminal=True,
            file=scroll_writer,
            width=max(20, hud_mux.cols - 1),
        )

        def _sync_scroll_console_width(cols_override: int | None = None) -> int:
            raw_cols = cols_override if cols_override is not None else getattr(hud_mux, "cols", 80)
            target_w = max(20, int(raw_cols or 80) - 1)
            if scroll_console.width != target_w:
                scroll_console.width = target_w
            return target_w

        if hasattr(hud_mux, "set_resize_observer"):
            hud_mux.set_resize_observer(lambda _r, c: _sync_scroll_console_width(c))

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

        def _paint_prompt(
            cur_buf: str,
            cur_pos: int,
            *,
            fb: tuple[str, str],
            blks: list[tuple],
            st: dict[str, Any],
            pflag: bool,
            doc_buf: str,
        ) -> None:
            fb_txt, fb_sgr = fb
            is_slash = (
                cur_buf.startswith("/")
                and " " not in cur_buf
                and "\n" not in cur_buf
            )
            slash_matches = (
                [cmd for cmd in _SLASH_COMMANDS if cmd.startswith(cur_buf.lower())]
                if is_slash
                else []
            )
            _blocks_snap = list(blks)
            _state_snap = dict(st)

            def _render_prompt(
                cols: int,
                _b: str = cur_buf,
                _pos: int = cur_pos,
                _fb_t: str = fb_txt,
                _fb_s: str = fb_sgr,
                _smatches: list[str] = slash_matches,
                _blks: list[tuple] = _blocks_snap,
                _st: dict[str, Any] = _state_snap,
                _pflag: bool = pflag,
                _doc_buf: str = doc_buf,
            ) -> bytes:
                pal = _cur_pal()
                plain_p, ansi_p = self._format_prompt_segments(
                    raw_bytes, _doc_buf, _blks, _st, cols, pal
                )
                if _smatches:
                    hint_budget = max(8, cols - 1 - display_width(plain_p) - 4)
                    suffix_txt = _format_slash_hint(_smatches, hint_budget)
                    suffix_sgr = pal.warning_sgr
                    prio = True
                elif _fb_t:
                    suffix_txt = _fb_t
                    suffix_sgr = _fb_s or pal.success_sgr
                    prio = True
                else:
                    suffix_txt = self._format_context_preview(
                        _blks, _st, compact=(cols < 60)
                    )
                    suffix_sgr = pal.info_sgr if _pflag else pal.dim_sgr
                    prio = _pflag
                return _render_sliding_line_overlay(
                    plain_p,
                    _b,
                    _pos,
                    cols,
                    prefix_formatted=ansi_p,
                    show_newline_glyph=True,
                    suffix=suffix_txt,
                    suffix_ansi=suffix_sgr,
                    prioritize_suffix=prio,
                    palette=pal,
                )

            hud_mux.set_row_overlay(_render_prompt)

        def _pause_mission_for_insert(cur_mission: Any) -> None:
            if isinstance(cur_mission, dict) and cur_mission.get("active", False):
                cur_mission["paused"] = True
                self.session_state["last_hud_status_msg"] = (
                    "⏸ Mission paused (^Space feedback / /cancel)"
                )

        def _paint_range(cur_rbuf: str, cur_rcur: int, *, num_cmds: int) -> None:
            rprefix = f"Range [1-{num_cmds}]: "

            def _render_range(
                cols: int,
                _p: str = rprefix,
                _b: str = cur_rbuf,
                _pos: int = cur_rcur,
            ) -> bytes:
                pal = _cur_pal()
                return _render_sliding_line_overlay(
                    _p,
                    _b,
                    _pos,
                    cols,
                    prefix_ansi=pal.bold_info_sgr,
                    palette=pal,
                )

            hud_mux.set_row_overlay(_render_range)

        return_action = "silent_cancel"
        inline_feedback: tuple[str, str] = ("", "")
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
                                lambda c, _m=limit_msg: _render_static_overlay(
                                    _m, c, fg_ansi=_cur_pal().bold_warning_sgr, palette=_cur_pal()
                                )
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
                        ctx_preview_active = False

                        _paint_prompt(
                            buf,
                            cursor_pos,
                            fb=inline_feedback,
                            blks=blocks,
                            st=state,
                            pflag=ctx_preview_active,
                            doc_buf=buffer,
                        )
                        submitted: str | None = None
                        while True:
                            ev = await reader.read_key()
                            if ev.kind in ("escape", "c-c", "eof"):
                                state["cancelled"] = True
                                break
                            if ev.kind == "enter":
                                submitted = buf
                                break
                            if ev.kind == "newline":
                                tab_matches = []
                                ctx_preview_active = False
                                inline_feedback = ("", "")
                                buf = buf[:cursor_pos] + "\n" + buf[cursor_pos:]
                                cursor_pos += 1
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )
                                continue
                            if ev.kind == "c-up":
                                ctx_preview_active = True
                                inline_feedback = ("", "")
                                self._adjust_context(state, 1)
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )
                                continue
                            if ev.kind == "c-down":
                                ctx_preview_active = True
                                inline_feedback = ("", "")
                                self._adjust_context(state, -1)
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )
                                continue
                            if ev.kind == "tab":
                                inline_feedback = ("", "")
                                if buf.startswith("/") and " " not in buf and "\n" not in buf:
                                    if tab_matches and buf == tab_matches[tab_idx]:
                                        tab_idx = (tab_idx + 1) % len(tab_matches)
                                    else:
                                        tab_matches = [
                                            cmd
                                            for cmd in _SLASH_COMMANDS
                                            if cmd.startswith(buf.lower())
                                        ]
                                        tab_idx = 0
                                    if tab_matches:
                                        buf = tab_matches[tab_idx]
                                        cursor_pos = len(buf)
                                else:
                                    tab_matches = []
                                    ctx_preview_active = True
                                    self._cycle_context_mode(state)
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )
                                continue
                            if ev.kind == "up":
                                tab_matches = []
                                ctx_preview_active = False
                                inline_feedback = ("", "")
                                if hist_items:
                                    if hist_idx is None:
                                        saved_draft = buf
                                        hist_idx = len(hist_items) - 1
                                    elif hist_idx > 0:
                                        hist_idx -= 1
                                    buf = hist_items[hist_idx]
                                    cursor_pos = len(buf)
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )
                                continue
                            if ev.kind == "down":
                                tab_matches = []
                                ctx_preview_active = False
                                inline_feedback = ("", "")
                                if hist_idx is not None:
                                    if hist_idx < len(hist_items) - 1:
                                        hist_idx += 1
                                        buf = hist_items[hist_idx]
                                    else:
                                        hist_idx = None
                                        buf = saved_draft
                                    cursor_pos = len(buf)
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )
                                continue
                            if ev.kind == "left":
                                tab_matches = []
                                if cursor_pos > 0:
                                    cursor_pos -= 1
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )
                                continue
                            if ev.kind == "right":
                                tab_matches = []
                                if cursor_pos < len(buf):
                                    cursor_pos += 1
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )
                                continue
                            if ev.kind == "home":
                                tab_matches = []
                                cursor_pos = 0
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )
                                continue
                            if ev.kind == "end":
                                tab_matches = []
                                cursor_pos = len(buf)
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )
                                continue
                            if ev.kind == "backspace":
                                tab_matches = []
                                inline_feedback = ("", "")
                                if cursor_pos > 0:
                                    buf = buf[: cursor_pos - 1] + buf[cursor_pos:]
                                    cursor_pos -= 1
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )
                                continue
                            if ev.kind == "delete":
                                tab_matches = []
                                inline_feedback = ("", "")
                                if cursor_pos < len(buf):
                                    buf = buf[:cursor_pos] + buf[cursor_pos + 1 :]
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )
                                continue
                            if ev.kind == "c-u":
                                tab_matches = []
                                inline_feedback = ("", "")
                                buf = buf[cursor_pos:]
                                cursor_pos = 0
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )
                                continue
                            if ev.kind == "c-k":
                                tab_matches = []
                                inline_feedback = ("", "")
                                buf = buf[:cursor_pos]
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )
                                continue
                            if ev.kind == "c-w":
                                tab_matches = []
                                inline_feedback = ("", "")
                                if cursor_pos > 0:
                                    before = buf[:cursor_pos].rstrip(" \t\n")
                                    cut = max(
                                        before.rfind(" "),
                                        before.rfind("\t"),
                                        before.rfind("\n"),
                                    ) + 1
                                    buf = buf[:cut] + buf[cursor_pos:]
                                    cursor_pos = cut
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )
                                continue
                            if ev.kind == "paste":
                                tab_matches = []
                                ctx_preview_active = False
                                inline_feedback = ("", "")
                                norm_p = ev.text.replace("\r\n", "\n").replace("\r", "\n")
                                buf = buf[:cursor_pos] + norm_p + buf[cursor_pos:]
                                cursor_pos += len(norm_p)
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )
                                continue
                            if ev.kind == "char":
                                tab_matches = []
                                ctx_preview_active = False
                                inline_feedback = ("", "")
                                buf = buf[:cursor_pos] + ev.text + buf[cursor_pos:]
                                cursor_pos += len(ev.text)
                                _paint_prompt(
                                    buf,
                                    cursor_pos,
                                    fb=inline_feedback,
                                    blks=blocks,
                                    st=state,
                                    pflag=ctx_preview_active,
                                    doc_buf=buffer,
                                )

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
                            pal_now = _cur_pal()
                            if directive["action"] == "mission_cancel":
                                _finalize_mission_hud("user_cancelled")
                                inline_feedback = ("✓ Mission cancelled", pal_now.warning_sgr)
                            else:
                                msg = str(directive.get("message") or "")
                                is_warn = msg.startswith(("Usage:", "No active"))
                                if msg:
                                    prefix_icon = "⚠ " if is_warn else "✓ "
                                    inline_feedback = (
                                        f"{prefix_icon}{msg}",
                                        pal_now.warning_sgr if is_warn else pal_now.success_sgr,
                                    )
                                else:
                                    inline_feedback = ("", "")

                                stripped_q = question.strip()
                                if not is_warn and stripped_q.lower().startswith("/prompt "):
                                    new_prompt = self.session_state.get("prompt")
                                    if new_prompt:
                                        try:
                                            re.compile(str(new_prompt))
                                        except re.error as regex_exc:
                                            inline_feedback = (
                                                f"⚠ Invalid regex: {regex_exc}",
                                                pal_now.warning_sgr,
                                            )
                                        else:
                                            node_info["prompt"] = str(new_prompt)
                                            if cmd_byte_positions is not None:
                                                buffer, blocks, state = self._init_context_state(
                                                    raw_bytes,
                                                    node_info,
                                                    cmd_byte_positions=cmd_byte_positions,
                                                    blocks=None,
                                                )
                                            else:
                                                last_line = (
                                                    buffer.split("\n")[-1].strip()
                                                    if buffer.strip()
                                                    else "(prompt)"
                                                )
                                                rebuilt = self.ai_service.build_context_blocks(
                                                    raw_bytes,
                                                    None,
                                                    node_info,
                                                    last_line=last_line,
                                                )
                                                buffer, blocks, state = self._init_context_state(
                                                    raw_bytes,
                                                    node_info,
                                                    cmd_byte_positions=None,
                                                    blocks=rebuilt,
                                                )
                                elif not is_warn and stripped_q.lower().startswith("/os "):
                                    new_os = sanitize_hud_text(
                                        str(self.session_state.get("os") or "")
                                    ).strip()
                                    if new_os:
                                        node_info["os"] = new_os
                                        if callable(on_os_change):
                                            on_os_change(new_os)
                                        else:
                                            hud_mux.set_session_meta(os_alias=new_os)
                                            with hud_mux._lock:
                                                hud_mux.tracker.os_family = new_os.lower()

                            hud_mux.update_copilot_state(
                                persona=str(self.session_state.get("persona") or "engineer"),
                                context_count=count_captured_command_blocks(blocks, raw_bytes),
                                trust=bool(self.session_state.get("trust_mode", False)),
                                status_msg=inline_feedback[0],
                            )
                            self.session_state["last_hud_status_msg"] = inline_feedback[0]
                            continue

                        inline_feedback = ("", "")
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

                    # R2: Clear stale transient status before starting Step-2 AI call.
                    self.session_state["last_hud_status_msg"] = ""
                    if hasattr(hud_mux, "clear_transient_status"):
                        hud_mux.clear_transient_status()

                    # Step 2: AI execution with active-only spinner + cursor-preserving scroll output
                    merged_node_info = node_info.copy()
                    if self.session_state["os"]:
                        merged_node_info["os"] = self.session_state["os"]
                    if self.session_state["prompt"]:
                        merged_node_info["prompt"] = self.session_state["prompt"]
                    merged_node_info["persona"] = self.session_state["persona"]
                    merged_node_info["trust"] = self.session_state["trust_mode"]
                    merged_node_info["trust_mode"] = self.session_state["trust_mode"]
                    merged_node_info["memories"] = list(self.session_state["memories"])
                    chat_hist = list(self.session_state.get("copilot_chat_history", []))
                    merged_node_info["chat_history"] = chat_hist
                    merged_node_info["copilot_chat_history"] = chat_hist
                    merged_node_info["context_mode"] = self.session_state.get(
                        "context_mode", state["context_mode"]
                    )
                    merged_node_info["context_cmd"] = self.session_state.get(
                        "context_cmd", state["context_cmd"]
                    )
                    merged_node_info["context_lines"] = self.session_state.get(
                        "context_lines", state["context_lines"]
                    )
                    if isinstance(self.session_state.get("mission"), dict):
                        merged_node_info["mission"] = copy.deepcopy(self.session_state["mission"])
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

                    _sync_scroll_console_width()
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
                        _sync_scroll_console_width()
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
                        _is_arch: bool = (active_persona == "architect"),
                    ) -> None:
                        idx = 0
                        while not _stop.is_set():
                            frame = _SPINNER_FRAMES[idx % len(_SPINNER_FRAMES)]
                            idx += 1
                            msg = f"{frame} 🤖 {_role}: Thinking... (Esc cancel)"

                            def _render_spin(
                                cols: int,
                                _m: str = msg,
                                _arch: bool = _is_arch,
                            ) -> bytes:
                                pal = _cur_pal()
                                fg = pal.bold_architect_sgr if _arch else pal.bold_engineer_sgr
                                return _render_static_overlay(_m, cols, fg_ansi=fg, palette=pal)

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
                                _sync_scroll_console_width()
                                md_parser.flush()
                        with contextlib.suppress(Exception):
                            scroll_writer.flush()

                    if cancelled_during_ai:
                        _finalize_mission_hud("user_cancelled")
                        self.session_state["last_hud_status_msg"] = ""
                        return_action = "silent_cancel"
                        return "silent_cancel", None, None

                    if not first_chunk:
                        _sync_scroll_console_width()
                        scroll_console.print(Rule(style=persona_color))
                        scroll_writer.flush()

                    if not result or result.get("error"):
                        if result and result.get("error"):
                            _sync_scroll_console_width()
                            c_err = self._get_theme_color("error", fallback="red")
                            scroll_console.print(f"[{c_err}]Error: {result['error']}[/{c_err}]")
                            scroll_writer.flush()
                            self.session_state["last_hud_status_msg"] = f"⚠ {result['error']}"
                        _finalize_mission_hud("user_cancelled")
                        return_action = "silent_cancel"
                        return "silent_cancel", None, None

                    if first_chunk and result.get("guide"):
                        _sync_scroll_console_width()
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
                    _sync_scroll_console_width()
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

                    async def _edit_commands_overlay(initial_cmds: list[str]) -> list[str] | None:
                        ebuf = "\n".join(initial_cmds)
                        ecur = len(ebuf)

                        def _paint_edit(cur_buf: str, cur_pos: int) -> None:
                            def _render_edit(
                                cols: int,
                                _b: str = cur_buf,
                                _pos: int = cur_pos,
                            ) -> bytes:
                                pal = _cur_pal()
                                eprefix = "Edit [Enter ok · ^J ⏎]: " if cols >= 55 else "Edit: "
                                return _render_sliding_line_overlay(
                                    eprefix,
                                    _b,
                                    _pos,
                                    cols,
                                    prefix_ansi=pal.bold_warning_sgr,
                                    show_newline_glyph=True,
                                    palette=pal,
                                )

                            hud_mux.set_row_overlay(_render_edit)

                        _paint_edit(ebuf, ecur)
                        while True:
                            eev = await reader.read_key()
                            if eev.kind == "eof":
                                return None
                            if eev.kind in ("escape", "c-c"):
                                return []
                            if eev.kind == "newline":
                                ebuf = ebuf[:ecur] + "\n" + ebuf[ecur:]
                                ecur += 1
                                _paint_edit(ebuf, ecur)
                                continue
                            if eev.kind == "enter":
                                edited_lines = [
                                    ln.strip() for ln in ebuf.split("\n") if ln.strip()
                                ]
                                return edited_lines if edited_lines else []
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

                    # Quick bar confirmation: [y] / [i] / [e] / [1-N] / [r] / [n]
                    allow_range = len(commands) > 1
                    confirm_notice = ""
                    while True:
                        _notice_snap = confirm_notice
                        hud_mux.set_row_overlay(
                            lambda c, _r=risk, _ar=allow_range, _nt=_notice_snap: _render_confirm_bar(
                                c, _r, allow_range=_ar, notice=_nt, palette=_cur_pal()
                            )
                        )
                        ev = await reader.read_key()
                        confirm_notice = ""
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
                            _pause_mission_for_insert(mission)
                            return_action = "insert"
                            return "insert", commands, None
                        if ch == "n":
                            if isinstance(mission, dict) and mission.get("active", False):
                                mission["paused"] = True
                            return_action = "cancel"
                            return "cancel", None, None
                        if ch == "e":
                            edited = await _edit_commands_overlay(commands)
                            if edited is None:
                                if isinstance(mission, dict) and mission.get("active", False):
                                    mission["paused"] = True
                                return_action = "cancel"
                                return "cancel", None, None
                            if edited:
                                if isinstance(mission, dict) and mission.get("active", False):
                                    mission["step"] = mission.get("step", 1) + 1
                                return_action = "custom"
                                return "custom", None, edited
                            continue
                        if allow_range and (ch in "123456789" or ch == "r"):
                            # R3.1: 'r'/'R' opens empty buffer; digit pre-loads digit.
                            rbuf = "" if ch == "r" else ch
                            rcur = len(rbuf)
                            _paint_range(rbuf, rcur, num_cmds=len(commands))
                            while True:
                                rev = await reader.read_key()
                                if rev.kind == "eof":
                                    if isinstance(mission, dict) and mission.get("active", False):
                                        mission["paused"] = True
                                    return_action = "cancel"
                                    return "cancel", None, None
                                if rev.kind in ("escape", "c-c"):
                                    break
                                if rev.kind in ("enter", "newline"):
                                    sel_idxs = _parse_command_indices(rbuf, len(commands))
                                    if not sel_idxs:
                                        confirm_notice = "⚠ Invalid range"
                                        break
                                    selected_cmds = [commands[i] for i in sel_idxs]
                                    if isinstance(mission, dict) and mission.get("active", False):
                                        mission["step"] = mission.get("step", 1) + 1
                                    return_action = "send_all"
                                    return "send_all", selected_cmds, None
                                if rev.kind == "char" and rev.text.lower() == "i":
                                    sel_idxs = _parse_command_indices(rbuf, len(commands))
                                    if not sel_idxs:
                                        confirm_notice = "⚠ Invalid range"
                                        break
                                    selected_cmds = [commands[i] for i in sel_idxs]
                                    _pause_mission_for_insert(mission)
                                    return_action = "insert"
                                    return "insert", selected_cmds, None
                                if rev.kind == "char" and rev.text.lower() == "e":
                                    sel_idxs = _parse_command_indices(rbuf, len(commands))
                                    if not sel_idxs:
                                        confirm_notice = "⚠ Invalid range"
                                        break
                                    selected_cmds = [commands[i] for i in sel_idxs]
                                    edited = await _edit_commands_overlay(selected_cmds)
                                    if edited is None:
                                        if isinstance(mission, dict) and mission.get("active", False):
                                            mission["paused"] = True
                                        return_action = "cancel"
                                        return "cancel", None, None
                                    if edited:
                                        if isinstance(mission, dict) and mission.get("active", False):
                                            mission["step"] = mission.get("step", 1) + 1
                                        return_action = "custom"
                                        return "custom", None, edited
                                    break
                                if rev.kind == "left":
                                    if rcur > 0:
                                        rcur -= 1
                                    _paint_range(rbuf, rcur, num_cmds=len(commands))
                                    continue
                                if rev.kind == "right":
                                    if rcur < len(rbuf):
                                        rcur += 1
                                    _paint_range(rbuf, rcur, num_cmds=len(commands))
                                    continue
                                if rev.kind == "home":
                                    rcur = 0
                                    _paint_range(rbuf, rcur, num_cmds=len(commands))
                                    continue
                                if rev.kind == "end":
                                    rcur = len(rbuf)
                                    _paint_range(rbuf, rcur, num_cmds=len(commands))
                                    continue
                                if rev.kind == "backspace":
                                    if rcur > 0:
                                        rbuf = rbuf[: rcur - 1] + rbuf[rcur:]
                                        rcur -= 1
                                    _paint_range(rbuf, rcur, num_cmds=len(commands))
                                    continue
                                if rev.kind == "delete":
                                    if rcur < len(rbuf):
                                        rbuf = rbuf[:rcur] + rbuf[rcur + 1 :]
                                    _paint_range(rbuf, rcur, num_cmds=len(commands))
                                    continue
                                if rev.kind == "c-u":
                                    rbuf = rbuf[rcur:]
                                    rcur = 0
                                    _paint_range(rbuf, rcur, num_cmds=len(commands))
                                    continue
                                if rev.kind == "char" and rev.text in "0123456789,- ":
                                    rbuf = rbuf[:rcur] + rev.text + rbuf[rcur:]
                                    rcur += len(rev.text)
                                    _paint_range(rbuf, rcur, num_cmds=len(commands))
        finally:
            state["cancelled"] = True
            if hasattr(hud_mux, "set_resize_observer"):
                with contextlib.suppress(Exception):
                    hud_mux.set_resize_observer(None)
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
                          stdin_fd: int | None = None,
                          on_os_change: Callable[[str], None] | None = None):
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
                    on_os_change=on_os_change,
                )

        from rich.rule import Rule
        
        try:
            # Prepare UI state
            buffer, blocks, state = self._init_context_state(
                raw_bytes, node_info, cmd_byte_positions=cmd_byte_positions, blocks=blocks
            )
            
            # 1. Visual Separation (Only show help banner on initial entry)
            c_info = self._get_theme_color("info", "cyan")
            c_border = self._get_theme_color("border", c_info)
            self.console.print("") # Real line break
            self.console.print(Rule(title=f"[bold {c_info}] AI TERMINAL COPILOT [/bold {c_info}]", style=c_info))
            if not self.session_state.get('banner_shown', False):
                self.console.print(Panel(
                    "[dim]Type your question. Enter to send, Escape/Ctrl+C to cancel. Type / for commands.\n"
                    "Tab to change context mode. Ctrl+\u2191/\u2193 to adjust context. \u2191\u2193 for question history.[/dim]",
                    border_style=c_border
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
                    c_ok = self._get_theme_color("success", "green")
                    self.console.print(f"\n[bold {c_ok}]🎉 Mission Completed[/bold {c_ok}]")
                elif reason == "user_cancelled":
                    c_warn = self._get_theme_color("warning", "yellow")
                    self.console.print(f"\n[{c_warn}]Mission cancelled by user.[/{c_warn}]")
                elif reason == "limit_reached":
                    c_warn = self._get_theme_color("warning", "yellow")
                    self.console.print(f"\n[{c_warn}]Mission step limit reached.[/{c_warn}]")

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
                            c_info_sum = self._get_theme_color("info", "cyan")
                            self.console.print(f"\n[bold {c_info_sum}]🤖 Generating Final Mission Summary ({max_steps} steps reached)...[/bold {c_info_sum}]")

                if is_mission:
                    goal = mission.get('goal', '')
                    step = mission.get('step', 1)
                    question = f"[MISSION STEP {step}]: Continue analysis of: {goal}"
                    
                    scratchpad = mission.get('scratchpad_notes', [])
                    if scratchpad:
                        notes_text = "\n".join(f"- {n}" for n in scratchpad)
                        question += f"\n\nPast Mission Notes:\n{notes_text}"
                        
                    clean_question = question
                    self.console.print(f"\n[bold {c_info}]🤖 Executing Mission Step {step}: {goal}[/bold {c_info}]")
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
                        self.console.print(f"\n[bold {c_info}]🤖 Starting Mission: {directive['clean_prompt']}[/bold {c_info}]")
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
                            self.console.print(f"\n[bold {c_info}]🤖 Continuing Mission with User Feedback: {question}[/bold {c_info}]")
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
                merged_node_info['trust_mode'] = self.session_state['trust_mode']
                merged_node_info['memories'] = list(self.session_state['memories'])
                chat_hist = list(self.session_state.get('copilot_chat_history', []))
                merged_node_info['chat_history'] = chat_hist
                merged_node_info['copilot_chat_history'] = chat_hist
                merged_node_info['context_mode'] = self.session_state.get('context_mode', state['context_mode'])
                merged_node_info['context_cmd'] = self.session_state.get('context_cmd', state['context_cmd'])
                merged_node_info['context_lines'] = self.session_state.get('context_lines', state['context_lines'])
                if isinstance(self.session_state.get('mission'), dict):
                    merged_node_info['mission'] = copy.deepcopy(self.session_state['mission'])
                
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
                        c_err = self._get_theme_color("error", "red")
                        self.console.print(f"[{c_err}]Error: {result['error']}[/{c_err}]")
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
                    return _parse_command_indices(text, max_len)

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
                            c_warn = self._get_theme_color("warning", "yellow")
                            self.console.print(f"\n[{c_warn}]⏸️  Mission Paused — Provide feedback to redirect, or type /cancel to abort.[/{c_warn}]")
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
                    c_warn = self._get_theme_color("warning", "yellow")
                    self.console.print(f"\n[{c_warn}]⏸️  Mission Paused — Provide feedback to redirect, or type /cancel to abort.[/{c_warn}]")
                    
                self.console.print("")
                return "continue", None, None
            
            return "cancel", None, None

        finally:
            state['cancelled'] = True

