"""SPEC-35 comprehensive TDD, VT100 mini-emulator, counterexample & theme polish suite.

Covers:
1. VT100 byte-order & BCE/DECOM safety proofs on active resize and <8x40 dormant entry.
2. Copilot overlay resize across vertical grow/shrink, horizontal-narrow reflow, 1-col
   shrink preservation, diagonal resizes, continuous drag, and <8x40 round-trips.
3. Normal HUD non-regression & all 5 counterexamples (deferred DECSC shrink, deferred
   modal resize + pre-backlog clear, HudWriteStalledError recovery + decsc_release_pos
   + unchanged-frame dedup, <8x40 set_row_overlay drain + stalled wakeup cursor/BCE/row-21,
   reset_scroll_region=True non-wipe across <8x40 round-trip).
4. Live scroll_console.width sync across 80->120->50->15 (including <8x40) without
   recreating Console, observer cleanup on exit, duck-typed render-edge fallback, and
   live _edit_commands_overlay prefix switching across cols=55.
5. Legacy color fixes in core.py, terminal_ui.py (with populated config['theme'] +
   runtime printer.apply_theme), and ai_handler.py under both dark and light themes.
"""

from __future__ import annotations

import ast
import asyncio
import contextlib
import datetime
import errno
import io
import os
import re
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from rich.console import Console
from rich.theme import Theme

from connpy import printer
from connpy.cli import ai_handler as ai_handler_mod
from connpy.cli import hud_mux as hud_mux_mod
from connpy.cli import terminal_ui
from connpy.cli.hud_mux import (
    HudTerminalMux,
    HudWriteStalledError,
    LiveShadowInputTracker,
    SanitizeResult,
    compile_hud_hotkeys,
    compile_hud_palette,
    display_width,
)
from connpy.cli.terminal_ui import CopilotInterface
from connpy.core import node

_UTC = datetime.timezone.utc  # noqa: UP017

_CSI_OR_ESC_RE = re.compile(rb"\x1b\[([0-?]*[ -/]*)([@-~])|\x1b([78cM])")


class _MockConfig:
    def __init__(self, config: dict | None = None) -> None:
        self.config = dict(config or {"ai": {}, "hud_enabled": True})
        self.defaultdir = "/tmp"


def _strip_ansi(raw: bytes | str) -> str:
    txt = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
    # _ANSI_STRIP_RE omits digit-final DECSC/DECRC (\x1b7 / \x1b8) present in framed output.
    return re.sub(r"\x1b[78]", "", hud_mux_mod._ANSI_STRIP_RE.sub("", txt))


def _extract_el2_rows(data: bytes) -> list[int]:
    """Return physical row numbers targeted by ESC [ r ; 1 H ESC [ 2 K in order."""
    return [int(m.group(1)) for m in re.finditer(rb"\x1b\[(\d+);1H\x1b\[2K", data)]


def _make_mux(
    *,
    rows: int = 24,
    cols: int = 80,
    node_id: str = "r1",
    os_alias: str = "iosxe",
    protocol: str = "ssh",
    theme=None,
    clock=time.monotonic,
    timer_scheduler=None,
):
    frames: list[bytes] = []
    tracker = LiveShadowInputTracker(protocol=protocol, os_family=os_alias)
    mux = HudTerminalMux(
        stdout_fd=1,
        rows=rows,
        cols=cols,
        node_id=node_id,
        os_alias=os_alias,
        protocol=protocol,
        tracker=tracker,
        theme=theme,
        clock=clock,
        timer_scheduler=timer_scheduler,
        write_fn=lambda _fd, mv: (frames.append(bytes(mv)), len(mv))[1],
    )
    return mux, frames


def _copilot_overlay(cols: int, label: str = "Ask [Range 1 ~2L]: ") -> bytes:
    pal = compile_hud_palette("dark", truecolor=False)
    max_vis = max(1, cols - 1)
    fit = label[:max_vis]
    pad = max(0, max_vis - len(fit))
    return f"{pal.bg_sgr}{pal.fg_sgr}{fit}{' ' * pad}".encode() + pal.bce_tail


class _VT100MiniEmulator:
    """Minimal VT100 grid emulator modeling SGR BCE, DECOM (?6h/?6l), DECSTBM & DECSC/DECRC."""

    def __init__(self, rows: int, cols: int) -> None:
        self.rows = rows
        self.cols = cols
        self.cur_row = 1
        self.cur_col = 1
        self.bg = "default"
        self.decom = False
        self.margin_top = 1
        self.margin_bot = rows
        self._saved: tuple[int, int, str, bool] = (1, 1, "default", False)
        self.grid: list[list[tuple[str, str]]] = [
            [(" ", "default") for _ in range(cols)] for _ in range(rows)
        ]

    def _scroll_up_margin(self) -> None:
        t = max(0, self.margin_top - 1)
        b = min(self.rows - 1, self.margin_bot - 1)
        if t <= b:
            del self.grid[t]
            self.grid.insert(b, [(" ", self.bg) for _ in range(self.cols)])

    def _put_char(self, ch: str) -> None:
        if ch == "\r":
            self.cur_col = 1
            return
        if ch == "\n":
            if self.cur_row == self.margin_bot:
                self._scroll_up_margin()
            else:
                self.cur_row = min(self.rows, self.cur_row + 1)
            return
        if ord(ch) < 32:
            return
        if self.cur_col > self.cols:
            self.cur_col = 1
            if self.cur_row == self.margin_bot:
                self._scroll_up_margin()
            else:
                self.cur_row = min(self.rows, self.cur_row + 1)
        self.grid[self.cur_row - 1][self.cur_col - 1] = (ch, self.bg)
        self.cur_col += 1

    def resize_simulate(
        self,
        new_rows: int,
        new_cols: int,
        *,
        scrollback_pull: int = 0,
        reflow_row: int | None = None,
        bar_width: int = 0,
    ) -> None:
        """Simulate terminal resize: scrollback pull on grow, bar wrap on shrink."""
        old_rows, old_cols = self.rows, self.cols
        new_grid = [[(" ", "default") for _ in range(new_cols)] for _ in range(new_rows)]
        for r in range(min(old_rows, new_rows)):
            for c in range(min(old_cols, new_cols)):
                new_grid[r][c] = self.grid[r][c]

        if new_rows > old_rows and scrollback_pull > 0:
            k = min(scrollback_pull, new_rows - old_rows)
            for r in range(min(old_rows, new_rows - k)):
                dst = r + k
                if 0 <= dst < new_rows:
                    new_grid[dst] = [
                        self.grid[r][c] if c < old_cols else (" ", "default")
                        for c in range(new_cols)
                    ]
            for r in range(k):
                new_grid[r] = [(" ", "default") for _ in range(new_cols)]

        if reflow_row is not None and 1 <= reflow_row <= old_rows and bar_width > new_cols:
            wrap_rows = (bar_width + new_cols - 1) // new_cols
            start_dst = (
                max(1, new_rows - wrap_rows + 1)
                if new_rows <= old_rows
                else max(1, reflow_row)
            )
            for offset in range(wrap_rows):
                dst_r = start_dst + offset
                if 1 <= dst_r <= new_rows:
                    new_grid[dst_r - 1] = [("B", "bar") for _ in range(new_cols)]

        self.rows = new_rows
        self.cols = new_cols
        self.grid = new_grid
        self.cur_row = min(self.cur_row, new_rows)
        self.cur_col = min(self.cur_col, new_cols)
        self.margin_top = min(self.margin_top, new_rows)
        self.margin_bot = min(self.margin_bot, new_rows)

    def feed(self, raw: bytes) -> None:
        i = 0
        n = len(raw)
        while i < n:
            m = _CSI_OR_ESC_RE.search(raw, i)
            chunk = raw[i:] if m is None else raw[i : m.start()]
            if chunk:
                for ch in chunk.decode("utf-8", errors="replace"):
                    self._put_char(ch)
            if m is None:
                break
            i = m.end()
            if m.group(3):
                esc = m.group(3)
                if esc == b"7":
                    self._saved = (self.cur_row, self.cur_col, self.bg, self.decom)
                elif esc == b"8":
                    self.cur_row, self.cur_col, self.bg, self.decom = self._saved
                elif esc == b"c":
                    self.bg = "default"
                    self.decom = False
                    self.margin_top, self.margin_bot = 1, self.rows
                    self.cur_row, self.cur_col = 1, 1
                continue

            params_raw = m.group(1).decode("ascii", errors="ignore")
            final = m.group(2).decode("ascii", errors="ignore")
            if params_raw.startswith("?"):
                codes = [p for p in params_raw[1:].split(";") if p]
                if "6" in codes:
                    if final == "h":
                        self.decom = True
                        self.cur_row, self.cur_col = self.margin_top, 1
                    elif final == "l":
                        self.decom = False
                continue

            if final == "m":
                parts = [int(p) if p.isdigit() else 0 for p in params_raw.split(";")] if params_raw else [0]
                idx = 0
                while idx < len(parts):
                    p = parts[idx]
                    if p in (0, 49):
                        self.bg = "default"
                    elif 40 <= p <= 47 or 100 <= p <= 107:
                        self.bg = f"sgr:{p}"
                    elif p == 48 and idx + 2 < len(parts) and parts[idx + 1] == 5:
                        self.bg = f"256:{parts[idx + 2]}"
                        idx += 2
                    elif p == 48 and idx + 4 < len(parts) and parts[idx + 1] == 2:
                        self.bg = f"rgb:{parts[idx + 2]},{parts[idx + 3]},{parts[idx + 4]}"
                        idx += 4
                    idx += 1
            elif final == "r":
                if not params_raw:
                    self.margin_top, self.margin_bot = 1, self.rows
                else:
                    pts = params_raw.split(";")
                    top = int(pts[0]) if pts and pts[0].isdigit() and int(pts[0]) > 0 else 1
                    bot = (
                        int(pts[1])
                        if len(pts) > 1 and pts[1].isdigit() and int(pts[1]) > 0
                        else self.rows
                    )
                    if top < bot <= self.rows:
                        self.margin_top, self.margin_bot = top, bot
                self.cur_row = self.margin_top if self.decom else 1
                self.cur_col = 1
            elif final in ("H", "f"):
                pts = params_raw.split(";") if params_raw else []
                rr = int(pts[0]) if len(pts) >= 1 and pts[0].isdigit() and int(pts[0]) > 0 else 1
                cc = int(pts[1]) if len(pts) >= 2 and pts[1].isdigit() and int(pts[1]) > 0 else 1
                if self.decom:
                    self.cur_row = min(self.margin_bot, self.margin_top + rr - 1)
                else:
                    self.cur_row = min(self.rows, max(1, rr))
                self.cur_col = min(self.cols, max(1, cc))
            elif final == "A":
                amt = int(params_raw) if params_raw.isdigit() and int(params_raw) > 0 else 1
                self.cur_row = max(1, self.cur_row - amt)
            elif final == "K":
                mode = int(params_raw) if params_raw.isdigit() else 0
                if mode == 2:
                    self.grid[self.cur_row - 1] = [(" ", self.bg) for _ in range(self.cols)]
                elif mode == 0:
                    for c in range(self.cur_col - 1, self.cols):
                        self.grid[self.cur_row - 1][c] = (" ", self.bg)

    def row_text(self, row_1based: int) -> str:
        return "".join(ch for ch, _bg in self.grid[row_1based - 1])

    def row_bgs(self, row_1based: int) -> set[str]:
        return {bg for _ch, bg in self.grid[row_1based - 1]}


def _restore_printer_theme(prev_global, local_state, prev_local_theme, prev_console, prev_err, pushes: int) -> None:
    printer._global_active_styles = prev_global
    local_state.theme = prev_local_theme
    for _ in range(pushes):
        if prev_console is not None:
            with contextlib.suppress(Exception):
                prev_console.pop_theme()
        if prev_err is not None:
            with contextlib.suppress(Exception):
                prev_err.pop_theme()


# =========================================================================
# 1. VT100 Byte-Order & BCE/DECOM Safety Proofs
# =========================================================================


def test_vt100_byte_order_and_bce_decom_mini_emulator():
    mux, frames = _make_mux(rows=24, cols=80)
    mux.enter()
    mux.suspend_for_modal(reset_scroll_region=False)
    mux.set_row_overlay(_copilot_overlay)
    frames.clear()

    # Active resize 24x80 -> 28x80: \x1b7, \x1b[0m, \x1b[1;27r\x1b[?6l strictly before every EL2
    mux.on_terminal_resize(28, 80)
    active_out = b"".join(frames)
    save_pos = active_out.index(b"\x1b7")
    sgr_pos = active_out.index(b"\x1b[0m")
    dec_pos = active_out.index(b"\x1b[1;27r\x1b[?6l")
    first_el2 = active_out.index(b"\x1b[24;1H\x1b[2K")
    assert save_pos < sgr_pos < dec_pos < first_el2

    # BCE + DECOM mini-emulator counterexample
    emu = _VT100MiniEmulator(24, 80)
    # Place real content on row 21 so scrollback_pull=2 shifts it onto row 23 (old margin bot)
    emu.grid[20] = [("C", "default") for _ in range(80)]
    emu.feed(b"\x1b[1;23r\x1b[?6h\x1b[48;5;196m\x1b[10;5H")
    emu.resize_simulate(28, 80, scrollback_pull=2)
    emu.grid[25] = [("G", "bar") for _ in range(80)]  # ghost bar shifted to row 26
    emu.feed(active_out)
    # Rows 24..27 cleared with default background (zero BCE red strip)
    for r in (24, 25, 26, 27):
        assert emu.row_text(r).strip() == "", f"ghost left on row {r}"
        assert emu.row_bgs(r) == {"default"}, f"BCE leak on row {r}: {emu.row_bgs(r)}"
    # Row 23 content completely untouched despite DECOM ?6h before resize
    assert emu.row_text(23) == "C" * 80
    # Saved cursor, SGR bg, and DECOM restored cleanly via \x1b8
    assert (emu.cur_row, emu.cur_col, emu.bg, emu.decom) == (10, 5, "256:196", True)

    # Dormant <8x40 entry byte order proof
    frames.clear()
    assert mux.on_terminal_resize(6, 30) == (6, 30)
    dorm_out = b"".join(frames)
    d_save = dorm_out.index(b"\x1b7")
    d_sgr = dorm_out.index(b"\x1b[0m")
    d_dec = dorm_out.index(b"\x1b[r\x1b[?6l")
    d_el2 = dorm_out.index(b";1H\x1b[2K")
    assert d_save < d_sgr < d_dec < d_el2
    assert dorm_out.index(b"\x1b8") > d_el2


# =========================================================================
# 2. Copilot Overlay Resize Across All Geometries (0-Ghost-Bar Grid Proofs)
# =========================================================================


def test_copilot_overlay_all_geometries_zero_ghost_bars():
    # Vertical grow 24x80 -> 30x80 with scrollback pull k=2 (old bar lands on row 26)
    mux, frames = _make_mux(rows=24, cols=80)
    mux.enter()
    mux.suspend_for_modal(reset_scroll_region=False)
    mux.set_row_overlay(_copilot_overlay)
    frames.clear()

    emu = _VT100MiniEmulator(24, 80)
    emu.resize_simulate(30, 80, scrollback_pull=2)
    emu.grid[25] = [("G", "bar") for _ in range(80)]
    mux.on_terminal_resize(30, 80)
    out = b"".join(frames)
    assert set(_extract_el2_rows(out)) == {24, 25, 26, 27, 28, 29, 30}
    emu.feed(out)
    for r in range(24, 30):
        assert emu.row_text(r).strip() == ""
        assert emu.row_bgs(r) == {"default"}

    # Vertical shrink 30x80 -> 24x80
    frames.clear()
    mux.on_terminal_resize(24, 80)
    assert 24 in _extract_el2_rows(b"".join(frames))

    # Horizontal-narrow reflow 24x100 -> 24x45 clears rows 22, 23, 24
    mux2, frames2 = _make_mux(rows=24, cols=100)
    mux2.enter()
    mux2.suspend_for_modal(reset_scroll_region=False)
    mux2.set_row_overlay(_copilot_overlay)
    frames2.clear()
    mux2.on_terminal_resize(24, 45)
    assert _extract_el2_rows(b"".join(frames2)) == [22, 23, 24]

    # 1-col shrink counterexample 24x80 -> 24x79 preserves row 23 (wrap_rows == 1)
    mux3, frames3 = _make_mux(rows=24, cols=80)
    mux3.enter()
    mux3.suspend_for_modal(reset_scroll_region=False)
    mux3.set_row_overlay(_copilot_overlay)
    frames3.clear()
    mux3.on_terminal_resize(24, 79)
    assert _extract_el2_rows(b"".join(frames3)) == [24]

    # Diagonal resizes: 24x100->25x45, 24x100->30x45, 30x100->24x45
    for (r0, c0), (r1, c1), expected_subset in (
        ((24, 100), (25, 45), {23, 24, 25}),
        ((24, 100), (30, 45), {24, 25, 26, 27, 28, 29, 30}),
        ((30, 100), (24, 45), {22, 23, 24}),
    ):
        mx, fr = _make_mux(rows=r0, cols=c0)
        mx.enter()
        mx.suspend_for_modal(reset_scroll_region=False)
        mx.set_row_overlay(_copilot_overlay)
        fr.clear()
        mx.on_terminal_resize(r1, c1)
        assert expected_subset.issubset(set(_extract_el2_rows(b"".join(fr))))

    # Continuous drag 24x100 -> 27x85 -> 31x60 -> 26x44 -> 22x90
    md, fd = _make_mux(rows=24, cols=100)
    md.enter()
    md.suspend_for_modal(reset_scroll_region=False)
    md.set_row_overlay(_copilot_overlay)
    for nr, nc in ((27, 85), (31, 60), (26, 44), (22, 90)):
        fd.clear()
        assert md.on_terminal_resize(nr, nc) == (nr - 1, nc)
        assert nr in _extract_el2_rows(b"".join(fd))
        assert md._stale_hud_rows == set()

    # Dormant <8x40 round-trips 24x80 -> 6x80 -> 24x80 and 24x80 -> 6x30 -> 24x80
    for mid_r, mid_c, expected_dorm_clears in ((6, 80, {6}), (6, 30, {4, 5, 6})):
        ms, fs = _make_mux(rows=24, cols=80)
        ms.enter()
        ms.suspend_for_modal(reset_scroll_region=False)
        ms.set_row_overlay(_copilot_overlay)
        fs.clear()
        assert ms.on_terminal_resize(mid_r, mid_c) == (mid_r, mid_c)
        assert ms.dormant_small_tty is True
        assert expected_dorm_clears.issubset(set(_extract_el2_rows(b"".join(fs))))
        fs.clear()
        assert ms.on_terminal_resize(24, 80) == (23, 80)
        assert ms.dormant_small_tty is False
        assert b"\x1b[1;23r" in b"".join(fs)


# =========================================================================
# 3. Normal HUD Non-Regression & Deferred / Stall Counterexamples (1..5)
# =========================================================================


def test_normal_hud_non_regression_and_counterexample_1_deferred_decsc_shrink():
    # Normal HUD vertical grow 20x80 -> 25x80 clears {20, 25} (preserves 21..24)
    mux, frames = _make_mux(rows=20, cols=80)
    mux.enter()
    frames.clear()
    mux.on_terminal_resize(25, 80)
    assert set(_extract_el2_rows(b"".join(frames))) == {20, 25}

    # Normal HUD horizontal shrink 24x100 -> 24x45 clears 22, 23, 24
    mux_h, frames_h = _make_mux(rows=24, cols=100)
    mux_h.enter()
    frames_h.clear()
    mux_h.on_terminal_resize(24, 45)
    assert set(_extract_el2_rows(b"".join(frames_h))) == {22, 23, 24}

    # Normal HUD diagonal grow+narrow 24x100 -> 30x45 clears 24,25,26 + 28,29,30 (preserves 27)
    mux_d, frames_d = _make_mux(rows=24, cols=100)
    mux_d.enter()
    frames_d.clear()
    mux_d.on_terminal_resize(30, 45)
    assert set(_extract_el2_rows(b"".join(frames_d))) == {24, 25, 26, 28, 29, 30}

    # Counterexample 1: Deferred vertical shrink under DECSC (25x80 -> 20x80, same cols)
    now = [100.0]
    timers: list[tuple[float, object]] = []
    mux_c1, frames_c1 = _make_mux(
        rows=25,
        cols=80,
        clock=lambda: now[0],
        timer_scheduler=lambda delay, cb: (timers.append((delay, cb)), lambda: None)[1],
    )
    mux_c1.enter()
    mux_c1.write_remote_output(b"\x1b7")
    frames_c1.clear()
    assert mux_c1.on_terminal_resize(20, 80) == (19, 80)
    assert frames_c1 == []
    assert 20 in mux_c1._stale_hud_rows
    assert timers
    now[0] += 0.300
    timers[-1][1]()
    flushed = b"".join(frames_c1)
    assert flushed.index(b"\x1b[0m") < flushed.index(b"\x1b[1;19r\x1b[?6l") < flushed.index(b"\x1b[20;1H\x1b[2K")


def test_counterexample_2_deferred_modal_resize_and_pre_backlog_clear_order():
    # (a) 24x80 -> 24x35 while _modal_suspended=True (no overlay) + resume_from_modal at 24x35
    mux_a, frames_a = _make_mux(rows=24, cols=80)
    mux_a.enter()
    mux_a.suspend_for_modal(reset_scroll_region=False)
    mux_a.write_remote_output(b"MODAL_BACKLOG_LINE")
    frames_a.clear()
    assert mux_a.on_terminal_resize(24, 35) == (24, 35)
    assert mux_a._pending_dormant_teardown is True
    assert frames_a == []
    mux_a.resume_from_modal()
    out_a = b"".join(frames_a)
    hdr_a = b"\x1b7\x1b[0m\x1b[r\x1b[?6l"
    assert hdr_a in out_a
    assert _extract_el2_rows(out_a) == [22, 23, 24]
    assert out_a.index(hdr_a) < out_a.index(b"\x1b[22;1H\x1b[2K") < out_a.index(b"\x1b8") < out_a.index(b"MODAL_BACKLOG_LINE")
    assert mux_a._pending_dormant_teardown is False
    assert mux_a._stale_hud_rows == set()

    # (b) 24x80 -> 24x35 -> 30x80 while _modal_suspended=True + resume_from_modal
    mux_b, frames_b = _make_mux(rows=24, cols=80)
    mux_b.enter()
    mux_b.suspend_for_modal(reset_scroll_region=False)
    mux_b.write_remote_output(b"WAKE_BACKLOG")
    mux_b.on_terminal_resize(24, 35)
    mux_b.on_terminal_resize(30, 80)
    assert mux_b._stale_hud_rows == set(range(22, 31))
    assert mux_b._pending_dormant_teardown is False
    frames_b.clear()
    mux_b.resume_from_modal()
    out_b = b"".join(frames_b)
    bl_pos = out_b.index(b"WAKE_BACKLOG")
    before_bl = out_b[:bl_pos]
    after_bl = out_b[bl_pos:]
    assert _extract_el2_rows(before_bl) == list(range(22, 31))
    assert _extract_el2_rows(after_bl) == []

    # (c) 24x80 -> 30x80 during _modal_suspended=True (>=8x40) with multiline backlog on rows 24..29
    mux_c, frames_c = _make_mux(rows=24, cols=80)
    mux_c.enter()
    mux_c.suspend_for_modal(reset_scroll_region=False)
    backlog_c = b"\x1b[24;1HL24\x1b[25;1HL25\x1b[26;1HL26\x1b[27;1HL27\x1b[28;1HL28\x1b[29;1HL29"
    mux_c.write_remote_output(backlog_c)
    mux_c.on_terminal_resize(30, 80)
    frames_c.clear()
    mux_c.resume_from_modal()
    out_c = b"".join(frames_c)
    bl_idx = out_c.index(b"L24")
    assert set(_extract_el2_rows(out_c[:bl_idx])) == set(range(24, 31))
    # End-of-frame repaint paints ONLY row 30 without clearing rows 24..29
    assert _extract_el2_rows(out_c[bl_idx:]) == []
    assert b"\x1b[30;1H" in out_c[bl_idx:]

    # Mini-emulator verification: L24..L29 survive intact!
    emu = _VT100MiniEmulator(30, 80)
    emu.feed(out_c)
    for row_num in range(24, 30):
        assert emu.row_text(row_num).startswith(f"L{row_num}")


def test_counterexample_3_stall_recovery_decsc_release_pos_and_dedup():
    # (a) >=8x40 HudWriteStalledError during resize -> immediate recovery on write_remote_output(b"echo")
    frames_a: list[bytes] = []
    fail_flag = [False]

    def _flaky_a(_fd, mv):
        if fail_flag[0]:
            raise HudWriteStalledError("stalled")
        frames_a.append(bytes(mv))
        return len(mv)

    mux_a = HudTerminalMux(stdout_fd=1, rows=24, cols=80, write_fn=_flaky_a)
    mux_a.enter()
    fail_flag[0] = True
    mux_a.on_terminal_resize(30, 80)
    assert mux_a._hud_dirty is True
    assert {24, 30}.issubset(mux_a._stale_hud_rows)
    fail_flag[0] = False
    frames_a.clear()
    mux_a.write_remote_output(b"echo")
    out_a = b"".join(frames_a)
    echo_pos = out_a.index(b"echo")
    assert {24, 30}.issubset(set(_extract_el2_rows(out_a[:echo_pos])))
    assert _extract_el2_rows(out_a[echo_pos:]) == []
    assert mux_a._stale_hud_rows == set()
    assert mux_a._hud_dirty is False

    # (b) <8x40 HudWriteStalledError during dormant teardown -> immediate recovery on write_remote_output(b"echo")
    frames_b: list[bytes] = []
    fail_b = [False]

    def _flaky_b(_fd, mv):
        if fail_b[0]:
            raise HudWriteStalledError("stalled")
        frames_b.append(bytes(mv))
        return len(mv)

    mux_b = HudTerminalMux(stdout_fd=1, rows=24, cols=80, write_fn=_flaky_b)
    mux_b.enter()
    fail_b[0] = True
    mux_b.on_terminal_resize(24, 35)
    assert mux_b._pending_dormant_teardown is True
    assert mux_b._stale_hud_rows == {22, 23, 24}
    fail_b[0] = False
    frames_b.clear()
    mux_b.write_remote_output(b"echo")
    out_b = b"".join(frames_b)
    assert _extract_el2_rows(out_b[: out_b.index(b"echo")]) == [22, 23, 24]
    assert mux_b._pending_dormant_teardown is False
    assert mux_b._stale_hud_rows == set()

    # (c) Mid-chunk decsc_release_pos insertion for DECRC, SCORC, RIS, and DECSTR
    for rel_seq in (b"\x1b8", b"\x1b[u", b"\x1bc", b"\x1b[!p"):
        now = [50.0]
        mc, fc = _make_mux(
            rows=24,
            cols=80,
            clock=lambda _n=now: _n[0],
            timer_scheduler=lambda _d, _c: lambda: None,
        )
        mc.enter()
        mc.write_remote_output(b"\x1b7")
        mc.on_terminal_resize(30, 80)
        fc.clear()
        mc.write_remote_output(b"pre" + rel_seq + b"echo")
        out_c = b"".join(fc)
        rel_end = out_c.index(b"pre" + rel_seq) + len(b"pre" + rel_seq)
        echo_idx = out_c.index(b"echo")
        assert rel_end < echo_idx
        assert {24, 30}.issubset(set(_extract_el2_rows(out_c[rel_end:echo_idx])))
        assert _extract_el2_rows(out_c[echo_idx:]) == []

    # Direct SanitizeResult.decsc_release_pos unit proof
    san = hud_mux_mod.HudStreamSanitizer(24, 80)
    san.sanitize(b"\x1b7")
    res_rel = san.sanitize(b"ab\x1b8cd")
    assert isinstance(res_rel, SanitizeResult)
    assert res_rel.decsc_released is True
    assert res_rel.decsc_release_pos == 4
    assert res_rel.data[: res_rel.decsc_release_pos] == b"ab\x1b8"
    assert res_rel.data[res_rel.decsc_release_pos :] == b"cd"

    # (d) refresh_hud(force=False) unchanged-frame dedup preserved
    mux_d, frames_d = _make_mux(rows=24, cols=80)
    mux_d.enter()
    frames_d.clear()
    mux_d.refresh_hud(force=False)
    assert frames_d == []

    # (e) write_scroll_region_output emits stale_prefix before payload and row-R-only repaint after
    fail_e = [False]
    frames_e: list[bytes] = []
    mux_e = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        write_fn=lambda _f, mv: (_ for _ in ()).throw(HudWriteStalledError("stall"))
        if fail_e[0]
        else (frames_e.append(bytes(mv)), len(mv))[1],
    )
    mux_e.enter()
    fail_e[0] = True
    mux_e.on_terminal_resize(28, 80)
    fail_e[0] = False
    frames_e.clear()
    mux_e.write_scroll_region_output(b"LOCAL_OUT")
    out_e = b"".join(frames_e)
    lo_pos = out_e.index(b"LOCAL_OUT")
    assert {24, 28}.issubset(set(_extract_el2_rows(out_e[:lo_pos])))
    assert _extract_el2_rows(out_e[lo_pos:]) == []

    # (f) BlockingIOError x 50 preserves _hud_dirty and _stale_hud_rows; leave() clears pending rows
    stalled = [True]
    frames_f: list[bytes] = []

    def _eagain_write(_fd, mv):
        if stalled[0]:
            raise BlockingIOError(errno.EAGAIN, "busy")
        frames_f.append(bytes(mv))
        return len(mv)

    mux_f = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        write_fn=_eagain_write,
        wait_writable_fn=lambda _fd: None,
    )
    stalled[0] = False
    mux_f.enter()
    stalled[0] = True
    mux_f.on_terminal_resize(28, 80)
    assert mux_f._hud_dirty is True
    assert {24, 28}.issubset(mux_f._stale_hud_rows)
    stalled[0] = False
    frames_f.clear()
    mux_f.leave()
    assert {24, 28}.issubset(set(_extract_el2_rows(b"".join(frames_f))))
    assert mux_f._stale_hud_rows == set()


def test_counterexample_4_dormant_overlay_drain_and_stalled_wakeup_cursor_safety():
    # (a) <8x40 set_row_overlay(fn) immediately drains deferred _pending_dormant_teardown
    mux_a, frames_a = _make_mux(rows=24, cols=80)
    mux_a.enter()
    mux_a.suspend_for_modal(reset_scroll_region=False)
    mux_a.on_terminal_resize(24, 35)
    assert mux_a._dormant_small_tty is True
    assert mux_a._pending_dormant_teardown is True
    frames_a.clear()
    mux_a.set_row_overlay(_copilot_overlay)
    out_a = b"".join(frames_a)
    assert b"\x1b7\x1b[0m\x1b[r\x1b[?6l" in out_a
    assert _extract_el2_rows(out_a) == [22, 23, 24]
    assert b"\x1b8" in out_a
    assert mux_a._pending_dormant_teardown is False
    assert mux_a._stale_hud_rows == set()

    # (b) Stalled 24x35 teardown -> recover -> wakeup at 24x80 with cursor at (23, 9) and active SGR bg
    fail_b = [False]
    frames_b: list[bytes] = []
    mux_b = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        write_fn=lambda _f, mv: (_ for _ in ()).throw(HudWriteStalledError("stall"))
        if fail_b[0]
        else (frames_b.append(bytes(mv)), len(mv))[1],
    )
    mux_b.enter()
    mux_b.suspend_for_modal(reset_scroll_region=False)
    mux_b.on_terminal_resize(24, 35)
    fail_b[0] = True
    mux_b.set_row_overlay(_copilot_overlay)
    assert mux_b._pending_dormant_teardown is True
    assert mux_b._stale_hud_rows == {22, 23, 24}

    fail_b[0] = False
    frames_b.clear()
    emu = _VT100MiniEmulator(24, 80)
    emu.grid[20] = [("K", "default") for _ in range(80)]  # row 21 preserved content
    emu.grid[21] = [("G", "bar") for _ in range(80)]  # row 22 ghost
    emu.grid[22] = [("G", "bar") for _ in range(80)]  # row 23 ghost
    emu.feed(b"\x1b[48;5;196m\x1b[23;9H")

    assert mux_b.on_terminal_resize(24, 80) == (23, 80)
    out_b = b"".join(frames_b)
    assert b"\r\n\x1b[A" not in out_b
    emu.feed(out_b)
    assert (emu.cur_row, emu.cur_col) == (23, 9)
    assert emu.bg == "256:196"
    assert emu.row_text(21) == "K" * 80
    assert emu.row_text(22).strip() == "" and emu.row_bgs(22) == {"default"}
    assert emu.row_text(23).strip() == "" and emu.row_bgs(23) == {"default"}


def test_counterexample_5_reset_scroll_region_true_no_wipe_across_dormant_roundtrip():
    # Variant 1: 24x80 -> 6x80 -> 24x80
    mux1, frames1 = _make_mux(rows=24, cols=80)
    mux1.enter()
    mux1.suspend_for_modal(reset_scroll_region=True)
    frames1.clear()
    assert mux1.on_terminal_resize(6, 80) == (6, 80)
    assert mux1._pending_dormant_teardown is False
    assert mux1._stale_hud_rows == set()
    assert mux1.on_terminal_resize(24, 80) == (23, 80)
    assert mux1._pending_dormant_teardown is False
    assert mux1._stale_hud_rows == set()
    mux1.resume_from_modal()
    assert b"\x1b[6;1H\x1b[2K" not in b"".join(frames1)

    # Variant 2: resume_from_modal() while still at 6x80
    mux2, frames2 = _make_mux(rows=24, cols=80)
    mux2.enter()
    mux2.suspend_for_modal(reset_scroll_region=True)
    mux2.on_terminal_resize(6, 80)
    mux2.write_remote_output(b"MODAL_ROW_6")
    frames2.clear()
    mux2.resume_from_modal()
    out2 = b"".join(frames2)
    assert b"\x1b[6;1H\x1b[2K" not in out2
    assert b"MODAL_ROW_6" in out2

    # Variant 3: suspend_for_modal(reset_scroll_region=True) stall keeps bar uncleaned
    fail3 = [False]
    mux3 = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        write_fn=lambda _f, mv: (_ for _ in ()).throw(HudWriteStalledError("stall"))
        if fail3[0]
        else len(mv),
    )
    mux3.enter()
    fail3[0] = True
    mux3.suspend_for_modal(reset_scroll_region=True)
    assert mux3._modal_reset_scroll_region is False
    assert 24 in mux3._stale_hud_rows


# =========================================================================
# 4. Live scroll_console.width Sync (Including <8x40) & Live Edit Prefix
# =========================================================================


def test_live_scroll_console_width_sync_and_edit_prefix_crossing_55():
    mux, _frames = _make_mux(rows=24, cols=80)
    mux.enter()
    r_fd, w_fd = os.pipe()
    captured_consoles: list[Console] = []
    observed_widths: list[tuple[int, int, int]] = []

    real_console_cls = Console

    def _spy_console(*args, **kwargs):
        c = real_console_cls(*args, **kwargs)
        if kwargs.get("width") == 79:
            captured_consoles.append(c)
        return c

    async def _fake_ai(active_buf, question, on_chunk, info):
        assert len(captured_consoles) == 1
        sc = captured_consoles[0]
        sc_id = id(sc)
        for new_cols, expected_w in ((120, 119), (50, 49), (15, 20)):
            mux.on_terminal_resize(24, new_cols)
            observed_widths.append((new_cols, sc.width, id(sc)))
            assert sc.width == expected_w, f"cols={new_cols}: got {sc.width}, expected {expected_w}"
            assert id(sc) == sc_id
        mux.on_terminal_resize(24, 80)
        assert sc.width == 79
        return {"guide": "ok", "commands": ["show ver"], "risk_level": "low", "notes": ""}

    iface = CopilotInterface(_MockConfig())
    try:
        # Step 1 prompt -> 'e' edit mode -> resize across 55 -> Enter
        os.write(w_fd, b"test width\re\r")
        with patch("connpy.cli.terminal_ui.Console", side_effect=_spy_console):
            action, _, custom_cmds = asyncio.run(
                asyncio.wait_for(
                    iface.run_session(
                        raw_bytes=b"r1# ",
                        node_info={"name": "r1"},
                        on_ai_call=_fake_ai,
                        blocks=[(0, 4, "r1#")],
                        hud_mux=mux,
                        stdin_fd=r_fd,
                    ),
                    timeout=5.0,
                )
            )
        assert action == "custom" and custom_cmds == ["show ver"]
        assert len(observed_widths) == 3
        # Observer cleanly unregistered on session exit
        assert mux._resize_observer is None
    finally:
        os.close(r_fd)
        os.close(w_fd)

    # Live _edit_commands_overlay prefix switching across cols=55
    mux_e, frames_e = _make_mux(rows=24, cols=80)
    mux_e.enter()
    r2, w2 = os.pipe()
    entered_edit_ref: list[asyncio.Event] = []

    async def _fake_ai_edit(active_buf, question, on_chunk, info):
        return {"guide": "ok", "commands": ["show version"], "risk_level": "low", "notes": ""}

    orig_set_overlay = mux_e.set_row_overlay

    def _spy_overlay(fn):
        res = orig_set_overlay(fn)
        # Match the edit-mode prompt prefix specifically (avoid matching "[e] Editar" in confirm bar).
        if (
            entered_edit_ref
            and fn is not None
            and _strip_ansi(fn(80)).startswith("Edit [Enter ok")
        ):
            entered_edit_ref[0].set()
        return res

    iface_e = CopilotInterface(_MockConfig())
    try:
        async def _run_edit_resize():
            entered_edit = asyncio.Event()
            entered_edit_ref.append(entered_edit)
            os.write(w2, b"go\re")
            task = asyncio.create_task(
                iface_e.run_session(
                    raw_bytes=b"r1# ",
                    node_info={"name": "r1"},
                    on_ai_call=_fake_ai_edit,
                    blocks=[(0, 4, "r1#")],
                    hud_mux=mux_e,
                    stdin_fd=r2,
                )
            )
            await asyncio.wait_for(entered_edit.wait(), timeout=3.0)
            frames_e.clear()
            mux_e.on_terminal_resize(24, 50)
            assert _strip_ansi(frames_e[-1]).startswith("Edit: ")
            frames_e.clear()
            mux_e.on_terminal_resize(24, 55)
            assert "Edit [Enter ok · ^J ⏎]: " in _strip_ansi(frames_e[-1])
            frames_e.clear()
            mux_e.on_terminal_resize(24, 60)
            assert "Edit [Enter ok · ^J ⏎]: " in _strip_ansi(frames_e[-1])
            os.write(w2, b"\r")
            return await asyncio.wait_for(task, timeout=3.0)

        with patch.object(mux_e, "set_row_overlay", side_effect=_spy_overlay):
            act, _, edited = asyncio.run(_run_edit_resize())
        assert act == "custom" and edited == ["show version"]
        assert entered_edit_ref[0].is_set()
    finally:
        os.close(r2)
        os.close(w2)

    # Duck-typed mock hud_mux without set_resize_observer still syncs at render edges
    duck_mux = SimpleNamespace(
        active=True,
        cols=80,
        rows=24,
        palette=compile_hud_palette("dark", truecolor=False),
        set_row_overlay=lambda _fn: None,
        write_scroll_region_output=lambda _data: None,
    )
    duck_consoles: list[Console] = []

    def _spy_duck_console(*args, **kwargs):
        c = real_console_cls(*args, **kwargs)
        if kwargs.get("width") == 79:
            duck_consoles.append(c)
        return c

    async def _duck_ai(active_buf, question, on_chunk, info):
        duck_mux.cols = 60
        on_chunk("Hello duck\n")
        assert duck_consoles[0].width == 59
        return {"guide": "ok", "commands": [], "risk_level": "low", "notes": ""}

    r3, w3 = os.pipe()
    try:
        os.write(w3, b"hi\r")
        iface_d = CopilotInterface(_MockConfig())
        with patch("connpy.cli.terminal_ui.Console", side_effect=_spy_duck_console):
            act_d, _, _ = asyncio.run(
                asyncio.wait_for(
                    iface_d.run_session(
                        raw_bytes=b"r1# ",
                        node_info={"name": "r1"},
                        on_ai_call=_duck_ai,
                        blocks=[(0, 4, "r1#")],
                        hud_mux=duck_mux,
                        stdin_fd=r3,
                    ),
                    timeout=5.0,
                )
            )
        assert act_d == "continue"
    finally:
        os.close(r3)
        os.close(w3)


# =========================================================================
# 5. Legacy Color Fixes Under Dark & Light Themes + Counterexamples
# =========================================================================


def test_core_hud_copilot_exception_handler_uses_palette_error_sgr_and_safe_fallback():
    n = node("local-shell", "/bin/sh", protocol="local", config=_MockConfig())
    n.mylog = io.BytesIO(b"r1# ")
    n.cmd_byte_positions = [(0, None)]
    stream = SimpleNamespace(stdin_fd=0, stop_reading=lambda: None, start_reading=lambda: None)

    dark_pal = compile_hud_palette("dark", truecolor=True)
    light_pal = compile_hud_palette("light", truecolor=True)
    assert dark_pal.error_sgr != light_pal.error_sgr

    for pal, expected_sgr in (
        (dark_pal, dark_pal.error_sgr),
        (light_pal, light_pal.error_sgr),
        (None, "\x1b[31m"),
        (MagicMock(), "\x1b[31m"),
    ):
        written: list[bytes] = []
        fake_mux = SimpleNamespace(
            active=True,
            palette=pal,
            write_scroll_region_output=written.append,
        )
        handler = n._build_local_copilot_handler(ai_service=MagicMock())
        # Include lone surrogate byte to verify errors="replace" encoding tolerance
        with patch(
            "connpy.cli.terminal_ui.CopilotInterface",
            side_effect=RuntimeError("boom \udcff err"),
        ):
            asyncio.run(
                handler(b"r1# ", {"name": "r1"}, stream, 1, [(0, None)], hud_mux=fake_mux)
            )
        assert len(written) == 1
        out = written[0]
        assert expected_sgr.encode("ascii") in out
        assert b"\x1b[0m\r\n" in out
        assert b"\x1b[39m" not in out
        assert b"[ERROR in Copilot Handler] boom " in out


def test_terminal_ui_classic_mission_prints_and_4tier_theme_precedence(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setenv("COLORTERM", "truecolor")
    prev_global = printer._global_active_styles.copy()
    local_state = printer._get_local()
    prev_local_theme = local_state.theme
    prev_console = local_state.console
    prev_err = local_state.err_console
    pushes = 0

    def _run_classic_prints(theme_name: str) -> dict[str, str]:
        nonlocal pushes
        printer.apply_theme(theme_name)
        pushes += 1
        captured: dict[str, str] = {}

        # Static config intentionally says "dark" to prove runtime apply_theme wins!
        cfg = _MockConfig({"theme": "dark"})

        # 1. Mission Completed
        buf_ok = io.StringIO()
        iface_ok = CopilotInterface(
            cfg,
            rich_file=buf_ok,
            session_state={"mission": {"active": True, "paused": False, "goal": "g", "step": 1, "max_steps": 5}},
        )

        async def _ai_done(*_a):
            return {"guide": "done", "commands": [], "risk_level": "low", "notes": ""}

        with patch("prompt_toolkit.PromptSession.prompt_async", AsyncMock(return_value="go")):
            asyncio.run(
                iface_ok.run_session(b"r1# ", {"name": "r1"}, _ai_done, blocks=[(0, 4, "r1#")])
            )
        captured["completed"] = buf_ok.getvalue()

        # 2. Mission cancelled by user (paused=True enters prompt_async where "cancel" triggers cancel)
        buf_can = io.StringIO()
        iface_can = CopilotInterface(
            cfg,
            rich_file=buf_can,
            session_state={"mission": {"active": True, "paused": True, "goal": "g", "step": 1, "max_steps": 5}},
        )
        with patch("prompt_toolkit.PromptSession.prompt_async", AsyncMock(return_value="cancel")):
            asyncio.run(
                iface_can.run_session(b"r1# ", {"name": "r1"}, _ai_done, blocks=[(0, 4, "r1#")])
            )
        captured["cancelled"] = buf_can.getvalue()

        # 3. Generating Final Mission Summary
        buf_sum = io.StringIO()
        iface_sum = CopilotInterface(
            cfg,
            rich_file=buf_sum,
            session_state={"mission": {"active": True, "paused": False, "goal": "g", "step": 11, "max_steps": 10}},
        )
        with patch("prompt_toolkit.PromptSession.prompt_async", AsyncMock(return_value="n")):
            asyncio.run(
                iface_sum.run_session(b"r1# ", {"name": "r1"}, _ai_done, blocks=[(0, 4, "r1#")])
            )
        captured["summary"] = buf_sum.getvalue()

        # 4. Edit-cancel Mission Paused
        buf_ec = io.StringIO()
        iface_ec = CopilotInterface(
            cfg,
            rich_file=buf_ec,
            session_state={"mission": {"active": True, "paused": False, "goal": "g", "step": 1, "max_steps": 5}},
        )

        async def _ai_cmd(*_a):
            return {"guide": "g", "commands": ["show ver"], "risk_level": "low", "notes": ""}

        with patch(
            "prompt_toolkit.PromptSession.prompt_async",
            AsyncMock(side_effect=["e", KeyboardInterrupt()]),
        ):
            asyncio.run(
                iface_ec.run_session(b"r1# ", {"name": "r1"}, _ai_cmd, blocks=[(0, 4, "r1#")])
            )
        captured["edit_pause"] = buf_ec.getvalue()

        # 5. Confirm-reject Mission Paused
        buf_rj = io.StringIO()
        iface_rj = CopilotInterface(
            cfg,
            rich_file=buf_rj,
            session_state={"mission": {"active": True, "paused": False, "goal": "g", "step": 1, "max_steps": 5}},
        )
        with patch("prompt_toolkit.PromptSession.prompt_async", AsyncMock(return_value="n")):
            asyncio.run(
                iface_rj.run_session(b"r1# ", {"name": "r1"}, _ai_cmd, blocks=[(0, 4, "r1#")])
            )
        captured["reject_pause"] = buf_rj.getvalue()

        # 6. Check warning token used by limit_reached branch
        captured["warning_color"] = iface_ok._get_theme_color("warning", "yellow")
        return captured

    try:
        dark = _run_classic_prints("dark")
        light = _run_classic_prints("light")
        assert dark["warning_color"] == "#ffff00"
        assert light["warning_color"] == "#d78700"
        for key in ("completed", "cancelled", "summary", "edit_pause", "reject_pause"):
            assert dark[key] != light[key], f"dark and light ANSI matched for {key}"

        # Tier 3 malformed / non-string style spec fallback (local_theme=None to reach Tier 3)
        iface_bad = CopilotInterface(_MockConfig({"theme": {"success": "not_valid_style!!!"}}))
        with (
            patch.object(terminal_ui._printer_mod, "_get_local", return_value=SimpleNamespace(theme=None)),
            patch.object(terminal_ui, "get_active_styles", return_value={"success": "not_valid_style!!!", "warning": 12345}),
        ):
            assert isinstance(iface_bad._get_theme_color("success", "green"), str)
            assert isinstance(iface_bad._get_theme_color("warning", "yellow"), str)

        # Tier 1 monkeypatch on terminal_ui.connpy_theme takes highest priority
        monkeypatch.setattr(terminal_ui, "connpy_theme", Theme({"success": "#123456"}))
        assert iface_bad._get_theme_color("success", "green") == "#123456"
    finally:
        _restore_printer_theme(prev_global, local_state, prev_local_theme, prev_console, prev_err, pushes)

    # Verify zero hardcoded legacy markup remains in classic Mission prints
    tui_src = Path(terminal_ui.__file__).read_text(encoding="utf-8")
    assert "[bold green]🎉 Mission Completed" not in tui_src
    assert "[yellow]Mission cancelled by user." not in tui_src
    assert "[yellow]Mission step limit reached." not in tui_src
    assert "[bold cyan]🤖 Generating Final Mission Summary" not in tui_src
    assert "[yellow]⏸️  Mission Paused" not in tui_src


def test_ai_handler_configure_mcp_list_uses_semantic_theme_tags():
    prev_global = printer._global_active_styles.copy()
    local_state = printer._get_local()
    prev_local_theme = local_state.theme
    prev_console = local_state.console
    prev_err = local_state.err_console
    pushes = 0

    app = SimpleNamespace(
        services=SimpleNamespace(
            ai=SimpleNamespace(
                list_mcp_servers=lambda: {
                    "srv-on": {"url": "http://on", "enabled": True, "auto_load_on_os": "Any"},
                    "srv-off": {"url": "http://off", "enabled": False, "auto_load_on_os": "ios"},
                }
            )
        )
    )
    handler = ai_handler_mod.AIHandler(app)

    # Exact markup assertions
    with patch("connpy.cli.ai_handler.printer.table") as mock_table:
        handler.configure_mcp(SimpleNamespace(mcp=["list"]))
    rows = mock_table.call_args[0][2]
    assert rows[0][2] == "[success]Yes[/success]"
    assert rows[1][2] == "[error]No[/error]"

    # Distinct dark vs light ANSI output via real Theme + Console
    try:
        rendered: dict[str, str] = {}
        for theme_name in ("dark", "light"):
            styles = printer.apply_theme(theme_name)
            pushes += 1
            buf = io.StringIO()
            tmp_console = Console(
                theme=Theme(styles),
                file=buf,
                force_terminal=True,
                color_system="truecolor",
            )
            with patch.object(printer, "_get_console", return_value=tmp_console):
                handler.configure_mcp(SimpleNamespace(mcp=["list"]))
            rendered[theme_name] = buf.getvalue()
        assert rendered["dark"] != rendered["light"]
        assert "Yes" in rendered["dark"] and "No" in rendered["light"]
    finally:
        _restore_printer_theme(prev_global, local_state, prev_local_theme, prev_console, prev_err, pushes)


def test_hud_mux_pure_stdlib_and_utc_compliance():
    hud_path = Path(hud_mux_mod.__file__).resolve()
    tree = ast.parse(hud_path.read_text(encoding="utf-8"), filename=str(hud_path))
    forbidden = {"prompt_toolkit", "rich", "grpc", "litellm"}
    for ast_node in ast.walk(tree):
        if isinstance(ast_node, ast.Import):
            assert not ({a.name.split(".", 1)[0] for a in ast_node.names} & forbidden)
        elif isinstance(ast_node, ast.ImportFrom) and ast_node.module:
            assert ast_node.module.split(".", 1)[0] not in forbidden

    assert _UTC is datetime.timezone.utc  # noqa: UP017
    assert hud_mux_mod._UTC is datetime.timezone.utc  # noqa: UP017
    assert display_width("Edit: ") == 6
    assert compile_hud_hotkeys(None)["popup"].spec == "ctrl+/"
    assert threading.RLock is not None
    with pytest.raises(AttributeError):
        _ = hud_mux_mod._nonexistent_attr_spec35
