"""Pure-stdlib VT100 and mosh-safe compact 6-8 row completion popup.

Zero prompt_toolkit or rich imports.
"""

from __future__ import annotations

import asyncio
import contextlib
import datetime
import errno
import os
import select
import sys
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from .hud_mux import (
    MAX_WRITE_RETRIES,
    AsyncRawStdinReader,
    HudPalette,
    compile_hud_palette,
    display_width,
    sanitize_hud_text,
    truncate_to_width,
)

if TYPE_CHECKING:
    from .hud_mux import BootstrapCache

_UTC = datetime.timezone.utc  # noqa: UP017


@dataclass(frozen=True)
class PopupResult:
    """Outcome of run_completion_popup_async."""

    action: str  # "accept" | "cancel"
    command: str = ""
    candidate: dict[str, Any] | None = None


def _visible_row_count(rows: int) -> int:
    if rows <= 10:
        return max(3, min(6, rows - 4))
    return max(6, min(8, rows - 6))


def _delete_selected_history(
    candidate: dict[str, Any] | None,
    *,
    bootstrap_cache: BootstrapCache,
    completion_backend: Any,
    node_id: str,
) -> tuple[bool, str]:
    """Strict side_effect_order: validate -> persist backend delete -> mutate RAM on success."""
    if not isinstance(candidate, dict):
        return False, "No item selected."
    source = str(candidate.get("source") or "")
    if source not in ("node_history", "os_history"):
        return False, f"Cannot delete {source or 'entry'} with Ctrl+D (history only)."
    if completion_backend is None or not callable(
        getattr(completion_backend, "delete_history_entry", None)
    ):
        return False, "History deletion backend unavailable."

    history_id = int(candidate.get("history_id") or 0)
    cmd_hash = str(candidate.get("cmd_hash") or "")
    command = str(candidate.get("command") or "")
    cli_mode = str(candidate.get("cli_mode") or "")

    # Step 2: persist backend delete BEFORE touching RAM cache.
    completion_backend.delete_history_entry(
        history_id=history_id,
        node_id=node_id,
        cmd_hash=cmd_hash,
        command=command,
        cli_mode=cli_mode,
    )

    # Step 3: mutate RAM only after backend succeeded without error.
    bootstrap_cache.remove_history_candidate(
        history_id=history_id,
        cmd_hash=cmd_hash,
        command=command,
        source=source,
    )
    return True, "Deleted from history."


def _write_fd_all(fd: int, payload: bytes) -> None:
    if not payload or fd < 0:
        return
    mv = memoryview(payload)
    retries = 0
    while mv:
        try:
            written = os.write(fd, mv)
        except BlockingIOError:
            retries += 1
            if retries >= MAX_WRITE_RETRIES:
                return
            try:
                select.select([], [fd], [], 0.010)
            except (OSError, ValueError, TypeError):
                time.sleep(0.005)
            continue
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                retries += 1
                if retries >= MAX_WRITE_RETRIES:
                    return
                if exc.errno != errno.EINTR:
                    try:
                        select.select([], [fd], [], 0.010)
                    except (OSError, ValueError, TypeError):
                        time.sleep(0.005)
                continue
            return
        if written is None:
            return
        if written <= 0:
            retries += 1
            if retries >= MAX_WRITE_RETRIES:
                return
            continue
        mv = mv[written:]


def _resolve_popup_palette(*, theme: Any = None, hud_mux: Any = None) -> HudPalette:
    if theme is not None:
        return compile_hud_palette(theme)
    if hud_mux is not None and isinstance(getattr(hud_mux, "palette", None), HudPalette):
        return hud_mux.palette
    printer_mod = sys.modules.get("connpy.printer")
    raw_styles = (
        getattr(printer_mod, "_global_active_styles", None)
        if printer_mod is not None
        else None
    )
    return compile_hud_palette(raw_styles)


def _resolve_stdin_fd(stdin_fd: int | None, input_obj: Any) -> int:
    if stdin_fd is not None:
        return int(stdin_fd)
    if input_obj is not None and callable(getattr(input_obj, "fileno", None)):
        try:
            return int(input_obj.fileno())
        except (OSError, ValueError, TypeError):
            pass
    try:
        return int(sys.stdin.fileno())
    except (OSError, ValueError, TypeError, AttributeError):
        return 0


def _make_output_writer(
    *,
    hud_mux: Any = None,
    stdout_fd: int | None = None,
    output: Any = None,
):
    if hud_mux is not None and callable(getattr(hud_mux, "write_modal_frame", None)):
        return hud_mux.write_modal_frame
    if stdout_fd is not None:
        fd_int = int(stdout_fd)
        return lambda frame: _write_fd_all(fd_int, frame)
    if output is not None:
        if callable(getattr(output, "write_raw", None)):
            def _write_raw(frame: bytes) -> None:
                output.write_raw(frame.decode("utf-8", errors="replace"))
                if callable(getattr(output, "flush", None)):
                    output.flush()
            return _write_raw
        if callable(getattr(output, "write", None)):
            def _write_obj(frame: bytes) -> None:
                try:
                    output.write(frame)
                except TypeError:
                    output.write(frame.decode("utf-8", errors="replace"))
                if callable(getattr(output, "flush", None)):
                    output.flush()
            return _write_obj
        if callable(getattr(output, "fileno", None)):
            def _write_fileno(frame: bytes) -> None:
                with contextlib.suppress(OSError, ValueError, TypeError):
                    _write_fd_all(int(output.fileno()), frame)
            return _write_fileno

    def _write_sys_stdout(frame: bytes) -> None:
        with contextlib.suppress(OSError, ValueError, TypeError, AttributeError):
            _write_fd_all(int(sys.stdout.fileno()), frame)

    return _write_sys_stdout


def _source_badge(source: str, pal: HudPalette) -> tuple[str, str]:
    if source == "node_history":
        return "HIST", pal.bold_success_sgr
    if source == "snippet":
        return "SNIP", pal.bold_engineer_sgr
    if source == "os_history":
        return "OS  ", pal.warning_sgr
    if source == "catalog":
        return "CAT ", pal.dim_sgr
    return "ITEM", pal.dim_sgr


def _risk_icon(risk_tier: str, pal: HudPalette) -> tuple[str, str]:
    if risk_tier == "L0_READONLY":
        return "⚡", pal.success_sgr
    if risk_tier == "L1_CONFIGURE":
        return "⚙", pal.warning_sgr
    if risk_tier == "L2_DESTRUCTIVE":
        return "⚠", pal.bold_error_sgr
    return "·", pal.dim_sgr


async def run_completion_popup_async(
    *,
    bootstrap_cache: BootstrapCache,
    initial_query: str = "",
    cli_mode: str = "exec",
    os_family: str = "unknown",
    completion_backend: Any = None,
    node_id: str = "",
    rows: int = 24,
    cols: int = 80,
    handle_sigint: bool = False,
    input: Any = None,
    output: Any = None,
    protocol: str = "ssh",
    alt_screen_active: bool = False,
    hud_mux: Any = None,
    stdin_fd: int | None = None,
    stdout_fd: int | None = None,
    theme: Any = None,
) -> PopupResult:
    """Display compact pure-stdlib VT100/mosh-safe completion popup above row R."""
    _ = (os_family, handle_sigint)

    cur_rows = max(1, int(rows))
    cur_cols = max(1, int(cols))
    max_vis = max(1, cur_cols - 1)
    vis_rows = _visible_row_count(cur_rows)
    if cur_rows >= 5:
        vis_rows = max(1, min(vis_rows, cur_rows - 3))
    else:
        vis_rows = 1
    box_height = min(vis_rows + 2, max(1, cur_rows - 1) if cur_rows > 1 else 1)
    bot_row = max(1, cur_rows - 1) if cur_rows > 1 else 1
    top_row = max(1, bot_row - box_height + 1)
    eff_list_rows = max(0, box_height - 2)

    pal = _resolve_popup_palette(theme=theme, hud_mux=hud_mux)
    eff_stdin_fd = _resolve_stdin_fd(stdin_fd, input)
    write_frame = _make_output_writer(hud_mux=hud_mux, stdout_fd=stdout_fd, output=output)
    use_alt_screen = (str(protocol or "ssh").strip().lower() != "mosh") and (
        not bool(alt_screen_active)
    )

    state: dict[str, Any] = {
        "matches": bootstrap_cache.match(initial_query, cli_mode=cli_mode, limit=200),
        "selected": 0,
        "scroll": 0,
        "status": "",
        "filter": sanitize_hud_text(initial_query),
        "cursor": len(sanitize_hud_text(initial_query)),
        "result": PopupResult(action="cancel"),
    }
    painted_rows: set[int] = set()

    def _refresh_matches(query: str) -> None:
        matches = bootstrap_cache.match(query, cli_mode=cli_mode, limit=200)
        state["matches"] = matches
        if not matches:
            state["selected"] = 0
            state["scroll"] = 0
        else:
            state["selected"] = min(state["selected"], len(matches) - 1)
            if state["selected"] < state["scroll"]:
                state["scroll"] = state["selected"]
            elif eff_list_rows > 0 and state["selected"] >= state["scroll"] + eff_list_rows:
                state["scroll"] = state["selected"] - eff_list_rows + 1

    def _sync_scroll() -> None:
        if eff_list_rows <= 0:
            state["scroll"] = 0
            return
        if state["selected"] < state["scroll"]:
            state["scroll"] = state["selected"]
        elif state["selected"] >= state["scroll"] + eff_list_rows:
            state["scroll"] = max(0, state["selected"] - eff_list_rows + 1)

    def _render_filter_row() -> bytes:
        rst = pal.reset_span_sgr
        label = "Filter: " if cur_cols >= 48 else "> "
        label_w = display_width(label)
        cnt_txt = f" [{len(state['matches'])}]"
        cnt_w = display_width(cnt_txt)
        show_cnt = max_vis >= label_w + cnt_w + 8
        avail = max(1, max_vis - label_w - (cnt_w if show_cnt else 0))

        ftext = state["filter"]
        fcur = max(0, min(state["cursor"], len(ftext)))
        chars = list(ftext)
        n = len(chars)
        cur_ch = chars[fcur] if fcur < n else "█"
        cur_w = max(1, display_width(cur_ch))
        left = 0
        before_w = sum(display_width(ch) for ch in chars[:fcur])
        while left < fcur and before_w + cur_w > avail:
            before_w -= display_width(chars[left])
            left += 1
        right = fcur + 1 if fcur < n else fcur
        used_w = before_w + cur_w
        while right < n:
            cw = display_width(chars[right])
            if used_w + cw > avail:
                break
            used_w += cw
            right += 1
        before_s = "".join(chars[left:fcur])
        if fcur < n:
            cur_s = f"\x1b[7m{chars[fcur]}\x1b[27m"
            after_s = "".join(chars[fcur + 1 : right])
        else:
            cur_s = "█"
            after_s = ""

        tail_cnt = f"{pal.dim_sgr}{cnt_txt}{rst}" if show_cnt else ""
        pad = max(0, max_vis - label_w - used_w - (cnt_w if show_cnt else 0))
        line = (
            f"{pal.bg_sgr}{pal.fg_sgr}{pal.user_prompt_sgr}{label}{rst}"
            f"{before_s}{cur_s}{after_s}{' ' * pad}{tail_cnt}"
        )
        return line.encode("utf-8") + pal.bce_tail

    def _render_candidate_row(row_offset: int) -> bytes:
        rst = pal.reset_span_sgr
        matches: list[dict[str, Any]] = state["matches"]
        if not matches:
            if row_offset == 0:
                msg = truncate_to_width("  (no matching completions)", max_vis)
                pad = max(0, max_vis - display_width(msg))
                return (
                    f"{pal.bg_sgr}{pal.fg_sgr}{pal.dim_sgr}{msg}{rst}{' ' * pad}".encode()
                    + pal.bce_tail
                )
            return f"{pal.bg_sgr}{pal.fg_sgr}{' ' * max_vis}".encode() + pal.bce_tail

        idx = state["scroll"] + row_offset
        if idx >= len(matches):
            return f"{pal.bg_sgr}{pal.fg_sgr}{' ' * max_vis}".encode() + pal.bce_tail

        cand = matches[idx]
        is_sel = idx == state["selected"]
        src = str(cand.get("source") or "catalog")
        badge_txt, badge_sgr = _source_badge(src, pal)
        risk = str(cand.get("risk_tier") or "UNKNOWN_CMD")
        icon, icon_sgr = _risk_icon(risk, pal)
        cmd = sanitize_hud_text(cand.get("command") or "")
        title = sanitize_hud_text(cand.get("title") or "")
        desc = sanitize_hud_text(cand.get("description") or "")
        extra = ""
        if src == "snippet" and title:
            extra = f"  [{title}]" + (f" {desc}" if desc else "")
        elif desc:
            extra = f"  {desc}"

        prefix_plain = ("▸ " if is_sel else "  ") + badge_txt + " " + icon + " "
        prefix_w = display_width(prefix_plain)
        avail = max(0, max_vis - prefix_w)
        body_fit = truncate_to_width(f"{cmd}{extra}", avail)
        used_w = prefix_w + display_width(body_fit)
        pad = max(0, max_vis - used_w)
        if is_sel:
            line = (
                f"{pal.bg_sgr}{pal.fg_sgr}{pal.selected_sgr}"
                f"{prefix_plain}{body_fit}{' ' * pad}\x1b[27;22m"
            )
        else:
            line = (
                f"{pal.bg_sgr}{pal.fg_sgr}  "
                f"{badge_sgr}{badge_txt}{rst} "
                f"{icon_sgr}{icon}{rst} "
                f"{body_fit}{' ' * pad}"
            )
        return line.encode("utf-8") + pal.bce_tail

    def _render_footer_row() -> bytes:
        rst = pal.reset_span_sgr
        status = sanitize_hud_text(state["status"])
        cnt = len(state["matches"])
        hint = f" [{cnt}] Enter Accept · Esc/^C Cancel · ^D Delete history"
        if status:
            st_fit = truncate_to_width(f" {status} ", max_vis)
            rem = max(0, max_vis - display_width(st_fit))
            hint_fit = truncate_to_width(f"|{hint}", rem) if rem > 0 else ""
            pad = max(0, max_vis - display_width(st_fit) - display_width(hint_fit))
            line = (
                f"{pal.bg_sgr}{pal.fg_sgr}{pal.bold_warning_sgr}{st_fit}{rst}"
                f"{pal.dim_sgr}{hint_fit}{rst}{' ' * pad}"
            )
        else:
            fit = truncate_to_width(hint, max_vis)
            pad = max(0, max_vis - display_width(fit))
            line = f"{pal.bg_sgr}{pal.fg_sgr}{pal.dim_sgr}{fit}{rst}{' ' * pad}"
        return line.encode("utf-8") + pal.bce_tail

    def _build_body_frame() -> bytes:
        out = bytearray()
        row = top_row
        # Top filter row
        painted_rows.add(row)
        out.extend(f"\x1b[{row};1H\x1b[2K".encode("ascii"))
        out.extend(_render_filter_row())
        row += 1
        # Candidate list rows
        for offset in range(eff_list_rows):
            if row > bot_row:
                break
            painted_rows.add(row)
            out.extend(f"\x1b[{row};1H\x1b[2K".encode("ascii"))
            out.extend(_render_candidate_row(offset))
            row += 1
        # Bottom footer row
        if box_height >= 2 and row <= bot_row:
            painted_rows.add(row)
            out.extend(f"\x1b[{row};1H\x1b[2K".encode("ascii"))
            out.extend(_render_footer_row())
        return bytes(out)

    def _emit_enter() -> None:
        body = _build_body_frame()
        if use_alt_screen:
            frame = b"\x1b[?2026h\x1b7\x1b[?1049h\x1b[r\x1b[?6l\x1b[?25l\x1b[2J" + body + b"\x1b[?2026l"
        else:
            # R4: Reset DEC Origin Mode (?6l) immediately after DECSC so CUP is screen-absolute.
            frame = b"\x1b[?2026h\x1b7\x1b[?6l\x1b[?25l" + body + b"\x1b[?2026l"
        write_frame(frame)

    def _emit_update() -> None:
        write_frame(b"\x1b[?2026h" + _build_body_frame() + b"\x1b[?2026l")

    def _emit_exit() -> None:
        if use_alt_screen:
            write_frame(b"\x1b[?2026h\x1b[0m\x1b[?25h\x1b[?1049l\x1b8\x1b[?2026l")
            return
        clear_buf = bytearray(b"\x1b[?2026h")
        max_clear_r = max(1, cur_rows - 1)
        for r in sorted(painted_rows):
            if 1 <= r <= max_clear_r:
                clear_buf.extend(f"\x1b[{r};1H\x1b[0m\x1b[2K".encode("ascii"))
        clear_buf.extend(b"\x1b[?25h\x1b8\x1b[?2026l")
        write_frame(bytes(clear_buf))

    loop = asyncio.get_running_loop()
    _emit_enter()
    try:
        with AsyncRawStdinReader(eff_stdin_fd, loop) as reader:
            while True:
                ev = await reader.read_key()
                if ev.kind in ("enter", "newline"):
                    matches = state["matches"]
                    if matches:
                        sel = matches[state["selected"]]
                        cmd = str(sel.get("command") or "").replace("\r", "").replace("\n", "")
                        state["result"] = PopupResult(
                            action="accept", command=cmd, candidate=sel
                        )
                    else:
                        state["result"] = PopupResult(action="cancel")
                    return state["result"]

                if ev.kind in ("escape", "c-c", "c-slash", "eof"):
                    state["result"] = PopupResult(action="cancel")
                    return state["result"]

                if ev.kind == "c-d":
                    matches = state["matches"]
                    if not matches:
                        state["status"] = "Nothing selected."
                    else:
                        cand = matches[state["selected"]]
                        try:
                            ok, msg = _delete_selected_history(
                                cand,
                                bootstrap_cache=bootstrap_cache,
                                completion_backend=completion_backend,
                                node_id=node_id,
                            )
                            state["status"] = msg
                            if ok:
                                _refresh_matches(state["filter"])
                        except Exception as exc:  # noqa: BLE001
                            state["status"] = f"Delete failed: {exc}"
                    _emit_update()
                    continue

                if ev.kind in ("up", "c-p"):
                    if state["matches"]:
                        state["selected"] = (state["selected"] - 1) % len(state["matches"])
                        _sync_scroll()
                        _emit_update()
                    continue

                if ev.kind in ("down", "c-n", "tab"):
                    if state["matches"]:
                        state["selected"] = (state["selected"] + 1) % len(state["matches"])
                        _sync_scroll()
                        _emit_update()
                    continue

                if ev.kind == "pageup":
                    if state["matches"]:
                        step = max(1, eff_list_rows)
                        state["selected"] = max(0, state["selected"] - step)
                        _sync_scroll()
                        _emit_update()
                    continue

                if ev.kind == "pagedown":
                    if state["matches"]:
                        step = max(1, eff_list_rows)
                        state["selected"] = min(len(state["matches"]) - 1, state["selected"] + step)
                        _sync_scroll()
                        _emit_update()
                    continue

                ftext = state["filter"]
                fcur = state["cursor"]
                changed = False
                if ev.kind == "left":
                    if fcur > 0:
                        state["cursor"] = fcur - 1
                        _emit_update()
                    continue
                if ev.kind == "right":
                    if fcur < len(ftext):
                        state["cursor"] = fcur + 1
                        _emit_update()
                    continue
                if ev.kind == "home":
                    if fcur != 0:
                        state["cursor"] = 0
                        _emit_update()
                    continue
                if ev.kind == "end":
                    if fcur != len(ftext):
                        state["cursor"] = len(ftext)
                        _emit_update()
                    continue
                if ev.kind == "backspace":
                    if fcur > 0:
                        state["filter"] = ftext[: fcur - 1] + ftext[fcur:]
                        state["cursor"] = fcur - 1
                        changed = True
                elif ev.kind == "delete":
                    if fcur < len(ftext):
                        state["filter"] = ftext[:fcur] + ftext[fcur + 1 :]
                        changed = True
                elif ev.kind == "c-u":
                    if fcur > 0:
                        state["filter"] = ftext[fcur:]
                        state["cursor"] = 0
                        changed = True
                elif ev.kind == "c-k":
                    if fcur < len(ftext):
                        state["filter"] = ftext[:fcur]
                        changed = True
                elif ev.kind == "c-w":
                    if fcur > 0:
                        before = ftext[:fcur].rstrip(" \t")
                        cut = max(before.rfind(" "), before.rfind("\t")) + 1
                        state["filter"] = ftext[:cut] + ftext[fcur:]
                        state["cursor"] = cut
                        changed = True
                elif ev.kind == "paste":
                    pclean = sanitize_hud_text(ev.text.replace("\r", "").replace("\n", ""))
                    if pclean:
                        state["filter"] = ftext[:fcur] + pclean + ftext[fcur:]
                        state["cursor"] = fcur + len(pclean)
                        changed = True
                elif ev.kind == "char":
                    ch_clean = sanitize_hud_text(ev.text.replace("\r", "").replace("\n", ""))
                    if ch_clean:
                        state["filter"] = ftext[:fcur] + ch_clean + ftext[fcur:]
                        state["cursor"] = fcur + len(ch_clean)
                        changed = True

                if changed:
                    state["status"] = ""
                    _refresh_matches(state["filter"])
                    _emit_update()
    finally:
        with contextlib.suppress(Exception):
            _emit_exit()
