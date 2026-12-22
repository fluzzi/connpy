"""SPEC-34 comprehensive TDD, theme, concurrency, VT100/mosh popup & counterexample suite.

Covers:
1. Zone 3 duplicate ^Space removal & 5-tier narrow collapse across 120..40 cols.
2. Theme luminance auto-derivation (legacy 16-key LIGHT_THEME, named Rich colors,
   `bold #00008b on #ffffff`, `greyNN`, explicit `hud_bg`, dark border exclusion C2),
   24-bit truecolor & xterm-256 SGR, pure-stdlib AST/subprocess guardrails for
   `hud_mux.py` and `completion_popup.py`.
3. Copilot in-loop slash commands, `Available:` filter & Tab cycling, persona/trust
   prefix, R2 transient status clear before AI call, remote gRPC `/clear` non-resurrection,
   Step-1 multiline input (`0x0a`, `\\x1b\\r`, `\\x1b[13;2u`, multiline paste, `^W`),
   and R3 range sub-prompt safeguards (`r` vs digit, invalid range reject on Enter/i/e,
   valid `i` pausing active mission, `newline` confirm).
4. Atomic `os_refresh_lock` TOCTOU race (slow `/os junos` vs newer `/os iosxr`),
   post-`leave()` teardown no-op, and `ConnpyError` cache preservation (C1).
5. Boundary width sweep `cols in (40, 41, 55, 56, 59, 60, 61, 64, 80, 120)` proving
   `display_width(strip_ansi(frame)) <= cols - 1`, simultaneous cursor `█` and preview
   `▶ `, and zero bytes written to rows 1..R-1 (C3).
6. Pure-stdlib VT100/`mosh` `Ctrl+/` completion popup: non-`mosh` `?1049h`..`?1049l\\x1b8`,
   `mosh` zero `?1049h/l`/`\\n`/`?2004h/l`/`\\x1b[J` + DECOM `\\x1b7\\x1b[?6l` (R4),
   duck-typed `input`/`output` + `0x0a` Accept (C4), `Ctrl+D` backend rollback, and
   strict post-popup teardown -> `mosh` repaint -> accepted command injection order (R1).
"""

from __future__ import annotations

import ast
import asyncio
import datetime
import io
import os
import queue
import re
import select
import signal
import struct
import subprocess
import sys
import threading
import time
from contextlib import suppress
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from connpy import printer
from connpy.cli import completion_popup, hud_mux, terminal_ui
from connpy.cli.hud_mux import (
    AsyncRawStdinReader,
    BootstrapCache,
    HudTerminalMux,
    KeyEvent,
    LiveShadowInputTracker,
    compile_hud_palette,
    display_width,
    fold_suggestion_command,
)
from connpy.cli.terminal_ui import (
    CopilotInterface,
    _render_sliding_line_overlay,
)
from connpy.core import node
from connpy.exceptions import ConnpyError
from connpy.grpc_layer import connpy_pb2
from connpy.grpc_layer.server import NodeServicer
from connpy.grpc_layer.stubs import NodeStub
from connpy.services.ai_service import AIService

_UTC = datetime.timezone.utc  # noqa: UP017


class _MockConfig:
    def __init__(self, config: dict | None = None) -> None:
        self.config = dict(config or {"ai": {}, "hud_enabled": True})
        self.defaultdir = "/tmp"


def _strip_ansi(raw: bytes | str) -> str:
    txt = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
    return hud_mux._ANSI_STRIP_RE.sub("", txt)


def _make_mux(
    *,
    rows: int = 24,
    cols: int = 80,
    node_id: str = "pe-router-01",
    os_alias: str = "iosxe",
    protocol: str = "ssh",
    theme=None,
    logging_active: bool = False,
    incognito: bool = False,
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
        logging_active=logging_active,
        incognito=incognito,
        tracker=tracker,
        theme=theme,
        write_fn=lambda _fd, mv: (frames.append(bytes(mv)), len(mv))[1],
    )
    return mux, frames


# =========================================================================
# 1. Zone 3 No-Duplicate ^Space & 5-Tier Narrow Collapse
# =========================================================================


def test_zone3_no_duplicate_ctrl_space_and_narrow_collapse():
    mux, frames = _make_mux(
        rows=24,
        cols=120,
        logging_active=True,
        incognito=True,
    )
    mux.enter()
    assert frames
    mux.update_copilot_state(persona="architect", context_count=5, trust=True)
    rendered = _strip_ansi(mux._last_rendered_frame)
    assert "📝LOG" in rendered
    assert "🕶INC" in rendered
    assert "⚡TRUST" in rendered
    assert "🤖Arch(5)" in rendered
    assert "🤖Arch(5) ^Space" not in rendered
    assert rendered.count("^Space") == 1
    assert "^/ Completions · ^Space Copilot" in rendered

    # Verify ordering of Zone 3 badges
    assert (
        rendered.index("📝LOG")
        < rendered.index("🕶INC")
        < rendered.index("⚡TRUST")
        < rendered.index("🤖Arch(5)")
    )

    # Collapse across 120, 80, 58, 46, 40 cols strictly within cols - 1
    for cols in (120, 80, 58, 46, 40):
        mux.on_terminal_resize(24, cols)
        plain = _strip_ansi(mux._last_rendered_frame)
        assert display_width(plain) <= cols - 1, f"overflow at cols={cols}: {plain!r}"
        assert "🤖Arch(5) ^Space" not in plain
        if cols <= 46:
            assert "🤖Arch(5)" in plain or "🤖" in plain

    # Zone 3 persona color follows palette (architect vs engineer)
    pal = compile_hud_palette(printer.STYLES, truecolor=True)
    mux.set_theme(pal)
    mux.update_copilot_state(persona="engineer", context_count=2, trust=False)
    assert pal.engineer_sgr.encode() in mux._last_rendered_frame
    mux.update_copilot_state(persona="architect", context_count=2, trust=False)
    assert pal.architect_sgr.encode() in mux._last_rendered_frame


# =========================================================================
# 2. Theme Luminance Auto-Derivation (C2), Truecolor/256 & Pure-Stdlib Guard
# =========================================================================


def test_c2_theme_luminance_named_colors_dark_border_and_presets():
    prev_global = printer._global_active_styles.copy()
    local_state = printer._get_local()
    prev_local_theme = local_state.theme
    prev_console = local_state.console
    prev_err_console = local_state.err_console
    theme_pushes = 0
    try:
        # Legacy 16-key LIGHT_THEME dict (missing hud_bg/hud_fg)
        legacy_light = {k: v for k, v in printer.LIGHT_THEME.items() if k not in ("hud_bg", "hud_fg")}
        computed = printer.compute_theme_styles(legacy_light)
        assert computed["hud_bg"] == "#e4e4e4"
        assert computed["hud_fg"] == "#1c1c1c"

        # Passing raw 16-key LIGHT_THEME directly to compile_hud_palette matches compute_theme_styles
        pal_direct_light = compile_hud_palette(legacy_light, truecolor=False)
        assert pal_direct_light.is_light_bg is True
        assert pal_direct_light.bg_hex == "#e4e4e4"
        assert pal_direct_light.fg_hex == "#1c1c1c"
        assert "48;5;236" not in pal_direct_light.bg_sgr

        # Named-color light YAML + `bold #00008b on #ffffff` foreground-only parsing
        named_light = {
            "info": "navy_blue",
            "user_prompt": "bold #00008b on #ffffff",
            "engineer": "dark_blue",
            "architect": "dark_magenta",
            "header": "bold navy_blue",
            "success": "dark_green",
        }
        res_named = printer.compute_theme_styles(named_light)
        assert res_named["hud_bg"] == "#e4e4e4"
        assert res_named["hud_fg"] == "#1c1c1c"
        assert printer._parse_style_rgb("bold #00008b on #ffffff", mode="fg") == (0, 0, 139)
        assert hud_mux._parse_style_rgb("bold #00008b on #ffffff", mode="fg") == (0, 0, 139)
        assert printer._parse_style_rgb("on #fafafa", mode="bg") == (250, 250, 250)
        assert hud_mux._parse_style_rgb("grey20", mode="fg") == (51, 51, 51)
        assert printer._parse_style_rgb("gray80", mode="fg") == (204, 204, 204)

        # Counterexample: dark theme with dark border "#303030" stays dark ("border" excluded!)
        dark_with_dark_border = {"border": "#303030"}
        res_dark_border = printer.compute_theme_styles(dark_with_dark_border)
        assert res_dark_border["hud_bg"] == "#262626"
        assert res_dark_border["hud_fg"] == "#e4e4e4"
        pal_dark_border = compile_hud_palette(dark_with_dark_border, truecolor=True)
        assert pal_dark_border.is_light_bg is False
        assert pal_dark_border.bg_sgr == "\x1b[48;2;38;38;38m"

        # Explicit hud_bg override derives contrasting hud_fg when omitted
        explicit_light = {"hud_bg": "#f5f5f5"}
        res_exp_light = printer.compute_theme_styles(explicit_light)
        assert res_exp_light["hud_bg"] == "#f5f5f5"
        assert res_exp_light["hud_fg"] == "#1c1c1c"

        explicit_dark = {"hud_bg": "on #101010"}
        pal_exp_dark = compile_hud_palette(explicit_dark, truecolor=True)
        assert pal_exp_dark.is_light_bg is False
        assert pal_exp_dark.bg_hex == "#101010"
        assert pal_exp_dark.fg_hex == "#e4e4e4"

        # apply_theme handles "light", "dark", None, invalid non-dict safely
        applied_light = printer.apply_theme("light")
        theme_pushes += 1
        assert applied_light["hud_bg"] == "#e4e4e4"
        assert printer.get_active_styles(None)["hud_bg"] == "#e4e4e4"
        applied_dark = printer.apply_theme("dark")
        theme_pushes += 1
        assert applied_dark["hud_bg"] == "#262626"
        invalid_theme = printer.apply_theme(12345)
        theme_pushes += 1
        assert invalid_theme["hud_bg"] == "#262626"
        assert printer.get_active_styles({"theme": "light"})["hud_bg"] == "#e4e4e4"

        # Truecolor vs 256-color SGR + reset_span_sgr preserves fg_sgr (never bare \x1b[39m)
        pal_tc = compile_hud_palette(printer.LIGHT_THEME, truecolor=True)
        assert "\x1b[48;2;228;228;228m" == pal_tc.bg_sgr
        assert "\x1b[38;2;28;28;28m" == pal_tc.fg_sgr
        assert pal_tc.reset_span_sgr == f"\x1b[22m{pal_tc.fg_sgr}"
        assert "\x1b[39m" not in pal_tc.reset_span_sgr

        mux, _ = _make_mux(rows=24, cols=80, theme=pal_tc)
        mux.enter()
        assert pal_tc.bg_sgr.encode() in mux._last_rendered_frame
        assert b"48;5;236" not in mux._last_rendered_frame
        assert b"\x1b[39m" not in mux._last_rendered_frame
    finally:
        printer._global_active_styles = prev_global
        local_state.theme = prev_local_theme
        for _ in range(theme_pushes):
            if prev_console is not None:
                with suppress(Exception):
                    prev_console.pop_theme()
            if prev_err_console is not None:
                with suppress(Exception):
                    prev_err_console.pop_theme()


def test_pure_stdlib_guardrails_hud_mux_and_completion_popup():
    repo_root = Path(__file__).resolve().parents[2]
    hud_path = repo_root / "connpy" / "cli" / "hud_mux.py"
    popup_path = repo_root / "connpy" / "cli" / "completion_popup.py"

    # AST scan across ENTIRE file (top-level AND nested runtime imports)
    hud_tree = ast.parse(hud_path.read_text(encoding="utf-8"), filename=str(hud_path))
    hud_forbidden = {"prompt_toolkit", "rich", "grpc", "litellm"}
    for ast_node in ast.walk(hud_tree):
        if isinstance(ast_node, ast.Import):
            assert not ({a.name.split(".", 1)[0] for a in ast_node.names} & hud_forbidden)
        elif isinstance(ast_node, ast.ImportFrom) and ast_node.module:
            assert ast_node.module.split(".", 1)[0] not in hud_forbidden

    popup_tree = ast.parse(popup_path.read_text(encoding="utf-8"), filename=str(popup_path))
    for ast_node in ast.walk(popup_tree):
        if isinstance(ast_node, ast.Import):
            assert not ({a.name.split(".", 1)[0] for a in ast_node.names} & {"prompt_toolkit", "rich"})
        elif isinstance(ast_node, ast.ImportFrom) and ast_node.module:
            assert ast_node.module.split(".", 1)[0] not in {"prompt_toolkit", "rich"}

    # Standalone subprocess import probes
    hud_probe = (
        "import importlib.util, sys; "
        f"spec = importlib.util.spec_from_file_location('hud_s34', {str(hud_path)!r}); "
        "mod = importlib.util.module_from_spec(spec); sys.modules['hud_s34'] = mod; "
        "spec.loader.exec_module(mod); "
        "mod.compile_hud_palette('light'); "
        "bad = {'prompt_toolkit','rich','grpc','litellm'} & {m.split('.',1)[0] for m in sys.modules}; "
        "assert not bad, bad"
    )
    subprocess.run([sys.executable, "-c", hud_probe], check=True, capture_output=True, text=True, timeout=10.0)

    popup_probe = (
        "import sys; "
        "import connpy.cli.completion_popup; "
        "bad = {'prompt_toolkit','rich'} & {m.split('.',1)[0] for m in sys.modules}; "
        "assert not bad, bad"
    )
    subprocess.run([sys.executable, "-c", popup_probe], check=True, capture_output=True, text=True, timeout=10.0)

    # Re-exports intact
    assert terminal_ui.KeyEvent is KeyEvent
    assert terminal_ui.AsyncRawStdinReader is AsyncRawStdinReader
    assert _UTC is datetime.timezone.utc  # noqa: UP017
    assert completion_popup._UTC is datetime.timezone.utc  # noqa: UP017

    # Zero Python 3.11+ UTC alias in new/modified files
    forbidden_utc = "datetime." + "UTC"
    for rel in (
        "connpy/printer.py",
        "connpy/cli/hud_mux.py",
        "connpy/cli/terminal_ui.py",
        "connpy/cli/completion_popup.py",
        "connpy/core.py",
        "connpy/grpc_layer/stubs.py",
        "connpy/tests/test_spec34_hud_copilot_ux_and_popup_fixes.py",
    ):
        assert forbidden_utc not in (repo_root / rel).read_text(encoding="utf-8"), rel

    # Zero hardcoded dark-gray 48;5;236 / bg:#262626 surfaces remaining in HUD stack
    for rel in (
        "connpy/cli/hud_mux.py",
        "connpy/cli/terminal_ui.py",
        "connpy/cli/completion_popup.py",
        "connpy/core.py",
        "connpy/grpc_layer/stubs.py",
    ):
        txt = (repo_root / rel).read_text(encoding="utf-8")
        assert "48;5;236" not in txt, rel
        assert "bg:#262626" not in txt, rel


# =========================================================================
# 3. Copilot Slash UX, R2 Transient Clear, Multiline, R3 Range & Remote /clear
# =========================================================================


def test_copilot_slash_available_inloop_r2_clear_and_prompt_rebuild():
    mux, frames = _make_mux(rows=24, cols=100)
    mux.enter()
    r_fd, w_fd = os.pipe()
    ai_calls: list[dict] = []

    async def _fake_ai(buf, q, on_chunk, info):
        ai_calls.append({"question": q, "info": dict(info)})
        return {"guide": "ok", "commands": [], "risk_level": "low", "notes": ""}

    iface = CopilotInterface(_MockConfig())
    os_cb_calls: list[str] = []
    try:
        # Type '/' (see Available:), then /architect\r, /trust\r, /os iosxr\r, /prompt ^RP#\r, /os\r (Usage warn), then ask ai\r
        os.write(
            w_fd,
            b"/\x15/architect\r/trust\r/os iosxr\r/prompt ^RP#\r/os\rask ai\r",
        )
        act, _, _ = asyncio.run(
            asyncio.wait_for(
                iface.run_session(
                    raw_bytes=b"RP# show bgp\r\nOK\r\nRP# ",
                    node_info={"name": "r1", "os": "cisco_ios"},
                    on_ai_call=_fake_ai,
                    hud_mux=mux,
                    stdin_fd=r_fd,
                    on_os_change=os_cb_calls.append,
                ),
                timeout=5.0,
            )
        )
        assert act == "continue"
        assert len(ai_calls) == 1
        assert ai_calls[0]["question"] == "ask ai"
        assert ai_calls[0]["info"]["persona"] == "architect"
        assert ai_calls[0]["info"]["trust"] is True
        assert ai_calls[0]["info"]["trust_mode"] is True
        assert ai_calls[0]["info"]["os"] == "iosxr"
        assert ai_calls[0]["info"]["prompt"] == "^RP#"
        assert os_cb_calls == ["iosxr"]

        texts = [_strip_ansi(f) for f in frames]
        assert any("Available:" in t and "/architect" in t for t in texts)
        assert any("Arch ⚡TRUST" in t for t in texts)
        assert any("Usage: /os" in t for t in texts)
        # R2: transient status cleared before starting Step-2 AI call
        assert iface.session_state["last_hud_status_msg"] == ""
        assert mux._copilot_status_msg == ""
    finally:
        os.close(r_fd)
        os.close(w_fd)


def test_step1_multiline_newline_keys_paste_and_cw():
    mux, frames = _make_mux(rows=24, cols=80)
    mux.enter()
    r_fd, w_fd = os.pipe()
    seen_q: list[str] = []

    async def _fake_ai(buf, q, on_chunk, info):
        seen_q.append(q)
        return {"guide": "ok", "commands": [], "risk_level": "low", "notes": ""}

    iface = CopilotInterface(_MockConfig())
    try:
        # 0x0a, \x1b\r, \x1b[13;2u, multiline paste, and ^W stopping at \n
        os.write(
            w_fd,
            b"line1\x0aline2\x1b\rline3\x1b[13;2u\x1b[200~p1\r\np2\x1b[201~drop\x17\r",
        )
        act, _, _ = asyncio.run(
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
        assert act == "continue"
        # ^W removed 'p2drop' (stopped at \n after p1); process_copilot_input strips trailing \n
        assert list(iface.history.get_strings()) == ["line1\nline2\nline3\np1\n"]
        assert seen_q == ["line1\nline2\nline3\np1"]
        assert any("⏎" in _strip_ansi(f) for f in frames)
    finally:
        os.close(r_fd)
        os.close(w_fd)


def test_r3_range_subprompt_counterexamples_and_mission_pause():
    mux, frames = _make_mux(rows=24, cols=80)
    mux.enter()
    commands = ["cmd1", "cmd2", "cmd3"]

    async def _fake_ai(buf, q, on_chunk, info):
        return {"guide": "g", "commands": list(commands), "risk_level": "low", "notes": ""}

    # 1. 'r' opens EMPTY buffer; invalid '9\r', '9i', '9e' all show ⚠ Invalid range and return to confirm bar
    r1, w1 = os.pipe()
    try:
        iface = CopilotInterface(_MockConfig())
        os.write(w1, b"go\rr9\rr9ir9er2\n")
        act, sel, _ = asyncio.run(
            asyncio.wait_for(
                iface.run_session(
                    raw_bytes=b"r1# ",
                    node_info={"name": "r1"},
                    on_ai_call=_fake_ai,
                    blocks=[(0, 4, "r1#")],
                    hud_mux=mux,
                    stdin_fd=r1,
                ),
                timeout=5.0,
            )
        )
        assert act == "send_all" and sel == ["cmd2"]
        assert any("Invalid range" in _strip_ansi(f) for f in frames)
    finally:
        os.close(r1)
        os.close(w1)

    # 2. Digit '2' pre-loads '2'; valid 'i' during active mission pauses mission with HUD message
    r2, w2 = os.pipe()
    try:
        mission_state = {"active": True, "paused": True, "goal": "audit", "step": 1, "max_steps": 5}
        iface2 = CopilotInterface(_MockConfig(), session_state={"mission": mission_state})
        os.write(w2, b"guidance\r2,3i")
        act2, sel2, _ = asyncio.run(
            asyncio.wait_for(
                iface2.run_session(
                    raw_bytes=b"r1# ",
                    node_info={"name": "r1"},
                    on_ai_call=_fake_ai,
                    blocks=[(0, 4, "r1#")],
                    hud_mux=mux,
                    stdin_fd=r2,
                ),
                timeout=5.0,
            )
        )
        assert act2 == "insert" and sel2 == ["cmd2", "cmd3"]
        assert iface2.session_state["mission"]["paused"] is True
        assert "Mission paused" in iface2.session_state["last_hud_status_msg"]
    finally:
        os.close(r2)
        os.close(w2)

    # 3. Valid 'e' from range pre-populates editor with ONLY selected subset
    r3, w3 = os.pipe()
    try:
        iface3 = CopilotInterface(_MockConfig())
        os.write(w3, b"edit subset\r1,3e\r")
        act3, _, custom3 = asyncio.run(
            asyncio.wait_for(
                iface3.run_session(
                    raw_bytes=b"r1# ",
                    node_info={"name": "r1"},
                    on_ai_call=_fake_ai,
                    blocks=[(0, 4, "r1#")],
                    hud_mux=mux,
                    stdin_fd=r3,
                ),
                timeout=5.0,
            )
        )
        assert act3 == "custom" and custom3 == ["cmd1", "cmd3"]
    finally:
        os.close(r3)
        os.close(w3)


def test_remote_grpc_clear_does_not_resurrect_chat_history():
    ai_seen_hist: list[list] = []

    class _FakeAI(AIService):
        async def aask_copilot(self, buf, question, node_info=None, chunk_callback=None):
            ai_seen_hist.append(list((node_info or {}).get("copilot_chat_history") or []))
            return {"guide": f"reply-{len(ai_seen_hist)}", "commands": [], "risk_level": "low", "notes": ""}

    servicer = NodeServicer(
        SimpleNamespace(
            mode="local",
            set_enforce_context=lambda _v: None,
            nodes=MagicMock(),
            profiles=MagicMock(),
            ai=_FakeAI(None),
            config=_MockConfig(),
            auth_tracker=None,
        )
    )
    servicer._fallback_provider.config = SimpleNamespace(
        _getallnodes=lambda _x: [],
        getitem=lambda _x, extract=False: {"host": "10.0.0.1", "protocol": "ssh"},
    )
    servicer._fallback_provider.profiles.resolve_node_data.return_value = {"host": "10.0.0.1", "protocol": "ssh"}

    req_q: queue.Queue = queue.Queue()
    resp_q: queue.Queue = queue.Queue()
    stop_evt = threading.Event()
    copilot_done = threading.Event()
    srv_errors: list[Exception] = []
    r_child, w_child = os.pipe()

    def _req_iter():
        yield connpy_pb2.InteractRequest(id="r1", rows=24, cols=80)
        while not stop_evt.is_set():
            try:
                item = req_q.get(timeout=0.05)
                if item is None:
                    break
                yield item
            except queue.Empty:
                continue

    fake_node = MagicMock()
    fake_node.tags = {"os": "cisco_ios", "prompt": r"router#"}
    fake_node.protocol = "ssh"
    fake_node._orig_protocol = "ssh"
    fake_node.last_fallback_used = False
    fake_node.logfile = ""
    fake_node.mylog = io.BytesIO(b"router# ")
    fake_node.cmd_byte_positions = [(0, None)]
    fake_node.child = MagicMock()
    fake_node.child.child_fd = w_child
    fake_node._connect.return_value = True
    fake_node._logclean.side_effect = lambda s, var=True: s
    fake_node._setup_interact_environment.return_value = None
    fake_node._teardown_interact_environment.return_value = None

    async def _fake_loop(remote_stream, resize_cb, copilot_handler=None, hud_mux=None):
        remote_stream.setup(resize_callback=resize_cb)
        while not stop_evt.is_set():
            try:
                data = await asyncio.wait_for(remote_stream.read(), timeout=0.05)
            except (asyncio.TimeoutError, TimeoutError):  # noqa: UP041
                continue
            if not data:
                break
            if b"\x00" in data and copilot_handler is not None:
                try:
                    await copilot_handler(
                        fake_node.mylog.getvalue(),
                        {"name": "r1", "os": "cisco_ios", "prompt": r"router#"},
                        remote_stream,
                        w_child,
                        fake_node.cmd_byte_positions,
                    )
                finally:
                    copilot_done.set()

    fake_node._async_interact_loop.side_effect = _fake_loop

    class _FailCtx:
        def abort(self, code, details):
            raise AssertionError(f"Unexpected gRPC abort {code}: {details}")

    def _srv_worker():
        try:
            with patch("connpy.core.node", return_value=fake_node):
                for pkt in servicer.interact_node(_req_iter(), _FailCtx()):
                    if pkt.copilot_prompt or pkt.copilot_stream_chunk or pkt.copilot_response_json:
                        resp_q.put(pkt)
        except Exception as exc:  # noqa: BLE001
            srv_errors.append(exc)
        finally:
            resp_q.put(None)

    t_srv = threading.Thread(target=_srv_worker, daemon=True)
    t_srv.start()

    mux, _ = _make_mux(rows=24, cols=80)
    mux.enter()
    stub = NodeStub(MagicMock(), "host:8048", config=_MockConfig())
    iface = CopilotInterface(_MockConfig())

    def _next_prompt():
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            assert not srv_errors, srv_errors
            try:
                pkt = resp_q.get(timeout=0.1)
                if pkt is None:
                    raise AssertionError(f"Server worker exited early; errors={srv_errors!r}")
                if pkt.copilot_prompt:
                    return pkt
            except queue.Empty:
                continue
        raise AssertionError("Timed out waiting for copilot_prompt")

    def _run_turn(raw_keys: bytes, send_on_second: bytes | None = None):
        copilot_done.clear()
        req_q.put(connpy_pb2.InteractRequest(stdin_data=b"\x00"))
        pkt = _next_prompt()
        in_r, in_w = os.pipe()
        orig_run = iface.run_session
        calls = 0

        async def _wrap(*a, **kw):
            nonlocal calls
            calls += 1
            if calls == 2 and send_on_second is not None:
                os.write(in_w, send_on_second)
            return await asyncio.wait_for(orig_run(*a, **kw), timeout=5.0)

        try:
            os.write(in_w, raw_keys)
            with (
                patch("sys.stdin", SimpleNamespace(fileno=lambda: in_r, isatty=lambda: True)),
                patch("os.isatty", side_effect=lambda fd: fd == in_r),
                patch("termios.tcgetattr", return_value=[0] * 7),
                patch("termios.tcsetattr"),
                patch("tty.setraw"),
                patch.object(iface, "run_session", _wrap),
            ):
                stub._handle_remote_copilot(
                    pkt,
                    req_q,
                    resp_q,
                    bytearray(b"router# "),
                    lambda: None,
                    lambda: None,
                    [0] * 7,
                    hud_mux=mux,
                    copilot_interface=iface,
                )
        finally:
            os.close(in_r)
            os.close(in_w)
        assert copilot_done.wait(timeout=5.0)
        assert not srv_errors

    try:
        # Turn 1: populate history
        _run_turn(b"first question\r", send_on_second=b"\x1b")
        assert len(iface.session_state["copilot_chat_history"]) == 2
        # Turn 2: /clear followed immediately by "explain bgp" in SAME session
        _run_turn(b"/clear\rexplain bgp\r", send_on_second=b"\x1b")
        assert ai_seen_hist[1] == []
    finally:
        stop_evt.set()
        req_q.put(None)
        t_srv.join(timeout=2.0)
        os.close(r_child)
        os.close(w_child)


# =========================================================================
# 4. Atomic os_refresh_lock TOCTOU Race, Teardown & Error Rollback (C1)
# =========================================================================


def test_c1_atomic_os_refresh_toctou_teardown_and_error_rollback():
    mux, _ = _make_mux(rows=24, cols=80, os_alias="cisco_ios")
    mux.enter()
    mux.bootstrap_cache.replace_from_bootstrap(
        [{"command": "show version", "cli_mode": "exec", "source": "catalog"}],
        meta={"os_alias": "cisco_ios", "os_family": "ios"},
    )

    n = node("r1", "10.0.0.1", protocol="ssh", config=_MockConfig())
    n.mylog = io.BytesIO(b"r1# ")
    n.cmd_byte_positions = [(0, None)]
    n._completion_line_tracker = SimpleNamespace(os_family="cisco_ios")
    n.child = MagicMock()
    n.child.child_fd = 1

    junos_in_rpc = threading.Event()
    allow_junos_finish = threading.Event()
    iosxr_done = threading.Event()
    broken_done = threading.Event()
    call_count = [0]

    class _FakeCompSvc:
        def __init__(self, _cfg):
            pass

        def get_bootstrap(self, *, node_id, os_hint, protocol):
            call_count[0] += 1
            if os_hint == "junos":
                junos_in_rpc.set()
                assert allow_junos_finish.wait(timeout=3.0)
                return {
                    "candidates": [{"command": "show route terse", "cli_mode": "exec", "source": "catalog"}],
                    "meta": {"os_alias": "junos", "os_family": "junos"},
                }
            if os_hint == "iosxr":
                iosxr_done.set()
                return {
                    "candidates": [{"command": "show bgp summary", "cli_mode": "exec", "source": "catalog"}],
                    "meta": {"os_alias": "iosxr", "os_family": "iosxr"},
                }
            broken_done.set()
            raise ConnpyError("bootstrap failed")

    captured_on_os = []

    post_race_state: dict[str, object] = {}

    async def _fake_run_session(**kw):
        cb = kw["on_os_change"]
        captured_on_os.append(cb)
        # Fire slow /os junos first
        cb("junos")
        assert junos_in_rpc.wait(timeout=3.0)
        # Fire newer /os iosxr while junos is still in-flight
        cb("iosxr")
        assert iosxr_done.wait(timeout=3.0)
        await asyncio.sleep(0.05)
        # Release slow junos worker: os_refresh_lock MUST reject stale commit
        allow_junos_finish.set()
        await asyncio.sleep(0.05)
        post_race_state["os_alias"] = mux.os_alias
        post_race_state["tracker_os"] = mux.tracker.os_family
        post_race_state["line_tracker_os"] = n._completion_line_tracker.os_family
        post_race_state["cmds"] = [c["command"] for c in mux.bootstrap_cache.all_candidates()]
        # Failing bootstrap leaves iosxr cache intact
        cb("broken_os")
        assert broken_done.wait(timeout=3.0)
        await asyncio.sleep(0.05)
        return "silent_cancel", None, None

    stream = SimpleNamespace(
        stdin_fd=0,
        stop_reading=lambda: None,
        start_reading=lambda: None,
        reinstall_sigwinch_and_catchup=lambda: None,
    )
    handler = n._build_local_copilot_handler(ai_service=AIService(None))
    with (
        patch("connpy.services.completion_service.CompletionService", _FakeCompSvc),
        patch.object(CopilotInterface, "run_session", side_effect=_fake_run_session),
        patch("tty.setraw"),
    ):
        asyncio.run(
            asyncio.wait_for(
                handler(b"r1# ", {"name": "r1"}, stream, 1, [(0, None)], hud_mux=mux),
                timeout=5.0,
            )
        )

    assert post_race_state["os_alias"] == "iosxr"
    assert post_race_state["tracker_os"] == "nos_cisco"
    assert post_race_state["line_tracker_os"] == "nos_cisco"
    assert post_race_state["cmds"] == ["show bgp summary"]
    # After failing broken_os bootstrap, cache still preserves iosxr candidates
    cmds = [c["command"] for c in mux.bootstrap_cache.all_candidates()]
    assert cmds == ["show bgp summary"]

    # After hud_mux.leave(), in-flight/new worker MUST be a no-op
    mux.leave()
    assert mux.active is False
    before_gen = mux.bootstrap_cache.generation
    with patch("connpy.services.completion_service.CompletionService", _FakeCompSvc):
        captured_on_os[0]("junos")
        time.sleep(0.05)
    assert mux.bootstrap_cache.generation == before_gen


# =========================================================================
# 5. Boundary Width Sweep cols 40..120 (C3)
# =========================================================================


def test_c3_boundary_width_sweep_cursor_and_preview_always_visible():
    iface = CopilotInterface(
        _MockConfig(),
        session_state={"persona": "architect", "trust_mode": True},
    )
    pal = compile_hud_palette(printer.STYLES, truecolor=True)
    raw_bytes = b"router# show ip interface brief\r\n" + (b"line\r\n" * 120) + b"router# "
    blocks = [
        (0, 32, "router# show ip interface brief"),
        (32, 64, "router# show version"),
        (64, 96, "router# show bgp summary"),
        (96, len(raw_bytes), "router#"),
    ]
    state = {
        "context_mode": iface.mode_range,
        "context_cmd": 4,
        "total_cmds": 4,
        "context_lines": 120,
        "total_lines": 122,
    }
    long_q = "x" * 80
    preview = iface._format_context_preview(blocks, state)
    assert preview.startswith("▶ ")

    for cols in (40, 41, 55, 56, 59, 60, 61, 64, 80, 120):
        plain_p, ansi_p = iface._format_prompt_segments(raw_bytes, "", blocks, state, cols, pal)
        compact_prev = iface._format_context_preview(blocks, state, compact=(cols < 60))
        frame = _render_sliding_line_overlay(
            plain_p,
            long_q,
            len(long_q),
            cols,
            prefix_formatted=ansi_p,
            show_newline_glyph=True,
            suffix=compact_prev,
            suffix_ansi=pal.info_sgr,
            prioritize_suffix=True,
            palette=pal,
        )
        vis = _strip_ansi(frame)
        assert display_width(vis) <= cols - 1, f"cols={cols} width={display_width(vis)} > {cols - 1}"
        assert "█" in vis, f"cursor missing at cols={cols}: {vis!r}"
        assert "▶ " in vis, f"preview missing at cols={cols}: {vis!r}"
        # Zero vertical cursor addressing targeting 1..R-1, theme-anchored start & BCE tail
        assert frame.startswith((pal.bg_sgr + pal.fg_sgr).encode("ascii"))
        assert frame.endswith(pal.bce_tail)
        assert not re.search(rb"\x1b\[[0-9;]*[HfAr]", frame)


# =========================================================================
# 6. Pure-Stdlib Popup VT100, mosh, DECOM (R4), Duck-Typed I/O (C4) & R1 Order
# =========================================================================


def test_popup_ssh_vs_mosh_decom_duck_typed_io_and_ctrl_d_rollback():
    cache = BootstrapCache()
    cache.replace_from_bootstrap([
        {
            "command": "show ip route",
            "source": "node_history",
            "risk_tier": "L0_READONLY",
            "cli_mode": "exec",
            "history_id": 11,
            "cmd_hash": "b" * 64,
        },
        {
            "command": "show version",
            "source": "catalog",
            "risk_tier": "L0_READONLY",
            "cli_mode": "exec",
        },
    ])

    # A. Non-mosh SSH: uses ?1049h..?1049l\x1b8, 0 ?2004h/l, 0 \x1b[J
    mux_ssh, frames_ssh = _make_mux(rows=24, cols=80, protocol="ssh")
    mux_ssh.enter()
    frames_ssh.clear()
    r1, w1 = os.pipe()
    try:
        os.write(w1, b"\x04\r")  # Ctrl+D (backend fails -> stays intact), then Enter accepts
        fail_backend = SimpleNamespace(delete_history_entry=MagicMock(side_effect=ConnpyError("locked")))
        res_ssh = asyncio.run(
            asyncio.wait_for(
                completion_popup.run_completion_popup_async(
                    bootstrap_cache=cache,
                    protocol="ssh",
                    alt_screen_active=False,
                    hud_mux=mux_ssh,
                    stdin_fd=r1,
                    rows=24,
                    cols=80,
                    completion_backend=fail_backend,
                    node_id="r1",
                ),
                timeout=5.0,
            )
        )
        assert res_ssh.action == "accept" and res_ssh.command == "show ip route"
        assert any(c["command"] == "show ip route" for c in cache.all_candidates())
        out_ssh = b"".join(frames_ssh)
        assert b"\x1b[?1049h" in out_ssh
        assert b"\x1b[?1049l\x1b8" in out_ssh
        assert b"\x1b[?2004h" not in out_ssh and b"\x1b[?2004l" not in out_ssh
        assert b"\x1b[J" not in out_ssh
    finally:
        os.close(r1)
        os.close(w1)

    # B. mosh: 0 ?1049h/l, 0 \n, 0 ?2004h/l, 0 \x1b[J, \x1b7\x1b[?6l on entry (R4)
    mux_mosh, frames_mosh = _make_mux(rows=24, cols=80, protocol="mosh")
    mux_mosh.enter()
    frames_mosh.clear()
    r2, w2 = os.pipe()
    try:
        os.write(w2, b"\x1b[B\n")  # Down + newline(0x0a) accepts second item
        res_mosh = asyncio.run(
            asyncio.wait_for(
                completion_popup.run_completion_popup_async(
                    bootstrap_cache=cache,
                    protocol="mosh",
                    alt_screen_active=False,
                    hud_mux=mux_mosh,
                    stdin_fd=r2,
                    rows=24,
                    cols=80,
                ),
                timeout=5.0,
            )
        )
        assert res_mosh.action == "accept" and res_mosh.command == "show version"
        out_mosh = b"".join(frames_mosh)
        assert b"\x1b[?1049h" not in out_mosh and b"\x1b[?1049l" not in out_mosh
        assert b"\x1b[?2004h" not in out_mosh and b"\x1b[?2004l" not in out_mosh
        assert b"\x1b[J" not in out_mosh
        assert b"\n" not in out_mosh
        assert b"\x1b7\x1b[?6l" in out_mosh
        assert out_mosh.endswith(b"\x1b[?25h\x1b8\x1b[?2026l")
        # Never addresses Row 24
        assert b"\x1b[24;" not in out_mosh
    finally:
        os.close(r2)
        os.close(w2)

    # C. Duck-typed input(fileno()) / output(write_raw()) + 0x0a Accept (C4)
    r3, w3 = os.pipe()
    captured_raw: list[str] = []
    flushed = [0]
    duck_in = SimpleNamespace(fileno=lambda: r3)
    duck_out = SimpleNamespace(
        write_raw=captured_raw.append,
        flush=lambda: flushed.__setitem__(0, flushed[0] + 1),
    )
    try:
        os.write(w3, b"\n")
        res_duck = asyncio.run(
            asyncio.wait_for(
                completion_popup.run_completion_popup_async(
                    bootstrap_cache=cache,
                    input=duck_in,
                    output=duck_out,
                    rows=24,
                    cols=80,
                    theme="light",
                ),
                timeout=5.0,
            )
        )
        assert res_duck.action == "accept" and res_duck.command == "show ip route"
        assert captured_raw and flushed[0] >= 2
        joined_duck = "".join(captured_raw)
        assert "48;5;236" not in joined_duck
    finally:
        os.close(r3)
        os.close(w3)


def test_r1_remote_mosh_popup_teardown_bounce_before_accept_injection(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("TERM", "xterm-256color")
    in_r, in_w = os.pipe()
    out_r, out_w = os.pipe()
    drained_out = bytearray()
    out_lock = threading.Lock()
    drain_stop = threading.Event()

    def _drain_stdout():
        while not drain_stop.is_set():
            try:
                ready, _, _ = select.select([out_r], [], [], 0.05)
                if not ready:
                    continue
                chunk = os.read(out_r, 65536)
                if not chunk:
                    break
                with out_lock:
                    drained_out.extend(chunk)
            except (OSError, ValueError):
                break

    t_out = threading.Thread(target=_drain_stdout, daemon=True)
    t_out.start()

    req_events: list[tuple] = []
    req_lock = threading.Lock()
    stop_stream = threading.Event()
    popup_called = threading.Event()

    def _fake_interact(req_iter):
        def _consume():
            with suppress(Exception):
                for req in req_iter:
                    with req_lock:
                        if req.cols > 0 and req.rows > 0:
                            req_events.append(("resize", req.rows, req.cols))
                        elif req.stdin_data:
                            req_events.append(("stdin", bytes(req.stdin_data)))

        threading.Thread(target=_consume, daemon=True).start()
        yield connpy_pb2.InteractResponse(
            success=True,
            session_meta=connpy_pb2.InteractSessionMeta(
                os_alias="linux",
                protocol="mosh",
                history_enabled=True,
            ),
        )
        stop_stream.wait(timeout=5.0)

    async def _fake_popup(**kwargs):
        assert kwargs["protocol"] == "mosh"
        popup_called.set()
        return completion_popup.PopupResult(action="accept", command="show version")

    ns = NodeStub(MagicMock(), "host:8048", config=_MockConfig({"hud_enabled": True}))
    ns._channel = None
    ns.stub = SimpleNamespace(
        interact_node=_fake_interact,
        get_node_details=lambda _r: connpy_pb2.StructResponse(),
    )

    real_isatty = os.isatty

    def _fake_isatty(fd):
        return True if fd in (in_r, out_w) else real_isatty(fd)

    def _driver():
        try:
            enter_dl = time.monotonic() + 2.0
            while time.monotonic() < enter_dl:
                with out_lock:
                    if b"\x1b[1;23r" in drained_out:
                        break
                time.sleep(0.01)
            os.write(in_w, b"\x1f")
            assert popup_called.wait(timeout=3.0)
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                with req_lock:
                    if any(ev[0] == "stdin" for ev in req_events):
                        break
                time.sleep(0.01)
        finally:
            stop_stream.set()

    fake_stdin = SimpleNamespace(fileno=lambda: in_r, isatty=lambda: True, encoding="utf-8")
    fake_stdout = SimpleNamespace(
        fileno=lambda: out_w,
        write=lambda _s: len(_s),
        flush=lambda: None,
        isatty=lambda: True,
        encoding="utf-8",
        closed=False,
    )
    t_drv = threading.Thread(target=_driver, daemon=True)
    try:
        with (
            patch.object(sys, "stdin", fake_stdin),
            patch.object(sys, "stdout", fake_stdout),
            patch("connpy.printer.success"),
            patch("os.isatty", side_effect=_fake_isatty),
            patch("fcntl.ioctl", return_value=struct.pack("HHHH", 24, 80, 0, 0)),
            patch("termios.tcgetattr", return_value=[0] * 7),
            patch("termios.tcsetattr"),
            patch("tty.setraw"),
            patch("connpy.core.copilot_terminal_mode", side_effect=AssertionError("cooked mode forbidden")),
            patch("connpy.cli.completion_popup.run_completion_popup_async", side_effect=_fake_popup),
        ):
            t_drv.start()
            ns.connect_node("r1")
            t_drv.join(timeout=3.0)
        assert popup_called.is_set()
        with req_lock:
            bounce_down = req_events.index(("resize", 23, 79))
            bounce_up = next(
                i for i in range(bounce_down + 1, len(req_events)) if req_events[i] == ("resize", 23, 80)
            )
            accept_idx = next(
                i for i, ev in enumerate(req_events) if ev[0] == "stdin" and b"show version" in ev[1]
            )
        # R1 strict ordering: 1-col bounce down -> bounce back up -> accepted command stdin_data
        assert bounce_down < bounce_up < accept_idx
    finally:
        drain_stop.set()
        stop_stream.set()
        t_drv.join(timeout=1.0)
        for fd in (in_r, in_w, out_r, out_w):
            with suppress(OSError):
                os.close(fd)
        t_out.join(timeout=1.0)


def test_r1_local_mosh_sigcont_helper_safety():
    from connpy.core import _trigger_local_mosh_repaint

    with (
        patch("os.tcgetpgrp", return_value=4242),
        patch("os.getpgrp", return_value=1111),
        patch("os.killpg") as mock_killpg,
        patch("os.kill") as mock_kill,
    ):
        _trigger_local_mosh_repaint(5, 9999)
        mock_killpg.assert_called_once_with(4242, signal.SIGCONT)
        mock_kill.assert_not_called()

    # Same pgrp must NOT killpg ourselves; falls back to child_pid != os.getpid()
    with (
        patch("os.tcgetpgrp", return_value=1111),
        patch("os.getpgrp", return_value=1111),
        patch("os.getpid", return_value=1111),
        patch("os.killpg") as mock_killpg,
        patch("os.kill") as mock_kill,
    ):
        _trigger_local_mosh_repaint(5, 9999)
        mock_killpg.assert_not_called()
        mock_kill.assert_called_once_with(9999, signal.SIGCONT)

    # PermissionError / ProcessLookupError must be suppressed cleanly
    with (
        patch("os.tcgetpgrp", return_value=4242),
        patch("os.getpgrp", return_value=1111),
        patch("os.killpg", side_effect=PermissionError("denied")),
        patch("os.kill", side_effect=ProcessLookupError("gone")),
    ):
        _trigger_local_mosh_repaint(5, 9999)


def test_c1_in_flight_os_refresh_aborts_on_leave_during_rpc():
    mux, _ = _make_mux(rows=24, cols=80, os_alias="cisco_ios")
    mux.enter()
    in_rpc = threading.Event()
    release_rpc = threading.Event()
    committed = threading.Event()

    n = node("r1", "10.0.0.1", protocol="ssh", config=_MockConfig())
    n.mylog = io.BytesIO(b"r1# ")
    n.cmd_byte_positions = [(0, None)]
    n.child = MagicMock()
    n.child.child_fd = 1

    class _SlowSvc:
        def __init__(self, _cfg):
            pass

        def get_bootstrap(self, **_kw):
            in_rpc.set()
            assert release_rpc.wait(timeout=3.0)
            committed.set()
            return {
                "candidates": [{"command": "stale-cmd", "cli_mode": "exec", "source": "catalog"}],
                "meta": {"os_alias": "stale_os", "os_family": "stale_os"},
            }

    async def _run(**kw):
        kw["on_os_change"]("junos")
        assert in_rpc.wait(timeout=3.0)
        return "silent_cancel", None, None

    stream = SimpleNamespace(
        stdin_fd=0,
        stop_reading=lambda: None,
        start_reading=lambda: None,
        reinstall_sigwinch_and_catchup=lambda: None,
    )
    handler = n._build_local_copilot_handler(ai_service=AIService(None))
    with (
        patch("connpy.services.completion_service.CompletionService", _SlowSvc),
        patch.object(CopilotInterface, "run_session", side_effect=_run),
        patch("tty.setraw"),
    ):
        asyncio.run(
            asyncio.wait_for(
                handler(b"r1# ", {"name": "r1"}, stream, 1, [(0, None)], hud_mux=mux),
                timeout=5.0,
            )
        )

    gen_before = mux.bootstrap_cache.generation
    mux.leave()
    release_rpc.set()
    assert committed.wait(timeout=3.0)
    time.sleep(0.05)
    assert mux.bootstrap_cache.generation == gen_before
    assert mux.os_alias != "stale_os"


# =========================================================================
# 7. SPEC-36: Unconditional Zone 1 Takeover, Responsive Compaction & Folding
# =========================================================================


def _make_spec36_mux(
    *,
    rows: int = 24,
    cols: int = 80,
    node_id: str = "pe-router-01",
    os_alias: str = "iosxe",
    protocol: str = "ssh",
    is_remote: bool = True,
    fallback_used: bool = False,
    logging_active: bool = False,
    history_enabled: bool = True,
    incognito: bool = False,
    theme=None,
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
        is_remote=is_remote,
        fallback_used=fallback_used,
        logging_active=logging_active,
        history_enabled=history_enabled,
        incognito=incognito,
        tracker=tracker,
        theme=theme or compile_hud_palette("dark", truecolor=True),
        write_fn=lambda _fd, mv: (frames.append(bytes(mv)), len(mv))[1],
    )
    return mux, frames


def _seed_spec36_candidates(mux: HudTerminalMux, candidates: list[dict]) -> None:
    mux.bootstrap_cache.replace_from_bootstrap(candidates)


def test_spec36_unconditional_zone1_takeover_across_all_widths_and_micro_anchor():
    pal = compile_hud_palette("dark", truecolor=True)
    mux, _ = _make_spec36_mux(
        cols=120,
        node_id="pe-router-01",
        os_alias="iosxe",
        protocol="ssh",
        is_remote=True,
        fallback_used=False,
        theme=pal,
    )
    _seed_spec36_candidates(
        mux,
        [
            {
                "command": "show ip bgp summary",
                "cli_mode": "exec",
                "risk_tier": "L0_READONLY",
                "source": "catalog",
                "score": 100.0,
            },
            {
                "command": "interface GigabitEthernet0/1",
                "cli_mode": "config",
                "risk_tier": "L1_CONFIGURE",
                "source": "catalog",
                "score": 100.0,
            },
        ],
    )
    mux.enter()
    mux.tracker.on_input(b"sho")

    widths = (40, 47, 48, 54, 55, 59, 60, 79, 80, 119, 120, 180)
    for cols in widths:
        mux.on_terminal_resize(24, cols)
        raw = mux._last_rendered_frame
        plain = _strip_ansi(raw)
        assert display_width(plain) <= cols - 1, f"overflow at cols={cols}: {plain!r}"
        assert "pe-router-01" not in plain, f"node_id leaked at cols={cols}: {plain!r}"
        assert " R" not in plain, f"remote badge leaked at cols={cols}: {plain!r}"
        assert "iosxe:ssh" not in plain, f"proto leaked at cols={cols}: {plain!r}"
        assert " CONF" not in plain, f"CONF leaked at cols={cols}: {plain!r}"
        assert plain.startswith("● ⚡ "), f"expected exec left micro-anchor at cols={cols}: {plain!r}"
        assert f"{pal.success_sgr}●{pal.reset_span_sgr} ".encode() in raw

    # fallback_used=True swaps dot color to warning_sgr
    mux.set_session_meta(fallback_used=True)
    mux.refresh_hud(force=True)
    assert f"{pal.warning_sgr}●{pal.reset_span_sgr} ".encode() in mux._last_rendered_frame

    # config mode uses 3-cell micro-anchor "●⚙ " with bold_warning_sgr on ⚙
    mux.set_session_meta(fallback_used=False)
    mux.tracker.reset_line()
    mux.tracker.on_output(b"pe-router-01(config)# ")
    assert mux.tracker.cli_mode == "config"
    mux.tracker.on_input(b"int")
    for cols in widths:
        mux.on_terminal_resize(24, cols)
        raw = mux._last_rendered_frame
        plain = _strip_ansi(raw)
        assert display_width(plain) <= cols - 1
        assert "pe-router-01" not in plain
        assert " CONF" not in plain
        assert plain.startswith("●⚙ "), f"expected config micro-anchor at cols={cols}: {plain!r}"
        assert f"{pal.success_sgr}●{pal.reset_span_sgr}{pal.bold_warning_sgr}⚙{pal.reset_span_sgr} ".encode() in raw


def test_spec36_no_takeover_in_non_suggestion_states_and_narrow_idle_zone2_visibility():
    pal = compile_hud_palette("dark", truecolor=True)
    mux, _ = _make_spec36_mux(
        cols=80,
        node_id="pe-router-01",
        os_alias="iosxe",
        protocol="ssh",
        is_remote=True,
        theme=pal,
    )
    _seed_spec36_candidates(
        mux,
        [
            {"command": "show version", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 100.0},
            {"command": "show running-config", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 90.0},
        ],
    )
    mux.enter()

    # 1. Idle (empty shadow_line) -> NO takeover
    idle_plain = _strip_ansi(mux._last_rendered_frame)
    assert "pe-router-01" in idle_plain
    assert "^/ Completions · ^Space Copilot" in idle_plain

    # Activate suggestion & cycle to index 1 for status_msg preservation proof
    mux.tracker.on_input(b"sho")
    mux.refresh_hud(force=True)
    assert mux.cycle_match(1) is True
    assert mux._selected_match_idx == 1
    assert "pe-router-01" not in _strip_ansi(mux._last_rendered_frame)

    # 2. Zero-match query -> NO takeover
    mux.tracker.on_input(b"\x15zzzz_nomatch")
    mux.refresh_hud(force=True)
    assert "pe-router-01" in _strip_ansi(mux._last_rendered_frame)
    assert "^/ Completions" in _strip_ansi(mux._last_rendered_frame)

    # Restore matching query at index 1
    mux.tracker.on_input(b"\x15sho")
    mux.refresh_hud(force=True)
    assert mux.cycle_match(1) is True
    assert mux._selected_match_idx == 1

    # 3. _copilot_status_msg blocks takeover WITHOUT resetting _selected_match_idx
    mux.update_copilot_state(status_msg="✓ OS changed")
    st_plain = _strip_ansi(mux._last_rendered_frame)
    assert "pe-router-01" in st_plain
    assert "✓ OS changed" in st_plain
    assert mux._selected_match_idx == 1
    # Wakeup: clearing transient status immediately restores takeover at preserved index 1
    assert mux.clear_transient_status() is True
    mux.refresh_hud(force=True)
    resumed_plain = _strip_ansi(mux._last_rendered_frame)
    assert "pe-router-01" not in resumed_plain
    assert "show running-config" in resumed_plain

    # 4. alt_screen_active blocks takeover; exit restores takeover
    mux.write_remote_output(b"\x1b[?1049h")
    alt_plain = _strip_ansi(mux._last_rendered_frame)
    assert "pe-router-01" in alt_plain
    assert "🖥 Alt-Screen" in alt_plain
    mux.write_remote_output(b"\x1b[?1049l")
    assert "pe-router-01" not in _strip_ansi(mux._last_rendered_frame)

    # 5. is_sensitive_or_echo_off blocks takeover; prompt recovery restores it
    assert mux.tracker.on_output(b"Password: ") is True
    mux.refresh_hud(force=True)
    sens_plain = _strip_ansi(mux._last_rendered_frame)
    assert "pe-router-01" in sens_plain
    assert "🔒 Entrada oculta" in sens_plain
    assert mux.tracker.on_output(b"\r\npe-router-01# ") is True
    mux.tracker.on_input(b"sho")
    mux.refresh_hud(force=True)
    assert "pe-router-01" not in _strip_ansi(mux._last_rendered_frame)

    # 6. mosh_conservative_active blocks takeover; Enter clears it
    mosh_mux, _ = _make_spec36_mux(cols=80, protocol="mosh")
    _seed_spec36_candidates(
        mosh_mux,
        [{"command": "show version", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 100.0}],
    )
    mosh_mux.enter()
    mosh_mux.tracker.on_input(b"sho")
    mosh_mux.refresh_hud(force=True)
    assert "pe-router-01" not in _strip_ansi(mosh_mux._last_rendered_frame)
    assert mosh_mux.tracker.on_output(b"\x1b[2Aredraw") is True
    mosh_mux.refresh_hud(force=True)
    assert "pe-router-01" in _strip_ansi(mosh_mux._last_rendered_frame)
    mosh_mux.tracker.on_input(b"\rsho")
    mosh_mux.refresh_hud(force=True)
    assert "pe-router-01" not in _strip_ansi(mosh_mux._last_rendered_frame)

    # 7. Active Copilot Row-R overlay blocks _render_hud_line_locked takeover
    mux.set_row_overlay(lambda c: b"COPILOT_OVERLAY\x1b[K\x1b[0m")
    assert b"COPILOT_OVERLAY" in mux._last_rendered_frame
    mux.set_row_overlay(None)
    assert "pe-router-01" not in _strip_ansi(mux._last_rendered_frame)

    # 8. Narrow idle/alt/sensitive Zone 2 visibility floor + preserved Zone 1 SGR colors
    narrow_mux, _ = _make_spec36_mux(
        cols=40,
        node_id="very-long-edge-router-hostname-01",
        os_alias="cisco_ios_xr",
        protocol="telnet",
        is_remote=True,
        logging_active=True,
        incognito=True,
        theme=pal,
    )
    narrow_mux.update_copilot_state(persona="architect", context_count=5, trust=True)
    narrow_mux.tracker.on_output(b"edge(config)# ")
    narrow_mux.enter()
    for cols in (40, 44, 48, 55):
        narrow_mux.on_terminal_resize(24, cols)
        raw_idle = narrow_mux._last_rendered_frame
        plain_idle = _strip_ansi(raw_idle)
        assert display_width(plain_idle) <= cols - 1
        assert pal.success_sgr.encode() in raw_idle
        assert "^/ Completio" in plain_idle
        # Extract Zone 2 slice between Zone 1 and 🤖 marker and verify >= 12 cells visible
        z2_token = plain_idle.split("🤖", 1)[0]
        assert display_width(z2_token[z2_token.index("^/"):].strip()) >= 12

        narrow_mux.write_remote_output(b"\x1b[?1049h")
        raw_alt = narrow_mux._last_rendered_frame
        plain_alt = _strip_ansi(raw_alt)
        assert display_width(plain_alt) <= cols - 1
        assert pal.success_sgr.encode() in raw_alt
        assert "🖥 Alt-Screen" in plain_alt
        narrow_mux.write_remote_output(b"\x1b[?1049l")

        assert narrow_mux.tracker.on_output(b"Password: ") is True
        narrow_mux.refresh_hud(force=True)
        raw_sens = narrow_mux._last_rendered_frame
        plain_sens = _strip_ansi(raw_sens)
        assert display_width(plain_sens) <= cols - 1
        assert pal.success_sgr.encode() in raw_sens
        assert "🔒 Entrada o" in plain_sens
        assert narrow_mux.tracker.on_output(b"\r\nedge(config)# ") is True
        narrow_mux.refresh_hud(force=True)


def test_spec36_responsive_zone3_and_risk_badges_and_suffix_degradation():
    pal = compile_hud_palette("dark", truecolor=True)
    long_cmd = "show interfaces gigabitethernet0/0/0 transceiver detail"
    mux, _ = _make_spec36_mux(
        cols=120,
        logging_active=True,
        incognito=True,
        theme=pal,
    )
    mux.update_copilot_state(persona="architect", context_count=5, trust=True)
    _seed_spec36_candidates(
        mux,
        [
            {"command": long_cmd, "cli_mode": "exec", "risk_tier": "L2_DESTRUCTIVE", "score": 100.0},
            {"command": "show interfaces status", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 90.0},
            {"command": "show interfaces description", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 80.0},
            {"command": "show interfaces counters", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 70.0},
        ],
    )
    mux.enter()
    mux.tracker.on_input(b"sho")
    mux.refresh_hud(force=True)

    # A. Zone 3 responsive tiers during active suggestion
    for cols in (40, 54):
        mux.on_terminal_resize(24, cols)
        plain = _strip_ansi(mux._last_rendered_frame)
        assert "🤖" not in plain, f"Zone 3 must be hidden at cols={cols}: {plain!r}"

    for cols in (55, 79):
        mux.on_terminal_resize(24, cols)
        plain = _strip_ansi(mux._last_rendered_frame)
        assert plain.endswith("⚡🤖5"), f"expected trust-prefixed compact Z3 at cols={cols}: {plain!r}"
        assert "📝" not in plain and "🕶" not in plain

    mux.update_copilot_state(trust=False)
    for cols in (55, 79):
        mux.on_terminal_resize(24, cols)
        plain = _strip_ansi(mux._last_rendered_frame)
        assert plain.endswith("🤖5") and "⚡🤖5" not in plain

    mux.update_copilot_state(trust=True)
    for cols in (80, 119):
        mux.on_terminal_resize(24, cols)
        plain = _strip_ansi(mux._last_rendered_frame)
        assert plain.endswith("📝🕶⚡🤖5"), f"expected compact glyph Z3 at cols={cols}: {plain!r}"

    mux.on_terminal_resize(24, 120)
    assert _strip_ansi(mux._last_rendered_frame).endswith("📝LOG 🕶INC ⚡TRUST 🤖Arch(5)")

    # B. Risk badges across all three width tiers + bold_error_sgr preserved on L2
    for cols, expected_badge in ((80, "⚠ DESTRUCTIVE "), (79, "⚠ DESTR "), (60, "⚠ DESTR "), (59, "⚠ "), (40, "⚠ ")):
        mux.on_terminal_resize(24, cols)
        raw = mux._last_rendered_frame
        plain = _strip_ansi(raw)
        assert plain.startswith(f"● {expected_badge}"), f"cols={cols}: {plain!r}"
        assert pal.bold_error_sgr.encode() in raw

    # L1_CONFIGURE
    _seed_spec36_candidates(
        mux,
        [{"command": "configure terminal", "cli_mode": "exec", "risk_tier": "L1_CONFIGURE", "score": 100.0}],
    )
    mux.tracker.on_input(b"\x15conf")
    for cols, expected_badge in ((80, "⚙ CFG "), (60, "⚙ CFG "), (59, "⚙ "), (40, "⚙ ")):
        mux.on_terminal_resize(24, cols)
        raw = mux._last_rendered_frame
        plain = _strip_ansi(raw)
        assert plain.startswith(f"● {expected_badge}"), f"cols={cols}: {plain!r}"
        assert pal.warning_sgr.encode() in raw

    # L0_READONLY
    _seed_spec36_candidates(
        mux,
        [{"command": "show ip route", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 100.0}],
    )
    mux.tracker.on_input(b"\x15sho")
    mux.on_terminal_resize(24, 40)
    assert _strip_ansi(mux._last_rendered_frame).startswith("● ⚡ ")
    assert pal.success_sgr.encode() in mux._last_rendered_frame

    # C. Ordered suffix degradation on overflowing commands
    mux2, _ = _make_spec36_mux(cols=60, theme=pal)
    mux2.update_copilot_state(persona="engineer", context_count=5, trust=False)
    _seed_spec36_candidates(
        mux2,
        [
            {"command": long_cmd, "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 100.0},
            {"command": "show interfaces status", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 90.0},
            {"command": "show interfaces description", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 80.0},
            {"command": "show interfaces counters", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 70.0},
        ],
    )
    mux2.enter()
    mux2.tracker.on_input(b"sho")
    mux2.on_terminal_resize(24, 56)
    p56 = _strip_ansi(mux2._last_rendered_frame)
    assert "(+3)" in p56 and "[^F]" in p56

    mux2.on_terminal_resize(24, 55)
    p55 = _strip_ansi(mux2._last_rendered_frame)
    assert "(+3)" not in p55 and "[^F]" in p55

    mux2.on_terminal_resize(24, 48)
    p48 = _strip_ansi(mux2._last_rendered_frame)
    assert "(+3)" not in p48 and "[^F]" in p48

    # Cycled idx=1 preserves 2/4 [^F] at 48..55
    _seed_spec36_candidates(
        mux2,
        [
            {"command": "show interfaces status", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 100.0},
            {"command": long_cmd, "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 90.0},
            {"command": "show interfaces description", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 80.0},
            {"command": "show interfaces counters", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 70.0},
        ],
    )
    assert mux2.cycle_match(1) is True
    mux2.on_terminal_resize(24, 52)
    p52_cycled = _strip_ansi(mux2._last_rendered_frame)
    assert "2/4 [^F]" in p52_cycled

    # cols <= 47 drops both (+3) and [^F] when idx==0, preserves 2/4 when idx==1
    mux2.on_terminal_resize(24, 47)
    p47_cycled = _strip_ansi(mux2._last_rendered_frame)
    assert "2/4" in p47_cycled and "[^F]" not in p47_cycled
    assert mux2.cycle_match(-1) is True
    _seed_spec36_candidates(
        mux2,
        [
            {"command": long_cmd, "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 100.0},
            {"command": "show interfaces status", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 90.0},
            {"command": "show interfaces description", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 80.0},
            {"command": "show interfaces counters", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 70.0},
        ],
    )
    mux2.on_terminal_resize(24, 40)
    p40_idx0 = _strip_ansi(mux2._last_rendered_frame)
    assert "(+3)" not in p40_idx0 and "[^F]" not in p40_idx0

    # Short fitting command ("reload") keeps full (+M) [^F] even at cols=40
    _seed_spec36_candidates(
        mux2,
        [
            {"command": "reload", "cli_mode": "exec", "risk_tier": "L2_DESTRUCTIVE", "score": 100.0},
            {"command": "reload in 5", "cli_mode": "exec", "risk_tier": "L2_DESTRUCTIVE", "score": 90.0},
        ],
    )
    mux2.tracker.on_input(b"\x15rel")
    mux2.on_terminal_resize(24, 40)
    p40_short = _strip_ansi(mux2._last_rendered_frame)
    assert "reload (+1) [^F]" in p40_short


def test_spec36_fold_suggestion_command_prefix_fuzzy_cjk_combining_and_casefold_counterexamples():
    # 1. Long prefix (>9 cells) folds left and preserves ~9 tail cells + new suffix
    long_cmd = "show interfaces gigabitethernet0/0/0 transceiver detail"
    long_q = "show interfaces gigabitethernet0/0/0"
    folded_full_suff = fold_suggestion_command(long_cmd, long_q, 30)
    assert folded_full_suff == "…ernet0/0/0 transceiver detail"
    assert display_width(folded_full_suff) <= 30

    folded_clip_suff = fold_suggestion_command(long_cmd, long_q, 25)
    assert folded_clip_suff.startswith("…rnet0/0/0 transceiver ")
    assert folded_clip_suff.endswith("…")
    assert display_width(folded_clip_suff) <= 25

    # 2. Short prefix (<=9 cells) does NOT waste a cell on leading ellipsis
    short_folded = fold_suggestion_command(long_cmd, "show in", 20)
    assert not short_folded.startswith("…")
    assert short_folded.endswith("…")
    assert display_width(short_folded) <= 20

    # 3. Substring / fuzzy centering: middle, near-start, near-end
    mid = fold_suggestion_command(
        "aaaa_bbbb_cccc_TARGET_dddd_eeee_ffff_gggg",
        "TARGET",
        20,
    )
    assert mid.startswith("…") and mid.endswith("…") and "TARGET" in mid
    assert display_width(mid) <= 20

    near_start = fold_suggestion_command(
        "aa_TARGET_bbbb_cccc_dddd_eeee_ffff",
        "TARGET",
        20,
    )
    assert not near_start.startswith("…") and "TARGET" in near_start
    assert display_width(near_start) <= 20

    near_end = fold_suggestion_command(
        "aaaa_bbbb_cccc_dddd_eeee_TARGET_ff",
        "TARGET",
        20,
    )
    assert near_end.startswith("…") and not near_end.endswith("…") and "TARGET" in near_end
    assert display_width(near_end) <= 20

    # 4. Counterexamples: CJK wide chars, emojis, NFD combining marks, Turkish İ casefold
    cjk_cmd = "日本語テストコマンド名前空間確認実行結果"
    cjk_q = "日本語テストコマンド"
    for mw in range(65):
        res_cjk = fold_suggestion_command(cjk_cmd, cjk_q, mw)
        assert display_width(res_cjk) <= mw, f"CJK overflow at max_width={mw}: {res_cjk!r}"

    emoji_cmd = "echo ⚠⚡🤖 status check complete output"
    for mw in range(45):
        res_em = fold_suggestion_command(emoji_cmd, "status", mw)
        assert display_width(res_em) <= mw

    # NFD combining mark "e\u0301" must NEVER be orphaned directly after "…"
    nfd_cmd = "prefix_" + ("e\u0301" * 12) + "_suffix_tail"
    for mw in range(50):
        res_nfd = fold_suggestion_command(nfd_cmd, "suffix", mw)
        assert display_width(res_nfd) <= mw
        assert "…\u0301" not in res_nfd, f"orphan combining mark at mw={mw}: {res_nfd!r}"

    # Unicode length-changing lowercase: 'İ' (len 1) -> 'i\u0307' (len 2)
    turkish_cmd = "show İp interface İnterface gigabitethernet0/0/1 route"
    for query in ("İp", "i\u0307p", "İP", "route", "interface"):
        for mw in range(65):
            res_tr = fold_suggestion_command(turkish_cmd, query, mw)
            assert display_width(res_tr) <= mw

    # Title-only match (query absent from cmd) falls back cleanly to head truncation
    res_miss = fold_suggestion_command("show ip bgp summary neighbors advertised", "unrelated_title", 18)
    assert not res_miss.startswith("…")
    assert res_miss.endswith("…")
    assert display_width(res_miss) <= 18

    # ANSI / bidi control injection stripped before clustering/folding
    dirty = "\x1b[31mshow\x1b[0m \u202eip\x07 route summary detail"
    res_clean = fold_suggestion_command(dirty, "route", 20)
    assert "\x1b" not in res_clean and "\u202e" not in res_clean and "\x07" not in res_clean
    assert display_width(res_clean) <= 20

    # Degenerate boundary inputs (empty command, max_width<=0, negative tail, query==command)
    assert fold_suggestion_command("", "show", 20) == ""
    assert fold_suggestion_command(long_cmd, long_q, 0) == ""
    assert fold_suggestion_command(long_cmd, long_q, -5) == ""
    exact_fold = fold_suggestion_command(long_cmd, long_cmd, 12, prefix_tail_cells=-3)
    assert exact_fold.startswith("…") and display_width(exact_fold) <= 12


def test_spec36_accept_injects_full_unfolded_command_and_resize_storm_anti_autowrap():
    full_cmd = "show interfaces gigabitethernet0/0/0 transceiver detail"
    mux, _ = _make_spec36_mux(cols=40)
    _seed_spec36_candidates(
        mux,
        [{"command": full_cmd, "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 100.0}],
    )
    mux.enter()
    mux.tracker.on_input(b"show interfaces gigabitethernet0/0/0")
    mux.refresh_hud(force=True)
    displayed = _strip_ansi(mux._last_rendered_frame)
    assert "…" in displayed, f"expected folded display at cols=40: {displayed!r}"

    # Accept payload MUST inject the exact full unfolded suffix (zero "…", zero CR/LF)
    cand, idx, total = mux.get_active_match()
    assert cand is not None and idx == 0 and total == 1
    assert cand["command"] == full_cmd
    payload = mux.tracker.build_accept_payload(cand["command"])
    assert payload == b" transceiver detail"
    assert "…".encode() not in payload
    assert b"\r" not in payload and b"\n" not in payload

    # Resize storm across active -> dormant -> active with adversarial context_count=10**30
    mux.update_copilot_state(persona="architect", context_count=10**30, trust=True)
    for cols in (120, 80, 65, 54, 42, 35, 45, 120):
        mux.on_terminal_resize(24, cols)
        if cols < 40:
            assert mux.dormant_small_tty is True
        else:
            assert mux.dormant_small_tty is False
            raw = mux._last_rendered_frame
            assert display_width(_strip_ansi(raw)) <= cols - 1
            assert raw.endswith(mux.palette.bce_tail)

    # Direct synthetic _render_hud_line_locked() calls at extreme widths cols in (1, 2, 3, 40)
    for cols in (1, 2, 3, 40):
        with mux._lock:
            mux.cols = cols
            mux.tracker.cli_mode = "config"
            raw_cfg = mux._render_hud_line_locked()
            mux.tracker.cli_mode = "exec"
            raw_exec = mux._render_hud_line_locked()
        for raw in (raw_cfg, raw_exec):
            assert display_width(_strip_ansi(raw)) <= max(1, cols - 1)
            assert raw.endswith(mux.palette.bce_tail)


# =========================================================================
# 8. SPEC-37: LiveShadowInputTracker, Verified stdout Recall & gRPC Parity
# =========================================================================


def test_spec37_live_shadow_tracker_os_family_pager_tab_fresh_prompt_and_editing_keys():
    import importlib.util

    # Immediate os_family normalization in LiveShadowInputTracker & HudTerminalMux fallback
    t6 = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
    assert t6.os_family == "nos_6wind"
    mux_fb = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        os_alias="6wind",
        write_fn=lambda _fd, mv: len(mv),
    )
    assert mux_fb.tracker.os_family == "nos_6wind"
    assert t6.on_output(b"6WIND-PE1 running config# ") is True
    assert t6.cli_mode == "config"
    assert t6.on_output(b"\r\n6WIND-PE1> ") is True
    assert t6.cli_mode == "exec"

    # Standalone spec_from_file_location isolation
    hud_path = Path(__file__).resolve().parents[1] / "cli" / "hud_mux.py"
    spec = importlib.util.spec_from_file_location("hud_mux_spec37_iso", str(hud_path))
    assert spec is not None and spec.loader is not None
    iso_mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = iso_mod
    try:
        spec.loader.exec_module(iso_mod)
    finally:
        sys.modules.pop(spec.name, None)
    assert iso_mod.resolve_os_family("6wind") == "nos_6wind"
    assert iso_mod.LiveShadowInputTracker(os_family="iosxr").os_family == "nos_cisco"

    # 6WIND ':' & less -FX pager state machine
    t6.on_input(b"show state")
    assert t6.shadow_line == "show state"
    assert t6.on_output(b"\r\n:\x1b[K") is True
    assert t6.pager_active is True
    assert t6.shadow_line == ""
    assert t6.on_input(b"q/gre2\r") == []
    assert t6.shadow_line == ""
    # In-place less -FX /gre2 search keeps pager_active True
    assert t6.on_output(b"\r\x1b[K/") is False
    assert t6.pager_active is True
    assert t6.on_output(b"gre2") is False
    assert t6.pager_active is True
    # Reverse-video (END) and verbose less -M footers keep pager_active True
    for footer in (
        b"\r\n\x1b[7m(END)\x1b[m",
        b"\r\n\x1b[7m(END)\x1b[27m",
        b"\r\n\x1b[?1h\x1b=:\x1b[K",
        b"\r\n\x1b[?1h\x1b=\x1b[7m(END)\x1b[27m",
        b"\r\n\x1b[?1h\x1b=\x1b[7mlines 1-20/40 50%\x1b[27m",
        b"\r\n--More--(45%)",
        b"\r\n<--- More --->",
    ):
        t6.on_output(footer)
        assert t6.pager_active is True, f"expected pager_active for {footer!r}"
        assert t6.shadow_line == ""

    # Non-CSI ECMA-48/VT100/xterm escapes: zero leakage, RIS reachability, truncated tail, bounded CHA
    assert hud_mux._clean_active_tail_line("\x1b[?1h\x1b=:\x1b[K") == ":"
    assert hud_mux._clean_active_tail_line("\x1b[?1h\x1b=\x1b[7m(END)\x1b[27m") == "(END)"
    assert hud_mux._clean_active_tail_line("\x1b[32m6WIND-PE1>\x1b(B\x1b[m ") == "6WIND-PE1> "
    assert hud_mux._clean_active_tail_line("Password:\x1b(B\x1b[m ") == "Password: "
    assert hud_mux._clean_active_tail_line("stale\x1bc6WIND-PE1> ") == "6WIND-PE1> "
    assert hud_mux._clean_active_tail_line("stale\x1b[12;3") == "stale"
    assert hud_mux._clean_active_tail_line("stale\x1b(") == "stale"
    assert len(hud_mux._clean_active_tail_line("abc\x1b[9999999999Gx")) <= hud_mux.MAX_TAIL_LINE_COLS
    assert (
        len(hud_mux._clean_active_tail_line("abc\x1b[" + "9" * 5000 + "G"))
        <= hud_mux.MAX_TAIL_LINE_COLS
    )

    t_sgr0 = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
    t_sgr0.on_output(b"\x1b[32m6WIND-PE1>\x1b(B\x1b[m ")
    assert t_sgr0.pager_active is False
    assert t_sgr0.cli_mode == "exec"
    assert t_sgr0.is_sensitive_or_echo_off is False

    t_pw = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
    t_pw.on_output(b"Password:\x1b(B\x1b[m ")
    assert t_pw.is_sensitive_or_echo_off is True
    assert hud_mux.KEEPALIVE_BLOCKED_TAIL_RE.search(
        hud_mux._clean_active_tail_line("Password:\x1b(B\x1b[m ")
    ) is not None

    # Clean exit from pager restores cli_mode & captures next command from char 1
    assert t6.on_output(b":\x1b[K\x07\r\x1b[K\x1b[?1l\x1b>6WIND-PE1> ") is True
    assert t6.pager_active is False
    assert t6.cli_mode == "exec"
    t6.on_input(b"show state")
    assert t6.shadow_line == "show state"

    # Counterexamples: SGR-37/256-color prompts, powerline, 'more' paths, normal ':' output
    for non_pager in (
        b"\r\n\x1b[37mbaltimore-pe1> \x1b[0m",
        b"\r\n\x1b[38;5;75muser@host:~/more-tests$ \x1b[0m",
        b"\r\n\x1b[7m baltimore \x1b[27m$ \x1b[0m",
        b"\r\n\x1b[38;5;7mlines 1-20/40 50%\x1b[0m",
        b"\r\n\x1b[38;2;7;7;7mlines 1-20/40 50%\x1b[0m",
        b"\r\n\x1b[7m baltimore \x1b[27mlines 1-20/40 50%",
        b"\r\neth0: up\r\n",
    ):
        tp = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
        tp.on_output(non_pager)
        assert tp.pager_active is False, f"false-positive pager_active for {non_pager!r}"

    # Mid-command echoed '>' / '#' never wipes shadow_line or flips cli_mode to config
    t_echo = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
    t_echo.on_output(b"6WIND-PE1> ")
    t_echo.on_input(b"show config >")
    t_echo.on_output(b"show config >")
    assert t_echo.shadow_line == "show config >"
    assert t_echo.cli_mode == "exec"
    t_echo.on_input(b"\x15echo running >")
    t_echo.on_output(b"\r\n6WIND-PE1> echo running >")
    assert t_echo.cli_mode == "exec"

    # WAN typeahead preserved on delayed \r\n prompt; \r-only recall does not clear invalidation
    t_wan = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
    t_wan.on_output(b"6WIND-PE1> ")
    t_wan.on_input(b"cmd1\rsho")
    t_wan.on_output(b"\r\n6WIND-PE1> ")
    assert t_wan.shadow_line == "sho"

    t_wan.on_input(b"\x1b[A")
    assert t_wan.line_invalidated is True
    t_wan.on_output(b"\r\x1b[K6WIND-PE1> show log | match eth0$")
    assert t_wan.line_invalidated is True
    t_wan.on_output(b"\r\n6WIND-PE1> ")
    assert t_wan.line_invalidated is False

    # Chunk-split bracketed paste liveness counterexamples
    t_paste1 = LiveShadowInputTracker(protocol="ssh", os_family="linux")
    t_paste1.on_input(b"\x1b[200~abc\r\x1b[20")
    assert t_paste1.bracketed_paste_active is True
    t_paste1.on_input(b"1~")
    assert t_paste1.bracketed_paste_active is False
    assert t_paste1.line_invalidated is False
    t_paste1.on_input(b"sho")
    assert t_paste1.shadow_line == "sho"

    t_paste2 = LiveShadowInputTracker(protocol="ssh", os_family="linux")
    t_paste2.on_input(b"\x1b[200~abc\x1b[20")
    assert t_paste2.bracketed_paste_active is True
    t_paste2.on_input(b"1~")
    assert t_paste2.bracketed_paste_active is False
    assert t_paste2.line_invalidated is True
    t_paste2.on_input(b"sho")
    assert t_paste2.shadow_line == ""
    t_paste2.on_input(b"\rsho")
    assert t_paste2.line_invalidated is False
    assert t_paste2.shadow_line == "sho"

    t_paste3 = LiveShadowInputTracker(protocol="ssh", os_family="linux")
    t_paste3.on_input(b"\x1b[200~x\x1b\x1b[201~\r")
    assert t_paste3.bracketed_paste_active is False
    assert t_paste3.line_invalidated is False
    t_paste3.on_input(b"\x1b[200~x\x1b[20\x03")
    assert t_paste3.bracketed_paste_active is False
    assert t_paste3.line_invalidated is False
    t_paste3.on_input(b"\x1b[200~" + b"a" * hud_mux.MAX_PASTE_SKIP_CHARS)
    assert t_paste3.bracketed_paste_active is False
    assert t_paste3.line_invalidated is True

    # History recall keys remain permanently invalidated even after prompt-anchored echo
    for seq in (b"\x1b[A", b"\x1b[B", b"\x1bOA", b"\x10", b"\x0e", b"\x12"):
        ti = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
        ti.on_output(b"6WIND-PE1> ")
        ti.on_input(b"sh" + seq + b"x")
        assert ti.line_invalidated is True, f"expected invalidation for {seq!r}"
        assert ti.shadow_line == ""
        ti.on_output(b"\r\x1b[K6WIND-PE1> show x")
        assert ti.line_invalidated is True, f"expected permanent invalidation for {seq!r}"
        assert ti.shadow_line == ""

    # Tab stays fail-closed while awaiting echo, then resyncs on valid prompt-anchored echo
    for seq in (b"\t", b"\x1b[9u", b"\x1b[9;1u"):
        tt = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
        tt.on_output(b"6WIND-PE1> ")
        tt.on_input(b"sh" + seq + b"x")
        assert tt.line_invalidated is True, f"expected pending sync invalidation for {seq!r}"
        assert tt.shadow_line == ""
        tt.on_output(b"\r\x1b[K6WIND-PE1> show ")
        assert tt.line_invalidated is False, f"expected Tab resync for {seq!r}"
        assert tt.shadow_line == "show x"
        assert tt._synced_once is True

    # Editing keys & mid_line_edited accuracy
    te = LiveShadowInputTracker(protocol="ssh", os_family="linux")
    te.on_input(b"alpha beta gamma")
    assert te.mid_line_edited is False
    te.on_input(b"\x04")  # Ctrl+D at EOL is no-op
    assert te.shadow_line == "alpha beta gamma"
    assert te.mid_line_edited is False
    te.on_input(b"\x1b[1~")  # Home
    assert te.cursor_pos == 0 and te.mid_line_edited is True
    te.on_input(b"\x1b[3~")  # Delete 'a'
    assert te.shadow_line == "lpha beta gamma"
    te.on_input(b"\x1b[4~")  # End
    assert te.cursor_pos == len(te.shadow_line)
    te.on_input(b"\x1b[7~")  # Home (rxvt)
    te.on_input(b"\x1b[8~")  # End (rxvt)
    te.on_input(b"\x1b[1;5D")  # Ctrl+Left before 'gamma'
    te.on_input(b"\x0b")  # Ctrl+K kill 'gamma'
    assert te.shadow_line == "lpha beta "
    te.on_input(b"\x1b\x7f")  # Alt+Backspace deletes 'beta'
    assert te.shadow_line == "lpha "
    te.on_input(b"one two three\x1bb\x1bb\x1bd")  # Alt+B, Alt+B, Alt+D deletes 'two'
    assert te.shadow_line == "lpha one  three"
    te.on_input(b"\x1bf")  # Alt+F moves past 'three'
    assert te.cursor_pos == len(te.shadow_line)
    te.on_input(b"\x1b[1;5D\x04")  # Ctrl+Left + mid-line Ctrl+D
    assert te.shadow_line == "lpha one  hree"
    te.on_input(b"\x1b[1;5C")  # Ctrl+Right
    assert te.cursor_pos == len(te.shadow_line)
    # Empty-line Ctrl+D is no-op
    te.on_input(b"\x15\x04")
    assert te.shadow_line == "" and te.mid_line_edited is False

    # Copy-on-write risk_tier upgrade in BootstrapCache.observe_session_command
    bc = BootstrapCache()
    bc.observe_session_command("show state", cli_mode="exec", risk_tier="UNKNOWN_CMD")
    old_ref = bc._session_cmds[0]
    bc.observe_session_command("show state", cli_mode="exec", risk_tier="L0_READONLY")
    new_ref = bc._session_cmds[0]
    assert old_ref is not new_ref
    assert old_ref["risk_tier"] == "UNKNOWN_CMD"
    assert new_ref["risk_tier"] == "L0_READONLY"
    assert new_ref["use_count"] == 2
    bc.observe_session_command("show state", cli_mode="exec", risk_tier="UNKNOWN_CMD")
    assert bc._session_cmds[0]["risk_tier"] == "L0_READONLY"


def test_spec37_local_and_remote_grpc_verified_stdout_session_cmds_and_drop_filters(tmp_path: Path):
    import termios as _termios
    import tty as _tty

    # --- Part A: Local PTY (connpy/core.py) verified-echo capture & Copilot reset ---
    class _SecretConfig(_MockConfig):
        def getitem(self, node_id: str, extract: bool = True):
            if node_id == "pe1":
                return {"password": "VaultNodePassword99!", "tags": {"os": "6wind"}}
            return None

    n = node("pe1", "10.0.0.1")
    n.config = _SecretConfig({"ai": {}, "hud_enabled": True})
    n.config.defaultdir = str(tmp_path / "local_cfg")
    Path(n.config.defaultdir).mkdir(parents=True, exist_ok=True)
    n.tags = {"os": "6wind", "prompt": "6WIND-PE1>", "password": "VaultNodePassword99!"}
    n.protocol = "ssh"
    n.unique = "pe1"
    n.host = "10.0.0.1"
    n.mylog = io.BytesIO()
    n.incognito = False
    n.idletime = 0
    if hasattr(n, "logfile"):
        delattr(n, "logfile")

    master_fd, slave_fd = os.openpty()
    _tty.setraw(slave_fd)
    _tty.setraw(master_fd)
    attrs = _termios.tcgetattr(slave_fd)
    attrs[3] &= ~_termios.ECHO
    _termios.tcsetattr(slave_fd, _termios.TCSANOW, attrs)
    n.child = SimpleNamespace(child_fd=master_fd, buffer=b"", before=b"", after=b"", pid=12345)
    mux, _ = _make_mux(node_id="pe1", os_alias="6wind", protocol="ssh")
    mux.bootstrap_cache.replace_from_bootstrap(
        [{"command": "show interfaces brief", "cli_mode": "exec", "risk_tier": "L0_READONLY", "score": 900.0}]
    )
    mux.enter()

    from connpy.tunnels import LocalStream as _LocalStream

    class _SyncStream(_LocalStream):
        def __init__(self) -> None:
            self.stdin_fd = 0
            self.stdout_fd = 1
            self.original_tty_settings = None
            self.resize_callback = None
            self.winch_debounce_seconds = 0.0
            self.output_writer = None
            self._winch_timer_handle = None
            self._reader_queue = asyncio.Queue()
            self._loop = None
            self._q: asyncio.Queue[bytes] = asyncio.Queue()
            self.out = bytearray()

        def setup(self, resize_callback=None) -> None:
            self.resize_callback = resize_callback

        def teardown(self) -> None:
            pass

        def start_reading(self) -> None:
            pass

        def stop_reading(self) -> None:
            pass

        def reinstall_sigwinch_and_catchup(self) -> None:
            pass

        async def read(self) -> bytes:
            return await self._q.get()

        async def write(self, data: bytes) -> None:
            self.out.extend(data)

    async def _run_local() -> None:
        loop = asyncio.get_running_loop()
        stream = _SyncStream()
        slave_buf = bytearray()
        slave_event = asyncio.Event()

        def _on_slave_readable() -> None:
            try:
                chunk = os.read(slave_fd, 65536)
                if chunk:
                    slave_buf.extend(chunk)
                    slave_event.set()
            except OSError:
                slave_event.set()

        loop.add_reader(slave_fd, _on_slave_readable)

        async def _wait_for_slave(needle: bytes) -> None:
            while needle not in slave_buf:
                slave_event.clear()
                if needle in slave_buf:
                    return
                await slave_event.wait()
            slave_buf.clear()

        async def _drive_pty() -> None:
            try:
                # 1. Initial prompt
                os.write(slave_fd, b"6WIND-PE1> ")
                await asyncio.sleep(0.03)
                # 2. Tab-expanded command: stdin 'sh\t st\t\r', verified echo 'show state\r\n'
                await stream._q.put(b"sh\t st\t\r")
                await _wait_for_slave(b"sh\t st\t\r")
                os.write(slave_fd, b"show state\r\n6WIND-PE1> ")
                await asyncio.sleep(0.03)
                # 3. HUD Ctrl+F accept path: type 'show inter', press Ctrl+F (0x06), then Enter
                await stream._q.put(b"show inter")
                await _wait_for_slave(b"show inter")
                await stream._q.put(b"\x06\r")
                await _wait_for_slave(b"faces brief\r")
                os.write(slave_fd, b"show interfaces brief\r\n6WIND-PE1> ")
                await asyncio.sleep(0.03)
                # 4. Secret, ignorespace, known password, noise dropped
                for raw_in, raw_echo in (
                    (b"mysql -uroot -pSecret123\r", b"mysql -uroot -pSecret123\r\n6WIND-PE1> "),
                    (b"echo VaultNodePassword99!\r", b"echo VaultNodePassword99!\r\n6WIND-PE1> "),
                    (b" secret_cmd\r", b" secret_cmd\r\n6WIND-PE1> "),
                    (b"exit\r", b"exit\r\n6WIND-PE1> "),
                ):
                    await stream._q.put(raw_in)
                    await _wait_for_slave(raw_in)
                    os.write(slave_fd, raw_echo)
                    await asyncio.sleep(0.03)
                # 5. Pre-Copilot @query + inject_commands('edit running') -> config mode -> manual commit
                await stream._q.put(b"@explain")
                await _wait_for_slave(b"@explain")
                inj_task = asyncio.create_task(n.inject_commands(["edit running"], master_fd))
                await _wait_for_slave(b"edit running\n")
                os.write(slave_fd, b"edit running\r\n6WIND-PE1 running config# ")
                await inj_task
                await asyncio.sleep(0.03)
                await stream._q.put(b"commit\r")
                await _wait_for_slave(b"commit\r")
                os.write(slave_fd, b"commit\r\n")
                await asyncio.sleep(0.05)
                await stream._q.put(b"")
            finally:
                with suppress(Exception):
                    loop.remove_reader(slave_fd)
                with suppress(OSError):
                    os.close(slave_fd)

        loop_task = asyncio.create_task(
            n._async_interact_loop(stream, lambda _r, _c: None, hud_mux=mux)
        )
        driver_task = asyncio.create_task(_drive_pty())
        await asyncio.wait_for(asyncio.gather(loop_task, driver_task), timeout=8.0)

    try:
        asyncio.run(_run_local())
    finally:
        with suppress(OSError):
            os.close(master_fd)
        with suppress(OSError):
            os.close(slave_fd)
        with suppress(Exception):
            from connpy.services.completion_service import CompletionStoreHub as _CSH

            _CSH.get_store(n.config).close(drain=True, drain_timeout=1.0)

    local_cmds = {
        (c["command"], c["cli_mode"], c["risk_tier"])
        for c in mux.bootstrap_cache._session_cmds
    }
    assert ("show state", "exec", "L0_READONLY") in local_cmds
    assert ("show interfaces brief", "exec", "L0_READONLY") in local_cmds
    assert all(c["command"] != "sh st" for c in mux.bootstrap_cache._session_cmds)
    assert all("Secret123" not in c["command"] for c in mux.bootstrap_cache._session_cmds)
    assert all("VaultNodePassword99!" not in c["command"] for c in mux.bootstrap_cache._session_cmds)
    assert all(c["command"].strip() != "secret_cmd" for c in mux.bootstrap_cache._session_cmds)
    assert all(c["command"] != "exit" for c in mux.bootstrap_cache._session_cmds)
    assert any(c["command"] == "edit running" for c in mux.bootstrap_cache._session_cmds)
    assert any(
        c["command"] == "commit" and c["cli_mode"] == "config"
        for c in mux.bootstrap_cache._session_cmds
    )

    # Incognito / history_enabled=False negative check on local loop
    n_inc = node("pe1", "10.0.0.1")
    n_inc.config = _MockConfig({"ai": {}, "hud_enabled": True})
    n_inc.config.defaultdir = str(tmp_path / "inc_cfg")
    Path(n_inc.config.defaultdir).mkdir(parents=True, exist_ok=True)
    n_inc.tags = {"os": "6wind", "prompt": "6WIND-PE1>"}
    n_inc.protocol = "ssh"
    n_inc.unique = "pe1"
    n_inc.mylog = io.BytesIO()
    n_inc.incognito = True
    n_inc.idletime = 0
    if hasattr(n_inc, "logfile"):
        delattr(n_inc, "logfile")
    m_inc, s_inc = os.openpty()
    _tty.setraw(s_inc)
    _tty.setraw(m_inc)
    attrs_inc = _termios.tcgetattr(s_inc)
    attrs_inc[3] &= ~_termios.ECHO
    _termios.tcsetattr(s_inc, _termios.TCSANOW, attrs_inc)
    n_inc.child = SimpleNamespace(child_fd=m_inc, buffer=b"", before=b"", after=b"", pid=12346)
    mux_inc, _ = _make_mux(node_id="pe1", os_alias="6wind", protocol="ssh", incognito=True)
    mux_inc.enter()

    try:
        async def _both_inc() -> None:
            si = _SyncStream()

            async def _drv() -> None:
                os.write(s_inc, b"6WIND-PE1> ")
                await asyncio.sleep(0.02)
                await si._q.put(b"show state\r")
                await asyncio.sleep(0.02)
                os.write(s_inc, b"show state\r\n")
                await asyncio.sleep(0.03)
                await si._q.put(b"")
                with suppress(OSError):
                    os.close(s_inc)

            await asyncio.wait_for(
                asyncio.gather(
                    n_inc._async_interact_loop(si, lambda _r, _c: None, hud_mux=mux_inc),
                    _drv(),
                ),
                timeout=5.0,
            )

        asyncio.run(_both_inc())
    finally:
        with suppress(OSError):
            os.close(m_inc)
        with suppress(OSError):
            os.close(s_inc)
    assert mux_inc.bootstrap_cache._session_cmds == []

    # --- Part B: Remote gRPC NodeStub._run_interactive_session verified-echo & concurrency ---
    resp_q: queue.Queue = queue.Queue()
    stdin_r, stdin_w = os.pipe()
    stdout_r, stdout_w = os.pipe()
    phase2_started = threading.Event()
    step_events: dict[bytes, threading.Event] = {
        k: threading.Event()
        for k in (
            b"sh\t st\t\r",
            b"mysql -uroot -pSecret123\r",
            b"echo TopSecretPw!\r",
            b" secret_skip\r",
            b"exit\r",
            b"@query",
            b"commit\r",
        )
    }
    copilot_custom_echoed = threading.Event()

    def _fake_interact_node(req_iter):
        def _consume_reqs() -> None:
            for rq in req_iter:
                if rq.copilot_action == "custom:edit running":
                    resp_q.put(
                        connpy_pb2.InteractResponse(
                            stdout_data=b"edit running\r\n6WIND-PE1 running config# "
                        )
                    )
                    resp_q.put(
                        connpy_pb2.InteractResponse(
                            copilot_prompt=True,
                            copilot_node_info_json='{"hud_micro_v1": true, "os": "6wind"}',
                        )
                    )
                    copilot_custom_echoed.set()
                    continue
                if rq.stdin_data == b"sh\t st\t\r":
                    resp_q.put(connpy_pb2.InteractResponse(stdout_data=b"show state\r\n6WIND-PE1> "))
                    step_events[rq.stdin_data].set()
                elif rq.stdin_data in (
                    b"mysql -uroot -pSecret123\r",
                    b"echo TopSecretPw!\r",
                    b" secret_skip\r",
                    b"exit\r",
                ):
                    resp_q.put(
                        connpy_pb2.InteractResponse(
                            stdout_data=rq.stdin_data[:-1] + b"\r\n6WIND-PE1> "
                        )
                    )
                    step_events[rq.stdin_data].set()
                elif rq.stdin_data == b"@query":
                    step_events[rq.stdin_data].set()
                elif rq.stdin_data == b"commit\r":
                    resp_q.put(connpy_pb2.InteractResponse(stdout_data=b"commit\r\n6WIND-PE1 running config# "))
                    step_events[rq.stdin_data].set()

        t_req = threading.Thread(target=_consume_reqs, daemon=True)
        t_req.start()

        # Phase 1: emit buffered prompt before session_meta arrives
        yield connpy_pb2.InteractResponse(stdout_data=b"admin>6WIND-PE1> ")
        yield connpy_pb2.InteractResponse(
            success=True,
            session_meta=connpy_pb2.InteractSessionMeta(
                os_alias="6wind",
                protocol="ssh",
                history_enabled=True,
                prompt_regex="6WIND-PE1>",
            ),
        )
        phase2_started.set()
        while True:
            item = resp_q.get()
            if item is None:
                break
            yield item

    stub = NodeStub.__new__(NodeStub)
    stub.config = _MockConfig({"ai": {}, "hud_enabled": True})
    stub.config.defaultdir = str(tmp_path / "remote_cfg")
    Path(stub.config.defaultdir).mkdir(parents=True, exist_ok=True)
    stub._channel = MagicMock()
    stub.remote_host = "127.0.0.1:8048"
    stub.stub = SimpleNamespace(interact_node=_fake_interact_node)

    created_caches: list[BootstrapCache] = []
    real_bc = BootstrapCache

    def _spy_bc():
        c = real_bc()
        created_caches.append(c)
        return c

    copilot_calls = [0]

    async def _fake_copilot_run_session(self, **_kwargs):
        copilot_calls[0] += 1
        if copilot_calls[0] == 1:
            return ("custom", [], ["edit running"])
        return ("silent_cancel", [], [])

    class _FakeCopilotInterface:
        def __init__(self, _cfg, history=None, session_state=None) -> None:
            self.history = list(history or [])
            self.session_state = dict(session_state or {})

        run_session = _fake_copilot_run_session

    in_errors: list[BaseException] = []
    drain_stop = threading.Event()
    real_isatty = os.isatty

    def _fake_isatty(fd):
        return True if fd in (stdin_r, stdout_w) else real_isatty(fd)

    def _feed_stdin() -> None:
        try:
            assert phase2_started.wait(timeout=3.0)
            time.sleep(0.08)
            for cmd_bytes in (
                b"sh\t st\t\r",
                b"mysql -uroot -pSecret123\r",
                b"echo TopSecretPw!\r",
                b" secret_skip\r",
                b"exit\r",
                b"@query",
            ):
                os.write(stdin_w, cmd_bytes)
                assert step_events[cmd_bytes].wait(timeout=3.0), f"timed out waiting for {cmd_bytes!r}"
                time.sleep(0.04)
            # Copilot injected commands (allowed + secret)
            resp_q.put(connpy_pb2.InteractResponse(copilot_injected_command="show bgp summary"))
            resp_q.put(connpy_pb2.InteractResponse(copilot_injected_command="mysql -uroot -pDropMe"))
            time.sleep(0.05)
            # Remote prompt-changing Copilot custom command resets pending @query & wrapped state
            resp_q.put(
                connpy_pb2.InteractResponse(
                    copilot_prompt=True,
                    copilot_node_info_json='{"hud_micro_v1": true, "os": "6wind"}',
                )
            )
            assert copilot_custom_echoed.wait(timeout=3.0)
            time.sleep(0.12)
            os.write(stdin_w, b"commit\r")
            assert step_events[b"commit\r"].wait(timeout=3.0)
            time.sleep(0.06)
        except BaseException as exc:  # noqa: BLE001
            in_errors.append(exc)
        finally:
            resp_q.put(None)

    def _drain_stdout() -> None:
        while not drain_stop.is_set():
            try:
                r, _, _ = select.select([stdout_r], [], [], 0.1)
                if stdout_r in r:
                    chunk = os.read(stdout_r, 65536)
                    if not chunk:
                        break
            except OSError:
                break

    t_in = threading.Thread(target=_feed_stdin, daemon=True)
    t_out = threading.Thread(target=_drain_stdout, daemon=True)
    fake_stdin = SimpleNamespace(fileno=lambda: stdin_r, isatty=lambda: True, encoding="utf-8")
    fake_stdout = SimpleNamespace(
        fileno=lambda: stdout_w,
        write=lambda _s: len(_s),
        flush=lambda: None,
        isatty=lambda: True,
        encoding="utf-8",
        closed=False,
    )
    watchdog = threading.Timer(15.0, lambda: resp_q.put(None))
    watchdog.daemon = True
    try:
        watchdog.start()
        t_in.start()
        t_out.start()
        with patch.object(hud_mux, "BootstrapCache", side_effect=_spy_bc), patch.object(
            hud_mux, "should_enable_hud", return_value=(True, 24, 80)
        ), patch.object(
            terminal_ui, "CopilotInterface", _FakeCopilotInterface
        ), patch("connpy.printer.success"), patch(
            "os.isatty", side_effect=_fake_isatty
        ), patch(
            "fcntl.ioctl", return_value=struct.pack("HHHH", 24, 80, 0, 0)
        ), patch("termios.tcgetattr", return_value=[0] * 7), patch(
            "termios.tcsetattr"
        ), patch("tty.setraw"), patch.object(
            sys, "stdin", fake_stdin
        ), patch.object(
            sys, "stdout", fake_stdout
        ), patch(
            "sqlite3.connect", side_effect=AssertionError("zero client disk SQLite I/O allowed")
        ):
            stub._run_interactive_session(
                unique_id="pe1",
                connection_params={
                    "name": "pe1",
                    "host": "10.0.0.1",
                    "protocol": "ssh",
                    "password": "TopSecretPw!",
                    "tags": {"os": "6wind", "prompt": "6WIND-PE1>"},
                },
            )
    finally:
        watchdog.cancel()
        drain_stop.set()
        resp_q.put(None)
        t_in.join(timeout=1.0)
        for fd in (stdin_r, stdin_w, stdout_r, stdout_w):
            with suppress(OSError):
                os.close(fd)
        t_out.join(timeout=1.0)

    assert not in_errors, f"Remote feeder thread failed: {in_errors!r}"
    assert copilot_custom_echoed.is_set()
    assert len(created_caches) == 1
    remote_cmds = [c["command"] for c in created_caches[0]._session_cmds]
    assert "show state" in remote_cmds
    assert "show bgp summary" in remote_cmds
    assert "sh st" not in remote_cmds
    assert all("Secret123" not in cmd for cmd in remote_cmds)
    assert all("TopSecretPw!" not in cmd for cmd in remote_cmds)
    assert all("DropMe" not in cmd for cmd in remote_cmds)
    assert all(cmd.strip() != "secret_skip" for cmd in remote_cmds)
    assert "exit" not in remote_cmds
    st_entry = next(c for c in created_caches[0]._session_cmds if c["command"] == "show state")
    assert st_entry["risk_tier"] == "L0_READONLY"
    assert st_entry["score"] == 1500.0
    assert any(
        c["command"] == "commit" and c["cli_mode"] == "config"
        for c in created_caches[0]._session_cmds
    )

    # Lock-ordering concurrency stress test: request_generator + response_consumer + _on_remote_os_change
    mux_conc, _ = _make_mux(node_id="pe1", os_alias="6wind", protocol="ssh")
    mux_conc.enter()
    from connpy.services.completion_service import TerminalLineTracker as _TLT

    lt_conc = _TLT(prompt_regex="6WIND-PE1>", os_family="6wind", protocol="ssh", child_fd=None)
    lt_lock = threading.Lock()
    stop_ev = threading.Event()
    errors: list[BaseException] = []

    def _w_input() -> None:
        try:
            for _ in range(150):
                with mux_conc._lock:
                    mux_conc.tracker.on_input(b"sh\r")
                with lt_lock:
                    lt_conc.on_input(b"show state\r")
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    def _w_output() -> None:
        try:
            for _ in range(150):
                with mux_conc._lock:
                    mux_conc.tracker.on_output(b"6WIND-PE1> ")
                with lt_lock:
                    lt_conc.on_output(b"show state\r\n")
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    def _w_os() -> None:
        try:
            for idx in range(150):
                new_os = "iosxr" if idx % 2 == 0 else "6wind"
                with mux_conc._lock:
                    mux_conc.tracker.os_family = new_os
                with lt_lock:
                    lt_conc.configure(os_family=new_os)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            stop_ev.set()

    threads = [threading.Thread(target=fn) for fn in (_w_input, _w_output, _w_os)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)
        assert not t.is_alive(), "deadlock detected in lock hierarchy stress test"
    assert stop_ev.is_set()
    assert errors == []

    # core.py completeness: real TerminalLineTracker.configure() on _on_local_os_change/finally
    # and non-HUD Copilot exit (normal & exception) notifying _completion_line_tracker.on_input(b"\x15\r")
    n_cfg = node("r1", "10.0.0.1", protocol="ssh", config=None)
    n_cfg.mylog = io.BytesIO(b"r1# ")
    n_cfg.cmd_byte_positions = [(0, None)]
    real_lt = _TLT(os_family="6wind", protocol="ssh")
    n_cfg._completion_line_tracker = real_lt
    n_cfg.child = MagicMock()
    n_cfg.child.child_fd = 1
    mux_cfg, _ = _make_mux(rows=24, cols=80, os_alias="6wind")
    mux_cfg.enter()

    async def _run_os_cfg_session(**kw):
        kw["on_os_change"]("iosxr")
        return "silent_cancel", None, None

    stream_cfg = SimpleNamespace(
        stdin_fd=0,
        copilot_state={"os": "6wind"},
        stop_reading=lambda: None,
        start_reading=lambda: None,
        reinstall_sigwinch_and_catchup=lambda: None,
    )
    h_cfg = n_cfg._build_local_copilot_handler(ai_service=AIService(None))
    with (
        patch.object(real_lt, "configure", wraps=real_lt.configure) as spy_cfg,
        patch.object(CopilotInterface, "run_session", side_effect=_run_os_cfg_session),
        patch("tty.setraw"),
    ):
        asyncio.run(
            asyncio.wait_for(
                h_cfg(b"r1# ", {"name": "r1"}, stream_cfg, 1, [(0, None)], hud_mux=mux_cfg),
                timeout=5.0,
            )
        )
    assert real_lt.os_family == "nos_6wind"
    assert mux_cfg.tracker.os_family == "nos_6wind"
    assert [c.kwargs.get("os_family") for c in spy_cfg.call_args_list] == ["iosxr", "6wind"]

    from contextlib import nullcontext

    async def _cancel_run(**_kw):
        return ("cancel", None, None)

    for exc_mode in (False, True):
        n_nh = node("r1", "10.0.0.1", protocol="ssh", config=None)
        n_nh.mylog = io.BytesIO(b"r1# ")
        n_nh.cmd_byte_positions = [(0, None)]
        lt_nh = _TLT(os_family="6wind", protocol="ssh")
        n_nh._completion_line_tracker = lt_nh
        h_nh = n_nh._build_local_copilot_handler(ai_service=AIService(None))
        run_side_effect = RuntimeError("boom") if exc_mode else _cancel_run
        with (
            patch("connpy.core.copilot_terminal_mode", return_value=nullcontext()),
            patch("os.write") as mock_os_write,
            patch.object(lt_nh, "on_input", wraps=lt_nh.on_input) as spy_on_in,
            patch.object(CopilotInterface, "run_session", side_effect=run_side_effect),
        ):
            asyncio.run(
                asyncio.wait_for(
                    h_nh(b"r1# ", {"name": "r1"}, stream_cfg, 9, [(0, None)]),
                    timeout=5.0,
                )
            )
        mock_os_write.assert_called_once_with(9, b"\x15\r")
        spy_on_in.assert_called_once_with(b"\x15\r")
