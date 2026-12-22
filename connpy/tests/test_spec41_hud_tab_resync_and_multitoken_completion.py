"""SPEC-41 comprehensive unit, counterexample, PTY, concurrency, and integration suite.

Covers:
1. Feature A: 4-tier anchored multi-token prefix matching in BootstrapCache, single-token
   trailing-space guard, zero dict pollution, _token_cache pruning/clear/eviction, copy-on-write
   safety, and Ctrl+/ popup multi-token filtering.
2. Feature B: ECMA-48 tail-line cleaner (DCH/ICH/IRM/CUF/CHA/EL, bounded adversarial params,
   private/intermediate CSI rejection, split ST & SS3 escape handling, SGR dim ghost stripping
   right of cursor vs dim prompt preservation left of cursor).
3. Feature B: LiveShadowInputTracker two-phase Tab echo resync ("tab" -> "tab_settled" -> "none"),
   character-class '$' anchor stripping, multi-digit '%' rejection vs valid '%' prompts,
   mid-input configure() race preservation, cross-chunk split-LF liveness (_pending_recovery_lf
   and _sync_saw_lf), Case B same-prompt preservation, BEL + matching char typeahead, WAN
   partial-overlap merge, always_safe_replace_after_sync, ignorespace backspace-to-empty, and
   all fail-closed counterexamples.
4. Live /bin/bash PTY resync, local core.py ghost_buffer & prompt_regex propagation, remote gRPC
   Phase-1 session_meta.prompt_regex & /prompt sync, concurrency stress, and pure-stdlib AST /
   subprocess guardrails for hud_mux.py.
"""

from __future__ import annotations

import ast
import asyncio
import datetime
import errno
import io
import os
import pty
import queue
import select
import shutil
import signal
import struct
import subprocess
import sys
import termios
import threading
import time
import tty
from contextlib import suppress
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from connpy.cli import completion_popup, hud_mux, terminal_ui
from connpy.cli.hud_mux import (
    MAX_TAIL_LINE_COLS,
    BootstrapCache,
    HudTerminalMux,
    LiveShadowInputTracker,
    _apply_sgr_dim_state,
    _clean_active_tail_line,
    _clean_active_tail_line_detailed,
    _clean_active_tail_line_state,
    _normalize_prompt_key,
    _strip_unescaped_dollar_anchors,
)
from connpy.core import node
from connpy.grpc_layer import connpy_pb2
from connpy.grpc_layer.stubs import NodeStub
from connpy.services.ai_service import AIService
from connpy.services.completion_service import TerminalLineTracker

_UTC = datetime.timezone.utc  # noqa: UP017


class _MockConfig:
    def __init__(self, config: dict | None = None) -> None:
        self.config = dict(config or {"ai": {}, "hud_enabled": True})
        self.defaultdir = "/tmp"


def _make_mux(
    *,
    rows: int = 24,
    cols: int = 80,
    node_id: str = "pe1",
    os_alias: str = "6wind",
    protocol: str = "ssh",
    prompt_regex: str = "",
):
    frames: list[bytes] = []
    tracker = LiveShadowInputTracker(
        protocol=protocol, os_family=os_alias, prompt_regex=prompt_regex
    )
    mux = HudTerminalMux(
        stdout_fd=1,
        rows=rows,
        cols=cols,
        node_id=node_id,
        os_alias=os_alias,
        protocol=protocol,
        tracker=tracker,
        write_fn=lambda _fd, mv: (frames.append(bytes(mv)), len(mv))[1],
    )
    return mux, frames


# =========================================================================
# 1. Feature A: Anchored Multi-Token Prefix Matching & _token_cache
# =========================================================================


def test_feature_a_four_tier_ranking_guards_pruning_and_popup_filter():
    cache = BootstrapCache()
    cache.replace_from_bootstrap(
        [
            {"command": "show interfaces brief", "cli_mode": "exec", "score": 500.0},
            {"command": "show interfaces", "cli_mode": "exec", "score": 520.0},
            {"command": "show ip bgp summary", "cli_mode": "exec", "score": 600.0},
            {"command": "systemctl status", "cli_mode": "exec", "score": 400.0},
            {"command": "sh int", "cli_mode": "exec", "score": 50.0},
            {"command": "SH INT extra", "cli_mode": "exec", "score": 80.0},
            {
                "command": "display summary",
                "cli_mode": "exec",
                "score": 900.0,
                "title": "sh int br helper",
            },
            {
                "command": "echo sh int br",
                "cli_mode": "exec",
                "score": 950.0,
            },
            {
                "command": "show version",
                "cli_mode": "exec",
                "score": 700.0,
                "source": "node_history",
                "history_id": 42,
            },
        ]
    )

    # Zero internal _cmd_tokens pollution in stored or exported candidate dicts
    for pool_item in (*cache._candidates, *cache._session_cmds, *cache.all_candidates()):
        assert "_cmd_tokens" not in pool_item

    # Exact prefix > case-insensitive prefix > anchored_token_prefix > substr
    res_tier = [c["command"] for c in cache.match("sh int", cli_mode="exec", limit=20)]
    assert res_tier == [
        "SH INT extra",
        "show interfaces",
        "show interfaces brief",
        "echo sh int br",
        "display summary",
    ]

    # Exact prefix ranks strictly before ci_prefix and anchored_token_prefix
    cache.observe_session_command("sh int exact", cli_mode="exec", risk_tier="L0_READONLY")
    res_exact = [c["command"] for c in cache.match("sh int", cli_mode="exec", limit=20)]
    assert res_exact[0] == "sh int exact"
    assert res_exact[1] == "SH INT extra"
    assert res_exact[2] == "show interfaces"

    # Multi-token abbreviations match expected network & Linux commands
    assert cache.match("sh int br", cli_mode="exec")[0]["command"] == (
        "show interfaces brief"
    )
    assert cache.match("sh ip bgp sum", cli_mode="exec")[0]["command"] == (
        "show ip bgp summary"
    )
    assert cache.match("sys stat", cli_mode="exec")[0]["command"] == (
        "systemctl status"
    )

    # Single-token trailing-space guard: "sh " NEVER expands token 0 to "show ..."
    sh_space = [c["command"] for c in cache.match("sh ", cli_mode="exec", limit=20)]
    assert "show interfaces" not in sh_space
    assert "show interfaces brief" not in sh_space
    assert "show ip bgp summary" not in sh_space
    assert "show version" not in sh_space
    assert "sh int" in sh_space

    # Two-token trailing-space prefers continuation commands over exact token-length matches
    sh_int_space = [c["command"] for c in cache.match("sh int ", cli_mode="exec", limit=20)]
    assert "show interfaces brief" in sh_int_space
    assert "show interfaces" in sh_int_space
    assert sh_int_space.index("show interfaces brief") < sh_int_space.index("show interfaces")

    # Unanchored multi-token query rejected by anchored_token_prefix
    assert "show ip bgp summary" not in [
        c["command"] for c in cache.match("ip sum", cli_mode="exec", limit=20)
    ]
    assert "show interfaces brief" not in [
        c["command"] for c in cache.match("ip br", cli_mode="exec", limit=20)
    ]

    # remove_history_candidate prunes _token_cache
    assert "show version" in cache._token_cache
    assert cache.remove_history_candidate(history_id=42, source="node_history") == 1
    assert "show version" not in cache._token_cache

    # Copy-on-write safety on observe_session_command
    prev_ref = cache._session_cmds[0]
    cache.observe_session_command("sh int exact", cli_mode="exec", risk_tier="L1_CONFIGURE")
    assert cache._session_cmds[0] is not prev_ref
    assert prev_ref["risk_tier"] == "L0_READONLY"
    assert "_cmd_tokens" not in cache._session_cmds[0]

    # replace_from_bootstrap([]) prunes all non-session entries while keeping session entries
    cache.replace_from_bootstrap([])
    assert set(cache._token_cache.keys()) == {"sh int exact"}

    # Eviction beyond 200 session commands prunes evicted keys from _token_cache
    for i in range(210):
        cache.observe_session_command(f"cmd_{i:03d} status", cli_mode="exec")
    assert len(cache._session_cmds) == 200
    assert "sh int exact" not in cache._token_cache
    assert "cmd_000 status" not in cache._token_cache
    assert "cmd_209 status" in cache._token_cache

    # clear() empties candidates, session cmds, _token_cache, and meta
    cache.clear()
    assert cache._candidates == []
    assert cache._session_cmds == []
    assert cache._token_cache == {}
    assert cache.meta == {}

    # Ctrl+/ popup filters using anchored multi-token prefix matching
    cache.replace_from_bootstrap(
        [
            {"command": "show ip bgp summary", "cli_mode": "exec", "score": 600.0},
            {"command": "show interfaces brief", "cli_mode": "exec", "score": 500.0},
        ]
    )
    in_r, in_w = os.pipe()
    out_buf: list[bytes] = []
    try:
        os.write(in_w, b"\r")
        res = asyncio.run(
            asyncio.wait_for(
                completion_popup.run_completion_popup_async(
                    bootstrap_cache=cache,
                    initial_query="sh ip b s",
                    cli_mode="exec",
                    stdin_fd=in_r,
                    output=lambda b: out_buf.append(b),
                    protocol="mosh",
                    rows=24,
                    cols=80,
                ),
                timeout=3.0,
            )
        )
    finally:
        os.close(in_r)
        os.close(in_w)
    assert res.action == "accept"
    assert res.command == "show ip bgp summary"


# =========================================================================
# 2. Feature B: ECMA-48 Tail Cleaner, Control Strings, SS3 & SGR Dim
# =========================================================================


def test_feature_b_tail_cleaner_ecma48_ss3_split_st_and_sgr_dim():
    # DCH, ICH, IRM, CUF/CHA lazy gap padding, EL 0/1/2
    assert _clean_active_tail_line("abcdef\x1b[3D\x1b[2P") == "abcf"
    assert _clean_active_tail_line("systemctl stat --no-pager\x1b[11D\x1b[2@us") == (
        "systemctl status --no-pager"
    )
    assert _clean_active_tail_line("abef\x1b[2D\x1b[4hcd\x1b[4lX") == "abcdXf"
    assert _clean_active_tail_line("ab\x1b[3Cxy") == "ab   xy"
    assert _clean_active_tail_line("ab\x1b[6Gxy") == "ab   xy"
    assert _clean_active_tail_line("abcdef\x1b[3D\x1b[K") == "abc"
    assert _clean_active_tail_line("abcdef\x1b[3D\x1b[1K") == "   def"
    assert _clean_active_tail_line("ab\x1b[3C\x1b[1K") == "     "
    assert _clean_active_tail_line("abcdef\x1b[2Kxy") == "xy"

    # Adversarial huge ICH/DCH/CUF/CHA stay strictly bounded <= MAX_TAIL_LINE_COLS
    for seq in (
        "abc\x1b[999999999999@x",
        "abc\x1b[999999999999Px",
        "abc\x1b[999999999999Cx",
        "abc\x1b[999999999999Gx",
    ):
        cleaned = _clean_active_tail_line(seq)
        assert len(cleaned) <= MAX_TAIL_LINE_COLS

    # Private/intermediate CSI never mutates SGR dim, IRM, or ICH
    assert _apply_sgr_dim_state(">4;2", False, False) == (False, False)
    assert _apply_sgr_dim_state("?4", False, False) == (False, False)
    assert _apply_sgr_dim_state("48;5;2", False, False) == (False, False)
    assert _apply_sgr_dim_state("58;2;120;120;120", False, False) == (False, False)
    assert _apply_sgr_dim_state("38;5;242", False, False) == (False, True)
    assert _apply_sgr_dim_state("38:5:242", False, False) == (False, True)
    assert _apply_sgr_dim_state("38;2;120;120;120", False, False) == (False, True)
    assert _apply_sgr_dim_state("38:2::120:120:120", False, False) == (False, True)
    assert _apply_sgr_dim_state("38:2:120:120:120", False, False) == (False, True)
    assert _apply_sgr_dim_state("38;5;231", False, True) == (False, False)
    assert _apply_sgr_dim_state("38;2;255;255;255", False, True) == (False, False)
    assert _apply_sgr_dim_state("38;2;0;120;0", False, True) == (False, False)
    assert _apply_sgr_dim_state("2", False, False) == (True, False)
    assert _apply_sgr_dim_state("22", True, True) == (False, True)
    assert _apply_sgr_dim_state("39", True, True) == (True, False)
    assert _apply_sgr_dim_state("", True, True) == (False, False)

    assert _clean_active_tail_line(
        "\x1b[>4;2m\x1b[?4h\x1b[6 q\x1b[!p\x1b[1 @\x1b[?2004h\x1b[=5u\x1b(B\x1b=\x1b>6WIND-PE1> "
    ) == "6WIND-PE1> "

    # Control strings (OSC/DCS/SOS/PM/APC), split ST, unclosed <256 and runaway >=256
    assert (
        _clean_active_tail_line(
            "\x1b]0;title\x07\x1bPdcs\x1b\\\x1bXsos\x1b\\\x1b^pm\x1b\\\x1b_apc\x1b\\R1# "
        )
        == "R1# "
    )
    full_st, _cur_st, vis_st, inc_st = _clean_active_tail_line_state("\x1b]0;admin@R1#\x1b")
    assert full_st == "" and vis_st == "" and inc_st is True
    full_st2, _cur_st2, vis_st2, inc_st2 = _clean_active_tail_line_state(
        "\x1b]0;admin@R1#\x1b\\R1# "
    )
    assert full_st2 == "R1# " and vis_st2 == "R1# " and inc_st2 is False
    # Runaway unterminated OSC >= 256 chars does NOT stall resync forever
    _f_run, _c_run, v_run, inc_run = _clean_active_tail_line_state("R1# \x1b]0;" + "x" * 260)
    assert v_run == "R1# " and inc_run is False

    # Complete & split SS3 consume cleanly with zero 'P' leakage
    assert _clean_active_tail_line("\x1bOP6WIND-PE1> ") == "6WIND-PE1> "
    full_ss3, _c_ss3, vis_ss3, inc_ss3 = _clean_active_tail_line_state("6WIND-PE1> \x1bO")
    assert full_ss3 == "6WIND-PE1> " and vis_ss3 == "6WIND-PE1> " and inc_ss3 is True
    full_ss3b, _c_ss3b, vis_ss3b, inc_ss3b = _clean_active_tail_line_state("6WIND-PE1> \x1bOP")
    assert full_ss3b == "6WIND-PE1> " and vis_ss3b == "6WIND-PE1> " and inc_ss3b is False

    # Bare trailing \r and incomplete CSI are flagged incomplete
    assert _clean_active_tail_line_state("R1# show\r")[3] is True
    assert _clean_active_tail_line_state("R1# show\x1b[38;5;24")[3] is True

    # SGR dim ghost stripping strictly right of cursor while preserving dim prompt left of cursor
    full, cur, vis = _clean_active_tail_line_detailed(
        "\x1b[2m6WIND-PE1> \x1b[22mshow\x1b[90m ghost\x1b[39m\x1b[6D"
    )
    assert full == "6WIND-PE1> show ghost"
    assert cur == len("6WIND-PE1> show")
    assert vis == "6WIND-PE1> show"

    full2, cur2, vis2 = _clean_active_tail_line_detailed(
        "\x1b[2m6WIND-PE1> \x1b[22mshow\x1b[38;5;242m ip route\x1b[39m\x1b[9D"
    )
    assert full2 == "6WIND-PE1> show ip route"
    assert cur2 == len("6WIND-PE1> show")
    assert vis2 == "6WIND-PE1> show"


# =========================================================================
# 3. Feature B: Tab Resync State Machine, Prompt Regex, Liveness & Guards
# =========================================================================


def test_feature_b_dollar_anchor_stripper_and_custom_prompt_configure():
    assert _strip_unescaped_dollar_anchors(r"user@host[#$]") == r"user@host[#$]"
    assert _strip_unescaped_dollar_anchors(r"[\w.-]+[>#$]\s*$") == r"[\w.-]+[>#$]\s*"
    assert _strip_unescaped_dollar_anchors(r"[$]") == r"[$]"
    assert _strip_unescaped_dollar_anchors(r"[]$]") == r"[]$]"
    assert _strip_unescaped_dollar_anchors(r"[^]$]") == r"[^]$]"
    assert _strip_unescaped_dollar_anchors(r"\\$") == r"\\"
    assert _strip_unescaped_dollar_anchors(r"\$") == r"\$"
    assert _normalize_prompt_key(r"user@host[#$]") == r"user@host[#$]"
    assert _normalize_prompt_key(r"6WIND-PE1>$") == _normalize_prompt_key(r"6WIND-PE1>")
    assert _normalize_prompt_key(r">$|#$|\$$|>.$|#.$|\$.$") == ""

    for pat in (r"user@host[#$]", r"[\w.-]+[>#$]\s*$", r"[$]", r"[]$]", r"[^]$]"):
        t = LiveShadowInputTracker(protocol="ssh", os_family="linux", prompt_regex=pat)
        t.on_output(b"user@host$ ")
        t.on_input(b"sys")
        t.on_output(b"sys")
        # Idempotent mid-input configure() must preserve _last_prompt_prefix
        t.configure(prompt_regex=pat, os_family="linux")
        assert t._last_prompt_prefix == "user@host$ "
        t.on_input(b"\t")
        assert t.line_invalidated is True
        t.on_output(b"temctl ")
        assert t.line_invalidated is False
        assert t.shadow_line == "systemctl "
        assert t._synced_once is True

    # Phase-1 gRPC buffered prompt re-anchoring on configure()
    t_p1 = LiveShadowInputTracker(protocol="ssh", os_family="unknown")
    t_p1.on_output(b"admin>6WIND-PE1> ")
    t_p1.configure(prompt_regex="6WIND-PE1>", os_family="6wind")
    assert t_p1._last_prompt_prefix == "admin>6WIND-PE1> "
    t_p1.on_input(b"sh")
    t_p1.on_output(b"sh")
    t_p1.on_input(b"\t")
    t_p1.on_output(b"ow ")
    assert t_p1.shadow_line == "show "

    # Mid-input configure() preserves compatible prompt & clears incompatible /prompt override
    t_mid = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
    t_mid.on_output(b"6WIND-PE1> ")
    t_mid.on_input(b"sh")
    t_mid.on_output(b"sh")
    t_mid.configure(prompt_regex="6WIND-PE1>", os_family="6wind")
    assert t_mid._last_prompt_prefix == "6WIND-PE1> "
    t_mid.on_input(b"\t")
    t_mid.on_output(b"ow ")
    assert t_mid.shadow_line == "show "

    t_incompat = LiveShadowInputTracker(protocol="ssh", os_family="6wind", prompt_regex="OLD>")
    t_incompat.on_output(b"OLD> ")
    t_incompat.on_input(b"sh")
    t_incompat.configure(prompt_regex="NEW>")
    assert t_incompat._last_prompt_prefix == ""


def test_feature_b_multichunk_resync_overlap_bel_percent_and_split_lf_liveness():
    # 1. 6WIND inline & \r\x1b[K redraw
    t6 = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
    t6.on_output(b"6WIND-PE1> ")
    t6.on_input(b"sh")
    t6.on_output(b"sh")
    t6.on_input(b"\t")
    assert t6.line_invalidated is True
    t6.on_output(b"\r\x1b[K6WIND-PE1> show state ")
    assert t6.line_invalidated is False
    assert t6.shadow_line == "show state "
    assert t6._synced_once is True

    # 2. Multi-chunk character-by-character Tab echo
    tc = LiveShadowInputTracker(protocol="ssh", os_family="cisco")
    tc.on_output(b"R1# ")
    tc.on_input(b"sh")
    tc.on_output(b"sh")
    tc.on_input(b"\t")
    tc.on_output(b"o")
    assert tc.shadow_line == "sho"
    assert tc._sync_state == "tab_settled"
    tc.on_output(b"w interfaces ")
    assert tc.shadow_line == "show interfaces "
    assert tc.cursor_pos == 16

    # 3. Split \r, \r\x1b, split CSI/SGR, split ghost-text + \x1b[6D
    ts = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
    ts.on_output(b"6WIND-PE1> ")
    ts.on_input(b"sh")
    ts.on_output(b"sh")
    ts.on_input(b"\t")
    ts.on_output(b"\r")
    assert ts.line_invalidated is True
    ts.on_output(b"\x1b")
    assert ts.line_invalidated is True
    ts.on_output(b"[K6WIND-PE1> show ")
    assert ts.line_invalidated is False
    assert ts.shadow_line == "show "

    tg = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
    tg.on_output(b"6WIND-PE1> ")
    tg.on_input(b"sh")
    tg.on_output(b"sh")
    tg.on_input(b"\t")
    tg.on_output(b"ow\x1b[38;5;24")
    assert tg.line_invalidated is True
    tg.on_output(b"2m ghost\x1b[39m")
    assert tg.line_invalidated is False
    tg.on_output(b"\x1b[6D")
    assert tg.shadow_line == "show"
    assert tg.cursor_pos == 4

    # 4. Split ST & SS3 before prompt + Tab resync
    t_esc = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
    t_esc.on_output(b"\x1b]0;admin@R1#\x1b")
    assert t_esc._last_prompt_prefix == ""
    t_esc.on_output(b"\\\x1b[>4;2m\x1b[6 q\x1bOP6WIND-PE1> ")
    assert t_esc._last_prompt_prefix == "6WIND-PE1> "
    t_esc.on_input(b"sh")
    t_esc.on_output(b"sh")
    t_esc.on_input(b"\t")
    t_esc.on_output(b"ow ")
    assert t_esc.shadow_line == "show "

    # 5. BEL + matching trailing character typeahead ("cat a" + "\ta" + BEL + "a" -> "cat aa")
    t_bel = LiveShadowInputTracker(protocol="ssh", os_family="linux")
    t_bel.on_output(b"user@host$ ")
    t_bel.on_input(b"cat a")
    t_bel.on_output(b"cat a")
    t_bel.on_input(b"\ta")
    t_bel.on_output(b"\x07")
    assert t_bel.line_invalidated is False
    assert t_bel.shadow_line == "cat aa"
    t_bel.on_output(b"a")
    assert t_bel.shadow_line == "cat aa"
    assert t_bel.cursor_pos == 6

    # 6. WAN partial-overlap typeahead + always_safe_replace_after_sync
    t_wan = LiveShadowInputTracker(protocol="ssh", os_family="cisco")
    t_wan.on_output(b"R1# ")
    t_wan.on_input(b"sh")
    t_wan.on_output(b"sh")
    t_wan.on_input(b"\tint")
    t_wan.on_output(b"ow i")
    assert t_wan.shadow_line == "show int"
    assert t_wan.cursor_pos == 8
    assert t_wan.build_accept_payload("show interfaces brief") == b"\x05\x15show interfaces brief"
    t_wan.apply_accepted_command("show interfaces brief")
    assert t_wan._synced_once is False
    assert t_wan.build_accept_payload("show interfaces brief status") == b" status"
    t_wan.on_input(b"\t")
    t_wan.on_output(b" ")
    assert t_wan._synced_once is True
    t_wan.reset_line()
    assert t_wan._synced_once is False
    t_wan.on_input(b"sh")
    assert t_wan.build_accept_payload("show state") == b"ow state"

    # 7. Multi-digit % output rejected vs valid Junos/zsh % prompts
    for pct in (b"\r\n50% ", b"\r\n100% ", b"\r\n99.5% ", b"\r\nProgress: 50% ", b"\r\n(50)% "):
        tp = LiveShadowInputTracker(protocol="ssh", os_family="junos")
        tp.on_output(pct)
        assert tp._last_prompt_prefix == "", f"false % prompt on {pct!r}"
    for pr in (b"\r\nroot@re0% ", b"\r\nhost% ", b"\r\n[admin@pe1 ~]% "):
        tp = LiveShadowInputTracker(protocol="ssh", os_family="junos")
        tp.on_output(pr)
        assert tp._last_prompt_prefix != "", f"missed valid % prompt on {pr!r}"

    # 8. Case B 3-chunk TCP candidate table + >1024B candidate table (same prompt preserved)
    t_tbl = LiveShadowInputTracker(protocol="ssh", os_family="cisco")
    t_tbl.on_output(b"R1#")
    t_tbl.on_input(b"sh")
    t_tbl.on_output(b"sh")
    t_tbl.on_input(b"\t")
    t_tbl.on_output(b"\r\nshow  ssh\r\n")
    assert t_tbl.line_invalidated is True
    assert t_tbl._sync_state == "tab"
    t_tbl.on_output(b"R1#")
    assert t_tbl.line_invalidated is True
    assert t_tbl._sync_state == "tab"
    t_tbl.on_output(b"sh")
    assert t_tbl.line_invalidated is False
    assert t_tbl.shadow_line == "sh"

    t_big = LiveShadowInputTracker(protocol="ssh", os_family="cisco")
    t_big.on_output(b"R1#")
    t_big.on_input(b"sh")
    t_big.on_output(b"sh")
    t_big.on_input(b"\t")
    t_big.on_output((b"cmd_" * 400) + b"\r\nR1#")
    assert t_big.line_invalidated is True
    t_big.on_output(b"sh")
    assert t_big.line_invalidated is False
    assert t_big.shadow_line == "sh"

    # 9. Cross-chunk split-LF liveness: line_invalidated=True + split ST prompt (no \n in chunk 2)
    t_rec = LiveShadowInputTracker(protocol="ssh", os_family="cisco")
    t_rec.on_output(b"R1# ")
    t_rec.on_input(b"sh\x1b[A")
    assert t_rec.line_invalidated is True
    t_rec.on_output(b"\r\n\x1b]0;admin@R1#\x1b")
    assert t_rec.line_invalidated is True
    assert t_rec._pending_recovery_lf is True
    t_rec.on_output(b"\\R1# ")
    assert t_rec.line_invalidated is False
    assert t_rec._pending_recovery_lf is False
    assert t_rec._last_prompt_prefix == "R1# "

    # 10. Active-sync different-prompt reset across split chunks (disconnect & split SGR)
    t_disc = LiveShadowInputTracker(protocol="ssh", os_family="cisco")
    t_disc.on_output(b"R1# ")
    t_disc.on_input(b"sh")
    t_disc.on_output(b"sh")
    t_disc.on_input(b"\t")
    t_disc.on_output(b"\r\nConnection closed.\r\n")
    assert t_disc._sync_state == "tab"
    assert t_disc._sync_saw_lf is True
    t_disc.on_output(b"user@jumphost:~$ ")
    assert t_disc._sync_state == "none"
    assert t_disc.line_invalidated is False
    assert t_disc._last_prompt_prefix == "user@jumphost:~$ "

    t_sgr_disc = LiveShadowInputTracker(protocol="ssh", os_family="cisco")
    t_sgr_disc.on_output(b"R1# ")
    t_sgr_disc.on_input(b"sh")
    t_sgr_disc.on_output(b"sh")
    t_sgr_disc.on_input(b"\t")
    t_sgr_disc.on_output(b"\r\n\x1b[32muser@jumphost:~$ \x1b[0")
    assert t_sgr_disc._sync_state == "tab"
    assert t_sgr_disc._sync_saw_lf is True
    t_sgr_disc.on_output(b"m")
    assert t_sgr_disc._sync_state == "none"
    assert t_sgr_disc.line_invalidated is False
    assert t_sgr_disc._last_prompt_prefix == "user@jumphost:~$ "

    # 11. Mid-line Tab with ICH
    t_mid = LiveShadowInputTracker(protocol="ssh", os_family="linux")
    t_mid.on_output(b"user@host:~$ ")
    t_mid.on_input(b"systemctl stat --no-pager")
    t_mid.on_output(b"systemctl stat --no-pager")
    t_mid.on_input(b"\x1b[11D")
    t_mid.on_output(b"\x1b[11D")
    assert t_mid.cursor_pos == 14
    t_mid.on_input(b"\t")
    t_mid.on_output(b"\x1b[2@us")
    assert t_mid.shadow_line == "systemctl status --no-pager"
    assert t_mid.cursor_pos == 16
    assert t_mid.mid_line_edited is True

    # 12. Backspace-to-empty ignorespace preservation after prior Tab resync
    t_ign = LiveShadowInputTracker(protocol="ssh", os_family="linux")
    t_ign.on_output(b"user@host$")
    t_ign.on_input(b"sh")
    t_ign.on_output(b" sh")
    t_ign.on_input(b"\t")
    t_ign.on_output(b"ow ")
    assert t_ign.shadow_line == "show "
    t_ign.on_input(b"\x7f" * 5)
    assert t_ign.shadow_line == ""
    assert t_ign._first_input_was_ws is False
    assert t_ign._synced_once is True
    t_ign.on_input(b" secret")
    assert t_ign._first_input_was_ws is True
    t_ign.on_output(b"\r\x1b[Kuser@host$ secret")
    t_ign.on_input(b"\t")
    t_ign.on_output(b" ")
    assert t_ign.shadow_line == " secret "

    # 13. Split escape sequence in on_input while "tab_settled"
    t_split_in = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
    t_split_in.on_output(b"6WIND-PE1> ")
    t_split_in.on_input(b"sh")
    t_split_in.on_output(b"sh")
    t_split_in.on_input(b"\t")
    t_split_in.on_output(b"ow ")
    assert t_split_in._sync_state == "tab_settled"
    t_split_in.on_input(b"\x1b[")
    assert t_split_in._sync_state == "tab_settled"
    t_split_in.on_input(b"9u")
    assert t_split_in._sync_state == "tab"
    t_split_in.on_output(b"\x07")
    assert t_split_in._sync_state == "tab_settled"
    t_split_in.on_input(b"\x1b[")
    t_split_in.on_input(b"D")
    assert t_split_in._sync_state == "none"
    assert t_split_in.cursor_pos == len("show ") - 1


def test_feature_b_fail_closed_counterexamples():
    # Vertical cursor jump during "tab" and "tab_settled" invalidates immediately
    for settle in (False, True):
        t = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
        t.on_output(b"6WIND-PE1> ")
        t.on_input(b"sh")
        t.on_output(b"sh")
        t.on_input(b"\t")
        if settle:
            t.on_output(b"ow ")
            assert t._sync_state == "tab_settled"
        t.on_output(b"\x1b[A")
        assert t.line_invalidated is True
        assert t.shadow_line == ""
        assert t._sync_state == "none"

    # >1024B single line without \n stays truncated & fail-closed until \n re-enters tail
    t_trunc = LiveShadowInputTracker(protocol="ssh", os_family="cisco")
    t_trunc.on_output(b"R1# ")
    t_trunc.on_input(b"sh\t")
    t_trunc.on_output(b"x" * 1200)
    assert t_trunc._raw_tail_truncated_since_prompt is True
    assert t_trunc.line_invalidated is True
    assert t_trunc.shadow_line == ""
    t_trunc.on_output(b"\r\nR1# ")
    assert t_trunc._raw_tail_truncated_since_prompt is False

    # Promptless inline tail stays fail-closed
    t_nop = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
    t_nop.on_input(b"sh\t")
    t_nop.on_output(b"ow > /tmp/out")
    assert t_nop.line_invalidated is True
    assert t_nop.shadow_line == ""

    # Wrapped promptless line, reverse-search, display-all, Password:, --More--, alt-screen, mosh
    t_wrap = LiveShadowInputTracker(protocol="ssh", os_family="linux")
    t_wrap.on_output(b"user@host$ ")
    t_wrap.on_input(b"sh\t")
    t_wrap.on_output(b"\r\nwrapped continuation without prompt")
    assert t_wrap.line_invalidated is True
    assert t_wrap.shadow_line == ""

    for bad_out in (
        b"(reverse-i-search)`sh': show state",
        b"(failed reverse-i-search)`zz': ",
        b"(bck-i-search)`sh': show state",
        b"Display all 500 possibilities? (y or n)",
        b"\r\nPassword: ",
        b"\r\n--More--",
    ):
        tb = LiveShadowInputTracker(protocol="ssh", os_family="linux")
        tb.on_output(b"user@host$ ")
        tb.on_input(b"sh\t")
        tb.on_output(bad_out)
        assert tb.shadow_line == "", f"expected empty shadow_line for {bad_out!r}"

    t_alt = LiveShadowInputTracker(protocol="ssh", os_family="linux")
    t_alt.on_output(b"user@host$ ")
    t_alt.on_input(b"sh\t")
    t_alt.on_output(b"ow ", alt_screen_active=True)
    assert t_alt.line_invalidated is True
    assert t_alt.shadow_line == ""

    t_mosh = LiveShadowInputTracker(protocol="mosh", os_family="linux")
    t_mosh.on_output(b"user@host$ ")
    t_mosh.on_input(b"sh\t")
    t_mosh.on_output(b"\x1b[2Auser@host$ show ", saw_vertical_cursor_jump=True)
    assert t_mosh.mosh_conservative_active is True
    assert t_mosh.line_invalidated is True
    assert t_mosh.shadow_line == ""

    # Up -> Tab MUST NOT resurrect permanent invalidation
    for recall in (b"\x1b[A", b"\x1b[B", b"\x1bOA", b"\x10", b"\x0e", b"\x12"):
        tu = LiveShadowInputTracker(protocol="ssh", os_family="6wind")
        tu.on_output(b"6WIND-PE1> ")
        tu.on_input(b"sh" + recall + b"\t")
        tu.on_output(b"\r\x1b[K6WIND-PE1> show ")
        assert tu.line_invalidated is True
        assert tu.shadow_line == ""

    # OSC window-title terminator \x07 (complete or split) MUST NOT spoof a BEL no-op Tab resync
    for osc_chunks in (
        (b"\x1b]0;user@host\x07",),
        (b"\x1b]0;user@host", b"\x07"),
    ):
        t_osc = LiveShadowInputTracker(protocol="ssh", os_family="linux")
        t_osc.on_output(b"user@host$ ")
        t_osc.on_input(b"cat a")
        t_osc.on_output(b"cat a")
        t_osc.on_input(b"\ta")
        for chunk in osc_chunks:
            t_osc.on_output(chunk)
        assert t_osc._sync_state == "tab"
        assert t_osc.line_invalidated is True
        assert t_osc.shadow_line == ""
        assert t_osc._synced_once is False

    # Split OSC closed by \x1b\ + literal \x07 bell MUST still fire BEL no-op restore
    t_osc_bel = LiveShadowInputTracker(protocol="ssh", os_family="linux")
    t_osc_bel.on_output(b"user@host$ ")
    t_osc_bel.on_input(b"cat a")
    t_osc_bel.on_output(b"cat a")
    t_osc_bel.on_input(b"\ta")
    t_osc_bel.on_output(b"\x1b]0;user@host\x1b")
    assert t_osc_bel._sync_state == "tab"
    t_osc_bel.on_output(b"\\\x07")
    assert t_osc_bel._sync_state == "tab_settled"
    assert t_osc_bel.line_invalidated is False
    assert t_osc_bel.shadow_line == "cat aa"

    # Split OSC closed by \x07 followed immediately by literal \x07 bell MUST still fire BEL restore
    t_osc_bel2 = LiveShadowInputTracker(protocol="ssh", os_family="linux")
    t_osc_bel2.on_output(b"user@host$ ")
    t_osc_bel2.on_input(b"cat a")
    t_osc_bel2.on_output(b"cat a")
    t_osc_bel2.on_input(b"\ta")
    t_osc_bel2.on_output(b"\x1b]0;user@host")
    assert t_osc_bel2._sync_state == "tab"
    t_osc_bel2.on_output(b"\x07\x07")
    assert t_osc_bel2._sync_state == "tab_settled"
    assert t_osc_bel2.line_invalidated is False
    assert t_osc_bel2.shadow_line == "cat aa"


# =========================================================================
# 4. Live /bin/bash PTY, Local core.py, Remote gRPC, Concurrency & AST
# =========================================================================


def test_live_bash_pty_tab_resync():
    bash_path = shutil.which("bash")
    assert bash_path is not None, "/bin/bash must be available"

    master_fd, slave_fd = pty.openpty()
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "TERM": "xterm-256color",
        "PS1": "spec41$ ",
        "HOME": "/tmp",
    }
    pid = os.fork()
    if pid == 0:
        try:
            os.close(master_fd)
            os.setsid()
            import fcntl

            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
            os.dup2(slave_fd, 0)
            os.dup2(slave_fd, 1)
            os.dup2(slave_fd, 2)
            if slave_fd > 2:
                os.close(slave_fd)
            os.execve(bash_path, [bash_path, "--norc", "--noprofile", "-i"], env)
        except BaseException:  # noqa: BLE001
            os._exit(127)

    os.close(slave_fd)
    tracker = LiveShadowInputTracker(
        protocol="local", os_family="linux", prompt_regex=r"spec41\$"
    )
    try:
        def _drain_until(needle: bytes, timeout: float = 3.0) -> bytes:
            buf = bytearray()
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                rem = max(0.01, deadline - time.monotonic())
                r, _, _ = select.select([master_fd], [], [], rem)
                if not r:
                    continue
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError as exc:
                    if exc.errno in (errno.EIO, errno.EAGAIN, errno.EWOULDBLOCK):
                        break
                    raise
                if not chunk:
                    break
                buf.extend(chunk)
                tracker.on_output(chunk)
                if needle in buf:
                    return bytes(buf)
            return bytes(buf)

        _drain_until(b"spec41$ ", timeout=3.0)
        os.write(master_fd, b"set +o history\r")
        _drain_until(b"spec41$ ", timeout=2.0)
        os.write(master_fd, b"spec41uniqcmd() { :; }\r")
        _drain_until(b"spec41$ ", timeout=2.0)

        tracker.on_input(b"spec41uniq")
        os.write(master_fd, b"spec41uniq")
        _drain_until(b"spec41uniq", timeout=2.0)
        tracker.on_input(b"\t")
        os.write(master_fd, b"\t")

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            r, _, _ = select.select([master_fd], [], [], 0.05)
            if r:
                chunk = os.read(master_fd, 4096)
                if not chunk:
                    break
                tracker.on_output(chunk)
            if not tracker.line_invalidated and tracker.shadow_line.startswith("spec41uniqcmd"):
                break

        assert tracker.line_invalidated is False
        assert tracker.shadow_line.startswith("spec41uniqcmd")
        assert tracker._synced_once is True
    finally:
        with suppress(OSError):
            os.kill(pid, signal.SIGKILL)
        with suppress(ChildProcessError, OSError):
            os.waitpid(pid, 0)
        with suppress(OSError):
            os.close(master_fd)


def test_local_core_ghost_buffer_and_remote_grpc_prompt_regex_propagation(tmp_path: Path):
    # --- Part A: core.py ghost_buffer updates hud_mux.tracker & _line_tracker ---
    n = node("pe1", "10.0.0.1")
    n.config = _MockConfig({"ai": {}, "hud_enabled": True})
    n.config.defaultdir = str(tmp_path / "local_cfg")
    Path(n.config.defaultdir).mkdir(parents=True, exist_ok=True)
    n.tags = {"os": "6wind", "prompt": "6WIND-PE1>"}
    n.protocol = "ssh"
    n.unique = "pe1"
    n.host = "10.0.0.1"
    n.mylog = io.BytesIO()
    n.incognito = False
    n.idletime = 0
    if hasattr(n, "logfile"):
        delattr(n, "logfile")

    master_fd, slave_fd = os.openpty()
    tty.setraw(slave_fd)
    tty.setraw(master_fd)
    n.child = SimpleNamespace(
        child_fd=master_fd, buffer=b"admin>6WIND-PE1> ", before=b"", after=b"", pid=22222
    )
    mux, _ = _make_mux(node_id="pe1", os_alias="6wind", protocol="ssh", prompt_regex="")
    mux.enter()

    from connpy.tunnels import LocalStream as _LocalStream

    class _Stream(_LocalStream):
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

        async def write(self, _data: bytes) -> None:
            pass

    async def _run_local() -> None:
        stream = _Stream()
        stream._q.put_nowait(b"")
        await asyncio.wait_for(
            n._async_interact_loop(stream, lambda _r, _c: None, hud_mux=mux),
            timeout=5.0,
        )

    try:
        asyncio.run(_run_local())
    finally:
        mux.leave()
        with suppress(OSError):
            os.close(master_fd)
        with suppress(OSError):
            os.close(slave_fd)

    assert mux.tracker._raw_prompt_regex == "6WIND-PE1>"
    assert mux.tracker._last_prompt_prefix == "admin>6WIND-PE1> "
    mux.tracker.on_input(b"sh")
    mux.tracker.on_output(b"sh")
    mux.tracker.on_input(b"\t")
    mux.tracker.on_output(b"ow ")
    assert mux.tracker.shadow_line == "show "

    # --- Part B: core.py _copilot_handler syncs /prompt to tracker & _completion_line_tracker ---
    n_p = node("pe1", "10.0.0.1", protocol="ssh", config=None)
    n_p.mylog = io.BytesIO(b"OLD> ")
    n_p.cmd_byte_positions = [(0, None)]
    real_lt = TerminalLineTracker(prompt_regex="OLD>", os_family="6wind", protocol="ssh")
    n_p._completion_line_tracker = real_lt
    n_p.child = MagicMock(child_fd=1)
    mux_p, _ = _make_mux(node_id="pe1", os_alias="6wind", protocol="ssh", prompt_regex="OLD>")
    mux_p.enter()

    async def _fake_run_prompt(**_kw):
        _fake_iface.session_state["prompt"] = "NEW>"
        return "silent_cancel", None, None

    _fake_iface = SimpleNamespace(
        history=[],
        session_state={"os": "6wind", "prompt": "OLD>"},
        ai_service=AIService(None),
        run_session=_fake_run_prompt,
    )
    stream_p = SimpleNamespace(
        stdin_fd=0,
        copilot_state={"os": "6wind"},
        stop_reading=lambda: None,
        start_reading=lambda: None,
        reinstall_sigwinch_and_catchup=lambda: None,
    )
    handler = n_p._build_local_copilot_handler(ai_service=AIService(None))
    with (
        patch.object(terminal_ui, "CopilotInterface", return_value=_fake_iface),
        patch("tty.setraw"),
    ):
        asyncio.run(
            asyncio.wait_for(
                handler(b"OLD> ", {"name": "pe1"}, stream_p, 1, [(0, None)], hud_mux=mux_p),
                timeout=5.0,
            )
        )
    assert mux_p.tracker._raw_prompt_regex == "NEW>"
    assert real_lt._prompt_re.pattern == "NEW>"

    # --- Part C: gRPC NodeStub Phase-1 session_meta.prompt_regex re-anchors live_tracker ---
    created_trackers: list[LiveShadowInputTracker] = []
    real_live_cls = LiveShadowInputTracker

    def _spy_live(**kw):
        inst = real_live_cls(**kw)
        created_trackers.append(inst)
        return inst

    resp_q: queue.Queue = queue.Queue()
    resp_q.put(connpy_pb2.InteractResponse(stdout_data=b"admin>6WIND-PE1> "))
    resp_q.put(
        connpy_pb2.InteractResponse(
            success=True,
            session_meta=connpy_pb2.InteractSessionMeta(
                os_alias="6wind",
                protocol="ssh",
                history_enabled=True,
                prompt_regex="6WIND-PE1>",
            ),
        )
    )
    saw_tab_ev = threading.Event()
    phase2_started_ev = threading.Event()

    def _watch_req_iter(req_iter) -> None:
        for req in req_iter:
            if req.stdin_data:
                if b"sh" in req.stdin_data:
                    resp_q.put(connpy_pb2.InteractResponse(stdout_data=b"sh"))
                if b"\t" in req.stdin_data:
                    saw_tab_ev.set()
                    resp_q.put(connpy_pb2.InteractResponse(stdout_data=b"ow "))
                    break

    def _resp_iter():
        while True:
            pkt = resp_q.get()
            if pkt is None:
                return
            yield pkt

    def _fake_interact_node(req_iter):
        threading.Thread(target=_watch_req_iter, args=(req_iter,), daemon=True).start()
        phase2_started_ev.set()
        return _resp_iter()

    stub = NodeStub(MagicMock(), "host:8048", config=_MockConfig())
    stub.stub = SimpleNamespace(interact_node=_fake_interact_node)
    stdin_r, stdin_w = os.pipe()
    stdout_r, stdout_w = os.pipe()
    drain_stop = threading.Event()

    def _drain_out() -> None:
        while not drain_stop.is_set():
            r, _, _ = select.select([stdout_r], [], [], 0.05)
            if r:
                with suppress(OSError):
                    os.read(stdout_r, 65536)

    def _feed_in() -> None:
        phase2_started_ev.wait(timeout=2.0)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if created_trackers and created_trackers[0]._last_prompt_prefix == "admin>6WIND-PE1> ":
                break
            time.sleep(0.01)
        os.write(stdin_w, b"sh\t")
        saw_tab_ev.wait(timeout=2.0)
        deadline2 = time.monotonic() + 2.0
        while time.monotonic() < deadline2:
            if created_trackers and created_trackers[0].shadow_line == "show ":
                break
            time.sleep(0.01)
        resp_q.put(None)

    t_out = threading.Thread(target=_drain_out, daemon=True)
    t_in = threading.Thread(target=_feed_in, daemon=True)
    fake_stdin = SimpleNamespace(fileno=lambda: stdin_r, isatty=lambda: True)
    fake_stdout = SimpleNamespace(fileno=lambda: stdout_w, isatty=lambda: True)
    t_out.start()
    t_in.start()
    try:
        with (
            patch.object(hud_mux, "LiveShadowInputTracker", side_effect=_spy_live),
            patch.object(hud_mux, "should_enable_hud", return_value=(True, 24, 80)),
            patch("connpy.printer.success"),
            patch("os.isatty", side_effect=lambda fd: fd in (stdin_r, stdout_w)),
            patch("fcntl.ioctl", return_value=struct.pack("HHHH", 24, 80, 0, 0)),
            patch("termios.tcgetattr", return_value=[0] * 7),
            patch("termios.tcsetattr"),
            patch("tty.setraw"),
            patch.object(sys, "stdin", fake_stdin),
            patch.object(sys, "stdout", fake_stdout),
        ):
            stub._run_interactive_session(
                unique_id="pe1",
                connection_params={
                    "name": "pe1",
                    "host": "10.0.0.1",
                    "protocol": "ssh",
                    "tags": {"os": "6wind"},
                },
            )
    finally:
        drain_stop.set()
        resp_q.put(None)
        t_in.join(timeout=1.0)
        for fd in (stdin_r, stdin_w, stdout_r, stdout_w):
            with suppress(OSError):
                os.close(fd)
        t_out.join(timeout=1.0)

    assert len(created_trackers) == 1
    assert created_trackers[0]._raw_prompt_regex == "6WIND-PE1>"
    assert created_trackers[0]._last_prompt_prefix == "admin>6WIND-PE1> "
    assert created_trackers[0].shadow_line == "show "
    assert created_trackers[0]._synced_once is True

    # --- Part D: gRPC NodeStub._handle_remote_copilot syncs /prompt to hud_mux.tracker ---
    mux_r, _ = _make_mux(node_id="pe1", os_alias="6wind", protocol="ssh", prompt_regex="OLD>")
    mux_r.enter()

    async def _fake_remote_run(**_kw):
        _fake_r_iface.session_state["prompt"] = "REMOTE-NEW>"
        return "silent_cancel", None, None

    _fake_r_iface = SimpleNamespace(
        history=[],
        session_state={"os": "6wind", "prompt": "OLD>"},
        ai_service=AIService(None),
        run_session=_fake_remote_run,
    )
    stub_r = NodeStub(MagicMock(), "host:8048", config=_MockConfig())
    pkt_r = connpy_pb2.InteractResponse(
        copilot_prompt=True,
        copilot_node_info_json='{"name": "pe1", "os": "6wind", "hud_micro_v1": true}',
    )
    with patch("tty.setraw"), patch.object(sys, "stdin", SimpleNamespace(fileno=lambda: 0)):
        stub_r._handle_remote_copilot(
            pkt_r,
            queue.Queue(),
            queue.Queue(),
            bytearray(b"OLD> "),
            lambda: None,
            lambda: None,
            [0] * 7,
            hud_mux=mux_r,
            copilot_interface=_fake_r_iface,
        )
    assert mux_r.tracker._raw_prompt_regex == "REMOTE-NEW>"
    mux_r.leave()


def test_concurrency_stress_and_hud_mux_pure_stdlib_guardrails():
    # Concurrency stress on BootstrapCache + LiveShadowInputTracker
    cache = BootstrapCache()
    mux, _ = _make_mux(node_id="pe1", os_alias="6wind", protocol="ssh")
    mux.enter()
    errors: list[BaseException] = []

    def _cache_mut() -> None:
        try:
            for i in range(100):
                cache.replace_from_bootstrap(
                    [{"command": f"show interfaces eth{i}", "cli_mode": "exec", "score": 500.0}]
                )
                cache.observe_session_command(f"systemctl status svc{i}", cli_mode="exec")
                if i % 25 == 0:
                    cache.clear()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    def _cache_read() -> None:
        try:
            for _ in range(150):
                _ = cache.match("sh int", cli_mode="exec", limit=5)
                _ = cache.match("sys stat", cli_mode="exec", limit=5)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    def _tracker_io() -> None:
        try:
            for i in range(150):
                with mux._lock:
                    mux.tracker.on_output(b"6WIND-PE1> ")
                    mux.tracker.configure(
                        prompt_regex="6WIND-PE1>" if i % 2 == 0 else "6WIND-PE1>$",
                        os_family="6wind",
                    )
                    mux.tracker.on_input(b"sh\t")
                    mux.tracker.on_output(b"ow ")
                    _ = mux.tracker.build_accept_payload("show state")
                    mux.tracker.reset_line()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=fn) for fn in (_cache_mut, _cache_read, _tracker_io)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)
        assert not t.is_alive(), "deadlock detected in SPEC-41 stress test"
    assert errors == []

    # Pure-stdlib AST + standalone import guardrail for hud_mux.py
    hud_mux_path = Path(hud_mux.__file__)
    source = hud_mux_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(hud_mux_path))
    forbidden_roots = {
        "rich",
        "prompt_toolkit",
        "grpc",
        "litellm",
        "connpy.mcp_core",
        "connpy.services",
    }
    for node_ast in ast.walk(tree):
        if isinstance(node_ast, ast.Import):
            for alias in node_ast.names:
                for forb in forbidden_roots:
                    assert alias.name != forb and not alias.name.startswith(forb + ".")
                assert not alias.name.startswith("tmp")
        elif isinstance(node_ast, ast.ImportFrom):
            mod = node_ast.module or ""
            for forb in forbidden_roots:
                assert mod != forb and not mod.startswith(forb + ".")
            assert "/tmp/" not in mod
        elif isinstance(node_ast, ast.Attribute) and node_ast.attr == "UTC":
            raise AssertionError("datetime.UTC is forbidden; use datetime.timezone.utc")
    assert "/tmp/" not in source

    # Isolated subprocess import verifies zero forbidden runtime imports
    spec_code = (
        "import importlib.util, sys\n"
        f"spec = importlib.util.spec_from_file_location('hud_mux_iso', {str(hud_mux_path)!r})\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "sys.modules['hud_mux_iso'] = mod\n"
        "spec.loader.exec_module(mod)\n"
        "for bad in ('rich', 'prompt_toolkit', 'grpc', 'litellm'):\n"
        "    assert bad not in sys.modules, f'forbidden import: {bad}'\n"
        "bc = mod.BootstrapCache()\n"
        "bc.replace_from_bootstrap([{'command': 'show interfaces brief', 'cli_mode': 'exec'}])\n"
        "assert bc.match('sh int br')[0]['command'] == 'show interfaces brief'\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", spec_code],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 0
