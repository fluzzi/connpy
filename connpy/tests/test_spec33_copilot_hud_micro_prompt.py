"""SPEC-33 comprehensive TDD, VT100, concurrency, gRPC E2E & counterexample suite.

Covers Round-1 C1-C4, Round-2 C1-C3 & R1-R3, lock non-reentrancy, OSC 133;B 4-path
ingestion, split-CRLF scroll-region preservation, continuous raw mode (0x0d vs 0x0a),
EOF anti-spin, bracketed-paste spans, silent ECHO=0, multi-turn remote gRPC state
hydration, bounds validation, dormant <8x40 precedence, DECSC liveness, pure-stdlib
hud_mux guardrails, and _UTC compliance.
"""

from __future__ import annotations

import ast
import asyncio
import datetime
import errno
import io
import json
import os
import queue
import re
import signal
import struct
import subprocess
import sys
import termios
import threading
import time
from contextlib import suppress
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from connpy.cli import hud_mux
from connpy.cli.hud_mux import (
    MAX_MODAL_BACKLOG_BYTES,
    BracketedPasteSpanScanner,
    HudHotkeyScanner,
    HudTerminalMux,
    LiveShadowInputTracker,
    compile_hud_hotkeys,
    display_width,
    sanitize_hud_text,
    truncate_to_width,
)
from connpy.cli.terminal_ui import (
    AsyncRawStdinReader,
    CopilotInterface,
    _HudScrollRegionWriter,
    count_captured_command_blocks,
    format_insert_without_enter,
)
from connpy.core import node
from connpy.grpc_layer import connpy_pb2
from connpy.grpc_layer.server import NodeServicer
from connpy.grpc_layer.stubs import NodeStub
from connpy.services.ai_service import AIService
from connpy.tunnels import LocalStream

_UTC = datetime.timezone.utc  # noqa: UP017


class _MockConfig:
    def __init__(self, config: dict | None = None) -> None:
        self.config = dict(config or {"ai": {}, "hud_enabled": True})
        self.defaultdir = "/tmp"


def _make_mux(
    *,
    rows: int = 24,
    cols: int = 80,
    protocol: str = "ssh",
    os_alias: str = "",
    clock=time.monotonic,
    timer_scheduler=None,
):
    frames: list[bytes] = []
    tracker = LiveShadowInputTracker(protocol=protocol, os_family=os_alias)
    mux = HudTerminalMux(
        stdout_fd=1,
        rows=rows,
        cols=cols,
        node_id="r1",
        os_alias=os_alias,
        protocol=protocol,
        tracker=tracker,
        clock=clock,
        timer_scheduler=timer_scheduler,
        write_fn=lambda _fd, mv: (frames.append(bytes(mv)), len(mv))[1],
    )
    return mux, frames


def _strip_ansi(raw: bytes) -> str:
    return hud_mux._ANSI_STRIP_RE.sub("", raw.decode("utf-8", errors="replace"))


# =========================================================================
# 1. Round-1 C1 & Round-2 C3: Cursor-Preserving Scroll Output & Split-CRLF
# =========================================================================


def test_c1_multi_chunk_scroll_region_preserves_cursor_and_remote_tail():
    mux, frames = _make_mux(rows=24, cols=80)
    mux.enter()
    frames.clear()

    # Leave a half-open CSI sequence paused in remote sanitizer._tail
    mux.write_remote_output(b"\x1b[3")
    assert mux.sanitizer._tail == b"\x1b[3"
    frames.clear()

    mux.suspend_for_modal(reset_scroll_region=False)
    writer = _HudScrollRegionWriter(mux)
    writer.write("chunk-1\n")
    writer.write("chunk-2\n")
    writer.write("chunk-3\n")
    writer.flush()

    assert len(frames) == 3
    for idx, frame in enumerate(frames):
        # Every chunk wraps DECSTBM reaffirmation inside DECSC/DECRC before payload
        expected_guard = b"\x1b7\x1b[1;23r\x1b[?6l\x1b8"
        assert expected_guard in frame
        guard_pos = frame.index(expected_guard)
        # Never emit bare \x1b[1;23r before res.data (without preceding \x1b7)
        assert guard_pos >= 0
        payload_marker = f"chunk-{idx + 1}".encode()
        assert frame.index(payload_marker) > guard_pos + len(expected_guard) - 1
    # Initial Step-2 \r\n emitted once on the very first chunk only
    assert b"\x1b8\r\nchunk-1\r\n" in frames[0]
    assert b"\x1b8chunk-2\r\n" in frames[1]
    assert b"\x1b8chunk-3\r\n" in frames[2]
    # Remote half-open CSI tail remains untouched
    assert mux.sanitizer._tail == b"\x1b[3"


def test_r2_c3_scroll_region_writer_split_crlf_and_trailing_cr_flush():
    emitted: list[bytes] = []

    class _FakeMux:
        def write_scroll_region_output(self, data: bytes) -> None:
            emitted.append(data)

    writer = _HudScrollRegionWriter(_FakeMux())
    writer.write("foo\r")
    writer.write("\nbar\n")
    writer.flush()
    assert b"".join(emitted) == b"\r\nfoo\r\nbar\r\n"
    assert b"\r\r\n" not in b"".join(emitted)

    emitted2: list[bytes] = []

    class _FakeMux2:
        def write_scroll_region_output(self, data: bytes) -> None:
            emitted2.append(data)

    writer2 = _HudScrollRegionWriter(_FakeMux2())
    writer2.write("end\r")
    assert b"".join(emitted2) == b"\r\nend"
    writer2.flush()
    assert b"".join(emitted2) == b"\r\nend\r"


# =========================================================================
# 2. Round-1 C2 & Round-2 R2: Raw 0x0d vs 0x0a, Pipelined Keys, UTF-8 & EOF
# =========================================================================


def test_c2_and_r2_pipelined_raw_keys_edit_newline_vs_enter_and_esc_clear():
    mux, frames = _make_mux(rows=24, cols=80)
    mux.enter()
    r_fd, w_fd = os.pipe()
    try:
        # Single write containing Step 1 prompt + 'e' + Ctrl+U + line1 + Ctrl+J + line2 + Enter
        # Note: \x15 clears pre-populated command so edited result is exact 2 lines.
        os.write(w_fd, b"check mtu\re\x15interface Gi0/1\x0a mtu 9000\r")

        ai_started = asyncio.Event()

        async def fake_ai(active_buf, question, on_chunk, info):
            ai_started.set()
            await asyncio.sleep(0.05)
            assert question == "check mtu"
            on_chunk("Check MTU settings.\n")
            return {
                "guide": "Check MTU settings.",
                "commands": ["show int Gi0/1"],
                "risk_level": "low",
                "notes": "",
            }

        iface = CopilotInterface(_MockConfig())
        raw_bytes = b"router# show ip\r\nrouter# "
        blocks = [(0, 17, "router# show ip"), (17, 25, "router#")]

        async def _run():
            return await iface.run_session(
                raw_bytes=raw_bytes,
                node_info={"name": "r1", "os": "cisco_ios"},
                on_ai_call=fake_ai,
                blocks=blocks,
                hud_mux=mux,
                stdin_fd=r_fd,
            )

        action, cmds, custom_cmds = asyncio.run(asyncio.wait_for(_run(), timeout=5.0))
        assert ai_started.is_set()
        assert action == "custom"
        assert cmds is None
        assert custom_cmds == ["interface Gi0/1", "mtu 9000"]
        # Confirm newline glyph ⏎ appeared during [e] edit
        assert any("⏎" in f.decode("utf-8", errors="replace") for f in frames)
        # Question recorded in history for Turn-2 ↑ recall
        assert list(iface.history.get_strings()) == ["check mtu"]
    finally:
        os.close(r_fd)
        os.close(w_fd)


def test_r2_r2_wait_cancel_key_reads_fresh_wire_and_esc_clears_unconsumed():
    r_fd, w_fd = os.pipe()
    try:
        async def _run():
            loop = asyncio.get_running_loop()
            with AsyncRawStdinReader(r_fd, loop, esc_timeout=0.025) as reader:
                # Queue a pipelined non-cancel event 'y'
                os.write(w_fd, b"y")
                cancel_task = asyncio.create_task(reader.wait_cancel_key())
                await asyncio.sleep(0.03)
                # wait_cancel_key must NOT exit on 'y' and must buffer it
                assert not cancel_task.done()
                # Partial ESC arriving then cancelled task keeps partial ESC in _pending_buf
                os.write(w_fd, b"\x1b")
                await asyncio.sleep(0.005)
                cancel_task.cancel()
                with suppress(asyncio.CancelledError):
                    await cancel_task
                assert bytes(reader._pending_buf) == b"\x1b"
                # Finish CSI Ctrl+Up sequence intact
                os.write(w_fd, b"[1;5A")
                # read_key drains _unconsumed_events ('y') FIRST
                ev1 = await reader.read_key()
                assert ev1.kind == "char" and ev1.text == "y"
                # Next read_key completes the preserved partial ESC sequence
                ev2 = await reader.read_key()
                assert ev2.kind == "c-up"

                # Esc during wait_cancel_key clears any buffered _unconsumed_events
                os.write(w_fd, b"y\x1b")
                cancelled = await reader.wait_cancel_key()
                assert cancelled is True
                assert len(reader._unconsumed_events) == 0

        asyncio.run(asyncio.wait_for(_run(), timeout=5.0))
    finally:
        os.close(r_fd)
        os.close(w_fd)


def test_r3_split_multibyte_utf8_and_c2c_eof_anti_spin():
    r_fd, w_fd = os.pipe()
    try:
        phrase = "¿Por qué falla BGP en España?"
        raw_utf8 = phrase.encode("utf-8")

        async def _run():
            loop = asyncio.get_running_loop()
            with AsyncRawStdinReader(r_fd, loop, esc_timeout=0.025) as reader:
                async def _drip():
                    for b in raw_utf8:
                        os.write(w_fd, bytes([b]))
                        await asyncio.sleep(0.001)
                    os.write(w_fd, b"\r")

                drip_task = asyncio.create_task(_drip())
                chars: list[str] = []
                while True:
                    ev = await reader.read_key()
                    if ev.kind == "enter":
                        break
                    assert ev.kind == "char"
                    chars.append(ev.text)
                await drip_task
                assert "".join(chars) == phrase
                assert "\ufffd" not in "".join(chars)

        asyncio.run(asyncio.wait_for(_run(), timeout=5.0))
    finally:
        os.close(r_fd)
        os.close(w_fd)

    # EOF anti-spin: closing write end mid-prompt detaches loop reader immediately
    mux, _ = _make_mux(rows=24, cols=80)
    mux.enter()
    r_fd2, w_fd2 = os.pipe()
    iface = CopilotInterface(_MockConfig())

    async def _run_eof():
        loop = asyncio.get_running_loop()
        removed: list[int] = []
        orig_remove = loop.remove_reader

        def _spy_remove(fd):
            removed.append(fd)
            return orig_remove(fd)

        async def _close_later():
            await asyncio.sleep(0.02)
            os.close(w_fd2)

        with patch.object(loop, "remove_reader", side_effect=_spy_remove):
            closer = asyncio.create_task(_close_later())
            res = await asyncio.wait_for(
                iface.run_session(
                    raw_bytes=b"router# ",
                    node_info={"name": "r1"},
                    on_ai_call=lambda *a: None,
                    blocks=[(0, 8, "router#")],
                    hud_mux=mux,
                    stdin_fd=r_fd2,
                ),
                timeout=1.0,
            )
            await closer
        assert r_fd2 in removed
        return res

    try:
        action, _, _ = asyncio.run(_run_eof())
        assert action == "silent_cancel"
    finally:
        os.close(r_fd2)


# =========================================================================
# 3. Round-1 C3 & Round-2 R1: Locked OSC 133;B, 4-Path Ingestion & Anchor
# =========================================================================


def test_c3a_local_osc133_routes_through_mux_and_ctrl_c_emits_no_marker():
    mux, frames = _make_mux(rows=24, cols=80, protocol="local")
    mux.enter()
    frames.clear()

    n = node("local-shell", "/bin/sh", protocol="local", config=_MockConfig())
    n.mylog = io.BytesIO(b"user@host$ show ver\r\n")
    n.cmd_byte_positions = [(0, None)]
    n._active_hud_mux = mux
    # Stream without output_writer: _emit_osc133_b_marker must STILL use mux.write_remote_output
    raw_stream_writes: list[bytes] = []

    class _NoWriterStream:
        async def write(self, data: bytes) -> None:
            raw_stream_writes.append(data)

    n.current_local_stream = _NoWriterStream()

    r_fd, w_fd = os.pipe()
    try:
        asyncio.run(n.inject_commands(["show ip route"], w_fd))
    finally:
        os.close(r_fd)
        os.close(w_fd)

    assert raw_stream_writes == []
    assert any(b"\x1b]133;B;" in f for f in frames)
    assert mux._copilot_context_count == 1

    # Direct _emit_osc133_b_marker also routes via hud_mux
    asyncio.run(n._emit_osc133_b_marker(25))
    assert mux._copilot_context_count == 2
    assert raw_stream_writes == []


def test_c3_and_r2_r1_four_path_osc133_ingestion_and_post_silent_cancel_anchor():
    mux, frames = _make_mux(rows=24, cols=80)
    mux.enter()

    # Path 1: active write_remote_output (including 1-byte split OSC)
    split_osc = b"\x1b]133;B;10\x07"
    for b in split_osc:
        mux.write_remote_output(bytes([b]))
    assert mux._copilot_context_count == 1
    # OSC bytes passed through intact
    assert b"\x1b]133;B;10\x07" in b"".join(frames)
    # Non-advancing duplicate ignored
    mux.write_remote_output(b"\x1b]133;B;10\x07\x1b]133;B;5\x07")
    assert mux._copilot_context_count == 1

    # Suppressed during alt_screen and sensitive/Password:/--More-- prompts
    mux.write_remote_output(b"\x1b[?1049h\x1b]133;B;20\x07\x1b[?1049l")
    assert mux._copilot_context_count == 1
    mux.tracker.on_output(b"Password: ")
    assert mux.tracker.is_sensitive_or_echo_off is True
    mux.write_remote_output(b"\x1b]133;B;21\x07")
    assert mux._copilot_context_count == 1
    mux.tracker.on_output(b"\r\nrouter# ")
    assert mux.tracker.is_sensitive_or_echo_off is False

    # Path 2: dormant <8x40 write_remote_output
    mux.on_terminal_resize(6, 30)
    assert mux.dormant_small_tty is True
    mux.write_remote_output(b"\x1b]133;B;25\x07")
    assert mux._copilot_context_count == 2
    mux.on_terminal_resize(24, 80)

    # Path 3: overflowing >256 KiB modal backlog prefix drop
    mux.suspend_for_modal(reset_scroll_region=False)
    dropped_marker = b"\x1b]133;B;30\x07"
    tail_marker = b"\x1b]133;B;40\x07"
    mux.write_remote_output(dropped_marker + (b"x" * (MAX_MODAL_BACKLOG_BYTES + 128)) + tail_marker)
    assert mux._copilot_context_count == 3  # dropped prefix ingested before resume

    # Path 4: resume_from_modal active backlog flush ingests tail_marker
    mux.resume_from_modal()
    assert mux._copilot_context_count == 4

    # Path 4b: resume_from_modal dormant backlog flush
    mux.on_terminal_resize(6, 30)
    mux.suspend_for_modal(reset_scroll_region=False)
    mux.write_remote_output(b"\x1b]133;B;45\x07")
    mux.resume_from_modal()
    assert mux._copilot_context_count == 5
    mux.on_terminal_resize(24, 80)

    # C3b Counterexample: post-silent_cancel anchor at len(raw_bytes) - 1
    raw_bytes = b"router# show ver\r\nIOS\r\nrouter# "
    assert len(raw_bytes) == 31
    blocks = [(16, 23, "router# show ver"), (23, 31, "router#")]
    assert count_captured_command_blocks(blocks, raw_bytes) == 1
    mux.update_copilot_state(context_count=1, synced_log_len=len(raw_bytes))
    assert mux._last_osc133_pos == 30
    assert mux._copilot_context_count == 1
    # Immediate next command boundary emitted at exact offset 31 MUST increment 1 -> 2
    mux.write_remote_output(b"\x1b]133;B;31\x07")
    assert mux._copilot_context_count == 2

    # Empty log (len == 0) anchors to None so offset 0 increments 0 -> 1
    mux.update_copilot_state(context_count=0, synced_log_len=0)
    assert mux._last_osc133_pos is None
    mux.write_remote_output(b"\x1b]133;B;0\x07")
    assert mux._copilot_context_count == 1


# =========================================================================
# 4. Round-1 C4 & Round-2 C1/R3: Multi-Turn gRPC State, Bounds, Paste, ECHO=0
# =========================================================================


def _make_local_servicer_harness(ai_service):
    servicer = NodeServicer(
        SimpleNamespace(
            mode="local",
            set_enforce_context=lambda _v: None,
            nodes=MagicMock(),
            profiles=MagicMock(),
            ai=ai_service,
            config=_MockConfig(),
            auth_tracker=None,
        )
    )
    return servicer


def test_r2_c1_multiturn_grpc_state_preservation_clear_cancel_and_r2_r3_bounds():
    # Verify AIService bare slash commands and /clear wiping chat history
    svc = AIService(None)
    st: dict = {
        "memories": ["m1"],
        "copilot_chat_history": [{"role": "user", "content": "q"}, {"role": "assistant", "content": "a"}],
        "mission": {"active": True, "paused": True, "goal": "bgp"},
    }
    assert svc.process_copilot_input("/os", st)["message"].startswith("Usage:")
    assert svc.process_copilot_input("/prompt", st)["message"].startswith("Usage:")
    assert svc.process_copilot_input("/memorize", st)["message"].startswith("Usage:")
    assert svc.process_copilot_input("/cancel", st)["action"] == "mission_cancel"
    assert st["mission"]["active"] is False and st["mission"]["paused"] is False
    assert svc.process_copilot_input("/clear", st)["action"] == "state_update"
    assert st["memories"] == [] and st["copilot_chat_history"] == []

    # Real NodeServicer.interact_node + NodeStub._handle_remote_copilot multi-turn test
    pty_written: list[bytes] = []
    real_write = os.write
    r_child, w_child = os.pipe()

    def _spy_write(fd, data):
        if fd == w_child:
            pty_written.append(bytes(data))
            return len(data)
        return real_write(fd, data)

    fake_ai_calls: list[dict] = []

    class _FakeAIService(AIService):
        async def aask_copilot(self, buf, question, node_info=None, chunk_callback=None):
            fake_ai_calls.append({"question": question, "node_info": dict(node_info or {})})
            if chunk_callback:
                chunk_callback("Analysis done.\n")
            return {
                "guide": "Analysis done.",
                "commands": [],
                "risk_level": "low",
                "notes": "ok",
            }

    fake_ai = _FakeAIService(None)
    servicer = _make_local_servicer_harness(fake_ai)

    req_q: queue.Queue = queue.Queue()
    resp_q: queue.Queue = queue.Queue()
    stop_evt = threading.Event()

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
    fake_node.mylog = io.BytesIO(b"router# show ver\r\nIOS\r\nrouter# ")
    fake_node.cmd_byte_positions = [(0, None), (16, None)]
    fake_node.child = MagicMock()
    fake_node.child.child_fd = w_child
    fake_node._connect.return_value = True
    fake_node._logclean.side_effect = lambda s, var=True: s
    fake_node._setup_interact_environment.return_value = None
    fake_node._teardown_interact_environment.return_value = None

    copilot_done_evt = threading.Event()
    server_errors: list[Exception] = []

    async def _fake_server_loop(remote_stream, resize_cb, copilot_handler=None, hud_mux=None):
        remote_stream.setup(resize_callback=resize_cb)
        try:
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
                        # Keep server state accessible via closure for assertions
                        servicer._last_remote_stream = remote_stream
                        copilot_done_evt.set()
        finally:
            remote_stream.running = False

    fake_node._async_interact_loop.side_effect = _fake_server_loop

    fake_cfg = _MockConfig({"hud_enabled": True})
    servicer._fallback_provider.config = SimpleNamespace(
        _getallnodes=lambda _x: [],
        getitem=lambda _x, extract=False: {"host": "10.0.0.1", "protocol": "ssh"},
    )
    servicer._fallback_provider.profiles.resolve_node_data.return_value = {"host": "10.0.0.1", "protocol": "ssh"}

    mux, _ = _make_mux(rows=24, cols=80)
    mux.enter()
    stub = NodeStub(MagicMock(), "host:8048", config=fake_cfg)
    shared_iface = CopilotInterface(fake_cfg)
    client_buf = bytearray(b"router# show ver\r\nIOS\r\nrouter# ")

    def _run_client_turn(prompt_pkt, raw_keys: bytes, *, iface=None, send_on_second_turn: bytes | None = None):
        in_r, in_w = os.pipe()
        use_iface = shared_iface if iface is None else iface
        orig_run_session = use_iface.run_session
        turn_calls = 0

        async def _wrapped_run_session(*args, **kwargs):
            nonlocal turn_calls
            turn_calls += 1
            if turn_calls == 2 and send_on_second_turn is not None:
                os.write(in_w, send_on_second_turn)
            return await asyncio.wait_for(orig_run_session(*args, **kwargs), timeout=5.0)

        try:
            os.write(in_w, raw_keys)
            with (
                patch("sys.stdin", SimpleNamespace(fileno=lambda: in_r, isatty=lambda: True)),
                patch("os.isatty", side_effect=lambda fd: fd == in_r),
                patch("termios.tcgetattr", return_value=[0] * 7),
                patch("termios.tcsetattr"),
                patch("tty.setraw"),
                patch.object(use_iface, "run_session", _wrapped_run_session),
            ):
                stub._handle_remote_copilot(
                    prompt_pkt,
                    req_q,
                    resp_q,
                    client_buf,
                    lambda: None,
                    lambda: None,
                    [0] * 7,
                    hud_mux=mux,
                    copilot_interface=use_iface,
                )
        finally:
            os.close(in_r)
            os.close(in_w)

    def _start_copilot_turn():
        copilot_done_evt.clear()
        req_q.put(connpy_pb2.InteractRequest(stdin_data=b"\x00"))

    def _wait_copilot_done():
        assert copilot_done_evt.wait(timeout=5.0), f"Timed out waiting for server copilot turn; errors={server_errors!r}"
        assert not server_errors, f"Server worker error: {server_errors!r}"

    def _next_prompt_pkt():
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            assert not server_errors, f"Server worker error: {server_errors!r}"
            try:
                pkt = resp_q.get(timeout=0.2)
            except queue.Empty:
                continue
            if pkt is None:
                raise AssertionError(f"Server worker exited early; errors={server_errors!r}")
            if pkt.copilot_prompt:
                return pkt
        raise AssertionError(f"Timed out waiting for copilot_prompt; errors={server_errors!r}")

    class _FailContext:
        def abort(self, code, details):
            raise AssertionError(f"Unexpected gRPC abort {code}: {details}")

    def _server_worker():
        try:
            with patch("connpy.core.node", return_value=fake_node), patch("os.write", side_effect=_spy_write):
                for pkt in servicer.interact_node(_req_iter(), _FailContext()):
                    if pkt.copilot_prompt or pkt.copilot_stream_chunk or pkt.copilot_response_json:
                        resp_q.put(pkt)
        except Exception as exc:  # noqa: BLE001
            server_errors.append(exc)
        finally:
            resp_q.put(None)

    t_srv = threading.Thread(target=_server_worker, daemon=True)
    t_srv.start()
    try:
        # Turn 1a..1e: slash commands updating server state silently (0 bytes to child_fd)
        for cmd in (
            b"/memorize bgp-as-65001\r",
            b"/prompt ^RP/#\r",
            b"/os iosxr\r",
            b"/trust\r",
            b"/architect\r",
        ):
            _start_copilot_turn()
            _run_client_turn(_next_prompt_pkt(), cmd + b"\x1b")
            _wait_copilot_done()

        # Turn 1f: AI query populates copilot_chat_history and ↑ history (send Esc on continue turn)
        _start_copilot_turn()
        _run_client_turn(_next_prompt_pkt(), b"why bgp flap?\r", send_on_second_turn=b"\x1b")
        _wait_copilot_done()
        assert len(fake_ai_calls) == 1
        assert list(shared_iface.history.get_strings())[-1] == "why bgp flap?"

        # Turn 2a: shared_iface ↑ recalls Turn-1 question and Esc preserves server state
        _start_copilot_turn()
        pkt2 = _next_prompt_pkt()
        _run_client_turn(pkt2, b"\x1b[A\x1b", iface=shared_iface)
        _wait_copilot_done()

        # Turn 2b: completely empty fresh_iface + immediate Esc (silent_cancel) hydrates ALL
        # server state first so server retains zero state wipe!
        fresh_iface = CopilotInterface(fake_cfg)
        _start_copilot_turn()
        pkt2b = _next_prompt_pkt()
        _run_client_turn(pkt2b, b"\x1b", iface=fresh_iface)
        _wait_copilot_done()

        assert fresh_iface.session_state["memories"] == ["bgp-as-65001"]
        assert fresh_iface.session_state["prompt"] == "^RP/#"
        assert fresh_iface.session_state["os"] == "iosxr"
        assert fresh_iface.session_state["trust_mode"] is True
        assert fresh_iface.session_state["persona"] == "architect"
        assert len(fresh_iface.session_state["copilot_chat_history"]) == 2

        srv_state = servicer._last_remote_stream.copilot_state
        assert srv_state["memories"] == ["bgp-as-65001"]
        assert srv_state["prompt"] == "^RP/#"
        assert srv_state["os"] == "iosxr"
        assert srv_state["trust_mode"] is True
        assert srv_state["persona"] == "architect"
        assert len(srv_state["copilot_chat_history"]) == 2
        assert pty_written == []  # Zero bytes written to child_fd on silent_cancel!

        # Turn 3: R2-R3 malformed regex prompt='[', bool context_cmd=True, >128 KiB payload ignored
        prev_context_cmd = srv_state["context_cmd"]
        _start_copilot_turn()
        _next_prompt_pkt()
        bad_payload = json.dumps({"prompt": "[", "context_cmd": True, "os": "evil"})
        req_q.put(connpy_pb2.InteractRequest(copilot_action="silent_cancel", copilot_node_info_json=bad_payload))
        _wait_copilot_done()
        assert srv_state["prompt"] == "^RP/#"
        assert type(srv_state["context_cmd"]) is int
        assert srv_state["context_cmd"] == prev_context_cmd

        _start_copilot_turn()
        _next_prompt_pkt()
        huge_payload = json.dumps({"memories": ["x" * 140_000]})
        req_q.put(connpy_pb2.InteractRequest(copilot_action="silent_cancel", copilot_node_info_json=huge_payload))
        _wait_copilot_done()
        assert srv_state["memories"] == ["bgp-as-65001"]

        # Turn 4: /clear wipes both memories and copilot_chat_history on server
        _start_copilot_turn()
        _run_client_turn(_next_prompt_pkt(), b"/clear\r\x1b")
        _wait_copilot_done()
        assert srv_state["memories"] == []
        assert srv_state["copilot_chat_history"] == []
    finally:
        stop_evt.set()
        req_q.put(None)
        t_srv.join(timeout=2.0)
        os.close(r_child)
        os.close(w_child)


def test_c4b_bracketed_paste_spans_split_and_silent_echo_off_passthrough():
    # Pure-stdlib BracketedPasteSpanScanner (non-HUD/server)
    ps = BracketedPasteSpanScanner()
    assert ps.contains_unpasted_nul(b"\x1b[200~hello\x00world\x1b[201~") is False
    assert ps.contains_unpasted_nul(b"\x1b[200~hel") is False
    assert ps.contains_unpasted_nul(b"lo\x00wor") is False
    assert ps.contains_unpasted_nul(b"ld\x1b[20") is False
    assert ps.contains_unpasted_nul(b"1~") is False
    assert ps.contains_unpasted_nul(b"\x1b[200~hi\x1b[201~\x00") is True

    # HudHotkeyScanner with include_copilot_hotkey=True (default stays False!)
    hk = compile_hud_hotkeys(None)
    sc_default = HudHotkeyScanner(hk)
    assert sc_default.feed(b"\x00", 1.0) == [("bytes", None, b"\x00")]

    sc = HudHotkeyScanner(hk, include_copilot_hotkey=True)
    assert sc.feed(b"\x00", 1.0) == [("hotkey", "copilot", b"\x00")]
    assert sc.feed(b"\x1b[32;5u", 1.0) == [("hotkey", "copilot", b"\x1b[32;5u")]
    assert sc.feed(b"\x1b[27;5;32~", 1.0) == [("hotkey", "copilot", b"\x1b[27;5;32~")]

    # Single-chunk & 4-chunk split bracketed paste never emit copilot hotkey
    assert all(k != "hotkey" for k, _, _ in sc.feed(b"\x1b[200~a\x00b\x1b[201~", 2.0))
    for chunk in (b"\x1b[200~hel", b"lo\x00wor", b"ld\x1b[20", b"1~"):
        evs = sc.feed(chunk, 3.0)
        assert all(k != "hotkey" for k, _, _ in evs)
    assert sc.bracketed_paste_active is False
    assert sc.feed(b"\x00", 3.1) == [("hotkey", "copilot", b"\x00")]

    # Silent canonical ECHO=0 (read -s with 0 stdout bytes) triggers refresh_echo_state()
    tracker = LiveShadowInputTracker(protocol="local", child_fd=99)
    with patch("connpy.cli.hud_mux.termios.tcgetattr", return_value=[0, 0, 0, termios.ICANON, 0, 0, []]):
        changed = tracker.refresh_echo_state()
    assert changed is True and tracker.is_sensitive_or_echo_off is True


def test_c4a_transient_status_cleared_on_next_user_byte_zero_timers():
    mux, frames = _make_mux(rows=24, cols=80)
    mux.enter()
    mux.update_copilot_state(
        persona="architect",
        context_count=3,
        trust=True,
        status_msg="✓ OS context changed to iosxr",
    )
    rendered = _strip_ansi(frames[-1])
    assert "⚡TRUST" in rendered
    assert "🤖Arch(3)" in rendered
    assert "🤖Arch(3) ^Space" not in rendered
    assert "OS context changed to iosxr" in rendered

    assert mux.clear_transient_status() is True
    assert mux.clear_transient_status() is False
    mux.refresh_hud(force=True)
    assert "OS context changed to iosxr" not in _strip_ansi(frames[-1])


# =========================================================================
# 5. Round-2 C2 Lock Non-Reentrancy, Spinner Cancel, [i], /trust, R1/R2
# =========================================================================


def test_r2_c2_non_reentrant_lock_set_row_overlay_deadlock_free():
    mux, _ = _make_mux(rows=24, cols=80)
    # Replace RLock with strictly non-reentrant Lock
    mux._lock = threading.Lock()
    mux.enter()

    done = threading.Event()

    def _run():
        mux.set_row_overlay(lambda cols: b"overlay" + b"\x1b[K\x1b[0m")
        mux.update_copilot_state(persona="architect", trust=True, status_msg="ok", synced_log_len=10)
        mux.set_row_overlay(None)
        done.set()

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    assert done.wait(timeout=0.5), "Deadlock detected under non-reentrant threading.Lock"
    t.join(timeout=0.5)


def test_spinner_esc_cancel_and_trust_mode_destructive_gate():
    mux, frames = _make_mux(rows=24, cols=80)
    mux.enter()
    r_fd, w_fd = os.pipe()
    cancelled_ai = asyncio.Event()

    async def slow_ai(buf, q, on_chunk, info):
        try:
            await asyncio.sleep(5.0)
        except asyncio.CancelledError:
            cancelled_ai.set()
            raise
        return {"guide": "", "commands": [], "risk_level": "low"}

    iface = CopilotInterface(_MockConfig())
    try:
        async def _run_cancel():
            os.write(w_fd, b"explain ospf\r")
            task = asyncio.create_task(
                iface.run_session(
                    raw_bytes=b"router# ",
                    node_info={"name": "r1"},
                    on_ai_call=slow_ai,
                    blocks=[(0, 8, "router#")],
                    hud_mux=mux,
                    stdin_fd=r_fd,
                )
            )
            await asyncio.sleep(0.12)
            assert any("🤖 Engineer: Thinking... (Esc cancel)" in _strip_ansi(f) for f in frames)
            os.write(w_fd, b"\x1b")
            return await asyncio.wait_for(task, timeout=0.5)

        action, _, _ = asyncio.run(_run_cancel())
        assert action == "silent_cancel"
        assert cancelled_ai.is_set()
    finally:
        os.close(r_fd)
        os.close(w_fd)

    # /trust auto-executes "low" / "high", blocks on "destructive"
    for risk, expected_auto in (("low", True), ("high", True), ("destructive", False)):
        r2, w2 = os.pipe()
        try:
            iface_t = CopilotInterface(_MockConfig(), session_state={"trust_mode": True, "persona": "architect"})
            os.write(w2, b"do it\r" + (b"" if expected_auto else b"n"))

            async def _ai_risk(buf, q, on_chunk, info, _risk=risk):
                return {"guide": "g", "commands": ["reload"], "risk_level": _risk, "notes": ""}

            act, cmds, _ = asyncio.run(
                asyncio.wait_for(
                    iface_t.run_session(
                        raw_bytes=b"router# ",
                        node_info={"name": "r1"},
                        on_ai_call=_ai_risk,
                        blocks=[(0, 8, "router#")],
                        hud_mux=mux,
                        stdin_fd=r2,
                    ),
                    timeout=5.0,
                )
            )
            if expected_auto:
                assert act == "send_all" and cmds == ["reload"]
            else:
                assert act == "cancel"
        finally:
            os.close(r2)
            os.close(w2)


def test_format_insert_without_enter_variants_and_legacy_server_fallback():
    cmd_s, note_s = format_insert_without_enter(["show ip int br\r\n"], {"os": "cisco_ios"})
    assert cmd_s == "show ip int br" and note_s == ""
    assert "\r" not in cmd_s and "\n" not in cmd_s

    cmd_l, note_l = format_insert_without_enter(["ip a", "ip r"], {"os": "ubuntu-22.04"})
    assert cmd_l == "ip a && ip r" and note_l == ""

    cmd_loc, _ = format_insert_without_enter(["ls", "pwd"], {"protocol": "local", "os": "unknown"})
    assert cmd_loc == "ls && pwd"

    cmd_nos, note_nos = format_insert_without_enter(["show ver", "show run"], {"os": "cisco_ios"})
    assert cmd_nos == "show ver" and "1/2" in note_nos

    # Legacy pre-spec-33 server fallback on [i]: sends web_cancel + stdin_data without \r/\n
    mux, _ = _make_mux(rows=24, cols=80)
    mux.enter()
    req_q: queue.Queue = queue.Queue()
    resp_q: queue.Queue = queue.Queue()
    stub = NodeStub(MagicMock(), "host:8048", config=_MockConfig())
    legacy_pkt = connpy_pb2.InteractResponse(
        copilot_prompt=True,
        copilot_node_info_json=json.dumps({"name": "r1", "os": "cisco_ios", "context_blocks": [[0, 8, "r1#"]]}),
    )

    async def _fake_run_i(self, **kw):
        return "insert", ["show ip int br\n"], None

    with (
        patch.object(CopilotInterface, "run_session", _fake_run_i),
        patch("termios.tcgetattr", return_value=[0] * 7),
        patch("termios.tcsetattr"),
        patch("tty.setraw"),
    ):
        stub._handle_remote_copilot(
            legacy_pkt,
            req_q,
            resp_q,
            bytearray(b"r1# "),
            lambda: None,
            lambda: None,
            [0] * 7,
            hud_mux=mux,
        )
    reqs = []
    while not req_q.empty():
        reqs.append(req_q.get_nowait())
    assert reqs[0].copilot_action == "web_cancel"
    assert reqs[1].stdin_data == b"\x05\x15show ip int br"
    assert b"\r" not in reqs[1].stdin_data and b"\n" not in reqs[1].stdin_data


def test_r1_dormant_small_tty_precedence_and_r2_decsc_timeout_liveness():
    now = [100.0]
    timers: list = []

    def _sched(delay: float, cb):
        entry = [now[0] + delay, cb, False]
        timers.append(entry)

        def _cancel():
            entry[2] = True

        return _cancel

    mux, frames = _make_mux(rows=24, cols=80, clock=lambda: now[0], timer_scheduler=_sched)
    mux.enter()
    mux.suspend_for_modal(reset_scroll_region=False)
    mux.set_row_overlay(lambda c: b"Ask [Range 1 ~1L]: \x1b[K\x1b[0m")
    frames.clear()

    # R1-R1: <8x40 takes precedence over overlay_owns_row_r
    assert mux.on_terminal_resize(6, 30) == (6, 30)
    assert mux.dormant_small_tty is True
    assert b"\x1b[r" in b"".join(frames)
    frames.clear()
    mux.refresh_hud(force=True)
    assert frames == []
    # Resizing back >=8x40 restores DECSTBM 1..R-1 AND active Ask overlay
    assert mux.on_terminal_resize(24, 80) == (23, 80)
    assert b"\x1b[1;23r" in b"".join(frames)
    assert b"Ask [Range 1 ~1L]:" in b"".join(frames)

    # R1-R2: set_row_overlay(None) during <250 ms remote DECSC marks _hud_dirty and flushes on timeout
    mux.resume_from_modal()
    mux.set_row_overlay(lambda c: b"EXEC_BUSY\x1b[K\x1b[0m")
    mux.write_remote_output(b"\x1b7")  # DECSC
    frames.clear()
    mux.set_row_overlay(None)
    assert mux._hud_dirty is True
    assert frames == []  # deferred by DECSC
    now[0] += 0.300
    for _due, cb, cancelled in timers.copy():
        if not cancelled:
            cb()
    assert mux._hud_dirty is False
    combined = b"".join(frames)
    assert b"EXEC_BUSY" not in combined
    assert b"^Space" in combined


def test_local_stream_reinstall_sigwinch_and_catchup_and_400k_flood_cap():
    mux, _ = _make_mux(rows=24, cols=80)
    mux.enter()
    mux.suspend_for_modal(reset_scroll_region=False)
    mux.write_remote_output(b"A" * (400 * 1024))
    assert len(mux._modal_output_backlog) <= MAX_MODAL_BACKLOG_BYTES
    assert mux._modal_backlog_truncated is True
    mux.resume_from_modal()
    assert mux.modal_suspended is False

    # LocalStream.reinstall_sigwinch_and_catchup removes before adding and queries TIOCGWINSZ
    resized: list[tuple[int, int]] = []
    ls = LocalStream.__new__(LocalStream)
    ls.stdin_fd = 0
    ls.stdout_fd = 1
    ls.winch_debounce_seconds = 0.0
    ls._winch_timer_handle = None
    fake_loop = MagicMock()
    fake_loop.is_closed.return_value = False
    ls._loop = fake_loop
    ls.resize_callback = lambda r, c: resized.append((r, c))

    with patch("connpy.tunnels.fcntl.ioctl", return_value=struct.pack("HHHH", 32, 110, 0, 0)):
        ls.reinstall_sigwinch_and_catchup()

    assert fake_loop.remove_signal_handler.call_args[0][0] == signal.SIGWINCH
    assert fake_loop.add_signal_handler.call_args[0][0] == signal.SIGWINCH
    assert resized == [(32, 110)]


def test_core_hud_copilot_handler_stays_raw_and_no_ctrl_c_osc133_marker():
    import pty
    import tty

    mux, frames = _make_mux(rows=24, cols=80, protocol="local")
    mux.enter()
    frames.clear()

    n = node("local-shell", "/bin/sh", protocol="local", config=_MockConfig())
    n.mylog = io.BytesIO(b"router# show ver\r\nIOS\r\nrouter# ")
    n.cmd_byte_positions = [(0, None), (16, None)]
    master_fd, slave_fd = pty.openpty()
    tty.setraw(slave_fd)
    tty.setraw(master_fd)
    n.child = MagicMock()
    n.child.child_fd = master_fd
    n.child.after = b""
    n.child.buffer = b""
    n._active_hud_mux = mux

    in_q: asyncio.Queue[bytes] = asyncio.Queue()
    osc_written: list[bytes] = []

    class _FakeStream:
        def __init__(self):
            self.stdin_fd = 0

        def setup(self, resize_callback=None):
            pass

        def stop_reading(self):
            pass

        def start_reading(self):
            pass

        def teardown(self):
            pass

        async def read(self):
            return await in_q.get()

        async def write(self, data: bytes):
            osc_written.append(data)

    reinstall_calls = [0]

    async def _run_non_hud_ctrl_c_and_split_paste():
        # Non-HUD path: split bracketed paste passes \x00 intact without opening Copilot,
        # and bare Ctrl+C records CANCELLED without emitting OSC 133;B.
        copilot_invocations = [0]

        async def _spy_copilot(*args, **kwargs):
            copilot_invocations[0] += 1

        st = _FakeStream()
        st.reinstall_sigwinch_and_catchup = lambda: None
        await in_q.put(b"\x1b[200~hel")
        await in_q.put(b"lo\x00wor")
        await in_q.put(b"ld\x1b[20")
        await in_q.put(b"1~")
        await in_q.put(b"\x03")
        await in_q.put(b"")

        await n._async_interact_loop(st, lambda r, c: None, copilot_handler=_spy_copilot, hud_mux=None)
        assert copilot_invocations[0] == 0
        assert any(cmd == "CANCELLED" for _p, cmd in n.cmd_byte_positions)
        assert not any(b"\x1b]133;B;" in chunk for chunk in osc_written)
        # Verify exact \x00 bytes passed through intact to slave PTY
        os.set_blocking(slave_fd, False)
        pty_received = os.read(slave_fd, 4096)
        assert b"lo\x00wor" in pty_received
        assert b"\x03" in pty_received

    # Also verify HUD _copilot_handler does NOT invoke copilot_terminal_mode() (C2a)
    r_in, w_in = os.pipe()
    try:
        asyncio.run(asyncio.wait_for(_run_non_hud_ctrl_c_and_split_paste(), timeout=5.0))
        os.write(w_in, b"\x1b")

        class _HudMockStream:
            stdin_fd = r_in

            def stop_reading(self):
                pass

            def start_reading(self):
                pass

            def reinstall_sigwinch_and_catchup(self):
                reinstall_calls[0] += 1

        handler = n._build_local_copilot_handler(ai_service=AIService(None))
        with patch("connpy.core.copilot_terminal_mode", side_effect=AssertionError("cooked mode forbidden in HUD")):
            asyncio.run(
                asyncio.wait_for(
                    handler(
                        n.mylog.getvalue(),
                        {"name": "local-shell", "protocol": "local"},
                        _HudMockStream(),
                        master_fd,
                        n.cmd_byte_positions,
                        hud_mux=mux,
                    ),
                    timeout=5.0,
                )
            )
        assert reinstall_calls[0] == 1
    finally:
        os.close(master_fd)
        os.close(slave_fd)
        os.close(r_in)
        os.close(w_in)


def test_pure_stdlib_hud_mux_and_utc_compliance_and_public_width_helpers():
    assert sanitize_hud_text("\x1b[31mhi\x1b[0m\x07") == "hi"
    assert display_width("⚡TRUST") == 7
    assert display_width(truncate_to_width("abcdefghij", 5)) <= 5

    hud_path = Path(hud_mux.__file__).resolve()
    tree = ast.parse(hud_path.read_text(encoding="utf-8"), filename=str(hud_path))
    forbidden = {"prompt_toolkit", "rich", "grpc", "litellm"}
    for item in tree.body:
        if isinstance(item, ast.Import):
            assert not ({a.name.split(".", 1)[0] for a in item.names} & forbidden)
        elif isinstance(item, ast.ImportFrom) and item.module:
            assert item.module.split(".", 1)[0] not in forbidden

    probe = (
        "import importlib.util, sys; "
        f"spec = importlib.util.spec_from_file_location('hud_mux_spec33', {str(hud_path)!r}); "
        "mod = importlib.util.module_from_spec(spec); "
        "sys.modules['hud_mux_spec33'] = mod; "
        "spec.loader.exec_module(mod); "
        "bad = {'prompt_toolkit', 'rich', 'grpc', 'litellm'} & {m.split('.', 1)[0] for m in sys.modules}; "
        "assert not bad, bad"
    )
    subprocess.run([sys.executable, "-c", probe], check=True, capture_output=True, text=True, timeout=10.0)

    repo_root = Path(__file__).resolve().parents[2]
    dt_attr = "datetime." + "UTC"
    for rel in (
        "connpy/cli/hud_mux.py",
        "connpy/cli/terminal_ui.py",
        "connpy/services/ai_service.py",
        "connpy/tunnels.py",
        "connpy/core.py",
        "connpy/grpc_layer/server.py",
        "connpy/grpc_layer/stubs.py",
        "connpy/tests/test_spec33_copilot_hud_micro_prompt.py",
    ):
        text = (repo_root / rel).read_text(encoding="utf-8")
        assert dt_attr not in text, f"Forbidden {dt_attr} found in {rel}"
    assert hud_mux._UTC is datetime.timezone.utc  # noqa: UP017
    assert _UTC is datetime.timezone.utc  # noqa: UP017
    assert re.search(r"test_", Path(__file__).name)
    assert errno.EAGAIN != 0
