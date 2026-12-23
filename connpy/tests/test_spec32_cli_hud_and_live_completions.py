"""SPEC-32 comprehensive TDD, concurrency, VT100, NodeStub, CLI, TLS gRPC & counterexample suite."""

from __future__ import annotations

import ast
import asyncio
import datetime
import errno
import fcntl
import importlib
import io
import json
import os
import queue
import select
import signal
import struct
import subprocess
import sys
import termios
import threading
import time
import tty
from contextlib import nullcontext, suppress
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import grpc
import pytest
import yaml

from connpy.cli import completion_cli_handler, completion_popup, config_handler, hud_mux
from connpy.cli import shell_fastpath as shell_fastpath_mod
from connpy.cli.hud_mux import (
    MAX_HUD_HOTKEYS_FILE_BYTES,
    MAX_MODAL_BACKLOG_BYTES,
    MAX_WRITE_RETRIES,
    BootstrapCache,
    HudHotkeyScanner,
    HudStreamSanitizer,
    HudTerminalMux,
    HudWriteStalledError,
    LiveShadowInputTracker,
    compile_hud_hotkeys,
    resolve_effective_hud_enabled,
    should_enable_hud,
    validate_hud_settings,
)
from connpy.configfile import configfile
from connpy.connapp import connapp
from connpy.exceptions import ConnpyError, InvalidConfigurationError, ReservedNameError
from connpy.grpc_layer import connpy_pb2, connpy_pb2_grpc, tls
from connpy.grpc_layer.server import NodeServicer, _build_and_start_grpc_server
from connpy.grpc_layer.stubs import (
    UNIMPLEMENTED_REPROBE_TTL_SECONDS,
    CompletionStub,
    NodeStub,
)
from connpy.grpc_layer.user_registry import UserRegistry
from connpy.services.base import BUILTIN_RESERVED_COMMANDS
from connpy.services.completion_service import (
    CompletionService,
    CompletionStoreHub,
)
from connpy.services.config_service import ConfigService
from connpy.services.provider import ServiceProvider

_UTC = datetime.timezone.utc  # noqa: UP017


def _make_config(
    cfg_dir: Path,
    *,
    config_section: dict | None = None,
    connections: dict | None = None,
    profiles: dict | None = None,
) -> configfile:
    cfg_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg_dir, 0o700)
    doc = {
        "config": dict(config_section or {}),
        "connections": dict(connections or {}),
        "profiles": dict(profiles or {"default": {"protocol": "ssh"}}),
    }
    conf_path = cfg_dir / "config.yaml"
    conf_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    os.chmod(conf_path, 0o600)
    return configfile(conf=str(conf_path), key=str(cfg_dir / ".osk"))


def _visible_width_no_ansi(raw: bytes) -> int:
    text = hud_mux._ANSI_STRIP_RE.sub("", raw.decode("utf-8", errors="replace"))
    return hud_mux._display_width(text)


# =========================================================================
# 1. C1: NodeStub post-popup SIGWINCH & mid-popup resize catch-up
# =========================================================================


def test_c1_nodestub_post_popup_sigwinch_and_mid_popup_resize(tmp_path: Path, monkeypatch):
    cfg = _make_config(tmp_path / "cfg", config_section={"hud_enabled": True})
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

    cur_size = [24, 80]
    received_reqs: list = []
    req_lock = threading.Lock()
    stop_stream = threading.Event()
    popup_count = [0]

    def fake_ioctl(fd, cmd, arg):
        if cmd == termios.TIOCGWINSZ:
            return struct.pack("HHHH", cur_size[0], cur_size[1], 0, 0)
        raise OSError(errno.ENOTTY, "not a tty")

    def fake_interact_node(req_iter):
        def _consume_reqs():
            with suppress(Exception):
                for req in req_iter:
                    with req_lock:
                        received_reqs.append(req)

        threading.Thread(target=_consume_reqs, daemon=True).start()
        yield connpy_pb2.InteractResponse(
            success=True,
            session_meta=connpy_pb2.InteractSessionMeta(
                os_alias="linux",
                protocol="ssh",
                history_enabled=True,
            ),
        )
        stop_stream.wait(timeout=5.0)

    def _wait_resize_count(target_pairs: list[tuple[int, int]], timeout: float = 3.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with req_lock:
                got = [(r.rows, r.cols) for r in received_reqs if r.rows > 0 and r.cols > 0]
            if got == target_pairs:
                return True
            time.sleep(0.01)
        return False

    async def fake_popup(**kwargs):
        popup_count[0] += 1
        # Simulate CPython loop.close() clobbering wakeup_fd / SIGWINCH
        signal.set_wakeup_fd(-1)
        signal.signal(signal.SIGWINCH, signal.SIG_DFL)
        # (b) Resize happens WHILE popup is open
        cur_size[0], cur_size[1] = 30, 100
        return completion_popup.PopupResult(action="cancel")

    orig_prev_winch = signal.getsignal(signal.SIGWINCH)
    orig_prev_wake = signal.set_wakeup_fd(-1)
    signal.set_wakeup_fd(orig_prev_wake)

    ns = NodeStub(MagicMock(), "host:8048", config=cfg)
    ns._channel = None
    ns.stub = SimpleNamespace(
        interact_node=fake_interact_node,
        get_node_details=lambda _r: connpy_pb2.StructResponse(),
    )

    real_isatty = os.isatty

    def fake_isatty(fd):
        if fd in (in_r, out_w):
            return True
        return real_isatty(fd)

    drv_errors: list[Exception] = []

    def _driver():
        try:
            # Wait for HUD enter() (Phase 1 complete) before sending Ctrl+/
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                with out_lock:
                    if b"\x1b[1;23r" in drained_out:
                        break
                time.sleep(0.01)
            with out_lock:
                assert b"\x1b[1;23r" in drained_out
            # Open popup via Ctrl+/ (\x1f)
            os.write(in_w, b"\x1f")
            assert _wait_resize_count([(23, 80), (29, 100)]), f"Got {received_reqs}"
            # (a) After popup closes, fire rapid SIGWINCH burst -> exactly ONE debounced resize
            cur_size[0], cur_size[1] = 35, 110
            for _ in range(3):
                os.kill(os.getpid(), signal.SIGWINCH)
                time.sleep(0.004)
            assert _wait_resize_count([(23, 80), (29, 100), (34, 110)]), f"Got {received_reqs}"
            time.sleep(0.06)
            with req_lock:
                sizes = [(r.rows, r.cols) for r in received_reqs if r.rows > 0 and r.cols > 0]
            assert sizes == [(23, 80), (29, 100), (34, 110)]
        except Exception as exc:  # noqa: BLE001
            drv_errors.append(exc)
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
    t_drv = None
    try:
        with (
            patch.object(sys, "stdin", fake_stdin),
            patch.object(sys, "stdout", fake_stdout),
            patch("connpy.printer.success"),
            patch("os.isatty", side_effect=fake_isatty),
            patch("fcntl.ioctl", side_effect=fake_ioctl),
            patch("termios.tcgetattr", return_value=[0] * 7),
            patch("termios.tcsetattr"),
            patch("tty.setraw"),
            patch("connpy.core.copilot_terminal_mode", return_value=nullcontext()),
            patch("connpy.cli.completion_popup.run_completion_popup_async", side_effect=fake_popup),
        ):
            t_drv = threading.Thread(target=_driver, daemon=True)
            t_drv.start()
            ns.connect_node("r1")
            t_drv.join(timeout=3.0)
        assert not drv_errors, f"Driver thread failed: {drv_errors!r}"
        assert popup_count[0] == 1
        assert signal.getsignal(signal.SIGWINCH) == orig_prev_winch
        cur_wake = signal.set_wakeup_fd(-1)
        signal.set_wakeup_fd(cur_wake)
        assert cur_wake == orig_prev_wake
    finally:
        drain_stop.set()
        stop_stream.set()
        if t_drv is not None:
            t_drv.join(timeout=1.0)
        for fd in (in_r, in_w, out_r, out_w):
            with suppress(OSError):
                os.close(fd)
        t_out.join(timeout=1.0)


# =========================================================================
# 2. C2 & R4: NodeStub 400 KiB flood during open popup + reconciliation
# =========================================================================


def test_c2_r4_nodestub_400k_flood_during_popup_and_state_reconciliation(tmp_path: Path, monkeypatch):
    cfg = _make_config(tmp_path / "cfg", config_section={"hud_enabled": True})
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

    popup_entered = threading.Event()
    popup_release = threading.Event()
    flood_done = threading.Event()
    stop_stream = threading.Event()
    created_mux: list[HudTerminalMux] = []
    created_queues: list[queue.Queue] = []

    real_mux_cls = HudTerminalMux
    real_queue_cls = queue.Queue

    def spy_mux(*args, **kwargs):
        m = real_mux_cls(*args, **kwargs)
        created_mux.append(m)
        return m

    class _SpyQueue(real_queue_cls):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.stdout_data_enqueued = 0
            created_queues.append(self)

        def put(self, item, *args, **kwargs):
            if isinstance(item, connpy_pb2.InteractResponse) and item.stdout_data:
                self.stdout_data_enqueued += 1
            return super().put(item, *args, **kwargs)

    def fake_interact_node(req_iter):
        threading.Thread(
            target=lambda: list(req_iter),
            daemon=True,
        ).start()
        yield connpy_pb2.InteractResponse(
            success=True,
            session_meta=connpy_pb2.InteractSessionMeta(
                os_alias="linux",
                protocol="ssh",
                history_enabled=True,
            ),
        )
        assert popup_entered.wait(timeout=3.0)
        # Send >400 KiB: alt-screen enter in dropped prefix, multi-byte UTF-8 straddling cut boundary
        prefix_chunk = b"\x1b[?1049h" + (b"X" * (200 * 1024))
        utf8_chunk = ("€" * (70 * 1024)).encode("utf-8")  # 210 KiB of 3-byte UTF-8 chars
        yield connpy_pb2.InteractResponse(stdout_data=prefix_chunk)
        yield connpy_pb2.InteractResponse(stdout_data=utf8_chunk)
        flood_done.set()
        stop_stream.wait(timeout=5.0)

    async def fake_popup(**kwargs):
        popup_entered.set()
        assert flood_done.wait(timeout=3.0)
        # Allow consumer thread to finish draining
        await asyncio.sleep(0.05)
        assert popup_release.wait(timeout=3.0)
        return completion_popup.PopupResult(action="cancel")

    ns = NodeStub(MagicMock(), "host:8048", config=cfg)
    ns._channel = None
    ns.stub = SimpleNamespace(
        interact_node=fake_interact_node,
        get_node_details=lambda _r: connpy_pb2.StructResponse(),
    )

    real_isatty = os.isatty

    def fake_isatty(fd):
        if fd in (in_r, out_w):
            return True
        return real_isatty(fd)

    drv_errors: list[Exception] = []

    def _driver():
        try:
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                with out_lock:
                    if b"\x1b[1;23r" in drained_out:
                        break
                time.sleep(0.01)
            with out_lock:
                assert b"\x1b[1;23r" in drained_out
            os.write(in_w, b"\x1f")
            assert flood_done.wait(timeout=3.0)
            wait_dl = time.monotonic() + 2.0
            while time.monotonic() < wait_dl:
                if created_mux and created_mux[0]._modal_backlog_truncated:
                    break
                time.sleep(0.01)
            assert created_mux
            m = created_mux[0]
            assert len(m._modal_output_backlog) <= MAX_MODAL_BACKLOG_BYTES
            assert m._modal_backlog_truncated is True
            # Verify no stdout_data frame was pushed onto control_queue (or any Queue)
            assert len(created_queues) >= 2
            assert all(q.stdout_data_enqueued == 0 for q in created_queues)
            popup_release.set()
            flush_dl = time.monotonic() + 2.0
            while time.monotonic() < flush_dl:
                with out_lock:
                    if b"[... output truncated while popup open ...]" in drained_out:
                        break
                time.sleep(0.01)
        except Exception as exc:  # noqa: BLE001
            drv_errors.append(exc)
        finally:
            popup_release.set()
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
    t_drv = None
    try:
        with (
            patch.object(sys, "stdin", fake_stdin),
            patch.object(sys, "stdout", fake_stdout),
            patch("connpy.printer.success"),
            patch("os.isatty", side_effect=fake_isatty),
            patch("fcntl.ioctl", side_effect=lambda _f, _c, _a: struct.pack("HHHH", 24, 80, 0, 0)),
            patch("termios.tcgetattr", return_value=[0] * 7),
            patch("termios.tcsetattr"),
            patch("tty.setraw"),
            patch("connpy.core.copilot_terminal_mode", return_value=nullcontext()),
            patch("connpy.cli.hud_mux.HudTerminalMux", side_effect=spy_mux),
            patch("queue.Queue", _SpyQueue),
            patch("connpy.cli.completion_popup.run_completion_popup_async", side_effect=fake_popup),
        ):
            t_drv = threading.Thread(target=_driver, daemon=True)
            t_drv.start()
            ns.connect_node("r1")
            t_drv.join(timeout=3.0)
        assert not drv_errors, f"Driver thread failed: {drv_errors!r}"
        with out_lock:
            out_bytes = bytes(drained_out)
        assert b"\x1b[?1049h" in out_bytes
        assert b"[... output truncated while popup open ...]" in out_bytes
        assert b"Alt-Screen" in out_bytes
    finally:
        drain_stop.set()
        stop_stream.set()
        popup_release.set()
        if t_drv is not None:
            t_drv.join(timeout=1.0)
        for fd in (in_r, in_w, out_r, out_w):
            with suppress(OSError):
                os.close(fd)
        t_out.join(timeout=1.0)


# =========================================================================
# 3. R2: Incomplete >2-byte ESC timeout counterexample
# =========================================================================


def test_r2_incomplete_esc_timeout_exact_length_rule():
    hk = compile_hud_hotkeys(None)
    scanner = HudHotkeyScanner(hk)

    # Incomplete >2-byte OSC without BEL/ST MUST flush intact and NEVER act as Alt+]
    ev_now = scanner.feed(b"\x1b]11;rgb:", now=10.0)
    assert ev_now == []
    assert scanner.has_pending()
    assert scanner.flush_expired(10.010) == []
    ev_exp = scanner.flush_expired(10.030)
    assert ev_exp == [("bytes", None, b"\x1b]11;rgb:")]
    assert not scanner.has_pending()

    # Split OSC completed within 25 ms flushes intact as bytes
    assert scanner.feed(b"\x1b]", now=20.0) == []
    assert scanner.feed(b"11;rgb:0/0/0\x07", now=20.010) == [
        ("bytes", None, b"\x1b]11;rgb:0/0/0\x07")
    ]

    # Standalone 2-byte ESC+] triggers 'next' after 25 ms
    assert scanner.feed(b"\x1b]", now=30.0) == []
    assert scanner.flush_expired(30.030) == [("hotkey", "next", b"\x1b]")]

    # Incomplete CSI >2 bytes flushes intact on timeout (never Alt+[)
    assert scanner.feed(b"\x1b[1;5", now=40.0) == []
    assert scanner.flush_expired(40.030) == [("bytes", None, b"\x1b[1;5")]

    # Bare 1-byte ESC flushes intact as b"\x1b"
    assert scanner.feed(b"\x1b", now=50.0) == []
    assert scanner.flush_expired(50.030) == [("bytes", None, b"\x1b")]

    # Kitty CSI-u & modifyOtherKeys Ctrl+/ map to popup immediately
    assert scanner.feed(b"\x1b[47;5u", now=60.0) == [("hotkey", "popup", b"\x1b[47;5u")]
    assert scanner.feed(b"\x1b[27;5;47~", now=61.0) == [("hotkey", "popup", b"\x1b[27;5;47~")]


# =========================================================================
# 4. R3: _write_all_locked short writes, EAGAIN recovery & 50-retry resync
# =========================================================================


def test_r3_write_all_locked_short_write_eagain_and_exhaustion_resync():
    written_chunks: list[bytes] = []
    attempt = [0]

    def flaky_write(_fd, mv):
        attempt[0] += 1
        if attempt[0] == 1:
            raise BlockingIOError(errno.EAGAIN, "busy")
        n = min(3, len(mv))
        written_chunks.append(bytes(mv[:n]))
        return n

    mux = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        write_fn=flaky_write,
        wait_writable_fn=lambda _fd: None,
    )
    mux.enter()
    assert b"".join(written_chunks).startswith(b"\x1b[?2026h")
    assert mux._needs_full_resync is False

    # Persistent BlockingIOError across 50 retries sets _needs_full_resync cleanly
    stall_calls = [0]

    def always_eagain(_fd, _mv):
        stall_calls[0] += 1
        raise BlockingIOError(errno.EAGAIN, "frozen terminal")

    mux._write_fn = always_eagain
    t0 = time.monotonic()
    with pytest.raises(HudWriteStalledError):
        mux._write_all_locked(b"hello")
    elapsed = time.monotonic() - t0
    assert stall_calls[0] == MAX_WRITE_RETRIES
    assert elapsed <= 0.6
    assert mux._needs_full_resync is True
    assert mux._hud_dirty is True

    # Next writable call prepends full state resync header + repaint block
    resumed: list[bytes] = []
    mux._write_fn = lambda _fd, mv: (resumed.append(bytes(mv)), len(mv))[1]
    mux.write_remote_output(b"world")
    combined = b"".join(resumed)
    assert combined.startswith(b"\x1b[0m\x1b[?2026l\x1b[?2026h\x1b7\x1b[1;23r")
    assert b"world" in combined
    assert mux._needs_full_resync is False


# =========================================================================
# 5. R5: Leading session flags routing across shell_fastpath & connapp.start
# =========================================================================


def test_r5_leading_session_flags_routing_fastpath_and_connapp(tmp_path: Path):
    assert shell_fastpath_mod.is_shell_fastpath_argv(["--no-hud", "shell"]) is True
    assert shell_fastpath_mod.is_shell_fastpath_argv(["--hud", "--incognito", "shell"]) is True
    sub, _ = shell_fastpath_mod._extract_shell_subargs(["--hud", "--incognito", "shell", "-d"])
    assert sub == ["--hud", "--incognito", "-d"]
    parser = shell_fastpath_mod.build_shell_parser(error_handler=lambda m: (_ for _ in ()).throw(SystemExit(2)))
    parsed = parser.parse_args(sub)
    assert parsed.hud is True and parsed.incognito is True and parsed.debug is True
    with pytest.raises(SystemExit) as ei_conflict:
        parser.parse_args(["--hud", "--no-hud"])
    assert ei_conflict.value.code == 2

    cfg = _make_config(tmp_path / "cfg")
    app = connapp(cfg)
    with patch.object(app._shell, "dispatch") as mock_shell:
        app.start(["--no-hud", "shell"])
        args_passed = mock_shell.call_args[0][0]
        assert args_passed.hud is False and args_passed.incognito is False

    with patch.object(app._shell, "dispatch") as mock_shell:
        app.start(["--hud", "--incognito", "shell"])
        args_passed = mock_shell.call_args[0][0]
        assert args_passed.hud is True and args_passed.incognito is True

    with patch.object(app._node, "dispatch") as mock_node:
        app.start(["--no-hud", "--incognito", "pe1"])
        args_passed = mock_node.call_args[0][0]
        assert args_passed.hud is False and args_passed.incognito is True and args_passed.data == "pe1"

    with pytest.raises(SystemExit) as ei_dup:
        app.start(["--hud", "shell", "--no-hud"])
    assert ei_dup.value.code == 2

    with pytest.raises(SystemExit) as ei_bad_hist:
        app.start(["--no-hud", "history", "list"])
    assert ei_bad_hist.value.code == 2


# =========================================================================
# 6. R6: Server-side BUILTIN_RESERVED_COMMANDS & legacy node collision
# =========================================================================


def test_r6_builtin_reserved_commands_and_legacy_node_warning(tmp_path: Path, capsys):
    assert "history" in BUILTIN_RESERVED_COMMANDS
    assert "snippet" in BUILTIN_RESERVED_COMMANDS
    cfg = _make_config(tmp_path / "srv")
    # Fresh NodeServicer without ever calling set_reserved_names (simulates spec-31 client)
    servicer = NodeServicer(cfg)
    ctx = MagicMock()
    with pytest.raises(ReservedNameError):
        servicer.service.add_node("history", {"host": "10.0.0.1"})
    with pytest.raises(ReservedNameError):
        servicer.service.add_node("snippet@lab", {"host": "10.0.0.2"})
    # Calling set_reserved_names with custom subset preserves built-ins
    servicer.service.set_reserved_names(["bulk"])
    with pytest.raises(ReservedNameError):
        servicer.service.add_node("history", {"host": "10.0.0.3"})
    _ = ctx

    # Pre-existing legacy 'history' node loads cleanly, warns on stderr, works via connpy node history
    legacy_cfg = _make_config(
        tmp_path / "legacy",
        connections={"history": {"type": "connection", "host": "10.0.0.9", "protocol": "ssh"}},
    )
    app = connapp(legacy_cfg)
    assert "history" in app.nodes_list
    with patch("connpy.services.node_service.NodeService.connect_node") as mock_conn:
        app.start(["node", "history"])
        mock_conn.assert_called_once_with("history", sftp=False, debug=False, logger=app._service_logger)

    err_buf = io.StringIO()
    with patch("connpy.printer.get_original_stderr", return_value=err_buf):
        completion_cli_handler.HistoryHandler(app).dispatch(
            SimpleNamespace(history_action="list", json_output=False, query="", node="", os_family="", cli_mode="", limit=0)
        )
    assert "connpy node history" in err_buf.getvalue()
    CompletionStoreHub.get_store(legacy_cfg).close(drain=True, drain_timeout=1.0)
    _ = capsys.readouterr()


# =========================================================================
# 7. termios Readline vs getpass & pass-through-when-ineligible
# =========================================================================


def test_termios_canonical_echo_off_and_passthrough_rules():
    # Readline mode (ICANON=0, ECHO=0) must NOT suppress
    readline_attrs = [0, 0, 0, 0, 0, 0, []]
    with patch("termios.tcgetattr", return_value=readline_attrs):
        t_rl = LiveShadowInputTracker(protocol="local", os_family="linux", child_fd=5)
        assert t_rl.on_output(b"user@host:~$ ") is False
        assert t_rl.is_sensitive_or_echo_off is False

    # getpass/sudo mode (ICANON=1, ECHO=0) MUST suppress & render 🔒 Entrada oculta
    getpass_attrs = [0, 0, 0, termios.ICANON, 0, 0, []]
    with patch("termios.tcgetattr", return_value=getpass_attrs):
        t_gp = LiveShadowInputTracker(protocol="local", os_family="linux", child_fd=5)
        assert t_gp.on_output(b"prompt: ") is True
        assert t_gp.is_sensitive_or_echo_off is True
        out: list[bytes] = []
        mux = HudTerminalMux(
            stdout_fd=1,
            rows=24,
            cols=80,
            tracker=t_gp,
            write_fn=lambda _f, mv: (out.append(bytes(mv)), len(mv))[1],
        )
        mux.enter()
        assert b"Entrada oculta" in b"".join(out)

    # Password prompt regex triggers suppression even on remote SSH
    t_ssh = LiveShadowInputTracker(protocol="ssh", os_family="linux")
    assert t_ssh.on_output(b"Password:") is True
    assert t_ssh.is_sensitive_or_echo_off is True
    # Recovery when non-sensitive prompt arrives
    assert t_ssh.on_output(b"\r\nuser@host:~$ ") is True
    assert t_ssh.is_sensitive_or_echo_off is False


# =========================================================================
# 8. Byte-set hotkey collision, <=16 KiB/symlink config, input edit & \x05\x15
# =========================================================================


def test_hotkey_collision_file_limits_and_shadow_input_injection(tmp_path: Path):
    with pytest.raises(InvalidConfigurationError):
        compile_hud_hotkeys({"popup": "ctrl+/", "accept": "ctrl+_"})
    with pytest.raises(InvalidConfigurationError):
        compile_hud_hotkeys({"accept": "ctrl+c"})
    with pytest.raises(InvalidConfigurationError):
        validate_hud_settings({"hud_enabled": "yes"})
    assert resolve_effective_hud_enabled({}, is_shell=False) is True
    assert resolve_effective_hud_enabled({}, is_shell=True) is False
    assert resolve_effective_hud_enabled({"shell_hud_enabled": True}, is_shell=True) is True
    assert resolve_effective_hud_enabled({"hud_enabled": True}, cli_hud=False, is_shell=False) is False

    # ConfigHandler rejects >16 KiB and symlinks without modifying config.yaml
    cfg = _make_config(tmp_path / "cfg")
    orig_yaml = (tmp_path / "cfg" / "config.yaml").read_text(encoding="utf-8")
    big_file = tmp_path / "big.yaml"
    big_file.write_text("x" * (MAX_HUD_HOTKEYS_FILE_BYTES + 10), encoding="utf-8")
    real_target = tmp_path / "real.yaml"
    real_target.write_text("accept: ctrl+n\n", encoding="utf-8")
    link_file = tmp_path / "link.yaml"
    link_file.symlink_to(real_target)

    app_stub = SimpleNamespace(config=cfg, services=SimpleNamespace(config_svc=ConfigService(cfg)))
    ch = config_handler.ConfigHandler(app_stub)
    with pytest.raises(InvalidConfigurationError):
        ch.set_hud_hotkeys(SimpleNamespace(data=[str(big_file)]))
    with pytest.raises(InvalidConfigurationError):
        ch.set_hud_hotkeys(SimpleNamespace(data=[str(link_file)]))
    assert (tmp_path / "cfg" / "config.yaml").read_text(encoding="utf-8") == orig_yaml

    # Input editing, bracketed paste, NOS '?', and \x05\x15 injection (never \r)
    t_linux = LiveShadowInputTracker(protocol="ssh", os_family="linux")
    t_linux.on_input(b"sho version\x7f\x17ip")
    assert t_linux.shadow_line == "sho ip"
    assert t_linux.build_accept_payload("sho ip route") == b" route"
    # Case-differing / fuzzy / mid-line -> \x05\x15 + full command (NO \r)
    payload_fuzzy = t_linux.build_accept_payload("show ip route")
    assert payload_fuzzy == b"\x05\x15show ip route"
    assert b"\r" not in payload_fuzzy and b"\n" not in payload_fuzzy

    t_linux.on_input(b"\x15abc\x1b[D")
    assert t_linux.mid_line_edited is True
    assert t_linux.build_accept_payload("abcd") == b"\x05\x15abcd"

    t_linux.on_input(b"\x15")
    assert t_linux.on_input(b"\x1b[200~show version\r\x1b[201~") == []
    t_linux.on_input(b"what?")
    assert t_linux.shadow_line == "what?"

    t_cisco = LiveShadowInputTracker(protocol="ssh", os_family="nos_cisco")
    t_cisco.on_input(b"show ?")
    assert t_cisco.shadow_line == "show "

    # Mosh conservative mode triggered by vertical cursor jump & cleared on Enter
    t_mosh = LiveShadowInputTracker(protocol="mosh", os_family="linux")
    assert t_mosh.on_output(b"\x1b[2Aredraw") is True
    assert t_mosh.mosh_conservative_active is True
    assert t_mosh.on_input(b"\r") == []
    assert t_mosh.mosh_conservative_active is False


# =========================================================================
# 9. VT100 HudStreamSanitizer, DECSC TTL, small TTY, concurrency & anti-autowrap
# =========================================================================


def test_vt100_sanitizer_resize_decsc_concurrency_and_anti_autowrap():
    # 1-byte split ANSI chunks & >=32B runaway CSI
    san = HudStreamSanitizer(24, 80)
    seq = b"\x1b[1;24r\x1b[24H\x1b[24;10f\x1b[24d"
    out = b"".join(san.sanitize(bytes([b])).data for b in seq)
    assert out == b"\x1b[1;23r\x1b[23H\x1b[23;10f\x1b[23d"

    runaway = b"\x1b[" + (b"1;" * 20)
    assert san.sanitize(runaway).data == runaway
    assert len(san._tail) < 32

    # ?1049h/l, RIS, DECSTR, ED repaint; DECSC defers ED past \x1b8
    assert san.sanitize(b"\x1b[?1049h").need_repaint is True
    assert san.alt_screen_active is True
    assert san.sanitize(b"\x1b[?1049l").need_repaint is True
    assert san.alt_screen_active is False
    assert san.sanitize(b"\x1bc").need_repaint is True
    assert san.sanitize(b"\x1b[!p").need_repaint is True
    assert san.sanitize(b"\x1b7").data == b"\x1b7"
    assert san.sanitize(b"\x1b[2J").need_repaint is False
    assert san.sanitize(b"\x1b8").need_repaint is True

    # Remote ?2026h preservation & DECSC 250 ms orphan timer
    now = [100.0]
    timers: list = []
    frames: list[bytes] = []
    mux = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="pe1\x1b[31m⚠",
        os_alias="iosxe",
        protocol="ssh",
        clock=lambda: now[0],
        timer_scheduler=lambda delay, cb: (timers.append((delay, cb)), lambda: None)[1],
        write_fn=lambda _f, mv: (frames.append(bytes(mv)), len(mv))[1],
    )
    assert mux.enter() == (23, 80)
    # Check wide/emoji/ANSI injection capped at <= cols - 1
    assert _visible_width_no_ansi(mux._last_rendered_frame) <= 79
    assert "\x1b[31m⚠".encode() not in mux._last_rendered_frame

    mux.write_remote_output(b"\x1b[?2026hchunk")
    assert mux.sanitizer.remote_sync_output_active is True
    mux.write_remote_output(b"\x1b[?2026l")
    assert mux.sanitizer.remote_sync_output_active is False

    # DECSC deferral + 250 ms orphan timer flush
    mux.write_remote_output(b"\x1b7")
    frames.clear()
    mux.refresh_hud(force=True)
    assert frames == []
    assert timers
    now[0] += 0.260
    timers[-1][1]()
    assert frames

    # Small TTY < 8x40 dormant round-trip + resize clearing old_R <= new_R
    assert mux.on_terminal_resize(6, 80) == (6, 80)
    assert mux.dormant_small_tty is True
    assert mux.on_terminal_resize(20, 80) == (19, 80)
    assert mux.dormant_small_tty is False
    frames.clear()
    assert mux.on_terminal_resize(25, 80) == (24, 80)
    assert b"\x1b[20;1H\x1b[2K" in b"".join(frames)

    # Concurrent bootstrap refresh_hud racing write_remote_output
    errors: list[Exception] = []

    def _writer():
        try:
            for _ in range(100):
                mux.write_remote_output(b"line\r\n")
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    def _refresher():
        try:
            for _ in range(100):
                mux.refresh_hud(force=True)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    t1 = threading.Thread(target=_writer)
    t2 = threading.Thread(target=_refresher)
    t1.start()
    t2.start()
    t1.join(timeout=3.0)
    t2.join(timeout=3.0)
    assert errors == []

    # Silent auto-disable checks
    assert should_enable_hud({}, stdin_fd=None, stdout_fd=None)[0] is False
    with patch("os.isatty", return_value=True):
        assert should_enable_hud({}, stdin_fd=0, stdout_fd=1, term="dumb", rows=24, cols=80)[0] is False
        assert should_enable_hud({}, stdin_fd=0, stdout_fd=1, term="xterm", rows=7, cols=80)[0] is False
        assert should_enable_hud({}, stdin_fd=0, stdout_fd=1, term="xterm", rows=24, cols=39)[0] is False


# =========================================================================
# 10. Popup rollback, multi-user TLS gRPC list_history, UNIMPLEMENTED latch & lazy imports
# =========================================================================


def test_popup_delete_rollback_and_modal_scope_cleanup():
    cache = BootstrapCache()
    cache.replace_from_bootstrap([
        {
            "command": "show version",
            "source": "node_history",
            "risk_tier": "L0_READONLY",
            "cli_mode": "exec",
            "history_id": 7,
            "cmd_hash": "a" * 64,
        },
        {
            "command": "show ip route",
            "source": "snippet",
            "risk_tier": "L0_READONLY",
            "cli_mode": "exec",
            "snippet_id": "s1",
        },
    ])

    failing_backend = SimpleNamespace(
        delete_history_entry=MagicMock(side_effect=ConnpyError("db locked"))
    )
    with pytest.raises(ConnpyError):
        completion_popup._delete_selected_history(
            cache.all_candidates()[0],
            bootstrap_cache=cache,
            completion_backend=failing_backend,
            node_id="r1",
        )
    # RAM cache MUST stay untouched on backend error
    assert any(c["command"] == "show version" for c in cache.all_candidates())

    # Snippet cannot be deleted with Ctrl+D
    ok_snip, _ = completion_popup._delete_selected_history(
        cache.all_candidates()[1],
        bootstrap_cache=cache,
        completion_backend=failing_backend,
        node_id="r1",
    )
    assert ok_snip is False

    # Backend success deletes from RAM
    ok_backend = SimpleNamespace(delete_history_entry=MagicMock(return_value=1))
    ok_hist, _ = completion_popup._delete_selected_history(
        cache.all_candidates()[0],
        bootstrap_cache=cache,
        completion_backend=ok_backend,
        node_id="r1",
    )
    assert ok_hist is True
    assert not any(c["command"] == "show version" for c in cache.all_candidates())

    # modal_overlay_scope resumes cleanly on exception
    frames: list[bytes] = []
    mux = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        write_fn=lambda _f, mv: (frames.append(bytes(mv)), len(mv))[1],
    )
    mux.enter()
    with pytest.raises(RuntimeError), mux.modal_overlay_scope(reset_scroll_region=True):
        assert mux.modal_suspended is True
        raise RuntimeError("boom")
    assert mux.modal_suspended is False
    assert b"\x1b[1;23r" in b"".join(frames)
    _ = asyncio.run


def test_e2e_tls_grpc_list_history_isolation_and_unimplemented_latch(tmp_path: Path):
    srv_dir = tmp_path / "srv"
    _make_config(srv_dir, config_section={"require_auth": True})
    (srv_dir / "server.yaml").write_text(yaml.safe_dump({"require_auth": True}), encoding="utf-8")
    os.chmod(srv_dir / "server.yaml", 0o600)
    _k, _c, ca_bytes = tls.ensure_local_server_pki(str(srv_dir / "certs"))

    registry = UserRegistry(str(srv_dir))
    registry.user_service.create_user("alice", "AlicePass123!")
    registry.user_service.create_user("bob", "BobPass123!")
    for uname in ("alice", "bob"):
        _make_config(
            srv_dir / "users" / uname,
            connections={
                "r1": {
                    "type": "connection",
                    "host": "10.0.0.1",
                    "protocol": "ssh",
                    "unique_id": f"uid-{uname}",
                    "tags": {"os": "iosxe"},
                }
            },
        )

    ports: list[int] = []
    orig_srv = grpc.server

    def _cap_srv(*a, **kw):
        s = orig_srv(*a, **kw)
        orig_add = s.add_secure_port
        s.add_secure_port = lambda addr, creds: (ports.append(p := orig_add(addr, creds)), p)[1]
        return s

    srv_cfg = configfile(conf=str(srv_dir / "config.yaml"))
    with patch("connpy.grpc_layer.server.grpc.server", side_effect=_cap_srv):
        server = _build_and_start_grpc_server(srv_cfg, port=0, bind_host="127.0.0.1")

    raw_ch = None
    try:
        creds = grpc.ssl_channel_credentials(root_certificates=ca_bytes)
        raw_ch = grpc.secure_channel(
            f"127.0.0.1:{ports[0]}",
            creds,
            options=[("grpc.enable_http_proxy", 0)],
        )
        # Unauthenticated list_history -> UNAUTHENTICATED
        unauth_stub = connpy_pb2_grpc.CompletionServiceStub(raw_ch)
        with pytest.raises(grpc.RpcError) as ei_unauth:
            unauth_stub.list_history(connpy_pb2.ListHistoryRequest(), timeout=5.0)
        assert ei_unauth.value.code() == grpc.StatusCode.UNAUTHENTICATED

        auth_stub = connpy_pb2_grpc.AuthServiceStub(raw_ch)
        alice_tok = auth_stub.login(
            connpy_pb2.LoginRequest(username="alice", password="AlicePass123!"),
            timeout=10.0,
        ).token
        bob_tok = auth_stub.login(
            connpy_pb2.LoginRequest(username="bob", password="BobPass123!"),
            timeout=10.0,
        ).token

        class _Auth(grpc.UnaryUnaryClientInterceptor):
            def __init__(self, tok: str):
                self._tok = tok

            def intercept_unary_unary(self, cont, details, req):
                md = list(details.metadata or ())
                md.append(("authorization", f"Bearer {self._tok}"))
                return cont(details._replace(metadata=md), req)

        alice_comp = CompletionStub(grpc.intercept_channel(raw_ch, _Auth(alice_tok)), "localhost")
        bob_comp = CompletionStub(grpc.intercept_channel(raw_ch, _Auth(bob_tok)), "localhost")

        alice_comp.record_commands(
            node_id="r1",
            commands=("show version", "configure terminal"),
            entries=(("commit check", "config", 0),),
            timeout=10.0,
        )
        # bob sees 0 of alice's history (and read-only create=False doesn't create bob's DB)
        assert bob_comp.list_history(timeout=10.0) == []
        assert not (srv_dir / "users" / "bob" / "command_history.db").exists()

        # alice sees both exec & config when cli_mode == ""
        all_h = alice_comp.list_history(limit=0, timeout=10.0)
        assert {e["cli_mode"] for e in all_h} == {"exec", "config"}
        assert len(alice_comp.list_history(query="version", timeout=10.0)) == 1
        assert len(alice_comp.list_history(cli_mode="config", timeout=10.0)) == 1
    finally:
        if raw_ch is not None:
            raw_ch.close()
        stop_evt = server.stop(0)
        if hasattr(stop_evt, "wait"):
            stop_evt.wait(timeout=5.0)

    # Isolated UNIMPLEMENTED latch on list_history leaves get_bootstrap live and re-probes at +300s
    now = [1000.0]
    calls = {"list": 0, "boot": 0}
    mode = {"legacy": True}

    class _FakeRpcErr(grpc.RpcError):
        def code(self):
            return grpc.StatusCode.UNIMPLEMENTED

        def details(self):
            return "unimplemented"

    stub = CompletionStub(MagicMock(), "host:8048", clock=lambda: now[0])

    def _fake_list(_req, **_kw):
        calls["list"] += 1
        if mode["legacy"]:
            raise _FakeRpcErr()
        return connpy_pb2.ListHistoryResponse()

    def _fake_boot(_req, **_kw):
        calls["boot"] += 1
        return connpy_pb2.CompletionBootstrapResponse()

    stub.stub = SimpleNamespace(list_history=_fake_list, get_bootstrap=_fake_boot)
    assert stub.list_history() == []
    assert calls["list"] == 1
    assert stub._remote_unsupported is False
    stub.get_bootstrap(node_id="r1")
    assert calls["boot"] == 1
    # Cached latch suppresses repeat RPC before TTL
    assert stub.list_history() == []
    assert calls["list"] == 1
    # Re-probes after +300s TTL
    now[0] += UNIMPLEMENTED_REPROBE_TTL_SECONDS
    mode["legacy"] = False
    assert stub.list_history() == []
    assert calls["list"] == 2


def test_history_and_snippet_cli_json_stdout_purity(tmp_path: Path):
    cfg = _make_config(tmp_path / "cli_cfg")
    CompletionService(cfg).record_commands(node_id="r1", commands=("show version",), os_hint="iosxe")
    CompletionStoreHub.get_store(cfg).close(drain=True, drain_timeout=1.0)

    app = SimpleNamespace(config=cfg, services=ServiceProvider(cfg, mode="local"), nodes_list=[])
    snip_out = io.BytesIO()
    hist_out = io.BytesIO()
    fake_snip_stream = SimpleNamespace(buffer=snip_out, flush=lambda: None, write=lambda s: snip_out.write(s.encode()))
    fake_hist_stream = SimpleNamespace(buffer=hist_out, flush=lambda: None, write=lambda s: hist_out.write(s.encode()))

    with patch("connpy.printer.get_original_stdout", return_value=fake_snip_stream):
        completion_cli_handler.SnippetHandler(app).dispatch(
            SimpleNamespace(
                snippet_action="add",
                json_output=True,
                title="Show Ver",
                cmd="show version",
                snippet_id="s1",
                desc="desc",
                os_family="iosxe",
                protocol="ssh",
                folder_scope="",
                pin=True,
            )
        )
    snip_payload = json.loads(snip_out.getvalue().decode("utf-8").strip())
    assert snip_payload["success"] is True and snip_payload["item"]["snippet_id"] == "s1"

    with patch("connpy.printer.get_original_stdout", return_value=fake_hist_stream):
        completion_cli_handler.HistoryHandler(app).dispatch(
            SimpleNamespace(
                history_action="list",
                json_output=True,
                query="",
                node="",
                os_family="",
                cli_mode="",
                limit=10,
            )
        )
    hist_payload = json.loads(hist_out.getvalue().decode("utf-8").strip())
    assert hist_payload["success"] is True and hist_payload["count"] == 1
    assert hist_payload["items"][0]["command"] == "show version"


def test_hud_mux_pure_stdlib_and_lazy_import_guardrail():
    hud_path = Path(hud_mux.__file__).resolve()
    tree = ast.parse(hud_path.read_text(encoding="utf-8"), filename=str(hud_path))
    forbidden = {"prompt_toolkit", "rich", "grpc", "litellm"}
    for node in tree.body:
        if isinstance(node, ast.Import):
            assert not ({a.name.split(".", 1)[0] for a in node.names} & forbidden)
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".", 1)[0] not in forbidden

    # Subprocess import proof: standalone hud_mux never loads prompt_toolkit, rich, grpc, litellm
    probe = (
        "import importlib.util, sys; "
        f"spec = importlib.util.spec_from_file_location('hud_mux_probe', {str(hud_path)!r}); "
        "mod = importlib.util.module_from_spec(spec); "
        "sys.modules['hud_mux_probe'] = mod; "
        "spec.loader.exec_module(mod); "
        "bad = {'prompt_toolkit', 'rich', 'grpc', 'litellm'} & {m.split('.', 1)[0] for m in sys.modules}; "
        "assert not bad, f'Unexpected eager imports: {bad}'"
    )
    subprocess.run(
        [sys.executable, "-c", probe],
        check=True,
        capture_output=True,
        text=True,
        timeout=10.0,
    )

    # Use stdlib timezone.utc alias across edited files
    assert hud_mux._UTC is datetime.timezone.utc  # noqa: UP017
    assert importlib.import_module("connpy.connapp")._UTC is datetime.timezone.utc  # noqa: UP017
    assert importlib.import_module("connpy.configfile")._UTC is datetime.timezone.utc  # noqa: UP017
    assert completion_popup._UTC is datetime.timezone.utc  # noqa: UP017
    assert completion_cli_handler._UTC is datetime.timezone.utc  # noqa: UP017


# =========================================================================
# 11. SPEC-40: E2E TLS gRPC, InteractSessionMeta, Local /os Capture & CLI
# =========================================================================


def test_spec40_e2e_tls_grpc_cisco_sub_os_isolation(tmp_path: Path, monkeypatch):
    import hashlib
    import sqlite3

    from connpy.cli.terminal_ui import CopilotInterface
    from connpy.core import node
    from connpy.services.ai_service import AIService
    from connpy.services.completion_service import TerminalLineTracker

    srv_dir = tmp_path / "srv40"
    _make_config(srv_dir, config_section={"require_auth": True})
    (srv_dir / "server.yaml").write_text(yaml.safe_dump({"require_auth": True}), encoding="utf-8")
    os.chmod(srv_dir / "server.yaml", 0o600)
    _k, _c, ca_bytes = tls.ensure_local_server_pki(str(srv_dir / "certs"))

    registry = UserRegistry(str(srv_dir))
    registry.user_service.create_user("alice", "AlicePass123!")
    alice_dir = srv_dir / "users" / "alice"
    _make_config(
        alice_dir,
        connections={
            "n_ios": {"type": "connection", "host": "10.0.1.1", "protocol": "ssh", "unique_id": "uid-ios", "tags": {"os": "ios"}},
            "n_xe": {"type": "connection", "host": "10.0.1.2", "protocol": "ssh", "unique_id": "uid-xe", "tags": {"os": "iosxe"}},
            "n_xr": {"type": "connection", "host": "10.0.1.3", "protocol": "ssh", "unique_id": "uid-xr", "tags": {"os": "iosxr"}},
            "n_nx": {"type": "connection", "host": "10.0.1.4", "protocol": "ssh", "unique_id": "uid-nx", "tags": {"os": "nxos"}},
            "n_wc": {"type": "connection", "host": "10.0.1.5", "protocol": "ssh", "unique_id": "uid-wc", "tags": {"os": "nos_cisco"}},
            "n_xr_ext": {"type": "connection", "host": "10.0.1.6", "protocol": "ssh", "unique_id": "uid-xre", "tags": {"os": "cisco_ios_xr"}},
            "n_xe_ext": {"type": "connection", "host": "10.0.1.7", "protocol": "ssh", "unique_id": "uid-xee", "tags": {"os": "cisco_ios_xe"}},
            "n_nx_ext": {"type": "connection", "host": "10.0.1.8", "protocol": "ssh", "unique_id": "uid-nxe", "tags": {"os": "cisco-nxos"}},
            "n_bad": {"type": "connection", "host": "10.0.1.9", "protocol": "ssh", "unique_id": "uid-bad", "tags": {"os": "cisco!bad"}},
        },
    )

    ports: list[int] = []
    orig_srv = grpc.server

    def _cap_srv(*a, **kw):
        s = orig_srv(*a, **kw)
        orig_add = s.add_secure_port
        s.add_secure_port = lambda addr, creds: (ports.append(p := orig_add(addr, creds)), p)[1]
        return s

    srv_cfg = configfile(conf=str(srv_dir / "config.yaml"))
    with patch("connpy.grpc_layer.server.grpc.server", side_effect=_cap_srv):
        server = _build_and_start_grpc_server(srv_cfg, port=0, bind_host="127.0.0.1")

    raw_ch = None
    try:
        creds = grpc.ssl_channel_credentials(root_certificates=ca_bytes)
        raw_ch = grpc.secure_channel(
            f"127.0.0.1:{ports[0]}",
            creds,
            options=[("grpc.enable_http_proxy", 0)],
        )
        tok = connpy_pb2_grpc.AuthServiceStub(raw_ch).login(
            connpy_pb2.LoginRequest(username="alice", password="AlicePass123!"),
            timeout=10.0,
        ).token

        class _Auth(grpc.UnaryUnaryClientInterceptor):
            def intercept_unary_unary(self, cont, details, req):
                md = list(details.metadata or ())
                md.append(("authorization", f"Bearer {tok}"))
                return cont(details._replace(metadata=md), req)

        comp = CompletionStub(grpc.intercept_channel(raw_ch, _Auth()), "localhost")

        # Counterexample (d): bootstrap metadata for extra Cisco token & wildcard
        b_xre = comp.get_bootstrap(node_id="n_xr_ext", timeout=10.0)
        assert b_xre["meta"]["os_family"] == "nos_cisco"
        assert b_xre["meta"]["os_alias"] == "iosxr"
        b_wc = comp.get_bootstrap(node_id="n_wc", timeout=10.0)
        assert b_wc["meta"]["os_family"] == "nos_cisco"
        assert b_wc["meta"]["os_alias"] == "nos_cisco"
        b_ios = comp.get_bootstrap(node_id="n_ios", timeout=10.0)
        assert b_ios["meta"]["os_family"] == "nos_cisco"
        assert b_ios["meta"]["os_alias"] == "ios"

        # Record across sub-OS platforms + legacy empty-alias row
        comp.record_commands(node_id="n_ios", commands=("show e2e ios",), timeout=10.0)
        comp.record_commands(node_id="n_xe", commands=("show e2e xe",), timeout=10.0)
        comp.record_commands(node_id="n_xr", commands=("show e2e xr",), timeout=10.0)
        comp.record_commands(node_id="n_nx", commands=("show e2e nx",), timeout=10.0)

        alice_db = alice_dir / "command_history.db"
        now_ms = int(time.time() * 1000)
        conn = sqlite3.connect(str(alice_db))
        try:
            conn.execute(
                "INSERT INTO command_history (node_scope, last_node_id, os_family, os_alias, protocol, cli_mode, "
                "command, cmd_hash, use_count, first_seen_ms, last_used_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "node:uid-leg-e2e",
                    "leg",
                    "nos_cisco",
                    "",
                    "ssh",
                    "exec",
                    "show e2e legacy",
                    hashlib.sha256(b"show e2e legacy").hexdigest(),
                    1,
                    now_ms,
                    now_ms,
                ),
            )
            conn.commit()
        finally:
            conn.close()

        xr_suggest = comp.suggest_commands(query="show e2e", node_id="n_xr_ext", timeout=10.0)
        xr_cmds = {c["command"] for c in xr_suggest}
        assert xr_cmds == {"show e2e xr", "show e2e legacy"}
        assert "show e2e ios" not in xr_cmds and "show e2e xe" not in xr_cmds and "show e2e nx" not in xr_cmds

        wc_cmds = {c["command"] for c in comp.suggest_commands(query="show e2e", node_id="n_wc", timeout=10.0)}
        assert wc_cmds == {"show e2e ios", "show e2e xe", "show e2e xr", "show e2e nx", "show e2e legacy"}

        # Snippets via TLS gRPC: extra token risk_tier & isolation
        sn_xr = comp.upsert_snippet(
            snippet_id="s-xr",
            title="XR Commit",
            command_template="commit",
            os_family="cisco_ios_xr",
            timeout=10.0,
        )
        assert sn_xr["risk_tier"] == "L1_CONFIGURE"
        comp.upsert_snippet(snippet_id="s-nx", title="NX VPC", command_template="show vpc", os_family="nxos", timeout=10.0)
        assert {s["snippet_id"] for s in comp.list_snippets(os_family="iosxr", timeout=10.0)} == {"s-xr"}
        assert {s["snippet_id"] for s in comp.list_snippets(os_family="nos_cisco", timeout=10.0)} == {"s-xr", "s-nx"}

        # list_history & clear_history isolation
        assert {e["command"] for e in comp.list_history(os_family="iosxr", timeout=10.0)} == {"show e2e xr"}
        assert comp.clear_history(os_family="iosxr", timeout=10.0) == 1
        assert {e["command"] for e in comp.list_history(os_family="nos_cisco", timeout=10.0)} == {
            "show e2e ios",
            "show e2e xe",
            "show e2e nx",
            "show e2e legacy",
        }
        assert comp.clear_history(os_family="nos_cisco", timeout=10.0) == 4
        assert comp.list_history(timeout=10.0) == []
    finally:
        if raw_ch is not None:
            raw_ch.close()
        stop_evt = server.stop(0)
        if hasattr(stop_evt, "wait"):
            stop_evt.wait(timeout=5.0)

    # NodeServicer.interact_node session_meta.os_alias emission (Counterexample d)
    alice_cfg = configfile(conf=str(alice_dir / "config.yaml"))
    ns = NodeServicer(ServiceProvider(alice_cfg, mode="local", enforce_context=False))
    node_cls = getattr(node, "cls", node)
    expected_aliases = [
        ("n_xr_ext", "iosxr"),
        ("n_wc", "nos_cisco"),
        ("n_ios", "ios"),
        ("n_xe_ext", "iosxe"),
        ("n_nx_ext", "nxos"),
        ("n_bad", ""),
    ]
    ctx = MagicMock()
    with (
        patch.object(node_cls, "_connect", return_value=True),
        patch.object(node_cls, "_setup_interact_environment"),
        patch.object(node_cls, "_teardown_interact_environment"),
        patch.object(node_cls, "_async_interact_loop", new=lambda *a, **k: asyncio.sleep(0)),
        patch("asyncio.run", side_effect=lambda coro: coro.close()),
    ):
        for nid, exp_alias in expected_aliases:
            frames = list(ns.interact_node(iter([connpy_pb2.InteractRequest(id=nid)]), ctx))
            ok_frame = next(f for f in frames if f.success)
            assert ok_frame.session_meta.os_alias == exp_alias, (nid, ok_frame.session_meta.os_alias)

    # NodeStub remote session resolves extra Cisco token 'cisco_ios_xr' to 'nos_cisco'
    monkeypatch.setenv("TERM", "xterm-256color")
    stub_cfg = _make_config(tmp_path / "stub40", config_section={"hud_enabled": True})
    stub_trackers: list[LiveShadowInputTracker] = []
    stub_line_trackers: list[TerminalLineTracker] = []
    real_live_cls = LiveShadowInputTracker
    real_line_cls = TerminalLineTracker

    def _spy_live(*a, **kw):
        t = real_live_cls(*a, **kw)
        stub_trackers.append(t)
        return t

    def _spy_line(*a, **kw):
        t = real_line_cls(*a, **kw)
        stub_line_trackers.append(t)
        return t

    stub_ns = NodeStub(MagicMock(), "host:8048", config=stub_cfg)
    stub_ns._channel = None
    stub_ns.stub = SimpleNamespace(
        interact_node=lambda _it: iter([
            connpy_pb2.InteractResponse(
                success=True,
                session_meta=connpy_pb2.InteractSessionMeta(
                    os_alias="cisco_ios_xr",
                    protocol="ssh",
                    history_enabled=True,
                ),
            )
        ]),
        get_node_details=lambda _r: connpy_pb2.StructResponse(),
    )
    in_r, in_w = os.pipe()
    out_r, out_w = os.pipe()
    try:
        fake_in = SimpleNamespace(fileno=lambda: in_r, isatty=lambda: True, encoding="utf-8")
        fake_out = SimpleNamespace(
            fileno=lambda: out_w,
            write=lambda _s: len(_s),
            flush=lambda: None,
            isatty=lambda: True,
            encoding="utf-8",
            closed=False,
        )
        with (
            patch.object(sys, "stdin", fake_in),
            patch.object(sys, "stdout", fake_out),
            patch("connpy.printer.success"),
            patch("os.isatty", side_effect=lambda fd: fd in (in_r, out_w)),
            patch("fcntl.ioctl", side_effect=lambda _f, _c, _a: struct.pack("HHHH", 24, 80, 0, 0)),
            patch("termios.tcgetattr", return_value=[0] * 7),
            patch("termios.tcsetattr"),
            patch("tty.setraw"),
            patch("connpy.cli.hud_mux.LiveShadowInputTracker", side_effect=_spy_live),
            patch("connpy.services.completion_service.TerminalLineTracker", side_effect=_spy_line),
        ):
            stub_ns.connect_node("n_xr_ext")
    finally:
        for fd in (in_r, in_w, out_r, out_w):
            with suppress(OSError):
                os.close(fd)
    assert stub_trackers and stub_trackers[0].os_family == "nos_cisco"
    assert stub_line_trackers and stub_line_trackers[0].os_family == "nos_cisco"

    # Local core.py _on_local_os_change("cisco_ios_xr") updates tracker & _active_os_hint for capture
    local_dir = tmp_path / "local40"
    local_cfg = _make_config(
        local_dir,
        connections={
            "loc1": {"type": "connection", "host": "10.0.2.1", "protocol": "ssh", "unique_id": "uid-loc1", "tags": {"os": "iosxe"}},
        },
    )
    n_loc = node("loc1", "10.0.2.1", protocol="ssh", unique_id="uid-loc1", tags={"os": "iosxe"}, config=local_cfg)
    n_loc.mylog = io.BytesIO(b"RP/0# ")
    n_loc.cmd_byte_positions = [(0, None)]
    n_loc._completion_line_tracker = TerminalLineTracker(os_family="iosxe", protocol="ssh")
    n_loc.child = MagicMock()
    n_loc.child.child_fd = 1
    n_loc._active_os_hint = "iosxe"
    mux_loc = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="loc1",
        os_alias="iosxe",
        protocol="ssh",
        write_fn=lambda _f, mv: len(mv),
    )
    mux_loc.enter()
    try:
        async def _run_switch(**kw):
            kw["on_os_change"]("cisco_ios_xr")
            return "silent_cancel", None, None

        stream_loc = SimpleNamespace(
            stdin_fd=0,
            copilot_state={"os": "cisco_ios_xr"},
            stop_reading=lambda: None,
            start_reading=lambda: None,
            reinstall_sigwinch_and_catchup=lambda: None,
        )
        h_loc = n_loc._build_local_copilot_handler(ai_service=AIService(None))
        with (
            patch.object(CopilotInterface, "run_session", side_effect=_run_switch),
            patch("tty.setraw"),
        ):
            asyncio.run(
                asyncio.wait_for(
                    h_loc(b"RP/0# ", {"name": "loc1"}, stream_loc, 1, [(0, None)], hud_mux=mux_loc),
                    timeout=5.0,
                )
            )
        assert n_loc._completion_line_tracker.os_family == "nos_cisco"
        assert mux_loc.tracker.os_family == "nos_cisco"
        assert n_loc._active_os_hint == "cisco_ios_xr"

        async def _noop_sleep(*_a, **_kw):
            return None

        with patch("os.write"), patch("asyncio.sleep", _noop_sleep):
            asyncio.run(n_loc.inject_commands(["show ipv4 interface brief"], 1))
        CompletionStoreHub.get_store(local_cfg).close(drain=True, drain_timeout=2.0)
        captured = CompletionService(local_cfg).list_history(node_id="loc1")
        assert len(captured) == 1
        assert (captured[0]["os_family"], captured[0]["os_alias"]) == ("nos_cisco", "iosxr")
        assert captured[0]["command"] == "show ipv4 interface brief"
    finally:
        mux_loc.leave()
        CompletionStoreHub.evict_all(drain=True)


def test_spec40_cli_history_snippet_cisco_os_and_tab_choices(tmp_path: Path):
    from connpy import completion as cli_completion

    cfg = _make_config(tmp_path / "cli40")
    try:
        svc = CompletionService(cfg)
        svc.record_commands(os_hint="ios", commands=("show cli ios",))
        svc.record_commands(os_hint="iosxe", commands=("show cli xe",))
        svc.record_commands(os_hint="iosxr", commands=("show cli xr",))
        svc.record_commands(os_hint="nxos", commands=("show cli nx",))
        svc.upsert_snippet(snippet_id="sn-ios", title="IOS", command_template="show ip int br", os_family="ios")
        svc.upsert_snippet(snippet_id="sn-xr", title="XR", command_template="show ipv4 int br", os_family="iosxr")
        svc.upsert_snippet(snippet_id="sn-wc", title="WC", command_template="show version", os_family="nos_cisco")

        app = SimpleNamespace(config=cfg, services=ServiceProvider(cfg, mode="local"), nodes_list=[])

        def _run_json(handler_cls, ns_args):
            buf = io.BytesIO()
            fake_stream = SimpleNamespace(buffer=buf, flush=lambda: None, write=lambda s: buf.write(s.encode()))
            with patch("connpy.printer.get_original_stdout", return_value=fake_stream):
                handler_cls(app).dispatch(ns_args)
            return json.loads(buf.getvalue().decode("utf-8").strip())

        hist_xr = _run_json(
            completion_cli_handler.HistoryHandler,
            SimpleNamespace(history_action="list", json_output=True, query="", node="", os_family="iosxr", cli_mode="", limit=50),
        )
        assert [e["command"] for e in hist_xr["items"]] == ["show cli xr"]

        hist_wc = _run_json(
            completion_cli_handler.HistoryHandler,
            SimpleNamespace(history_action="list", json_output=True, query="", node="", os_family="nos_cisco", cli_mode="", limit=50),
        )
        assert {e["command"] for e in hist_wc["items"]} == {"show cli ios", "show cli xe", "show cli xr", "show cli nx"}

        clear_xr = _run_json(
            completion_cli_handler.HistoryHandler,
            SimpleNamespace(history_action="clear", json_output=True, node="", os_family="iosxr", clear_all=False, yes=True),
        )
        assert clear_xr["deleted_count"] == 1
        hist_after = _run_json(
            completion_cli_handler.HistoryHandler,
            SimpleNamespace(history_action="list", json_output=True, query="", node="", os_family="nos_cisco", cli_mode="", limit=50),
        )
        assert {e["command"] for e in hist_after["items"]} == {"show cli ios", "show cli xe", "show cli nx"}

        snip_xr = _run_json(
            completion_cli_handler.SnippetHandler,
            SimpleNamespace(snippet_action="list", json_output=True, os_family="iosxr", protocol="", folder_scope="", query=""),
        )
        assert {s["snippet_id"] for s in snip_xr["items"]} == {"sn-xr"}

        snip_ios = _run_json(
            completion_cli_handler.SnippetHandler,
            SimpleNamespace(snippet_action="list", json_output=True, os_family="ios", protocol="", folder_scope="", query=""),
        )
        assert {s["snippet_id"] for s in snip_ios["items"]} == {"sn-ios"}

        snip_wc = _run_json(
            completion_cli_handler.SnippetHandler,
            SimpleNamespace(snippet_action="list", json_output=True, os_family="nos_cisco", protocol="", folder_scope="", query=""),
        )
        assert {s["snippet_id"] for s in snip_wc["items"]} == {"sn-ios", "sn-xr", "sn-wc"}

        # Shell tab-completion _os_choices includes 'ios' alongside all Cisco tokens
        tree = cli_completion._build_tree([], [], [], {}, str(tmp_path))
        expected_cisco_choices = {"cisco", "ios", "iosxe", "iosxr", "nos_cisco", "nxos"}
        for words in (
            ["history", "list", "--os", ""],
            ["history", "search", "--os", ""],
            ["history", "clear", "--os", ""],
            ["snippet", "list", "--os", ""],
            ["snippet", "add", "--os", ""],
        ):
            choices = set(cli_completion.resolve_completion(words, tree))
            assert expected_cisco_choices <= choices, (words, choices)
    finally:
        CompletionStoreHub.evict_all(drain=True)


# =========================================================================
# 10. SPEC-43: Multi-Buffer VT100 Emulator, Inline DECSTBM Pinning,
#     Idempotent Row-R Clamp, Orphan DECSC/?2026h Liveness & HUD Trace
# =========================================================================


class _Spec43VT100Grid:
    """Pure-Python multi-buffer VT100 emulator for deterministic SPEC-43 verification."""

    def __init__(self, rows: int = 24, cols: int = 80, *, linux_unclamped_cud: bool = False) -> None:
        self.rows = rows
        self.cols = cols
        self.linux_unclamped_cud = linux_unclamped_cud
        self.normal_buf = [[" " for _ in range(cols)] for _ in range(rows)]
        self.alt_buf = [[" " for _ in range(cols)] for _ in range(rows)]
        self.in_alt = False
        self.cur_row = 1  # 1-indexed
        self.cur_col = 1  # 1-indexed
        self.top_marg = 1
        self.bot_marg = rows
        self.decom = False
        self.sync_active = False
        # Per-screen independent DECSC slots matching xterm/VTE/Kitty
        self.sc: list[tuple[int, int, bool]] = [(1, 1, False), (1, 1, False)]
        self.scrollback: list[str] = []
        self._buf = b""

    @property
    def buf(self) -> list[list[str]]:
        return self.alt_buf if self.in_alt else self.normal_buf

    def row_text(self, r_1idx: int) -> str:
        return "".join(self.buf[r_1idx - 1])

    def write_row(self, r_1idx: int, text: str) -> None:
        row = self.buf[r_1idx - 1]
        for idx, ch in enumerate(text[: self.cols]):
            row[idx] = ch

    def _scroll_up(self, top: int, bot: int, count: int = 1) -> None:
        grid = self.buf
        for _ in range(max(1, count)):
            if not self.in_alt and top == 1:
                self.scrollback.append("".join(grid[top - 1]))
            for r in range(top - 1, bot - 1):
                grid[r] = grid[r + 1]
            grid[bot - 1] = [" " for _ in range(self.cols)]

    def _scroll_down(self, top: int, bot: int, count: int = 1) -> None:
        grid = self.buf
        for _ in range(max(1, count)):
            for r in range(bot - 1, top - 1, -1):
                grid[r] = grid[r - 1]
            grid[top - 1] = [" " for _ in range(self.cols)]

    def _index(self) -> None:
        if self.cur_row == self.bot_marg:
            self._scroll_up(self.top_marg, self.bot_marg, 1)
        elif self.cur_row < self.rows:
            self.cur_row += 1

    def _reverse_index(self) -> None:
        if self.cur_row == self.top_marg:
            self._scroll_down(self.top_marg, self.bot_marg, 1)
        elif self.cur_row > 1:
            self.cur_row -= 1

    def _save_cursor(self) -> None:
        slot = 1 if self.in_alt else 0
        self.sc[slot] = (self.cur_row, self.cur_col, self.decom)

    def _restore_cursor(self) -> None:
        slot = 1 if self.in_alt else 0
        sr, sc, sdecom = self.sc[slot]
        self.cur_row = max(1, min(sr, self.rows))
        self.cur_col = max(1, min(sc, self.cols))
        self.decom = sdecom

    def resize(self, new_rows: int, new_cols: int, *, reflow: bool = False) -> None:
        old_rows = self.rows
        self.rows = new_rows
        self.cols = new_cols

        def _resize_one(grid: list[list[str]], is_normal: bool) -> list[list[str]]:
            if new_rows < old_rows:
                drop = old_rows - new_rows
                if reflow and is_normal:
                    self.scrollback.extend("".join(r) for r in grid[:drop])
                    return [list(r[:new_cols]) + [" "] * max(0, new_cols - len(r)) for r in grid[drop:]]
                return [list(r[:new_cols]) + [" "] * max(0, new_cols - len(r)) for r in grid[:new_rows]]
            out = [list(r[:new_cols]) + [" "] * max(0, new_cols - len(r)) for r in grid]
            while len(out) < new_rows:
                out.append([" " for _ in range(new_cols)])
            return out

        self.normal_buf = _resize_one(self.normal_buf, True)
        self.alt_buf = _resize_one(self.alt_buf, False)
        if new_rows < old_rows and reflow and not self.in_alt:
            self.cur_row = max(1, self.cur_row - (old_rows - new_rows))
        else:
            self.cur_row = max(1, min(self.cur_row, new_rows))
        self.cur_col = max(1, min(self.cur_col, new_cols))
        self.bot_marg = new_rows if self.bot_marg >= old_rows else min(self.bot_marg, new_rows)
        self.top_marg = min(self.top_marg, max(1, self.bot_marg - 1))
        for idx in (0, 1):
            sr, sc, sd = self.sc[idx]
            self.sc[idx] = (max(1, min(sr, new_rows)), max(1, min(sc, new_cols)), sd)

    def feed(self, data: bytes) -> None:
        buf = self._buf + data
        self._buf = b""
        i = 0
        n = len(buf)
        while i < n:
            b = buf[i]
            if b == 0x1B:
                if i + 1 >= n:
                    self._buf = buf[i:]
                    return
                nxt = buf[i + 1]
                if nxt == ord("7"):
                    self._save_cursor()
                    i += 2
                    continue
                if nxt == ord("8"):
                    self._restore_cursor()
                    i += 2
                    continue
                if nxt == ord("c"):
                    self.in_alt = False
                    self.normal_buf = [[" " for _ in range(self.cols)] for _ in range(self.rows)]
                    self.alt_buf = [[" " for _ in range(self.cols)] for _ in range(self.rows)]
                    self.cur_row, self.cur_col = 1, 1
                    self.top_marg, self.bot_marg = 1, self.rows
                    self.decom = False
                    self.sync_active = False
                    self.sc = [(1, 1, False), (1, 1, False)]
                    i += 2
                    continue
                if nxt == ord("D"):
                    self._index()
                    i += 2
                    continue
                if nxt == ord("E"):
                    self.cur_col = 1
                    self._index()
                    i += 2
                    continue
                if nxt == ord("M"):
                    self._reverse_index()
                    i += 2
                    continue
                if nxt == ord("]"):
                    bel = buf.find(b"\x07", i + 2)
                    st = buf.find(b"\x1b\\", i + 2)
                    if bel != -1 and (st == -1 or bel < st):
                        i = bel + 1
                        continue
                    if st != -1:
                        i = st + 2
                        continue
                    self._buf = buf[i:]
                    return
                if nxt == ord("["):
                    j = i + 2
                    while j < n and 0x20 <= buf[j] <= 0x3F:
                        j += 1
                    if j >= n:
                        self._buf = buf[i:]
                        return
                    params = buf[i + 2 : j]
                    final = chr(buf[j])
                    i = j + 1
                    self._handle_csi(params, final)
                    continue
                i += 2
                continue
            if b == 0x0D:
                self.cur_col = 1
            elif b == 0x0A:
                self._index()
            elif b >= 0x20 and b != 0x7F:
                ch = buf[i : i + 1].decode("latin1")
                if b >= 0xC0:
                    # Decode UTF-8 sequence if complete
                    seq_len = 2 if (b & 0xE0) == 0xC0 else 3 if (b & 0xF0) == 0xE0 else 4
                    if i + seq_len > n:
                        self._buf = buf[i:]
                        return
                    ch = buf[i : i + seq_len].decode("utf-8", errors="replace")
                    i += seq_len
                    self.buf[self.cur_row - 1][self.cur_col - 1] = ch
                    if self.cur_col < self.cols:
                        self.cur_col += 1
                    continue
                self.buf[self.cur_row - 1][self.cur_col - 1] = ch
                if self.cur_col < self.cols:
                    self.cur_col += 1
            i += 1

    def _handle_csi(self, params: bytes, final: str) -> None:
        if params == b"!" and final == "p":  # DECSTR
            self.top_marg, self.bot_marg = 1, self.rows
            self.decom = False
            self.sync_active = False
            self.sc[1 if self.in_alt else 0] = (1, 1, False)
            return
        if params.startswith(b"?") and final in ("h", "l"):
            is_set = final == "h"
            for part in params[1:].split(b";"):
                if part == b"1049":
                    if is_set:
                        if not self.in_alt:
                            self.sc[0] = (self.cur_row, self.cur_col, self.decom)
                        self.in_alt = True
                        self.alt_buf = [[" " for _ in range(self.cols)] for _ in range(self.rows)]
                        self.top_marg, self.bot_marg = 1, self.rows
                    else:
                        self.in_alt = False
                        sr, sc, sd = self.sc[0]
                        self.cur_row = max(1, min(sr, self.rows))
                        self.cur_col = max(1, min(sc, self.cols))
                        self.decom = sd
                        self.top_marg, self.bot_marg = 1, self.rows
                elif part in (b"47", b"1047"):
                    self.in_alt = is_set
                    if is_set and part == b"1047":
                        self.alt_buf = [[" " for _ in range(self.cols)] for _ in range(self.rows)]
                    self.top_marg, self.bot_marg = 1, self.rows
                elif part == b"2026":
                    self.sync_active = is_set
                elif part == b"6":
                    self.decom = is_set
            return
        if final == "m" or final == "n":
            return
        if params == b"" and final == "s":
            self._save_cursor()
            return
        if params == b"" and final == "u":
            self._restore_cursor()
            return
        if final == "r" and all(c in b"0123456789;" for c in params):
            parts = params.split(b";") if params else []
            top = int(parts[0]) if parts and parts[0] else 1
            bot = int(parts[1]) if len(parts) > 1 and parts[1] else self.rows
            top = max(1, top)
            bot = min(self.rows, bot) if bot > 0 else self.rows
            if top < bot:
                self.top_marg, self.bot_marg = top, bot
                self.cur_row = self.top_marg if self.decom else 1
                self.cur_col = 1
            return
        if final in ("H", "f") and all(c in b"0123456789;" for c in params):
            parts = params.split(b";") if params else []
            r = int(parts[0]) if parts and parts[0] else 1
            c = int(parts[1]) if len(parts) > 1 and parts[1] else 1
            if self.decom:
                self.cur_row = max(self.top_marg, min(self.top_marg + max(1, r) - 1, self.bot_marg))
            else:
                self.cur_row = max(1, min(r, self.rows))
            self.cur_col = max(1, min(c, self.cols))
            return
        if final == "d" and all(c in b"0123456789;" for c in params):
            r = int(params.split(b";", 1)[0]) if params else 1
            self.cur_row = max(1, min(max(1, r), self.rows))
            return
        if final == "A" and all(c in b"0123456789" for c in params):
            amt = max(1, int(params)) if params else 1
            self.cur_row = max(1, self.cur_row - amt)
            return
        if final == "B" and all(c in b"0123456789" for c in params):
            amt = max(1, int(params)) if params else 1
            limit = self.rows if (self.linux_unclamped_cud or self.cur_row > self.bot_marg) else self.bot_marg
            self.cur_row = min(limit, self.cur_row + amt)
            return
        if final == "E" and all(c in b"0123456789" for c in params):
            amt = max(1, int(params)) if params else 1
            limit = self.rows if (self.linux_unclamped_cud or self.cur_row > self.bot_marg) else self.bot_marg
            self.cur_row = min(limit, self.cur_row + amt)
            self.cur_col = 1
            return
        if final == "e" and all(c in b"0123456789" for c in params):
            amt = max(1, int(params)) if params else 1
            limit = self.rows if (self.linux_unclamped_cud or self.cur_row > self.bot_marg) else self.bot_marg
            self.cur_row = min(limit, self.cur_row + amt)
            return
        if final == "L" and all(c in b"0123456789" for c in params):
            amt = max(1, int(params)) if params else 1
            if self.top_marg <= self.cur_row <= self.bot_marg:
                self._scroll_down(self.cur_row, self.bot_marg, amt)
            return
        if final == "M" and all(c in b"0123456789" for c in params):
            amt = max(1, int(params)) if params else 1
            if self.top_marg <= self.cur_row <= self.bot_marg:
                self._scroll_up(self.cur_row, self.bot_marg, amt)
            return
        if final == "S" and all(c in b"0123456789" for c in params):
            amt = max(1, int(params)) if params else 1
            self._scroll_up(self.top_marg, self.bot_marg, amt)
            return
        if final == "T" and all(c in b"0123456789" for c in params):
            amt = max(1, int(params)) if params else 1
            self._scroll_down(self.top_marg, self.bot_marg, amt)
            return
        if final == "K":
            mode = int(params) if params.isdigit() else 0
            row = self.buf[self.cur_row - 1]
            if mode == 2:
                self.buf[self.cur_row - 1] = [" " for _ in range(self.cols)]
            elif mode == 1:
                for c in range(self.cur_col):
                    row[c] = " "
            else:
                for c in range(self.cur_col - 1, self.cols):
                    row[c] = " "
            return
        if final == "J":
            body = params[1:] if params.startswith(b"?") else params
            mode = int(body) if body.isdigit() else 0
            if mode in (2, 3):
                for r in range(self.rows):
                    self.buf[r] = [" " for _ in range(self.cols)]
            elif mode == 0:
                for c in range(self.cur_col - 1, self.cols):
                    self.buf[self.cur_row - 1][c] = " "
                for r in range(self.cur_row, self.rows):
                    self.buf[r] = [" " for _ in range(self.cols)]
            elif mode == 1:
                for r in range(self.cur_row - 1):
                    self.buf[r] = [" " for _ in range(self.cols)]
                for c in range(self.cur_col):
                    self.buf[self.cur_row - 1][c] = " "


@pytest.mark.parametrize("linux_unclamped", [False, True], ids=["vt510", "linux_vt"])
@pytest.mark.parametrize("split_mode", ["whole", "byte"], ids=["whole", "1byte"])
@pytest.mark.parametrize("start_row", [1, 10], ids=["row1", "row10"])
def test_spec43_repro1_decstr_cud_pins_hud_and_preserves_col(
    linux_unclamped: bool, split_mode: str, start_row: int
) -> None:
    frames: list[bytes] = []
    mux = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="pe1",
        protocol="ssh",
        write_fn=lambda _f, mv: (frames.append(bytes(mv)), len(mv))[1],
    )
    emu = _Spec43VT100Grid(24, 80, linux_unclamped_cud=linux_unclamped)
    mux.enter()
    emu.feed(b"".join(frames))
    frames.clear()

    emu.feed(f"\x1b[{start_row};12H".encode("ascii"))
    payload = b"\x1b[!p\x1b[999B=== PISO LA BARRA ===\r\n\r\n\r\nuser@host:~$ "
    if split_mode == "whole":
        mux.write_remote_output(payload)
    else:
        for ch in payload:
            mux.write_remote_output(bytes([ch]))
    out = b"".join(frames)
    assert b"\x1b[23d" in out
    emu.feed(out)
    assert "pe1" in emu.row_text(24)
    assert "PISO LA BARRA" not in emu.row_text(24)
    assert "user@host:~$" in emu.row_text(23)
    assert emu.cur_row <= 23
    assert emu.bot_marg == 23


@pytest.mark.parametrize("split_mode", ["whole", "byte"], ids=["whole", "1byte"])
def test_spec43_repro2_ris_cud_inline_repin(split_mode: str) -> None:
    frames: list[bytes] = []
    mux = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="pe2",
        protocol="ssh",
        write_fn=lambda _f, mv: (frames.append(bytes(mv)), len(mv))[1],
    )
    emu = _Spec43VT100Grid(24, 80, linux_unclamped_cud=True)
    mux.enter()
    emu.feed(b"".join(frames))
    frames.clear()

    payload = b"\x1bc\x1b[999B=== TRAS RIS ===\r\n\r\n\r\nuser@host:~$ "
    if split_mode == "whole":
        mux.write_remote_output(payload)
    else:
        for ch in payload:
            mux.write_remote_output(bytes([ch]))
    out = b"".join(frames)
    assert b"\x1bc\x1b[1;23r\x1b[?6l" in out
    emu.feed(out)
    assert "pe2" in emu.row_text(24)
    assert "TRAS RIS" not in emu.row_text(24)
    assert emu.cur_row <= 23
    assert emu.bot_marg == 23


@pytest.mark.parametrize("exit_mode", ["47", "1047"], ids=["rmcup_47", "rmcup_1047"])
@pytest.mark.parametrize("split_mode", ["whole", "byte"], ids=["whole", "1byte"])
@pytest.mark.parametrize("fire_stale_defer", [False, True], ids=["fresh_defer", "stale_defer"])
def test_spec43_repro3_alt_screen_atomic_sync_and_post_ttl_rmcup_1byte(
    exit_mode: str, split_mode: str, fire_stale_defer: bool
) -> None:
    now = [100.0]
    timers: list = []
    frames: list[bytes] = []
    mux = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="pe3",
        protocol="ssh",
        clock=lambda: now[0],
        timer_scheduler=lambda delay, cb: (timers.append((delay, cb)), lambda: None)[1],
        write_fn=lambda _f, mv: (frames.append(bytes(mv)), len(mv))[1],
    )
    emu = _Spec43VT100Grid(24, 80, linux_unclamped_cud=True)
    mux.enter()
    emu.feed(b"".join(frames))
    frames.clear()

    # Part A: ?1049h + CUD + ?1049l + atomic ?2026h preservation across ?1049h
    mux.write_remote_output(b"\x1b[?2026h\x1b[?1049h\x1b[999B=== ALT SCREEN ===\r\n\r\n\r\n")
    assert mux.sanitizer.remote_sync_output_active is True
    assert mux.alt_screen_active is True
    mux.write_remote_output(b"\x1b[?2026l")
    assert mux.sanitizer.remote_sync_output_active is False
    emu.feed(b"".join(frames))
    assert "Alt-Screen" in emu.row_text(24)
    assert emu.cur_row <= 23
    assert emu.bot_marg == 23
    frames.clear()
    mux.write_remote_output(b"\x1b[?1049l")
    emu.feed(b"".join(frames))
    assert mux.alt_screen_active is False
    assert emu.bot_marg == 23
    frames.clear()

    # Part B: Post-TTL legacy ?47l\x1b8 / ?1047l\x1b8 (whole & 1-byte split!) preserves sc[0]=(14, 7)
    emu.feed(b"\x1b[14;7H")
    mux.write_remote_output(f"\x1b7\x1b[?{exit_mode}h".encode("ascii"))
    emu.feed(b"".join(frames))
    assert emu.sc[0][:2] == (14, 7)
    frames.clear()

    # Advance well past DECSC_ORPHAN_TTL_SECONDS (0.250s)
    now[0] += 10.0
    if fire_stale_defer:
        # Simulate a stale _decsc_defer_since older than MAX_DECSC_DEFER_SECONDS (0.500s)
        mux._decsc_defer_since = now[0] - 1.0
        mux._hud_dirty = True

    rmcup = f"\x1b[2J\x1b[?{exit_mode}l\x1b8".encode("ascii")
    if split_mode == "whole":
        mux.write_remote_output(rmcup)
    else:
        for ch in rmcup:
            mux.write_remote_output(bytes([ch]))
    out = b"".join(frames)
    # Never emit DECSC (\x1b7) between ?47l/?1047l and \x1b8
    exit_seq = f"\x1b[?{exit_mode}l".encode("ascii")
    pos_exit = out.index(exit_seq)
    pos_rc = out.index(b"\x1b8", pos_exit)
    assert b"\x1b7" not in out[pos_exit:pos_rc]
    emu.feed(out)
    assert (emu.cur_row, emu.cur_col) == (14, 7)
    assert mux.alt_screen_active is False
    assert emu.bot_marg == 23


def test_spec43_orphan_47l_without_decrc_recovers_after_ttl() -> None:
    now = [200.0]
    timers: list = []
    frames: list[bytes] = []
    mux = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="pe47",
        protocol="ssh",
        clock=lambda: now[0],
        timer_scheduler=lambda delay, cb: (timers.append((delay, cb)), lambda: None)[1],
        write_fn=lambda _f, mv: (frames.append(bytes(mv)), len(mv))[1],
    )
    mux.enter()
    mux.write_remote_output(b"\x1b7\x1b[?47h")
    now[0] += 5.0
    frames.clear()
    for ch in b"\x1b[2J\x1b[?47l":
        mux.write_remote_output(bytes([ch]))
    assert mux.alt_screen_active is False
    assert mux.sanitizer.deferred_repaint_after_decrc is True
    # No \x1b8 arrives; advance past 0.250s TTL and fire timer
    now[0] += 0.260
    frames.clear()
    timers[-1][1]()
    assert b"pe47" in b"".join(frames)
    assert mux._hud_dirty is False


def test_spec43_repro4_decsc_ed_orphan_and_antistarvation_and_ephemeral_dirty() -> None:
    # (a) Orphan recovery via timer AND direct post-TTL write/refresh without timer
    for via_timer in (True, False):
        now = [50.0]
        timers: list = []
        frames: list[bytes] = []
        mux = HudTerminalMux(
            stdout_fd=1,
            rows=24,
            cols=80,
            node_id="pe4",
            protocol="ssh",
            clock=lambda _n=now: _n[0],
            timer_scheduler=lambda delay, cb, _t=timers: (_t.append((delay, cb)), lambda: None)[1],
            write_fn=lambda _f, mv, _fr=frames: (_fr.append(bytes(mv)), len(mv))[1],
        )
        mux.enter()
        frames.clear()
        burst = b"\x1b7\x1b[2J\x1b[H" + "".join(f"{k}\r\n" for k in range(1, 61)).encode("ascii")
        mux.write_remote_output(burst)
        assert mux.sanitizer.deferred_repaint_after_decrc is True
        assert mux._hud_dirty is True
        now[0] += 0.260
        frames.clear()
        if via_timer:
            timers[-1][1]()
        else:
            mux.refresh_hud(force=False)
        assert b"pe4" in b"".join(frames)
        assert mux._hud_dirty is False

    # (b) Repeated orphan \x1b7 every 0.100s cannot starve past MAX_DECSC_DEFER_SECONDS (0.500s)
    now2 = [10.0]
    timers2: list = []
    frames2: list[bytes] = []
    mux2 = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="starve",
        protocol="ssh",
        clock=lambda: now2[0],
        timer_scheduler=lambda delay, cb: (timers2.append((delay, cb)), lambda: None)[1],
        write_fn=lambda _f, mv: (frames2.append(bytes(mv)), len(mv))[1],
    )
    mux2.enter()
    frames2.clear()
    for step in range(5):
        mux2.write_remote_output(b"\x1b7\x1b[2J")
        if step < 4:
            now2[0] += 0.100
    now2[0] += 0.110  # Total elapsed >= 0.500s from first defer
    frames2.clear()
    mux2.write_remote_output(b"x")
    assert b"starve" in b"".join(frames2)
    assert mux2.sanitizer.remote_cursor_saved is False

    # (c) Ephemeral res.need_repaint under DECSC latches _hud_dirty
    now3 = [10.0]
    frames3: list[bytes] = []
    mux3 = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="ephem",
        protocol="ssh",
        clock=lambda: now3[0],
        write_fn=lambda _f, mv: (frames3.append(bytes(mv)), len(mv))[1],
    )
    mux3.enter()
    mux3.write_remote_output(b"\x1b7")
    mux3.write_remote_output(b"\x1b[1;24r")
    assert mux3._hud_dirty is True
    now3[0] += 0.260
    frames3.clear()
    mux3.refresh_hud(force=False)
    assert b"ephem" in b"".join(frames3)


def test_spec43_reflow_vs_nonreflow_vertical_shrink_and_alt_screen_shrink() -> None:
    # (a) Modern reflow terminal: \x1bD\x1b[A is an exact identity on (19, 9)
    frames_r: list[bytes] = []
    mux_r = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="reflow",
        write_fn=lambda _f, mv: (frames_r.append(bytes(mv)), len(mv))[1],
    )
    emu_r = _Spec43VT100Grid(24, 80)
    mux_r.enter()
    emu_r.feed(b"".join(frames_r))
    emu_r.write_row(18, "L18")
    emu_r.write_row(19, "L19")
    emu_r.write_row(23, "PROMPT$ ")
    emu_r.cur_row, emu_r.cur_col = 23, 9
    frames_r.clear()
    emu_r.resize(20, 80, reflow=True)
    assert (emu_r.cur_row, emu_r.cur_col) == (19, 9)
    assert emu_r.bot_marg == 20
    assert mux_r.on_terminal_resize(20, 80) == (19, 80)
    out_r = b"".join(frames_r)
    assert b"\x1bD\x1b[A" in out_r
    emu_r.feed(out_r)
    assert (emu_r.cur_row, emu_r.cur_col) == (19, 9)
    assert emu_r.row_text(14).startswith("L18")
    assert "reflow" in emu_r.row_text(20)

    # (b) Non-reflow clamping terminal: \x1bD\x1b[A lifts cursor + prompt from row 20 -> row 19
    frames_n: list[bytes] = []
    mux_n = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="nonref",
        write_fn=lambda _f, mv: (frames_n.append(bytes(mv)), len(mv))[1],
    )
    emu_n = _Spec43VT100Grid(24, 80)
    mux_n.enter()
    emu_n.feed(b"".join(frames_n))
    emu_n.write_row(20, "PROMPT$ ")
    emu_n.cur_row, emu_n.cur_col = 20, 9
    frames_n.clear()
    emu_n.resize(20, 80, reflow=False)
    assert (emu_n.cur_row, emu_n.cur_col) == (20, 9)
    assert mux_n.on_terminal_resize(20, 80) == (19, 80)
    out_n = b"".join(frames_n)
    assert b"\x1bD\x1b[A" in out_n
    emu_n.feed(out_n)
    assert (emu_n.cur_row, emu_n.cur_col) == (19, 9)
    assert emu_n.row_text(19).startswith("PROMPT$ ")
    assert "nonref" in emu_n.row_text(20)
    emu_n.feed(b"ls")
    assert emu_n.row_text(19).startswith("PROMPT$ ls")
    assert "nonref" in emu_n.row_text(20)

    # (c) Shrink during Alt-Screen followed by ?1049l emits \x1bD\x1b[A
    frames_a: list[bytes] = []
    mux_a = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="altshr",
        write_fn=lambda _f, mv: (frames_a.append(bytes(mv)), len(mv))[1],
    )
    mux_a.enter()
    mux_a.write_remote_output(b"\x1b[?1049h")
    mux_a.on_terminal_resize(20, 80)
    assert mux_a.sanitizer.normal_screen_shrunk_in_alt is True
    frames_a.clear()
    mux_a.write_remote_output(b"\x1b[?1049l")
    assert b"\x1b[?1049l\x1bD\x1b[A" in b"".join(frames_a)
    assert mux_a.sanitizer.normal_screen_shrunk_in_alt is False


def test_spec43_sync_2026h_orphan_liveness_decsc_dormant_and_modal() -> None:
    # (a) Unclosed ?2026h expires & writes ?2026l even while decsc_blocking is True
    now_a = [0.0]
    sync_timers_a: list = []
    frames_a: list[bytes] = []
    mux_a = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="synca",
        clock=lambda: now_a[0],
        timer_scheduler=lambda delay, cb: (sync_timers_a.append((delay, cb)), lambda: None)[1],
        write_fn=lambda _f, mv: (frames_a.append(bytes(mv)), len(mv))[1],
    )
    mux_a.enter()
    mux_a.write_remote_output(b"\x1b[?2026h")
    now_a[0] = 0.100
    mux_a.write_remote_output(b"\x1b7partial")
    now_a[0] = 0.250
    frames_a.clear()
    # First timer registered is sync timer (0.250s from t=0.0)
    sync_timers_a[0][1]()
    assert b"\x1b[?2026l" in b"".join(frames_a)
    assert mux_a._pending_sync_close is False
    assert mux_a.sanitizer.remote_cursor_saved is True

    # (b) Unclosed ?2026h while in < 8x40 dormant mode + active -> dormant teardown
    now_b = [0.0]
    timers_b: list = []
    frames_b: list[bytes] = []
    mux_b = HudTerminalMux(
        stdout_fd=1,
        rows=6,
        cols=80,
        node_id="syncb",
        clock=lambda: now_b[0],
        timer_scheduler=lambda delay, cb: (timers_b.append((delay, cb)), lambda: None)[1],
        write_fn=lambda _f, mv: (frames_b.append(bytes(mv)), len(mv))[1],
    )
    mux_b.enter()
    mux_b.write_remote_output(b"\x1b[?2026h")
    now_b[0] = 0.260
    frames_b.clear()
    timers_b[-1][1]()
    assert b"\x1b[?2026l" in b"".join(frames_b)
    assert mux_b._pending_sync_close is False

    # (c) Unclosed ?2026h inside modal backlog arms sync timer on resume_from_modal
    now_c = [0.0]
    timers_c: list = []
    frames_c: list[bytes] = []
    mux_c = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="syncc",
        clock=lambda: now_c[0],
        timer_scheduler=lambda delay, cb: (timers_c.append((delay, cb)), lambda: None)[1],
        write_fn=lambda _f, mv: (frames_c.append(bytes(mv)), len(mv))[1],
    )
    mux_c.enter()
    mux_c.suspend_for_modal(reset_scroll_region=False)
    mux_c.write_remote_output(b"\x1b[?2026hFRAME")
    timers_c.clear()
    mux_c.resume_from_modal()
    assert mux_c.sanitizer.remote_sync_output_active is True
    assert timers_c
    now_c[0] = 0.260
    frames_c.clear()
    timers_c[-1][1]()
    assert b"\x1b[?2026l" in b"".join(frames_c)


def test_spec43_il_dl_su_sd_ed3_submargin_and_private_csi() -> None:
    san = HudStreamSanitizer(24, 80)
    # Single-integer IL/DL/SU/SD clamp to <= 23 and request repaint
    for seq_ch in (b"L", b"M", b"S", b"T"):
        res = san.sanitize(b"\x1b[999" + seq_ch)
        assert res.data == b"\x1b[23" + seq_ch
        assert res.need_repaint is True
        assert res.saw_vertical_jump is True

    # ED 3, ED 1, leading zeros, selective ?2J repaint
    for ed in (b"\x1b[3J", b"\x1b[1J", b"\x1b[02J", b"\x1b[?2J"):
        assert san.sanitize(ed).need_repaint is True

    # Private/multi-param S/T pass through untouched
    assert san.sanitize(b"\x1b[?1;1;0S").data == b"\x1b[?1;1;0S"
    assert san.sanitize(b"\x1b[1;2;3;4;5T").data == b"\x1b[1;2;3;4;5T"

    # Sub-margin \x1b[5;15r preserved across repaint and CUD clamps to \x1b[22B
    frames: list[bytes] = []
    mux = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="subm",
        write_fn=lambda _f, mv: (frames.append(bytes(mv)), len(mv))[1],
    )
    emu = _Spec43VT100Grid(24, 80)
    mux.enter()
    emu.feed(b"".join(frames))
    frames.clear()
    mux.write_remote_output(b"\x1b[5;15r\x1b[999B")
    out = b"".join(frames)
    assert b"\x1b[22B" in out
    assert b"\x1b[5;15r" in out
    emu.feed(out)
    assert (emu.top_marg, emu.bot_marg) == (5, 15)
    assert emu.cur_row == 15


def test_spec43_hud_trace_security_fifo_and_redaction(tmp_path: Path, monkeypatch) -> None:
    import stat as _stat

    # 1. Unset env var -> _trace_sink is None
    monkeypatch.delenv("CONNPY_HUD_TRACE", raising=False)
    mux_off = HudTerminalMux(stdout_fd=1, rows=24, cols=80, write_fn=lambda _f, mv: len(mv))
    assert mux_off._trace_sink is None
    mux_off.leave()

    # 2. Valid file -> mode 0o600, JSONL, closed on leave() and __del__
    trace_file = tmp_path / "hud.jsonl"
    mux_on = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="tr",
        trace_path=trace_file,
        write_fn=lambda _f, mv: len(mv),
    )
    assert mux_on._trace_sink is not None
    fd_num = mux_on._trace_sink._fd
    assert _stat.S_IMODE(os.fstat(fd_num).st_mode) == 0o600
    mux_on.enter()
    mux_on.tracker.is_sensitive_or_echo_off = True
    mux_on.write_remote_output(b"SUPER_SECRET_PW")
    # Transition chunk: was_sensitive_before=True clears to False via prompt
    mux_on.tracker.is_sensitive_or_echo_off = False
    with patch.object(mux_on.tracker, "is_sensitive_or_echo_off", True):
        mux_on.write_scroll_region_output(b"OVERLAY_SECRET")
        mux_on.refresh_hud(force=True)
    mux_on.leave()
    with pytest.raises(OSError):
        os.fstat(fd_num)
    raw_log = trace_file.read_text(encoding="utf-8")
    assert "SUPER_SECRET_PW" not in raw_log
    assert "OVERLAY_SECRET" not in raw_log
    assert "<redacted:sensitive>" in raw_log
    records = [json.loads(ln) for ln in raw_log.splitlines() if ln.strip()]
    assert {r["event"] for r in records} >= {"enter", "remote_out", "scroll_overlay", "refresh"}

    # __del__ closes fd even without leave()
    del_file = tmp_path / "hud_del.jsonl"
    mux_del = HudTerminalMux(stdout_fd=1, rows=24, cols=80, trace_path=del_file, write_fn=lambda _f, mv: len(mv))
    del_fd = mux_del._trace_sink._fd
    del mux_del
    with pytest.raises(OSError):
        os.fstat(del_fd)

    # 3. Readerless FIFO counterexample: completes immediately without blocking
    fifo_path = tmp_path / "trace.fifo"
    os.mkfifo(fifo_path)
    t0 = time.monotonic()
    mux_fifo = HudTerminalMux(stdout_fd=1, rows=24, cols=80, trace_path=fifo_path, write_fn=lambda _f, mv: len(mv))
    assert (time.monotonic() - t0) < 0.2
    assert mux_fifo._trace_sink is None
    mux_fifo.leave()

    # 4. Symlink (O_NOFOLLOW), directory, missing parent dir -> rejected non-fatally
    sym_path = tmp_path / "trace.link"
    sym_path.symlink_to(trace_file)
    for bad in (sym_path, tmp_path, tmp_path / "no_such_dir" / "t.jsonl"):
        m_bad = HudTerminalMux(stdout_fd=1, rows=24, cols=80, trace_path=bad, write_fn=lambda _f, mv: len(mv))
        assert m_bad._trace_sink is None
        m_bad.leave()

    # 5. Mid-session ENOSPC closes sink non-fatally
    err_file = tmp_path / "err.jsonl"
    mux_err = HudTerminalMux(stdout_fd=1, rows=24, cols=80, trace_path=err_file, write_fn=lambda _f, mv: len(mv))
    with patch("connpy.cli.hud_mux.os.write", side_effect=OSError(errno.ENOSPC, "No space")):
        mux_err.write_remote_output(b"hello")
    assert mux_err._trace_sink is None
    mux_err.leave()


def test_spec43_write_scroll_region_output_clamp_ordering() -> None:
    """Clamp runs while bot_marg == R before fallback DECSTBM lowers bot_marg to R-1."""
    # (a) Reflow case: cur_row = R - 1, hw_margin_bot = R -> NO extra scroll / NO shift to R - 2
    frames_r: list[bytes] = []
    mux_r = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="ovref",
        write_fn=lambda _f, mv: (frames_r.append(bytes(mv)), len(mv))[1],
    )
    emu_r = _Spec43VT100Grid(24, 80)
    mux_r.enter()
    emu_r.feed(b"".join(frames_r))
    emu_r.write_row(22, "KEEP22")
    emu_r.write_row(23, "PROMPT$ ")
    emu_r.cur_row, emu_r.cur_col = 23, 9
    emu_r.top_marg, emu_r.bot_marg = 1, 24
    mux_r._hw_margin_bot = 24
    mux_r._normal_hw_margin_bot = 24
    mux_r._clamp_cursor_off_hud_row = True
    mux_r._stale_hud_rows.clear()
    frames_r.clear()

    mux_r.write_scroll_region_output(b"\x1b7\x1b[1;1HOV\x1b8")
    out_r = b"".join(frames_r)
    assert out_r.startswith(b"\x1b[?2026h\x1bD\x1b[A\x1b7\x1b[1;23r\x1b[?6l\x1b8")
    assert out_r.count(b"\x1bD\x1b[A") == 1
    emu_r.feed(out_r)
    assert (emu_r.cur_row, emu_r.cur_col) == (23, 9)
    assert emu_r.row_text(22).startswith("KEEP22")
    assert emu_r.row_text(23).startswith("PROMPT$ ")
    assert "ovref" in emu_r.row_text(24)
    assert emu_r.bot_marg == 23
    assert mux_r._clamp_cursor_off_hud_row is False

    # (b) Non-reflow case: cur_row = R, hw_margin_bot = R -> lifts prompt from R to R - 1
    frames_n: list[bytes] = []
    mux_n = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="ovnon",
        write_fn=lambda _f, mv: (frames_n.append(bytes(mv)), len(mv))[1],
    )
    emu_n = _Spec43VT100Grid(24, 80)
    mux_n.enter()
    emu_n.feed(b"".join(frames_n))
    emu_n.write_row(24, "PROMPT$ ")
    emu_n.cur_row, emu_n.cur_col = 24, 9
    emu_n.top_marg, emu_n.bot_marg = 1, 24
    mux_n._hw_margin_bot = 24
    mux_n._normal_hw_margin_bot = 24
    mux_n._clamp_cursor_off_hud_row = True
    mux_n._stale_hud_rows.clear()
    frames_n.clear()

    mux_n.write_scroll_region_output(b"\x1b7\x1b[1;1HOV\x1b8")
    out_n = b"".join(frames_n)
    assert out_n.count(b"\x1bD\x1b[A") == 1
    emu_n.feed(out_n)
    assert (emu_n.cur_row, emu_n.cur_col) == (23, 9)
    assert emu_n.row_text(23).startswith("PROMPT$ ")
    assert "ovnon" in emu_n.row_text(24)
    assert emu_n.bot_marg == 23
    assert mux_n._clamp_cursor_off_hud_row is False


def test_spec43_resume_from_modal_repin_and_trailing_orphan_decsc() -> None:
    """Modal resume re-pins before replay and preserves trailing orphan DECSC without extra scroll."""
    # Variant 1: Immediate repaint with multi-line + CUD backlog after reset_scroll_region=True
    frames_1: list[bytes] = []
    mux_1 = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="mod1",
        write_fn=lambda _f, mv: (frames_1.append(bytes(mv)), len(mv))[1],
    )
    emu_1 = _Spec43VT100Grid(24, 80, linux_unclamped_cud=True)
    mux_1.enter()
    emu_1.feed(b"".join(frames_1))
    frames_1.clear()

    mux_1.suspend_for_modal(reset_scroll_region=True)
    emu_1.feed(b"".join(frames_1))
    assert emu_1.bot_marg == 24
    assert mux_1._clamp_cursor_off_hud_row is True
    frames_1.clear()

    backlog_1 = "".join(f"L{k}\r\n" for k in range(1, 26)).encode("ascii") + b"\x1b[999BPROMPT1$ "
    mux_1.write_remote_output(backlog_1)
    mux_1.resume_from_modal()
    out_1 = b"".join(frames_1)
    assert b"\x1bD\x1b[A\x1b7\x1b[1;23r\x1b[?6l\x1b8" in out_1
    assert out_1.index(b"\x1b[1;23r") < out_1.index(b"L1\r\n")
    emu_1.feed(out_1)
    assert emu_1.bot_marg == 23
    assert emu_1.cur_row <= 23
    assert "PROMPT1$" in emu_1.row_text(23)
    assert "mod1" in emu_1.row_text(24)
    assert mux_1._clamp_cursor_off_hud_row is False

    # Variant 2: Trailing orphan DECSC across 20+ lines -> re-pins BEFORE replay, defers HUD repaint,
    # clears _clamp_cursor_off_hud_row, arms timer, and repaints at +0.250s with zero extra scroll
    now_2 = [10.0]
    timers_2: list = []
    frames_2: list[bytes] = []
    mux_2 = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="mod2",
        clock=lambda: now_2[0],
        timer_scheduler=lambda delay, cb: (timers_2.append((delay, cb)), lambda: None)[1],
        write_fn=lambda _f, mv: (frames_2.append(bytes(mv)), len(mv))[1],
    )
    emu_2 = _Spec43VT100Grid(24, 80, linux_unclamped_cud=True)
    mux_2.enter()
    emu_2.feed(b"".join(frames_2))
    frames_2.clear()

    mux_2.suspend_for_modal(reset_scroll_region=True)
    emu_2.feed(b"".join(frames_2))
    assert emu_2.bot_marg == 24
    assert mux_2._clamp_cursor_off_hud_row is True
    frames_2.clear()

    backlog_2 = "".join(f"line{k}\r\n" for k in range(1, 25)).encode("ascii") + b"TAIL$ \x1b7"
    mux_2.write_remote_output(backlog_2)
    timers_2.clear()
    mux_2.resume_from_modal()
    out_2 = b"".join(frames_2)
    # Re-pin occurred before replay, and trailing \x1b7 deferred HUD repaint
    assert out_2.index(b"\x1b[1;23r") < out_2.index(b"line1\r\n")
    assert b"mod2" not in out_2
    assert mux_2._clamp_cursor_off_hud_row is False
    assert mux_2._hw_margin_bot == 23
    assert mux_2._hud_dirty is True
    assert mux_2.sanitizer.remote_cursor_saved is True
    assert mux_2._decsc_timer_cancel is not None
    assert len(timers_2) == 1

    emu_2.feed(out_2)
    saved_row, saved_col = emu_2.cur_row, emu_2.cur_col
    assert saved_row <= 23
    assert emu_2.sc[0][:2] == (saved_row, saved_col)
    row22_before = emu_2.row_text(22)
    row23_before = emu_2.row_text(23)
    assert emu_2.bot_marg == 23

    # Fire DECSC timeout at +0.250s -> repaints row 24 with ZERO extra scroll or cursor shift to R-2
    now_2[0] += 0.250
    frames_2.clear()
    timers_2[-1][1]()
    timeout_out = b"".join(frames_2)
    assert b"\x1bD\x1b[A" not in timeout_out
    assert b"mod2" in timeout_out
    emu_2.feed(timeout_out)
    assert (emu_2.cur_row, emu_2.cur_col) == (saved_row, saved_col)
    assert emu_2.row_text(22) == row22_before
    assert emu_2.row_text(23) == row23_before
    assert "mod2" in emu_2.row_text(24)
    assert mux_2._hud_dirty is False

    # Variant 3: Pre-modal DECSC active during suspend_for_modal(reset_scroll_region=True)
    # -> resume does NOT clobber pre-modal DECSC before \x1b8, splices re-pin at \x1b8, and handles
    #    trailing orphan \x1b7 after \x1b8 cleanly.
    now_3 = [20.0]
    timers_3: list = []
    frames_3: list[bytes] = []
    mux_3 = HudTerminalMux(
        stdout_fd=1,
        rows=24,
        cols=80,
        node_id="mod3",
        clock=lambda: now_3[0],
        timer_scheduler=lambda delay, cb: (timers_3.append((delay, cb)), lambda: None)[1],
        write_fn=lambda _f, mv: (frames_3.append(bytes(mv)), len(mv))[1],
    )
    emu_3 = _Spec43VT100Grid(24, 80, linux_unclamped_cud=True)
    mux_3.enter()
    emu_3.feed(b"".join(frames_3))
    emu_3.feed(b"\x1b[12;5H")
    frames_3.clear()
    mux_3.write_remote_output(b"\x1b7")
    emu_3.feed(b"".join(frames_3))
    assert emu_3.sc[0][:2] == (12, 5)
    frames_3.clear()

    mux_3.suspend_for_modal(reset_scroll_region=True)
    emu_3.feed(b"".join(frames_3))
    assert emu_3.bot_marg == 24
    assert mux_3._clamp_cursor_off_hud_row is True
    frames_3.clear()

    mux_3.write_remote_output(b"\x1b[2;1HMODAL\x1b8after\x1b7")
    timers_3.clear()
    mux_3.resume_from_modal()
    out_3 = b"".join(frames_3)
    # Pre-modal \x1b8 must NOT be preceded by any \x1b7
    pos_rc3 = out_3.index(b"\x1b8")
    assert b"\x1b7" not in out_3[:pos_rc3]
    # Re-pin spliced right after \x1b8 and before "after"
    pos_repin3 = out_3.index(b"\x1bD\x1b[A\x1b7\x1b[1;23r\x1b[?6l\x1b8")
    assert pos_rc3 < pos_repin3 < out_3.index(b"after")
    assert b"mod3" not in out_3
    assert mux_3._clamp_cursor_off_hud_row is False
    assert mux_3._hw_margin_bot == 23
    assert mux_3._hud_dirty is True
    assert mux_3._decsc_timer_cancel is not None
    emu_3.feed(out_3)
    assert emu_3.cur_row == 12
    assert emu_3.bot_marg == 23

    now_3[0] += 0.250
    frames_3.clear()
    timers_3[-1][1]()
    out_3_to = b"".join(frames_3)
    assert b"\x1bD\x1b[A" not in out_3_to
    assert b"mod3" in out_3_to
    emu_3.feed(out_3_to)
    assert emu_3.cur_row == 12
    assert "mod3" in emu_3.row_text(24)


# =========================================================================
# 11. SPEC-44: End-to-End gRPC Mosh Viewport Framebuffer Sync, Modal
#     SIGCONT Repaint Protocol & Client/Server Version-Skew Compatibility
# =========================================================================


def _spec44_run_stub_with_grid(
    *,
    tmp_path: Path,
    monkeypatch,
    emu: _Spec43VT100Grid,
    interact_fn,
    node_id: str = "mosh1",
    connection_params: dict | None = None,
    input_bytes: list[bytes] | None = None,
    banner_text: str = "[✓] Connected to mosh1 at 10.0.0.1 via: mosh",
    winsize_ref: list[tuple[int, int]] | None = None,
    on_hud_mux_created=None,
    fake_channel=None,
):
    monkeypatch.setenv("TERM", "xterm-256color")
    stub_cfg = _make_config(tmp_path, config_section={"hud_enabled": True})
    stub_ns = NodeStub(MagicMock(), "host:8048", config=stub_cfg)
    stub_ns._channel = fake_channel
    stub_ns.stub = SimpleNamespace(
        interact_node=interact_fn,
        get_node_details=lambda _r: connpy_pb2.StructResponse(),
    )

    in_r, in_w = os.pipe()
    out_r, out_w = os.pipe()
    os.set_blocking(in_r, False)
    for payload in input_bytes or ():
        os.write(in_w, payload)

    real_os_write = os.write
    real_ioctl = fcntl.ioctl
    real_tcgetattr = termios.tcgetattr
    real_tcsetattr = termios.tcsetattr
    real_setraw = tty.setraw
    real_mux_cls = HudTerminalMux
    created_muxes: list[HudTerminalMux] = []
    cur_ws = winsize_ref if winsize_ref is not None else [(emu.rows, emu.cols)]

    def _os_write_spy(fd: int, data):
        if fd == out_w:
            raw = bytes(data)
            emu.feed(raw)
            return len(raw)
        return real_os_write(fd, data)

    def _ioctl_spy(fd, cmd, arg):
        if fd == out_w and cmd == termios.TIOCGWINSZ:
            return struct.pack("HHHH", cur_ws[0][0], cur_ws[0][1], 0, 0)
        return real_ioctl(fd, cmd, arg)

    def _mux_spy(*a, **kw):
        m = real_mux_cls(*a, **kw)
        created_muxes.append(m)
        if callable(on_hud_mux_created):
            on_hud_mux_created(m)
        return m

    def _banner_spy(msg: str) -> None:
        emu.feed(f"{banner_text if not msg else msg}\r\n".encode())

    try:
        fake_in = SimpleNamespace(fileno=lambda: in_r, isatty=lambda: True, encoding="utf-8")
        fake_out = SimpleNamespace(
            fileno=lambda: out_w,
            write=lambda s: (emu.feed(s.encode("utf-8")), len(s))[1],
            flush=lambda: None,
            isatty=lambda: True,
            encoding="utf-8",
            closed=False,
        )
        with (
            patch.object(sys, "stdin", fake_in),
            patch.object(sys, "stdout", fake_out),
            patch("connpy.printer.success", side_effect=_banner_spy),
            patch("os.isatty", side_effect=lambda fd: fd in (in_r, out_w)),
            patch("os.write", side_effect=_os_write_spy),
            patch("fcntl.ioctl", side_effect=_ioctl_spy),
            patch(
                "termios.tcgetattr",
                side_effect=lambda f: [0] * 7 if f in (fake_in, in_r) else real_tcgetattr(f),
            ),
            patch(
                "termios.tcsetattr",
                side_effect=lambda f, *a: None if f in (fake_in, in_r) else real_tcsetattr(f, *a),
            ),
            patch(
                "tty.setraw",
                side_effect=lambda f, *a: None if f in (fake_in, in_r) else real_setraw(f, *a),
            ),
            patch("connpy.cli.hud_mux.HudTerminalMux", side_effect=_mux_spy),
        ):
            if connection_params is not None:
                stub_ns.connect_dynamic(connection_params)
            else:
                stub_ns.connect_node(node_id)
    finally:
        for fd in (in_r, in_w, out_r, out_w):
            with suppress(OSError):
                os.close(fd)
    return created_muxes


def test_spec44_grpc_mosh_dirty_tmux_viewport_sync_and_differential_updates_on_vt100_grid(
    tmp_path: Path,
    monkeypatch,
) -> None:
    import pexpect as _pexpect

    from connpy.grpc_layer.server import NodeServicer

    emu = _Spec43VT100Grid(48, 76, linux_unclamped_cud=True)
    for r in range(1, 46):
        emu.write_row(r, f"TMUX_DIRTY_ROW_{r:02d} old-session-bleed")
    emu.cur_row, emu.cur_col = 45, 1

    srv_cfg = _make_config(
        tmp_path / "srv44",
        connections={
            "mosh1": {
                "type": "connection",
                "host": "10.0.0.1",
                "user": "fluzzi32",
                "protocol": "mosh",
                "unique_id": "uid-mosh1",
            }
        },
    )
    servicer = NodeServicer(ServiceProvider(srv_cfg, mode="local", enforce_context=False))
    captured_reqs: list = []
    captured_spawn_args: list[list[str]] = []
    captured_mux_states: list[tuple[bool, bool]] = []
    spawned: list = []
    real_spawn = _pexpect.spawn

    # Child script emits exact TKT-038 initial --no-init frame + differential updates
    mosh_script = (
        "import sys, time\n"
        "init_f = ("
        "b'\\x1b[?1h\\x1b[?5l\\x1b[r\\x1b[0m\\x1b[H\\x1b[2J\\x1b[?25l'"
        " + b'\\x1b[K\\n' * 46"
        " + b'\\x1b[1;1H\\r\\nfluzzi32@norman:~$ \\x1b[?25h'"
        ")\n"
        "sys.stdout.buffer.write(init_f)\n"
        "sys.stdout.buffer.flush()\n"
        "time.sleep(0.08)\n"
        "diff_f = ("
        "b'\\x1b[!p\\x1b[999B=== PISO LA BARRA ===\\r\\n\\n\\nfluzzi32@norman:~$ '"
        "b'\\x1b[2;1H\\x1b[K'"
        "b'\\x1b[44;1Hfluzzi32@norman:~$ \\x1b[K'"
        "b'\\x1b[43;1Hline43\\x1b[K'"
        ")\n"
        "sys.stdout.buffer.write(diff_f)\n"
        "sys.stdout.buffer.flush()\n"
        "time.sleep(0.15)\n"
    )

    def _spawn_spy(_cmd, args, **kwargs):
        captured_spawn_args.append(list(args))
        ch = real_spawn(sys.executable, ["-u", "-c", mosh_script], **kwargs)
        spawned.append(ch)
        return ch

    def _interact_fn(req_iter):
        def _tap():
            for req in req_iter:
                captured_reqs.append(req)
                yield req

        yield from servicer.interact_node(_tap(), MagicMock())

    created_mux: list[HudTerminalMux] = []
    hud_rows_snapshot: list[str] = []
    cursor_snapshot: list[tuple[int, int]] = []

    def _on_mux(m: HudTerminalMux) -> None:
        created_mux.append(m)
        orig_leave = m.leave

        def _leave_spy():
            captured_mux_states.append((m.active, m.alt_screen_active))
            hud_rows_snapshot.append(emu.row_text(48))
            cursor_snapshot.append((emu.cur_row, emu.cur_col))
            return orig_leave()

        m.leave = _leave_spy

    try:
        with (
            patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
            patch("connpy.core.pexpect.spawn", side_effect=_spawn_spy),
            patch("connpy.core.os.get_terminal_size", return_value=os.terminal_size((80, 24))),
        ):
            _spec44_run_stub_with_grid(
                tmp_path=tmp_path / "cli44",
                monkeypatch=monkeypatch,
                emu=emu,
                interact_fn=_interact_fn,
                node_id="mosh1",
                on_hud_mux_created=_on_mux,
            )
    finally:
        for ch in spawned:
            with suppress(Exception):
                ch.terminate(force=True)
            with suppress(Exception):
                ch.close(force=True)

    assert captured_reqs and captured_reqs[0].hud_active is True
    assert captured_spawn_args and "--no-init" in captured_spawn_args[0]
    assert captured_mux_states and captured_mux_states[0] == (True, False)
    assert hud_rows_snapshot
    assert "^/ Completions" in hud_rows_snapshot[0]
    assert "Alt-Screen" not in hud_rows_snapshot[0]
    for r in range(1, 48):
        txt = emu.row_text(r)
        assert "TMUX_DIRTY_ROW_" not in txt, f"row {r}: {txt!r}"
        assert "Connected to" not in txt, f"row {r}: {txt!r}"
        assert "=== PISO LA BARRA ===rman@" not in txt, f"row {r}: {txt!r}"
    assert emu.row_text(44).startswith("fluzzi32@norman:~$ ")
    assert emu.row_text(43).startswith("line43")
    assert cursor_snapshot == [(43, 7)]


def test_spec44_grpc_mosh_popup_and_copilot_resume_trigger_sigcont_with_and_without_resize(
    tmp_path: Path,
    monkeypatch,
) -> None:
    import pexpect as _pexpect

    from connpy.grpc_layer.server import NodeServicer

    def _run_modal_case(*, resize_during_modal: bool) -> tuple[list, list[tuple[int, int]], list[tuple]]:
        emu = _Spec43VT100Grid(48, 76)
        cur_ws = [(48, 76)]
        srv_cfg = _make_config(
            tmp_path / f"srv44_m_{resize_during_modal}",
            connections={
                "mosh1": {
                    "type": "connection",
                    "host": "10.0.0.1",
                    "user": "fluzzi32",
                    "protocol": "mosh",
                    "unique_id": "uid-mosh1",
                }
            },
        )
        servicer = NodeServicer(ServiceProvider(srv_cfg, mode="local", enforce_context=False))
        all_reqs: list = []
        ws_calls: list[tuple[int, int]] = []
        repaint_calls: list[tuple] = []
        spawned: list = []
        real_spawn = _pexpect.spawn
        repaint_seen = threading.Event()

        script = (
            "import sys, time\n"
            "sys.stdout.buffer.write(b'\\x1b[?1h\\x1b[H\\x1b[2Jfluzzi32@norman:~$ ')\n"
            "sys.stdout.buffer.flush()\n"
            "time.sleep(2.0)\n"
        )

        def _spawn_spy(_cmd, args, **kwargs):
            ch = real_spawn(sys.executable, ["-u", "-c", script], **kwargs)
            orig_sw = ch.setwinsize
            ch.setwinsize = lambda r, c: (ws_calls.append((r, c)), orig_sw(r, c))[1]
            spawned.append(ch)
            return ch

        async def _fake_popup(**_kw):
            if resize_during_modal:
                cur_ws[0] = (40, 100)

        def _fake_repaint(fd, pid):
            repaint_calls.append((fd, pid))
            repaint_seen.set()

        def _interact_fn(req_iter):
            def _tap():
                for req in req_iter:
                    all_reqs.append(req)
                    yield req

            for resp in servicer.interact_node(_tap(), MagicMock()):
                yield resp
                if repaint_seen.is_set():
                    break

        try:
            with (
                patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
                patch("connpy.core.pexpect.spawn", side_effect=_spawn_spy),
                patch("connpy.core._trigger_local_mosh_repaint", side_effect=_fake_repaint),
                patch(
                    "connpy.cli.completion_popup.run_completion_popup_async",
                    new=_fake_popup,
                ),
            ):
                # Send Ctrl+/ (default popup hotkey = b"\x1f") once Phase-2 prompt arrives
                in_r, in_w = os.pipe()
                out_r, out_w = os.pipe()
                os.set_blocking(in_r, False)
                real_os_write = os.write
                real_ioctl = fcntl.ioctl
                real_tcgetattr = termios.tcgetattr
                real_tcsetattr = termios.tcsetattr
                real_setraw = tty.setraw
                out_seen = bytearray()
                prompt_ready = threading.Event()
                stub_cfg = _make_config(
                    tmp_path / f"cli44_m_{resize_during_modal}",
                    config_section={"hud_enabled": True},
                )
                stub_ns = NodeStub(MagicMock(), "host:8048", config=stub_cfg)
                stub_ns._channel = None
                stub_ns.stub = SimpleNamespace(
                    interact_node=_interact_fn,
                    get_node_details=lambda _r: connpy_pb2.StructResponse(),
                )
                monkeypatch.setenv("TERM", "xterm-256color")

                def _os_write_modal(fd: int, data):
                    if fd == out_w:
                        raw = bytes(data)
                        emu.feed(raw)
                        out_seen.extend(raw)
                        if b"norman:~$" in out_seen:
                            prompt_ready.set()
                        return len(raw)
                    return real_os_write(fd, data)

                def _ioctl_modal(fd, cmd, arg):
                    if fd == out_w and cmd == termios.TIOCGWINSZ:
                        return struct.pack("HHHH", cur_ws[0][0], cur_ws[0][1], 0, 0)
                    return real_ioctl(fd, cmd, arg)

                def _writer_thread():
                    if prompt_ready.wait(timeout=3.0):
                        with suppress(OSError):
                            os.write(in_w, b"\x1f")

                threading.Thread(target=_writer_thread, daemon=True).start()
                try:
                    fake_in = SimpleNamespace(fileno=lambda: in_r, isatty=lambda: True, encoding="utf-8")
                    fake_out = SimpleNamespace(
                        fileno=lambda: out_w,
                        write=lambda s: len(s),
                        flush=lambda: None,
                        isatty=lambda: True,
                        encoding="utf-8",
                        closed=False,
                    )
                    with (
                        patch.object(sys, "stdin", fake_in),
                        patch.object(sys, "stdout", fake_out),
                        patch("connpy.printer.success"),
                        patch("os.isatty", side_effect=lambda fd: fd in (in_r, out_w)),
                        patch("os.write", side_effect=_os_write_modal),
                        patch("fcntl.ioctl", side_effect=_ioctl_modal),
                        patch(
                            "termios.tcgetattr",
                            side_effect=lambda f: [0] * 7 if f in (fake_in, in_r) else real_tcgetattr(f),
                        ),
                        patch(
                            "termios.tcsetattr",
                            side_effect=lambda f, *a: None if f in (fake_in, in_r) else real_tcsetattr(f, *a),
                        ),
                        patch(
                            "tty.setraw",
                            side_effect=lambda f, *a: None if f in (fake_in, in_r) else real_setraw(f, *a),
                        ),
                    ):
                        stub_ns.connect_node("mosh1")
                finally:
                    for fd in (in_r, in_w, out_r, out_w):
                        with suppress(OSError):
                            os.close(fd)
        finally:
            for ch in spawned:
                with suppress(Exception):
                    ch.terminate(force=True)
                with suppress(Exception):
                    ch.close(force=True)
        return all_reqs, ws_calls, repaint_calls

    # (a) Without terminal resize during modal: single (rows=47, cols=76), zero cols-1=75 bounce
    reqs_no_res, _ws_no_res, repaints_no_res = _run_modal_case(resize_during_modal=False)
    size_reqs_a = [(r.rows, r.cols) for r in reqs_no_res[1:] if r.rows > 0 or r.cols > 0]
    assert size_reqs_a == [(47, 76)]
    assert (47, 75) not in size_reqs_a
    assert len(repaints_no_res) == 1

    # (b) With terminal resize (48, 76) -> (40, 100): two (39, 100) packets update PTY & SIGCONT
    reqs_res, ws_res, repaints_res = _run_modal_case(resize_during_modal=True)
    size_reqs_b = [(r.rows, r.cols) for r in reqs_res[1:] if r.rows > 0 or r.cols > 0]
    assert size_reqs_b == [(39, 100), (39, 100)]
    assert (39, 100) in ws_res
    assert len(repaints_res) == 1

    # (c) Direct _handle_remote_copilot resume (reinstall_signals_cb=None) sends same-size repaint
    req_q: queue.Queue = queue.Queue()
    resp_q: queue.Queue = queue.Queue()
    resp_q.put(None)
    mux_cop = HudTerminalMux(
        stdout_fd=1,
        rows=48,
        cols=76,
        node_id="mosh1",
        protocol="mosh",
        write_fn=lambda _f, mv: len(mv),
    )
    mux_cop.enter()
    cop_stub = NodeStub(MagicMock(), "host:8048", config=_make_config(tmp_path / "cop44"))

    async def _noop_copilot_session(*_a, **_kw):
        return "silent_cancel", None, None

    with (
        patch("termios.tcgetattr", return_value=[0] * 7),
        patch("termios.tcsetattr"),
        patch("tty.setraw"),
        patch("connpy.cli.terminal_ui.CopilotInterface.run_session", new=_noop_copilot_session),
    ):
        cop_stub._handle_remote_copilot(
            connpy_pb2.InteractResponse(copilot_prompt=True, copilot_node_info_json="{}"),
            req_q,
            resp_q,
            bytearray(),
            lambda: None,
            lambda: None,
            [0] * 7,
            hud_mux=mux_cop,
            reinstall_signals_cb=None,
        )
    cop_items = []
    while not req_q.empty():
        cop_items.append(req_q.get_nowait())
    assert [(r.rows, r.cols) for r in cop_items if r.rows > 0 or r.cols > 0] == [(47, 76)]

    # (d) Phase-1 resize into dormant small TTY (< 8x40) recalculates dormant_small_tty before enter()
    cur_ws_dorm = [(24, 80)]
    emu_dorm = _Spec43VT100Grid(24, 80)
    dorm_reqs: list = []
    dorm_muxes: list[HudTerminalMux] = []

    def _dorm_interact(req_iter):
        req_it = iter(req_iter)
        dorm_reqs.append(next(req_it))
        cur_ws_dorm[0] = (6, 30)
        yield connpy_pb2.InteractResponse(
            success=True,
            session_meta=connpy_pb2.InteractSessionMeta(protocol="mosh", history_enabled=True),
        )
        for r in req_it:
            dorm_reqs.append(r)
            if (r.rows, r.cols) == (6, 30):
                break

    _spec44_run_stub_with_grid(
        tmp_path=tmp_path / "dorm44",
        monkeypatch=monkeypatch,
        emu=emu_dorm,
        interact_fn=_dorm_interact,
        node_id="mosh1",
        winsize_ref=cur_ws_dorm,
        on_hud_mux_created=dorm_muxes.append,
    )
    assert dorm_muxes and dorm_muxes[0].dormant_small_tty is True
    assert dorm_muxes[0].active is False
    assert any((r.rows, r.cols) == (6, 30) for r in dorm_reqs[1:])


def test_spec44_grpc_hud_active_wire_backwards_compatibility_skew_counterexamples(
    tmp_path: Path,
    monkeypatch,
) -> None:
    from connpy.grpc_layer.server import NodeServicer

    # (a1) New CLI (hud_active=True) -> Legacy 6.6.2b13 server returning differential-only Mosh output
    emu_mosh = _Spec43VT100Grid(48, 76)
    for r in range(1, 46):
        emu_mosh.write_row(r, f"LEGACY_TMUX_{r:02d}")
    emu_mosh.cur_row, emu_mosh.cur_col = 45, 1
    seen_reqs: list = []

    def _legacy_mosh_srv(req_iter):
        seen_reqs.append(next(iter(req_iter)))
        yield connpy_pb2.InteractResponse(
            success=True,
            session_meta=connpy_pb2.InteractSessionMeta(protocol="mosh", history_enabled=True),
        )
        yield connpy_pb2.InteractResponse(
            stdout_data=b"\x1b[?25l\r\nfluzzi32@norman:~$ \x1b[?25h"
        )

    _spec44_run_stub_with_grid(
        tmp_path=tmp_path / "skew_mosh",
        monkeypatch=monkeypatch,
        emu=emu_mosh,
        interact_fn=_legacy_mosh_srv,
        node_id="mosh1",
    )
    assert seen_reqs and seen_reqs[0].hud_active is True
    assert emu_mosh.row_text(2).startswith("fluzzi32@norman:~$ ")
    for r in range(1, 48):
        txt = emu_mosh.row_text(r)
        assert "LEGACY_TMUX_" not in txt
        assert "Connected to" not in txt

    # (a2) Non-Mosh protocol="ssh" preserves pre-connection lines and Connected banner
    emu_ssh = _Spec43VT100Grid(48, 76)
    emu_ssh.write_row(1, "KEEP_PRE_CONN_SSH_LINE")
    emu_ssh.cur_row, emu_ssh.cur_col = 2, 1

    def _legacy_ssh_srv(req_iter):
        next(iter(req_iter))
        yield connpy_pb2.InteractResponse(
            success=True,
            session_meta=connpy_pb2.InteractSessionMeta(protocol="ssh", history_enabled=True),
        )
        yield connpy_pb2.InteractResponse(stdout_data=b"user@ssh:~$ ")

    _spec44_run_stub_with_grid(
        tmp_path=tmp_path / "skew_ssh",
        monkeypatch=monkeypatch,
        emu=emu_ssh,
        interact_fn=_legacy_ssh_srv,
        node_id="ssh1",
        banner_text="[✓] Connected to ssh1 at 10.0.0.2 via: ssh",
    )
    assert emu_ssh.row_text(1).startswith("KEEP_PRE_CONN_SSH_LINE")
    assert any("Connected to ssh1" in emu_ssh.row_text(r) for r in range(1, 48))

    # (b) Legacy client (hud_active omitted / raw protobuf bytes) -> New server omits --no-init
    #     and preserves \x1b[?1049h...\x1b[H\x1b[2J... initial frame on wire
    raw_old_bytes = connpy_pb2.InteractRequest(
        id="mosh1", rows=47, cols=76
    ).SerializeToString()
    decoded_old = connpy_pb2.InteractRequest()
    decoded_old.ParseFromString(raw_old_bytes)
    assert decoded_old.hud_active is False

    srv_cfg = _make_config(
        tmp_path / "srv_skew_b",
        connections={
            "mosh1": {
                "type": "connection",
                "host": "10.0.0.1",
                "user": "fluzzi32",
                "protocol": "mosh",
                "unique_id": "uid-mosh1",
            }
        },
    )
    servicer = NodeServicer(ServiceProvider(srv_cfg, mode="local", enforce_context=False))
    spawn_args_b: list[list[str]] = []
    spawned_b: list = []
    import pexpect as _pexpect

    real_spawn = _pexpect.spawn
    init_alt_script = (
        "import sys, time\n"
        "sys.stdout.buffer.write("
        "b'\\x1b[?1049h\\x1b[22;0;0t\\x1b[?1h\\x1b[H\\x1b[2Jfluzzi32@norman:~$ \\x1b[?25h')\n"
        "sys.stdout.buffer.flush()\n"
        "time.sleep(0.15)\n"
    )

    def _spawn_b(_cmd, args, **kwargs):
        spawn_args_b.append(list(args))
        ch = real_spawn(sys.executable, ["-u", "-c", init_alt_script], **kwargs)
        spawned_b.append(ch)
        return ch

    try:
        with (
            patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
            patch("connpy.core.pexpect.spawn", side_effect=_spawn_b),
        ):
            frames_b = list(servicer.interact_node(iter([decoded_old]), MagicMock()))
    finally:
        for ch in spawned_b:
            with suppress(Exception):
                ch.terminate(force=True)
            with suppress(Exception):
                ch.close(force=True)

    assert spawn_args_b and "--no-init" not in spawn_args_b[0]
    assert any(f.success for f in frames_b)
    wire_b = b"".join(f.stdout_data for f in frames_b if f.stdout_data)
    assert b"\x1b[?1049h" in wire_b
    assert b"\x1b[H\x1b[2J" in wire_b
    assert b"fluzzi32@norman:~$ " in wire_b
