"""SPEC-32 comprehensive TDD, concurrency, VT100, NodeStub, CLI, TLS gRPC & counterexample suite."""

from __future__ import annotations

import ast
import asyncio
import datetime
import errno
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
