"""Unit, validation, wiring, and real HTTP/2 C-core tests for gRPC server keepalive options."""

from __future__ import annotations

import os
import select
import socket
import ssl
import struct
import threading
import time
from concurrent import futures
from contextlib import suppress
from dataclasses import dataclass, field
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import grpc
import pytest
from google.protobuf.empty_pb2 import Empty

from connpy.grpc_layer import connpy_pb2_grpc, tls
from connpy.grpc_layer.server import (
    DEFAULT_GRPC_SERVER_OPTIONS,
    GRPC_SERVER_KEEPALIVE_PERMIT_WITHOUT_CALLS,
    GRPC_SERVER_KEEPALIVE_TIME_MS,
    GRPC_SERVER_KEEPALIVE_TIMEOUT_MS,
    GRPC_SERVER_MAX_PING_STRIKES,
    GRPC_SERVER_MAX_PINGS_WITHOUT_DATA,
    GRPC_SERVER_MIN_PING_INTERVAL_WITHOUT_DATA_MS,
    build_grpc_server_options,
    serve,
)
from connpy.services.exceptions import InvalidConfigurationError

_HTTP2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_FRAME_HEADERS = 0x1
_FRAME_SETTINGS = 0x4
_FRAME_PING = 0x6
_FRAME_GOAWAY = 0x7
_FLAG_ACK = 0x1
_FLAG_END_HEADERS = 0x4
_ERROR_ENHANCE_YOUR_CALM = 11
_BOGUS_MIN_RECV_KEY = "grpc.http2.min_recv_ping_interval_without_data_ms"
_VALID_MIN_PING_KEY = "grpc.http2.min_ping_interval_without_data_ms"
_HOLD_METHOD_PATH = b"/test.Keepalive/Hold"


@pytest.fixture(autouse=True)
def _clean_keepalive_test_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "CONNPY_TLS_CERT",
        "CONNPY_TLS_KEY",
        "CONNPY_TLS_CA_CERT",
        "CONNPY_TLS_CLIENT_CERT",
        "CONNPY_TLS_CLIENT_KEY",
        "CONNPY_TLS_CLIENT_CA_CERT",
        "CONNPY_TLS_REQUIRE_CLIENT_CERT",
        "CONNPY_TLS_SERVER_NAME",
        "CONNPY_GRPC_HTTP_PROXY",
        "CONNPY_ALLOW_UNAUTH_BOOTSTRAP",
        "CONNPY_REQUIRE_AUTH",
    ):
        monkeypatch.delenv(key, raising=False)


def _pack_h2_frame(frame_type: int, flags: int, stream_id: int, payload: bytes = b"") -> bytes:
    header = (
        struct.pack("!I", len(payload))[1:]
        + struct.pack("!BBI", frame_type, flags, stream_id & 0x7FFFFFFF)
    )
    return header + payload


def _hpack_literal(name: bytes, value: bytes) -> bytes:
    return bytes([0x00, len(name)]) + name + bytes([len(value)]) + value


def _build_open_stream_headers(path: bytes = _HOLD_METHOD_PATH) -> bytes:
    return (
        b"\x83"  # :method: POST
        b"\x86"  # :scheme: http
        + _hpack_literal(b":path", path)
        + _hpack_literal(b":authority", b"127.0.0.1")
        + _hpack_literal(b"content-type", b"application/grpc")
        + _hpack_literal(b"te", b"trailers")
    )


@dataclass
class _H2ProbeResult:
    pings_sent: int = 0
    client_ping_acks: list[bytes] = field(default_factory=list)
    server_pings_received: int = 0
    goaway: tuple[int, int, bytes] | None = None
    eof: bool = False


class _H2FrameClient:
    """Minimal pure-stdlib HTTP/2 frame driver for deterministic C-core PING/GOAWAY tests."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._sock.settimeout(1.0)
        with suppress(OSError):
            self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._buf = bytearray()
        self.result = _H2ProbeResult()

    def send_preface(self) -> None:
        self._sock.sendall(_HTTP2_PREFACE + _pack_h2_frame(_FRAME_SETTINGS, 0, 0))

    def open_idle_stream(self, stream_id: int = 1, path: bytes = _HOLD_METHOD_PATH) -> None:
        self._sock.sendall(
            _pack_h2_frame(_FRAME_HEADERS, _FLAG_END_HEADERS, stream_id, _build_open_stream_headers(path))
        )

    def send_ping(self, seq: int) -> bytes:
        payload = struct.pack("!Q", seq)
        self._sock.sendall(_pack_h2_frame(_FRAME_PING, 0, 0, payload))
        self.result.pings_sent += 1
        return payload

    def _has_pending_bytes(self) -> bool:
        return isinstance(self._sock, ssl.SSLSocket) and self._sock.pending() > 0

    def _pop_frames(self) -> list[tuple[int, int, int, bytes]]:
        frames: list[tuple[int, int, int, bytes]] = []
        while len(self._buf) >= 9:
            length = (self._buf[0] << 16) | (self._buf[1] << 8) | self._buf[2]
            if len(self._buf) < 9 + length:
                break
            frame_type = self._buf[3]
            flags = self._buf[4]
            stream_id = struct.unpack("!I", self._buf[5:9])[0] & 0x7FFFFFFF
            payload = bytes(self._buf[9 : 9 + length])
            del self._buf[: 9 + length]
            frames.append((frame_type, flags, stream_id, payload))
        return frames

    def _handle_frame(self, frame_type: int, flags: int, _stream_id: int, payload: bytes) -> None:
        if frame_type == _FRAME_SETTINGS:
            if not (flags & _FLAG_ACK):
                with suppress(OSError):
                    self._sock.sendall(_pack_h2_frame(_FRAME_SETTINGS, _FLAG_ACK, 0))
        elif frame_type == _FRAME_PING:
            if flags & _FLAG_ACK:
                self.result.client_ping_acks.append(payload)
            else:
                self.result.server_pings_received += 1
                with suppress(OSError):
                    self._sock.sendall(_pack_h2_frame(_FRAME_PING, _FLAG_ACK, 0, payload))
        elif frame_type == _FRAME_GOAWAY and len(payload) >= 8:
            last_stream_id = struct.unpack("!I", payload[:4])[0] & 0x7FFFFFFF
            error_code = struct.unpack("!I", payload[4:8])[0]
            debug_data = payload[8:]
            self.result.goaway = (last_stream_id, error_code, debug_data)

    def pump(self, duration_s: float, *, stop_if=None) -> None:
        deadline = time.monotonic() + duration_s
        while True:
            if stop_if is not None and stop_if(self.result):
                return
            if self.result.goaway is not None or self.result.eof:
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            if not self._has_pending_bytes():
                readable, _, _ = select.select([self._sock], [], [], min(remaining, 0.05))
                if not readable:
                    continue
            try:
                chunk = self._sock.recv(16384)
            except (ssl.SSLWantReadError, BlockingIOError):
                continue
            except OSError:
                self.result.eof = True
                return
            if not chunk:
                self.result.eof = True
                return
            self._buf.extend(chunk)
            for frame in self._pop_frames():
                self._handle_frame(*frame)

    def run_ping_burst(
        self,
        *,
        count: int,
        interval_s: float,
        tail_drain_s: float = 0.25,
    ) -> _H2ProbeResult:
        for seq in range(1, count + 1):
            if self.result.goaway is not None or self.result.eof:
                break
            try:
                self.send_ping(seq)
            except OSError:
                self.result.eof = True
                break
            self.pump(interval_s)
        if self.result.goaway is None and not self.result.eof:
            self.pump(tail_drain_s)
        return self.result


def _stop_server(server: grpc.Server, *, timeout: float = 2.0) -> bool:
    ev = server.stop(0)
    if ev is not None and hasattr(ev, "wait"):
        return bool(ev.wait(timeout=timeout))
    return True


def _shutdown_hold_server(
    server: grpc.Server,
    release: threading.Event,
    executor: futures.ThreadPoolExecutor,
) -> None:
    release.set()
    stopped = _stop_server(server)
    executor.shutdown(wait=stopped, cancel_futures=True)


def _make_hold_stream_server(
    options: list[tuple[str, int]] | None,
) -> tuple[grpc.Server, int, threading.Event, futures.ThreadPoolExecutor]:
    release = threading.Event()

    def _hold_stream(_request_iterator, context):
        if context.add_callback(release.set) and context.is_active():
            release.wait(timeout=2.0)
        yield from ()

    handler = grpc.method_handlers_generic_handler(
        "test.Keepalive",
        {
            "Hold": grpc.stream_stream_rpc_method_handler(
                _hold_stream,
                request_deserializer=lambda b: b,
                response_serializer=lambda b: b,
            )
        },
    )
    executor = futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="keepalive-test")
    server = grpc.server(
        executor,
        handlers=[handler],
        options=options,
    )
    port = server.add_insecure_port("127.0.0.1:0")
    assert port > 0
    server.start()
    return server, port, release, executor


def _probe_h2c_open_stream(
    port: int,
    *,
    count: int = 10,
    interval_s: float = 0.045,
) -> _H2ProbeResult:
    with socket.create_connection(("127.0.0.1", port), timeout=1.5) as sock:
        client = _H2FrameClient(sock)
        client.send_preface()
        client.pump(0.05)
        client.open_idle_stream(stream_id=1)
        client.pump(0.02)
        return client.run_ping_burst(count=count, interval_s=interval_s, tail_drain_s=0.25)


def test_default_grpc_server_options_exact_keys_types_and_no_bogus_recv_key() -> None:
    expected = (
        ("grpc.keepalive_time_ms", GRPC_SERVER_KEEPALIVE_TIME_MS),
        ("grpc.keepalive_timeout_ms", GRPC_SERVER_KEEPALIVE_TIMEOUT_MS),
        ("grpc.keepalive_permit_without_calls", GRPC_SERVER_KEEPALIVE_PERMIT_WITHOUT_CALLS),
        (_VALID_MIN_PING_KEY, GRPC_SERVER_MIN_PING_INTERVAL_WITHOUT_DATA_MS),
        ("grpc.http2.max_ping_strikes", GRPC_SERVER_MAX_PING_STRIKES),
        ("grpc.http2.max_pings_without_data", GRPC_SERVER_MAX_PINGS_WITHOUT_DATA),
    )
    assert isinstance(DEFAULT_GRPC_SERVER_OPTIONS, tuple)
    assert DEFAULT_GRPC_SERVER_OPTIONS == expected

    opts = build_grpc_server_options()
    assert isinstance(opts, list)
    assert opts == list(expected)
    assert len(opts) == 6
    assert all(isinstance(k, str) and type(v) is int for k, v in opts)

    opts_map = dict(opts)
    assert opts_map == {
        "grpc.keepalive_time_ms": 60_000,
        "grpc.keepalive_timeout_ms": 20_000,
        "grpc.keepalive_permit_without_calls": 1,
        _VALID_MIN_PING_KEY: 20_000,
        "grpc.http2.max_ping_strikes": 5,
        "grpc.http2.max_pings_without_data": 0,
    }
    assert _BOGUS_MIN_RECV_KEY not in opts_map

    # Fresh-list isolation: mutating returned list must not affect defaults or future calls.
    opts.append(("grpc.extra_test", 1))
    opts.clear()
    assert build_grpc_server_options() == list(expected)
    assert DEFAULT_GRPC_SERVER_OPTIONS == expected


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_ping_strikes": 0},
        {"max_ping_strikes": -1},
        {"max_ping_strikes": True},
        {"min_ping_interval_without_data_ms": 0},
        {"min_ping_interval_without_data_ms": -10},
        {"min_ping_interval_without_data_ms": False},
        {"keepalive_time_ms": 0},
        {"keepalive_timeout_ms": 0},
        {"keepalive_time_ms": "60000"},
        {"keepalive_permit_without_calls": 2},
        {"keepalive_permit_without_calls": -1},
        {"keepalive_permit_without_calls": True},
        {"max_pings_without_data": -1},
        {"max_pings_without_data": False},
    ],
    ids=[
        "max_ping_strikes_zero",
        "max_ping_strikes_negative",
        "max_ping_strikes_bool",
        "min_ping_interval_zero",
        "min_ping_interval_negative",
        "min_ping_interval_bool",
        "keepalive_time_zero",
        "keepalive_timeout_zero",
        "keepalive_time_str",
        "permit_without_calls_two",
        "permit_without_calls_negative",
        "permit_without_calls_bool",
        "max_pings_without_data_negative",
        "max_pings_without_data_bool",
    ],
)
def test_build_grpc_server_options_rejects_invalid_and_dos_unsafe_inputs(kwargs: dict) -> None:
    with pytest.raises(InvalidConfigurationError):
        build_grpc_server_options(**kwargs)


def test_serve_passes_keepalive_options_to_grpc_server_and_cleans_up_on_option_error(
    tmp_path,
) -> None:
    cfg = SimpleNamespace(defaultdir=str(tmp_path), config={})
    mock_srv = MagicMock()
    mock_srv.add_secure_port.return_value = 8048

    with (
        patch("connpy.grpc_layer.server.grpc.server", return_value=mock_srv) as mock_ctor,
        patch("connpy.services.provider.ServiceProvider", return_value=MagicMock()),
    ):
        srv = serve(cfg, port=8048, bind_host="127.0.0.1")
        try:
            mock_ctor.assert_called_once()
            _, kwargs = mock_ctor.call_args
            opts = kwargs["options"]
            assert opts == build_grpc_server_options()
            opts_map = dict(opts)
            assert _VALID_MIN_PING_KEY in opts_map
            assert _BOGUS_MIN_RECV_KEY not in opts_map
        finally:
            srv.stop(0)

    # Rollback counterexample: option builder error happens before Auto-PKI persistence
    # and grpc.server creation, and releases .server.serve.lock cleanly so the next serve() succeeds.
    rollback_dir = tmp_path / "rollback"
    rollback_dir.mkdir(mode=0o700)
    rollback_cfg = SimpleNamespace(defaultdir=str(rollback_dir), config={})
    mock_ctor_fail = MagicMock()
    with (
        patch(
            "connpy.grpc_layer.server.build_grpc_server_options",
            side_effect=InvalidConfigurationError("bad opts"),
        ),
        patch("connpy.grpc_layer.server.grpc.server", mock_ctor_fail),
        patch("connpy.services.provider.ServiceProvider", return_value=MagicMock()),
        pytest.raises(InvalidConfigurationError, match="bad opts"),
    ):
        serve(rollback_cfg, port=0, bind_host="127.0.0.1")
    mock_ctor_fail.assert_not_called()
    assert not (rollback_dir / "certs").exists()

    mock_srv_after = MagicMock()
    mock_srv_after.add_secure_port.return_value = 8048
    with (
        patch("connpy.grpc_layer.server.grpc.server", return_value=mock_srv_after),
        patch("connpy.services.provider.ServiceProvider", return_value=MagicMock()),
    ):
        srv_after = serve(rollback_cfg, port=8048, bind_host="127.0.0.1")
        srv_after.stop(0)


def test_real_tls_serve_accepts_rapid_idle_and_stream_pings_and_emits_server_keepalives(
    tmp_path,
) -> None:
    cfg = SimpleNamespace(defaultdir=str(tmp_path), config={})
    orig_build_opts = build_grpc_server_options
    orig_grpc_server = grpc.server
    captured_ports: list[int] = []
    captured_executors: list[futures.ThreadPoolExecutor] = []
    server: grpc.Server | None = None

    def _fast_opts():
        return orig_build_opts(
            min_ping_interval_without_data_ms=30,
            keepalive_time_ms=80,
            keepalive_timeout_ms=1_000,
        )

    def _capturing_server(*args, **kwargs):
        if args and isinstance(args[0], futures.ThreadPoolExecutor):
            captured_executors.append(args[0])
        srv = orig_grpc_server(*args, **kwargs)
        orig_add_secure = srv.add_secure_port

        def _capture(address: str, creds: grpc.ServerCredentials) -> int:
            bound = orig_add_secure(address, creds)
            captured_ports.append(bound)
            return bound

        srv.add_secure_port = _capture
        return srv

    try:
        with (
            patch("connpy.grpc_layer.server.build_grpc_server_options", side_effect=_fast_opts),
            patch("connpy.grpc_layer.server.grpc.server", side_effect=_capturing_server),
            patch("connpy.services.provider.ServiceProvider", return_value=MagicMock()),
        ):
            server = serve(cfg, port=0, bind_host="127.0.0.1")

        assert len(captured_ports) == 1 and captured_ports[0] > 0
        bound_port = captured_ports[0]
        ca_path = os.path.join(str(tmp_path), "certs", "ca.crt")
        assert os.path.isfile(ca_path)

        # Part A: TLS ALPN h2 client sends 10 rapid PINGs (> max_ping_strikes + 2 = 7)
        # on an idle connection and observes ongoing server-originated keepalive PINGs.
        ssl_ctx = ssl.create_default_context(cafile=ca_path)
        ssl_ctx.set_alpn_protocols(["h2"])
        with (
            socket.create_connection(("127.0.0.1", bound_port), timeout=2.0) as raw_sock,
            ssl_ctx.wrap_socket(raw_sock, server_hostname="127.0.0.1") as tls_sock,
        ):
            assert tls_sock.selected_alpn_protocol() == "h2"
            client = _H2FrameClient(tls_sock)
            client.send_preface()
            client.pump(0.05)
            res = client.run_ping_burst(count=10, interval_s=0.045, tail_drain_s=0.0)
            # Wait briefly with no unsolicited client PINGs so server keepalive_time_ms=80ms
            # fires repeatedly (> default max_pings_without_data=2 proves unlimited=0).
            client.pump(1.0, stop_if=lambda r: r.server_pings_received >= 3)

        assert res.goaway is None, f"Unexpected GOAWAY from server: {res.goaway!r}"
        assert res.eof is False
        assert res.pings_sent == 10
        assert len(res.client_ping_acks) == 10
        assert res.server_pings_received >= 2

        # Part B: Real tls.build_client_channel and explicit keepalive grpc.secure_channel
        # execute AuthService/get_sso_providers before and after an idle pause.
        ch_built, raw_built, _ep = tls.build_client_channel(
            f"grpcs://127.0.0.1:{bound_port}",
            config=cfg,
        )
        with open(ca_path, "rb") as fp:
            ca_pem = fp.read()
        ch_ka = grpc.secure_channel(
            f"127.0.0.1:{bound_port}",
            grpc.ssl_channel_credentials(root_certificates=ca_pem),
            options=[
                ("grpc.keepalive_time_ms", 200),
                ("grpc.keepalive_timeout_ms", 1_000),
                ("grpc.keepalive_permit_without_calls", 1),
                ("grpc.http2.max_pings_without_data", 0),
                ("grpc.enable_http_proxy", 0),
            ],
        )
        try:
            stub_built = connpy_pb2_grpc.AuthServiceStub(ch_built)
            stub_ka = connpy_pb2_grpc.AuthServiceStub(ch_ka)
            stub_built.get_sso_providers(Empty(), timeout=3.0)
            stub_ka.get_sso_providers(Empty(), timeout=3.0)
            time.sleep(0.35)
            stub_built.get_sso_providers(Empty(), timeout=3.0)
            stub_ka.get_sso_providers(Empty(), timeout=3.0)
        finally:
            with suppress(Exception):
                ch_built.close()
            if raw_built is not ch_built:
                with suppress(Exception):
                    raw_built.close()
            with suppress(Exception):
                ch_ka.close()
    finally:
        stopped = True
        if server is not None:
            stopped = _stop_server(server)
        for ex in captured_executors:
            ex.shutdown(wait=stopped, cancel_futures=True)


def test_real_ccore_counterexamples_bogus_key_unconfigured_and_ping_flood_trigger_goaway() -> None:
    # Counterexample A: bogus min_recv_ping_interval_without_data_ms key is silently ignored
    # by C-core and disconnects on ping #7 with GOAWAY ENHANCE_YOUR_CALM too_many_pings.
    srv_bogus, port_bogus, rel_bogus, exec_bogus = _make_hold_stream_server(
        [
            (_BOGUS_MIN_RECV_KEY, 30),
            ("grpc.http2.max_ping_strikes", 5),
            ("grpc.keepalive_permit_without_calls", 1),
        ]
    )
    try:
        res_bogus = _probe_h2c_open_stream(port_bogus, count=10, interval_s=0.045)
    finally:
        _shutdown_hold_server(srv_bogus, rel_bogus, exec_bogus)

    assert res_bogus.goaway is not None
    assert res_bogus.goaway[1] == _ERROR_ENHANCE_YOUR_CALM
    assert b"too_many_pings" in res_bogus.goaway[2]

    # Positive control under identical conditions using the valid C-core key.
    srv_valid, port_valid, rel_valid, exec_valid = _make_hold_stream_server(
        [
            (_VALID_MIN_PING_KEY, 30),
            ("grpc.http2.max_ping_strikes", 5),
            ("grpc.keepalive_permit_without_calls", 1),
        ]
    )
    try:
        res_valid = _probe_h2c_open_stream(port_valid, count=10, interval_s=0.045)
    finally:
        _shutdown_hold_server(srv_valid, rel_valid, exec_valid)

    assert res_valid.goaway is None, f"Unexpected GOAWAY with valid key: {res_valid.goaway!r}"
    assert len(res_valid.client_ping_acks) == 10

    # Counterexample B: unconfigured server (options=None) enforces default 5m / 2 strikes.
    srv_default, port_default, rel_default, exec_default = _make_hold_stream_server(None)
    try:
        res_default = _probe_h2c_open_stream(port_default, count=10, interval_s=0.045)
    finally:
        _shutdown_hold_server(srv_default, rel_default, exec_default)

    assert res_default.goaway is not None
    assert res_default.goaway[1] == _ERROR_ENHANCE_YOUR_CALM
    assert b"too_many_pings" in res_default.goaway[2]

    # Counterexample C: build_grpc_server_options() still enforces bounded DoS protection
    # (max_ping_strikes=5) against rapid sub-interval ping floods.
    srv_flood, port_flood, rel_flood, exec_flood = _make_hold_stream_server(
        build_grpc_server_options(min_ping_interval_without_data_ms=500)
    )
    try:
        res_flood = _probe_h2c_open_stream(port_flood, count=10, interval_s=0.005)
    finally:
        _shutdown_hold_server(srv_flood, rel_flood, exec_flood)

    assert res_flood.goaway is not None
    assert res_flood.goaway[1] == _ERROR_ENHANCE_YOUR_CALM
    assert b"too_many_pings" in res_flood.goaway[2]
