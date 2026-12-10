"""SPEC-14 verification & counterexample tests for remote shell copilot delegation."""

from __future__ import annotations

import asyncio
import concurrent.futures
import io
import json
import os
import sys
import threading
from concurrent import futures
from contextlib import nullcontext
from unittest.mock import AsyncMock, MagicMock, patch

import grpc
import pytest
from rich.console import Console

from connpy.ai import ai
from connpy.cli.shell_handler import ShellHandler
from connpy.cli.terminal_ui import CopilotInterface
from connpy.configfile import configfile
from connpy.core import node
from connpy.grpc_layer import connpy_pb2, connpy_pb2_grpc
from connpy.grpc_layer.server import AIServicer, AuthInterceptor
from connpy.grpc_layer.stubs import AIStub, AuthClientInterceptor
from connpy.grpc_layer.user_registry import UserRegistry
from connpy.services.ai_service import AIService
from connpy.services.exceptions import ConnpyError
from connpy.services.provider import ServiceProvider


class _DummyStream:
    def stop_reading(self):
        pass

    def start_reading(self):
        pass


class _FakeRpcError(grpc.RpcError):
    def __init__(self, code: grpc.StatusCode, details: str = ""):
        super().__init__()
        self._code = code
        self._details = details

    def code(self):
        return self._code

    def details(self):
        return self._details

    def __str__(self):
        return f"{self._code}: {self._details}"


class _MockDelta:
    def __init__(self, content: str):
        self.content = content


class _MockChoice:
    def __init__(self, content: str):
        self.delta = _MockDelta(content)


class _MockChunk:
    def __init__(self, content: str):
        self.choices = [_MockChoice(content)]


class _MockAsyncIterator:
    def __init__(self, items):
        self._items = list(items)

    def __aiter__(self):
        return self

    async def __anext__(self):
        if not self._items:
            raise StopAsyncIteration
        return self._items.pop(0)


# ---------------------------------------------------------------------------
# 1. ShellHandler & node.interact Wiring
# ---------------------------------------------------------------------------


def test_shell_handler_dispatch_passes_ai_service(tmp_path):
    app_mock = MagicMock()
    app_mock.config.config = {"shell": {"os": "ubuntu", "prompt": r"\$\s*$"}}
    sentinel_ai = object()
    app_mock.services.ai = sentinel_ai

    handler = ShellHandler(app_mock)
    args = MagicMock()
    args.command_override = None
    args.capture_file = str(tmp_path / "session.log")
    args.debug = False

    with patch("connpy.cli.shell_handler.node") as mock_node_cls:
        mock_node = MagicMock()
        mock_node_cls.return_value = mock_node
        handler.dispatch(args)

    mock_node.interact.assert_called_once_with(debug=False, ai_service=sentinel_ai)


def test_shell_handler_dispatch_handles_missing_services(tmp_path):
    app_mock = MagicMock()
    app_mock.config.config = {"shell": {"os": "ubuntu", "prompt": r"\$\s*$"}}
    app_mock.services = None

    handler = ShellHandler(app_mock)
    args = MagicMock()
    args.command_override = None
    args.capture_file = str(tmp_path / "session.log")
    args.debug = True

    with patch("connpy.cli.shell_handler.node") as mock_node_cls:
        mock_node = MagicMock()
        mock_node_cls.return_value = mock_node
        handler.dispatch(args)

    mock_node.interact.assert_called_once_with(debug=True, ai_service=None)


def test_copilot_handler_remote_injected_stub_no_local_keys(tmp_path):
    conf_path = tmp_path / "config.yaml"
    key_path = tmp_path / ".osk"
    cfg = configfile(conf=str(conf_path), key=str(key_path))
    cfg.config = {"service_mode": "remote", "remote_host": "localhost:50051"}
    # Zero local AI keys in cfg.config

    stub_ai = MagicMock()
    stub_ai.aask_copilot = AsyncMock(
        return_value={
            "commands": ["ip a"],
            "guide": "Use ip a",
            "notes": "remote-note",
            "risk_level": "low",
            "error": None,
        }
    )

    n = node("local-shell", "/bin/bash", protocol="local", config=cfg)
    n.mylog = io.BytesIO(b"user@host:~$ ")
    n.cmd_byte_positions = [(0, None)]

    handler = n._build_local_copilot_handler(ai_service=stub_ai)
    stream = _DummyStream()

    async def fake_run_session(raw_bytes, cmd_byte_positions, node_info, on_ai_call):
        chunks = []
        res = await on_ai_call("user@host:~$ ", "show ip", chunks.append, {"os": "linux"})
        assert res["guide"] == "Use ip a"
        assert res["notes"] == "remote-note"
        return "cancel", None, None

    with (
        patch("connpy.core.copilot_terminal_mode", return_value=nullcontext()),
        patch.object(CopilotInterface, "run_session", side_effect=fake_run_session),
        patch("connpy.services.ai_service.AIService.aask_copilot") as local_aask,
        patch("connpy.ai.ai") as local_ai_cls,
        patch("os.write") as mock_write,
    ):
        asyncio.run(handler(b"user@host:~$ ", {"name": "local-shell"}, stream, 99))

    stub_ai.aask_copilot.assert_awaited_once()
    local_aask.assert_not_called()
    local_ai_cls.assert_not_called()
    mock_write.assert_called_with(99, b"\x15\r")


def test_copilot_handler_local_mode_uses_local_ai_service(tmp_path):
    conf_path = tmp_path / "config.yaml"
    key_path = tmp_path / ".osk"
    cfg = configfile(conf=str(conf_path), key=str(key_path))
    cfg.config = {"service_mode": "local", "ai": {"engineer_api_key": "local-key"}}

    n = node("local-shell", "/bin/bash", protocol="local", config=cfg)
    n.mylog = io.BytesIO(b"user@host:~$ ")
    n.cmd_byte_positions = [(0, None)]

    handler = n._build_local_copilot_handler()
    stream = _DummyStream()

    async def fake_run_session(raw_bytes, cmd_byte_positions, node_info, on_ai_call):
        res = await on_ai_call("user@host:~$ ", "check disk", lambda _c: None, {"os": "linux"})
        assert res["guide"] == "Run df -h"
        return "cancel", None, None

    with (
        patch("connpy.core.copilot_terminal_mode", return_value=nullcontext()),
        patch.object(CopilotInterface, "run_session", side_effect=fake_run_session),
        patch(
            "connpy.services.ai_service.AIService.aask_copilot",
            new=AsyncMock(
                return_value={
                    "commands": ["df -h"],
                    "guide": "Run df -h",
                    "notes": "",
                    "risk_level": "low",
                    "error": None,
                }
            ),
        ) as local_aask,
        patch("os.write"),
    ):
        asyncio.run(handler(b"user@host:~$ ", {"name": "local-shell"}, stream, 99))

    local_aask.assert_awaited_once()


def test_python_api_fallback_reuses_provider_and_closes_on_interact_teardown(tmp_path):
    conf_path = tmp_path / "config.yaml"
    key_path = tmp_path / ".osk"
    cfg = configfile(conf=str(conf_path), key=str(key_path))
    cfg.config = {"service_mode": "remote", "remote_host": "localhost:50051"}

    n = node("local-shell", "/bin/bash", protocol="local", config=cfg)
    n.mylog = io.BytesIO(b"user@host:~$ ")
    n.cmd_byte_positions = [(0, None)]
    n.child = MagicMock()

    created_providers = []

    def fake_provider_factory(config_obj, mode="local", remote_host=None, enforce_context=True):
        prov = MagicMock()
        prov.mode = mode
        prov.remote_host = remote_host
        prov.ai = MagicMock()
        prov.ai.aask_copilot = AsyncMock(
            return_value={
                "commands": [],
                "guide": "Remote reply",
                "notes": "",
                "risk_level": "low",
                "error": None,
            }
        )
        created_providers.append(prov)
        return prov

    async def fake_run_session(raw_bytes, cmd_byte_positions, node_info, on_ai_call):
        res = await on_ai_call("user@host:~$ ", "hi", lambda _c: None, {"os": "linux"})
        assert res["guide"] == "Remote reply"
        return "cancel", None, None

    async def fake_interact_loop(local_stream, resize_callback, copilot_handler=None):
        stream = _DummyStream()
        await copilot_handler(b"", {"name": "local-shell"}, stream, 77)
        await copilot_handler(b"", {"name": "local-shell"}, stream, 77)

    with (
        patch.object(sys, "argv", ["python"]),
        patch.object(n, "_connect", return_value=True),
        patch.object(n, "_setup_interact_environment"),
        patch.object(n, "_teardown_interact_environment") as mock_teardown,
        patch.object(n, "_async_interact_loop", side_effect=fake_interact_loop),
        patch("connpy.core.LocalStream", return_value=MagicMock()),
        patch("connpy.core.copilot_terminal_mode", return_value=nullcontext()),
        patch.object(CopilotInterface, "run_session", side_effect=fake_run_session),
        patch("connpy.services.provider.ServiceProvider", side_effect=fake_provider_factory) as sp_cls,
        patch("os.write"),
    ):
        n.interact()

    sp_cls.assert_called_once_with(cfg, mode="remote", remote_host="localhost:50051")
    assert len(created_providers) == 1
    assert created_providers[0].ai.aask_copilot.await_count == 2
    created_providers[0].close.assert_called_once()
    mock_teardown.assert_called_once()


def test_python_api_fallback_provider_init_failure_returns_error_and_closes_on_loop_error(tmp_path):
    conf_path = tmp_path / "config.yaml"
    key_path = tmp_path / ".osk"
    cfg = configfile(conf=str(conf_path), key=str(key_path))
    cfg.config = {"service_mode": "remote", "remote_host": "bad-host:50051"}

    n = node("local-shell", "/bin/bash", protocol="local", config=cfg)
    n.mylog = io.BytesIO(b"user@host:~$ ")
    n.cmd_byte_positions = [(0, None)]
    n.child = MagicMock()

    async def fake_run_session(raw_bytes, cmd_byte_positions, node_info, on_ai_call):
        res = await on_ai_call("user@host:~$ ", "hi", lambda _c: None, {"os": "linux"})
        assert res["commands"] == []
        assert res["guide"] == ""
        assert res["notes"] == ""
        assert res["risk_level"] == "low"
        assert "remote init boom" in res["error"]
        return "cancel", None, None

    async def failing_interact_loop(local_stream, resize_callback, copilot_handler=None):
        await copilot_handler(b"", {"name": "local-shell"}, _DummyStream(), 77)
        raise RuntimeError("loop failed")

    with (
        patch.object(sys, "argv", ["python"]),
        patch.object(n, "_connect", return_value=True),
        patch.object(n, "_setup_interact_environment"),
        patch.object(n, "_teardown_interact_environment") as mock_teardown,
        patch.object(n, "_async_interact_loop", side_effect=failing_interact_loop),
        patch("connpy.core.LocalStream", return_value=MagicMock()),
        patch("connpy.core.copilot_terminal_mode", return_value=nullcontext()),
        patch.object(CopilotInterface, "run_session", side_effect=fake_run_session),
        patch(
            "connpy.services.provider.ServiceProvider",
            side_effect=ConnpyError("remote init boom"),
        ),
        patch("os.write"),
        pytest.raises(RuntimeError, match="loop failed"),
    ):
        n.interact()

    mock_teardown.assert_called_once()


def test_service_provider_close_releases_raw_channel(tmp_path):
    conf_path = tmp_path / "config.yaml"
    key_path = tmp_path / ".osk"
    cfg = configfile(conf=str(conf_path), key=str(key_path))

    mock_raw_channel = MagicMock()
    with (
        patch("grpc.ssl_channel_credentials", return_value=MagicMock()),
        patch("grpc.metadata_call_credentials", return_value=MagicMock()),
        patch("grpc.composite_channel_credentials", return_value=MagicMock()),
        patch("grpc.secure_channel", return_value=mock_raw_channel),
        patch("grpc.intercept_channel", return_value=MagicMock()),
    ):
        prov = ServiceProvider(cfg, mode="remote", remote_host="127.0.0.1:50051")
        assert prov._raw_channel is mock_raw_channel
        prov.close()
        mock_raw_channel.close.assert_called_once()
        assert prov._raw_channel is None
        # Idempotent second close
        prov.close()
        mock_raw_channel.close.assert_called_once()


# ---------------------------------------------------------------------------
# 2. Real In-Process gRPC Streaming E2E
# ---------------------------------------------------------------------------


def _start_test_grpc_server(servicer, interceptors=None):
    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=4),
        interceptors=interceptors or [],
    )
    connpy_pb2_grpc.add_AIServiceServicer_to_server(servicer, server)
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()
    return server, port


def test_real_grpc_streaming_e2e_async_and_sync(tmp_path):
    cfg = configfile(conf=str(tmp_path / "config.yaml"), key=str(tmp_path / ".osk"))
    provider = ServiceProvider(cfg, mode="local", enforce_context=False)

    async def fake_aask(terminal_buffer, user_question, node_info=None, chunk_callback=None):
        assert terminal_buffer == "Router# show ver"
        assert user_question == "check version"
        assert node_info["os"] == "cisco_ios"
        assert "context_blocks" not in node_info
        assert "full_buffer" not in node_info
        if chunk_callback:
            chunk_callback("Part 1 ")
            await asyncio.sleep(0.03)
            chunk_callback("Part 2")
        return {
            "commands": ["show version"],
            "guide": "Part 1 Part 2",
            "notes": "IOS-XE 17.9",
            "risk_level": "low",
            "error": None,
        }

    def fake_ask(terminal_buffer, user_question, node_info=None, chunk_callback=None):
        return asyncio.run(fake_aask(terminal_buffer, user_question, node_info, chunk_callback=chunk_callback))

    provider.ai.aask_copilot = fake_aask
    provider.ai.ask_copilot = fake_ask

    server, port = _start_test_grpc_server(AIServicer(provider))
    channel = grpc.insecure_channel(f"127.0.0.1:{port}")
    stub = AIStub(channel, f"127.0.0.1:{port}")
    try:
        async def run_async_e2e():
            loop_tid = threading.get_ident()
            received_chunks = []
            callback_tids = []
            heartbeat_ticks = 0
            stop_hb = False

            async def heartbeat():
                nonlocal heartbeat_ticks
                while not stop_hb:
                    heartbeat_ticks += 1
                    await asyncio.sleep(0.005)

            def on_chunk(text):
                callback_tids.append(threading.get_ident())
                received_chunks.append(text)

            hb_task = asyncio.create_task(heartbeat())
            try:
                res = await stub.aask_copilot(
                    "Router# show ver",
                    "check version",
                    node_info={
                        "os": "cisco_ios",
                        "context_blocks": [(0, 5, "cmd")],
                        "full_buffer": "huge",
                    },
                    chunk_callback=on_chunk,
                )
            finally:
                stop_hb = True
                await hb_task

            assert received_chunks == ["Part 1 ", "Part 2"]
            assert all(tid == loop_tid for tid in callback_tids)
            assert heartbeat_ticks >= 2
            assert res == {
                "commands": ["show version"],
                "guide": "Part 1 Part 2",
                "notes": "IOS-XE 17.9",
                "risk_level": "low",
                "error": None,
            }

        asyncio.run(run_async_e2e())

        sync_chunks = []
        sync_res = stub.ask_copilot(
            "Router# show ver",
            "check version",
            node_info={"os": "cisco_ios"},
            chunk_callback=sync_chunks.append,
        )
        assert sync_chunks == ["Part 1 ", "Part 2"]
        assert sync_res == {
            "commands": ["show version"],
            "guide": "Part 1 Part 2",
            "notes": "IOS-XE 17.9",
            "risk_level": "low",
            "error": None,
        }
    finally:
        channel.close()
        server.stop(0)


# ---------------------------------------------------------------------------
# 3. Multi-User ContextVar & _shared_config Inheritance
# ---------------------------------------------------------------------------


def test_multiuser_contextvar_and_shared_config_inheritance(tmp_path):
    server_dir = tmp_path / "server_cfg"
    server_dir.mkdir()
    shared_cfg_path = server_dir / "config.yaml"
    shared_cfg = configfile(conf=str(shared_cfg_path), key=str(server_dir / ".osk"))
    shared_cfg.config["ai"] = {
        "engineer_model": "shared/model-e",
        "engineer_api_key": "shared-secret-key",
    }
    shared_cfg._saveconfig(str(shared_cfg_path))

    fallback_dir = tmp_path / "fallback_cfg"
    fallback_dir.mkdir()
    fallback_cfg = configfile(
        conf=str(fallback_dir / "config.yaml"),
        key=str(fallback_dir / ".osk"),
    )
    fallback_cfg.config["ai"] = {
        "engineer_model": "fallback/model",
        "engineer_api_key": "fallback-wrong-key",
    }
    fallback_provider = ServiceProvider(fallback_cfg, mode="local", enforce_context=False)
    fallback_provider.ai.aask_copilot = AsyncMock(
        side_effect=AssertionError("Should NEVER use _fallback_provider!")
    )

    registry = UserRegistry(str(server_dir))
    user_b_dir = tmp_path / "alice_mode_b"
    registry.user_service.create_user("alice", "pw-alice", config_path=str(user_b_dir))
    registry.user_service.create_user("bob", "pw-bob")

    # Configure bob with an override key to prove isolation vs shared inheritance
    bob_provider = registry.get_provider("bob")
    bob_provider.config.config["ai"] = {"engineer_api_key": "bob-own-key"}
    bob_provider.config._saveconfig(bob_provider.config.file)
    registry.evict("bob")

    observed_keys = {}

    alice_prov = registry.get_provider("alice")

    async def alice_aask(terminal_buffer, user_question, node_info=None, chunk_callback=None):
        eff = alice_prov.config.get_effective_setting("ai", {})
        observed_keys["alice"] = eff.get("engineer_api_key")
        if chunk_callback:
            chunk_callback("Alice chunk")
        return {
            "commands": ["show ip int br"],
            "guide": "Alice chunk",
            "notes": "alice-note",
            "risk_level": "low",
            "error": None,
        }

    alice_prov.ai.aask_copilot = alice_aask

    servicer = AIServicer(fallback_provider, registry=registry)
    server, port = _start_test_grpc_server(servicer, interceptors=[AuthInterceptor(registry)])
    alice_token = registry.user_service.generate_jwt("alice")

    raw_channel = grpc.insecure_channel(f"127.0.0.1:{port}")
    auth_channel = grpc.intercept_channel(
        raw_channel, AuthClientInterceptor(lambda: alice_token)
    )
    stub = AIStub(auth_channel, f"127.0.0.1:{port}")

    try:
        res = asyncio.run(stub.aask_copilot("R1#", "interfaces?", node_info={"os": "cisco_ios"}))
        assert observed_keys["alice"] == "shared-secret-key"
        assert res["notes"] == "alice-note"
        assert res["error"] is None
        fallback_provider.ai.aask_copilot.assert_not_called()

        # Counterexample: missing token fails with UNAUTHENTICATED + login hint
        unauth_stub = AIStub(raw_channel, f"127.0.0.1:{port}")
        unauth_res = asyncio.run(unauth_stub.aask_copilot("R1#", "interfaces?"))
        assert unauth_res["error"] is not None
        assert "conn login" in unauth_res["error"]
    finally:
        raw_channel.close()
        server.stop(0)


# ---------------------------------------------------------------------------
# 4. Backward Compatibility (UNIMPLEMENTED Unary Fallback)
# ---------------------------------------------------------------------------


class _LegacyUnaryOnlyAIServicer(connpy_pb2_grpc.AIServiceServicer):
    """Simulates an older gRPC server without ask_copilot_stream."""

    def ask_copilot(self, request, context):
        return connpy_pb2.CopilotResponse(
            commands=["show version"],
            guide="Legacy guide",
            risk_level="low",
            error="",
            notes="Legacy note",
        )


def test_unimplemented_fallback_to_unary_async_and_sync():
    server, port = _start_test_grpc_server(_LegacyUnaryOnlyAIServicer())
    channel = grpc.insecure_channel(f"127.0.0.1:{port}")
    stub = AIStub(channel, f"127.0.0.1:{port}")
    try:
        async_res = asyncio.run(stub.aask_copilot("R1#", "ver?"))
        assert async_res == {
            "commands": ["show version"],
            "guide": "Legacy guide",
            "notes": "Legacy note",
            "risk_level": "low",
            "error": None,
        }

        sync_res = stub.ask_copilot("R1#", "ver?")
        assert sync_res == {
            "commands": ["show version"],
            "guide": "Legacy guide",
            "notes": "Legacy note",
            "risk_level": "low",
            "error": None,
        }
    finally:
        channel.close()
        server.stop(0)


def test_unimplemented_after_chunks_does_not_replay_unary():
    channel = MagicMock()
    stub = AIStub(channel, "127.0.0.1:50051")

    def partial_stream(_req):
        yield connpy_pb2.AIResponse(text_chunk="partial", is_final=False)
        raise _FakeRpcError(grpc.StatusCode.UNIMPLEMENTED, "late unimplemented")

    stub.stub.ask_copilot_stream = MagicMock(side_effect=partial_stream)
    stub.stub.ask_copilot = MagicMock()

    chunks = []
    res = asyncio.run(stub.aask_copilot("R1#", "q", chunk_callback=chunks.append))
    assert chunks == ["partial"]
    assert "late unimplemented" in (res["error"] or "")
    stub.stub.ask_copilot.assert_not_called()

    sync_chunks = []
    sync_res = stub.ask_copilot("R1#", "q", chunk_callback=sync_chunks.append)
    assert sync_chunks == ["partial"]
    assert "late unimplemented" in (sync_res["error"] or "")
    stub.stub.ask_copilot.assert_not_called()


# ---------------------------------------------------------------------------
# 5. Cancellation & Error Resilience
# ---------------------------------------------------------------------------


def test_ai_service_aask_copilot_cancels_underlying_future(tmp_path):
    cfg = configfile(conf=str(tmp_path / "config.yaml"), key=str(tmp_path / ".osk"))
    svc = AIService(cfg)

    fake_future = concurrent.futures.Future()

    def fake_run_ai_async(coro):
        coro.close()
        return fake_future

    with (
        patch("connpy.ai.ai"),
        patch("connpy.ai.run_ai_async", side_effect=fake_run_ai_async),
    ):
        async def run_cancel():
            task = asyncio.create_task(svc.aask_copilot("R1#", "q"))
            await asyncio.sleep(0.02)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

        asyncio.run(run_cancel())

    assert fake_future.cancelled()


def test_client_cancel_cancels_rpc_call_and_server_future(tmp_path):
    # 5a. Mock RPC call cancellation verification
    stub = AIStub(MagicMock(), "localhost:50051")
    started = threading.Event()
    release = threading.Event()

    class _BlockingRpcCall:
        def __init__(self):
            self.cancel_called = False

        def cancel(self):
            self.cancel_called = True
            release.set()

        def __iter__(self):
            started.set()
            yield connpy_pb2.AIResponse(text_chunk="first ", is_final=False)
            release.wait(timeout=3.0)
            raise _FakeRpcError(grpc.StatusCode.CANCELLED, "Cancelled")

    blocking_call = _BlockingRpcCall()
    stub.stub.ask_copilot_stream = MagicMock(return_value=blocking_call)

    async def run_mock_cancel():
        task = asyncio.create_task(stub.aask_copilot("R1#", "q"))
        for _ in range(100):
            if started.is_set():
                break
            await asyncio.sleep(0.01)
        assert started.is_set()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run_mock_cancel())
    assert blocking_call.cancel_called is True

    # 5b. Real gRPC server cancellation propagates to server-side coroutine
    cfg = configfile(conf=str(tmp_path / "config.yaml"), key=str(tmp_path / ".osk"))
    provider = ServiceProvider(cfg, mode="local", enforce_context=False)
    server_started = threading.Event()
    server_cancelled = threading.Event()

    async def slow_aask(terminal_buffer, user_question, node_info=None, chunk_callback=None):
        if chunk_callback:
            chunk_callback("thinking...")
        server_started.set()
        try:
            await asyncio.sleep(30.0)
        except asyncio.CancelledError:
            server_cancelled.set()
            raise

    provider.ai.aask_copilot = slow_aask
    server, port = _start_test_grpc_server(AIServicer(provider))
    channel = grpc.insecure_channel(f"127.0.0.1:{port}")
    real_stub = AIStub(channel, f"127.0.0.1:{port}")
    try:
        async def run_real_cancel():
            task = asyncio.create_task(real_stub.aask_copilot("R1#", "slow"))
            for _ in range(100):
                if server_started.is_set():
                    break
                await asyncio.sleep(0.02)
            assert server_started.is_set()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

        asyncio.run(run_real_cancel())
        assert server_cancelled.wait(timeout=3.0)
    finally:
        channel.close()
        server.stop(0)


def test_error_resilience_unauthenticated_unavailable_eof_and_server_exception(tmp_path):
    # Unavailable host -> friendly connection refused error
    dead_channel = grpc.insecure_channel("127.0.0.1:1")
    dead_stub = AIStub(dead_channel, "127.0.0.1:1")
    try:
        unavail_res = asyncio.run(dead_stub.aask_copilot("R1#", "q"))
        assert "Connection refused" in (unavail_res["error"] or "")
    finally:
        dead_channel.close()

    # Abrupt EOF without is_final
    mock_stub = AIStub(MagicMock(), "localhost:50051")
    mock_stub.stub.ask_copilot_stream = MagicMock(
        return_value=iter([connpy_pb2.AIResponse(text_chunk="hi", is_final=False)])
    )
    eof_res = asyncio.run(mock_stub.aask_copilot("R1#", "q"))
    assert eof_res["error"] == "Remote AI stream ended unexpectedly"

    eof_sync = mock_stub.ask_copilot("R1#", "q")
    assert eof_sync["error"] == "Remote AI stream ended unexpectedly"

    # Deadline exceeded formatting
    mock_stub.stub.ask_copilot_stream = MagicMock(
        side_effect=_FakeRpcError(grpc.StatusCode.DEADLINE_EXCEEDED, "Deadline Exceeded")
    )
    timeout_res = asyncio.run(mock_stub.aask_copilot("R1#", "q"))
    assert "timed out" in (timeout_res["error"] or "")

    # Server-side exception returns sanitized error without ANSI / deadlock
    cfg = configfile(conf=str(tmp_path / "config.yaml"), key=str(tmp_path / ".osk"))
    provider = ServiceProvider(cfg, mode="local", enforce_context=False)

    async def crashing_aask(terminal_buffer, user_question, node_info=None, chunk_callback=None):
        if chunk_callback:
            chunk_callback("partial ")
        raise RuntimeError("\x1b[31mbackend failure\x1b[0m\nsecret line")

    provider.ai.aask_copilot = crashing_aask
    server, port = _start_test_grpc_server(AIServicer(provider))
    channel = grpc.insecure_channel(f"127.0.0.1:{port}")
    real_stub = AIStub(channel, f"127.0.0.1:{port}")
    try:
        chunks = []
        res = asyncio.run(real_stub.aask_copilot("R1#", "boom", chunk_callback=chunks.append))
        assert chunks == ["partial "]
        assert res["error"] is not None
        assert "\x1b" not in res["error"]
        assert "backend failure" in res["error"]
    finally:
        channel.close()
        server.stop(0)


def test_copilot_interface_cancels_ai_task_and_prints_midstream_errors(tmp_path):
    cfg = configfile(conf=str(tmp_path / "config.yaml"), key=str(tmp_path / ".osk"))

    # 1) Cancellation propagates to ai_task
    out_buf = io.StringIO()
    interface = CopilotInterface(cfg, rich_file=out_buf)
    ai_started = asyncio.Event()
    ai_task_cancelled = threading.Event()

    async def blocking_ai_call(active_buffer, question, on_chunk, node_info):
        ai_started.set()
        try:
            await asyncio.sleep(30.0)
        except asyncio.CancelledError:
            ai_task_cancelled.set()
            raise

    with patch("prompt_toolkit.PromptSession.prompt_async", AsyncMock(return_value="why?")):
        async def run_cancel():
            task = asyncio.create_task(
                interface.run_session(
                    raw_bytes=b"router# ",
                    node_info={"name": "r1"},
                    on_ai_call=blocking_ai_call,
                    blocks=[(0, 8, "router#")],
                )
            )
            await asyncio.wait_for(ai_started.wait(), timeout=2.0)
            await asyncio.sleep(0.02)
            task.cancel()
            return await task

        action, cmds, custom = asyncio.run(run_cancel())
        assert action == "cancel"
        assert cmds is None
        assert custom is None
        assert ai_task_cancelled.is_set()

    # 2) Mid-stream error (after first_chunk is False) is still printed
    err_buf = io.StringIO()
    interface_err = CopilotInterface(cfg, rich_file=err_buf)
    interface_err.console = Console(file=err_buf, force_terminal=False, no_color=True)

    async def midstream_error_call(active_buffer, question, on_chunk, node_info):
        on_chunk("Partial answer...")
        return {
            "commands": [],
            "guide": "",
            "notes": "",
            "risk_level": "low",
            "error": "Mid-stream drop",
        }

    with patch("prompt_toolkit.PromptSession.prompt_async", AsyncMock(return_value="why?")):
        action, cmds, custom = asyncio.run(
            interface_err.run_session(
                raw_bytes=b"router# ",
                node_info={"name": "r1"},
                on_ai_call=midstream_error_call,
                blocks=[(0, 8, "router#")],
            )
        )

    assert action == "cancel"
    output_text = err_buf.getvalue()
    assert "Partial answer..." in output_text
    assert "Error: Mid-stream drop" in output_text


# ---------------------------------------------------------------------------
# 6. Security Counterexamples
# ---------------------------------------------------------------------------


def test_node_info_json_validation_and_stripping_on_server(tmp_path):
    cfg = configfile(conf=str(tmp_path / "config.yaml"), key=str(tmp_path / ".osk"))
    provider = ServiceProvider(cfg, mode="local", enforce_context=False)
    captured_node_infos = []

    async def capture_aask(terminal_buffer, user_question, node_info=None, chunk_callback=None):
        captured_node_infos.append(node_info)
        return {
            "commands": [],
            "guide": "ok",
            "notes": "n",
            "risk_level": "low",
            "error": None,
        }

    def capture_ask(terminal_buffer, user_question, node_info=None, chunk_callback=None):
        captured_node_infos.append(node_info)
        return {
            "commands": [],
            "guide": "ok",
            "notes": "n",
            "risk_level": "low",
            "error": None,
        }

    provider.ai.aask_copilot = capture_aask
    provider.ai.ask_copilot = capture_ask

    server, port = _start_test_grpc_server(AIServicer(provider))
    channel = grpc.insecure_channel(f"127.0.0.1:{port}")
    raw_stub = connpy_pb2_grpc.AIServiceStub(channel)
    try:
        # Build deeply nested JSON (depth 9 > 8)
        deep_obj: dict = {"x": 1}
        for _ in range(8):
            deep_obj = {"nested": deep_obj}
        deep_json = json.dumps(deep_obj)

        oversized_json = json.dumps({"pad": "a" * 262_200})

        invalid_payloads = [
            "{not valid json",
            "[1, 2]",
            oversized_json,
            deep_json,
        ]
        for bad_json in invalid_payloads:
            req = connpy_pb2.CopilotRequest(
                terminal_buffer="R1#",
                user_question="q",
                node_info_json=bad_json,
            )
            with pytest.raises(grpc.RpcError) as exc_unary:
                raw_stub.ask_copilot(req)
            assert exc_unary.value.code() == grpc.StatusCode.INVALID_ARGUMENT

            with pytest.raises(grpc.RpcError) as exc_stream:
                list(raw_stub.ask_copilot_stream(req))
            assert exc_stream.value.code() == grpc.StatusCode.INVALID_ARGUMENT

        # Valid 10-turn chat_history + memories + forbidden keys (raw client bypassing AIStub)
        valid_payload = {
            "os": "cisco_ios",
            "memories": ["fact1", "fact2"],
            "chat_history": [
                {"role": "user" if i % 2 == 0 else "assistant", "content": f"turn {i}"}
                for i in range(10)
            ],
            "context_blocks": [(0, 10, "raw")],
            "full_buffer": "should be stripped",
        }
        valid_req = connpy_pb2.CopilotRequest(
            terminal_buffer="R1#",
            user_question="q",
            node_info_json=json.dumps(valid_payload),
        )
        unary_resp = raw_stub.ask_copilot(valid_req)
        assert unary_resp.notes == "n"
        stream_resps = list(raw_stub.ask_copilot_stream(valid_req))
        assert stream_resps[-1].is_final is True

        assert len(captured_node_infos) == 2
        for info in captured_node_infos:
            assert info["os"] == "cisco_ios"
            assert len(info["chat_history"]) == 10
            assert "context_blocks" not in info
            assert "full_buffer" not in info
    finally:
        channel.close()
        server.stop(0)


def test_client_build_copilot_request_strips_large_keys():
    req = AIStub._build_copilot_request(
        "R1#",
        "q",
        node_info={
            "os": "linux",
            "context_blocks": [(0, 5, "cmd")],
            "full_buffer": "huge buffer",
        },
    )
    parsed = json.loads(req.node_info_json)
    assert parsed == {"os": "linux"}
    assert "context_blocks" not in parsed
    assert "full_buffer" not in parsed

    empty_req = AIStub._build_copilot_request("R1#", "q", node_info=None)
    assert empty_req.node_info_json == ""


def test_aask_copilot_vendor_reference_path_traversal_hardening(tmp_path):
    default_dir = tmp_path / "conn_home"
    ref_dir = default_dir / "ai_references"
    ref_dir.mkdir(parents=True)

    secret_file = tmp_path / "secret.md"
    secret_file.write_text("TOP_SECRET_CREDENTIAL_DO_NOT_LEAK")

    valid_file = ref_dir / "cisco_ios.md"
    valid_file.write_text("CISCO_IOS_COMMAND_REFERENCE")

    symlink_file = ref_dir / "escape_link.md"
    os.symlink(str(secret_file), str(symlink_file))

    class _Cfg:
        def __init__(self, d):
            self.defaultdir = str(d)
            self.config = {"ai": {"engineer_api_key": "k", "engineer_model": "test-model"}}

    agent = ai(_Cfg(default_dir))
    captured_system_prompts = []

    async def fake_acompletion(*args, **kwargs):
        captured_system_prompts.append(kwargs["messages"][0]["content"])
        return _MockAsyncIterator([_MockChunk("<guide>ok</guide>")])

    with patch("litellm.acompletion", side_effect=fake_acompletion):
        # Counterexample 1: .. traversal
        asyncio.run(agent.aask_copilot("R1#", "help", node_info={"os": "../../secret"}))
        # Counterexample 2: symlink escaping ai_references
        asyncio.run(agent.aask_copilot("R1#", "help", node_info={"os": "escape_link"}))
        # Positive case: legitimate vendor reference
        asyncio.run(agent.aask_copilot("R1#", "help", node_info={"os": "cisco_ios"}))

    assert len(captured_system_prompts) == 3
    assert "TOP_SECRET_CREDENTIAL_DO_NOT_LEAK" not in captured_system_prompts[0]
    assert "TOP_SECRET_CREDENTIAL_DO_NOT_LEAK" not in captured_system_prompts[1]
    assert "CISCO_IOS_COMMAND_REFERENCE" in captured_system_prompts[2]
