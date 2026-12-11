"""Comprehensive TDD test suite for SPEC-13: Hybrid Dual-Readable Elicitation UX & Configurable Timeout."""

from __future__ import annotations

import asyncio
import gc
import json
import logging
import os
import threading
import weakref
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import anyio
import mcp.types as mcp_types
import pytest
import yaml
from mcp.client.session import ClientSession
from mcp.shared.memory import create_client_server_memory_streams

import connpy.cli.ai_handler as ai_handler_mod
import connpy.completion as completion_mod
import connpy.mcp_server as mcp_server_mod
from connpy.completion import resolve_completion
from connpy.configfile import configfile
from connpy.core import node as connpy_node_hook
from connpy.mcp_core import PolicyConfig, PolicyEngine, ProposalExecutor, ProposalStore
from connpy.mcp_core.policy import InvalidConfigurationError as PolicyInvalidConfigError
from connpy.mcp_server import MAX_ELICITATION_MESSAGE_CHARS, ConnpyMCPServer
from connpy.services.exceptions import InvalidConfigurationError


@pytest.fixture(scope="module")
def shared_osk_pem() -> bytes:
    """Generate one RSA-2048 keypair per module to keep test runtime fast."""
    from Crypto.PublicKey import RSA

    return RSA.generate(2048).export_key()


def _encrypt_with_pem(pem_bytes: bytes, plaintext: str) -> str:
    from Crypto.Cipher import PKCS1_OAEP
    from Crypto.PublicKey import RSA

    key = RSA.import_key(pem_bytes)
    cipher = PKCS1_OAEP.new(key.publickey())
    return str(cipher.encrypt(plaintext.encode("utf-8")))


def _mkdir_secure(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _node_entry(
    *,
    host: str = "10.10.1.1",
    port: int | str = 22,
    protocol: str = "ssh",
    user: str = "admin",
    password: object = "",
    jumphost: str = "",
    os_name: str = "linux",
    options: str = "",
    tags: dict[str, Any] | str | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "type": "connection",
        "host": host,
        "port": port,
        "protocol": protocol,
        "user": user,
    }
    if tags is not None:
        out["tags"] = tags
    elif os_name:
        out["tags"] = {"os": os_name}
    if options:
        out["options"] = options
    if password not in ("", None):
        out["password"] = password
    if jumphost:
        out["jumphost"] = jumphost
    return out


def _write_inv(
    root_dir: Path,
    *,
    connections: dict[str, Any] | None = None,
    profiles: dict[str, Any] | None = None,
    config_sec: dict[str, Any] | None = None,
    osk_pem: bytes | None = None,
    filename: str = "config.yaml",
) -> str:
    os.makedirs(root_dir, mode=0o700, exist_ok=True)
    os.chmod(root_dir, 0o700)
    conf_path = root_dir / filename
    payload = {
        "config": (
            config_sec
            if config_sec is not None
            else {"default_context": "all", "contexts": {}, "case": True}
        ),
        "connections": connections if connections is not None else {},
        "profiles": profiles if profiles is not None else {},
    }
    conf_path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    os.chmod(conf_path, 0o600)
    if osk_pem is not None:
        osk_path = root_dir / ".osk"
        osk_path.write_bytes(osk_pem)
        os.chmod(osk_path, 0o600)
    return str(conf_path)


def _default_folder_connections(osk_pem: bytes) -> dict[str, Any]:
    return {
        "dish": {
            "type": "folder",
            "sandbox": {
                "type": "subfolder",
                "sb1": _node_entry(host="10.1.0.1", os_name="linux"),
            },
            "int": {
                "type": "subfolder",
                "int1": _node_entry(
                    host="10.2.0.1",
                    os_name="cisco_ios",
                    password=_encrypt_with_pem(osk_pem, "IntSecret_7788"),
                ),
            },
        }
    }


def _make_server(
    tmp_path: Path,
    osk_pem: bytes,
    *,
    connections: dict[str, Any] | None = None,
    profiles: dict[str, Any] | None = None,
    config_sec: dict[str, Any] | None = None,
    policy_overrides: dict[str, Any] | None = None,
    name: str = "spec13",
) -> tuple[ConnpyMCPServer, str, Path, Path, Path]:
    base = _mkdir_secure(tmp_path / name)
    inv_dir = _mkdir_secure(base / "inv")
    prop_dir = _mkdir_secure(base / "proposals")
    backup_dir = _mkdir_secure(base / "backups")
    audit_path = base / "audit.jsonl"
    conf_path = _write_inv(
        inv_dir,
        connections=connections if connections is not None else _default_folder_connections(osk_pem),
        profiles=profiles,
        config_sec=config_sec,
        osk_pem=osk_pem,
    )
    cfg = configfile(conf=conf_path, key=str(inv_dir / ".osk"))
    pol: dict[str, Any] = {
        "inventory_mode": "approval",
        "approval_mode": "hybrid",
        "allow_inventory_delete": True,
        "device_mode": "full",
        "allow_destructive": True,
        "allow_folder_targets": True,
        "allow_wildcards": True,
        "max_target_nodes": 10,
        "allowed_write_folders": ("@sandbox@dish",),
        "elicit_write_folders": ("@int@dish",),
        "proposal_ttl_seconds": 900,
        "proposal_dir": str(prop_dir),
        "backup_dir": str(backup_dir),
        "audit_log_path": str(audit_path),
        "audit_fail_closed": True,
    }
    if policy_overrides:
        pol.update(policy_overrides)
    srv = ConnpyMCPServer(config=cfg, policy=pol)
    return srv, conf_path, audit_path, prop_dir, backup_dir


def _read_audit_records(audit_path: Path) -> list[dict[str, Any]]:
    if not audit_path.exists():
        return []
    return [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _resolve_lowlevel_server(mcp_srv: Any) -> Any:
    lowlevel = (
        getattr(mcp_srv, "_mcp_server", None)
        or getattr(mcp_srv, "_lowlevel_server", None)
        or getattr(mcp_srv, "server", None)
    )
    if lowlevel is None and hasattr(mcp_srv, "__dict__"):
        for val in vars(mcp_srv).values():
            if callable(getattr(val, "create_initialization_options", None)) and callable(
                getattr(val, "run", None)
            ):
                return val
    return lowlevel


async def _with_wire_session(srv: ConnpyMCPServer, coro_fn, *, elicitation_callback=None):
    lowlevel = _resolve_lowlevel_server(srv.server)
    assert lowlevel is not None
    init_opts = lowlevel.create_initialization_options()
    async with (
        create_client_server_memory_streams() as (client_streams, server_streams),
        anyio.create_task_group() as tg,
    ):
        tg.start_soon(lowlevel.run, server_streams[0], server_streams[1], init_opts)
        try:
            kwargs: dict[str, Any] = {}
            if elicitation_callback is not None:
                kwargs["elicitation_callback"] = elicitation_callback
            async with ClientSession(client_streams[0], client_streams[1], **kwargs) as session:
                await asyncio.wait_for(session.initialize(), timeout=10.0)
                return await asyncio.wait_for(coro_fn(session), timeout=15.0)
        finally:
            tg.cancel_scope.cancel()


def _parse_tool_json(result: mcp_types.CallToolResult) -> dict[str, Any]:
    assert not bool(getattr(result, "is_error", getattr(result, "isError", False))), (
        f"Unexpected MCP error: {result.content}"
    )
    assert result.content
    return json.loads(getattr(result.content[0], "text", ""))


class _DummyPexpectChild:
    """Minimal pexpect child double used only at the core.node._connect leaf."""

    def __init__(self, output_bytes: bytes = b"output ok\nMATCHED_OUT\nrouter#") -> None:
        self.logfile_read = None
        self._output_bytes = output_bytes
        self.before = b""
        self.after = b""
        self.exitstatus = 0

    def expect(self, _expects: Any, timeout: Any = None) -> int:
        return 0

    def setwinsize(self, _rows: int, _cols: int) -> None:
        return None

    def sendline(self, line: str = "") -> int:
        if self.logfile_read is not None:
            self.logfile_read.write(line.encode("utf-8", errors="replace") + b"\r\n")
            self.logfile_read.write(self._output_bytes)
        return len(line) + 1

    def close(self) -> None:
        return None


def _patch_leaf_ssh_connect(
    monkeypatch,
    *,
    recorded_nodes: list[dict[str, Any]] | None = None,
    output_bytes: bytes = b"ok\nMATCHED_OUT\nrouter#",
) -> None:
    real_node_cls = connpy_node_hook.cls

    def _fake_connect(self, **_kwargs):
        if recorded_nodes is not None:
            recorded_nodes.append({
                "unique": self.unique,
                "host": self.host,
                "port": self.port,
            })
        self.child = _DummyPexpectChild(output_bytes=output_bytes)
        return True

    monkeypatch.setattr(real_node_cls, "_connect", _fake_connect)


class _MockSession:
    """Weakref-able mock MCP session matching real weakref-able ServerSession objects."""

    def __init__(self) -> None:
        self.can_send_request = True
        self.client_params = SimpleNamespace(
            capabilities=SimpleNamespace(elicitation=SimpleNamespace(form=object(), url=None))
        )


def _make_mock_ctx(elicit_fn=None) -> tuple[SimpleNamespace, _MockSession]:
    sess = _MockSession()
    if elicit_fn is None:
        async def _default_elicit(**_kw):
            return SimpleNamespace(
                action="accept",
                data=mcp_server_mod._ProposalElicitationForm(reason="ok"),
            )
        elicit_fn = _default_elicit
    return SimpleNamespace(session=sess, elicit=elicit_fn), sess


async def _await_event_for_task(
    event: asyncio.Event,
    task: asyncio.Task[Any],
    *,
    wait_for_fn: Any = None,
    timeout: float = 5.0,
) -> None:
    """Await ``event`` up to ``timeout`` seconds, failing fast if ``task`` terminates first."""
    wait_for = wait_for_fn or asyncio.wait_for
    ev_wait = asyncio.create_task(event.wait())
    try:
        done, _ = await wait_for(
            asyncio.wait({ev_wait, task}, return_when=asyncio.FIRST_COMPLETED),
            timeout=timeout,
        )
    finally:
        if not ev_wait.done():
            ev_wait.cancel()
    if ev_wait in done:
        await ev_wait
        return
    if task.done():
        res = await task
        raise AssertionError(f"Task terminated before setting entered event: {res!r}")
    raise AssertionError("Timed out waiting for entered event")


# =============================================================================
# 1. Policy, Falsy-Zero Precedence, CLI, Completion & Runtime policy_hash Parity
# =============================================================================


class TestElicitTimeoutPolicyCliCompletionAndParity:
    def test_defaults_yaml_alias_env_cli_completion_and_falsy_zero_precedence(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        assert not hasattr(mcp_server_mod, "_DEVICE_ELICITATION_TIMEOUT_SECONDS")

        inv_dir = _mkdir_secure(tmp_path / "pol_inv")
        cfg_def = configfile(conf=_write_inv(inv_dir, filename="def.yaml"))
        assert PolicyConfig().elicit_timeout_seconds == 3600
        assert PolicyConfig.from_sources(config=cfg_def, trust=False).elicit_timeout_seconds == 3600
        assert PolicyConfig.from_sources(config=cfg_def, trust=True).elicit_timeout_seconds == 3600

        # Positional PolicyConfig construction remains intact with trailing field
        pos_cfg = PolicyConfig("readonly")
        assert pos_cfg.elicit_timeout_seconds == 3600

        # YAML alias `elicit_timeout: 0` stays 0 (never falls back to 3600)
        cfg_yaml_zero = configfile(
            conf=_write_inv(
                inv_dir,
                filename="yaml_zero.yaml",
                config_sec={
                    "default_context": "all",
                    "contexts": {},
                    "mcp": {"policy": {"elicit_timeout": 0}},
                },
            )
        )
        assert PolicyConfig.from_sources(config=cfg_yaml_zero).elicit_timeout_seconds == 0

        # YAML `0` overridden by env `1800`
        monkeypatch.setenv("CONNPY_MCP_ELICIT_TIMEOUT", "1800")
        assert PolicyConfig.from_sources(config=cfg_yaml_zero).elicit_timeout_seconds == 1800

        # Env `0` overrides YAML `600`
        cfg_yaml_600 = configfile(
            conf=_write_inv(
                inv_dir,
                filename="yaml_600.yaml",
                config_sec={
                    "default_context": "all",
                    "contexts": {},
                    "mcp": {"policy": {"elicit_timeout_seconds": 600}},
                },
            )
        )
        monkeypatch.setenv("CONNPY_MCP_ELICIT_TIMEOUT", "0")
        assert PolicyConfig.from_sources(config=cfg_yaml_600).elicit_timeout_seconds == 0

        # CLI `--elicit-timeout 0` and `--elicit-timeout=0` override env `7200`
        monkeypatch.setenv("CONNPY_MCP_ELICIT_TIMEOUT", "7200")
        for cli_tokens in (
            ["stdio", "--elicit-timeout", "0"],
            ["stdio", "--elicit-timeout=0"],
        ):
            _, _, _, _, cli_ov = ai_handler_mod._parse_serve_cli_args(cli_tokens)
            assert cli_ov["elicit_timeout_seconds"] == 0
            resolved = PolicyConfig.from_sources(config=cfg_yaml_600, policy=cli_ov)
            assert resolved.elicit_timeout_seconds == 0

        # CLI `--elicit-timeout=7200` overrides env `0`
        monkeypatch.setenv("CONNPY_MCP_ELICIT_TIMEOUT", "0")
        _, _, _, _, cli_7200 = ai_handler_mod._parse_serve_cli_args(["stdio", "--elicit-timeout=7200"])
        assert cli_7200["elicit_timeout_seconds"] == 7200
        assert PolicyConfig.from_sources(config=cfg_yaml_600, policy=cli_7200).elicit_timeout_seconds == 7200

        # Dict alias `elicit_timeout: 0` overrides env
        assert (
            PolicyConfig.from_sources(config=cfg_yaml_600, policy={"elicit_timeout": 0}).elicit_timeout_seconds
            == 0
        )

        # CLI help text aligns strictly with Option A
        help_text = ai_handler_mod._ServeArgumentParser().format_help()
        assert "--elicit-timeout" in help_text
        assert "--proposal-ttl" in help_text
        assert "MAX_GLOBAL_CONCURRENT_ELICITATIONS" in help_text

        # Shell completion suggests `--elicit-timeout` and loops cleanly
        tree = completion_mod._build_tree(
            nodes=[], folders=[], profiles=[], plugins={}, configdir=str(inv_dir)
        )
        assert "--elicit-timeout" in resolve_completion(["ai", "--mcp", "serve", ""], tree)
        after_timeout = resolve_completion(
            ["ai", "--mcp", "serve", "--elicit-timeout", "0", ""], tree
        )
        assert "--elicit-timeout" not in after_timeout
        assert "--proposal-ttl" in after_timeout

        # get_active_context exposes elicit_timeout_seconds (both sync & wire)
        monkeypatch.delenv("CONNPY_MCP_ELICIT_TIMEOUT", raising=False)
        srv, *_ = _make_server(
            tmp_path,
            shared_osk_pem,
            policy_overrides={"elicit_timeout_seconds": 0},
            name="ctx_timeout",
        )
        assert srv.get_active_context()["elicit_timeout_seconds"] == 0

        async def _get_ctx(session: ClientSession):
            return _parse_tool_json(await session.call_tool("get_active_context", {}))

        wire_ctx = asyncio.run(_with_wire_session(srv, _get_ctx))
        assert wire_ctx["elicit_timeout_seconds"] == 0

    @pytest.mark.parametrize(
        "bad_val",
        ["", "   ", "-1", "86401", "abc", True, False, 1.5, -1, 86401],
    )
    def test_invalid_elicit_timeout_values_fail_closed(
        self, tmp_path: Path, monkeypatch, bad_val: Any
    ) -> None:
        inv_dir = _mkdir_secure(tmp_path / "bad_inv")
        cfg = configfile(conf=_write_inv(inv_dir, filename="bad.yaml"))
        with pytest.raises((InvalidConfigurationError, PolicyInvalidConfigError)):
            PolicyConfig.from_sources(config=cfg, policy={"elicit_timeout_seconds": bad_val})
        if isinstance(bad_val, str):
            monkeypatch.setenv("CONNPY_MCP_ELICIT_TIMEOUT", bad_val)
            with pytest.raises((InvalidConfigurationError, PolicyInvalidConfigError)):
                PolicyConfig.from_sources(config=cfg)

    @pytest.mark.parametrize(
        "bad_engine_val",
        [True, False, 1.5, -1, 86401, "0", None],
    )
    def test_policy_engine_validates_elicit_timeout_directly(self, bad_engine_val: Any) -> None:
        with pytest.raises((InvalidConfigurationError, PolicyInvalidConfigError)):
            PolicyEngine(PolicyConfig(elicit_timeout_seconds=bad_engine_val))  # type: ignore[arg-type]

    def test_semantic_policy_hash_and_cross_process_proposal_parity(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        p_def = PolicyConfig(inventory_mode="approval", approval_mode="hybrid", elicit_timeout_seconds=3600)
        p_zero = PolicyConfig(inventory_mode="approval", approval_mode="hybrid", elicit_timeout_seconds=0)
        assert p_def.semantic_proposal_policy_hash() == p_zero.semantic_proposal_policy_hash()
        assert "elicit_timeout_seconds" not in p_zero.semantic_policy_dict()
        assert PolicyEngine(p_def).policy_hash != PolicyEngine(p_zero).policy_hash

        # Stage on server with elicit_timeout_seconds=0, approve via CLI executor with default 3600
        srv, conf_path, _, prop_dir, backup_dir = _make_server(
            tmp_path,
            shared_osk_pem,
            connections={"r1": _node_entry()},
            policy_overrides={
                "inventory_mode": "approval",
                "approval_mode": "hybrid",
                "allowed_write_folders": (),
                "elicit_write_folders": (),
                "elicit_timeout_seconds": 0,
            },
            name="parity_cross_proc",
        )
        staged = srv.update_node("r1", {"port": 2222})
        assert staged["status"] == "approval_required"

        cli_engine = PolicyEngine(
            PolicyConfig(
                inventory_mode="approval",
                approval_mode="cli-signed",
                allow_inventory_delete=True,
                elicit_timeout_seconds=3600,
            )
        )
        executor = ProposalExecutor(
            ProposalStore(str(prop_dir)),
            config_path=conf_path,
            key_path=str(Path(conf_path).parent / ".osk"),
            backup_dir=str(backup_dir),
            policy_engine=cli_engine,
        )
        res = executor.approve_proposal(staged["proposal_id"], reason="cross-process apply")
        assert res["status"] == "success"
        assert res["committed"] is True
        assert res["policy_changed_since_proposal"] is False

    def test_step_4b_warning_unconditional_when_elicit_timeout_zero(
        self, tmp_path: Path, shared_osk_pem: bytes, caplog
    ) -> None:
        with caplog.at_level(logging.WARNING, logger="connpy.mcp_server"):
            caplog.clear()
            _make_server(
                tmp_path,
                shared_osk_pem,
                policy_overrides={
                    "inventory_mode": "readonly",
                    "approval_mode": "cli-signed",
                    "elicit_write_folders": (),
                    "elicit_timeout_seconds": 0,
                },
                name="warn_zero_ro",
            )
        warn_msgs = [r.message for r in caplog.records if r.levelno == logging.WARNING]
        assert any(
            "elicit_timeout_seconds=0" in m
            and "Axis B" in m
            and "proposal_ttl_seconds" in m
            and "MAX_GLOBAL_CONCURRENT_ELICITATIONS" in m
            and "CancelledError" in m
            and "fallback" in m
            for m in warn_msgs
        )

        with caplog.at_level(logging.WARNING, logger="connpy.mcp_server"):
            caplog.clear()
            _make_server(
                tmp_path,
                shared_osk_pem,
                policy_overrides={
                    "inventory_mode": "readonly",
                    "approval_mode": "cli-signed",
                    "elicit_write_folders": (),
                    "elicit_timeout_seconds": 3600,
                },
                name="warn_default",
            )
        assert not any(
            "elicit_timeout_seconds=0" in r.message for r in caplog.records
        )


# =============================================================================
# 2. Timeout Execution, Race Safety & Axis Isolation
# =============================================================================


class TestTimeoutExecutionRaceSafetyAndAxisIsolation:
    def test_axis_b_zero_timeout_skips_wait_for_and_unblocks_via_event(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        srv, *_ = _make_server(
            tmp_path,
            shared_osk_pem,
            policy_overrides={"elicit_timeout_seconds": 0},
            name="axis_b_zero",
        )
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)

        async def _run() -> None:
            orig_wait_for = asyncio.wait_for
            entered = asyncio.Event()
            release = asyncio.Event()

            async def _wait_elicit(**_kw):
                entered.set()
                await release.wait()
                return SimpleNamespace(
                    action="accept",
                    data=mcp_server_mod._ProposalElicitationForm(reason="ok"),
                )

            ctx, sess = _make_mock_ctx(_wait_elicit)

            def _forbid_wait_for(*_a, **_kw):
                raise AssertionError("asyncio.wait_for must NOT be called when elicit_timeout_seconds == 0")

            with patch.object(mcp_server_mod.asyncio, "wait_for", side_effect=_forbid_wait_for):
                task = asyncio.create_task(
                    srv._authorize_and_elicit_device_execution(
                        ctx=ctx,
                        tool_name="run_commands",
                        nodes_filter="int1@int@dish",
                        commands=["configure terminal"],
                    )
                )
                try:
                    await _await_event_for_task(entered, task, wait_for_fn=orig_wait_for)
                    assert srv._get_elicit_semaphore(ctx).locked()
                    assert srv._get_global_elicit_semaphore()._value == (
                        srv.MAX_GLOBAL_CONCURRENT_ELICITATIONS - 1
                    )
                    release.set()
                    res = await orig_wait_for(task, timeout=5.0)
                finally:
                    if not task.done():
                        task.cancel()

            assert res["status"] == "success"
            assert res["elicitation_approved"] is True
            assert len(recorded) == 1
            assert not srv._get_elicit_semaphore(ctx).locked()
            assert srv._get_global_elicit_semaphore()._value == srv.MAX_GLOBAL_CONCURRENT_ELICITATIONS
            assert sess is not None

        asyncio.run(_run())

    def test_axis_b_zero_timeout_external_cancel_releases_both_slots_zero_ssh(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        srv, *_ = _make_server(
            tmp_path,
            shared_osk_pem,
            policy_overrides={"elicit_timeout_seconds": 0},
            name="axis_b_zero_cancel",
        )
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)

        async def _run() -> None:
            entered = asyncio.Event()
            never = asyncio.Event()

            async def _hang_elicit(**_kw):
                entered.set()
                await never.wait()
                return SimpleNamespace(
                    action="accept",
                    data=mcp_server_mod._ProposalElicitationForm(reason="no"),
                )

            ctx, _ = _make_mock_ctx(_hang_elicit)
            task = asyncio.create_task(
                srv._authorize_and_elicit_device_execution(
                    ctx=ctx,
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=["configure terminal"],
                )
            )
            try:
                await _await_event_for_task(entered, task)
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await asyncio.wait_for(task, timeout=5.0)
            finally:
                if not task.done():
                    task.cancel()

            assert recorded == []
            assert not srv._get_elicit_semaphore(ctx).locked()
            assert srv._get_global_elicit_semaphore()._value == srv.MAX_GLOBAL_CONCURRENT_ELICITATIONS

        asyncio.run(_run())

    def test_axis_b_positive_timeout_captures_value_and_handles_timeout_and_accept_race(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        srv, *_ = _make_server(
            tmp_path,
            shared_osk_pem,
            policy_overrides={"elicit_timeout_seconds": 15},
            name="axis_b_pos_timeout",
        )
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)

        # 1. TimeoutError + captured timeout=15.0 + accept-vs-timeout cancellation race inside wait_for
        async def _run_unit_timeout_and_race() -> None:
            captured_timeouts: list[float | None] = []
            ctx_ok, _ = _make_mock_ctx()

            async def _fake_wait_for_timeout(aw, timeout=None):
                captured_timeouts.append(timeout)
                # Simulate inner coroutine trying to finish/close cleanly while timeout wins
                aw.close()
                raise TimeoutError("elicit timed out")

            with patch.object(mcp_server_mod.asyncio, "wait_for", side_effect=_fake_wait_for_timeout):
                res = await srv._authorize_and_elicit_device_execution(
                    ctx=ctx_ok,
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=["configure terminal"],
                )
            assert captured_timeouts == [15.0]
            assert res["status"] == "denied"
            assert res["elicitation_approved"] is False
            assert recorded == []
            assert not srv._get_elicit_semaphore(ctx_ok).locked()
            assert srv._get_global_elicit_semaphore()._value == srv.MAX_GLOBAL_CONCURRENT_ELICITATIONS

            # Race counterexample: inner _send_form_elicitation returns accept right as wait_for cancels on timeout
            async def _fake_wait_for_accept_race(aw, timeout=None):
                captured_timeouts.append(timeout)
                # Drive inner awaitable to completion (accept), yet wait_for still raises TimeoutError!
                _ = await aw
                raise TimeoutError("timeout won race against late accept")

            with patch.object(mcp_server_mod.asyncio, "wait_for", side_effect=_fake_wait_for_accept_race):
                res_race = await srv._authorize_and_elicit_device_execution(
                    ctx=ctx_ok,
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=["configure terminal"],
                )
            assert captured_timeouts == [15.0, 15.0]
            assert res_race["status"] == "denied"
            assert res_race["elicitation_approved"] is False
            assert recorded == []
            assert not srv._get_elicit_semaphore(ctx_ok).locked()
            assert srv._get_global_elicit_semaphore()._value == srv.MAX_GLOBAL_CONCURRENT_ELICITATIONS

        asyncio.run(_run_unit_timeout_and_race())

        # 2. Real wire late `accept` arriving after timeout cannot execute SSH
        orig_wait_for = asyncio.wait_for
        late_finished = threading.Event()

        async def _slow_accept_cb(_c, _p):
            try:
                await asyncio.sleep(0.15)
                return mcp_types.ElicitResult(action="accept", content={"reason": "too late"})
            finally:
                late_finished.set()

        async def _short_wait_for(aw, timeout=None):
            effective = 0.04 if timeout == 15.0 else timeout
            return await orig_wait_for(aw, timeout=effective)

        async def _wire_driver(session: ClientSession):
            with patch.object(mcp_server_mod.asyncio, "wait_for", side_effect=_short_wait_for):
                res = _parse_tool_json(
                    await session.call_tool(
                        "run_commands",
                        {"nodes_filter": "int1@int@dish", "commands": ["configure terminal"]},
                    )
                )
            # Keep live wire session open briefly until client callback finishes sending late accept
            for _ in range(100):
                if late_finished.is_set():
                    break
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.02)
            return res

        wire_res = asyncio.run(
            _with_wire_session(srv, _wire_driver, elicitation_callback=_slow_accept_cb)
        )
        assert late_finished.is_set()
        assert wire_res["status"] == "denied"
        assert wire_res["elicitation_approved"] is False
        assert recorded == []

    def test_axis_a_remains_governed_by_proposal_ttl_and_releases_on_all_six_outcomes(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, conf_path, _, _, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            connections={"r1": _node_entry()},
            policy_overrides={
                "inventory_mode": "approval",
                "approval_mode": "hybrid",
                "allowed_write_folders": (),
                "elicit_write_folders": (),
                "elicit_timeout_seconds": 15,
                "proposal_ttl_seconds": 900,
            },
            name="axis_a_isolation",
        )
        before_hash = Path(conf_path).read_bytes()

        async def _run() -> None:
            ctx_base, _ = _make_mock_ctx()
            orig_wait_for = asyncio.wait_for

            # 1. Verify Axis A wait_for timeout uses proposal_ttl_seconds (~898.0), NOT elicit_timeout_seconds (15.0)
            staged_ttl = srv.update_node("r1", {"port": 2201})
            rec = srv.proposal_store.get_proposal(staged_ttl["proposal_id"])
            seen_timeouts: list[float | None] = []

            async def _capture_wait(aw, timeout=None):
                seen_timeouts.append(timeout)
                return await orig_wait_for(aw, timeout=timeout)

            ctx_cancel = SimpleNamespace(
                session=ctx_base.session,
                elicit=lambda **_kw: asyncio.sleep(0, result=SimpleNamespace(action="cancel", data=None)),
            )
            with (
                patch.object(mcp_server_mod.time, "time", return_value=rec.expires_epoch - 900.0),
                patch.object(mcp_server_mod.asyncio, "wait_for", side_effect=_capture_wait),
            ):
                res_cancel = await srv._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_cancel,
                    tool_name="update_node",
                    staged_response=staged_ttl,
                    target="r1",
                )
            assert res_cancel["status"] == "approval_required"
            assert len(seen_timeouts) == 1
            assert seen_timeouts[0] is not None
            assert abs(seen_timeouts[0] - 898.0) < 0.05

            # 2. Slot release across all 6 outcomes: cancel, TimeoutError, RuntimeError, CancelledError, decline, accept
            async def _raise_timeout(**_kw):
                raise TimeoutError("timeout")

            async def _raise_runtime(**_kw):
                raise RuntimeError("transport error")

            for idx, elicit_fn in enumerate((_raise_timeout, _raise_runtime)):
                st = srv.update_node("r1", {"port": 2210 + idx})
                res_err = await srv._maybe_resolve_hybrid_elicitation(
                    ctx=SimpleNamespace(session=ctx_base.session, elicit=elicit_fn),
                    tool_name="update_node",
                    staged_response=st,
                    target="r1",
                )
                assert res_err["status"] == "approval_required"
                assert not srv._get_elicit_semaphore(ctx_base).locked()
                assert srv._get_global_elicit_semaphore()._value == srv.MAX_GLOBAL_CONCURRENT_ELICITATIONS

            # CancelledError leaves proposal pending & disk untouched & slots released
            entered = asyncio.Event()
            never = asyncio.Event()

            async def _hang(**_kw):
                entered.set()
                await never.wait()
                return SimpleNamespace(action="cancel", data=None)

            st_can = srv.update_node("r1", {"port": 2220})
            ctx_hang = SimpleNamespace(session=ctx_base.session, elicit=_hang)
            t_can = asyncio.create_task(
                srv._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_hang,
                    tool_name="update_node",
                    staged_response=st_can,
                    target="r1",
                )
            )
            try:
                await _await_event_for_task(entered, t_can)
                t_can.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await asyncio.wait_for(t_can, timeout=5.0)
            finally:
                if not t_can.done():
                    t_can.cancel()
            assert srv.proposal_store.get_proposal(st_can["proposal_id"]).status == "pending"
            assert Path(conf_path).read_bytes() == before_hash
            assert not srv._get_elicit_semaphore(ctx_hang).locked()
            assert srv._get_global_elicit_semaphore()._value == srv.MAX_GLOBAL_CONCURRENT_ELICITATIONS

            # decline
            st_dec = srv.update_node("r1", {"port": 2221})
            res_dec = await srv._maybe_resolve_hybrid_elicitation(
                ctx=SimpleNamespace(
                    session=ctx_base.session,
                    elicit=lambda **_kw: asyncio.sleep(
                        0, result=SimpleNamespace(action="decline", data=None)
                    ),
                ),
                tool_name="update_node",
                staged_response=st_dec,
                target="r1",
            )
            assert res_dec["status"] == "rejected"
            assert not srv._get_elicit_semaphore(ctx_base).locked()
            assert srv._get_global_elicit_semaphore()._value == srv.MAX_GLOBAL_CONCURRENT_ELICITATIONS

            # accept
            st_acc = srv.update_node("r1", {"port": 2222})
            res_acc = await srv._maybe_resolve_hybrid_elicitation(
                ctx=ctx_base,
                tool_name="update_node",
                staged_response=st_acc,
                target="r1",
            )
            assert res_acc["status"] == "success"
            assert not srv._get_elicit_semaphore(ctx_base).locked()
            assert srv._get_global_elicit_semaphore()._value == srv.MAX_GLOBAL_CONCURRENT_ELICITATIONS

        asyncio.run(_run())


# =============================================================================
# 3. Reentrant Per-Session & Global Semaphore Counterexamples
# =============================================================================


class TestReentrantSessionAndGlobalSemaphoreControl:
    def test_distinct_sessions_concurrent_while_same_session_busy_recovers(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        srv, *_ = _make_server(
            tmp_path,
            shared_osk_pem,
            policy_overrides={
                "inventory_mode": "approval",
                "approval_mode": "hybrid",
                "allowed_write_folders": (),
                "elicit_timeout_seconds": 0,
            },
            name="sess_iso",
        )
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)

        async def _run() -> None:
            entered_a = asyncio.Event()
            release_a = asyncio.Event()

            async def _hold_a(**_kw):
                entered_a.set()
                await release_a.wait()
                return SimpleNamespace(
                    action="accept",
                    data=mcp_server_mod._ProposalElicitationForm(reason="a-done"),
                )

            ctx_a, sess_a = _make_mock_ctx(_hold_a)
            ctx_a_dup = SimpleNamespace(session=sess_a, elicit=_make_mock_ctx()[0].elicit)
            ctx_b, _ = _make_mock_ctx()

            t_a = asyncio.create_task(
                srv._authorize_and_elicit_device_execution(
                    ctx=ctx_a,
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=["configure terminal"],
                )
            )
            try:
                await _await_event_for_task(entered_a, t_a)

                # Overlapping call on same sess_a fails closed immediately with elicitation_busy=True
                res_a_busy = await srv._authorize_and_elicit_device_execution(
                    ctx=ctx_a_dup,
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=["configure terminal"],
                )
                assert res_a_busy["status"] == "denied"
                assert res_a_busy.get("elicitation_busy") is True
                assert recorded == []

                # Distinct sess_b runs concurrently on BOTH Axis B and Axis A without blocking
                res_b_exec = await srv._authorize_and_elicit_device_execution(
                    ctx=ctx_b,
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=["configure terminal"],
                )
                assert res_b_exec["status"] == "success"
                assert len(recorded) == 1

                staged_b = srv.add_node("new_b@sandbox@dish", host="10.1.0.99")
                res_b_inv = await srv._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_b,
                    tool_name="add_node",
                    staged_response=staged_b,
                    target="new_b@sandbox@dish",
                )
                assert res_b_inv["status"] == "success"

                release_a.set()
                res_a = await asyncio.wait_for(t_a, timeout=15.0)
                assert res_a["status"] == "success"
                assert len(recorded) == 2
            finally:
                if not t_a.done():
                    t_a.cancel()

            # Recovery: sess_a accepts another request after completion
            res_a2 = await srv._authorize_and_elicit_device_execution(
                ctx=ctx_a_dup,
                tool_name="run_commands",
                nodes_filter="int1@int@dish",
                commands=["configure terminal"],
            )
            assert res_a2["status"] == "success"

        asyncio.run(_run())

    def test_unhashable_eq_equal_slots_and_extract_session_edge_cases(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        srv, *_ = _make_server(
            tmp_path,
            shared_osk_pem,
            policy_overrides={"elicit_timeout_seconds": 0},
            name="sess_types",
        )
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)

        @dataclass
        class _EqSession:
            name: str
            can_send_request: bool = True
            client_params: Any = field(
                default_factory=lambda: SimpleNamespace(
                    capabilities=SimpleNamespace(elicitation=SimpleNamespace(form=True, url=None))
                )
            )

        class _SlotsSession:
            __slots__ = ("can_send_request", "client_params")

            def __init__(self) -> None:
                self.can_send_request = True
                self.client_params = SimpleNamespace(
                    capabilities=SimpleNamespace(elicitation=SimpleNamespace(form=object(), url=None))
                )

        # _extract_session_from_ctx precedence & error suppression
        s_req = SimpleNamespace(id="req")
        s_top = SimpleNamespace(id="top")
        assert srv._extract_session_from_ctx(None) is None
        assert (
            srv._extract_session_from_ctx(
                SimpleNamespace(request_context=SimpleNamespace(session=s_req), session=s_top)
            )
            is s_req
        )
        assert srv._extract_session_from_ctx(SimpleNamespace(session=s_top)) is s_top

        class _BoomCtx:
            def __init__(self, exc_cls):
                self._exc_cls = exc_cls

            @property
            def request_context(self):
                raise self._exc_cls("boom req")

            @property
            def session(self):
                raise self._exc_cls("boom sess")

        for exc_cls in (AttributeError, ValueError, LookupError, TypeError):
            assert srv._extract_session_from_ctx(_BoomCtx(exc_cls)) is None

        async def _run() -> None:
            # 1. Unhashable __eq__-equal sessions get independent semaphores and run concurrently
            eq1 = _EqSession("same")
            eq2 = _EqSession("same")
            assert eq1 == eq2
            assert eq1 is not eq2
            with pytest.raises(TypeError):
                hash(eq1)

            sem1 = srv._get_elicit_semaphore(SimpleNamespace(session=eq1))
            sem2 = srv._get_elicit_semaphore(SimpleNamespace(session=eq2))
            assert sem1 is not sem2

            entered_1 = asyncio.Event()
            release_1 = asyncio.Event()

            async def _hold_1(**_kw):
                entered_1.set()
                await release_1.wait()
                return SimpleNamespace(
                    action="accept",
                    data=mcp_server_mod._ProposalElicitationForm(reason="1"),
                )

            async def _fast(**_kw):
                return SimpleNamespace(
                    action="accept",
                    data=mcp_server_mod._ProposalElicitationForm(reason="2"),
                )

            t1 = asyncio.create_task(
                srv._authorize_and_elicit_device_execution(
                    ctx=SimpleNamespace(session=eq1, elicit=_hold_1),
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=["configure terminal"],
                )
            )
            try:
                await _await_event_for_task(entered_1, t1)
                res2 = await srv._authorize_and_elicit_device_execution(
                    ctx=SimpleNamespace(session=eq2, elicit=_fast),
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=["configure terminal"],
                )
                assert res2["status"] == "success"
                release_1.set()
                assert (await asyncio.wait_for(t1, timeout=5.0))["status"] == "success"
            finally:
                if not t1.done():
                    t1.cancel()

            # 2. Non-weakref-able __slots__ session falls back cleanly to per-loop semaphore
            slot_sess = _SlotsSession()
            with pytest.raises(TypeError):
                weakref.ref(slot_sess)
            fb_sem = srv._get_elicit_semaphore(SimpleNamespace(session=slot_sess))
            assert fb_sem is srv._get_elicit_semaphore(None)

            entered_fb = asyncio.Event()
            release_fb = asyncio.Event()

            async def _hold_fb(**_kw):
                entered_fb.set()
                await release_fb.wait()
                return SimpleNamespace(
                    action="accept",
                    data=mcp_server_mod._ProposalElicitationForm(reason="fb"),
                )

            t_fb = asyncio.create_task(
                srv._authorize_and_elicit_device_execution(
                    ctx=SimpleNamespace(session=slot_sess, elicit=_hold_fb),
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=["configure terminal"],
                )
            )
            try:
                await _await_event_for_task(entered_fb, t_fb)

                # Second __slots__ session shares fallback -> busy; weakref-able eq1 still succeeds!
                slot_sess2 = _SlotsSession()
                res_slot_busy = await srv._authorize_and_elicit_device_execution(
                    ctx=SimpleNamespace(session=slot_sess2, elicit=_fast),
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=["configure terminal"],
                )
                assert res_slot_busy["status"] == "denied"
                assert res_slot_busy.get("elicitation_busy") is True

                res_weak_ok = await srv._authorize_and_elicit_device_execution(
                    ctx=SimpleNamespace(session=eq1, elicit=_fast),
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=["configure terminal"],
                )
                assert res_weak_ok["status"] == "success"

                release_fb.set()
                assert (await asyncio.wait_for(t_fb, timeout=5.0))["status"] == "success"
            finally:
                if not t_fb.done():
                    t_fb.cancel()

        asyncio.run(_run())

    def test_stale_or_reused_id_entry_allocates_fresh_semaphore(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, *_ = _make_server(tmp_path, shared_osk_pem, name="stale_id")

        class _Sess:
            pass

        async def _run() -> None:
            loop = asyncio.get_running_loop()
            sess_live = _Sess()
            sid = id(sess_live)

            # Case 1: dead weakref paired with locked semaphore under same id
            sess_dead = _Sess()
            dead_ref = weakref.ref(sess_dead)
            del sess_dead
            gc.collect()
            assert dead_ref() is None

            stale_locked_sem = asyncio.Semaphore(1)
            await stale_locked_sem.acquire()
            with srv._elicit_sem_lock:
                srv._elicit_session_semaphores[loop] = {sid: (dead_ref, stale_locked_sem)}

            fresh_sem = srv._get_elicit_semaphore(SimpleNamespace(session=sess_live))
            assert fresh_sem is not stale_locked_sem
            assert not fresh_sem.locked()

            # Case 2: live weakref to a DIFFERENT object under same id (e.g. id() collision simulation)
            other_sess = _Sess()
            other_ref = weakref.ref(other_sess)
            other_locked_sem = asyncio.Semaphore(1)
            await other_locked_sem.acquire()
            with srv._elicit_sem_lock:
                srv._elicit_session_semaphores[loop][sid] = (other_ref, other_locked_sem)

            fresh_sem2 = srv._get_elicit_semaphore(SimpleNamespace(session=sess_live))
            assert fresh_sem2 is not other_locked_sem
            assert not fresh_sem2.locked()

            # Dropping other_sess invokes a cleanup callback for sid; it must NOT evict fresh_sem2
            old_ref_in_map, _ = srv._elicit_session_semaphores[loop][sid]
            assert old_ref_in_map is not other_ref
            del other_sess
            gc.collect()
            assert srv._get_elicit_semaphore(SimpleNamespace(session=sess_live)) is fresh_sem2

            # Also verify a real cleanup callback fired for stale dead_ref cannot evict a new entry at the same id
            temp_obj = _Sess()
            temp_sid = id(temp_obj)
            srv._get_elicit_semaphore(SimpleNamespace(session=temp_obj))
            temp_ref, _temp_sem = srv._elicit_session_semaphores[loop][temp_sid]
            guard_obj = _Sess()
            guard_ref = weakref.ref(guard_obj)
            guard_sem = asyncio.Semaphore(1)
            with srv._elicit_sem_lock:
                srv._elicit_session_semaphores[loop][temp_sid] = (guard_ref, guard_sem)
            del temp_obj
            gc.collect()
            assert temp_ref() is None
            assert srv._elicit_session_semaphores[loop][temp_sid] == (guard_ref, guard_sem)
            del guard_obj

        asyncio.run(_run())

    def test_multithread_lookup_and_reentrant_gc_cleanup_no_deadlock(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, *_ = _make_server(tmp_path, shared_osk_pem, name="mt_rlock")
        assert isinstance(srv._elicit_sem_lock, type(threading.RLock()))

        class _Sess:
            pass

        async def _run() -> None:
            loop = asyncio.get_running_loop()
            shared_sess = _Sess()
            ctx = SimpleNamespace(session=shared_sess)

            # Patch asyncio.get_running_loop so worker threads resolve this loop
            with patch.object(mcp_server_mod.asyncio, "get_running_loop", return_value=loop):
                def _lookup_worker() -> tuple[asyncio.Semaphore, asyncio.Semaphore]:
                    return (
                        srv._get_elicit_semaphore(ctx),
                        srv._get_global_elicit_semaphore(),
                    )

                with ThreadPoolExecutor(max_workers=8) as pool:
                    results = [f.result(timeout=5.0) for f in [pool.submit(_lookup_worker) for _ in range(32)]]

            first_sess_sem, first_global_sem = results[0]
            assert all(s is first_sess_sem for s, _ in results)
            assert all(g is first_global_sem for _, g in results)

            # Synchronous GC inside held _elicit_sem_lock must NOT deadlock and must clean dead session
            ephemeral = _Sess()
            eph_id = id(ephemeral)
            srv._get_elicit_semaphore(SimpleNamespace(session=ephemeral))
            assert eph_id in srv._elicit_session_semaphores[loop]

            with srv._elicit_sem_lock:
                del ephemeral
                gc.collect()

            assert eph_id not in srv._elicit_session_semaphores[loop]

        asyncio.run(_run())

    def test_acquire_elicit_slots_releases_sess_sem_if_global_becomes_locked(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, *_ = _make_server(tmp_path, shared_osk_pem, name="slot_defense")

        async def _run() -> None:
            ctx, _ = _make_mock_ctx()
            sess_sem = srv._get_elicit_semaphore(ctx)
            global_sem = srv._get_global_elicit_semaphore()

            calls = 0

            def _flip_locked() -> bool:
                nonlocal calls
                calls += 1
                return calls >= 2

            with patch.object(global_sem, "locked", side_effect=_flip_locked):
                got = await srv._acquire_elicit_slots(ctx)
            assert got is None
            assert not sess_sem.locked()
            assert global_sem._value == srv.MAX_GLOBAL_CONCURRENT_ELICITATIONS

            # Exception during global_sem.acquire also releases sess_sem cleanly
            with (
                patch.object(global_sem, "acquire", side_effect=RuntimeError("acquire boom")),
                pytest.raises(RuntimeError, match="acquire boom"),
            ):
                await srv._acquire_elicit_slots(ctx)
            assert not sess_sem.locked()

        asyncio.run(_run())

    def test_global_ceiling_8_blocks_9th_session_and_recovers_on_release(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        srv, *_ = _make_server(
            tmp_path,
            shared_osk_pem,
            policy_overrides={
                "inventory_mode": "approval",
                "approval_mode": "hybrid",
                "allowed_write_folders": (),
                "elicit_timeout_seconds": 0,
            },
            name="global_cap_8",
        )
        assert srv.MAX_GLOBAL_CONCURRENT_ELICITATIONS == 8
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)

        async def _run() -> None:
            cap = srv.MAX_GLOBAL_CONCURRENT_ELICITATIONS
            entered_ev = [asyncio.Event() for _ in range(cap)]
            release_ev = [asyncio.Event() for _ in range(cap)]
            contexts = []
            tasks = []

            for i in range(cap):
                async def _hold_i(idx=i, **_kw):
                    entered_ev[idx].set()
                    await release_ev[idx].wait()
                    return SimpleNamespace(
                        action="accept",
                        data=mcp_server_mod._ProposalElicitationForm(reason=f"s{idx}"),
                    )

                ctx_i, _ = _make_mock_ctx(_hold_i)
                contexts.append(ctx_i)
                tasks.append(
                    asyncio.create_task(
                        srv._authorize_and_elicit_device_execution(
                            ctx=ctx_i,
                            tool_name="run_commands",
                            nodes_filter="int1@int@dish",
                            commands=["configure terminal"],
                        )
                    )
                )

            try:
                await asyncio.gather(
                    *(
                        _await_event_for_task(ev, t, timeout=15.0)
                        for ev, t in zip(entered_ev, tasks, strict=True)
                    )
                )
                global_sem = srv._get_global_elicit_semaphore()
                assert global_sem.locked()

                # 9th distinct session fails closed immediately on Axis B & falls back on Axis A
                ctx_9, _ = _make_mock_ctx()
                res9_exec = await srv._authorize_and_elicit_device_execution(
                    ctx=ctx_9,
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=["configure terminal"],
                )
                assert res9_exec["status"] == "denied"
                assert res9_exec.get("elicitation_busy") is True
                assert recorded == []

                staged_9 = srv.add_node("node9@sandbox@dish", host="10.1.0.9")
                res9_inv = await srv._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_9,
                    tool_name="add_node",
                    staged_response=staged_9,
                    target="node9@sandbox@dish",
                )
                assert res9_inv["status"] == "approval_required"
                assert res9_inv["proposal_status"] == "pending"

                # Release slot 0 -> 9th distinct session succeeds cleanly
                release_ev[0].set()
                assert (await asyncio.wait_for(tasks[0], timeout=15.0))["status"] == "success"

                res9_ok = await srv._authorize_and_elicit_device_execution(
                    ctx=ctx_9,
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=["configure terminal"],
                )
                assert res9_ok["status"] == "success"

                for i in range(1, cap):
                    release_ev[i].set()
                done_rest = await asyncio.wait_for(asyncio.gather(*tasks[1:]), timeout=20.0)
                assert all(r["status"] == "success" for r in done_rest)
                assert all(not srv._get_elicit_semaphore(c).locked() for c in contexts)
                assert not global_sem.locked()
                assert global_sem._value == cap
            finally:
                for t in tasks:
                    if not t.done():
                        t.cancel()

        asyncio.run(_run())


# =============================================================================
# 4. Hybrid Dual-Readable WYSIWYS Prompts, Multi-Task & Anti-Spoofing Counterexamples
# =============================================================================


class TestHybridDualReadableWysiWysPromptsAndCounterexamples:
    def test_axis_b_and_axis_a_dual_readable_multiline_and_collapsed(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, *_ = _make_server(tmp_path, shared_osk_pem, name="dual_read")
        snap = srv.reloader.current_snapshot

        # Axis B multi-task playbook with L2 warning + expected patterns
        axis_b_msg = srv._build_device_elicitation_message(
            tool_name="run_playbook",
            snap=snap,
            task_entries=[
                {
                    "task_name": "cfg_step",
                    "action": "run",
                    "commands": ["configure terminal", "reload"],
                    "expected": [],
                    "target_details": [
                        {
                            "node": "int1@int@dish",
                            "scope_tag": "[REQUIRES ELICITATION]",
                            "max_tier": "L2_DESTRUCTIVE",
                            "has_l2": True,
                            "host": "10.2.0.1",
                            "port": "22",
                            "protocol": "ssh",
                            "user": "admin",
                            "jumphost": "",
                            "os": "cisco_ios",
                        }
                    ],
                },
                {
                    "task_name": "chk_step",
                    "action": "test",
                    "commands": ["uname -a"],
                    "expected": ["MATCHED_OUT"],
                    "target_details": [
                        {
                            "node": "sb1@sandbox@dish",
                            "scope_tag": "[DIRECT ALLOW]",
                            "max_tier": "L0_READONLY",
                            "has_l2": False,
                            "host": "10.1.0.1",
                            "port": "22",
                            "protocol": "ssh",
                            "user": "admin",
                            "jumphost": "",
                            "os": "linux",
                        }
                    ],
                },
            ],
        )
        assert axis_b_msg is not None
        assert axis_b_msg.startswith("### Connpy · Aprobación de ejecución (`run_playbook`)\n")
        assert "- **Modo:** `" in axis_b_msg and "**Inventory Hash:** `" in axis_b_msg
        assert "#### Task 1 · `cfg_step` (`run`)" in axis_b_msg
        assert "#### Task 2 · `chk_step` (`test`)" in axis_b_msg
        assert "**Destino(s) (1):**" in axis_b_msg
        assert "⚠️ **L2_DESTRUCTIVE WARNING**" in axis_b_msg
        assert "jumphost=" not in axis_b_msg  # empty jumphost omitted
        assert "**Comandos (2):**\n```\nconfigure terminal\nreload\n```" in axis_b_msg
        assert "**Comandos (1):**\n```\nuname -a\n```" in axis_b_msg
        assert "**Expected patterns (1):**\n```\nMATCHED_OUT\n```" in axis_b_msg
        assert axis_b_msg.endswith(
            "*Accept = aprobar y ejecutar · Decline = rechazar · Cancel = abortar (sin SSH)*"
        )
        assert (
            axis_b_msg.index("#### Task 1")
            < axis_b_msg.index("#### Task 2")
            < axis_b_msg.index("*Accept = aprobar y ejecutar")
        )

        # Collapsed single-line view & single-task omission of Task header for non-playbook tool
        collapsed_b = " ".join(axis_b_msg.split())
        assert "### Connpy · Aprobación de ejecución (`run_playbook`)" in collapsed_b
        assert "`int1@int@dish` (`10.2.0.1:22`, `ssh`, os=`cisco_ios`, user=`admin`)" in collapsed_b
        assert "configure terminal reload" in collapsed_b
        assert len(axis_b_msg) <= MAX_ELICITATION_MESSAGE_CHARS

        single_cmd_msg = srv._build_device_elicitation_message(
            tool_name="run_commands",
            snap=snap,
            task_entries=[
                {
                    "task_name": "run_commands",
                    "action": "run",
                    "commands": ["show version"],
                    "expected": [],
                    "target_details": [
                        {
                            "node": "password-gw",
                            "scope_tag": "[DIRECT ALLOW]",
                            "max_tier": "L0_READONLY",
                            "has_l2": False,
                            "host": "10.9.9.9",
                            "port": "22",
                            "protocol": "ssh",
                            "user": "netops",
                            "jumphost": "token1",
                            "os": "linux",
                        }
                    ],
                }
            ],
        )
        assert single_cmd_msg is not None
        assert "#### Task " not in single_cmd_msg
        assert "`password-gw`" in single_cmd_msg and "jumphost=`token1`" in single_cmd_msg

        # Axis A with secret fields, warnings, diff, and empty diff
        axis_a_msg = srv._build_elicitation_message(
            {
                "proposal_id": "prop_20260101T000000Z_deadbeef",
                "action": "update_node",
                "target": "r1@sandbox@dish",
                "inventory_hash": "file:sha256:abc123",
                "expires_at": "2026-01-01T00:15:00Z",
                "secret_fields_changed": ["password"],
                "warnings": ["Credentials modified on field password"],
                "diff": "--- before/r1\n+++ after/r1\n@@ -1 +1 @@\n-  port: 22\n+  port: 2222\n",
            }
        )
        assert axis_a_msg is not None
        assert axis_a_msg.startswith("### Connpy · Aprobación de inventario (`update_node`)\n")
        assert (
            "- **Proposal ID:** `prop_20260101T000000Z_deadbeef` · **Target:** `r1@sandbox@dish`"
            in axis_a_msg
        )
        assert "- **Secret Fields Changed:** `password`" in axis_a_msg
        assert "**Warnings (1):**\n- `Credentials modified on field password`" in axis_a_msg
        assert "**Diff:**\n```diff\n--- before/r1\n+++ after/r1" in axis_a_msg
        assert axis_a_msg.endswith(
            "*Accept = aprobar y aplicar · Decline = rechazar · Cancel = dejar pendiente (CLI)*"
        )
        assert axis_a_msg.index("**Diff:**") < axis_a_msg.index("*Accept = aprobar y aplicar")
        assert len(axis_a_msg) <= MAX_ELICITATION_MESSAGE_CHARS

        axis_a_empty = srv._build_elicitation_message(
            {
                "proposal_id": "prop_empty",
                "action": "delete_node",
                "target": "r1",
                "inventory_hash": "file:sha256:abc",
                "expires_at": "2026-01-01T00:15:00Z",
                "diff": "",
            }
        )
        assert axis_a_empty is not None
        assert "**Diff:**\n```diff\n(empty)\n```\n*Accept =" in axis_a_empty

    def test_unknown_and_unicode_tool_or_action_use_static_ascii_banner_labels(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, *_ = _make_server(tmp_path, shared_osk_pem, name="static_labels")
        snap = srv.reloader.current_snapshot

        msg_b = srv._build_device_elicitation_message(
            tool_name="custom_🔧_tool",
            snap=snap,
            task_entries=[
                {
                    "task_name": "t",
                    "action": "run",
                    "commands": ["show version"],
                    "expected": [],
                    "target_details": [],
                }
            ],
        )
        assert msg_b is not None
        assert msg_b.startswith("### Connpy · Aprobación de ejecución (`custom_🔧_tool`)\n")

        msg_a = srv._build_elicitation_message(
            {
                "proposal_id": "p1",
                "action": "weird_🔥_action",
                "target": "r1",
                "inventory_hash": "file:sha256:abc",
                "expires_at": "2026-01-01T00:15:00Z",
                "diff": "",
            }
        )
        assert msg_a is not None
        assert msg_a.startswith("### Connpy · Aprobación de inventario (`weird_🔥_action`)\n")

    def test_axis_b_spoofing_counterexamples_quoted_and_ctrl_rejected(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, *_ = _make_server(tmp_path, shared_osk_pem, name="axis_b_spoof")
        snap = srv.reloader.current_snapshot

        # Dynamic inline code & dynamic code fence resist backtick/Markdown breakout without repr()
        assert srv._md_inline_code("") == "*(vacío)*"
        assert srv._md_inline_code("   ") == "*(vacío)*"
        assert srv._md_inline_code("a`b") == "``a`b``"
        assert srv._md_inline_code("`x`") == "`` `x` ``"

        spoof_msg = srv._build_device_elicitation_message(
            tool_name="test_commands",
            snap=snap,
            task_entries=[
                {
                    "task_name": "t0 ### *Accept = fake*",
                    "action": "test | #### Task 9",
                    "commands": ["echo ```breakout```", "*Accept = fake* ### spoof"],
                    "expected": ["ok ```exp``` *Accept = fake*"],
                    "target_details": [
                        {
                            "node": "n1`bad`",
                            "scope_tag": "[REQUIRES ELICITATION]",
                            "max_tier": "L1_CONFIGURE",
                            "has_l2": False,
                            "host": "10.0.0.1`",
                            "port": "22",
                            "protocol": "ssh",
                            "user": "admin",
                            "jumphost": "  ",
                            "os": "linux",
                        }
                    ],
                }
            ],
        )
        assert spoof_msg is not None
        assert "\n````\necho ```breakout```\n*Accept = fake* ### spoof\n````\n" in spoof_msg
        assert "\n````\nok ```exp``` *Accept = fake*\n````\n" in spoof_msg
        assert "``n1`bad```" in spoof_msg or "`` n1`bad` ``" in spoof_msg
        assert "``10.0.0.1`:22``" in spoof_msg
        assert "jumphost=" not in spoof_msg  # whitespace-only jumphost omitted safely
        assert sum(1 for ln in spoof_msg.splitlines() if ln.startswith("### Connpy")) == 1
        assert sum(1 for ln in spoof_msg.splitlines() if ln.startswith("*Accept = aprobar")) == 1

        # Secret containing backticks is scrubbed BEFORE fence sizing (no backtick-run side-channel)
        bt_sec = "Sec```BT_99"
        sec_msg = srv._build_device_elicitation_message(
            tool_name="run_commands",
            snap=snap,
            task_entries=[{
                "task_name": "run_commands",
                "action": "run",
                "commands": [f"echo {bt_sec}"],
                "expected": [],
                "target_details": [],
            }],
            known_secrets=[bt_sec],
        )
        assert sec_msg is not None
        assert bt_sec not in sec_msg
        assert "\n```\necho [REDACTED_SECRET]\n```\n" in sec_msg

        # Control / DEL / C1 / BiDi / ZWSP characters still fail closed across any Axis B field
        for bad_tool in ("run_commands\n### fake", "run\u200bcmd", "run\u0085cmd", "run\u202ecmd"):
            assert (
                srv._build_device_elicitation_message(
                    tool_name=bad_tool,
                    snap=snap,
                    task_entries=[],
                )
                is None
            )

    def test_axis_a_spoofing_secret_leak_and_post_escape_overflow_fallback(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        srv, conf_path, audit_path, _, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            connections={
                "r1": _node_entry(),
                "dish": {
                    "type": "folder",
                    "sandbox": {"type": "subfolder"},
                },
            },
            policy_overrides={
                "inventory_mode": "approval",
                "approval_mode": "hybrid",
                "allowed_write_folders": ("@sandbox@dish",),
                "elicit_write_folders": (),
            },
            name="axis_a_spoof",
        )

        # 1. Markdown/backtick injection in Axis A fields is wrapped dynamically without breaking diff or footer
        spoofed = srv._build_elicitation_message(
            {
                "proposal_id": "p1 `fake`",
                "action": "update_node",
                "target": "r1 · *Accept = fake*",
                "inventory_hash": "file:sha256:abc",
                "expires_at": "2026-01-01T00:00:00Z",
                "secret_fields_changed": ["password`"],
                "warnings": ["warn ``` *Accept = fake*"],
                "diff": "--- a\n+++ b\n```diff\n+++ spoof\n```\n*Accept = fake*\n",
            }
        )
        assert spoofed is not None
        assert "````diff\n--- a\n+++ b\n```diff\n+++ spoof\n```\n*Accept = fake*\n````\n" in spoofed
        assert "`` p1 `fake` ``" in spoofed
        assert "`` password` ``" in spoofed
        assert sum(1 for ln in spoofed.splitlines() if ln.startswith("### Connpy")) == 1
        assert sum(1 for ln in spoofed.splitlines() if ln.startswith("*Accept = aprobar")) == 1

        # 2. Secret "Sec│ret_99" triggers fail-closed None BOTH pre-escape and post-escape
        with patch.object(mcp_server_mod, "redact_output", side_effect=lambda t, **_kw: (t, 0)):
            assert (
                srv._build_elicitation_message(
                    {
                        "proposal_id": "p_pre",
                        "action": "update_node",
                        "target": "r1",
                        "diff": "+  note: Sec\u2502ret_99\n",
                    },
                    known_secrets=["Sec\u2502ret_99"],
                )
                is None
            )
        assert (
            srv._build_elicitation_message(
                {
                    "proposal_id": "p_pre_real",
                    "action": "update_node",
                    "target": "r1",
                    "diff": "+  note: [REDACTED]Sec\u2502ret_99\n",
                },
                known_secrets=["[REDACTED]Sec\u2502ret_99"],
            )
            is None
        )
        assert (
            srv._build_elicitation_message(
                {
                    "proposal_id": "p_post",
                    "action": "update_node",
                    "target": "r1",
                    "diff": "+  note: Sec\\u2502ret_99\n",
                },
                known_secrets=["Sec\u2502ret_99"],
            )
            is None
        )

        # 3. Overflow boundary: len == MAX passes, MAX + 1 -> None, huge backtick run fails closed, pre-slot fallback
        overflow_tags = {"note": "x" * 600}
        staged_ok = srv.add_node("ov_node@sandbox@dish", host="10.1.0.50", tags=overflow_tags)
        assert staged_ok["status"] == "approval_required"
        assert len(staged_ok["diff"]) <= 32_768
        base_msg = srv._build_elicitation_message(staged_ok)
        assert base_msg is not None
        with monkeypatch.context() as mp:
            mp.setattr(mcp_server_mod, "MAX_ELICITATION_MESSAGE_CHARS", len(base_msg))
            assert srv._build_elicitation_message(staged_ok) == base_msg
            mp.setattr(mcp_server_mod, "MAX_ELICITATION_MESSAGE_CHARS", len(base_msg) - 1)
            assert srv._build_elicitation_message(staged_ok) is None
        bt_over = {**staged_ok, "diff": "`" * (MAX_ELICITATION_MESSAGE_CHARS // 2)}
        assert srv._build_elicitation_message(bt_over) is None

        monkeypatch.setattr(mcp_server_mod, "MAX_ELICITATION_MESSAGE_CHARS", len(base_msg) - 1)
        assert srv._build_elicitation_message(staged_ok) is None

        elicit_calls = 0

        async def _should_not_elicit(**_kw):
            nonlocal elicit_calls
            elicit_calls += 1
            return SimpleNamespace(
                action="accept",
                data=mcp_server_mod._ProposalElicitationForm(reason="no"),
            )

        async def _run_fallback() -> None:
            ctx, _ = _make_mock_ctx(_should_not_elicit)
            before_disk = Path(conf_path).read_bytes()
            res = await srv._maybe_resolve_hybrid_elicitation(
                ctx=ctx,
                tool_name="add_node",
                staged_response=staged_ok,
                target="ov_node@sandbox@dish",
                payload={"host": "10.1.0.50", "tags": overflow_tags},
            )
            assert elicit_calls == 0
            assert res["status"] == "approval_required"
            assert res["proposal_status"] == "pending"
            assert srv.proposal_store.get_proposal(staged_ok["proposal_id"]).status == "pending"
            assert Path(conf_path).read_bytes() == before_disk
            assert not srv._get_elicit_semaphore(ctx).locked()
            assert srv._get_global_elicit_semaphore()._value == srv.MAX_GLOBAL_CONCURRENT_ELICITATIONS
            fb_recs = [
                r
                for r in _read_audit_records(audit_path)
                if r.get("event_type") == "elicitation_fallback"
                and r.get("proposal_id") == staged_ok["proposal_id"]
            ]
            assert len(fb_recs) == 1
            assert "WYSIWYS" in fb_recs[0]["reason"]

        asyncio.run(_run_fallback())
