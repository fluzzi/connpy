"""Comprehensive TDD test suite for SPEC-11: Hybrid MCP Elicitation Form Mode."""

from __future__ import annotations

import asyncio
import contextlib
import datetime
import gc
import hashlib
import json
import logging
import os
import threading
import time
import warnings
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

import connpy.mcp_server as mcp_server_mod
from connpy.cli.ai_handler import AIHandler, _parse_serve_cli_args
from connpy.completion import _build_tree, resolve_completion
from connpy.configfile import configfile
from connpy.mcp_core import (
    MAX_PROPOSAL_DIFF_CHARS,
    PolicyConfig,
    PolicyEngine,
    ProposalCapacityError,
    ProposalExecutor,
    ProposalIntegrityError,
    ProposalRecord,
    ProposalStore,
    ProposalValidationError,
)
from connpy.mcp_core.policy import InvalidConfigurationError as PolicyInvalidConfigError
from connpy.mcp_core.proposals import _compute_proposal_digest
from connpy.mcp_server import (
    MAX_ELICITATION_MESSAGE_CHARS,
    ConnpyMCPServer,
    _ProposalElicitationForm,
    _sanitize_wysiwys_text,
)
from connpy.services.exceptions import InvalidConfigurationError
from connpy.services.provider import ServiceProvider

_UTC = datetime.timezone.utc  # noqa: UP017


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


def _write_inventory(
    root_dir: str | Path,
    *,
    connections: dict | None = None,
    profiles: dict | None = None,
    config_sec: dict | None = None,
    osk_pem: bytes | None = None,
    filename: str = "config.yaml",
) -> str:
    root_str = str(root_dir)
    os.makedirs(root_str, mode=0o700, exist_ok=True)
    os.chmod(root_str, 0o700)
    conf_path = os.path.join(root_str, filename)
    payload = {
        "config": (
            config_sec
            if config_sec is not None
            else {"default_context": "all", "contexts": {}, "case": True}
        ),
        "connections": connections if connections is not None else {},
        "profiles": profiles if profiles is not None else {},
    }
    with open(conf_path, "w", encoding="utf-8") as fp:
        yaml.safe_dump(payload, fp, sort_keys=False)
    os.chmod(conf_path, 0o600)
    if osk_pem is not None:
        osk_path = os.path.join(root_str, ".osk")
        with open(osk_path, "wb") as fp:
            fp.write(osk_pem)
        os.chmod(osk_path, 0o600)
    return conf_path


def _base_node(
    node_id: str,
    *,
    host: str = "10.0.0.1",
    port: int | str = 22,
    protocol: str = "ssh",
    user: str = "admin",
    password: object = "",
    jumphost: str = "",
    os_name: str = "linux",
    fallback: object = "",
    options: str = "",
    tags: object = None,
) -> dict:
    out: dict = {
        "id": node_id,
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
    if fallback not in ("", None):
        out["fallback"] = fallback
    return out


def _make_server(
    tmp_path: Path,
    osk_pem: bytes,
    *,
    inventory_mode: str = "approval",
    approval_mode: str = "hybrid",
    connections: dict | None = None,
    profiles: dict | None = None,
    config_sec: dict | None = None,
    policy_overrides: dict | None = None,
    name: str = "env",
) -> tuple[ConnpyMCPServer, str, Path, Path, Path, Path]:
    base = _mkdir_secure(tmp_path / name)
    inv_dir = _mkdir_secure(base / "inv")
    prop_dir = _mkdir_secure(base / "proposals")
    backup_dir = _mkdir_secure(base / "backups")
    audit_path = base / "audit.jsonl"

    conf_path = _write_inventory(
        inv_dir,
        connections=connections,
        profiles=profiles,
        config_sec=config_sec,
        osk_pem=osk_pem,
    )
    cfg = configfile(conf=conf_path, key=str(inv_dir / ".osk"))
    pol_dict: dict = {
        "inventory_mode": inventory_mode,
        "approval_mode": approval_mode,
        "allow_inventory_delete": True,
        "proposal_ttl_seconds": 60,
        "proposal_dir": str(prop_dir),
        "backup_dir": str(backup_dir),
        "audit_log_path": str(audit_path),
        "audit_fail_closed": True,
    }
    if policy_overrides:
        pol_dict.update(policy_overrides)
    srv = ConnpyMCPServer(config=cfg, policy=pol_dict)
    return srv, conf_path, inv_dir, prop_dir, backup_dir, audit_path


def _read_audit_records(audit_path: Path) -> list[dict]:
    if not audit_path.exists():
        return []
    lines = [
        line for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    return [json.loads(line) for line in lines]


def _sha256_file_tag(path: str) -> str:
    with open(path, "rb") as fp:
        return f"file:sha256:{hashlib.sha256(fp.read()).hexdigest()}"


def _call_tool_is_error(result: mcp_types.CallToolResult) -> bool:
    return bool(getattr(result, "is_error", getattr(result, "isError", False)))


def _parse_tool_json(result: mcp_types.CallToolResult) -> dict:
    assert not _call_tool_is_error(result), f"Unexpected MCP ToolError: {result.content}"
    assert result.content
    text = getattr(result.content[0], "text", "")
    return json.loads(text)


def _parse_list_nodes_result(result: mcp_types.CallToolResult) -> list[str]:
    assert not _call_tool_is_error(result), f"Unexpected MCP ToolError: {result.content}"
    if not result.content:
        return []
    first_text = getattr(result.content[0], "text", "")
    if len(result.content) == 1 and first_text.startswith("["):
        parsed = json.loads(first_text)
        return list(parsed) if isinstance(parsed, list) else []
    return [getattr(item, "text", "") for item in result.content]


def _get_tool_input_schema(tool: Any) -> dict:
    dumped = tool.model_dump(by_alias=True) if hasattr(tool, "model_dump") else {}
    if isinstance(dumped, dict) and isinstance(dumped.get("inputSchema"), dict):
        return dumped["inputSchema"]
    return getattr(tool, "inputSchema", None) or getattr(tool, "input_schema", None) or {}


def _get_requested_schema(params: Any) -> dict:
    dumped = params.model_dump(by_alias=True) if hasattr(params, "model_dump") else {}
    if isinstance(dumped, dict) and isinstance(dumped.get("requestedSchema"), dict):
        return dumped["requestedSchema"]
    return (
        getattr(params, "requestedSchema", None)
        or getattr(params, "requested_schema", None)
        or {}
    )


async def _async_elicit_accept(_context, _params):
    return mcp_types.ElicitResult(action="accept", content={"reason": ""})


async def _async_elicit_cancel(_context, _params):
    return mcp_types.ElicitResult(action="cancel")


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
                lowlevel = val
                break
    assert lowlevel is not None, f"Could not locate lowlevel MCP server on {type(mcp_srv)}"
    return lowlevel


async def _with_wire_session(
    srv: ConnpyMCPServer,
    coro_fn,
    *,
    elicitation_callback=None,
):
    """Run coro_fn(session) over real in-memory MCP streams against srv.server."""
    assert srv.server is not None
    lowlevel = _resolve_lowlevel_server(srv.server)
    init_opts = lowlevel.create_initialization_options()

    async with (
        create_client_server_memory_streams() as (client_streams, server_streams),
        anyio.create_task_group() as tg,
    ):
            tg.start_soon(
                lowlevel.run,
                server_streams[0],
                server_streams[1],
                init_opts,
            )
            try:
                kwargs: dict[str, Any] = {}
                if elicitation_callback is not None:
                    kwargs["elicitation_callback"] = elicitation_callback
                async with ClientSession(client_streams[0], client_streams[1], **kwargs) as session:
                    await session.initialize()
                    return await coro_fn(session)
            finally:
                tg.cancel_scope.cancel()


# =============================================================================
# 1. Config, Precedence, Env Edge Cases, PolicyEngine, CLI & Completion, Parity
# =============================================================================


class TestConfigPrecedenceValidationCliAndCompletion:
    def test_default_approval_mode_and_precedence(self, tmp_path, monkeypatch):
        inv_dir = tmp_path / "inv"
        conf_default = _write_inventory(inv_dir, filename="c_def.yaml")
        cfg_def = configfile(conf=conf_default)

        pol_def = PolicyConfig.from_sources(config=cfg_def, trust=False)
        assert pol_def.approval_mode == "cli-signed"
        pol_trust = PolicyConfig.from_sources(config=cfg_def, trust=True)
        assert pol_trust.approval_mode == "cli-signed"

        conf_yaml = _write_inventory(
            inv_dir,
            filename="c_yaml.yaml",
            config_sec={
                "default_context": "all",
                "contexts": {},
                "mcp": {"policy": {"inventory_mode": "approval", "approval_mode": "hybrid"}},
            },
        )
        cfg_yaml = configfile(conf=conf_yaml)
        pol_from_yaml = PolicyConfig.from_sources(config=cfg_yaml)
        assert pol_from_yaml.approval_mode == "hybrid"

        monkeypatch.setenv("CONNPY_MCP_APPROVAL_MODE", " HYBRID ")
        pol_from_env = PolicyConfig.from_sources(
            config=configfile(
                conf=_write_inventory(
                    inv_dir,
                    filename="c_env.yaml",
                    config_sec={
                        "default_context": "all",
                        "contexts": {},
                        "mcp": {"policy": {"approval_mode": "cli-signed"}},
                    },
                )
            )
        )
        assert pol_from_env.approval_mode == "hybrid"

        pol_from_ctor = PolicyConfig.from_sources(
            config=cfg_yaml,
            policy={"approval_mode": " CLI-SIGNED "},
        )
        assert pol_from_ctor.approval_mode == "cli-signed"

    @pytest.mark.parametrize(
        "bad_val",
        ["", "   ", "1", "url", "client", "auto", True, False, 1, 0],
    )
    def test_invalid_approval_mode_values_fail_closed(self, tmp_path, bad_val):
        conf_path = _write_inventory(tmp_path / "inv")
        cfg = configfile(conf=conf_path)
        with pytest.raises((InvalidConfigurationError, PolicyInvalidConfigError)):
            PolicyConfig.from_sources(config=cfg, policy={"approval_mode": bad_val})

    @pytest.mark.parametrize("bad_env", ["", "   ", "1", "url", "client", "both"])
    def test_invalid_env_approval_mode_fails_closed(self, tmp_path, monkeypatch, bad_env):
        conf_path = _write_inventory(tmp_path / "inv")
        cfg = configfile(conf=conf_path)
        monkeypatch.setenv("CONNPY_MCP_APPROVAL_MODE", bad_env)
        with pytest.raises(InvalidConfigurationError):
            PolicyConfig.from_sources(config=cfg)

    def test_policy_engine_validates_approval_mode_directly(self):
        with pytest.raises(InvalidConfigurationError):
            PolicyEngine(PolicyConfig(approval_mode="url"))  # type: ignore[arg-type]
        with pytest.raises(InvalidConfigurationError):
            PolicyEngine(PolicyConfig(approval_mode=None))  # type: ignore[arg-type]

    def test_cli_parse_and_completion_include_approval_mode(self):
        _transport, _host, _port, _trust, parsed_policy = _parse_serve_cli_args(
            ["--stdio", "--inventory-mode", "approval", "--approval-mode", "hybrid"],
            base_trust=False,
        )
        assert parsed_policy["inventory_mode"] == "approval"
        assert parsed_policy["approval_mode"] == "hybrid"

        with pytest.raises(ValueError):
            _parse_serve_cli_args(["--approval-mode", "url"], base_trust=False)

        tree = _build_tree([], [], [], {}, "/tmp")
        comp_flags = resolve_completion(["ai", "--mcp", "serve", ""], tree)
        assert "--approval-mode" in comp_flags
        comp_choices = resolve_completion(["ai", "--mcp", "serve", "--approval-mode", ""], tree)
        assert set(comp_choices) == {"cli-signed", "hybrid"}

    def test_semantic_policy_dict_parity_and_legacy_proposal_compat(
        self, tmp_path, shared_osk_pem, capsys
    ):
        p_cli = PolicyConfig(inventory_mode="approval", approval_mode="cli-signed")
        p_hyb = PolicyConfig(inventory_mode="approval", approval_mode="hybrid")
        assert "approval_mode" not in p_cli.semantic_policy_dict()
        assert "approval_mode" not in p_hyb.semantic_policy_dict()
        assert p_cli.semantic_proposal_policy_hash() == p_hyb.semantic_proposal_policy_hash()
        assert PolicyEngine(p_cli).policy_hash != PolicyEngine(p_hyb).policy_hash

        srv, conf_path, _, prop_dir, backup_dir, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            inventory_mode="approval",
            approval_mode="hybrid",
            connections={"r1": _base_node("r1")},
            config_sec={
                "default_context": "all",
                "contexts": {},
                "case": True,
                "mcp": {"policy": {"allow_inventory_delete": True, "approval_mode": "cli-signed"}},
            },
            name="parity",
        )
        staged = srv.update_node("r1", {"port": 2222})
        pid = staged["proposal_id"]

        app = SimpleNamespace(config=configfile(conf_path), services=ServiceProvider(configfile(conf_path)))
        handler = AIHandler(app)
        handler.configure_mcp(
            SimpleNamespace(mcp=["proposals", "show", pid, "--json", "--proposal-dir", str(prop_dir)], trust=False)
        )
        out_doc = json.loads(capsys.readouterr().out)
        assert out_doc["policy_changed_since_proposal"] is False

        # Legacy pre-SPEC-11 proposal containing approval_mode inside server_policy_snapshot
        legacy_staged = srv.update_node("r1", {"port": 2223})
        legacy_pid = legacy_staged["proposal_id"]
        prop_file = prop_dir / f"{legacy_pid}.json"
        doc = json.loads(prop_file.read_text(encoding="utf-8"))
        legacy_snap = dict(doc["extra_meta"]["server_policy_snapshot"])
        legacy_snap["approval_mode"] = "cli-signed"
        doc["extra_meta"]["server_policy_snapshot"] = legacy_snap
        doc["semantic_policy_hash"] = (
            "sha256:"
            + hashlib.sha256(
                json.dumps(legacy_snap, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
        )
        store = ProposalStore(str(prop_dir))
        rec_obj = ProposalRecord.from_dict(doc)
        doc["proposal_digest"] = _compute_proposal_digest(store.hmac_key, rec_obj)
        prop_file.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        loaded_legacy = store.get_proposal(legacy_pid)
        assert loaded_legacy.proposal_id == legacy_pid
        executor = ProposalExecutor(
            store,
            config_path=conf_path,
            key_path=str(Path(conf_path).parent / ".osk"),
            backup_dir=str(backup_dir),
            policy_engine=PolicyEngine(PolicyConfig(inventory_mode="approval", approval_mode="cli-signed")),
        )
        res = executor.approve_proposal(legacy_pid, reason="Legacy offline apply", decided_by="cli")
        assert res["status"] == "success"
        assert res["committed"] is True
        assert res["policy_changed_since_proposal"] is True

    def test_startup_logging_non_approval_modes_and_remote_mode(
        self, tmp_path, shared_osk_pem, caplog
    ):
        with caplog.at_level(logging.INFO, logger="connpy.mcp_server"):
            srv_hyb, *_ = _make_server(
                tmp_path,
                shared_osk_pem,
                inventory_mode="approval",
                approval_mode="hybrid",
                connections={"r1": _base_node("r1")},
                name="log_hyb",
            )
            assert srv_hyb.policy_engine.config.approval_mode == "hybrid"
            assert any(
                rec.levelno == logging.WARNING and "hybrid" in rec.message
                for rec in caplog.records
            )

        caplog.clear()
        with caplog.at_level(logging.INFO, logger="connpy.mcp_server"):
            srv_rw, *_ = _make_server(
                tmp_path,
                shared_osk_pem,
                inventory_mode="readwrite",
                approval_mode="hybrid",
                connections={"r1": _base_node("r1")},
                name="log_rw",
            )
            assert any(
                rec.levelno == logging.INFO
                and (
                    "no effect" in rec.message.lower()
                    or "no interactive effect" in rec.message.lower()
                )
                for rec in caplog.records
            )

        called = []

        async def _cb(context, params):
            called.append(params.message)
            return mcp_types.ElicitResult(action="accept", content={"reason": ""})

        async def _check_rw(session: ClientSession):
            r_add = _parse_tool_json(
                await session.call_tool(
                    "add_node", {"unique_id": "rw1", "host": "10.0.0.9"}
                )
            )
            assert r_add["status"] == "success"
            return r_add

        asyncio.run(_with_wire_session(srv_rw, _check_rw, elicitation_callback=_cb))
        assert called == []

        with caplog.at_level(logging.INFO, logger="connpy.mcp_server"):
            caplog.clear()
            srv_ro, *_ = _make_server(
                tmp_path,
                shared_osk_pem,
                inventory_mode="readonly",
                approval_mode="hybrid",
                connections={"r1": _base_node("r1")},
                name="log_ro",
            )
            assert any(
                rec.levelno == logging.INFO
                and "no effect" in rec.message.lower()
                for rec in caplog.records
            )

        async def _check_ro(session: ClientSession):
            listed = await session.list_tools()
            tool_names = {t.name for t in listed.tools}
            assert tool_names.isdisjoint({"add_node", "update_node", "clone_node", "delete_node"})
            raw_err = await session.call_tool(
                "add_node", {"unique_id": "ro1", "host": "10.0.0.8"}
            )
            assert _call_tool_is_error(raw_err) is True

        asyncio.run(_with_wire_session(srv_ro, _check_ro, elicitation_callback=_cb))
        assert srv_ro.add_node("ro1", host="10.0.0.8")["status"] == "denied"
        assert called == []

        # remote_mode=True: all 4 CRUD fail closed before staging + executor fails
        remote_svcs = SimpleNamespace(
            mode="remote",
            enforce_context=False,
            context=SimpleNamespace(current_context="all", get_active_regexes=list),
            nodes=SimpleNamespace(),
            profiles=SimpleNamespace(),
            execution=SimpleNamespace(),
        )
        prop_dir = _mkdir_secure(tmp_path / "rem_props")
        backup_dir = _mkdir_secure(tmp_path / "rem_baks")
        srv_rem = ConnpyMCPServer(
            services=remote_svcs,
            policy={
                "inventory_mode": "approval",
                "approval_mode": "hybrid",
                "allow_inventory_delete": True,
                "proposal_dir": str(prop_dir),
                "backup_dir": str(backup_dir),
                "audit_log_path": "stderr",
            },
        )

        async def _check_rem(session: ClientSession):
            for tname, args in (
                ("add_node", {"unique_id": "x", "host": "10.0.0.1"}),
                ("update_node", {"unique_id": "x", "host": "10.0.0.2"}),
                ("clone_node", {"source_node": "x", "new_unique_id": "y"}),
                ("delete_node", {"unique_id": "x"}),
            ):
                res = _parse_tool_json(await session.call_tool(tname, args))
                assert res["status"] == "error"
                assert "local inventory mode" in res["error"]

        asyncio.run(_with_wire_session(srv_rem, _check_rem, elicitation_callback=_cb))
        assert called == []

        conf_path = _write_inventory(tmp_path / "rem_exec", osk_pem=shared_osk_pem)
        rem_exec = ProposalExecutor(
            ProposalStore(str(prop_dir)),
            config_path=conf_path,
            remote_mode=True,
        )
        with pytest.raises(ProposalValidationError):
            rem_exec.approve_proposal("prop_does_not_matter")


# =============================================================================
# 2. Tool Registration, Schema Privacy & Older SDK Fallback
# =============================================================================


class TestToolSchemaRegistrationAndSdkFallbacks:
    def test_no_approve_reject_tools_and_no_ctx_in_schemas(
        self, tmp_path, shared_osk_pem
    ):
        for del_flag in (True, False):
            for ap_mode in ("cli-signed", "hybrid"):
                srv, *_ = _make_server(
                    tmp_path,
                    shared_osk_pem,
                    inventory_mode="approval",
                    approval_mode=ap_mode,
                    policy_overrides={"allow_inventory_delete": del_flag},
                    name=f"reg_{del_flag}_{ap_mode}",
                )

                async def _inspect(session: ClientSession, expect_delete: bool = del_flag):
                    listed = await session.list_tools()
                    names = {t.name for t in listed.tools}
                    assert len(listed.tools) == (30 if expect_delete else 29)
                    assert "approve_proposal" not in names
                    assert "reject_proposal" not in names
                    assert "list_proposals" in names
                    assert "get_proposal" in names
                    assert ("delete_node" in names) is expect_delete

                    for tool in listed.tools:
                        schema = _get_tool_input_schema(tool)
                        props = schema.get("properties", {})
                        reqs = schema.get("required", [])
                        assert "ctx" not in props
                        assert "ctx" not in reqs
                        assert "kwargs" not in props

                    # Attempted ctx injection from LLM fails validation / cannot spoof
                    bad = await session.call_tool(
                        "add_node",
                        {"unique_id": "spoof1", "host": "10.0.0.1", "ctx": {"fake": True}},
                    )
                    if _call_tool_is_error(bad):
                        return
                    parsed = json.loads(bad.content[0].text)
                    assert parsed["status"] in ("approval_required", "error", "denied")
                    assert parsed.get("committed") is not True

                asyncio.run(_with_wire_session(srv, _inspect))
                for t_obj in srv.server._tool_manager._tools.values():
                    assert (
                        t_obj.fn_metadata.arg_model.model_config.get("hide_input_in_errors")
                        is True
                    )

        # Verify SPEC-10 CRUD fields preserved and elicitation schema valid
        srv_spec10, *_ = _make_server(
            tmp_path, shared_osk_pem, name="spec10_fields"
        )
        tools_map = srv_spec10.server._tool_manager._tools
        add_props = tools_map["add_node"].parameters["properties"]
        assert {"unique_id", "data", "is_folder", "host", "port", "protocol", "user", "password", "jumphost", "options", "logs", "tags", "fallback"} <= set(add_props.keys())
        upd_props = tools_map["update_node"].parameters["properties"]
        assert {"unique_id", "updates", "host", "port", "protocol", "user", "password", "jumphost", "options", "logs", "tags", "fallback"} <= set(upd_props.keys())
        clone_props = tools_map["clone_node"].parameters["properties"]
        assert {"source_node", "new_unique_id", "copy_secrets", "host", "tags"} <= set(clone_props.keys())

        with contextlib.suppress(ImportError):
            from mcp.server.elicitation import render_elicitation_schema

            elicit_schema = render_elicitation_schema(_ProposalElicitationForm)
            assert set(elicit_schema["properties"].keys()) == {"reason"}
            assert elicit_schema["properties"]["reason"]["type"] == "string"
            assert elicit_schema["properties"]["reason"]["maxLength"] == 500

    def test_legacy_sdk_fallbacks_never_expose_ctx_and_fail_closed(
        self, tmp_path, shared_osk_pem, monkeypatch
    ):
        # Fallback A: Context is Any -> registers _noctx wrappers cleanly
        with monkeypatch.context() as mp:
            mp.setattr(mcp_server_mod, "Context", object)
            mp.setattr(mcp_server_mod, "Context", mcp_server_mod.Any)
            srv_any, *_ = _make_server(
                tmp_path,
                shared_osk_pem,
                connections={"r1": _base_node("r1")},
                name="ctx_any",
            )
            tools_map = srv_any.server._tool_manager._tools
            for name in ("get_active_context", "add_node", "update_node", "clone_node", "delete_node"):
                assert not srv_any._tool_schema_exposes_ctx(tools_map[name])

            async def _run_any(session: ClientSession):
                ctx_info = _parse_tool_json(await session.call_tool("get_active_context", {}))
                assert ctx_info["client_supports_elicitation"] is False
                st = _parse_tool_json(
                    await session.call_tool("update_node", {"unique_id": "r1", "port": 2201})
                )
                assert st["status"] == "approval_required"
                assert st["committed"] is False

            asyncio.run(
                _with_wire_session(
                    srv_any,
                    _run_any,
                    elicitation_callback=_async_elicit_accept,
                )
            )

        # Fallback B: SDK exposes ctx on initial registration -> removed and re-registered without ctx
        orig_check = ConnpyMCPServer._tool_schema_exposes_ctx
        seen_names: set[str] = set()

        def _fake_exposes(tool_obj):
            tname = getattr(tool_obj, "name", "")
            if tname and tname not in seen_names:
                seen_names.add(tname)
                return True
            return orig_check(tool_obj)

        with monkeypatch.context() as mp:
            mp.setattr(ConnpyMCPServer, "_tool_schema_exposes_ctx", staticmethod(_fake_exposes))
            srv_re, *_ = _make_server(
                tmp_path,
                shared_osk_pem,
                connections={"r1": _base_node("r1")},
                name="ctx_re_reg",
            )
            assert {"add_node", "update_node", "clone_node", "delete_node", "get_active_context"} <= seen_names
            tools_map = srv_re.server._tool_manager._tools
            for name in seen_names:
                assert not orig_check(tools_map[name])
                assert "ctx" not in tools_map[name].parameters.get("properties", {})


# =============================================================================
# 3. Runtime Capability Matrix & get_active_context()
# =============================================================================


class TestCapabilityDetectionMatrixAndGetActiveContext:
    def test_get_active_context_sync_and_real_wire(self, tmp_path, shared_osk_pem):
        srv_cli, *_ = _make_server(
            tmp_path, shared_osk_pem, approval_mode="cli-signed", name="cap_cli"
        )
        assert srv_cli.get_active_context()["client_supports_elicitation"] is False

        async def _check(session: ClientSession):
            return _parse_tool_json(await session.call_tool("get_active_context", {}))

        # Reflects client's true elicitation capability even when server approval_mode='cli-signed'
        res_cli_with_cb = asyncio.run(
            _with_wire_session(
                srv_cli,
                _check,
                elicitation_callback=_async_elicit_cancel,
            )
        )
        assert res_cli_with_cb["client_supports_elicitation"] is True
        assert res_cli_with_cb["approval_mode"] == "cli-signed"

        srv_hyb, *_ = _make_server(
            tmp_path, shared_osk_pem, approval_mode="hybrid", name="cap_hyb"
        )
        res_hyb_no_cb = asyncio.run(_with_wire_session(srv_hyb, _check))
        assert res_hyb_no_cb["client_supports_elicitation"] is False
        assert res_hyb_no_cb["approval_mode"] == "hybrid"

    def test_client_supports_elicitation_unit_matrix(
        self, tmp_path, shared_osk_pem, monkeypatch
    ):
        srv, *_ = _make_server(tmp_path, shared_osk_pem, name="cap_matrix")
        assert srv._client_supports_elicitation(None) is False

        class _ErrCtx:
            def __init__(self, exc_cls):
                self._exc_cls = exc_cls

            @property
            def session(self):
                raise self._exc_cls("no session")

        for exc_cls in (AttributeError, ValueError, LookupError, TypeError):
            assert srv._client_supports_elicitation(_ErrCtx(exc_cls)) is False

        assert srv._client_supports_elicitation(SimpleNamespace(session=None)) is False
        assert (
            srv._client_supports_elicitation(
                SimpleNamespace(
                    session=SimpleNamespace(
                        can_send_request=False,
                        client_params=SimpleNamespace(
                            capabilities=SimpleNamespace(
                                elicitation=SimpleNamespace(form=object(), url=None)
                            )
                        ),
                    )
                )
            )
            is False
        )
        assert (
            srv._client_supports_elicitation(
                SimpleNamespace(session=SimpleNamespace(client_params=None))
            )
            is False
        )
        assert (
            srv._client_supports_elicitation(
                SimpleNamespace(
                    session=SimpleNamespace(
                        client_params=SimpleNamespace(
                            capabilities=SimpleNamespace(elicitation=None)
                        )
                    )
                )
            )
            is False
        )
        assert (
            srv._client_supports_elicitation(
                SimpleNamespace(
                    session=SimpleNamespace(
                        client_params=SimpleNamespace(
                            capabilities=SimpleNamespace(elicitation=False)
                        )
                    )
                )
            )
            is False
        )
        # URL-only must fail closed
        assert (
            srv._client_supports_elicitation(
                SimpleNamespace(
                    session=SimpleNamespace(
                        client_params=SimpleNamespace(
                            capabilities=SimpleNamespace(
                                elicitation=SimpleNamespace(form=None, url=object())
                            )
                        )
                    )
                )
            )
            is False
        )
        assert (
            srv._client_supports_elicitation(
                SimpleNamespace(
                    session=SimpleNamespace(
                        client_params=SimpleNamespace(capabilities={"elicitation": {"url": {}}})
                    )
                )
            )
            is False
        )
        # Legacy empty {} or form supported -> True
        assert (
            srv._client_supports_elicitation(
                SimpleNamespace(
                    session=SimpleNamespace(
                        client_params=SimpleNamespace(
                            capabilities=SimpleNamespace(
                                elicitation=SimpleNamespace(form=None, url=None)
                            )
                        )
                    )
                )
            )
            is True
        )
        assert (
            srv._client_supports_elicitation(
                SimpleNamespace(
                    session=SimpleNamespace(
                        client_params=SimpleNamespace(capabilities={"elicitation": {"form": {}}})
                    )
                )
            )
            is True
        )

        # Fallback checker + missing FormElicitationCapability in older SDK
        fallback_sess = SimpleNamespace(
            client_params=None,
            check_client_capability=lambda _cap: True,
        )
        assert srv._client_supports_elicitation(SimpleNamespace(session=fallback_sess)) is True

        if hasattr(mcp_types, "FormElicitationCapability"):
            monkeypatch.delattr(mcp_types, "FormElicitationCapability")
            assert srv._client_supports_elicitation(SimpleNamespace(session=fallback_sess)) is True

        def _raising_checker(_cap):
            raise RuntimeError("capability boom")

        assert (
            srv._client_supports_elicitation(
                SimpleNamespace(
                    session=SimpleNamespace(
                        client_params=None, check_client_capability=_raising_checker
                    )
                )
            )
            is False
        )


# =============================================================================
# 4. Real Wire-Protocol End-to-End Matrix
# =============================================================================


class TestRealWireHybridElicitationMatrix:
    def test_cli_signed_never_elicits_and_hybrid_without_capability_falls_back(
        self, tmp_path, shared_osk_pem
    ):
        prompts: list[str] = []

        async def _cb(context, params):
            prompts.append(params.message)
            return mcp_types.ElicitResult(action="accept", content={"reason": ""})

        srv_cli, conf_cli, *_ = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="cli-signed",
            connections={"r1": _base_node("r1")},
            name="wire_cli",
        )
        before_hash = _sha256_file_tag(conf_cli)

        async def _run_cli(session: ClientSession):
            return _parse_tool_json(
                await session.call_tool("update_node", {"unique_id": "r1", "port": 2222})
            )

        res_cli = asyncio.run(_with_wire_session(srv_cli, _run_cli, elicitation_callback=_cb))
        assert res_cli["status"] == "approval_required"
        assert res_cli["committed"] is False
        assert res_cli["proposal_digest"].startswith("hmac-sha256:")
        assert "nonce" not in res_cli
        assert prompts == []
        assert _sha256_file_tag(conf_cli) == before_hash

        # Hybrid without elicitation capability -> fallback to cli-signed & approvable offline
        srv_hyb, conf_hyb, _, prop_dir, backup_dir, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="hybrid",
            connections={"r1": _base_node("r1")},
            name="wire_nocap",
        )

        async def _run_nocap(session: ClientSession):
            return _parse_tool_json(
                await session.call_tool("update_node", {"unique_id": "r1", "port": 2299})
            )

        res_nocap = asyncio.run(_with_wire_session(srv_hyb, _run_nocap))
        assert res_nocap["status"] == "approval_required"
        assert res_nocap["committed"] is False
        pid = res_nocap["proposal_id"]

        executor = ProposalExecutor(
            ProposalStore(str(prop_dir)),
            config_path=conf_hyb,
            key_path=str(Path(conf_hyb).parent / ".osk"),
            backup_dir=str(backup_dir),
            policy_engine=srv_hyb.policy_engine,
            audit_logger=srv_hyb.audit_logger,
        )
        off_res = executor.approve_proposal(pid, reason="offline sign-off", decided_by="cli")
        assert off_res["status"] == "success"
        assert off_res["committed"] is True

    def test_hybrid_accept_all_four_crud_tools_real_wire(
        self, tmp_path, shared_osk_pem
    ):
        srv, _, _, _, _, audit_path = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="hybrid",
            connections={"r1": _base_node("r1", password=_encrypt_with_pem(shared_osk_pem, "r1Secret!9"))},
            name="wire_crud_accept",
        )
        prompts: list[str] = []

        async def _accept_cb(context, params):
            prompts.append(params.message)
            req_schema = _get_requested_schema(params)
            assert set(req_schema["properties"].keys()) == {"reason"}
            assert req_schema["properties"]["reason"]["type"] == "string"
            return mcp_types.ElicitResult(
                action="accept",
                content={"reason": "Verified ticket CHG-101"},
            )

        async def _exercise_all(session: ClientSession):
            r_add = _parse_tool_json(
                await session.call_tool(
                    "add_node", {"unique_id": "r2", "host": "10.0.0.2", "port": 22}
                )
            )
            r_upd = _parse_tool_json(
                await session.call_tool("update_node", {"unique_id": "r2", "port": 2222})
            )
            r_clone = _parse_tool_json(
                await session.call_tool(
                    "clone_node",
                    {"source_node": "r1", "new_unique_id": "r3", "host": "10.0.0.3"},
                )
            )
            r_del = _parse_tool_json(
                await session.call_tool("delete_node", {"unique_id": "r3"})
            )
            nodes_after = _parse_list_nodes_result(await session.call_tool("list_nodes", {}))
            return r_add, r_upd, r_clone, r_del, nodes_after

        r_add, r_upd, r_clone, r_del, nodes_after = asyncio.run(
            _with_wire_session(srv, _exercise_all, elicitation_callback=_accept_cb)
        )
        assert len(prompts) == 4
        for tool_name, target, res in (
            ("add_node", "r2", r_add),
            ("update_node", "r2", r_upd),
            ("clone_node", "r3", r_clone),
            ("delete_node", "r3", r_del),
        ):
            assert res["status"] == "success"
            assert res["committed"] is True
            assert res["proposal_status"] == "approved"
            assert res["action"] == tool_name
            assert res["target"] == target
            assert res["decided_by"] == "mcp-elicitation"
            assert res["decision_reason"] == "Verified ticket CHG-101"
            assert "nonce" not in res
            assert "proposal_digest" not in res

        assert set(nodes_after) == {"r1", "r2"}
        info_r2 = srv.get_node_info("r2")
        assert int(info_r2["port"]) == 2222
        assert "r1Secret!9" not in "\n".join(prompts)

        recs = _read_audit_records(audit_path)
        approved_events = [r for r in recs if r.get("event_type") == "proposal_approve"]
        assert len(approved_events) == 4
        assert all(r.get("decided_by") == "mcp-elicitation" for r in approved_events)

    def test_hybrid_decline_and_cancel_real_wire(
        self, tmp_path, shared_osk_pem
    ):
        srv, conf_path, _, _, _, audit_path = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="hybrid",
            connections={"r1": _base_node("r1")},
            name="wire_decisions",
        )
        before_hash = _sha256_file_tag(conf_path)
        actions_q = [
            mcp_types.ElicitResult(
                action="decline", content=None
            ),
            mcp_types.ElicitResult(
                action="decline", content={"reason": "Operator declined"}
            ),
            mcp_types.ElicitResult(action="cancel"),
        ]

        async def _cb(context, params):
            return actions_q.pop(0)

        async def _run(session: ClientSession):
            r_decl = _parse_tool_json(
                await session.call_tool("update_node", {"unique_id": "r1", "port": 2201})
            )
            r_decl_reason = _parse_tool_json(
                await session.call_tool("update_node", {"unique_id": "r1", "port": 2202})
            )
            r_cancel = _parse_tool_json(
                await session.call_tool("update_node", {"unique_id": "r1", "port": 2203})
            )
            return r_decl, r_decl_reason, r_cancel

        r_decl, r_decl_reason, r_cancel = asyncio.run(
            _with_wire_session(srv, _run, elicitation_callback=_cb)
        )
        assert _sha256_file_tag(conf_path) == before_hash

        assert r_decl["status"] == "rejected"
        assert r_decl["committed"] is False
        assert r_decl["proposal_status"] == "rejected"
        assert r_decl["decided_by"] == "mcp-elicitation"

        assert r_decl_reason["status"] == "rejected"
        assert r_decl_reason["committed"] is False
        assert r_decl_reason["proposal_status"] == "rejected"
        assert r_decl_reason["decided_by"] == "mcp-elicitation"
        assert r_decl_reason["decision_reason"] == "Operator declined"

        assert r_cancel["status"] == "approval_required"
        assert r_cancel["committed"] is False
        assert r_cancel["proposal_status"] == "pending"
        cancel_pid = r_cancel["proposal_id"]
        assert srv.proposal_store.get_proposal(cancel_pid).status == "pending"

        recs = _read_audit_records(audit_path)
        fb_recs = [r for r in recs if r.get("event_type") == "elicitation_fallback"]
        assert fb_recs and all(r.get("decided_by") is None for r in fb_recs)

    def test_hybrid_malformed_validation_transport_error_timeout_and_late_response(
        self, tmp_path, shared_osk_pem
    ):
        srv, conf_path, _, _, _, audit_path = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="hybrid",
            connections={"r1": _base_node("r1")},
            name="wire_faults",
        )
        before_hash = _sha256_file_tag(conf_path)
        mode = {"kind": "extra_field"}
        late_finished = threading.Event()

        async def _fault_cb(context, params):
            k = mode["kind"]
            if k == "extra_field":
                return mcp_types.ElicitResult(
                    action="accept", content={"confirm": True, "injected": "nope"}
                )
            if k == "long_reason":
                return mcp_types.ElicitResult(
                    action="accept", content={"reason": "x" * 501}
                )
            if k == "non_str_reason":
                return mcp_types.ElicitResult(
                    action="accept", content={"reason": 123}
                )
            if k == "error_data":
                return mcp_types.ErrorData(code=-32603, message="transport disconnected")
            if k == "slow_late":
                try:
                    await asyncio.sleep(0.15)
                    return mcp_types.ElicitResult(
                        action="accept", content={"reason": "too late"}
                    )
                finally:
                    late_finished.set()
            return mcp_types.ElicitResult(action="cancel")

        # 1. Schema validation errors + wire ErrorData -> pending fallback
        for idx, k in enumerate(("extra_field", "long_reason", "non_str_reason", "error_data")):
            mode["kind"] = k

            async def _call_one(session: ClientSession, p=2300 + idx):
                return _parse_tool_json(
                    await session.call_tool("update_node", {"unique_id": "r1", "port": p})
                )

            res = asyncio.run(_with_wire_session(srv, _call_one, elicitation_callback=_fault_cb))
            assert res["status"] == "approval_required"
            assert res["committed"] is False
            assert res["proposal_status"] == "pending"
            assert srv.proposal_store.get_proposal(res["proposal_id"]).status == "pending"

        # 2. Timeout + late response arrives over live session -> ignored!
        mode["kind"] = "slow_late"
        orig_wait_for = asyncio.wait_for

        async def _short_wait_for(aw, timeout=None):
            return await orig_wait_for(aw, timeout=0.05)

        async def _call_timeout_and_wait_late(session: ClientSession):
            with patch.object(mcp_server_mod.asyncio, "wait_for", side_effect=_short_wait_for):
                res = _parse_tool_json(
                    await session.call_tool("update_node", {"unique_id": "r1", "port": 2399})
                )
            # Keep session alive so the client's 0.15s late response finishes crossing the wire
            await asyncio.sleep(0.25)
            return res

        res_timeout = asyncio.run(
            _with_wire_session(
                srv, _call_timeout_and_wait_late, elicitation_callback=_fault_cb
            )
        )
        assert late_finished.is_set()
        assert res_timeout["status"] == "approval_required"
        assert res_timeout["committed"] is False
        assert srv.proposal_store.get_proposal(res_timeout["proposal_id"]).status == "pending"
        assert _sha256_file_tag(conf_path) == before_hash
        fb_events = [
            r
            for r in _read_audit_records(audit_path)
            if r.get("event_type") == "elicitation_fallback"
        ]
        assert len(fb_events) >= 5
        assert all(r.get("decided_by") is None for r in fb_events)

        # Direct RuntimeError transport exception on ctx.elicit -> pending fallback
        staged_rt = srv.update_node("r1", {"port": 2398})

        async def _elicit_runtime_err(**_kwargs):
            raise RuntimeError("transport disconnected")

        rt_mock_ctx = SimpleNamespace(
            session=SimpleNamespace(
                can_send_request=True,
                client_params=SimpleNamespace(
                    capabilities=SimpleNamespace(
                        elicitation=SimpleNamespace(form=object(), url=None)
                    )
                ),
            ),
            elicit=_elicit_runtime_err,
        )
        out_rt = asyncio.run(
            srv._maybe_resolve_hybrid_elicitation(
                ctx=rt_mock_ctx,
                tool_name="update_node",
                staged_response=staged_rt,
                target="r1",
            )
        )
        assert out_rt["status"] == "approval_required"
        assert out_rt["committed"] is False
        assert srv.proposal_store.get_proposal(staged_rt["proposal_id"]).status == "pending"

        # Non-bool / unknown action decision-table counterexamples with direct mock ctx
        mock_ctx_base = SimpleNamespace(
            session=SimpleNamespace(
                can_send_request=True,
                client_params=SimpleNamespace(
                    capabilities=SimpleNamespace(
                        elicitation=SimpleNamespace(form=object(), url=None)
                    )
                ),
            )
        )
        for bad_elicit in (
            SimpleNamespace(action="accept", data={"confirm": True, "reason": ""}),
            SimpleNamespace(action="accept", data=SimpleNamespace(reason="plain object")),
            SimpleNamespace(action="accept", data={"reason": 123}),
            SimpleNamespace(action="accept", data={"reason": True}),
            SimpleNamespace(action="accept", data={"reason": "x" * 501}),
            SimpleNamespace(action="accept", data=None),
            SimpleNamespace(
                action="unknown_action",
                data=_ProposalElicitationForm(reason="go"),
            ),
        ):
            staged = srv.update_node("r1", {"port": 2400 + len(_read_audit_records(audit_path))})

            async def _elicit_bad(_resp=bad_elicit, **_kwargs):
                return _resp

            mock_ctx = SimpleNamespace(session=mock_ctx_base.session, elicit=_elicit_bad)
            out = asyncio.run(
                srv._maybe_resolve_hybrid_elicitation(
                    ctx=mock_ctx,
                    tool_name="update_node",
                    staged_response=staged,
                    target="r1",
                    payload={"port": staged.get("diff", "")},
                )
            )
            assert out["status"] == "approval_required"
            assert out["committed"] is False
            assert srv.proposal_store.get_proposal(staged["proposal_id"]).status == "pending"

        assert _sha256_file_tag(conf_path) == before_hash


# =============================================================================
# 5. Security, Concurrency & Counterexamples
# =============================================================================


class TestSecurityConcurrencyAndCounterexamples:
    def test_secret_and_nonce_non_leakage_across_all_paths(
        self, tmp_path, shared_osk_pem
    ):
        sec_prof = _encrypt_with_pem(shared_osk_pem, "ProfTopSecret_9911")
        sec_node = _encrypt_with_pem(shared_osk_pem, "NodeSecret_7788")
        sec_folder = _encrypt_with_pem(shared_osk_pem, "FolderChildSecret_5566")
        sec_sub = _encrypt_with_pem(shared_osk_pem, "SubChildSecret_3344")
        sec_fb = _encrypt_with_pem(shared_osk_pem, "FallbackSecret_2211")
        srv, _, _, _, _, audit_path = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="hybrid",
            profiles={
                "default": {"host": "", "protocol": "ssh", "port": "", "user": "", "password": "", "options": "", "logs": "", "tags": "", "jumphost": "", "fallback": ""},
                "priv_prof": {"host": "", "protocol": "ssh", "port": "", "user": "puser", "password": sec_prof, "fallback": sec_fb, "options": "", "logs": "", "tags": "", "jumphost": ""},
            },
            connections={
                "src": _base_node("src", password=sec_node),
                "shortnode": _base_node("shortnode", password=_encrypt_with_pem(shared_osk_pem, "ab")),
                "grp": {
                    "type": "folder",
                    "leaf1": _base_node("leaf1", password=sec_folder),
                    "sub": {
                        "type": "subfolder",
                        "deep1": _base_node("deep1", password=sec_sub),
                    },
                },
            },
            name="sec_secrets",
        )
        prompts: list[str] = []

        async def _cb(context, params):
            prompts.append(params.message)
            assert "ProfTopSecret_9911" not in params.message
            assert "NodeSecret_7788" not in params.message
            assert "FolderChildSecret_5566" not in params.message
            assert "SubChildSecret_3344" not in params.message
            assert "FallbackSecret_2211" not in params.message
            assert "PlainInlineSecret_8899" not in params.message
            # Also confirm 2-char short secret YAML field is masked
            assert "'ab'" not in params.message
            # Verify nonce and proposal_digest are NEVER exposed in prompt
            assert "proposal_digest" not in params.message
            assert "hmac-sha256:" not in params.message
            return mcp_types.ElicitResult(
                action="accept",
                content={
                    "reason": "reason with password=ReasonSecretLeak_4455",
                },
            )

        async def _run(session: ClientSession):
            r_add = _parse_tool_json(
                await session.call_tool(
                    "add_node",
                    {
                        "unique_id": "newp",
                        "host": "10.0.0.10",
                        "password": "PlainInlineSecret_8899",
                        "fallback": "@priv_prof",
                    },
                )
            )
            r_upd = _parse_tool_json(
                await session.call_tool(
                    "update_node",
                    {"unique_id": "shortnode", "password": "xy", "host": "10.0.0.11"},
                )
            )
            r_clone = _parse_tool_json(
                await session.call_tool(
                    "clone_node",
                    {"source_node": "src", "new_unique_id": "src_clone", "copy_secrets": True},
                )
            )
            r_del_folder = _parse_tool_json(
                await session.call_tool(
                    "delete_node", {"unique_id": "@grp", "is_folder": True}
                )
            )
            return r_add, r_upd, r_clone, r_del_folder

        results = asyncio.run(_with_wire_session(srv, _run, elicitation_callback=_cb))
        assert len(prompts) == 4
        for res in results:
            assert res["status"] == "success"
            assert "ReasonSecretLeak_4455" not in json.dumps(res)
            assert "PlainInlineSecret_8899" not in json.dumps(res)
            assert "nonce" not in res
            assert "proposal_digest" not in res

        # Verify no secrets in any serialized audit line
        audit_text = audit_path.read_text(encoding="utf-8")
        for secret in (
            "ProfTopSecret_9911",
            "NodeSecret_7788",
            "FolderChildSecret_5566",
            "SubChildSecret_3344",
            "FallbackSecret_2211",
            "PlainInlineSecret_8899",
            "ReasonSecretLeak_4455",
        ):
            assert secret not in audit_text

    def test_wysiwys_control_bidi_and_line_spoofing_protection(
        self, tmp_path, shared_osk_pem
    ):
        assert "\\x1b" in _sanitize_wysiwys_text("a\x1b[31mb")
        assert "\\u202e" in _sanitize_wysiwys_text("foo\u202ebar")
        assert "\\n" in _sanitize_wysiwys_text("line1\nline2", single_line=True)

        srv, *_ = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="hybrid",
            connections={
                "r1": _base_node("r1"),
                "r_spoof": _base_node(
                    "r_spoof",
                    options="-o ServerAliveInterval=10\n+++ spoofed_header",
                    tags={"os": "linux", "note": "safe\npassword: leaked\x1b[31m\u202e"},
                ),
            },
            name="wysiwys_spoof",
        )
        prompts: list[str] = []

        async def _cb(context, params):
            prompts.append(params.message)
            return mcp_types.ElicitResult(
                action="accept",
                content={"reason": "ok\x1b[31m\u202e\nnext"},
            )

        async def _run(session: ClientSession):
            return _parse_tool_json(
                await session.call_tool("delete_node", {"unique_id": "r_spoof"})
            )

        res = asyncio.run(_with_wire_session(srv, _run, elicitation_callback=_cb))
        assert res["status"] == "success"
        prompt = prompts[0]
        # No unindented injected unified diff header, raw control/BiDi, or raw password: line
        assert "\x1b" not in prompt
        assert "\u202e" not in prompt
        for raw_line in prompt.splitlines():
            assert not raw_line.startswith("+++ spoofed_header")
            assert not raw_line.startswith("password: leaked")
        assert "\x1b" not in res["decision_reason"]
        assert "\u202e" not in res["decision_reason"]
        assert "\n" not in res["decision_reason"]

        header_spoof = srv._build_elicitation_message(
            {
                "proposal_id": "p_spoof\n+++ fake",
                "action": "update_node",
                "target": "r1\x1b[31m\nspoof",
                "inventory_hash": "file:sha256:abc",
                "expires_at": "2026-01-01T00:00:00Z\rfake",
                "warnings": ["warn\nnext\u202e"],
                "diff": "--- a\n+++ b\n@@ -1 +1 @@\n-  note: \"line1\\n+++ spoofed\"\x1b[31m\u202e\n",
            }
        )
        assert header_spoof is not None
        assert "\x1b" not in header_spoof
        assert "\u202e" not in header_spoof
        assert "**Target:** `r1\\x1b[31m\\nspoof`" in header_spoof
        assert "**Expires At:** `2026-01-01T00:00:00Z\\rfake`" in header_spoof
        assert "- `warn\\nnext\\u202e`" in header_spoof
        assert "```diff\n" in header_spoof

    def test_wysiwys_digest_missing_and_tamper_fail_closed(
        self, tmp_path, shared_osk_pem
    ):
        srv, conf_path, _, prop_dir, _, audit_path = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="hybrid",
            connections={"r1": _base_node("r1")},
            name="digest_guard",
        )
        before_hash = _sha256_file_tag(conf_path)
        elicit_calls = 0

        async def _should_not_run(**_kwargs):
            nonlocal elicit_calls
            elicit_calls += 1
            return mcp_types.ElicitResult(action="accept", content={"reason": ""})

        ctx_mock = SimpleNamespace(
            session=SimpleNamespace(
                can_send_request=True,
                client_params=SimpleNamespace(
                    capabilities=SimpleNamespace(
                        elicitation=SimpleNamespace(form=object(), url=None)
                    )
                ),
            ),
            elicit=_should_not_run,
        )

        # Case 1: missing / None / empty / mismatched proposal_digest -> fails BEFORE ctx.elicit
        for bad_digest in (None, "", "   ", "hmac-sha256:" + ("0" * 64)):
            staged = srv.update_node("r1", {"port": 2500})
            bad_staged = dict(staged)
            if bad_digest is None:
                bad_staged.pop("proposal_digest", None)
            else:
                bad_staged["proposal_digest"] = bad_digest
            res = asyncio.run(
                srv._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_mock,
                    tool_name="update_node",
                    staged_response=bad_staged,
                    target="r1",
                    payload={"port": 2500},
                )
            )
            assert res["status"] == "approval_required"
            assert res["committed"] is False
            assert elicit_calls == 0

        fb_digest_recs = [
            r
            for r in _read_audit_records(audit_path)
            if r.get("event_type") == "elicitation_fallback"
        ]
        assert len(fb_digest_recs) == 4
        assert all(r.get("decided_by") is None for r in fb_digest_recs)

        # Case 2: Tampered between staging and commit -> ProposalIntegrityError + disk unchanged
        staged2 = srv.update_node("r1", {"port": 2501})
        pid2 = staged2["proposal_id"]

        async def _tamper_mid_elicit(**_kwargs):
            pfile = prop_dir / f"{pid2}.json"
            doc = json.loads(pfile.read_text(encoding="utf-8"))
            doc["mutation"]["updates"]["port"] = 9999
            doc["proposal_digest"] = _compute_proposal_digest(
                srv.proposal_store.hmac_key, ProposalRecord.from_dict(doc)
            )
            pfile.write_text(json.dumps(doc), encoding="utf-8")
            return SimpleNamespace(action="accept", data=_ProposalElicitationForm(reason="ok"))

        ctx_tamper = SimpleNamespace(session=ctx_mock.session, elicit=_tamper_mid_elicit)
        res_tamper = asyncio.run(
            srv._maybe_resolve_hybrid_elicitation(
                ctx=ctx_tamper,
                tool_name="update_node",
                staged_response=staged2,
                target="r1",
                payload={"port": 2501},
            )
        )
        assert res_tamper["status"] == "error"
        assert res_tamper["error_type"] == "ProposalIntegrityError"
        assert res_tamper["committed"] is False
        assert _sha256_file_tag(conf_path) == before_hash

        # Case 3: Direct executor check rejects forged staged digest
        with pytest.raises(ProposalIntegrityError):
            srv._make_proposal_executor(
                srv.reloader.current_snapshot, decided_by="mcp-elicitation"
            ).approve_proposal(
                pid2,
                expected_proposal_digest="hmac-sha256:" + ("f" * 64),
            )

    def test_axis_a_denied_never_elicits(self, tmp_path, shared_osk_pem):
        srv, *_ = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="hybrid",
            connections={"r1": _base_node("r1")},
            policy_overrides={
                "deny_write_folders": ["@blocked"],
                "denied_protocols": ["telnet"],
                "allow_inventory_delete": True,
            },
            name="axis_a_denied",
        )
        elicits: list[str] = []

        async def _cb(context, params):
            elicits.append(params.message)
            return mcp_types.ElicitResult(action="accept", content={"reason": ""})

        async def _run(session: ClientSession):
            d1 = _parse_tool_json(
                await session.call_tool(
                    "add_node", {"unique_id": "n@blocked", "host": "10.0.0.1"}
                )
            )
            d2 = _parse_tool_json(
                await session.call_tool(
                    "add_node", {"unique_id": "n_tel", "host": "10.0.0.1", "protocol": "telnet"}
                )
            )
            return d1, d2

        d1, d2 = asyncio.run(_with_wire_session(srv, _run, elicitation_callback=_cb))
        assert d1["status"] == "denied"
        assert d2["status"] == "denied"
        assert elicits == []

    def test_shielded_tasks_approve_and_reject_survive_outer_cancel_without_warnings(
        self, tmp_path, shared_osk_pem
    ):
        srv, _, _, _, _, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="hybrid",
            connections={"r1": _base_node("r1"), "r2": _base_node("r2")},
            name="shield_test",
        )

        async def _run_shield():
            loop = asyncio.get_running_loop()

            async def _wait_bg_tasks_empty(timeout_s: float = 10.0) -> None:
                deadline = loop.time() + timeout_s
                while True:
                    with srv._background_tasks_lock:
                        pending = list(srv._background_tasks)
                    if not pending:
                        return
                    if loop.time() >= deadline:
                        raise AssertionError(
                            f"Timed out waiting for background tasks to finish: {pending}"
                        )
                    await asyncio.sleep(0.02)

            # 1. Outer cancel during slow approve commit
            entered_approve = asyncio.Event()
            staged_a = srv.update_node("r1", {"port": 2601})
            orig_make = srv._make_proposal_executor

            def _slow_make_approve(snap, *, decided_by):
                ex = orig_make(snap, decided_by=decided_by)
                orig_approve = ex.approve_proposal

                def _slow_approve(*a, **kw):
                    loop.call_soon_threadsafe(entered_approve.set)
                    time.sleep(0.15)
                    return orig_approve(*a, **kw)

                ex.approve_proposal = _slow_approve
                return ex

            ctx_a = SimpleNamespace(
                session=SimpleNamespace(
                    can_send_request=True,
                    client_params=SimpleNamespace(
                        capabilities=SimpleNamespace(
                            elicitation=SimpleNamespace(form=object(), url=None)
                        )
                    ),
                ),
                elicit=lambda **_kw: asyncio.sleep(
                    0,
                    result=SimpleNamespace(
                        action="accept", data=_ProposalElicitationForm(reason="go")
                    ),
                ),
            )
            with patch.object(srv, "_make_proposal_executor", side_effect=_slow_make_approve):
                outer_a = asyncio.create_task(
                    srv._maybe_resolve_hybrid_elicitation(
                        ctx=ctx_a,
                        tool_name="update_node",
                        staged_response=staged_a,
                        target="r1",
                    )
                )
                await entered_approve.wait()
                outer_a.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await outer_a
                await _wait_bg_tasks_empty()

            assert srv.proposal_store.get_proposal(staged_a["proposal_id"]).status == "approved"
            assert int(srv.get_node_info("r1")["port"]) == 2601

            # 2. Outer cancel during slow reject
            entered_reject = asyncio.Event()
            staged_r = srv.update_node("r2", {"port": 2602})

            def _slow_make_reject(snap, *, decided_by):
                ex = orig_make(snap, decided_by=decided_by)
                orig_reject = ex.reject_proposal

                def _slow_reject(*a, **kw):
                    loop.call_soon_threadsafe(entered_reject.set)
                    time.sleep(0.15)
                    return orig_reject(*a, **kw)

                ex.reject_proposal = _slow_reject
                return ex

            ctx_r = SimpleNamespace(
                session=ctx_a.session,
                elicit=lambda **_kw: asyncio.sleep(
                    0, result=SimpleNamespace(action="decline", data=None)
                ),
            )
            with patch.object(srv, "_make_proposal_executor", side_effect=_slow_make_reject):
                outer_r = asyncio.create_task(
                    srv._maybe_resolve_hybrid_elicitation(
                        ctx=ctx_r,
                        tool_name="update_node",
                        staged_response=staged_r,
                        target="r2",
                    )
                )
                await entered_reject.wait()
                outer_r.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await outer_r
                await _wait_bg_tasks_empty()

            assert srv.proposal_store.get_proposal(staged_r["proposal_id"]).status == "rejected"

            # 3. Failing inner coroutine in _spawn_shielded_task still cleans up without unretrieved warning
            async def _boom():
                raise RuntimeError("unhandled background boom secret_token=XYZ987")

            with pytest.raises(RuntimeError):
                await srv._spawn_shielded_task(
                    _boom(), tool="update_node", target="r1", proposal_id="prop_x"
                )
            assert len(srv._background_tasks) == 0

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            asyncio.run(_run_shield())
            gc.collect()
        unretrieved = [w for w in caught if "exception was never retrieved" in str(w.message).lower()]
        assert unretrieved == []

    def test_post_write_oserror_and_unexpected_runtime_error_converge(
        self, tmp_path, shared_osk_pem
    ):
        # Case 1: Post-write finalization OSError -> executor returns committed=True, reload runs
        srv1, conf1, _, _, _, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="hybrid",
            connections={"r1": _base_node("r1")},
            name="post_write_os",
        )
        before1 = _sha256_file_tag(conf1)
        staged1 = srv1.update_node("r1", {"port": 2701})
        orig_make1 = srv1._make_proposal_executor

        def _make_os_fail(snap, *, decided_by):
            ex = orig_make1(snap, decided_by=decided_by)
            orig_w = ex.store._write_proposal_record_locked

            def _fail_final_write(dir_fd, rec, *, exclusive=False):
                if getattr(rec, "status", None) == "approved":
                    raise OSError("disk full on finalization")
                return orig_w(dir_fd, rec, exclusive=exclusive)

            ex.store._write_proposal_record_locked = _fail_final_write
            return ex

        ctx_ok = SimpleNamespace(
            session=SimpleNamespace(
                can_send_request=True,
                client_params=SimpleNamespace(
                    capabilities=SimpleNamespace(
                        elicitation=SimpleNamespace(form=object(), url=None)
                    )
                ),
            ),
            elicit=lambda **_kw: asyncio.sleep(
                0,
                result=SimpleNamespace(
                    action="accept", data=_ProposalElicitationForm(reason="go")
                ),
            ),
        )
        with patch.object(srv1, "_make_proposal_executor", side_effect=_make_os_fail):
            res1 = asyncio.run(
                srv1._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_ok,
                    tool_name="update_node",
                    staged_response=staged1,
                    target="r1",
                )
            )
        assert res1["status"] == "error"
        assert res1["committed"] is True
        assert int(srv1.get_node_info("r1")["port"]) == 2701
        assert _sha256_file_tag(conf1) != before1

        # Case 2: Unexpected post-replace RuntimeError -> committed == "unknown" & reload converges!
        srv2, conf2, _, _, _, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="hybrid",
            connections={"r1": _base_node("r1")},
            name="post_write_rt",
        )
        before2 = _sha256_file_tag(conf2)
        staged2 = srv2.update_node("r1", {"port": 2702})
        orig_make2 = srv2._make_proposal_executor

        def _make_rt_fail(snap, *, decided_by):
            ex = orig_make2(snap, decided_by=decided_by)
            orig_approve = ex.approve_proposal

            def _boom_after_commit(*a, **kw):
                orig_approve(*a, **kw)
                raise RuntimeError("unexpected post-replace crash password=CrashSec_1234")

            ex.approve_proposal = _boom_after_commit
            return ex

        with patch.object(srv2, "_make_proposal_executor", side_effect=_make_rt_fail):
            res2 = asyncio.run(
                srv2._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_ok,
                    tool_name="update_node",
                    staged_response=staged2,
                    target="r1",
                )
            )
        assert res2["status"] == "error"
        assert res2["committed"] == "unknown"
        assert res2["error_type"] == "RuntimeError"
        assert "CrashSec_1234" not in res2["error"]
        assert int(srv2.get_node_info("r1")["port"]) == 2702
        assert _sha256_file_tag(conf2) != before2

        # Case 3: Pre-write OSError leaves disk hash unchanged -> committed is False
        srv3, conf3, _, _, _, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="hybrid",
            connections={"r1": _base_node("r1")},
            name="pre_write_os",
        )
        before3 = _sha256_file_tag(conf3)
        staged3 = srv3.update_node("r1", {"port": 2703})
        with patch("connpy.mcp_core.proposals.create_mandatory_backup", side_effect=OSError("backup disk ro")):
            res3 = asyncio.run(
                srv3._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_ok,
                    tool_name="update_node",
                    staged_response=staged3,
                    target="r1",
                )
            )
        assert res3["status"] == "error"
        assert res3["committed"] is False
        assert _sha256_file_tag(conf3) == before3

    def _run_concurrent_interleaving_for_mode(
        self, tmp_path: Path, shared_osk_pem: bytes, ap_mode: str
    ) -> None:
        srv, *_ = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode=ap_mode,
            connections={
                "n0": _base_node("n0"),
                "n1": _base_node("n1"),
            },
            name=f"conc_{ap_mode}",
        )
        srv_conc_count = 0
        count_lock = threading.Lock()
        thread_errors: list[BaseException] = []
        stop_threads = threading.Event()

        if ap_mode == "hybrid":
            async def _cb(context, params):
                nonlocal srv_conc_count
                with count_lock:
                    srv_conc_count += 1
                await asyncio.sleep(0.02)
                return mcp_types.ElicitResult(
                    action="accept", content={"reason": "conc"}
                )
        else:
            _cb = None

        def _sync_worker():
            try:
                counter = 0
                while not stop_threads.is_set():
                    counter += 1
                    assert "n0" in srv.list_nodes()
                    assert srv.get_node_info("n0")["host"] == "10.0.0.1"
                    srv.reloader.reload_inventory(force=True)
                    if ap_mode == "cli-signed" and counter <= 3:
                        u_res = srv.update_node("n1", {"port": 2700 + counter})
                        assert u_res["status"] == "approval_required"
                    time.sleep(0.005)
            except BaseException as exc:  # noqa: BLE001
                thread_errors.append(exc)

        worker = threading.Thread(target=_sync_worker, daemon=True)
        worker.start()

        async def _interleave(session: ClientSession):
            async def _readers():
                for _ in range(8):
                    r_ls = await session.call_tool("list_nodes", {})
                    assert "n0" in _parse_list_nodes_result(r_ls)
                    r_inf = await session.call_tool("get_node_info", {"node_name": "n0"})
                    assert _parse_tool_json(r_inf)["host"] == "10.0.0.1"
                    await asyncio.sleep(0.005)

            async def _writers():
                tasks = [
                    session.call_tool(
                        "add_node",
                        {"unique_id": f"cnode_{i}", "host": f"10.0.1.{i + 1}"},
                    )
                    for i in range(4)
                ]
                results = await asyncio.gather(*tasks)
                return [_parse_tool_json(r) for r in results]

            async def _reloader():
                for _ in range(4):
                    await asyncio.to_thread(srv.reloader.reload_inventory, force=True)
                    await asyncio.sleep(0.01)

            _, write_results, _ = await asyncio.gather(
                _readers(), _writers(), _reloader()
            )
            return write_results

        try:
            res_list = asyncio.run(
                _with_wire_session(srv, _interleave, elicitation_callback=_cb)
            )
        finally:
            stop_threads.set()
            worker.join(timeout=5.0)

        assert thread_errors == []
        if ap_mode == "hybrid":
            assert all(
                r["status"] in ("success", "approval_required")
                or (
                    r["status"] == "error"
                    and r.get("error_type") == "ProposalStaleInventoryError"
                    and r.get("committed") in (False, "unknown")
                )
                for r in res_list
            )
            assert srv_conc_count >= 1
            assert any(r["status"] == "success" for r in res_list)
        else:
            assert all(r["status"] == "approval_required" for r in res_list)

    def test_concurrent_sync_and_async_interleaving(
        self, tmp_path, shared_osk_pem
    ):
        for ap_mode in ("cli-signed", "hybrid"):
            self._run_concurrent_interleaving_for_mode(tmp_path, shared_osk_pem, ap_mode)

    def test_two_loops_semaphore_and_slot_release_after_every_outcome(
        self, tmp_path, shared_osk_pem
    ):
        srv, _, _, _, _, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="hybrid",
            connections={"r1": _base_node("r1")},
            name="sem_loops",
        )
        # Separate runs = two distinct event loops on same server instance
        for loop_idx in (1, 2):
            async def _run_loop(session: ClientSession, idx=loop_idx):
                return _parse_tool_json(
                    await session.call_tool("update_node", {"unique_id": "r1", "port": 2800 + idx})
                )

            res = asyncio.run(
                _with_wire_session(
                    srv,
                    _run_loop,
                    elicitation_callback=_async_elicit_accept,
                )
            )
            assert res["status"] == "success"

        # Active slot contention & slot release check after every outcome/early-exit
        async def _contention_and_release():
            gate = asyncio.Event()
            inside = asyncio.Event()
            staged1 = srv.update_node("r1", {"port": 2810})
            staged2 = srv.update_node("r1", {"port": 2811})
            staged3 = srv.update_node("r1", {"port": 2812})

            sess = SimpleNamespace(
                can_send_request=True,
                client_params=SimpleNamespace(
                    capabilities=SimpleNamespace(
                        elicitation=SimpleNamespace(form=object(), url=None)
                    )
                ),
            )

            async def _blocking_elicit(**_kw):
                inside.set()
                await gate.wait()
                return SimpleNamespace(action="cancel", data=None)

            second_called = False

            async def _second_elicit(**_kw):
                nonlocal second_called
                second_called = True
                return SimpleNamespace(
                    action="accept", data=_ProposalElicitationForm(reason="after")
                )

            t1 = asyncio.create_task(
                srv._maybe_resolve_hybrid_elicitation(
                    ctx=SimpleNamespace(session=sess, elicit=_blocking_elicit),
                    tool_name="update_node",
                    staged_response=staged1,
                    target="r1",
                )
            )
            await inside.wait()

            # While slot 1 blocked inside ctx.elicit, concurrent call falls back immediately
            res2 = await srv._maybe_resolve_hybrid_elicitation(
                ctx=SimpleNamespace(session=sess, elicit=_second_elicit),
                tool_name="update_node",
                staged_response=staged2,
                target="r1",
            )
            assert res2["status"] == "approval_required"
            assert second_called is False

            gate.set()
            res1 = await t1
            assert res1["status"] == "approval_required"
            assert not srv._get_elicit_semaphore().locked()

            # Early exits (TimeoutError, RuntimeError, decline, cancel, missing digest) release slot
            async def _raise_timeout(**_kw):
                raise TimeoutError("timed out")

            async def _raise_rt(**_kw):
                raise RuntimeError("transport err")

            async def _ret_decline(**_kw):
                return SimpleNamespace(action="decline", data=None)

            for i, elicit_fn in enumerate((_raise_timeout, _raise_rt)):
                st_ex = srv.update_node("r1", {"port": 2820 + i})
                r_ex = await srv._maybe_resolve_hybrid_elicitation(
                    ctx=SimpleNamespace(session=sess, elicit=elicit_fn),
                    tool_name="update_node",
                    staged_response=st_ex,
                    target="r1",
                )
                assert r_ex["status"] == "approval_required"
                assert not srv._get_elicit_semaphore().locked()

            st_dec = srv.update_node("r1", {"port": 2825})
            r_dec = await srv._maybe_resolve_hybrid_elicitation(
                ctx=SimpleNamespace(session=sess, elicit=_ret_decline),
                tool_name="update_node",
                staged_response=st_dec,
                target="r1",
            )
            assert r_dec["status"] == "rejected"
            assert not srv._get_elicit_semaphore().locked()

            st_nodig = dict(srv.update_node("r1", {"port": 2826}))
            st_nodig.pop("proposal_digest", None)
            r_nodig = await srv._maybe_resolve_hybrid_elicitation(
                ctx=SimpleNamespace(session=sess, elicit=_second_elicit),
                tool_name="update_node",
                staged_response=st_nodig,
                target="r1",
            )
            assert r_nodig["status"] == "approval_required"
            assert second_called is False
            assert not srv._get_elicit_semaphore().locked()

            # After all early exits, staged3 elicits & succeeds cleanly
            res3 = await srv._maybe_resolve_hybrid_elicitation(
                ctx=SimpleNamespace(session=sess, elicit=_second_elicit),
                tool_name="update_node",
                staged_response=staged3,
                target="r1",
            )
            assert second_called is True
            assert res3["status"] == "success"
            assert not srv._get_elicit_semaphore().locked()

        asyncio.run(_contention_and_release())

    def test_max_pending_proposals_exhaustion_and_recovery(
        self, tmp_path, shared_osk_pem
    ):
        srv, conf_path, _, _, backup_dir, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="hybrid",
            connections={"r1": _base_node("r1")},
            policy_overrides={"max_pending_proposals": 2, "proposal_ttl_seconds": 60},
            name="cap_exhaust",
        )

        async def _cancel_all(session: ClientSession):
            r1 = _parse_tool_json(
                await session.call_tool("update_node", {"unique_id": "r1", "port": 2901})
            )
            r2 = _parse_tool_json(
                await session.call_tool("update_node", {"unique_id": "r1", "port": 2902})
            )
            r3 = _parse_tool_json(
                await session.call_tool("update_node", {"unique_id": "r1", "port": 2903})
            )
            return r1, r2, r3

        r1, r2, r3 = asyncio.run(
            _with_wire_session(
                srv,
                _cancel_all,
                elicitation_callback=_async_elicit_cancel,
            )
        )
        assert r1["status"] == "approval_required"
        assert r2["status"] == "approval_required"
        assert r3["status"] == "error"
        assert r3["error_type"] == ProposalCapacityError.__name__

        # Recovery 1: rejecting offline frees capacity for another pending proposal
        ProposalExecutor(
            srv.proposal_store,
            config_path=conf_path,
            backup_dir=str(backup_dir),
            policy_engine=srv.policy_engine,
        ).reject_proposal(r1["proposal_id"], reason="clear queue", decided_by="cli")

        # Stage another pending proposal (now 2 pending again)
        r_fill = srv.update_node("r1", {"port": 2904})
        assert r_fill["status"] == "approval_required"

        # Recovery 2: TTL expiration sweeping inside ProposalStore frees slots automatically
        future_epoch = max(
            srv.proposal_store.get_proposal(r2["proposal_id"]).expires_epoch,
            srv.proposal_store.get_proposal(r_fill["proposal_id"]).expires_epoch,
        ) + 5.0
        with (
            patch.object(mcp_server_mod.time, "time", return_value=future_epoch),
            patch.object(srv.proposal_store, "_now_fn", return_value=future_epoch),
        ):
            r4 = asyncio.run(
                _with_wire_session(
                    srv,
                    lambda s: s.call_tool("update_node", {"unique_id": "r1", "port": 2905}),
                    elicitation_callback=_async_elicit_accept,
                )
            )
        r4_json = _parse_tool_json(r4)
        assert r4_json["status"] == "success"
        assert r4_json["committed"] is True

    def test_ttl_boundaries_and_size_caps(self, tmp_path, shared_osk_pem):
        srv, conf_path, _, _, _, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="hybrid",
            connections={"r1": _base_node("r1")},
            name="ttl_and_size",
        )
        before_hash = _sha256_file_tag(conf_path)
        sess = SimpleNamespace(
            can_send_request=True,
            client_params=SimpleNamespace(
                capabilities=SimpleNamespace(
                    elicitation=SimpleNamespace(form=object(), url=None)
                )
            ),
        )
        elicit_calls = 0

        async def _elicit_ok(**_kw):
            nonlocal elicit_calls
            elicit_calls += 1
            return SimpleNamespace(action="cancel", data=None)

        ctx = SimpleNamespace(session=sess, elicit=_elicit_ok)

        # TTL <= 0.1 fails closed BEFORE ctx.elicit
        staged_ttl = srv.update_node("r1", {"port": 3001})
        rec = srv.proposal_store.get_proposal(staged_ttl["proposal_id"])
        with patch.object(mcp_server_mod.time, "time", return_value=rec.expires_epoch - 0.05):
            res_low = asyncio.run(
                srv._maybe_resolve_hybrid_elicitation(
                    ctx=ctx,
                    tool_name="update_node",
                    staged_response=staged_ttl,
                    target="r1",
                )
            )
        assert res_low["status"] == "approval_required"
        assert elicit_calls == 0

        # Proposal expires while user is deciding inside ctx.elicit -> ProposalExpiredError
        staged_exp = srv.update_node("r1", {"port": 3003})
        rec_exp = srv.proposal_store.get_proposal(staged_exp["proposal_id"])
        prop_clock = rec_exp.expires_epoch - 10.0

        async def _elicit_and_expire(**_kw):
            nonlocal prop_clock
            prop_clock = rec_exp.expires_epoch + 10.0
            return SimpleNamespace(
                action="accept", data=_ProposalElicitationForm(reason="expired")
            )

        with (
            patch.object(mcp_server_mod.time, "time", side_effect=lambda: prop_clock),
            patch.object(srv.proposal_store, "_now_fn", side_effect=lambda: prop_clock),
        ):
            res_expired = asyncio.run(
                srv._maybe_resolve_hybrid_elicitation(
                    ctx=SimpleNamespace(session=sess, elicit=_elicit_and_expire),
                    tool_name="update_node",
                    staged_response=staged_exp,
                    target="r1",
                )
            )
        assert res_expired["status"] == "error"
        assert res_expired["error_type"] == "ProposalExpiredError"
        assert res_expired["committed"] is False
        assert _sha256_file_tag(conf_path) == before_hash

        # Remaining TTL <= 3.0 -> margin=0.0, timeout~rem; Remaining TTL == 5.0 -> margin=2.0, timeout~3.0
        timeouts_seen: list[float | None] = []
        orig_wait = asyncio.wait_for

        async def _capture_wait(aw, timeout=None):
            timeouts_seen.append(timeout)
            return await orig_wait(aw, timeout=timeout)

        for rem in (2.95, 5.0):
            with (
                patch.object(mcp_server_mod.time, "time", return_value=rec.expires_epoch - rem),
                patch.object(mcp_server_mod.asyncio, "wait_for", side_effect=_capture_wait),
            ):
                asyncio.run(
                    srv._maybe_resolve_hybrid_elicitation(
                        ctx=ctx,
                        tool_name="update_node",
                        staged_response=staged_ttl,
                        target="r1",
                    )
                )
        assert len(timeouts_seen) == 2
        assert abs(timeouts_seen[0] - 2.95) < 0.05
        assert abs(timeouts_seen[1] - 3.0) < 0.05

        # Diff and message exact size caps
        exact_diff = "A" * MAX_PROPOSAL_DIFF_CHARS
        assert srv._build_elicitation_message({"proposal_id": "p", "diff": exact_diff}) is not None
        over_diff = "A" * (MAX_PROPOSAL_DIFF_CHARS + 1)
        assert srv._build_elicitation_message({"proposal_id": "p", "diff": over_diff}) is None

        # Exceed MAX_ELICITATION_MESSAGE_CHARS via headers while diff <= MAX_PROPOSAL_DIFF_CHARS
        header_padded_staged = {
            "proposal_id": "p",
            "action": "update_node",
            "target": "r1",
            "diff": "B" * 30_000,
            "warnings": ["W" * 8_000],
        }
        assert srv._build_elicitation_message(header_padded_staged) is None
        elicit_before = elicit_calls
        res_msg_over = asyncio.run(
            srv._maybe_resolve_hybrid_elicitation(
                ctx=ctx,
                tool_name="update_node",
                staged_response={**staged_ttl, "warnings": ["W" * MAX_ELICITATION_MESSAGE_CHARS]},
                target="r1",
            )
        )
        assert res_msg_over["status"] == "approval_required"
        assert elicit_calls == elicit_before

    def test_reject_edge_cases_reload_warning_and_audit_behavior(
        self, tmp_path, shared_osk_pem
    ):
        srv, conf_path, _, _, _, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            approval_mode="hybrid",
            connections={"r1": _base_node("r1"), "r2": _base_node("r2"), "r3": _base_node("r3")},
            name="reject_and_reload",
        )
        before_hash = _sha256_file_tag(conf_path)
        sess = SimpleNamespace(
            can_send_request=True,
            client_params=SimpleNamespace(
                capabilities=SimpleNamespace(
                    elicitation=SimpleNamespace(form=object(), url=None)
                )
            ),
        )
        ctx_decl = SimpleNamespace(
            session=sess,
            elicit=lambda **_kw: asyncio.sleep(
                0, result=SimpleNamespace(action="decline", data=None)
            ),
        )
        ctx_acc = SimpleNamespace(
            session=sess,
            elicit=lambda **_kw: asyncio.sleep(
                0,
                result=SimpleNamespace(
                    action="accept", data=_ProposalElicitationForm(reason="go")
                ),
            ),
        )

        # Reject audit fail-closed AFTER ledger update -> committed=False, rejection_recorded=True
        staged1 = srv.update_node("r1", {"port": 3101})
        orig_log = srv.audit_logger.log

        def _fail_reject_audit(*a, **kw):
            if kw.get("event_type") == "proposal_reject":
                raise OSError("audit disk fail")
            return orig_log(*a, **kw)

        with patch.object(srv.audit_logger, "log", side_effect=_fail_reject_audit):
            res_rej_fail = asyncio.run(
                srv._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_decl,
                    tool_name="update_node",
                    staged_response=staged1,
                    target="r1",
                )
            )
        assert res_rej_fail["status"] == "error"
        assert res_rej_fail["committed"] is False
        assert res_rej_fail["rejection_recorded"] is True
        assert srv.proposal_store.get_proposal(staged1["proposal_id"]).status == "rejected"

        # Reject fails BEFORE ledger update -> rejection_recorded=False
        staged2 = srv.update_node("r2", {"port": 3102})
        with patch.object(srv.audit_logger, "verify_writable", side_effect=OSError("audit down")):
            res_rej_pre = asyncio.run(
                srv._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_decl,
                    tool_name="update_node",
                    staged_response=staged2,
                    target="r2",
                )
            )
        assert res_rej_pre["status"] == "error"
        assert res_rej_pre["committed"] is False
        assert res_rej_pre["rejection_recorded"] is False

        # Reject unexpected RuntimeError -> rejection_recorded="unknown"
        orig_make = srv._make_proposal_executor

        def _reject_boom(*_a, **_kw):
            raise RuntimeError("boom")

        def _make_rej_rt(snap, *, decided_by):
            ex = orig_make(snap, decided_by=decided_by)
            ex.reject_proposal = _reject_boom
            return ex

        with patch.object(srv, "_make_proposal_executor", side_effect=_make_rej_rt):
            res_rej_rt = asyncio.run(
                srv._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_decl,
                    tool_name="update_node",
                    staged_response=staged2,
                    target="r2",
                )
            )
        assert res_rej_rt["status"] == "error"
        assert res_rej_rt["committed"] is False
        assert res_rej_rt["rejection_recorded"] == "unknown"
        assert _sha256_file_tag(conf_path) == before_hash

        # Post-commit reload failure preserves committed=True + scrubbed reload_warning
        staged3 = srv.update_node("r3", {"port": 3103, "password": "ReloadSecret_9999"})

        def _reload_boom(force=False):
            raise OSError("reload failed password=ReloadSecret_9999")

        with patch.object(srv.reloader, "reload_inventory", side_effect=_reload_boom):
            res_reload_fail = asyncio.run(
                srv._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_acc,
                    tool_name="update_node",
                    staged_response=staged3,
                    target="r3",
                    payload={"port": 3103, "password": "ReloadSecret_9999"},
                    raw_args={"unique_id": "r3", "port": 3103, "password": "ReloadSecret_9999"},
                )
            )
        assert res_reload_fail["status"] == "success"
        assert res_reload_fail["committed"] is True
        assert "reload_warning" in res_reload_fail
        assert "ReloadSecret_9999" not in res_reload_fail["reload_warning"]
        assert _sha256_file_tag(conf_path) != before_hash

        # Fallback audit failure never prevents fail-closed fallback to cli-signed
        ctx_cancel = SimpleNamespace(
            session=sess,
            elicit=lambda **_kw: asyncio.sleep(
                0, result=SimpleNamespace(action="cancel", data=None)
            ),
        )
        staged4 = srv.update_node("r2", {"port": 3104})
        with patch.object(srv.audit_logger, "log", side_effect=OSError("fallback log fail")):
            res_fb = asyncio.run(
                srv._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_cancel,
                    tool_name="update_node",
                    staged_response=staged4,
                    target="r2",
                )
            )
        assert res_fb["status"] == "approval_required"
        assert res_fb["committed"] is False
