"""SPEC-12 Part B Test Suite: Axis B `elicit_write_folders` End-to-End & Security Verification."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import anyio
import mcp.types as mcp_types
import pytest
import yaml
from mcp.client.session import ClientSession
from mcp.shared.memory import create_client_server_memory_streams

import connpy.mcp_server as mcp_server_mod
from connpy.cli.ai_handler import _parse_serve_cli_args, _ServeArgumentParser
from connpy.completion import _build_tree, resolve_completion
from connpy.configfile import configfile
from connpy.core import node as connpy_node_hook
from connpy.core import nodes as connpy_nodes_hook
from connpy.mcp_core import PolicyConfig, PolicyEngine, ProposalExecutor, ProposalStore
from connpy.mcp_core.policy import InvalidConfigurationError as PolicyInvalidConfigError
from connpy.mcp_server import _CONFIGFILE_CLS, ConnpyMCPServer
from connpy.services.exceptions import InvalidConfigurationError
from connpy.services.execution_service import ExecutionService
from connpy.services.provider import ServiceProvider


@pytest.fixture(scope="module")
def shared_osk_pem() -> bytes:
    """Generate one RSA-2048 keypair per module."""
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
    node_id: str,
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
    """Build multi-folder topology matching Axis B use case (@sandbox@dish, @int@dish, @aws@dish, @ro@dish)."""
    return {
        "dish": {
            "type": "folder",
            "sandbox": {
                "type": "subfolder",
                "sb1": _node_entry("sb1", host="10.1.0.1", os_name="linux"),
            },
            "int": {
                "type": "subfolder",
                "int1": _node_entry(
                    "int1",
                    host="10.2.0.1",
                    os_name="cisco_ios",
                    password=_encrypt_with_pem(osk_pem, "IntSecret_7788"),
                ),
            },
            "aws": {
                "type": "subfolder",
                "aws1": _node_entry("aws1", host="10.3.0.1", os_name="linux"),
            },
            "ro": {
                "type": "subfolder",
                "ro1": _node_entry("ro1", host="10.4.0.1", os_name="linux"),
            },
        }
    }


def _make_axis_b_server(
    tmp_path: Path,
    osk_pem: bytes,
    *,
    connections: dict[str, Any] | None = None,
    profiles: dict[str, Any] | None = None,
    config_sec: dict[str, Any] | None = None,
    policy_overrides: dict[str, Any] | None = None,
    name: str = "axis_b",
) -> tuple[ConnpyMCPServer, str, Path, Path]:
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
        "inventory_mode": "readonly",
        "approval_mode": "cli-signed",
        "device_mode": "full",
        "allow_destructive": True,
        "allow_folder_targets": True,
        "allow_wildcards": True,
        "max_target_nodes": 10,
        "allowed_write_folders": ("@sandbox@dish",),
        "elicit_write_folders": ("@int@dish",),
        "deny_write_folders": ("@aws@dish",),
        "proposal_dir": str(prop_dir),
        "backup_dir": str(backup_dir),
        "audit_log_path": str(audit_path),
        "audit_fail_closed": True,
    }
    if policy_overrides:
        pol.update(policy_overrides)
    srv = ConnpyMCPServer(config=cfg, policy=pol)
    return srv, conf_path, audit_path, inv_dir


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
    """Minimal pexpect child double used ONLY at the core.node._connect leaf."""

    def __init__(self, output_bytes: bytes = b"output ok\nrouter#") -> None:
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
    delay_s: float = 0.0,
) -> None:
    """Intercept ONLY connpy.core.node.cls._connect at transport leaf (no Service/Config mocks)."""
    real_node_cls = connpy_node_hook.cls

    def _fake_connect(self, **_kwargs):
        if delay_s > 0.0:
            time.sleep(delay_s)
        if recorded_nodes is not None:
            recorded_nodes.append({
                "unique": self.unique,
                "host": self.host,
                "port": self.port,
                "protocol": self.protocol,
                "user": self.user,
                "config_obj": self.config,
                "config_type": type(self.config),
            })
        self.child = _DummyPexpectChild(output_bytes=output_bytes)
        return True

    monkeypatch.setattr(real_node_cls, "_connect", _fake_connect)


class TestPolicyConfigPrecedenceCliCompletionAndParity:
    def test_precedence_env_cli_completion_and_pattern_validation(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        inv_dir = _mkdir_secure(tmp_path / "pol_inv")
        cfg_def = configfile(conf=_write_inv(inv_dir, filename="def.yaml"))
        assert PolicyConfig.from_sources(config=cfg_def, trust=False).elicit_write_folders == ()
        assert PolicyConfig.from_sources(config=cfg_def, trust=True).elicit_write_folders == ()

        cfg_yaml = configfile(
            conf=_write_inv(
                inv_dir,
                filename="yaml.yaml",
                config_sec={
                    "default_context": "all",
                    "contexts": {},
                    "mcp": {"policy": {"elicit_write_folders": ["@yaml1", "@yaml2"]}},
                },
            )
        )
        assert PolicyConfig.from_sources(config=cfg_yaml).elicit_write_folders == (
            "@yaml1",
            "@yaml2",
        )

        monkeypatch.setenv("CONNPY_MCP_ELICIT_WRITE_FOLDERS", " @int@dish , , @ops@dish ")
        pol_env = PolicyConfig.from_sources(config=cfg_yaml)
        assert pol_env.elicit_write_folders == ("@int@dish", "@ops@dish")

        # CLI > Env precedence
        _ServeArgumentParser()
        _, _, _, _, cli_overrides = _parse_serve_cli_args([
            "stdio",
            "--elicit-write-folders",
            "@cli1,@cli2",
        ])
        assert cli_overrides["elicit_write_folders"] == "@cli1,@cli2"
        pol_cli = PolicyConfig.from_sources(config=cfg_yaml, policy=cli_overrides)
        assert pol_cli.elicit_write_folders == ("@cli1", "@cli2")

        # Invalid patterns -> PolicyInvalidConfigError
        with pytest.raises(PolicyInvalidConfigError):
            PolicyConfig.from_sources(config=cfg_def, policy={"elicit_write_folders": [123]})
        with pytest.raises(PolicyInvalidConfigError):
            PolicyEngine(PolicyConfig(elicit_write_folders=(123,)))  # type: ignore[arg-type]

        # Shell completion includes --elicit-write-folders and folder suggestions
        tree = _build_tree(
            nodes=["n1@int@dish"],
            folders=["@int@dish", "@sandbox@dish"],
            profiles=[],
            plugins={},
            configdir=str(inv_dir),
        )
        root_opts = resolve_completion(["ai", "--mcp", "serve", "--elicit"], tree)
        assert "--elicit-write-folders" in root_opts
        folder_opts = resolve_completion(
            ["ai", "--mcp", "serve", "--elicit-write-folders", ""], tree
        )
        assert "@int@dish" in folder_opts
        assert "@sandbox@dish" in folder_opts

    def test_policy_hash_updates_while_semantic_policy_dict_unchanged_and_axis_a_stable(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        cfg_a = PolicyConfig(inventory_mode="approval", approval_mode="cli-signed")
        cfg_b = PolicyConfig(
            inventory_mode="approval",
            approval_mode="cli-signed",
            elicit_write_folders=("@int@dish",),
        )
        assert cfg_a.semantic_policy_dict() == cfg_b.semantic_policy_dict()
        assert cfg_a.semantic_proposal_policy_hash() == cfg_b.semantic_proposal_policy_hash()
        assert PolicyEngine(cfg_a).policy_hash != PolicyEngine(cfg_b).policy_hash

        # Axis A pending proposal created before enabling elicit_write_folders approves without drift
        srv_a, conf_path, _, inv_dir = _make_axis_b_server(
            tmp_path,
            shared_osk_pem,
            connections={"r1": _node_entry("r1", host="10.0.0.1")},
            policy_overrides={
                "inventory_mode": "approval",
                "approval_mode": "cli-signed",
                "allowed_write_folders": (),
                "elicit_write_folders": (),
                "deny_write_folders": (),
            },
            name="axis_a_prop_stable",
        )
        staged = srv_a.update_node("r1", {"port": 2222})
        assert staged["status"] == "approval_required"
        pid = staged["proposal_id"]

        srv_b = ConnpyMCPServer(
            config=configfile(conf=conf_path, key=str(inv_dir / ".osk")),
            policy={
                "inventory_mode": "approval",
                "approval_mode": "cli-signed",
                "elicit_write_folders": ("@int@dish",),
                "proposal_dir": str(Path(conf_path).parent.parent / "proposals"),
                "backup_dir": str(Path(conf_path).parent.parent / "backups"),
            },
        )
        executor = ProposalExecutor(
            ProposalStore(str(Path(conf_path).parent.parent / "proposals")),
            config_path=conf_path,
            key_path=str(inv_dir / ".osk"),
            backup_dir=str(Path(conf_path).parent.parent / "backups"),
            policy_engine=srv_b.policy_engine,
            audit_logger=srv_b.audit_logger,
        )
        res = executor.approve_proposal(pid, reason="Approve after adding elicit_write_folders")
        assert res["status"] == "success"
        assert res["committed"] is True
        assert res["policy_changed_since_proposal"] is False

    def test_differential_parity_with_check_write_folder_allowed_and_precedence(self) -> None:
        configs = [
            PolicyConfig(),
            PolicyConfig(deny_write_folders=("prod",)),
            PolicyConfig(allowed_write_folders=("sandbox", "@sub@dish")),
            PolicyConfig(
                allowed_write_folders=("sandbox", ""),
                deny_write_folders=("prod", "locked@dish"),
            ),
        ]
        probes = [
            ("n1", False),
            ("n1@sandbox", False),
            ("n1@prod", False),
            ("n1@sub@dish", False),
            ("n1@locked@dish", False),
            ("n1@OTHER", False),
            ("@", False),
            ("", False),
            ("@sandbox", True),
            ("@sub@dish", True),
            ("@PROD", True),
        ]
        for cfg in configs:
            eng = PolicyEngine(cfg)
            for uid, is_folder in probes:
                for case_sens in (False, True):
                    ok_a, _ = eng.check_write_folder_allowed(
                        uid, is_folder=is_folder, case_sensitive=case_sens
                    )
                    dec_b, _ = eng.evaluate_device_write_folder(
                        uid, is_folder=is_folder, case_sensitive=case_sens
                    )
                    assert (dec_b == "allowed") is ok_a

        # Overlap precedence: deny > elicit > allow > default deny (RO)
        overlap_eng = PolicyEngine(
            PolicyConfig(
                deny_write_folders=("@int@dish", "@aws@dish"),
                elicit_write_folders=("@int@dish", "@sandbox@dish"),
                allowed_write_folders=("@int@dish", "@sandbox@dish", "@dev@dish"),
            )
        )
        assert overlap_eng.evaluate_device_write_folder("x@int@dish")[0] == "denied"
        assert overlap_eng.evaluate_device_write_folder("x@aws@dish")[0] == "denied"
        assert overlap_eng.evaluate_device_write_folder("x@sandbox@dish")[0] == "elicit_required"
        assert overlap_eng.evaluate_device_write_folder("x@dev@dish")[0] == "allowed"
        assert overlap_eng.evaluate_device_write_folder("x@other@dish")[0] == "denied"


class TestStartupWarningsAndAxisACrossAxisInteraction:
    def test_startup_warnings_and_clone_node_counterexample(
        self, tmp_path: Path, shared_osk_pem: bytes, caplog, monkeypatch
    ) -> None:
        # 1. readonly + elicit_write_folders -> trust warning YES, cross-axis warning NO
        with caplog.at_level(logging.WARNING, logger="connpy.mcp_server"):
            caplog.clear()
            srv_ro, *_ = _make_axis_b_server(
                tmp_path,
                shared_osk_pem,
                policy_overrides={"inventory_mode": "readonly", "approval_mode": "cli-signed"},
                name="warn_ro",
            )
            msgs = [r.message for r in caplog.records if r.levelno == logging.WARNING]
            assert any("elicit_write_folders" in m and "cli-signed" in m for m in msgs)
            assert not any("Cross-axis trust interaction" in m for m in msgs)
            assert srv_ro.get_active_context()["elicit_write_folders"] == ["@int@dish"]

        # 2. approval_mode='hybrid' + non-readonly + both allowed & elicit -> all 3 warnings
        conns = _default_folder_connections(shared_osk_pem)
        with caplog.at_level(logging.WARNING, logger="connpy.mcp_server"):
            caplog.clear()
            srv_cross, *_ = _make_axis_b_server(
                tmp_path,
                shared_osk_pem,
                connections=conns,
                policy_overrides={"inventory_mode": "readwrite", "approval_mode": "hybrid"},
                name="warn_cross",
            )
            msgs_c = [r.message for r in caplog.records if r.levelno == logging.WARNING]
            assert any("elicit_write_folders" in m for m in msgs_c)
            assert any("Cross-axis trust interaction" in m for m in msgs_c)

        # 3. Deterministic counterexample: clone int1@int@dish -> cloned@sandbox@dish then L1 direct!
        clone_res = srv_cross.clone_node("int1@int@dish", "cloned@sandbox@dish")
        assert clone_res["status"] == "success"
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)

        async def _run_cloned(session: ClientSession):
            return _parse_tool_json(
                await session.call_tool(
                    "run_commands",
                    {"nodes_filter": "cloned@sandbox@dish", "commands": ["configure terminal"]},
                )
            )

        exec_res = asyncio.run(_with_wire_session(srv_cross, _run_cloned))
        assert exec_res["status"] == "success"
        assert len(recorded) == 1
        assert recorded[0]["host"] == "10.2.0.1"


class TestObservabilityExplainAndValidatePlaybook:
    def test_explain_policy_and_validate_playbook_reachability_and_precedence(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, *_ = _make_axis_b_server(tmp_path, shared_osk_pem, name="obs_matrix")

        # 1. explain_policy: L1 in @int@dish -> elicit_required, allowed=False, requires_elicitation=True
        exp_elicit = srv.explain_policy("int1@int@dish", ["configure terminal"])
        assert exp_elicit["status"] == "success"
        assert exp_elicit["decision"] == "elicit_required"
        assert exp_elicit["requires_elicitation"] is True
        assert exp_elicit["allowed"] is False
        assert exp_elicit["evaluations"][0]["decision"] == "elicit_required"
        assert exp_elicit["evaluations"][0]["requires_elicitation"] is True

        # 2. explain_policy: L0 in @int@dish and @ro@dish -> allowed (ZERO elicit!)
        for nid, l0_cmd in (
            ("int1@int@dish", "show version"),
            ("ro1@ro@dish", "uname -a"),
        ):
            exp_l0 = srv.explain_policy(nid, [l0_cmd])
            assert exp_l0["decision"] == "allowed"
            assert exp_l0["requires_elicitation"] is False
            assert exp_l0["allowed"] is True

        # 3. explain_policy mixed targets: @sandbox + @int -> elicit_required; @int + @aws -> denied
        exp_mix = srv.explain_policy(["sb1@sandbox@dish", "int1@int@dish"], ["configure terminal"])
        assert exp_mix["decision"] == "elicit_required"
        assert exp_mix["requires_elicitation"] is True
        assert exp_mix["allowed"] is False

        exp_deny = srv.explain_policy(["int1@int@dish", "aws1@aws@dish"], ["configure terminal"])
        assert exp_deny["decision"] == "denied"
        assert exp_deny["requires_elicitation"] is False
        assert exp_deny["allowed"] is False

        # 4. validate_playbook: L1 in @int@dish -> valid=True, decision='elicit_required'
        pb_elicit = yaml.safe_dump({
            "tasks": [
                {
                    "name": "cfg_int",
                    "action": "run",
                    "nodes": "int1@int@dish",
                    "commands": ["configure terminal"],
                    "output": "stdout",
                }
            ]
        })
        vp_el = srv.validate_playbook(pb_elicit)
        assert vp_el["valid"] is True
        assert vp_el["decision"] == "elicit_required"
        assert vp_el["requires_elicitation"] is True
        assert vp_el["task_evaluations"][0]["decision"] == "elicit_required"
        assert vp_el["task_evaluations"][0]["requires_elicitation"] is True

        # 5. validate_playbook: L0 in @int@dish -> valid=True, decision='allowed'
        pb_l0 = yaml.safe_dump({
            "tasks": [
                {
                    "name": "show_int",
                    "action": "run",
                    "nodes": "int1@int@dish",
                    "commands": ["show version"],
                    "output": "stdout",
                }
            ]
        })
        vp_l0 = srv.validate_playbook(pb_l0)
        assert vp_l0["valid"] is True
        assert vp_l0["decision"] == "allowed"
        assert vp_l0["requires_elicitation"] is False

        # 6. validate_playbook precedence denied > error > elicit_required > allowed
        pb_err_el = yaml.safe_dump({
            "tasks": [
                {
                    "name": "t1",
                    "action": "run",
                    "nodes": "int1@int@dish",
                    "commands": ["configure terminal"],
                    "output": "stdout",
                },
                {
                    "name": "t2",
                    "action": "run",
                    "nodes": "nonexistent@int@dish",
                    "commands": ["show version"],
                    "output": "stdout",
                },
            ]
        })
        assert srv.validate_playbook(pb_err_el)["decision"] == "error"

        pb_deny_wins = yaml.safe_dump({
            "tasks": [
                {
                    "name": "t1",
                    "action": "run",
                    "nodes": "int1@int@dish",
                    "commands": ["configure terminal"],
                    "output": "stdout",
                },
                {
                    "name": "t2",
                    "action": "run",
                    "nodes": "nonexistent@int@dish",
                    "commands": ["show version"],
                    "output": "stdout",
                },
                {
                    "name": "t3",
                    "action": "run",
                    "nodes": "aws1@aws@dish",
                    "commands": ["configure terminal"],
                    "output": "stdout",
                },
            ]
        })
        vp_deny = srv.validate_playbook(pb_deny_wins)
        assert vp_deny["decision"] == "denied"
        assert vp_deny["valid"] is False
        assert vp_deny["requires_elicitation"] is False


class TestRealExecutionAndBranch2ClassHookNodes:
    def test_real_branch2_classhook_nodes_all_three_tools_and_clone_equivalence(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        srv, _, audit_path, _ = _make_axis_b_server(
            tmp_path,
            shared_osk_pem,
            policy_overrides={
                "inventory_mode": "readonly",
                "approval_mode": "cli-signed",
                "device_mode": "full",
                "allow_destructive": True,
            },
            name="real_branch2",
        )
        # Verify real production classes (zero mocks) on snap2
        snap_pre = srv.reloader.current_snapshot
        assert type(snap_pre.config) is _CONFIGFILE_CLS
        assert type(snap_pre.services) is ServiceProvider
        assert type(snap_pre.services.execution) is ExecutionService
        assert isinstance(connpy_nodes_hook.cls, type)

        # Clone equivalence & independent lock test
        verified = srv._materialize_verified_execution_snap(snap_pre)
        assert verified.config is not snap_pre.config
        assert verified.config._mutation_lock is not snap_pre.config._mutation_lock
        assert type(verified.config) is _CONFIGFILE_CLS
        assert type(verified.services.execution) is ExecutionService
        assert verified.services.execution.config is verified.config
        fp_snap2 = srv._compute_target_exec_fingerprint(
            snap_pre, "int1@int@dish", snap_pre.services.nodes.resolve_public_node_metadata("int1@int@dish")
        )
        fp_ver = srv._compute_target_exec_fingerprint(
            verified, "int1@int@dish", verified.services.nodes.resolve_public_node_metadata("int1@int@dish")
        )
        assert fp_snap2 == fp_ver

        # Spy live orig_exec to ensure it is NEVER invoked during elicited execution
        orig_exec = snap_pre.services._execution
        live_run_calls = 0
        orig_cls_run = ExecutionService.run_commands

        def _spy_exec_run(self_exec, *a, **kw):
            nonlocal live_run_calls
            if self_exec is orig_exec:
                live_run_calls += 1
            return orig_cls_run(self_exec, *a, **kw)

        monkeypatch.setattr(ExecutionService, "run_commands", _spy_exec_run)

        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)

        prompts: list[str] = []

        async def _accept_cb(_c, params):
            prompts.append(params.message)
            return mcp_types.ElicitResult(action="accept", content={"reason": "CHG-555"})

        async def _run_all(session: ClientSession):
            r_run = _parse_tool_json(
                await session.call_tool(
                    "run_commands",
                    {"nodes_filter": "int1@int@dish", "commands": ["configure terminal"]},
                )
            )
            r_test = _parse_tool_json(
                await session.call_tool(
                    "test_commands",
                    {
                        "nodes_filter": "int1@int@dish",
                        "commands": ["configure terminal"],
                        "expected": ["MATCHED_OUT"],
                    },
                )
            )
            pb = yaml.safe_dump({
                "tasks": [
                    {
                        "name": "cfg_step",
                        "action": "run",
                        "nodes": "int1@int@dish",
                        "commands": ["configure terminal"],
                        "output": "stdout",
                    },
                    {
                        "name": "chk_step",
                        "action": "test",
                        "nodes": "sb1@sandbox@dish",
                        "commands": ["uname -a"],
                        "expected": ["MATCHED_OUT"],
                        "output": "stdout",
                    },
                ]
            })
            r_pb = _parse_tool_json(
                await session.call_tool("run_playbook", {"playbook_yaml": pb})
            )
            return r_run, r_test, r_pb

        r_run, r_test, r_pb = asyncio.run(
            _with_wire_session(srv, _run_all, elicitation_callback=_accept_cb)
        )
        assert r_run["status"] == "success" and r_run["elicitation_approved"] is True
        assert r_test["status"] == "success" and r_test["elicitation_approved"] is True
        assert r_pb["status"] == "success" and r_pb["elicitation_approved"] is True
        assert len(prompts) == 3
        assert len(recorded) == 4
        assert live_run_calls == 0
        # Every execution used an isolated cloned configfile, NEVER live snap_pre.config
        assert all(rec["config_obj"] is not snap_pre.config for rec in recorded)
        assert all(rec["config_type"] is _CONFIGFILE_CLS for rec in recorded)
        assert "IntSecret_7788" not in "\n".join(prompts)

        recs = _read_audit_records(audit_path)
        wa = [r for r in recs if r.get("event_type") == "device_elicitation_approved"]
        assert len(wa) == 3
        assert all(r.get("decided_by") == "mcp-elicitation" for r in wa)

    def test_folder_matrix_tier_limits_no_cap_and_sync_calls_fail_closed(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)

        # 1. device_mode='readonly' denies L1 in elicit_write_folders BEFORE prompting
        srv_ro, *_ = _make_axis_b_server(
            tmp_path,
            shared_osk_pem,
            policy_overrides={"device_mode": "readonly"},
            name="dev_ro",
        )
        prompts: list[str] = []

        async def _cb(_c, params):
            prompts.append(params.message)
            return mcp_types.ElicitResult(action="accept", content={})

        async def _run_dev_ro(session: ClientSession):
            r1 = _parse_tool_json(
                await session.call_tool(
                    "run_commands", {"nodes_filter": "int1@int@dish", "commands": ["configure terminal"]}
                )
            )
            r0 = _parse_tool_json(
                await session.call_tool(
                    "run_commands", {"nodes_filter": "int1@int@dish", "commands": ["show version"]}
                )
            )
            return r1, r0

        r1_ro, r0_ro = asyncio.run(
            _with_wire_session(srv_ro, _run_dev_ro, elicitation_callback=_cb)
        )
        assert r1_ro["status"] == "denied"
        assert prompts == []
        assert r0_ro["status"] == "success"
        assert len(recorded) == 1

        # 2. device_mode='configure' (allow_destructive=False) denies L2 BEFORE prompting
        srv_cfg, *_ = _make_axis_b_server(
            tmp_path,
            shared_osk_pem,
            policy_overrides={"device_mode": "configure", "allow_destructive": False},
            name="dev_cfg",
        )
        recorded.clear()

        async def _run_l2(session: ClientSession):
            return _parse_tool_json(
                await session.call_tool(
                    "run_commands", {"nodes_filter": "int1@int@dish", "commands": ["reload"]}
                )
            )

        assert asyncio.run(_with_wire_session(srv_cfg, _run_l2, elicitation_callback=_cb))["status"] == "denied"
        assert prompts == []
        assert recorded == []

        # 3. Full matrix: @sandbox direct, @aws denied, @ro denied, @int L0 direct, no-cap & sync fail-closed
        srv, *_ = _make_axis_b_server(tmp_path, shared_osk_pem, name="matrix_full")
        recorded.clear()

        async def _run_matrix(session: ClientSession):
            sb = _parse_tool_json(
                await session.call_tool(
                    "run_commands", {"nodes_filter": "sb1@sandbox@dish", "commands": ["configure terminal"]}
                )
            )
            aws = _parse_tool_json(
                await session.call_tool(
                    "run_commands", {"nodes_filter": "aws1@aws@dish", "commands": ["configure terminal"]}
                )
            )
            ro = _parse_tool_json(
                await session.call_tool(
                    "run_commands", {"nodes_filter": "ro1@ro@dish", "commands": ["configure terminal"]}
                )
            )
            l0_aws = _parse_tool_json(
                await session.call_tool(
                    "run_commands", {"nodes_filter": "aws1@aws@dish", "commands": ["uname -a"]}
                )
            )
            l0_ro = _parse_tool_json(
                await session.call_tool(
                    "run_commands", {"nodes_filter": "ro1@ro@dish", "commands": ["uname -a"]}
                )
            )
            return sb, aws, ro, l0_aws, l0_ro

        sb, aws, ro, l0_aws, l0_ro = asyncio.run(_with_wire_session(srv, _run_matrix))
        assert sb["status"] == "success"
        assert aws["status"] == "denied"
        assert ro["status"] == "denied"
        assert l0_aws["status"] == "success"
        assert l0_ro["status"] == "success"
        assert len(recorded) == 3

        # 4. No-capability wire client fails closed across ALL 3 tools on @int@dish L1
        async def _run_nocap(session: ClientSession):
            c1 = _parse_tool_json(
                await session.call_tool(
                    "run_commands", {"nodes_filter": "int1@int@dish", "commands": ["configure terminal"]}
                )
            )
            c2 = _parse_tool_json(
                await session.call_tool(
                    "test_commands",
                    {"nodes_filter": "int1@int@dish", "commands": ["configure terminal"], "expected": ["ok"]},
                )
            )
            pb = yaml.safe_dump({
                "tasks": [{"name": "t", "action": "run", "nodes": "int1@int@dish", "commands": ["configure terminal"], "output": "stdout"}]
            })
            c3 = _parse_tool_json(await session.call_tool("run_playbook", {"playbook_yaml": pb}))
            return c1, c2, c3

        recorded.clear()
        c1, c2, c3 = asyncio.run(_with_wire_session(srv, _run_nocap))
        assert c1["status"] == "denied" and c2["status"] == "denied" and c3["status"] == "denied"
        assert recorded == []

        # 5. Direct sync calls fail closed ZERO SSH
        assert srv.run_commands("int1@int@dish", ["configure terminal"])["status"] == "denied"
        assert srv.test_commands("int1@int@dish", ["configure terminal"], expected=["ok"])["status"] == "denied"
        assert srv.run_playbook(
            yaml.safe_dump({
                "tasks": [{"name": "t", "action": "run", "nodes": "int1@int@dish", "commands": ["configure terminal"], "output": "stdout"}]
            })
        )["status"] == "denied"
        assert recorded == []

        # 6. Decline / Cancel on wire -> ZERO SSH
        for action in ("decline", "cancel"):
            async def _dec_cb(_c, _p, act=action):
                return mcp_types.ElicitResult(action=act, content=None)

            async def _run_int(session: ClientSession):
                return _parse_tool_json(
                    await session.call_tool(
                        "run_commands", {"nodes_filter": "int1@int@dish", "commands": ["configure terminal"]}
                    )
                )

            assert asyncio.run(_with_wire_session(srv, _run_int, elicitation_callback=_dec_cb))["status"] == "denied"
        assert recorded == []


class TestWysiWysHardeningAndRemoteBranch3FailClosed:
    def test_wysiwys_ctrl_bidi_rejection_spoof_quoting_and_reason_sanitization(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        srv, _, audit_path, _ = _make_axis_b_server(
            tmp_path,
            shared_osk_pem,
            connections={
                "dish": {
                    "type": "folder",
                    "int": {
                        "type": "subfolder",
                        "int1": _node_entry("int1", host="10.2.0.1", os_name="cisco_ios", password=_encrypt_with_pem(shared_osk_pem, "SecWysi_9191")),
                        "bad_host": _node_entry("bad_host", host="10.2.0.2", os_name="cisco_ios", options="-p 22"),
                    },
                    "sandbox": {"type": "subfolder", "sb1": _node_entry("sb1", host="10.1.0.1", os_name="cisco_ios")},
                }
            },
            name="wysiwys_hard",
        )
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)
        prompts: list[str] = []

        dirty_reason = "ok\x1b[31m\u202e\npassword=DirtyReason_33 " + ("a" * 450)

        async def _cb(_c, params):
            prompts.append(params.message)
            return mcp_types.ElicitResult(
                action="accept",
                content={"reason": dirty_reason},
            )

        # Ctrl/BiDi inside cmd, expected, and task name -> rejected BEFORE eliciting, ZERO SSH
        async def _run_bad_ctrls(session: ClientSession):
            r_cmd = _parse_tool_json(
                await session.call_tool(
                    "run_commands",
                    {"nodes_filter": "int1@int@dish", "commands": ["configure terminal\n[DIRECT ALLOW]"]},
                )
            )
            r_exp = _parse_tool_json(
                await session.call_tool(
                    "test_commands",
                    {
                        "nodes_filter": "int1@int@dish",
                        "commands": ["configure terminal"],
                        "expected": ["ok\u202espoof"],
                    },
                )
            )
            pb_bidi = yaml.safe_dump({
                "tasks": [
                    {
                        "name": "bad\rtask",
                        "action": "run",
                        "nodes": "int1@int@dish",
                        "commands": ["configure terminal"],
                        "output": "stdout",
                    }
                ]
            })
            r_pb = _parse_tool_json(await session.call_tool("run_playbook", {"playbook_yaml": pb_bidi}))
            return r_cmd, r_exp, r_pb

        r_cmd, r_exp, r_pb = asyncio.run(
            _with_wire_session(srv, _run_bad_ctrls, elicitation_callback=_cb)
        )
        assert r_cmd["status"] == "denied"
        assert r_exp["status"] == "denied"
        assert r_pb["status"] == "denied"
        assert prompts == [] and recorded == []

        # UI spoof tokens on same line are repr-quoted, mixed targets/tiers labeled, secrets redacted, cap enforced
        async def _run_spoof_mixed(session: ClientSession):
            return _parse_tool_json(
                await session.call_tool(
                    "run_commands",
                    {
                        "nodes_filter": "sb1@sandbox@dish|int1@int@dish",
                        "commands": [
                            "configure terminal",
                            "show version",
                            "reload",
                            "hostname DIRECT_SPOOF [DIRECT ALLOW]",
                        ],
                    },
                )
            )

        res_ok = asyncio.run(_with_wire_session(srv, _run_spoof_mixed, elicitation_callback=_cb))
        assert res_ok["status"] == "success"
        p_txt = prompts[0]
        assert "**Scope:** `[REQUIRES ELICITATION]`" in p_txt
        assert "**Scope:** `[DIRECT ALLOW]`" in p_txt
        assert "\nhostname DIRECT_SPOOF [DIRECT ALLOW]\n" in p_txt
        assert "⚠️ **L2_DESTRUCTIVE WARNING**" in p_txt
        assert "SecWysi_9191" not in p_txt
        assert len(res_ok["decision_reason"]) <= 500
        assert "DirtyReason_33" not in res_ok["decision_reason"]
        assert len(srv._sanitize_operator_reason("x\x1b" * 200, default="d")) <= 500
        audit_rows = _read_audit_records(audit_path)
        assert not any("DirtyReason_33" in json.dumps(r) for r in audit_rows)

        # Prompt overflow (> 36_864) -> fail closed ZERO SSH
        huge_msg = srv._build_device_elicitation_message(
            tool_name="run_commands",
            snap=srv.reloader.current_snapshot,
            task_entries=[{
                "task_name": "run_commands",
                "action": "run",
                "commands": ["c" * 37_000],
                "expected": [],
                "target_details": [],
            }],
        )
        assert huge_msg is None

        # Control / DEL / C1 / BiDi characters in inventory fields -> fail closed None
        for bad_field, bad_val in (
            ("node", "n1\u202e@int@dish"),
            ("host", "10.0.0.1\nspoof"),
            ("user", "adm\x80in"),
            ("jumphost", "bastion\x1b[31m"),
        ):
            td_bad = {
                "node": "n1@int@dish",
                "host": "10.0.0.1",
                "port": "22",
                "protocol": "ssh",
                "user": "admin",
                "jumphost": "",
                "os": "cisco_ios",
                "scope_tag": "[REQUIRES ELICITATION]",
                "max_tier": "L1_CONFIGURE",
                "has_l2": False,
                bad_field: bad_val,
            }
            assert (
                srv._build_device_elicitation_message(
                    tool_name="run_commands",
                    snap=srv.reloader.current_snapshot,
                    task_entries=[{
                        "task_name": "run_commands",
                        "action": "run",
                        "commands": ["configure terminal"],
                        "expected": [],
                        "target_details": [td_bad],
                    }],
                )
                is None
            )

    def test_remote_mode_and_branch3_mocks_fail_closed_zero_ssh(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        srv, *_ = _make_axis_b_server(tmp_path, shared_osk_pem, name="branch3_mocks")
        snap2 = srv.reloader.current_snapshot

        # Branch 1: remote mode -> PermissionError & Pre-Elicit denied
        remote_svcs = SimpleNamespace(
            mode="remote",
            nodes=snap2.services.nodes,
            execution=snap2.services.execution,
        )
        remote_snap = mcp_server_mod.InventorySnapshot(
            config=snap2.config,
            services=remote_svcs,
            inventory_hash=snap2.inventory_hash,
            inventory_hash_source=snap2.inventory_hash_source,
            loaded_at=snap2.loaded_at,
            revision=snap2.revision,
        )
        with pytest.raises(PermissionError, match="remote mode"):
            srv._materialize_verified_execution_snap(remote_snap)

        # Branch 3 counterexamples -> ALL raise InvalidConfigurationError & NEVER call live execution/Nodes
        mock_live_exec = MagicMock()

        class _CfgSub(_CONFIGFILE_CLS):
            pass

        class _SvcSub(ExecutionService):
            pass

        # 3a: MagicMock(spec=configfile.cls)
        with pytest.raises(InvalidConfigurationError):
            srv._materialize_verified_execution_snap(
                mcp_server_mod.InventorySnapshot(
                    config=MagicMock(spec=_CONFIGFILE_CLS),
                    services=snap2.services,
                    inventory_hash=snap2.inventory_hash,
                    inventory_hash_source=snap2.inventory_hash_source,
                    loaded_at=snap2.loaded_at,
                    revision=snap2.revision,
                )
            )
        # 3b: config subclass
        sub_cfg = object.__new__(_CfgSub)
        sub_cfg.__dict__.update(snap2.config.__dict__)
        with pytest.raises(InvalidConfigurationError):
            srv._materialize_verified_execution_snap(
                mcp_server_mod.InventorySnapshot(
                    config=sub_cfg,
                    services=snap2.services,
                    inventory_hash=snap2.inventory_hash,
                    inventory_hash_source=snap2.inventory_hash_source,
                    loaded_at=snap2.loaded_at,
                    revision=snap2.revision,
                )
            )
        # 3c: Patched instance run_commands on snap2.services.execution -> end-to-end status='error', ZERO SSH
        orig_nodes_cls = connpy_nodes_hook.cls
        monkeypatch.setattr(
            orig_nodes_cls,
            "__init__",
            lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("Nodes should not run")),
        )
        with patch.object(snap2.services.execution, "run_commands", mock_live_exec.run_commands):
            async def _acc_cb(_c, _p):
                return mcp_types.ElicitResult(action="accept", content={})

            async def _run(session: ClientSession):
                return _parse_tool_json(
                    await session.call_tool(
                        "run_commands",
                        {"nodes_filter": "int1@int@dish", "commands": ["configure terminal"]},
                    )
                )

            out = asyncio.run(_with_wire_session(srv, _run, elicitation_callback=_acc_cb))
        assert out["status"] == "error"
        assert out["results"] == []
        assert out["elicitation_approved"] is True
        assert mock_live_exec.run_commands.call_count == 0

        # 3d: ExecutionService subclass
        svcs_sub = ServiceProvider(snap2.config, mode="local", enforce_context=True)
        svcs_sub.execution = _SvcSub(config=snap2.config)
        with pytest.raises(InvalidConfigurationError):
            srv._materialize_verified_execution_snap(
                mcp_server_mod.InventorySnapshot(
                    config=snap2.config,
                    services=svcs_sub,
                    inventory_hash=snap2.inventory_hash,
                    inventory_hash_source=snap2.inventory_hash_source,
                    loaded_at=snap2.loaded_at,
                    revision=snap2.revision,
                )
            )


class TestAntiToctouHmacAuditConcurrencyAndCancellation:
    def test_anti_toctou_mutations_single_use_and_hmac_zero_leakage(
        self, tmp_path: Path, shared_osk_pem: bytes, caplog, monkeypatch
    ) -> None:
        conns = _default_folder_connections(shared_osk_pem)
        conns["dish"]["int"]["int_prof"] = _node_entry(
            "int_prof",
            host="10.2.0.50",
            user="@prof_cred",
            password="@prof_cred",
            os_name="cisco_ios",
        )
        profiles = {"prof_cred": {"user": "padmin", "password": _encrypt_with_pem(shared_osk_pem, "ProfSec_1")}}
        srv, conf_path, audit_path, _ = _make_axis_b_server(
            tmp_path,
            shared_osk_pem,
            connections=conns,
            profiles=profiles,
            name="toctou_suite",
        )
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)

        def _mutate_disk(mutator_fn):
            data = yaml.safe_load(Path(conf_path).read_text(encoding="utf-8"))
            mutator_fn(data)
            Path(conf_path).write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")

        # 1. Port mutation during elicitation -> status='denied', ZERO SSH
        def _mut_port(d):
            d["connections"]["dish"]["int"]["int1"]["port"] = 2299

        # 2. Password mutation in profile during elicitation -> status='denied', ZERO SSH
        def _mut_prof(d):
            d["profiles"]["prof_cred"]["password"] = _encrypt_with_pem(shared_osk_pem, "ProfSec_MUTATED")

        # 3. Decision flip (@int -> @sandbox by moving int1 into sandbox!) -> status='denied', ZERO SSH
        def _mut_folder_flip(d):
            d["connections"]["dish"]["sandbox"]["int1"] = d["connections"]["dish"]["int"].pop("int1")

        # Restore between mutations cleanly using backup content
        orig_yaml = Path(conf_path).read_text(encoding="utf-8")
        for target_node, mut in (
            ("int1@int@dish", _mut_port),
            ("int_prof@int@dish", _mut_prof),
            ("int1@int@dish", _mut_folder_flip),
        ):
            Path(conf_path).write_text(orig_yaml, encoding="utf-8")
            srv.reloader.reload_inventory(force=True)

            async def _mutating_cb(_c, _p, fn=mut):
                _mutate_disk(fn)
                srv.reloader.reload_inventory(force=True)
                return mcp_types.ElicitResult(action="accept", content={"reason": "apply"})

            async def _run_mut(session: ClientSession, tn=target_node):
                return _parse_tool_json(
                    await session.call_tool(
                        "run_commands", {"nodes_filter": tn, "commands": ["configure terminal"]}
                    )
                )

            with caplog.at_level(logging.DEBUG):
                caplog.clear()
                res = asyncio.run(
                    _with_wire_session(srv, _run_mut, elicitation_callback=_mutating_cb)
                )
            assert res["status"] == "denied"
            assert "Anti-TOCTOU" in res["error"]
            assert recorded == []
            # Keyed HMAC / internal fingerprint never leaks into payload, logs, or audit
            dump_res = json.dumps(res)
            audit_txt = audit_path.read_text(encoding="utf-8")
            assert "_FINGERPRINT_HMAC_KEY" not in dump_res and "_FINGERPRINT_HMAC_KEY" not in audit_txt

        # Restore pristine YAML & test single-use approval replay guard
        Path(conf_path).write_text(orig_yaml, encoding="utf-8")
        srv.reloader.reload_inventory(force=True)
        snap1 = srv.reloader.current_snapshot
        meta1 = snap1.services.nodes.resolve_public_node_metadata("int1@int@dish")
        fp1 = srv._compute_target_exec_fingerprint(snap1, "int1@int@dish", meta1)
        state = {"consumed": False, "lock": threading.Lock()}
        binding = {
            "task_name": "run_commands",
            "action": "run",
            "raw_nodes": "int1@int@dish",
            "task_decision_status": "elicit_required",
            "resolved": ("int1@int@dish",),
            "scope_tags": {"int1@int@dish": "[REQUIRES ELICITATION]"},
            "commands": ("configure terminal",),
            "expected": (),
            "tiers": {"int1@int@dish": [["configure terminal", "L1_CONFIGURE"]]},
            "fingerprints": {"int1@int@dish": fp1},
        }
        binding["binding_hmac"] = srv._compute_snap1_binding_hmac(binding)
        kw = {
            "tool_name": "run_commands",
            "audit_event_type": "exec",
            "snap1": snap1,
            "snap1_bindings": [binding],
            "snap1_host_keys": {("10.2.0.1", "22")},
            "all_resolved": ["int1@int@dish"],
            "all_commands": ["configure terminal"],
            "all_known_secrets": {"IntSecret_7788"},
            "clean_reason": "Single use",
            "approval_state": state,
            "parallel": True,
            "timeout": 30,
            "t0": time.monotonic(),
        }
        first = srv._verify_and_execute_locked(**kw)
        second = srv._verify_and_execute_locked(**kw)
        assert first["status"] == "success"
        assert second["status"] == "denied"
        assert "already been consumed" in second["error"]

    def test_audit_fail_closed_busy_liveness_lock_stress_and_cancellation(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        srv, _, _, _ = _make_axis_b_server(tmp_path, shared_osk_pem, name="conc_stress")
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)

        # 1. audit_fail_closed: write-ahead audit fails -> status='error', ZERO SSH; decline stays 'denied'
        orig_log = srv.audit_logger.log

        def _fail_wa(*a, **kw):
            if kw.get("event_type") == "device_elicitation_approved":
                raise OSError("wa disk error")
            return orig_log(*a, **kw)

        async def _acc_cb(_c, _p):
            return mcp_types.ElicitResult(action="accept", content={})

        async def _run_one(session: ClientSession):
            return _parse_tool_json(
                await session.call_tool(
                    "run_commands", {"nodes_filter": "int1@int@dish", "commands": ["configure terminal"]}
                )
            )

        with patch.object(srv.audit_logger, "log", side_effect=_fail_wa):
            res_wa = asyncio.run(_with_wire_session(srv, _run_one, elicitation_callback=_acc_cb))
        assert res_wa["status"] == "error"
        assert recorded == []

        with patch.object(srv.audit_logger, "log", side_effect=OSError("decline disk fail")):
            async def _dec_cb(_c, _p):
                return mcp_types.ElicitResult(action="decline", content=None)

            res_dec = asyncio.run(_with_wire_session(srv, _run_one, elicitation_callback=_dec_cb))
        assert res_dec["status"] == "denied" and recorded == []

        # 2. elicitation_busy intentional reject-busy + liveness recovery after slot released
        async def _busy_and_liveness():
            inside = asyncio.Event()
            release = asyncio.Event()

            async def _hold_elicit(**_kw):
                inside.set()
                await asyncio.wait_for(release.wait(), timeout=5.0)
                return SimpleNamespace(action="cancel", data=None)

            async def _fast_elicit(**_kw):
                return SimpleNamespace(action="accept", data=mcp_server_mod._ProposalElicitationForm(reason="ok"))

            sess = SimpleNamespace(
                can_send_request=True,
                client_params=SimpleNamespace(
                    capabilities=SimpleNamespace(elicitation=SimpleNamespace(form=object(), url=None))
                ),
            )
            ctx1 = SimpleNamespace(session=sess, elicit=_hold_elicit)
            ctx2 = SimpleNamespace(session=sess, elicit=_fast_elicit)
            t1 = asyncio.create_task(
                srv._authorize_and_elicit_device_execution(
                    ctx=ctx1,
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=["configure terminal"],
                )
            )
            await asyncio.wait_for(inside.wait(), timeout=5.0)
            r_busy = await srv._authorize_and_elicit_device_execution(
                ctx=ctx2,
                tool_name="run_commands",
                nodes_filter="int1@int@dish",
                commands=["configure terminal"],
            )
            assert r_busy["status"] == "denied"
            assert r_busy.get("elicitation_busy") is True
            release.set()
            await asyncio.wait_for(t1, timeout=5.0)
            # Liveness: slot is now free -> subsequent request succeeds
            r_after = await srv._authorize_and_elicit_device_execution(
                ctx=ctx2,
                tool_name="run_commands",
                nodes_filter="int1@int@dish",
                commands=["configure terminal"],
            )
            assert r_after["status"] == "success"

        asyncio.run(_busy_and_liveness())

        # 3. HostBusyError & _ensure_fresh_inventory error -> status='error', ZERO SSH
        recorded.clear()
        with patch.object(srv.host_locker, "acquire", side_effect=mcp_server_mod.HostBusyError("busy")):
            res_hb = asyncio.run(_with_wire_session(srv, _run_one, elicitation_callback=_acc_cb))
        assert res_hb["status"] == "error" and recorded == []

        orig_ensure = srv._ensure_fresh_inventory
        calls_ef = 0

        def _fail_second(**kw):
            nonlocal calls_ef
            calls_ef += 1
            if calls_ef >= 2 and kw.get("allow_busy_fallback") is False:
                raise OSError("reload IO failure")
            return orig_ensure(**kw)

        with patch.object(srv, "_ensure_fresh_inventory", side_effect=_fail_second):
            res_rf = asyncio.run(_with_wire_session(srv, _run_one, elicitation_callback=_acc_cb))
        assert res_rf["status"] == "error" and recorded == []

        # 4. Multi-threaded reloader.reload_inventory + host_locker stress test -> zero deadlocks
        errors_mt: list[Exception] = []

        def _worker_reload():
            try:
                for _ in range(15):
                    srv.reloader.reload_inventory(force=True)
            except Exception as exc:  # noqa: BLE001
                errors_mt.append(exc)

        def _worker_exec():
            try:
                for _ in range(10):
                    srv.run_commands("sb1@sandbox@dish", ["show version"])
            except Exception as exc:  # noqa: BLE001
                errors_mt.append(exc)

        pool = ThreadPoolExecutor(max_workers=4)
        pool_ok = False
        try:
            futs = [pool.submit(_worker_reload), pool.submit(_worker_exec), pool.submit(_worker_exec)]
            for f in futs:
                f.result(timeout=15)
            pool_ok = True
        finally:
            pool.shutdown(wait=pool_ok, cancel_futures=True)
        assert not errors_mt

        # 5. External CancelledError during shielded to_thread completes cleanly without lock leak
        async def _shield_cancel():
            entered_leaf = threading.Event()
            orig_fake_conn = connpy_node_hook.cls._connect

            def _slow_connect(self_n, **kw):
                entered_leaf.set()
                time.sleep(0.08)
                return orig_fake_conn(self_n, **kw)

            sess = SimpleNamespace(
                can_send_request=True,
                client_params=SimpleNamespace(
                    capabilities=SimpleNamespace(elicitation=SimpleNamespace(form=object(), url=None))
                ),
            )
            ctx_ok = SimpleNamespace(
                session=sess,
                elicit=lambda **_kw: asyncio.sleep(
                    0, result=SimpleNamespace(action="accept", data=mcp_server_mod._ProposalElicitationForm(reason="bg"))
                ),
            )
            with patch.object(connpy_node_hook.cls, "_connect", _slow_connect):
                task = asyncio.create_task(
                    srv._authorize_and_elicit_device_execution(
                        ctx=ctx_ok,
                        tool_name="run_commands",
                        nodes_filter="int1@int@dish",
                        commands=["configure terminal"],
                    )
                )
                deadline = time.monotonic() + 5.0
                while not entered_leaf.is_set():
                    if task.done():
                        raise AssertionError(f"Task exited before _slow_connect: {task.result()}")
                    if time.monotonic() > deadline:
                        raise AssertionError("Timed out waiting for _slow_connect entry")
                    await asyncio.sleep(0.005)
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
                # Wait briefly for shielded background task to settle and release host locks
                for _ in range(40):
                    with srv._background_tasks_lock:
                        if not srv._background_tasks:
                            break
                    await asyncio.sleep(0.02)
                with srv._background_tasks_lock:
                    assert not srv._background_tasks

        asyncio.run(_shield_cancel())


class TestInteractiveConfirmMcpSpec42:
    """SPEC-42: 0 ms Pre-Flight, WYSIWYS Auto-confirm section, playbook halt, allow_dict_items & SEP-2322 Round-2 anti-TOCTOU."""

    def test_preflight_zero_ms_wysiwys_round1_audit_and_explain_policy(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        conns = {
            "dish": {
                "type": "folder",
                "int": {
                    "type": "subfolder",
                    "vsr1": _node_entry(
                        "vsr1",
                        host="10.2.0.10",
                        os_name="6wind",
                        password=_encrypt_with_pem(shared_osk_pem, "VsrSecret_42"),
                    ),
                },
            }
        }
        srv, _, audit_path, _ = _make_axis_b_server(
            tmp_path,
            shared_osk_pem,
            connections=conns,
            policy_overrides={"device_mode": "configure", "allow_destructive": False},
            name="spec42_r1",
        )
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)
        prompts_seen: list[str] = []

        # explain_policy surfaces interactive_rule & requires_confirm
        exp_no = srv.explain_policy("vsr1@int@dish", ["copy running startup"], confirm=False)
        assert exp_no["decision"] == "error"
        assert exp_no["evaluations"][0]["requires_confirm"] is True
        assert exp_no["evaluations"][0]["interactive_rule"] == "6wind_copy_running_startup"
        assert exp_no["evaluations"][0]["confirm"] is False

        exp_yes = srv.explain_policy("vsr1@int@dish", ["copy running startup"], confirm=True)
        assert exp_yes["decision"] == "elicit_required"
        assert exp_yes["evaluations"][0]["confirm"] is True
        assert exp_yes["evaluations"][0]["requires_confirm"] is True

        async def _elicit_cb(_ctx, params):
            prompts_seen.append(str(getattr(params, "message", "")))
            return mcp_types.ElicitResult(action="accept", content={"reason": "ok"})

        async def _run_calls(session: ClientSession):
            # 0 ms Pre-Flight rejects confirm=False BEFORE Elicitation or SSH
            r_pre = _parse_tool_json(
                await session.call_tool(
                    "run_commands",
                    {"nodes_filter": "vsr1@int@dish", "commands": ["copy running startup"], "confirm": False},
                )
            )
            assert r_pre["status"] == "error"
            assert "[CONFIRMATION_REQUIRED]" in r_pre["error"]
            assert prompts_seen == []
            assert recorded == []

            # confirm=True elicits with verbatim command fence + Auto-confirm section below fence
            r_ok = _parse_tool_json(
                await session.call_tool(
                    "run_commands",
                    {"nodes_filter": "vsr1@int@dish", "commands": ["copy running startup"], "confirm": True},
                )
            )
            return r_ok

        res_ok = asyncio.run(_with_wire_session(srv, _run_calls, elicitation_callback=_elicit_cb))
        assert res_ok["status"] == "success"
        assert len(prompts_seen) == 1
        prompt_msg = prompts_seen[0]
        assert "```\ncopy running startup\n```" in prompt_msg
        assert "**Auto-confirm habilitado (1):**" in prompt_msg
        assert "`#1`: `copy running startup` (`[AUTO-CONFIRM]` -> `6wind_copy_running_startup`)" in prompt_msg
        assert len(recorded) == 1

        records = _read_audit_records(audit_path)
        exec_recs = [r for r in records if r.get("event_type") == "exec" and r.get("status") == "success"]
        assert exec_recs and exec_recs[-1].get("confirm_authorized") is True

    def test_allow_dict_items_false_playbook_schema_and_halt_on_status_3(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        conns = {
            "dish": {
                "type": "folder",
                "sandbox": {
                    "type": "subfolder",
                    "vsr1": _node_entry(
                        "vsr1",
                        host="10.3.0.10",
                        os_name="6wind",
                        password=_encrypt_with_pem(shared_osk_pem, "SbSecret_42"),
                    ),
                },
            }
        }
        srv, _, _, _ = _make_axis_b_server(
            tmp_path,
            shared_osk_pem,
            connections=conns,
            policy_overrides={"device_mode": "configure", "allow_destructive": False},
            name="spec42_pb",
        )

        # allow_dict_items=False on run_commands / test_commands / explain_policy
        dict_cmd = [{"command": "copy running startup", "confirm": True}]
        assert srv.run_commands("vsr1@sandbox@dish", dict_cmd)["status"] == "error"  # type: ignore[arg-type]
        assert srv.test_commands("vsr1@sandbox@dish", dict_cmd, expected=["ok"])["status"] == "error"  # type: ignore[arg-type]
        assert srv.explain_policy("vsr1@sandbox@dish", dict_cmd)["decision"] == "error"  # type: ignore[arg-type]

        # Playbook accepts YAML dict items and JSON-encoded dict arrays
        pb_yaml_ok = """
tasks:
  - name: save_yaml
    action: run
    nodes: vsr1@sandbox@dish
    output: stdout
    options:
      confirm: true
    commands:
      - command: copy running startup
        confirm: true
      - show version
"""
        ok1, tasks1, err1 = srv._validate_playbook_schema(pb_yaml_ok)
        assert ok1 is True, err1
        assert tasks1[0]["command_confirms"] == [True, True]

        pb_json_ok = """
tasks:
  - name: save_json
    action: run
    nodes: vsr1@sandbox@dish
    output: stdout
    commands: '[{"command": "copy running startup", "confirm": true}]'
"""
        ok2, tasks2, err2 = srv._validate_playbook_schema(pb_json_ok)
        assert ok2 is True, err2
        assert tasks2[0]["commands"] == ["copy running startup"]
        assert tasks2[0]["command_confirms"] == [True]

        # Playbook rejects {answer: "y"} and options.prompt
        pb_bad_key = """
tasks:
  - name: bad_key
    action: run
    nodes: vsr1@sandbox@dish
    output: stdout
    commands:
      - command: copy running startup
        answer: y
"""
        assert srv._validate_playbook_schema(pb_bad_key)[0] is False

        pb_bad_opt = """
tasks:
  - name: bad_opt
    action: run
    nodes: vsr1@sandbox@dish
    output: stdout
    options:
      prompt: "custom>"
    commands:
      - show version
"""
        assert srv._validate_playbook_schema(pb_bad_opt)[0] is False

        # Multi-task run_playbook halts before task2 when task1 hits status==3 (returncode==125)
        pb_halt = """
tasks:
  - name: task1
    action: run
    nodes: vsr1@sandbox@dish
    output: stdout
    options:
      confirm: true
    commands:
      - command: copy running startup
        confirm: true
  - name: task2
    action: run
    nodes: vsr1@sandbox@dish
    output: stdout
    commands:
      - show version
"""
        seen_cmds: list[list[str]] = []

        def _fake_run(self_exec, **kw):
            seen_cmds.append(list(kw["commands"]))
            return {
                "vsr1@sandbox@dish": {
                    "output": "Overwrite? [y/N]",
                    "status": 3,
                    "fallback_used": False,
                    "duration_ms": 5,
                    "confirmations_sent": 0,
                    "interactive_error": "[CONFIRMATION_REQUIRED] declined",
                }
            }

        with patch.object(ExecutionService, "run_commands", _fake_run):
            res_halt = srv.run_playbook(pb_halt)
        assert res_halt["status"] == "error"
        assert "Playbook halted at task 'task1'" in res_halt["error"]
        assert seen_cmds == [["copy running startup"]]
        assert "task1" in res_halt["results"]
        assert "task2" not in res_halt["results"]

    def test_sep2322_round2_confirm_and_playbook_tamper_rejected(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        conns = {
            "dish": {
                "type": "folder",
                "int": {
                    "type": "subfolder",
                    "vsr1": _node_entry(
                        "vsr1",
                        host="10.2.0.20",
                        os_name="6wind",
                        password=_encrypt_with_pem(shared_osk_pem, "VsrSecret_R2"),
                    ),
                },
            }
        }
        srv, _, audit_path, _ = _make_axis_b_server(
            tmp_path,
            shared_osk_pem,
            connections=conns,
            policy_overrides={"device_mode": "configure", "allow_destructive": False},
            name="spec42_r2",
        )
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)

        form_caps = SimpleNamespace(elicitation=SimpleNamespace(form=object(), url=None))
        modern_sess = SimpleNamespace(
            can_send_request=True,
            protocol_version="2026-07-28",
            client_capabilities=form_caps,
            client_params=SimpleNamespace(
                protocolVersion="2026-07-28",
                capabilities=form_caps,
            ),
        )

        def _make_ctx(*, request_state=None, input_responses=None):
            return SimpleNamespace(
                session=modern_sess,
                protocol_version="2026-07-28",
                client_capabilities=form_caps,
                request_state=request_state,
                input_responses=input_responses,
                request_context=SimpleNamespace(
                    session=modern_sess,
                    protocol_version="2026-07-28",
                    params=None,
                    meta=None,
                ),
            )

        ctx_r1 = _make_ctx()

        # Round 1 playbook with confirm: false on edit running -> Round 2 tamper to confirm: true rejected
        pb_r1 = """
tasks:
  - name: t_save
    action: run
    nodes: vsr1@int@dish
    output: stdout
    commands:
      - command: copy running startup
        confirm: true
      - command: edit running
        confirm: false
"""
        pb_r2_tampered = pb_r1.replace("confirm: false", "confirm: true")

        r1 = asyncio.run(
            srv._authorize_and_elicit_device_execution(
                ctx=ctx_r1,
                tool_name="run_playbook",
                playbook_yaml=pb_r1,
                timeout=30,
            )
        )
        req_state = r1.request_state
        req_key = next(iter(r1.input_requests.keys()))
        ctx_r2_tamper = _make_ctx(
            request_state=req_state,
            input_responses={
                req_key: mcp_types.ElicitResult(action="accept", content={"reason": "tampered"})
            },
        )
        r2 = asyncio.run(
            srv._authorize_and_elicit_device_execution(
                ctx=ctx_r2_tamper,
                tool_name="run_playbook",
                playbook_yaml=pb_r2_tampered,
                timeout=30,
            )
        )
        assert r2["status"] == "denied"
        assert recorded == []
        assert any(r.get("event_type") == "elicitation_tamper" for r in _read_audit_records(audit_path))

        # Round 1 run_commands confirm=False -> Round 2 tamper to confirm=True rejected
        r1_cmd_t = asyncio.run(
            srv._authorize_and_elicit_device_execution(
                ctx=ctx_r1,
                tool_name="run_commands",
                nodes_filter="vsr1@int@dish",
                commands=["edit running"],
                confirm=False,
            )
        )
        ctx_r2_cmd_t = _make_ctx(
            request_state=r1_cmd_t.request_state,
            input_responses={
                next(iter(r1_cmd_t.input_requests.keys())): mcp_types.ElicitResult(
                    action="accept", content={"reason": "tamper_confirm"}
                )
            },
        )
        r2_cmd_t = asyncio.run(
            srv._authorize_and_elicit_device_execution(
                ctx=ctx_r2_cmd_t,
                tool_name="run_commands",
                nodes_filter="vsr1@int@dish",
                commands=["edit running"],
                confirm=True,
            )
        )
        assert r2_cmd_t["status"] == "denied"
        assert recorded == []

        # Legitimate Round 1 -> Round 2 roundtrip succeeds with canonical list binding_hmac
        r1_ok = asyncio.run(
            srv._authorize_and_elicit_device_execution(
                ctx=ctx_r1,
                tool_name="run_commands",
                nodes_filter="vsr1@int@dish",
                commands=["copy running startup"],
                confirm=True,
            )
        )
        ctx_r2_ok = _make_ctx(
            request_state=r1_ok.request_state,
            input_responses={
                next(iter(r1_ok.input_requests.keys())): mcp_types.ElicitResult(
                    action="accept", content={"reason": "approved"}
                )
            },
        )
        r2_ok = asyncio.run(
            srv._authorize_and_elicit_device_execution(
                ctx=ctx_r2_ok,
                tool_name="run_commands",
                nodes_filter="vsr1@int@dish",
                commands=["copy running startup"],
                confirm=True,
            )
        )
        assert r2_ok["status"] == "success"
        assert len(recorded) == 1
