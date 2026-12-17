"""Comprehensive TDD test suite for SPEC-10: FastMCP CRUD schema & Protocol Policy Enforcement."""

from __future__ import annotations

import ast
import datetime
import hashlib
import json
import os
import threading
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from connpy.configfile import ConcurrentModificationError, configfile
from connpy.mcp_core import (
    ALLOWED_MCP_NODE_FIELDS,
    PolicyConfig,
    PolicyEngine,
    ProposalExecutor,
    ProposalStaleInventoryError,
    ProposalValidationError,
    ProtocolResolutionError,
    build_simulated_proposal_diff,
    resolve_effective_protocol_from_raw,
)
from connpy.mcp_core.proposals import (
    ProposalRecord,
    _compute_decision_digest,
    _compute_proposal_digest,
)
from connpy.mcp_server import ConnpyMCPServer, ToolError
from connpy.services.exceptions import InvalidConfigurationError
from connpy.services.node_service import NodeService

_UTC = datetime.timezone.utc  # noqa: UP017


@pytest.fixture(scope="module")
def shared_osk_pem() -> bytes:
    """Generate one RSA-2048 keypair per module for fast deterministic test runs."""
    from Crypto.PublicKey import RSA

    return RSA.generate(2048).export_key()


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
    if password not in ("", None):
        out["password"] = password
    if jumphost:
        out["jumphost"] = jumphost
    if fallback not in ("", None):
        out["fallback"] = fallback
    return out


def _mkdir_secure(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _make_server(
    tmp_path: Path,
    osk_pem: bytes,
    *,
    inventory_mode: str = "approval",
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
        "allow_inventory_delete": True,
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
    return [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _parse_tool_result(res) -> dict | list:
    assert not res.is_error, f"Unexpected MCP tool error: {res.content}"
    return json.loads(res.content[0].text)


def _resign_proposal_file(prop_path: Path, hmac_key: bytes, data: dict) -> None:
    data["diff_sha256"] = f"sha256:{hashlib.sha256(data['diff'].encode('utf-8')).hexdigest()}"
    rec = ProposalRecord.from_dict(data)
    data["proposal_digest"] = _compute_proposal_digest(hmac_key, rec)
    rec = ProposalRecord.from_dict(data)
    if data.get("status", "pending") != "pending":
        data["decision_digest"] = _compute_decision_digest(hmac_key, rec)
    else:
        data["decision_digest"] = None
    prop_path.write_text(
        json.dumps(data, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )


def _pending_prop_files(prop_dir: Path) -> list[Path]:
    return sorted(prop_dir.glob("prop_*.json"))


def _make_executor(
    srv: ConnpyMCPServer,
    conf_path: str,
    inv_dir: Path,
    backup_dir: Path,
    *,
    policy_engine: PolicyEngine | None = None,
) -> ProposalExecutor:
    assert srv.proposal_store is not None
    return ProposalExecutor(
        srv.proposal_store,
        config_path=conf_path,
        key_path=str(inv_dir / ".osk"),
        backup_dir=str(backup_dir),
        policy_engine=policy_engine,
        audit_logger=srv.audit_logger,
    )


# =============================================================================
# 1. FastMCP Schema Inspection Across All Registered Tools
# =============================================================================


class TestSpec10FastMCPSchemaInspection:
    @pytest.mark.asyncio
    async def test_registered_tools_have_no_kwargs_and_explicit_crud_schemas(
        self, tmp_path, shared_osk_pem
    ):
        expected_base_fields = set(ALLOWED_MCP_NODE_FIELDS)

        for mode, expected_count in (("approval", 30), ("readwrite", 28)):
            srv, *_ = _make_server(
                tmp_path,
                shared_osk_pem,
                inventory_mode=mode,
                name=f"schema_{mode}",
            )
            assert srv.server is not None
            mcp_tools = await srv.server.list_tools()
            assert len(mcp_tools) == expected_count

            schemas_by_name = {
                t.name: t.model_dump(by_alias=True)["inputSchema"] for t in mcp_tools
            }
            assert len(schemas_by_name) == expected_count

            for tname, schema in schemas_by_name.items():
                props = schema.get("properties", {})
                reqs = schema.get("required", [])
                assert "kwargs" not in props, f"{tname} exported unexpected 'kwargs' property"
                assert "args" not in props, f"{tname} exported unexpected 'args' property"
                assert "kwargs" not in reqs, f"{tname} exported unexpected required 'kwargs'"
                assert "args" not in reqs, f"{tname} exported unexpected required 'args'"

            add_schema = schemas_by_name["add_node"]
            assert add_schema["required"] == ["unique_id"]
            assert {"unique_id", "data", "is_folder"} <= set(add_schema["properties"])
            assert expected_base_fields <= set(add_schema["properties"])

            upd_schema = schemas_by_name["update_node"]
            assert upd_schema["required"] == ["unique_id"]
            assert {"unique_id", "updates"} <= set(upd_schema["properties"])
            assert expected_base_fields <= set(upd_schema["properties"])

            tools_map = srv.server._tool_manager._tools
            assert len(tools_map) == expected_count
            for tname, tool_obj in tools_map.items():
                assert "kwargs" not in tool_obj.parameters.get("properties", {}), tname
                arg_model = tool_obj.fn_metadata.arg_model
                assert arg_model.model_config.get("hide_input_in_errors") is True, tname


# =============================================================================
# 2. Real FastMCP call_tool E2E, Folder Placement & Secret Redaction
# =============================================================================


class TestSpec10FastMCPCallToolE2E:
    @pytest.mark.asyncio
    async def test_approval_folder_scoped_add_node_end_to_end_and_case_insensitive(
        self, tmp_path, shared_osk_pem
    ):
        # 1) Case-sensitive folder placement: lab-r99@sandbox@dish
        srv, conf_path, inv_dir, _, backup_dir, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            inventory_mode="approval",
            connections={
                "dish": {
                    "type": "folder",
                    "sandbox": {
                        "type": "subfolder",
                        "seed": _base_node("seed", host="10.0.0.10"),
                    },
                }
            },
            config_sec={"default_context": "all", "contexts": {}, "case": True},
            name="e2e_case_true",
        )
        res = _parse_tool_result(
            await srv.call_tool(
                "add_node",
                {
                    "unique_id": "lab-r99@sandbox@dish",
                    "data": {"host": "10.0.0.99", "protocol": "ssh", "user": "admin"},
                    "is_folder": False,
                },
            )
        )
        assert res["status"] == "approval_required"
        pid = res["proposal_id"]

        listed = _parse_tool_result(await srv.call_tool("list_proposals", {}))
        assert listed["status"] == "success"
        assert any(p["proposal_id"] == pid for p in listed["proposals"])

        fetched = _parse_tool_result(await srv.call_tool("get_proposal", {"proposal_id": pid}))
        assert fetched["status"] == "success"
        assert fetched["proposal"]["target"] == "lab-r99@sandbox@dish"
        assert "10.0.0.99" in fetched["proposal"]["diff"]

        ex = _make_executor(srv, conf_path, inv_dir, backup_dir, policy_engine=srv.policy_engine)
        app_res = ex.approve_proposal(pid, reason="approve folder-scoped add")
        assert app_res["success"] is True

        raw_after = yaml.safe_load(Path(conf_path).read_text(encoding="utf-8"))
        assert "lab-r99" not in raw_after["connections"]
        placed = raw_after["connections"]["dish"]["sandbox"]["lab-r99"]
        assert placed["type"] == "connection"
        assert placed["host"] == "10.0.0.99"
        assert placed["protocol"] == "ssh"

        srv.reload_inventory(force=True)
        assert "lab-r99@sandbox@dish" in srv.list_nodes()
        info = srv.get_node_info("lab-r99@sandbox@dish")
        assert info["host"] == "10.0.0.99"

        # 2) Case-insensitive placement into mixed-case Dish / SandBox YAML containers
        srv_ci, conf_ci, inv_ci, _, bk_ci, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            inventory_mode="approval",
            connections={
                "Dish": {
                    "type": "folder",
                    "SandBox": {
                        "type": "subfolder",
                    },
                }
            },
            config_sec={"default_context": "all", "contexts": {}, "case": False},
            name="e2e_case_false",
        )
        ci_res = _parse_tool_result(
            await srv_ci.call_tool(
                "add_node",
                {
                    "unique_id": "lab-r99@sandbox@dish",
                    "host": "10.0.0.199",
                    "protocol": "ssh",
                    "user": "admin",
                },
            )
        )
        assert ci_res["status"] == "approval_required"
        ex_ci = _make_executor(
            srv_ci, conf_ci, inv_ci, bk_ci, policy_engine=srv_ci.policy_engine
        )
        assert ex_ci.approve_proposal(ci_res["proposal_id"], reason="ci place")["success"] is True
        raw_ci = yaml.safe_load(Path(conf_ci).read_text(encoding="utf-8"))
        assert "dish" not in raw_ci["connections"]
        assert "sandbox" not in raw_ci["connections"]["Dish"]
        assert raw_ci["connections"]["Dish"]["SandBox"]["lab-r99"]["host"] == "10.0.0.199"
        srv_ci.reload_inventory(force=True)
        listed_ci = srv_ci.list_nodes()
        assert listed_ci == ["lab-r99@SandBox@Dish"]
        assert srv_ci.get_node_info(listed_ci[0])["host"] == "10.0.0.199"

    @pytest.mark.asyncio
    async def test_flat_params_precedence_and_canonical_protocol_persistence(
        self, tmp_path, shared_osk_pem
    ):
        for mode in ("approval", "readwrite"):
            srv, conf_path, inv_dir, _, backup_dir, _ = _make_server(
                tmp_path,
                shared_osk_pem,
                inventory_mode=mode,
                connections={
                    "r_upd": _base_node("r_upd", host="10.0.0.10", protocol="ssh", port=22),
                },
                name=f"flat_{mode}",
            )
            add_res = _parse_tool_result(
                await srv.call_tool(
                    "add_node",
                    {
                        "unique_id": "r_flat",
                        "data": {"host": "10.0.0.1", "user": "old_u"},
                        "host": "10.0.0.2",
                        "port": 2222,
                        "protocol": " SSH ",
                        "user": "netops",
                        "password": ["pw1", "pw2"],
                        "tags": "",
                        "fallback": "",
                    },
                )
            )
            if mode == "approval":
                assert add_res["status"] == "approval_required"
                ex = _make_executor(
                    srv, conf_path, inv_dir, backup_dir, policy_engine=srv.policy_engine
                )
                assert "protocol: ssh" in add_res["diff"]
                assert "SSH" not in add_res["diff"]
                assert ex.approve_proposal(add_res["proposal_id"])["success"] is True
                srv.reload_inventory(force=True)
            else:
                assert add_res["status"] == "success"

            raw = yaml.safe_load(Path(conf_path).read_text(encoding="utf-8"))
            assert raw["connections"]["r_flat"]["host"] == "10.0.0.2"
            assert raw["connections"]["r_flat"]["protocol"] == "ssh"
            assert raw["connections"]["r_flat"]["port"] == 2222
            assert isinstance(raw["connections"]["r_flat"]["password"], list)
            assert len(raw["connections"]["r_flat"]["password"]) == 2

            upd_res = _parse_tool_result(
                await srv.call_tool(
                    "update_node",
                    {
                        "unique_id": "r_upd",
                        "updates": {"host": "10.0.0.20"},
                        "host": "10.0.0.30",
                        "port": "2200",
                        "protocol": " Telnet ",
                    },
                )
            )
            if mode == "approval":
                assert upd_res["status"] == "approval_required"
                ex = _make_executor(
                    srv, conf_path, inv_dir, backup_dir, policy_engine=srv.policy_engine
                )
                assert ex.approve_proposal(upd_res["proposal_id"])["success"] is True
            else:
                assert upd_res["status"] == "success"

            raw2 = yaml.safe_load(Path(conf_path).read_text(encoding="utf-8"))
            assert raw2["connections"]["r_upd"]["host"] == "10.0.0.30"
            assert raw2["connections"]["r_upd"]["protocol"] == "telnet"
            assert raw2["connections"]["r_upd"]["port"] == "2200"

    @pytest.mark.asyncio
    async def test_validation_layer_separation_and_secret_redaction(
        self, tmp_path, shared_osk_pem
    ):
        srv_app, conf_app, _, prop_app, _, audit_app = _make_server(
            tmp_path,
            shared_osk_pem,
            inventory_mode="approval",
            connections={"r1": _base_node("r1", host="10.0.0.1")},
            name="layer_app",
        )
        srv_rw, conf_rw, _, _, bk_rw, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            inventory_mode="readwrite",
            connections={"r1": _base_node("r1", host="10.0.0.1")},
            name="layer_rw",
        )
        conf_app_before = Path(conf_app).read_bytes()
        conf_rw_before = Path(conf_rw).read_bytes()

        # Layer 1: FastMCP call_tool -> Pydantic validation -> ToolError with secret redaction
        with pytest.raises(ToolError) as exc_port:
            await srv_app.call_tool(
                "add_node", {"unique_id": "bad_bool_port", "host": "10.0.0.2", "port": True}
            )
        assert "TopSecret" not in str(exc_port.value)

        with pytest.raises(ToolError):
            await srv_app.call_tool("add_node", {"unique_id": "bad_data", "data": "not-dict"})

        with pytest.raises(ToolError):
            await srv_app.call_tool(
                "update_node", {"unique_id": "r1", "updates": "not-dict"}
            )

        with pytest.raises(ToolError) as exc_pw_dict:
            await srv_app.call_tool(
                "add_node",
                {
                    "unique_id": "bad_pw",
                    "host": "10.0.0.3",
                    "password": {"secret": "TopSecret999!"},
                },
            )
        assert "TopSecret999!" not in str(exc_pw_dict.value)
        assert "TopSecret999!" not in audit_app.read_text(encoding="utf-8")

        res_nested_pw = await srv_app.call_tool(
            "add_node",
            {
                "unique_id": "bad_nested_pw",
                "data": {"host": "10.0.0.4", "password": {"bad": "InnerSecret888!"}},
            },
        )
        assert res_nested_pw.is_error or json.loads(res_nested_pw.content[0].text)["status"] == "error"
        assert "InnerSecret888!" not in res_nested_pw.content[0].text
        assert "InnerSecret888!" not in audit_app.read_text(encoding="utf-8")

        # Layer 2: Direct Python calls -> error envelopes, 0 proposals, 0 backups
        for srv in (srv_app, srv_rw):
            assert srv.add_node("x1", data="not-dict")["status"] == "error"  # type: ignore[arg-type]
            assert srv.update_node("r1", updates="not-dict")["status"] == "error"  # type: ignore[arg-type]
            for bad_port in (True, False, 0, 65536):
                assert (
                    srv.add_node("x_p", host="10.0.0.5", port=bad_port)["status"] == "error"
                )
            for bad_key in ("kwargs", "folder", "id", "subfolder", "type"):
                assert (
                    srv.add_node("x_k", data={"host": "10.0.0.5", bad_key: "val"})["status"]
                    == "error"
                )
                assert srv.update_node("r1", updates={bad_key: "val"})["status"] == "error"

            # is_folder=True with flat or dict node fields rejected cleanly
            assert (
                srv.add_node("f_flat", is_folder=True, host="10.0.0.9")["status"] == "error"
            )
            assert (
                srv.add_node("f_dict", data={"host": "10.0.0.9"}, is_folder=True)["status"]
                == "error"
            )

        assert _pending_prop_files(prop_app) == []
        assert list(bk_rw.iterdir()) == []
        assert Path(conf_app).read_bytes() == conf_app_before
        assert Path(conf_rw).read_bytes() == conf_rw_before


# =============================================================================
# 3. Simulation vs Real Write Parity & Empty / Conflict Validation
# =============================================================================


class TestSpec10SimulationAndWriteParity:
    def test_simulation_after_obj_matches_real_write_across_mutations(
        self, tmp_path, shared_osk_pem
    ):
        base_conns = {
            "dish": {
                "type": "folder",
                "sandbox": {
                    "type": "subfolder",
                    "existing": _base_node(
                        "existing",
                        host="10.1.0.1",
                        protocol="ssh",
                        port=22,
                        user="admin",
                        os_name="linux",
                    ),
                },
            },
            "src_prof": _base_node(
                "src_prof",
                host="10.1.0.2",
                protocol="@prof_ssh",
                port=22,
                user="u_src",
                os_name="cisco_ios",
            ),
        }
        base_profiles = {
            "prof_ssh": {"protocol": "ssh", "user": "profuser"},
        }

        cases = [
            ("add_node", "root_add", {"unique_id": "root_add", "is_folder": False, "data": {"host": "10.2.0.1", "protocol": "ssh", "user": "u1"}}),
            ("add_node", "sub_add@sandbox@dish", {"unique_id": "sub_add@sandbox@dish", "is_folder": False, "data": {"host": "10.2.0.2", "protocol": "@prof_ssh", "port": 2222}}),
            ("update_node", "existing@sandbox@dish", {"unique_id": "existing@sandbox@dish", "updates": {"host": "10.1.0.99", "port": 2200, "protocol": "telnet"}}),
            ("clone_node", "cloned_p@sandbox@dish", {"source_node": "src_prof", "new_unique_id": "cloned_p@sandbox@dish", "overrides": {"host": "10.2.0.9", "protocol": "ssh"}, "copy_secrets": False}),
        ]

        for idx, (action, target, mutation) in enumerate(cases):
            srv, conf_path, inv_dir, _, backup_dir, _ = _make_server(
                tmp_path,
                shared_osk_pem,
                inventory_mode="approval",
                connections=deepcopy(base_conns),
                profiles=deepcopy(base_profiles),
                name=f"parity_{idx}",
            )
            cfg_before = configfile(conf=conf_path, key=str(inv_dir / ".osk"))
            sim = build_simulated_proposal_diff(cfg_before, action, target, mutation)
            sim_after = sim["after_obj"][target]

            if action == "add_node":
                prop_res = srv.add_node(
                    mutation["unique_id"],
                    data=mutation["data"],
                    is_folder=mutation["is_folder"],
                )
            elif action == "update_node":
                prop_res = srv.update_node(mutation["unique_id"], updates=mutation["updates"])
            else:
                prop_res = srv.clone_node(
                    mutation["source_node"],
                    mutation["new_unique_id"],
                    host=mutation["overrides"].get("host", ""),
                    protocol=mutation["overrides"].get("protocol", ""),
                    copy_secrets=mutation["copy_secrets"],
                )
            assert prop_res["status"] == "approval_required"
            ex = _make_executor(
                srv, conf_path, inv_dir, backup_dir, policy_engine=srv.policy_engine
            )
            assert ex.approve_proposal(prop_res["proposal_id"])["success"] is True

            cfg_after = configfile(conf=conf_path, key=str(inv_dir / ".osk"))
            real_after = cfg_after.getitem_unlocked(target, extract=False)
            assert sim_after == real_after

            raw_yaml = yaml.safe_load(Path(conf_path).read_text(encoding="utf-8"))
            if "@sandbox@dish" in target:
                short = target.split("@", 1)[0]
                disk_entry = raw_yaml["connections"]["dish"]["sandbox"][short]
            else:
                disk_entry = raw_yaml["connections"][target]
            assert {**sim_after, "type": "connection"} == disk_entry

    def test_empty_data_vs_empty_updates_and_conflicting_structural_keys(
        self, tmp_path, shared_osk_pem
    ):
        for mode in ("approval", "readwrite"):
            srv, conf_path, _, prop_dir, backup_dir, _ = _make_server(
                tmp_path,
                shared_osk_pem,
                inventory_mode=mode,
                connections={"r1": _base_node("r1", host="10.0.0.1")},
                name=f"empty_{mode}",
            )
            before_bytes = Path(conf_path).read_bytes()
            empty_add = srv.add_node("r_empty", data={})
            assert empty_add["status"] == "error"
            assert Path(conf_path).read_bytes() == before_bytes
            assert list(backup_dir.iterdir()) == []
            assert _pending_prop_files(prop_dir) == []

            empty_upd = srv.update_node("r1", updates={})
            expected_status = "approval_required" if mode == "approval" else "success"
            assert empty_upd["status"] == expected_status

        conf = _write_inventory(
            tmp_path / "svc_direct",
            connections={"office": {"type": "folder"}},
            osk_pem=shared_osk_pem,
        )
        cfg = configfile(conf=conf, key=str(tmp_path / "svc_direct" / ".osk"))
        svc = NodeService(cfg, enforce_context=False)
        for bad_data in (
            {"folder": "other", "host": "1.1.1.1"},
            {"id": "wrong", "host": "1.1.1.1"},
            {"subfolder": "extra", "host": "1.1.1.1"},
        ):
            with pytest.raises(InvalidConfigurationError):
                svc.add_node("r1@office", bad_data)

        svc.add_node("valid_sub@office", {"host": "1.1.1.1"})
        assert "valid_sub@office" in configfile(conf=conf)._getallnodes_unlocked()


# =============================================================================
# 4. Finding 5 Protocol Policy, TOCTOU, Rollback, Migration & Lock Discipline
# =============================================================================


class TestSpec10ProtocolPolicyAndCounterexamples:
    def test_clone_add_update_protocol_blocking_and_precedence(
        self, tmp_path, shared_osk_pem
    ):
        conns = {
            "home": {
                "type": "folder",
                "routers": {
                    "type": "subfolder",
                    "xr": _base_node("xr", host="10.0.0.1", protocol="ssh", os_name="linux"),
                },
            },
            "dish": {"type": "folder", "sandbox": {"type": "subfolder"}},
            "r_kube_sec": _base_node(
                "r_kube_sec",
                host="10.0.0.2",
                protocol="kubectl",
                user="sec_u",
                password="SecretVal1!",
                os_name="linux",
            ),
            "r_kube_os": _base_node(
                "r_kube_os",
                host="10.0.0.3",
                protocol="kubectl",
                user="u",
                os_name="linux",
            ),
            "r_edit": _base_node("r_edit", host="10.0.0.4", protocol="ssh"),
        }
        profiles = {
            "prof_kube": {"protocol": "kubectl", "user": "p_u"},
            "prof_loop_a": {"protocol": "@prof_loop_b"},
            "prof_loop_b": {"protocol": "@prof_loop_a"},
        }

        for mode in ("approval", "readwrite"):
            srv, conf_path, _, prop_dir, backup_dir, audit_path = _make_server(
                tmp_path,
                shared_osk_pem,
                inventory_mode=mode,
                connections=deepcopy(conns),
                profiles=deepcopy(profiles),
                policy_overrides={
                    "allow_clone_endpoint_override": False,
                    "allow_os_retag": False,
                },
                name=f"proto_{mode}",
            )
            before_bytes = Path(conf_path).read_bytes()

            # Disallowed literal protocols on clone_node (ignoring case & spaces)
            for bad_proto in ("kubectl", "ssm", "docker", "mosh", "KUBECTL", " ssm "):
                res = srv.clone_node(
                    "xr@routers@home",
                    "bad-clone@sandbox@dish",
                    protocol=bad_proto,
                    copy_secrets=False,
                )
                assert res["status"] == "denied", bad_proto
                assert "protocol" in res["error"].lower()

            # Non-string protocol override -> validation error (not policy denial)
            for non_str in (123, ["ssh"]):
                err_res = srv.clone_node(
                    "xr@routers@home",
                    "bad-type@sandbox@dish",
                    protocol=non_str,  # type: ignore[arg-type]
                    copy_secrets=False,
                )
                assert err_res["status"] == "error"

            # Missing or circular @profile references -> fail closed (denied) across all tools
            for ref in ("@prof_kube", "@prof_loop_a", "@prof_missing"):
                assert (
                    srv.clone_node(
                        "xr@routers@home",
                        "ref-clone@sandbox@dish",
                        protocol=ref,
                        copy_secrets=False,
                    )["status"]
                    == "denied"
                )
                assert (
                    srv.add_node("ref-add@sandbox@dish", host="10.0.0.50", protocol=ref)[
                        "status"
                    ]
                    == "denied"
                )
                assert srv.update_node("r_edit", protocol=ref)["status"] == "denied"

            # Literal denied protocol on add_node / update_node
            for lit in ("kubectl", "ssm", "KUBECTL"):
                assert (
                    srv.add_node("lit-add@sandbox@dish", host="10.0.0.51", protocol=lit)[
                        "status"
                    ]
                    == "denied"
                )
                assert srv.update_node("r_edit", protocol=lit)["status"] == "denied"

            # Source node with disallowed protocol (r_kube_sec, copy_secrets=True):
            # Step B protocol check runs BEFORE credential-redirection & OS-retag checks!
            den_src = srv.clone_node(
                "r_kube_sec",
                "c_sec_kube@sandbox@dish",
                host="10.0.0.99",
                copy_secrets=True,
            )
            assert den_src["status"] == "denied"
            assert "protocol" in den_src["error"].lower()
            assert "credential redirection" not in den_src["error"].lower()

            den_os = srv.clone_node(
                "r_kube_os",
                "c_os_kube@sandbox@dish",
                tags={"os": "junos"},
                copy_secrets=False,
            )
            assert den_os["status"] == "denied"
            assert "protocol" in den_os["error"].lower()
            assert "retag" not in den_os["error"].lower()

            # Overriding protocol="ssh" with copy_secrets=True: passes protocol check,
            # then enters credential-redirection handling per mode.
            over_sec = srv.clone_node(
                "r_kube_sec",
                "c_sec_ssh@sandbox@dish",
                protocol="ssh",
                copy_secrets=True,
            )
            if mode == "approval":
                assert over_sec["status"] == "approval_required"
                assert over_sec.get("credential_redirection_warning") is True
            else:
                assert over_sec["status"] == "denied"
                assert "credential redirection" in over_sec["error"].lower()

            assert list(backup_dir.iterdir()) == []
            audits = [r for r in _read_audit_records(audit_path) if r.get("tool") != "startup"]
            assert any(r["decision"] == "denied" and r["status"] == "denied" for r in audits)

            if mode == "readwrite":
                assert Path(conf_path).read_bytes() == before_bytes
            else:
                # Only the valid over_sec created a proposal in approval mode
                assert len(_pending_prop_files(prop_dir)) == 1

            # Overriding protocol="ssh" + copy_secrets=False succeeds cleanly
            ok_clone = srv.clone_node(
                "r_kube_sec",
                "c_ok_ssh@sandbox@dish",
                protocol="ssh",
                copy_secrets=False,
            )
            expected_st = "approval_required" if mode == "approval" else "success"
            assert ok_clone["status"] == expected_st

        # Custom policy explicitly enabling kubectl permits add/update/clone with kubectl
        srv_k, *_ = _make_server(
            tmp_path,
            shared_osk_pem,
            inventory_mode="readwrite",
            connections=deepcopy(conns),
            policy_overrides={
                "allowed_protocols": ("ssh", "kubectl"),
                "denied_protocols": (),
            },
            name="proto_custom_allow",
        )
        assert (
            srv_k.add_node("k_new@sandbox@dish", host="10.0.0.60", protocol="kubectl")[
                "status"
            ]
            == "success"
        )
        assert srv_k.update_node("r_edit", protocol="kubectl")["status"] == "success"
        assert (
            srv_k.clone_node(
                "xr@routers@home",
                "k_clone@sandbox@dish",
                protocol="kubectl",
                copy_secrets=False,
            )["status"]
            == "success"
        )

    def test_counterexample_a_proposal_executor_fail_closed_and_cli_audit(
        self, tmp_path, shared_osk_pem
    ):
        # Proposal created with telnet under permissive server, later verified under strict policy
        srv, conf_path, inv_dir, _, backup_dir, audit_path = _make_server(
            tmp_path,
            shared_osk_pem,
            inventory_mode="approval",
            connections={"dish": {"type": "folder"}},
            profiles={"p_dyn": {"protocol": "ssh"}},
            name="ce_a",
        )
        prop = srv.add_node("r_tel@dish", host="10.0.0.70", protocol="telnet")
        assert prop["status"] == "approval_required"
        pid = prop["proposal_id"]
        before_bytes = Path(conf_path).read_bytes()

        # (a1) Mocked simulated diff missing after_obj / target / empty node -> fail-closed
        rec = srv.proposal_store.get_proposal(pid)
        strict_engine = PolicyEngine(
            PolicyConfig.from_sources(
                policy={
                    "inventory_mode": "approval",
                    "allowed_protocols": ("ssh",),
                    "denied_protocols": ("telnet", "kubectl", "docker", "ssm", "mosh"),
                }
            )
        )
        ex_strict = _make_executor(
            srv, conf_path, inv_dir, backup_dir, policy_engine=strict_engine
        )
        for bad_after in ({}, {"other": {"protocol": "ssh"}}, {rec.target: {}}):
            fake_sim = {
                "diff": rec.diff,
                "secret_fields_changed": list(
                    rec.extra_meta.get("secret_fields_changed", [])
                ),
            }
            if bad_after != {}:
                fake_sim["after_obj"] = bad_after
            with (
                patch(
                    "connpy.mcp_core.proposals.build_simulated_proposal_diff",
                    return_value=fake_sim,
                ),
                patch("connpy.mcp_core.proposals.create_mandatory_backup") as bk_spy,
                pytest.raises(ProposalValidationError),
            ):
                ex_strict.approve_proposal(pid)
            bk_spy.assert_not_called()

        # (a2) Strict policy blocks telnet -> ProposalValidationError, 0 backups, pending kept
        with (
            patch("connpy.mcp_core.proposals.create_mandatory_backup") as bk_spy,
            pytest.raises(ProposalValidationError, match="protocol|Protocol"),
        ):
            ex_strict.approve_proposal(pid)
        bk_spy.assert_not_called()
        assert Path(conf_path).read_bytes() == before_bytes
        assert srv.proposal_store.get_proposal(pid).effective_status == "pending"
        assert any(
            r.get("event_type") == "proposal_approve" and r.get("decision") == "denied"
            for r in _read_audit_records(audit_path)
        )

        # Nonce remained unconsumed -> approving same proposal under matching PolicyEngine succeeds!
        ex_allow = _make_executor(
            srv, conf_path, inv_dir, backup_dir, policy_engine=srv.policy_engine
        )
        ok_res = ex_allow.approve_proposal(pid, reason="retry after policy match")
        assert ok_res["success"] is True

        # (a3) Pre-SPEC10-style @loop proposal triggers ProtocolResolutionError inside ProposalExecutor
        srv_loop, conf_l, inv_l, _, bk_l, audit_l = _make_server(
            tmp_path,
            shared_osk_pem,
            inventory_mode="approval",
            profiles={"p_loop": {"protocol": "@p_loop"}},
            name="ce_a_loop",
        )
        with patch.object(
            ConnpyMCPServer, "_enforce_node_protocol_policy_raw", return_value=None
        ):
            loop_prop = srv_loop.add_node("n_loop", host="10.0.0.71", protocol="@p_loop")
        assert loop_prop["status"] == "approval_required"
        ex_loop = _make_executor(
            srv_loop, conf_l, inv_l, bk_l, policy_engine=srv_loop.policy_engine
        )
        with (
            patch("connpy.mcp_core.proposals.create_mandatory_backup") as bk_spy,
            pytest.raises(ProposalValidationError),
        ):
            ex_loop.approve_proposal(loop_prop["proposal_id"])
        bk_spy.assert_not_called()
        aud_loop = _read_audit_records(audit_l)
        assert any(
            r.get("event_type") == "proposal_approve" and r.get("decision") == "denied"
            for r in aud_loop
        )

        # (a4) policy_engine=None explicitly skips Axis A check; non-None enforces it
        with patch.object(
            ConnpyMCPServer, "_enforce_node_protocol_policy_raw", return_value=None
        ):
            kube_prop = srv_loop.add_node("n_kube_none", host="10.0.0.72", protocol="kubectl")
        ex_none = _make_executor(srv_loop, conf_l, inv_l, bk_l, policy_engine=None)
        assert ex_none.approve_proposal(kube_prop["proposal_id"])["success"] is True

        # (a5) AST check: connpy/cli/ai_handler.py always passes non-None policy_engine
        ai_handler_path = (
            Path(__file__).resolve().parents[2] / "connpy" / "cli" / "ai_handler.py"
        )
        tree = ast.parse(ai_handler_path.read_text(encoding="utf-8"))
        exec_calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and (
                (isinstance(node.func, ast.Name) and node.func.id == "ProposalExecutor")
                or (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "ProposalExecutor"
                )
            )
        ]
        assert len(exec_calls) == 2
        for call in exec_calls:
            kw_map = {kw.arg: kw.value for kw in call.keywords if kw.arg}
            assert "policy_engine" in kw_map
            assert not (
                isinstance(kw_map["policy_engine"], ast.Constant)
                and kw_map["policy_engine"].value is None
            )

    def test_counterexample_b_readwrite_toctou_mutator_recheck(
        self, tmp_path, shared_osk_pem
    ):
        srv, conf_path, _, _, backup_dir, audit_path = _make_server(
            tmp_path,
            shared_osk_pem,
            inventory_mode="readwrite",
            connections={
                "dish": {"type": "folder", "sandbox": {"type": "subfolder"}},
                "r_existing": _base_node("r_existing", host="10.0.0.10", protocol="ssh"),
            },
            profiles={"p_race": {"protocol": "ssh"}},
            name="ce_b_toctou",
        )
        before_bytes = Path(conf_path).read_bytes()
        orig_load = configfile.load_validated_snapshot

        def _mutating_load(*args, **kwargs):
            snap_cfg = orig_load(*args, **kwargs)
            snap_cfg.profiles["p_race"]["protocol"] = "kubectl"
            return snap_cfg

        with (
            patch.object(configfile, "load_validated_snapshot", side_effect=_mutating_load),
            patch("connpy.mcp_server._create_mandatory_backup") as bk_spy,
        ):
            r_add = srv.add_node("race@sandbox@dish", host="10.0.0.88", protocol="@p_race")
            r_upd = srv.update_node("r_existing", protocol="@p_race")
            r_clone = srv.clone_node(
                "r_existing",
                "race_c@sandbox@dish",
                protocol="@p_race",
                copy_secrets=False,
            )

        assert r_add["status"] == "denied"
        assert r_upd["status"] == "denied"
        assert r_clone["status"] == "denied"
        bk_spy.assert_not_called()
        assert Path(conf_path).read_bytes() == before_bytes
        assert list(backup_dir.iterdir()) == []
        denials = [r for r in _read_audit_records(audit_path) if r.get("decision") == "denied"]
        assert len(denials) >= 3

    def test_counterexamples_d_e_f_parent_duplicate_and_invalid_ids(
        self, tmp_path, shared_osk_pem
    ):
        for mode in ("approval", "readwrite"):
            srv, conf_path, _, prop_dir, backup_dir, _ = _make_server(
                tmp_path,
                shared_osk_pem,
                inventory_mode=mode,
                connections={
                    "Dish": {
                        "type": "folder",
                        "SandBox": {
                            "type": "subfolder",
                            "existing": _base_node("existing", host="10.0.0.1"),
                        },
                    }
                },
                config_sec={"default_context": "all", "contexts": {}, "case": False},
                name=f"ce_def_{mode}",
            )
            before_bytes = Path(conf_path).read_bytes()

            # (d) Missing subfolder/folder parent
            r_missing = srv.add_node("x@nosub@Dish", host="10.0.0.9")
            assert r_missing["status"] == "error"

            # (e) Duplicate folder-scoped node (even mixed case when case=False)
            r_dup = srv.add_node("Existing@sandbox@dish", host="10.0.0.9")
            assert r_dup["status"] == "error"

            # (f) Malformed root node names
            r_at = srv.add_node("@dish", host="10.0.0.9")
            r_empty_id = srv.add_node("", host="10.0.0.9")
            assert r_at["status"] == "error"
            assert r_empty_id["status"] == "error"

            assert Path(conf_path).read_bytes() == before_bytes
            assert _pending_prop_files(prop_dir) == []
            assert list(backup_dir.iterdir()) == []

        conf = _write_inventory(
            tmp_path / "ce_f_direct",
            connections={"dish": {"type": "folder"}},
            osk_pem=shared_osk_pem,
        )
        svc = NodeService(configfile(conf=conf, key=str(tmp_path / "ce_f_direct" / ".osk")))
        with pytest.raises(InvalidConfigurationError):
            svc.add_node("@dish", {"host": "1.1.1.1"})
        with pytest.raises(InvalidConfigurationError):
            svc.add_node("", {"host": "1.1.1.1"})

    def test_counterexample_g_proposal_executor_backup_oserror_and_cas_rollback(
        self, tmp_path, shared_osk_pem
    ):
        srv, conf_path, inv_dir, _, backup_dir, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            inventory_mode="approval",
            connections={"dish": {"type": "folder"}},
            name="ce_g_rollback",
        )
        p1 = srv.add_node("r_ok1@dish", host="10.0.0.81")
        p2 = srv.add_node("r_ok2@dish", host="10.0.0.82")
        before_bytes = Path(conf_path).read_bytes()

        ex = _make_executor(
            srv, conf_path, inv_dir, backup_dir, policy_engine=srv.policy_engine
        )
        # Pre-backup OSError leaves proposal pending and disk untouched
        with (
            patch(
                "connpy.mcp_core.proposals.create_mandatory_backup",
                side_effect=OSError("disk full"),
            ),
            pytest.raises(OSError, match="disk full"),
        ):
            ex.approve_proposal(p1["proposal_id"])
        assert srv.proposal_store.get_proposal(p1["proposal_id"]).effective_status == "pending"
        assert Path(conf_path).read_bytes() == before_bytes

        # CAS ConcurrentModificationError transitions applying -> failed and leaves disk untouched
        with (
            patch.object(
                NodeService,
                "add_node",
                side_effect=ConcurrentModificationError("simulated CAS race"),
            ),
            pytest.raises(ProposalStaleInventoryError, match="Concurrent modification"),
        ):
            ex.approve_proposal(p2["proposal_id"])
        assert srv.proposal_store.get_proposal(p2["proposal_id"]).effective_status == "failed"
        assert Path(conf_path).read_bytes() == before_bytes

    def test_advisory_migration_parity_and_semantic_policy_dict(
        self, tmp_path, shared_osk_pem
    ):
        pol = PolicyConfig()
        sem = pol.semantic_policy_dict()
        assert "allowed_protocols" in sem
        assert "denied_protocols" in sem

        srv, conf_path, inv_dir, prop_dir, backup_dir, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            inventory_mode="approval",
            connections={},
            name="migration_parity",
        )
        p_ssh = srv.add_node("mig_ssh", host="10.0.0.91", protocol="ssh")
        with patch.object(
            ConnpyMCPServer, "_enforce_node_protocol_policy_raw", return_value=None
        ):
            p_kube = srv.add_node("mig_kube", host="10.0.0.92", protocol="kubectl")

        # Simulate legacy pre-SPEC10 semantic_policy_hash omitting allowed_protocols/denied_protocols
        legacy_sem = deepcopy(sem)
        legacy_sem.pop("allowed_protocols", None)
        legacy_sem.pop("denied_protocols", None)
        legacy_hash = (
            "sha256:"
            + hashlib.sha256(
                json.dumps(legacy_sem, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
        )
        assert srv.proposal_store is not None
        for pid in (p_ssh["proposal_id"], p_kube["proposal_id"]):
            pp = prop_dir / f"{pid}.json"
            doc = json.loads(pp.read_text(encoding="utf-8"))
            doc["semantic_policy_hash"] = legacy_hash
            _resign_proposal_file(pp, srv.proposal_store.hmac_key, doc)

        ex = _make_executor(
            srv, conf_path, inv_dir, backup_dir, policy_engine=srv.policy_engine
        )
        # Disallowed kubectl still blocked fail-closed even for legacy proposals
        with pytest.raises(ProposalValidationError):
            ex.approve_proposal(p_kube["proposal_id"])

        # Allowed ssh succeeds with advisory policy_changed_since_proposal=True
        res_ssh = ex.approve_proposal(p_ssh["proposal_id"])
        assert res_ssh["success"] is True
        assert res_ssh["policy_changed_since_proposal"] is True

    def test_lock_discipline_outside_audit_across_denied_error_and_success(
        self, tmp_path, shared_osk_pem
    ):
        for mode in ("readwrite", "approval"):
            srv, conf_path, inv_dir, _, backup_dir, _ = _make_server(
                tmp_path,
                shared_osk_pem,
                inventory_mode=mode,
                connections={
                    "dish": {"type": "folder"},
                    "r1": _base_node("r1", host="10.0.0.1"),
                },
                profiles={"p_loop": {"protocol": "@p_loop"}},
                name=f"lock_disc_{mode}",
            )
            audit_calls: list[str] = []
            orig_log = srv.audit_logger.log

            def _make_audit_spy(srv_obj, orig_fn, calls_list):
                def _assert_locks_free_then_log(*args, **kwargs):
                    results: list[tuple[str, bool]] = []

                    def _probe() -> None:
                        r_ok = srv_obj.reloader._lock.acquire(blocking=False)
                        if r_ok:
                            srv_obj.reloader._lock.release()
                        results.append(("reloader._lock", r_ok))

                        m_lock = getattr(srv_obj.config, "_mutation_lock", None)
                        if m_lock is not None:
                            m_ok = m_lock.acquire(blocking=False)
                            if m_ok:
                                m_lock.release()
                            results.append(("config._mutation_lock", m_ok))

                        if srv_obj.proposal_store is not None:
                            s_ok = srv_obj.proposal_store._thread_lock.acquire(blocking=False)
                            if s_ok:
                                srv_obj.proposal_store._thread_lock.release()
                            results.append(("store._thread_lock", s_ok))

                    t = threading.Thread(target=_probe)
                    t.start()
                    t.join(timeout=2.0)
                    assert not t.is_alive()
                    for lock_name, free in results:
                        assert free is True, (
                            f"Lock {lock_name} still held while emitting audit {kwargs}"
                        )
                    calls_list.append(str(kwargs.get("decision", "")))
                    return orig_fn(*args, **kwargs)

                return _assert_locks_free_then_log

            spy_fn = _make_audit_spy(srv, orig_log, audit_calls)
            with patch.object(srv.audit_logger, "log", side_effect=spy_fn):
                assert srv.add_node("d_k@dish", host="10.0.0.2", protocol="kubectl")["status"] == "denied"
                assert srv.add_node("d_l@dish", host="10.0.0.3", protocol="@p_loop")["status"] == "denied"
                ok_r = srv.add_node("ok_l@dish", host="10.0.0.4", protocol="ssh")
                assert ok_r["status"] == ("approval_required" if mode == "approval" else "success")

                if mode == "approval":
                    with patch.object(
                        ConnpyMCPServer, "_enforce_node_protocol_policy_raw", return_value=None
                    ):
                        den_p = srv.add_node("k_exec@dish", host="10.0.0.5", protocol="kubectl")
                    ex = _make_executor(
                        srv, conf_path, inv_dir, backup_dir, policy_engine=srv.policy_engine
                    )
                    err_p = srv.add_node("err_exec@dish", host="10.0.0.6", protocol="ssh")
                    with pytest.raises(ProposalValidationError):
                        ex.approve_proposal(den_p["proposal_id"])
                    with (
                        patch.object(
                            NodeService,
                            "add_node",
                            side_effect=ConcurrentModificationError("race"),
                        ),
                        pytest.raises(ProposalStaleInventoryError),
                    ):
                        ex.approve_proposal(err_p["proposal_id"])
                    assert ex.approve_proposal(ok_r["proposal_id"])["success"] is True

            assert "denied" in audit_calls
            if mode == "approval":
                assert "approved" in audit_calls
                assert "error" in audit_calls
            else:
                assert "allowed" in audit_calls

    def test_resolve_effective_protocol_error_type(self):
        with pytest.raises(ProtocolResolutionError):
            resolve_effective_protocol_from_raw(
                {"protocol": "@missing"},
                {},
            )
        with pytest.raises(ProtocolResolutionError):
            resolve_effective_protocol_from_raw(
                {"protocol": "@a"},
                {"a": {"protocol": "@b"}, "b": {"protocol": "@a"}},
            )
