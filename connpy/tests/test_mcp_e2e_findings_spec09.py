"""Comprehensive TDD test suite for SPEC-09: OS Aliases, Playbook Dry-Run & Reloader Coalescing."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import replace
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

from connpy.configfile import configfile
from connpy.mcp_core import (
    OS_ALIAS_MAP,
    OS_FAMILIES,
    CommandTier,
    HostBusyError,
    HostExecutionLocker,
    ProposalExecutor,
    classify_command,
    normalize_os_alias,
    normalize_os_raw,
    resolve_effective_os_from_raw,
    resolve_os_family,
    validate_mcp_node_fields,
)
from connpy.mcp_core.audit import MAX_AUDIT_RECORD_BYTES
from connpy.mcp_core.policy import _normalize_os_raw_with_validity
from connpy.mcp_core.proposals import (
    _compute_proposal_digest,
    compute_mutation_fingerprint,
)
from connpy.mcp_core.reloader import _read_trusted_file_bytes
from connpy.mcp_server import (
    MAX_VALIDATE_EVALUATIONS_GLOBAL,
    MAX_VALIDATE_EVALUATIONS_PER_TASK,
    ConnpyMCPServer,
)
from connpy.services.exceptions import InvalidConfigurationError
from connpy.services.provider import ServiceProvider


@pytest.fixture(scope="module")
def shared_osk_pem() -> bytes:
    """Generate one RSA-2048 keypair per module to keep test runtime fast."""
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
            config_sec if config_sec is not None else {"default_context": "all", "contexts": {}}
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
    password: str = "",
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
    if password != "":
        out["password"] = password
    if jumphost:
        out["jumphost"] = jumphost
    if fallback != "":
        out["fallback"] = fallback
    return out


# =============================================================================
# 1. OS Aliases, @profile Parity, allow_os_retag & Proposals
# =============================================================================


class TestSpec09OSAliasNormalization:
    def test_non_str_and_invalid_char_rejection_and_length_boundaries(self):
        for bad_type in (None, 123, b"iosxr", ["iosxr"], {"os": "iosxr"}):
            assert _normalize_os_raw_with_validity(bad_type) == ("unknown", False)
            assert normalize_os_raw(bad_type) == "unknown"
            assert normalize_os_alias(bad_type) == "unknown"
            assert resolve_os_family(bad_type) == "unknown"
            assert resolve_effective_os_from_raw(bad_type, {}) == "unknown"
        assert resolve_effective_os_from_raw({"tags": {"os": "Cisco  IOS  XR"}}, {}) == "cisco ios xr"
        assert resolve_effective_os_from_raw({"tags": {"os": "cisco!bad"}}, {}) == "unknown"

        for bad_str in (
            "",
            "   ",
            "cisco\nios",
            "cisco\tios",
            "cisco\rios",
            "cisco\x00ios",
            "cisco\x9bios",
            "cisco\xa0ios",
            "cisco\u2028ios",
            "cisco\u202eios",
            "cisco!bad",
            ".cisco",
            "-cisco",
            "_cisco",
            "a" * 65,
            "a" * 257,
        ):
            assert _normalize_os_raw_with_validity(bad_str) == ("unknown", False), bad_str
            assert normalize_os_raw(bad_str) == "unknown", bad_str
            assert normalize_os_alias(bad_str) == "unknown", bad_str
            assert resolve_os_family(bad_str) == "unknown", bad_str

        # Length 33..64 accepted, 65 rejected in both normalization and node validation
        tok_33 = "a" * 33
        tok_64 = "b" * 64
        tok_65 = "c" * 65
        assert _normalize_os_raw_with_validity(tok_33) == (tok_33, True)
        assert _normalize_os_raw_with_validity(tok_64) == (tok_64, True)
        assert _normalize_os_raw_with_validity(f"  {tok_64}  ") == (tok_64, True)
        assert _normalize_os_raw_with_validity(tok_65) == ("unknown", False)

        validate_mcp_node_fields({"tags": {"os": tok_33}})
        validate_mcp_node_fields({"tags": {"os": tok_64}})
        validate_mcp_node_fields({"tags": {"os": "Cisco IOS XR"}})
        for bad_tag in (
            tok_65,
            " cisco",
            "cisco ",
            "   ",
            "cisco\tios",
            "cisco\nios",
            "cisco\xa0ios",
            "cisco\u2028ios",
            "cisco\u202eios",
            "cisco!bad",
        ):
            with pytest.raises(ValueError, match="Invalid tags.os"):
                validate_mcp_node_fields({"tags": {"os": bad_tag}})

    def test_os_alias_map_and_families_round_trip(self):
        all_family_members = frozenset().union(*OS_FAMILIES.values())
        for alias_val in OS_ALIAS_MAP.values():
            assert alias_val in all_family_members

        for fam, members in OS_FAMILIES.items():
            for member in members:
                assert resolve_os_family(member) == fam
                assert resolve_os_family(member.upper()) == fam

        for raw_alias, canonical in OS_ALIAS_MAP.items():
            fam = resolve_os_family(canonical)
            assert fam != "unknown"
            assert normalize_os_alias(raw_alias) == canonical
            assert resolve_os_family(raw_alias) == fam
            spaced = "  " + "   ".join(raw_alias.upper().split(" ")) + "  "
            assert normalize_os_alias(spaced) == canonical
            assert resolve_os_family(spaced) == fam

        assert normalize_os_raw("  Cisco   IOS   XR  ") == "cisco ios xr"
        assert normalize_os_alias("  Cisco   IOS   XR  ") == "iosxr"
        assert resolve_os_family("cisco ios xr") == "nos_cisco"
        assert resolve_os_family("junos router") == "nos_junos"
        assert resolve_os_family("cisco ios") == "nos_cisco"
        assert resolve_os_family("openwrt") == "linux"
        assert resolve_os_family("6wind vrouter") == "nos_6wind"
        assert resolve_os_family("arista eos") == "nos_arista"

    def test_huawei_openwrt_unknown_and_invalid_tag_grammars(self, tmp_path):
        # openwrt -> linux
        assert classify_command("uname -a", os_family="openwrt")[0] == CommandTier.L0_READONLY
        assert classify_command("ls -la /tmp", os_family="openwrt")[0] == CommandTier.L0_READONLY
        assert classify_command("reboot", os_family="openwrt")[0] == CommandTier.L2_DESTRUCTIVE
        assert classify_command("rm -rf /", os_family="openwrt")[0] == CommandTier.L2_DESTRUCTIVE
        assert classify_command("show version", os_family="openwrt")[0] == CommandTier.UNKNOWN_CMD

        # huawei -> unknown fallback grammar (display/show L0, reboot/reload L2)
        assert classify_command("display version", os_family="huawei")[0] == CommandTier.L0_READONLY
        assert classify_command("show version", os_family="huawei")[0] == CommandTier.L0_READONLY
        assert classify_command("reboot", os_family="huawei")[0] == CommandTier.L2_DESTRUCTIVE
        assert classify_command("reload", os_family="huawei")[0] == CommandTier.L2_DESTRUCTIVE

        # literal "unknown" & invalid persisted tag use fallback grammar without promoting to NOS
        for fallback_os in ("unknown", "custom!os", "bad\nos"):
            assert classify_command("show version", os_family=fallback_os)[0] == CommandTier.L0_READONLY
            assert classify_command("uname -a", os_family=fallback_os)[0] == CommandTier.L0_READONLY
            assert classify_command("reboot", os_family=fallback_os)[0] == CommandTier.L2_DESTRUCTIVE
            assert classify_command("rm -rf /", os_family=fallback_os)[0] == CommandTier.L2_DESTRUCTIVE
            assert (
                classify_command("rename a b /etc/x", os_family=fallback_os)[0]
                == CommandTier.UNKNOWN_CMD
            )

        # cisco ios xr / junos router switch to strict NOS grammars
        conf_path = _write_inventory(
            tmp_path / "inv",
            connections={
                "xr1": _base_node("xr1", host="10.0.0.1", os_name="cisco ios xr"),
                "jr1": _base_node("jr1", host="10.0.0.2", os_name="junos router"),
                "ow1": _base_node("ow1", host="10.0.0.3", os_name="openwrt"),
                "hw1": _base_node("hw1", host="10.0.0.4", os_name="huawei"),
                "unk1": _base_node("unk1", host="10.0.0.5", os_name="unknown"),
                "inv1": _base_node("inv1", host="10.0.0.6", os_name="cisco!bad"),
            },
        )
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"device_mode": "readonly", "audit_log_path": "stderr"},
        )
        assert srv.explain_policy("xr1", ["show version"])["allowed"] is True
        assert srv.explain_policy("xr1", ["uname -a"])["allowed"] is False
        assert srv.explain_policy("jr1", ["show version"])["allowed"] is True
        assert srv.explain_policy("jr1", ["set system host-name x"])["allowed"] is False
        assert srv.explain_policy("ow1", ["uname -a"])["allowed"] is True
        assert srv.explain_policy("ow1", ["show version"])["allowed"] is False
        assert srv.explain_policy("hw1", ["display version"])["allowed"] is True
        assert srv.explain_policy("unk1", ["show version"])["allowed"] is True
        assert srv.explain_policy("inv1", ["show version"])["allowed"] is True

    def test_search_nodes_aliases_family_negative_invariant_and_profile_parity(self, tmp_path):
        conf_path = _write_inventory(
            tmp_path / "inv",
            connections={
                "c_plain": _base_node("c_plain", host="10.0.0.1", os_name="cisco"),
                "c_ios": _base_node("c_ios", host="10.0.0.2", os_name="cisco ios"),
                "c_ios_u": _base_node("c_ios_u", host="10.0.0.3", os_name="cisco_ios"),
                "c_ios_d": _base_node("c_ios_d", host="10.0.0.4", os_name="cisco-ios"),
                "c_short": _base_node("c_short", host="10.0.0.5", os_name="ios"),
                "c_fam": _base_node("c_fam", host="10.0.0.6", os_name="nos_cisco"),
                "xr_dbl": _base_node("xr_dbl", host="10.0.0.7", os_name="Cisco  IOS  XR"),
                "xr_prof": {
                    "id": "xr_prof",
                    "type": "connection",
                    "host": "10.0.0.8",
                    "user": "ops",
                    "tags": "@p_xr",
                },
                "xe1": _base_node("xe1", host="10.0.0.9", os_name="iosxe"),
                "nx1": _base_node("nx1", host="10.0.0.10", os_name="nxos"),
                "unk_lit": _base_node("unk_lit", host="10.0.0.11", os_name="unknown"),
                "unk_empty": _base_node("unk_empty", host="10.0.0.12", os_name="", tags={}),
                "bad_persisted": _base_node("bad_persisted", host="10.0.0.13", os_name="cisco!bad"),
                "hw1": _base_node("hw1", host="10.0.0.14", os_name="huawei"),
            },
            profiles={
                "p_xr": {"tags": {"os": "Cisco  IOS  XR", "site": "dc1"}},
            },
        )
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"device_mode": "readonly", "audit_log_path": "stderr"},
        )

        # Negative invariant: search_nodes(os="cisco") matches cisco alias group ONLY
        res_cisco = srv.search_nodes(os="cisco")
        cisco_ids = {n["node"] for n in res_cisco["nodes"]}
        assert cisco_ids == {"c_plain", "c_ios", "c_ios_u", "c_ios_d", "c_short", "c_fam"}

        # search_nodes(os="nos_cisco") matches entire nos_cisco family (including @profile + collapsed)
        res_nos_cisco = srv.search_nodes(os="nos_cisco")
        nos_cisco_ids = {n["node"] for n in res_nos_cisco["nodes"]}
        assert nos_cisco_ids == {
            "c_plain",
            "c_ios",
            "c_ios_u",
            "c_ios_d",
            "c_short",
            "c_fam",
            "xr_dbl",
            "xr_prof",
            "xe1",
            "nx1",
        }

        # search_nodes(os="iosxr") matches collapsed double-spaced persisted tag and @profile
        res_xr = srv.search_nodes(os="iosxr")
        xr_map = {n["node"]: n for n in res_xr["nodes"]}
        assert set(xr_map.keys()) == {"xr_dbl", "xr_prof"}
        assert xr_map["xr_dbl"]["os"] == "cisco ios xr"
        assert xr_map["xr_prof"]["os"] == "cisco ios xr"

        # Invalid OS query returns 0 matches (even when an invalid persisted tag exists!)
        assert srv.search_nodes(os="cisco!bad")["count"] == 0
        assert srv.search_nodes(os="\t")["count"] == 0
        assert srv.search_nodes(os=123)["count"] == 0  # type: ignore[arg-type]
        assert srv.search_nodes(os="a" * 257)["count"] == 0

        # os="unknown" matches literal unknown, empty tags, and invalid persisted tag (not huawei)
        res_unk = srv.search_nodes(os="unknown")
        assert {n["node"] for n in res_unk["nodes"]} == {"unk_lit", "unk_empty", "bad_persisted"}

        # Spaces-only os query means no OS filter
        assert srv.search_nodes(os="   ")["count"] == 14

        # @profile parity across explain_policy & validate_playbook (including defense-in-depth meta)
        exp_prof = srv.explain_policy("xr_prof", ["show version", "uname -a"])
        assert exp_prof["evaluations"][0]["normalized_os"] == "iosxr"
        assert exp_prof["evaluations"][0]["actual_normalized_os"] == "iosxr"
        assert exp_prof["evaluations"][0]["os_family"] == "nos_cisco"
        assert exp_prof["evaluations"][0]["allowed"] is True
        assert exp_prof["evaluations"][1]["allowed"] is False

        pb_prof = yaml.safe_dump(
            {
                "tasks": [
                    {
                        "name": "t_prof",
                        "action": "run",
                        "nodes": "xr_prof",
                        "commands": ["show version"],
                        "output": "stdout",
                    }
                ]
            }
        )
        val_prof = srv.validate_playbook(pb_prof)
        assert val_prof["valid"] is True
        assert val_prof["task_evaluations"][0]["evaluations"][0]["normalized_os"] == "iosxr"

        # Defense-in-depth @profile fallback when meta lacks "os" and carries tags="@p_xr"
        snap = srv.reloader.current_snapshot
        assert srv._resolve_meta_os_name({"tags": "@p_xr"}, snap) == "cisco ios xr"

    def test_allow_os_retag_matrix_and_proposal_compatibility(
        self, tmp_path, shared_osk_pem
    ):
        inv_dir = tmp_path / "inv"
        backup_dir = tmp_path / "backups"
        prop_dir = tmp_path / "proposals"
        conf_path = _write_inventory(
            inv_dir,
            connections={
                "c1": _base_node("c1", host="10.0.0.1", os_name="cisco ios xr"),
                "c_prof": {
                    "id": "c_prof",
                    "type": "connection",
                    "host": "10.0.0.2",
                    "user": "u",
                    "tags": "@p_cisco",
                },
                "hw1": _base_node("hw1", host="10.0.0.3", os_name="huawei"),
                "unk1": _base_node("unk1", host="10.0.0.4", os_name="unknown"),
                "lin1": _base_node("lin1", host="10.0.0.5", os_name="ubuntu"),
            },
            profiles={
                "p_cisco": {"tags": {"os": "cisco ios"}},
                "p_linux": {"tags": {"os": "openwrt"}},
                "p_empty": {"tags": {}},
            },
            osk_pem=shared_osk_pem,
        )

        # 1) readwrite with allow_os_retag=False (even with trust=True!)
        srv_rw = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "readwrite",
                "trust": True,
                "backup_dir": str(backup_dir),
                "audit_log_path": "stderr",
            },
        )
        # Same-family transitions allowed
        assert srv_rw.update_node("c1", {"tags": {"os": "iosxr"}})["success"] is True
        assert srv_rw.update_node("lin1", {"tags": {"os": "openwrt"}})["success"] is True
        assert srv_rw.clone_node("c_prof", "c_same", host="10.0.0.20", tags={"os": "iosxe"})[
            "success"
        ] is True

        # Cross-family, clearing cisco -> "" / {}, unknown <-> huawei, unknown -> cisco DENIED
        disk_before = Path(conf_path).read_bytes()
        assert srv_rw.update_node("c1", {"tags": {"os": "linux"}})["status"] == "denied"
        assert srv_rw.update_node("c1", {"tags": ""})["status"] == "denied"
        assert srv_rw.update_node("c1", {"tags": {}})["status"] == "denied"
        assert srv_rw.update_node("c_prof", {"tags": "@p_linux"})["status"] == "denied"
        assert srv_rw.update_node("c_prof", {"tags": "@p_empty"})["status"] == "denied"
        assert srv_rw.update_node("hw1", {"tags": {"os": "unknown"}})["status"] == "denied"
        assert srv_rw.update_node("unk1", {"tags": {"os": "huawei"}})["status"] == "denied"
        assert srv_rw.update_node("unk1", {"tags": {"os": "cisco ios"}})["status"] == "denied"
        assert srv_rw.clone_node("c_prof", "cl_lin", host="10.0.0.21", tags={"os": "debian"})[
            "status"
        ] == "denied"
        assert srv_rw.clone_node("c_prof", "cl_clr", host="10.0.0.22", tags="@p_empty")[
            "status"
        ] == "denied"
        assert srv_rw.clone_node("hw1", "cl_hw_unk", host="10.0.0.23", tags={"os": "unknown"})[
            "status"
        ] == "denied"
        assert Path(conf_path).read_bytes() == disk_before

        # 2) allow_os_retag=True permits cross-family & clearing
        srv_retag = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "readwrite",
                "allow_os_retag": True,
                "backup_dir": str(backup_dir),
                "audit_log_path": "stderr",
            },
        )
        assert srv_retag.update_node("hw1", {"tags": {"os": "unknown"}})["success"] is True
        assert srv_retag.update_node("c1", {"tags": ""})["success"] is True
        assert srv_retag.clone_node("c_prof", "cl_ok_retag", host="10.0.0.24", tags={"os": "linux"})[
            "success"
        ] is True

        # 3) approval mode: flags warning & produces durable proposal, plus end-to-end add+approve
        srv_app = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "proposal_dir": str(prop_dir),
                "backup_dir": str(backup_dir),
                "audit_log_path": "stderr",
            },
        )
        p_clr = srv_app.update_node("c_prof", {"tags": ""})
        assert p_clr["status"] == "approval_required"
        assert p_clr["os_family_change_warning"] is True

        p_add = srv_app.add_node(
            "xr_approved",
            host="10.0.0.55",
            user="netops",
            password="PlainPassword99!",
            tags={"os": "cisco ios xr"},
        )
        assert p_add["status"] == "approval_required"
        exec_app = ProposalExecutor(
            srv_app.proposal_store,
            config_path=conf_path,
            key_path=str(inv_dir / ".osk"),
            backup_dir=str(backup_dir),
            policy_engine=srv_app.policy_engine,
            audit_logger=srv_app.audit_logger,
        )
        app_res = exec_app.approve_proposal(p_add["proposal_id"], reason="spec09 e2e")
        assert app_res["success"] is True
        assert srv_app.search_nodes(os="iosxr")["nodes"][0]["node"] == "xr_approved"

        # 4) Pre-SPEC09 pending proposal signature compatibility
        p_pre = srv_app.add_node(
            "pre_spec09_node",
            host="10.0.0.66",
            user="netops",
            tags={"os": "cisco_ios"},
        )
        pid_pre = p_pre["proposal_id"]
        prop_file = prop_dir / f"{pid_pre}.json"
        raw_doc = json.loads(prop_file.read_text(encoding="utf-8"))
        # Verify an older pre-SPEC09 signature format verified with identical store HMAC key
        expected_sha256 = f"sha256:{hashlib.sha256(raw_doc['diff'].encode('utf-8')).hexdigest()}"
        assert raw_doc["diff_sha256"] == expected_sha256
        rec_pre = srv_app.proposal_store.get_proposal(pid_pre)
        assert _compute_proposal_digest(srv_app.proposal_store.hmac_key, rec_pre) == raw_doc["proposal_digest"]
        assert compute_mutation_fingerprint(
            srv_app.proposal_store.hmac_key,
            {
                "action": "add_node",
                "target": "pre_spec09_node",
                "mutation": {
                    "unique_id": "pre_spec09_node",
                    "is_folder": False,
                    "data": {"host": "10.0.0.66", "user": "netops", "tags": {"os": "cisco_ios"}},
                },
            },
        ) == rec_pre.mutation_fingerprint
        assert exec_app.approve_proposal(pid_pre, reason="pre-spec09 compat")["success"] is True


# =============================================================================
# 2. validate_playbook Axis B Policy Dry-Run & 5-Tool Equivalence
# =============================================================================


class TestSpec09ValidatePlaybookDryRun:
    def test_five_tool_equivalence_and_run_playbook_schema_parity(self, tmp_path):
        conf_path = _write_inventory(
            tmp_path / "inv",
            connections={
                "xr1": _base_node("xr1", host="10.0.0.1", os_name="cisco ios xr"),
                "ow1": _base_node("ow1", host="10.0.0.2", os_name="openwrt"),
                "hw1": _base_node("hw1", host="10.0.0.3", os_name="huawei"),
                "locked_f": {
                    "type": "folder",
                    "r_f": _base_node("r_f", host="10.0.0.4", os_name="cisco ios xr"),
                },
            },
        )
        srv_ro = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "device_mode": "readonly",
                "max_target_nodes": 5,
                "allow_wildcards": True,
                "audit_log_path": "stderr",
            },
        )
        srv_ro.services.execution.run_commands = MagicMock(
            return_value={"xr1": {"output": "XR", "status": 0}}
        )
        srv_ro.services.execution.test_commands = MagicMock(
            return_value={"xr1": {"assertions": {"XR": True}, "output": "XR", "status": 0}}
        )

        # Allowed command across all 5 tools
        pb_ok = yaml.safe_dump(
            {
                "tasks": [
                    {
                        "name": "t_ok",
                        "action": "test",
                        "nodes": "xr1",
                        "commands": ["show version"],
                        "expected": ["XR"],
                        "output": "stdout",
                    }
                ]
            }
        )
        assert srv_ro.explain_policy("xr1", ["show version"])["allowed"] is True
        assert srv_ro.run_commands("xr1", ["show version"])["status"] == "success"
        assert srv_ro.test_commands("xr1", ["show version"], expected=["XR"])["status"] == "success"
        assert srv_ro.run_playbook(pb_ok)["status"] == "success"
        val_ok = srv_ro.validate_playbook(pb_ok)
        assert val_ok["valid"] is True
        assert val_ok["decision"] == "allowed"

        # Denied configure command on readonly across all 5 tools
        pb_den = yaml.safe_dump(
            {
                "tasks": [
                    {
                        "name": "t_den",
                        "action": "test",
                        "nodes": "xr1",
                        "commands": ["configure terminal"],
                        "expected": ["RP"],
                        "output": "stdout",
                    }
                ]
            }
        )
        assert srv_ro.explain_policy("xr1", ["configure terminal"])["allowed"] is False
        assert srv_ro.run_commands("xr1", ["configure terminal"])["status"] == "denied"
        assert (
            srv_ro.test_commands("xr1", ["configure terminal"], expected=["RP"])["status"]
            == "denied"
        )
        assert srv_ro.run_playbook(pb_den)["status"] == "denied"
        val_den = srv_ro.validate_playbook(pb_den)
        assert val_den["valid"] is False
        assert val_den["decision"] == "denied"
        assert "Permission denied on target 'xr1' (nos_cisco)" in val_den["error"]

        # Mixed-OS batch denial across all 5 tools ("show version" allowed on xr1/hw1, denied on ow1)
        pb_mix = yaml.safe_dump(
            {
                "tasks": [
                    {
                        "name": "t_mix",
                        "action": "run",
                        "nodes": "xr1|ow1|hw1",
                        "commands": ["show version"],
                        "output": "stdout",
                    }
                ]
            }
        )
        assert srv_ro.explain_policy("xr1|ow1|hw1", ["show version"])["allowed"] is False
        assert srv_ro.run_commands("xr1|ow1|hw1", ["show version"])["status"] == "denied"
        assert (
            srv_ro.test_commands("xr1|ow1|hw1", ["show version"], expected=["v"])["status"]
            == "denied"
        )
        assert srv_ro.run_playbook(pb_mix)["status"] == "denied"
        assert srv_ro.validate_playbook(pb_mix)["decision"] == "denied"

        # Write-folder denial on L1_CONFIGURE across all 5 tools
        srv_cfg = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "device_mode": "configure",
                "deny_write_folders": ["locked_f"],
                "audit_log_path": "stderr",
            },
        )
        pb_wf = yaml.safe_dump(
            {
                "tasks": [
                    {
                        "name": "t_wf",
                        "action": "run",
                        "nodes": "r_f@locked_f",
                        "commands": ["configure terminal"],
                        "output": "stdout",
                    }
                ]
            }
        )
        assert srv_cfg.explain_policy("r_f@locked_f", ["configure terminal"])["allowed"] is False
        assert srv_cfg.run_commands("r_f@locked_f", ["configure terminal"])["status"] == "denied"
        assert (
            srv_cfg.test_commands("r_f@locked_f", ["configure terminal"], expected=["RP"])["status"]
            == "denied"
        )
        assert srv_cfg.run_playbook(pb_wf)["status"] == "denied"
        val_wf = srv_cfg.validate_playbook(pb_wf)
        assert val_wf["valid"] is False
        assert val_wf["decision"] == "denied"
        assert "Permission denied:" in val_wf["error"]

        # Schema parity: duplicate task names, empty commands, empty/unsafe expected in test
        bad_playbooks = [
            yaml.safe_dump(
                {
                    "tasks": [
                        {
                            "name": "dup",
                            "action": "run",
                            "nodes": "xr1",
                            "commands": ["show version"],
                            "output": "stdout",
                        },
                        {
                            "name": "dup",
                            "action": "run",
                            "nodes": "xr1",
                            "commands": ["show version"],
                            "output": "stdout",
                        },
                    ]
                }
            ),
            yaml.safe_dump(
                {
                    "tasks": [
                        {
                            "name": "empty_cmd",
                            "action": "run",
                            "nodes": "xr1",
                            "commands": [],
                            "output": "stdout",
                        }
                    ]
                }
            ),
            yaml.safe_dump(
                {
                    "tasks": [
                        {
                            "name": "empty_exp",
                            "action": "test",
                            "nodes": "xr1",
                            "commands": ["show version"],
                            "expected": [""],
                            "output": "stdout",
                        }
                    ]
                }
            ),
            yaml.safe_dump(
                {
                    "tasks": [
                        {
                            "name": "bad_exp",
                            "action": "test",
                            "nodes": "xr1",
                            "commands": ["show version"],
                            "expected": ["(a+)+$"],
                            "output": "stdout",
                        }
                    ]
                }
            ),
        ]
        for bad_pb in bad_playbooks:
            v_res = srv_ro.validate_playbook(bad_pb)
            r_res = srv_ro.run_playbook(bad_pb)
            assert v_res["valid"] is False
            assert v_res["decision"] == "error"
            assert r_res["status"] == "error"

    def test_validate_playbook_target_branches_stale_budget_truncation_and_precedence(
        self, tmp_path
    ):
        conf_path = _write_inventory(
            tmp_path / "inv",
            connections={
                "r1": _base_node("r1", host="10.0.0.1", os_name="cisco ios xr"),
                "r2": _base_node("r2", host="10.0.0.2", os_name="cisco ios xr"),
                "bastion": _base_node("bastion", host="10.0.0.10", os_name="linux"),
                "behind_jh": _base_node(
                    "behind_jh", host="10.0.0.20", os_name="cisco", jumphost="bastion"
                ),
                "k8s_only": _base_node("k8s_only", host="10.0.0.12", protocol="kubectl"),
                "k8s_jh": _base_node("k8s_jh", host="10.0.0.11", protocol="kubectl"),
                "behind_bad_jh": _base_node(
                    "behind_bad_jh", host="10.0.0.21", os_name="cisco", jumphost="k8s_jh"
                ),
                "cyc_a": _base_node("cyc_a", host="10.0.0.30", jumphost="cyc_b"),
                "cyc_b": _base_node("cyc_b", host="10.0.0.31", jumphost="cyc_c"),
                "cyc_c": _base_node("cyc_c", host="10.0.0.32", jumphost="cyc_d"),
                "cyc_d": _base_node("cyc_d", host="10.0.0.33", jumphost="cyc_e"),
                "cyc_e": _base_node("cyc_e", host="10.0.0.34", jumphost="cyc_f"),
                "cyc_f": _base_node("cyc_f", host="10.0.0.35", jumphost="cyc_a"),
                "deny_me": _base_node("deny_me", host="10.0.0.40", os_name="cisco"),
                "prod_f": {
                    "type": "folder",
                    "sub_r": _base_node("sub_r", host="10.0.0.50", os_name="cisco"),
                },
            },
        )
        audit_file = tmp_path / "audit.jsonl"
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "device_mode": "readonly",
                "deny_target_patterns": ["^deny_"],
                "audit_log_path": str(audit_file),
            },
        )

        def _pb(nodes, cmds=("show version",)):
            return yaml.safe_dump(
                {
                    "tasks": [
                        {
                            "name": "t1",
                            "action": "run",
                            "nodes": nodes,
                            "commands": list(cmds),
                            "output": "stdout",
                        }
                    ]
                }
            )

        # Denied branches (cyc_a also blocked as jumphost when block_jumphosts=True)
        for bad_nodes in (
            "@prod_f",
            "r.*",
            "",
            "bastion",
            "k8s_only",
            "k8s_jh",
            "behind_bad_jh",
            "deny_me",
            "cyc_a",
        ):
            res = srv.validate_playbook(_pb(bad_nodes))
            assert res["valid"] is False, bad_nodes
            assert res["decision"] == "denied", bad_nodes

        # Error branches (cyc_a reaches depth>=5 chain error when block_jumphosts=False)
        for err_nodes in ([], "missing_node"):
            res = srv.validate_playbook(_pb(err_nodes))
            assert res["valid"] is False, err_nodes
            assert res["decision"] == "error", err_nodes

        srv_nb = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"block_jumphosts": False, "audit_log_path": "stderr"},
        )
        assert srv_nb.validate_playbook(_pb("cyc_a"))["decision"] == "error"
        assert srv_nb.validate_playbook(_pb("behind_bad_jh"))["decision"] == "denied"

        # max_target_nodes & unsafe regex (allow_wildcards=True)
        srv_wc = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"allow_wildcards": True, "max_target_nodes": 1, "audit_log_path": "stderr"},
        )
        assert srv_wc.validate_playbook(_pb("r[12]"))["decision"] == "denied"
        assert srv_wc.validate_playbook(_pb("(a+)+$"))["decision"] == "error"

        # list_nodes exception -> error
        with patch.object(srv.services.nodes, "list_nodes", side_effect=RuntimeError("boom")):
            assert srv.validate_playbook(_pb("r1"))["decision"] == "error"

        # Remote mode: block_jumphosts=True fails closed; block_jumphosts=False succeeds on full meta
        rem_svc = ServiceProvider(configfile(conf_path), mode="remote", remote_host="ctrl:50051")
        rem_svc.nodes.list_nodes = MagicMock(return_value=["r1"])
        rem_svc.nodes.resolve_public_node_metadata = None  # type: ignore[method-assign]
        rem_svc.nodes.get_node_details = MagicMock(
            return_value={
                "host": "10.0.0.1",
                "port": 22,
                "protocol": "ssh",
                "user": "admin",
                "jumphost": "",
                "tags": {"os": "cisco ios xr"},
            }
        )
        rem_srv_closed = ConnpyMCPServer(
            config=configfile(conf_path), services=rem_svc, policy={"audit_log_path": "stderr"}
        )
        rem_res_closed = rem_srv_closed.validate_playbook(_pb("r1"))
        assert rem_res_closed["decision"] == "error"
        assert rem_res_closed["inventory_mode_remote"] is True

        rem_srv_open = ConnpyMCPServer(
            config=configfile(conf_path),
            services=rem_svc,
            policy={"block_jumphosts": False, "audit_log_path": "stderr"},
        )
        rem_res_open = rem_srv_open.validate_playbook(_pb("r1"))
        assert rem_res_open["valid"] is True
        assert rem_res_open["inventory_mode_remote"] is True

        # Remote mode incomplete metadata & remote target with jumphost fail closed
        rem_svc.nodes.get_node_details = MagicMock(return_value={"host": "10.0.0.1"})
        assert rem_srv_open.validate_playbook(_pb("r1"))["decision"] == "error"
        rem_svc.nodes.get_node_details = MagicMock(
            return_value={
                "host": "10.0.0.1",
                "port": 22,
                "protocol": "ssh",
                "jumphost": "bastion",
                "tags": {"os": "cisco"},
            }
        )
        assert rem_srv_open.validate_playbook(_pb("r1"))["decision"] == "error"

        # nodes_svc is None -> error
        orig_nodes_svc = srv.services.nodes
        srv.services.nodes = None
        try:
            assert srv.validate_playbook(_pb("r1"))["decision"] == "error"
        finally:
            srv.services.nodes = orig_nodes_svc

        # Empty tasks -> valid=True, decision="allowed"
        empty_res = srv.validate_playbook("tasks: []\n")
        assert empty_res["valid"] is True
        assert empty_res["decision"] == "allowed"
        assert empty_res["task_evaluations"] == []

        # Evaluation #51 denial with per-task truncation at 50
        cmds_51 = ["show version"] * 50 + ["reboot"]
        res_51 = srv.validate_playbook(_pb("r1", cmds=cmds_51))
        assert res_51["valid"] is False
        assert res_51["decision"] == "denied"
        te51 = res_51["task_evaluations"][0]
        assert te51["total_command_evaluations"] == 51
        assert len(te51["evaluations"]) == MAX_VALIDATE_EVALUATIONS_PER_TASK
        assert te51["evaluations_truncated"] is True

        # Precomputed > 5000 budget gate -> 0 evaluate_command calls, task_evaluations == []
        cmds_5001 = ["show version"] * (MAX_VALIDATE_EVALUATIONS_GLOBAL + 1)
        with patch.object(
            srv.policy_engine, "evaluate_command", wraps=srv.policy_engine.evaluate_command
        ) as spy_eval:
            res_budget = srv.validate_playbook(_pb("r1", cmds=cmds_5001))
        assert spy_eval.call_count == 0
        assert res_budget["valid"] is False
        assert res_budget["decision"] == "error"
        assert res_budget["budget_exceeded"] is True
        assert res_budget["planned_command_evaluations"] == MAX_VALIDATE_EVALUATIONS_GLOBAL + 1
        assert res_budget["max_command_evaluations"] == MAX_VALIDATE_EVALUATIONS_GLOBAL
        assert res_budget["task_evaluations"] == []

        # error + denied precedence -> denied wins
        pb_prec = yaml.safe_dump(
            {
                "tasks": [
                    {
                        "name": "t_err",
                        "action": "run",
                        "nodes": "missing_x",
                        "commands": ["show version"],
                        "output": "stdout",
                    },
                    {
                        "name": "t_den",
                        "action": "run",
                        "nodes": "r1",
                        "commands": ["reboot"],
                        "output": "stdout",
                    },
                ]
            }
        )
        res_prec = srv.validate_playbook(pb_prec)
        assert res_prec["decision"] == "denied"
        assert "Permission denied" in res_prec["error"]

        # snap.stale=True exposes scrubbed inventory_stale_error
        stale_snap = replace(
            srv.reloader.current_snapshot,
            stale=True,
            last_reload_error=(
                "Failed opening '/tmp/secret_inv/config.yaml' "
                "Bearer StaleLeakSecret12345"
            ),
        )
        with patch.object(srv, "_ensure_fresh_inventory", return_value=stale_snap):
            res_stale = srv.validate_playbook(_pb("r1"))
        assert res_stale["inventory_stale"] is True
        assert "StaleLeakSecret12345" not in res_stale["inventory_stale_error"]
        assert "/tmp/secret_inv" not in res_stale["inventory_stale_error"]
        assert "<redacted-path>" in res_stale["inventory_stale_error"]

        # Step 3 exception scrubbing (OSError, InvalidConfigurationError, HostBusyError) & policy_engine is None
        for exc_obj in (
            OSError("Boom at /etc/connpy/secret.yaml Bearer Step3Leak12345"),
            InvalidConfigurationError("Bad cfg at /var/lib/connpy/c.yaml cnp_pat_Step3Pat1234"),
            HostBusyError("Lock timeout on /run/connpy/lock"),
        ):
            with patch.object(srv, "_ensure_fresh_inventory", side_effect=exc_obj):
                res_exc = srv.validate_playbook(_pb("r1"))
            assert res_exc["valid"] is False
            assert res_exc["decision"] == "error"
            assert "Step3Leak12345" not in res_exc["error"]
            assert "cnp_pat_Step3Pat1234" not in res_exc["error"]
            assert "/etc/connpy/secret.yaml" not in res_exc["error"]
            assert "/var/lib/connpy/c.yaml" not in res_exc["error"]
            assert "/run/connpy/lock" not in res_exc["error"]
            assert "<redacted-path>" in res_exc["error"]

        orig_pe = srv.policy_engine
        srv.policy_engine = None  # type: ignore[assignment]
        try:
            res_nope = srv.validate_playbook(_pb("r1"))
            assert res_nope == {
                "valid": False,
                "decision": "error",
                "error": "PolicyEngine is unavailable",
            }
        finally:
            srv.policy_engine = orig_pe

    def test_validate_playbook_bounded_audit_redacts_before_truncate_and_no_exec(
        self, tmp_path
    ):
        inv_dir = tmp_path / "inv"
        audit_file = tmp_path / "audit_fc.jsonl"
        connections = {
            f"r{i}": _base_node(
                f"r{i}",
                host=f"10.0.1.{i}",
                os_name="cisco ios xr",
                password="GiantNodeSecret999",
            )
            for i in range(60)
        }
        conf_path = _write_inventory(inv_dir, connections=connections)
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "device_mode": "readonly",
                "max_target_nodes": 100,
                "allow_wildcards": True,
                "audit_log_path": str(audit_file),
                "audit_fail_closed": True,
            },
        )
        # Command > 10 KiB with secret straddling offset 250..268 (would slice if truncated first!),
        # plus 59 distinct commands so YAML has no anchors/aliases and stays < 128 KiB.
        giant_cmd = "show " + ("A" * 245) + "GiantNodeSecret999" + ("B" * 10_000)
        distinct_cmds = [giant_cmd] + [f"show version {i} GiantNodeSecret999" for i in range(59)]
        pb_giant = yaml.safe_dump(
            {
                "tasks": [
                    {
                        "name": "giant_t",
                        "action": "run",
                        "nodes": "r.*",
                        "commands": distinct_cmds,
                        "output": "stdout",
                    }
                ]
            }
        )
        with (
            patch.object(HostExecutionLocker, "acquire") as mock_lock,
            patch.object(srv.services.execution, "run_commands") as mock_run,
            patch.object(srv.services.execution, "test_commands") as mock_test,
        ):
            val_res = srv.validate_playbook(pb_giant)
            assert val_res["valid"] is True
            mock_lock.assert_not_called()
            mock_run.assert_not_called()
            mock_test.assert_not_called()

        lines = [ln for ln in audit_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(lines) == 1
        assert len(lines[0].encode("utf-8")) <= MAX_AUDIT_RECORD_BYTES
        rec = json.loads(lines[0])
        assert rec["event_type"] == "validate"
        assert rec["tool"] == "validate_playbook"
        assert len(rec["targets"]) <= 50
        assert len(rec["commands"]) <= 50
        assert "[RE" in rec["commands"][0]
        assert "GiantNodeSecret999" not in lines[0]
        assert "GiantNodeSec" not in lines[0]

        # Audit failure under audit_fail_closed=True stays non-fatal for validate_playbook
        pb_small = yaml.safe_dump(
            {
                "tasks": [
                    {
                        "name": "small_t",
                        "action": "run",
                        "nodes": "r0",
                        "commands": ["show version"],
                        "output": "stdout",
                    }
                ]
            }
        )
        with patch.object(srv.audit_logger, "log", side_effect=OSError("disk full")):
            nonfatal = srv.validate_playbook(pb_small)
        assert nonfatal["valid"] is True

        # Validate-vs-run audit counterexample + concurrent reload_inventory stress
        audit_file.write_text("", encoding="utf-8")
        srv.services.execution.run_commands = MagicMock(
            return_value={"r0": {"output": "ok", "status": 0}}
        )
        assert srv.validate_playbook(pb_small)["valid"] is True
        assert srv.run_playbook(pb_small)["status"] == "success"
        ev_pairs = [
            (json.loads(ln)["event_type"], json.loads(ln)["tool"])
            for ln in audit_file.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        assert ev_pairs == [
            ("validate", "validate_playbook"),
            ("playbook", "run_playbook"),
        ]

        errors: list[BaseException] = []

        def _val_worker():
            try:
                for _ in range(10):
                    r = srv.validate_playbook(pb_small)
                    assert r["valid"] is True
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def _rel_worker():
            try:
                for _ in range(10):
                    r = srv.reload_inventory(force=False)
                    assert r["success"] is True
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=_val_worker) for _ in range(3)] + [
            threading.Thread(target=_rel_worker) for _ in range(3)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)
            assert not t.is_alive()
        assert not errors


# =============================================================================
# 3. reload_inventory(force=False) No-Op, Coalescing, Error Transitions & FIFO
# =============================================================================


class TestSpec09ReloaderCoalescingAndLiveness:
    def test_large_config_unchanged_and_barrier_modified_coalescing(self, tmp_path):
        inv_dir = tmp_path / "inv"
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})
        with open(conf_path, "a", encoding="utf-8") as fp:
            fp.write("# " + ("X" * 1_100_000) + "\n")
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"audit_log_path": "stderr"},
        )

        conf_reads = 0
        count_lock = threading.Lock()
        orig_read = _read_trusted_file_bytes

        def _counting_read(path: str):
            nonlocal conf_reads
            if os.path.abspath(path) == os.path.abspath(conf_path):
                with count_lock:
                    conf_reads += 1
            return orig_read(path)

        # Unchanged > 1 MiB across 12 concurrent threads -> 0 reads, revision 0
        with patch("connpy.mcp_core.reloader._read_trusted_file_bytes", side_effect=_counting_read):
            barrier = threading.Barrier(12)
            results: list[dict] = []
            res_lock = threading.Lock()

            def _worker():
                barrier.wait(timeout=5.0)
                res = srv.reload_inventory(force=False)
                with res_lock:
                    results.append(res)

            threads = [threading.Thread(target=_worker) for _ in range(12)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)
                assert not t.is_alive()

        assert conf_reads == 0
        assert srv.reloader.current_snapshot.revision == 0
        assert all(r["success"] is True and r["reloaded"] is False for r in results)

        # Modify > 1 MiB config -> 12 barrier-synced threads -> exactly 1 conf read, revision == 1
        _write_inventory(
            inv_dir,
            connections={"r1": _base_node("r1"), "r2": _base_node("r2", host="10.0.0.2")},
        )
        with open(conf_path, "a", encoding="utf-8") as fp:
            fp.write("# " + ("Y" * 1_100_000) + "\n")

        with patch("connpy.mcp_core.reloader._read_trusted_file_bytes", side_effect=_counting_read):
            barrier2 = threading.Barrier(12)
            results2: list[dict] = []

            def _worker2():
                barrier2.wait(timeout=5.0)
                res = srv.reload_inventory(force=False)
                with res_lock:
                    results2.append(res)

            threads2 = [threading.Thread(target=_worker2) for _ in range(12)]
            for t in threads2:
                t.start()
            for t in threads2:
                t.join(timeout=10.0)
                assert not t.is_alive()

        assert conf_reads == 1
        assert srv.reloader.current_snapshot.revision == 1
        assert all(r["success"] is True and r["revision"] == 1 for r in results2)
        assert "r2" in srv.list_nodes()

    @pytest.mark.parametrize("min_interval_ms", [0, 5000])
    def test_small_config_sequential_and_concurrent_unchanged_bursts(
        self, tmp_path, min_interval_ms: int
    ):
        inv_dir = tmp_path / "inv"
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})

        # Sequential 10-call unchanged burst -> exactly 1 conf read
        srv_seq = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"reload_min_interval_ms": min_interval_ms, "audit_log_path": "stderr"},
        )
        seq_reads = 0
        orig_read = _read_trusted_file_bytes

        def _seq_counter(path: str):
            nonlocal seq_reads
            if os.path.abspath(path) == os.path.abspath(conf_path):
                seq_reads += 1
            return orig_read(path)

        with patch("connpy.mcp_core.reloader._read_trusted_file_bytes", side_effect=_seq_counter):
            for _ in range(10):
                r = srv_seq.reload_inventory(force=False)
                assert r["success"] is True
                assert r["reloaded"] is False
        assert seq_reads == 1
        assert srv_seq.reloader.current_snapshot.revision == 0

        # Concurrent 12-thread unchanged burst -> 1 <= conf_reads <= 2
        srv_conc = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"reload_min_interval_ms": min_interval_ms, "audit_log_path": "stderr"},
        )
        conc_reads = 0
        c_lock = threading.Lock()

        def _conc_counter(path: str):
            nonlocal conc_reads
            if os.path.abspath(path) == os.path.abspath(conf_path):
                with c_lock:
                    conc_reads += 1
            return orig_read(path)

        with patch("connpy.mcp_core.reloader._read_trusted_file_bytes", side_effect=_conc_counter):
            barrier = threading.Barrier(12)
            out: list[dict] = []
            o_lock = threading.Lock()

            def _worker():
                barrier.wait(timeout=5.0)
                r = srv_conc.reload_inventory(force=False)
                with o_lock:
                    out.append(r)

            threads = [threading.Thread(target=_worker) for _ in range(12)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)
                assert not t.is_alive()

        assert 1 <= conc_reads <= 2
        assert all(r["success"] is True and r["reloaded"] is False for r in out)

    def test_interleaving_error_baseexception_deadline_and_fifo(self, tmp_path):
        inv_dir = tmp_path / "inv"
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})

        # 1) Leader paused in Phase 1 while Thread B writes V2 & calls reload_inventory -> sees V2
        srv_int = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"audit_log_path": "stderr"},
        )
        orig_read = _read_trusted_file_bytes
        leader_read_v1 = threading.Event()
        release_leader = threading.Event()
        read_call_num = 0

        def _interleave_read(path: str):
            nonlocal read_call_num
            if os.path.abspath(path) == os.path.abspath(conf_path):
                read_call_num += 1
                if read_call_num == 1:
                    fp_v1, bytes_v1 = orig_read(path)
                    leader_read_v1.set()
                    assert release_leader.wait(timeout=5.0)
                    return fp_v1, bytes_v1
            return orig_read(path)

        res_b_holder: list[dict] = []
        with patch("connpy.mcp_core.reloader._read_trusted_file_bytes", side_effect=_interleave_read):
            t_a = threading.Thread(target=lambda: srv_int.reload_inventory(force=False))
            t_a.start()
            assert leader_read_v1.wait(timeout=5.0)

            time.sleep(0.01)
            _write_inventory(
                inv_dir,
                connections={"r1": _base_node("r1"), "r_v2": _base_node("r_v2", host="10.0.0.2")},
            )
            t_b = threading.Thread(
                target=lambda: res_b_holder.append(srv_int.reload_inventory(force=False))
            )
            t_b.start()
            time.sleep(0.05)
            release_leader.set()
            t_a.join(timeout=5.0)
            t_b.join(timeout=5.0)

        assert res_b_holder and res_b_holder[0]["success"] is True
        assert "r_v2" in srv_int.list_nodes()

        # 2) Leader raises HostBusyError -> N waiters receive distinct HostBusyError instances
        srv_err = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"audit_log_path": "stderr"},
        )
        leader_in_flight = threading.Event()
        release_err_leader = threading.Event()
        err_lock = threading.Lock()
        call_idx = 0

        def _busy_phase(**kwargs):
            nonlocal call_idx
            del kwargs
            with err_lock:
                call_idx += 1
                cur = call_idx
            if cur == 1:
                leader_in_flight.set()
                assert release_err_leader.wait(timeout=5.0)
            raise HostBusyError("Simulated busy reload lock")

        raised_excs: list[HostBusyError] = []
        exc_list_lock = threading.Lock()

        def _waiter_busy():
            try:
                srv_err.reloader.ensure_fresh(
                    force=False, allow_busy_fallback=False, bypass_throttle=True
                )
            except HostBusyError as exc:
                with exc_list_lock:
                    raised_excs.append(exc)

        with patch.object(srv_err.reloader, "_execute_phase1_and_phase2", side_effect=_busy_phase):
            t0 = threading.Thread(target=_waiter_busy)
            t0.start()
            assert leader_in_flight.wait(timeout=5.0)
            waiters = [threading.Thread(target=_waiter_busy) for _ in range(4)]
            for w in waiters:
                w.start()
            time.sleep(0.05)
            release_err_leader.set()
            t0.join(timeout=5.0)
            for w in waiters:
                w.join(timeout=5.0)

        assert len(raised_excs) == 5
        assert len({id(e) for e in raised_excs}) == 5

        # 3) Custom BaseException in Leader -> Thread B wakes promptly (< 2s), claims E+1, succeeds
        class _CustomBaseAbort(BaseException):
            pass

        srv_base = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"audit_log_path": "stderr"},
        )
        orig_exec = srv_base.reloader._execute_phase1_and_phase2
        base_entered = threading.Event()
        base_release = threading.Event()
        base_call = 0

        def _base_abort(**kwargs):
            nonlocal base_call
            base_call += 1
            if base_call == 1:
                base_entered.set()
                assert base_release.wait(timeout=5.0)
                raise _CustomBaseAbort("aborted")
            return orig_exec(**kwargs)

        base_thread_exc: list[BaseException] = []
        waiter_res: list[dict] = []

        def _leader_base():
            try:
                srv_base.reload_inventory(force=False)
            except BaseException as exc:  # noqa: BLE001
                base_thread_exc.append(exc)

        with patch.object(srv_base.reloader, "_execute_phase1_and_phase2", side_effect=_base_abort):
            tl = threading.Thread(target=_leader_base)
            tl.start()
            assert base_entered.wait(timeout=5.0)
            t_wait = threading.Thread(
                target=lambda: waiter_res.append(srv_base.reload_inventory(force=False))
            )
            t_wait.start()
            time.sleep(0.05)
            t_start = time.monotonic()
            base_release.set()
            tl.join(timeout=5.0)
            t_wait.join(timeout=2.0)
            elapsed = time.monotonic() - t_start

        assert elapsed < 2.0
        assert len(base_thread_exc) == 1 and isinstance(base_thread_exc[0], _CustomBaseAbort)
        assert waiter_res and waiter_res[0]["success"] is True and waiter_res[0]["stale"] is False

        # 4) Ready result at wake-up deadline does NOT spuriously raise HostBusyError
        srv_dl = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"audit_log_path": "stderr"},
        )
        orig_dl_check = srv_dl.reloader._run_leader_check
        dl1_entered = threading.Event()
        dl1_release = threading.Event()
        dl2_entered = threading.Event()
        dl2_release = threading.Event()
        dl_calls = 0

        def _dl_check(**kwargs):
            nonlocal dl_calls
            dl_calls += 1
            if dl_calls == 1:
                dl1_entered.set()
                assert dl1_release.wait(timeout=5.0)
            elif dl_calls == 2:
                dl2_entered.set()
                assert dl2_release.wait(timeout=5.0)
            return orig_dl_check(**kwargs)

        orig_monotonic = time.monotonic
        dl_w1_tid: list[int] = []
        dl_w2_tid: list[int] = []
        dl_w1_calls = 0
        dl_w2_calls = 0
        w1_entering_wait = threading.Event()
        w2_entering_wait = threading.Event()
        deadline_expired = threading.Event()

        def _deadline_monotonic() -> float:
            nonlocal dl_w1_calls, dl_w2_calls
            tid = threading.get_ident()
            if dl_w1_tid and tid == dl_w1_tid[0]:
                dl_w1_calls += 1
                if dl_w1_calls == 2:
                    w1_entering_wait.set()
                return orig_monotonic()
            if dl_w2_tid and tid == dl_w2_tid[0]:
                dl_w2_calls += 1
                if dl_w2_calls == 1:
                    return 100.0  # deadline = 130.0
                if not deadline_expired.is_set():
                    if dl_w2_calls == 2:
                        w2_entering_wait.set()
                    return 128.0  # remaining = 2.0s while waiting
                return 200.0  # past deadline on any wake-up check
            return orig_monotonic()

        dl_out: list[object] = []
        dl_errs: list[BaseException] = []
        dl_lock = threading.Lock()

        def _dl_w1_fn():
            dl_w1_tid.append(threading.get_ident())
            try:
                res = srv_dl.reloader.ensure_fresh(
                    force=False, allow_busy_fallback=False, bypass_throttle=True
                )
                with dl_lock:
                    dl_out.append(res)
            except BaseException as exc:  # noqa: BLE001
                with dl_lock:
                    dl_errs.append(exc)

        def _deadline_waiter():
            dl_w2_tid.append(threading.get_ident())
            try:
                res = srv_dl.reloader.ensure_fresh(
                    force=False, allow_busy_fallback=False, bypass_throttle=True
                )
                with dl_lock:
                    dl_out.append(res)
            except BaseException as exc:  # noqa: BLE001
                with dl_lock:
                    dl_errs.append(exc)

        with (
            patch.object(srv_dl.reloader, "_run_leader_check", side_effect=_dl_check),
            patch("connpy.mcp_core.reloader.time.monotonic", side_effect=_deadline_monotonic),
        ):
            t_dl_l = threading.Thread(
                target=lambda: srv_dl.reloader.ensure_fresh(
                    force=False, allow_busy_fallback=False, bypass_throttle=True
                )
            )
            t_dl_l.start()
            assert dl1_entered.wait(timeout=5.0)
            t_dl_w1 = threading.Thread(target=_dl_w1_fn)
            t_dl_w1.start()
            assert w1_entering_wait.wait(timeout=5.0)
            time.sleep(0.02)
            t_dl_w2 = threading.Thread(target=_deadline_waiter)
            t_dl_w2.start()
            assert w2_entering_wait.wait(timeout=5.0)
            time.sleep(0.02)
            dl1_release.set()
            assert dl2_entered.wait(timeout=5.0)
            time.sleep(0.02)
            deadline_expired.set()
            dl2_release.set()
            t_dl_l.join(timeout=5.0)
            t_dl_w1.join(timeout=5.0)
            t_dl_w2.join(timeout=5.0)

        assert not dl_errs
        assert len(dl_out) == 2 and all(s.stale is False for s in dl_out)

        # 5) FIFO counterexample -> returns promptly (< 2s) with status="error", stale=True
        fifo_dir = tmp_path / "fifo_inv"
        fifo_conf = _write_inventory(fifo_dir, connections={"r1": _base_node("r1")})
        srv_fifo = ConnpyMCPServer(
            config=configfile(fifo_conf),
            policy={"audit_log_path": "stderr"},
        )
        os.unlink(fifo_conf)
        os.mkfifo(fifo_conf)
        t0_fifo = time.monotonic()
        fifo_res = srv_fifo.reload_inventory(force=False)
        fifo_elapsed = time.monotonic() - t0_fifo
        assert fifo_elapsed < 2.0
        assert fifo_res["status"] == "error"
        assert fifo_res["stale"] is True

    def test_layer_characterization_utime_immediate_detection_and_stale_recovery(
        self, tmp_path, shared_osk_pem
    ):
        inv_dir = tmp_path / "inv"
        shared_dir = tmp_path / "shared"
        shared_conf = _write_inventory(
            shared_dir,
            connections={"sh1": _base_node("sh1", host="10.9.0.1")},
            filename="shared.yaml",
        )
        conf_path = _write_inventory(
            inv_dir,
            connections={"r1": _base_node("r1", host="10.0.0.1")},
            osk_pem=shared_osk_pem,
        )
        folder_path = inv_dir / ".folder"
        folder_path.write_text(str(inv_dir), encoding="utf-8")
        os.chmod(folder_path, 0o600)

        cfg = configfile(conf_path)
        cfg._shared_config = configfile(shared_conf)
        srv = ConnpyMCPServer(
            config=cfg,
            policy={"reload_min_interval_ms": 5000, "audit_log_path": "stderr"},
        )

        # Warm bypass cooldown via initial reload_inventory(force=False)
        assert srv.reload_inventory(force=False)["reloaded"] is False

        # Same-size overwrite preserving st_mtime_ns -> force=False is O(1) no-op, force=True detects
        st_orig = os.stat(conf_path)
        orig_text = Path(conf_path).read_text(encoding="utf-8")
        assert "10.0.0.1" in orig_text
        same_size_text = orig_text.replace("10.0.0.1", "10.0.0.9")
        assert len(same_size_text) == len(orig_text)
        Path(conf_path).write_text(same_size_text, encoding="utf-8")
        os.utime(conf_path, ns=(st_orig.st_atime_ns, st_orig.st_mtime_ns))

        assert srv.reload_inventory(force=False)["reloaded"] is False
        assert srv.get_node_info("r1")["host"] == "10.0.0.1"
        assert srv.reload_inventory(force=True)["reloaded"] is True
        assert srv.get_node_info("r1")["host"] == "10.0.0.9"

        # Immediate detection within 0.25s cooldown on edit, touch, chmod 0o777, .osk, .folder, shared
        # a) edit
        time.sleep(0.01)
        _write_inventory(
            inv_dir,
            connections={"r1": _base_node("r1", host="10.0.0.9"), "r2": _base_node("r2", host="10.0.0.2")},
        )
        assert srv.reload_inventory(force=False)["reloaded"] is True
        assert "r2" in srv.list_nodes()

        # b) touch (new mtime_ns)
        st_cur = os.stat(conf_path)
        os.utime(conf_path, ns=(st_cur.st_atime_ns, st_cur.st_mtime_ns + 1_000_000_000))
        assert srv.reload_inventory(force=False)["reloaded"] is True

        # c) .osk change
        from Crypto.PublicKey import RSA

        osk_path = inv_dir / ".osk"
        st_osk = os.stat(osk_path)
        osk_path.write_bytes(RSA.generate(2048).export_key())
        os.chmod(osk_path, 0o600)
        os.utime(osk_path, ns=(st_osk.st_atime_ns, st_osk.st_mtime_ns + 1_000_000_000))
        assert srv.reload_inventory(force=False)["reloaded"] is True

        # d) .folder change
        st_fld = os.stat(folder_path)
        folder_path.write_text("sub", encoding="utf-8")
        os.chmod(folder_path, 0o600)
        os.utime(folder_path, ns=(st_fld.st_atime_ns, st_fld.st_mtime_ns + 1_000_000_000))
        assert srv.reload_inventory(force=False)["reloaded"] is True

        # e) shared_config change
        st_sh = os.stat(shared_conf)
        _write_inventory(
            shared_dir,
            connections={"sh1": _base_node("sh1", host="10.9.0.1"), "sh2": _base_node("sh2", host="10.9.0.2")},
            filename="shared.yaml",
        )
        os.utime(shared_conf, ns=(st_sh.st_atime_ns, st_sh.st_mtime_ns + 1_000_000_000))
        assert srv.reload_inventory(force=False)["reloaded"] is True

        # f) chmod 0o777 -> immediate error / stale=True
        os.chmod(conf_path, 0o777)
        try:
            with patch("connpy.mcp_core.reloader._is_readonly_mount", return_value=False):
                bad_perm = srv.reload_inventory(force=False)
                assert bad_perm["status"] == "error"
                assert bad_perm["stale"] is True
        finally:
            os.chmod(conf_path, 0o600)

        # Recover from chmod 0o777
        assert srv.reload_inventory(force=False)["stale"] is False

        # Failure -> failed rebuild -> recovery
        Path(conf_path).write_text(":::corrupt: [yaml\n", encoding="utf-8")
        r_fail1 = srv.reload_inventory(force=False)
        assert r_fail1["status"] == "error"
        assert r_fail1["stale"] is True

        Path(conf_path).write_text("not_a_dict_yaml\n", encoding="utf-8")
        r_fail2 = srv.reload_inventory(force=False)
        assert r_fail2["status"] == "error"
        assert r_fail2["stale"] is True

        _write_inventory(
            inv_dir,
            connections={"r1": _base_node("r1", host="10.0.0.1"), "r_rec": _base_node("r_rec", host="10.0.0.3")},
        )
        r_ok = srv.reload_inventory(force=False)
        assert r_ok["status"] == "success"
        assert r_ok["stale"] is False
        assert r_ok["reloaded"] is True
        assert "r_rec" in srv.list_nodes()
