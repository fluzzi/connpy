"""SPEC-17 Test Suite: Stateful NOS Config-Block Policy Evaluation & Playbook action='configure'."""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import anyio
import mcp.types as mcp_types
import pytest
import yaml
from mcp.client.session import ClientSession
from mcp.shared.memory import create_client_server_memory_streams

from connpy.ai import PLAYBOOK_BUILDER_SYSTEM_PROMPT, PlaybookBuilderAgent
from connpy.cli.help_text import get_instructions
from connpy.cli.run_handler import RunHandler
from connpy.configfile import configfile
from connpy.core import node as connpy_node_hook
from connpy.mcp_core import (
    CommandTier,
    PolicyConfig,
    PolicyEngine,
    classify_command,
    classify_command_sequence,
)
from connpy.mcp_server import ConnpyMCPServer


@pytest.fixture(scope="module")
def shared_osk_pem() -> bytes:
    """Generate one RSA-2048 keypair per module."""
    from Crypto.PublicKey import RSA

    return RSA.generate(2048).export_key()


def _mkdir_secure(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _node_entry(
    *,
    host: str = "10.10.1.1",
    port: int = 22,
    protocol: str = "ssh",
    user: str = "admin",
    os_name: str = "iosxr",
) -> dict[str, Any]:
    return {
        "type": "connection",
        "host": host,
        "port": port,
        "protocol": protocol,
        "user": user,
        "tags": {"os": os_name},
    }


def _write_inv(
    root_dir: Path,
    *,
    connections: dict[str, Any] | None = None,
    osk_pem: bytes | None = None,
    filename: str = "config.yaml",
) -> str:
    os.makedirs(root_dir, mode=0o700, exist_ok=True)
    os.chmod(root_dir, 0o700)
    conf_path = root_dir / filename
    payload = {
        "config": {"default_context": "all", "contexts": {}, "case": True},
        "connections": connections if connections is not None else {},
        "profiles": {},
    }
    conf_path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    os.chmod(conf_path, 0o600)
    if osk_pem is not None:
        osk_path = root_dir / ".osk"
        osk_path.write_bytes(osk_pem)
        os.chmod(osk_path, 0o600)
    return str(conf_path)


def _make_spec17_server(
    tmp_path: Path,
    osk_pem: bytes,
    *,
    connections: dict[str, Any] | None = None,
    policy_overrides: dict[str, Any] | None = None,
    name: str = "spec17",
) -> tuple[ConnpyMCPServer, str, Path]:
    base = _mkdir_secure(tmp_path / name)
    inv_dir = _mkdir_secure(base / "inv")
    prop_dir = _mkdir_secure(base / "proposals")
    backup_dir = _mkdir_secure(base / "backups")
    audit_path = base / "audit.jsonl"

    default_conns: dict[str, Any] = {
        "dish": {
            "type": "folder",
            "sandbox": {
                "type": "subfolder",
                "xr_sb": _node_entry(host="10.1.0.1", os_name="iosxr"),
                "eos_sb": _node_entry(host="10.1.0.2", os_name="arista_eos"),
                "junos_sb": _node_entry(host="10.1.0.3", os_name="junos"),
                "vrouter_sb": _node_entry(host="10.1.0.4", os_name="6wind"),
            },
            "int": {
                "type": "subfolder",
                "xr_int": _node_entry(host="10.2.0.1", os_name="iosxr"),
            },
            "onprem": {
                "type": "subfolder",
                "xr_onprem": _node_entry(host="10.3.0.1", os_name="iosxr"),
            },
            "unlisted": {
                "type": "subfolder",
                "xr_unlisted": _node_entry(host="10.4.0.1", os_name="iosxr"),
            },
        },
        "home": {
            "type": "folder",
            "xr_home": _node_entry(host="10.5.0.1", os_name="iosxr"),
        },
    }

    conf_path = _write_inv(
        inv_dir,
        connections=connections if connections is not None else default_conns,
        osk_pem=osk_pem,
    )
    cfg = configfile(conf=conf_path, key=str(inv_dir / ".osk"))
    pol: dict[str, Any] = {
        "inventory_mode": "readonly",
        "approval_mode": "cli-signed",
        "device_mode": "configure",
        "allow_destructive": False,
        "allow_folder_targets": True,
        "allow_wildcards": True,
        "max_target_nodes": 10,
        "allowed_write_folders": ("@sandbox@dish",),
        "elicit_write_folders": ("@int@dish", "@home"),
        "deny_write_folders": ("@onprem@dish",),
        "proposal_dir": str(prop_dir),
        "backup_dir": str(backup_dir),
        "audit_log_path": str(audit_path),
        "audit_fail_closed": True,
    }
    if policy_overrides:
        pol.update(policy_overrides)
    srv = ConnpyMCPServer(config=cfg, policy=pol)
    return srv, conf_path, audit_path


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

    def __init__(self, output_bytes: bytes = b"ok\nRP/0/RP0/CPU0:r1#") -> None:
        self.logfile_read = None
        self._output_bytes = output_bytes
        self.before = b""
        self.after = b""
        self.exitstatus = 0
        self.sent_lines: list[str] = []

    def expect(self, _expects: Any, timeout: Any = None) -> int:
        return 0

    def setwinsize(self, _rows: int, _cols: int) -> None:
        return None

    def sendline(self, line: str = "") -> int:
        self.sent_lines.append(line)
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
    output_bytes: bytes = b"ok\nRP/0/RP0/CPU0:r1#",
) -> None:
    real_node_cls = connpy_node_hook.cls

    def _fake_connect(self, **_kwargs):
        child = _DummyPexpectChild(output_bytes=output_bytes)
        if recorded_nodes is not None:
            recorded_nodes.append({
                "unique": self.unique,
                "host": self.host,
                "port": self.port,
                "child": child,
            })
        self.child = child
        return True

    monkeypatch.setattr(real_node_cls, "_connect", _fake_connect)


IOSXR_PIM_BLOCK: list[str] = [
    "configure terminal",
    "!",
    "multicast-routing",
    "address-family ipv6",
    "interface Bundle-Ether100",
    "enable",
    "router pim",
    "no shutdown",
    "root",
    "commit",
    "commit label x",
    "end",
]


class TestSpec17StatefulConfigBlocks:
    def test_1_iosxr_block_passes_classifier_explain_run_validate_and_playbook(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        tiers = classify_command_sequence(IOSXR_PIM_BLOCK, os_family="nos_cisco")
        assert len(tiers) == len(IOSXR_PIM_BLOCK)
        assert all(t == CommandTier.L1_CONFIGURE for t, _ in tiers)

        srv, _, _ = _make_spec17_server(tmp_path, shared_osk_pem, name="t1_iosxr")
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)

        exp = srv.explain_policy("xr_sb@sandbox@dish", IOSXR_PIM_BLOCK)
        assert exp["status"] == "success"
        assert exp["allowed"] is True
        assert exp["decision"] == "allowed"
        assert len(exp["evaluations"]) == len(IOSXR_PIM_BLOCK)
        assert all(ev["tier"] == "L1_CONFIGURE" and ev["allowed"] for ev in exp["evaluations"])

        run_res = srv.run_commands("xr_sb@sandbox@dish", IOSXR_PIM_BLOCK)
        assert run_res["status"] == "success"
        assert len(recorded) == 1

        for act in ("run", "configure"):
            pb = yaml.safe_dump({
                "tasks": [{
                    "name": f"pim_{act}",
                    "action": act,
                    "nodes": "xr_sb@sandbox@dish",
                    "commands": IOSXR_PIM_BLOCK,
                    "output": "stdout",
                }]
            })
            val_res = srv.validate_playbook(pb)
            assert val_res["valid"] is True
            assert val_res["decision"] == "allowed"
            assert val_res["task_evaluations"][0]["action"] == act
            assert all(
                ev["tier"] == "L1_CONFIGURE" and ev["allowed"]
                for ev in val_res["task_evaluations"][0]["evaluations"]
            )

            pb_res = srv.run_playbook(pb)
            assert pb_res["status"] == "success"
            assert pb_res["results"][f"pim_{act}"]["action"] == act

    def test_2_positive_blocks_arista_junos_6wind(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        arista_cmds = [
            "configure terminal",
            "interface Ethernet1",
            "ip address 10.0.0.1/30",
            "no shutdown",
            "end",
        ]
        junos_cmds = [
            "configure",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30",
            "delete interfaces ge-0/0/0",
            "load merge /tmp/patch.conf",
            "commit",
            "exit",
        ]
        wind_cmds = [
            "edit running",
            "vrf main",
            "interface physical eth0",
            "commit",
            "exit",
        ]
        for fam, cmds in (
            ("nos_arista", arista_cmds),
            ("nos_junos", junos_cmds),
            ("nos_6wind", wind_cmds),
        ):
            res = classify_command_sequence(cmds, os_family=fam)
            assert all(t == CommandTier.L1_CONFIGURE for t, _ in res), (fam, res)

        srv, _, _ = _make_spec17_server(tmp_path, shared_osk_pem, name="t2_vendors")
        assert srv.explain_policy("eos_sb@sandbox@dish", arista_cmds)["allowed"] is True
        assert srv.explain_policy("junos_sb@sandbox@dish", junos_cmds)["allowed"] is True
        assert srv.explain_policy("vrouter_sb@sandbox@dish", wind_cmds)["allowed"] is True

    def test_3_input_types_empty_duplicates_and_reentry(self) -> None:
        # Non-list (str) -> 1-element BLOCKED_INJECTION; PolicyEngine denies even under legacy trust
        str_cls = classify_command_sequence("show version", os_family="nos_cisco")  # type: ignore[arg-type]
        assert len(str_cls) == 1
        assert str_cls[0][0] == CommandTier.BLOCKED_INJECTION

        eng_trust = PolicyEngine(PolicyConfig(device_mode="full", allow_destructive=True, trust_requested=True, legacy_trust_effective=True))
        dec_str = eng_trust.evaluate_commands("show version", os_name="iosxr")  # type: ignore[arg-type]
        assert len(dec_str) == 1
        assert dec_str[0].allowed is False
        assert dec_str[0].decision == "denied"
        assert dec_str[0].tier == CommandTier.BLOCKED_INJECTION

        assert classify_command_sequence([], os_family="nos_cisco") == []
        assert eng_trust.evaluate_commands([], os_name="iosxr") == []

        # Duplicate identical lines & re-entry after end
        dup_reentry = [
            "configure terminal",
            "address-family ipv6",
            "interface Bundle-Ether100",
            "enable",
            "address-family ipv6",
            "interface Bundle-Ether100",
            "commit",
            "commit",
            "end",
            "show version",
            "configure terminal",
            "router pim",
            "end",
        ]
        res = classify_command_sequence(dup_reentry, os_family="nos_cisco")
        expected = [CommandTier.L1_CONFIGURE] * 9 + [CommandTier.L0_READONLY] + [CommandTier.L1_CONFIGURE] * 3
        assert [t for t, _ in res] == expected

    def test_4_config_wipe_and_remote_load_verbs_l2_everywhere(self) -> None:
        dangerous = [
            ("nos_cisco", "configure replace disk0:/old.cfg"),
            ("nos_cisco", "conf repl disk0:/old.cfg"),
            ("nos_cisco", "configure rollback changes last 1"),
            ("nos_cisco", "configure network tftp://10.0.0.5/cfg"),
            ("nos_cisco", "configure memory"),
            ("nos_cisco", "commit replace"),
            ("nos_junos", "load override /var/tmp/bad.conf"),
            ("nos_junos", "load factory-default"),
        ]
        for fam, cmd in dangerous:
            # Outside config mode
            assert classify_command(cmd, os_family=fam)[0] == CommandTier.L2_DESTRUCTIVE
            # Inside config mode
            seq = classify_command_sequence(["configure", cmd, "end"], os_family=fam)
            assert seq[1][0] == CommandTier.L2_DESTRUCTIVE, (fam, cmd, seq)
            # Via do ...
            do_seq = classify_command_sequence(["configure", f"do {cmd}", "end"], os_family=fam)
            assert do_seq[1][0] == CommandTier.L2_DESTRUCTIVE, (fam, cmd, do_seq)

    def test_5_desync_abbreviations_exec_denylist_and_exits(self) -> None:
        for abbr in ("era", "eras", "form", "forma", "zero", "zeroi", "powero", "fact", "rel", "reb", "shut"):
            assert classify_command(abbr, os_family="nos_cisco")[0] == CommandTier.L2_DESTRUCTIVE
            seq = classify_command_sequence(["configure terminal", abbr, "end"], os_family="nos_cisco")
            assert seq[1][0] == CommandTier.L2_DESTRUCTIVE

        exec_cmds = [
            "clear counters",
            "cl arp",
            "ping 10.0.0.1",
            "traceroute 10.0.0.1",
            "debug ip bgp",
            "ssh 10.0.0.1",
            "telnet 10.0.0.1",
            "terminal length 0",
            "monitor capture foo",
            "archive tar /xtract tftp://10.0.0.1/x flash:",
            "copy running-config tftp://10.0.0.1/cfg",
            "write terminal",
            "configure terminal",
        ]
        for ec in exec_cmds:
            seq = classify_command_sequence(["configure terminal", ec, "end"], os_family="nos_cisco")
            assert seq[1][0] == CommandTier.UNKNOWN_CMD, (ec, seq)

        # Allowed SSH/telnet/copy/write/monitor-session forms inside config mode
        allowed_cfg = [
            "ssh server v2",
            "telnet server enable",
            "monitor-session SPAN1",
            "copy running-config startup-config",
            "wr mem",
            "write memory",
        ]
        for ac in allowed_cfg:
            seq = classify_command_sequence(["configure terminal", ac, "end"], os_family="nos_cisco")
            assert seq[1][0] == CommandTier.L1_CONFIGURE, (ac, seq)

        # Nested entry rules for 6wind and junos
        assert classify_command_sequence(["edit running", "configure"], os_family="nos_6wind")[1][0] == CommandTier.UNKNOWN_CMD
        assert classify_command_sequence(["edit running", "edit running"], os_family="nos_6wind")[1][0] == CommandTier.UNKNOWN_CMD
        assert classify_command_sequence(["edit running", "edit interface eth0"], os_family="nos_6wind")[1][0] == CommandTier.L1_CONFIGURE
        assert classify_command_sequence(["configure", "configure"], os_family="nos_junos")[1][0] == CommandTier.UNKNOWN_CMD

        # All normative exits terminate config mode
        for exit_cmd in ("ex", "exi", "exit", "quit", "abort", "end", "commit and-quit"):
            seq = classify_command_sequence(
                ["configure terminal", "interface Bundle-Ether100", exit_cmd, "multicast-routing"],
                os_family="nos_cisco",
            )
            assert [t for t, _ in seq] == [
                CommandTier.L1_CONFIGURE,
                CommandTier.L1_CONFIGURE,
                CommandTier.L1_CONFIGURE,
                CommandTier.UNKNOWN_CMD,
            ], (exit_cmd, seq)

    def test_6_exit_anti_bypass_and_root_retention(self) -> None:
        seq_block = classify_command_sequence(
            ["configure terminal", "interface Bundle-Ether100", "exit", "multicast-routing"],
            os_family="nos_cisco",
        )
        assert [t for t, _ in seq_block] == [
            CommandTier.L1_CONFIGURE,
            CommandTier.L1_CONFIGURE,
            CommandTier.L1_CONFIGURE,
            CommandTier.UNKNOWN_CMD,
        ]

        seq_show = classify_command_sequence(
            ["configure terminal", "interface Bundle-Ether100", "exit", "show version"],
            os_family="nos_cisco",
        )
        assert [t for t, _ in seq_show] == [
            CommandTier.L1_CONFIGURE,
            CommandTier.L1_CONFIGURE,
            CommandTier.L1_CONFIGURE,
            CommandTier.L0_READONLY,
        ]

        seq_root = classify_command_sequence(
            ["configure terminal", "interface Bundle-Ether100", "root", "router pim", "end"],
            os_family="nos_cisco",
        )
        assert all(t == CommandTier.L1_CONFIGURE for t, _ in seq_root)

    def test_7_do_passthrough_and_abuse(self) -> None:
        seq_ok = classify_command_sequence(
            [
                "configure terminal",
                "do show commit changes diff | include Bundle",
                "interface Bundle-Ether100",
                "end",
            ],
            os_family="nos_cisco",
        )
        assert [t for t, _ in seq_ok] == [
            CommandTier.L1_CONFIGURE,
            CommandTier.L0_READONLY,
            CommandTier.L1_CONFIGURE,
            CommandTier.L1_CONFIGURE,
        ]

        for bad_do, exp_tier in (
            ("do reload", CommandTier.L2_DESTRUCTIVE),
            ("do delete disk0:/a", CommandTier.L2_DESTRUCTIVE),
            ("do run id", CommandTier.L2_DESTRUCTIVE),
            ("do configure replace disk0:/x", CommandTier.L2_DESTRUCTIVE),
            ("do", CommandTier.UNKNOWN_CMD),
            ("do do show version", CommandTier.BLOCKED_INJECTION),
        ):
            seq_bad = classify_command_sequence(
                ["configure terminal", bad_do, "interface Bundle-Ether100", "end"],
                os_family="nos_cisco",
            )
            assert seq_bad[1][0] == exp_tier, (bad_do, seq_bad)
            # Config mode preserved across 'do'
            assert seq_bad[2][0] == CommandTier.L1_CONFIGURE

    def test_8_cisco_delete_and_shell_admin_escapes(self) -> None:
        for fam in ("nos_cisco", "nos_arista"):
            assert classify_command("delete disk0:/foo", os_family=fam)[0] == CommandTier.L2_DESTRUCTIVE
            assert classify_command("del flash:x", os_family=fam)[0] == CommandTier.L2_DESTRUCTIVE
            seq_del = classify_command_sequence(["configure terminal", "delete disk0:/foo", "end"], os_family=fam)
            assert seq_del[1][0] == CommandTier.L2_DESTRUCTIVE

        assert classify_command("delete interfaces ge-0/0/0", os_family="nos_junos")[0] == CommandTier.L1_CONFIGURE

        escapes = [
            "run id",
            "bash",
            "/bin/sh",
            "tclsh",
            "guestshell",
            "python3",
            "admin show version",
            "install add source disk0:x",
            "upgrade all",
            "fpd auto-upgrade",
            "switchover",
            "boot system flash:x",
            "hw-module location 0/RP0/CPU0 reload",
            "process shutdown pim",
            "redundancy force-switchover",
            "crypto key zeroize rsa",
        ]
        for esc in escapes:
            assert classify_command(esc, os_family="nos_cisco")[0] == CommandTier.L2_DESTRUCTIVE
            seq_esc = classify_command_sequence(["configure terminal", esc, "end"], os_family="nos_cisco")
            assert seq_esc[1][0] == CommandTier.L2_DESTRUCTIVE, esc

        safe_cfg = [
            "redundancy",
            "redundancy mode sso",
            "hw-module profile tcam format access-list",
            "no shutdown",
        ]
        for sc in safe_cfg:
            seq_ok = classify_command_sequence(["configure terminal", sc, "end"], os_family="nos_cisco")
            assert seq_ok[1][0] == CommandTier.L1_CONFIGURE, sc

    def test_9_injections_standalone_lines_and_linux_unknown_non_escalation(self) -> None:
        injections = [
            "interface Bundle-Ether100; reboot",
            "hostname $(id)",
            "interface Bundle-Ether100 | tee /tmp/x",
            "interface Bundle-Ether100\nreboot",
            "! comment ; reboot",
            "! comment | tee /tmp/x",
        ]
        for inj in injections:
            seq = classify_command_sequence(["configure terminal", inj, "end"], os_family="nos_cisco")
            assert seq[1][0] == CommandTier.BLOCKED_INJECTION, (inj, seq)

        # Standalone config lines outside block stay UNKNOWN_CMD
        assert classify_command_sequence(["multicast-routing"], os_family="nos_cisco")[0][0] == CommandTier.UNKNOWN_CMD
        assert classify_command_sequence(["interface Bundle-Ether100"], os_family="nos_cisco")[0][0] == CommandTier.UNKNOWN_CMD

        # linux & unknown NEVER enter config mode
        lin_seq = classify_command_sequence(["configure terminal", "multicast-routing"], os_family="linux")
        assert [t for t, _ in lin_seq] == [CommandTier.UNKNOWN_CMD, CommandTier.UNKNOWN_CMD]

        unk_seq = classify_command_sequence(["configure terminal", "multicast-routing"], os_family="unknown")
        assert [t for t, _ in unk_seq] == [CommandTier.L1_CONFIGURE, CommandTier.UNKNOWN_CMD]

    def test_10_axis_b_modes_folders_elicitation_isolation_and_concurrency(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)

        # 1. device_mode='readonly' denies config block AND action='configure' with show version
        srv_ro, _, _ = _make_spec17_server(
            tmp_path,
            shared_osk_pem,
            policy_overrides={"device_mode": "readonly"},
            name="t10_ro",
        )
        assert srv_ro.run_commands("xr_sb@sandbox@dish", IOSXR_PIM_BLOCK)["status"] == "denied"
        pb_ro_cfg = yaml.safe_dump({
            "tasks": [{
                "name": "ro_cfg",
                "action": "configure",
                "nodes": "xr_sb@sandbox@dish",
                "commands": ["show version"],
                "output": "stdout",
            }]
        })
        assert srv_ro.validate_playbook(pb_ro_cfg)["decision"] == "denied"
        assert srv_ro.run_playbook(pb_ro_cfg)["status"] == "denied"
        assert recorded == []

        # 2. Configure mode folder matrix: @sandbox direct, @int & @home elicit, @onprem & unlisted deny
        srv, _, _ = _make_spec17_server(tmp_path, shared_osk_pem, name="t10_cfg")
        pb_sb = yaml.safe_dump({
            "tasks": [{
                "name": "sb_cfg",
                "action": "configure",
                "nodes": "xr_sb@sandbox@dish",
                "commands": IOSXR_PIM_BLOCK,
                "output": "stdout",
            }]
        })
        assert srv.run_playbook(pb_sb)["status"] == "success"
        assert len(recorded) == 1

        # @onprem@dish and unlisted folder deny even action='configure' with show version
        for denied_node in ("xr_onprem@onprem@dish", "xr_unlisted@unlisted@dish"):
            pb_den = yaml.safe_dump({
                "tasks": [{
                    "name": "den_cfg",
                    "action": "configure",
                    "nodes": denied_node,
                    "commands": ["show version"],
                    "output": "stdout",
                }]
            })
            assert srv.validate_playbook(pb_den)["decision"] == "denied"
            assert srv.run_playbook(pb_den)["status"] == "denied"

        # @int@dish and @home elicit with max_tier='L1_CONFIGURE', has_l2=False and execute on accept
        prompts: list[str] = []

        async def _accept_cb(_ctx, params):
            prompts.append(params.message)
            return mcp_types.ElicitResult(action="accept", content={"reason": "CHG-17"})

        for elicit_node in ("xr_int@int@dish", "xr_home@home"):
            pb_el = yaml.safe_dump({
                "tasks": [{
                    "name": "el_cfg",
                    "action": "configure",
                    "nodes": elicit_node,
                    "commands": IOSXR_PIM_BLOCK,
                    "output": "stdout",
                }]
            })
            assert srv.validate_playbook(pb_el)["decision"] == "elicit_required"

            async def _call_el(session: ClientSession, pb_txt=pb_el):
                return _parse_tool_json(
                    await session.call_tool("run_playbook", {"playbook_yaml": pb_txt})
                )

            out_el = asyncio.run(_with_wire_session(srv, _call_el, elicitation_callback=_accept_cb))
            assert out_el["status"] == "success"
            assert out_el["elicitation_approved"] is True
        assert len(prompts) == 2
        for msg in prompts:
            assert "max_tier='L1_CONFIGURE'" in msg
            assert "L2_DESTRUCTIVE" not in msg

        # Decline on @int@dish denies with zero SSH
        recorded.clear()

        async def _decline_cb(_ctx, _params):
            return mcp_types.ElicitResult(action="decline", content=None)

        pb_dec = yaml.safe_dump({
            "tasks": [{
                "name": "dec_cfg",
                "action": "configure",
                "nodes": "xr_int@int@dish",
                "commands": IOSXR_PIM_BLOCK,
                "output": "stdout",
            }]
        })

        async def _call_dec(session: ClientSession):
            return _parse_tool_json(
                await session.call_tool("run_playbook", {"playbook_yaml": pb_dec})
            )

        out_dec = asyncio.run(_with_wire_session(srv, _call_dec, elicitation_callback=_decline_cb))
        assert out_dec["status"] == "denied"
        assert recorded == []

        # 3. Inter-task isolation in run_playbook: unclosed Task 1 does not leak config mode to Task 2
        pb_iso = yaml.safe_dump({
            "tasks": [
                {
                    "name": "t1_unclosed",
                    "action": "configure",
                    "nodes": "xr_sb@sandbox@dish",
                    "commands": ["configure terminal", "interface Bundle-Ether100"],
                    "output": "stdout",
                },
                {
                    "name": "t2_expects_isolation",
                    "action": "configure",
                    "nodes": "xr_sb@sandbox@dish",
                    "commands": ["multicast-routing"],
                    "output": "stdout",
                },
            ]
        })
        recorded.clear()
        iso_res = srv.run_playbook(pb_iso)
        assert iso_res["status"] == "denied"
        assert "t2_expects_isolation" in iso_res["error"]
        assert recorded == []

        # 4. Concurrent interleaved evaluations share zero state
        errors: list[BaseException] = []

        def _worker(idx: int) -> None:
            try:
                for _ in range(30):
                    if idx % 2 == 0:
                        res = classify_command_sequence(IOSXR_PIM_BLOCK, os_family="nos_cisco")
                        assert all(t == CommandTier.L1_CONFIGURE for t, _ in res)
                    else:
                        res = classify_command_sequence(["multicast-routing"], os_family="nos_cisco")
                        assert res[0][0] == CommandTier.UNKNOWN_CMD
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(_worker, i) for i in range(8)]
            for f in futs:
                f.result(timeout=10)
        assert not errors

    def test_11_anti_toctou_binding_hmac_and_tiers_json_roundtrip(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        srv, conf_path, _ = _make_spec17_server(tmp_path, shared_osk_pem, name="t11_hmac")
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)

        # Capture real snap1_bindings produced by _prepare_snap1_state and verify JSON round-trip + tamper rejection
        captured_bindings: list[list[dict[str, Any]]] = []
        orig_verify = srv._verify_and_execute_locked

        def _capture_only(**kw):
            captured_bindings.append(kw["snap1_bindings"])
            return orig_verify(**kw)

        monkeypatch.setattr(srv, "_verify_and_execute_locked", _capture_only)

        async def _acc(_c, _p):
            return mcp_types.ElicitResult(action="accept", content={"reason": "ok"})

        async def _run_pb(session: ClientSession):
            pb = yaml.safe_dump({
                "tasks": [{
                    "name": "cfg_int",
                    "action": "configure",
                    "nodes": "xr_int@int@dish",
                    "commands": IOSXR_PIM_BLOCK,
                    "output": "stdout",
                }]
            })
            return _parse_tool_json(await session.call_tool("run_playbook", {"playbook_yaml": pb}))

        res_ok = asyncio.run(_with_wire_session(srv, _run_pb, elicitation_callback=_acc))
        assert res_ok["status"] == "success"
        assert len(captured_bindings) == 1
        real_binding = captured_bindings[0][0]
        assert isinstance(real_binding["tiers"]["xr_int@int@dish"], list)
        assert real_binding["tiers"]["xr_int@int@dish"] == [
            [cmd, "L1_CONFIGURE"] for cmd in IOSXR_PIM_BLOCK
        ]

        # JSON round-trip preserves tiers list[list[str]] and binding_hmac remains valid
        round_tripped = json.loads(json.dumps(real_binding))
        assert round_tripped["tiers"]["xr_int@int@dish"] == real_binding["tiers"]["xr_int@int@dish"]
        assert srv._compute_snap1_binding_hmac(round_tripped) == real_binding["binding_hmac"]

        monkeypatch.setattr(srv, "_verify_and_execute_locked", orig_verify)
        snap1 = srv.reloader.current_snapshot

        # Tampering binding["action"] -> denied with zero SSH
        recorded.clear()
        tampered = json.loads(json.dumps(real_binding))
        tampered["action"] = "run"
        res_tamper = srv._verify_and_execute_locked(
            tool_name="run_playbook",
            audit_event_type="playbook",
            snap1=snap1,
            snap1_bindings=[tampered],
            snap1_host_keys={("10.2.0.1", "22")},
            all_resolved=["xr_int@int@dish"],
            all_commands=list(IOSXR_PIM_BLOCK),
            all_known_secrets=set(),
            clean_reason="tamper",
            approval_state={"consumed": False, "lock": threading.Lock()},
            parallel=True,
            timeout=30,
            t0=time.monotonic(),
        )
        assert res_tamper["status"] == "denied"
        assert "binding_hmac" in res_tamper["error"]
        assert recorded == []

        # Deleting binding_hmac -> denied with zero SSH
        no_hmac = json.loads(json.dumps(real_binding))
        no_hmac.pop("binding_hmac")
        res_nohmac = srv._verify_and_execute_locked(
            tool_name="run_playbook",
            audit_event_type="playbook",
            snap1=snap1,
            snap1_bindings=[no_hmac],
            snap1_host_keys={("10.2.0.1", "22")},
            all_resolved=["xr_int@int@dish"],
            all_commands=list(IOSXR_PIM_BLOCK),
            all_known_secrets=set(),
            clean_reason="nohmac",
            approval_state={"consumed": False, "lock": threading.Lock()},
            parallel=True,
            timeout=30,
            t0=time.monotonic(),
        )
        assert res_nohmac["status"] == "denied"
        assert recorded == []

        # Mutating node OS iosxr -> linux after snap1 -> denied with zero SSH
        async def _mutate_os_cb(_c, _p):
            data = yaml.safe_load(Path(conf_path).read_text(encoding="utf-8"))
            data["connections"]["dish"]["int"]["xr_int"]["tags"]["os"] = "linux"
            Path(conf_path).write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
            srv.reloader.reload_inventory(force=True)
            return mcp_types.ElicitResult(action="accept", content={"reason": "os mut"})

        res_os_mut = asyncio.run(_with_wire_session(srv, _run_pb, elicitation_callback=_mutate_os_cb))
        assert res_os_mut["status"] == "denied"
        assert "Anti-TOCTOU" in res_os_mut["error"]
        assert recorded == []

    def test_12_ai_validation_help_text_and_cli_run_handler_configure(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        assert "'configure'" in PLAYBOOK_BUILDER_SYSTEM_PROMPT
        gen_help = get_instructions("generate")
        assert "configure" in gen_help

        agent = PlaybookBuilderAgent(SimpleNamespace(config={}))
        pb_valid = yaml.safe_dump({
            "tasks": [{
                "name": "cfg",
                "action": "configure",
                "nodes": "r1",
                "commands": IOSXR_PIM_BLOCK,
                "output": "stdout",
            }]
        })
        assert agent.validate_playbook(pb_valid)["valid"] is True

        pb_bad = yaml.safe_dump({
            "tasks": [{
                "name": "bad",
                "action": "bogus",
                "nodes": "r1",
                "commands": ["show version"],
                "output": "stdout",
            }]
        })
        bad_res = agent.validate_playbook(pb_bad)
        assert bad_res["valid"] is False
        assert "invalid action" in bad_res["error"].lower()

        # CLI RunHandler executes action: 'configure' (both cli_run and _yaml_run_json)
        import connpy.cli.run_handler as rh_mod

        mock_exec = MagicMock()
        mock_exec.run_commands.return_value = {"r1": {"output": "ok", "status": 0}}
        mock_nodes = MagicMock()
        mock_nodes.list_nodes.return_value = ["r1"]
        mock_nodes.resolve_public_node_metadata.return_value = {"tags": {"os": "iosxr"}}
        app = SimpleNamespace(
            config=None,
            services=SimpleNamespace(nodes=mock_nodes, execution=mock_exec),
        )
        handler = RunHandler(app)

        out_cli = handler.cli_run({
            "name": "cli_cfg",
            "action": "configure",
            "nodes": "r1",
            "commands": IOSXR_PIM_BLOCK,
            "output": None,
        })
        assert out_cli == {"r1": {"output": "ok", "status": 0}}
        mock_exec.run_commands.assert_called_once()

        pb_file = tmp_path / "cfg_pb.yaml"
        pb_file.write_text(
            yaml.safe_dump({
                "tasks": [{
                    "name": "json_cfg",
                    "action": "configure",
                    "nodes": "r1",
                    "commands": IOSXR_PIM_BLOCK,
                    "output": "null",
                }]
            }),
            encoding="utf-8",
        )
        mock_exec.run_commands.reset_mock()
        captured_json: list[dict[str, Any]] = []
        monkeypatch.setattr(rh_mod.printer, "write_json_stdout", captured_json.append)
        with pytest.raises(SystemExit) as exc_info:
            handler._yaml_run_json(
                SimpleNamespace(data=[str(pb_file)], no_redact=True)
            )

        assert exc_info.value.code == 0
        assert captured_json[0]["status"] == "success"
        assert captured_json[0]["tasks"][0]["action"] == "configure"
