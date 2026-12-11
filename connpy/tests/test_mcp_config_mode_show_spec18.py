"""SPEC-18 Test Suite: Read-Only `show`/`display` Commands Inside NOS Config Mode."""

from __future__ import annotations

import asyncio
import json
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import anyio
import mcp.types as mcp_types
import pytest
import yaml
from mcp.client.session import ClientSession
from mcp.shared.memory import create_client_server_memory_streams

from connpy.configfile import configfile
from connpy.core import node as connpy_node_hook
from connpy.mcp_core import (
    CommandTier,
    PolicyConfig,
    PolicyEngine,
    classify_command,
    classify_command_sequence,
)
from connpy.mcp_core.policy import _is_config_mode_readonly_show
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


def _make_spec18_server(
    tmp_path: Path,
    osk_pem: bytes,
    *,
    policy_overrides: dict[str, Any] | None = None,
    name: str = "spec18",
) -> tuple[ConnpyMCPServer, str, Path]:
    base = _mkdir_secure(tmp_path / name)
    inv_dir = _mkdir_secure(base / "inv")
    prop_dir = _mkdir_secure(base / "proposals")
    backup_dir = _mkdir_secure(base / "backups")
    audit_path = base / "audit.jsonl"

    connections: dict[str, Any] = {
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
    }

    conf_path = _write_inv(inv_dir, connections=connections, osk_pem=osk_pem)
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
        "elicit_write_folders": ("@int@dish",),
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


async def _with_wire_session(srv: ConnpyMCPServer, coro_fn: Any, *, elicitation_callback: Any = None):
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
    monkeypatch: pytest.MonkeyPatch,
    *,
    recorded_nodes: list[dict[str, Any]] | None = None,
    output_bytes: bytes = b"ok\nRP/0/RP0/CPU0:r1#",
) -> None:
    real_node_cls = connpy_node_hook.cls

    def _fake_connect(self: Any, **_kwargs: Any) -> bool:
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


IOSXR_SHOW_AND_CFG: list[str] = [
    "configure terminal",
    "interface Bundle-Ether100",
    "show",
    "show configuration",
    "show commit changes diff | include Bundle",
    "enable",
    "commit",
    "end",
]

WIND_SHOW_AND_CFG: list[str] = [
    "edit running",
    "vrf main",
    "show",
    "vrf main show config",
    "vrf main show config | include eth0",
    "interface physical eth0",
    "commit",
    "exit",
]


class TestSpec18ConfigModeShowDisplay:
    """SPEC-18 unit, counterexample, concurrency, and MCP integration tests."""

    def test_1_positive_show_and_display_across_all_four_nos_families(self) -> None:
        show_variants = [
            "show",
            "show configuration",
            "show commit changes diff | include Bundle",
            "show | display set",
            "show|include Bundle",
            "SHOW",
            "display this",
            "DISPLAY",
            "display current-configuration | match eth0",
            "show configuration | no-more",
            "show interfaces | json",
            "show version | exclude uptime | count",
        ]
        family_blocks: tuple[tuple[str, str, str, str], ...] = (
            ("nos_cisco", "configure terminal", "enable", "end"),
            ("nos_arista", "configure terminal", "enable", "end"),
            ("nos_junos", "configure", "set system host-name r1", "exit"),
            ("nos_6wind", "edit running", "interface physical eth0", "exit"),
        )
        for fam, entry_cmd, cfg_stmt, exit_cmd in family_blocks:
            seq = [entry_cmd, *show_variants, cfg_stmt, "commit", exit_cmd]
            res = classify_command_sequence(seq, os_family=fam)
            expected = (
                [CommandTier.L1_CONFIGURE]
                + [CommandTier.L0_READONLY] * len(show_variants)
                + [CommandTier.L1_CONFIGURE, CommandTier.L1_CONFIGURE, CommandTier.L1_CONFIGURE]
            )
            assert [t for t, _ in res] == expected, (fam, res)
            for idx, show_cmd in enumerate(show_variants):
                assert res[1 + idx] == classify_command(show_cmd, os_family=fam), (
                    fam,
                    show_cmd,
                )

        # 6WIND VRF-prefixed show/display inside both 'edit running' and 'configure'
        for entry in ("edit running", "configure"):
            wind_seq = [
                entry,
                "vrf main",
                "vrf main show config",
                "vrf main show config | include eth0",
                "vrf main display config",
                "vrf red vrf blue show route | match 10.0",
                "interface physical eth0",
                "commit",
                "exit",
            ]
            wind_res = classify_command_sequence(wind_seq, os_family="nos_6wind")
            assert [t for t, _ in wind_res] == [
                CommandTier.L1_CONFIGURE,
                CommandTier.L1_CONFIGURE,
                CommandTier.L0_READONLY,
                CommandTier.L0_READONLY,
                CommandTier.L0_READONLY,
                CommandTier.L0_READONLY,
                CommandTier.L1_CONFIGURE,
                CommandTier.L1_CONFIGURE,
                CommandTier.L1_CONFIGURE,
            ], (entry, wind_res)

    def test_2_stage1_and_stage2_injection_counterexamples_inside_config_mode(self) -> None:
        injections = [
            "show config; reload",
            "show config > /tmp/x",
            "show $(id)",
            "show config && id",
            "show config\nreload",
            "show config | tee /tmp/x",
            "show config | save /tmp/x",
            "show config | file /tmp/x",
            "show config | redirect tftp://10.0.0.1/x",
            "show config | append /tmp/x",
            "show config | bash",
            "show |",
            "show config | include file=/tmp/x",
            "show config || reload",
            "show `id`",
            "show config < /etc/passwd",
            "show\tconfig",
            "show\x00config",
            "show|tee /tmp/x",
            "| show",
            "display this | tee /tmp/x",
            "show config | include foo | tee /tmp/x",
        ]
        eng = PolicyEngine(PolicyConfig(device_mode="full", allow_destructive=True))
        for fam, entry, os_name in (
            ("nos_cisco", "configure terminal", "iosxr"),
            ("nos_arista", "configure terminal", "arista_eos"),
            ("nos_junos", "configure", "junos"),
            ("nos_6wind", "edit running", "6wind"),
        ):
            for inj in injections:
                seq = classify_command_sequence(
                    [entry, inj, "commit", "exit"],
                    os_family=fam,
                )
                assert [t for t, _ in seq] == [
                    CommandTier.L1_CONFIGURE,
                    CommandTier.BLOCKED_INJECTION,
                    CommandTier.L1_CONFIGURE,
                    CommandTier.L1_CONFIGURE,
                ], (fam, inj, seq)

                decs = eng.evaluate_commands([entry, inj, "exit"], os_name=os_name)
                assert decs[1].tier == CommandTier.BLOCKED_INJECTION
                assert decs[1].allowed is False
                assert decs[1].decision == "denied"

        # 6WIND VRF-prefixed Stage 1 & Stage 2 injections inside config mode
        for vrf_inj in (
            "vrf main show config | tee /tmp/x",
            "vrf main show config | save /tmp/x",
            "vrf main show config | include file=/tmp/x",
            "vrf main show config; reload",
            "vrf main show |",
        ):
            res = classify_command_sequence(["edit running", vrf_inj, "exit"], os_family="nos_6wind")
            assert [t for t, _ in res] == [
                CommandTier.L1_CONFIGURE,
                CommandTier.BLOCKED_INJECTION,
                CommandTier.L1_CONFIGURE,
            ], (vrf_inj, res)

    def test_3_abbreviation_prefix_and_boundary_counterexamples(self) -> None:
        # Helper direct boundary checks
        assert _is_config_mode_readonly_show("show", "nos_cisco") is True
        assert _is_config_mode_readonly_show("display", "nos_junos") is True
        assert _is_config_mode_readonly_show("SHOW", "nos_arista") is True
        assert _is_config_mode_readonly_show("show-policy foo", "nos_cisco") is False
        assert _is_config_mode_readonly_show("display-name bar", "nos_cisco") is False
        assert _is_config_mode_readonly_show("sho", "nos_cisco") is False
        assert _is_config_mode_readonly_show("vrf main", "nos_6wind") is False
        assert _is_config_mode_readonly_show("vrf main show config", "nos_6wind") is True
        assert _is_config_mode_readonly_show("vrf mgmt show version", "nos_cisco") is False
        assert _is_config_mode_readonly_show("vrf mgmt show version", "nos_arista") is False
        assert _is_config_mode_readonly_show("vrf mgmt show version", "nos_junos") is False

        for fam, entry in (
            ("nos_cisco", "configure terminal"),
            ("nos_arista", "configure terminal"),
            ("nos_junos", "configure"),
            ("nos_6wind", "edit running"),
        ):
            # 'sh' and 'sh run' remain L2_DESTRUCTIVE
            for sh_cmd in ("sh", "sh run"):
                seq_sh = classify_command_sequence([entry, sh_cmd, "exit"], os_family=fam)
                assert [t for t, _ in seq_sh] == [
                    CommandTier.L1_CONFIGURE,
                    CommandTier.L2_DESTRUCTIVE,
                    CommandTier.L1_CONFIGURE,
                ], (fam, sh_cmd, seq_sh)

            # 'sho' and 'sho version' -> UNKNOWN_CMD (anti-desync), config mode preserved
            for sho_cmd in ("sho", "sho version"):
                seq_sho = classify_command_sequence(
                    [entry, sho_cmd, "interface eth0", "exit"],
                    os_family=fam,
                )
                assert [t for t, _ in seq_sho] == [
                    CommandTier.L1_CONFIGURE,
                    CommandTier.UNKNOWN_CMD,
                    CommandTier.L1_CONFIGURE,
                    CommandTier.L1_CONFIGURE,
                ], (fam, sho_cmd, seq_sho)

            # Hyphenated config statements remain L1_CONFIGURE; pipes on them are blocked
            seq_hyph = classify_command_sequence(
                [entry, "show-policy foo", "display-name bar", "exit"],
                os_family=fam,
            )
            assert [t for t, _ in seq_hyph] == [CommandTier.L1_CONFIGURE] * 4, (fam, seq_hyph)

            seq_hyph_pipe = classify_command_sequence(
                [entry, "show-policy foo | include x", "display-name bar | match y", "exit"],
                os_family=fam,
            )
            assert [t for t, _ in seq_hyph_pipe] == [
                CommandTier.L1_CONFIGURE,
                CommandTier.BLOCKED_INJECTION,
                CommandTier.BLOCKED_INJECTION,
                CommandTier.L1_CONFIGURE,
            ], (fam, seq_hyph_pipe)

            # Comment starting with '! show' remains L1_CONFIGURE
            seq_cmt = classify_command_sequence([entry, "! show version", "exit"], os_family=fam)
            assert [t for t, _ in seq_cmt] == [CommandTier.L1_CONFIGURE] * 3

        # Bare 'vrf main' on nos_6wind -> L1_CONFIGURE; pipe on bare vrf -> BLOCKED_INJECTION
        wind_vrf = classify_command_sequence(
            ["edit running", "vrf main", "vrf main show-policy foo", "vrf main | include x", "exit"],
            os_family="nos_6wind",
        )
        assert [t for t, _ in wind_vrf] == [
            CommandTier.L1_CONFIGURE,
            CommandTier.L1_CONFIGURE,
            CommandTier.L1_CONFIGURE,
            CommandTier.BLOCKED_INJECTION,
            CommandTier.L1_CONFIGURE,
        ]

        # 'vrf mgmt show ...' does NOT trigger 6WIND VRF pass-through on non-6WIND NOS
        for non_wind in ("nos_cisco", "nos_arista", "nos_junos"):
            entry = "configure" if non_wind == "nos_junos" else "configure terminal"
            seq_non = classify_command_sequence(
                [entry, "vrf mgmt show version", "vrf mgmt show version | include x", "exit"],
                os_family=non_wind,
            )
            assert [t for t, _ in seq_non] == [
                CommandTier.L1_CONFIGURE,
                CommandTier.L1_CONFIGURE,
                CommandTier.BLOCKED_INJECTION,
                CommandTier.L1_CONFIGURE,
            ], (non_wind, seq_non)

        # 'do show ...' pass-through continues to work alongside direct 'show'
        do_seq = classify_command_sequence(
            [
                "configure terminal",
                "do show commit changes diff | include Bundle",
                "do show",
                "do display this",
                "do sho version",
                "do sh",
                "do do show version",
                "interface Bundle-Ether100",
                "end",
            ],
            os_family="nos_cisco",
        )
        assert [t for t, _ in do_seq] == [
            CommandTier.L1_CONFIGURE,
            CommandTier.L0_READONLY,
            CommandTier.L0_READONLY,
            CommandTier.L0_READONLY,
            CommandTier.UNKNOWN_CMD,
            CommandTier.L2_DESTRUCTIVE,
            CommandTier.BLOCKED_INJECTION,
            CommandTier.L1_CONFIGURE,
            CommandTier.L1_CONFIGURE,
        ]

        # Post-exit: show evaluates statelessly (L0_READONLY) and does NOT re-enter config mode
        for exit_cmd in ("end", "exit", "quit", "abort", "commit and-quit"):
            post_exit = classify_command_sequence(
                ["configure terminal", exit_cmd, "show version", "multicast-routing"],
                os_family="nos_cisco",
            )
            assert [t for t, _ in post_exit] == [
                CommandTier.L1_CONFIGURE,
                CommandTier.L1_CONFIGURE,
                CommandTier.L0_READONLY,
                CommandTier.UNKNOWN_CMD,
            ], (exit_cmd, post_exit)

        # linux and unknown NEVER enter config mode
        lin_seq = classify_command_sequence(
            ["configure terminal", "show version", "multicast-routing"],
            os_family="linux",
        )
        assert [t for t, _ in lin_seq] == [
            CommandTier.UNKNOWN_CMD,
            CommandTier.UNKNOWN_CMD,
            CommandTier.UNKNOWN_CMD,
        ]

        unk_seq = classify_command_sequence(
            ["configure terminal", "show version", "multicast-routing"],
            os_family="unknown",
        )
        assert [t for t, _ in unk_seq] == [
            CommandTier.L1_CONFIGURE,
            CommandTier.L0_READONLY,
            CommandTier.UNKNOWN_CMD,
        ]

        # Trusted pattern generator does not break show inside config mode
        gen_pats = (p for p in [re.compile(r"custom-diag \w+")])
        gen_seq = classify_command_sequence(
            ["configure terminal", "show", "do custom-diag bgp", "enable", "end"],
            os_family="nos_cisco",
            trusted_patterns=gen_pats,
        )
        assert [t for t, _ in gen_seq] == [
            CommandTier.L1_CONFIGURE,
            CommandTier.L0_READONLY,
            CommandTier.L0_READONLY,
            CommandTier.L1_CONFIGURE,
            CommandTier.L1_CONFIGURE,
        ]

    def test_4_e2e_axis_b_mcp_integration_and_counterexamples(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_connect(monkeypatch, recorded_nodes=recorded)

        srv, _, _ = _make_spec18_server(tmp_path, shared_osk_pem, name="t4_sb")

        # (a) Sandbox positive path: iosxr (xr_sb) and 6wind (vrouter_sb)
        sandbox_cases: tuple[tuple[str, list[str], list[str]], ...] = (
            (
                "xr_sb@sandbox@dish",
                IOSXR_SHOW_AND_CFG,
                [
                    "L1_CONFIGURE",
                    "L1_CONFIGURE",
                    "L0_READONLY",
                    "L0_READONLY",
                    "L0_READONLY",
                    "L1_CONFIGURE",
                    "L1_CONFIGURE",
                    "L1_CONFIGURE",
                ],
            ),
            (
                "vrouter_sb@sandbox@dish",
                WIND_SHOW_AND_CFG,
                [
                    "L1_CONFIGURE",
                    "L1_CONFIGURE",
                    "L0_READONLY",
                    "L0_READONLY",
                    "L0_READONLY",
                    "L1_CONFIGURE",
                    "L1_CONFIGURE",
                    "L1_CONFIGURE",
                ],
            ),
        )
        for node_id, cmds, expected_tiers in sandbox_cases:
            exp = srv.explain_policy(node_id, cmds)
            assert exp["status"] == "success"
            assert exp["allowed"] is True
            assert exp["decision"] == "allowed"
            assert [ev["tier"] for ev in exp["evaluations"]] == expected_tiers
            assert all(ev["allowed"] for ev in exp["evaluations"])

            recorded.clear()
            run_res = srv.run_commands(node_id, cmds)
            assert run_res["status"] == "success"
            assert len(recorded) == 1
            assert recorded[0]["child"].sent_lines == cmds

            for act in ("run", "configure"):
                pb = yaml.safe_dump({
                    "tasks": [{
                        "name": f"t_{act}",
                        "action": act,
                        "nodes": node_id,
                        "commands": cmds,
                        "output": "stdout",
                    }]
                })
                val_res = srv.validate_playbook(pb)
                assert val_res["valid"] is True
                assert val_res["decision"] == "allowed"
                assert [
                    ev["tier"] for ev in val_res["task_evaluations"][0]["evaluations"]
                ] == expected_tiers
                assert all(ev["allowed"] for ev in val_res["task_evaluations"][0]["evaluations"])

                recorded.clear()
                pb_res = srv.run_playbook(pb)
                assert pb_res["status"] == "success"
                assert pb_res["results"][f"t_{act}"]["action"] == act
                assert len(recorded) == 1

        # (b) Negative policy counterexamples on sandbox: unsafe pipe or abbreviated 'sho'
        for bad_cmds in (
            ["configure terminal", "show config | tee /tmp/x", "end"],
            ["configure terminal", "sho version", "end"],
            ["configure terminal", "sh run", "end"],
        ):
            recorded.clear()
            assert srv.explain_policy("xr_sb@sandbox@dish", bad_cmds)["allowed"] is False
            assert srv.run_commands("xr_sb@sandbox@dish", bad_cmds)["status"] == "denied"
            pb_bad = yaml.safe_dump({
                "tasks": [{
                    "name": "bad",
                    "action": "configure",
                    "nodes": "xr_sb@sandbox@dish",
                    "commands": bad_cmds,
                    "output": "stdout",
                }]
            })
            assert srv.validate_playbook(pb_bad)["decision"] == "denied"
            assert srv.run_playbook(pb_bad)["status"] == "denied"
            assert recorded == []

        # (c) device_mode='readonly' denies ['configure terminal', 'show', 'end'] with zero SSH
        srv_ro, _, _ = _make_spec18_server(
            tmp_path,
            shared_osk_pem,
            policy_overrides={"device_mode": "readonly"},
            name="t4_ro",
        )
        ro_cmds = ["configure terminal", "show", "end"]
        recorded.clear()
        exp_ro = srv_ro.explain_policy("xr_sb@sandbox@dish", ro_cmds)
        assert exp_ro["allowed"] is False
        assert exp_ro["decision"] == "denied"
        assert [ev["tier"] for ev in exp_ro["evaluations"]] == [
            "L1_CONFIGURE",
            "L0_READONLY",
            "L1_CONFIGURE",
        ]
        assert srv_ro.run_commands("xr_sb@sandbox@dish", ro_cmds)["status"] == "denied"
        for act in ("run", "configure"):
            pb_ro = yaml.safe_dump({
                "tasks": [{
                    "name": f"ro_{act}",
                    "action": act,
                    "nodes": "xr_sb@sandbox@dish",
                    "commands": ro_cmds,
                    "output": "stdout",
                }]
            })
            assert srv_ro.validate_playbook(pb_ro)["decision"] == "denied"
            assert srv_ro.run_playbook(pb_ro)["status"] == "denied"
        assert recorded == []

        # (d) @onprem@dish and unlisted folder deny mixed config+show commands
        for denied_node in ("xr_onprem@onprem@dish", "xr_unlisted@unlisted@dish"):
            recorded.clear()
            assert srv.explain_policy(denied_node, ro_cmds)["decision"] == "denied"
            assert srv.run_commands(denied_node, ro_cmds)["status"] == "denied"
            for act in ("run", "configure"):
                pb_den = yaml.safe_dump({
                    "tasks": [{
                        "name": f"den_{act}",
                        "action": act,
                        "nodes": denied_node,
                        "commands": ro_cmds,
                        "output": "stdout",
                    }]
                })
                assert srv.validate_playbook(pb_den)["decision"] == "denied"
                assert srv.run_playbook(pb_den)["status"] == "denied"
            assert recorded == []

        # (e) @int@dish elicits with max_tier='L1_CONFIGURE', has_l2=False, verifies binding_hmac
        exp_int = srv.explain_policy("xr_int@int@dish", IOSXR_SHOW_AND_CFG)
        assert exp_int["decision"] == "elicit_required"
        assert exp_int["requires_elicitation"] is True
        assert exp_int["evaluations"][2]["tier"] == "L0_READONLY"
        assert exp_int["evaluations"][2]["allowed"] is True
        assert exp_int["evaluations"][2]["requires_elicitation"] is False

        pb_int_run = yaml.safe_dump({
            "tasks": [{
                "name": "int_run",
                "action": "run",
                "nodes": "xr_int@int@dish",
                "commands": IOSXR_SHOW_AND_CFG,
                "output": "stdout",
            }]
        })
        val_int_run = srv.validate_playbook(pb_int_run)
        assert val_int_run["decision"] == "elicit_required"
        assert val_int_run["task_evaluations"][0]["evaluations"][2]["tier"] == "L0_READONLY"
        assert val_int_run["task_evaluations"][0]["evaluations"][2]["allowed"] is True

        pb_int_cfg = yaml.safe_dump({
            "tasks": [{
                "name": "int_cfg",
                "action": "configure",
                "nodes": "xr_int@int@dish",
                "commands": IOSXR_SHOW_AND_CFG,
                "output": "stdout",
            }]
        })
        val_int_cfg = srv.validate_playbook(pb_int_cfg)
        assert val_int_cfg["decision"] == "elicit_required"
        assert val_int_cfg["task_evaluations"][0]["evaluations"][2]["tier"] == "L0_READONLY"
        assert val_int_cfg["task_evaluations"][0]["evaluations"][2]["requires_elicitation"] is True

        prompts: list[str] = []
        captured_bindings: list[list[dict[str, Any]]] = []
        orig_verify = srv._verify_and_execute_locked

        def _capture_verify(**kw: Any) -> dict[str, Any]:
            captured_bindings.append(kw["snap1_bindings"])
            return orig_verify(**kw)

        monkeypatch.setattr(srv, "_verify_and_execute_locked", _capture_verify)

        async def _accept_cb(_ctx: Any, params: Any) -> mcp_types.ElicitResult:
            prompts.append(params.message)
            return mcp_types.ElicitResult(action="accept", content={"reason": "CHG-18"})

        async def _call_run_cmds(session: ClientSession) -> dict[str, Any]:
            return _parse_tool_json(
                await session.call_tool(
                    "run_commands",
                    {"nodes_filter": "xr_int@int@dish", "commands": IOSXR_SHOW_AND_CFG},
                )
            )

        async def _call_pb(session: ClientSession, pb_txt: str) -> dict[str, Any]:
            return _parse_tool_json(
                await session.call_tool("run_playbook", {"playbook_yaml": pb_txt})
            )

        recorded.clear()
        res_rc = asyncio.run(_with_wire_session(srv, _call_run_cmds, elicitation_callback=_accept_cb))
        assert res_rc["status"] == "success"
        assert res_rc["elicitation_approved"] is True
        assert len(recorded) == 1

        res_pr = asyncio.run(
            _with_wire_session(
                srv,
                lambda s: _call_pb(s, pb_int_run),
                elicitation_callback=_accept_cb,
            )
        )
        assert res_pr["status"] == "success"
        assert res_pr["elicitation_approved"] is True

        res_pc = asyncio.run(
            _with_wire_session(
                srv,
                lambda s: _call_pb(s, pb_int_cfg),
                elicitation_callback=_accept_cb,
            )
        )
        assert res_pc["status"] == "success"
        assert res_pc["elicitation_approved"] is True

        assert len(prompts) == 3
        for msg in prompts:
            assert "**Tier:** `L1_CONFIGURE`" in msg
            assert "L2_DESTRUCTIVE" not in msg

        expected_tier_pairs = [
            ["configure terminal", "L1_CONFIGURE"],
            ["interface Bundle-Ether100", "L1_CONFIGURE"],
            ["show", "L0_READONLY"],
            ["show configuration", "L0_READONLY"],
            ["show commit changes diff | include Bundle", "L0_READONLY"],
            ["enable", "L1_CONFIGURE"],
            ["commit", "L1_CONFIGURE"],
            ["end", "L1_CONFIGURE"],
        ]
        assert len(captured_bindings) == 3
        for binding_batch in captured_bindings:
            binding = binding_batch[0]
            assert binding["tiers"]["xr_int@int@dish"] == expected_tier_pairs
            assert srv._compute_snap1_binding_hmac(binding) == binding["binding_hmac"]

        # Tampering L0_READONLY -> L1_CONFIGURE in tiers fails binding_hmac with zero SSH
        monkeypatch.setattr(srv, "_verify_and_execute_locked", orig_verify)
        recorded.clear()
        tampered = json.loads(json.dumps(captured_bindings[0][0]))
        tampered["tiers"]["xr_int@int@dish"][2][1] = "L1_CONFIGURE"
        res_tamper = srv._verify_and_execute_locked(
            tool_name="run_playbook",
            audit_event_type="playbook",
            snap1=srv.reloader.current_snapshot,
            snap1_bindings=[tampered],
            snap1_host_keys={("10.2.0.1", "22")},
            all_resolved=["xr_int@int@dish"],
            all_commands=list(IOSXR_SHOW_AND_CFG),
            all_known_secrets=set(),
            clean_reason="tamper_show_tier",
            approval_state={"consumed": False, "lock": threading.Lock()},
            parallel=True,
            timeout=30,
            t0=time.monotonic(),
        )
        assert res_tamper["status"] == "denied"
        assert "binding_hmac verification failed" in res_tamper["error"]
        assert recorded == []

        # Decline on @int@dish denies with zero SSH
        async def _decline_cb(_ctx: Any, _params: Any) -> mcp_types.ElicitResult:
            return mcp_types.ElicitResult(action="decline", content=None)

        recorded.clear()
        res_dec = asyncio.run(
            _with_wire_session(
                srv,
                lambda s: _call_pb(s, pb_int_cfg),
                elicitation_callback=_decline_cb,
            )
        )
        assert res_dec["status"] == "denied"
        assert recorded == []

        # (f) Inter-task isolation and concurrent interleaved evaluations share zero state
        pb_iso = yaml.safe_dump({
            "tasks": [
                {
                    "name": "t1_open_with_show",
                    "action": "configure",
                    "nodes": "xr_sb@sandbox@dish",
                    "commands": ["configure terminal", "show", "interface Bundle-Ether100"],
                    "output": "stdout",
                },
                {
                    "name": "t2_isolated",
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
        assert "t2_isolated" in iso_res["error"]
        assert recorded == []

        errors: list[BaseException] = []

        def _worker(idx: int) -> None:
            try:
                for _ in range(30):
                    if idx % 2 == 0:
                        res = classify_command_sequence(IOSXR_SHOW_AND_CFG, os_family="nos_cisco")
                        assert [t.value for t, _ in res] == expected_tiers
                    else:
                        res = classify_command_sequence(
                            ["multicast-routing", "show"], os_family="nos_cisco"
                        )
                        assert [t for t, _ in res] == [
                            CommandTier.UNKNOWN_CMD,
                            CommandTier.L0_READONLY,
                        ]
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        with ThreadPoolExecutor(max_workers=8) as pool:
            for fut in [pool.submit(_worker, i) for i in range(8)]:
                fut.result(timeout=10)
        assert not errors
