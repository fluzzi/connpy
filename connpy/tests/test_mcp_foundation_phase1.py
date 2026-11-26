"""Comprehensive TDD test suite for Phase 1 MCP foundation (spec-06)."""

from __future__ import annotations

import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import yaml

from connpy.configfile import configfile
from connpy.connapp import connapp
from connpy.core import node as NodeClass
from connpy.core import nodes as NodesClass
from connpy.mcp_core.models import (
    NodeExecutionResult,
    OutputConfig,
    SearchNodeItem,
    _atoms_disjoint,
    build_node_execution_result,
    is_sensitive_key,
    validate_safe_regex,
)
from connpy.mcp_core.output_cache import OutputCache
from connpy.mcp_core.redactor import collect_node_known_secrets, redact_output
from connpy.mcp_server import ConnpyMCPServer
from connpy.services.exceptions import InvalidConfigurationError
from connpy.services.execution_service import ExecutionService
from connpy.services.node_service import NodeService
from connpy.services.profile_service import ProfileService
from connpy.services.provider import ServiceProvider


class _FakeClock:
    def __init__(self, initial: float = 1000.0) -> None:
        self.now = float(initial)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += float(seconds)
        return self.now


@pytest.fixture(scope="module")
def shared_osk_pem() -> bytes:
    from Crypto.PublicKey import RSA

    return RSA.generate(2048).export_key("PEM")


def _write_shared_osk(key_path: Path, pem_bytes: bytes) -> str:
    key_path.write_bytes(pem_bytes)
    os.chmod(str(key_path), 0o600)
    return str(key_path)


@pytest.fixture
def fast_populated_config(tmp_path: Path, shared_osk_pem: bytes) -> configfile:
    from copy import deepcopy

    from connpy.tests.conftest import SAMPLE_CONNECTIONS, SAMPLE_PROFILES

    cfg_dir = tmp_path / ".config" / "conn"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "plugins").mkdir()
    conf_file = cfg_dir / "config.yaml"
    data = {
        "config": {"case": False, "idletime": 30, "fzf": False},
        "connections": deepcopy(SAMPLE_CONNECTIONS),
        "profiles": deepcopy(SAMPLE_PROFILES),
    }
    conf_file.write_text(yaml.dump(data, default_flow_style=False, sort_keys=False))
    os.chmod(str(conf_file), 0o600)
    (cfg_dir / ".folder").write_text(str(cfg_dir))
    key_path = _write_shared_osk(cfg_dir / ".osk", shared_osk_pem)
    return configfile(conf=str(conf_file), key=key_path)


# ---------------------------------------------------------------------------
# 1. Package Naming (no mcp SDK shadowing) & Cycle-Free Submodule Imports
# ---------------------------------------------------------------------------


def _worktree_subprocess_env(repo_root: str) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("PYTHONSAFEPATH", None)
    path_entries: list[str] = [repo_root]
    for entry in sys.path:
        if entry and entry not in path_entries:
            path_entries.append(entry)
    for extra in env.get("PYTHONPATH", "").split(os.pathsep):
        if extra and extra not in path_entries:
            path_entries.append(extra)
    env["PYTHONPATH"] = os.pathsep.join(path_entries)
    return env


def test_mcp_core_does_not_shadow_external_mcp_sdk_and_imports_cleanly() -> None:
    repo_root = str(Path(__file__).resolve().parents[2])
    env = _worktree_subprocess_env(repo_root)
    snippets = [
        "import connpy.mcp_core.output_cache as c; assert hasattr(c, 'OutputCache')",
        "import connpy.mcp_core.redactor as r; assert hasattr(r, 'redact_output')",
        "import connpy.mcp_core.models as m; assert hasattr(m, 'validate_safe_regex')",
        (
            "import connpy.mcp_core\n"
            "try:\n"
            "    from mcp.server.fastmcp import FastMCP as ExtMCP\n"
            "except ImportError:\n"
            "    from mcp.server.mcpserver import MCPServer as ExtMCP\n"
            "assert 'mcp_core' not in ExtMCP.__module__\n"
        ),
    ]
    for code in snippets:
        proc = subprocess.run(
            [sys.executable, "-c", code],
            cwd=repo_root,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert proc.returncode == 0, f"Subprocess failed for {code!r}: {proc.stderr}"


# ---------------------------------------------------------------------------
# 2. NodeService.list_nodes(format_str=...) & ProfileService.resolve_node_metadata
# ---------------------------------------------------------------------------


def test_list_nodes_format_str_allowlist_and_secret_closure(
    tmp_path: Path, shared_osk_pem: bytes
) -> None:
    conf_path = tmp_path / "config.yaml"
    key_path = tmp_path / ".osk"
    _write_shared_osk(key_path, shared_osk_pem)
    cfg = configfile(conf=str(conf_path), key=str(key_path))
    cfg._profiles_add(
        id="netops",
        user="netuser",
        password="SUPER_SECRET_PASSWORD",
        protocol="ssh",
        fallback=[{"user": "bak", "password": "FALLBACK_SECRET_VALUE"}],
    )
    cfg._connections_add(
        id="edge1",
        host="10.10.10.1",
        user="@netops",
        password="@netops",
        port="",
        protocol="",
        tags={
            "os": "6wind",
            "_internal_token": "HIDDEN_INTERNAL",
            "api_token": "SECRET_API_TOKEN",
            "fallback": "SECRET_TAG_FALLBACK",
            "deep": {"a": {"b": {"c": {"d": {"e": "too_deep"}}}}},
        },
        fallback=[{"user": "emg", "password": "INLINE_FALLBACK_SECRET"}],
    )
    cfg._saveconfig(cfg.file)

    assert is_sensitive_key("password") is True
    assert is_sensitive_key("fallback") is True
    assert is_sensitive_key("tokens_per_min") is False

    ns = NodeService(cfg)
    ps = ProfileService(cfg)

    # Valid formats compatible with existing behavior
    assert ns.list_nodes(filter_str="edge1", format_str="{name} -> {user}@{host} ({protocol})") == [
        "edge1 -> netuser@10.10.10.1 (ssh)"
    ]
    assert ns.list_nodes(filter_str="edge1", format_str="{NAME:<10} {OS} {{lit}}") == [
        "EDGE1      6WIND {lit}"
    ]

    # Public metadata resolver never touches or leaks password/fallback even without .osk
    os.unlink(key_path)
    meta = ps.resolve_node_metadata(cfg.getitem("edge1", extract=False))
    assert meta["user"] == "netuser"
    assert meta["host"] == "10.10.10.1"
    assert meta["protocol"] == "ssh"
    assert "password" not in meta
    assert "fallback" not in meta
    assert "_internal_token" not in meta["tags"]
    assert "api_token" not in meta["tags"]
    assert "fallback" not in meta["tags"]
    assert meta["tags"]["deep"]["a"]["b"]["c"] == "[TRUNCATED_DEPTH]"

    pub_meta = ns.resolve_public_node_metadata("edge1")
    assert pub_meta["os"] == "6wind"

    # Disallowed / injection format strings fail closed without leaking secrets
    bad_formats = [
        "{password}",
        "{PASSWORD}",
        "{fallback}",
        "{tags}",
        "{options}",
        "{logs}",
        "{tags[_fallback]}",
        "{name.__class__}",
        "{name!r}",
        "{name:{port}}",
        "{name:9999999}",
        "{name:999999999}",
        "x" * 257,
    ]
    for bad in bad_formats:
        with pytest.raises(InvalidConfigurationError) as exc_info:
            ns.list_nodes(format_str=bad)
        err_msg = str(exc_info.value)
        assert "SUPER_SECRET_PASSWORD" not in err_msg
        assert "FALLBACK_SECRET_VALUE" not in err_msg
        assert "host" in err_msg

    # Individual field truncation at 1024 chars
    cfg._connections_add(id="longnode", host="h" * 2048, user="u", password="p")
    formatted_long = ns.list_nodes(filter_str="longnode", format_str="{host}")
    assert len(formatted_long[0]) == 1024

    # Default profile with empty protocol resolves cleanly to 'ssh' without circular error
    cfg._profiles_add(id="default", protocol="")
    cfg._connections_add(id="emptydef", host="10.2.2.2", user="u", protocol="")
    assert ns.resolve_public_node_metadata("emptydef")["protocol"] == "ssh"


# ---------------------------------------------------------------------------
# 3. Anti-ReDoS AST Validator & Cross-Tool Application
# ---------------------------------------------------------------------------


def test_validate_safe_regex_blocks_redos_and_allows_networking_patterns() -> None:
    assert "fixed_strings=True" in (validate_safe_regex.__doc__ or "")

    rejected = [
        "(a|a)+$",
        r"(\w+\s?)+$",
        "(a+)+$",
        "a?a" * 30 + "$",
        ".*core.*",
        ".*@site.*",
        ".*a.*b",
        ".*x.*y",
        "a.*a.*a",
        r"\d+1\d+1\d+1\d+X",
        r"\w+a\w+a\w+a\w+X",
        "a{33,}a{33,}b",
        ".{33,}x.{33,}",
        "(?i)[a-z]+A[a-z]+A",
        r"[^0]+a[^0]+a",
        ".*.*.*.*X",
        r"\d+\d+",
        r"\w+\d+",
        "a*a*a*a*b",
        "(?:a)+(?:b)+",
        r"\S*\s*\S*\s*X",
        r"(\w+)\1",
        "(?=a)a",
        "a{65}",
        "",
    ]
    for pat in rejected:
        t0 = time.monotonic()
        with pytest.raises(ValueError) as exc_info:
            validate_safe_regex(pat)
        elapsed_ms = (time.monotonic() - t0) * 1000
        assert elapsed_ms < 150.0, f"Rejection too slow ({elapsed_ms:.1f}ms) for {pat!r}"
        if pat in (".*core.*", ".*@site.*"):
            assert "re.search" in str(exc_info.value)

    with pytest.raises(ValueError):
        validate_safe_regex(r"[a-z]+A[a-z]+A", flags=re.IGNORECASE)

    assert _atoms_disjoint(("NOT_LITERAL", ord("a")), ("LITERAL", ord("b"))) is False

    allowed = [
        r"172\.16\.\d+\.\d+",
        r"10\.\d+\.\d+\.\d+/\d+",
        r"\d+\.\d+\.\d+\.\d+/\d+",
        r"ens\d+\.\d+",
        r"neighbor\s+\S+",
        r"show\s+bgp\s+summary",
        r"show\s+bgp\s+neighbors\s+\S+",
        "[(]",
        "[)]+",
        r"^router-[0-9]{1,4}\.[0-9]{1,4}$",
        r"^router-[0-9]+$",
        ".*x",
        "BGP|OSPF",
        "a{33,}b",
    ]
    long_text = "a" * 4096
    rep_multiline = ("interface GigabitEthernet0/1\n" * 150) + ("a" * 256)
    for pat in allowed:
        compiled = validate_safe_regex(pat)
        sample_text = rep_multiline if pat in (".*x", "a{33,}b") else long_text
        t0 = time.monotonic()
        compiled.search(sample_text)
        elapsed_ms = (time.monotonic() - t0) * 1000
        assert elapsed_ms < 250.0, f"Matching too slow ({elapsed_ms:.1f}ms) for {pat!r}"


def test_validate_safe_regex_blocks_python311_atomic_and_possessive() -> None:
    for pat in ("(?>(a|a)+)+", "a*+"):
        with pytest.raises(ValueError):
            validate_safe_regex(pat)


def test_mcp_server_applies_safe_regex_across_all_tools(fast_populated_config) -> None:
    services = ServiceProvider(fast_populated_config)
    srv = ConnpyMCPServer(config=fast_populated_config, services=services, trust=False)

    with pytest.raises(ValueError):
        srv.list_nodes(filter_pattern="(a+)+$")
    with pytest.raises(ValueError):
        srv.list_folders(filter_pattern="(a+)+$")
    with pytest.raises(ValueError):
        srv.list_profiles(filter_pattern="(a+)+$")

    sres = srv.search_nodes(filter_pattern="(a+)+$")
    assert sres["success"] is False

    rres = srv.run_commands("(a+)+$", ["show version"])
    assert rres["success"] is False
    assert rres["status"] == "error"

    tres = srv.test_commands("router1", ["show version"], expected=["(a+)+$"])
    assert tres["success"] is False
    assert tres["status"] == "error"

    tres_empty = srv.test_commands("router1", ["show version"], expected="")
    assert tres_empty["success"] is False
    assert "expected" in tres_empty["error"].lower()

    playbook_bad_exp = """
tasks:
  - name: Bad Test Regex
    action: test
    nodes: router1
    commands:
      - show version
    expected:
      - "(a+)+$"
    output: stdout
"""
    pres = srv.run_playbook(playbook_bad_exp)
    assert pres["success"] is False
    assert pres["status"] == "error"


# ---------------------------------------------------------------------------
# 4. CLI --json, -t Test Mode, Playbooks, Nesting + ThreadPoolExecutor, Completions
# ---------------------------------------------------------------------------


def test_printer_redirect_nesting_and_threadpool_epoch(capsys) -> None:
    from connpy import printer

    with printer.redirect_stdout_to_stderr():
        with printer.redirect_stdout_to_stderr():
            with ThreadPoolExecutor(max_workers=1) as pool:
                pool.submit(printer.info, "inside-redirect").result()
            printer.info("still-redirected")
        printer.info("still-outer-redirected")

    captured_inner = capsys.readouterr()
    assert captured_inner.out == ""
    assert "inside-redirect" in captured_inner.err
    assert "still-outer-redirected" in captured_inner.err

    with ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(printer.info, "outside-redirect").result()
    captured_outer = capsys.readouterr()
    assert "outside-redirect" in captured_outer.out


def test_printer_write_json_stdout_stringio_unicode_and_buffer() -> None:
    from connpy import printer

    class _AsciiStringIO(io.StringIO):
        def write(self, s: str) -> int:
            if not s.isascii():
                raise UnicodeEncodeError("ascii", s, 0, 1, "not ascii")
            return super().write(s)

    fake_sio = _AsciiStringIO()
    with patch("connpy.printer.get_original_stdout", return_value=fake_sio):
        printer.write_json_stdout({"msg": "café ✓"})
    parsed = json.loads(fake_sio.getvalue())
    assert parsed == {"msg": "café ✓"}

    raw_bytes_buf = io.BytesIO()
    fake_wrapper = SimpleNamespace(flush=lambda: None, buffer=raw_bytes_buf)
    with patch("connpy.printer.get_original_stdout", return_value=fake_wrapper):
        printer.write_json_stdout({"msg": "café ✓"})
    assert json.loads(raw_bytes_buf.getvalue().decode("utf-8")) == {"msg": "café ✓"}


def test_cli_list_and_run_json_modes(fast_populated_config, tmp_path: Path, capsys) -> None:
    from connpy.completion import _build_tree, resolve_completion

    tree = _build_tree(["router1"], ["@office"], ["default"], {}, str(tmp_path))
    assert "--json" in resolve_completion(["list", "nodes", ""], tree)
    assert "--json" in resolve_completion(["list", "folders", ""], tree)
    assert "--json" in resolve_completion(["list", "profiles", ""], tree)
    assert "--json" in resolve_completion(["run", ""], tree)
    assert "--no-redact" in resolve_completion(["run", "router1", ""], tree)

    app = connapp(fast_populated_config)

    # ls nodes --json
    app.start(["list", "nodes", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "success"
    assert out["success"] is True
    assert out["resource"] == "nodes"
    assert "router1" in out["items"]

    # ls nodes --filter nonexistent --json
    app.start(["list", "nodes", "--filter", "nonexistent_xyz", "--json"])
    out_empty = json.loads(capsys.readouterr().out)
    assert out_empty == {
        "status": "success",
        "success": True,
        "resource": "nodes",
        "count": 0,
        "items": [],
    }

    # ls nodes --format {password} --json -> error exit 1
    with pytest.raises(SystemExit) as exc:
        app.start(["list", "nodes", "--format", "{password}", "--json"])
    assert exc.value.code == 1
    out_err = json.loads(capsys.readouterr().out)
    assert out_err["status"] == "error"
    assert out_err["success"] is False

    # Incompatible flags with --json -> exit 2
    for bad_argv in (
        ["run", "router1", "show ver", "--json", "--preflight-ai"],
        ["run", "router1", "show ver", "--json", "--analyze"],
        ["run", "out.yaml", "--generate", "--json"],
    ):
        with pytest.raises(SystemExit) as exc2:
            app.start(bad_argv)
        assert exc2.value.code == 2
        assert capsys.readouterr().out == ""

    # connpy run --json (normal, redacted vs --no-redact)
    with patch.object(app.services.execution, "run_commands") as mock_run:
        mock_run.return_value = {
            "router1": {
                "output": "userpass is pass1\npassword 6 Secr3t!",
                "status": 0,
                "duration_ms": 12,
            }
        }
        with pytest.raises(SystemExit) as exc_ok:
            app.start(["run", "router1", "show run", "--json"])
        assert exc_ok.value.code == 0
        run_json = json.loads(capsys.readouterr().out)
        assert run_json["status"] == "success"
        assert run_json["returncode_semantics"] == "transport"
        assert "pass1" not in run_json["results"][0]["stdout"]
        assert "Secr3t!" not in run_json["results"][0]["stdout"]

        with pytest.raises(SystemExit) as exc_nore:
            app.start(["run", "router1", "show run", "--json", "--no-redact"])
        assert exc_nore.value.code == 0
        nore_json = json.loads(capsys.readouterr().out)
        assert "pass1" in nore_json["results"][0]["stdout"]

    # connpy run -t --json (pass and fail)
    with patch.object(app.services.execution, "test_commands") as mock_test:
        mock_test.return_value = {
            "router1": {
                "assertions": {"IOS": True},
                "output": "Cisco IOS",
                "status": 0,
                "fallback_used": False,
                "duration_ms": 5,
            }
        }
        with pytest.raises(SystemExit) as exc_tp:
            app.start(["run", "router1", "show ver", "-t", "IOS", "--json"])
        assert exc_tp.value.code == 0
        tp_json = json.loads(capsys.readouterr().out)
        assert tp_json["results"][0]["test_passed"] is True

        mock_test.return_value = {
            "router1": {
                "assertions": {"IOS": False},
                "output": "Junos",
                "status": 0,
                "fallback_used": False,
                "duration_ms": 5,
            }
        }
        with pytest.raises(SystemExit) as exc_tf:
            app.start(["run", "router1", "show ver", "-t", "IOS", "--json"])
        assert exc_tf.value.code == 1
        tf_json = json.loads(capsys.readouterr().out)
        assert tf_json["status"] == "error"
        assert tf_json["results"][0]["test_passed"] is False

    # Playbook --json with output dir & test task
    out_log_dir = tmp_path / "pb_logs"
    out_log_dir.mkdir()
    pb_file = tmp_path / "pb.yaml"
    pb_file.write_text(
        yaml.dump({
            "tasks": [
                {
                    "name": "T1",
                    "action": "run",
                    "nodes": "router1",
                    "commands": ["show ver"],
                    "output": str(out_log_dir),
                },
                {
                    "name": "T2",
                    "action": "test",
                    "nodes": "router1",
                    "commands": ["show ver"],
                    "expected": ["IOS"],
                    "output": "stdout",
                },
            ]
        })
    )
    with patch.object(app.services.execution, "run_commands") as mock_pb_run, \
         patch.object(app.services.execution, "test_commands") as mock_pb_test:
        mock_pb_run.return_value = {"router1": {"output": "ok", "status": 0, "duration_ms": 3}}
        mock_pb_test.return_value = {
            "router1": {
                "assertions": {"IOS": False},
                "output": "no",
                "status": 0,
                "fallback_used": False,
                "duration_ms": 4,
            }
        }
        with pytest.raises(SystemExit) as exc_pb:
            app.start(["run", str(pb_file), "--json"])
        assert exc_pb.value.code == 1
        pb_json = json.loads(capsys.readouterr().out)
        assert pb_json["status"] == "partial_error"
        assert pb_json["tasks"][0]["status"] == "success"
        assert pb_json["tasks"][1]["status"] == "error"
        assert mock_pb_run.call_args[1]["folder"] == str(out_log_dir)


# ---------------------------------------------------------------------------
# 5. Redactor: Known Secrets, Cisco 6/10, Idempotency, PEM/PGP Truncated, Pre-Cap
# ---------------------------------------------------------------------------


def test_collect_known_secrets_and_redactor_layers(
    tmp_path: Path, shared_osk_pem: bytes
) -> None:
    key_path = _write_shared_osk(tmp_path / ".osk", shared_osk_pem)
    cfg = configfile(conf=str(tmp_path / "config.yaml"), key=key_path)
    enc_pw = cfg.encrypt("DecryptedSecret99")
    cfg._profiles_add(id="tac", user="tac_u", password="TacProfilePassword")
    cfg._connections_add(
        id="r_sec",
        host="10.0.0.5",
        user="u",
        password=enc_pw,
        fallback=["@tac", {"user": "emg", "password": "compose:@tac+'-suf'"}],
    )
    cfg._saveconfig(cfg.file)

    secrets_set = collect_node_known_secrets("r_sec", cfg)
    assert "DecryptedSecret99" in secrets_set
    assert "TacProfilePassword-suf" in secrets_set

    # Missing .osk must not fail
    os.unlink(tmp_path / ".osk")
    secrets_no_key = collect_node_known_secrets("r_sec", cfg)
    assert enc_pw in secrets_no_key

    # Layer 1 word boundaries: "port" / "test" do not corrupt "transport" / "testing"
    out_l1, cnt_l1 = redact_output(
        "transport port testing test",
        known_secrets={"port", "test"},
        enabled=True,
    )
    assert out_l1 == "transport [REDACTED_SECRET] testing [REDACTED_SECRET]"
    assert cnt_l1 == 2

    # Cisco types 6/10, SNMP v3 auth+priv (2 secrets), standby, wpa-psk, Junos
    sample = (
        "enable secret 5 $1$abc$def\n"
        "secret 10 $6$salt$hashvalue\n"
        "password 6 $6$type6$secret\n"
        "username admin secret 10 $6$adm$hash\n"
        "snmp-server user netops grp v3 auth sha AuthS3cr3t priv aes 128 PrivS3cr3t\n"
        "standby 1 authentication md5 key-string 7 12345678\n"
        "wpa-psk ascii 7 MyWifiPass\n"
        "tacacs-server host 10.0.0.1 key 7 TacKey99\n"
        "radius-server key 6 RadKey88\n"
        "neighbor 1.1.1.1 password 7 BgpPass\n"
        "key-string 7 KeyChainSecret\n"
        "crypto isakmp key 6 IkeSecret\n"
        "set snmp community public\n"
        "set policy-options community C1 members 65000:100\n"
        'set security ike policy P1 pre-shared-key ascii-text "MyIkePsk"\n'
        "Authorization: Bearer abcdefghijklmnop12345\n"
        "token=cnp_pat_AbCdEfGh12345678\n"
        "aws=AKIAIOSFODNN7EXAMPLE\n"
        "pw: b'\\x01\\x02\\x03\\x04encryptedpayload'"
    )
    redacted, count = redact_output(sample, enabled=True)
    assert count >= 18
    assert "AuthS3cr3t" not in redacted
    assert "PrivS3cr3t" not in redacted
    assert "MyWifiPass" not in redacted
    assert 'set snmp community "[REDACTED]"' in redacted
    assert "set policy-options community C1 members 65000:100" in redacted
    assert "[REDACTED_CONNPY_PAT]" in redacted
    assert "[REDACTED_TOKEN]" in redacted
    assert "[REDACTED_AWS_KEY]" in redacted
    assert "[REDACTED_RSA_BLOB]" in redacted

    # Strict idempotency across ALL optional-indicator formats
    idempotent_inputs = [
        "password 6 [REDACTED]",
        "secret 10 [REDACTED]",
        "username admin secret 10 [REDACTED]",
        "neighbor 1.1.1.1 password 7 [REDACTED]",
        "key-string 7 [REDACTED]",
        "crypto isakmp key 0 [REDACTED]",
        "tacacs-server host 1.1.1.1 key 7 [REDACTED]",
        "snmp-server user u g v3 priv aes 128 [REDACTED]",
        "standby 1 authentication md5 key-string 7 [REDACTED]",
        "wpa-psk ascii 7 [REDACTED]",
        "Authorization: Bearer [REDACTED_TOKEN]",
        'set security ike policy P1 pre-shared-key ascii-text "[REDACTED]"',
    ]
    for line in idempotent_inputs:
        out2, cnt2 = redact_output(line, enabled=True)
        assert cnt2 == 0, f"Not idempotent for {line!r} -> {out2!r}"
        assert out2 == line

    # Real secrets starting with "[REDACTED_" must NOT evade redaction
    evasion_line = "password [REDACTED_foo123\nsecret 10 [REDACTED_foo123"
    evaded_out, evaded_cnt = redact_output(
        evasion_line,
        known_secrets={"[REDACTED_foo123"},
        enabled=True,
    )
    assert evaded_cnt >= 2
    assert "[REDACTED_foo123" not in evaded_out

    # PGP truncated private key block with RFC 4880 Armor Headers (fail-closed)
    pgp_trunc = (
        "header line\n"
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
        "Version: GnuPG v2\n"
        "Comment: Example Armor Header\n"
        "\n"
        "lQOYBFBase64BodyLine1\n"
        "Base64BodyLine2==\n"
        "\n"
        "show version\n"
    )
    pgp_out, pgp_cnt = redact_output(pgp_trunc, enabled=True)
    assert pgp_cnt == 1
    assert "Base64BodyLine1" not in pgp_out
    assert "[REDACTED_TRUNCATED_PRIVATE_KEY]" in pgp_out
    assert "show version" in pgp_out

    # Complete PEM private key block
    pem_full = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAtest\n"
        "-----END RSA PRIVATE KEY-----\n"
        "after pem"
    )
    pem_out, pem_cnt = redact_output(pem_full, enabled=True)
    assert pem_cnt == 1
    assert "MIIEowIBAAKCAQEAtest" not in pem_out
    assert pem_out == "[REDACTED_PRIVATE_KEY]\nafter pem"


def test_redactor_bounded_performance_and_pre_cap_newline_boundary(tmp_path: Path) -> None:
    normal_100k = ("interface GigabitEthernet0/1\n description uplink\n" * 2100)[:102400]
    t0 = time.monotonic()
    redact_output(normal_100k, enabled=True)
    assert (time.monotonic() - t0) < 0.1

    adv_line = "set " + "snmp " * 40 + "\n"
    adv_2m = adv_line * (2_097_152 // len(adv_line))
    t1 = time.monotonic()
    redact_output(adv_2m, enabled=True)
    assert (time.monotonic() - t1) < 0.5

    cache = OutputCache(
        OutputConfig(max_inline_chars=1024, max_file_bytes=65536, cache_dir=str(tmp_path / "c"))
    )
    secret = "X_SUPER_SECRET_SPLIT_TOKEN_9999"
    line = ("A" * 95) + "\n"
    prefix_lines = line * 680
    raw_200k = prefix_lines + ("pad_" + secret + "\n") + (line * 1400)
    res = build_node_execution_result(
        node_name="r1",
        public_meta={"host": "10.0.0.1", "protocol": "ssh"},
        commands=["show tech"],
        raw_output=raw_200k,
        node_status=0,
        duration_ms=10,
        fallback_used=False,
        known_secrets={secret},
        redact_enabled=True,
        output_cache=cache,
        max_inline_chars=1024,
        max_file_bytes=65536,
    )
    assert isinstance(res, NodeExecutionResult)
    assert res.total_chars == len(raw_200k)
    assert res.total_lines == len(raw_200k.splitlines())
    assert res.cached_truncated is True
    q = cache.query_output(res.output_id, max_lines=1000, max_chars=262_144)
    assert q["success"] is True
    assert "X_SUPER_SECRET" not in q["content"]
    assert q["content"].count("[CACHE_CAPPED_AT_MAX_FILE_BYTES]") == 1


# ---------------------------------------------------------------------------
# 6. OutputCache: Tempdir UID, Anti-Squatting, Branch B/C, query_output, diff_outputs
# ---------------------------------------------------------------------------


def test_output_config_and_default_tempdir_isolation(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="max_inline_chars must be <= mcp.output.max_file_bytes"):
        OutputConfig(max_inline_chars=70_000, max_file_bytes=65_536)

    cfg = SimpleNamespace(
        defaultdir=str(tmp_path / "config_pvc"),
        config={"mcp": {"output": {"max_inline_chars": 2048}}},
    )
    oc = OutputConfig.from_config(cfg)
    assert oc.cache_dir is None
    cache = OutputCache(oc)
    expected_prefix = os.path.join(
        os.path.realpath(tempfile.gettempdir()),
        f"connpy_mcp_cache_{os.getuid()}",
    )
    assert cache._real_cache_dir == os.path.realpath(expected_prefix)
    assert not os.path.exists(cfg.defaultdir)


def test_output_cache_pre_capped_branches_and_512_edge(tmp_path: Path) -> None:
    cache = OutputCache(OutputConfig(max_inline_chars=512, cache_dir=str(tmp_path / "c")))

    text_65k = "UNIQUE_CHUNK_" + ("x" * 64_987)
    res_b_big = cache.store_and_format(
        text_65k,
        max_inline_chars=100_000,
        node_name="r1",
        orig_total_chars=200_000,
        orig_total_lines=2000,
        pre_capped=True,
    )
    assert res_b_big["truncated"] is True
    assert res_b_big["inline_text"].count("UNIQUE_CHUNK_") == 1
    assert len(res_b_big["inline_text"]) <= 100_000

    text_300 = "B_300_" + ("y" * 294)
    res_b_512 = cache.store_and_format(
        text_300,
        max_inline_chars=512,
        node_name="r1",
        orig_total_chars=200_000,
        orig_total_lines=2000,
        pre_capped=True,
    )
    assert res_b_512["truncated"] is True
    assert res_b_512["inline_text"].count("B_300_") == 1
    assert len(res_b_512["inline_text"]) <= 512

    text_490 = "HEAD_" + ("h" * 475) + "_TAIL_" + ("t" * 4)
    res_c_512 = cache.store_and_format(
        text_490,
        max_inline_chars=512,
        node_name="r1",
        orig_total_chars=200_000,
        orig_total_lines=2000,
        pre_capped=True,
    )
    assert res_c_512["truncated"] is True
    assert res_c_512["inline_text"].count("HEAD_") == 1
    assert len(res_c_512["inline_text"]) <= 512

    res_tiny = cache.store_and_format("ABCDEF" * 200, max_inline_chars=512, pre_capped=False)
    assert len(res_tiny["inline_text"]) <= 512


def test_output_cache_posix_security_ttl_orphans_and_concurrency(tmp_path: Path) -> None:
    real_target = tmp_path / "real_dir"
    real_target.mkdir()
    sym_dir = tmp_path / "sym_cache"
    sym_dir.symlink_to(real_target)
    with pytest.raises(OSError):
        OutputCache(OutputConfig(cache_dir=str(sym_dir)))

    foreign_dir = tmp_path / "foreign_cache"
    foreign_dir.mkdir(mode=0o777)
    real_fstat = os.fstat

    class _FakeStat:
        def __init__(self, orig) -> None:
            self._orig = orig
            self.st_mode = orig.st_mode
            self.st_uid = os.getuid() + 1000
            self.st_size = orig.st_size
            self.st_mtime = orig.st_mtime

    with patch("connpy.mcp_core.output_cache.os.chmod") as mock_chmod, \
         patch("connpy.mcp_core.output_cache.os.fchmod") as mock_fchmod, \
         patch(
             "connpy.mcp_core.output_cache.os.fstat",
             side_effect=lambda fd: _FakeStat(real_fstat(fd)),
         ):
        with pytest.raises(OSError, match="unexpected uid"):
            OutputCache(OutputConfig(cache_dir=str(foreign_dir)))
        mock_chmod.assert_not_called()
        mock_fchmod.assert_not_called()

    clock = _FakeClock(1000.0)
    cdir = tmp_path / "secure_cache"
    orphan = cdir / "out_1234567890abcdef.txt.part.deadbeef"
    cdir.mkdir(mode=0o755)
    orphan.write_text("stale")
    old_mtime = clock() - 120
    os.utime(orphan, (old_mtime, old_mtime))

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        c1 = OutputCache(OutputConfig(cache_dir=str(cdir), cache_ttl_seconds=60), clock=clock)
        c2 = OutputCache(OutputConfig(cache_dir=str(cdir), cache_ttl_seconds=60), clock=clock)

        assert not orphan.exists()
        assert (stat.S_IMODE(cdir.stat().st_mode) & 0o077) == 0

        res = c1.store_and_format("line1\nline2\n", max_inline_chars=512, node_name="r1")
        oid = res["output_id"]
        assert oid is not None and oid.startswith("out_")
        txt_file = cdir / f"{oid}.txt"
        meta_file = cdir / f"{oid}.meta.json"
        assert stat.S_IMODE(txt_file.stat().st_mode) == 0o600
        assert stat.S_IMODE(meta_file.stat().st_mode) == 0o600
        meta_obj = json.loads(meta_file.read_text())
        assert meta_obj["nodes"] == ["r1"]
        assert meta_obj["output_id"] == oid

        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [
                pool.submit(c1.store_and_format, f"a-{i}", max_inline_chars=512, node_name="r1")
                if i % 2 == 0
                else pool.submit(
                    c2.store_and_format, f"b-{i}", max_inline_chars=512, node_name="r2"
                )
                for i in range(8)
            ]
            for f in futs:
                assert f.result()["output_id"] is not None

        clock.advance(120)
        assert c1.query_output(oid)["success"] is False

    assert not any(issubclass(w.category, ResourceWarning) for w in caught)


def test_output_cache_query_and_diff_edge_cases(tmp_path: Path) -> None:
    cdir = tmp_path / "qd_cache"
    cache = OutputCache(OutputConfig(max_inline_chars=16000, cache_dir=str(cdir)))

    long_line = "BGP " + ("X" * 4500) + " TAIL_END"
    content = "\n".join(
        [f"line-{i} match" if i % 2 == 0 else f"line-{i} other" for i in range(1, 21)]
        + [long_line]
    )
    stored = cache.store_and_format(content, max_inline_chars=16000, node_name="r1")
    oid = stored["output_id"]
    assert oid is not None

    q1 = cache.query_output(
        oid, grep="match", fixed_strings=True, start_line=1, max_lines=3, max_chars=512
    )
    assert q1["success"] is True
    assert q1["matched_lines"] == 10
    assert q1["returned_count"] == 3
    assert q1["has_more"] is True
    assert q1["next_start_line"] == 7

    q_huge = cache.query_output(oid, grep="BGP", fixed_strings=True, max_chars=512)
    assert q_huge["returned_count"] == 1
    assert q_huge["lines"][0]["line_truncated"] is True
    assert len(q_huge["content"]) <= 512

    (cdir / f"{oid}.meta.json").unlink()
    q_nometa = cache.query_output(oid, grep="line-2", fixed_strings=True)
    assert q_nometa["success"] is True
    assert q_nometa["cached_truncated"] is False

    oid_a = cache.store_and_format("a\nb\n", max_inline_chars=16000)["output_id"]
    oid_b = cache.store_and_format("a\nb\n", max_inline_chars=16000)["output_id"]
    d_same = cache.diff_outputs(oid_a, oid_b)
    assert (
        d_same["success"] is True
        and d_same["identical"] is True
        and d_same["lines_truncated"] is False
    )

    base_5k = "Z" * 4999
    oid_d1 = cache.store_and_format(base_5k + "1", max_inline_chars=16000)["output_id"]
    oid_d2 = cache.store_and_format(base_5k + "2", max_inline_chars=16000)["output_id"]
    d_long = cache.diff_outputs(oid_d1, oid_d2)
    assert d_long["success"] is True
    assert d_long["identical"] is False
    assert d_long["lines_truncated"] is True
    assert "\x00" not in d_long["diff"]

    big_2001 = "\n".join(f"L{i}" for i in range(2001))
    oid_big = cache.store_and_format(big_2001, max_inline_chars=16000)["output_id"]
    t0 = time.monotonic()
    d_big = cache.diff_outputs(oid_big, oid_a)
    assert (time.monotonic() - t0) < 0.2
    assert d_big["success"] is False
    assert "2000" in d_big["error"]

    oid_x = cache.store_and_format("\n".join(f"row-{i}" for i in range(50)), max_inline_chars=16000)["output_id"]
    oid_y = cache.store_and_format("\n".join(f"col-{i}" for i in range(50)), max_inline_chars=16000)["output_id"]
    ticks = iter([10.0, 20.0, 20.0])
    with patch("connpy.mcp_core.output_cache.time.monotonic", side_effect=lambda: next(ticks, 20.0)):
        d_to = cache.diff_outputs(oid_x, oid_y)
    assert d_to["success"] is False
    assert d_to["error"] == "Diff computation timed out"


def test_mcp_server_graceful_degradation_when_cache_unavailable(fast_populated_config) -> None:
    with patch("connpy.mcp_server.OutputCache", side_effect=OSError("Read-only file system")):
        srv = ConnpyMCPServer(config=fast_populated_config, trust=True)
    assert srv.output_cache is None
    with patch.object(srv.services.execution, "run_commands") as mock_exec:
        mock_exec.return_value = {"router1": {"output": "ok", "status": 0}}
        res = srv.run_commands("router1", ["show version"])
    assert res["success"] is True
    assert res["results"][0]["output_id"] is None


# ---------------------------------------------------------------------------
# 7. ConnpyMCPServer: inventory_hash, search_nodes, run_playbook, ExecutionService, E2E stdio
# ---------------------------------------------------------------------------


def test_mcp_inventory_hash_file_and_memory_with_profile_mutation(
    tmp_path: Path, shared_osk_pem: bytes
) -> None:
    conf_path = tmp_path / "config.yaml"
    key_path = _write_shared_osk(tmp_path / ".osk", shared_osk_pem)
    cfg = configfile(conf=str(conf_path), key=key_path)
    cfg._profiles_add(id="base", user="u1", password="p1", protocol="ssh")
    cfg._connections_add(id="r1", host="10.0.0.1", user="@base", password="@base")
    cfg._saveconfig(cfg.file)

    srv = ConnpyMCPServer(config=cfg, trust=False)
    ctx1 = srv.get_active_context()
    assert ctx1["inventory_hash"].startswith("file:sha256:")
    assert ctx1["inventory_hash_source"] == "file"

    cfg._profiles_add(id="base", user="u2", password="p1", protocol="ssh")
    cfg._saveconfig(cfg.file)
    ctx2 = srv.get_active_context()
    assert ctx2["inventory_hash"] != ctx1["inventory_hash"]

    mem_cfg = configfile(conf=str(tmp_path / "mem.yaml"), key=str(tmp_path / ".osk"))
    mem_cfg._profiles_add(id="p_mem", user="alice", password="secret", protocol="ssh")
    mem_cfg._connections_add(id="r_mem", host="10.0.0.2", user="@p_mem", password="@p_mem")
    mem_cfg.file = None
    mem_srv = ConnpyMCPServer(config=mem_cfg, trust=False)
    m1 = mem_srv.get_active_context()
    assert m1["inventory_hash"].startswith("mem:sha256:")
    assert m1["inventory_hash_source"] == "memory"

    mem_cfg.profiles["p_mem"]["user"] = "bob"
    m2 = mem_srv.get_active_context()
    assert m2["inventory_hash"] != m1["inventory_hash"]


def test_mcp_search_nodes_safe_and_no_secret_oracle(
    tmp_path: Path, shared_osk_pem: bytes
) -> None:
    key_path = _write_shared_osk(tmp_path / ".osk", shared_osk_pem)
    cfg = configfile(conf=str(tmp_path / "config.yaml"), key=key_path)
    cfg._connections_add(
        id="core1",
        host="10.50.0.10",
        user="netops",
        password="SUPER_SECRET_PASSWORD",
        tags={
            "os": "6wind",
            "role": "core",
            "note": "Bearer supersecretbearer12345",
            "_fallback": "SECRET_INTERNAL",
            "api_token": "SECRET_API",
        },
        fallback=[{"user": "emg", "password": "FALLBACK_PASSWORD"}],
    )
    cfg._connections_add(id="fqdn1", host="edge.example.com", user="netops", password="p2")
    cfg._saveconfig(cfg.file)

    srv = ConnpyMCPServer(config=cfg, trust=False)

    for bad_key in ("_fallback", "api_token", "password", "fallback"):
        bad = srv.search_nodes(tag_key=bad_key)
        assert bad["success"] is False

    res = srv.search_nodes(
        host_or_cidr="10.50.0.0/24",
        os="6wind",
        tag_key="role",
        tag_value="core",
    )
    assert res["success"] is True
    assert res["count"] == 1
    item = res["nodes"][0]
    expected_keys = set(
        SearchNodeItem(
            node="",
            id="",
            folder="",
            subfolder="",
            host="",
            port=None,
            protocol="ssh",
            user="",
            jumphost="",
            os="unknown",
            tags={},
        ).to_dict().keys()
    )
    assert set(item.keys()) == expected_keys
    assert "SUPER_SECRET_PASSWORD" not in json.dumps(item)
    assert "FALLBACK_PASSWORD" not in json.dumps(item)
    assert "[REDACTED_TOKEN]" in item["tags"]["note"]
    assert "_fallback" not in item["tags"]


def test_mcp_run_playbook_security_duplicate_tasks_and_no_disk_write(
    fast_populated_config, tmp_path: Path
) -> None:
    srv = ConnpyMCPServer(config=fast_populated_config, trust=False)
    trusted_srv = ConnpyMCPServer(config=fast_populated_config, trust=True)

    dup_pb = """
tasks:
  - name: Check
    action: run
    nodes: router1
    commands:
      - show version
    output: stdout
  - name: Check
    action: run
    nodes: router1
    commands:
      - show ip int brief
    output: stdout
"""
    dup_res = srv.run_playbook(dup_pb)
    assert dup_res["success"] is False
    assert dup_res["results"] == {}
    assert "Duplicate" in dup_res["error"]

    for bad_cmd in ("show${IFS}version", "show version | grep up"):
        bad_pb = f"""
tasks:
  - name: Inject
    action: run
    nodes: router1
    commands:
      - "{bad_cmd}"
    output: stdout
"""
        bad_res = srv.run_playbook(bad_pb)
        assert bad_res["success"] is False
        assert bad_res["status"] == "denied"

    forbidden_dir = tmp_path / "forbidden_disk_out"
    pb_disk = f"""
tasks:
  - name: RemoteNoDisk
    action: run
    nodes: router1
    commands:
      - reboot
    output: {forbidden_dir}
"""
    with patch.object(trusted_srv.services.execution, "run_commands") as mock_exec:
        mock_exec.return_value = {"router1": {"output": "password 6 TopSecret1", "status": 0}}
        res = trusted_srv.run_playbook(pb_disk)
    assert res["success"] is True
    assert "folder" not in mock_exec.call_args[1]
    assert not forbidden_dir.exists()
    assert "TopSecret1" not in res["results"]["RemoteNoDisk"]["results"][0]["stdout"]


def test_core_node_duration_ms_and_execution_service_include_details(
    fast_populated_config,
) -> None:
    n_obj = NodeClass("r1", host="10.0.0.1", user="u", password="p", config=fast_populated_config)
    with patch.object(n_obj, "_connect", return_value="Connection failed code: 1"):
        n_obj.run(["show ver"])
        assert isinstance(n_obj.duration_ms, int) and n_obj.duration_ms >= 0

    group = NodesClass({"r1": {"host": "10.0.0.1", "user": "u", "password": "p"}}, config=fast_populated_config)
    with patch.object(group.nodelist[0], "_connect", return_value="Connection failed code: 1"):
        group.test(["show ver"], ["IOS"])
        assert "r1" in group.durations_ms

    svc = ExecutionService(fast_populated_config)
    with patch("connpy.services.execution_service.Nodes") as mock_nodes_cls:
        ex = mock_nodes_cls.return_value
        ex.test.return_value = {"router1": {"IOS": True}}
        ex.output = {"router1": "Cisco IOS"}
        ex.status = {"router1": 0}
        ex.fallback_used = {"router1": False}
        ex.durations_ms = {"router1": 42}

        plain = svc.test_commands("router1", ["show ver"], ["IOS"])
        assert plain == {"router1": {"IOS": True}}

        detailed = svc.test_commands("router1", ["show ver"], ["IOS"], include_details=True)
        assert detailed["router1"] == {
            "assertions": {"IOS": True},
            "output": "Cisco IOS",
            "status": 0,
            "fallback_used": False,
            "duration_ms": 42,
        }

    stub = MagicMock()
    stub.test_commands.return_value = {"router1": {"IOS": True}}
    remote_svc = ExecutionService(fast_populated_config, remote_stub=stub, enforce_context=False)
    rem_det = remote_svc.test_commands("router1", ["show ver"], ["IOS"], include_details=True)
    assert rem_det["router1"]["assertions"] == {"IOS": True}
    assert rem_det["router1"]["output"] == ""
    assert rem_det["router1"]["status"] == 0


def test_e2e_mcp_stdio_subprocess_clean_jsonrpc(
    tmp_path: Path, shared_osk_pem: bytes
) -> None:
    repo_root = str(Path(__file__).resolve().parents[2])
    conf_dir = tmp_path / "cfg"
    conf_dir.mkdir()
    conf_file = conf_dir / "config.yaml"
    key_path = _write_shared_osk(conf_dir / ".osk", shared_osk_pem)
    cfg = configfile(conf=str(conf_file), key=key_path)
    cfg.config.setdefault("mcp", {}).setdefault("output", {})["cache_dir"] = str(
        tmp_path / "e2e_cache"
    )
    cfg._connections_add(
        id="router1",
        host="10.0.0.1",
        user="admin",
        password="pass1",
        tags={"os": "6wind"},
    )
    cfg._saveconfig(cfg.file)

    script = (
        "from connpy import printer; "
        "from connpy.configfile import configfile; "
        "from connpy.mcp_server import ConnpyMCPServer; "
        f"cfg = configfile(conf={str(conf_file)!r}, key={str(conf_dir / '.osk')!r}); "
        "srv = ConnpyMCPServer(config=cfg, trust=False); "
        "_orig_ln = srv.services.nodes.list_nodes; "
        "srv.services.nodes.list_nodes = lambda *a, **kw: ("
        "printer.info('NOISE_MUST_GO_TO_STDERR'), _orig_ln(*a, **kw))[1]; "
        "srv.run(transport='stdio')"
    )
    init_msg = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "1.0"},
        },
    })
    notif_msg = json.dumps({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
    })
    list_msg = json.dumps({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {},
    })
    call_msg = json.dumps({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "search_nodes", "arguments": {"os": "6wind"}},
    })

    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=repo_root,
        env=_worktree_subprocess_env(repo_root),
        text=True,
    )
    watchdog = threading.Timer(15.0, proc.kill)
    watchdog.start()
    try:
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(init_msg + "\n")
        proc.stdin.flush()
        line1 = proc.stdout.readline()

        proc.stdin.write(notif_msg + "\n" + list_msg + "\n")
        proc.stdin.flush()
        line2 = proc.stdout.readline()

        proc.stdin.write(call_msg + "\n")
        proc.stdin.flush()
        line3 = proc.stdout.readline()

        proc.stdin.close()
        rest_out = proc.stdout.read()
        stderr_text = proc.stderr.read() if proc.stderr is not None else ""
        proc.wait(timeout=15)
    except Exception:
        proc.kill()
        proc.wait()
        raise
    finally:
        watchdog.cancel()

    assert proc.returncode == 0, f"STDERR: {stderr_text}"
    full_stdout = line1 + line2 + line3 + rest_out
    stdout_lines = [ln for ln in full_stdout.splitlines() if ln.strip()]
    assert len(stdout_lines) >= 3
    parsed_msgs = []
    for ln in stdout_lines:
        parsed = json.loads(ln)
        assert parsed.get("jsonrpc") == "2.0"
        parsed_msgs.append(parsed)
    by_id = {msg["id"]: msg for msg in parsed_msgs if "id" in msg}
    assert {1, 2, 3}.issubset(by_id.keys())
    tool_resp = by_id[3]
    text_content = tool_resp["result"]["content"][0]["text"]
    assert "router1" in text_content
    assert "pass1" not in text_content
    assert "NOISE_MUST_GO_TO_STDERR" not in full_stdout
    assert "NOISE_MUST_GO_TO_STDERR" in stderr_text
