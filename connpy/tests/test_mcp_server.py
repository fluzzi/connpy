"""Tests for ConnpyMCPServer (spec-03-mcp-server)."""

import asyncio
import json
import os
import sys
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, call, patch

import mcp.types as mcp_types
import pytest
import yaml
from Crypto.PublicKey import RSA
from pydantic import BaseModel, ConfigDict

from connpy.configfile import configfile
from connpy.mcp_server import ConnpyMCPServer, ToolError, _FallbackCallToolResult
from connpy.services.provider import ServiceProvider
from connpy.tests.conftest import SAMPLE_CONNECTIONS, SAMPLE_PROFILES


@pytest.fixture(scope="module")
def shared_osk_pem() -> bytes:
    """Generate a single 2048-bit RSA key for this module to avoid redundant keygen."""
    return RSA.generate(2048).export_key("PEM")


@pytest.fixture
def populated_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    shared_osk_pem: bytes,
) -> configfile:
    """Provide populated configfile reusing the module-scoped RSA key."""
    monkeypatch.setenv("HOME", str(tmp_path))
    cfg_dir = tmp_path / ".config" / "conn"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "plugins").mkdir()
    conf_file = cfg_dir / "config.yaml"
    data = {
        "config": {
            "case": False,
            "idletime": 30,
            "fzf": False,
            "mcp": {"output": {"cache_dir": str(tmp_path / "mcp_cache")}},
        },
        "connections": deepcopy(SAMPLE_CONNECTIONS),
        "profiles": deepcopy(SAMPLE_PROFILES),
    }
    conf_file.write_text(
        yaml.dump(data, default_flow_style=False, sort_keys=False),
        encoding="utf-8",
    )
    os.chmod(str(conf_file), 0o600)
    (cfg_dir / ".folder").write_text(str(cfg_dir), encoding="utf-8")
    key_path = cfg_dir / ".osk"
    key_path.write_bytes(shared_osk_pem)
    os.chmod(str(key_path), 0o600)
    return configfile(conf=str(conf_file), key=str(key_path))


@pytest.fixture
def services(populated_config):
    """Provide ServiceProvider initialized with sample connections/profiles."""
    return ServiceProvider(populated_config)


@pytest.fixture
def mcp_server(populated_config, services):
    """Provide ConnpyMCPServer in untrusted mode."""
    return ConnpyMCPServer(config=populated_config, services=services, trust=False)


@pytest.fixture
def trusted_mcp_server(populated_config, services):
    """Provide ConnpyMCPServer in trusted mode."""
    return ConnpyMCPServer(config=populated_config, services=services, trust=True)


# =============================================================================
# Level 1 (Read-Only) Tools & Password Masking Tests
# =============================================================================

class TestLevel1Tools:
    def test_list_nodes_all(self, mcp_server):
        nodes = mcp_server.list_nodes()
        assert isinstance(nodes, list)
        assert "router1" in nodes
        assert "server1@office" in nodes
        assert "db1@datacenter@office" in nodes

    def test_list_nodes_filtered(self, mcp_server):
        nodes = mcp_server.list_nodes(filter_pattern="router.*")
        assert "router1" in nodes
        assert "server1@office" not in nodes

    def test_list_nodes_formatted(self, mcp_server):
        fmt = "{name} - {location}"
        formatted = mcp_server.list_nodes(filter_pattern="router1", format_str=fmt)
        assert len(formatted) == 1
        assert formatted[0] == "router1 - root"

    def test_list_folders(self, mcp_server):
        folders = mcp_server.list_folders()
        assert "@office" in folders
        assert "@datacenter@office" in folders

    def test_list_folders_filtered(self, mcp_server):
        folders = mcp_server.list_folders(filter_pattern="datacenter")
        assert "@datacenter@office" in folders
        assert "@office" not in folders

    def test_get_node_info_masks_password(self, mcp_server):
        info = mcp_server.get_node_info("router1")
        assert isinstance(info, dict)
        assert info["host"] == "10.0.0.1"
        assert info["user"] == "admin"
        # CRITICAL requirement: ALWAYS mask password/passphrase/secret with "***"
        assert info["password"] == "***"
        assert "pass1" not in str(info)

    def test_get_node_info_masks_nested_secrets(self, mcp_server):
        test_data = {
            "password": "plain_password",
            "secret": "enable_secret",
            "passphrase": "ssh_passphrase",
            "api_token": "bearer_token",
            "nested": {
                "admin_password": "secret_nested",
                "normal_key": "safe_value",
            },
        }
        masked = mcp_server._mask_secrets(test_data)
        assert masked["password"] == "***"
        assert masked["secret"] == "***"
        assert masked["passphrase"] == "***"
        assert masked["api_token"] == "***"
        assert masked["nested"]["admin_password"] == "***"
        assert masked["nested"]["normal_key"] == "safe_value"

    def test_get_node_info_not_found(self, mcp_server):
        res = mcp_server.get_node_info("non_existent_node")
        assert "error" in res
        assert "not found" in res["error"].lower()

    def test_list_profiles(self, mcp_server):
        profiles = mcp_server.list_profiles()
        assert "default" in profiles
        assert "office-user" in profiles

    def test_list_profiles_filtered(self, mcp_server):
        profiles = mcp_server.list_profiles(filter_pattern="office")
        assert "office-user" in profiles
        assert "default" not in profiles

    def test_get_active_context(self, mcp_server):
        ctx = mcp_server.get_active_context()
        assert isinstance(ctx, dict)
        assert "context" in ctx
        assert ctx["context"] == "all"
        assert "patterns" in ctx
        assert ".*" in ctx["patterns"]
        assert "inventory_hash" in ctx
        assert ctx["inventory_hash"].startswith(("file:sha256:", "mem:sha256:"))
        assert ctx["inventory_hash_source"] in ("file", "memory")


# =============================================================================
# Level 2 Security & Execution Tests (is_safe_command, run, test, playbooks)
# =============================================================================

class TestLevel2Tools:
    def test_is_safe_command_allowed_patterns(self, mcp_server):
        safe_samples = [
            "show version",
            "show ip route",
            "ls -la /var/log",
            "cat /etc/hosts",
            "ip address",
            "pwd",
            "hostname",
            "uname -a",
            "df -h",
            "free -m",
            "ps aux",
            "ping -c 4 8.8.8.8",
            "traceroute 1.1.1.1",
            "whois example.com",
            "kubectl get pods -n default",
            "systemctl status nginx",
            "journalctl -u ssh -n 50",
        ]
        for cmd in safe_samples:
            assert mcp_server.is_safe_command(cmd) is True, f"Expected safe: {cmd}"

    def test_is_safe_command_blocks_unsafe_in_untrusted_mode(self, mcp_server):
        unsafe_samples = [
            "reboot",
            "rm -rf /",
            "shutdown -h now",
            "configure terminal",
            "set system host-name bad",
            "echo hacked",
            "dd if=/dev/zero of=/dev/sda",
        ]
        for cmd in unsafe_samples:
            assert mcp_server.is_safe_command(cmd) is False, f"Expected unsafe: {cmd}"

    def test_is_safe_command_blocks_injection_characters(self, mcp_server):
        injection_samples = [
            "show version; rm -rf /",
            "show version && reboot",
            "show version || reboot",
            "cat /etc/hosts | grep root",
            "show `whoami`",
            "cat $(id)",
            "echo test > /tmp/bad",
            "cat < /etc/shadow",
            "show ip\nreboot",
            "show ip\rreboot",
            "show version & reboot",
        ]
        for cmd in injection_samples:
            assert not mcp_server.is_safe_command(cmd), f"Injection allowed: {cmd}"

    def test_is_safe_command_allows_all_in_trusted_mode(self, trusted_mcp_server):
        commands = [
            "reboot",
            "rm -rf /",
            "configure terminal",
            "show version; reboot",
            "cat /etc/hosts | grep foo",
        ]
        for cmd in commands:
            assert trusted_mcp_server.is_safe_command(cmd) is True

    def test_run_commands_blocks_unsafe_when_untrusted(self, mcp_server):
        res = mcp_server.run_commands("router1", ["show version", "reboot"])
        assert res["success"] is False
        assert res["status"] == "denied"
        assert res["policy_mode"] == "native_2axis"
        assert "Permission denied" in res["error"]
        assert "reboot" in res["error"]

    def test_run_commands_executes_when_trusted(self, trusted_mcp_server):
        exec_svc = trusted_mcp_server.services.execution
        with patch.object(exec_svc, "run_commands") as mock_exec:
            mock_exec.return_value = {"router1": {"output": "ok", "status": 0}}
            res = trusted_mcp_server.run_commands("router1", ["reboot"])
            assert res["success"] is True
            assert res["status"] == "success"
            assert res["policy_mode"] == "native_2axis"
            assert res["returncode_semantics"] == "transport"
            assert isinstance(res["results"], list)
            assert len(res["results"]) == 1
            assert res["results"][0]["node"] == "router1"
            assert res["results"][0]["stdout"] == "ok"
            assert res["results"][0]["returncode"] == 0
            mock_exec.assert_called_once()

    def test_test_commands_blocks_unsafe_when_untrusted(self, mcp_server):
        res = mcp_server.test_commands("router1", ["rm -rf /"], expected=["root"])
        assert res["success"] is False
        assert res["status"] == "denied"
        assert "Permission denied" in res["error"]

    def test_test_commands_executes_when_trusted(self, trusted_mcp_server):
        exec_svc = trusted_mcp_server.services.execution
        with patch.object(exec_svc, "test_commands") as mock_test:
            mock_test.return_value = {"router1": {"rm -rf /": True}}
            res = trusted_mcp_server.test_commands(
                "router1", ["rm -rf /"], expected=["root"]
            )
            assert res["success"] is True
            assert res["status"] == "success"
            assert res["policy_mode"] == "native_2axis"
            assert isinstance(res["results"], list)
            assert len(res["results"]) == 1
            assert res["results"][0]["node"] == "router1"
            assert res["results"][0]["assertions"]["rm -rf /"] is True
            assert res["results"][0]["test_passed"] is True

    def test_validate_playbook_valid(self, mcp_server):
        valid_yaml = """
tasks:
  - name: Check Status
    action: run
    nodes: router1
    commands:
      - show version
    output: stdout
  - name: Assert Interface
    action: test
    nodes: router1
    commands:
      - show ip int brief
    expected:
      - GigabitEthernet0/0
    output: stdout
"""
        res = mcp_server.validate_playbook(valid_yaml)
        assert res["valid"] is True

    def test_validate_playbook_invalid(self, mcp_server):
        # Missing root tasks key
        res1 = mcp_server.validate_playbook("name: invalid")
        assert res1["valid"] is False
        assert "tasks" in res1["error"]

        # Missing expected in test action
        invalid_yaml = """
tasks:
  - name: Bad Test
    action: test
    nodes: router1
    commands:
      - show version
    output: stdout
"""
        res2 = mcp_server.validate_playbook(invalid_yaml)
        assert res2["valid"] is False
        assert "expected" in res2["error"]

    def test_run_playbook_blocks_unsafe_commands_when_untrusted(self, mcp_server):
        unsafe_playbook = """
tasks:
  - name: Reboot Device
    action: run
    nodes: router1
    commands:
      - reboot
    output: stdout
"""
        res = mcp_server.run_playbook(unsafe_playbook)
        assert res["success"] is False
        assert "Permission denied" in res["error"]
        assert "reboot" in res["error"]

    def test_run_playbook_executes_when_trusted(self, trusted_mcp_server):
        playbook = """
tasks:
  - name: Safe Task
    action: run
    nodes: router1
    commands:
      - reboot
    output: stdout
"""
        exec_svc = trusted_mcp_server.services.execution
        with patch.object(exec_svc, "run_commands") as mock_exec:
            mock_exec.return_value = {"router1": {"output": "ok", "status": 0}}
            res = trusted_mcp_server.run_playbook(playbook)
            assert res["success"] is True
            assert res["status"] == "success"
            assert res["policy_mode"] == "native_2axis"
            assert "Safe Task" in res["results"]
            assert res["results"]["Safe Task"]["status"] == "success"
            assert res["results"]["Safe Task"]["results"][0]["stdout"] == "ok"


# =============================================================================
# Level 3 (CRUD) Inventory Mutation Tests
# =============================================================================

class TestLevel3CRUD:
    def test_add_node_blocked_when_untrusted(self, mcp_server):
        res = mcp_server.add_node("router99", {"host": "10.0.0.99"})
        assert res["success"] is False
        assert "Permission denied" in res["error"]

    def test_add_node_allowed_when_trusted(self, trusted_mcp_server):
        data = {"host": "10.0.0.99", "protocol": "ssh"}
        res = trusted_mcp_server.add_node("router99", data)
        assert res["success"] is True
        nodes = trusted_mcp_server.list_nodes()
        assert "router99" in nodes

    def test_update_node_blocked_when_untrusted(self, mcp_server):
        res = mcp_server.update_node("router1", {"host": "10.0.0.254"})
        assert res["success"] is False
        assert "Permission denied" in res["error"]

    def test_update_node_allowed_when_trusted(self, trusted_mcp_server):
        res = trusted_mcp_server.update_node("router1", {"host": "10.0.0.254"})
        assert res["success"] is True
        info = trusted_mcp_server.get_node_info("router1")
        assert info["host"] == "10.0.0.254"

    def test_delete_node_blocked_when_untrusted(self, mcp_server):
        res = mcp_server.delete_node("router1")
        assert res["success"] is False
        assert "Permission denied" in res["error"]

    def test_delete_node_allowed_when_trusted(self, trusted_mcp_server):
        res = trusted_mcp_server.delete_node("router1")
        assert res["success"] is True
        nodes = trusted_mcp_server.list_nodes()
        assert "router1" not in nodes


# =============================================================================
# Transport & Logging Redirection Tests
# =============================================================================

class TestTransportAndRedirection:
    def test_stdio_redirects_stdout_and_calls_run(self, mcp_server):
        with patch.object(mcp_server.server, "run") as mock_run, \
             patch("connpy.printer.set_thread_stream") as mock_set_stream:
            mcp_server.run(transport="stdio")
            mock_set_stream.assert_has_calls([call(sys.stderr), call(None)])
            assert mock_set_stream.call_count == 2
            mock_run.assert_called_once_with(transport="stdio")

    def test_sse_passes_host_and_port(self, mcp_server):
        with patch.object(mcp_server.server, "run") as mock_run:
            mcp_server.run(transport="sse", host="0.0.0.0", port=9090)
            mock_run.assert_called_once_with(transport="sse", host="0.0.0.0", port=9090)

    def test_streamable_http_passes_host_and_port(self, mcp_server):
        with patch.object(mcp_server.server, "run") as mock_run:
            mcp_server.run(transport="streamable-http", host="0.0.0.0", port=8050)
            mock_run.assert_called_once_with(
                transport="streamable-http", host="0.0.0.0", port=8050
            )
            assert mcp_server.server.settings.host == "0.0.0.0"
            assert mcp_server.server.settings.port == 8050

    def test_http_alias_and_typeerror_fallback(self, mcp_server):
        calls = []

        def fake_run(*, transport, **kwargs):
            calls.append((transport, kwargs))
            if "host" in kwargs or "port" in kwargs:
                raise TypeError("unexpected keyword argument 'host'")
            return "ok"

        with patch.object(mcp_server.server, "run", side_effect=fake_run):
            res = mcp_server.run(transport="http", host="0.0.0.0", port=8051)
            assert res == "ok"
            assert mcp_server.server.settings.host == "0.0.0.0"
            assert mcp_server.server.settings.port == 8051
            assert calls == [
                ("streamable-http", {"host": "0.0.0.0", "port": 8051}),
                ("streamable-http", {}),
            ]

    def test_unknown_transport_raises_value_error(self, mcp_server):
        with pytest.raises(ValueError, match="streamable-http"):
            mcp_server.run(transport="websocket")


# =============================================================================
# Async MCP Protocol Tool Invocation Tests
# =============================================================================

class TestMCPProtocolAsyncCall:
    @pytest.mark.asyncio
    async def test_async_call_tool_list_nodes(self, mcp_server):
        res = await mcp_server.call_tool("list_nodes", {"filter_pattern": "router1"})
        assert not res.is_error
        text = res.content[0].text
        assert "router1" in text

    @pytest.mark.asyncio
    async def test_async_call_tool_get_node_info_masks_password(self, mcp_server):
        res = await mcp_server.call_tool("get_node_info", {"node_name": "router1"})
        assert not res.is_error
        text = res.content[0].text
        data = json.loads(text)
        assert data["password"] == "***"
        assert "pass1" not in text

    def test_normalize_call_tool_result_multi_sdk_matrix(self):
        tb_list = mcp_types.TextContent(type="text", text='["r1"]')
        res_tuple = ConnpyMCPServer._normalize_call_tool_result(
            ([tb_list], {"result": ["r1"]})
        )
        assert isinstance(res_tuple, mcp_types.CallToolResult)
        assert res_tuple.is_error is False
        assert res_tuple.isError is False
        assert res_tuple.content[0].text == '["r1"]'
        assert res_tuple.structured_content == {"result": ["r1"]}
        assert res_tuple.structuredContent == {"result": ["r1"]}

        tb_info = mcp_types.TextContent(type="text", text='{"ok": true}')
        res_list = ConnpyMCPServer._normalize_call_tool_result([tb_info])
        assert res_list.content[0].text == '{"ok": true}'
        assert res_list.is_error is False
        assert res_list.isError is False
        assert res_list.structured_content is None
        assert res_list.structuredContent is None

        res_dict = ConnpyMCPServer._normalize_call_tool_result({"status": "denied"})
        assert res_dict.is_error is False
        assert res_dict.isError is False
        assert res_dict.structured_content == {"status": "denied"}
        assert res_dict.structuredContent == {"status": "denied"}
        assert json.loads(res_dict.content[0].text) == {"status": "denied"}

        tb_err = mcp_types.TextContent(type="text", text="boom")
        res_v1_err = ConnpyMCPServer._normalize_call_tool_result(
            mcp_types.CallToolResult(content=[tb_err], isError=True)
        )
        assert res_v1_err.is_error is True
        assert res_v1_err.isError is True

        res_v2_err = ConnpyMCPServer._normalize_call_tool_result(
            SimpleNamespace(
                content=[tb_err],
                is_error=True,
                structured_content={"err": 1},
            )
        )
        assert res_v2_err.is_error is True
        assert res_v2_err.isError is True
        assert res_v2_err.structured_content == {"err": 1}
        assert res_v2_err.structuredContent == {"err": 1}

        res_scalar = ConnpyMCPServer._normalize_call_tool_result("plain-scalar")
        assert res_scalar.content[0].text == "plain-scalar"
        assert res_scalar.is_error is False
        assert res_scalar.structured_content is None

    @pytest.mark.asyncio
    async def test_async_call_tool_empty_list_and_tuple_disambiguation(self, mcp_server):
        res_empty = await mcp_server.call_tool(
            "list_nodes", {"filter_pattern": "zzz_no_match_zzz"}
        )
        assert res_empty.is_error is False
        assert res_empty.isError is False
        if res_empty.content != []:
            assert len(res_empty.content) == 1
            assert isinstance(res_empty.content[0], mcp_types.TextContent)
            assert res_empty.content[0].type == "text"
            assert json.loads(res_empty.content[0].text) == []
        assert res_empty.structured_content == {"result": []}
        assert res_empty.structuredContent == {"result": []}

        pair = (
            mcp_types.TextContent(type="text", text="n1"),
            mcp_types.TextContent(type="text", text="n2"),
        )
        res_pair = ConnpyMCPServer._normalize_call_tool_result(pair)
        assert len(res_pair.content) == 2
        assert [block.text for block in res_pair.content] == ["n1", "n2"]
        assert res_pair.structured_content is None
        assert res_pair.structuredContent is None

        res_empty_tuple = ConnpyMCPServer._normalize_call_tool_result(())
        assert res_empty_tuple.content == []
        assert res_empty_tuple.structured_content is None
        assert res_empty_tuple.is_error is False

    @pytest.mark.parametrize("extra_mode", ["allow", "ignore", "forbid"])
    def test_normalize_call_tool_result_legacy_mcp12_and_mock_fallback(
        self, monkeypatch, extra_mode: str
    ):
        class _LegacyCallToolResult(BaseModel):
            model_config = ConfigDict(extra=extra_mode)
            content: list[Any]
            isError: bool = False

        class _MinimalCallToolResult(BaseModel):
            model_config = ConfigDict(extra=extra_mode)
            content: list[Any]

        tb = mcp_types.TextContent(type="text", text="legacy")
        with monkeypatch.context() as mp:
            mp.setattr(mcp_types, "CallToolResult", _LegacyCallToolResult)
            res = ConnpyMCPServer._normalize_call_tool_result(
                ([tb], {"result": ["legacy"]})
            )
            assert isinstance(res, _LegacyCallToolResult)
            assert res.is_error is False
            assert res.isError is False
            assert res.structured_content == {"result": ["legacy"]}
            assert res.structuredContent == {"result": ["legacy"]}

            res_none = ConnpyMCPServer._normalize_call_tool_result([tb])
            assert res_none.structured_content is None
            assert res_none.structuredContent is None

            res_empty_map = ConnpyMCPServer._normalize_call_tool_result(([tb], {}))
            assert res_empty_map.structured_content == {}
            assert res_empty_map.structuredContent == {}

        with monkeypatch.context() as mp:
            mp.setattr(mcp_types, "CallToolResult", _MinimalCallToolResult)
            res_min = ConnpyMCPServer._normalize_call_tool_result(
                SimpleNamespace(content=[tb], isError=True)
            )
            assert isinstance(res_min, _MinimalCallToolResult)
            assert res_min.is_error is True
            assert res_min.isError is True

        mock_block = SimpleNamespace(type="text", text="mocked")
        res_mock = ConnpyMCPServer._normalize_call_tool_result([mock_block])
        assert isinstance(res_mock, _FallbackCallToolResult)
        assert res_mock.content[0].text == "mocked"
        assert res_mock.is_error is False
        assert res_mock.isError is False
        assert res_mock.structured_content is None
        assert res_mock.structuredContent is None

    @pytest.mark.asyncio
    async def test_async_call_tool_concurrent_interleaving_and_tool_error_redaction(
        self, mcp_server
    ):
        secret_val = "UltraSecretPwd!99"
        res_list, res_info, err_pw = await asyncio.gather(
            mcp_server.call_tool("list_nodes", {"filter_pattern": "router1"}),
            mcp_server.call_tool("get_node_info", {"node_name": "router1"}),
            mcp_server.call_tool(
                "add_node",
                {
                    "unique_id": "bad_pw",
                    "host": "10.0.0.3",
                    "password": {"secret": secret_val},
                },
            ),
            return_exceptions=True,
        )
        assert not isinstance(res_list, BaseException)
        assert res_list.is_error is False
        assert res_list.isError is False
        assert "router1" in res_list.content[0].text
        assert res_list.structured_content == {"result": ["router1"]}

        assert not isinstance(res_info, BaseException)
        assert res_info.is_error is False
        assert res_info.isError is False
        info_text = res_info.content[0].text
        info_data = json.loads(info_text)
        assert info_data["password"] == "***"
        assert "pass1" not in info_text
        assert res_info.structured_content is None

        assert isinstance(err_pw, ToolError)
        assert secret_val not in str(err_pw)


# =============================================================================
# CLI Dispatch & Completion Tests
# =============================================================================

class TestCLIDispatchAndCompletion:
    def test_ai_handler_configure_mcp_serve_dispatch(self, populated_config, services):
        from connpy.cli.ai_handler import AIHandler

        class DummyApp:
            def __init__(self, conf, svcs):
                self.config = conf
                self.services = svcs

        app = DummyApp(populated_config, services)
        handler = AIHandler(app)

        args = MagicMock()
        args.mcp = ["serve", "--sse", "--port", "9191", "--trust"]
        args.trust = False

        with patch("connpy.mcp_server.ConnpyMCPServer.run") as mock_run:
            handler.configure_mcp(args)
            mock_run.assert_called_once_with(
                transport="sse", host="127.0.0.1", port=9191
            )

    def test_ai_handler_configure_mcp_serve_dispatch_streamable_http(
        self, populated_config, services
    ):
        from connpy.cli.ai_handler import AIHandler

        class DummyApp:
            def __init__(self, conf, svcs):
                self.config = conf
                self.services = svcs

        app = DummyApp(populated_config, services)
        handler = AIHandler(app)

        for flag in ("--http", "--streamable-http"):
            args = MagicMock()
            args.mcp = ["serve", flag, "--host", "0.0.0.0", "--port", "8050"]
            args.trust = False
            with patch("connpy.mcp_server.ConnpyMCPServer.run") as mock_run:
                handler.configure_mcp(args)
                mock_run.assert_called_once_with(
                    transport="streamable-http", host="0.0.0.0", port=8050
                )

    def test_completion_contains_serve_flags(self):
        from connpy.completion import _build_tree, resolve_completion
        tree = _build_tree([], [], [], {}, "/tmp")

        # Verify tree hierarchy
        assert "serve" in tree["ai"]["--mcp"]
        serve_sub = tree["ai"]["--mcp"]["serve"]
        assert "--sse" in serve_sub
        assert "--http" in serve_sub
        assert "--streamable-http" in serve_sub
        assert "--port" in serve_sub
        assert "--trust" in serve_sub

        # Verify completions resolution
        comp_base = resolve_completion(["ai", "--mcp", "serve", ""], tree)
        assert "--sse" in comp_base
        assert "--http" in comp_base
        assert "--streamable-http" in comp_base
        assert "--port" in comp_base
        assert "--trust" in comp_base

        # After --sse, remaining flags are suggested
        comp_after_sse = resolve_completion(["ai", "--mcp", "serve", "--sse", ""], tree)
        assert "--port" in comp_after_sse
        assert "--trust" in comp_after_sse
