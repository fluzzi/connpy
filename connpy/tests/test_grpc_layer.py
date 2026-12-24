import pytest
import grpc
import json
import os
import threading
from unittest.mock import MagicMock, patch
from concurrent import futures
from connpy.grpc_layer import server, connpy_pb2, connpy_pb2_grpc, stubs
from connpy.services.exceptions import ConnpyError

class MockContext:
    def abort(self, code, details):
        raise Exception(f"gRPC Abort: {code} - {details}")

# --- UNIT TESTS (with mocks) ---

@pytest.fixture
def grpc_servicer(populated_config):
    return server.NodeServicer(populated_config)

class TestNodeServicerNaming:
    @pytest.fixture
    def servicer(self, populated_config):
        return server.NodeServicer(populated_config)

    @patch("connpy.core.node")
    def test_interact_node_uses_passed_name(self, mock_node, servicer):
        # Setup request with custom name
        params = {"name": "custom-node-name@test", "host": "1.2.3.4", "protocol": "ssh"}
        request = connpy_pb2.InteractRequest(
            id="dynamic",
            connection_params_json=json.dumps(params)
        )
        
        # Mock node to allow _connect
        mock_node_instance = MagicMock()
        mock_node_instance._connect.return_value = True
        mock_node.return_value = mock_node_instance

        # We only need the first iteration of the generator to check naming
        gen = servicer.interact_node(iter([request]), MockContext())
        next(gen) # Skip the success response

        # Verify that node() was called with the custom name
        mock_node.assert_called()
        found = False
        for call in mock_node.call_args_list:
            if call.args[0] == "custom-node-name@test":
                found = True
                break
        assert found

    @patch("connpy.core.node")
    def test_interact_node_fallback_naming(self, mock_node, servicer):
        # Setup request without custom name but with host
        params = {"host": "my-instance", "protocol": "ssm"}
        request = connpy_pb2.InteractRequest(
            id="dynamic",
            connection_params_json=json.dumps(params)
        )
        
        mock_node_instance = MagicMock()
        mock_node_instance._connect.return_value = True
        mock_node.return_value = mock_node_instance

        gen = servicer.interact_node(iter([request]), MockContext())
        next(gen)

        # Verify fallback name: dynamic-{host}@remote
        found = False
        for call in mock_node.call_args_list:
            if call.args[0] == "dynamic-my-instance@remote":
                found = True
                break
        assert found

class TestStubsMessageFormatting:
    @patch("termios.tcsetattr")
    @patch("termios.tcgetattr")
    @patch("tty.setraw")
    @patch("os.read")
    @patch("select.select")
    def test_connect_dynamic_msg_formatting_ssm(self, mock_select, mock_read, mock_setraw, mock_getattr, mock_setattr):
        from connpy.grpc_layer.stubs import NodeStub

        mock_getattr.return_value = [0, 0, 0, 0, 0, 0, [0] * 32]
        mock_channel = MagicMock()
        stub = NodeStub(mock_channel, "localhost:8048")

        mock_resp = MagicMock()
        mock_resp.success = True
        mock_resp.stdout_data = b''
        stub.stub.interact_node.return_value = iter([mock_resp])        
        with patch("connpy.printer.success") as mock_success:
            with patch("sys.stdin.fileno", return_value=0):
                mock_select.return_value = ([], [], [])
                params = {"protocol": "ssm", "host": "i-12345", "name": "my-ssm-node@aws"}
                
                with patch("select.select", side_effect=KeyboardInterrupt):
                    try:
                        stub.connect_dynamic(params)
                    except KeyboardInterrupt:
                        pass
                
                mock_success.assert_called()
                msg = mock_success.call_args[0][0]
                assert "Connected to my-ssm-node@aws" in msg
                assert "at i-12345" in msg
                assert ":22" not in msg
                assert "via: ssm" in msg


# --- INTEGRATION TESTS (Real Server/Stub Communication) ---

class TestGRPCIntegration:
    @pytest.fixture
    def grpc_server(self, populated_config):
        """Starts a local gRPC server for integration testing."""
        srv = grpc.server(futures.ThreadPoolExecutor(max_workers=5))
        
        # Register services
        connpy_pb2_grpc.add_NodeServiceServicer_to_server(server.NodeServicer(populated_config), srv)
        connpy_pb2_grpc.add_ProfileServiceServicer_to_server(server.ProfileServicer(populated_config), srv)
        connpy_pb2_grpc.add_ConfigServiceServicer_to_server(server.ConfigServicer(populated_config), srv)
        connpy_pb2_grpc.add_ExecutionServiceServicer_to_server(server.ExecutionServicer(populated_config), srv)
        connpy_pb2_grpc.add_ImportExportServiceServicer_to_server(server.ImportExportServicer(populated_config), srv)
        connpy_pb2_grpc.add_AIServiceServicer_to_server(server.AIServicer(populated_config), srv)
        
        port = srv.add_insecure_port('127.0.0.1:0')
        srv.start()
        yield f"127.0.0.1:{port}"
        srv.stop(0)

    @pytest.fixture
    def channel(self, grpc_server):
        with grpc.insecure_channel(grpc_server) as channel:
            yield channel

    @pytest.fixture
    def node_stub(self, channel):
        return stubs.NodeStub(channel, "localhost")

    @pytest.fixture
    def profile_stub(self, channel):
        return stubs.ProfileStub(channel, "localhost")

    @pytest.fixture
    def config_stub(self, channel):
        return stubs.ConfigStub(channel, "localhost")

    @pytest.fixture
    def ai_stub(self, channel):
        return stubs.AIStub(channel, "localhost")

    def test_list_nodes_integration(self, node_stub):
        nodes = node_stub.list_nodes()
        assert "router1" in nodes
        assert "server1@office" in nodes

    def test_get_node_details_integration(self, node_stub):
        details = node_stub.get_node_details("router1")
        assert details["host"] == "10.0.0.1"

    def test_node_not_found_integration(self, node_stub):
        with pytest.raises(ConnpyError) as exc:
            node_stub.get_node_details("non-existent")
        assert "Node 'non-existent' not found." in str(exc.value)

    def test_list_profiles_integration(self, profile_stub):
        profiles = profile_stub.list_profiles()
        assert "office-user" in profiles

    def test_get_settings_integration(self, config_stub):
        settings = config_stub.get_settings()
        assert "idletime" in settings

    def test_update_setting_integration(self, config_stub):
        config_stub.update_setting("idletime", 99)
        settings = config_stub.get_settings()
        assert settings["idletime"] == 99

    def test_list_mcp_servers_integration(self, ai_stub):
        ai_stub.configure_mcp("test-mcp", url="http://localhost:8080", enabled=True)
        servers = ai_stub.list_mcp_servers()
        assert "test-mcp" in servers
        assert servers["test-mcp"]["url"] == "http://localhost:8080"

    def test_add_delete_node_integration(self, node_stub):
        node_stub.add_node("integration-test-node", {"host": "9.9.9.9"})
        assert "integration-test-node" in node_stub.list_nodes()
        node_stub.delete_node("integration-test-node")
        assert "integration-test-node" not in node_stub.list_nodes()

    def test_import_yaml_integration(self, channel, node_stub):
        import yaml
        from connpy.grpc_layer import stubs
        stub = stubs.ImportExportStub(channel, "localhost")
        
        # ImportExportService expects a flat dict of nodes, not a full config structure
        inventory = {
            "imported-node": {"host": "8.8.8.8", "protocol": "ssh", "type": "connection"}
        }
        yaml_content = yaml.dump(inventory)
        
        import tempfile
        with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False) as f:
            f.write(yaml_content)
            temp_path = f.name
            
        try:
            stub.import_from_file(temp_path)
            # Verify the node was imported and is visible via NodeStub
            nodes = node_stub.list_nodes()
            assert "imported-node" in nodes
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    @patch("sys.stdin.fileno", return_value=0)
    @patch("termios.tcsetattr")
    @patch("termios.tcgetattr")
    @patch("tty.setraw")
    @patch("os.write")
    def test_handle_remote_copilot_command_execution_loop(self, mock_os_write, mock_setraw, mock_getattr, mock_setattr, mock_fileno):
        import queue
        from connpy.grpc_layer.stubs import NodeStub
        from connpy.cli.terminal_ui import CopilotInterface

        mock_getattr.return_value = [0, 0, 0, 0, 0, 0, [0] * 32]
        mock_channel = MagicMock()
        stub = NodeStub(mock_channel, "localhost:8048")

        initial_node_info = {
            "name": "r1",
            "context_blocks": [[0, 10, "router#"]]
        }
        res = connpy_pb2.InteractResponse(
            copilot_prompt=True,
            copilot_node_info_json=json.dumps(initial_node_info)
        )

        request_queue = queue.Queue()
        response_queue = queue.Queue()
        client_buffer_bytes = bytearray(b"router# ")
        pause_gen = MagicMock()
        resume_gen = MagicMock()
        old_tty = [0] * 7

        call_count = 0
        received_blocks_per_call = []

        async def mock_run_session(raw_bytes, node_info, on_ai_call, blocks):
            nonlocal call_count
            call_count += 1
            received_blocks_per_call.append(list(blocks))
            if call_count == 1:
                # Step 1: User approves commands
                # Simulate server putting stdout data and next copilot prompt
                updated_node_info = {
                    "name": "r1",
                    "context_blocks": [[0, 10, "router#"], [10, 30, "router# show ip route"]]
                }
                response_queue.put(connpy_pb2.InteractResponse(stdout_data=b"show ip route\r\n10.0.0.0/24\r\nrouter# "))
                response_queue.put(connpy_pb2.InteractResponse(
                    copilot_prompt=True,
                    copilot_node_info_json=json.dumps(updated_node_info)
                ))
                return "send_all", ["show ip route"], None
            else:
                # Step 2: Second turn, mission completes or user cancels
                return "cancel", None, None

        with patch.object(CopilotInterface, "run_session", side_effect=mock_run_session):
            stub._handle_remote_copilot(
                res, request_queue, response_queue, client_buffer_bytes,
                pause_gen, resume_gen, old_tty
            )

        # Assert that run_session was called twice
        assert call_count == 2
        # First call should have initial blocks
        assert len(received_blocks_per_call[0]) == 1
        # Second call should have updated blocks received from server
        assert len(received_blocks_per_call[1]) == 2
        assert received_blocks_per_call[1][1][2] == "router# show ip route"
        # Assert client_buffer_bytes was updated with stdout_data
        assert b"10.0.0.0/24" in bytes(client_buffer_bytes)
        # Assert action sent to server
        reqs = []
        while not request_queue.empty():
            reqs.append(request_queue.get_nowait())
        assert reqs[0].copilot_action == "custom:show ip route"
        assert reqs[1].copilot_action == "cancel"


def test_grpc_interact_node_mosh_sftp_preserves_orig_protocol(grpc_servicer):
    """Test NodeServiceServicer.interact_node with sftp=True preserves _orig_protocol='mosh'."""
    servicer = grpc_servicer
    params = {
        "host": "10.0.0.15",
        "user": "admin",
        "protocol": "mosh",
        "port": "2222",
        "options": "--predict=always",
        "tags": {"mosh_ssh_options": "-i /tmp/key.pem"}
    }
    request = connpy_pb2.InteractRequest(
        id="dynamic",
        connection_params_json=json.dumps(params),
        sftp=True
    )
    from connpy.core import node as real_node
    with patch("connpy.core.node") as mock_node_cls:
        created_nodes = []

        def fake_node_constructor(*args, **kwargs):
            real_instance = real_node(*args, **kwargs)
            real_instance._connect = MagicMock(return_value=True)
            created_nodes.append(real_instance)
            return real_instance

        mock_node_cls.side_effect = fake_node_constructor

        gen = servicer.interact_node(iter([request]), MockContext())
        res = next(gen)
        assert res.success is True

        assert len(created_nodes) > 0
        inst = created_nodes[0]
        assert inst.protocol == "sftp"
        assert getattr(inst, "_orig_protocol", "") == "mosh"
        cmd = inst._get_cmd()
        assert "sftp" in cmd
        assert "-i /tmp/key.pem" in cmd
        assert "--predict=always" not in cmd


def test_grpc_interactive_confirm_roundtrip_and_legacy_unimplemented_guard(populated_config):
    """Mixed command_confirms survives gRPC wire roundtrip; UNIMPLEMENTED capability fails closed only when confirming."""
    from connpy.services.execution_service import ExecutionService

    srv = grpc.server(futures.ThreadPoolExecutor(max_workers=5))
    exec_servicer = server.ExecutionServicer(populated_config)
    connpy_pb2_grpc.add_ExecutionServiceServicer_to_server(exec_servicer, srv)
    port = srv.add_insecure_port("127.0.0.1:0")
    srv.start()
    try:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as ch:
            stub = stubs.ExecutionStub(ch, "localhost")
            with patch("connpy.services.execution_service.Nodes") as MockNodes:
                mock_ex = MockNodes.return_value

                def _fake_run(**kw):
                    cb = kw.get("on_complete")
                    mock_ex.nodelist = [
                        MagicMock(unique="router1", confirmations_sent=1, interactive_error="")
                    ]
                    mock_ex.status = {"router1": 0}
                    mock_ex.fallback_used = {"router1": False}
                    mock_ex.durations_ms = {"router1": 5}
                    mock_ex.confirmations_sent = {"router1": 1}
                    mock_ex.interactive_errors = {"router1": ""}
                    if cb:
                        cb("router1", "saved", 0)
                    return {"router1": "saved"}

                mock_ex.run.side_effect = _fake_run
                svc = ExecutionService(populated_config, remote_stub=stub)
                res = svc.run_commands(
                    "router1",
                    [
                        {"command": "copy running startup", "confirm": True},
                        {"command": "copy running-config startup-config", "confirm": False},
                    ],
                    confirm=True,
                )
                assert res["router1"]["status"] == 0
                assert res["router1"]["confirmations_sent"] == 1
                run_kw = mock_ex.run.call_args[1]
                assert run_kw["confirm"] is True
                assert run_kw["command_confirms"] == (True, False)

            # Test remote test_commands preserves status == 3 and interactive_error via last_test_details
            with patch("connpy.services.execution_service.Nodes") as MockNodes:
                mock_ex = MockNodes.return_value

                def _fake_test(**kw):
                    cb = kw.get("on_complete")
                    mock_ex.nodelist = [
                        MagicMock(
                            unique="router1",
                            confirmations_sent=0,
                            interactive_error="[CONFIRMATION_REQUIRED] declined",
                        )
                    ]
                    mock_ex.status = {"router1": 3}
                    mock_ex.output = {"router1": "Overwrite? [y/N]"}
                    mock_ex.fallback_used = {"router1": False}
                    mock_ex.durations_ms = {"router1": 7}
                    mock_ex.confirmations_sent = {"router1": 0}
                    mock_ex.interactive_errors = {"router1": "[CONFIRMATION_REQUIRED] declined"}
                    if cb:
                        cb("router1", "Overwrite? [y/N]", 3, None)
                    return {"router1": None}

                mock_ex.test.side_effect = _fake_test
                svc = ExecutionService(populated_config, remote_stub=stub)
                det = svc.test_commands(
                    "router1",
                    ["copy running startup"],
                    ["Saved"],
                    confirm=True,
                    include_details=True,
                )
                assert det["router1"]["status"] == 3
                assert "[CONFIRMATION_REQUIRED]" in det["router1"]["interactive_error"]
                assert det["router1"]["output"] == "Overwrite? [y/N]"
    finally:
        srv.stop(0).wait(timeout=5)

    # Legacy server returning UNIMPLEMENTED on get_execution_capabilities
    class _FakeRpcError(grpc.RpcError):
        def code(self):
            return grpc.StatusCode.UNIMPLEMENTED

        def details(self):
            return "Method not found"

    legacy_stub = stubs.ExecutionStub(MagicMock(), "legacy-host")
    cap_err = _FakeRpcError()
    legacy_stub.stub.get_execution_capabilities = MagicMock(side_effect=cap_err)
    legacy_stub.stub.run_commands = MagicMock(
        return_value=iter([connpy_pb2.NodeRunResult(unique_id="r1", output="ok", status=0)])
    )
    # Default confirm=False makes 0 capability RPCs
    res_no_confirm = legacy_stub.run_commands("r1", ["show version"])
    assert res_no_confirm["r1"]["status"] == 0
    legacy_stub.stub.get_execution_capabilities.assert_not_called()

    # confirm=True fails closed with ConnpyError before calling run_commands
    legacy_stub.stub.run_commands.reset_mock()
    with pytest.raises(ConnpyError, match="upgrade remote connpy server"):
        legacy_stub.run_commands("r1", ["copy running startup"], confirm=True)
    legacy_stub.stub.get_execution_capabilities.assert_called_once()
    legacy_stub.stub.run_commands.assert_not_called()


def test_grpc_execution_stub_direct_details_dict_items_and_clearing(populated_config):
    """Direct ExecutionStub.test_commands(include_details=True), dict items, and last_test_details clearing."""
    from connpy.mcp_core.models import build_node_execution_result
    from connpy.services.execution_service import ExecutionService

    srv = grpc.server(futures.ThreadPoolExecutor(max_workers=5))
    exec_servicer = server.ExecutionServicer(populated_config)
    connpy_pb2_grpc.add_ExecutionServiceServicer_to_server(exec_servicer, srv)
    port = srv.add_insecure_port("127.0.0.1:0")
    srv.start()
    try:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as ch:
            direct_stub = stubs.ExecutionStub(ch, "localhost")

            # 1. Direct ExecutionStub.test_commands(include_details=True) with dict item override
            with patch("connpy.services.execution_service.Nodes") as MockNodes:
                mock_ex = MockNodes.return_value

                def _fake_test(**kw):
                    cb = kw.get("on_complete")
                    mock_ex.nodelist = [
                        MagicMock(
                            unique="router1",
                            confirmations_sent=0,
                            interactive_error="[CONFIRMATION_REQUIRED] declined",
                        )
                    ]
                    mock_ex.status = {"router1": 3}
                    mock_ex.output = {"router1": "Overwrite? [y/N]"}
                    mock_ex.fallback_used = {"router1": False}
                    mock_ex.durations_ms = {"router1": 4}
                    mock_ex.confirmations_sent = {"router1": 0}
                    mock_ex.interactive_errors = {"router1": "[CONFIRMATION_REQUIRED] declined"}
                    if cb:
                        cb("router1", "Overwrite? [y/N]", 3, None)
                    return {"router1": None}

                mock_ex.test.side_effect = _fake_test
                orig_stub_test = direct_stub.stub.test_commands
                seen_test_reqs = []

                def _spy_test(req):
                    seen_test_reqs.append(req)
                    return orig_stub_test(req)

                direct_stub.stub.test_commands = _spy_test
                direct_det = direct_stub.test_commands(
                    "router1",
                    [{"command": "copy running startup", "confirm": False}],
                    ["Saved"],
                    confirm=True,
                    include_details=True,
                )
                assert len(seen_test_reqs) == 1
                assert seen_test_reqs[0].confirm is False
                assert list(seen_test_reqs[0].command_confirms) == [False]
                assert direct_det["router1"]["status"] == 3
                assert direct_det["router1"]["output"] == "Overwrite? [y/N]"
                assert "[CONFIRMATION_REQUIRED]" in direct_det["router1"]["interactive_error"]
                assert direct_stub.last_test_details["router1"]["status"] == 3
                # Confirm wire override: item.confirm=False overrides confirm=True
                test_kw = mock_ex.test.call_args[1]
                assert test_kw.get("confirm", False) is False
                assert "command_confirms" not in test_kw
                # Verify status == 3 maps to returncode == 125
                cli_res = build_node_execution_result(
                    node_name="router1",
                    public_meta={},
                    commands=["copy running startup"],
                    raw_output=direct_det["router1"]["output"],
                    node_status=direct_det["router1"]["status"],
                    duration_ms=4,
                    fallback_used=False,
                    known_secrets=set(),
                    redact_enabled=False,
                    output_cache=None,
                    assertions=direct_det["router1"]["assertions"],
                    interactive_error=direct_det["router1"]["interactive_error"],
                    confirmations_sent=direct_det["router1"]["confirmations_sent"],
                )
                assert cli_res.returncode == 125

            # 2. Subsequent direct ExecutionStub.run_commands clears stale last_test_details
            with patch("connpy.services.execution_service.Nodes") as MockNodes:
                mock_ex = MockNodes.return_value

                def _fake_run(**kw):
                    cb = kw.get("on_complete")
                    mock_ex.nodelist = [
                        MagicMock(unique="router1", confirmations_sent=0, interactive_error="")
                    ]
                    mock_ex.status = {"router1": 0}
                    mock_ex.fallback_used = {"router1": False}
                    mock_ex.durations_ms = {"router1": 2}
                    mock_ex.confirmations_sent = {"router1": 0}
                    mock_ex.interactive_errors = {"router1": ""}
                    if cb:
                        cb("router1", "ok", 0)
                    return {"router1": "ok"}

                mock_ex.run.side_effect = _fake_run
                run_res = direct_stub.run_commands("router1", ["show version"])
                assert run_res["router1"]["status"] == 0
                assert direct_stub.last_test_details == {}

            # 3. Invalid dict entry fails closed on ExecutionStub with ConnpyError
            with pytest.raises(ConnpyError, match="Unsupported key"):
                direct_stub.run_commands(
                    "router1",
                    [{"command": "copy running startup", "answer": "y"}],
                )

            # 4. ExecutionService copies lazy remote stub last_test_details and clears on run_commands
            svc = ExecutionService(populated_config, enforce_context=False)

            def _make_transient_stub():
                return stubs.ExecutionStub(ch, "localhost")

            with patch.object(svc, "_is_remote_backend", return_value=True), \
                 patch.object(svc, "_get_remote_stub", side_effect=_make_transient_stub), \
                 patch("connpy.services.execution_service.Nodes") as MockNodes:
                mock_ex = MockNodes.return_value

                def _fake_lazy_test(**kw):
                    cb = kw.get("on_complete")
                    mock_ex.nodelist = [
                        MagicMock(
                            unique="router1",
                            confirmations_sent=0,
                            interactive_error="[CONFIRMATION_REQUIRED] lazy abort",
                        )
                    ]
                    mock_ex.status = {"router1": 3}
                    mock_ex.output = {"router1": "Overwrite? [y/N]"}
                    mock_ex.fallback_used = {"router1": False}
                    mock_ex.durations_ms = {"router1": 3}
                    mock_ex.confirmations_sent = {"router1": 0}
                    mock_ex.interactive_errors = {"router1": "[CONFIRMATION_REQUIRED] lazy abort"}
                    if cb:
                        cb("router1", "Overwrite? [y/N]", 3, None)
                    return {"router1": None}

                mock_ex.test.side_effect = _fake_lazy_test
                plain = svc.test_commands("router1", ["copy running startup"], ["Saved"])
                assert plain == {"router1": {}}
                assert svc.last_test_details["router1"]["status"] == 3
                assert "lazy abort" in svc.last_test_details["router1"]["interactive_error"]

                def _fake_lazy_run(**kw):
                    cb = kw.get("on_complete")
                    mock_ex.nodelist = [
                        MagicMock(unique="router1", confirmations_sent=0, interactive_error="")
                    ]
                    mock_ex.status = {"router1": 0}
                    mock_ex.fallback_used = {"router1": False}
                    mock_ex.durations_ms = {"router1": 1}
                    mock_ex.confirmations_sent = {"router1": 0}
                    mock_ex.interactive_errors = {"router1": ""}
                    if cb:
                        cb("router1", "ok", 0)
                    return {"router1": "ok"}

                mock_ex.run.side_effect = _fake_lazy_run
                svc.run_commands("router1", ["show version"])
                assert svc.last_test_details == {}
    finally:
        srv.stop(0).wait(timeout=5)

    # 5. Dict item confirm=False overriding confirm=True makes 0 capability RPCs on legacy server
    legacy_stub = stubs.ExecutionStub(MagicMock(), "legacy-host")
    legacy_stub.stub.get_execution_capabilities = MagicMock(
        side_effect=AssertionError("capability probe must not run when effective confirms are all False")
    )
    legacy_stub.stub.run_commands = MagicMock(
        return_value=iter([connpy_pb2.NodeRunResult(unique_id="r1", output="ok", status=0)])
    )
    res_override = legacy_stub.run_commands(
        "r1",
        [{"command": "copy running startup", "confirm": False}],
        confirm=True,
    )
    assert res_override["r1"]["status"] == 0
    legacy_stub.stub.get_execution_capabilities.assert_not_called()
    sent_req = legacy_stub.stub.run_commands.call_args[0][0]
    assert sent_req.confirm is False
    assert list(sent_req.command_confirms) == [False]


class TestSpec46RemoteHostKeyRecovery:
    """SPEC-46: Remote gRPC HOST_KEY_CHANGED challenge, RBAC confinement, timeout & cooked Phase 1."""

    @staticmethod
    def _make_hk_info(kh_path: str, target: str = "10.0.0.5", **overrides):
        from connpy.auth_utils import HostKeyChangedInfo

        data = {
            "target": target,
            "known_hosts_path": kh_path,
            "offending_line": 1,
            "key_type": "ED25519",
            "fingerprint": "SHA256:abcdef0123456789ABCDEF",
            "can_recover": True,
            "configured_known_hosts": (kh_path,),
        }
        data.update(overrides)
        return HostKeyChangedInfo(**data)

    @staticmethod
    def _make_registry(srv_dir, roles: dict[str, str], *, degraded: bool = False, quarantined: set[str] | None = None):
        reg = MagicMock()
        reg.server_config_dir = str(srv_dir)
        reg.has_users.return_value = bool(roles)
        reg.is_degraded_fail_closed.return_value = degraded
        reg.is_auth_required_fail_closed.return_value = bool(roles)
        reg.get_user_role.side_effect = lambda u: roles.get(u, "user")
        reg.user_service.is_admin.side_effect = lambda u: roles.get(u) == "admin"
        reg.user_service.is_quarantined.side_effect = lambda u: u in (quarantined or set())
        return reg

    def test_end_to_end_grpc_recovery_cooked_phase1_and_old_tty_none(self, populated_config, tmp_path, monkeypatch):
        import termios
        from types import SimpleNamespace

        from connpy.core import node as _node_hook

        node_cls = _node_hook.cls

        ssh_dir = tmp_path / ".ssh"
        ssh_dir.mkdir(parents=True)
        kh = ssh_dir / "known_hosts"
        kh.write_text("10.0.0.5 ssh-ed25519 AAAA\n", encoding="utf-8")
        monkeypatch.setenv("HOME", str(tmp_path))

        hk_info = self._make_hk_info(str(kh))
        attempts = []

        def _fake_connect(self_node, **_kw):
            attempts.append(dict(_kw))
            if len(attempts) == 1:
                self_node._last_host_key_changed = hk_info
                return "[HOST_KEY_CHANGED] changed"
            self_node.__dict__.pop("_last_host_key_changed", None)
            self_node.child = MagicMock()
            self_node.protocol = "ssh"
            self_node.tags = {}
            self_node.last_fallback_used = False
            self_node.logfile = ""
            return True

        async def _noop_async_loop(self_node, *_a, **_kw):
            return None

        srv = grpc.server(futures.ThreadPoolExecutor(max_workers=5))
        connpy_pb2_grpc.add_NodeServiceServicer_to_server(
            server.NodeServicer(populated_config), srv
        )
        port = srv.add_insecure_port("127.0.0.1:0")
        srv.start()
        in_r, in_w = os.pipe()
        try:
            with grpc.insecure_channel(f"127.0.0.1:{port}") as ch:
                stub = stubs.NodeStub(ch, f"127.0.0.1:{port}")
                events = []

                def _fake_tcflush(fd, queue_sel):
                    assert fd == in_r
                    assert queue_sel == termios.TCIFLUSH
                    events.append("tcflush")

                def _fake_readline():
                    events.append("readline")
                    return "y\n"

                def _fake_setraw(_fd):
                    events.append("setraw")

                def _fake_success(_msg):
                    events.append("success")

                fake_stdin = SimpleNamespace(
                    fileno=lambda: in_r,
                    isatty=lambda: True,
                    readline=_fake_readline,
                )
                fake_stdout = SimpleNamespace(
                    fileno=lambda: 1,
                    isatty=lambda: True,
                    write=lambda s: len(s),
                    flush=lambda: None,
                    encoding="utf-8",
                    closed=False,
                )

                with (
                    patch.object(node_cls, "_connect", _fake_connect),
                    patch.object(node_cls, "_setup_interact_environment"),
                    patch.object(node_cls, "_async_interact_loop", _noop_async_loop),
                    patch.object(node_cls, "_teardown_interact_environment"),
                    patch(
                        "connpy.grpc_layer.server.remove_known_hosts_entry",
                        return_value=(True, ""),
                    ) as mock_rm,
                    patch("sys.stdin", fake_stdin),
                    patch("sys.stdout", fake_stdout),
                    patch("termios.tcflush", side_effect=_fake_tcflush),
                    patch("termios.tcgetattr", return_value=[0, 0, 0, 0, 0, 0, [0] * 32]),
                    patch("termios.tcsetattr"),
                    patch("tty.setraw", side_effect=_fake_setraw),
                    patch("connpy.printer.success", side_effect=_fake_success),
                ):
                    stub.connect_dynamic({"host": "10.0.0.5", "protocol": "ssh", "name": "r1"})

                assert len(attempts) == 2
                assert mock_rm.call_count == 1
                # Typeahead flushed before prompt; cooked TTY throughout Phase 1
                assert (
                    events.index("tcflush")
                    < events.index("readline")
                    < events.index("success")
                    < events.index("setraw")
                )

                # Decline path sends decline cleanly, audits, and never runs ssh-keygen
                attempts.clear()
                fake_stdin_no = SimpleNamespace(
                    fileno=lambda: in_r,
                    isatty=lambda: True,
                    readline=lambda: "n\n",
                )
                with (
                    patch.object(node_cls, "_connect", _fake_connect),
                    patch.object(node_cls, "_setup_interact_environment"),
                    patch.object(node_cls, "_async_interact_loop", _noop_async_loop),
                    patch.object(node_cls, "_teardown_interact_environment"),
                    patch("connpy.grpc_layer.server.remove_known_hosts_entry") as mock_rm_no,
                    patch("connpy.grpc_layer.server._audit_host_key_event") as mock_audit_no,
                    patch("sys.stdin", fake_stdin_no),
                    patch("sys.stdout", fake_stdout),
                    patch("termios.tcflush"),
                    patch("termios.tcgetattr", return_value=[0, 0, 0, 0, 0, 0, [0] * 32]),
                    patch("termios.tcsetattr"),
                    patch("tty.setraw") as mock_setraw_no,
                ):
                    stub.connect_dynamic({"host": "10.0.0.5", "protocol": "ssh", "name": "r1"})
                assert len(attempts) == 1
                mock_rm_no.assert_not_called()
                mock_setraw_no.assert_not_called()
                assert any(
                    c.args[0] == "ssh_host_key_removal_declined"
                    and c.kwargs.get("detail") == "user_declined"
                    for c in mock_audit_no.call_args_list
                )

                # old_tty=None (non-TTY pipe) does not crash on tcsetattr or setraw
                attempts.clear()

                def _ok_connect(self_node, **_kw):
                    self_node.child = MagicMock()
                    self_node.protocol = "ssh"
                    self_node.tags = {}
                    self_node.last_fallback_used = False
                    self_node.logfile = ""
                    return True

                with (
                    patch.object(node_cls, "_connect", _ok_connect),
                    patch.object(node_cls, "_setup_interact_environment"),
                    patch.object(node_cls, "_async_interact_loop", _noop_async_loop),
                    patch.object(node_cls, "_teardown_interact_environment"),
                    patch("connpy.core.is_interactive_tty", return_value=False),
                    patch("termios.tcgetattr", side_effect=termios.error(25, "Inappropriate ioctl")),
                    patch("termios.tcsetattr") as mock_setattr,
                    patch("tty.setraw") as mock_setraw,
                    patch("connpy.printer.success"),
                ):
                    stub.connect_dynamic({"host": "10.0.0.5", "protocol": "ssh", "name": "r1"})
                mock_setattr.assert_not_called()
                mock_setraw.assert_not_called()
        finally:
            for fd in (in_r, in_w):
                try:
                    os.close(fd)
                except OSError:
                    pass
            srv.stop(0).wait(timeout=5)

        # Cooked Phase-1 Ctrl+C cancels response_iterator, skips setraw, and restores old_tty
        class _CancelableStream:
            def __init__(self, items):
                self._it = iter(items)
                self.cancelled = False

            def __iter__(self):
                return self

            def __next__(self):
                return next(self._it)

            def cancel(self):
                self.cancelled = True

        cancel_stream = _CancelableStream(
            [
                connpy_pb2.InteractResponse(
                    success=False,
                    host_key_changed=True,
                    host_key_info=connpy_pb2.HostKeyChangedInfo(
                        target="10.0.0.5",
                        known_hosts_path=str(kh),
                    ),
                )
            ]
        )
        ctrlc_stub = stubs.NodeStub(MagicMock(), "127.0.0.1:8048")
        ctrlc_stub.stub.interact_node.return_value = cancel_stream
        with (
            patch("connpy.core.is_interactive_tty", return_value=True),
            patch("connpy.core.prompt_host_key_removal_confirmation", return_value=True),
            patch("connpy.printer.info", side_effect=KeyboardInterrupt),
            patch("termios.tcgetattr", return_value=[0, 0, 0, 0, 0, 0, [0] * 32]),
            patch("termios.tcsetattr") as mock_ctrlc_setattr,
            patch("tty.setraw") as mock_ctrlc_setraw,
            pytest.raises(KeyboardInterrupt),
        ):
            ctrlc_stub.connect_dynamic({"host": "10.0.0.5", "protocol": "ssh"})
        assert cancel_stream.cancelled is True
        mock_ctrlc_setraw.assert_not_called()
        assert mock_ctrlc_setattr.call_count >= 1

    def test_counterexample_4_multi_user_positive_workspace_confinement(self, tmp_path, monkeypatch):
        from connpy.core import node as _node_hook

        node_cls = _node_hook.cls
        srv_dir = tmp_path / "srv"
        bob_ws = srv_dir / "users" / "bob"
        alice_ws = srv_dir / "users" / "alice"
        global_ssh = tmp_path / "daemon_home" / ".ssh"
        for d in (bob_ws / ".ssh", alice_ws, global_ssh):
            d.mkdir(parents=True)
        monkeypatch.setenv("HOME", str(tmp_path / "daemon_home"))

        global_kh = global_ssh / "known_hosts"
        alice_kh = alice_ws / "known_hosts"
        srv_yaml = srv_dir / "server.yaml"
        outside_bashrc = tmp_path / ".bashrc"
        bob_kh = bob_ws / ".ssh" / "known_hosts"
        for f in (global_kh, alice_kh, srv_yaml, outside_bashrc, bob_kh):
            f.write_text("10.0.0.5 ssh-ed25519 AAAA\n", encoding="utf-8")

        bob_cfg = MagicMock()
        bob_cfg._owner_workspace_dir = str(bob_ws)
        bob_cfg.file = str(bob_ws / "config.yaml")
        bob_cfg.getitem.return_value = {"host": "10.0.0.5", "protocol": "ssh"}
        bob_provider = MagicMock()
        bob_provider.config = bob_cfg
        bob_provider.profiles.resolve_node_data.return_value = {"host": "10.0.0.5", "protocol": "ssh"}
        bob_provider.auth_tracker = None

        reg = self._make_registry(srv_dir, {"bob": "user", "alice": "user", "root": "admin"})
        reg.get_provider.return_value = bob_provider
        servicer = server.NodeServicer(bob_provider, registry=reg)

        token_u = server._current_user.set("bob")
        try:
            for forbidden in (global_kh, alice_kh, srv_yaml, outside_bashrc):
                hk_bad = self._make_hk_info(str(forbidden))

                def _fail_connect(self_node, _hk=hk_bad, **_kw):
                    self_node._last_host_key_changed = _hk
                    return "[HOST_KEY_CHANGED] raw"

                req = connpy_pb2.InteractRequest(
                    id="r1", host_key_recovery_supported=True
                )
                with (
                    patch.object(node_cls, "_connect", _fail_connect),
                    patch("connpy.grpc_layer.server._audit_host_key_event") as mock_audit,
                ):
                    resps = list(servicer.interact_node(iter([req]), MockContext()))
                assert len(resps) == 1
                assert resps[0].host_key_changed is False
                assert "<server known_hosts>" in resps[0].error_message
                assert str(forbidden) not in resps[0].error_message
                assert forbidden.read_text(encoding="utf-8") == "10.0.0.5 ssh-ed25519 AAAA\n"
                assert any(c.args[0] == "ssh_host_key_removal_denied" for c in mock_audit.call_args_list)

            # Own workspace UserKnownHostsFile IS permitted for role == "user"
            hk_own = self._make_hk_info(str(bob_kh))
            calls = []

            def _own_connect(self_node, **_kw):
                calls.append(1)
                if len(calls) == 1:
                    self_node._last_host_key_changed = hk_own
                    return "[HOST_KEY_CHANGED] own"
                self_node.child = MagicMock()
                self_node.protocol = "ssh"
                self_node.tags = {}
                self_node.last_fallback_used = False
                self_node.logfile = ""
                return True

            req_first = connpy_pb2.InteractRequest(id="r1", host_key_recovery_supported=True)
            req_confirm = connpy_pb2.InteractRequest(host_key_action="confirm_remove")
            with (
                patch.object(node_cls, "_connect", _own_connect),
                patch("connpy.grpc_layer.server.remove_known_hosts_entry", return_value=(True, "")) as mock_rm,
            ):
                gen = servicer.interact_node(iter([req_first, req_confirm]), MockContext())
                challenge = next(gen)
                assert challenge.host_key_changed is True
                final = next(gen)
                assert final.success is True
                gen.close()
                mock_rm.assert_called_once()
        finally:
            server._current_user.reset(token_u)

        # Degraded State C / quarantined user denied pre-challenge with redacted path
        reg_deg = self._make_registry(srv_dir, {"bob": "user"}, degraded=True)
        reg_deg.get_provider.return_value = bob_provider
        servicer_deg = server.NodeServicer(bob_provider, registry=reg_deg)
        token_u2 = server._current_user.set("bob")
        try:
            hk_own = self._make_hk_info(str(bob_kh))

            def _deg_connect(self_node, **_kw):
                self_node._last_host_key_changed = hk_own
                return "[HOST_KEY_CHANGED] raw"

            with patch.object(node_cls, "_connect", _deg_connect):
                resps = list(
                    servicer_deg.interact_node(
                        iter([connpy_pb2.InteractRequest(id="r1", host_key_recovery_supported=True)]),
                        MockContext(),
                    )
                )
            assert resps[0].host_key_changed is False
            assert "<server known_hosts>" in resps[0].error_message
            assert str(bob_kh) not in resps[0].error_message
        finally:
            server._current_user.reset(token_u2)

    def test_counterexample_5_6_7_timeout_sigwinch_replay_and_skew(self, populated_config, tmp_path, monkeypatch):
        from connpy.core import node as _node_hook

        node_cls = _node_hook.cls
        ssh_dir = tmp_path / ".ssh"
        ssh_dir.mkdir(parents=True)
        kh = ssh_dir / "known_hosts"
        kh.write_text("10.0.0.5 ssh-ed25519 AAAA\n", encoding="utf-8")
        monkeypatch.setenv("HOME", str(tmp_path))
        hk_info = self._make_hk_info(str(kh))

        # Contraejemplo 5: 120s timer fires context.cancel() and emits decision_timeout audit
        cancelled_ev = threading.Event()

        class _TimeoutCtx:
            def abort(self, code, details):
                raise AssertionError(f"Unexpected abort: {code} {details}")

            def cancel(self):
                cancelled_ev.set()

            def is_active(self):
                return not cancelled_ev.is_set()

        def _blocking_reqs():
            yield connpy_pb2.InteractRequest(
                id="dynamic",
                connection_params_json=json.dumps({"host": "10.0.0.5", "protocol": "ssh"}),
                host_key_recovery_supported=True,
            )
            cancelled_ev.wait(timeout=2.0)
            raise grpc.RpcError("cancelled")

        def _hk_fail(self_node, **_kw):
            self_node._last_host_key_changed = hk_info
            return "[HOST_KEY_CHANGED] changed"

        servicer = server.NodeServicer(populated_config)
        with (
            patch.object(server, "HOST_KEY_RECOVERY_DECISION_TIMEOUT_SECONDS", 0.05),
            patch.object(node_cls, "_connect", _hk_fail),
            patch("connpy.grpc_layer.server.remove_known_hosts_entry") as mock_rm,
            patch("connpy.grpc_layer.server._audit_host_key_event") as mock_audit,
        ):
            resps = list(servicer.interact_node(_blocking_reqs(), _TimeoutCtx()))
        assert cancelled_ev.is_set()
        assert len(resps) == 1 and resps[0].host_key_changed is True
        mock_rm.assert_not_called()
        assert any(
            c.args[0] == "ssh_host_key_removal_declined"
            and c.kwargs.get("detail") == "decision_timeout"
            for c in mock_audit.call_args_list
        )

        # Contraejemplo 6: SIGWINCH resize before confirm_remove updates retry dimensions; max 1 retry
        seen_dims = []

        def _sigwinch_connect(self_node, **kw):
            seen_dims.append(kw.get("dimensions"))
            if len(seen_dims) == 1:
                self_node._last_host_key_changed = hk_info
                return "[HOST_KEY_CHANGED] changed"
            self_node._last_host_key_changed = hk_info
            return "[HOST_KEY_CHANGED] still changed"

        reqs = iter(
            [
                connpy_pb2.InteractRequest(
                    id="dynamic",
                    rows=24,
                    cols=80,
                    connection_params_json=json.dumps({"host": "10.0.0.5", "protocol": "ssh"}),
                    host_key_recovery_supported=True,
                ),
                connpy_pb2.InteractRequest(rows=40, cols=120),
                connpy_pb2.InteractRequest(host_key_action="confirm_remove"),
                connpy_pb2.InteractRequest(host_key_action="confirm_remove"),
            ]
        )
        with (
            patch.object(node_cls, "_connect", _sigwinch_connect),
            patch("connpy.grpc_layer.server.remove_known_hosts_entry", return_value=(True, "")) as mock_rm6,
        ):
            resps6 = list(servicer.interact_node(reqs, MockContext()))
        assert seen_dims == [(24, 80), (40, 120)]
        assert mock_rm6.call_count == 1
        assert resps6[0].host_key_changed is True
        assert resps6[-1].success is False
        assert "[HOST_KEY_CHANGED]" in resps6[-1].error_message

        # Contraejemplo 6b: client ignores second host_key_changed challenge
        stub = stubs.NodeStub(MagicMock(), "localhost:8048")
        c1 = connpy_pb2.InteractResponse(
            success=False,
            host_key_changed=True,
            host_key_info=connpy_pb2.HostKeyChangedInfo(target="10.0.0.5", known_hosts_path=str(kh)),
        )
        c2 = connpy_pb2.InteractResponse(
            success=False,
            host_key_changed=True,
            host_key_info=connpy_pb2.HostKeyChangedInfo(target="10.0.0.5", known_hosts_path=str(kh)),
        )
        stub.stub.interact_node.return_value = iter([c1, c2])
        with patch("connpy.core.is_interactive_tty", return_value=True), \
             patch("connpy.core.prompt_host_key_removal_confirmation", return_value=True) as mock_pr, \
             patch("termios.tcgetattr", return_value=[0, 0, 0, 0, 0, 0, [0] * 32]), \
             patch("termios.tcsetattr"), \
             patch("tty.setraw") as mock_sr:
            stub.connect_dynamic({"host": "10.0.0.5", "protocol": "ssh"})
        assert mock_pr.call_count == 1
        mock_sr.assert_not_called()

        # Contraejemplo 7: old client skew (host_key_recovery_supported=False) returns immediately
        with patch.object(node_cls, "_connect", _hk_fail):
            resps7 = list(
                servicer.interact_node(
                    iter(
                        [
                            connpy_pb2.InteractRequest(
                                id="dynamic",
                                connection_params_json=json.dumps({"host": "10.0.0.5", "protocol": "ssh"}),
                                host_key_recovery_supported=False,
                            )
                        ]
                    ),
                    MockContext(),
                )
            )
        assert len(resps7) == 1
        assert resps7[0].host_key_changed is False
        assert "[HOST_KEY_CHANGED]" in resps7[0].error_message

