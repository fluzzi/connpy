import pytest
from unittest.mock import MagicMock, patch
from connpy.services.execution_service import ExecutionService

def test_run_commands_callback(populated_config):
    """Test that run_commands correctly passes on_node_complete to the executor."""
    service = ExecutionService(populated_config)
    
    # Mock the Nodes class in connpy.services.execution_service
    with patch("connpy.services.execution_service.Nodes") as MockNodes:
        mock_executor = MockNodes.return_value
        mock_executor.run.return_value = {"router1": "output"}
        
        callback = MagicMock()
        
        service.run_commands(
            nodes_filter="router1",
            commands=["show version"],
            on_node_complete=callback
        )
        
        # Verify executor.run was called with on_complete=callback
        # Note: ExecutionService calls executor.run(..., on_complete=on_node_complete, ...)
        MockNodes.return_value.run.assert_called_once()
        args, kwargs = MockNodes.return_value.run.call_args
        assert kwargs["on_complete"] == callback

def test_test_commands_callback_regression(populated_config):
    """
    Test that test_commands correctly passes on_node_complete to the executor.
    Regression: ExecutionService.test_commands currently ignores on_node_complete.
    """
    service = ExecutionService(populated_config)
    
    with patch("connpy.services.execution_service.Nodes") as MockNodes:
        mock_executor = MockNodes.return_value
        mock_executor.test.return_value = {"router1": {"PASS": True}}
        
        callback = MagicMock()
        
        service.test_commands(
            nodes_filter="router1",
            commands=["show version"],
            expected=["12.4"],
            on_node_complete=callback
        )
        
        # This is expected to FAIL because ExecutionService.test_commands 
        # doesn't pass on_complete to executor.test
        MockNodes.return_value.test.assert_called_once()
        args, kwargs = MockNodes.return_value.test.call_args
        
        # We expect 'on_complete' to be in kwargs and equal to our callback
        assert "on_complete" in kwargs, "on_complete parameter missing in call to executor.test"
        assert kwargs["on_complete"] == callback


def test_execution_service_authoritative_command_confirms_and_history_hygiene(populated_config):
    """item.confirm=False overrides confirm=True across ExecutionService -> Nodes and history skips status=3."""
    from connpy.services.exceptions import ConnpyError

    service = ExecutionService(populated_config)

    with patch("connpy.services.execution_service.Nodes") as MockNodes, \
         patch.object(service, "_enqueue_run_history") as mock_hist:
        mock_executor = MockNodes.return_value
        mock_executor.run.return_value = {"router1": "ok"}
        mock_executor.status = {"router1": 0}
        mock_executor.fallback_used = {"router1": False}
        mock_executor.durations_ms = {"router1": 12}
        mock_executor.confirmations_sent = {"router1": 1}
        mock_executor.interactive_errors = {"router1": ""}

        res = service.run_commands(
            nodes_filter="router1",
            commands=[
                {"command": "copy running startup", "confirm": True},
                {"command": "copy running-config startup-config", "confirm": False},
            ],
            confirm=True,
        )
        run_kw = mock_executor.run.call_args[1]
        assert run_kw["commands"] == ["copy running startup", "copy running-config startup-config"]
        assert run_kw["confirm"] is True
        assert run_kw["command_confirms"] == (True, False)
        assert res["router1"]["confirmations_sent"] == 1
        assert res["router1"]["interactive_error"] == ""
        hist_cmds = mock_hist.call_args[0][0]
        assert hist_cmds == ["copy running startup", "copy running-config startup-config"]
        assert "y" not in hist_cmds and "yes" not in hist_cmds

    # Legacy remote stub without confirm/command_confirms fails closed when confirm=True
    class LegacyStub:
        def run_commands(
            self,
            nodes_filter,
            commands,
            variables=None,
            parallel=10,
            timeout=10,
            folder=None,
            prompt=None,
            on_node_complete=None,
            logger=None,
            name="",
        ):
            return {"router1": {"output": "ok", "status": 0}}

    rem_svc = ExecutionService(populated_config, remote_stub=LegacyStub())
    with pytest.raises(ConnpyError, match="Interactive confirm is not supported"):
        rem_svc.run_commands("router1", ["copy running startup"], confirm=True)
    # Default confirm=False remains compatible with legacy stub
    ok_res = rem_svc.run_commands("router1", ["show version"])
    assert ok_res["router1"]["status"] == 0

    # History enqueue ignores status == 3 results
    with patch("connpy.services.completion_service.enqueue_captured_commands_nowait") as mock_enq:
        service._enqueue_run_history(
            ["copy running startup"],
            None,
            {"router1": {"output": "aborted", "status": 3}},
        )
        mock_enq.assert_not_called()
