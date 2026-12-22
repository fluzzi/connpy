import pytest
from unittest.mock import patch, MagicMock
from connpy.connapp import connapp
import sys
import yaml
import os

@pytest.fixture
def app(populated_config):
    """Returns an instance of connapp initialized with the mock config."""
    return connapp(populated_config)

def test_connapp_init(app, populated_config):
    """Test that connapp initializes correctly with config."""
    assert app.config == populated_config
    assert app.case == populated_config.config.get("case", False)

@patch("connpy.cli.node_handler.NodeHandler.dispatch")
def test_node_default(mock_func_node, app):
    """Test that default 'node' command correctly parses and calls _func_node."""
    app.start(["node", "router1"])
    mock_func_node.assert_called_once()
    args = mock_func_node.call_args[0][0]
    assert args.data == "router1"
    assert args.action == "connect"

@patch("connpy.cli.node_handler.NodeHandler.dispatch")
def test_node_add(mock_func_node, app):
    """Test that 'node -a' command correctly parses."""
    app.start(["node", "-a", "new_router"])
    mock_func_node.assert_called_once()
    args = mock_func_node.call_args[0][0]
    assert args.data == "new_router"
    assert args.action == "add"

@patch("connpy.services.node_service.NodeService.list_nodes")
@patch("connpy.services.node_service.NodeService.delete_node")
@patch("inquirer.prompt")
def test_node_del(mock_prompt, mock_delete_node, mock_list_nodes, app):
    mock_list_nodes.return_value = ["router1"]
    mock_prompt.return_value = {"delete": True}
    app.start(["node", "-r", "router1"])
    mock_delete_node.assert_called_once_with("router1", is_folder=False, save=True)

@patch("connpy.services.node_service.NodeService.list_nodes")
@patch("connpy.services.node_service.NodeService.get_node_details")
@patch("connpy.services.node_service.NodeService.update_node")
@patch("connpy.cli.forms.Forms.questions_edit")
@patch("connpy.cli.forms.Forms.questions_nodes")
def test_node_mod(mock_q_nodes, mock_q_edit, mock_update_node, mock_get_details, mock_list_nodes, app):
    mock_list_nodes.return_value = ["router1"]
    mock_get_details.return_value = {"host": "1.1.1.1", "port": 22}
    mock_q_edit.return_value = {"host": True}
    mock_q_nodes.return_value = {"host": "2.2.2.2", "port": 22}

    app.start(["node", "-e", "router1"])
    mock_update_node.assert_called_once()

@patch("connpy.printer.data")
def test_node_show(mock_data, app):
    app.nodes_list = ["router1"]
    app.config.getitem = MagicMock(return_value={"host": "1.1.1.1"})
    app.start(["node", "-s", "router1"])
    mock_data.assert_called()

@patch("connpy.services.profile_service.ProfileService.list_profiles")
@patch("connpy.connapp.printer.console.print")
def test_profile_list(mock_print, mock_list_profiles, app):
    """Test 'profile list' invokes profile service correctly."""
    mock_list_profiles.return_value = ["default", "office-user"]
    app.start(["list", "profiles"])
    assert mock_list_profiles.call_count >= 2

@patch("connpy.services.node_service.NodeService.list_nodes")
def test_node_list(mock_list_nodes, app):
    """Test 'list nodes' invokes node service."""
    mock_list_nodes.return_value = ["router1", "server1"]
    app.start(["list", "nodes"])
    # Should be called during init and during the list command
    assert mock_list_nodes.call_count >= 2

@patch("connpy.services.system_service.SystemService.get_api_status")
def test_api_stop(mock_status, app):
    mock_status.return_value = {"running": True, "pid": "1234"}
    app.services.system.stop_api = MagicMock(return_value=True)
    app.start(["api", "-x"])
    app.services.system.stop_api.assert_called_once()

@patch("connpy.services.profile_service.ProfileService.list_profiles")
@patch("connpy.services.profile_service.ProfileService.add_profile")
@patch("connpy.cli.forms.Forms.questions_profiles")
def test_profile_add(mock_q_profiles, mock_add_profile, mock_list_profiles, app):
    mock_list_profiles.return_value = ["default"]
    mock_q_profiles.return_value = {"host": "test"}
    app.start(["profile", "-a", "new_profile"])
    mock_add_profile.assert_called_once_with("new_profile", {"host": "test"})

@patch("connpy.services.profile_service.ProfileService.get_profile")
@patch("connpy.services.profile_service.ProfileService.delete_profile")
@patch("inquirer.prompt")
def test_profile_del(mock_prompt, mock_delete_profile, mock_get_profile, app):
    mock_get_profile.return_value = {"host": "test"}
    mock_prompt.return_value = {"delete": True}
    app.start(["profile", "-r", "test_profile"])
    mock_delete_profile.assert_called_once_with("test_profile")

@patch("connpy.services.profile_service.ProfileService.get_profile")
@patch("connpy.services.profile_service.ProfileService.update_profile")
@patch("connpy.cli.forms.Forms.questions_edit")
@patch("connpy.cli.forms.Forms.questions_profiles")
def test_profile_mod(mock_q_profiles, mock_q_edit, mock_update_profile, mock_get_profile, app):
    mock_get_profile.return_value = {"host": "test", "port": 22}
    mock_q_edit.return_value = {"host": True}
    mock_q_profiles.return_value = {"id": "test_profile", "host": "new_host", "port": 22}
    app.start(["profile", "-e", "test_profile"])
    mock_update_profile.assert_called_once_with("test_profile", {"id": "test_profile", "host": "new_host", "port": 22})

@patch("connpy.services.profile_service.ProfileService.get_profile")
@patch("connpy.printer.data")
def test_profile_show(mock_data, mock_get_profile, app):
    mock_get_profile.return_value = {"host": "test"}
    app.start(["profile", "-s", "test_profile"])
    mock_data.assert_called()

@patch("connpy.services.node_service.NodeService.move_node")
def test_move(mock_move_node, app):
    app.start(["move", "src_node", "dst_node"])
    mock_move_node.assert_called_once_with("src_node", "dst_node", copy=False)

@patch("connpy.services.node_service.NodeService.move_node")
def test_copy(mock_move_node, app):
    app.start(["copy", "src_node", "dst_node"])
    mock_move_node.assert_called_once_with("src_node", "dst_node", copy=True)

@patch("connpy.cli.forms.Forms.questions_bulk")
@patch("connpy.services.node_service.NodeService.bulk_add")
def test_bulk(mock_bulk_add, mock_q_bulk, app):
    mock_q_bulk.return_value = {"ids": "node1", "host": "host1", "location": ""}
    mock_bulk_add.return_value = 1
    app.start(["bulk"])
    mock_bulk_add.assert_called_once()

@patch("connpy.services.import_export_service.ImportExportService.export_to_file")
def test_export(mock_export, app):
    with pytest.raises(SystemExit):
        app.start(["export", "file.yml", "@folder1"])
    mock_export.assert_called_once_with("file.yml", folders=["@folder1"])

@patch("os.path.exists")
@patch("inquirer.prompt")
@patch("connpy.services.import_export_service.ImportExportService.import_from_file")
def test_import(mock_import, mock_prompt, mock_exists, app):
    mock_exists.return_value = True
    mock_prompt.return_value = {"import": True}
    app.start(["import", "file.yml"])
    mock_import.assert_called_once_with("file.yml")

@patch("connpy.services.ai_service.AIService.ask")
@patch("connpy.connapp.console.status")
def test_ai(mock_status, mock_ask, app):
    mock_ask.return_value = {"response": "AI output", "usage": {"total": 10, "input": 5, "output": 5}}
    
    app.start(["ai", "--engineer-api-key", "testkey", "how are you"])
    mock_ask.assert_called_once()

@patch("connpy.services.execution_service.ExecutionService.run_commands")
def test_run(mock_run_commands, app):
    app.start(["run", "router1", "command1", "command2"])
    mock_run_commands.assert_called_once()
    assert mock_run_commands.call_args[1]["nodes_filter"] == ["router1"]
    assert mock_run_commands.call_args[1]["commands"] == ["command1 command2"]

@patch("os.path.exists")
@patch("shutil.copy2")
@patch("connpy.plugins.Plugins.verify_script")
def test_plugin_add(mock_verify, mock_copy, mock_exists, app):
    def mock_exists_side_effect(path):
        if "testplug.py" in path: return False
        if "testplug.py.bkp" in path: return False
        if "file.py" in path: return True
        return True
    mock_exists.side_effect = mock_exists_side_effect
    mock_verify.return_value = None
    app.commands = []
    app.start(["plugin", "--add", "testplug", "file.py"])
    mock_copy.assert_called()

@patch("connpy.services.config_service.ConfigService.update_setting")
def test_config(mock_update_setting, app):
    app.start(["config", "--allow-uppercase", "true"])
    mock_update_setting.assert_called_with("case", True)

@patch("connpy.services.system_service.SystemService.get_api_status")
def test_api_start(mock_status, app):
    mock_status.return_value = {"running": False}
    app.services.system.start_api = MagicMock()
    app.start(["api", "-s", "8080"])
    app.services.system.start_api.assert_called_once_with(port=8080)

@patch("connpy.services.system_service.SystemService.get_api_status")
def test_api_debug(mock_status, app):
    mock_status.return_value = {"running": False}
    app.services.system.debug_api = MagicMock()
    app.start(["api", "-d", "8080"])
    app.services.system.debug_api.assert_called_once_with(port=8080)

@patch("connpy.services.node_service.NodeService.list_folders")
def test_list_folders(mock_list_folders, app):
    mock_list_folders.return_value = ["folder1"]
    app.start(["list", "folders"])
    # Called during init and during the list command
    assert mock_list_folders.call_count >= 2

@patch("connpy.services.config_service.ConfigService.update_setting")
def test_config_various(mock_update_setting, app):
    app.start(["config", "--fzf", "true"])
    mock_update_setting.assert_called_with("fzf", True)
    app.start(["config", "--keepalive", "60"])
    mock_update_setting.assert_called_with("idletime", 60)

@patch("connpy.services.config_service.ConfigService.set_config_folder")
def test_config_folder(mock_set_config_folder, app):
    app.start(["config", "--configfolder", "/new/path"])
    mock_set_config_folder.assert_called_once_with("/new/path")

@patch("connpy.services.plugin_service.PluginService.list_plugins")
def test_plugin_list(mock_list_plugins, app):
    mock_list_plugins.return_value = {"testplug": {"enabled": True}}
    app.start(["plugin", "--list"])
    mock_list_plugins.assert_called_once()

@patch("connpy.services.plugin_service.PluginService.delete_plugin")
def test_plugin_delete(mock_delete, app):
    app.start(["plugin", "--del", "testplug"])
    mock_delete.assert_called_once_with("testplug")

@patch("connpy.services.plugin_service.PluginService.enable_plugin")
def test_plugin_enable(mock_enable, app):
    app.start(["plugin", "--enable", "testplug"])
    mock_enable.assert_called_once_with("testplug")

@patch("connpy.services.plugin_service.PluginService.disable_plugin")
def test_plugin_disable(mock_disable, app):
    app.start(["plugin", "--disable", "testplug"])
    mock_disable.assert_called_once_with("testplug")

@patch("connpy.services.ai_service.AIService.list_sessions")
def test_ai_list(mock_list_sessions, app):
    mock_list_sessions.return_value = ([{"id": "1", "title": "t", "created_at": "now", "model": "m"}], 1)
    app.start(["ai", "--list"])
    mock_list_sessions.assert_called_once()

def test_type_node_reserved_word(app):
    app.commands = ["bulk", "ai", "run"]
    with patch("sys.argv", ["connpy", "node", "-a", "bulk"]):
        with pytest.raises(SystemExit) as exc:
            app._type_node("bulk")
        assert exc.value.code == 2
    
    # In move/copy it also raises because destination cannot be reserved
    with patch("sys.argv", ["connpy", "mv", "test1", "bulk"]):
        with pytest.raises(SystemExit) as exc:
            app._type_node("bulk")
        assert exc.value.code == 2

@patch("connpy.services.config_service.ConfigService.update_setting")
@patch("connpy.services.config_service.ConfigService.get_settings")
def test_config_auth_inline_json(mock_get_settings, mock_update_setting, app):
    mock_get_settings.return_value = {"ai": {}}
    app.start(["config", "--engineer-auth", '{"vertex_project": "test-123"}'])
    mock_update_setting.assert_called_once()
    args, kwargs = mock_update_setting.call_args
    assert args[0] == "ai"
    assert args[1]["engineer_auth"] == {"vertex_project": "test-123"}

@patch("connpy.services.config_service.ConfigService.update_setting")
@patch("connpy.services.config_service.ConfigService.get_settings")
def test_config_auth_inline_yaml(mock_get_settings, mock_update_setting, app):
    mock_get_settings.return_value = {"ai": {}}
    app.start(["config", "--architect-auth", 'project: test-yaml'])
    mock_update_setting.assert_called_once()
    args, kwargs = mock_update_setting.call_args
    assert args[0] == "ai"
    assert args[1]["architect_auth"] == {"project": "test-yaml"}

@patch("connpy.services.config_service.ConfigService.update_setting")
@patch("connpy.services.config_service.ConfigService.get_settings")
def test_config_clear_auth(mock_get_settings, mock_update_setting, app):
    mock_get_settings.return_value = {"ai": {"engineer_auth": {"project": "123"}, "engineer_api_key": "some-key"}}
    
    app.start(["config", "--engineer-auth", "clear"])
    args, kwargs = mock_update_setting.call_args
    assert "engineer_auth" not in args[1]
    
    app.start(["config", "--engineer-api-key", "none"])
    args, kwargs = mock_update_setting.call_args
    assert "engineer_api_key" not in args[1]

@patch("os.path.exists")
@patch("builtins.open")
@patch("connpy.services.config_service.ConfigService.update_setting")
@patch("connpy.services.config_service.ConfigService.get_settings")
def test_config_auth_file_path(mock_get_settings, mock_update_setting, mock_open, mock_exists, app):
    mock_get_settings.return_value = {"ai": {}}
    mock_exists.side_effect = lambda p: True if p == "/path/to/creds.json" else False
    mock_file = MagicMock()
    mock_file.read.return_value = '{"vertex_project": "file-project"}'
    mock_open.return_value.__enter__.return_value = mock_file
    
    app.start(["config", "--engineer-auth", "/path/to/creds.json"])
    mock_update_setting.assert_called_once()
    args, kwargs = mock_update_setting.call_args
    assert args[0] == "ai"
    assert args[1]["engineer_auth"] == {"vertex_project": "file-project"}


@patch("connpy.services.node_service.NodeService.list_nodes")
@patch("connpy.services.node_service.NodeService.connect_node")
def test_node_connect_exact_match_priority(mock_connect_node, mock_list_nodes, app):
    """Test that exact matches are prioritized over partial/regex matches when connecting."""
    mock_list_nodes.return_value = ["pe1@ctx", "qro1pe1@ctx"]
    app.start(["node", "pe1@ctx"])
    mock_connect_node.assert_called_once_with("pe1@ctx", sftp=False, debug=False, logger=app._service_logger)


def test_validators_accept_mosh(app):
    """Validators accept mosh protocol and reject invalid protocols."""
    import inquirer
    from connpy.cli.validators import Validators
    val = Validators(app)

    assert val.protocol_validation({}, "mosh") is True
    assert val.profile_protocol_validation({}, "mosh") is True

    with pytest.raises(inquirer.errors.ValidationError):
        val.protocol_validation({}, "invalid_proto")

    with pytest.raises(inquirer.errors.ValidationError):
        val.profile_protocol_validation({}, "invalid_proto")


def test_run_interactive_confirm_flag_and_preflight_and_playbook_halt(app, tmp_path):
    """SPEC-42: --confirm flag, 0 ms preflight rejection, --json/non-JSON status=3 playbook halt."""
    # 1. --confirm cannot be combined with --generate
    with pytest.raises(SystemExit) as exc_gen:
        app.start(["run", "--generate", "--confirm", str(tmp_path / "out.yaml")])
    assert exc_gen.value.code == 2

    # 2. 0 ms preflight rejects copy running startup without --confirm before calling run_commands
    with patch("connpy.services.node_service.NodeService.list_nodes", return_value=["vsr1"]), \
         patch("connpy.services.execution_service.ExecutionService.run_commands") as mock_exec:
        with pytest.raises(SystemExit) as exc_pf:
            app.start(["run", "vsr1", "copy", "running", "startup"])
        assert exc_pf.value.code == 2
        mock_exec.assert_not_called()

    # 3. With --confirm, run_commands receives confirm=True and command_confirms=(True,)
    with patch("connpy.services.node_service.NodeService.list_nodes", return_value=["vsr1"]), \
         patch("connpy.services.execution_service.ExecutionService.run_commands") as mock_exec:
        mock_exec.return_value = {
            "vsr1": {"output": "Saved", "status": 0, "confirmations_sent": 1, "interactive_error": ""}
        }
        app.start(["run", "--confirm", "vsr1", "copy", "running", "startup"])
        mock_exec.assert_called_once()
        kw = mock_exec.call_args[1]
        assert kw["confirm"] is True
        assert kw["command_confirms"] == (True,)

    # 4. Playbook non-JSON halts Task 2 when Task 1 returns status == 3
    pb_path = tmp_path / "pb_halt.yaml"
    pb_path.write_text(
        """
tasks:
  - name: task1
    action: run
    nodes: vsr1
    output: stdout
    options:
      confirm: true
    commands:
      - command: copy running startup
        confirm: true
      - command: copy running-config startup-config
        confirm: false
  - name: task2
    action: run
    nodes: vsr1
    output: stdout
    commands:
      - show version
""".lstrip(),
        encoding="utf-8",
    )
    calls = []

    def _fake_run(**kw):
        calls.append(kw)
        return {
            "vsr1": {
                "output": "Overwrite?",
                "status": 3,
                "interactive_error": "[CONFIRMATION_REQUIRED] declined",
                "confirmations_sent": 0,
            }
        }

    with patch("connpy.services.node_service.NodeService.list_nodes", return_value=["vsr1"]), \
         patch("connpy.services.execution_service.ExecutionService.run_commands", side_effect=_fake_run):
        with pytest.raises(SystemExit) as exc_halt:
            app.start(["run", str(pb_path)])
        assert exc_halt.value.code == 1
    assert len(calls) == 1
    assert calls[0]["command_confirms"] == (True, False)

    # 5. Playbook --json halts Task 2 on returncode == 125 and reports returncode 125
    calls.clear()
    captured = []
    with patch("connpy.services.node_service.NodeService.list_nodes", return_value=["vsr1"]), \
         patch("connpy.services.execution_service.ExecutionService.run_commands", side_effect=_fake_run), \
         patch("connpy.printer.write_json_stdout", side_effect=captured.append):
        with pytest.raises(SystemExit) as exc_json:
            app.start(["run", "--json", str(pb_path)])
        assert exc_json.value.code == 1
    assert len(calls) == 1
    assert len(captured) == 1
    assert len(captured[0]["tasks"]) == 1
    assert captured[0]["tasks"][0]["results"][0]["returncode"] == 125
    assert "[CONFIRMATION_REQUIRED]" in captured[0]["tasks"][0]["results"][0]["stderr"]


def test_stale_abort_does_not_contaminate_run_and_regex_vars_preflight(app, tmp_path):
    """Stale status==3 metadata cannot contaminate status==0 run; regex variables trigger 0 ms preflight."""
    from connpy.cli.run_handler import RunHandler

    exec_svc = app.services.execution
    exec_svc.last_executor = MagicMock(
        status={"vsr1": 3},
        interactive_errors={"vsr1": "[CONFIRMATION_REQUIRED] stale abort"},
    )
    exec_svc.last_test_details = {
        "vsr1": {
            "status": 3,
            "interactive_error": "[CONFIRMATION_REQUIRED] stale remote abort",
        }
    }

    # 1. Subsequent run_commands returning status==0 must NOT be flagged as aborted
    with patch("connpy.services.node_service.NodeService.list_nodes", return_value=["vsr1"]), \
         patch(
             "connpy.services.execution_service.ExecutionService.run_commands",
             return_value={"vsr1": {"output": "Version 1.0", "status": 0}},
         ), \
         patch("connpy.printer.error") as mock_err:
        app.start(["run", "vsr1", "show", "version"])
        mock_err.assert_not_called()

    # 2. Non-detailed test_commands returning literal assertion {"status": True} still consults last_test_details
    handler = RunHandler(app)
    aborted, msgs = handler._detect_interactive_abort_in_raw({"vsr1": {"status": True}})
    assert aborted is True
    assert any("stale remote abort" in m for m in msgs)

    # 3. Empty dict (e.g. ConnpyError fallback) must not leak stale status==3 metadata
    assert handler._detect_interactive_abort_in_raw({}) == (False, [])

    # 4. Playbook regex-keyed variables expand before 0 ms preflight check (non-JSON and --json)
    pb_regex = tmp_path / "pb_regex_vars.yaml"
    pb_regex.write_text(
        """
tasks:
  - name: regex_save
    action: run
    nodes: vsr-edge-01
    output: stdout
    variables:
      "vsr-.*":
        cmd: copy running startup
      "[invalid":
        ignored: true
    commands:
      - "{cmd}"
""".lstrip(),
        encoding="utf-8",
    )
    with patch("connpy.services.node_service.NodeService.list_nodes", return_value=["vsr-edge-01"]), \
         patch("connpy.services.execution_service.ExecutionService.run_commands") as mock_exec:
        with pytest.raises(SystemExit) as exc_pf:
            app.start(["run", str(pb_regex)])
        assert exc_pf.value.code == 2
        mock_exec.assert_not_called()

    captured = []
    with patch("connpy.services.node_service.NodeService.list_nodes", return_value=["vsr-edge-01"]), \
         patch("connpy.services.execution_service.ExecutionService.run_commands") as mock_exec, \
         patch("connpy.printer.write_json_stdout", side_effect=captured.append):
        with pytest.raises(SystemExit) as exc_pf_json:
            app.start(["run", "--json", str(pb_regex)])
        assert exc_pf_json.value.code == 2
        mock_exec.assert_not_called()
    assert len(captured) == 1
    assert "[CONFIRMATION_REQUIRED]" in captured[0]["error"]
