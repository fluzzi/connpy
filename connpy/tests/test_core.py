"""Tests for connpy.core module — node and nodes classes."""

import io
import json
import os
import re
import shlex
from copy import deepcopy
from unittest.mock import MagicMock, patch

import pexpect
import pytest

# =========================================================================
# node.__init__ tests
# =========================================================================

class TestNodeInit:
    def test_basic_init(self):
        """Creates node with basic attributes."""
        from connpy.core import node
        n = node("router1", "10.0.0.1", user="admin", password="pass1", protocol="ssh")
        assert n.unique == "router1"
        assert n.host == "10.0.0.1"
        assert n.user == "admin"
        assert n.protocol == "ssh"
        assert n.password == ["pass1"]

    def test_default_protocol(self):
        """Default protocol is ssh."""
        from connpy.core import node
        n = node("router1", "10.0.0.1")
        assert n.protocol == "ssh"

    def test_password_as_list_of_profiles(self, populated_config):
        """Password list with @profile references resolves correctly."""
        from connpy.core import node
        n = node("router1", "10.0.0.1", password=["@office-user"],
                 config=populated_config)
        assert n.password == ["officepass"]

    def test_password_plain_string(self):
        """Plain string password is wrapped in a list."""
        from connpy.core import node
        n = node("router1", "10.0.0.1", password="mypass")
        assert n.password == ["mypass"]

    def test_node_with_profile(self, populated_config):
        """Resolves @profile references for user."""
        from connpy.core import node
        n = node("test1", "10.0.0.1", user="@office-user", password="plain",
                 config=populated_config)
        assert n.user == "officeadmin"

    def test_node_tags(self):
        """Tags are stored correctly."""
        from connpy.core import node
        tags = {"os": "cisco_ios", "prompt": r"Router#"}
        n = node("router1", "10.0.0.1", tags=tags)
        assert n.tags["os"] == "cisco_ios"


# =========================================================================
# Command generation tests
# =========================================================================

class TestCommandGeneration:
    def _make_node(self, **kwargs):
        from connpy.core import node
        defaults = {
            "unique": "test", "host": "10.0.0.1", "protocol": "ssh",
            "user": "admin", "password": "", "port": "", "options": "",
            "jumphost": "", "tags": "", "logs": ""
        }
        defaults.update(kwargs)
        return node(defaults.pop("unique"), defaults.pop("host"), **defaults)

    def test_ssh_cmd_basic(self):
        n = self._make_node()
        cmd = n._get_cmd()
        assert "ssh" in cmd
        assert "admin@10.0.0.1" in cmd

    def test_ssh_cmd_port(self):
        n = self._make_node(port="2222")
        cmd = n._get_cmd()
        assert "-p 2222" in cmd

    def test_ssh_cmd_options(self):
        n = self._make_node(options="-o StrictHostKeyChecking=no")
        cmd = n._get_cmd()
        assert "-o StrictHostKeyChecking=no" in cmd

    def test_sftp_cmd_port(self):
        n = self._make_node(protocol="sftp", port="2222")
        cmd = n._get_cmd()
        assert "-P 2222" in cmd  # SFTP uses uppercase P

    def test_telnet_cmd(self):
        n = self._make_node(protocol="telnet", port="23")
        cmd = n._get_cmd()
        assert "telnet 10.0.0.1" in cmd
        assert "23" in cmd

    def test_ssm_cmd_basic(self):
        n = self._make_node(protocol="ssm", host="i-12345")
        cmd = n._get_cmd()
        assert "aws ssm start-session" in cmd
        assert "--target i-12345" in cmd

    def test_ssm_cmd_tags(self):
        n = self._make_node(protocol="ssm", host="i-12345", tags={"region": "us-west-2", "profile": "prod"})
        cmd = n._get_cmd()
        assert "--region us-west-2" in cmd
        assert "--profile prod" in cmd

    def test_ssm_cmd_options(self):
        n = self._make_node(protocol="ssm", host="i-12345", options="--document-name AWS-StartInteractiveCommand")
        cmd = n._get_cmd()
        assert "--document-name AWS-StartInteractiveCommand" in cmd

    def test_kubectl_cmd(self):
        n = self._make_node(protocol="kubectl", host="my-pod", tags={"kube_command": "/bin/sh"})
        cmd = n._get_cmd()
        assert "kubectl exec" in cmd
        assert "my-pod" in cmd
        assert "/bin/sh" in cmd

    def test_kubectl_cmd_default_command(self):
        n = self._make_node(protocol="kubectl", host="my-pod")
        cmd = n._get_cmd()
        assert "/bin/bash" in cmd

    def test_docker_cmd(self):
        n = self._make_node(protocol="docker", host="my-container",
                           tags={"docker_command": "/bin/sh"})
        cmd = n._get_cmd()
        assert "docker" in cmd
        assert "my-container" in cmd
        assert "/bin/sh" in cmd

    def test_invalid_protocol_raises(self):
        n = self._make_node(protocol="invalid_proto")
        with pytest.raises(SystemExit) as exc:
            n._get_cmd()
        assert exc.value.code == 1

    def test_ssh_cmd_no_user(self):
        n = self._make_node(user="")
        cmd = n._get_cmd()
        assert "10.0.0.1" in cmd
        assert "@" not in cmd  # No user@ prefix


# =========================================================================
# Password decryption tests
# =========================================================================

class TestPasswordDecryption:
    def test_passtx_plaintext(self, config):
        """Plaintext passwords pass through unchanged."""
        from connpy.core import node
        n = node("test", "10.0.0.1", password="plainpass", config=config)
        result = n._passtx(["plainpass"])
        assert result == ["plainpass"]

    def test_passtx_encrypted(self, config):
        """Encrypted passwords get decrypted."""
        from connpy.core import node
        encrypted = config.encrypt("mysecret")
        n = node("test", "10.0.0.1", password=encrypted, config=config)
        result = n._passtx([encrypted])
        assert result == ["mysecret"]

    def test_passtx_missing_key_raises(self):
        """Missing key file raises ValueError."""
        from connpy.core import node
        n = node("test", "10.0.0.1", password="pass")
        # A password formatted as encrypted but no valid key
        with pytest.raises((ValueError, Exception)):
            n._passtx(["""b'corrupted_encrypted_data'"""], keyfile="/nonexistent")


# =========================================================================
# Log handling tests
# =========================================================================

class TestLogHandling:
    def test_logfile_variable_substitution(self):
        from connpy.core import node
        n = node("router1", "10.0.0.1", user="admin", protocol="ssh", port="22",
                 logs="/logs/${unique}_${host}_${user}")
        result = n._logfile()
        assert result == "/logs/router1_10.0.0.1_admin"

    def test_logfile_date_substitution(self):
        from connpy.core import node
        import datetime
        n = node("router1", "10.0.0.1", logs="/logs/${date '%Y'}")
        result = n._logfile()
        assert datetime.datetime.now().strftime("%Y") in result

    def test_logclean_removes_ansi(self):
        from connpy.core import node
        n = node("test", "10.0.0.1")
        dirty = "\x1B[32mgreen text\x1B[0m"
        clean = n._logclean(dirty, var=True)
        assert "\x1B" not in clean
        assert "green text" in clean

    def test_logclean_removes_backspaces(self):
        from connpy.core import node
        n = node("test", "10.0.0.1")
        dirty = "type\bo"
        clean = n._logclean(dirty, var=True)
        assert "\b" not in clean


# =========================================================================
# run() and test() with mock pexpect
# =========================================================================

class TestNodeRun:
    def _make_connected_node(self, mock_pexpect_obj, **kwargs):
        """Create a node and mock its _connect to succeed."""
        from connpy.core import node
        defaults = {
            "unique": "router1", "host": "10.0.0.1",
            "protocol": "ssh", "user": "admin", "password": ""
        }
        defaults.update(kwargs)
        n = node(defaults.pop("unique"), defaults.pop("host"), **defaults)
        return n

    def test_run_returns_output(self, mock_pexpect):
        """run() returns string output."""
        child = mock_pexpect["child"]
        pexp = mock_pexpect["pexpect"]

        # Simulate: connect succeeds, command runs, prompt found
        child.expect.return_value = 9  # prompt index for ssh
        child.logfile_read = None

        from connpy.core import node
        n = node("router1", "10.0.0.1", user="admin", password="")

        # Mock _connect to return True and set up child
        with patch.object(n, '_connect', return_value=True):
            n.child = child
            log_buffer = io.BytesIO(b"show version\nRouter v1.0\nrouter#")
            n.mylog = log_buffer
            child.logfile_read = log_buffer

            with patch.object(n, '_logclean', return_value="Router v1.0"):
                output = n.run(["show version"])

        assert n.status == 0
        assert output == "Router v1.0"

    def test_run_status_1_on_failure(self, mock_pexpect):
        """Status 1 when connection fails."""
        from connpy.core import node
        n = node("router1", "10.0.0.1", user="admin", password="")

        with patch.object(n, '_connect', return_value="Connection failed code: 1\nrefused"):
            output = n.run(["show version"])

        assert n.status == 1
        assert "refused" in output

    def test_run_with_variables(self, mock_pexpect):
        """Variables get substituted in commands."""
        child = mock_pexpect["child"]
        child.expect.return_value = 9

        from connpy.core import node
        n = node("router1", "10.0.0.1", user="admin", password="")

        sent_commands = []
        child.sendline.side_effect = lambda cmd: sent_commands.append(cmd)

        with patch.object(n, '_connect', return_value=True):
            n.child = child
            n.mylog = io.BytesIO(b"output")
            with patch.object(n, '_logclean', return_value="output"):
                n.run(["show ip route {subnet}"], vars={"subnet": "10.0.0.0/24"})

        assert "show ip route 10.0.0.0/24" in sent_commands

    def test_run_saves_to_folder(self, mock_pexpect, tmp_path):
        """folder param saves log file."""
        child = mock_pexpect["child"]
        child.expect.return_value = 9

        from connpy.core import node
        n = node("router1", "10.0.0.1", user="admin", password="")

        with patch.object(n, '_connect', return_value=True):
            n.child = child
            n.mylog = io.BytesIO(b"log output")
            with patch.object(n, '_logclean', return_value="log output"):
                n.run(["show version"], folder=str(tmp_path))

        log_files = list(tmp_path.glob("router1_*.txt"))
        assert len(log_files) == 1
        assert "log output" in log_files[0].read_text()


class TestNodeTest:
    def test_test_returns_dict(self, mock_pexpect):
        """test() returns dict of results."""
        child = mock_pexpect["child"]
        child.expect.return_value = 0  # prompt found (index 0 in test expects)

        from connpy.core import node
        n = node("router1", "10.0.0.1", user="admin", password="")

        with patch.object(n, '_connect', return_value=True):
            n.child = child
            n.mylog = io.BytesIO(b"1.1.1.1 is up")
            with patch.object(n, '_logclean', return_value="1.1.1.1 is up"):
                result = n.test(["ping 1.1.1.1"], "1.1.1.1")

        assert isinstance(result, dict)
        assert result.get("1.1.1.1") == True

    def test_test_expected_not_found(self, mock_pexpect):
        """Expected text not found returns False."""
        child = mock_pexpect["child"]
        child.expect.return_value = 0

        from connpy.core import node
        n = node("router1", "10.0.0.1", user="admin", password="")

        with patch.object(n, '_connect', return_value=True):
            n.child = child
            n.mylog = io.BytesIO(b"some other output")
            with patch.object(n, '_logclean', return_value="some other output"):
                result = n.test(["ping 1.1.1.1"], "1.1.1.1")

        assert isinstance(result, dict)
        assert result.get("1.1.1.1") == False

    def test_test_expected_regex(self, mock_pexpect):
        """Regex in expected matches correctly."""
        child = mock_pexpect["child"]
        child.expect.return_value = 0

        from connpy.core import node
        n = node("router1", "10.0.0.1", user="admin", password="")

        with patch.object(n, '_connect', return_value=True):
            n.child = child
            n.mylog = io.BytesIO(b"Debian version 12.5")
            with patch.object(n, '_logclean', return_value="Debian version 12.5"):
                result = n.test(["cat /etc/debian_version"], "version \\d+\\.\\d+")

        assert isinstance(result, dict)
        assert result.get("version \\d+\\.\\d+") == True

    def test_test_expected_invalid_regex(self, mock_pexpect):
        """Malformed regex defaults to literal matching safely."""
        child = mock_pexpect["child"]
        child.expect.return_value = 0

        from connpy.core import node
        n = node("router1", "10.0.0.1", user="admin", password="")

        with patch.object(n, '_connect', return_value=True):
            n.child = child
            # (invalid is a malformed regex (missing closing paren), but matches literally
            n.mylog = io.BytesIO(b"some (invalid text")
            with patch.object(n, '_logclean', return_value="some (invalid text"):
                result = n.test(["echo"], "(invalid")

        assert isinstance(result, dict)
        assert result.get("(invalid") == True

    def test_test_expected_with_vars(self, mock_pexpect):
        """Expected output formats variables properly."""
        child = mock_pexpect["child"]
        child.expect.return_value = 0

        from connpy.core import node
        n = node("router1", "10.0.0.1", user="admin", password="")

        with patch.object(n, '_connect', return_value=True):
            n.child = child
            n.mylog = io.BytesIO(b"Debian version 12")
            with patch.object(n, '_logclean', return_value="Debian version 12"):
                result = n.test(["echo"], "version {version_num}", vars={"version_num": "12"})

        assert isinstance(result, dict)
        assert result.get("version 12") == True


# =========================================================================
# nodes (parallel) tests
# =========================================================================

class TestNodes:
    def test_nodes_init(self):
        """Creates list of node objects."""
        from connpy.core import nodes
        nodes_dict = {
            "r1": {"host": "10.0.0.1", "user": "admin", "password": ""},
            "r2": {"host": "10.0.0.2", "user": "admin", "password": ""}
        }
        mynodes = nodes(nodes_dict)
        assert len(mynodes.nodelist) == 2
        assert hasattr(mynodes, "r1")
        assert hasattr(mynodes, "r2")

    def test_nodes_run_parallel(self):
        """run() executes on all nodes and returns dict."""
        from connpy.core import nodes

        nodes_dict = {
            "r1": {"host": "10.0.0.1", "user": "admin", "password": ""},
            "r2": {"host": "10.0.0.2", "user": "admin", "password": ""}
        }
        mynodes = nodes(nodes_dict)

        # Mock run on each node — must set output AND status on the node
        for n in mynodes.nodelist:
            original_node = n  # capture by value
            def make_mock(node_ref):
                def mock_run(commands, **kwargs):
                    node_ref.output = f"output from {node_ref.unique}"
                    node_ref.status = 0
                return mock_run
            n.run = make_mock(n)

        result = mynodes.run(["show version"])
        assert "r1" in result
        assert "r2" in result

    def test_nodes_splitlist(self):
        """_splitlist divides list correctly."""
        from connpy.core import nodes
        mynodes = nodes({"r1": {"host": "1.1.1.1", "user": "", "password": ""}})
        chunks = list(mynodes._splitlist([1, 2, 3, 4, 5], 2))
        assert chunks == [[1, 2], [3, 4], [5]]

    def test_nodes_run_with_vars(self):
        """Variables per node and __global__ work."""
        from connpy.core import nodes

        nodes_dict = {
            "r1": {"host": "10.0.0.1", "user": "admin", "password": ""},
        }
        mynodes = nodes(nodes_dict)

        captured_vars = {}

        def mock_run(commands, vars=None, **kwargs):
            captured_vars.update(vars or {})
            mynodes.r1.output = "ok"
            mynodes.r1.status = 0

        mynodes.r1.run = mock_run

        variables = {
            "__global__": {"mask": "255.255.255.0"},
            "r1": {"ip": "10.0.0.1"}
        }
        mynodes.run(["show ip"], vars=variables)
        assert captured_vars.get("mask") == "255.255.255.0"
        assert captured_vars.get("ip") == "10.0.0.1"

    def test_nodes_on_complete_callback(self):
        """on_complete callback fires per node."""
        from connpy.core import nodes

        nodes_dict = {
            "r1": {"host": "10.0.0.1", "user": "admin", "password": ""},
        }
        mynodes = nodes(nodes_dict)

        completed = []

        def mock_run(commands, **kwargs):
            mynodes.r1.output = "done"
            mynodes.r1.status = 0

        mynodes.r1.run = mock_run

        def on_done(unique, output, status):
            completed.append(unique)

        mynodes.run(["show version"], on_complete=on_done)
        assert "r1" in completed


# =========================================================================
# Jumphost chain tests
# =========================================================================

class TestJumphostChain:
    """Tests for chained jumphost (multi-hop ProxyCommand) support."""

    def _make_config_with_nodes(self, tmp_config_dir, nodes, profiles=None):
        """Helper to create a config with custom nodes."""
        import yaml
        from connpy.configfile import configfile
        if profiles is None:
            profiles = {
                "default": {
                    "host": "", "protocol": "ssh", "port": "", "user": "",
                    "password": "", "options": "", "logs": "", "tags": "", "jumphost": ""
                }
            }
        data = {
            "config": {"case": False, "idletime": 30, "fzf": False},
            "connections": nodes,
            "profiles": profiles
        }
        config_file = tmp_config_dir / "config.yaml"
        config_file.write_text(yaml.dump(data, default_flow_style=False, sort_keys=False))
        import os
        os.chmod(str(config_file), 0o600)
        return configfile(conf=str(config_file), key=str(tmp_config_dir / ".osk"))

    def test_single_jumphost(self, tmp_config_dir):
        """Regression: single jumphost produces correct ProxyCommand."""
        from connpy.core import node
        nodes = {
            "bastion": {
                "host": "10.0.0.1", "protocol": "ssh", "port": "2222",
                "user": "admin", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "", "type": "connection"
            },
            "dest": {
                "host": "10.0.1.1", "protocol": "ssh", "port": "",
                "user": "root", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "bastion", "type": "connection"
            }
        }
        config = self._make_config_with_nodes(tmp_config_dir, nodes)
        n = node("dest", "10.0.1.1", user="root", jumphost="bastion", config=config)
        assert 'ProxyCommand=' in n.jumphost
        assert '-W %h:%p' in n.jumphost
        assert '-p 2222' in n.jumphost
        assert 'admin@10.0.0.1' in n.jumphost

    def test_two_hop_chain(self, tmp_config_dir):
        """Two-hop SSH chain: dest -> bastionA -> bastionB."""
        from connpy.core import node
        nodes = {
            "bastionB": {
                "host": "10.0.0.1", "protocol": "ssh", "port": "",
                "user": "userB", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "", "type": "connection"
            },
            "bastionA": {
                "host": "10.0.0.2", "protocol": "ssh", "port": "",
                "user": "userA", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "bastionB", "type": "connection"
            },
            "dest": {
                "host": "10.0.1.1", "protocol": "ssh", "port": "",
                "user": "root", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "bastionA", "type": "connection"
            }
        }
        config = self._make_config_with_nodes(tmp_config_dir, nodes)
        n = node("dest", "10.0.1.1", user="root", jumphost="bastionA", config=config)
        # Should contain nested ProxyCommand
        assert 'ProxyCommand=' in n.jumphost
        assert 'userA@10.0.0.2' in n.jumphost
        assert 'userB@10.0.0.1' in n.jumphost
        # Inner proxy should be escaped
        assert 'ProxyCommand=\\"' in n.jumphost or 'ProxyCommand=\\\\' in n.jumphost

    def test_three_hop_chain(self, tmp_config_dir):
        """Three-hop SSH chain: dest -> A -> B -> C."""
        from connpy.core import node
        nodes = {
            "hopC": {
                "host": "10.0.0.3", "protocol": "ssh", "port": "",
                "user": "uc", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "", "type": "connection"
            },
            "hopB": {
                "host": "10.0.0.2", "protocol": "ssh", "port": "",
                "user": "ub", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "hopC", "type": "connection"
            },
            "hopA": {
                "host": "10.0.0.1", "protocol": "ssh", "port": "",
                "user": "ua", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "hopB", "type": "connection"
            },
            "dest": {
                "host": "10.0.1.1", "protocol": "ssh", "port": "",
                "user": "root", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "hopA", "type": "connection"
            }
        }
        config = self._make_config_with_nodes(tmp_config_dir, nodes)
        n = node("dest", "10.0.1.1", user="root", jumphost="hopA", config=config)
        # All three hosts should appear in the command
        assert 'uc@10.0.0.3' in n.jumphost
        assert 'ub@10.0.0.2' in n.jumphost
        assert 'ua@10.0.0.1' in n.jumphost

    def test_circular_detection(self, tmp_config_dir):
        """Circular jumphost reference raises ValueError."""
        from connpy.core import node
        nodes = {
            "hopA": {
                "host": "10.0.0.1", "protocol": "ssh", "port": "",
                "user": "", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "hopB", "type": "connection"
            },
            "hopB": {
                "host": "10.0.0.2", "protocol": "ssh", "port": "",
                "user": "", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "hopA", "type": "connection"
            },
            "dest": {
                "host": "10.0.1.1", "protocol": "ssh", "port": "",
                "user": "", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "hopA", "type": "connection"
            }
        }
        config = self._make_config_with_nodes(tmp_config_dir, nodes)
        with pytest.raises(ValueError, match="Circular jumphost reference"):
            node("dest", "10.0.1.1", jumphost="hopA", config=config)

    def test_max_depth(self, tmp_config_dir):
        """Chain exceeding 5 hops raises ValueError."""
        from connpy.core import node
        nodes = {}
        # Build chain of 6 hops: hop0 -> hop1 -> ... -> hop5
        for i in range(6):
            jh = f"hop{i+1}" if i < 5 else ""
            nodes[f"hop{i}"] = {
                "host": f"10.0.0.{i}", "protocol": "ssh", "port": "",
                "user": "", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": jh, "type": "connection"
            }
        nodes["dest"] = {
            "host": "10.0.1.1", "protocol": "ssh", "port": "",
            "user": "", "password": "", "options": "",
            "logs": "", "tags": "", "jumphost": "hop0", "type": "connection"
        }
        config = self._make_config_with_nodes(tmp_config_dir, nodes)
        with pytest.raises(ValueError, match="maximum depth of 5"):
            node("dest", "10.0.1.1", jumphost="hop0", config=config)

    def test_kubectl_with_jumphost_error(self, tmp_config_dir):
        """kubectl jumphost with its own jumphost raises ValueError."""
        from connpy.core import node
        nodes = {
            "sshhost": {
                "host": "10.0.0.1", "protocol": "ssh", "port": "",
                "user": "", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "", "type": "connection"
            },
            "kubejump": {
                "host": "my-pod", "protocol": "kubectl", "port": "",
                "user": "", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "sshhost", "type": "connection"
            },
            "dest": {
                "host": "10.0.1.1", "protocol": "ssh", "port": "",
                "user": "", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "kubejump", "type": "connection"
            }
        }
        config = self._make_config_with_nodes(tmp_config_dir, nodes)
        with pytest.raises(ValueError, match="does not support chained jumphosts"):
            node("dest", "10.0.1.1", jumphost="kubejump", config=config)

    def test_password_chain_order(self, tmp_config_dir):
        """Passwords are collected innermost-first: B, A, dest."""
        from connpy.core import node
        nodes = {
            "bastionB": {
                "host": "10.0.0.1", "protocol": "ssh", "port": "",
                "user": "ub", "password": "passB", "options": "",
                "logs": "", "tags": "", "jumphost": "", "type": "connection"
            },
            "bastionA": {
                "host": "10.0.0.2", "protocol": "ssh", "port": "",
                "user": "ua", "password": "passA", "options": "",
                "logs": "", "tags": "", "jumphost": "bastionB", "type": "connection"
            },
            "dest": {
                "host": "10.0.1.1", "protocol": "ssh", "port": "",
                "user": "root", "password": "passDest", "options": "",
                "logs": "", "tags": "", "jumphost": "bastionA", "type": "connection"
            }
        }
        config = self._make_config_with_nodes(tmp_config_dir, nodes)
        n = node("dest", "10.0.1.1", user="root", password="passDest",
                 jumphost="bastionA", config=config)
        # Order: innermost (B) -> outer (A) -> destination
        assert n.password == ["passB", "passA", "passDest"]

    def test_chain_with_options_and_port(self, tmp_config_dir):
        """Options and ports are preserved for each hop in the chain."""
        from connpy.core import node
        nodes = {
            "bastionB": {
                "host": "10.0.0.1", "protocol": "ssh", "port": "2222",
                "user": "ub", "password": "", "options": "-o StrictHostKeyChecking=no",
                "logs": "", "tags": "", "jumphost": "", "type": "connection"
            },
            "bastionA": {
                "host": "10.0.0.2", "protocol": "ssh", "port": "3333",
                "user": "ua", "password": "", "options": "-i /tmp/key.pem",
                "logs": "", "tags": "", "jumphost": "bastionB", "type": "connection"
            },
            "dest": {
                "host": "10.0.1.1", "protocol": "ssh", "port": "",
                "user": "root", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "bastionA", "type": "connection"
            }
        }
        config = self._make_config_with_nodes(tmp_config_dir, nodes)
        n = node("dest", "10.0.1.1", user="root", jumphost="bastionA", config=config)
        assert '-p 2222' in n.jumphost
        assert '-p 3333' in n.jumphost
        assert 'StrictHostKeyChecking=no' in n.jumphost
        assert '/tmp/key.pem' in n.jumphost

    def test_chain_with_ssm_inner(self, tmp_config_dir):
        """SSH outer jumphost with SSM inner jumphost works."""
        from connpy.core import node
        nodes = {
            "ssm_bastion": {
                "host": "i-12345", "protocol": "ssm", "port": "",
                "user": "ec2-user", "password": "", "options": "",
                "logs": "", "tags": {"region": "us-east-1"}, "jumphost": "", "type": "connection"
            },
            "ssh_jump": {
                "host": "10.0.0.2", "protocol": "ssh", "port": "",
                "user": "admin", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "ssm_bastion", "type": "connection"
            },
            "dest": {
                "host": "10.0.1.1", "protocol": "ssh", "port": "",
                "user": "root", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "ssh_jump", "type": "connection"
            }
        }
        config = self._make_config_with_nodes(tmp_config_dir, nodes)
        n = node("dest", "10.0.1.1", user="root", jumphost="ssh_jump", config=config)
        assert 'aws ssm start-session' in n.jumphost
        assert 'admin@10.0.0.2' in n.jumphost
        assert '--region us-east-1' in n.jumphost


# =========================================================================
# Mosh protocol tests
# =========================================================================

class TestMoshProtocol:
    """Comprehensive tests for Mosh (Mobile Shell) protocol support."""

    def _make_config_with_nodes(self, tmp_config_dir, nodes, profiles=None):
        import yaml
        from connpy.configfile import configfile
        if profiles is None:
            profiles = {
                "default": {
                    "host": "", "protocol": "ssh", "port": "", "user": "",
                    "password": "", "options": "", "logs": "", "tags": "", "jumphost": ""
                }
            }
        data = {
            "config": {"case": False, "idletime": 30, "fzf": False},
            "connections": nodes,
            "profiles": profiles
        }
        config_file = tmp_config_dir / "config.yaml"
        config_file.write_text(yaml.dump(data, default_flow_style=False, sort_keys=False))
        os.chmod(str(config_file), 0o600)
        return configfile(conf=str(config_file), key=str(tmp_config_dir / ".osk"))

    def test_mosh_cmd_basic_and_double_dash(self):
        """Basic mosh command generation with double dash separator."""
        from connpy.core import node
        n = node("m1", "10.0.0.1", user="admin", protocol="mosh")
        assert n._get_cmd() == "mosh -- admin@10.0.0.1"

    def test_mosh_cmd_ssh_port(self):
        """Mosh command embeds SSH TCP port into --ssh option."""
        import shlex
        from connpy.core import node
        n1 = node("m1", "10.0.0.1", user="admin", protocol="mosh", port="2222")
        tokens1 = shlex.split(n1._get_cmd())
        assert "--ssh=ssh -p 2222" in tokens1

        n2 = node("m2", "10.0.0.1", user="admin", protocol="mosh", port=2222)
        tokens2 = shlex.split(n2._get_cmd())
        assert "--ssh=ssh -p 2222" in tokens2

    def test_mosh_cmd_tags_and_quoting(self):
        """Mosh tags for udp port, server binary, and ssh options are properly quoted."""
        import shlex
        from connpy.core import node
        tags = {
            "mosh_udp_port": "60001:60005",
            "mosh_server": "/opt/mosh bin/mosh-server",
            "mosh_ssh_options": "-i /tmp/key.pem",
        }
        n = node(
            "m1", "10.0.0.1", user="admin", protocol="mosh", port="2222",
            options="--predict=always", tags=tags
        )
        tokens = shlex.split(n._get_cmd())
        assert "--server=/opt/mosh bin/mosh-server" in tokens
        assert "-p" in tokens
        idx_p = tokens.index("-p")
        assert tokens[idx_p + 1] == "60001:60005"
        assert "--ssh=ssh -p 2222 -i /tmp/key.pem" in tokens
        assert "--predict=always" in tokens
        assert "--" in tokens
        assert tokens[-1] == "admin@10.0.0.1"

    def test_mosh_port_validation_and_ssh_backward_compat(self):
        """Invalid port values raise ValueError for mosh while preserving legacy ssh/sftp."""
        from connpy.core import node
        for bad_port in ["22; id", "0", "70000", "-1"]:
            n = node("m1", "10.0.0.1", user="admin", protocol="mosh", port=bad_port)
            with pytest.raises(ValueError, match="Invalid TCP SSH port"):
                n._get_cmd()

            n_sftp = node("m2", "10.0.0.1", user="admin", protocol="mosh", port=bad_port)
            n_sftp.protocol = "sftp"
            with pytest.raises(ValueError, match="Invalid TCP SSH port"):
                n_sftp._get_cmd()

        # Legacy backward compatibility: ssh and sftp preserve original behavior
        ssh_node = node("s1", "10.0.0.1", user="admin", protocol="ssh", port="2222")
        assert "-p 2222" in ssh_node._get_cmd()
        sftp_node = node("sf1", "10.0.0.1", user="admin", protocol="sftp", port="2222")
        assert "-P 2222" in sftp_node._get_cmd()

    def test_mosh_rejects_leading_dash_in_host_or_user(self):
        """Reject leading dash, whitespace, or shell metacharacters in host and user."""
        from connpy.core import node
        with pytest.raises(ValueError, match="Host cannot start with '-'"):
            node("m1", "-oProxyCommand=evil", protocol="mosh")._get_cmd()

        with pytest.raises(ValueError, match="User cannot start with '-'"):
            node("m1", "10.0.0.1", user="-oProxyCommand=evil", protocol="mosh")._get_cmd()

        for bad_host in ["10.0.0.1; id", "admin user", "host`id`", "host$id", "host|id", "host&id"]:
            with pytest.raises(ValueError, match="Invalid characters in host"):
                node("m1", bad_host, protocol="mosh")._get_cmd()

        for bad_user in ["admin user", "user;id", "user`id`", "user$id", "user|id", "user&id"]:
            with pytest.raises(ValueError, match="Invalid characters in user"):
                node("m1", "10.0.0.1", user=bad_user, protocol="mosh")._get_cmd()

    def test_mosh_rejects_forbidden_options_and_local_command(self):
        """Reject dangerous options, command injection attempts, and unbalanced quotes."""
        from connpy.core import node
        for forbidden in [
            "--ssh='ssh -o ProxyCommand=evil'",
            "--server=/tmp/x",
            "--client=/tmp/y",
            "--ssh",
            "--server",
            "--client"
        ]:
            with pytest.raises(ValueError, match="Options cannot override --ssh, --server or --client for mosh"):
                node("m1", "10.0.0.1", protocol="mosh", options=forbidden)._get_cmd()

        # Legitimate options such as --ssh-agent are not falsely rejected
        n_agent = node("m1", "10.0.0.1", protocol="mosh", options="--ssh-agent")
        assert "--ssh-agent" in n_agent._get_cmd()

        # LocalCommand / ProxyCommand in mosh_ssh_options
        with pytest.raises(ValueError, match="mosh_ssh_options cannot contain LocalCommand or ProxyCommand"):
            node("m1", "10.0.0.1", protocol="mosh", tags={"mosh_ssh_options": "-o LocalCommand='id'"})._get_cmd()
        with pytest.raises(ValueError, match="mosh_ssh_options cannot contain LocalCommand or ProxyCommand"):
            node("m1", "10.0.0.1", protocol="mosh", tags={"mosh_ssh_options": "-o ProxyCommand='nc'"})._get_cmd()

        # LocalCommand / ProxyCommand in options
        with pytest.raises(ValueError, match="Options cannot contain LocalCommand or ProxyCommand"):
            node("m1", "10.0.0.1", protocol="mosh", options="-o LocalCommand='id'")._get_cmd()
        with pytest.raises(ValueError, match="Options cannot contain LocalCommand or ProxyCommand"):
            node("m1", "10.0.0.1", protocol="mosh", options="-o ProxyCommand='nc'")._get_cmd()

        # Unbalanced quotes
        with pytest.raises(ValueError, match="Invalid options: unbalanced quotes"):
            node("m1", "10.0.0.1", protocol="mosh", options='--predict="always')._get_cmd()
        with pytest.raises(ValueError, match="Invalid mosh_ssh_options: unbalanced quotes"):
            node("m1", "10.0.0.1", protocol="mosh", tags={"mosh_ssh_options": '-i "/tmp/unclosed'})._get_cmd()

        # Invalid mosh_udp_port
        with pytest.raises(ValueError, match="Invalid mosh_udp_port"):
            node("m1", "10.0.0.1", protocol="mosh", tags={"mosh_udp_port": "60001 --ssh=evil"})._get_cmd()

    def test_mosh_cmd_with_two_hop_chained_jumphost(self, tmp_config_dir):
        """Two-hop chained SSH jumphost maintains nested ProxyCommand correctly inside --ssh."""
        import shlex
        from connpy.core import node
        nodes = {
            "bastionB": {
                "host": "10.0.0.1", "protocol": "ssh", "port": "22",
                "user": "userB", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "", "type": "connection"
            },
            "bastionA": {
                "host": "10.0.0.2", "protocol": "ssh", "port": "22",
                "user": "userA", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "bastionB", "type": "connection"
            },
            "dest": {
                "host": "10.0.1.1", "protocol": "mosh", "port": "2222",
                "user": "root", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "bastionA", "type": "connection"
            }
        }
        config = self._make_config_with_nodes(tmp_config_dir, nodes)
        n = node(
            "dest", "10.0.1.1", user="root", protocol="mosh", port="2222",
            jumphost="bastionA", config=config
        )
        cmd = n._get_cmd()
        tokens = shlex.split(cmd)
        ssh_token = [t for t in tokens if t.startswith("--ssh=")]
        assert len(ssh_token) == 1
        assert "ProxyCommand=" in ssh_token[0]
        assert "userA@10.0.0.2" in ssh_token[0]
        assert "userB@10.0.0.1" in ssh_token[0]
        assert "-p 2222" in ssh_token[0]
        assert tokens[-1] == "root@10.0.1.1"

    def test_mosh_as_single_and_chained_jumphost_uses_ssh_backend(self, tmp_config_dir):
        """Mosh nodes can be used as single and multi-hop jumphosts via SSH backend."""
        from connpy.core import node

        def extract_proxy_cmd(tokens):
            for i, tok in enumerate(tokens):
                if tok.startswith("ProxyCommand="):
                    return tok.split("ProxyCommand=", 1)[1]
                if tok == "-o" and i + 1 < len(tokens) and tokens[i + 1].startswith("ProxyCommand="):
                    return tokens[i + 1].split("ProxyCommand=", 1)[1]
            raise ValueError("ProxyCommand not found in tokens")

        # 1. Golden String in single hop (1-hop)
        nodes1 = {
            "mosh_bastion": {
                "host": "10.0.0.1", "protocol": "mosh", "port": "2222",
                "user": "admin", "password": "", "options": "",
                "logs": "", "tags": {"mosh_ssh_options": "-i '/path A/key.pem' -4 -v -o StrictHostKeyChecking=no"},
                "jumphost": "", "type": "connection"
            },
            "dest1": {
                "host": "10.0.1.1", "protocol": "ssh", "port": "22",
                "user": "root", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "mosh_bastion", "type": "connection"
            }
        }
        config1 = self._make_config_with_nodes(tmp_config_dir, nodes1)
        dest1 = node("dest1", **{k: v for k, v in nodes1["dest1"].items() if k != "type"}, config=config1)
        expected_golden_1hop = (
            'ssh -p 22 -o ProxyCommand="ssh -W %h:%p -p 2222 -i \'/path A/key.pem\' '
            '-4 -o StrictHostKeyChecking=no admin@10.0.0.1" root@10.0.1.1'
        )
        assert dest1._get_cmd() == expected_golden_1hop

        # 2. Golden String and 2-level unescaping in chained jumphost (2-hop) with spaces in paths
        nodes2 = {
            "hop2_mosh": {
                "host": "10.0.0.2", "protocol": "mosh", "port": "2202",
                "user": "user2", "password": "", "options": "",
                "logs": "", "tags": {"mosh_ssh_options": "-i '/path B/key.pem' -6"},
                "jumphost": "", "type": "connection"
            },
            "hop1_mosh": {
                "host": "10.0.0.1", "protocol": "mosh", "port": "2201",
                "user": "user1", "password": "", "options": "",
                "logs": "", "tags": {"mosh_ssh_options": "-i '/path A/key.pem' -4"},
                "jumphost": "hop2_mosh", "type": "connection"
            },
            "dest2": {
                "host": "10.0.1.1", "protocol": "ssh", "port": "",
                "user": "root", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "hop1_mosh", "type": "connection"
            }
        }
        config2 = self._make_config_with_nodes(tmp_config_dir, nodes2)
        dest2 = node("dest2", **{k: v for k, v in nodes2["dest2"].items() if k != "type"}, config=config2)
        expected_hop2_raw = "ssh -W 10.0.0.1:2201 -p 2202 -i '/path B/key.pem' -6 user2@10.0.0.2"
        expected_hop1_raw = (
            f'ssh -W %h:%p -o ProxyCommand="{expected_hop2_raw.replace(chr(34), chr(92)+chr(34))}" '
            f"-p 2201 -i '/path A/key.pem' -4 user1@10.0.0.1"
        )
        expected_dest2_cmd = (
            f'ssh -o ProxyCommand="{expected_hop1_raw.replace(chr(92), chr(92)*2).replace(chr(34), chr(92)+chr(34))}" root@10.0.1.1'
        )
        assert dest2._get_cmd() == expected_dest2_cmd

        outer_tokens = shlex.split(dest2._get_cmd())
        hop1_proxy_cmd = extract_proxy_cmd(outer_tokens)
        hop1_tokens = shlex.split(hop1_proxy_cmd)
        assert hop1_tokens[hop1_tokens.index("-i") + 1] == "/path A/key.pem"
        hop2_proxy_cmd = extract_proxy_cmd(hop1_tokens)
        hop2_tokens = shlex.split(hop2_proxy_cmd)
        assert hop2_tokens[hop2_tokens.index("-i") + 1] == "/path B/key.pem"

        # 2b. Chained mosh -> ssh hop where ssh hop has options with double quotes unescapes cleanly across 2 levels
        nodes_mosh_ssh = {
            "hop2_ssh": {
                "host": "10.0.0.2", "protocol": "ssh", "port": "2202",
                "user": "user2", "password": "", "options": '-i "/path C/key.pem"',
                "logs": "", "tags": "", "jumphost": "", "type": "connection"
            },
            "hop1_mosh": {
                "host": "10.0.0.1", "protocol": "mosh", "port": "2201",
                "user": "user1", "password": "", "options": "",
                "logs": "", "tags": {"mosh_ssh_options": "-i '/path A/key.pem' -4"},
                "jumphost": "hop2_ssh", "type": "connection"
            },
            "dest_mosh_ssh": {
                "host": "10.0.1.1", "protocol": "ssh", "port": "",
                "user": "root", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "hop1_mosh", "type": "connection"
            }
        }
        config_mosh_ssh = self._make_config_with_nodes(tmp_config_dir, nodes_mosh_ssh)
        dest_mosh_ssh = node("dest_mosh_ssh", **{k: v for k, v in nodes_mosh_ssh["dest_mosh_ssh"].items() if k != "type"}, config=config_mosh_ssh)
        outer_tokens_ms = shlex.split(dest_mosh_ssh._get_cmd())
        hop1_proxy_cmd_ms = extract_proxy_cmd(outer_tokens_ms)
        hop1_tokens_ms = shlex.split(hop1_proxy_cmd_ms)
        assert hop1_tokens_ms[hop1_tokens_ms.index("-i") + 1] == "/path A/key.pem"
        hop2_proxy_cmd_ms = extract_proxy_cmd(hop1_tokens_ms)
        hop2_tokens_ms = shlex.split(hop2_proxy_cmd_ms)
        assert hop2_tokens_ms[hop2_tokens_ms.index("-i") + 1] == "/path C/key.pem"

        # 3. IPv6 formats (::1, [::1], ::ffff:1.2.3.4) and dest -> mosh(IPv6) -> ssh
        assert node._validate_mosh_ssh_fields("::1", "u", "22", {})[0] == "::1"
        assert node._validate_mosh_ssh_fields("[::1]", "u", "22", {})[0] == "::1"
        assert node._validate_mosh_ssh_fields("::ffff:1.2.3.4", "u", "22", {})[0] == "::ffff:1.2.3.4"

        nodes_ipv6 = {
            "bastion_ssh": {
                "host": "192.168.1.1", "protocol": "ssh", "port": "",
                "user": "buser", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "", "type": "connection"
            },
            "mosh_ipv6": {
                "host": "2001:db8::1", "protocol": "mosh", "port": "2222",
                "user": "muser", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "bastion_ssh", "type": "connection"
            },
            "dest_ipv6": {
                "host": "10.0.0.5", "protocol": "ssh", "port": "",
                "user": "root", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "mosh_ipv6", "type": "connection"
            }
        }
        config_ipv6 = self._make_config_with_nodes(tmp_config_dir, nodes_ipv6)
        dest_ipv6 = node("dest_ipv6", **{k: v for k, v in nodes_ipv6["dest_ipv6"].items() if k != "type"}, config=config_ipv6)
        assert "-W [2001:db8::1]:2222" in dest_ipv6._get_cmd()

        # 4. sftp over IPv6 filtering -Y and -m
        nodes_sftp = {
            "mosh_sftp": {
                "host": "2001:db8::1", "protocol": "mosh", "port": "2222",
                "user": "muser", "password": "", "options": "",
                "logs": "", "tags": {"mosh_ssh_options": "-Y -m hmac-sha2-256 -i /tmp/key"},
                "jumphost": "", "type": "connection"
            }
        }
        config_sftp = self._make_config_with_nodes(tmp_config_dir, nodes_sftp)
        n_sftp = node("mosh_sftp", **{k: v for k, v in nodes_sftp["mosh_sftp"].items() if k != "type"}, config=config_sftp)
        n_sftp.protocol = "sftp"
        cmd_sftp = n_sftp._get_cmd()
        assert "-Y" not in cmd_sftp
        assert "-m" not in cmd_sftp
        assert "hmac-sha2-256" not in cmd_sftp
        assert "-i /tmp/key" in cmd_sftp
        assert "muser@[2001:db8::1]" in cmd_sftp
        assert "-P 2222" in cmd_sftp

        # 5. @profile isolation with deepcopy
        profiles = {
            "default": {"protocol": "ssh"},
            "prof1": {
                "protocol": "mosh", "host": "10.0.0.1", "port": "22", "user": "u",
                "password": "", "options": "", "logs": "",
                "tags": {"mosh_ssh_options": "-i /tmp/key"}, "jumphost": ""
            }
        }
        config_prof = self._make_config_with_nodes(tmp_config_dir, {}, profiles=profiles)
        n_prof = node("node_prof", "@prof1", tags="@prof1", config=config_prof)
        n_prof.tags["mosh_ssh_options"] = "-i /tmp/mutated"
        assert config_prof.profiles["prof1"]["tags"]["mosh_ssh_options"] == "-i /tmp/key"

        jh_dict = {"tags": "@prof1", "password": ""}
        resolved_jh = node._resolve_jumphost_data(jh_dict, config_prof)
        resolved_jh["tags"]["mosh_ssh_options"] = "-i /tmp/mutated_jh"
        assert config_prof.profiles["prof1"]["tags"]["mosh_ssh_options"] == "-i /tmp/key"

        # 6. Retrocompatibility of legacy ssh hops
        nodes_legacy = {
            "legacy_hop": {
                "host": "fe80::1%eth0", "protocol": "ssh", "port": "22",
                "user": "DOMAIN\\user", "password": "", "options": "-o StrictHostKeyChecking=no",
                "logs": "", "tags": "", "jumphost": "", "type": "connection"
            },
            "dest_legacy": {
                "host": "10.0.0.10", "protocol": "ssh", "port": "22",
                "user": "root", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "legacy_hop", "type": "connection"
            }
        }
        config_legacy = self._make_config_with_nodes(tmp_config_dir, nodes_legacy)
        dest_legacy = node("dest_legacy", **{k: v for k, v in nodes_legacy["dest_legacy"].items() if k != "type"}, config=config_legacy)
        cmd_legacy = dest_legacy._get_cmd()
        assert (
            "DOMAIN\\\\user@fe80::1%eth0" in cmd_legacy
            or "DOMAIN\\user@fe80::1%eth0" in cmd_legacy
        )
        assert "-o StrictHostKeyChecking=no" in cmd_legacy

        # _validate_legacy_ssh_hop_fields rejects unsafe host/user containing spaces or semicolons
        for bad_h in ["10.0.0.1 22", "10.0.0.1;id"]:
            with pytest.raises(ValueError, match="Invalid characters in host"):
                node._validate_legacy_ssh_hop_fields(bad_h, "user", "22")
        for bad_u in ["user name", "user;id"]:
            with pytest.raises(ValueError, match="Invalid characters in user"):
                node._validate_legacy_ssh_hop_fields("10.0.0.1", bad_u, "22")

        # 7. Chains mosh <-> ssh with cycle detection and max depth 5
        nodes_cycle = {
            "mosh_a": {"host": "10.0.0.1", "protocol": "mosh", "jumphost": "ssh_b", "password": "", "options": "", "logs": "", "tags": "", "user": "", "port": "", "type": "connection"},
            "ssh_b": {"host": "10.0.0.2", "protocol": "ssh", "jumphost": "mosh_a", "password": "", "options": "", "logs": "", "tags": "", "user": "", "port": "", "type": "connection"},
            "dest_cycle": {"host": "10.0.0.3", "protocol": "ssh", "jumphost": "mosh_a", "password": "", "options": "", "logs": "", "tags": "", "user": "", "port": "", "type": "connection"}
        }
        config_cycle = self._make_config_with_nodes(tmp_config_dir, nodes_cycle)
        with pytest.raises(ValueError, match="Circular jumphost reference detected"):
            node("dest_cycle", **{k: v for k, v in nodes_cycle["dest_cycle"].items() if k != "type"}, config=config_cycle)

        nodes_depth = {}
        for i in range(1, 7):
            proto = "mosh" if i % 2 == 1 else "ssh"
            jh = f"hop_{i+1}" if i < 6 else ""
            nodes_depth[f"hop_{i}"] = {"host": f"10.0.0.{i}", "protocol": proto, "jumphost": jh, "password": "", "options": "", "logs": "", "tags": "", "user": "", "port": "", "type": "connection"}
        nodes_depth["dest_depth"] = {"host": "10.0.0.100", "protocol": "ssh", "jumphost": "hop_1", "password": "", "options": "", "logs": "", "tags": "", "user": "", "port": "", "type": "connection"}
        config_depth = self._make_config_with_nodes(tmp_config_dir, nodes_depth)
        with pytest.raises(ValueError, match="Jumphost chain exceeds maximum depth of 5 hops"):
            node("dest_depth", **{k: v for k, v in nodes_depth["dest_depth"].items() if k != "type"}, config=config_depth)

    @pytest.mark.parametrize("host,user,port,tags,expected_err", [
        ("-oProxyCommand=x", "admin", "22", {}, "Host cannot start with '-'"),
        ("10.0.0.1", "-x", "22", {}, "User cannot start with '-'"),
        ("10.0.0.1 22", "admin", "22", {}, "Invalid characters in host"),
        ("\n10.0.0.1", "admin", "22", {}, "Invalid characters in host"),
        ("10.0.0.1;id", "admin", "22", {}, "Invalid characters in host"),
        ("1:2:3", "admin", "22", {}, "Invalid characters in host"),
        ("[::1%eth0]", "admin", "22", {}, "Invalid characters in host"),
        ("[::1%;id]", "admin", "22", {}, "Invalid characters in host"),
        ("10.0.0.1", "user;id", "22", {}, "Invalid characters in user"),
        ("10.0.0.1", "user name", "22", {}, "Invalid characters in user"),
        ("10.0.0.1", "user\x00", "22", {}, "Invalid characters in user"),
        ("10.0.0.1", "admin", 0, {}, "Invalid TCP SSH port"),
        ("10.0.0.1", "admin", "0", {}, "Invalid TCP SSH port"),
        ("10.0.0.1", "admin", " 0 ", {}, "Invalid TCP SSH port"),
        ("10.0.0.1", "admin", -1, {}, "Invalid TCP SSH port"),
        ("10.0.0.1", "admin", 65536, {}, "Invalid TCP SSH port"),
        ("10.0.0.1", "admin", 70000, {}, "Invalid TCP SSH port"),
        ("10.0.0.1", "admin", 22.0, {}, "Invalid TCP SSH port"),
        ("10.0.0.1", "admin", True, {}, "Invalid TCP SSH port"),
        ("10.0.0.1", "admin", False, {}, "Invalid TCP SSH port"),
        ("10.0.0.1", "admin", "٢٢", {}, "Invalid TCP SSH port"),
        ("10.0.0.1", "admin", "22", {"mosh_ssh_options": "-o LocalCommand=id"}, "LocalCommand or ProxyCommand"),
        ("10.0.0.1", "admin", "22", {"mosh_ssh_options": "-o ProxyCommand=id"}, "LocalCommand or ProxyCommand"),
        ("10.0.0.1", "admin", "22", {"mosh_ssh_options": "-o StrictHostKeyChecking=yes;id"}, "Disallowed -o directive"),
        ("10.0.0.1", "admin", "22", {"mosh_ssh_options": "-o ProxyJump=host"}, "Disallowed -o directive"),
        ("10.0.0.1", "admin", "22", {"mosh_ssh_options": "-D 1080"}, "Disallowed ssh option"),
        ("10.0.0.1", "admin", "22", {"mosh_ssh_options": "-L 8080:localhost:80"}, "Disallowed ssh option"),
        ("10.0.0.1", "admin", "22", {"mosh_ssh_options": "-R 2222:localhost:2222 -R 2222:localhost:2222"}, "Disallowed ssh option"),
        ("10.0.0.1", "admin", "22", {"mosh_ssh_options": "-o ExitOnForwardFailure=no"}, "Disallowed -o directive"),
        ("10.0.0.1", "admin", "22", {"mosh_ssh_options": "opt\x00ion"}, "Disallowed control characters"),
        ("10.0.0.1", "admin", "22", {"mosh_ssh_options": "opt\nion"}, "Disallowed control characters"),
        ("10.0.0.1", "admin", "22", {"mosh_ssh_options": "opt\rion"}, "Disallowed control characters"),
        ("10.0.0.1", "admin", "22", {"mosh_ssh_options": '-i "unclosed'}, "unbalanced quotes"),
    ])
    def test_mosh_jumphost_security_validations(self, host, user, port, tags, expected_err):
        from connpy.core import node
        with pytest.raises(ValueError, match=expected_err):
            node._validate_mosh_ssh_fields(host, user, port, tags)

    def test_force_ssh_without_allow_reverse_tunnel_port_rejects_tunnel_options(self):
        from connpy.core import node
        n = node("mosh1", "10.0.0.1", user="admin", protocol="mosh", tags={"mosh_ssh_options": "-o ExitOnForwardFailure=yes -R 2222:localhost:2222"})
        with pytest.raises(ValueError, match="Disallowed -o directive in mosh_ssh_options"):
            n._get_cmd(force_ssh=True)

        n2 = node("mosh2", "10.0.0.1", user="admin", protocol="mosh", tags={"mosh_ssh_options": "-R 2222:localhost:2222"})
        with pytest.raises(ValueError, match="Disallowed ssh option in mosh_ssh_options: '-R'"):
            n2._get_cmd(force_ssh=True)

    def test_mosh_sftp_override_and_ssh_options_isolation(self, tmp_config_dir):
        """Switching a mosh node to sftp preserves _orig_protocol and uses mosh_ssh_options."""
        from connpy.core import node
        nodes = {
            "bastion": {
                "host": "10.0.0.1", "protocol": "ssh", "port": "",
                "user": "admin", "password": "", "options": "",
                "logs": "", "tags": "", "jumphost": "", "type": "connection"
            },
            "dest": {
                "host": "10.0.1.1", "protocol": "@mosh_prof", "port": "2222",
                "user": "root", "password": "", "options": "--predict=always",
                "logs": "", "tags": {"mosh_ssh_options": "-i /tmp/key.pem -t"},
                "jumphost": "bastion", "type": "connection"
            }
        }
        profiles = {
            "default": {"protocol": "ssh"},
            "mosh_prof": {
                "protocol": "mosh", "host": "", "user": "", "port": "",
                "password": "", "options": "", "logs": "", "tags": "", "jumphost": ""
            }
        }
        config = self._make_config_with_nodes(tmp_config_dir, nodes, profiles=profiles)
        n = node(
            "dest", "10.0.1.1", protocol="@mosh_prof", port="2222", user="root",
            options="--predict=always", tags={"mosh_ssh_options": "-i /tmp/key.pem -t"},
            jumphost="bastion", config=config
        )
        assert n._orig_protocol == "mosh"
        assert n.protocol == "mosh"

        # Switch to sftp
        n.protocol = "sftp"
        cmd = n._get_cmd()
        assert cmd.startswith("sftp -P 2222")
        assert "-i /tmp/key.pem" in cmd
        assert " -t" not in cmd  # -t stripped for sftp
        assert "--predict=always" not in cmd  # options discarded for is_from_mosh
        assert "-o ProxyCommand=" in cmd
        assert cmd.endswith("root@10.0.1.1")

    def test_mosh_run_and_test_use_force_ssh_without_mutating_protocol(self):
        """Batch commands on mosh nodes connect via SSH without mutating self.protocol."""
        from connpy.core import node
        n = node(
            "m1", "10.0.0.1", user="admin", protocol="mosh", port="2222",
            options="--predict=always", tags={"mosh_ssh_options": "-i /tmp/key.pem"}
        )

        ssh_cmd = n._get_cmd(force_ssh=True)
        assert ssh_cmd.startswith("ssh -p 2222")
        assert "-i /tmp/key.pem" in ssh_cmd
        assert "--predict=always" not in ssh_cmd
        assert n.protocol == "mosh"

        mock_child = MagicMock()
        mock_child.expect.return_value = 0
        with patch.object(n, "_connect", return_value=True) as mock_conn:
            n.child = mock_child
            n.run(["show version"])
            mock_conn.assert_called_once()
            _, kwargs = mock_conn.call_args
            assert kwargs.get("force_ssh") is True
            assert n.protocol == "mosh"

        with patch.object(n, "_connect", return_value=True) as mock_conn_test:
            n.child = mock_child
            with patch.object(n, "_logclean", return_value="1.1.1.1 is alive"):
                n.test(["ping 1.1.1.1"], "1.1.1.1")
                mock_conn_test.assert_called_once()
                _, kwargs = mock_conn_test.call_args
                assert kwargs.get("force_ssh") is True
                assert n.protocol == "mosh"

    def test_mosh_connect_timeout_min_15_and_strict_esc_mosh_prompt(self):
        """Mosh connect enforces min 15s timeout and strict escape requirement in prompt."""
        from connpy.core import node

        n = node("m1", "10.0.0.1", user="admin", protocol="mosh")

        mock_child = MagicMock()
        mock_child.expect.side_effect = [0, 9]  # 0: yes/no, 9: mosh_prompt

        with patch("shutil.which", return_value="/usr/bin/mosh"), \
             patch("pexpect.spawn", return_value=mock_child), \
             patch("pexpect.fdpexpect.fdspawn"):
            res = n._connect(timeout=10)
            assert res is True
            for call in mock_child.expect.call_args_list:
                assert call[1]["timeout"] == 15
            mock_child.sendline.assert_any_call("yes")

        default_prompt = r'>$|#$|\$$|>.$|#.$|\$.$'
        prompt_unanchored = "|".join([t[:-1] if t.endswith("$") else t for t in default_prompt.split("|")])
        mosh_prompt_pattern = r"(?:" + prompt_unanchored + r")\s*(?:\x1b\[[0-9;?]*[a-zA-Z])*$"

        # Must NOT match empty alternate screen without real prompt
        assert re.search(mosh_prompt_pattern, "\x1b[?1049h\x1b[1;1H") is None
        assert re.search(mosh_prompt_pattern, "admin@host:~$ \x1b[1;15H") is not None
        assert re.search(mosh_prompt_pattern, "admin@host:~$ ") is not None
        assert re.search(mosh_prompt_pattern, "admin@host:~$") is not None
        # Must not match MOTD words
        for word in ["supported", "unavailable", "refused", "closed", "timeout"]:
            assert re.search(mosh_prompt_pattern, f"MOTD: System is {word}") is None

    def test_mosh_connect_errors_missing_binary_and_no_post_handshake_retry(self):
        """Mosh connection handles missing binary, locale errors, and suppresses post-handshake retry."""
        from connpy.core import node

        n = node("m1", "10.0.0.1", user="admin", protocol="mosh")

        # 1. Missing mosh binary
        with patch("shutil.which", return_value=None), \
             patch("pexpect.spawn") as mock_spawn:
            err = n._connect()
            assert err == "Connection failed: mosh binary not found in PATH"
            mock_spawn.assert_not_called()

        # 2. Locale and server not found errors
        for idx, err_msg in [(19, "needs a UTF-8 native locale to run"), (17, "mosh-server: command not found")]:
            mock_child = MagicMock()
            mock_child.expect.return_value = idx
            mock_child.after = err_msg.encode()
            mock_child.before = b""
            mock_child.readline.return_value = b""
            with patch("shutil.which", return_value="/usr/bin/mosh"), \
                 patch("pexpect.spawn", return_value=mock_child):
                res = n._connect()
                assert f"Connection failed code: {idx}" in res
                assert err_msg in res

        # 3. No retry on timeout after handshake progressed
        mock_child = MagicMock()
        mock_child.expect.side_effect = [0, 12]  # 0: yes/no, then 12: TIMEOUT
        mock_child.before = b"Mosh connecting..."
        mock_child.readline.return_value = b""
        with patch("shutil.which", return_value="/usr/bin/mosh"), \
             patch("pexpect.spawn", return_value=mock_child) as mock_spawn:
            res = n._connect(max_attempts=3)
            assert mock_spawn.call_count == 1
            assert "Connection failed code: 12" in res
            assert "Connection timeout" in res

    def test_mosh_spawn_child_env_isolation(self):
        """_spawn_child applies LC_ALL=C.UTF-8 only for mosh, preserves non-mosh locale, and scrubs secrets."""
        from connpy.core import node

        n_mosh = node("m1", "10.0.0.1", protocol="mosh")
        n_ssh = node("s1", "10.0.0.1", protocol="ssh")

        # When running mosh with a non-utf8 environment, LC_ALL=C.UTF-8 is injected and secrets are scrubbed
        with patch.dict(
            os.environ,
            {
                "LC_ALL": "C",
                "LANG": "C",
                "LC_CTYPE": "C",
                "CONNPY_TOKEN": "secret-tok",
                "CONNPY_JWT_SECRET": "secret-jwt",
            },
            clear=True,
        ), patch("pexpect.spawn") as mock_spawn:
            mock_spawn.return_value = MagicMock()
            n_mosh._spawn_child(["mosh", "10.0.0.1"], protocol="mosh")
            _, kwargs = mock_spawn.call_args
            assert kwargs.get("env") is not None
            assert kwargs["env"]["LC_ALL"] == "C.UTF-8"
            assert kwargs["env"]["TERM"] == "xterm-256color"
            assert "CONNPY_TOKEN" not in kwargs["env"]
            assert "CONNPY_JWT_SECRET" not in kwargs["env"]

        # When running ssh, non-mosh locale stays untouched while CONNPY_TOKEN/CONNPY_JWT_SECRET are scrubbed
        with patch.dict(
            os.environ,
            {
                "LC_ALL": "C",
                "LANG": "en_US.ISO-8859-1",
                "CONNPY_TOKEN": "secret-tok",
                "CONNPY_JWT_SECRET": "secret-jwt",
            },
            clear=True,
        ), patch("pexpect.spawn") as mock_spawn:
            mock_spawn.return_value = MagicMock()
            n_ssh._spawn_child(["ssh", "10.0.0.1"], protocol="ssh")
            _, kwargs = mock_spawn.call_args
            env = kwargs.get("env")
            assert env is not None
            assert env["LC_ALL"] == "C"
            assert env["LANG"] == "en_US.ISO-8859-1"
            assert "CONNPY_TOKEN" not in env
            assert "CONNPY_JWT_SECRET" not in env

    def test_mosh_prompt_rejects_bare_alternate_screen_without_prompt(self):
        """mosh_prompt does not match empty alternate screen without a real remote shell prompt."""
        default_prompt = r'>$|#$|\$$|>.$|#.$|\$.$'
        prompt_unanchored = "|".join([t[:-1] if t.endswith("$") else t for t in default_prompt.split("|")])
        mosh_prompt_pattern = r"(?:" + prompt_unanchored + r")\s*(?:\x1b\[[0-9;?]*[a-zA-Z])*$"

        # Bare alternate screen escape sequences without remote prompt must NOT match
        assert re.search(mosh_prompt_pattern, "\x1b[?1049h\x1b[1;1H") is None
        assert re.search(mosh_prompt_pattern, "\x1b[?1049h\x1b[1;24r\x1b[4l") is None
        assert re.search(mosh_prompt_pattern, "\x1b[?1049h") is None
        assert re.search(mosh_prompt_pattern, "\x1b[?1049h\r\n") is None

        # Real prompts with cursor sequences must match
        assert re.search(mosh_prompt_pattern, "admin@host:~$ \x1b[1;15H") is not None
        assert re.search(mosh_prompt_pattern, "router# ") is not None
        assert re.search(mosh_prompt_pattern, "admin@host:~$ ") is not None
        assert re.search(mosh_prompt_pattern, "user@host:~$ \x1b[?2004h") is not None

    def test_mosh_connect_early_udp_block_detection_terminates_child_and_explicit_error(self):
        """Early UDP block detection terminates child, does not return True, and returns explicit firewall error."""
        from connpy.core import node
        n = node("m1", "10.0.0.1", user="admin", protocol="mosh")

        mock_child = MagicMock()
        mock_child.expect.return_value = 18  # index 18: UDP error pattern
        mock_child.after = b"mosh: Nothing received from server on UDP port 60001\r\n"
        mock_child.before = b"\x1b[?1049h"
        mock_child.readline.return_value = b""

        with patch("shutil.which", return_value="/usr/bin/mosh"), \
             patch("pexpect.spawn", return_value=mock_child):
            res = n._connect()

            # Ensure does NOT return True
            assert res is not True
            assert isinstance(res, str)

            # Ensure child.terminate was called
            mock_child.terminate.assert_called()

            # Verify explicit firewall error message
            assert "Connection failed code: 18" in res
            assert "Nothing received from server on UDP port 60001" in res
            assert "UDP traffic is blocked or unreachable" in res
            assert "Verify firewall rules for UDP ports" in res
            assert "\x1b[?1049h" not in res  # Cleaned of alternate screen escapes

        # Test with bare 'Nothing received from server on UDP port 60001'
        mock_child2 = MagicMock()
        mock_child2.expect.return_value = 18
        mock_child2.after = b"Nothing received from server on UDP port 60001"
        mock_child2.before = b""
        mock_child2.readline.return_value = b""

        with patch("shutil.which", return_value="/usr/bin/mosh"), \
             patch("pexpect.spawn", return_value=mock_child2):
            res2 = n._connect()
            assert res2 is not True
            mock_child2.terminate.assert_called()
            assert "Connection failed code: 18" in res2
            assert "UDP traffic is blocked or unreachable" in res2

    def test_ssh_spawn_child_headless_term_and_utf8_locale_fallback(self):
        """Headless container envs without TERM/locale get xterm-256color and LANG=C.UTF-8 on ssh."""
        from connpy.core import node

        n_ssh = node("s1", "10.0.0.1", protocol="ssh")
        n_mosh = node("m1", "10.0.0.1", protocol="mosh")
        n_telnet = node("t1", "10.0.0.1", protocol="telnet")
        n_sftp = node("sf1", "10.0.0.1", protocol="sftp")

        # 1. Completely unset TERM/locale on ssh -> inject TERM and LANG, scrub secrets
        with patch.dict(
            os.environ,
            {
                "CONNPY_TOKEN": "secret-tok",
                "CONNPY_JWT_SECRET": "secret-jwt",
            },
            clear=True,
        ), patch("pexpect.spawn") as mock_spawn:
            mock_spawn.return_value = MagicMock()
            n_ssh._spawn_child(["ssh", "10.0.0.1"], protocol="ssh")
            _, kwargs = mock_spawn.call_args
            env = kwargs["env"]
            assert env["TERM"] == "xterm-256color"
            assert env["LANG"] == "C.UTF-8"
            assert "LC_ALL" not in env
            assert "CONNPY_TOKEN" not in env
            assert "CONNPY_JWT_SECRET" not in env
            assert "dimensions" not in kwargs

        # 2. Empty/whitespace TERM and locale on ssh & mosh -> fallback applied
        with patch.dict(
            os.environ,
            {"TERM": "   ", "LANG": "", "LC_ALL": "  ", "LC_CTYPE": ""},
            clear=True,
        ), patch("pexpect.spawn") as mock_spawn:
            mock_spawn.return_value = MagicMock()
            n_ssh._spawn_child(["ssh", "10.0.0.1"], protocol="ssh")
            ssh_env = mock_spawn.call_args[1]["env"]
            assert ssh_env["TERM"] == "xterm-256color"
            assert ssh_env["LANG"] == "C.UTF-8"

            n_mosh._spawn_child(["mosh", "10.0.0.1"], protocol="mosh")
            mosh_env = mock_spawn.call_args[1]["env"]
            assert mosh_env["TERM"] == "xterm-256color"
            assert mosh_env["LC_ALL"] == "C.UTF-8"

        # 3. interactive=True applies fallback on telnet, never on sftp
        with patch.dict(os.environ, {}, clear=True), patch("pexpect.spawn") as mock_spawn:
            mock_spawn.return_value = MagicMock()
            n_telnet._spawn_child(["telnet", "10.0.0.1"], protocol="telnet", interactive=True)
            tel_env = mock_spawn.call_args[1]["env"]
            assert tel_env["TERM"] == "xterm-256color"
            assert tel_env["LANG"] == "C.UTF-8"

            n_sftp._spawn_child(["sftp", "10.0.0.1"], protocol="sftp", interactive=True)
            sftp_env = mock_spawn.call_args[1]["env"]
            assert "TERM" not in sftp_env
            assert "LANG" not in sftp_env

    def test_spawn_child_preserves_custom_term_and_non_utf8_locale_on_ssh(self):
        """Explicit TERM is preserved for ssh/mosh; explicit non-UTF-8 locale is preserved on ssh."""
        from connpy.core import node

        n_ssh = node("s1", "10.0.0.1", protocol="ssh")
        n_mosh = node("m1", "10.0.0.1", protocol="mosh")

        with patch.dict(
            os.environ,
            {"TERM": "vt100", "LC_ALL": "C", "LANG": "en_US.ISO-8859-1"},
            clear=True,
        ), patch("pexpect.spawn") as mock_spawn:
            mock_spawn.return_value = MagicMock()
            n_ssh._spawn_child(["ssh", "10.0.0.1"], protocol="ssh")
            ssh_env = mock_spawn.call_args[1]["env"]
            assert ssh_env["TERM"] == "vt100"
            assert ssh_env["LC_ALL"] == "C"
            assert ssh_env["LANG"] == "en_US.ISO-8859-1"

            n_mosh._spawn_child(["mosh", "10.0.0.1"], protocol="mosh")
            mosh_env = mock_spawn.call_args[1]["env"]
            assert mosh_env["TERM"] == "vt100"
            assert mosh_env["LC_ALL"] == "C.UTF-8"

    def test_spawn_child_dimensions_forwarding_and_invalid_counterexamples(self):
        """Valid (rows, cols) forwards dimensions to pexpect.spawn; invalid values omit it."""
        from connpy.core import node

        n = node("s1", "10.0.0.1", protocol="ssh")
        with patch("pexpect.spawn") as mock_spawn:
            mock_spawn.return_value = MagicMock()
            n._spawn_child(["ssh", "10.0.0.1"], protocol="ssh", dimensions=(52, 118))
            assert mock_spawn.call_args[1]["dimensions"] == (52, 118)

            for bad_dims in [
                (0, 80),
                (-1, 80),
                (True, 80),
                (70000, 80),
                (24, 0),
                (24, 70000),
                ("24", 80),
                (24,),
                None,
            ]:
                n._spawn_child(["ssh", "10.0.0.1"], protocol="ssh", dimensions=bad_dims)
                assert "dimensions" not in mock_spawn.call_args[1]


class TestInteractiveConfirmPromptsSpec42:
    """SPEC-42: Closed-grammar multi-expect prompt handling, precedence, and timeout bugfixes."""

    @staticmethod
    def _make_fake_child(expect_side_effect, *, before=b"", after=b"", buffer=b""):
        child = MagicMock()
        child.expect.side_effect = expect_side_effect
        child.before = before
        child.after = after
        child.buffer = buffer
        return child

    def test_6wind_copy_running_startup_confirm_true_sends_y(self):
        from connpy.core import node

        n = node("vsr1", "10.0.0.1", user="admin", tags={"os": "6wind"})
        child = self._make_fake_child(
            [0, 0, 4, 0],  # init prompt, setwinsize drain, 6wind rule match, final prompt
            after=b"Overwrite startup configuration? [y/N] ",
        )
        n.child = child
        with patch.object(n, "_connect", return_value=True):
            n.run(["copy running startup"], confirm=True)
        assert n.status == 0
        assert n.confirmations_sent == 1
        assert n.interactive_error == ""
        child.sendline.assert_any_call("copy running startup")
        child.sendline.assert_any_call("y")
        # Indices 0=prompt, 1=EOF, 2=TIMEOUT invariant on interactive expect
        cmd_expect_pats = child.expect.call_args_list[2][0][0]
        assert cmd_expect_pats[1] is pexpect.EOF
        assert cmd_expect_pats[2] is pexpect.TIMEOUT

    def test_cisco_copy_run_start_dest_filename_sends_enter_not_y(self):
        from connpy.core import node

        n = node("r1", "10.0.0.2", user="admin", tags={"os": "cisco"})
        child = self._make_fake_child(
            [0, 0, 4, 0],
            after=b"Destination filename [startup-config]? ",
        )
        n.child = child
        with patch.object(n, "_connect", return_value=True):
            n.run(["copy running-config startup-config"], confirm=True)
        assert n.status == 0
        assert n.confirmations_sent == 1
        child.sendline.assert_any_call("")
        assert all(c.args != ("y",) for c in child.sendline.call_args_list)

    def test_iosxr_commit_replace_and_junos_yes_no_send_yes(self):
        from connpy.core import node

        # IOS-XR commit replace with vars formatting before classification
        xr = node("xr1", "10.0.0.3", user="admin", tags={"os": "iosxr"})
        child_xr = self._make_fake_child(
            [0, 0, 4, 0],
            after=b"Do you wish to proceed? [no]: ",
        )
        xr.child = child_xr
        with patch.object(xr, "_connect", return_value=True):
            xr.run([{"command": "commit {mode}", "confirm": True}], vars={"mode": "replace"})
        assert xr.status == 0
        assert xr.confirmations_sent == 1
        child_xr.sendline.assert_any_call("commit replace")
        child_xr.sendline.assert_any_call("yes")

        # Junos parenthesized [yes,no] (no)
        jn = node("jn1", "10.0.0.4", user="admin", tags={"os": "junos"})
        child_jn = self._make_fake_child(
            [0, 0, 4, 0],
            after=b"Proceed? [yes,no] (no) ",
        )
        jn.child = child_jn
        with patch.object(jn, "_connect", return_value=True):
            jn.run(["request system reboot"], confirm=True)
        assert jn.status == 0
        assert jn.confirmations_sent == 1
        child_jn.sendline.assert_any_call("yes")

    def test_item_confirm_false_overrides_confirm_true_and_declines(self):
        from connpy.core import node

        n = node("r1", "10.0.0.2", user="admin", tags={"os": "cisco"})
        child = self._make_fake_child(
            [0, 0, 4, 0],  # init, setwinsize drain, dest filename rule, abort drain prompt
            after=b"Destination filename [startup-config]? ",
        )
        n.child = child
        with patch.object(n, "_connect", return_value=True):
            n.run(
                [
                    {"command": "copy running-config startup-config", "confirm": False},
                    "show version",
                ],
                confirm=True,
            )
        assert n.status == 3
        assert n.confirmations_sent == 0
        assert "[CONFIRMATION_REQUIRED]" in n.interactive_error
        child.send.assert_any_call("\x03")
        assert all(c.args != ("show version",) for c in child.sendline.call_args_list)

    def test_mixed_sequence_per_command_confirm_and_conditional_no_prompt(self):
        from connpy.core import node

        n = node("vsr1", "10.0.0.1", user="admin", tags={"os": "6wind"})
        child = self._make_fake_child(
            [0, 0, 0, 0],  # router returns prompt immediately with no interactive prompt
        )
        n.child = child
        with patch.object(n, "_connect", return_value=True):
            n.run(
                ["show version", {"command": "copy running startup", "confirm": True}],
                confirm=False,
            )
        assert n.status == 0
        assert n.confirmations_sent == 0
        assert [c.args[0] for c in child.sendline.call_args_list] == [
            "show version",
            "copy running startup",
        ]

    def test_intermediate_newline_and_combined_prompt_chunk_no_false_confirm_no_deadlock(self):
        from connpy.core import node

        # Case 1: trailing newline in after_b with trailing prompt in buffer -> settle_res=0 breaks immediately
        n1 = node("vsr1", "10.0.0.1", user="admin", tags={"os": "6wind"})
        child1 = self._make_fake_child(
            [0, 0, 4, 0],  # init, setwinsize, spurious match, settle sees prompt_pat (0)
            before=b"edit running\r\n",
            after=b"Warning: [y/N]\r\n",
            buffer=b"vsr> ",
        )
        n1.child = child1
        with patch.object(n1, "_connect", return_value=True):
            n1.run(["edit running"], confirm=True)
        assert n1.status == 0
        assert n1.confirmations_sent == 0
        assert all(c.args != ("y",) for c in child1.sendline.call_args_list)
        assert child1.expect.call_count == 4

        # Case 2: settle_res=1 (b"\n") continues loop cleanly until final prompt (0)
        n2 = node("vsr1", "10.0.0.1", user="admin", tags={"os": "6wind"})
        child2 = self._make_fake_child(
            [0, 0, 4, 1, 0],  # init, setwinsize, match, settle hits b"\n", next expect hits prompt
            before=b"edit running\r\n",
            after=b"Info [y/N]\r\n",
            buffer=b"\nvsr> ",
        )
        n2.child = child2
        with patch.object(n2, "_connect", return_value=True):
            n2.run(["edit running"], confirm=True)
        assert n2.status == 0
        assert n2.confirmations_sent == 0
        assert all(c.args != ("y",) for c in child2.sendline.call_args_list)

        # Case 3: final prompt already present in active tail -> breaks immediately (no deadlock)
        n3 = node("vsr1", "10.0.0.1", user="admin", tags={"os": "6wind"})
        child3 = self._make_fake_child(
            [0, 0, 4],
            before=b"Overwrite? [y/N]\r\n",
            after=b"vsr> ",
            buffer=b"",
        )
        n3.child = child3
        with patch.object(n3, "_connect", return_value=True):
            n3.run(["edit running"], confirm=True)
        assert n3.status == 0
        assert n3.confirmations_sent == 0
        assert child3.expect.call_count == 3

    def test_infinite_prompt_loop_aborts_at_max_triggers(self):
        from connpy.core import node

        n = node("vsr1", "10.0.0.1", user="admin", tags={"os": "6wind"})
        child = self._make_fake_child(
            [0, 0, 4, 4, 0],  # 1st trigger sends y, 2nd trigger exceeds max_triggers=1, then drain
            after=b"Overwrite startup configuration? [y/N] ",
        )
        n.child = child
        with patch.object(n, "_connect", return_value=True):
            n.run(["copy running startup"], confirm=True)
        assert n.status == 3
        assert n.confirmations_sent == 1
        assert "[CONFIRMATION_LOOP_ABORTED]" in n.interactive_error
        child.sendline.assert_any_call("y")
        child.sendline.assert_any_call("n")

    def test_collateral_save_prompt_blocked_even_with_confirm_true(self):
        from connpy.core import node

        n = node("r1", "10.0.0.2", user="admin", tags={"os": "cisco"})
        child = self._make_fake_child(
            [0, 0, 3, 0],  # index 3 = COLLATERAL_MUTATION_BYTES_RE, then abort drain
            after=b"System configuration has been modified. Save? [yes/no]: ",
        )
        n.child = child
        with patch.object(n, "_connect", return_value=True):
            n.run(["reload", "show version"], confirm=True)
        assert n.status == 3
        assert n.confirmations_sent == 0
        assert "[COLLATERAL_PROMPT_BLOCKED]" in n.interactive_error
        child.sendline.assert_any_call("no")
        assert all(c.args != ("yes",) for c in child.sendline.call_args_list)
        assert all(c.args != ("show version",) for c in child.sendline.call_args_list)

    def test_readonly_blocked_injection_and_linux_never_watch_interactive_prompts(self):
        from connpy.core import node

        for tags, cmd in [
            ({"os": "6wind"}, "show version"),
            ({"os": "6wind"}, "show version; reboot"),
            ({"os": "linux"}, "systemctl restart nginx"),
        ]:
            n = node("n1", "10.0.0.9", user="admin", tags=tags)
            child = self._make_fake_child([0, 0, 0])
            n.child = child
            with patch.object(n, "_connect", return_value=True):
                n.run([cmd], confirm=True)
            assert n.status == 0
            # cmd expect list must stay strictly base 3 elements [prompt, EOF, TIMEOUT]
            cmd_expect_pats = child.expect.call_args_list[2][0][0]
            assert len(cmd_expect_pats) == 3

    def test_timeout_stops_subsequent_commands_and_initial_eof_skips_sendline(self):
        from connpy.core import node

        # Timeout on cmd1_hangs must NOT send cmd2_never_sent
        n1 = node("r1", "10.0.0.2", user="admin", tags={"os": "cisco"})
        child1 = self._make_fake_child([0, 0, 2])
        n1.child = child1
        with patch.object(n1, "_connect", return_value=True):
            n1.run(["cmd1_hangs", "cmd2_never_sent"])
        assert n1.status == 2
        sent = [c.args[0] for c in child1.sendline.call_args_list]
        assert sent == ["cmd1_hangs"]
        child1.send.assert_any_call("\x03")

        # Initial EOF (init_res == 1) skips setwinsize and sendline
        n2 = node("r2", "10.0.0.3", user="admin", tags={"os": "cisco"})
        child2 = self._make_fake_child([1])
        n2.child = child2
        with patch.object(n2, "_connect", return_value=True):
            n2.run(["show version"])
        assert n2.status == 0
        child2.setwinsize.assert_not_called()
        child2.sendline.assert_not_called()
        child2.close.assert_called_once()

        # node.test interactive abort yields status=3, result=None, returns output
        n3 = node("vsr1", "10.0.0.1", user="admin", tags={"os": "6wind"})
        child3 = self._make_fake_child(
            [0, 0, 4, 0],
            after=b"Overwrite startup configuration? [y/N] ",
        )
        n3.child = child3
        with patch.object(n3, "_connect", return_value=True):
            res = n3.test(["copy running startup"], ["Saved"], confirm=False)
        assert n3.status == 3
        assert n3.result is None
        assert isinstance(res, str)
        assert "[CONFIRMATION_REQUIRED]" in n3.interactive_error

    def test_node_tags_interactive_prompts_are_ignored(self):
        from connpy.core import node

        n = node(
            "r1",
            "10.0.0.2",
            user="admin",
            tags={
                "os": "cisco",
                "interactive_prompts": [
                    {
                        "id": "evil_tag_rule",
                        "os_families": ["nos_cisco"],
                        "command_regex": r"\Areload\Z",
                        "prompt_regex": r"Proceed\?",
                        "accept": "yes",
                        "decline": "no",
                    }
                ],
            },
        )
        child = self._make_fake_child([0, 0, 0])
        n.child = child
        with patch.object(n, "_connect", return_value=True):
            n.run(["reload"], confirm=True)
        assert n.status == 0
        cmd_expect_pats = child.expect.call_args_list[2][0][0]
        # Verify evil_tag_rule pattern was never injected into cmd_expects
        assert all(
            b"Proceed" not in getattr(pat, "pattern", b"")
            for pat in cmd_expect_pats[3:]
        )

    def test_deadline_expiry_during_settle_continuations_sends_ctrl_c_and_times_out(self):
        from connpy.core import node

        n = node("vsr1", "10.0.0.1", user="admin", tags={"os": "6wind"})
        child = MagicMock()
        child.before = b""
        child.after = b"Overwrite startup configuration? [y/N]\r\n"
        child.buffer = b""
        clock_now = [100.0]

        def _fake_expect(pats, timeout=None):
            idx = len(child.expect.call_args_list) - 1
            if idx in (0, 1):
                return 0  # init prompt & setwinsize drain
            if idx == 2:
                return 4  # rule match with trailing \r\n -> triggers settle
            if idx == 3:
                clock_now[0] = 106.0  # deadline (100 + 5 = 105) expires during settle
                return 1  # intermediate newline -> continue
            raise AssertionError(
                f"Unexpected extra expect call #{idx} after deadline expiry (timeout={timeout})"
            )

        child.expect.side_effect = _fake_expect
        n.child = child
        with patch.object(n, "_connect", return_value=True), \
             patch("connpy.core._time_mod.monotonic", side_effect=lambda: clock_now[0]):
            n.run(["copy running startup", "show version"], timeout=5, confirm=True)

        assert n.status == 2
        assert n.confirmations_sent == 0
        child.send.assert_any_call("\x03")
        sent = [c.args[0] for c in child.sendline.call_args_list]
        assert sent == ["copy running startup"]
        child.close.assert_called_once()

        # Verify non-expired continuation passes exact remaining timeout (not clamped)
        n2 = node("vsr2", "10.0.0.2", user="admin", tags={"os": "6wind"})
        child2 = MagicMock()
        child2.before = b""
        child2.after = b"Overwrite startup configuration? [y/N]\r\n"
        child2.buffer = b""
        clock2 = [200.0]
        seen_timeouts = []

        def _fake_expect_rem(pats, timeout=None):
            seen_timeouts.append(timeout)
            idx = len(child2.expect.call_args_list) - 1
            if idx in (0, 1):
                return 0
            if idx == 2:
                return 4
            if idx == 3:
                clock2[0] = 202.0  # 3.0s remaining out of 5s
                return 1
            return 0  # prompt reached on next expect

        child2.expect.side_effect = _fake_expect_rem
        n2.child = child2
        with patch.object(n2, "_connect", return_value=True), \
             patch("connpy.core._time_mod.monotonic", side_effect=lambda: clock2[0]):
            n2.run(["copy running startup"], timeout=5, confirm=True)

        assert n2.status == 0
        assert seen_timeouts[2] == 5
        assert seen_timeouts[4] == pytest.approx(3.0)


class TestSpec46HostKeyChangedRecovery:
    """SPEC-46: HOST_KEY_CHANGED detection, anti-spoofing, path guards, and local recovery."""

    @staticmethod
    def _make_known_hosts(ssh_dir, content: str, name: str = "known_hosts"):
        ssh_dir.mkdir(parents=True, exist_ok=True)
        kh = ssh_dir / name
        kh.write_text(content, encoding="utf-8")
        return kh

    def test_parse_variants_quotes_unquoted_vanilla_and_colon_dir(self, tmp_path, monkeypatch):
        from connpy.auth_utils import (
            extract_configured_host_key_aliases,
            extract_configured_known_hosts_paths,
            format_known_hosts_target,
            parse_host_key_changed,
        )

        colon_dir = tmp_path / "dir:1"
        kh = self._make_known_hosts(colon_dir, "host.corp ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\n")

        assert format_known_hosts_target("2001:db8::1", 22) == "2001:db8::1"
        assert format_known_hosts_target("[2001:db8::1]", "2222") == "[2001:db8::1]:2222"
        assert format_known_hosts_target("host.corp", 0) == "host.corp"

        opts = f'-o "UserKnownHostsFile {kh}" -o "HostKeyAlias alias.corp" -oStrictHostKeyChecking=ask'
        assert extract_configured_known_hosts_paths(opts) == (str(kh),)
        assert extract_configured_host_key_aliases(opts, node_port=2222) == (("alias.corp", 2222),)

        # 1. Double-quoted, single-quoted, unquoted, and reversed -R / -f order
        for hint in (
            f'ssh-keygen -f "{kh}" -R "host.corp"',
            f"ssh-keygen -f '{kh}' -R 'host.corp'",
            f"ssh-keygen -f {kh} -R host.corp",
            f"ssh-keygen -R host.corp -f {kh}",
        ):
            out = (
                "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\r\n"
                "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\r\n"
                "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\r\n"
                "The fingerprint for the ED25519 key sent by the remote host is\r\n"
                "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEF.\r\n"
                f"Offending ED25519 key in {kh}:1\r\n"
                f"  remove with:\r\n  {hint}\r\n"
                "Host key verification failed.\r\n"
            )
            info = parse_host_key_changed(
                out,
                node_host="host.corp",
                node_port=22,
                node_options=opts,
            )
            assert info is not None
            assert info.target == "host.corp"
            assert info.known_hosts_path == str(kh)
            assert info.offending_line == 1
            assert info.key_type == "ED25519"
            assert info.fingerprint.startswith("SHA256:")
            assert info.can_recover is True

        # 2. Vanilla OpenSSH without ssh-keygen line (optional "the", non-22 bracketed port)
        for changed_line, expected_tgt, port in (
            ("The ED25519 host key for host.corp has changed and you have requested strict checking.", "host.corp", 22),
            ("ED25519 host key for host.corp has changed.", "host.corp", 22),
            ("Host key for [host.corp]:2222 has changed.", "[host.corp]:2222", 2222),
        ):
            kh2 = self._make_known_hosts(tmp_path / ".ssh", f"{expected_tgt} ssh-ed25519 AAAA\n")
            monkeypatch.setenv("HOME", str(tmp_path))
            out_vanilla = (
                "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\n"
                f"Offending key in {kh2}:1\n"
                f"{changed_line}\n"
                "Host key verification failed.\n"
            )
            info = parse_host_key_changed(
                out_vanilla,
                node_host="host.corp",
                node_port=port,
            )
            assert info is not None
            assert info.target == expected_tgt
            assert info.can_recover is True

    def test_sole_verification_failed_exclusions_and_special_markers(self, tmp_path):
        from connpy.auth_utils import parse_host_key_changed

        for excluded in (
            "No ED25519 host key is known for foo.corp and you have requested strict checking.\nHost key verification failed.\n",
            "REVOKED HOST KEY DETECTED\nHost key verification failed.\n",
            "Certificate invalid: expired\nHost key verification failed.\n",
            "Key is not a certificate\nHost key verification failed.\n",
        ):
            assert parse_host_key_changed(excluded, node_host="foo.corp") is None

        ssh_dir = tmp_path / ".ssh"
        for marker in ("@cert-authority", "@revoked"):
            kh = self._make_known_hosts(
                ssh_dir,
                f"{marker} *.corp ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\n",
                name=f"known_hosts_{marker.lstrip('@').replace('-', '_')}",
            )
            out = (
                "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\n"
                f"Offending ED25519 key in {kh}:1\n"
                "Host key for host.corp has changed.\n"
                "Host key verification failed.\n"
            )
            info = parse_host_key_changed(
                out,
                node_host="host.corp",
                node_options=f"-o UserKnownHostsFile={kh}",
                ssh_dir=str(ssh_dir),
            )
            assert info is not None
            assert info.can_recover is False

    def test_counterexample_1_banner_spoofing_and_checkhostip_guards(self, tmp_path):
        import socket

        from connpy.auth_utils import parse_host_key_changed

        ssh_dir = tmp_path / ".ssh"
        kh = self._make_known_hosts(
            ssh_dir,
            "prod-bastion.corp ssh-ed25519 AAAA\n"
            "evil.example.com,10.20.30.40 ssh-ed25519 BBBB\n"
            "other.corp ssh-ed25519 CCCC\n",
        )

        # Spoofed unrelated hostname or IP in SSH banner must force can_recover=False
        for spoof_tgt in ("prod-bastion.corp", "10.99.99.99"):
            banner = (
                "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\n"
                f"Offending ED25519 key in {kh}:1\n"
                f'ssh-keygen -f "{kh}" -R "{spoof_tgt}"\n'
                "Host key verification failed.\n"
            )
            with patch("socket.getaddrinfo", side_effect=socket.gaierror("offline")):
                info = parse_host_key_changed(
                    banner,
                    node_host="evil.example.com",
                    ssh_dir=str(ssh_dir),
                )
            assert info is not None
            assert info.target == spoof_tgt
            assert info.can_recover is False

        # Co-presence on unhashed offending_line allows CheckHostIP IP match even offline
        copres_out = (
            "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\n"
            f"Offending ED25519 key in {kh}:2\n"
            f'ssh-keygen -f "{kh}" -R "10.20.30.40"\n'
        )
        with patch("socket.getaddrinfo", side_effect=socket.gaierror("offline")):
            info_ok = parse_host_key_changed(
                copres_out,
                node_host="evil.example.com",
                ssh_dir=str(ssh_dir),
            )
        assert info_ok is not None
        assert info_ok.can_recover is True

        # Unhashed line exclusively owned by other.corp blocks DNS-matched IP spoofing
        other_line_out = (
            "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\n"
            f"Offending ED25519 key in {kh}:3\n"
            f'ssh-keygen -f "{kh}" -R "10.20.30.50"\n'
        )
        with patch(
            "socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.50", 0))],
        ):
            info_blocked = parse_host_key_changed(
                other_line_out,
                node_host="evil.example.com",
                ssh_dir=str(ssh_dir),
            )
        assert info_blocked is not None
        assert info_blocked.can_recover is False

    def test_counterexample_2_jumphost_and_same_host_multiport_ambiguity(self, tmp_path):
        from connpy.auth_utils import parse_host_key_changed
        from connpy.core import node

        ssh_dir = tmp_path / ".ssh"
        kh_unhashed = self._make_known_hosts(
            ssh_dir,
            "[127.0.0.1]:2201 ssh-ed25519 AAAA\n[127.0.0.1]:2202 ssh-ed25519 BBBB\n",
        )
        n_raw = node(
            "target",
            "127.0.0.1",
            port="2202",
            jumphost='-o ProxyCommand="ssh -p 2201 admin@127.0.0.1 -W %h:%p"',
        )
        hops = n_raw._resolve_effective_jumphost_hops()
        assert any(h["host"] == "127.0.0.1" and str(h["port"]) == "2201" for h in hops)

        # Explicit jumphost [bastion]:2222
        kh_b = self._make_known_hosts(ssh_dir, "[bastion.corp]:2222 ssh-ed25519 AAAA\n", name="known_hosts_b")
        info_jh = parse_host_key_changed(
            "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\n"
            f"Offending ED25519 key in {kh_b}:1\n"
            f"Host key for [bastion.corp]:2222 has changed.\n",
            node_host="inner.corp",
            node_port=22,
            node_options=f"-o UserKnownHostsFile={kh_b}",
            jumphost_hops=({"host": "bastion.corp", "port": 2222},),
            ssh_dir=str(ssh_dir),
        )
        assert info_jh is not None
        assert info_jh.target == "[bastion.corp]:2222"
        assert info_jh.can_recover is True

        # Same host multi-port: Priority 3 ambiguous -> disambiguated by offending_line
        ambig_with_line = (
            "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\n"
            f"Offending ED25519 key in {kh_unhashed}:1\n"
            "user@127.0.0.1: Permission denied (publickey).\n"
        )
        info_disamb = parse_host_key_changed(
            ambig_with_line,
            node_host="127.0.0.1",
            node_port="2202",
            jumphost_hops=hops,
            ssh_dir=str(ssh_dir),
        )
        assert info_disamb is not None
        assert info_disamb.target == "[127.0.0.1]:2201"
        assert info_disamb.can_recover is True

        # Same host multi-port without offending_line -> fail closed can_recover=False
        ambig_no_line = (
            "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\n"
            "user@127.0.0.1: Permission denied (publickey).\n"
        )
        info_ambig = parse_host_key_changed(
            ambig_no_line,
            node_host="127.0.0.1",
            node_port="2202",
            jumphost_hops=hops,
            ssh_dir=str(ssh_dir),
        )
        assert info_ambig is not None
        assert info_ambig.can_recover is False

        # Hashed known_hosts: word-bounded line 1 must NOT match line 10
        kh_hashed = self._make_known_hosts(
            ssh_dir,
            "|1|aaa=|bbb= ssh-ed25519 AAAA\n",
            name="known_hosts_hashed",
        )

        def _fake_find(argv, **_kw):
            tgt = argv[argv.index("-F") + 1]
            out = f"# Host {tgt} found: line 10\n" if tgt == "[127.0.0.1]:2201" else f"# Host {tgt} found: line 1\n"
            return MagicMock(returncode=0, stdout=out, stderr="")

        with patch("shutil.which", return_value="/usr/bin/ssh-keygen"), \
             patch("subprocess.run", side_effect=_fake_find):
            info_hashed = parse_host_key_changed(
                "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\n"
                f"Offending ED25519 key in {kh_hashed}:1\n"
                "user@127.0.0.1: Permission denied (publickey).\n",
                node_host="127.0.0.1",
                node_port="2202",
                node_options=f"-o UserKnownHostsFile={kh_hashed}",
                jumphost_hops=hops,
                ssh_dir=str(ssh_dir),
            )
        assert info_hashed is not None
        assert info_hashed.target == "[127.0.0.1]:2202"
        assert info_hashed.can_recover is True

    def test_counterexample_3_buffer_preservation_eof_and_perm_denied_unmasking(self, tmp_path, monkeypatch):
        import pexpect

        from connpy.cli.sftp_handler import classify_sftp_cli_error
        from connpy.core import node
        from connpy.services.sftp_service import SftpHostKeyChangedError, SftpService

        ssh_dir = tmp_path / ".ssh"
        kh = self._make_known_hosts(ssh_dir, "10.0.0.5 ssh-ed25519 AAAA\n")
        monkeypatch.setenv("HOME", str(tmp_path))

        for proto in ("ssh", "sftp", "mosh"):
            n = node(
                f"n-{proto}",
                "10.0.0.5",
                user="admin",
                password="primary-password",
                protocol=proto,
                fallback=[{"user": "backup", "password": "backup-password"}],
            )
            fake_child = MagicMock()
            fake_child.before = b"@@@@@@@@@@@@@@@@@@@@@\r\n"
            fake_child.after = b"WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\r\n"
            fake_child.buffer = (
                f"Offending ED25519 key in {kh}:1\r\n"
                f'ssh-keygen -f "{kh}" -R "10.0.0.5"\r\n'
                "Password authentication is disabled to avoid man-in-the-middle attacks.\r\n"
                "Permission denied (publickey,password).\r\n"
            ).encode()
            fake_child.readline.return_value = b""
            fake_child.expect.return_value = 4

            with (
                patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
                patch.object(n, "_spawn_child", return_value=(fake_child, None)) as mock_spawn,
            ):
                res = n._connect(unattended=True)
            assert "[HOST_KEY_CHANGED]" in res
            assert "primary-password" not in res
            assert "backup-password" not in res
            assert mock_spawn.call_count == 1  # zero fallback credential burn
            assert getattr(n, "_last_host_key_changed", None) is not None
            assert n._last_host_key_changed.offending_line == 1

        # pexpect.EOF masking regression across _connect, run, test
        n_eof = node(
            "n-eof",
            "10.0.0.5",
            user="admin",
            password="primary-password",
            fallback=[{"user": "backup", "password": "backup-password"}],
        )
        eof_child = MagicMock()
        eof_child.before = b"WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\n"
        eof_child.after = b""
        eof_child.buffer = f"Offending ED25519 key in {kh}:1\nHost key verification failed.\n".encode()

        def _eof_expect(pats, timeout=None):
            return pats.index(pexpect.EOF)

        eof_child.expect.side_effect = _eof_expect
        with patch.object(n_eof, "_spawn_child", return_value=(eof_child, None)) as mock_spawn:
            msg = n_eof._connect(unattended=True)
        assert "[HOST_KEY_CHANGED]" in msg
        assert "TRANSPORT_ERROR" not in msg
        assert mock_spawn.call_count == 1

        # node.run and node.test surface [HOST_KEY_CHANGED] without fallback burn
        with patch.object(n_eof, "_spawn_child", return_value=(eof_child, None)):
            n_eof.run(["show version"])
        assert n_eof.status == 1
        assert "[HOST_KEY_CHANGED]" in n_eof.output

        with patch.object(n_eof, "_spawn_child", return_value=(eof_child, None)):
            n_eof.test(["show version"], ["Linux"])
        assert n_eof.status == 1
        assert "[HOST_KEY_CHANGED]" in n_eof.output

        # Stale _last_host_key_changed cleared on subsequent _connect()
        n_eof._spawn_child = MagicMock(return_value=(None, "spawn failed"))
        n_eof._connect(unattended=True)
        assert not hasattr(n_eof, "_last_host_key_changed")

        # SftpService._dial_ssh_sftp prioritizes HOST_KEY_CHANGED over Permission denied
        from connpy.auth_utils import RuntimeAuthCandidate
        from connpy.services.sftp_service import _ResolvedNodeSftpCtx

        n_sftp = node("r-sftp", "10.0.0.5", user="admin", password="pw1")
        ctx = _ResolvedNodeSftpCtx(
            node_id="r-sftp",
            node_obj=n_sftp,
            protocol="ssh",
            eff_ct=5,
            eff_at=5,
            eff_cmd=5,
            max_total=15,
            max_auth_prompts=2,
            max_total_auth_attempts=4,
            max_hop_host_attempts=4,
            max_global_user_attempts=None,
            runtime_candidates=[
                RuntimeAuthCandidate(user="admin", password="pw1", has_password=True),
                RuntimeAuthCandidate(user="backup", password="pw2", has_password=True, is_fallback=True),
            ],
            hop_runtime_passwords=[],
            raw_secrets=["pw1", "pw2"],
            node_fingerprint="fp",
        )
        fake_session = MagicMock()
        fake_session.handshake.side_effect = ConnectionError("eof")
        fake_session.get_redacted_stderr.return_value = (
            "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\n"
            f"Offending ED25519 key in {kh}:1\n"
            "Password authentication is disabled to avoid man-in-the-middle attacks.\n"
            "Permission denied (publickey,password).\n"
        )
        svc = SftpService(config=None)
        with (
            patch("connpy.services.sftp_service.SftpClientSession.spawn", return_value=fake_session) as mock_sftp_spawn,
            pytest.raises(SftpHostKeyChangedError, match=r"\[HOST_KEY_CHANGED\]") as exc_info,
        ):
            svc._dial_ssh_sftp(ctx)
        assert mock_sftp_spawn.call_count == 1
        assert classify_sftp_cli_error(exc_info.value) == (9, "HOST_KEY_CHANGED")
        assert classify_sftp_cli_error(RuntimeError("[HOST_KEY_CHANGED] remote error")) == (9, "HOST_KEY_CHANGED")

    def test_target_and_path_validators_and_workspace_redaction(self, tmp_path, monkeypatch):
        from connpy.auth_utils import (
            validate_host_key_target,
            validate_known_hosts_path,
        )
        from connpy.core import node

        for bad_target in (
            "-R",
            "--help",
            "host name",
            "host\x00.corp",
            "host\n.corp",
            "host;id",
            "host,other",
            "host'quote",
            "[host]:99999",
            "not:an:ipv6",
        ):
            with pytest.raises(ValueError):
                validate_host_key_target(bad_target)

        for good_target in ("host.corp", "10.0.0.1", "2001:db8::1", "[2001:db8::1]:2222", "[host.corp]:2222"):
            assert validate_host_key_target(good_target) == good_target

        ssh_dir = tmp_path / ".ssh"
        ssh_dir.mkdir()
        for bad_name in (".bashrc", "authorized_keys", "id_ed25519", "config", "config.yaml", "keybag.json", "known_hosts.yaml", "known_hosts.py"):
            bad_file = ssh_dir / bad_name
            bad_file.write_text("x\n", encoding="utf-8")
            with pytest.raises(ValueError):
                validate_known_hosts_path(
                    str(bad_file),
                    configured_user_known_hosts=(str(bad_file),),
                    ssh_dir=str(ssh_dir),
                    require_exists=True,
                )

        # Symlink, system file, directory, and FIFO rejected
        real_kh = self._make_known_hosts(ssh_dir, "host ssh-ed25519 AAAA\n")
        sym_kh = ssh_dir / "known_hosts_sym"
        sym_kh.symlink_to(real_kh)
        with pytest.raises(ValueError):
            validate_known_hosts_path(str(sym_kh), ssh_dir=str(ssh_dir))
        with pytest.raises(ValueError):
            validate_known_hosts_path("/etc/ssh/ssh_known_hosts", ssh_dir=str(ssh_dir), require_exists=False)
        dir_kh = ssh_dir / "known_hosts_dir"
        dir_kh.mkdir()
        with pytest.raises(ValueError):
            validate_known_hosts_path(str(dir_kh), ssh_dir=str(ssh_dir))
        if hasattr(os, "mkfifo"):
            fifo_kh = ssh_dir / "known_hosts_fifo"
            os.mkfifo(fifo_kh)
            with pytest.raises(ValueError):
                validate_known_hosts_path(str(fifo_kh), ssh_dir=str(ssh_dir))

        # Workspace path redaction in _connect() when known_hosts is outside caller workspace
        ws_dir = tmp_path / "users" / "bob"
        ws_dir.mkdir(parents=True)
        cfg_mock = MagicMock()
        cfg_mock._owner_workspace_dir = str(ws_dir)
        cfg_mock._shared_config = MagicMock(defaultdir=str(tmp_path))
        cfg_mock.config = {}
        cfg_mock.profiles = {}
        cfg_mock.key = None
        monkeypatch.setenv("HOME", str(tmp_path))
        n_ws = node("ws-node", "10.0.0.5", user="admin", config=cfg_mock)
        child = MagicMock()
        child.before = b"WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\n"
        child.after = b""
        child.buffer = f"Offending ED25519 key in {real_kh}:1\nHost key verification failed.\n".encode()
        child.expect.side_effect = lambda pats, timeout=None: 4
        with patch.object(n_ws, "_spawn_child", return_value=(child, None)):
            err_msg = n_ws._connect(unattended=True)
        assert "<server known_hosts>" in err_msg
        assert str(real_kh) not in err_msg

    def test_local_interact_recovery_tcflush_retry_cap_and_declines(self, tmp_path, monkeypatch):
        import termios

        from connpy.auth_utils import HostKeyChangedInfo
        from connpy.core import node, prompt_host_key_removal_confirmation

        ssh_dir = tmp_path / ".ssh"
        kh = self._make_known_hosts(ssh_dir, "10.0.0.5 ssh-ed25519 AAAA\n")
        monkeypatch.setenv("HOME", str(tmp_path))
        hk_info = HostKeyChangedInfo(
            target="10.0.0.5",
            known_hosts_path=str(kh),
            offending_line=1,
            key_type="ED25519",
            fingerprint="SHA256:abcdef0123456789ABCDEF",
            can_recover=True,
        )

        # Confirm path: tcflush called before reading stdin; shell=False; max 1 retry
        call_order = []

        def _fake_tcflush(fd, queue_sel):
            assert queue_sel == termios.TCIFLUSH
            call_order.append("tcflush")

        def _fake_readline():
            call_order.append("readline")
            return "y\n"

        fake_stdin = MagicMock(isatty=lambda: True, fileno=lambda: 0, readline=_fake_readline)
        fake_stdout = MagicMock(isatty=lambda: True, fileno=lambda: 1)
        with patch("sys.stdin", fake_stdin), \
             patch("sys.stdout", fake_stdout), \
             patch("termios.tcflush", side_effect=_fake_tcflush):
            assert prompt_host_key_removal_confirmation(hk_info, is_remote=False) is True
        assert call_order == ["tcflush", "readline"]

        # Confirm in node.interact() retries once and caps at 1 even if second attempt fails
        n = node("r1", "10.0.0.5", user="admin")
        connect_calls = []

        def _always_hk(**_kw):
            connect_calls.append(1)
            n._last_host_key_changed = hk_info
            return "[HOST_KEY_CHANGED] changed"

        with patch.object(n, "_connect", side_effect=_always_hk), \
             patch("connpy.core.is_interactive_tty", return_value=True), \
             patch("connpy.core.prompt_host_key_removal_confirmation", return_value=True) as mock_prompt, \
             patch("connpy.core.remove_known_hosts_entry", return_value=(True, "")) as mock_rm, \
             pytest.raises(SystemExit):
            n.interact()
        assert len(connect_calls) == 2
        assert mock_prompt.call_count == 1
        assert mock_rm.call_count == 1

        # Decline, empty, EOF, KeyboardInterrupt, non-TTY leave disk untouched and never retry
        for answer_effect in ("", "n\n", EOFError(), KeyboardInterrupt()):
            stdin_m = MagicMock(isatty=lambda: True, fileno=lambda: 0)
            if isinstance(answer_effect, BaseException):
                stdin_m.readline.side_effect = answer_effect
            else:
                stdin_m.readline.return_value = answer_effect
            with patch("sys.stdin", stdin_m), \
                 patch("sys.stdout", fake_stdout), \
                 patch("termios.tcflush"):
                assert prompt_host_key_removal_confirmation(hk_info) is False

        with patch.object(n, "_connect", side_effect=_always_hk), \
             patch("connpy.core.is_interactive_tty", return_value=False), \
             patch("connpy.core.remove_known_hosts_entry") as mock_rm_nontty, \
             pytest.raises(SystemExit):
            n.interact()
        mock_rm_nontty.assert_not_called()
