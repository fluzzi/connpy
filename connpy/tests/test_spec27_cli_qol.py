"""Comprehensive TDD and counterexample suite for SPEC-27 CLI QoL features."""

from __future__ import annotations

import datetime
import json
import os
import subprocess
import sys
import threading
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import yaml
from Crypto.PublicKey import RSA

import connpy.cli.run_handler as rh_mod
from connpy.cli.ai_handler import _parse_serve_cli_args
from connpy.configfile import configfile
from connpy.connapp import connapp
from connpy.grpc_layer.stubs import (
    MAX_PINNED_REGEX_CHARS,
    MAX_REMOTE_FILTER_NODES,
    ExecutionStub,
    NodeStub,
    _chunk_pinned_node_regexes,
)
from connpy.grpc_layer.utils import to_value
from connpy.mcp_core.proposals import (
    _sanitize_cli_display as mcp_sanitize_cli_display,
)
from connpy.mcp_server import ConnpyMCPServer
from connpy.services.exceptions import InvalidConfigurationError, NodeNotFoundError
from connpy.services.node_service import (
    NodeService,
    _scrub_public_field,
    format_host_port_display,
)
from connpy.services.provider import ServiceProvider
from connpy.tests.conftest import SAMPLE_CONNECTIONS, SAMPLE_PROFILES

_UTC = datetime.timezone.utc  # noqa: UP017


@pytest.fixture(scope="module")
def spec27_osk_pem() -> bytes:
    """Generate one RSA key per module to keep fixtures fast and deterministic."""
    return RSA.generate(2048).export_key("PEM")


@pytest.fixture
def qol_cfg_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, spec27_osk_pem: bytes) -> Path:
    """Create isolated config dir with rich tagged/profiled/jumphost inventory."""
    monkeypatch.setenv("HOME", str(tmp_path))
    cfg_dir = tmp_path / ".config" / "conn"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "plugins").mkdir()
    connections = deepcopy(SAMPLE_CONNECTIONS)
    connections["router1"]["tags"] = {"os": "6wind", "env": "prod", "site": "nyc"}
    connections["router1"]["jumphost"] = "bastion"
    connections["edge10"] = {
        "host": "2001:db8::10",
        "protocol": "netconf",
        "port": "830",
        "user": "netops",
        "password": "secret-password-edge10",
        "options": "",
        "logs": "",
        "tags": {"os": "iosxe", "env": "prod"},
        "jumphost": "",
        "type": "connection",
    }
    connections["bastion"] = {
        "host": "198.51.100.2",
        "protocol": "ssh",
        "port": "2222",
        "user": "jumpuser",
        "password": "jump-secret-value",
        "options": "",
        "logs": "",
        "tags": {"os": "linux", "role": "bastion"},
        "jumphost": "",
        "type": "connection",
    }
    connections["http"] = {
        "host": "10.0.9.9",
        "protocol": "ssh",
        "port": "22",
        "user": "httpnode",
        "password": "http-node-secret",
        "options": "",
        "logs": "",
        "tags": {"os": "linux"},
        "jumphost": "",
        "type": "connection",
    }
    connections["office"]["server1"]["user"] = "@office-user"
    connections["office"]["server1"]["password"] = "@office-user"
    connections["office"]["server1"]["tags"] = {"os": "6wind", "env": "stage"}

    data = {
        "config": {
            "case": False,
            "idletime": 30,
            "fzf": False,
            "mcp": {"output": {"cache_dir": str(tmp_path / "mcp_cache")}},
        },
        "connections": connections,
        "profiles": deepcopy(SAMPLE_PROFILES),
    }
    conf_file = cfg_dir / "config.yaml"
    conf_file.write_text(
        yaml.dump(data, default_flow_style=False, sort_keys=False),
        encoding="utf-8",
    )
    os.chmod(str(conf_file), 0o600)
    (cfg_dir / ".folder").write_text(str(cfg_dir), encoding="utf-8")
    key_path = cfg_dir / ".osk"
    key_path.write_bytes(spec27_osk_pem)
    os.chmod(str(key_path), 0o600)
    return cfg_dir


@pytest.fixture
def qol_config(qol_cfg_dir: Path) -> configfile:
    """Return initialized configfile pointing to qol_cfg_dir."""
    return configfile(conf=str(qol_cfg_dir / "config.yaml"), key=str(qol_cfg_dir / ".osk"))


@pytest.fixture
def qol_app(qol_config: configfile) -> connapp:
    """Return connapp wired to isolated qol_config."""
    return connapp(qol_config)


def _worktree_subprocess_env(repo_root: str) -> dict[str, str]:
    """Build subprocess environment prioritizing worktree root and current sys.path."""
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


def _make_remote_app(
    tmp_path: Path,
    cfg: configfile,
    node_stub: object,
    exec_stub: object | None = None,
    *,
    context_name: str = "all",
    contexts: dict[str, list[str]] | None = None,
) -> tuple[connapp, MagicMock]:
    """Build connapp in remote mode backed by supplied NodeStub and mock ExecutionService."""
    remote_dir = tmp_path / "remote_cfg"
    remote_dir.mkdir(exist_ok=True)
    remote_cfg = configfile(conf=str(remote_dir / "config.yaml"), key=cfg.key)
    remote_cfg.transactional_update(
        lambda c: c.config.update(
            {
                "service_mode": "local",
                "remote_host": "localhost:50051",
                "current_context": context_name,
                "contexts": contexts or {"all": [".*"], "prod": [r"^router.*"]},
            }
        )
    )
    app = connapp(remote_cfg)
    remote_cfg.config["service_mode"] = "remote"
    app.services.mode = "remote"
    app.services.nodes = node_stub
    mock_exec = MagicMock()
    mock_exec.run_commands = MagicMock(return_value={})
    mock_exec.test_commands = MagicMock(return_value={})
    app.services.execution = exec_stub if exec_stub is not None else mock_exec
    return app, mock_exec


# =============================================================================
# 1. `conn ls nodes -l` / `--wide`, `tag:` Filtering & Safe `--format`
# =============================================================================


class TestLsWideTagAndFormat:
    """Cover -l/--wide tables/JSON, tag: filters, safe --format, and remote NodeStub parity."""

    @pytest.mark.parametrize(
        "fmt_sentinel",
        [
            "{password}",
            "{PASSWORD}",
            "{secret}",
            "{token}",
            "{api_key}",
            "{fallback}",
            "{tags}",
            "{options}",
            "{__class__}",
            "{name.__class__}",
            "{tags[os]}",
            "{0}",
            "{}",
            "{name!r}",
            "{name:{port}}",
            "{name:999}",
            "__OVER_256_SENTINEL__",
        ],
        ids=[
            "password",
            "password_upper",
            "secret",
            "token",
            "api_key",
            "fallback",
            "tags",
            "options",
            "dunder_class",
            "attr_access",
            "item_access",
            "positional_idx",
            "empty_field",
            "conversion_repr",
            "nested_spec",
            "width_over_256",
            "over_256_chars",
        ],
    )
    @pytest.mark.parametrize("use_json", [False, True], ids=["human", "json"])
    def test_forbidden_format_fails_closed_human_and_json(
        self, qol_app: connapp, capsys, fmt_sentinel: str, use_json: bool
    ) -> None:
        fmt = ("x" * 257) if fmt_sentinel == "__OVER_256_SENTINEL__" else fmt_sentinel
        argv = ["ls", "nodes", "--format", fmt]
        if use_json:
            argv.append("--json")
        with pytest.raises(SystemExit) as exc:
            qol_app.start(argv)
        assert exc.value.code == 1
        cap = capsys.readouterr()
        assert "pass1" not in cap.out and "pass1" not in cap.err
        assert "secret-password-edge10" not in cap.out and "secret-password-edge10" not in cap.err
        if use_json:
            err_doc = json.loads(cap.out)
            assert err_doc["status"] == "error"
            assert err_doc["success"] is False

    @pytest.mark.parametrize(
        "argv",
        [
            ["ls", "folders", "-l"],
            ["list", "profiles", "--wide"],
            ["ls", "nodes", "-l", "--format", "{host}"],
            ["list", "folders", "--format", "{host}"],
        ],
        ids=["folders_l", "profiles_wide", "wide_plus_format", "folders_format"],
    )
    def test_ls_invalid_flag_combinations_exit_2_no_stdout(
        self, qol_app: connapp, capsys, argv: list[str]
    ) -> None:
        with pytest.raises(SystemExit) as exc:
            qol_app.start(argv)
        assert exc.value.code == 2
        assert capsys.readouterr().out == ""

    def test_safe_extended_format_placeholders_and_profile_inheritance(
        self, qol_config: configfile
    ) -> None:
        svc = NodeService(qol_config)
        fmt = (
            "{name}|{folder}|{subfolder}|{host}|{port}|{protocol}|{user}|{os}|{jumphost}"
            "|{PROTOCOL}|{PORT}|{USER}|{OS}|{JUMPHOST}"
        )
        rows = svc.list_nodes(filter_str="^router1$", format_str=fmt)
        assert rows == [
            "router1|||10.0.0.1|22|ssh|admin|6wind|bastion|SSH|22|ADMIN|6WIND|BASTION"
        ]
        # Inherited @office-user profile for user, resolved without touching secret password
        prof_rows = svc.list_nodes(filter_str="server1@office", format_str="{name}:{user}:{os}")
        assert prof_rows == ["server1:officeadmin:6wind"]

    def test_wide_json_and_human_sanitization_with_locked_vault_and_missing_node(
        self, qol_cfg_dir: Path, capsys
    ) -> None:
        # Remove .osk and add genuine locked enc:v2 keybag + ANSI/Rich payload in host
        from connpy.secret_store import (
            KEYBAG_FILENAME,
            VAULT_KEYSET_FILENAME,
            SecretStore,
            compute_dir_hash16,
        )

        bundle = SecretStore.build_initial_migration_bundle(
            dir_hash16=compute_dir_hash16(str(qol_cfg_dir)),
            passphrase="CorrectHorseBatteryStaple2026!",
            kdf_params={"time_cost": 1, "memory_cost": 8192, "parallelism": 1},
            include_keyring_slot=False,
        )
        kb_path = qol_cfg_dir / KEYBAG_FILENAME
        kb_path.write_text(json.dumps(bundle["keybag_dict"], indent=2), encoding="utf-8")
        os.chmod(str(kb_path), 0o600)
        ks_path = qol_cfg_dir / VAULT_KEYSET_FILENAME
        ks_path.write_text(bundle["keyset_public_id"] + "\n", encoding="utf-8")
        os.chmod(str(ks_path), 0o600)
        (qol_cfg_dir / ".osk").unlink()
        cfg = configfile(conf=str(qol_cfg_dir / "config.yaml"), key=str(qol_cfg_dir / "missing.osk"))
        assert not (qol_cfg_dir / ".osk").exists()
        assert not (qol_cfg_dir / "missing.osk").exists()
        cfg.transactional_update(
            lambda c: c.connections.update(
                {
                    "vaulted1": {
                        "host": "10.9.9.1",
                        "protocol": "ssh",
                        "port": "22",
                        "user": "enc:v2:fake_ciphertext_blob",
                        "password": "enc:v2:another_secret_blob",
                        "options": "compose(SECRET_VAL)",
                        "logs": "",
                        "tags": {"os": "6wind"},
                        "jumphost": "",
                        "type": "connection",
                    },
                    "ansi1": {
                        "host": "[bold red]evil[/bold red]\x1b[31m\nnext",
                        "protocol": "ssh",
                        "port": "22",
                        "user": "compose:@office-user",
                        "password": "x",
                        "options": "",
                        "logs": "",
                        "tags": {"os": "linux"},
                        "jumphost": "",
                        "type": "connection",
                    },
                }
            )
        )
        app = connapp(cfg)
        _ = capsys.readouterr()

        # wide --json succeeds without .osk or unlock and redacts enc:v2:/compose blobs
        with patch.object(SecretStore, "decrypt", side_effect=AssertionError("vault must not unlock")):
            app.start(["ls", "nodes", "-l", "--json"])
            out_json = json.loads(capsys.readouterr().out)
            assert out_json["status"] == "success"
            assert out_json["success"] is True
            assert out_json["resource"] == "nodes"
            assert out_json["wide"] is True
            by_node = {row["node"]: row for row in out_json["items"]}
            assert by_node["vaulted1"]["user"] == "[REDACTED]"
            assert by_node["ansi1"]["user"] == "[REDACTED]"
            assert by_node["edge10"]["host_port"] == "[2001:db8::10]:830"
            assert "\x1b" not in by_node["ansi1"]["host"]
            assert "\n" not in by_node["ansi1"]["host"]

            # Human Rich -l table escapes [bold red] and strips ANSI sequences
            captured_rows: list[list[str]] = []
            with patch("connpy.printer.table", side_effect=lambda _t, _c, r: captured_rows.extend(r)):
                app.start(["list", "nodes", "--wide", "--filter", "ansi1"])
            assert len(captured_rows) == 1
            assert "\x1b" not in captured_rows[0][1]
            assert "\\[bold red]" in captured_rows[0][1]

        # Empty filter -l warning + wide --json
        _ = capsys.readouterr()
        app.start(["ls", "nodes", "-l", "--filter", "no_such_node_xyz", "--json"])
        empty_doc = json.loads(capsys.readouterr().out)
        assert empty_doc == {
            "status": "success",
            "success": True,
            "resource": "nodes",
            "wide": True,
            "count": 0,
            "items": [],
        }
        with patch("connpy.printer.warning") as mock_warn:
            app.start(["ls", "nodes", "-l", "--filter", "no_such_node_xyz"])
        mock_warn.assert_called_once()

        # Deterministic skip on NodeNotFoundError (zero phantom rows)
        svc = NodeService(cfg)
        with (
            patch.object(svc, "list_nodes", return_value=["router1", "ghost_deleted"]),
            patch.object(
                svc,
                "resolve_public_node_metadata",
                side_effect=lambda nid: (
                    (_ for _ in ()).throw(NodeNotFoundError(nid))
                    if nid == "ghost_deleted"
                    else {
                        "host": "10.0.0.1",
                        "port": "22",
                        "protocol": "ssh",
                        "user": "admin",
                        "os": "6wind",
                        "jumphost": "",
                        "tags": {},
                    }
                ),
            ),
        ):
            wide_rows = svc.list_nodes_wide()
        assert [r["node"] for r in wide_rows] == ["router1"]

        assert _scrub_public_field("enc:v2:abc") == "[REDACTED]"
        assert _scrub_public_field("compose:FOO") == "[REDACTED]"
        assert _scrub_public_field("ENC:legacy") == "[REDACTED]"
        assert format_host_port_display("2001:db8::1", "22") == "[2001:db8::1]:22"
        assert format_host_port_display("", "22") == "-"

    def test_tag_filtering_and_lazy_mcp_core_import_isolation(
        self, qol_config: configfile
    ) -> None:
        svc = NodeService(qol_config)
        assert set(svc.list_nodes("tag:os=6wind")) == {"router1", "server1@office"}
        assert "router1" in svc.list_nodes("tag:os=vrouter")
        assert "edge10" in svc.list_nodes("tag:os=ios-xe")
        assert "router1" in svc.list_nodes("tag:site")

        for bad_filter in ("tag:", "tag:_secret=1", "tag:password=x", "tag:os=", "[unclosed"):
            with pytest.raises(InvalidConfigurationError):
                svc.list_nodes(bad_filter)

        # Subprocess proof: NodeService imports and evaluates tag:os=6wind even when mcp is None
        repo_root = str(Path(__file__).resolve().parents[2])
        env = _worktree_subprocess_env(repo_root)
        probe = (
            "import sys; "
            f"sys.path.insert(0, {repo_root!r}); "
            "sys.modules['mcp'] = None; "
            "from connpy.configfile import configfile; "
            "from connpy.services.node_service import NodeService; "
            "assert 'connpy.mcp_server' not in sys.modules; "
            f"cfg = configfile(conf={str(qol_config.file)!r}, key={str(qol_config.key)!r}); "
            "svc = NodeService(cfg); "
            "assert set(svc.list_nodes('tag:os=6wind')) == {'router1', 'server1@office'}"
        )
        res = subprocess.run(
            [sys.executable, "-c", probe],
            cwd=repo_root,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert res.returncode == 0, f"stdout={res.stdout!r} stderr={res.stderr!r}"

    def test_remote_node_stub_wide_context_folder_disambiguation_and_chunking(
        self, qol_config: configfile, tmp_path: Path
    ) -> None:
        remote_dir = tmp_path / "rem_node_stub"
        remote_dir.mkdir()
        rem_cfg = configfile(conf=str(remote_dir / "config.yaml"), key=qol_config.key)
        rem_cfg.transactional_update(
            lambda c: c.config.update(
                {
                    "case": False,
                    "current_context": "prod",
                    "contexts": {"all": [".*"], "prod": [r"^(?:router1|router1@root|a@b@c)$"]},
                }
            )
        )
        n_stub = NodeStub(MagicMock(), "localhost:50051", config=rem_cfg)
        n_stub.stub = MagicMock()

        def _fake_rpc_list_nodes(req):
            if not req.format_str:
                return SimpleNamespace(
                    data=to_value(["router1", "router1@root", "a@b@c", "excluded_node"])
                )
            # Server returns canonical rows matching requested format_str
            return SimpleNamespace(
                data=to_value(
                    [
                        "Router1\t\t\t10.0.0.1\t22\tssh\tadmin\t6wind\tbastion",
                        "router1\t\troot\t10.0.0.2\t2222\tssh\trootadm\tiosxe\t",
                        "a\tb\tc\t2001:db8::9\t830\tnetconf\tnc\tjunos\tj1",
                    ]
                )
            )

        n_stub.stub.list_nodes.side_effect = _fake_rpc_list_nodes
        rows = n_stub.list_nodes_wide()
        assert [r["node"] for r in rows] == ["Router1", "router1@root", "a@b@c"]
        assert rows[0]["host"] == "10.0.0.1"
        assert rows[1]["host"] == "10.0.0.2"
        assert rows[2]["host_port"] == "[2001:db8::9]:830"

        # Active context + format_str path avoids double context filtering
        n_stub.stub.list_nodes.side_effect = lambda req: SimpleNamespace(
            data=to_value(
                ["router1", "router1@root", "excluded_node"]
                if not req.format_str
                else ["router1:10.0.0.1", "router1@root:10.0.0.2"]
            )
        )
        fmt_rows = n_stub.list_nodes(format_str="{name}:{host}")
        assert fmt_rows == ["router1:10.0.0.1", "router1@root:10.0.0.2"]

        # Pre-check invalid format before RPC
        n_stub.stub.list_nodes.reset_mock()
        with pytest.raises(InvalidConfigurationError):
            n_stub.list_nodes(format_str="{password}")
        assert n_stub.stub.list_nodes.call_count == 0

        # Chunking bounds (> 500 IDs) and single oversized ID fail-closed
        many_ids = [f"node_{i:04d}" for i in range(MAX_REMOTE_FILTER_NODES + 25)]
        chunks = _chunk_pinned_node_regexes(many_ids)
        assert len(chunks) >= 2
        assert all(len(c.encode("utf-8")) <= MAX_PINNED_REGEX_CHARS for c in chunks)
        with pytest.raises(InvalidConfigurationError):
            _chunk_pinned_node_regexes(["x" * 70_000])

        # ExecutionStub tag: bypass + payload cap check
        e_stub = ExecutionStub(MagicMock(), "localhost:50051", config=rem_cfg, node_stub=n_stub)
        e_stub.stub = MagicMock()
        assert e_stub._filter_candidates_by_filter_str(["router1"], "tag:os=6wind") == ["router1"]
        e_stub._resolve_remote_batches([r"(?-i:\Arouter1\Z)"])
        with pytest.raises(InvalidConfigurationError):
            e_stub.run_commands(["router1"], ["x" * (3 * 1024 * 1024 + 64)])


# =============================================================================
# 2. `conn run --resolve`, TOCTOU `--confirm-over` & CWD Counterexamples
# =============================================================================


class TestRunResolveAndConfirmOver:
    """Cover --resolve dry-run, CWD collision, remote version skew, and TOCTOU pinning."""

    def test_resolve_modes_context_tag_empty_remote_and_cwd_collisions(
        self, qol_app: connapp, qol_config: configfile, tmp_path: Path, monkeypatch, capsys
    ) -> None:
        # Ad-hoc target/tag/folder/empty --resolve with 0 SSH execution calls
        with patch.object(qol_app.services.execution, "run_commands", side_effect=AssertionError):
            with pytest.raises(SystemExit) as exc_tag:
                qol_app.start(["run", "tag:os=6wind", "show version", "--resolve", "--json"])
            assert exc_tag.value.code == 0
            tag_doc = json.loads(capsys.readouterr().out)
            assert tag_doc["mode"] == "resolve"
            assert tag_doc["dry_run"] is True
            assert tag_doc["target_kind"] == "tag"
            assert set(tag_doc["matched_nodes"]) == {"router1", "server1@office"}
            assert tag_doc["count"] == 2
            assert all("pass1" not in json.dumps(n) for n in tag_doc["nodes"])

            with pytest.raises(SystemExit) as exc_fld:
                qol_app.start(["run", "@office", "--resolve", "--confirm-over", "0", "--json"])
            assert exc_fld.value.code == 0
            fld_doc = json.loads(capsys.readouterr().out)
            assert fld_doc["target_kind"] == "folder"
            assert fld_doc["confirm_over"] == 0
            assert fld_doc["would_confirm"] is True
            assert "server1@office" in fld_doc["matched_nodes"]

            with pytest.raises(SystemExit) as exc_emp:
                qol_app.start(["run", "no_match_xyz", "show ver", "--resolve", "--json"])
            assert exc_emp.value.code == 0
            empty_doc = json.loads(capsys.readouterr().out)
            assert empty_doc["status"] == "success"
            assert empty_doc["count"] == 0
            assert empty_doc["matched_nodes"] == []

        # CWD file matching node name: 2-arg resolves node, 1-arg invalid YAML fails closed exit 2
        monkeypatch.chdir(tmp_path)
        (tmp_path / "router1").write_text("not: [valid playbook", encoding="utf-8")
        with patch.object(qol_app.services.execution, "run_commands", side_effect=AssertionError):
            with pytest.raises(SystemExit) as exc_cwd:
                qol_app.start(["run", "router1", "show ver", "--resolve", "--json"])
            assert exc_cwd.value.code == 0
            cwd2 = json.loads(capsys.readouterr().out)
            assert cwd2["matched_nodes"] == ["router1"]

            with pytest.raises(SystemExit) as exc:
                qol_app.start(["run", "./router1", "--resolve"])
            assert exc.value.code == 2

        # Playbook --resolve (valid & invalid)
        pb = tmp_path / "pb.yaml"
        pb.write_text(
            yaml.safe_dump(
                {
                    "tasks": [
                        {
                            "name": "t1",
                            "action": "run",
                            "nodes": "router1",
                            "commands": ["show ver"],
                            "output": "stdout",
                        },
                        {
                            "name": "t2",
                            "action": "test",
                            "nodes": "tag:os=6wind",
                            "commands": ["show ver"],
                            "expected": ["6wind"],
                            "output": "stdout",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        with patch.object(qol_app.services.execution, "run_commands", side_effect=AssertionError):
            with pytest.raises(SystemExit) as exc_pb:
                qol_app.start(["run", str(pb), "--resolve", "--json"])
            assert exc_pb.value.code == 0
            pb_doc = json.loads(capsys.readouterr().out)
            assert pb_doc["mode"] == "resolve"
            assert pb_doc["count"] == 2
            assert len(pb_doc["tasks"]) == 2

        bad_pb = tmp_path / "bad.yaml"
        bad_pb.write_text("tasks: not_a_list\n", encoding="utf-8")
        with pytest.raises(SystemExit) as exc2:
            qol_app.start(["run", str(bad_pb), "--resolve"])
        assert exc2.value.code == 2

        # Remote NodeStub --resolve + server version-skew on tag: returning []
        mock_nstub = MagicMock(spec=NodeStub)
        mock_nstub.list_nodes.return_value = []
        mock_nstub.list_nodes_wide.return_value = []
        rem_app, rem_exec = _make_remote_app(tmp_path, qol_config, mock_nstub)
        _ = capsys.readouterr()
        with pytest.raises(SystemExit) as exc_skew:
            rem_app.start(["run", "tag:os=6wind", "show ver", "--resolve", "--json"])
        assert exc_skew.value.code == 0
        skew_doc = json.loads(capsys.readouterr().out)
        assert skew_doc["count"] == 0
        assert rem_exec.run_commands.call_count == 0

        # Remote NodeStub --resolve with active context and wide metadata
        ctx_nstub = NodeStub(MagicMock(), "localhost:50051")
        ctx_nstub.stub = MagicMock()
        ctx_nstub.stub.list_nodes.side_effect = lambda req: SimpleNamespace(
            data=to_value(
                ["router1", "bastion"]
                if not req.format_str
                else ["router1\t\t\t10.0.0.1\t22\tssh\tadmin\t6wind\tbastion"]
            )
        )
        rem_ctx_app, rem_ctx_exec = _make_remote_app(
            tmp_path,
            qol_config,
            ctx_nstub,
            context_name="prod",
            contexts={"all": [".*"], "prod": [r"^router.*"]},
        )
        ctx_nstub.config = rem_ctx_app.config
        _ = capsys.readouterr()
        with pytest.raises(SystemExit) as exc_rctx:
            rem_ctx_app.start(["run", ".*", "show ver", "--resolve", "--json"])
        assert exc_rctx.value.code == 0
        rctx_doc = json.loads(capsys.readouterr().out)
        assert rctx_doc["active_context"] == "prod"
        assert rctx_doc["matched_nodes"] == ["router1"]
        assert rctx_doc["nodes"][0]["host"] == "10.0.0.1"
        assert rem_ctx_exec.run_commands.call_count == 0

    @pytest.mark.parametrize(
        "bad_argv",
        [
            ["run", "router1", "show ver", "--confirm-over", "-1"],
            ["run", "router1", "show ver", "--confirm-over", "abc"],
            ["run", "router1", "show ver", "--resolve", "--preflight-ai"],
            ["run", "router1", "show ver", "--resolve", "--analyze"],
            ["run", "out.yaml", "--generate", "--resolve"],
            ["run", "out.yaml", "--generate-ai", "--confirm-over", "1"],
            ["run", "out.yaml", "--generate", "--yes"],
        ],
        ids=[
            "neg_confirm",
            "alpha_confirm",
            "resolve_preflight",
            "resolve_analyze",
            "resolve_generate",
            "confirm_generate_ai",
            "yes_generate",
        ],
    )
    def test_run_invalid_flag_combos_exit_2_no_stdout(
        self, qol_app: connapp, capsys, bad_argv: list[str]
    ) -> None:
        with patch.object(qol_app.services.execution, "run_commands", side_effect=AssertionError):
            with pytest.raises(SystemExit) as exc:
                qol_app.start(bad_argv)
            assert exc.value.code == 2
            assert capsys.readouterr().out == ""

    def test_confirm_over_toctou_interleaving_and_substring_pinning(
        self, qol_app: connapp, tmp_path: Path, capsys
    ) -> None:
        # 1. Substring trap: confirm router1 while router10 exists -> anchored (?-i:\Arouter1\Z)
        qol_app.config.transactional_update(
            lambda c: c.connections.update(
                {
                    "router10": {
                        "host": "10.0.0.10",
                        "protocol": "ssh",
                        "port": "22",
                        "user": "admin",
                        "password": "p10",
                        "options": "",
                        "logs": "",
                        "tags": {},
                        "jumphost": "",
                        "type": "connection",
                    }
                }
            )
        )
        # Verify config._getallnodes matches ONLY router1 for anchored filter
        assert qol_app.config._getallnodes([r"(?-i:\Arouter1\Z)"]) == ["router1"]

        with patch.object(
            qol_app.services.execution,
            "run_commands",
            return_value={"router1": {"status": 0, "output": "ok"}},
        ) as mock_run:
            qol_app.start(["run", "^router1$", "show ver", "--confirm-over", "0", "-y"])
        mock_run.assert_called_once()
        assert mock_run.call_args.kwargs["nodes_filter"] == [r"(?-i:\Arouter1\Z)"]
        _ = capsys.readouterr()

        # 2. Ad-hoc inventory mutation between Phase 1 confirm and Phase 2 re-check
        orig_list = qol_app.services.nodes.list_nodes
        call_state = {"n": 0}

        def _mutating_adhoc(filter_str=None):
            res = orig_list(filter_str)
            call_state["n"] += 1
            if call_state["n"] == 2:
                return [*res, "rogue_injected_node"]
            return res

        with (
            patch.object(qol_app.services.nodes, "list_nodes", side_effect=_mutating_adhoc),
            patch.object(qol_app.services.execution, "run_commands", side_effect=AssertionError),
        ):
            with pytest.raises(SystemExit) as exc:
                qol_app.start(["run", "router1", "show ver", "--confirm-over", "0", "--yes", "--json"])
            assert exc.value.code == 1
        err_doc = json.loads(capsys.readouterr().out)
        assert err_doc["status"] == "error"

        # 3. Playbook interleaving: Task 1 runs, then inventory mutates before Task 2 -> Task 2 aborts
        pb_toctou = tmp_path / "toctou.yaml"
        pb_toctou.write_text(
            yaml.safe_dump(
                {
                    "tasks": [
                        {
                            "name": "t1",
                            "action": "run",
                            "nodes": "^router1$",
                            "commands": ["show ver"],
                            "output": "stdout",
                        },
                        {
                            "name": "t2",
                            "action": "run",
                            "nodes": "^router.*",
                            "commands": ["show run"],
                            "output": "stdout",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        seen_exec_nodes: list[list[str]] = []

        def _exec_mutating(**kwargs):
            seen_exec_nodes.append(list(kwargs["nodes_filter"]))
            qol_app.config.transactional_update(
                lambda c: c.connections.update(
                    {
                        "router20": {
                            "host": "10.0.0.20",
                            "protocol": "ssh",
                            "port": "22",
                            "user": "admin",
                            "password": "p20",
                            "options": "",
                            "logs": "",
                            "tags": {},
                            "jumphost": "",
                            "type": "connection",
                        }
                    }
                )
            )
            return {"router1": {"status": 0, "output": "ok"}}

        # Remove router10 first so pre-flight confirms router1 only across both tasks
        qol_app.config.transactional_update(lambda c: c.connections.pop("router10", None))
        with patch.object(qol_app.services.execution, "run_commands", side_effect=_exec_mutating):
            with pytest.raises(SystemExit) as exc_pb:
                qol_app.start(["run", str(pb_toctou), "--confirm-over", "0", "-y"])
            assert exc_pb.value.code == 1
        assert seen_exec_nodes == [[r"(?-i:\Arouter1\Z)"]]

    @pytest.mark.parametrize(
        "response_kind,expected_code",
        [
            ("non_tty", 1),
            ("no_lower", 1),
            ("empty_newline", 1),
            ("eof_empty", 1),
            ("eof_exc", 1),
            ("ctrl_c", 130),
        ],
        ids=["non_tty", "decline_n", "default_enter", "eof_empty", "eof_exc", "keyboard_interrupt"],
    )
    def test_confirm_over_abort_counterexamples_and_tty_json_stderr_isolation(
        self, qol_app: connapp, tmp_path: Path, monkeypatch, capsys, response_kind: str, expected_code: int
    ) -> None:
        class _FakeStdin:
            def __init__(self, tty: bool, mode: str) -> None:
                self._tty = tty
                self._mode = mode

            def isatty(self) -> bool:
                return self._tty

            def readline(self) -> str:
                if self._mode == "eof_exc":
                    raise EOFError
                if self._mode == "ctrl_c":
                    raise KeyboardInterrupt
                return {
                    "no_lower": "n\n",
                    "empty_newline": "\n",
                    "eof_empty": "",
                    "yes_lower": "y\n",
                }[self._mode]

        fake_in = _FakeStdin(response_kind != "non_tty", response_kind)
        monkeypatch.setattr(sys, "stdin", fake_in)
        with patch.object(qol_app.services.execution, "run_commands", side_effect=AssertionError):
            with pytest.raises(SystemExit) as exc:
                qol_app.start(["run", "router1", "show ver", "--confirm-over", "0", "--json"])
            assert exc.value.code == expected_code
        cap = capsys.readouterr()
        aborted = json.loads(cap.out)
        assert aborted["aborted"] is True

        # Multi-task playbook upfront union aborts BEFORE Task 1 runs
        pb_multi = tmp_path / "multi.yaml"
        pb_multi.write_text(
            yaml.safe_dump(
                {
                    "tasks": [
                        {
                            "name": "t1",
                            "action": "run",
                            "nodes": "router1",
                            "commands": ["show ver"],
                            "output": "stdout",
                        },
                        {
                            "name": "t2",
                            "action": "run",
                            "nodes": "@office",
                            "commands": ["show run"],
                            "output": "stdout",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setattr(sys, "stdin", _FakeStdin(False, "non_tty"))
        with patch.object(qol_app.services.execution, "run_commands", side_effect=AssertionError):
            with pytest.raises(SystemExit) as exc_m:
                qol_app.start(["run", str(pb_multi), "--confirm-over", "1"])
            assert exc_m.value.code == 1
        _ = capsys.readouterr()

        # TTY "y\n" with --json keeps prompt strictly on stderr and emits valid JSON on stdout
        monkeypatch.setattr(sys, "stdin", _FakeStdin(True, "yes_lower"))
        with patch.object(
            qol_app.services.execution,
            "run_commands",
            return_value={"router1": {"status": 0, "output": "ok"}},
        ):
            with pytest.raises(SystemExit) as exc_y:
                qol_app.start(["run", "router1", "show ver", "--confirm-over", "0", "--json"])
            assert exc_y.value.code == 0
        cap_y = capsys.readouterr()
        assert "[y/N]:" in cap_y.err
        ok_doc = json.loads(cap_y.out)
        assert ok_doc["status"] == "success"

        # count <= N runs without prompting even on non-TTY
        monkeypatch.setattr(sys, "stdin", _FakeStdin(False, "non_tty"))
        with patch.object(
            qol_app.services.execution,
            "run_commands",
            return_value={"router1": {"status": 0, "output": "ok"}},
        ) as mock_under:
            qol_app.start(["run", "router1", "show ver", "--confirm-over", "1"])
        mock_under.assert_called_once()


# =============================================================================
# 3. `conn ai --mcp print-config`, Intermixed `explain` & MCP `tag:` Gate
# =============================================================================


class TestAiMcpPrintConfigAndExplain:
    """Cover print-config, intermixed explain, dry_run isolation, and live MCP tag: gate."""

    @pytest.mark.parametrize(
        "extra_flags,expected_transport,expected_url",
        [
            (["--stdio"], None, None),
            (["--sse", "--host", "127.0.0.1", "--port", "9010"], "sse", "http://127.0.0.1:9010/sse"),
            (
                ["--http", "--host", "127.0.0.1", "--port", "9020", "--device-mode", "configure", "--allow-folder-targets", "--max-target-nodes", "5"],
                "streamable-http",
                "http://127.0.0.1:9020/mcp",
            ),
        ],
        ids=["stdio", "sse", "http_with_policy"],
    )
    def test_print_config_transports_and_round_trip_flags(
        self, qol_cfg_dir: Path, qol_app: connapp, monkeypatch, capsys, extra_flags, expected_transport, expected_url
    ) -> None:
        monkeypatch.setenv("CONNPY_TOKEN", "super-secret-env-token")
        tok_file = qol_cfg_dir / "token.json"
        tok_file.write_text(json.dumps({"access_token": "file-token-secret"}), encoding="utf-8")

        qol_app.start(["ai", "--mcp", "print-config", *extra_flags])
        cap = capsys.readouterr()
        assert "super-secret-env-token" not in cap.out and "super-secret-env-token" not in cap.err
        assert "file-token-secret" not in cap.out and "file-token-secret" not in cap.err
        doc = json.loads(cap.out)
        entry = doc["mcpServers"]["connpy"]
        assert entry["command"] == "connpy"
        if expected_transport:
            assert entry["transport"] == expected_transport
            assert entry["url"] == expected_url
        else:
            assert "transport" not in entry and "url" not in entry

        # Round-trip generated serve args through _parse_serve_cli_args
        idx = entry["args"].index("serve")
        t_out, h_out, p_out, _, pol_out = _parse_serve_cli_args(entry["args"][idx + 1 :])
        assert t_out == (expected_transport or "stdio")
        if "--device-mode" in extra_flags:
            assert pol_out["device_mode"] == "configure"
            assert pol_out["allow_folder_targets"] is True
            assert pol_out["max_target_nodes"] == 5
        assert h_out == "127.0.0.1" and isinstance(p_out, int)

    def test_print_config_env_warning_config_dir_and_fail_closed_flags(
        self, qol_cfg_dir: Path, qol_app: connapp, monkeypatch, capsys
    ) -> None:
        monkeypatch.setenv("CONNPY_MCP_DEVICE_MODE", "configure")
        qol_app.start(["--config-dir", str(qol_cfg_dir), "ai", "--mcp", "print-config", "--stdio"])
        cap = capsys.readouterr()
        assert "CONNPY_MCP_DEVICE_MODE" in cap.err
        doc = json.loads(cap.out)
        args_list = doc["mcpServers"]["connpy"]["args"]
        assert "--config-dir" in args_list
        assert "--device-mode" not in args_list  # ambient env never leaked into JSON args

        # Invalid ambient env fails closed exit 2 with 0 stdout bytes
        monkeypatch.setenv("CONNPY_MCP_DEVICE_MODE", "invalid_mode")
        with pytest.raises(SystemExit) as exc:
            qol_app.start(["ai", "--mcp", "print-config"])
        assert exc.value.code == 2
        assert capsys.readouterr().out == ""

    @pytest.mark.parametrize(
        "argv",
        [
            ["ai", "--mcp", "print-config", "--bogus"],
            ["ai", "--mcp", "print-config", "--sse", "--stdio"],
            ["ai", "--mcp", "print-config", "--port", "70000"],
            ["ai", "--mcp", "print-config", "--max-target-nodes", "-1"],
            ["ai", "--mcp", "print-config", "--proposal-ttl", "5"],
            ["ai", "--mcp", "print-config", "--elicit-timeout", "999999"],
            ["ai", "hello", "--mcp", "print-config"],
            ["ai", "hello", "--mcp", "explain", "router1", "show ver"],
            ["ai", "--mcp", "explain", "router1"],
            ["ai", "--mcp", "explain", "router1", "show ver", "--bogus"],
            ["ai", "--mcp", "nonexistent_action"],
        ],
        ids=[
            "bogus_flag",
            "conflict_transport",
            "bad_port",
            "neg_max_nodes",
            "low_proposal_ttl",
            "high_elicit_timeout",
            "ask_before_print_config",
            "ask_before_explain",
            "explain_missing_cmd",
            "explain_bogus_flag",
            "unknown_mcp_action",
        ],
    )
    def test_mcp_cli_invalid_flags_exit_2_no_stdout(
        self, qol_app: connapp, monkeypatch, capsys, argv: list[str]
    ) -> None:
        monkeypatch.delenv("CONNPY_MCP_DEVICE_MODE", raising=False)
        with pytest.raises(SystemExit) as exc:
            qol_app.start(argv)
        assert exc.value.code == 2
        assert capsys.readouterr().out == ""

    def test_explain_intermixed_orders_tiers_errors_and_dry_run_isolation(
        self, qol_app: connapp, qol_config: configfile, tmp_path: Path, capsys
    ) -> None:
        # Intermixed --json and node named 'http'
        for argv in (
            ["ai", "--mcp", "explain", "router1", "--json", "show version"],
            ["ai", "--mcp", "explain", "--json", "router1", "show version"],
            ["ai", "--mcp", "explain", "http", "uname -a", "--json"],
        ):
            qol_app.start(argv)
            doc = json.loads(capsys.readouterr().out)
            assert doc["status"] == "success"
            assert doc["allowed"] is True
            assert doc["decision"] == "allowed"
            assert "L0_READONLY" in doc["tiers"]

        # --os override changes classification
        qol_app.start(["ai", "--mcp", "explain", "router1", "--os", "junos", "show version", "--json"])
        os_doc = json.loads(capsys.readouterr().out)
        assert os_doc["os_override"] == "junos"
        assert os_doc["evaluations"][0]["normalized_os"] == "junos"

        # L1 configure denied in readonly -> exit 0, decision == denied; allowed/elicit_required under configure
        qol_app.start(["ai", "--mcp", "explain", "router1", "configure terminal", "--json"])
        l1_den = json.loads(capsys.readouterr().out)
        assert l1_den["decision"] == "denied"
        assert "L1_CONFIGURE" in l1_den["tiers"]

        qol_app.start(
            [
                "ai",
                "--mcp",
                "explain",
                "server1@office",
                "configure terminal",
                "--device-mode",
                "configure",
                "--elicit-write-folders",
                "@office",
                "--json",
            ]
        )
        l1_elicit = json.loads(capsys.readouterr().out)
        assert l1_elicit["decision"] == "elicit_required"
        assert l1_elicit["requires_elicitation"] is True

        # @office with --allow-folder-targets --allow-wildcards & L2 destructive denied without --allow-destructive
        qol_app.start(
            [
                "ai",
                "--mcp",
                "explain",
                "--allow-folder-targets",
                "--allow-wildcards",
                "--max-target-nodes",
                "10",
                "@office",
                "reload",
                "--json",
            ]
        )
        l2_den = json.loads(capsys.readouterr().out)
        assert l2_den["decision"] == "denied"
        assert "L2_DESTRUCTIVE" in l2_den["tiers"]
        assert "server1@office" in l2_den["resolved_nodes"]

        # Human Rich panel output succeeds
        qol_app.start(["ai", "--mcp", "explain", "router1", "show version"])
        _ = capsys.readouterr()

        # Nonexistent node and invalid --os override exit 1 cleanly
        for bad_explain in (
            ["ai", "--mcp", "explain", "does_not_exist", "show version", "--json"],
            ["ai", "--mcp", "explain", "router1", "show version", "--os", "", "--json"],
            ["ai", "--mcp", "explain", "router1", "show version", "--os", "cisco!bad", "--json"],
        ):
            with pytest.raises(SystemExit) as exc:
                qol_app.start(bad_explain)
            assert exc.value.code == 1
            err_doc = json.loads(capsys.readouterr().out)
            assert err_doc["status"] == "error"

        # Dry-run isolation: 0 threads spawned, 0 files/dirs written in empty sandbox, run() blocked
        iso_dir = tmp_path / "iso_sandbox"
        iso_dir.mkdir()
        threads_before = threading.active_count()
        qol_app.start(
            [
                "ai",
                "--mcp",
                "explain",
                "router1",
                "show version",
                "--inventory-mode",
                "approval",
                "--proposal-dir",
                str(iso_dir / "proposals"),
                "--proposal-key-file",
                str(iso_dir / "prop.key"),
                "--audit-log",
                str(iso_dir / "audit.jsonl"),
                "--backup-dir",
                str(iso_dir / "backups"),
                "--json",
            ]
        )
        _ = json.loads(capsys.readouterr().out)
        assert list(iso_dir.iterdir()) == []
        assert threading.active_count() <= threads_before

        dry_srv = ConnpyMCPServer(
            config=qol_config,
            services=qol_app.services,
            trust=False,
            dry_run=True,
        )
        with pytest.raises(RuntimeError):
            dry_srv.run()

    def test_live_mcp_tag_target_gate_and_playbook_execution(
        self, qol_config: configfile
    ) -> None:
        svcs = ServiceProvider(qol_config)
        # 1. allow_wildcards=False -> tag: denied across run_commands, test_commands, run_playbook
        srv_locked = ConnpyMCPServer(
            config=qol_config,
            services=svcs,
            trust=False,
            policy={"allow_wildcards": False, "block_jumphosts": False},
        )
        pb_tag_yaml = yaml.safe_dump(
            {
                "tasks": [
                    {
                        "name": "tag-task",
                        "action": "run",
                        "nodes": "tag:os=6wind",
                        "commands": ["show version"],
                        "output": "stdout",
                    }
                ]
            }
        )
        with (
            patch.object(svcs.execution, "run_commands", side_effect=AssertionError),
            patch.object(svcs.execution, "test_commands", side_effect=AssertionError),
        ):
            r_den = srv_locked.run_commands("tag:os=6wind", ["show version"])
            t_den = srv_locked.test_commands("tag:os=6wind", ["show version"], ["6wind"])
            p_den = srv_locked.run_playbook(pb_tag_yaml)
            assert r_den["status"] == "denied"
            assert t_den["status"] == "denied"
            assert p_den["status"] == "denied"

        # 2. allow_wildcards=True still enforces max_target_nodes
        srv_capped = ConnpyMCPServer(
            config=qol_config,
            services=svcs,
            trust=False,
            policy={"allow_wildcards": True, "block_jumphosts": False, "max_target_nodes": 1},
        )
        with patch.object(svcs.execution, "run_commands", side_effect=AssertionError):
            r_cap = srv_capped.run_commands("tag:os=6wind", ["show version"])
            assert r_cap["status"] == "denied"

        # 3. allow_wildcards=True + sufficient max_target_nodes -> authorized pinned execution
        srv_open = ConnpyMCPServer(
            config=qol_config,
            services=svcs,
            trust=False,
            policy={"allow_wildcards": True, "block_jumphosts": False, "max_target_nodes": 5},
        )
        with (
            patch.object(
                svcs.execution,
                "run_commands",
                return_value={
                    "router1": {"status": 0, "output": "ok"},
                    "server1@office": {"status": 0, "output": "ok"},
                },
            ) as mock_run,
            patch.object(
                svcs.execution,
                "test_commands",
                return_value={
                    "router1": {"assertions": {"6wind": True}, "status": 0, "output": "6wind"},
                    "server1@office": {"assertions": {"6wind": True}, "status": 0, "output": "6wind"},
                },
            ) as mock_test,
        ):
            r_ok = srv_open.run_commands("tag:os=6wind", ["show version"])
            t_ok = srv_open.test_commands("tag:os=6wind", ["show version"], ["6wind"])
            p_ok = srv_open.run_playbook(pb_tag_yaml)
            assert r_ok["status"] == "success"
            assert t_ok["status"] == "success"
            assert p_ok["status"] == "success"
            assert mock_run.call_count == 2
            assert mock_test.call_count == 1


# =============================================================================
# 4. Lazy Import Isolation & Pinned-Regex Bound Helpers in `RunHandler`
# =============================================================================


class TestRunHandlerLazyImports:
    """Verify RunHandler defers heavy imports while preserving runtime parity."""

    def test_pinned_regex_cap_parity_and_dynamic_positive_override(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert rh_mod._DEFAULT_MAX_PINNED_REGEX_CHARS == MAX_PINNED_REGEX_CHARS == 65536
        assert rh_mod._get_max_pinned_regex_chars() == MAX_PINNED_REGEX_CHARS

        monkeypatch.setattr("connpy.grpc_layer.stubs.MAX_PINNED_REGEX_CHARS", 32)
        assert rh_mod._get_max_pinned_regex_chars() == 32
        assert rh_mod.RunHandler._pin_confirmed_targets(["a"]) == [r"(?-i:\Aa\Z)"]
        with pytest.raises(InvalidConfigurationError):
            rh_mod.RunHandler._pin_confirmed_targets(["a" * 64])

    @pytest.mark.parametrize(
        "bad_limit",
        [False, True, 0, -5, "65536", None],
        ids=["bool_false", "bool_true", "zero", "negative", "str_num", "none"],
    )
    def test_pinned_regex_cap_malformed_values_fallback_to_default(
        self, monkeypatch: pytest.MonkeyPatch, bad_limit: Any
    ) -> None:
        monkeypatch.setattr("connpy.grpc_layer.stubs.MAX_PINNED_REGEX_CHARS", bad_limit)
        assert rh_mod._get_max_pinned_regex_chars() == 65536
        assert rh_mod.RunHandler._pin_confirmed_targets(["a" * 40000]) == [
            rf"(?-i:\A{'a' * 40000}\Z)"
        ]
        with pytest.raises(InvalidConfigurationError):
            rh_mod.RunHandler._pin_confirmed_targets(["a" * 65540])

    def test_pinned_regex_cap_without_loaded_stubs_does_not_import_stubs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delitem(sys.modules, "connpy.grpc_layer.stubs", raising=False)
        assert rh_mod._get_max_pinned_regex_chars() == 65536
        assert rh_mod.RunHandler._pin_confirmed_targets(["a" * 40000]) == [
            rf"(?-i:\A{'a' * 40000}\Z)"
        ]
        with pytest.raises(InvalidConfigurationError):
            rh_mod.RunHandler._pin_confirmed_targets(["a" * 65540])
        assert "connpy.grpc_layer.stubs" not in sys.modules

    def test_deferred_import_branches_functional_parity(self, qol_config: configfile) -> None:
        class _ResolverNodesSvc:
            def resolve_public_node_metadata(self, _nid: str) -> dict[str, Any]:
                return {
                    "host": "2001:db8::10\x1b[31m",
                    "port": "830",
                    "protocol": "netconf",
                    "os": "iosxe",
                    "jumphost": "enc:v2:secret",
                }

        class _WideOnlyNodesSvc:
            def list_nodes_wide(self, _raw_filter: str) -> list[dict[str, Any]]:
                return [
                    {
                        "node": "edge10",
                        "host": "2001:db8::10\x1b[31m",
                        "port": "830",
                        "protocol": "netconf",
                        "os": "iosxe",
                        "jumphost": "ENC:legacy",
                    }
                ]

        handler_res = rh_mod.RunHandler(
            SimpleNamespace(services=SimpleNamespace(nodes=_ResolverNodesSvc()), config=None)
        )
        resolved_rows = handler_res._resolve_public_nodes_info(["edge10"])
        assert len(resolved_rows) == 1
        assert (
            resolved_rows[0]["host"]
            == _scrub_public_field("2001:db8::10\x1b[31m")
            == "2001:db8::10"
        )
        assert (
            resolved_rows[0]["host_port"]
            == format_host_port_display(resolved_rows[0]["host"], "830")
            == "[2001:db8::10]:830"
        )
        assert resolved_rows[0]["jumphost"] == "[REDACTED]"

        handler_wide = rh_mod.RunHandler(
            SimpleNamespace(services=SimpleNamespace(nodes=_WideOnlyNodesSvc()), config=None)
        )
        wide_rows = handler_wide._resolve_public_nodes_info(["edge10"], raw_filter="edge10")
        assert len(wide_rows) == 1
        assert wide_rows[0]["host"] == "2001:db8::10"
        assert wide_rows[0]["host_port"] == "[2001:db8::10]:830"
        assert wide_rows[0]["jumphost"] == "[REDACTED]"

        handler_cfg = rh_mod.RunHandler(SimpleNamespace(services=None, config=qol_config))
        assert handler_cfg._resolve_cli_node_meta_and_secrets("edge10", redact_enabled=False) == (
            {},
            set(),
        )
        meta_on, secrets_on = handler_cfg._resolve_cli_node_meta_and_secrets(
            "edge10", redact_enabled=True
        )
        assert meta_on == {}
        assert "secret-password-edge10" in secrets_on

        assert (
            handler_cfg._build_cli_results_list(
                {}, commands=["show version"], is_test=False, redact_enabled=False
            )
            == []
        )
        built = handler_cfg._build_cli_results_list(
            {"edge10": {"output": "ok", "status": 0}},
            commands=["show version"],
            is_test=False,
            redact_enabled=False,
        )
        assert len(built) == 1
        assert built[0]["node"] == "edge10"
        assert built[0]["returncode"] == 0
        assert built[0]["stdout"] == "ok"
        assert rh_mod.RunHandler._compute_cli_status(built, is_test=False) == "success"

        built_redacted = handler_cfg._build_cli_results_list(
            {"edge10": {"output": "pw=secret-password-edge10", "status": 0}},
            commands=["show version"],
            is_test=False,
            redact_enabled=True,
        )
        assert len(built_redacted) == 1
        assert built_redacted[0]["redacted_secrets_count"] >= 1
        assert "secret-password-edge10" not in built_redacted[0]["stdout"]

    def test_lazy_sanitize_cli_display_parity_and_keyword_only(self) -> None:
        for sample in ("\x1b[31m[bold]node\n1[/bold]", None):
            for single_line in (False, True):
                assert rh_mod._sanitize_cli_display(sample, single_line=single_line) == (
                    mcp_sanitize_cli_display(sample, single_line=single_line)
                )

        with pytest.raises(TypeError):
            rh_mod._sanitize_cli_display("x", True)

    def test_concurrent_lazy_helpers_thread_safe(self) -> None:
        workers = 8
        barrier = threading.Barrier(workers)
        outcomes: list[tuple[int, list[str], str]] = []
        lock = threading.Lock()

        def _worker() -> None:
            barrier.wait(timeout=5.0)
            cap = rh_mod._get_max_pinned_regex_chars()
            pinned = rh_mod.RunHandler._pin_confirmed_targets(["router1"])
            san = rh_mod._sanitize_cli_display("\x1b[31m[bold]x\ny[/bold]", single_line=True)
            with lock:
                outcomes.append((cap, pinned, san))

        threads = [threading.Thread(target=_worker) for _ in range(workers)]
        for thr in threads:
            thr.start()
        for thr in threads:
            thr.join(timeout=5.0)

        assert len(outcomes) == workers
        expected_san = mcp_sanitize_cli_display("\x1b[31m[bold]x\ny[/bold]", single_line=True)
        assert all(
            cap == 65536 and pinned == [r"(?-i:\Arouter1\Z)"] and san == expected_san
            for cap, pinned, san in outcomes
        )

    def test_isolated_subprocess_run_handler_lazy_import_skips_heavy_modules(
        self, tmp_path: Path
    ) -> None:
        repo_root = str(Path(__file__).resolve().parents[2])
        env = _worktree_subprocess_env(repo_root)
        env["HOME"] = str(tmp_path)
        env["XDG_CONFIG_HOME"] = str(tmp_path / ".config")
        script = (
            "import sys; "
            "from types import SimpleNamespace; "
            "import connpy.cli.run_handler as rh; "
            "assert rh.RunHandler._pin_confirmed_targets(['router1']) "
            "== [r'(?-i:\\Arouter1\\Z)']; "
            "h = rh.RunHandler(SimpleNamespace(services=None, config=None)); "
            "assert h._resolve_public_nodes_info([]) == []; "
            "assert h._resolve_public_nodes_info(['router1'])[0]['host_port'] == '-'; "
            "assert h._resolve_cli_node_meta_and_secrets("
            "'router1', redact_enabled=False) == ({}, set()); "
            "assert h._build_cli_results_list("
            "{}, commands=['id'], is_test=False, redact_enabled=False) == []; "
            "forbidden = ("
            "'grpc', "
            "'connpy.grpc_layer.stubs', "
            "'connpy.services', "
            "'connpy.services.node_service', "
            "'connpy.mcp_core', "
            "'connpy.mcp_core.models', "
            "'connpy.mcp_core.redactor', "
            "'connpy.mcp_core.proposals'"
            "); "
            "loaded = [m for m in forbidden if m in sys.modules]; "
            "assert not loaded, f'Unexpected heavy modules loaded: {loaded}'"
        )
        proc = subprocess.run(
            [sys.executable, "-c", script],
            cwd=repo_root,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
