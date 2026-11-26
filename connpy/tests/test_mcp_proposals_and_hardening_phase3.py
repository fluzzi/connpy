"""Comprehensive TDD test suite for SPEC-08 Phase 3: Durable Proposal Store, Offline CLI & Phase 2 Hardenings."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
import yaml

from connpy.cli.ai_handler import (
    AIHandler,
    _parse_serve_cli_args,
    _ProposalsArgumentParser,
)
from connpy.completion import _build_tree
from connpy.configfile import ConcurrentModificationError, configfile
from connpy.mcp_core import (
    MAX_PLAYBOOK_YAML_BYTES,
    MAX_PROPOSAL_DIFF_CHARS,
    ExecutionStatus,
    PolicyConfig,
    ProposalCapacityError,
    ProposalExecutor,
    ProposalExpiredError,
    ProposalIntegrityError,
    ProposalReplayError,
    ProposalStaleInventoryError,
    ProposalStore,
    ProposalValidationError,
    build_simulated_proposal_diff,
    compute_mutation_fingerprint,
    payload_has_plaintext_secrets,
    resolve_effective_os_from_raw,
    validate_and_normalize_node_payload,
)
from connpy.mcp_core.proposals import _sanitize_cli_display
from connpy.mcp_server import ConnpyMCPServer
from connpy.services.exceptions import InvalidConfigurationError
from connpy.services.node_service import NodeService, _merge_cloned_tags
from connpy.services.provider import ServiceProvider


@pytest.fixture(scope="module")
def shared_osk_pem() -> bytes:
    """Generate one RSA-2048 keypair per module to keep test runtime fast."""
    from Crypto.PublicKey import RSA

    return RSA.generate(2048).export_key()


def _encrypt_with_pem(pem_bytes: bytes, plaintext: str) -> str:
    from Crypto.Cipher import PKCS1_OAEP
    from Crypto.PublicKey import RSA

    key = RSA.import_key(pem_bytes)
    cipher = PKCS1_OAEP.new(key.publickey())
    return str(cipher.encrypt(plaintext.encode("utf-8")))


def _decrypt_with_pem(pem_bytes: bytes, blob_repr: str) -> str:
    from Crypto.Cipher import PKCS1_OAEP
    from Crypto.PublicKey import RSA

    from connpy.mcp_core.proposals import _decode_rsa_bytes_literal

    raw_ct = _decode_rsa_bytes_literal(blob_repr)
    assert raw_ct is not None
    key = RSA.import_key(pem_bytes)
    return PKCS1_OAEP.new(key).decrypt(raw_ct).decode("utf-8")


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


def _sha256_file_tag(path: str) -> str:
    with open(path, "rb") as fp:
        return f"file:sha256:{hashlib.sha256(fp.read()).hexdigest()}"


def _make_app(conf_path: str) -> SimpleNamespace:
    cfg = configfile(conf_path)
    return SimpleNamespace(config=cfg, services=ServiceProvider(cfg))


def _run_proposals_cli(conf_path: str, tokens: list[str], *, capsys) -> tuple[int, str, str]:
    app = _make_app(conf_path)
    handler = AIHandler(app)
    rc = 0
    try:
        handler.configure_mcp(SimpleNamespace(mcp=["proposals", *tokens], trust=False))
    except SystemExit as exc:
        rc = int(exc.code) if isinstance(exc.code, int) else 1
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def _resign_proposal_file(prop_path: Path, hmac_key: bytes, data: dict) -> None:
    """Test helper to re-sign proposal_digest/diff_sha256/decision_digest after controlled test edits."""
    from connpy.mcp_core.proposals import (
        ProposalRecord,
        _compute_decision_digest,
        _compute_proposal_digest,
    )

    data["diff_sha256"] = f"sha256:{hashlib.sha256(data['diff'].encode('utf-8')).hexdigest()}"
    rec = ProposalRecord.from_dict(data)
    data["proposal_digest"] = _compute_proposal_digest(hmac_key, rec)
    rec = ProposalRecord.from_dict(data)
    if data.get("status", "pending") != "pending":
        data["decision_digest"] = _compute_decision_digest(hmac_key, rec)
    else:
        data["decision_digest"] = None
    prop_path.write_text(json.dumps(data, sort_keys=True, separators=(",", ":")), encoding="utf-8")


# =============================================================================
# Block 3A.1: Durable Store, Atomic Writes, Import DAG, Immutability & Restart
# =============================================================================


class TestPhase3StoreAndStartup:
    def test_mcp_core_import_dag_no_mcp_server_cycle(self):
        repo_root = str(Path(__file__).resolve().parents[2])
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys, connpy.mcp_core; assert 'connpy.mcp_server' not in sys.modules",
            ],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr

    def test_store_init_permissions_key_validation_and_external_key_rules(self, tmp_path):
        prop_dir = tmp_path / "proposals"
        store = ProposalStore(str(prop_dir), create_key=True, read_only=False)
        assert store.verify_writable() is True

        assert stat.S_IMODE(os.stat(prop_dir).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(prop_dir / ".proposal_hmac.key").st_mode) == 0o600
        assert stat.S_IMODE(os.stat(prop_dir / ".consumed_nonces.json").st_mode) == 0o600

        # Non-default key file is NEVER auto-created even with create_key=True
        ext_missing = tmp_path / "missing_ext.key"
        ext_store = ProposalStore(
            str(tmp_path / "ext_store"),
            proposal_key_file=str(ext_missing),
            create_key=True,
        )
        with pytest.raises(ProposalIntegrityError, match="not found"):
            ext_store.verify_writable()
        assert not ext_missing.exists()

        # 0-byte key fails closed
        zero_key = tmp_path / "zero.key"
        zero_key.write_bytes(b"")
        os.chmod(zero_key, 0o600)
        with pytest.raises(ProposalIntegrityError, match="length"):
            ProposalStore(
                str(tmp_path / "zero_store"),
                proposal_key_file=str(zero_key),
                create_key=False,
            ).verify_writable()

        # 31-byte key fails closed
        short_key = tmp_path / "short.key"
        short_key.write_bytes(b"a" * 31)
        os.chmod(short_key, 0o600)
        with pytest.raises(ProposalIntegrityError, match="length"):
            ProposalStore(
                str(tmp_path / "short_store"),
                proposal_key_file=str(short_key),
                create_key=False,
            ).verify_writable()

    def test_torn_write_temp_files_and_concurrent_lockless_reader(self, tmp_path):
        prop_dir = tmp_path / "proposals"
        inv_dir = tmp_path / "inv"
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})
        inv_hash = _sha256_file_tag(conf_path)
        store = ProposalStore(str(prop_dir), create_key=True)
        store.verify_writable()

        # Inject torn temporary files matching crash mid-write before os.replace
        (prop_dir / ".prop_20260101T000000Z_deadbeef.json.tmp.abcd").write_text(
            "{corrupt", encoding="utf-8"
        )
        (prop_dir / ".consumed_nonces.json.tmp.1234").write_text("{corrupt", encoding="utf-8")

        p_init = store.create_proposal(
            action="update_node",
            target="r1",
            before_inventory_hash=inv_hash,
            mutation_fingerprint=compute_mutation_fingerprint(store.hmac_key, {"n": 0}),
            mutation={"unique_id": "r1", "updates": {"port": 2222}},
            diff="-  port: 22\n+  port: 2222\n",
        )

        # Concurrent writer + lockless read_only reader stress
        ro_store = ProposalStore(str(prop_dir), create_key=False, read_only=True)
        errors: list[Exception] = []
        stop_ev = threading.Event()

        def _writer() -> None:
            try:
                for i in range(1, 15):
                    store.create_proposal(
                        action="update_node",
                        target="r1",
                        before_inventory_hash=inv_hash,
                        mutation_fingerprint=compute_mutation_fingerprint(
                            store.hmac_key, {"n": i}
                        ),
                        mutation={"unique_id": "r1", "updates": {"port": 2200 + i}},
                        diff=f"-  port: 22\n+  port: {2200 + i}\n",
                    )
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)
            finally:
                stop_ev.set()

        def _reader() -> None:
            try:
                while not stop_ev.is_set():
                    res = ro_store.list_proposals()
                    assert res["integrity_failures"] == []
                    ro_store.get_proposal(p_init.proposal_id)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        tw = threading.Thread(target=_writer)
        tr = threading.Thread(target=_reader)
        tw.start()
        tr.start()
        tw.join(timeout=10)
        stop_ev.set()
        tr.join(timeout=10)
        assert not errors
        assert ro_store.list_proposals()["pending_count"] == 15

    def test_tmp_default_dir_wrong_uid_startup_dos_fails_closed(self, tmp_path, monkeypatch):
        fake_tmp = tmp_path / "shared_tmp"
        fake_tmp.mkdir(mode=0o777)
        target_dir = fake_tmp / f"connpy_mcp_proposals_{os.getuid()}"
        target_dir.mkdir(mode=0o700)

        inv_dir = tmp_path / "inv"
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})
        target_ino = os.stat(target_dir).st_ino
        orig_fstat = os.fstat

        def _fake_fstat(fd: int):
            st = orig_fstat(fd)
            if st.st_ino == target_ino:
                vals = list(st)
                vals[4] = os.getuid() + 9999
                return os.stat_result(vals)
            return st

        monkeypatch.setattr(tempfile, "gettempdir", lambda: str(fake_tmp))
        monkeypatch.setattr(os, "fstat", _fake_fstat)

        with pytest.raises(OSError, match="unexpected uid"):
            ConnpyMCPServer(
                config=configfile(conf_path),
                policy={"inventory_mode": "approval", "audit_log_path": "stderr"},
            )

    def test_restart_persistence_hot_reload_policy_immutability_and_tool_gating(self, tmp_path):
        inv_dir = tmp_path / "inv"
        prop_dir = tmp_path / "proposals"
        conf_path = _write_inventory(
            inv_dir,
            connections={"r1": _base_node("r1")},
            config_sec={
                "default_context": "all",
                "contexts": {},
            },
        )
        # Verify tool gating: readonly / readwrite NEVER expose proposal tools or allocate store
        for mode in ("readonly", "readwrite"):
            srv_other = ConnpyMCPServer(
                config=configfile(conf_path),
                policy={"inventory_mode": mode, "audit_log_path": "stderr"},
            )
            assert srv_other.proposal_store is None
            assert srv_other.list_proposals()["status"] == "denied"
            assert srv_other.get_proposal("prop_20260101T000000Z_deadbeef")["status"] == "denied"
            assert srv_other.get_active_context()["proposal_store_available"] is False
            tool_names = set(srv_other.server._tool_manager._tools.keys())
            assert "list_proposals" not in tool_names
            assert "get_proposal" not in tool_names

        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "proposal_dir": str(prop_dir),
                "audit_log_path": "stderr",
            },
        )
        tool_names = set(srv.server._tool_manager._tools.keys())
        assert "list_proposals" in tool_names
        assert "get_proposal" in tool_names
        assert not any(
            t for t in tool_names if any(k in t for k in ("approve", "reject", "execute_proposal"))
        )
        assert srv.get_active_context()["approval_mode"] == "cli-signed"
        assert srv.get_active_context()["proposal_store_available"] is True

        prop = srv.update_node("r1", {"port": 2222})
        pid = prop["proposal_id"]
        assert srv.get_health_status()["pending_proposals"] == 1

        # Verify get_proposal / list_proposals sanitize secrets and omit nonce
        lp = srv.list_proposals()
        assert lp["pending_count"] == 1
        assert "nonce" not in lp["proposals"][0]
        gp = srv.get_proposal(pid)
        assert gp["status"] == "success"
        assert "nonce" not in gp["proposal"]

        # Modify config.yaml YAML policy section & hot-reload: policy & store MUST remain frozen
        orig_store = srv.proposal_store
        orig_policy_hash = srv.policy_engine.policy_hash
        with open(conf_path, encoding="utf-8") as fp:
            raw_doc = yaml.safe_load(fp)
        raw_doc["mcp"] = {
            "policy": {
                "inventory_mode": "readwrite",
                "allow_os_retag": True,
                "proposal_dir": str(tmp_path / "other_proposals"),
            }
        }
        raw_doc["connections"]["r2"] = _base_node("r2", host="10.0.0.2")
        with open(conf_path, "w", encoding="utf-8") as fp:
            yaml.safe_dump(raw_doc, fp, sort_keys=False)

        rel = srv.reload_inventory(force=True)
        assert rel["reloaded"] is True
        assert srv.proposal_store is orig_store
        assert srv.policy_engine.policy_hash == orig_policy_hash
        assert srv.policy_engine.config.inventory_mode == "approval"
        assert "r2" in srv.list_nodes()

        # New server instance reloads existing store from disk transparently
        srv_restarted = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "proposal_dir": str(prop_dir),
                "audit_log_path": "stderr",
            },
        )
        assert srv_restarted.list_proposals()["proposals"][0]["proposal_id"] == pid

    def test_cli_list_show_read_only_zero_side_effects_and_integrity_failures(
        self, tmp_path, capsys
    ):
        inv_dir = tmp_path / "inv"
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})
        uninit_dir = tmp_path / "never_created"

        rc, out, _ = _run_proposals_cli(
            conf_path,
            ["list", "--json", "--proposal-dir", str(uninit_dir)],
            capsys=capsys,
        )
        assert rc == 0
        data = json.loads(out)
        assert data["store_initialized"] is False
        assert data["proposals"] == []
        assert not uninit_dir.exists()

        empty_dir = tmp_path / "empty_existing"
        empty_dir.mkdir(mode=0o755)
        rc2, _, _ = _run_proposals_cli(
            conf_path,
            ["show", "prop_20260101T000000Z_deadbeef", "--proposal-dir", str(empty_dir)],
            capsys=capsys,
        )
        assert rc2 == 2
        assert list(empty_dir.iterdir()) == []

        # Tampered proposal reported in list_proposals integrity_failures
        prop_dir = tmp_path / "prop_real"
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "proposal_dir": str(prop_dir),
                "audit_log_path": "stderr",
            },
        )
        p1 = srv.update_node("r1", {"port": 2022})["proposal_id"]
        p2 = srv.update_node("r1", {"port": 2023})["proposal_id"]
        bad_file = prop_dir / f"{p2}.json"
        doc = json.loads(bad_file.read_text(encoding="utf-8"))
        doc["target"] = "tampered_target"
        bad_file.write_text(json.dumps(doc), encoding="utf-8")

        lp = srv.list_proposals()
        assert len(lp["proposals"]) == 1
        assert lp["proposals"][0]["proposal_id"] == p1
        assert p2 in lp["integrity_failures"]
        assert p2 in lp["integrity_failure_details"]


# =============================================================================
# Block 3A.2: Offline CLI Workflow E2E, WYSIWYS, Parity & Guards
# =============================================================================


class TestPhase3OfflineCLIE2EAndWYSIWYS:
    def test_wysiwys_escaping_secret_rotation_banner_and_oversized_diff(
        self, tmp_path, shared_osk_pem, capsys
    ):
        inv_dir = tmp_path / "inv"
        prop_dir = tmp_path / "proposals"
        enc_pw = _encrypt_with_pem(shared_osk_pem, "InitialPw99")
        conf_path = _write_inventory(
            inv_dir,
            connections={"r1": _base_node("r1", password=enc_pw)},
            osk_pem=shared_osk_pem,
        )
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "proposal_dir": str(prop_dir),
                "audit_log_path": "stderr",
            },
        )
        # Rotate password AND host="prod-router" with password="prod" (substrings safe)
        prop_rot = srv.update_node("r1", {"password": "prod", "host": "prod-router"})
        assert prop_rot["status"] == ExecutionStatus.APPROVAL_REQUIRED.value
        assert "password" in prop_rot["secret_fields_changed"]
        assert "*** (CHANGED)" in prop_rot["diff"]
        assert "prod-router" in prop_rot["diff"]
        assert any("Credentials modified/cleared" in w for w in prop_rot["warnings"])

        rc, out, _ = _run_proposals_cli(
            conf_path,
            ["show", prop_rot["proposal_id"], "--proposal-dir", str(prop_dir)],
            capsys=capsys,
        )
        assert rc == 0
        assert "WARNING [CREDENTIALS MODIFIED]" in out
        assert "*** (CHANGED)" in out

        # Inject ANSI/Rich/C1/BiDi controls into a signed proposal's diff/target/warnings
        store = srv.proposal_store
        inv_hash = _sha256_file_tag(conf_path)
        bad_txt = "host\x1b[31m[bold red]evil[/bold red]\x9b\u202ehijack"
        p_ctrl = store.create_proposal(
            action="update_node",
            target="r1",
            before_inventory_hash=inv_hash,
            policy_hash=srv.policy_engine.policy_hash,
            semantic_policy_hash=srv.policy_engine.config.semantic_proposal_policy_hash(),
            mutation_fingerprint=compute_mutation_fingerprint(store.hmac_key, {"k": "ctrl"}),
            mutation={"unique_id": "r1", "updates": {"port": 2222}},
            diff=f"+  note: {bad_txt}\n",
            warnings=[bad_txt],
        )
        rc_ctrl, out_ctrl, _ = _run_proposals_cli(
            conf_path,
            ["show", p_ctrl.proposal_id, "--proposal-dir", str(prop_dir)],
            capsys=capsys,
        )
        assert rc_ctrl == 0
        assert "\x1b" not in out_ctrl
        assert "\x9b" not in out_ctrl
        assert "\u202e" not in out_ctrl
        assert "\\x1b" in out_ctrl
        assert "\\u202e" in out_ctrl
        assert "[bold red]" in out_ctrl
        assert _sanitize_cli_display("[bold red]x") == r"\[bold red]x"

        # Oversized diff (> MAX_PROPOSAL_DIFF_CHARS) rejected before create and by CLI
        with pytest.raises(ProposalValidationError, match="exceeds maximum"):
            store.create_proposal(
                action="update_node",
                target="r1",
                before_inventory_hash=inv_hash,
                mutation_fingerprint=compute_mutation_fingerprint(store.hmac_key, {"k": "big"}),
                mutation={"unique_id": "r1", "updates": {"port": 3333}},
                diff="+" + ("X" * (MAX_PROPOSAL_DIFF_CHARS + 50)),
            )

        # Signed oversized diff forged on disk is still refused by CLI show & approve
        prop_file = prop_dir / f"{p_ctrl.proposal_id}.json"
        doc = json.loads(prop_file.read_text(encoding="utf-8"))
        doc["diff"] = "+" + ("Z" * (MAX_PROPOSAL_DIFF_CHARS + 10))
        _resign_proposal_file(prop_file, store.hmac_key, doc)
        rc_big, _, err_big = _run_proposals_cli(
            conf_path,
            ["show", p_ctrl.proposal_id, "--proposal-dir", str(prop_dir)],
            capsys=capsys,
        )
        assert rc_big == 2
        assert "exceeds maximum" in " ".join(err_big.split())

    def test_semantic_policy_parity_between_serve_and_cli(self, tmp_path, capsys):
        inv_dir = tmp_path / "inv"
        prop_dir = tmp_path / "proposals"
        conf_path = _write_inventory(
            inv_dir,
            connections={"r1": _base_node("r1")},
            config_sec={
                "default_context": "all",
                "contexts": {},
                "mcp": {"policy": {"inventory_mode": "approval", "allow_os_retag": False}},
            },
        )
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "device_mode": "configure",
                "proposal_ttl_seconds": 300,
                "max_pending_proposals": 12,
                "proposal_dir": str(prop_dir),
                "audit_log_path": "stderr",
            },
        )
        pid = srv.update_node("r1", {"port": 2202})["proposal_id"]

        # Same YAML inventory rules with different ephemeral serve flags -> parity True
        rc, out, _ = _run_proposals_cli(
            conf_path,
            ["show", pid, "--json", "--proposal-dir", str(prop_dir)],
            capsys=capsys,
        )
        assert rc == 0
        show_doc = json.loads(out)
        assert show_doc["policy_changed_since_proposal"] is False

        # Overriding --allow-os-retag in CLI triggers genuine policy drift warning
        rc_drift, out_drift, _ = _run_proposals_cli(
            conf_path,
            ["show", pid, "--json", "--allow-os-retag", "--proposal-dir", str(prop_dir)],
            capsys=capsys,
        )
        assert rc_drift == 0
        assert json.loads(out_drift)["policy_changed_since_proposal"] is True

    def test_interactive_tty_non_tty_abort_and_server_active_env_guard(
        self, tmp_path, monkeypatch, capsys
    ):
        inv_dir = tmp_path / "inv"
        prop_dir = tmp_path / "proposals"
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "proposal_dir": str(prop_dir),
                "audit_log_path": "stderr",
            },
        )
        pid = srv.update_node("r1", {"port": 2299})["proposal_id"]

        # 1) ConnpyMCPServer.run() sets CONNPY_MCP_SERVER_ACTIVE=1 in env during run and cleans up
        observed_env: list[str | None] = []
        monkeypatch.setattr(
            srv.server,
            "run",
            lambda **kwargs: observed_env.append(os.environ.get("CONNPY_MCP_SERVER_ACTIVE")),
        )
        monkeypatch.delenv("CONNPY_MCP_SERVER_ACTIVE", raising=False)
        srv.run(transport="sse")
        assert observed_env == ["1"]
        assert "CONNPY_MCP_SERVER_ACTIVE" not in os.environ

        # 2) While CONNPY_MCP_SERVER_ACTIVE=1, --yes is blocked fail-closed
        monkeypatch.setenv("CONNPY_MCP_SERVER_ACTIVE", "1")
        rc_act, _, err_act = _run_proposals_cli(
            conf_path,
            ["approve", pid, "--yes", "--proposal-dir", str(prop_dir)],
            capsys=capsys,
        )
        assert rc_act == 2
        assert "CONNPY_MCP_SERVER_ACTIVE" in err_act
        assert srv.proposal_store.get_proposal(pid).status == "pending"
        monkeypatch.delenv("CONNPY_MCP_SERVER_ACTIVE")

        # 3) Non-TTY without --yes fails closed
        monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
        rc_nontty, _, err_nontty = _run_proposals_cli(
            conf_path,
            ["approve", pid, "--proposal-dir", str(prop_dir)],
            capsys=capsys,
        )
        assert rc_nontty == 2
        assert "--yes" in " ".join(err_nontty.split())
        assert srv.proposal_store.get_proposal(pid).status == "pending"

        # 4) Interactive TTY answering "n" renders full diff BEFORE Prompt.ask and leaves pending
        monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
        prompt_called_after_diff: list[bool] = []

        def _fake_prompt(prompt_text: str, default: str = "n") -> str:
            captured_before = capsys.readouterr().out
            prompt_called_after_diff.append("2299" in captured_before and "UNIFIED DIFF" in captured_before)
            return "n"

        with patch("connpy.cli.ai_handler.Prompt.ask", side_effect=_fake_prompt):
            rc_no, out_no, _ = _run_proposals_cli(
                conf_path,
                ["approve", pid, "--proposal-dir", str(prop_dir)],
                capsys=capsys,
            )
        assert rc_no == 0
        assert prompt_called_after_diff == [True]
        assert "remains pending" in out_no
        assert srv.proposal_store.get_proposal(pid).status == "pending"

    def test_e2e_cli_approve_all_4_actions_folder_with_children_corrupt_rsa_and_reject(
        self, tmp_path, shared_osk_pem, capsys
    ):
        inv_dir = tmp_path / "inv"
        prop_dir = tmp_path / "proposals"
        backup_dir = tmp_path / "backups"
        audit_file = tmp_path / "audit.jsonl"
        enc_src = _encrypt_with_pem(shared_osk_pem, "SrcPass99")

        conf_path = _write_inventory(
            inv_dir,
            connections={
                "r1": _base_node("r1", host="10.0.0.1", password=enc_src),
                "f_del": {
                    "type": "folder",
                    "child_a": _base_node("child_a", host="10.9.0.1"),
                },
            },
            osk_pem=shared_osk_pem,
        )

        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "allow_inventory_delete": True,
                "proposal_dir": str(prop_dir),
                "backup_dir": str(backup_dir),
                "audit_log_path": str(audit_file),
            },
        )

        # Action 1: add_node with plaintext password -> RSA encrypted at rest, approve, then decrypt
        p_add = srv.add_node("r_new", host="10.0.0.2", user="ops", password="PlainNewPassword1")
        assert p_add["status"] == ExecutionStatus.APPROVAL_REQUIRED.value
        assert "PlainNewPassword1" not in json.dumps(
            srv.proposal_store.get_proposal(p_add["proposal_id"]).to_dict()
        )
        rc, out, _ = _run_proposals_cli(
            conf_path,
            [
                "approve",
                p_add["proposal_id"],
                "-y",
                "--json",
                "--proposal-dir",
                str(prop_dir),
                "--backup-dir",
                str(backup_dir),
                "--audit-log",
                str(audit_file),
            ],
            capsys=capsys,
        )
        assert rc == 0
        res_add = json.loads(out)
        assert res_add["success"] is True
        assert os.path.exists(res_add["backup_path"])

        # Server CoW reload sees r_new and encrypted password decrypts cleanly
        assert "r_new" in srv.list_nodes()
        with open(conf_path, encoding="utf-8") as fp:
            on_disk = yaml.safe_load(fp)
        assert _decrypt_with_pem(shared_osk_pem, on_disk["connections"]["r_new"]["password"]) == (
            "PlainNewPassword1"
        )

        # Action 2: update_node -> approve
        p_upd = srv.update_node("r_new", {"port": 2222})
        rc, out, _ = _run_proposals_cli(
            conf_path,
            [
                "approve",
                p_upd["proposal_id"],
                "-y",
                "--json",
                "--proposal-dir",
                str(prop_dir),
                "--backup-dir",
                str(backup_dir),
                "--audit-log",
                str(audit_file),
            ],
            capsys=capsys,
        )
        assert rc == 0 and json.loads(out)["success"] is True

        # Action 3: clone_node (copy_secrets=False) -> approve
        p_clone = srv.clone_node("r1", "r1_clone", host="10.0.0.5", copy_secrets=False)
        assert p_clone["secrets_stripped"] is True
        rc, out, _ = _run_proposals_cli(
            conf_path,
            [
                "approve",
                p_clone["proposal_id"],
                "-y",
                "--json",
                "--proposal-dir",
                str(prop_dir),
                "--backup-dir",
                str(backup_dir),
                "--audit-log",
                str(audit_file),
            ],
            capsys=capsys,
        )
        assert rc == 0 and json.loads(out)["success"] is True

        # Action 4: delete_node folder with children -> approve
        p_del = srv.delete_node("@f_del", is_folder=True)
        rc, out, _ = _run_proposals_cli(
            conf_path,
            [
                "approve",
                p_del["proposal_id"],
                "-y",
                "--json",
                "--proposal-dir",
                str(prop_dir),
                "--backup-dir",
                str(backup_dir),
                "--audit-log",
                str(audit_file),
            ],
            capsys=capsys,
        )
        assert rc == 0 and json.loads(out)["success"] is True
        assert "@f_del" not in srv.list_folders()

        # Corrupt RSA ciphertext blob (>= 128 bytes) rejected cleanly BEFORE CAS write
        forged_blob = repr(b"\x01" * 256)
        p_bad_rsa = srv.add_node("r_bad_rsa", host="10.0.0.88", user="ops", password=forged_blob)
        with open(conf_path, "rb") as fp:
            before_bad_bytes = fp.read()
        rc_rsa, out_rsa, _ = _run_proposals_cli(
            conf_path,
            [
                "approve",
                p_bad_rsa["proposal_id"],
                "-y",
                "--json",
                "--proposal-dir",
                str(prop_dir),
                "--backup-dir",
                str(backup_dir),
                "--audit-log",
                str(audit_file),
            ],
            capsys=capsys,
        )
        assert rc_rsa == 2
        assert json.loads(out_rsa)["error_type"] == "ProposalValidationError"
        with open(conf_path, "rb") as fp:
            assert fp.read() == before_bad_bytes

        # reject --reason leaves config untouched and blocks subsequent approve
        p_rej = srv.update_node("r_new", {"port": 9999})
        rc_rej, out_rej, _ = _run_proposals_cli(
            conf_path,
            [
                "reject",
                p_rej["proposal_id"],
                "--reason",
                "too risky",
                "--json",
                "--proposal-dir",
                str(prop_dir),
                "--audit-log",
                str(audit_file),
            ],
            capsys=capsys,
        )
        assert rc_rej == 0
        assert json.loads(out_rej)["proposal_status"] == "rejected"
        rc_rep, out_rep, _ = _run_proposals_cli(
            conf_path,
            [
                "approve",
                p_rej["proposal_id"],
                "-y",
                "--json",
                "--proposal-dir",
                str(prop_dir),
            ],
            capsys=capsys,
        )
        assert rc_rep == 2
        assert json.loads(out_rep)["error_type"] == "ProposalReplayError"

        # Audit log contains both proposal_approve and proposal_reject events
        audit_lines = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        ev_types = {row["event_type"] for row in audit_lines}
        assert "proposal_approve" in ev_types
        assert "proposal_reject" in ev_types


# =============================================================================
# Block 3A.3: Tamper-Evidence, Missing Ledger, Crash Recovery, Clock & K8s Matrix
# =============================================================================


class TestPhase3SecurityTamperCrashAndK8s:
    def test_tamper_each_signed_field_and_ledger_raises_integrity_error(self, tmp_path):
        inv_dir = tmp_path / "inv"
        prop_dir = tmp_path / "proposals"
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "proposal_dir": str(prop_dir),
                "audit_log_path": "stderr",
            },
        )
        store = srv.proposal_store
        pid = srv.update_node("r1", {"port": 2222})["proposal_id"]
        prop_path = prop_dir / f"{pid}.json"
        orig_raw = prop_path.read_text(encoding="utf-8")

        tamper_cases: list[tuple[str, object]] = [
            ("mutation", {"unique_id": "r1", "updates": {"port": 9999}}),
            ("target", "other_node"),
            ("before_inventory_hash", "file:sha256:" + ("0" * 64)),
            ("before_osk_hash", "sha256:" + ("0" * 64)),
            ("diff", "+ hacked\n"),
            ("warnings", ["injected warning"]),
            ("extra_meta", {"injected": True}),
            ("expires_epoch", time.time() + 99999),
            ("mutation_fingerprint", "hmac-sha256:" + ("1" * 64)),
            ("enforce_context", False),
            ("proposal_digest", "hmac-sha256:" + ("a" * 64)),
        ]
        for field_name, bad_val in tamper_cases:
            doc = json.loads(orig_raw)
            doc[field_name] = bad_val
            prop_path.write_text(json.dumps(doc), encoding="utf-8")
            with pytest.raises(ProposalIntegrityError):
                store.get_proposal(pid)
        prop_path.write_text(orig_raw, encoding="utf-8")

        # Tampering decision_digest or applied status raises ProposalIntegrityError
        executor = ProposalExecutor(store, config_path=conf_path, backup_dir=str(tmp_path / "bak"))
        executor.approve_proposal(pid, reason="valid")
        approved_raw = prop_path.read_text(encoding="utf-8")
        doc_app = json.loads(approved_raw)
        doc_app["decision_reason"] = "forged reason"
        prop_path.write_text(json.dumps(doc_app), encoding="utf-8")
        with pytest.raises(ProposalIntegrityError):
            store.get_proposal(pid)
        prop_path.write_text(approved_raw, encoding="utf-8")

        # Tampering ledger file raises ProposalIntegrityError
        ledger_path = prop_dir / ".consumed_nonces.json"
        ledger_doc = json.loads(ledger_path.read_text(encoding="utf-8"))
        ledger_doc["counter"] = 999
        ledger_path.write_text(json.dumps(ledger_doc), encoding="utf-8")
        with pytest.raises(ProposalIntegrityError):
            store.get_proposal(pid)

    def test_single_missing_ledger_rule_fails_closed(self, tmp_path):
        inv_dir = tmp_path / "inv"
        prop_dir = tmp_path / "proposals"
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "proposal_dir": str(prop_dir),
                "audit_log_path": "stderr",
            },
        )
        pid = srv.update_node("r1", {"port": 2222})["proposal_id"]

        # Delete .consumed_nonces.json even when ONLY a pending proposal exists
        (prop_dir / ".consumed_nonces.json").unlink()
        lp = srv.proposal_store.list_proposals()
        assert "__ledger__" in lp["integrity_failures"]
        with pytest.raises(ProposalIntegrityError, match="Missing consumed nonces ledger"):
            srv.proposal_store.verify_writable()
        with pytest.raises(ProposalIntegrityError, match="Missing consumed nonces ledger"):
            srv.proposal_store.get_proposal(pid)
        executor = ProposalExecutor(
            srv.proposal_store, config_path=conf_path, backup_dir=str(tmp_path / "bak")
        )
        with pytest.raises(ProposalIntegrityError, match="Missing consumed nonces ledger"):
            executor.approve_proposal(pid)

    def test_fault_injection_crashes_and_cas_branch1_vs_branch2(self, tmp_path, capsys):
        inv_dir = tmp_path / "inv"
        prop_dir = tmp_path / "proposals"
        bak_dir = tmp_path / "backups"
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "proposal_dir": str(prop_dir),
                "backup_dir": str(bak_dir),
                "audit_log_path": "stderr",
            },
        )
        store = srv.proposal_store
        executor = ProposalExecutor(store, config_path=conf_path, backup_dir=str(bak_dir))

        # Fault 1: Crash between step g1 (<id>.json = applying) and step g2 (ledger write)
        pid_g1 = srv.update_node("r1", {"port": 2211})["proposal_id"]
        with (
            patch.object(store, "_write_ledger_locked", side_effect=OSError("crash before ledger")),
            pytest.raises(OSError, match="crash before ledger"),
        ):
            executor.approve_proposal(pid_g1)
        assert store.get_proposal(pid_g1).status == "applying"
        with pytest.raises(ProposalReplayError):
            executor.approve_proposal(pid_g1)

        # Fault 2: reject_proposal crash between <id>.json = rejected and ledger write
        pid_rej = srv.update_node("r1", {"port": 2212})["proposal_id"]
        with (
            patch.object(store, "_write_ledger_locked", side_effect=OSError("crash on reject ledger")),
            pytest.raises(OSError, match="crash on reject ledger"),
        ):
            executor.reject_proposal(pid_rej)
        assert store.get_proposal(pid_rej).status == "rejected"
        with pytest.raises(ProposalReplayError):
            executor.approve_proposal(pid_rej)

        # Fault 3: CAS Branch 1 (pre-replace ConcurrentModificationError -> applying -> failed)
        pid_b1 = srv.update_node("r1", {"port": 2213})["proposal_id"]
        with (
            patch.object(
                NodeService, "update_node", side_effect=ConcurrentModificationError("stale cas")
            ),
            pytest.raises(ProposalStaleInventoryError, match="Concurrent modification"),
        ):
            executor.approve_proposal(pid_b1)
        assert store.get_proposal(pid_b1).status == "failed"
        with pytest.raises(ProposalReplayError):
            executor.approve_proposal(pid_b1)

        # Fault 4: CAS Branch 2 (disk hash changed before failure raised -> stay applying, committed="unknown")
        pid_b2 = srv.update_node("r1", {"port": 2214})["proposal_id"]

        def _corrupt_and_fail(self_svc, unique_id, data, **kwargs):
            with open(conf_path, "a", encoding="utf-8") as fp:
                fp.write("\n# concurrent external modification\n")
            raise RuntimeError("ambiguous post-replace I/O error")

        with patch.object(NodeService, "update_node", new=_corrupt_and_fail):
            env_b2 = executor.approve_proposal(pid_b2)
        assert env_b2["status"] == "error"
        assert env_b2["success"] is False
        assert env_b2["committed"] == "unknown"
        assert env_b2["proposal_status"] == "applying"
        assert store.get_proposal(pid_b2).status == "applying"
        # CLI `show` displays applying recovery guidance cleanly
        rc_show, out_show, _ = _run_proposals_cli(
            conf_path,
            ["show", pid_b2, "--proposal-dir", str(prop_dir)],
            capsys=capsys,
        )
        assert rc_show == 0
        assert "WARNING [APPLYING RECOVERY]" in out_show

    def test_depth9_secret_inline_creds_mem_reject_and_keyed_dedupe(self, tmp_path):
        inv_dir = tmp_path / "inv"
        prop_dir = tmp_path / "proposals"
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})
        inv_hash = _sha256_file_tag(conf_path)
        store = ProposalStore(str(prop_dir), create_key=True)
        store.verify_writable()

        # Depth 9 nested payload fails closed
        deep: dict = {"password": "leak"}
        for _ in range(9):
            deep = {"nested": deep}
        with pytest.raises(ProposalValidationError, match="depth"):
            payload_has_plaintext_secrets(deep)
        with pytest.raises(ProposalValidationError, match="depth"):
            store.create_proposal(
                action="update_node",
                target="r1",
                before_inventory_hash=inv_hash,
                mutation_fingerprint=compute_mutation_fingerprint(store.hmac_key, {"d": 9}),
                mutation=deep,
                diff="+ x\n",
            )

        # Inline user:pass@ and key=value secret strings fail closed
        with pytest.raises(ProposalValidationError, match="Inline credentials"):
            store.create_proposal(
                action="update_node",
                target="r1",
                before_inventory_hash=inv_hash,
                mutation_fingerprint=compute_mutation_fingerprint(store.hmac_key, {"u": 1}),
                mutation={"unique_id": "r1", "updates": {"host": "user:pass@10.0.0.1"}},
                diff="+ host: safe\n",
            )
        with pytest.raises(ProposalValidationError, match="inline secret assignment"):
            store.create_proposal(
                action="update_node",
                target="r1",
                before_inventory_hash=inv_hash,
                mutation_fingerprint=compute_mutation_fingerprint(store.hmac_key, {"u": 2}),
                mutation={"unique_id": "r1", "updates": {"options": "-o secret=myval"}},
                diff="+ options: clean\n",
            )

        # Non-file mem: inventory hash fails closed
        with pytest.raises(ProposalValidationError, match="file:sha256"):
            store.create_proposal(
                action="update_node",
                target="r1",
                before_inventory_hash="mem:sha256:" + ("a" * 64),
                mutation_fingerprint=compute_mutation_fingerprint(store.hmac_key, {"m": 1}),
                mutation={"unique_id": "r1", "updates": {"port": 2222}},
                diff="+ port: 2222\n",
            )

        # Unencrypted password inside mutation fails closed even if called directly on store
        with pytest.raises(ProposalValidationError, match="unencrypted plaintext secrets"):
            store.create_proposal(
                action="update_node",
                target="r1",
                before_inventory_hash=inv_hash,
                mutation_fingerprint=compute_mutation_fingerprint(store.hmac_key, {"p": 1}),
                mutation={"unique_id": "r1", "updates": {"password": "SecretPassword!"}},
                diff="+ password: '*** (CHANGED)'\n",
            )

    def test_keyed_dedupe_with_plaintext_passwords_and_enforce_context_separation(
        self, tmp_path, shared_osk_pem
    ):
        inv_dir = tmp_path / "inv"
        prop_dir = tmp_path / "proposals"
        conf_path = _write_inventory(
            inv_dir,
            connections={"r1": _base_node("r1")},
            osk_pem=shared_osk_pem,
        )
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "proposal_dir": str(prop_dir),
                "audit_log_path": "stderr",
            },
        )
        r1_a = srv.update_node("r1", {"password": "PasswordOne!"})
        r1_b = srv.update_node("r1", {"password": "PasswordOne!"})
        r2 = srv.update_node("r1", {"password": "PasswordTwo!"})
        assert r1_a["proposal_id"] == r1_b["proposal_id"]
        assert r1_b["deduplicated"] is True
        assert r2["proposal_id"] != r1_a["proposal_id"]
        assert r2["deduplicated"] is False

        # enforce_context mismatch creates distinct proposal (no false dedupe)
        srv.services.enforce_context = False
        r1_noctx = srv.update_node("r1", {"password": "PasswordOne!"})
        assert r1_noctx["proposal_id"] != r1_a["proposal_id"]

    def test_clock_skew_rollback_after_ledger_prune_capacity_sweep_and_stale_osk(
        self, tmp_path, shared_osk_pem
    ):
        inv_dir = tmp_path / "inv"
        prop_dir = tmp_path / "proposals"
        conf_path = _write_inventory(
            inv_dir,
            connections={"r1": _base_node("r1")},
            osk_pem=shared_osk_pem,
        )
        inv_hash = _sha256_file_tag(conf_path)
        clock = [1_700_000_000.0]
        store = ProposalStore(
            str(prop_dir),
            ttl_seconds=60,
            max_pending_proposals=2,
            create_key=True,
            now_fn=lambda: clock[0],
        )
        store.verify_writable()
        executor = ProposalExecutor(
            store, config_path=conf_path, key_path=str(inv_dir / ".osk"), backup_dir=str(tmp_path / "bak")
        )

        sim_p1 = build_simulated_proposal_diff(
            configfile(conf_path),
            "update_node",
            "r1",
            {"unique_id": "r1", "updates": {"port": 2201}},
            enforce_context=True,
        )
        # Create 2 pending proposals (hits max_pending_proposals=2); 3rd triggers ProposalCapacityError
        p1 = store.create_proposal(
            action="update_node",
            target="r1",
            before_inventory_hash=inv_hash,
            mutation_fingerprint=compute_mutation_fingerprint(store.hmac_key, {"k": 1}),
            mutation={"unique_id": "r1", "updates": {"port": 2201}},
            diff=sim_p1["diff"],
        )
        p2 = store.create_proposal(
            action="update_node",
            target="r1",
            before_inventory_hash=inv_hash,
            mutation_fingerprint=compute_mutation_fingerprint(store.hmac_key, {"k": 2}),
            mutation={"unique_id": "r1", "updates": {"port": 2202}},
            diff="-  port: 22\n+  port: 2202\n",
        )
        with pytest.raises(ProposalCapacityError):
            store.create_proposal(
                action="update_node",
                target="r1",
                before_inventory_hash=inv_hash,
                mutation_fingerprint=compute_mutation_fingerprint(store.hmac_key, {"k": 3}),
                mutation={"unique_id": "r1", "updates": {"port": 2203}},
                diff="-  port: 22\n+  port: 2203\n",
            )

        # Approve p1 (enters ledger), reject p2? Wait: expire p2 cleanly at t0 + 61 -> sweep frees slot
        clock[0] = 1_700_000_010.0
        executor.approve_proposal(p1.proposal_id)
        # Re-seed inv_hash after p1 approval
        inv_hash_2 = _sha256_file_tag(conf_path)
        clock[0] = 1_700_000_065.0  # past p2 expires_epoch (t0 + 60)
        with pytest.raises(ProposalExpiredError):
            executor.reject_proposal(p2.proposal_id)

        # Create crash-left "pending" proposal at t0+65 whose nonce entered ledger (expires t0+125)
        p_stuck = store.create_proposal(
            action="update_node",
            target="r1",
            before_inventory_hash=inv_hash_2,
            mutation_fingerprint=compute_mutation_fingerprint(store.hmac_key, {"k": 4}),
            mutation={"unique_id": "r1", "updates": {"port": 2204}},
            diff="-  port: 22\n+  port: 2204\n",
        )
        with store._store_lock() as dir_fd:
            ledger_cur = store._read_ledger_from_dir_fd(dir_fd, store.hmac_key)
            store._write_ledger_locked(
                dir_fd,
                store.hmac_key,
                ledger_cur,
                nonce=p_stuck.nonce,
                proposal_id=p_stuck.proposal_id,
                decided_at="2026-01-01T00:00:00Z",
                expires_epoch=p_stuck.expires_epoch,
                now_epoch=clock[0],
            )
        # Crash equivalence: raw JSON is "pending" + nonce in ledger => effective_status == "applying"
        assert store.get_proposal(p_stuck.proposal_id).effective_status == "applying"

        # Advance near p_stuck prune threshold to create an active unexpired p3 (expires t0+3785)
        clock[0] = p_stuck.expires_epoch + 3590.0
        p3 = store.create_proposal(
            action="update_node",
            target="r1",
            before_inventory_hash=inv_hash_2,
            mutation_fingerprint=compute_mutation_fingerprint(store.hmac_key, {"k": 3}),
            mutation={"unique_id": "r1", "updates": {"port": 2203}},
            diff="-  port: 22\n+  port: 2203\n",
        )
        # Advance past p1 & p_stuck expires_epoch + 3600 while p3 stays active -> prune runs on p3 reject
        clock[0] = p_stuck.expires_epoch + 3620.0
        executor.reject_proposal(p3.proposal_id, reason="clean")
        ledger_after = json.loads((prop_dir / ".consumed_nonces.json").read_text(encoding="utf-8"))
        assert p1.nonce not in ledger_after["entries"]
        assert p_stuck.nonce not in ledger_after["entries"]
        assert store.get_proposal(p_stuck.proposal_id).status == "applying"

        # Roll wall clock BACKWARD before all expiries: immutable statuses still block replay!
        clock[0] = 1_700_000_005.0
        with pytest.raises(ProposalReplayError):
            executor.approve_proposal(p1.proposal_id)
        with pytest.raises(ProposalExpiredError):
            executor.approve_proposal(p2.proposal_id)
        with pytest.raises(ProposalReplayError):
            executor.approve_proposal(p3.proposal_id)
        with pytest.raises(ProposalReplayError):
            executor.approve_proposal(p_stuck.proposal_id)

        # Stale .osk check: rotating .osk invalidates pending proposal bound to before_osk_hash
        from Crypto.PublicKey import RSA

        srv_osk = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "proposal_dir": str(tmp_path / "prop_osk"),
                "audit_log_path": "stderr",
            },
        )
        p_osk = srv_osk.update_node("r1", {"password": "BoundToOldOsk!"})["proposal_id"]
        (inv_dir / ".osk").write_bytes(RSA.generate(2048).export_key())
        os.chmod(inv_dir / ".osk", 0o600)
        with pytest.raises(ProposalStaleInventoryError, match="RSA key file"):
            ProposalExecutor(
                srv_osk.proposal_store,
                config_path=conf_path,
                key_path=str(inv_dir / ".osk"),
                backup_dir=str(tmp_path / "bak"),
            ).approve_proposal(p_osk)

    def test_symlinks_0644_key_k8s_st_rdonly_root_secret_audit_backup_flock_and_config(
        self, tmp_path, monkeypatch
    ):
        # 1) Reject approval_mode != "cli-signed"
        with pytest.raises(InvalidConfigurationError, match="approval_mode"):
            PolicyConfig.from_sources(policy={"approval_mode": "client"})

        # 2) Reject 0o644 writable external key
        inv_dir = tmp_path / "inv"
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})
        perm_key = tmp_path / "perm.key"
        perm_key.write_bytes(b"X" * 32)
        os.chmod(perm_key, 0o644)
        with pytest.raises(ProposalIntegrityError, match="permissive"):
            ProposalStore(
                str(tmp_path / "p_perm"),
                proposal_key_file=str(perm_key),
                create_key=False,
            ).verify_writable()

        # 3) K8s ST_RDONLY root (st_uid==0) Secret with symlinked ..data/hmac.key and 33-byte payload
        k8s_dir = tmp_path / "k8s_secret"
        data_dir = k8s_dir / "..data_real"
        data_dir.mkdir(parents=True)
        real_key = data_dir / "hmac.key"
        real_key.write_bytes(b"k8s-secret-hmac-key-32-bytes-min!\n")  # 34 bytes
        os.chmod(real_key, 0o444)
        dot_data = k8s_dir / "..data"
        dot_data.symlink_to(data_dir)
        mounted_key = k8s_dir / "hmac.key"
        mounted_key.symlink_to("..data/hmac.key")

        ro_vfs = SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
        target_ino = os.stat(real_key).st_ino
        dir_ino = os.stat(data_dir).st_ino
        orig_stat = os.stat
        orig_fstat = os.fstat

        def _k8s_stat(path, *args, **kwargs):
            st = orig_stat(path, *args, **kwargs)
            if st.st_ino in (target_ino, dir_ino):
                vals = list(st)
                vals[4] = 0  # st_uid == root
                return os.stat_result(vals)
            return st

        def _k8s_fstat(fd: int):
            st = orig_fstat(fd)
            if st.st_ino in (target_ino, dir_ino):
                vals = list(st)
                vals[4] = 0
                return os.stat_result(vals)
            return st

        with (
            patch.object(os, "statvfs", return_value=ro_vfs),
            patch.object(os, "stat", side_effect=_k8s_stat),
            patch.object(os, "fstat", side_effect=_k8s_fstat),
        ):
            k8s_store = ProposalStore(
                str(tmp_path / "p_k8s"),
                proposal_key_file=str(mounted_key),
                create_key=False,
            )
            assert k8s_store.verify_writable() is True
            assert k8s_store.hmac_key == hashlib.sha256(b"k8s-secret-hmac-key-32-bytes-min!\n").digest()

        # 4) Symlink proposal_dir fails closed
        real_pdir = tmp_path / "real_pdir"
        real_pdir.mkdir(mode=0o700)
        sym_pdir = tmp_path / "sym_pdir"
        sym_pdir.symlink_to(real_pdir)
        with pytest.raises(OSError):
            ProposalStore(str(sym_pdir), create_key=True).verify_writable()

        # 5) Audit fail-closed blocks unwritable startup, proposal creation & reports post-commit fail
        bad_audit = tmp_path / "bad_audit_dir"
        bad_audit.mkdir(mode=0o700)
        with pytest.raises(OSError):
            ConnpyMCPServer(
                config=configfile(conf_path),
                policy={
                    "inventory_mode": "approval",
                    "proposal_dir": str(tmp_path / "p_fc"),
                    "audit_log_path": str(bad_audit),  # directory, not writable JSONL file
                    "audit_fail_closed": True,
                },
            )
        srv_fc2 = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "proposal_dir": str(tmp_path / "p_fc2"),
                "audit_log_path": str(tmp_path / "audit_ok.jsonl"),
                "audit_fail_closed": True,
            },
        )
        with patch.object(srv_fc2.audit_logger, "verify_writable", side_effect=OSError("audit full")):
            err_env = srv_fc2.update_node("r1", {"port": 2255})
            assert err_env["status"] == "error"
            assert "Audit log unavailable" in err_env["error"]
        assert srv_fc2.proposal_store.count_pending_proposals() == 0

        # 6) Backup OSError aborts approve BEFORE marking applying or consuming nonce
        pid_ok = srv_fc2.update_node("r1", {"port": 2266})["proposal_id"]
        ex_fc = ProposalExecutor(
            srv_fc2.proposal_store,
            config_path=conf_path,
            backup_dir=str(tmp_path / "bak_fail"),
            audit_logger=srv_fc2.audit_logger,
        )
        with (
            patch("connpy.mcp_core.proposals.create_mandatory_backup", side_effect=OSError("bak full")),
            pytest.raises(OSError, match="bak full"),
        ):
            ex_fc.approve_proposal(pid_ok)
        assert srv_fc2.proposal_store.get_proposal(pid_ok).status == "pending"

        # 7) Post-commit audit failure returns committed=True, success=False
        with patch.object(ex_fc.audit_logger, "log", side_effect=OSError("disk full after commit")):
            post_env = ex_fc.approve_proposal(pid_ok)
        assert post_env["success"] is False
        assert post_env["committed"] is True
        assert "audit_error" in post_env

        # 8) Concurrent flock timeout returns structured error in MCP
        srv_busy = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "proposal_dir": str(tmp_path / "p_busy"),
                "audit_log_path": "stderr",
            },
        )
        srv_busy.proposal_store.lock_timeout = 0.05
        with patch("connpy.mcp_core.proposals.fcntl.flock", side_effect=BlockingIOError("locked")):
            busy_res = srv_busy.update_node("r1", {"port": 2277})
        assert busy_res["status"] == "error"
        assert "lock timeout" in busy_res["error"]

        # 9) Completion tree & parser flags exist cleanly
        tree = _build_tree(["r1"], [], [], {}, str(tmp_path))
        serve_tree = tree["ai"]["--mcp"]["serve"]
        for flag in (
            "--proposal-dir",
            "--proposal-key-file",
            "--proposal-ttl",
            "--max-pending-proposals",
            "--allow-os-retag",
            "--no-allow-os-retag",
        ):
            assert flag in serve_tree
        assert "proposals" in tree["ai"]["--mcp"]
        assert "approve" in tree["ai"]["--mcp"]["proposals"]

        _, _, _, _, overrides = _parse_serve_cli_args([
            "--proposal-dir",
            "/tmp/p",
            "--proposal-ttl",
            "120",
            "--max-pending-proposals",
            "10",
            "--allow-os-retag",
        ])
        assert overrides["proposal_ttl_seconds"] == 120
        assert overrides["max_pending_proposals"] == 10
        assert overrides["allow_os_retag"] is True

        p_ns = _ProposalsArgumentParser().parse_args(["approve", pid_ok, "--allow-os-retag", "-y"])
        assert p_ns.allow_os_retag is True
        assert p_ns.yes is True


# =============================================================================
# Block 3C: Phase 2 Hardening Fixes (All 4 Items)
# =============================================================================


class TestPhase2HardeningsPhase3:
    def test_hardening_1_max_playbook_yaml_bytes_128kib(self, tmp_path):
        assert MAX_PLAYBOOK_YAML_BYTES == 131_072
        inv_dir = tmp_path / "inv"
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1", os_name="cisco")})
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"inventory_mode": "readonly", "audit_log_path": "stderr"},
        )
        # Valid 20 KiB playbook accepted (previously rejected at 8192)
        cmds = ["show version"] * 900
        pb_20k = yaml.safe_dump(
            {
                "tasks": [
                    {
                        "name": "t1",
                        "action": "run",
                        "nodes": "r1",
                        "commands": cmds,
                        "output": "stdout",
                    }
                ]
            }
        )
        assert len(pb_20k.encode("utf-8")) > 10_000
        assert srv.validate_playbook(pb_20k)["valid"] is True

        # > 131072 bytes rejected cleanly
        pb_over = "tasks: []\n# " + ("A" * (MAX_PLAYBOOK_YAML_BYTES + 256))
        res_over = srv.validate_playbook(pb_over)
        assert res_over["valid"] is False
        assert "131072" in res_over["error"]

    def test_hardening_2_unconditional_linear_time_crud_error_scrubbing(self, tmp_path):
        inv_dir = tmp_path / "inv"
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"inventory_mode": "readwrite", "audit_log_path": "stderr"},
        )
        srv.output_config = SimpleNamespace(redact_secrets=False)

        msg_plain = srv._format_crud_error(
            ValueError(
                'failed: password=TopSecret99 token="TokVal123" '
                + "RSA="
                + repr(b"\x01" * 160)
                + " host=10.0.0.1"
            )
        )
        assert "TopSecret99" not in msg_plain
        assert "TokVal123" not in msg_plain
        assert "10.0.0.1" in msg_plain
        assert "[REDACTED]" in msg_plain

        # ReDoS adversarial payload (>50 KB including unbalanced quote) scrubs linearly
        long_secret = "S" * 600
        adversarial = ("password=\"" + ("A" * 50_000) + ' ') + f"password={long_secret}"
        t0 = time.monotonic()
        scrubbed = srv._format_crud_error(RuntimeError(adversarial))
        elapsed = time.monotonic() - t0
        assert elapsed < 1.5
        assert long_secret not in scrubbed

    def test_hardening_3_merge_cloned_tags_profile_scalar_and_copy_secrets(self, tmp_path):
        profiles = {
            "p_cisco": {"tags": {"os": "cisco_ios", "team": "net", "fallback": "FbSecret1"}},
            "p_chain": {"tags": "@p_cisco"},
            "p_empty": {"tags": ""},
            "p_cyc1": {"tags": "@p_cyc2"},
            "p_cyc2": {"tags": "@p_cyc1"},
        }
        # Preserves @profile when copy_secrets=True and no dict override
        assert _merge_cloned_tags("@p_cisco", None, profiles, copy_secrets=True) == "@p_cisco"
        # Flattens and strips fallback when copy_secrets=False
        stripped = _merge_cloned_tags("@p_chain", None, profiles, copy_secrets=False)
        assert stripped == {"os": "cisco_ios", "team": "net"}
        # Merges dict override on @profile without dropping base os tag
        merged = _merge_cloned_tags("@p_cisco", {"env": "prod"}, profiles, copy_secrets=True)
        assert merged["os"] == "cisco_ios"
        assert merged["env"] == "prod"
        # Empty profile tags with dict override yields override cleanly
        assert _merge_cloned_tags("@p_empty", {"os": "linux"}, profiles, copy_secrets=True) == {
            "os": "linux"
        }
        # Legacy scalar non-@ tag preserved unless dict override attempted
        assert _merge_cloned_tags("legacy_tag", None, profiles, copy_secrets=False) == "legacy_tag"
        with pytest.raises(InvalidConfigurationError):
            _merge_cloned_tags("legacy_tag", {"env": "dev"}, profiles, copy_secrets=True)
        with pytest.raises(InvalidConfigurationError):
            _merge_cloned_tags("@missing", {"env": "dev"}, profiles, copy_secrets=True)
        with pytest.raises(InvalidConfigurationError):
            _merge_cloned_tags("@p_cyc1", {"env": "dev"}, profiles, copy_secrets=False)

        # End-to-end clone_node preserves profile OS tag instead of wiping tags
        inv_dir = tmp_path / "inv"
        conf_path = _write_inventory(
            inv_dir,
            connections={"c1": {"id": "c1", "type": "connection", "host": "10.0.0.1", "user": "u", "tags": "@p_cisco"}},
            profiles={"p_cisco": {"tags": {"os": "cisco_ios", "site": "nyc"}}},
        )
        srv_rw = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"inventory_mode": "readwrite", "audit_log_path": "stderr"},
        )
        res = srv_rw.clone_node("c1", "c2", host="10.0.0.2", tags={"env": "staging"})
        assert res["success"] is True
        info = srv_rw.get_node_info("c2")
        assert info["tags"]["os"] == "cisco_ios"
        assert info["tags"]["site"] == "nyc"
        assert info["tags"]["env"] == "staging"

    def test_hardening_4_cross_plane_os_retag_guard_and_ctrl_bidi_rejection(self, tmp_path):
        inv_dir = tmp_path / "inv"
        conf_path = _write_inventory(
            inv_dir,
            connections={
                "c1": _base_node("c1", host="10.0.0.1", os_name="cisco_ios"),
                "c_prof": {"id": "c_prof", "type": "connection", "host": "10.0.0.2", "user": "u", "tags": "@p_cisco"},
            },
            profiles={"p_cisco": {"tags": {"os": "cisco_ios"}}},
        )

        # Same-family update allowed in readwrite even when allow_os_retag=False
        srv_rw = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"inventory_mode": "readwrite", "trust": True, "audit_log_path": "stderr"},
        )
        assert srv_rw.policy_engine.config.allow_os_retag is False
        assert srv_rw.update_node("c1", {"tags": {"os": "iosxe"}})["success"] is True

        # Cross-plane update_node and clone_node DENIED even with --trust (trust=True)!
        den_upd = srv_rw.update_node("c1", {"tags": {"os": "linux"}})
        assert den_upd["status"] == "denied"
        den_clone = srv_rw.clone_node("c_prof", "c_bad_clone", host="10.0.0.3", tags={"os": "ubuntu"})
        assert den_clone["status"] == "denied"

        # Allowed when allow_os_retag=True explicitly set
        srv_retag = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"inventory_mode": "readwrite", "allow_os_retag": True, "audit_log_path": "stderr"},
        )
        assert srv_retag.update_node("c1", {"tags": {"os": "linux"}})["success"] is True

        # In approval mode, produces durable proposal with os_family_change_warning=True
        srv_app = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "proposal_dir": str(tmp_path / "prop_os"),
                "audit_log_path": "stderr",
            },
        )
        p_os = srv_app.clone_node("c_prof", "c_app_clone", host="10.0.0.4", tags={"os": "linux"})
        assert p_os["status"] == ExecutionStatus.APPROVAL_REQUIRED.value
        assert p_os["os_family_change_warning"] is True
        assert any("Cross-plane OS family change" in w for w in p_os["warnings"])

        # resolve_effective_os_from_raw handles raw tags and @profile chains
        assert resolve_effective_os_from_raw(
            {"tags": "@p_cisco"}, {"p_cisco": {"tags": {"os": "Cisco_IOS"}}}
        ) == "cisco_ios"

        # C0 / C1 / DEL / BiDi control characters rejected in validate_and_normalize_node_payload & CRUD
        for bad in ("router\x00one", "router\x1b[31m", "router\x9b", "router\x7f", "r\u202eevil"):
            with pytest.raises(ValueError, match="control or BiDi"):
                validate_and_normalize_node_payload({"host": bad, "user": "admin"})
        bad_crud = srv_rw.add_node("bad_ctrl", host="10.0.0.99", user="u\u202eadmin")
        assert bad_crud["status"] == "error"
        assert "control or BiDi" in bad_crud["error"]
