"""Comprehensive TDD test suite for SPEC-07 Phase 2: K8s auto-reload, 2-axis policy engine & audit log."""

from __future__ import annotations

import ast
import hashlib
import hmac
import io
import json
import os
import stat
import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import yaml

from connpy.cli.ai_handler import AIHandler, _parse_serve_cli_args, _ServeArgumentParser
from connpy.completion import _build_tree
from connpy.configfile import ConcurrentModificationError, configfile
from connpy.mcp_core import (
    AuditLogger,
    CommandTier,
    DeviceMode,
    ExecutionStatus,
    HostBusyError,
    HostExecutionLocker,
    InventoryMode,
    InventoryReloader,
    InventorySnapshot,
    PolicyConfig,
    PolicyEngine,
    classify_command,
    extract_secret_profile_refs,
    has_stored_secrets,
    resolve_os_family,
    validate_mcp_node_fields,
)
from connpy.mcp_core.audit import MAX_AUDIT_FILE_BYTES, MAX_AUDIT_RECORD_BYTES
from connpy.mcp_core.policy import _is_literal_secret_replacement
from connpy.mcp_core.reloader import _is_readonly_mount, _read_trusted_file_bytes
from connpy.mcp_server import ConnpyMCPServer
from connpy.services.exceptions import InvalidConfigurationError, NodeNotFoundError
from connpy.services.node_service import NodeService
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


def _write_inventory(
    root_dir: str,
    *,
    connections: dict | None = None,
    profiles: dict | None = None,
    config_sec: dict | None = None,
    osk_pem: bytes | None = None,
    filename: str = "config.yaml",
) -> str:
    os.makedirs(root_dir, mode=0o700, exist_ok=True)
    os.chmod(root_dir, 0o700)
    conf_path = os.path.join(root_dir, filename)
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
        osk_path = os.path.join(root_dir, ".osk")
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
    tags: dict | None = None,
) -> dict:
    node_tags = {"os": os_name} if os_name else {}
    if tags:
        node_tags.update(tags)
    out: dict = {
        "id": node_id,
        "type": "connection",
        "host": host,
        "port": port,
        "protocol": protocol,
        "user": user,
    }
    if password != "":
        out["password"] = password
    if jumphost:
        out["jumphost"] = jumphost
    if fallback != "":
        out["fallback"] = fallback
    if node_tags:
        out["tags"] = node_tags
    return out


# =============================================================================
# Block 2A: K8s Auto-Reload, CoW Snapshots, Single-Read Atomicity & Health
# =============================================================================


class TestPhase2ReloaderAndCoW:
    def test_load_validated_snapshot_classhook_and_readonly_guard(
        self, tmp_path, shared_osk_pem
    ):
        from Crypto.Cipher import PKCS1_OAEP

        inv_dir = str(tmp_path / "inv")
        enc_pw = _encrypt_with_pem(shared_osk_pem, "topsecret")
        conf_path = _write_inventory(
            inv_dir,
            connections={"r1": _base_node("r1", password=enc_pw)},
            osk_pem=shared_osk_pem,
        )
        with open(conf_path, "rb") as fp:
            raw_bytes = fp.read()

        snap_cfg = configfile.load_validated_snapshot(
            conf_path,
            raw_bytes=raw_bytes,
            key_path=os.path.join(inv_dir, ".osk"),
            key_bytes=shared_osk_pem,
            anchor_path=inv_dir,
        )
        assert isinstance(snap_cfg, configfile.cls)
        assert getattr(snap_cfg, "_readonly_snapshot", False) is True
        assert snap_cfg.getitem("r1")["password"] == enc_pw
        decrypted = (
            PKCS1_OAEP.new(snap_cfg.privatekey).decrypt(ast.literal_eval(enc_pw)).decode("utf-8")
        )
        assert decrypted == "topsecret"
        assert snap_cfg.encrypt("abc").startswith("b")

        # Readonly snapshot with missing .osk raises FileNotFoundError without creating .osk
        os.unlink(snap_cfg.key)
        snap_cfg._privatekey_obj = None
        snap_cfg._publickey_obj = None
        with pytest.raises(FileNotFoundError):
            _ = snap_cfg.privatekey
        assert not os.path.exists(snap_cfg.key)

        # Corrupt .osk bytes fail explicitly with sanitized InvalidConfigurationError
        with pytest.raises(InvalidConfigurationError):
            configfile.load_validated_snapshot(
                conf_path,
                raw_bytes=raw_bytes,
                key_path=os.path.join(inv_dir, ".osk"),
                key_bytes=b"NOT_A_VALID_PEM_KEY",
                anchor_path=inv_dir,
            )

    def test_single_read_atomicity_large_stat_fast_path_and_osk_tracking(
        self, tmp_path, shared_osk_pem
    ):
        from Crypto.PublicKey import RSA

        inv_dir = str(tmp_path / "inv")
        shared_dir = str(tmp_path / "shared")
        shared_conf = _write_inventory(
            shared_dir,
            connections={"shared1": _base_node("shared1", host="10.9.9.1")},
            profiles={"corp": {"user": "netops", "password": "pw"}},
            filename="shared.yaml",
        )
        conf_path = _write_inventory(
            inv_dir,
            connections={"r1": _base_node("r1", host="10.0.0.1")},
            osk_pem=shared_osk_pem,
        )
        shared_cfg = configfile(shared_conf)
        cfg = configfile(conf_path)
        cfg._shared_config = shared_cfg

        audit_file = str(tmp_path / "audit.jsonl")
        server = ConnpyMCPServer(
            config=cfg,
            policy={"device_mode": "readonly", "audit_log_path": audit_file},
        )
        assert isinstance(server.reloader, InventoryReloader)
        assert isinstance(server.reloader.current_snapshot, InventorySnapshot)
        # Warm _privatekey_obj on initial config then check reuse across config-only reload
        _ = server.reloader.current_snapshot.config.privatekey

        read_calls: list[str] = []
        orig_read = _read_trusted_file_bytes

        def _counting_read(path: str):
            read_calls.append(os.path.abspath(path))
            return orig_read(path)

        with patch("connpy.mcp_core.reloader._read_trusted_file_bytes", side_effect=_counting_read):
            # Rewrite config.yaml only -> .osk stat unchanged, must NOT re-read .osk
            _write_inventory(
                inv_dir,
                connections={
                    "r1": _base_node("r1", host="10.0.0.1"),
                    "r2": _base_node("r2", host="10.0.0.2"),
                },
                osk_pem=None,
            )
            nodes = server.list_nodes()
            assert "r2" in nodes
            assert os.path.abspath(conf_path) in read_calls
            assert os.path.abspath(os.path.join(inv_dir, ".osk")) not in read_calls
            assert server.reloader.current_snapshot.revision == 1
            assert server.reloader.current_snapshot.config._privatekey_obj is not None

        # Modify .osk -> reload must detect .osk change and load new key
        alt_pem = RSA.generate(2048).export_key()
        time.sleep(0.01)
        osk_path = os.path.join(inv_dir, ".osk")
        with open(osk_path, "wb") as fp:
            fp.write(alt_pem)
        os.chmod(osk_path, 0o600)
        assert server.reload_inventory()["reloaded"] is True
        assert server.reloader.current_snapshot.revision == 2

        # > 1 MiB config uses stat-only fast-path when unchanged
        big_pad = "# " + ("x" * 1_100_000) + "\n"
        with open(conf_path, "r", encoding="utf-8") as fp:
            base_yaml = fp.read()
        with open(conf_path, "w", encoding="utf-8") as fp:
            fp.write(base_yaml + big_pad)
        server.reload_inventory()
        rev_big = server.reloader.current_snapshot.revision

        read_calls.clear()
        with patch("connpy.mcp_core.reloader._read_trusted_file_bytes", side_effect=_counting_read):
            _ = server.list_nodes()
            assert read_calls == []
            assert server.reloader.current_snapshot.revision == rev_big

    def test_startup_divergence_and_untrusted_target_stale(self, tmp_path):
        inv_dir = str(tmp_path / "inv")
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})
        cfg = configfile(conf_path)
        # Mutate disk between configfile() and ConnpyMCPServer()
        _write_inventory(
            inv_dir,
            connections={"r1": _base_node("r1"), "r2": _base_node("r2", host="10.0.0.2")},
        )
        server = ConnpyMCPServer(
            config=cfg,
            policy={"audit_log_path": "stderr"},
        )
        assert "r2" in server.list_nodes()
        assert server.reloader.current_snapshot.revision == 1
        assert server.get_health_status()["healthy"] is True

        # Untrusted startup (world-writable 0o777 dir & 0o666 file) -> stale=True
        bad_dir = str(tmp_path / "bad_inv")
        bad_conf = _write_inventory(bad_dir, connections={"r1": _base_node("r1")})
        bad_cfg = configfile(bad_conf)
        os.chmod(bad_dir, 0o777)
        os.chmod(bad_conf, 0o666)
        try:
            with patch("connpy.mcp_core.reloader._is_readonly_mount", return_value=False):
                bad_srv = ConnpyMCPServer(config=bad_cfg, policy={"audit_log_path": "stderr"})
                health = bad_srv.get_health_status()
                assert health["stale"] is True
                assert health["healthy"] is False
                assert health["reload_error_count"] >= 1
                rel = bad_srv.reload_inventory()
                assert rel["success"] is False
                assert rel["stale"] is True
        finally:
            os.chmod(bad_dir, 0o700)

    def test_get_inventory_hash_lock_order_no_deadlock(self, tmp_path):
        inv_dir = str(tmp_path / "inv")
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})
        cfg = configfile(conf_path)
        server = ConnpyMCPServer(config=cfg, policy={"audit_log_path": "stderr"})

        errors: list[BaseException] = []
        stop = threading.Event()

        def _mut_worker():
            try:
                while not stop.is_set():
                    with cfg._mutation_lock:
                        with server._inv_hash_lock:
                            _ = server._inv_hash_cache
                        time.sleep(0.001)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def _hash_worker():
            try:
                for _ in range(40):
                    h, src = server._get_inventory_hash()
                    assert h.startswith("file:sha256:")
                    assert src == "file"
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=_mut_worker) for _ in range(4)]
        hashers = [threading.Thread(target=_hash_worker) for _ in range(4)]
        for t in threads + hashers:
            t.start()
        for h_t in hashers:
            h_t.join(timeout=5.0)
            assert not h_t.is_alive(), "Potential lock-order deadlock in _get_inventory_hash"
        stop.set()
        for m_t in threads:
            m_t.join(timeout=5.0)
        assert not errors

    def test_cow_crud_lock_free_reads_out_of_lock_hooks_and_cas(
        self, tmp_path, shared_osk_pem
    ):
        inv_dir = str(tmp_path / "inv")
        backup_dir = str(tmp_path / "backups")
        conf_path = _write_inventory(
            inv_dir,
            connections={"r1": _base_node("r1")},
            osk_pem=shared_osk_pem,
        )
        cfg = configfile(conf_path)
        server = ConnpyMCPServer(
            config=cfg,
            policy={
                "inventory_mode": "readwrite",
                "backup_dir": backup_dir,
                "audit_log_path": "stderr",
            },
        )

        # Verify _run_saveconfig_post_hooks executes strictly AFTER reloader._lock is released
        hook_observations: list[bool] = []
        raw_cls = configfile.cls
        orig_post = raw_cls._run_saveconfig_post_hooks

        def _wrapped_post_hooks(self_cfg, filename, ret_val):
            acq_ok: list[bool] = []

            def _probe():
                got = server.reloader._lock.acquire(timeout=0.05)
                if got:
                    server.reloader._lock.release()
                acq_ok.append(got)

            pt = threading.Thread(target=_probe)
            pt.start()
            pt.join(timeout=1.0)
            hook_observations.append(bool(acq_ok and acq_ok[0]))
            time.sleep(0.15)
            return orig_post(self_cfg, filename, ret_val)

        with patch.object(raw_cls, "_run_saveconfig_post_hooks", _wrapped_post_hooks):
            read_latencies: list[float] = []

            def _fast_reader():
                for _ in range(6):
                    t0 = time.monotonic()
                    _ = server.list_nodes()
                    read_latencies.append(time.monotonic() - t0)
                    time.sleep(0.01)

            rt = threading.Thread(target=_fast_reader)
            rt.start()
            res = server.add_node("r2", host="10.0.0.2", user="admin", password="pw2")
            rt.join(timeout=3.0)
            assert res["success"] is True
            assert hook_observations == [True]
            assert max(read_latencies) < 0.1

        # Verify CAS ConcurrentModificationError when disk changed behind expected_fingerprint
        fresh_cfg = configfile(conf_path)
        _write_inventory(
            inv_dir,
            connections={
                "r1": _base_node("r1"),
                "r2": _base_node("r2", host="10.0.0.2"),
                "ext": _base_node("ext", host="10.0.0.99"),
            },
            osk_pem=shared_osk_pem,
        )
        with pytest.raises(ConcurrentModificationError):
            fresh_cfg.transactional_update(
                lambda c: c._connections_add_unlocked(id="r3", host="10.0.0.3", user="u"),
                expected_fingerprint=(1, 1, 1, "stale_sha"),
                _run_post_hooks=False,
            )

    def test_post_reload_add_node_password_with_and_without_osk(
        self, tmp_path, shared_osk_pem
    ):
        inv_dir = str(tmp_path / "inv")
        backup_dir = str(tmp_path / "backups")
        conf_path = _write_inventory(
            inv_dir,
            connections={"r1": _base_node("r1")},
            osk_pem=shared_osk_pem,
        )
        cfg = configfile(conf_path)
        server = ConnpyMCPServer(
            config=cfg,
            policy={
                "inventory_mode": "readwrite",
                "backup_dir": backup_dir,
                "audit_log_path": "stderr",
            },
        )
        # External disk edit -> lazy reload -> add_node with plaintext password
        time.sleep(0.01)
        _write_inventory(
            inv_dir,
            connections={"r1": _base_node("r1"), "r_ext": _base_node("r_ext", host="10.0.0.8")},
            osk_pem=None,
        )
        res = server.add_node(
            "r_new", host="10.0.0.9", user="admin", password="MyPlainPassword!"
        )
        assert res["success"] is True
        with open(conf_path, encoding="utf-8") as fp:
            disk_cfg = yaml.safe_load(fp)
        saved_pw = disk_cfg["connections"]["r_new"]["password"]
        assert isinstance(saved_pw, str)
        assert saved_pw.startswith(("b'", 'b"'))
        assert "MyPlainPassword!" not in saved_pw

        # Remove .osk -> add_node with plaintext password must fail BEFORE creating backup
        os.unlink(os.path.join(inv_dir, ".osk"))
        baks_before = set(os.listdir(backup_dir))
        res_no_osk = server.add_node(
            "r_fail", host="10.0.0.10", user="admin", password="Secret"
        )
        assert res_no_osk["success"] is False
        assert ".osk" in res_no_osk["error"]
        assert set(os.listdir(backup_dir)) == baks_before

    def test_k8s_configmap_swap_readonly_mount_oversized_and_corrupt_yaml(self, tmp_path):
        k8s_dir = tmp_path / "k8s_cm"
        d1 = k8s_dir / "..2026_01_01"
        d2 = k8s_dir / "..2026_01_02"
        os.makedirs(d1, mode=0o755)
        os.makedirs(d2, mode=0o755)
        _write_inventory(str(d1), connections={"cm1": _base_node("cm1", host="10.1.0.1")})
        _write_inventory(
            str(d2),
            connections={
                "cm1": _base_node("cm1", host="10.1.0.1"),
                "cm2": _base_node("cm2", host="10.1.0.2"),
            },
        )
        data_link = str(k8s_dir / "..data")
        tmp_link = str(k8s_dir / "..data_tmp")
        conf_link = str(k8s_dir / "config.yaml")
        os.symlink("..2026_01_01", data_link)
        os.symlink("..data/config.yaml", conf_link)
        os.chmod(str(d1), 0o755)
        os.chmod(str(d2), 0o755)

        cfg = configfile(conf_link)
        server = ConnpyMCPServer(config=cfg, policy={"audit_log_path": "stderr"})
        assert server.list_nodes() == ["cm1"]

        # Atomic ConfigMap swap
        os.symlink("..2026_01_02", tmp_link)
        os.replace(tmp_link, data_link)
        nodes2 = server.list_nodes()
        assert sorted(nodes2) == ["cm1", "cm2"]
        assert server.reloader.current_snapshot.revision == 1

        # Exercise _is_readonly_mount helper directly + ST_RDONLY behavior on 0o777 dir
        with patch("os.statvfs", return_value=SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))):
            assert _is_readonly_mount(str(d2)) is True
        with patch("os.statvfs", return_value=SimpleNamespace(f_flag=0)):
            assert _is_readonly_mount(str(d2)) is False

        _write_inventory(
            str(d2),
            connections={
                "cm1": _base_node("cm1", host="10.1.0.1"),
                "cm2": _base_node("cm2", host="10.1.0.2"),
            },
        )
        os.chmod(str(d2), 0o777)
        try:
            with patch("connpy.mcp_core.reloader._is_readonly_mount", return_value=False):
                assert server.reload_inventory()["stale"] is True
            with patch("connpy.mcp_core.reloader._is_readonly_mount", return_value=True):
                assert server.reload_inventory()["success"] is True
        finally:
            os.chmod(str(d2), 0o700)

        # > 16 MiB config -> stale=True, serves previous valid snapshot
        with open(str(d2 / "config.yaml"), "wb") as fp:
            fp.write(b"x" * 16_777_220)
        res_big = server.reload_inventory()
        assert res_big["success"] is False
        assert res_big["stale"] is True
        assert sorted(server.list_nodes()) == ["cm1", "cm2"]

        # Corrupt YAML -> stale=True, last_reload_error populated, previous snapshot intact
        with open(str(d2 / "config.yaml"), "w", encoding="utf-8") as fp:
            fp.write(":::invalid: [yaml\n")
        res_bad = server.reload_inventory()
        assert res_bad["success"] is False
        assert res_bad["stale"] is True
        assert server.get_health_status()["last_reload_error"] is not None
        assert sorted(server.list_nodes()) == ["cm1", "cm2"]

    def test_chmod_0500_auth_tracker_preservation_and_remote_reload(self, tmp_path):
        inv_dir = str(tmp_path / "ro_inv")
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})
        cfg = configfile(conf_path)
        os.chmod(inv_dir, 0o500)
        try:
            server = ConnpyMCPServer(config=cfg, policy={"audit_log_path": "stderr"})
            tracker_before = server.reloader.current_snapshot.services.auth_tracker
            locker_before = server.host_locker
            assert server.list_nodes() == ["r1"]
            os.chmod(inv_dir, 0o700)
            _write_inventory(
                inv_dir,
                connections={"r1": _base_node("r1"), "r2": _base_node("r2", host="10.0.0.2")},
            )
            os.chmod(inv_dir, 0o500)
            rel = server.reload_inventory()
            assert rel["reloaded"] is True
            assert server.reloader.current_snapshot.services.auth_tracker is tracker_before
            assert server.host_locker is locker_before
        finally:
            os.chmod(inv_dir, 0o700)

        # Remote mode reload_inventory is safe no-op
        remote_svc = ServiceProvider(cfg, mode="remote", remote_host="https://ctrl.local:50051")
        remote_srv = ConnpyMCPServer(
            config=cfg, services=remote_svc, policy={"audit_log_path": "stderr"}
        )
        rel_rem = remote_srv.reload_inventory(force=True)
        assert rel_rem["success"] is True
        assert rel_rem["reloaded"] is False


# =============================================================================
# Block 2B (Part 1): Precedence, CLI, Completion & Canary Startup Validation
# =============================================================================


class TestPhase2PolicyPrecedenceAndCLI:
    def test_precedence_cli_env_yaml_default_and_legacy_preset(self, tmp_path, monkeypatch):
        inv_dir = str(tmp_path / "inv")
        conf_path = _write_inventory(
            inv_dir,
            config_sec={
                "mcp": {
                    "policy": {
                        "device_mode": "configure",
                        "max_target_nodes": 5,
                        "allow_wildcards": True,
                    }
                }
            },
        )
        cfg = configfile(conf_path)
        monkeypatch.setenv("CONNPY_MCP_DEVICE_MODE", "readonly")
        monkeypatch.setenv("CONNPY_MCP_INVENTORY_MODE", "approval")

        # Tier 1 overrides Tier 2 Env, Tier 2 overrides Tier 3 YAML, Tier 3 overrides defaults
        pol = PolicyConfig.from_sources(
            config=cfg,
            policy={"device_mode": "full", "audit_log_path": "stderr"},
        )
        assert pol.device_mode == DeviceMode.FULL.value  # Tier 1
        assert pol.inventory_mode == InventoryMode.APPROVAL.value  # Tier 2
        assert pol.max_target_nodes == 5  # Tier 3
        assert pol.allow_wildcards is True  # Tier 3
        assert pol.allow_destructive is False  # Default

        # Legacy preset: trust=True enables permissive preset EXCEPT allow_clone_endpoint_override=False
        monkeypatch.delenv("CONNPY_MCP_DEVICE_MODE", raising=False)
        monkeypatch.delenv("CONNPY_MCP_INVENTORY_MODE", raising=False)
        cfg_plain = configfile(_write_inventory(str(tmp_path / "plain")))
        trust_pol = PolicyConfig.from_sources(
            config=cfg_plain, trust=True, policy={"audit_log_path": "stderr"}
        )
        assert trust_pol.device_mode == DeviceMode.FULL.value
        assert trust_pol.inventory_mode == InventoryMode.READWRITE.value
        assert trust_pol.allow_destructive is True
        assert trust_pol.allow_clone_endpoint_override is False
        assert trust_pol.legacy_trust_effective is True

        # Partial preset narrowing disables legacy_trust_effective while keeping un-overridden fields
        narrow = PolicyConfig.from_sources(
            config=cfg_plain,
            trust=True,
            policy={"device_mode": "readonly", "audit_log_path": "stderr"},
        )
        assert narrow.device_mode == DeviceMode.READONLY.value
        assert narrow.legacy_trust_effective is False
        assert narrow.inventory_mode == InventoryMode.READWRITE.value
        assert narrow.allow_wildcards is True
        assert narrow.max_target_nodes == 0

        # --trust combined with full preserves legacy_trust_effective
        full_plus = PolicyConfig.from_sources(
            config=cfg_plain,
            trust=True,
            policy={"device_mode": "full", "audit_log_path": "stderr"},
        )
        assert full_plus.legacy_trust_effective is True

    def test_serve_cli_parser_conflicts_env_override_and_completions(self, monkeypatch, tmp_path):
        parser = _ServeArgumentParser()
        # allow_abbrev=False rejects prefix flags like --dev or --tr
        with pytest.raises(ValueError):
            parser.parse_args(["--dev", "readonly"])

        # -h host works without triggering --help; --help triggers help_flag
        _, host, port, _, overrides = _parse_serve_cli_args(
            ["-h", "0.0.0.0", "-p", "9090", "sse"]
        )
        assert host == "0.0.0.0"
        assert port == 9090
        assert "trust_requested" not in overrides

        # --no-trust explicitly overrides CONNPY_MCP_TRUST=1
        monkeypatch.setenv("CONNPY_MCP_TRUST", "1")
        _, _, _, eff_trust, overrides = _parse_serve_cli_args(
            ["--no-trust", "--audit-log", "stderr"]
        )
        assert eff_trust is False
        assert overrides["trust_requested"] is False
        resolved_pol = PolicyConfig.from_sources(trust=eff_trust, policy=overrides)
        assert resolved_pol.trust_requested is False
        assert resolved_pol.legacy_trust_effective is False

        # Conflicting flags reject with ValueError (and AIHandler exits code 2)
        for bad_args in (
            ["sse", "--stdio"],
            ["--http", "--sse"],
            ["--streamable-http", "--stdio"],
            ["http", "--sse"],
            ["--allow-jumphost-targets", "--no-block-jumphosts"],
            ["trust", "--no-trust"],
            ["--port", "70000"],
        ):
            with pytest.raises(ValueError):
                _parse_serve_cli_args(bad_args)

        fake_app = SimpleNamespace(
            config=SimpleNamespace(config={}),
            services=SimpleNamespace(config=None, mode="local"),
        )
        handler = AIHandler(fake_app)
        with pytest.raises(SystemExit) as exc_info:
            handler.configure_mcp(SimpleNamespace(mcp=["serve", "--bogus-flag"]))
        assert exc_info.value.code == 2

        help_buf = io.StringIO()
        with (
            patch("connpy.printer.get_original_stderr", return_value=help_buf),
            pytest.raises(SystemExit) as help_exc,
        ):
            _parse_serve_cli_args(["--help"])
        assert help_exc.value.code == 0
        assert "--audit-fail-closed" in help_buf.getvalue()

        # Completion tree includes new flags and enums
        tree = _build_tree(["r1"], [], [], {}, str(tmp_path))
        serve_map = tree["ai"]["--mcp"]["serve"]
        assert "--http" in serve_map
        assert "--streamable-http" in serve_map
        assert "--inventory-mode" in serve_map
        assert "approval" in serve_map["--inventory-mode"]
        assert "--no-trust" in serve_map
        assert "--device-mode" in serve_map
        assert "configure" in serve_map["--device-mode"]
        assert "--audit-log" in serve_map
        assert "--audit-fail-closed" in serve_map

    def test_trusted_commands_canary_corpus_rejected_at_startup(self):
        for bad_pat in (
            ".*",
            "show version; reboot",
            "reboot",
            "kubectl exec.*",
            "bash.*",
            "curl.*",
            "(a+)+$",
        ):
            with pytest.raises(InvalidConfigurationError):
                PolicyConfig.from_sources(
                    config={"ai": {"trusted_commands": [bad_pat]}},
                    policy={"audit_log_path": "stderr"},
                )

        # Narrow valid pattern passes startup validation and promotes unknown cmd to L0_READONLY
        eng = PolicyEngine.from_sources(
            config={"ai": {"trusted_commands": [r"getcfg --section \w+"]}},
            policy={"audit_log_path": "stderr"},
        )
        dec = eng.evaluate_command("getcfg --section bgp", os_name="linux")
        assert dec.allowed is True
        assert dec.tier == CommandTier.L0_READONLY


# =============================================================================
# Block 2B (Part 2): Axis A Inventory Guards, Credential Redirection & CoW
# =============================================================================


class TestPhase2AxisAInventoryGuards:
    def test_validate_mcp_node_fields_unconditional_even_under_trust(self, tmp_path):
        cfg_path = _write_inventory(str(tmp_path / "inv"))
        srv = ConnpyMCPServer(
            config=configfile(cfg_path),
            trust=True,
            policy={"audit_log_path": "stderr"},
        )
        bad_payloads = [
            {"host": "10.0.0.1; id", "user": "a"},
            {"host": "10.0.0.1", "user": "-ProxyCommand"},
            {"host": "10.0.0.1", "user": "a", "options": "-o ProxyCommand=id"},
            {
                "host": "10.0.0.1",
                "user": "a",
                "options": "StrictHostKeyChecking=no\nLocalCommand=id",
            },
            {"host": "10.0.0.1", "user": "a", "jumphost": "jh1/../jh2"},
            {"host": "10.0.0.1", "user": "a", "logs": "../../etc/passwd"},
            {"host": "10.0.0.1", "user": "a", "port": 70000},
            {"host": "10.0.0.1", "user": "a", "protocol": "ssh;id"},
        ]
        for idx, bad in enumerate(bad_payloads):
            res = srv.add_node(f"bad{idx}", bad)
            assert res["success"] is False, f"Expected rejection for {bad}"

        # Safe options accepted
        validate_mcp_node_fields(
            {
                "host": "10.0.0.1",
                "user": "admin",
                "port": 22,
                "protocol": "ssh",
                "options": "-4 -o ServerAliveInterval=30 -o KexAlgorithms=curve25519-sha256",
                "logs": "router1.log",
                "tags": {"os": "linux", "site": "dc1"},
            }
        )

    def test_credential_redirection_add_update_and_clone(self, tmp_path, shared_osk_pem):
        inv_dir = str(tmp_path / "inv")
        backup_dir = str(tmp_path / "backups")
        enc_pw = _encrypt_with_pem(shared_osk_pem, "prod_secret")
        conf_path = _write_inventory(
            inv_dir,
            connections={
                "r1": _base_node("r1", host="10.0.0.1", user="ops", password=enc_pw),
                "r2": _base_node(
                    "r2",
                    host="10.0.0.2",
                    user="ops",
                    password=enc_pw,
                    tags={"os": "linux", "fallback": "fb_secret"},
                ),
            },
            profiles={
                "sec_prof": {
                    "host": "10.0.0.50",
                    "port": "22",
                    "protocol": "ssh",
                    "user": "priv_user",
                    "password": "prof_secret_password",
                }
            },
            osk_pem=shared_osk_pem,
        )

        # (1) add_node with @sec_prof bound to attacker host is BLOCKED even under trust=True
        srv_trust = ConnpyMCPServer(
            config=configfile(conf_path),
            trust=True,
            policy={"backup_dir": backup_dir, "audit_log_path": "stderr"},
        )
        res_redir_add = srv_trust.add_node(
            "evil", host="192.0.2.99", user="@sec_prof", protocol="ssh"
        )
        assert res_redir_add["status"] == "denied"
        assert "evil" not in srv_trust.list_nodes()

        # Matching profile host succeeds
        res_ok_add = srv_trust.add_node(
            "good_prof", host="10.0.0.50", port=22, user="@sec_prof", protocol="ssh"
        )
        assert res_ok_add["success"] is True

        # (2) clone_node changing host with copy_secrets=True blocked even under trust=True
        res_clone_block = srv_trust.clone_node("r1", "r1_evil", host="192.0.2.50")
        assert res_clone_block["status"] == "denied"

        # Secret-blind clone with same host succeeds and preserves encrypted password
        res_clone_same = srv_trust.clone_node("r1", "r1_same")
        assert res_clone_same["success"] is True
        with open(conf_path, encoding="utf-8") as fp:
            disk_y = yaml.safe_load(fp)
        assert disk_y["connections"]["r1_same"]["password"] == enc_pw

        # clone_node with copy_secrets=False strips password, fallback, tags._fallback, and secret @profile user
        res_clone_strip = srv_trust.clone_node(
            "good_prof", "good_stripped", host="192.0.2.60", copy_secrets=False
        )
        assert res_clone_strip["success"] is True
        assert res_clone_strip["secrets_stripped"] is True
        with open(conf_path, encoding="utf-8") as fp:
            disk_y2 = yaml.safe_load(fp)
        assert disk_y2["connections"]["good_stripped"].get("password", "") == ""
        assert disk_y2["connections"]["good_stripped"].get("user", "") == ""

        # (3) Secret-blind raw clone works even with MISSING .osk!
        os.unlink(os.path.join(inv_dir, ".osk"))
        srv_no_osk = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "readwrite",
                "backup_dir": backup_dir,
                "audit_log_path": "stderr",
            },
        )
        res_blind = srv_no_osk.clone_node("r1", "r1_no_osk_clone")
        assert res_blind["success"] is True

        # (4) update_node changing host with stored secret blocked unless legacy_trust or literal pw
        srv_narrow = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "readwrite",
                "device_mode": "readonly",
                "backup_dir": backup_dir,
                "audit_log_path": "stderr",
            },
        )
        res_upd_deny = srv_narrow.update_node("r1", {"host": "10.0.0.199"})
        assert res_upd_deny["status"] == "denied"

        # Restore .osk for encrypted literal password replacement
        with open(os.path.join(inv_dir, ".osk"), "wb") as fp:
            fp.write(shared_osk_pem)
        os.chmod(os.path.join(inv_dir, ".osk"), 0o600)
        srv_narrow2 = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "readwrite",
                "backup_dir": backup_dir,
                "audit_log_path": "stderr",
            },
        )
        res_upd_ok = srv_narrow2.update_node(
            "r1", {"host": "10.0.0.199", "password": "NewLiteralPw!"}
        )
        assert res_upd_ok["success"] is True

        assert has_stored_secrets({"user": "@sec_prof"}, {"sec_prof": {"password": "pw"}}) is True
        assert extract_secret_profile_refs(
            {"tags": {"_fallback": "@sec_prof"}}, {"sec_prof": {"password": "pw"}}
        ) == {"sec_prof"}
        assert _is_literal_secret_replacement({"password": ""}, existing={"password": "x"}) is True
        assert (
            _is_literal_secret_replacement(
                {"password": ""},
                existing={"password": "x", "tags": {"_fallback": "fb"}},
            )
            is False
        )

    def test_approval_mode_backups_folders_delete_and_remote_crud(self, tmp_path):
        inv_dir = str(tmp_path / "inv")
        backup_dir = str(tmp_path / "backups")
        conf_path = _write_inventory(
            inv_dir,
            connections={
                "r1": _base_node("r1", host="10.0.0.1", password="raw_not_encrypted"),
                "prod_f": {
                    "type": "folder",
                    "core": {
                        "type": "subfolder",
                        "sw1": _base_node("sw1", host="10.2.0.1"),
                    },
                },
            },
        )
        # Approval mode: generates proposal_id + HMAC proposal_digest + masked YAML diff
        srv_app = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "allow_inventory_delete": True,
                "proposal_dir": str(tmp_path / "proposals"),
                "audit_log_path": "stderr",
            },
        )
        with open(conf_path, "rb") as fp:
            before_bytes = fp.read()
        prop = srv_app.update_node("r1", {"host": "10.0.0.2"})
        assert prop["status"] == ExecutionStatus.APPROVAL_REQUIRED.value
        assert prop["success"] is False
        assert prop["proposal_digest"].startswith("hmac-sha256:")
        assert prop["credential_redirection_warning"] is True
        assert "raw_not_encrypted" not in prop["diff"]
        with open(conf_path, "rb") as fp:
            assert fp.read() == before_bytes
        stored_rec = srv_app.proposal_store.get_proposal(prop["proposal_id"])
        canon = json.dumps(
            {
                "version": 1,
                "proposal_id": stored_rec.proposal_id,
                "nonce": stored_rec.nonce,
                "created_epoch": stored_rec.created_epoch,
                "ttl_seconds": stored_rec.ttl_seconds,
                "expires_epoch": stored_rec.expires_epoch,
                "action": "update_node",
                "target": "r1",
                "before_inventory_hash": prop["inventory_hash"],
                "before_osk_hash": stored_rec.before_osk_hash,
                "policy_hash": stored_rec.policy_hash,
                "semantic_policy_hash": stored_rec.semantic_policy_hash,
                "enforce_context": stored_rec.enforce_context,
                "mutation_fingerprint": stored_rec.mutation_fingerprint,
                "diff_sha256": stored_rec.diff_sha256,
                "warnings": stored_rec.warnings,
                "extra_meta": stored_rec.extra_meta,
                "mutation": {"unique_id": "r1", "updates": {"host": "10.0.0.2"}},
            },
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
        expected_sig = hmac.new(
            srv_app._proposal_hmac_key,
            b"connpy-proposal-v1\n" + canon,
            hashlib.sha256,
        ).hexdigest()
        assert prop["proposal_digest"] == f"hmac-sha256:{expected_sig}"

        # Write folder guards & delete gating & backup rotation
        srv_rw = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "readwrite",
                "allow_inventory_delete": True,
                "deny_write_folders": ["prod_f"],
                "backup_dir": backup_dir,
                "backup_keep": 2,
                "audit_log_path": "stderr",
            },
        )
        assert srv_rw.add_node("r2@prod_f", host="10.2.0.2", user="u")["status"] == "denied"
        assert srv_rw.add_node("r2@core@prod_f", host="10.2.0.2", user="u")["status"] == "denied"
        for i in range(3):
            assert srv_rw.add_node(f"ok{i}", host=f"10.3.0.{i+1}", user="u")["success"] is True
        baks = [f for f in os.listdir(backup_dir) if f.startswith("config.yaml.bak.")]
        assert len(baks) == 2
        assert stat.S_IMODE(os.stat(backup_dir).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(os.path.join(backup_dir, baks[0])).st_mode) == 0o600

        # delete_node blocked when allow_inventory_delete=False
        srv_no_del = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "readwrite",
                "allow_inventory_delete": False,
                "audit_log_path": "stderr",
            },
        )
        assert srv_no_del.delete_node("ok0")["status"] == "denied"

        # Symlink backup_dir aborts write safely
        sym_bak = str(tmp_path / "sym_bak")
        os.symlink(backup_dir, sym_bak)
        srv_sym_bak = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "readwrite",
                "backup_dir": sym_bak,
                "audit_log_path": "stderr",
            },
        )
        res_sym = srv_sym_bak.add_node("no_bak_sym", host="10.3.0.9", user="u")
        assert res_sym["success"] is False
        assert "no_bak_sym" not in srv_sym_bak.list_nodes()

        # NodeService.delete_node raises explicit NodeNotFoundError on missing node
        svc = NodeService(configfile(conf_path))
        with pytest.raises(NodeNotFoundError):
            svc.delete_node("definitely_missing")

        # Remote CRUD returns clean error
        rem_svc = ServiceProvider(configfile(conf_path), mode="remote", remote_host="ctrl:50051")
        srv_rem = ConnpyMCPServer(
            config=configfile(conf_path),
            services=rem_svc,
            policy={"inventory_mode": "readwrite", "audit_log_path": "stderr"},
        )
        assert srv_rem.add_node("rem1", host="10.0.0.1", user="u")["success"] is False


# =============================================================================
# Block 2B (Part 3): Axis B Device Plane, Command Classifier & Host Locking
# =============================================================================


class TestPhase2AxisBDevicePlaneAndClassifier:
    def test_os_family_normalization_and_mixed_batch_denial(self, tmp_path):
        assert resolve_os_family("6WIND") == "nos_6wind"
        assert resolve_os_family("vrouter") == "nos_6wind"
        assert resolve_os_family("cisco_xe") == "nos_cisco"
        assert resolve_os_family("junos") == "nos_junos"
        assert resolve_os_family("arista_eos") == "nos_arista"
        assert resolve_os_family("ubuntu") == "linux"
        assert resolve_os_family("custom os!") == "unknown"

        conf_path = _write_inventory(
            str(tmp_path / "inv"),
            connections={
                "nos1": _base_node("nos1", host="10.0.0.1", os_name="6wind"),
                "lin1": _base_node("lin1", host="10.0.0.2", os_name="ubuntu"),
            },
        )
        cfg = configfile(conf_path)
        srv = ConnpyMCPServer(
            config=cfg,
            policy={
                "device_mode": "readonly",
                "max_target_nodes": 5,
                "allow_wildcards": True,
                "audit_log_path": "stderr",
            },
        )
        srv.services.execution.run_commands = MagicMock(return_value={})
        # "show version" is L0 on nos_6wind but UNKNOWN_CMD on linux -> atomic batch denial
        res = srv.run_commands(".*", ["show version"])
        assert res["status"] == "denied"
        srv.services.execution.run_commands.assert_not_called()

    def test_target_guards_wildcards_pinning_jumphosts_and_remote_metadata(self, tmp_path):
        conf_path = _write_inventory(
            str(tmp_path / "inv"),
            connections={
                "router.lab": _base_node("router.lab", host="10.0.0.1"),
                "routerXlab": _base_node("routerXlab", host="10.0.0.2"),
                "bastion": _base_node("bastion", host="10.0.0.10"),
                "behind_jh": _base_node("behind_jh", host="10.0.0.20", jumphost="bastion"),
                "k8s_node": _base_node("k8s_node", host="pod1", protocol="kubectl"),
                "prod_f": {"type": "folder", "r_sub": _base_node("r_sub", host="10.0.0.30")},
            },
            profiles={
                "jh_prof": {"host": "10.0.0.40", "user": "ops", "jumphost": "bastion"},
            },
        )
        cfg = configfile(conf_path)
        srv = ConnpyMCPServer(
            config=cfg,
            policy={"device_mode": "readonly", "audit_log_path": "stderr"},
        )
        srv.services.execution.run_commands = MagicMock(
            return_value={"router.lab": {"output": "ok", "status": 0}}
        )
        # Literal lookup matches "router.lab" only (not "routerXlab") + pins \A...\Z filter
        res = srv.run_commands("router.lab", ["hostname"])
        assert res["success"] is True
        called_filter = srv.services.execution.run_commands.call_args.kwargs["nodes_filter"]
        assert called_filter == r"\Arouter\.lab\Z"

        # Wildcard blocked, metacharacter blocked, folder blocked, protocol blocked, jumphost blocked
        assert srv.run_commands("router.*", ["hostname"])["status"] == "denied"
        assert srv.run_commands("router[1]", ["hostname"])["status"] == "denied"
        assert srv.run_commands("@prod_f", ["hostname"])["status"] == "denied"
        assert srv.run_commands("k8s_node", ["hostname"])["status"] == "denied"
        assert srv.run_commands("behind_jh", ["hostname"])["status"] == "success"
        assert srv.run_commands("bastion", ["hostname"])["status"] == "denied"

        # is_safe_command retains `;` strict block even under device_mode=full, allow_destructive=True
        srv_full = ConnpyMCPServer(
            config=cfg,
            policy={"device_mode": "full", "allow_destructive": True, "audit_log_path": "stderr"},
        )
        assert srv_full.is_safe_command("show version; reboot", os_name="nos_cisco") is False
        srv_legacy = ConnpyMCPServer(
            config=cfg, trust=True, policy={"audit_log_path": "stderr"}
        )
        assert srv_legacy.is_safe_command("show version; reboot") is True

        # Remote mode missing required metadata fails closed
        rem_svc = ServiceProvider(cfg, mode="remote", remote_host="ctrl:50051")
        rem_svc.nodes.list_nodes = MagicMock(return_value=["r1"])
        rem_svc.nodes.get_node_details = MagicMock(return_value={"id": "r1"})
        rem_srv = ConnpyMCPServer(
            config=cfg, services=rem_svc, policy={"audit_log_path": "stderr"}
        )
        assert rem_srv.run_commands("r1", ["hostname"])["status"] == "error"

    @pytest.mark.parametrize(
        ("cmd", "os_family", "expected_tier"),
        [
            # Stage 1 & 2 injections
            ("show version; reboot", "nos_cisco", CommandTier.BLOCKED_INJECTION),
            ("hostname && id", "linux", CommandTier.BLOCKED_INJECTION),
            ("hostname | grep a", "linux", CommandTier.BLOCKED_INJECTION),
            ("show version | tee /tmp/x", "nos_6wind", CommandTier.BLOCKED_INJECTION),
            ("echo café", "linux", CommandTier.BLOCKED_INJECTION),
            ("python3 -c 'import os'", "linux", CommandTier.BLOCKED_INJECTION),
            # 6WIND / NOS regressions & VRF prefix
            ("show state system date", "nos_6wind", CommandTier.L0_READONLY),
            ("show commit", "nos_6wind", CommandTier.L0_READONLY),
            ("vrf blue show route | count", "nos_6wind", CommandTier.L0_READONLY),
            ("vrf blue", "nos_6wind", CommandTier.L1_CONFIGURE),
            ("vrf a vrf b vrf c vrf d vrf e show route", "nos_6wind", CommandTier.BLOCKED_INJECTION),
            ("rename a b /etc/x", "nos_6wind", CommandTier.L1_CONFIGURE),
            ("rename a b /etc/x", "unknown", CommandTier.UNKNOWN_CMD),
            # NOS L1 vs L2
            ("configure terminal", "nos_cisco", CommandTier.L1_CONFIGURE),
            ("set system host-name r1", "nos_junos", CommandTier.L1_CONFIGURE),
            ("reload", "nos_cisco", CommandTier.L2_DESTRUCTIVE),
            ("write erase", "nos_cisco", CommandTier.L2_DESTRUCTIVE),
            # Linux & unknown ip/route L1 vs L2
            ("ip link set eth0 up", "linux", CommandTier.L1_CONFIGURE),
            ("ip link set eth0 up", "unknown", CommandTier.L1_CONFIGURE),
            ("ip route flush table main", "linux", CommandTier.L2_DESTRUCTIVE),
            ("ip route flush table main", "unknown", CommandTier.L2_DESTRUCTIVE),
            # Linux L0 closed grammar
            ("ls -la /tmp", "linux", CommandTier.L0_READONLY),
            ("cat /etc/hosts", "linux", CommandTier.L0_READONLY),
            ("cat /etc/shadow", "linux", CommandTier.UNKNOWN_CMD),
            ("cat /proc/1/environ", "linux", CommandTier.UNKNOWN_CMD),
            ("ps aux", "linux", CommandTier.L0_READONLY),
            ("ss -tulpn", "linux", CommandTier.L0_READONLY),
            ("journalctl -u ssh -n 50", "linux", CommandTier.L0_READONLY),
            ("systemctl status nginx", "linux", CommandTier.L0_READONLY),
            ("ping -c 3 10.0.0.1", "linux", CommandTier.L0_READONLY),
            ("ping -f 10.0.0.1", "linux", CommandTier.UNKNOWN_CMD),
            # Linux L1 vs L2 vs UNKNOWN_CMD
            ("systemctl restart nginx", "linux", CommandTier.L1_CONFIGURE),
            ("systemctl start rescue.target", "linux", CommandTier.L2_DESTRUCTIVE),
            ("sysctl -w net.ipv4.ip_forward=1", "linux", CommandTier.L1_CONFIGURE),
            ("sysctl -w kernel.panic=1", "linux", CommandTier.L2_DESTRUCTIVE),
            ("sudo ls", "linux", CommandTier.L2_DESTRUCTIVE),
            ("bash /tmp/x.sh", "linux", CommandTier.L2_DESTRUCTIVE),
            ("python3 /tmp/x.py", "linux", CommandTier.L2_DESTRUCTIVE),
            ("curl http://example.com", "linux", CommandTier.L2_DESTRUCTIVE),
            ("env reboot", "linux", CommandTier.UNKNOWN_CMD),
            ("xargs rm", "linux", CommandTier.UNKNOWN_CMD),
            ("sysctl -p", "linux", CommandTier.UNKNOWN_CMD),
            # kubectl L0 vs secret/sa/cm/exec
            ("kubectl get pods -n prod", "unknown", CommandTier.L0_READONLY),
            ("kubectl get secrets", "unknown", CommandTier.UNKNOWN_CMD),
            ("kubectl get sa", "unknown", CommandTier.UNKNOWN_CMD),
            ("kubectl exec mypod -- id", "unknown", CommandTier.L2_DESTRUCTIVE),
            ("kubectl delete pod mypod", "unknown", CommandTier.L2_DESTRUCTIVE),
        ],
    )
    def test_classify_command_matrix(self, cmd, os_family, expected_tier):
        tier, _ = classify_command(cmd, os_family=os_family)
        assert tier == expected_tier

    def test_explain_policy_warnings_redaction_and_atomic_playbook(self, tmp_path):
        conf_path = _write_inventory(
            str(tmp_path / "inv"),
            connections={
                "r1": _base_node("r1", host="10.0.0.1", password="NodeSecretValue!"),
            },
        )
        cfg = configfile(conf_path)
        srv = ConnpyMCPServer(
            config=cfg,
            policy={"device_mode": "configure", "audit_log_path": "stderr"},
        )
        exp_warn = srv.explain_policy("r1", ["ps aux", "systemctl stop nginx"])
        assert exp_warn["allowed"] is True
        assert any("residual" in w.lower() for w in exp_warn["evaluations"][0]["warnings"])
        assert any("lockout" in w.lower() for w in exp_warn["evaluations"][1]["warnings"])

        # Secrets in command or known_secrets are redacted in explain_policy output
        exp_red = srv.explain_policy("r1", ["curl http://NodeSecretValue!/x"])
        assert exp_red["allowed"] is False
        dumped = json.dumps(exp_red)
        assert "NodeSecretValue!" not in dumped

        # Atomic pre-flight in run_playbook: task 2 denied -> task 1 never executed
        srv.services.execution.run_commands = MagicMock(
            return_value={"r1": {"output": "ok", "status": 0}}
        )
        pb_yaml = yaml.safe_dump({
            "tasks": [
                {
                    "name": "t1",
                    "action": "run",
                    "nodes": "r1",
                    "commands": ["hostname"],
                    "output": "stdout",
                },
                {
                    "name": "t2",
                    "action": "run",
                    "nodes": "r1",
                    "commands": ["reboot"],
                    "output": "stdout",
                },
            ]
        })
        pb = srv.run_playbook(pb_yaml)
        assert pb["status"] == "denied"
        srv.services.execution.run_commands.assert_not_called()

    def test_host_execution_locker_concurrency_cap_and_playbook_single_lock(self, tmp_path):
        locker = HostExecutionLocker(max_entries=2)
        with locker.acquire([("10.0.0.1", "22"), ("10.0.0.2", "22")]):
            assert ("10.0.0.1", "22") in locker._registry
        # Sorted acquisition + partial release on timeout
        holder_ready = threading.Event()
        release_holder = threading.Event()

        def _hold_b():
            with locker.acquire([("10.0.0.2", "22")]):
                holder_ready.set()
                release_holder.wait(timeout=2.0)

        t = threading.Thread(target=_hold_b)
        t.start()
        holder_ready.wait(timeout=2.0)
        try:
            with (
                pytest.raises(HostBusyError),
                locker.acquire([("10.0.0.1", "22"), ("10.0.0.2", "22")], timeout=0.05),
            ):
                pass
            # Key A must not stay locked after partial failure
            with locker.acquire([("10.0.0.1", "22")], timeout=0.2):
                pass
        finally:
            release_holder.set()
            t.join(timeout=2.0)

        # Exceeding max_entries prunes idle entries cleanly
        with locker.acquire([("10.0.0.3", "22")]):
            pass
        assert len(locker._registry) <= 2
        assert HostExecutionLocker.compute_wait_budget(1) == 5.0
        assert HostExecutionLocker.compute_wait_budget(120) == 60.0

        # Multi-task playbook hitting same host via @profile executes smoothly under single union lock
        conf_path = _write_inventory(
            str(tmp_path / "inv"),
            connections={"r1": _base_node("r1", host="@ep", port="@ep", user="ops")},
            profiles={"ep": {"host": "10.0.0.1", "port": 2222}},
        )
        srv = ConnpyMCPServer(config=configfile(conf_path), policy={"audit_log_path": "stderr"})
        srv.services.execution.run_commands = MagicMock(
            return_value={"r1": {"output": "r1", "status": 0}}
        )
        srv.services.execution.test_commands = MagicMock(
            return_value={"r1": {"assertions": {"r1": True}, "output": "r1", "status": 0}}
        )
        pb_yaml = yaml.safe_dump({
            "tasks": [
                {
                    "name": "t1",
                    "action": "run",
                    "nodes": "r1",
                    "commands": ["hostname"],
                    "output": "stdout",
                },
                {
                    "name": "t2",
                    "action": "test",
                    "nodes": "r1",
                    "commands": ["hostname"],
                    "expected": ["r1"],
                    "output": "stdout",
                },
            ]
        })
        pb_ok = srv.run_playbook(pb_yaml)
        assert pb_ok["success"] is True


# =============================================================================
# Block 2C: POSIX-Safe Redacted JSONL Audit Log & Fail-Closed Contracts
# =============================================================================


class TestPhase2AuditLogger:
    def test_audit_logger_permissions_symlinks_truncation_rotation_and_stderr(self, tmp_path):
        assert MAX_AUDIT_FILE_BYTES == 10 * 1024 * 1024
        audit_dir = tmp_path / "audit_dir"
        audit_file = str(audit_dir / "audit.jsonl")
        audit_log = AuditLogger(audit_log_path=audit_file, max_file_bytes=512)
        assert audit_log.verify_writable() is True
        assert stat.S_IMODE(os.stat(str(audit_dir)).st_mode) == 0o700

        # Log normal event with secret scrubbing + 64 KiB cap
        audit_log.log(
            event_type="exec",
            tool="run_commands",
            decision="allowed",
            reason="Executed with SecretTok999",
            targets=["r1"],
            commands=["echo " + ("A" * 80_000)],
            known_secrets=["SecretTok999"],
        )
        assert stat.S_IMODE(os.stat(audit_file).st_mode) == 0o600
        with open(audit_file, "rb") as fp:
            line = fp.read()
        assert len(line) <= MAX_AUDIT_RECORD_BYTES
        rec = json.loads(line.decode("utf-8"))
        assert rec["record_truncated"] is True
        assert "SecretTok999" not in json.dumps(rec)

        # Size rotation at >= max_file_bytes creates .1 and rotates cleanly
        audit_log.log(event_type="exec", tool="run_commands", decision="allowed", reason="rotate")
        assert os.path.exists(audit_file + ".1")

        # Leaf and ancestor symlink rejection
        sym_leaf = tmp_path / "sym_leaf.jsonl"
        os.symlink(audit_file, str(sym_leaf))
        with pytest.raises(OSError):
            AuditLogger(audit_log_path=str(sym_leaf)).verify_writable()

        sym_parent = tmp_path / "sym_parent"
        os.symlink(str(audit_dir), str(sym_parent))
        with pytest.raises(OSError):
            AuditLogger(audit_log_path=str(sym_parent / "audit.jsonl")).verify_writable()

        # Wrong UID directory rejection
        fake_stat = SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o700,
            st_uid=os.getuid() + 1000,
        )
        with patch("os.fstat", return_value=fake_stat), pytest.raises(OSError):
            AuditLogger(audit_log_path=audit_file).verify_writable()

        # stderr sink writes valid concurrent JSONL
        buf = io.StringIO()
        stderr_logger = AuditLogger(audit_log_path="stderr")

        def _write_err(idx: int):
            stderr_logger.log(
                event_type="exec", tool="run_commands", decision="allowed", reason=f"msg-{idx}"
            )

        with patch("connpy.printer.get_original_stderr", return_value=buf):
            threads = [threading.Thread(target=_write_err, args=(i,)) for i in range(10)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=2.0)

        lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
        assert len(lines) == 10
        for ln in lines:
            assert json.loads(ln)["event_type"] == "exec"

    def test_audit_fail_closed_startup_pre_and_post_execution_and_crud(self, tmp_path):
        inv_dir = str(tmp_path / "inv")
        backup_dir = str(tmp_path / "backups")
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})
        bad_audit = str(tmp_path / "missing_parent_sym")
        os.symlink(str(tmp_path), bad_audit)
        bad_audit_file = os.path.join(bad_audit, "audit.jsonl")

        # Startup: fail-open warns, fail-closed raises
        srv_open = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"audit_log_path": bad_audit_file, "audit_fail_closed": False},
        )
        assert srv_open.get_health_status()["audit_writable"] is False

        with pytest.raises(OSError):
            ConnpyMCPServer(
                config=configfile(conf_path),
                policy={"audit_log_path": bad_audit_file, "audit_fail_closed": True},
            )

        # Pre-flight abort & Post-execution audit failure preserving results
        good_audit = str(tmp_path / "audit_good.jsonl")
        srv_fc = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "readwrite",
                "backup_dir": backup_dir,
                "audit_log_path": good_audit,
                "audit_fail_closed": True,
            },
        )
        srv_fc.services.execution.run_commands = MagicMock(
            return_value={"r1": {"output": "ok", "status": 0}}
        )
        with patch.object(srv_fc.audit_logger, "verify_writable", side_effect=OSError("disk full")):
            pre_res = srv_fc.run_commands("r1", ["hostname"])
            assert pre_res["status"] == "error"
            srv_fc.services.execution.run_commands.assert_not_called()

        with patch.object(srv_fc.audit_logger, "log", side_effect=OSError("enospc")):
            post_res = srv_fc.run_commands("r1", ["hostname"])
            assert post_res["status"] == "error"
            assert "audit_error" in post_res
            assert len(post_res["results"]) == 1

            crud_res = srv_fc.add_node("r_post", host="10.0.0.99", user="u")
            assert crud_res["status"] == "error"
            assert crud_res["committed"] is True
            assert "audit_error" in crud_res
            assert "r_post" in srv_fc.list_nodes()


# =============================================================================
# Block 2D: Post-Flight Security, Jumphost, Stale Recovery & Playbook Tests
# =============================================================================


class TestPhase2PostFlightFixes:
    def test_remote_mode_block_jumphosts_fails_closed_and_local_jumphost_hops(self, tmp_path):
        conf_path = _write_inventory(
            str(tmp_path / "inv"),
            connections={
                "bastion": _base_node("bastion", host="10.0.0.10", protocol="ssh"),
                "k8s_jh": _base_node("k8s_jh", host="10.0.0.11", protocol="kubectl"),
                "leaf_ssh": _base_node(
                    "leaf_ssh", host="10.0.0.20", protocol="ssh", jumphost="bastion"
                ),
                "leaf_bad_jh": _base_node(
                    "leaf_bad_jh", host="10.0.0.21", protocol="ssh", jumphost="k8s_jh"
                ),
            },
        )
        cfg = configfile(conf_path)

        # Remote mode + default block_jumphosts=True must fail closed
        rem_svc = ServiceProvider(cfg, mode="remote", remote_host="ctrl:50051")
        rem_svc.nodes.list_nodes = MagicMock(return_value=["leaf_ssh"])
        rem_svc.nodes.get_node_details = MagicMock(
            return_value={
                "host": "10.0.0.20",
                "port": 22,
                "protocol": "ssh",
                "user": "admin",
                "jumphost": "",
                "tags": {"os": "linux"},
            }
        )
        rem_srv = ConnpyMCPServer(
            config=cfg, services=rem_svc, policy={"audit_log_path": "stderr"}
        )
        rem_res = rem_srv.run_commands("leaf_ssh", ["hostname"])
        assert rem_res["status"] == "error"
        assert "block_jumphosts=False" in rem_res["error"]

        # Local mode with block_jumphosts=True:
        # - direct jumphost target denied
        # - leaf behind allowed SSH jumphost allowed
        # - leaf behind forbidden-protocol jumphost denied
        srv = ConnpyMCPServer(
            config=cfg,
            policy={
                "device_mode": "readonly",
                "block_jumphosts": True,
                "audit_log_path": "stderr",
            },
        )
        srv.services.execution.run_commands = MagicMock(
            return_value={"leaf_ssh": {"output": "leaf-ok", "status": 0}}
        )
        res_direct_jh = srv.run_commands("bastion", ["hostname"])
        assert res_direct_jh["status"] == "denied"
        assert "acts as a jumphost" in res_direct_jh["error"]

        res_leaf_ok = srv.run_commands("leaf_ssh", ["hostname"])
        assert res_leaf_ok["success"] is True

        res_leaf_bad = srv.run_commands("leaf_bad_jh", ["hostname"])
        assert res_leaf_bad["status"] == "denied"
        assert "kubectl" in res_leaf_bad["error"]

    def test_stale_recovery_on_identical_fingerprint_and_post_mutation_stale_hooks(
        self, tmp_path
    ):
        inv_dir = str(tmp_path / "inv")
        backup_dir = str(tmp_path / "backups")
        conf_path = _write_inventory(inv_dir, connections={"r1": _base_node("r1")})
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "readwrite",
                "backup_dir": backup_dir,
                "reload_min_interval_ms": 5000,
                "audit_log_path": "stderr",
            },
        )
        # Force a transient error via reload_inventory so stale=True on identical disk state
        with patch(
            "connpy.mcp_core.reloader._read_trusted_file_bytes",
            side_effect=OSError("transient disk error"),
        ):
            err_rel = srv.reload_inventory()
            assert err_rel["status"] == "error"
            assert err_rel["stale"] is True
            assert srv.reloader.current_snapshot.stale is True

        # Fingerprint-identical ensure_fresh within min_interval must still recover stale -> False
        snap_recovered = srv.reloader.ensure_fresh()
        assert snap_recovered.stale is False
        assert snap_recovered.last_reload_error is None
        assert srv.get_health_status()["healthy"] is True

        # publish_after_local_mutation with untrusted .folder sets stale=True & invokes post-hooks
        folder_file = os.path.join(inv_dir, ".folder")
        with open(folder_file, "w", encoding="utf-8") as fp:
            fp.write("prod")
        os.chmod(folder_file, 0o666)

        post_hook_calls: list[str] = []
        raw_cls = configfile.cls
        orig_post = raw_cls._run_saveconfig_post_hooks

        def _spy_post(self_cfg, filename, ret_val):
            post_hook_calls.append(filename)
            return orig_post(self_cfg, filename, ret_val)

        with (
            patch("connpy.mcp_core.reloader._is_readonly_mount", return_value=False),
            patch.object(raw_cls, "_run_saveconfig_post_hooks", _spy_post),
        ):
            res_mut = srv.add_node("r2", host="10.0.0.2", user="admin")
        assert res_mut["success"] is True
        assert res_mut["stale"] is True
        assert res_mut["inventory_hash"].startswith("file:sha256:")
        assert srv.reloader.current_snapshot.stale is True
        assert srv.reloader.current_snapshot.last_reload_error is not None
        assert post_hook_calls == [os.path.abspath(conf_path)]

    def test_reload_inventory_host_busy_error_returns_structured_error(self, tmp_path):
        conf_path = _write_inventory(str(tmp_path / "inv"), connections={"r1": _base_node("r1")})
        audit_file = str(tmp_path / "audit.jsonl")
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"audit_log_path": audit_file},
        )
        with patch.object(
            srv.reloader,
            "ensure_fresh",
            side_effect=HostBusyError("Inventory reload lock busy"),
        ):
            res = srv.reload_inventory(force=True)
        assert res["status"] == "error"
        assert res["success"] is False
        assert res["reloaded"] is False
        assert "Inventory reload lock busy" in res["error"]
        with open(audit_file, encoding="utf-8") as fp:
            records = [json.loads(line) for line in fp if line.strip()]
        assert any(r["tool"] == "reload_inventory" and r["decision"] == "error" for r in records)

    def test_legacy_trust_write_folder_on_injection_and_explain_policy_fields(self, tmp_path):
        conf_path = _write_inventory(
            str(tmp_path / "inv"),
            connections={
                "r1": _base_node("r1", host="10.0.0.1", os_name="6wind"),
                "prod_f": {
                    "type": "folder",
                    "r_p": _base_node("r_p", host="10.0.0.2", os_name="linux"),
                },
            },
        )
        # legacy_trust_effective=True enforces deny_write_folders on BLOCKED_INJECTION
        srv_trust = ConnpyMCPServer(
            config=configfile(conf_path),
            trust=True,
            policy={"deny_write_folders": ["prod_f"], "audit_log_path": "stderr"},
        )
        srv_trust.services.execution.run_commands = MagicMock(return_value={})
        res_inj = srv_trust.run_commands("r_p@prod_f", ["show version; reboot"])
        assert res_inj["status"] == "denied"
        srv_trust.services.execution.run_commands.assert_not_called()

        # explain_policy: os_override_used, actual_os_family, and no cross-command contamination
        srv_ro = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={"device_mode": "readonly", "audit_log_path": "stderr"},
        )
        exp = srv_ro.explain_policy("r1", ["hostname", "reboot"], os_name="linux")
        assert exp["allowed"] is False
        assert exp["decision"] == "denied"
        ev0, ev1 = exp["evaluations"]
        assert ev0["command"] == "hostname"
        assert ev0["allowed"] is True
        assert ev0["os_override_used"] is True
        assert ev0["actual_os_family"] == "nos_6wind"
        assert ev0["os_family"] == "linux"
        assert ev1["command"] == "reboot"
        assert ev1["allowed"] is False
        assert ev1["os_override_used"] is True
        assert ev1["actual_os_family"] == "nos_6wind"

    def test_clone_node_merges_tags_preserving_os_and_private_tags(
        self, tmp_path, shared_osk_pem
    ):
        inv_dir = str(tmp_path / "inv")
        backup_dir = str(tmp_path / "backups")
        enc_pw = _encrypt_with_pem(shared_osk_pem, "CloneSecret!")
        conf_path = _write_inventory(
            inv_dir,
            connections={
                "src": _base_node(
                    "src",
                    host="10.0.0.1",
                    password=enc_pw,
                    os_name="6wind",
                    tags={"site": "dc1", "_custom": "keep_priv", "_fallback": "fb_secret"},
                )
            },
            osk_pem=shared_osk_pem,
        )
        srv = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "readwrite",
                "backup_dir": backup_dir,
                "audit_log_path": "stderr",
            },
        )
        res_keep = srv.clone_node(
            "src", "dst_keep", tags={"env": "staging", "site": "dc2"}, copy_secrets=True
        )
        assert res_keep["success"] is True

        res_strip = srv.clone_node(
            "src", "dst_strip", tags={"env": "staging"}, copy_secrets=False
        )
        assert res_strip["success"] is True

        with open(conf_path, encoding="utf-8") as fp:
            disk = yaml.safe_load(fp)
        keep_tags = disk["connections"]["dst_keep"]["tags"]
        assert keep_tags["os"] == "6wind"
        assert keep_tags["env"] == "staging"
        assert keep_tags["site"] == "dc2"
        assert keep_tags["_custom"] == "keep_priv"
        assert keep_tags["_fallback"] == "fb_secret"

        strip_tags = disk["connections"]["dst_strip"]["tags"]
        assert strip_tags["os"] == "6wind"
        assert strip_tags["env"] == "staging"
        assert strip_tags["_custom"] == "keep_priv"
        assert "_fallback" not in strip_tags

    def test_delete_missing_crud_sanitization_playbook_hardening_and_cas_fd_cleanup(
        self, tmp_path, shared_osk_pem
    ):
        inv_dir = str(tmp_path / "inv")
        backup_dir = str(tmp_path / "backups")
        audit_file = str(tmp_path / "audit.jsonl")
        enc_pw = _encrypt_with_pem(shared_osk_pem, "NodeAuditSecret99")
        conf_path = _write_inventory(
            inv_dir,
            connections={"r1": _base_node("r1", host="10.0.0.1", password=enc_pw)},
            osk_pem=shared_osk_pem,
        )
        srv_rw = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "readwrite",
                "allow_inventory_delete": True,
                "backup_dir": backup_dir,
                "audit_log_path": audit_file,
            },
        )
        srv_app = ConnpyMCPServer(
            config=configfile(conf_path),
            policy={
                "inventory_mode": "approval",
                "allow_inventory_delete": True,
                "proposal_dir": str(tmp_path / "proposals_del_missing"),
                "audit_log_path": "stderr",
            },
        )

        # Missing node & folder fail cleanly in both readwrite and approval modes
        for srv in (srv_rw, srv_app):
            res_missing_n = srv.delete_node("no_such_node")
            assert res_missing_n["status"] == "error"
            assert res_missing_n["success"] is False
            res_missing_f = srv.delete_node("@no_such_folder", is_folder=True)
            assert res_missing_f["status"] == "error"
            assert res_missing_f["success"] is False

        # Denied audit log scrubs known_secrets
        den_res = srv_rw.run_commands("r1", ["reboot NodeAuditSecret99"])
        assert den_res["status"] == "denied"
        with open(audit_file, encoding="utf-8") as fp:
            assert "NodeAuditSecret99" not in fp.read()

        # CRUD error envelope sanitizes control chars & secret tokens
        with patch.object(
            NodeService,
            "add_node",
            side_effect=RuntimeError("bad\npassword=LeakSecretValue1\x1b[31m"),
        ):
            crud_err = srv_rw.add_node("r_err", host="10.0.0.9", user="u")
        assert crud_err["status"] == "error"
        assert "\n" not in crud_err["error"]
        assert "\x1b" not in crud_err["error"]
        assert "LeakSecretValue1" not in crud_err["error"]

        # Playbook rejects YAML alias bomb & > 131072 byte YAML
        alias_pb = "a: &a ['x', 'x']\ntasks:\n  - name: t1\n    action: run\n    nodes: r1\n    commands: *a\n    output: stdout\n"
        val_alias = srv_rw.validate_playbook(alias_pb)
        assert val_alias["valid"] is False
        assert "anchors and aliases" in val_alias["error"]
        run_alias = srv_rw.run_playbook(alias_pb)
        assert run_alias["status"] == "error"

        big_pb = "tasks: []\n# " + ("A" * 132_000)
        val_big = srv_rw.validate_playbook(big_pb)
        assert val_big["valid"] is False
        assert "131072" in val_big["error"]
        run_big = srv_rw.run_playbook(big_pb)
        assert run_big["status"] == "error"

        # CAS _atomic_write_text_unlocked closes cur_fd when os.fdopen(cur_fd, "rb") raises
        cfg_cas = configfile(conf_path)
        orig_fdopen = os.fdopen
        orig_close = os.close
        closed_fds: list[int] = []

        def _spy_fdopen(fd, mode="r", *args, **kwargs):
            if mode == "rb":
                raise OSError("fdopen rb failed")
            return orig_fdopen(fd, mode, *args, **kwargs)

        def _spy_close(fd):
            closed_fds.append(fd)
            return orig_close(fd)

        with (
            patch("os.fdopen", side_effect=_spy_fdopen),
            patch("os.close", side_effect=_spy_close),
            pytest.raises(OSError, match="fdopen rb failed"),
        ):
            cfg_cas._atomic_write_text_unlocked(
                conf_path,
                lambda f: f.write("test: 1\n"),
                expected_fingerprint=(1, 1, 1, "abc"),
            )
        assert len(closed_fds) == 1


class TestInteractivePromptsPolicySpec42:
    """SPEC-42: 6WIND classification, custom interactive_prompts validation, anti-ReDoS & policy_hash."""

    def test_6wind_and_unknown_command_taxonomy_and_completion_catalog(self):
        from connpy.mcp_core.policy import classify_command_sequence
        from connpy.services.completion_service import _OS_CATALOG

        for fam in ("nos_6wind", "unknown"):
            assert classify_command("copy running startup", os_family=fam)[0] == CommandTier.L1_CONFIGURE
            seq = classify_command_sequence(
                ["edit running", "commit", "exit", "copy running startup"],
                os_family=fam,
            )
            assert [t for t, _ in seq] == [CommandTier.L1_CONFIGURE] * 4
            seq_excl = classify_command_sequence(
                ["edit running exclusive", "commit", "exit", "copy running startup"],
                os_family=fam,
            )
            assert [t for t, _ in seq_excl] == [CommandTier.L1_CONFIGURE] * 4

            # Non-3-token / file variants must stay UNKNOWN_CMD
            for non_l1 in (
                "copy running startup extra",
                "copy running file a.xml",
                "copy startup file a.xml",
                "copy file a.xml b.xml",
            ):
                assert classify_command(non_l1, os_family=fam)[0] == CommandTier.UNKNOWN_CMD, (fam, non_l1)

            # Destructive 6WIND config operations
            for l2_cmd in (
                "remove startup",
                "remove file a.xml",
                "load startup",
                "load file a.xml",
                "load commit 1",
            ):
                assert classify_command(l2_cmd, os_family=fam)[0] == CommandTier.L2_DESTRUCTIVE, (fam, l2_cmd)

        # Config-mode copy allowlist permits copy running startup on 6wind/unknown without desync
        assert (
            classify_command_sequence(
                ["edit running", "copy running startup", "exit"], os_family="nos_6wind"
            )[1][0]
            == CommandTier.L1_CONFIGURE
        )
        assert (
            classify_command_sequence(
                ["configure terminal", "copy running startup", "end"], os_family="nos_cisco"
            )[1][0]
            == CommandTier.UNKNOWN_CMD
        )

        # Junos load merge stays L1_CONFIGURE
        assert classify_command("load merge /tmp/a", os_family="nos_junos")[0] == CommandTier.L1_CONFIGURE

        # Completion catalog includes copy running startup for nos_6wind
        cmds_6wind = {item[0] for item in _OS_CATALOG["nos_6wind"]}
        assert "copy running startup" in cmds_6wind

    def test_custom_interactive_prompts_prefix_match_and_policy_hash(self):
        base_eng = PolicyEngine.from_sources(
            config={"mcp": {"policy": {"device_mode": "full", "allow_destructive": True}}}
        )
        custom_rule = {
            "id": "custom_reload_confirm",
            "os_families": ["nos_cisco"],
            "command_regex": r"^reload\b",
            "prompt_regex": r"Proceed with reload\?[ \t]*\[confirm\][ \t]*\Z",
            "accept": "enter",
            "decline": "ctrl_c",
            "always_prompts": True,
            "max_triggers": 1,
        }
        custom_eng = PolicyEngine.from_sources(
            config={
                "mcp": {
                    "policy": {
                        "device_mode": "full",
                        "allow_destructive": True,
                        "interactive_prompts": [custom_rule],
                    }
                }
            }
        )
        assert custom_eng.policy_hash != base_eng.policy_hash
        matched = custom_eng.find_command_interactive_rule(
            "reload in 5",
            os_family="nos_cisco",
            tier=CommandTier.L2_DESTRUCTIVE,
            only_always_prompts=True,
        )
        assert matched is not None
        assert matched.rule.id == "custom_reload_confirm"

        # 6WIND VRF prefix stripping matches built-in copy running startup
        vrf_match = base_eng.find_command_interactive_rule(
            "vrf mgmt copy running startup",
            os_family="nos_6wind",
            tier=CommandTier.L1_CONFIGURE,
            only_always_prompts=True,
        )
        assert vrf_match is not None
        assert vrf_match.rule.id == "6wind_copy_running_startup"

    @pytest.mark.parametrize(
        "bad_rule",
        [
            {"id": "bad_linux", "os_families": ["linux"], "command_regex": r"^rm\b", "prompt_regex": r"Confirm\?", "accept": "y", "decline": "n"},
            {"id": "bad_inline_m", "os_families": ["nos_cisco"], "command_regex": None, "prompt_regex": r"(?m)Confirm\?", "accept": "y", "decline": "n"},
            {"id": "bad_inline_s", "os_families": ["nos_cisco"], "command_regex": None, "prompt_regex": r"(?s)Confirm\?", "accept": "y", "decline": "n"},
            {"id": "bad_scoped_m", "os_families": ["nos_cisco"], "command_regex": None, "prompt_regex": r"(?m:Confirm\?)", "accept": "y", "decline": "n"},
            {"id": "bad_dollar", "os_families": ["nos_cisco"], "command_regex": None, "prompt_regex": r"Confirm\?$", "accept": "y", "decline": "n"},
            {"id": "bad_nl", "os_families": ["nos_cisco"], "command_regex": None, "prompt_regex": "Confirm?\n", "accept": "y", "decline": "n"},
            {"id": "bad_nl_esc", "os_families": ["nos_cisco"], "command_regex": None, "prompt_regex": r"Confirm\?\n", "accept": "y", "decline": "n"},
            {"id": "bad_redos", "os_families": ["nos_cisco"], "command_regex": None, "prompt_regex": r"(a+)+", "accept": "y", "decline": "n"},
            {"id": "bad_canary_prompt", "os_families": ["nos_cisco"], "command_regex": None, "prompt_regex": r"router\(config\)#[ \t]*", "accept": "y", "decline": "n"},
            {"id": "bad_canary_pager", "os_families": ["nos_cisco"], "command_regex": None, "prompt_regex": r"--More--", "accept": "y", "decline": "n"},
            {"id": "bad_canary_pw", "os_families": ["nos_cisco"], "command_regex": None, "prompt_regex": r"Password:[ \t]*", "accept": "y", "decline": "n"},
            {"id": "bad_accept", "os_families": ["nos_cisco"], "command_regex": None, "prompt_regex": r"Confirm\?", "accept": "reboot", "decline": "n"},
            {"id": "bad_always_no_cmd", "os_families": ["nos_cisco"], "command_regex": None, "prompt_regex": r"Confirm\?", "accept": "y", "decline": "n", "always_prompts": True},
            {"id": "bad_max_trig", "os_families": ["nos_cisco"], "command_regex": None, "prompt_regex": r"Confirm\?", "accept": "y", "decline": "n", "max_triggers": 4},
            {"id": "6wind_copy_running_startup", "os_families": ["nos_6wind"], "command_regex": None, "prompt_regex": r"Confirm\?", "accept": "y", "decline": "n"},
        ],
    )
    def test_invalid_custom_interactive_prompts_rejected_fail_closed(self, bad_rule):
        with pytest.raises(InvalidConfigurationError):
            PolicyConfig.from_sources(
                config={"mcp": {"policy": {"interactive_prompts": [bad_rule]}}}
            )

    def test_duplicate_custom_rule_id_rejected_and_tags_ignored(self):
        from connpy.mcp_core.policy import resolve_interactive_rules_from_config

        r1 = {"id": "dup_id", "os_families": ["nos_cisco"], "command_regex": None, "prompt_regex": r"Sure\?", "accept": "y", "decline": "n"}
        with pytest.raises(InvalidConfigurationError, match="Duplicate"):
            PolicyConfig.from_sources(
                config={"mcp": {"policy": {"interactive_prompts": [r1, dict(r1)]}}}
            )

        # resolve_interactive_rules_from_config never reads node tags/profiles
        rules = resolve_interactive_rules_from_config(
            {"tags": {"interactive_prompts": [r1]}, "profiles": {"p": {"interactive_prompts": [r1]}}}
        )
        assert all(r.rule.id != "dup_id" for r in rules)


# =============================================================================
# SPEC-45: Startup-Frozen Folder Scoping, hide_write_tools & Multi-Instance Isolation
# =============================================================================


def _build_spec45_connections() -> dict:
    return {
        "dish": {
            "type": "folder",
            "router1": _base_node("router1", host="10.10.0.1", os_name="6wind", tags={"env": "prod"}),
            "aws": {
                "type": "subfolder",
                "edge_direct": _base_node(
                    "edge_direct", host="10.10.1.1", jumphost="bastion_secret@home", os_name="6wind"
                ),
                "edge_prof": _base_node(
                    "edge_prof", host="10.10.1.2", jumphost="@prof_home", os_name="6wind"
                ),
                "edge_prof_user": _base_node(
                    "edge_prof_user", host="10.10.1.3", user="@prof_user_home", os_name="6wind"
                ),
                "edge_sshcfg": _base_node(
                    "edge_sshcfg", host="10.10.1.4", jumphost="", os_name="6wind"
                ),
                "edge_inscope_jh": _base_node(
                    "edge_inscope_jh", host="10.10.1.5", jumphost="jump_in@border@dish", os_name="6wind"
                ),
            },
            "border": {
                "type": "subfolder",
                "jump_in": _base_node("jump_in", host="10.10.2.1", os_name="linux"),
            },
            "int": {
                "type": "subfolder",
                "edge_multi": _base_node(
                    "edge_multi", host="10.10.3.1", jumphost="jump_multi@int@dish", os_name="6wind"
                ),
                "jump_multi": _base_node(
                    "jump_multi", host="10.10.3.2", jumphost="bastion_secret@home", os_name="linux"
                ),
            },
            "onprem": {
                "type": "subfolder",
                "onprem1": _base_node("onprem1", host="10.10.4.1", os_name="cisco"),
            },
            "opc": {
                "type": "subfolder",
                "opc1": _base_node("opc1", host="10.10.5.1", os_name="cisco"),
            },
            "sandbox": {
                "type": "subfolder",
                "sb1": _base_node("sb1", host="10.10.6.1", os_name="linux"),
            },
            "wwt": {
                "type": "subfolder",
                "wwt1": _base_node("wwt1", host="10.10.7.1", os_name="arista"),
            },
        },
        "dish2": {
            "type": "folder",
            "other": _base_node("other", host="10.20.0.1", os_name="linux"),
        },
        "home": {
            "type": "folder",
            "secret_home": _base_node("secret_home", host="192.168.1.10", os_name="6wind", tags={"env": "prod"}),
            "router1": _base_node("router1", host="192.168.1.11", os_name="linux"),
            "bastion_secret": _base_node(
                "bastion_secret", host="192.168.1.254", protocol="kubectl", os_name="linux"
            ),
            "dish": {
                "type": "subfolder",
                "trap": _base_node("trap", host="192.168.2.1", os_name="6wind", tags={"env": "prod"}),
            },
        },
        "root_only": _base_node("root_only", host="10.99.0.1", os_name="6wind", tags={"env": "prod"}),
    }


def _build_spec45_profiles() -> dict:
    return {
        "default": {"host": "", "protocol": "ssh", "port": "", "user": "", "password": "", "options": "", "logs": "", "tags": "", "jumphost": "", "fallback": ""},
        "prof_home": {"host": "", "protocol": "ssh", "port": "", "user": "admin", "password": "", "options": "", "logs": "", "tags": "", "jumphost": "bastion_secret@home", "fallback": ""},
        "prof_user_home": {"host": "", "protocol": "ssh", "port": "", "user": "svc", "password": "", "options": "", "logs": "", "tags": "", "jumphost": "bastion_secret@home", "fallback": ""},
    }


class _FakeSftpBackend:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def list_dir(self, node: str, path: str = "", include_hidden: bool = False) -> dict:
        self.calls.append(("list_dir", node))
        return {"canonical_path": path or "/", "entries": [{"name": "ok.txt", "path": "/ok.txt"}]}

    def stat(self, node: str, path: str = "", follow_symlinks: bool = True) -> dict:
        self.calls.append(("stat", node))
        return {"canonical_path": path or "/", "entry": {"name": "ok.txt", "path": "/ok.txt"}}

    def search(self, node: str, query: str, **kwargs) -> dict:
        self.calls.append(("search", node))
        return {"canonical_path": "/", "matches": [], "truncated": False}

    def read_file(self, node: str, path: str, max_bytes: int = 262_144) -> dict:
        self.calls.append(("read_file", node))
        return {"canonical_path": path, "content": "hello", "truncated": False}


class TestSpec45FolderScopeAndHideWriteTools:
    def test_spec45_folder_scope_precedence_and_structural_matching(
        self, tmp_path, monkeypatch
    ):
        from connpy.cli.ai_handler import _build_canonical_serve_args

        # 3-tier precedence: policy/CLI > env > YAML > defaults
        yaml_cfg = {
            "mcp": {
                "policy": {
                    "allowed_folders": ["@home"],
                    "deny_folders": ["@lab"],
                    "hide_write_tools": False,
                }
            }
        }
        p_yaml = PolicyConfig.from_sources(config=yaml_cfg)
        assert p_yaml.allowed_folders == ("@home",)
        assert p_yaml.deny_folders == ("@lab",)
        assert p_yaml.hide_write_tools is False

        monkeypatch.setenv("CONNPY_MCP_ALLOWED_FOLDERS", "@dish,@opc@dish")
        monkeypatch.setenv("CONNPY_MCP_DENY_FOLDERS", "@sandbox@dish")
        monkeypatch.setenv("CONNPY_MCP_HIDE_WRITE_TOOLS", "true")
        p_env = PolicyConfig.from_sources(config=yaml_cfg)
        assert p_env.allowed_folders == ("@dish", "@opc@dish")
        assert p_env.deny_folders == ("@sandbox@dish",)
        assert p_env.hide_write_tools is True

        _t, _h, _p, _tr, cli_ovr = _parse_serve_cli_args(
            ["--allowed-folders", "dish", "--deny-folders", "@wwt@dish", "--no-hide-write-tools"]
        )
        p_cli = PolicyConfig.from_sources(config=yaml_cfg, policy=cli_ovr)
        assert p_cli.allowed_folders == ("dish",)
        assert p_cli.deny_folders == ("@wwt@dish",)
        assert p_cli.hide_write_tools is False

        serve_args, _ = _build_canonical_serve_args(
            SimpleNamespace(config_dir=None),
            transport="stdio",
            host="127.0.0.1",
            port=8051,
            policy_overrides=cli_ovr,
        )
        assert "--allowed-folders" in serve_args
        assert "--deny-folders" in serve_args
        assert "--no-hide-write-tools" in serve_args

        # Completion tree includes SPEC-45 flags under serve and explain
        tree = _build_tree(["r1"], ["@dish"], [], {}, str(tmp_path))
        for sub in ("serve", "explain"):
            m = tree["ai"]["--mcp"][sub]
            for flag in ("--allowed-folders", "--deny-folders", "--hide-write-tools", "--no-hide-write-tools"):
                assert flag in m

        # explain --json exposes allowed_folders, deny_folders, hide_write_tools
        from contextlib import redirect_stdout

        conf_path = _write_inventory(
            str(tmp_path / "exp_inv"),
            connections=_build_spec45_connections(),
            profiles=_build_spec45_profiles(),
        )
        cfg = configfile(conf=conf_path)
        handler = AIHandler(SimpleNamespace(config=cfg, services=ServiceProvider(cfg)))
        buf = io.StringIO()
        with redirect_stdout(buf):
            handler._handle_mcp_explain(
                SimpleNamespace(ask=None, trust=False, config_dir=None),
                [
                    "router1@dish",
                    "show version",
                    "--allowed-folders",
                    "@dish",
                    "--deny-folders",
                    "@sandbox@dish",
                    "--hide-write-tools",
                    "--json",
                ],
            )
        out_json = json.loads(buf.getvalue())
        assert out_json["policy"]["allowed_folders"] == ["@dish"]
        assert out_json["policy"]["deny_folders"] == ["@sandbox@dish"]
        assert out_json["policy"]["hide_write_tools"] is True

        # Structural @ matching & deny_folders > allowed_folders
        eng = PolicyEngine(PolicyConfig(allowed_folders=("@dish",)))
        for fld in (
            "@dish",
            "@aws@dish",
            "@border@dish",
            "@int@dish",
            "@onprem@dish",
            "@opc@dish",
            "@sandbox@dish",
            "@wwt@dish",
        ):
            assert eng.is_in_folder_scope(fld, is_folder=True) is True
            assert eng.is_in_folder_scope(f"n{fld}", is_folder=False) is True
        for out_fld in ("@home", "@dish2", "@dish@home"):
            assert eng.is_in_folder_scope(out_fld, is_folder=True) is False
            assert eng.is_in_folder_scope(f"n{out_fld}", is_folder=False) is False
        assert eng.is_in_folder_scope("root_router", is_folder=False) is False
        assert eng.is_in_folder_scope("node@dish@home", is_folder=False) is False

        # 2-segment pattern matches exact subfolder only
        eng_sub = PolicyEngine(PolicyConfig(allowed_folders=("@aws@dish",)))
        assert eng_sub.is_in_folder_scope("@aws@dish", is_folder=True) is True
        assert eng_sub.is_in_folder_scope("edge@aws@dish", is_folder=False) is True
        assert eng_sub.is_in_folder_scope("@dish", is_folder=True) is False
        assert eng_sub.is_in_folder_scope("@border@dish", is_folder=True) is False

        # deny_folders > allowed_folders
        eng_deny = PolicyEngine(PolicyConfig(allowed_folders=("@dish",), deny_folders=("@sandbox@dish",)))
        assert eng_deny.is_in_folder_scope("sb1@sandbox@dish", is_folder=False) is False
        assert eng_deny.is_in_folder_scope("@sandbox@dish", is_folder=True) is False
        assert eng_deny.is_in_folder_scope("edge@aws@dish", is_folder=False) is True

        eng_all_denied = PolicyEngine(PolicyConfig(allowed_folders=("@dish",), deny_folders=("@dish",)))
        assert eng_all_denied.is_in_folder_scope("router1@dish", is_folder=False) is False
        assert eng_all_denied.is_in_folder_scope("@aws@dish", is_folder=True) is False

        # policy_hash changes while semantic_proposal_policy_hash remains unchanged
        base_eng = PolicyEngine(PolicyConfig())
        scoped_eng = PolicyEngine(PolicyConfig(allowed_folders=("@dish",), hide_write_tools=True))
        assert scoped_eng.policy_hash != base_eng.policy_hash
        assert scoped_eng.config.semantic_proposal_policy_hash() == base_eng.config.semantic_proposal_policy_hash()

        # Malformed patterns fail closed
        for bad in ("*", "*@dish", "@", "@@dish", "dish@", "@a@b@c", "a b", "dish\n", [123]):
            with pytest.raises(InvalidConfigurationError):
                PolicyConfig.from_sources(policy={"allowed_folders": bad})
        with pytest.raises(InvalidConfigurationError):
            PolicyConfig(allowed_folders="@dish")  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "bad_kwargs",
        [
            {"device_mode": "configure"},
            {"device_mode": "full"},
            {"inventory_mode": "approval"},
            {"inventory_mode": "readwrite"},
            {"trust": True},
            {"trust": True, "device_mode": "readonly", "inventory_mode": "readonly"},
        ],
    )
    def test_spec45_hide_write_tools_fail_closed_startup_matrix(self, tmp_path, bad_kwargs):
        no_create = tmp_path / "no_create"
        pol_dict = {"hide_write_tools": True, "audit_log_path": str(no_create / "audit.jsonl")}
        pol_dict.update({k: v for k, v in bad_kwargs.items() if k != "trust"})
        with pytest.raises(InvalidConfigurationError):
            ConnpyMCPServer(
                config={"config": {}, "connections": {}, "profiles": {}},
                trust=bool(bad_kwargs.get("trust", False)),
                policy=pol_dict,
            )
        assert not no_create.exists()

        with pytest.raises(InvalidConfigurationError):
            PolicyConfig(hide_write_tools=True, legacy_trust_effective=True)
        with pytest.raises(InvalidConfigurationError):
            PolicyConfig(hide_write_tools="yes")  # type: ignore[arg-type]

    def test_spec45_all_mcp_surfaces_enforce_scope_without_name_leakage(
        self, tmp_path, shared_osk_pem
    ):
        import asyncio

        conf_path = _write_inventory(
            str(tmp_path / "inv_scope"),
            connections=_build_spec45_connections(),
            profiles=_build_spec45_profiles(),
            osk_pem=shared_osk_pem,
        )
        cfg = configfile(conf=conf_path)
        svcs = ServiceProvider(cfg)
        fake_sftp = _FakeSftpBackend()
        svcs._sftp = fake_sftp
        srv = ConnpyMCPServer(
            config=cfg,
            services=svcs,
            policy={
                "allowed_folders": ("@dish",),
                "hide_write_tools": True,
                "allow_folder_targets": True,
                "allow_wildcards": True,
                "audit_log_path": str(tmp_path / "audit_scope.jsonl"),
            },
        )
        try:
            # list_folders
            folders = srv.list_folders()
            assert set(folders) == {
                "@dish",
                "@aws@dish",
                "@border@dish",
                "@int@dish",
                "@onprem@dish",
                "@opc@dish",
                "@sandbox@dish",
                "@wwt@dish",
            }
            for leak in ("@home", "@dish2", "@dish@home"):
                assert leak not in folders

            # list_nodes (plain, regex, tag:, format_str)
            nodes = srv.list_nodes()
            assert "router1@dish" in nodes
            assert "onprem1@onprem@dish" in nodes
            assert "opc1@opc@dish" in nodes
            assert "sb1@sandbox@dish" in nodes
            assert "wwt1@wwt@dish" in nodes
            for banned in ("secret_home@home", "router1@home", "bastion_secret@home", "trap@dish@home", "other@dish2", "root_only"):
                assert banned not in nodes

            assert "trap@dish@home" not in srv.list_nodes(filter_pattern="@dish")
            tagged = srv.list_nodes(filter_pattern="tag:env=prod")
            assert tagged == ["router1@dish"]
            formatted = srv.list_nodes(format_str="{name} {host} {jumphost}")
            assert any("edge_direct" in row and "[OUT_OF_SCOPE]" in row for row in formatted)
            assert not any("bastion_secret" in row or "@home" in row or "secret_home" in row for row in formatted)

            # search_nodes
            s_home = srv.search_nodes(folder="home")
            assert s_home["count"] == 0
            assert s_home["nodes"] == []
            s_jh = srv.search_nodes(jumphost="bastion_secret@home")
            assert s_jh["count"] == 0
            s_all = srv.search_nodes(filter_pattern=".*")
            found_ids = {item["node"] for item in s_all["nodes"]}
            assert "router1@dish" in found_ids
            assert not (found_ids & {"secret_home@home", "router1@home", "trap@dish@home", "other@dish2", "root_only"})

            # get_node_info & resolve_public_node_metadata
            for target in ("secret_home@home", "@home", "root_only", "trap@dish@home"):
                info = srv.get_node_info(target)
                assert "error" in info
                assert "192.168" not in json.dumps(info)
                with pytest.raises(NodeNotFoundError):
                    srv.resolve_public_node_metadata(target)
            assert srv.get_node_info("router1@dish")["host"] == "10.10.0.1"

            # run_commands, test_commands, explain_policy, validate_playbook, run_playbook
            for fn in (
                lambda: srv.run_commands("secret_home", ["show version"]),
                lambda: srv.test_commands("secret_home", ["show version"], expected=["ok"]),
                lambda: srv.explain_policy("secret_home", ["show version"]),
                lambda: srv.run_playbook("tasks:\n  - name: t1\n    action: run\n    nodes: secret_home\n    commands: ['show version']\n    output: out\n"),
            ):
                res = fn()
                txt = json.dumps(res)
                assert "secret_home@home" not in txt
                assert "@home" not in txt
                assert "bastion_secret" not in txt
            val_pb = srv.validate_playbook("tasks:\n  - name: t1\n    action: run\n    nodes: secret_home\n    commands: ['show version']\n    output: out\n")
            assert "secret_home@home" not in json.dumps(val_pb)
            assert "@home" not in json.dumps(val_pb)

            # SFTP short-name collision resolves unambiguously to router1@dish
            ls_col = asyncio.run(srv.sftp_list_dir("router1"))
            assert ls_col["status"] == "success"
            assert ls_col["node"] == "router1@dish"
            assert "router1@home" not in json.dumps(ls_col)

            # SFTP probing out-of-scope nodes never leaks names
            for coro in (
                srv.sftp_list_dir("secret_home"),
                srv.sftp_stat("secret_home", "/etc/hosts"),
                srv.sftp_search("secret_home", "conf"),
                srv.sftp_read_file("secret_home", "/etc/hosts"),
            ):
                sres = asyncio.run(coro)
                assert sres["status"] == "error"
                stxt = json.dumps(sres)
                assert "secret_home@home" not in stxt
                assert "@home" not in stxt
        finally:
            srv.close()

        # Defense-in-depth on Axis A CRUD & proposals when has_folder_scope=True and hide_write_tools=False
        prop_dir = tmp_path / "props_scope"
        srv_appr = ConnpyMCPServer(
            config=cfg,
            policy={
                "allowed_folders": ("@dish",),
                "inventory_mode": "approval",
                "allow_inventory_delete": True,
                "proposal_dir": str(prop_dir),
                "audit_log_path": str(tmp_path / "audit_appr.jsonl"),
            },
        )
        try:
            assert srv_appr.add_node("x@home", host="10.0.0.9")["status"] == "denied"
            assert srv_appr.add_node("bad_jh@aws@dish", host="10.0.0.9", jumphost="bastion_secret@home")["status"] == "denied"
            assert srv_appr.update_node("secret_home@home", host="10.0.0.9")["status"] == "denied"
            upd_jh = srv_appr.update_node("router1@dish", jumphost="bastion_secret@home")
            assert upd_jh["status"] == "denied"
            assert "bastion_secret" not in json.dumps(upd_jh)
            assert srv_appr.clone_node("secret_home@home", "cloned@aws@dish")["status"] == "error"
            assert srv_appr.delete_node("secret_home@home")["status"] == "denied"
            # Out-of-scope proposal created directly in store is hidden by list_proposals / get_proposal
            out_rec = srv_appr.proposal_store.create_proposal(
                action="add_node",
                target="hidden@home",
                before_inventory_hash=srv_appr.reloader.current_snapshot.inventory_hash,
                before_osk_hash=None,
                policy_hash=srv_appr.policy_engine.policy_hash,
                mutation_fingerprint="fp-out",
                mutation={"unique_id": "hidden@home", "is_folder": False, "data": {"host": "1.1.1.1"}},
                diff="diff",
            )
            listed = srv_appr.list_proposals()
            assert listed["status"] == "success"
            assert listed["pending_count"] == 0
            assert all(p["target"] != "hidden@home" for p in listed["proposals"])
            got = srv_appr.get_proposal(out_rec.proposal_id)
            assert got["status"] == "error"
            assert "hidden@home" not in json.dumps(got)
        finally:
            srv_appr.close()

    def test_spec45_jumphost_out_of_scope_blocked_direct_profile_and_multihop(
        self, tmp_path, shared_osk_pem
    ):
        import asyncio

        from connpy.services.execution_service import ExecutionService

        conf_path = _write_inventory(
            str(tmp_path / "inv_jh"),
            connections=_build_spec45_connections(),
            profiles=_build_spec45_profiles(),
            osk_pem=shared_osk_pem,
        )
        cfg = configfile(conf=conf_path)
        svcs = ServiceProvider(cfg)
        svcs._sftp = _FakeSftpBackend()
        srv = ConnpyMCPServer(
            config=cfg,
            services=svcs,
            policy={
                "allowed_folders": ("@dish",),
                "hide_write_tools": True,
                "block_jumphosts": False,
                "audit_log_path": str(tmp_path / "audit_jh.jsonl"),
            },
        )
        try:
            # (a) direct, (b) @profile & user:@profile, (c) multi-hop (kubectl target)
            for nid in (
                "edge_direct@aws@dish",
                "edge_prof@aws@dish",
                "edge_prof_user@aws@dish",
                "edge_multi@int@dish",
            ):
                for res in (
                    srv.run_commands(nid, ["show version"]),
                    srv.test_commands(nid, ["show version"], expected=["ok"]),
                    srv.explain_policy(nid, ["show version"]),
                    asyncio.run(srv.sftp_list_dir(nid)),
                    asyncio.run(srv.sftp_read_file(nid, "/etc/hostname")),
                ):
                    assert res["status"] == "denied" or res.get("decision") == "denied", (nid, res)
                    blob = json.dumps(res)
                    assert "bastion_secret" not in blob, (nid, blob)
                    assert "@home" not in blob, (nid, blob)
                    assert "kubectl" not in blob, (nid, blob)
                assert srv.get_node_info(nid)["jumphost"] == "[OUT_OF_SCOPE]"
                assert srv.resolve_public_node_metadata(nid)["jumphost"] == "[OUT_OF_SCOPE]"
                s_item = srv.search_nodes(filter_pattern=f"^{nid.split('@')[0]}@")["nodes"][0]
                assert s_item["jumphost"] == "[OUT_OF_SCOPE]"
                fmt_row = srv.list_nodes(
                    filter_pattern=f"^{nid.split('@')[0]}@",
                    format_str="{name}:{jumphost}",
                )
                assert fmt_row == [f"{nid.split('@')[0]}:[OUT_OF_SCOPE]"]

            # Remote mode fails closed on non-empty jumphost under folder scope
            ok_rem, st_rem, msg_rem = srv._authorize_jumphost_chain(
                srv.reloader.current_snapshot,
                "edge_direct@aws@dish",
                "bastion_secret@home",
                mode="remote",
                legacy_trust_effective=False,
            )
            assert ok_rem is False
            assert st_rem == "denied"
            assert "bastion_secret" not in msg_rem
            assert "@home" not in msg_rem

            # (d) Empty inventory jumphost and in-scope jumphost succeed
            assert srv.explain_policy("edge_sshcfg@aws@dish", ["show version"])["decision"] == "allowed"
            assert srv.explain_policy("edge_inscope_jh@aws@dish", ["show version"])["decision"] == "allowed"
            with patch.object(
                ExecutionService,
                "run_commands",
                side_effect=lambda nodes_filter, commands, **kw: {
                    nodes_filter.replace(r"\A", "").replace(r"\Z", "").replace("\\", ""): {
                        "output": "ok",
                        "status": 0,
                    }
                },
            ):
                r_ok = srv.run_commands("edge_sshcfg@aws@dish", ["show version"])
                assert r_ok["status"] == "success"
                r_jh = srv.run_commands("edge_inscope_jh@aws@dish", ["show version"])
                assert r_jh["status"] == "success"
        finally:
            srv.close()

    def test_spec45_list_profiles_hidden_and_current_context_hot_reload_immunity(
        self, tmp_path, shared_osk_pem
    ):
        import asyncio

        inv_dir = tmp_path / "inv_ctx"
        conf_path = _write_inventory(
            str(inv_dir),
            connections=_build_spec45_connections(),
            profiles=_build_spec45_profiles(),
            config_sec={"default_context": "all", "current_context": "all", "contexts": {}},
            osk_pem=shared_osk_pem,
        )
        cfg = configfile(conf=conf_path)
        srv = ConnpyMCPServer(
            config=cfg,
            policy={
                "allowed_folders": ("@dish",),
                "hide_write_tools": True,
                "audit_log_path": str(tmp_path / "audit_ctx.jsonl"),
            },
        )
        try:
            from connpy.mcp_server import ToolError

            tool_err_types = (
                (ToolError, ValueError, KeyError, LookupError, PermissionError)
                if ToolError is not None
                else (ValueError, KeyError, LookupError, PermissionError)
            )
            assert "list_profiles" not in srv.server._tool_manager._tools
            with pytest.raises(PermissionError):
                srv.list_profiles()
            with pytest.raises(tool_err_types, match="list_profiles"):
                asyncio.run(srv.call_tool("list_profiles", {}))

            assert srv._safe_context_name() == "folder_scoped"
            assert srv._extract_active_context_name() == "folder_scoped"

            # Simulate sibling listener updating current_context to "home_only" and adding new_vsr@opc@dish
            conns_v2 = _build_spec45_connections()
            conns_v2["dish"]["opc"]["new_vsr"] = _base_node("new_vsr", host="10.10.5.99", os_name="6wind")
            _write_inventory(
                str(inv_dir),
                connections=conns_v2,
                profiles=_build_spec45_profiles(),
                config_sec={
                    "default_context": "home_only",
                    "current_context": "home_only",
                    "contexts": {"home_only": ["^.*@home$"]},
                },
                osk_pem=shared_osk_pem,
            )
            st = os.stat(conf_path)
            os.utime(conf_path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
            with open(conf_path, "rb") as fp:
                raw_before = fp.read()

            nodes_after = srv.list_nodes()
            assert srv.reloader.current_snapshot.revision == 1
            assert "new_vsr@opc@dish" in nodes_after
            assert "router1@dish" in nodes_after
            assert "secret_home@home" not in nodes_after
            with open(conf_path, "rb") as fp:
                assert fp.read() == raw_before

            ctx_info = srv.get_active_context()
            assert ctx_info["context"] == "folder_scoped"
            assert ctx_info["patterns"] == []
            assert ctx_info["allowed_folders"] == ["@dish"]
            assert ctx_info["deny_folders"] == []
            assert ctx_info["hide_write_tools"] is True
            assert ctx_info["context_enforced"] is False
            ctx_txt = json.dumps(ctx_info)
            assert "home_only" not in ctx_txt
            assert "^.*@home$" not in ctx_txt

            # Counterexample: reload to inventory with zero @dish nodes yields [] cleanly
            _write_inventory(
                str(inv_dir),
                connections={"home": {"type": "folder", "only_home": _base_node("only_home", host="192.168.1.1")}},
                profiles=_build_spec45_profiles(),
                config_sec={"default_context": "all", "current_context": "all", "contexts": {}},
                osk_pem=shared_osk_pem,
            )
            st2 = os.stat(conf_path)
            os.utime(conf_path, ns=(st2.st_atime_ns, st2.st_mtime_ns + 2_000_000_000))
            assert srv.list_nodes() == []
            assert srv.list_folders() == []
        finally:
            srv.close()

    def test_spec45_exact_14_tools_and_multi_instance_template_cache_coexistence(
        self, tmp_path, shared_osk_pem
    ):
        import asyncio

        from connpy import mcp_server as _mcp_mod

        expected_14 = {
            "list_folders",
            "list_nodes",
            "search_nodes",
            "get_node_info",
            "get_active_context",
            "explain_policy",
            "run_commands",
            "test_commands",
            "query_output",
            "diff_outputs",
            "sftp_list_dir",
            "sftp_stat",
            "sftp_search",
            "sftp_read_file",
        }
        expected_24 = expected_14 | {
            "list_profiles",
            "reload_inventory",
            "validate_playbook",
            "run_playbook",
            "sftp_download",
            "sftp_write_file",
            "sftp_upload",
            "sftp_mkdir",
            "sftp_rename",
            "sftp_remove",
        }

        conf_path = _write_inventory(
            str(tmp_path / "inv_multi"),
            connections=_build_spec45_connections(),
            profiles=_build_spec45_profiles(),
            config_sec={
                "default_context": "home_only",
                "current_context": "home_only",
                "contexts": {"home_only": ["^.*@home$"]},
            },
            osk_pem=shared_osk_pem,
        )

        for order in ("scoped_first", "default_first"):
            with _mcp_mod._MCP_TOOL_TEMPLATE_LOCK:
                _mcp_mod._MCP_TOOL_TEMPLATE_CACHE.clear()
            shared_cfg = configfile(conf=conf_path)
            if order == "scoped_first":
                scoped = ConnpyMCPServer(
                    config=shared_cfg,
                    policy={
                        "allowed_folders": ("@dish",),
                        "hide_write_tools": True,
                        "audit_log_path": str(tmp_path / f"a_s_{order}.jsonl"),
                    },
                )
                default = ConnpyMCPServer(
                    config=shared_cfg,
                    policy={"audit_log_path": str(tmp_path / f"a_d_{order}.jsonl")},
                )
            else:
                default = ConnpyMCPServer(
                    config=shared_cfg,
                    policy={"audit_log_path": str(tmp_path / f"a_d_{order}.jsonl")},
                )
                scoped = ConnpyMCPServer(
                    config=shared_cfg,
                    policy={
                        "allowed_folders": ("@dish",),
                        "hide_write_tools": True,
                        "audit_log_path": str(tmp_path / f"a_s_{order}.jsonl"),
                    },
                )
            try:
                assert scoped.config is not shared_cfg
                assert scoped.config._enforce_context is False
                assert shared_cfg._enforce_context is True
                assert default.config is shared_cfg
                assert default.services.enforce_context is True

                scoped_tools = {t.name for t in asyncio.run(scoped.server.list_tools())}
                default_tools = {t.name for t in asyncio.run(default.server.list_tools())}
                assert scoped_tools == expected_14
                assert default_tools == expected_24

                assert "router1@dish" in scoped.list_nodes()
                assert "secret_home@home" not in scoped.list_nodes()
                assert "secret_home@home" in default.list_nodes()
                assert "router1@dish" not in default.list_nodes()
                assert default.list_profiles() == ["default", "prof_home", "prof_user_home"]
                with pytest.raises(PermissionError):
                    scoped.list_profiles()
                res_def_prof = asyncio.run(default.call_tool("list_profiles", {}))
                assert res_def_prof.is_error is False
                tool_err_types = (
                    (_mcp_mod.ToolError, ValueError, KeyError, LookupError, PermissionError)
                    if _mcp_mod.ToolError is not None
                    else (ValueError, KeyError, LookupError, PermissionError)
                )
                with pytest.raises(tool_err_types, match="list_profiles"):
                    asyncio.run(scoped.call_tool("list_profiles", {}))
            finally:
                scoped.close()
                default.close()
