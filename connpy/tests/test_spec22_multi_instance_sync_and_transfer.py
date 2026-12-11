"""Comprehensive SPEC-22 Round 9 TDD & Counterexample Test Suite."""
from __future__ import annotations

import ast
import ctypes
import datetime
import io
import json
import os
import tarfile
import threading
import time
import zipfile
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import yaml

from connpy.cli.config_handler import ConfigHandler
from connpy.cli.server_handler import ServerHandler
from connpy.cli.sync_handler import SyncHandler
from connpy.configfile import (
    _TrackedRLock,
    configfile,
    mutation_lock_held_by_current_thread,
    validate_sync_instance,
    validate_sync_retention,
)
from connpy.connapp import connapp
from connpy.grpc_layer import connpy_pb2, connpy_pb2_grpc
from connpy.grpc_layer.server import (
    MAX_RESTORE_CHALLENGES_PER_USER,
    AuthInterceptor,
    AuthServicer,
    ConfigServicer,
    _current_auth_amr,
    _current_auth_type,
    _current_user,
    serve,
)
from connpy.grpc_layer.stubs import ConfigStub, NodeStub
from connpy.grpc_layer.user_registry import UserRegistry
from connpy.secret_store import (
    KEYBAG_FILENAME,
    MAX_ARGON2_HIGH_OVERRIDE_MEMORY_KIB,
    MAX_ARGON2_MEMORY_KIB,
    RESTORE_JOURNAL_FILENAME,
    SERVER_CONFIG_FILENAME,
    SERVER_RESTART_REQUIRED_FILENAME,
    SERVER_RESTORE_JOURNAL_FILENAME,
    SERVER_SERVE_LOCK_FILENAME,
    VAULT_KEYSET_FILENAME,
    SecretStore,
    ServerRestoreFenceError,
    VaultFileLock,
    generate_node_unique_id,
    is_reserved_users_dir_name,
    open_server_backup_bundle,
    seal_server_backup_bundle,
    sha256_or_none_tree,
    validate_keybag_kdf_params,
    validate_registry_username_safe,
    vault_lock_held_by_current_thread,
)
from connpy.server_config import ServerConfig, ServerFileLock
from connpy.services.config_service import ConfigService
from connpy.services.exceptions import (
    InvalidConfigurationError,
    KeybagIntegrityError,
    SecretFormatSkewError,
)
from connpy.services.node_service import NodeService, canonical_inventory_sha256
from connpy.services.provider import ServiceProvider
from connpy.services.sync_service import (
    PORTABLE_KEYBAG_FILENAME,
    SyncService,
    _build_drive_app_properties,
    _encode_drive_remote_host_prop,
    _encode_drive_username_prop,
    _escape_drive_query_literal,
    _retention_bucket_key,
    rollback_restore_transaction,
)
from connpy.services.user_service import UserService

_UTC = datetime.timezone.utc  # noqa: UP017

_TEST_KDF = {"time_cost": 1, "memory_cost": 8192, "parallelism": 1}


def _init_v2_cfg(root_dir, *, passphrase: str = "Pass2026!Vault", extra_cfg: dict | None = None):
    d = root_dir
    d.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    bundle = SecretStore.build_initial_migration_bundle(
        dir_hash16="0" * 16,
        passphrase=passphrase,
        kdf_params=_TEST_KDF,
        include_keyring_slot=False,
    )
    kb_path = d / KEYBAG_FILENAME
    ks_path = d / VAULT_KEYSET_FILENAME
    kb_path.write_text(json.dumps(bundle["keybag_dict"], indent=2))
    os.chmod(kb_path, 0o600)
    ks_path.write_text(bundle["keyset_public_id"] + "\n")
    os.chmod(ks_path, 0o600)
    cfg_section = {
        "case": False,
        "idletime": 30,
        "fzf": False,
        "sync": True,
        "min_security_version": 2,
    }
    if extra_cfg:
        cfg_section.update(extra_cfg)
    doc = {"config": cfg_section, "connections": {}, "profiles": {"default": {}}}
    cfg_path = d / "config.yaml"
    cfg_path.write_text(yaml.safe_dump(doc, sort_keys=False))
    os.chmod(cfg_path, 0o600)
    cfg = configfile(conf=str(cfg_path))
    cfg.secret_store.unlock_with_passphrase(passphrase, cache_session=False)
    return cfg, bundle


def _init_server_root(
    srv_dir,
    *,
    passphrase: str = "ServerPass2026!Strong",
    extra_server_yaml: dict | None = None,
) -> tuple[ServerConfig, dict]:
    srv_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(srv_dir, 0o700)
    (srv_dir / "users").mkdir(mode=0o700, exist_ok=True)
    (srv_dir / "shared_plugins").mkdir(mode=0o700, exist_ok=True)
    srv_doc = {
        "require_auth": True,
        "allow_remote_admin_backup": True,
        "server_instance": "prod-eu",
        "min_security_version": 1,
    }
    if extra_server_yaml:
        srv_doc.update(extra_server_yaml)
    sy_path = srv_dir / SERVER_CONFIG_FILENAME
    sy_path.write_text(yaml.safe_dump(srv_doc, sort_keys=False))
    os.chmod(sy_path, 0o600)
    sc = ServerConfig(str(srv_dir), has_mode_b_at_root=True, raise_on_error=True)
    init_res = sc.init_vault(passphrase=passphrase, interactive=False, enroll_keyring=False)
    return sc, init_res


def _fake_http_error(status: int):
    cls = type("HttpError", (Exception,), {})
    err = cls(f"HTTP {status}")
    err.resp = SimpleNamespace(status=status)
    return err


def _tamper_local(cfg_path):
    cfg_path.write_text(cfg_path.read_text() + "\n# external edit\n")
    os.chmod(cfg_path, 0o600)


# =====================================================================
# PART A — _TrackedRLock, _vault_lock_depth_tls (Rec #4, Rec #5),
# Two-Tier Argon2id Ceilings (Rec #3), appProperties, Retention & Scope 2
# =====================================================================


def test_part_a_tracked_rlock_and_vault_lock_depth_tls_rec4_rec5(tmp_path):
    """Verify nested TLS balance, zero Condition(cfg._mutation_lock), Rec #4 cross-vault skip, & Rec #5 raw-RLock safety."""
    connpy_pkg = os.path.dirname(os.path.dirname(__file__))
    cond_hits: list[str] = []
    for root, _dirs, files in os.walk(connpy_pkg):
        if "__pycache__" in root or os.path.basename(root) == "tests":
            continue
        for fname in files:
            if not fname.endswith(".py"):
                continue
            fpath = os.path.join(root, fname)
            with open(fpath, encoding="utf-8") as fh:
                src = fh.read()
            tree = ast.parse(src, filename=fpath)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    fn = node.func
                    is_cond = (isinstance(fn, ast.Attribute) and fn.attr == "Condition") or (
                        isinstance(fn, ast.Name) and fn.id == "Condition"
                    )
                    if is_cond and any(
                        "_mutation_lock" in ast.dump(arg)
                        for arg in [*node.args, *(kw.value for kw in node.keywords)]
                    ):
                        cond_hits.append(fpath)
                        break
    assert cond_hits == []

    cfg, _bundle = _init_v2_cfg(tmp_path / "u1")
    svc = SyncService(cfg)
    svc.check_login_status = lambda: True

    assert mutation_lock_held_by_current_thread(cfg) is False
    assert vault_lock_held_by_current_thread() is False
    with pytest.raises(RuntimeError, match="boom"), cfg._mutation_lock:
        assert mutation_lock_held_by_current_thread(cfg) is True
        with cfg._mutation_lock:
            assert mutation_lock_held_by_current_thread(cfg) is True
        with VaultFileLock(cfg.defaultdir):
            assert vault_lock_held_by_current_thread() is True
            raise RuntimeError("boom")
    assert mutation_lock_held_by_current_thread(cfg) is False
    assert vault_lock_held_by_current_thread() is False

    uploads: list[str] = []
    svc.list_backups = list
    svc.upload_file = lambda zp, _ts: (uploads.append(zp) or True)
    cfg.secret_store.change_passphrase("NewPass2026!Vault", config_obj=cfg, interactive=False)
    assert svc._last_wakeup_skipped_due_to_lock is False
    assert len(uploads) == 1

    uploads.clear()
    with patch("connpy.services.sync_service.printer.warning") as warn_mock, cfg._mutation_lock:
        cfg.secret_store.change_passphrase("Pass3_2026!Vault", config_obj=cfg, interactive=False)
    assert svc._last_wakeup_skipped_due_to_lock is True
    assert uploads == []
    assert warn_mock.called

    def _boom_cb(*_a, **_kw):
        raise RuntimeError("cb crash")

    cfg._on_portable_slot_updated = _boom_cb
    with patch("connpy.printer.warning") as boom_warn:
        cfg.secret_store.change_passphrase("Pass4_2026!Vault", config_obj=cfg, interactive=False)
    assert boom_warn.called
    cfg._on_portable_slot_updated = svc._handle_portable_slot_updated

    # Rec #4: Cross-vault .server.vault.lock conservatively skips wake-up on user vault
    srv_dir = tmp_path / "srv_lock"
    srv_dir.mkdir(mode=0o700)
    svc._last_wakeup_skipped_due_to_lock = False
    with VaultFileLock(str(srv_dir), vault_domain="server"):
        assert vault_lock_held_by_current_thread() is True
        cfg.secret_store.change_passphrase("Pass5_2026!Vault", config_obj=cfg, interactive=False)
    assert svc._last_wakeup_skipped_due_to_lock is True
    assert vault_lock_held_by_current_thread() is False

    # Rec #5: Raw threading.RLock() substitute held across change_passphrase bounds join <= 5.0s cleanly
    cfg._mutation_lock = threading.RLock()
    assert mutation_lock_held_by_current_thread(cfg) is False
    svc.upload_file = lambda *_a: True
    t0 = time.monotonic()
    with cfg._mutation_lock:
        cfg.secret_store.change_passphrase("Pass6_2026!Vault", config_obj=cfg, interactive=False)
    assert (time.monotonic() - t0) < 5.0


def test_part_a_two_tier_argon2id_ceilings_rec3(tmp_path):
    """Rec #3: 512 MiB default vs 2 GiB override ceiling: 1 GiB allowed only via --allow-high-kdf-cost, 4 GiB rejected ALWAYS (0 KDF alloc)."""
    assert MAX_ARGON2_MEMORY_KIB == 524288
    assert MAX_ARGON2_HIGH_OVERRIDE_MEMORY_KIB == 2097152

    cfg, _bundle = _init_v2_cfg(tmp_path / "kdf_dst")
    svc = SyncService(cfg)

    def _build_zip_with_kdf(name: str, mem_kib: int, t_cost: int = 2, p_cost: int = 1):
        src_cfg, _src_b = _init_v2_cfg(tmp_path / f"src_{name}")
        pkb = src_cfg.secret_store.export_portable_keybag()
        for sl in pkb["slots"]:
            if sl.get("type") == "passphrase":
                sl["kdf"] = {
                    "alg": "argon2id",
                    "time_cost": t_cost,
                    "memory_cost": mem_kib,
                    "parallelism": p_cost,
                }
        zp = tmp_path / f"{name}.zip"
        with zipfile.ZipFile(zp, "w") as zf:
            zf.writestr(
                "config.yaml",
                yaml.safe_dump({"config": {"min_security_version": 2}, "connections": {}, "profiles": {"default": {}}}),
            )
            zf.writestr(PORTABLE_KEYBAG_FILENAME, json.dumps(pkb))
        return zp

    assert (
        validate_keybag_kdf_params(
            {"time_cost": 4, "memory_cost": 1048576, "parallelism": 2},
            enforce_untrusted_ceilings=False,
        )["memory_cost"]
        == 1048576
    )

    z_1gib = _build_zip_with_kdf("one_gib", 1048576)
    z_4gib = _build_zip_with_kdf("four_gib", 4194304)

    hash_calls: list[int] = []

    def _fake_c_argon2id_hash_raw(t_cost, mem_kib, par, pwd, pwd_len, salt, salt_len, out_buf, out_len):
        del t_cost, par, pwd, pwd_len, salt, salt_len
        mem_val = int(getattr(mem_kib, "value", mem_kib))
        out_n = int(getattr(out_len, "value", out_len))
        hash_calls.append(mem_val)
        fill = (b"\x11" * ((out_n // 32) + 1))[:out_n]
        ctypes.memmove(out_buf, fill, out_n)
        return 0

    fake_argon2_lib = SimpleNamespace(argon2id_hash_raw=_fake_c_argon2id_hash_raw)
    with patch("connpy.secret_store._load_libargon2", return_value=fake_argon2_lib):
        with pytest.raises(KeybagIntegrityError, match="--allow-high-kdf-cost"):
            svc.perform_restore(
                str(z_1gib),
                force_rekey=True,
                passphrase="Pass2026!Vault",
                interactive=False,
                allow_high_kdf_cost=False,
            )
        assert hash_calls == []

        with patch("connpy.services.sync_service.printer.warning") as warn_spy, pytest.raises(Exception) as exc_info:
            svc.perform_restore(
                str(z_1gib),
                force_rekey=True,
                passphrase="Pass2026!Vault",
                interactive=False,
                allow_high_kdf_cost=True,
            )
        assert "ceiling" not in str(exc_info.value)
        assert len(hash_calls) >= 1
        assert any("HIGH KDF MEMORY WARNING" in str(c) for c in warn_spy.call_args_list)

        hash_calls.clear()
        for flag in (False, True):
            with pytest.raises(KeybagIntegrityError, match="2097152"):
                svc.perform_restore(
                    str(z_4gib),
                    force_rekey=True,
                    passphrase="Pass2026!Vault",
                    interactive=False,
                    allow_high_kdf_cost=flag,
                )
        assert hash_calls == []

    sh = SyncHandler(SimpleNamespace(services=SimpleNamespace(sync=svc, mode="local")))
    with pytest.raises(InvalidConfigurationError, match="--allow-high-kdf-cost"):
        sh.dispatch(SimpleNamespace(action="list", allow_high_kdf_cost=True, clear_pending=False))


def test_part_a_app_properties_pagination_prune_phase_u1_and_ai_mcp_restore(tmp_path):
    """Verify <=124B appProperties, UTF-8 #h:<14-hex>, pagination, q escaping, v2-only 404 prune, Phase U1, host-local strip & ai/mcp restore."""
    long_u1 = "é" * 28 + "_admin_alpha"
    long_u2 = "é" * 28 + "_admin_beta"
    p1 = _encode_drive_username_prop(long_u1)
    p2 = _encode_drive_username_prop(long_u2)
    assert p1 != p2
    assert "#h:" in p1 and len(p1.encode("utf-8")) <= 64
    assert len(p2.encode("utf-8")) <= 64

    rh = _encode_drive_remote_host_prop("grpcs://" + ("very-long-subdomain." * 8) + "example.com:8048")
    assert len(rh.encode("utf-8")) <= 113
    props = _build_drive_app_properties(
        timestamp=123456789,
        date_str="2026-12-11 00:00:00",
        is_v2=True,
        scope="remote-user",
        sync_instance="laptop-01",
        username=long_u1,
        remote_host=rh,
        host_fp="0123456789abcdef",
        keyset_public_id="ks_1",
        portable_revision=3,
    )
    assert all(len((k + v).encode("utf-8")) <= 124 for k, v in props.items())
    assert _escape_drive_query_literal("a'b\\c") == "a\\'b\\\\c"

    cfg_gen, _ = _init_v2_cfg(tmp_path / "gen_host", passphrase="HostPass2026!")
    svc_gen = SyncService(cfg_gen)
    orig_list_backups = svc_gen.list_backups
    svc_gen.list_backups = list
    svc_gen.upload_file = lambda *_a: True
    with patch("socket.gethostname", return_value="localhost"):
        assert svc_gen.compress_and_upload() is True
    on_disk_gen = yaml.safe_load((tmp_path / "gen_host" / "config.yaml").read_text())
    assert "sync_instance" not in on_disk_gen["config"]

    with patch("socket.gethostname", return_value="MacBook-Pro-Team"):
        assert svc_gen.compress_and_upload() is True
    on_disk_pin = yaml.safe_load((tmp_path / "gen_host" / "config.yaml").read_text())
    assert on_disk_pin["config"]["sync_instance"] == "macbook-pro-team"
    svc_gen.list_backups = orig_list_backups

    fake_drive = MagicMock()
    page1 = {
        "files": [
            {"id": "v1_old", "name": "v1.zip", "appProperties": {"timestamp": "10", "date": "d"}},
            {
                "id": "v2_old",
                "name": "v2a.zip",
                "appProperties": {"timestamp": "100", "schema": "2", "scope": "local", "sync_instance": "w1"},
            },
        ],
        "nextPageToken": "tok_p2",
    }
    page2 = {
        "files": [
            {
                "id": "v2_new",
                "name": "v2b.zip",
                "appProperties": {"timestamp": "200", "schema": "2", "scope": "local", "sync_instance": "w1"},
            }
        ]
    }
    fake_drive.files.return_value.list.return_value.execute.side_effect = [page1, page2]
    fake_drive.files.return_value.delete.return_value.execute.side_effect = _fake_http_error(404)
    with (
        patch.object(svc_gen, "get_credentials", return_value=MagicMock()),
        patch(
            "connpy.services.sync_service._get_google_libs",
            return_value=(MagicMock(), MagicMock(), lambda *_a, **_kw: fake_drive, MagicMock(), MagicMock(), MagicMock(), MagicMock(), Exception),
        ),
    ):
        listed = svc_gen.list_backups()
        assert len(listed) == 3
        dry = svc_gen.prune_backups(
            scope="local", sync_instance="w1", keep_count=1, dry_run=True, _existing_backups=listed
        )
        assert [x["id"] for x in dry["would_delete"]] == ["v2_old"]
        assert [x["id"] for x in dry["preserved_legacy"]] == ["v1_old"]
        real = svc_gen.prune_backups(
            scope="local", sync_instance="w1", keep_count=1, dry_run=False, _existing_backups=listed
        )
        assert [x["id"] for x in real["deleted"]] == ["v2_old"]

    cfg_ws, _ = _init_v2_cfg(tmp_path / "ws_remote")
    prov_ws = ServiceProvider(cfg_ws, is_remote_user_workspace=True)
    with pytest.raises(InvalidConfigurationError, match="host-local"):
        prov_ws.config_svc.update_setting("sync_instance", "bad")
    with pytest.raises(InvalidConfigurationError, match="host-local"):
        prov_ws.config_svc.update_setting("sync_retention", 5)

    local_cfg, _ = _init_v2_cfg(
        tmp_path / "cli_local",
        extra_cfg={"service_mode": "remote", "remote_host": "grpcs://srv:8048"},
    )
    fake_app = SimpleNamespace(config=local_cfg, services=SimpleNamespace(mode="remote", config_svc=MagicMock()))
    ConfigHandler(fake_app).set_sync_instance(SimpleNamespace(data=["Laptop-East"]))
    ConfigHandler(fake_app).set_sync_retention(SimpleNamespace(data=["15"]))
    fake_app.services.config_svc.update_setting.assert_not_called()
    assert local_cfg.config["sync_instance"] == "laptop-east"
    assert local_cfg.config["sync_retention"] == 15

    enc_eng = cfg_gen.secret_store.encrypt("sk-ai-secret", owner_scope="global:ai", field_type="ai.engineer.api_key")
    enc_mcp = cfg_gen.secret_store.encrypt("Bearer mcp-tok", owner_scope="global:ai", field_type="ai.engineer.api_key")
    restore_zip = tmp_path / "ai_mcp.zip"
    with zipfile.ZipFile(restore_zip, "w") as zf:
        zf.writestr(
            "config.yaml",
            yaml.safe_dump(
                {
                    "config": {
                        "min_security_version": 2,
                        "sync_instance": "other-host",
                        "sync_retention": 42,
                        "ai": {
                            "engineer_api_key": enc_eng,
                            "mcp_servers": {"ops": {"url": "https://mcp.local", "headers": {"Authorization": enc_mcp}}},
                        },
                    },
                    "connections": {},
                    "profiles": {"default": {}},
                }
            ),
        )
        zf.writestr(PORTABLE_KEYBAG_FILENAME, json.dumps(cfg_gen.secret_store.export_portable_keybag()))

    assert (
        SyncService(cfg_gen).perform_restore(
            str(restore_zip),
            restore_config=False,
            restore_nodes=False,
            restore_ai=True,
            restore_mcp=True,
            passphrase="HostPass2026!",
            interactive=False,
        )
        is True
    )
    assert cfg_gen.config["ai"]["engineer_api_key"] == enc_eng
    assert cfg_gen.config["ai"]["mcp_servers"]["ops"]["headers"]["Authorization"] == enc_mcp

    prov_ws.config_svc.import_user_backup_bundle(
        archive_bytes=restore_zip.read_bytes(),
        restore_config=True,
        restore_nodes=True,
        restore_ai=True,
        restore_mcp=True,
        adopt_vault=True,
    )
    assert "sync_instance" not in cfg_ws.config and "sync_retention" not in cfg_ws.config
    assert validate_sync_retention(validate_sync_retention(20)) == 20
    assert validate_sync_instance("WorkStation-9") == "workstation-9"
    assert _retention_bucket_key({"schema": "1"}) is None


def test_part_a_jwt_only_restore_challenge_and_admin_export_gate(tmp_path):
    """Verify gRPC export_user_backup / import_user_backup JWT-only nonces & export_server_backup amr=='pwd' gate."""
    srv_dir = tmp_path / "grpc_srv"
    _init_server_root(srv_dir)
    usvc = UserService(str(srv_dir))
    usvc.create_user("alice", "AlicePass123!")
    usvc.create_user("admin", "AdminPass123!", role="admin")
    ureg = UserRegistry(str(srv_dir))
    fallback_prov = ServiceProvider(configfile(conf=str(srv_dir / "users" / "alice" / "config.yaml")), is_remote_user_workspace=True)
    servicer = ConfigServicer(fallback_prov, registry=ureg)

    ctx = MagicMock()
    ctx.abort.side_effect = lambda code, msg: (_ for _ in ()).throw(RuntimeError(f"{code.name}:{msg}"))

    t_user = _current_user.set("alice")
    t_auth = _current_auth_type.set("api_token")
    t_amr = _current_auth_amr.set("api_token")
    try:
        with pytest.raises(RuntimeError, match="PERMISSION_DENIED"):
            servicer.export_user_backup(
                SimpleNamespace(issue_restore_challenge=True, include_ai_sessions=False, include_plugins=False),
                ctx,
            )

        _current_auth_type.set("jwt")
        _current_auth_amr.set("pwd")
        issued = []
        for _ in range(MAX_RESTORE_CHALLENGES_PER_USER + 2):
            resp = servicer.export_user_backup(
                SimpleNamespace(issue_restore_challenge=True, include_ai_sessions=False, include_plugins=False),
                ctx,
            )
            issued.append(resp.restore_challenge_nonce)

        with pytest.raises(RuntimeError, match="PERMISSION_DENIED"):
            servicer.import_user_backup(
                SimpleNamespace(restore_challenge_nonce=issued[0], ByteSize=lambda: 100),
                ctx,
            )

        _current_user.set("admin")
        _current_auth_amr.set("sso")
        with pytest.raises(RuntimeError, match="PERMISSION_DENIED"):
            servicer.export_server_backup(
                SimpleNamespace(bundle_passphrase="ServerPass2026!Strong", server_instance="", ByteSize=lambda: 64),
                ctx,
            )
        _current_auth_amr.set("pwd")
        srv_resp = servicer.export_server_backup(
            SimpleNamespace(bundle_passphrase="ServerPass2026!Strong", server_instance="prod-eu", ByteSize=lambda: 64),
            ctx,
        )
        assert len(srv_resp.bundle_bytes) > 0
    finally:
        _current_auth_amr.reset(t_amr)
        _current_auth_type.reset(t_auth)
        _current_user.reset(t_user)

    fake_cfg_raw = MagicMock()
    fake_cfg_raw.export_server_backup.return_value = SimpleNamespace(
        bundle_bytes=b"bytes",
        manifest_json="{}",
        server_instance="prod-eu",
        bundle_sha256="abc",
        created_epoch=1700000000,
    )
    stub = ConfigStub(MagicMock(), "grpcs://srv:8048")
    stub.stub = fake_cfg_raw
    assert stub.export_server_backup(bundle_passphrase="pw")["server_instance"] == "prod-eu"
    assert not any("restore_server" in m for m in dir(connpy_pb2_grpc.ConfigServiceServicer))


# =====================================================================
# PART B — Crit 1, Crit 2, Rec #1, Rec #2, Rec #6, Rec #7 & 3-Pass DR
# =====================================================================


def test_part_b_crit1_crit2_rec1_rec2_rec7_quarantine_and_rename(tmp_path):
    """Test Crit 1 (active user fail-closed), Crit 2 (durable roll-forward), Rec #1 (orphan marker sweep), Rec #2 (double-fault), Rec #7 (NFC+casefold)."""
    srv_dir = tmp_path / "srv_ren"
    _init_server_root(srv_dir)
    usvc = UserService(str(srv_dir))
    usvc.create_user("bob", "BobPass123!")
    usvc.create_user("alice", "AlicePass123!")
    ureg = UserRegistry(str(srv_dir))

    # Rec #7: NFC <-> NFD casefold equivalence for quarantine & collision
    assert is_reserved_users_dir_name("Registry.yaml") is True
    assert is_reserved_users_dir_name("ALICE.BAK") is True
    assert is_reserved_users_dir_name("ALICE\u0301.BAK") is True
    assert is_reserved_users_dir_name(".hidden") is True
    with pytest.raises(ValueError):
        validate_registry_username_safe("john..doe")
    with pytest.raises(ValueError):
        validate_registry_username_safe("a" * 200)
    with pytest.raises(ValueError, match="already exists"):
        usvc.create_user("BOB", "Bob2Pass123!")
    assert usvc._compute_quarantined_users({"users": {"caf\u00e9": {}, "CAF\u0045\u0301": {}}}) == {
        "caf\u00e9",
        "CAF\u0045\u0301",
    }

    # Crit 1: Cache ServiceProvider for active healthy "bob" -> rename_legacy_user("bob", ...) MUST abort fail-closed
    cached_bob = ureg.get_provider("bob")
    reg_before = (srv_dir / "users" / "registry.yaml").read_bytes()
    with pytest.raises(ValueError, match="Only quarantined legacy reserved usernames"):
        usvc.rename_legacy_user("bob", "bob_renamed")
    assert (srv_dir / "users" / "bob").is_dir()
    assert not (srv_dir / "users" / "bob_renamed").exists()
    assert (srv_dir / "users" / "registry.yaml").read_bytes() == reg_before
    assert ureg.get_provider("bob") is cached_bob

    # Inject quarantined legacy users via raw registry.yaml write -> cross-process 0 ms refresh quarantines without makedirs
    reg_doc = yaml.safe_load((srv_dir / "users" / "registry.yaml").read_text())
    for q_name in ("alice.bak", "ALICE\u0301.BAK"):
        reg_doc["users"][q_name] = {
            "password_hash": "hash",
            "salt": "salt",
            "token_hash": "tok_" + q_name,
            "role": "user",
            "created_via": "local",
        }
        qdir = srv_dir / "users" / q_name
        qdir.mkdir(mode=0o700, exist_ok=True)
        (qdir / "config.yaml").write_text(yaml.safe_dump({"config": {}, "connections": {}, "profiles": {}}))
        os.chmod(qdir / "config.yaml", 0o600)
    (srv_dir / "users" / "registry.yaml").write_text(yaml.safe_dump(reg_doc, sort_keys=False))
    os.chmod(srv_dir / "users" / "registry.yaml", 0o600)

    with pytest.raises(InvalidConfigurationError, match="rename-legacy-user"):
        ureg.get_provider("alice.bak")
    assert not (srv_dir / "users" / "alice.bak" / "plugins").exists()

    # Crit 2: Post-os.replace OSError triggers DURABLE ROLL-FORWARD (not rollback)
    with patch.object(usvc, "_ensure_initialized_marker_locked", side_effect=OSError("post_replace_marker_fail")):
        usvc.rename_legacy_user("alice.bak", "alice_migrated")
    assert (srv_dir / "users" / "alice_migrated").is_dir()
    assert not (srv_dir / "users" / "alice.bak").exists()
    assert not (srv_dir / "users" / "alice_migrated" / ".rename_from.tmp").exists()
    disk_after_c2 = yaml.safe_load((srv_dir / "users" / "registry.yaml").read_text())
    assert "alice_migrated" in disk_after_c2["users"] and "alice.bak" not in disk_after_c2["users"]
    assert "alice_migrated" in usvc._cached_registry["users"]
    assert "alice.bak" not in usvc._quarantined_legacy_users

    # Rec #1: Post-commit orphan .rename_from.tmp sweep via idempotent retry AND _ensure_loaded_locked
    marker_p = srv_dir / "users" / "alice_migrated" / ".rename_from.tmp"
    marker_p.write_text(json.dumps({"from": "alice.bak", "to": "alice_migrated"}))
    os.chmod(marker_p, 0o600)
    res_clean = usvc.rename_legacy_user("alice.bak", "alice_migrated")
    assert res_clean["status"] == "cleaned_orphan_marker"
    assert not marker_p.exists()
    # Nonexistent old_name must fail closed rather than falsely rolling forward onto an existing new_name
    with pytest.raises(ValueError, match="not found"):
        usvc.rename_legacy_user("nonexistent_old", "alice_migrated")
    marker_p.write_text(json.dumps({"from": "alice.bak", "to": "alice_migrated"}))
    os.chmod(marker_p, 0o600)
    with usvc._lock, usvc._registry_file_lock_locked():
        usvc._cached_stat = None
        usvc._ensure_loaded_locked()
    assert not marker_p.exists()

    # Rec #2: Pre-commit save failure + rollback os.replace failure preserves .rename_from.tmp for Branch B retry
    orig_replace = os.replace

    def _fail_pre_replace_and_revert(src, dst):
        if str(dst).endswith("registry.yaml"):
            raise OSError("save_fail")
        if str(dst).endswith("ALICE\u0301.BAK"):
            raise OSError("revert_fail")
        return orig_replace(src, dst)

    with patch("connpy.services.user_service.os.replace", side_effect=_fail_pre_replace_and_revert), pytest.raises(OSError, match="save_fail"):
        usvc.rename_legacy_user("ALICE\u0301.BAK", "alice_nfd_migrated")
    assert (srv_dir / "users" / "alice_nfd_migrated" / ".rename_from.tmp").exists()
    usvc.rename_legacy_user("ALICE\u0301.BAK", "alice_nfd_migrated")
    assert (srv_dir / "users" / "alice_nfd_migrated").is_dir()
    assert not (srv_dir / "users" / "alice_nfd_migrated" / ".rename_from.tmp").exists()


def test_part_b_strict_tofu_rec6_and_bind_sso(tmp_path):
    """Rec #6: Strict payload.get('email_verified') is True rejects omitted/'true'/False, local accounts & admins; bind-sso works & rolls back."""
    srv_dir = tmp_path / "srv_sso"
    _init_server_root(srv_dir)
    usvc = UserService(str(srv_dir))
    usvc.create_user("local_user", "Pw1!", role="user")
    usvc.create_user("admin_sso", "Pw2!", role="admin")
    usvc.create_user("sso_candidate", "Pw3!", role="user")

    raw = yaml.safe_load((srv_dir / "users" / "registry.yaml").read_text())
    raw["users"]["admin_sso"]["created_via"] = "sso"
    raw["users"]["admin_sso"]["email"] = "admin@corp.test"
    raw["users"]["sso_candidate"]["created_via"] = "sso"
    raw["users"]["sso_candidate"]["email"] = "cand@corp.test"
    raw["users"]["local_user"]["email"] = "local@corp.test"
    (srv_dir / "users" / "registry.yaml").write_text(yaml.safe_dump(raw, sort_keys=False))

    p_cfg = {"issuer": "https://idp.corp.test", "allow_legacy_tofu_binding": True}

    for uname, bad_payload in (
        ("sso_candidate", {"sub": "s1", "email": "cand@corp.test", "iss": "https://idp.corp.test"}),
        ("sso_candidate", {"sub": "s1", "email": "cand@corp.test", "iss": "https://idp.corp.test", "email_verified": "true"}),
        ("sso_candidate", {"sub": "s1", "email": "cand@corp.test", "iss": "https://idp.corp.test", "email_verified": False}),
        ("sso_candidate", {"sub": "s1", "email": "cand@corp.test", "iss": "https://evil.test", "email_verified": True}),
        ("local_user", {"sub": "s2", "email": "local@corp.test", "iss": "https://idp.corp.test", "email_verified": True}),
        ("admin_sso", {"sub": "s3", "email": "admin@corp.test", "iss": "https://idp.corp.test", "email_verified": True}),
    ):
        with pytest.raises((PermissionError, ValueError, InvalidConfigurationError)):
            usvc.resolve_or_provision_sso_user(
                normalized_username=uname,
                provider="corp_idp",
                p_config=p_cfg,
                payload=bad_payload,
            )

    bound = usvc.resolve_or_provision_sso_user(
        normalized_username="sso_candidate",
        provider="corp_idp",
        p_config=p_cfg,
        payload={"sub": "sub-ok", "email": "cand@corp.test", "iss": "https://idp.corp.test", "email_verified": True},
    )
    assert bound["username"] == "sso_candidate"

    usvc.bind_sso("local_user", provider="azure", sub="aad-sub-1", iss="https://login.microsoftonline.com/t/v2.0")
    assert usvc.get_user("local_user")["sso_binding"]["sub"] == "aad-sub-1"

    with patch.object(usvc, "_save_registry_locked", side_effect=OSError("write_fail")), pytest.raises(OSError, match="write_fail"):
        usvc.bind_sso("local_user", provider="azure", sub="aad-sub-NEW", iss="https://login.microsoftonline.com/t/v2.0")
    assert usvc.get_user("local_user")["sso_binding"]["sub"] == "aad-sub-1"

    auth_svc = AuthServicer(UserRegistry(str(srv_dir)))
    assert auth_svc is not None
    assert auth_svc.registry.user_service.get_user("local_user")["sso_binding"]["sub"] == "aad-sub-1"


def test_part_b_server_dr_ast_invariants_tar_security_and_3pass_crash_matrix(tmp_path):
    """Test 0 user_service in server_config.py, 2 .server_restart_required callers, __pycache__ exclusion, 4MiB cap, TarInfo allowlist, 3-pass crashes & fences."""
    pkg_dir = os.path.dirname(os.path.dirname(__file__))
    with open(os.path.join(pkg_dir, "server_config.py"), encoding="utf-8") as sc_fh:
        sc_src = sc_fh.read()
    assert "user_service" not in sc_src

    unlink_sites: list[str] = []
    for root, _dirs, files in os.walk(pkg_dir):
        if "__pycache__" in root or os.path.basename(root) == "tests":
            continue
        for fname in files:
            if not fname.endswith(".py"):
                continue
            fpath = os.path.join(root, fname)
            with open(fpath, encoding="utf-8") as fh:
                src = fh.read()
            tree = ast.parse(src, filename=fpath)
            lines = src.splitlines()
            restart_vars: set[str] = {"SERVER_RESTART_REQUIRED_FILENAME", "restart_required_path"}
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign):
                    end_ln = getattr(node.value, "end_lineno", node.value.lineno) or node.value.lineno
                    s = "\n".join(lines[node.value.lineno - 1 : end_ln])
                    if ".server_restart_required" in s or "SERVER_RESTART_REQUIRED_FILENAME" in s:
                        for t in node.targets:
                            if isinstance(t, ast.Name):
                                restart_vars.add(t.id)
                            elif isinstance(t, ast.Attribute):
                                restart_vars.add(t.attr)
            for line_no, line in enumerate(lines, 1):
                if (
                    ("unlink" in line or "remove" in line or "rmtree" in line)
                    and any(rv in line for rv in restart_vars)
                ):
                    unlink_sites.append(f"{os.path.relpath(fpath, pkg_dir)}:{line_no}")
    assert len(unlink_sites) == 2

    srv_dir = tmp_path / "srv_dr"
    sc, _ = _init_server_root(srv_dir, passphrase="ServerPass2026!Strong")
    pc = srv_dir / "shared_plugins" / "__pycache__"
    pc.mkdir(mode=0o700)
    (pc / "plugin.cpython-311.pyc").write_bytes(b"\x00pyc")
    (srv_dir / "shared_plugins" / "real_plugin.py").write_text("# real plugin\n")
    h1 = sha256_or_none_tree(str(srv_dir / "shared_plugins"))
    (pc / "extra.pyc").write_bytes(b"\xff\xfe")
    assert sha256_or_none_tree(str(srv_dir / "shared_plugins")) == h1

    exported = sc.export_encrypted_server_backup("ServerPass2026!Strong")
    meta, entries = open_server_backup_bundle(exported["bundle_bytes"], "ServerPass2026!Strong")
    entry_names = [ti.name for ti, _b in entries]
    assert "shared_plugins/real_plugin.py" in entry_names
    assert not any("__pycache__" in n or n.endswith(".pyc") for n in entry_names)
    assert meta["server_instance"] == "prod-eu"

    bad_tar_buf = io.BytesIO()
    with tarfile.open(fileobj=bad_tar_buf, mode="w:") as tf:
        ti = tarfile.TarInfo("server.yaml")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)
    bad_bundle = seal_server_backup_bundle(bad_tar_buf.getvalue(), passphrase="BundlePass2026!")
    with pytest.raises(KeybagIntegrityError, match="symlink|special"):
        open_server_backup_bundle(bad_bundle, "BundlePass2026!")

    huge_file = srv_dir / "shared_plugins" / "huge.bin"
    huge_file.write_bytes(b"X" * (4 * 1024 * 1024 + 64))
    with pytest.raises(InvalidConfigurationError, match="4 MiB"):
        sc.export_encrypted_server_backup("ServerPass2026!Strong")
    huge_file.unlink()

    usvc = UserService(str(srv_dir))
    usvc.create_user("alice", "AlicePw1!")
    reg_inode_before = os.stat(srv_dir / "users" / ".registry.lock").st_ino
    with pytest.raises(RuntimeError, match="crash_pass2"):
        sc.restore_encrypted_server_backup(
            exported["bundle_bytes"],
            "ServerPass2026!Strong",
            _fault_hook=lambda st: (_ for _ in ()).throw(RuntimeError("crash_pass2")) if st == "pass2_after_server_yaml" else None,
        )
    assert (srv_dir / SERVER_RESTORE_JOURNAL_FILENAME).exists()
    with pytest.raises(ServerRestoreFenceError):
        usvc.create_user("blocked_user", "Pw1!")

    ureg = UserRegistry(str(srv_dir))
    with pytest.raises(ServerRestoreFenceError):
        ureg.get_provider("alice")

    with pytest.raises(ServerRestoreFenceError):
        serve(SimpleNamespace(defaultdir=str(srv_dir), config={}))

    ServerHandler(
        SimpleNamespace(config=SimpleNamespace(defaultdir=str(srv_dir)), services=SimpleNamespace(mode="local", users=usvc))
    ).restore_recover(str(srv_dir), SimpleNamespace(resume=False, rollback=True))
    assert not (srv_dir / SERVER_RESTORE_JOURNAL_FILENAME).exists()
    assert not (srv_dir / SERVER_RESTART_REQUIRED_FILENAME).exists()
    assert os.stat(srv_dir / "users" / ".registry.lock").st_ino == reg_inode_before

    res_ok = sc.restore_encrypted_server_backup(exported["bundle_bytes"], "ServerPass2026!Strong")
    assert res_ok["status"] == "restored"
    assert (srv_dir / SERVER_RESTART_REQUIRED_FILENAME).exists()
    with patch("connpy.grpc_layer.server._build_and_start_grpc_server", return_value=MagicMock()) as build_mock:
        srv_handle = serve(SimpleNamespace(defaultdir=str(srv_dir), config={}))
        assert build_mock.called
        assert not (srv_dir / SERVER_RESTART_REQUIRED_FILENAME).exists()
        srv_handle.stop(0)

    assert AuthInterceptor.OPEN_METHODS


def test_part_b_cli_argparse_matrix_for_spec22(tmp_path):
    """Smoke-verify new SPEC-22 flags/subcommands in connapp & ServerHandler show."""
    srv_dir = tmp_path / "cli_srv"
    _init_server_root(srv_dir)
    cli_cfg, _ = _init_v2_cfg(tmp_path / "cli_cfg")
    app = connapp(cli_cfg, recovery_mode=True)
    parser, _ = app.get_parser()

    ns_cfg, _ = parser.parse_known_args(["config", "--sync-instance", "ws1"])
    assert ns_cfg.command == "sync_instance" and ns_cfg.data == ["ws1"]
    ns_ret, _ = parser.parse_known_args(["config", "--sync-retention", "25"])
    assert ns_ret.command == "sync_retention" and ns_ret.data == [25]
    ns_rst, _ = parser.parse_known_args(
        ["sync", "--restore", "--allow-high-kdf-cost", "--ai", "--mcp", "--scope", "remote-user"]
    )
    assert ns_rst.allow_high_kdf_cost is True and ns_rst.restore_ai is True and ns_rst.restore_mcp is True
    ns_prn, _ = parser.parse_known_args(["sync", "--prune", "--dry-run", "--keep", "5"])
    assert ns_prn.dry_run is True and ns_prn.keep == 5
    ns_r2l, _ = parser.parse_known_args(["sync", "--remote-to-local", "--replace", "--adopt-vault", "--allow-high-kdf-cost"])
    assert ns_r2l.adopt_vault is True and ns_r2l.allow_high_kdf_cost is True
    ns_l2r, _ = parser.parse_known_args(["sync", "--local-to-remote", "--merge", "--profile-collision", "keep-local"])
    assert ns_l2r.merge is True and ns_l2r.profile_collision == "keep-local"
    ns_srv, _ = parser.parse_known_args(["server", "--server-instance", "prod-eu", "show"])
    assert ns_srv.server_instance == "prod-eu" and ns_srv.server_action == "show"
    ns_rec, _ = parser.parse_known_args(["server", "restore-recover", "--resume"])
    assert ns_rec.resume is True
    ns_bind, _ = parser.parse_known_args(["server", "bind-sso", "alice", "--provider", "azure", "--sub", "s1"])
    assert ns_bind.username == "alice" and ns_bind.sub == "s1"
    ns_ren, _ = parser.parse_known_args(["server", "rename-legacy-user", "alice.bak", "alice_migrated"])
    assert ns_ren.old_name == "alice.bak" and ns_ren.new_name == "alice_migrated"
    with pytest.raises(SystemExit):
        parser.parse_known_args(["sync", "--prune", "--allow-high-kdf-cost"])

    srv_app = SimpleNamespace(
        config=SimpleNamespace(defaultdir=str(srv_dir)),
        services=SimpleNamespace(mode="local", users=UserService(str(srv_dir))),
    )
    payload = ServerHandler(srv_app).show(str(srv_dir), json_output=False)
    assert payload["effective_server_instance"] == "prod-eu"
    assert any("bind-sso" in s for s in payload["sso_notes"])


# =====================================================================
# PART C — Bidirectional Local CAS, RAM Rollback & --adopt-vault Journal
# =====================================================================


def test_part_c_remote_local_cas_ram_rollback_and_adopt_vault_journal(tmp_path):
    """Test NodeStub SkewError/3MiB, remote->local CAS mismatch, RAM rollback, & --adopt-vault 5-file SPEC-20B crash journal."""
    fake_raw_stub = MagicMock()
    fake_raw_stub.get_inventory.return_value = connpy_pb2.FullReplaceRequest(inventory_sha256="")
    node_stub = NodeStub(MagicMock(), "grpcs://srv:8048")
    node_stub.stub = fake_raw_stub
    assert node_stub.get_inventory()["inventory_sha256"] == ""
    assert node_stub._last_observed_inventory_sha256 == ""
    with pytest.raises(SecretFormatSkewError, match="inventory_sha256"):
        node_stub.full_replace({}, {}, expected_inventory_sha256="abc123")

    with pytest.raises(InvalidConfigurationError, match="3 MiB"):
        node_stub.full_replace({"big": {"type": "connection", "host": "x" * (3 * 1024 * 1024)}}, {})

    local_cfg, _ = _init_v2_cfg(tmp_path / "local_node", passphrase="LocalPass2026!")
    remote_cfg, _ = _init_v2_cfg(tmp_path / "remote_node", passphrase="RemotePass2026!")
    uid_r = generate_node_unique_id()
    remote_cfg.connections = {
        "r1": {
            "type": "connection",
            "host": "10.9.0.1",
            "unique_id": uid_r,
            "password": remote_cfg.secret_store.encrypt("sec-r1", owner_scope=f"node:{uid_r}", field_type="node.password"),
        }
    }
    remote_cfg.profiles = {
        "p_shared": {
            "user": "rem",
            "password": remote_cfg.secret_store.encrypt("psec", owner_scope="profile:p_shared", field_type="node.password"),
        }
    }
    remote_cfg._saveconfig(remote_cfg.file)

    local_cfg.profiles["p_shared"] = {
        "user": "loc",
        "password": local_cfg.secret_store.encrypt("lsec", owner_scope="profile:p_shared", field_type="node.password"),
    }
    local_cfg._saveconfig(local_cfg.file)

    rem_cfg_svc = ConfigService(remote_cfg, is_remote_user_workspace=True)
    rem_node_svc = NodeService(remote_cfg)
    app_ns = SimpleNamespace(
        config=local_cfg,
        services=SimpleNamespace(
            mode="remote",
            config_remote=SimpleNamespace(
                export_user_backup=lambda **kw: rem_cfg_svc.export_user_backup_bundle(
                    username="alice",
                    restore_challenge_nonce="n1" if kw.get("issue_restore_challenge") else "",
                ),
                import_user_backup=lambda **kw: rem_cfg_svc.import_user_backup_bundle(
                    **{k: v for k, v in kw.items() if k != "restore_challenge_nonce"}
                ),
            ),
            nodes=rem_node_svc,
        ),
    )

    sync_local = SyncService(local_cfg)

    with pytest.raises(InvalidConfigurationError, match="Profile collision"):
        sync_local.transfer_remote_to_local(
            app_ns,
            merge=True,
            profile_collision="fail",
            passphrase="RemotePass2026!",
            interactive=False,
        )

    prev_p = deepcopy(local_cfg.profiles)
    with patch.object(local_cfg, "_saveconfig_unlocked", side_effect=OSError("disk_full")), pytest.raises(OSError, match="disk_full"):
        sync_local.transfer_remote_to_local(
            app_ns,
            merge=True,
            profile_collision="take-remote",
            passphrase="RemotePass2026!",
            interactive=False,
        )
    assert local_cfg.profiles == prev_p

    with pytest.raises(RuntimeError, match="adopt_crash"):
        sync_local.transfer_remote_to_local(
            app_ns,
            replace=True,
            adopt_vault=True,
            passphrase="RemotePass2026!",
            interactive=False,
            step2_hook=lambda st: (_ for _ in ()).throw(RuntimeError("adopt_crash")) if st == "after_commit_keybag" else None,
        )
    assert (tmp_path / "local_node" / RESTORE_JOURNAL_FILENAME).exists()
    rollback_restore_transaction(configfile(conf=local_cfg.file, recovery_mode=True))
    assert not (tmp_path / "local_node" / RESTORE_JOURNAL_FILENAME).exists()

    sync_local.transfer_remote_to_local(
        app_ns,
        merge=True,
        profile_collision="keep-local",
        passphrase="RemotePass2026!",
        interactive=False,
    )
    assert "r1" in local_cfg.connections
    assert (
        local_cfg.secret_store.decrypt(
            local_cfg.connections["r1"]["password"],
            owner_scope=f"node:{local_cfg.connections['r1']['unique_id']}",
            field_type="node.password",
        )
        == "sec-r1"
    )

    lock_held_during_rpc: list[bool] = []
    orig_fr = rem_node_svc.full_replace

    def _spy_fr(conns, profs, **kw):
        lock_held_during_rpc.append(vault_lock_held_by_current_thread() or mutation_lock_held_by_current_thread(local_cfg))
        return orig_fr(conns, profs, **kw)

    rem_node_svc.full_replace = _spy_fr
    sync_local.transfer_local_to_remote(app_ns, replace=True, interactive=False)
    assert lock_held_during_rpc == [False]
    assert rem_node_svc.get_inventory()["inventory_sha256"]

    calls_before: list[int] = []
    rem_node_svc.get_inventory = lambda: (
        _tamper_local(tmp_path / "local_node" / "config.yaml"),
        {"connections": {}, "profiles": {}, "inventory_sha256": canonical_inventory_sha256({}, {})},
    )[1]
    rem_node_svc.full_replace = lambda *a, **kw: calls_before.append(1)
    with pytest.raises(InvalidConfigurationError, match="CAS mismatch"):
        sync_local.transfer_local_to_remote(app_ns, replace=True, interactive=False)
    assert calls_before == []


# =====================================================================
# ARCH SIGNOFF COUNTEREXAMPLES
# =====================================================================


def test_arch_signoff_tracked_rlock_unacquired_release_and_busy_acquire_tls():
    """Releasing unacquired _TrackedRLock raises RuntimeError without corrupting held lock TLS depth."""
    lock_a = _TrackedRLock()
    lock_b = _TrackedRLock()
    assert mutation_lock_held_by_current_thread() is False
    lock_a.acquire()
    assert lock_a.is_held_by_current_thread() is True

    with pytest.raises(RuntimeError):
        lock_b.release()
    assert mutation_lock_held_by_current_thread() is True
    assert lock_a.is_held_by_current_thread() is True

    ready = threading.Event()
    release_c = threading.Event()
    lock_c = _TrackedRLock()

    def _holder() -> None:
        with lock_c:
            ready.set()
            release_c.wait(timeout=5.0)

    t = threading.Thread(target=_holder)
    t.start()
    try:
        assert ready.wait(timeout=5.0)
        assert lock_c.acquire(blocking=False) is False
        assert mutation_lock_held_by_current_thread() is True
    finally:
        release_c.set()
        t.join(timeout=5.0)

    lock_a.release()
    assert mutation_lock_held_by_current_thread() is False


def test_arch_signoff_server_handler_show_quarantined_and_unlinked_sso(tmp_path):
    """ServerHandler.show returns non-empty quarantined_legacy_users and unlinked_sso_users cleanly."""
    srv_dir = tmp_path / "show_srv"
    _init_server_root(srv_dir)
    usvc = UserService(str(srv_dir))
    usvc.create_user("bob", "BobPass123!")
    usvc.create_user("alice", "AlicePass123!")
    usvc.bind_sso("alice", provider="google", sub="sub-alice", iss="https://accounts.google.com")

    reg_doc = yaml.safe_load((srv_dir / "users" / "registry.yaml").read_text())
    reg_doc["users"]["alice.bak"] = {
        "password_hash": "hash",
        "salt": "salt",
        "token_hash": "tok_bak",
        "role": "user",
        "created_via": "local",
    }
    (srv_dir / "users" / "registry.yaml").write_text(yaml.safe_dump(reg_doc, sort_keys=False))
    os.chmod(srv_dir / "users" / "registry.yaml", 0o600)

    srv_app = SimpleNamespace(
        config=SimpleNamespace(defaultdir=str(srv_dir)),
        services=SimpleNamespace(mode="local", users=UserService(str(srv_dir))),
    )
    payload = ServerHandler(srv_app).show(str(srv_dir), json_output=False)
    assert "alice.bak" in payload["quarantined_legacy_users"]
    assert "bob" in payload["unlinked_sso_users"]
    assert "alice" not in payload["unlinked_sso_users"]


def test_arch_signoff_recover_server_restore_respects_serve_lock(tmp_path):
    """recover_server_restore fails closed with ServerRestoreFenceError when .server.serve.lock is held."""
    srv_dir = tmp_path / "serve_fence_srv"
    sc, _ = _init_server_root(srv_dir, passphrase="ServerPass2026!Strong")
    exported = sc.export_encrypted_server_backup("ServerPass2026!Strong")
    with pytest.raises(RuntimeError, match="crash_pass2"):
        sc.restore_encrypted_server_backup(
            exported["bundle_bytes"],
            "ServerPass2026!Strong",
            _fault_hook=lambda st: (_ for _ in ()).throw(RuntimeError("crash_pass2")) if st == "pass2_after_server_yaml" else None,
        )
    journal_path = srv_dir / SERVER_RESTORE_JOURNAL_FILENAME
    restart_marker = srv_dir / SERVER_RESTART_REQUIRED_FILENAME
    restart_marker.write_text("pending-restart\n")
    os.chmod(restart_marker, 0o600)
    journal_before = journal_path.read_bytes()

    locked_ev = threading.Event()
    release_ev = threading.Event()
    holder_err: list[BaseException] = []

    def _hold_serve_lock() -> None:
        try:
            with ServerFileLock(str(srv_dir), lock_filename=SERVER_SERVE_LOCK_FILENAME):
                locked_ev.set()
                release_ev.wait(timeout=10.0)
        except BaseException as exc:  # noqa: BLE001
            holder_err.append(exc)
            locked_ev.set()

    holder_t = threading.Thread(target=_hold_serve_lock)
    holder_t.start()
    try:
        assert locked_ev.wait(timeout=5.0)
        assert not holder_err
        with pytest.raises(ServerRestoreFenceError, match=r"\.server\.serve\.lock"):
            sc.recover_server_restore(rollback=True)
        with pytest.raises(ServerRestoreFenceError, match=r"\.server\.serve\.lock"):
            sc.recover_server_restore(resume=True)
    finally:
        release_ev.set()
        holder_t.join(timeout=5.0)

    assert restart_marker.read_text() == "pending-restart\n"
    assert journal_path.read_bytes() == journal_before


def test_arch_signoff_prune_exact_bucket_isolation_and_cli_flag_guards(tmp_path):
    """Bare prune isolates local bucket only, missing bucket IDs fail closed, ConfigHandler wraps errors, & sync flags validate strictly."""
    cfg_a, _ = _init_v2_cfg(tmp_path / "prune_host_a", extra_cfg={"sync_instance": "host-a", "sync_retention": 1})
    svc_a = SyncService(cfg_a)
    deleted_ids: list[str] = []
    svc_a.delete_backup = lambda fid: deleted_ids.append(fid) or True
    mixed_backups = [
        {"id": "ha_old", "timestamp": "100", "schema": "2", "scope": "local", "sync_instance": "host-a"},
        {"id": "ha_new", "timestamp": "200", "schema": "2", "scope": "local", "sync_instance": "host-a"},
        {"id": "hb_old", "timestamp": "100", "schema": "2", "scope": "local", "sync_instance": "host-b"},
        {"id": "hb_new", "timestamp": "200", "schema": "2", "scope": "local", "sync_instance": "host-b"},
        {"id": "sa_old", "timestamp": "100", "schema": "2", "scope": "server-admin", "server_instance": "prod-eu"},
        {"id": "sa_new", "timestamp": "200", "schema": "2", "scope": "server-admin", "server_instance": "prod-eu"},
        {
            "id": "ru_old",
            "timestamp": "100",
            "schema": "2",
            "scope": "remote-user",
            "username_prop": "alice",
            "remote_host_prop": "grpcs://srv:8048",
        },
        {
            "id": "ru_new",
            "timestamp": "200",
            "schema": "2",
            "scope": "remote-user",
            "username_prop": "alice",
            "remote_host_prop": "grpcs://srv:8048",
        },
    ]
    svc_a.list_backups = lambda **_kw: list(mixed_backups)
    handler_a = SyncHandler(SimpleNamespace(config=cfg_a, services=SimpleNamespace(mode="local", sync=svc_a)))
    prune_res = handler_a.prune(SimpleNamespace())
    assert deleted_ids == ["ha_old"]
    assert [x["id"] for x in prune_res["deleted"]] == ["ha_old"]

    deleted_ids.clear()
    with pytest.raises(InvalidConfigurationError, match="server_instance"):
        svc_a.prune_backups(scope="server-admin", _existing_backups=mixed_backups)
    with pytest.raises(InvalidConfigurationError, match="server_instance"):
        handler_a.prune(SimpleNamespace(scope="server-admin"))
    with pytest.raises(InvalidConfigurationError, match="remote_host"):
        svc_a.prune_backups(scope="remote-user", username="alice", _existing_backups=mixed_backups)
    with pytest.raises(InvalidConfigurationError, match="username"):
        svc_a.prune_backups(scope="remote-user", remote_host="grpcs://srv:8048", _existing_backups=mixed_backups)
    assert deleted_ids == []

    ch = ConfigHandler(SimpleNamespace(config=cfg_a, services=SimpleNamespace(mode="local", config_svc=MagicMock())))
    for bad_inst in ("bad..inst", "default", 123):
        with pytest.raises(InvalidConfigurationError):
            ch.set_sync_instance(SimpleNamespace(data=[bad_inst]))
    for bad_ret in ("0", "501", False):
        with pytest.raises(InvalidConfigurationError):
            ch.set_sync_retention(SimpleNamespace(data=[bad_ret]))

    with pytest.raises(InvalidConfigurationError, match="remote-user"):
        handler_a.dispatch(SimpleNamespace(action="restore", adopt_vault=True, scope="local"))
    with pytest.raises(InvalidConfigurationError, match="replace.*merge"):
        handler_a.dispatch(SimpleNamespace(action="remote_to_local", replace=True, merge=True))
    for bad_flag in ("restore_ai", "restore_mcp", "restore_config", "restore_nodes", "force_rekey"):
        with pytest.raises(InvalidConfigurationError, match="server-admin"):
            handler_a.dispatch(SimpleNamespace(action="restore", scope="server-admin", **{bad_flag: True}))

    def _narrow_upload(remote_data=None):
        del remote_data
        return True

    def _narrow_list():
        return []

    def _narrow_restore(file_id=None, restore_config=True, restore_nodes=True, app_instance=None):
        del file_id, restore_config, restore_nodes, app_instance
        return True

    def _failing_list():
        raise ValueError("list_backend_boom")

    narrow_svc = SimpleNamespace(
        sync_remote=False,
        compress_and_upload=_narrow_upload,
        list_backups=_narrow_list,
        analyze_backup_content=lambda _fid: {"nodes": 0, "folders": 0, "profiles": 0},
        restore_backup=_narrow_restore,
    )
    narrow_handler = SyncHandler(SimpleNamespace(config=cfg_a, services=SimpleNamespace(mode="local", sync=narrow_svc)))
    with pytest.raises(InvalidConfigurationError, match="dry_run"):
        narrow_handler.once(SimpleNamespace(dry_run=True))
    with pytest.raises(InvalidConfigurationError, match="scope"):
        narrow_handler.list_backups(SimpleNamespace(scope="local"))
    with pytest.raises(InvalidConfigurationError, match="restore_ai"):
        narrow_handler.restore(SimpleNamespace(id="b1", restore_ai=True, yes=True))
    narrow_svc.list_backups = _failing_list
    with pytest.raises(ValueError, match="list_backend_boom"):
        narrow_handler.list_backups(SimpleNamespace(scope=None))
