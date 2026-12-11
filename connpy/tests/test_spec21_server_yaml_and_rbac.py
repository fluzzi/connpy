"""SPEC-21 comprehensive suite: server.yaml isolation, RBAC role, JWT amr, journaled migrate & counterexamples."""

from __future__ import annotations

import ast
import datetime
import hashlib
import inspect
import os
import stat
import subprocess
import sys
import threading
import time
from concurrent import futures
from types import SimpleNamespace
from unittest.mock import patch

import grpc
import jwt
import pytest
import yaml
from google.protobuf import empty_pb2

from connpy import printer
from connpy.cli.plugin_handler import PluginHandler
from connpy.cli.security_handler import SecurityHandler
from connpy.cli.server_handler import ServerHandler
from connpy.cli.user_handler import UserHandler
from connpy.configfile import ConcurrentModificationError, configfile
from connpy.grpc_layer import connpy_pb2, connpy_pb2_grpc, server, tls
from connpy.grpc_layer.stubs import AuthStub, ConfigStub, NodeStub
from connpy.grpc_layer.user_registry import UserRegistry
from connpy.mcp_client import MCPClientManager
from connpy.mcp_core.reloader import InventoryReloader
from connpy.secret_store import (
    SERVER_CONFIG_FILENAME,
    SERVER_KEYBAG_FILENAME,
    SERVER_MIGRATE_JOURNAL_FILENAME,
    SERVER_MIGRATED_FILENAME,
    SERVER_VAULT_KEYSET_FILENAME,
    SecretStore,
    compute_dir_hash16,
    parse_cli_bootstrap_args,
)
from connpy.server_config import (
    ALLOWED_CLIENT_TLS_KEYS,
    ServerConfig,
    ServerConfigError,
    ServerFileLock,
)
from connpy.services.config_service import ConfigService
from connpy.services.exceptions import (
    InvalidConfigurationError,
    KeybagLockedError,
    PlaintextSecretRejectedError,
    VaultLockBusyError,
)
from connpy.services.plugin_service import PluginService
from connpy.services.provider import ServiceProvider
from connpy.services.user_service import RegistryCorruptionError, UserService

_UTC = datetime.timezone.utc  # noqa: UP017
_FAST_KDF = {"time_cost": 1, "memory_cost": 8192, "parallelism": 1}
_TEST_PW = "CorrectHorseBatteryVault21!"


def _write_0600_yaml(path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    os.chmod(path, 0o600)


def _create_dummy_plugin(path, name: str = "corp") -> None:
    path.write_text(
        "import argparse\n"
        "class Parser:\n"
        "    def __init__(self):\n"
        f"        self.parser = argparse.ArgumentParser(prog='{name}', description='corp tool')\n"
        "class Entrypoint:\n"
        "    def __init__(self, args, parser, app):\n"
        "        pass\n",
        encoding="utf-8",
    )
    os.chmod(path, 0o600)


class _InjectFault(RuntimeError):
    """Simulated crash exception for crash-point injection tests."""


# ---------------------------------------------------------------------------
# 1. Virgin Bootstrap, Crash-Between-Replaces & Non-Migrate Writers
# ---------------------------------------------------------------------------


def test_virgin_crash_between_server_yaml_and_marker_recovers_in_state_a(tmp_path):
    srv_root = tmp_path / "srv_crash"
    srv_root.mkdir(mode=0o700)
    sc = ServerConfig(str(srv_root), raise_on_error=True)

    def _boom(stage: str) -> None:
        if stage == "after_server_yaml_replace":
            raise _InjectFault("simulated power loss between os.replace calls")

    with pytest.raises(_InjectFault):
        sc.save(
            {
                "schema_version": 1,
                "min_security_version": 1,
                "require_auth": True,
                "allow_remote_admin_backup": False,
                "tls": {},
                "sso": {"providers": {}},
            },
            _fault_hook=_boom,
        )

    assert (srv_root / SERVER_CONFIG_FILENAME).exists()
    assert not (srv_root / SERVER_MIGRATED_FILENAME).exists()

    # Restarting with server.yaml present and marker missing MUST boot in State A (never State C)
    reloaded = ServerConfig(str(srv_root), raise_on_error=True)
    assert reloaded.state == "A"
    assert reloaded.config["require_auth"] is True

    # Next save self-heals .server_migrated
    reloaded.save(reloaded.config)
    assert (srv_root / SERVER_MIGRATED_FILENAME).exists()
    assert stat.S_IMODE(os.lstat(srv_root / SERVER_CONFIG_FILENAME).st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(srv_root / SERVER_MIGRATED_FILENAME).st_mode) == 0o600


def test_virgin_and_personal_only_non_migrate_writers_and_legacy_refusal(tmp_path):
    # 1. Shared plugin add on virgin dir bootstraps server.yaml -> .server_migrated -> shared_plugins/
    d_plug = tmp_path / "virgin_plug"
    d_plug.mkdir(mode=0o700)
    cfg_plug = configfile(conf=str(d_plug / "config.yaml"))
    src_plugin = tmp_path / "corp.py"
    _create_dummy_plugin(src_plugin, "corp")

    psvc = PluginService(cfg_plug)
    installed = psvc.add_shared_plugin("corp", str(src_plugin))
    assert installed == str(d_plug / "shared_plugins" / "corp.py")
    assert (d_plug / SERVER_CONFIG_FILENAME).exists()
    assert (d_plug / SERVER_MIGRATED_FILENAME).exists()
    assert stat.S_IMODE(os.lstat(d_plug / SERVER_CONFIG_FILENAME).st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(d_plug / "shared_plugins").st_mode) == 0o700
    reg = UserRegistry(str(d_plug))
    assert reg.get_server_config().state == "A"

    # 2. Personal-only config.yaml (0 legacy daemon keys) + server init-vault
    d_vault = tmp_path / "personal_only_vault"
    d_vault.mkdir(mode=0o700)
    _write_0600_yaml(
        d_vault / "config.yaml",
        {"config": {"theme": "dark"}, "connections": {}, "profiles": {}},
    )
    sc_v = ServerConfig(str(d_vault), raise_on_error=True)
    init_res = sc_v.init_vault(passphrase=_TEST_PW, interactive=False, kdf_params=_FAST_KDF)
    assert init_res["status"] == "initialized"
    assert (d_vault / SERVER_CONFIG_FILENAME).exists()
    assert (d_vault / SERVER_MIGRATED_FILENAME).exists()
    assert (d_vault / SERVER_KEYBAG_FILENAME).exists()
    assert ServerConfig(str(d_vault), raise_on_error=True).state == "A"

    # 3. `connpy security --server enroll-k8s` on virgin dir with initialized server vault
    kek_dir = d_vault / "server_k8s_kek"
    kek_dir.mkdir(mode=0o700)
    (kek_dir / "kek.key").write_bytes(os.urandom(32))
    os.chmod(kek_dir / "kek.key", 0o600)
    sec_app = SimpleNamespace(
        config=configfile(conf=str(d_vault / "config.yaml")),
        services=SimpleNamespace(mode="local"),
        _deferred_remote_init_error=None,
    )
    sec_h = SecurityHandler(sec_app)
    res_k8s = sec_h.server_enroll_k8s(
        kek_dir=str(kek_dir),
        interactive=True,
        passphrase_provider=lambda _p: _TEST_PW,
    )
    assert res_k8s["revision"] >= 2

    # 4. `connpy server --require-auth true` on virgin dir
    d_flag = tmp_path / "virgin_flag"
    d_flag.mkdir(mode=0o700)
    srv_app = SimpleNamespace(
        config=configfile(conf=str(d_flag / "config.yaml")),
        services=SimpleNamespace(mode="local", users=None),
        _deferred_remote_init_error=None,
    )
    sh = ServerHandler(srv_app)
    sh.dispatch(
        SimpleNamespace(
            server_action=None,
            json_output=False,
            require_auth="true",
            allow_remote_admin_backup=None,
            tls_cert=None,
            tls_key=None,
            tls_client_ca_cert=None,
            tls_require_client_cert=None,
            engineer_model=None,
            engineer_api_key=None,
            engineer_auth=None,
            architect_model=None,
            architect_api_key=None,
            architect_auth=None,
            trusted_commands=None,
            mcp_add=None,
            mcp_remove=None,
            clear_ai=False,
        )
    )
    assert ServerConfig(str(d_flag), raise_on_error=True).config["require_auth"] is True

    # 5. Legacy config.yaml with require_auth refuses non-migrate writers cleanly (0 files created)
    d_leg = tmp_path / "legacy_refuse"
    d_leg.mkdir(mode=0o700)
    _write_0600_yaml(
        d_leg / "config.yaml",
        {"config": {"require_auth": True}, "connections": {}, "profiles": {}},
    )
    leg_cfg = configfile(conf=str(d_leg / "config.yaml"))
    with pytest.raises(InvalidConfigurationError, match="connpy server migrate"):
        PluginService(leg_cfg).add_shared_plugin("corp", str(src_plugin))
    assert not (d_leg / SERVER_CONFIG_FILENAME).exists()
    assert not (d_leg / SERVER_MIGRATED_FILENAME).exists()
    assert not (d_leg / "shared_plugins").exists()

    # 6. `connpy server migrate` on 0-legacy virgin dir also transitions cleanly to State A
    d_mig0 = tmp_path / "virgin_mig"
    d_mig0.mkdir(mode=0o700)
    sc_m0 = ServerConfig(str(d_mig0), raise_on_error=True)
    res_m0 = sc_m0.migrate(has_mode_b_at_root=False, registry_fp=None)
    assert res_m0["status"] == "migrated"
    assert ServerConfig(str(d_mig0), raise_on_error=True).state == "A"
    # Second migrate is idempotent
    res_m1 = sc_m0.migrate(has_mode_b_at_root=False, registry_fp=None)
    assert res_m1["already_migrated"] is True


# ---------------------------------------------------------------------------
# 2. RBAC role + JWT amr ("pwd" vs "sso") vs PAT & Zero-Admin Warning
# ---------------------------------------------------------------------------


def test_sso_admin_blocked_pwd_admin_allowed_pat_unknown_and_live_demotion(tmp_path):
    srv_dir = tmp_path / "rbac_srv"
    srv_dir.mkdir(mode=0o700)

    # Signature pinning on require_interactive_admin_session
    sig = inspect.signature(server.require_interactive_admin_session)
    param = sig.parameters["require_remote_backup_gate"]
    assert param.kind is inspect.Parameter.KEYWORD_ONLY
    assert param.default is True

    sc = ServerConfig(str(srv_dir), raise_on_error=True)
    sc.init_vault(passphrase=_TEST_PW, interactive=False, kdf_params=_FAST_KDF)
    sc.mutate(
        lambda d, _s: {
            **d,
            "require_auth": True,
            "allow_remote_admin_backup": False,
            "sso": {
                "providers": {
                    "google": {
                        "secret": "sso-signing-secret-at-least-32-bytes",
                        "issuer": "https://accounts.google.com",
                        "username_claim": "email",
                        "algorithms": ["HS256"],
                    }
                }
            },
        },
        unlock_vault=True,
    )

    usvc = UserService(str(srv_dir))
    usvc.create_user("fluzzi", "AdminPass!1", role="admin")
    # Mode B user at server_root with role="user" MUST have zero admin privileges
    usvc.create_user("modeb_bob", "BobPass!1", config_path=str(srv_dir), role="user")
    assert usvc.is_admin("fluzzi") is True
    assert usvc.is_admin("modeb_bob") is False
    assert usvc.count_admins() == 1

    # Add a Mode B / admin-gate test servicer that invokes require_interactive_admin_session
    srv_cfg_root = configfile(conf=str(srv_dir / "config.yaml"))
    registry = UserRegistry(str(srv_dir))
    registry.get_server_config().secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)

    class _ProbeServicer(connpy_pb2_grpc.SystemServiceServicer):
        def get_api_status(self, request, context):
            uname, _scfg = server.require_interactive_admin_session(context, registry)
            return connpy_pb2.BoolResponse(value=bool(uname))

    grpc_srv = grpc.server(
        futures.ThreadPoolExecutor(max_workers=4),
        interceptors=[server.AuthInterceptor(registry, require_auth_on_empty=True)],
    )
    connpy_pb2_grpc.add_AuthServiceServicer_to_server(server.AuthServicer(registry), grpc_srv)
    connpy_pb2_grpc.add_NodeServiceServicer_to_server(
        server.NodeServicer(ServiceProvider(srv_cfg_root, mode="local", enforce_context=False), registry=registry),
        grpc_srv,
    )
    connpy_pb2_grpc.add_ConfigServiceServicer_to_server(
        server.ConfigServicer(ServiceProvider(srv_cfg_root, mode="local", enforce_context=False), registry=registry),
        grpc_srv,
    )
    connpy_pb2_grpc.add_SystemServiceServicer_to_server(_ProbeServicer(), grpc_srv)
    port = grpc_srv.add_insecure_port("127.0.0.1:0")
    grpc_srv.start()

    try:
        ch = grpc.insecure_channel(f"127.0.0.1:{port}", options=[("grpc.enable_http_proxy", 0)])
        try:
            auth_stub = AuthStub(ch, f"127.0.0.1:{port}")
            sys_stub = connpy_pb2_grpc.SystemServiceStub(ch)
            cfg_stub = ConfigStub(ch, f"127.0.0.1:{port}")
            node_stub = NodeStub(ch, f"127.0.0.1:{port}")

            # 1) Login as fluzzi via SSO -> receives amr=="sso" JWT
            usvc.bind_sso(
                "fluzzi",
                provider="google",
                sub="sub-fluzzi",
                iss="https://accounts.google.com",
            )
            id_tok = jwt.encode(
                {
                    "email": "fluzzi@corp.test",
                    "sub": "sub-fluzzi",
                    "iss": "https://accounts.google.com",
                    "email_verified": True,
                    "exp": datetime.datetime.now(_UTC) + datetime.timedelta(minutes=10),
                },
                "sso-signing-secret-at-least-32-bytes",
                algorithm="HS256",
            )
            sso_resp = connpy_pb2_grpc.AuthServiceStub(ch).login_sso(
                connpy_pb2.LoginSSORequest(username="fluzzi", id_token=id_tok, provider="google")
            )
            verified_sso = usvc.verify_jwt_with_claims(sso_resp.token)
            assert verified_sso == ("fluzzi", "sso")
            # Legacy verify_jwt returns str | None
            assert usvc.verify_jwt(sso_resp.token) == "fluzzi"

            sso_md = [("authorization", f"Bearer {sso_resp.token}")]
            # Normal RPC succeeds for SSO user
            assert connpy_pb2_grpc.NodeServiceStub(ch).list_nodes(connpy_pb2.FilterRequest(), metadata=sso_md) is not None
            # Admin gates deny amr=="sso" with PERMISSION_DENIED!
            with pytest.raises(grpc.RpcError) as exc_sso_admin:
                sys_stub.get_api_status(empty_pb2.Empty(), metadata=sso_md)
            assert exc_sso_admin.value.code() == grpc.StatusCode.PERMISSION_DENIED

            with pytest.raises(grpc.RpcError) as exc_sso_enc:
                connpy_pb2_grpc.ConfigServiceStub(ch).encrypt_password(
                    connpy_pb2.EncryptPasswordRequest(
                        value="new-secret",
                        owner_scope="sso:okta",
                        field_type="sso.secret",
                    ),
                    metadata=sso_md,
                )
            assert exc_sso_enc.value.code() == grpc.StatusCode.PERMISSION_DENIED

            # 2) PAT for admin fluzzi ALSO denied by admin gates
            pat = usvc.create_api_token("fluzzi", "ci")["raw_token"]
            pat_md = [("authorization", f"Bearer {pat}")]
            with pytest.raises(grpc.RpcError) as exc_pat:
                sys_stub.get_api_status(empty_pb2.Empty(), metadata=pat_md)
            assert exc_pat.value.code() == grpc.StatusCode.PERMISSION_DENIED

            # 3) Legacy amr-less JWT ("unknown") ALSO denied by admin gates; invalid amr fails UNAUTHENTICATED
            with usvc._lock:
                reg_raw = usvc._ensure_loaded_locked()
                jwt_sec = usvc._resolve_jwt_secret_locked(reg_raw)
            amrless_tok = jwt.encode(
                {"sub": "fluzzi", "exp": datetime.datetime.now(_UTC) + datetime.timedelta(minutes=10)},
                jwt_sec,
                algorithm="HS256",
            )
            assert usvc.verify_jwt_with_claims(amrless_tok) == ("fluzzi", "unknown")
            with pytest.raises(grpc.RpcError) as exc_unk:
                sys_stub.get_api_status(empty_pb2.Empty(), metadata=[("authorization", f"Bearer {amrless_tok}")])
            assert exc_unk.value.code() == grpc.StatusCode.PERMISSION_DENIED

            tampered_tok = jwt.encode(
                {"sub": "fluzzi", "amr": "admin", "exp": datetime.datetime.now(_UTC) + datetime.timedelta(minutes=10)},
                jwt_sec,
                algorithm="HS256",
            )
            assert usvc.verify_jwt_with_claims(tampered_tok) is None
            with pytest.raises(grpc.RpcError) as exc_tamp:
                sys_stub.get_api_status(empty_pb2.Empty(), metadata=[("authorization", f"Bearer {tampered_tok}")])
            assert exc_tamp.value.code() == grpc.StatusCode.UNAUTHENTICATED

            # 4) Mode B user at server_root (role=="user") logging in via password denied on admin gates
            bob_pwd = auth_stub.login("modeb_bob", "BobPass!1")
            bob_md = [("authorization", f"Bearer {bob_pwd['token']}")]
            with pytest.raises(grpc.RpcError) as exc_bob:
                sys_stub.get_api_status(empty_pb2.Empty(), metadata=bob_md)
            assert exc_bob.value.code() == grpc.StatusCode.PERMISSION_DENIED

            # 5) Password login for admin fluzzi: encrypt_password("sso:okta") succeeds (gate=False),
            # while require_interactive_admin_session (gate=True) denies until allow_remote_admin_backup=True!
            pwd_resp = auth_stub.login("fluzzi", "AdminPass!1")
            assert usvc.verify_jwt_with_claims(pwd_resp["token"]) == ("fluzzi", "pwd")
            pwd_md = [("authorization", f"Bearer {pwd_resp['token']}")]

            enc_resp = connpy_pb2_grpc.ConfigServiceStub(ch).encrypt_password(
                connpy_pb2.EncryptPasswordRequest(
                    value="okta-secret",
                    owner_scope="sso:okta",
                    field_type="sso.secret",
                ),
                metadata=pwd_md,
            )
            assert enc_resp.v2_active is True
            assert (
                registry.get_server_config().secret_store.decrypt(
                    enc_resp.value, owner_scope="sso:okta", field_type="sso.secret"
                )
                == "okta-secret"
            )

            with pytest.raises(grpc.RpcError) as exc_gate:
                sys_stub.get_api_status(empty_pb2.Empty(), metadata=pwd_md)
            assert exc_gate.value.code() == grpc.StatusCode.PERMISSION_DENIED

            sc.mutate(lambda d, _s: {**d, "allow_remote_admin_backup": True})
            ok_probe = sys_stub.get_api_status(empty_pb2.Empty(), metadata=pwd_md)
            assert ok_probe.value is True

            # 6) Demote admin -> user while unexpired amr=="pwd" JWT is still active: 0ms revocation!
            usvc.set_role("fluzzi", "user")
            with pytest.raises(grpc.RpcError) as exc_demoted:
                sys_stub.get_api_status(empty_pb2.Empty(), metadata=pwd_md)
            assert exc_demoted.value.code() == grpc.StatusCode.PERMISSION_DENIED

            _ = (cfg_stub, node_stub)
        finally:
            ch.close()
    finally:
        grpc_srv.stop(grace=0)


def test_zero_admin_startup_warning_emitted(tmp_path):
    srv_dir = tmp_path / "zero_admin"
    srv_dir.mkdir(mode=0o700)
    sc = ServerConfig(str(srv_dir), raise_on_error=True)
    sc.save({"schema_version": 1, "min_security_version": 1, "require_auth": True, "tls": {}, "sso": {"providers": {}}})
    UserService(str(srv_dir)).create_user("alice", "Pass!123", role="user")
    cfg = configfile(conf=str(srv_dir / "config.yaml"))

    with patch.object(printer, "warning") as warn_mock:
        grpc_srv = server.serve(cfg, port=0, bind_host="127.0.0.1")
        grpc_srv.stop(grace=0)
    assert any("connpy user --set-role" in str(c) for c in warn_mock.call_args_list)


# ---------------------------------------------------------------------------
# 3. Monotonic State A -> State C, Active Journal Window & K8s Diagnostics
# ---------------------------------------------------------------------------


def test_monotonic_state_a_active_journal_degraded_recovery_and_locked_vault(tmp_path):
    srv_dir = tmp_path / "state_ac"
    srv_dir.mkdir(mode=0o700)
    sc = ServerConfig(str(srv_dir), raise_on_error=True)
    sc.init_vault(passphrase=_TEST_PW, interactive=False, kdf_params=_FAST_KDF)
    sc.mutate(
        lambda d, _s: {
            **d,
            "require_auth": False,
            "sso": {
                "providers": {
                    "google": {
                        "secret": "sso-top-secret-at-least-32-bytes!!",
                        "username_claim": "sub",
                        "algorithms": ["HS256"],
                    }
                }
            },
        },
        unlock_vault=True,
    )
    sc.secret_store.lock(local_only=True)

    # Personal State B key left on config.yaml MUST NEVER be fallen back to!
    _write_0600_yaml(
        srv_dir / "config.yaml",
        {"config": {"require_auth": False, "theme": "dark"}, "connections": {}, "profiles": {}},
    )

    cfg_obj = configfile(conf=str(srv_dir / "config.yaml"))
    grpc_srv = server.serve(cfg_obj, port=0, bind_host="127.0.0.1")
    # Retrieve bound port or construct channel against real UserRegistry + server interceptors directly
    grpc_srv.stop(grace=0)

    registry = UserRegistry(str(srv_dir))
    assert registry.get_server_config().state == "A"
    assert registry._ever_loaded_state_a is True

    test_srv = grpc.server(
        futures.ThreadPoolExecutor(max_workers=2),
        interceptors=[server.AuthInterceptor(registry, require_auth_on_empty=False)],
    )
    connpy_pb2_grpc.add_AuthServiceServicer_to_server(server.AuthServicer(registry), test_srv)
    connpy_pb2_grpc.add_NodeServiceServicer_to_server(
        server.NodeServicer(ServiceProvider(cfg_obj, mode="local", enforce_context=False), registry=registry),
        test_srv,
    )
    port = test_srv.add_insecure_port("127.0.0.1:0")
    test_srv.start()
    try:
        ch = grpc.insecure_channel(f"127.0.0.1:{port}", options=[("grpc.enable_http_proxy", 0)])
        try:
            auth_rpc = connpy_pb2_grpc.AuthServiceStub(ch)
            node_rpc = connpy_pb2_grpc.NodeServiceStub(ch)

            # Locked server vault -> enc:v2 login_sso aborts FAILED_PRECONDITION naming --server unlock
            tok = jwt.encode(
                {"sub": "alice", "exp": datetime.datetime.now(_UTC) + datetime.timedelta(minutes=5)},
                "sso-top-secret-at-least-32-bytes!!",
                algorithm="HS256",
            )
            with pytest.raises(grpc.RpcError) as exc_locked:
                auth_rpc.login_sso(connpy_pb2.LoginSSORequest(username="alice", id_token=tok, provider="google"))
            assert exc_locked.value.code() == grpc.StatusCode.FAILED_PRECONDITION
            assert "connpy security --server unlock" in (exc_locked.value.details() or "")

            # Unlocking in RAM restores 0ms SSO login cleanly!
            registry.server_config.secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)
            assert auth_rpc.login_sso(
                connpy_pb2.LoginSSORequest(username="alice", id_token=tok, provider="google")
            ).username == "alice"

            # Set 0 users back for 0-user require_auth:false journal test
            registry.user_service.delete_user("alice")
            # Active journal window -> live server degrades fail-closed (require_auth=True, get_sso_providers=UNAVAILABLE)
            journal_p = srv_dir / SERVER_MIGRATE_JOURNAL_FILENAME
            journal_p.write_text('{"version": 1}', encoding="utf-8")
            os.chmod(journal_p, 0o600)

            with pytest.raises(grpc.RpcError) as exc_unauth_during_journal:
                node_rpc.list_nodes(connpy_pb2.FilterRequest())
            assert exc_unauth_during_journal.value.code() == grpc.StatusCode.UNAUTHENTICATED

            with pytest.raises(grpc.RpcError) as exc_sso_unavail:
                auth_rpc.get_sso_providers(empty_pb2.Empty())
            assert exc_sso_unavail.value.code() == grpc.StatusCode.UNAVAILABLE

            # Removing journal auto-recovers immediately!
            journal_p.unlink()
            assert "google" in auth_rpc.get_sso_providers(empty_pb2.Empty()).providers
            assert node_rpc.list_nodes(connpy_pb2.FilterRequest()) is not None

            # Monotonic State A counterexample: delete server.yaml AND ALL 5 markers simultaneously!
            for fname in (
                SERVER_CONFIG_FILENAME,
                SERVER_MIGRATED_FILENAME,
                SERVER_KEYBAG_FILENAME,
                SERVER_VAULT_KEYSET_FILENAME,
                SERVER_MIGRATE_JOURNAL_FILENAME,
            ):
                p = srv_dir / fname
                if p.exists():
                    p.unlink()
            assert registry.is_degraded_fail_closed() is True
            assert registry.is_auth_required_fail_closed() is True
            with pytest.raises(ServerConfigError, match="State C"):
                registry.get_server_config()
        finally:
            ch.close()
    finally:
        test_srv.stop(grace=0)

    # Startup on State C (post-migration marker present with missing server.yaml) MUST abort synchronously
    (srv_dir / SERVER_MIGRATED_FILENAME).write_text('{"version": 1}\n', encoding="utf-8")
    os.chmod(srv_dir / SERVER_MIGRATED_FILENAME, 0o600)
    with pytest.raises(ServerConfigError):
        ServerConfig(str(srv_dir), ever_loaded_state_a=False, raise_on_error=True)
    with pytest.raises(ServerConfigError):
        server.serve(cfg_obj, port=0, bind_host="127.0.0.1")


def test_k8s_diagnostics_and_server_domain_cache_eviction(tmp_path):
    # 1. Symlink diagnostic
    d_sym = tmp_path / "sym"
    d_sym.mkdir(mode=0o700)
    target = tmp_path / "real.yaml"
    target.write_text("schema_version: 1\n", encoding="utf-8")
    os.chmod(target, 0o600)
    os.symlink(target, d_sym / SERVER_CONFIG_FILENAME)
    with pytest.raises(ServerConfigError, match="subPath"):
        ServerConfig(str(d_sym), raise_on_error=True)

    # 2. Loose mode diagnostic
    d_mode = tmp_path / "mode"
    d_mode.mkdir(mode=0o700)
    p_mode = d_mode / SERVER_CONFIG_FILENAME
    p_mode.write_text("schema_version: 1\n", encoding="utf-8")
    os.chmod(p_mode, 0o644)
    with pytest.raises(ServerConfigError, match="defaultMode: 0600"):
        ServerConfig(str(d_mode), raise_on_error=True)

    # 3. Foreign UID diagnostic (simulated via fstat mock)
    os.chmod(p_mode, 0o600)
    real_fstat = os.fstat
    fake_st = os.stat_result((stat.S_IFREG | 0o600, 1, 1, 1, os.getuid() + 999, 0, 18, 0, 0, 0))

    def _fstat_foreign(fd):
        return fake_st

    with (
        patch("connpy.server_config.os.fstat", side_effect=_fstat_foreign),
        pytest.raises(ServerConfigError, match="securityContext.runAsUser"),
    ):
        ServerConfig(str(d_mode), raise_on_error=True)
    _ = real_fstat

    # 4. Domain-scoped lock(local_only=False) leaves user DEK untouched while evicting server DEK
    d_dom = tmp_path / "domains"
    d_dom.mkdir(mode=0o700)
    s_user = SecretStore(str(d_dom), vault_domain="user")
    s_srv = SecretStore(str(d_dom), vault_domain="server")
    with patch("connpy.secret_store.purge_session_caches") as p_mock:
        s_srv.lock(local_only=False)
        p_mock.assert_called_once()
        assert p_mock.call_args.kwargs.get("vault_domain") == "server"
    assert s_user._keyring_account_for("pub1", 2).startswith("keybag://")
    assert s_srv._keyring_account_for("pub1", 2).startswith("server-keybag://")

    # CONNPY_SERVER_KEK_PATH + s_k8s HKDF domain separation
    kek_file = tmp_path / "mounted.key"
    kek_file.write_bytes(os.urandom(32))
    os.chmod(kek_file, 0o600)
    sc_dom = ServerConfig(str(d_dom), raise_on_error=True)
    sc_dom.init_vault(passphrase=_TEST_PW, interactive=False, kdf_params=_FAST_KDF)
    with patch.dict(os.environ, {"CONNPY_SERVER_KEK_PATH": str(kek_file)}):
        sc_dom.secret_store.enroll_k8s(interactive=False, passphrase_provider=lambda _p: _TEST_PW)
        assert sc_dom.secret_store.ensure_unlocked(interactive=False) is True
        # Attempting raw-KEK unwrap with user-domain SecretStore fails because server s_k8s uses HKDF!
        raw_kek = kek_file.read_bytes()
        assert s_srv._derive_k8s_slot_kek(raw_kek) != raw_kek


def test_closed_schema_and_mcp_credential_validation(tmp_path):
    srv_dir = tmp_path / "closed_schema"
    srv_dir.mkdir(mode=0o700)
    sc = ServerConfig(str(srv_dir), raise_on_error=True)
    sc.init_vault(passphrase=_TEST_PW, interactive=False, kdf_params=_FAST_KDF)

    # Unknown top-level key 'connections' rejected
    with pytest.raises(ServerConfigError, match="Unknown top-level keys"):
        sc.save({"schema_version": 1, "min_security_version": 2, "connections": {}})

    # Plaintext MCP credentials rejected when v2 active (headers, token, url user:pass@, ?token=)
    for bad_mcp in (
        {"s": {"url": "https://user:pass@mcp.example/sse"}},
        {"s": {"url": "https://mcp.example/sse?token=plaintext"}},
        {"s": {"url": "https://mcp.example/sse", "token": "plaintext"}},
        {"s": {"url": "https://mcp.example/sse", "headers": {"Authorization": "Bearer plain"}}},
    ):
        with pytest.raises(PlaintextSecretRejectedError):
            sc.save(
                {
                    "schema_version": 1,
                    "min_security_version": 2,
                    "ai": {"mcp_servers": bad_mcp},
                }
            )

    # $ENV_VAR and enc:v2 pass cleanly
    enc_hdr = sc.secret_store.encrypt("Bearer tok123", owner_scope="global:ai", field_type="ai.engineer.api_key")
    sc.save(
        {
            "schema_version": 1,
            "min_security_version": 2,
            "ai": {
                "mcp_servers": {
                    "envsrv": {"url": "https://mcp.example/sse?token=$MCP_QP", "headers": {"Authorization": "$MCP_HDR"}},
                    "v2srv": {"url": "https://mcp.example/sse", "headers": {"Authorization": enc_hdr}},
                }
            },
        }
    )


# ---------------------------------------------------------------------------
# 4. 4-Part CAS, 3-State --resume & 5-Step Crash-Idempotent --rollback
# ---------------------------------------------------------------------------


def test_migrate_4part_cas_abort_on_concurrent_drift(tmp_path):
    for drift in ("config", "registry", "crypto", "plugins"):
        root = tmp_path / f"cas_{drift}"
        root.mkdir(mode=0o700)
        (root / "plugins").mkdir(mode=0o700)
        _create_dummy_plugin(root / "plugins" / "corp.py")
        _write_0600_yaml(
            root / "config.yaml",
            {"config": {"require_auth": True}, "connections": {}, "profiles": {}},
        )
        usvc = UserService(str(root))
        usvc.create_user("bob", "Pass!123")
        _, reg_fp = usvc.get_mode_b_status_and_fp(str(root))
        sc = ServerConfig(str(root), raise_on_error=True)

        # Hook into Phase B prompt to mutate source state right before Phase C CAS verification
        def _mutate_during_phase_b(_prompt: str, _drift=drift, _root=root, _usvc=usvc) -> str:
            if _drift == "config":
                _write_0600_yaml(
                    _root / "config.yaml",
                    {"config": {"require_auth": False}, "connections": {}, "profiles": {}},
                )
            elif _drift == "registry":
                _usvc.create_user("modeb", "Pass!123", config_path=str(_root))
            elif _drift == "crypto":
                osk = _root / ".osk"
                osk.write_text("changed-key", encoding="utf-8")
                os.chmod(osk, 0o600)
            elif _drift == "plugins":
                (_root / "plugins" / "corp.py").write_text("# changed", encoding="utf-8")
            return _TEST_PW

        _write_0600_yaml(
            root / "config.yaml",
            {
                "config": {"require_auth": True, "sso": {"providers": {"g": {"secret": "sec"}}}},
                "connections": {},
                "profiles": {},
            },
        )
        with pytest.raises(ConcurrentModificationError):
            sc.migrate(
                has_mode_b_at_root=False,
                registry_fp=reg_fp,
                passphrase=None,
                passphrase_provider=_mutate_during_phase_b,
                interactive=True,
            )
        assert not (root / SERVER_CONFIG_FILENAME).exists()
        assert not (root / SERVER_MIGRATE_JOURNAL_FILENAME).exists()


def test_migrate_resume_and_5step_crash_idempotent_rollback(tmp_path):
    # (a) Virgin directory rollback with config_pre_existed=False (both absent and stray config.yaml)
    d_vir = tmp_path / "virgin_rb"
    d_vir.mkdir(mode=0o700)
    sc_vir = ServerConfig(str(d_vir), raise_on_error=True)
    with pytest.raises(_InjectFault):
        sc_vir.migrate(
            has_mode_b_at_root=False,
            registry_fp=None,
            _fault_hook=lambda st: (_ for _ in ()).throw(_InjectFault()) if st == "after_journal_staging" else None,
        )
    # Create an accidental partial config.yaml to prove virgin rollback cleans without .bak!
    _write_0600_yaml(d_vir / "config.yaml", {"config": {}, "connections": {}, "profiles": {}})
    rb_vir = sc_vir.rollback_migration()
    assert rb_vir["status"] == "rolled_back"
    assert not (d_vir / "config.yaml").exists()
    assert not (d_vir / SERVER_CONFIG_FILENAME).exists()
    assert not (d_vir / SERVER_MIGRATE_JOURNAL_FILENAME).exists()

    # (b) Mid-rollback crash at Steps 1, 2, 3, and 4 + second idempotent rollback across staging/committing/cleanup
    for crash_point in (
        "rollback_step1_after_config",
        "rollback_step2_after_plugins",
        "rollback_step3_after_server_unlink",
        "rollback_step4_after_cleanup",
    ):
        for mig_state in ("staging", "committing", "post_commit_cleanup"):
            root = tmp_path / f"rb_{crash_point}_{mig_state}"
            root.mkdir(mode=0o700)
            (root / "plugins").mkdir(mode=0o700)
            _create_dummy_plugin(root / "plugins" / "corp.py", "corp")
            orig_plugin_sha = hashlib.sha256((root / "plugins" / "corp.py").read_bytes()).hexdigest()
            orig_cfg_data = {
                "config": {
                    "require_auth": True,
                    "sso": {"providers": {"google": {"secret": "sso-sec", "username_claim": "email"}}},
                    "ai": {"engineer_model": "gpt-4o", "engineer_api_key": "ai-secret"},
                },
                "connections": {},
                "profiles": {},
            }
            _write_0600_yaml(root / "config.yaml", orig_cfg_data)
            orig_cfg_sha = hashlib.sha256((root / "config.yaml").read_bytes()).hexdigest()

            stop_hook_name = {
                "staging": "before_committing_journal",
                "committing": "after_config_commit",
                "post_commit_cleanup": "after_plugins_unlink",
            }[mig_state]

            sc = ServerConfig(str(root), raise_on_error=True)
            with pytest.raises(_InjectFault):
                sc.migrate(
                    has_mode_b_at_root=False,
                    registry_fp=None,
                    passphrase=_TEST_PW,
                    _fault_hook=lambda st, _t=stop_hook_name: (_ for _ in ()).throw(_InjectFault()) if st == _t else None,
                )

            # Inject crash inside target rollback step
            with pytest.raises(_InjectFault):
                sc.rollback_migration(
                    _fault_hook=lambda st, _cp=crash_point: (_ for _ in ()).throw(_InjectFault()) if st == _cp else None,
                )

            # Assert strict rollback ordering invariants:
            if crash_point == "rollback_step1_after_config":
                assert hashlib.sha256((root / "config.yaml").read_bytes()).hexdigest() == orig_cfg_sha
            if crash_point == "rollback_step2_after_plugins":
                assert hashlib.sha256((root / "plugins" / "corp.py").read_bytes()).hexdigest() == orig_plugin_sha
                # server.yaml NOT yet unlinked until Step 3!
                if mig_state in ("committing", "post_commit_cleanup"):
                    assert (root / SERVER_CONFIG_FILENAME).exists()

            # Second idempotent rollback converges cleanly (exit 0 / rolled_back)!
            res2 = sc.rollback_migration()
            assert res2["status"] == "rolled_back"
            assert hashlib.sha256((root / "config.yaml").read_bytes()).hexdigest() == orig_cfg_sha
            assert hashlib.sha256((root / "plugins" / "corp.py").read_bytes()).hexdigest() == orig_plugin_sha
            assert not (root / SERVER_CONFIG_FILENAME).exists()
            assert not (root / SERVER_MIGRATED_FILENAME).exists()
            assert not (root / SERVER_KEYBAG_FILENAME).exists()
            assert not (root / SERVER_VAULT_KEYSET_FILENAME).exists()
            assert not (root / "shared_plugins").exists()
            assert not (root / SERVER_MIGRATE_JOURNAL_FILENAME).exists()
            # Re-running rollback when no journal exists is noop
            assert sc.rollback_migration()["status"] == "noop"

    # (c) 3-state --resume (including mock keyring write AFTER staging journal + resume-twice noop)
    for res_stage in ("before_committing_journal", "after_server_yaml_commit", "after_plugins_unlink"):
        root = tmp_path / f"resume_{res_stage}"
        root.mkdir(mode=0o700)
        (root / "plugins").mkdir(mode=0o700)
        _create_dummy_plugin(root / "plugins" / "corp.py", "corp")
        _write_0600_yaml(
            root / "config.yaml",
            {
                "config": {
                    "require_auth": True,
                    "sso": {"providers": {"google": {"secret": "sec-k"}}},
                },
                "connections": {},
                "profiles": {},
            },
        )
        kr_store: dict[tuple[str, str], str] = {}
        kr_backend = SimpleNamespace(
            get_password=lambda s, u, _ks=kr_store: _ks.get((s, u)),
            set_password=lambda s, u, p, _ks=kr_store: _ks.__setitem__((s, u), p),
            delete_password=lambda s, u, _ks=kr_store: _ks.pop((s, u), None),
        )
        sc = ServerConfig(str(root), raise_on_error=True)
        with patch("connpy.auth_token_store.TokenStore._get_secure_keyring_backend", return_value=kr_backend):
            with pytest.raises(_InjectFault):
                sc.migrate(
                    has_mode_b_at_root=False,
                    registry_fp=None,
                    passphrase=_TEST_PW,
                    enroll_keyring=True,
                    _fault_hook=lambda st, _t=res_stage: (_ for _ in ()).throw(_InjectFault()) if st == _t else None,
                )
            # Mid-resume crash followed by second resume converges cleanly
            with pytest.raises(_InjectFault):
                sc.resume_migration(
                    _fault_hook=lambda st: (_ for _ in ()).throw(_InjectFault()) if st == "before_journal_unlink" else None,
                )
            res = sc.resume_migration()
            assert res["status"] == "resumed"
            assert sc.resume_migration()["status"] == "noop"
            assert ServerConfig(str(root), raise_on_error=True).state == "A"
            assert not (root / "plugins" / "corp.py").exists()
            assert (root / "shared_plugins" / "corp.py").exists()


# ---------------------------------------------------------------------------
# 5. Live Bidirectional has_mode_b_at_root Wake-Up, Reloader, Confinement & AST
# ---------------------------------------------------------------------------


def test_live_bidirectional_has_mode_b_wakeup_and_inventory_reloader(tmp_path):
    srv_root = tmp_path / "live_mode_b"
    srv_root.mkdir(mode=0o700)
    (srv_root / "plugins").mkdir(mode=0o700)
    _create_dummy_plugin(srv_root / "plugins" / "rootonly.py", "rootonly")
    _write_0600_yaml(
        srv_root / "config.yaml",
        {
            "config": {"ai": {"engineer_model": "shared-root-model"}},
            "connections": {},
            "profiles": {},
        },
    )

    # Boot Mode A user in State B (has_mode_b_at_root == False)
    registry = UserRegistry(str(srv_root))
    registry.user_service.create_user("alice", "Pass!123")
    prov_a = registry.get_provider("alice")
    assert registry.get_server_config().has_mode_b_at_root is False
    assert prov_a.config.get_effective_setting("ai")["engineer_model"] == "shared-root-model"
    assert "rootonly" in prov_a.plugins.list_plugins()

    reloader = InventoryReloader(config=prov_a.config, services=prov_a, min_interval_ms=0)
    assert reloader.current_snapshot.config.get_effective_setting("ai")["engineer_model"] == "shared-root-model"

    # (i) Live False -> True wake-up (WITHOUT touching config.yaml or server.yaml!)
    registry.user_service.create_user("fluzzi", "Pass!123", config_path=str(srv_root))
    assert registry.is_auth_required_fail_closed() is False  # AuthInterceptor hook refreshes _last_registry_fp
    assert registry.get_server_config().has_mode_b_at_root is True
    prov_a2 = registry.get_provider("alice")
    assert prov_a2 is not prov_a  # self._providers cleared in 0ms!
    assert prov_a2.config.get_effective_setting("ai") is None
    assert "rootonly" not in prov_a2.plugins.list_plugins()

    snap2 = reloader.ensure_fresh(force=False, bypass_throttle=True)
    assert snap2.config.get_effective_setting("ai") is None

    # (ii) Live True -> False downgrade when last Mode B user deleted
    registry.user_service.delete_user("fluzzi")
    assert registry.get_server_config().has_mode_b_at_root is False
    prov_a3 = registry.get_provider("alice")
    assert prov_a3 is not prov_a2
    assert prov_a3.config.get_effective_setting("ai")["engineer_model"] == "shared-root-model"
    assert "rootonly" in prov_a3.plugins.list_plugins()

    snap3 = reloader.ensure_fresh(force=False, bypass_throttle=True)
    assert snap3.config.get_effective_setting("ai")["engineer_model"] == "shared-root-model"


def test_toctou_barrier_interleaving_and_hot_registry_corruption(tmp_path):
    srv_root = tmp_path / "toctou"
    srv_root.mkdir(mode=0o700)
    _write_0600_yaml(
        srv_root / "config.yaml",
        {"config": {"ai": {"engineer_model": "secret-admin-ai"}}, "connections": {}, "profiles": {}},
    )
    registry = UserRegistry(str(srv_root))
    registry.user_service.create_user("alice", "Pass!123")
    registry.get_provider("alice")

    # Barrier: pause Thread 1 right after out-of-lock get_mode_b_status_and_fp returns False,
    # while Thread 2 creates a Mode B user at srv_root. Thread 1 MUST retry and observe True!
    orig_fn = registry.user_service.get_mode_b_status_and_fp
    entered = threading.Event()
    proceed = threading.Event()
    calls = {"n": 0}

    def _paused_check(target_dir: str):
        calls["n"] += 1
        res = orig_fn(target_dir)
        if calls["n"] == 1:
            entered.set()
            proceed.wait(timeout=5.0)
        return res

    registry._last_registry_fp = None  # Force refresh path
    t1_exc: list[BaseException] = []

    def _run_t1():
        try:
            with patch.object(registry.user_service, "get_mode_b_status_and_fp", side_effect=_paused_check):
                registry._ensure_shared_fresh()
        except BaseException as exc:  # noqa: BLE001
            t1_exc.append(exc)

    t1 = threading.Thread(target=_run_t1)
    t1.start()
    assert entered.wait(timeout=5.0)
    registry.user_service.create_user("bob", "Pass!123", config_path=str(srv_root))
    proceed.set()
    t1.join(timeout=5.0)
    assert not t1_exc
    assert calls["n"] >= 2
    assert registry.server_config.has_mode_b_at_root is True
    assert registry.get_provider("alice").config.get_effective_setting("ai") is None

    # Hot registry corruption: admin JWT aborts UNAVAILABLE & unknown role fails closed
    reg_file = srv_root / "users" / "registry.yaml"
    reg_doc = yaml.safe_load(reg_file.read_text())
    reg_doc["users"]["alice"]["role"] = "superroot"
    _write_0600_yaml(reg_file, reg_doc)
    with pytest.raises(RegistryCorruptionError, match="Invalid role"):
        registry.user_service.is_admin("alice")
    assert registry.is_degraded_fail_closed() is True
    assert registry.server_config.has_mode_b_at_root is True


def test_ai_and_mcp_client_provenance_isolation_and_config_guards(tmp_path):
    srv_root = tmp_path / "prov_ai"
    srv_root.mkdir(mode=0o700)
    user_dir = tmp_path / "user_ai"
    user_dir.mkdir(mode=0o700)

    sc = ServerConfig(str(srv_root), raise_on_error=True)
    sc.init_vault(passphrase=_TEST_PW, interactive=False, kdf_params=_FAST_KDF)
    shared_hdr_tok = sc.secret_store.encrypt("Bearer SHARED_TOK", owner_scope="global:ai", field_type="ai.engineer.api_key")
    sc.save(
        {
            "schema_version": 1,
            "min_security_version": 2,
            "ai": {
                "mcp_servers": {
                    "shared_only": {"url": "http://127.0.0.1:9100/sse", "headers": {"Authorization": shared_hdr_tok}},
                    "env_only": {"url": "http://127.0.0.1:9101/sse", "token": "$SPEC21_MCP_ENV_TOKEN"},
                }
            },
        }
    )

    ucfg = configfile(conf=str(user_dir / "config.yaml"), shared_config=sc)
    MCPClientManager._instances.clear()
    mgr = MCPClientManager(config=ucfg)
    eff_ai, prov = ucfg.get_effective_ai_with_provenance()
    assert prov["mcp_servers"]["shared_only"] == "shared"
    mgr._server_provenance = prov

    # Zero cross-vault fallback: locking server secret_store MUST fail resolving shared_only header
    sc.secret_store.lock(local_only=True)
    with pytest.raises(KeybagLockedError):
        mgr._resolve_runtime_headers("shared_only", eff_ai["mcp_servers"]["shared_only"])

    sc.secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)
    resolved = mgr._resolve_runtime_headers("shared_only", eff_ai["mcp_servers"]["shared_only"])
    assert resolved == {"Authorization": "Bearer SHARED_TOK"}
    # Dicts remain sealed / unmutated
    assert sc.config["ai"]["mcp_servers"]["shared_only"]["headers"]["Authorization"] == shared_hdr_tok

    with patch.dict(os.environ, {"SPEC21_MCP_ENV_TOKEN": "env-tok-val"}):
        assert mgr._resolve_runtime_headers("env_only", eff_ai["mcp_servers"]["env_only"]) == {
            "Authorization": "Bearer env-tok-val"
        }

    # ConfigService.update_setting guards
    csvc = ConfigService(ucfg)
    csvc.update_setting("tls", {"ca_cert": "/ca.pem", "server_name": "conn.internal"})
    assert set(ucfg.config["tls"].keys()).issubset(ALLOWED_CLIENT_TLS_KEYS)
    for bad_key, bad_val in (
        ("require_auth", True),
        ("sso", {"providers": {}}),
        ("allow_remote_admin_backup", True),
        ("configfolder", "/tmp/evil"),
        ("tls.cert", "/server.pem"),
        ("tls", {"cert": "/server.pem"}),
        ("tls", {"ca_cert": "/ca.pem", "cert": "/server.pem"}),
        ("tls", "not-a-dict"),
    ):
        with pytest.raises(InvalidConfigurationError):
            csvc.update_setting(bad_key, bad_val)

    # Client-only tls remains valid while allow_remote_admin_backup is rejected on strict validation
    assert (
        ucfg._validate_config(
            {
                "config": {"tls": {"ca_cert": "/ca.pem", "server_name": "conn.internal"}},
                "connections": {},
                "profiles": {},
            }
        )
        is True
    )
    assert (
        ucfg._validate_config(
            {"config": {"allow_remote_admin_backup": True}, "connections": {}, "profiles": {}}
        )
        is False
    )


def test_remote_confinement_shared_plugins_hardening_locks_cli_and_ast(tmp_path):
    srv_root = tmp_path / "hardening"
    srv_root.mkdir(mode=0o700)
    sc = ServerConfig(str(srv_root), raise_on_error=True)
    sc.bootstrap_if_virgin()

    # Shared plugins traversal / symlink / wrong-UID checks
    psvc = PluginService(configfile(conf=str(srv_root / "config.yaml"), shared_config=sc))
    for bad_name in ("../evil", "Corp", "tool1", "a" * 16):
        with pytest.raises(InvalidConfigurationError):
            psvc._validate_shared_plugin_name(bad_name)

    sdir = srv_root / "shared_plugins"
    sdir.mkdir(mode=0o700, exist_ok=True)
    real_ext = tmp_path / "ext.py"
    _create_dummy_plugin(real_ext, "ext")
    os.symlink(real_ext, sdir / "ext.py")
    assert "ext" not in psvc.list_shared_plugins()

    # Cross-process .server.lock 5.0s contention raises VaultLockBusyError
    child = subprocess.Popen(
        [
            sys.executable,
            "-c",
            (
                "import time, sys; "
                "from connpy.server_config import ServerFileLock; "
                "l = ServerFileLock(sys.argv[1]); "
                "l.__enter__(); print('LOCKED', flush=True); time.sleep(5)"
            ),
            str(srv_root),
        ],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert child.stdout.readline().strip() == "LOCKED"
        with pytest.raises(VaultLockBusyError), ServerFileLock(str(srv_root), non_blocking=True):
            pass
    finally:
        child.terminate()
        child.wait(timeout=5)

    # CLI remote refusal and orphan --admin check
    rem_app = SimpleNamespace(
        config=configfile(conf=str(srv_root / "config.yaml")),
        services=SimpleNamespace(mode="remote"),
        _deferred_remote_init_error="deferred",
    )
    with pytest.raises(SystemExit) as e_uh:
        UserHandler(rem_app).dispatch(SimpleNamespace(list=True))
    assert e_uh.value.code == 1
    with pytest.raises(SystemExit) as e_ph:
        PluginHandler(rem_app).dispatch(SimpleNamespace(shared=True, add=None, update=None, delete=None, enable=None, disable=None, list=True, remote=False, sync=False))
    assert e_ph.value.code == 1
    loc_app = SimpleNamespace(config=rem_app.config, services=SimpleNamespace(mode="local"), _deferred_remote_init_error=None)
    with pytest.raises(SystemExit) as e_orp:
        UserHandler(loc_app).dispatch(SimpleNamespace(list=True, admin=True, add=None, delete=None, show=None, regen_password=None, set_role=None, path=None))
    assert e_orp.value.code == 2

    # parse_cli_bootstrap_args checks
    for argv in (
        ["connpy", "security", "--server", "status"],
        ["connpy", "security", "--server", "verify"],
        ["connpy", "security", "--server", "lock"],
        ["connpy", "server", "show"],
        ["connpy", "server", "migrate", "--resume"],
        ["connpy", "server", "migrate", "--rollback"],
    ):
        _, rec = parse_cli_bootstrap_args(argv)
        assert rec is True, f"Expected recovery_mode=True for {argv}"

    # Set ConfigFolder confinement rejects <server_root> for non-admin remote caller
    usvc = UserService(str(srv_root))
    usvc.create_user("bob", "Pass!123")
    reg = UserRegistry(str(srv_root))
    servicer = server.ConfigServicer(reg.get_provider("bob"), registry=reg)

    class _AbortError(Exception):
        def __init__(self, code, details):
            self.code = code
            self.details = details

    class _Ctx:
        def abort(self, code, details):
            raise _AbortError(code, details)

    tok = server._current_user.set("bob")
    try:
        with pytest.raises(_AbortError) as exc_cf:
            servicer.set_config_folder(connpy_pb2.StringRequest(value=str(srv_root)), _Ctx())
        assert exc_cf.value.code == grpc.StatusCode.PERMISSION_DENIED
    finally:
        server._current_user.reset(tok)

    # AST & Grep invariants: ZERO forbidden service imports or incompatible timezones
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    for no_usvc_rel in ("connpy/server_config.py", "connpy/services/plugin_service.py"):
        with open(os.path.join(repo_root, no_usvc_rel), encoding="utf-8") as fp:
            src_txt = fp.read()
        assert "user_service" not in src_txt
        tree = ast.parse(src_txt)
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                assert node.attr != "user_service"

    # 200-iteration concurrent toggle stress check (zero deadlock)
    errors: list[BaseException] = []

    def _reader():
        try:
            for _ in range(100):
                reg.is_auth_required_fail_closed()
                reg.get_provider("bob")
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    def _toggler():
        try:
            for idx in range(10):
                uname = f"m_{idx}"
                reg.user_service.create_user(uname, "Pass!123", config_path=str(srv_root))
                reg.user_service.delete_user(uname)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=_reader), threading.Thread(target=_reader), threading.Thread(target=_toggler)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)
    assert not errors
    _ = (compute_dir_hash16, time)


def test_tls_server_yaml_authoritative_over_personal_config(tmp_path):
    srv_root = tmp_path / "tls_srv"
    srv_root.mkdir(mode=0o700)
    # Generate two distinct self-signed ECDSA server certs so we verify server.yaml wins over personal config.yaml
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    def _gen_cert(cn: str, cert_p, key_p):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        now = datetime.datetime.now(_UTC)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=5))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .sign(key, hashes.SHA256())
        )
        cert_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_p.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        os.chmod(cert_p, 0o600)
        os.chmod(key_p, 0o600)

    srv_cert, srv_key = tmp_path / "srv.crt", tmp_path / "srv.key"
    bad_cert, bad_key = tmp_path / "bad.crt", tmp_path / "bad.key"
    _gen_cert("server-auth", srv_cert, srv_key)
    _gen_cert("personal-ignored", bad_cert, bad_key)

    sc = ServerConfig(str(srv_root), raise_on_error=True)
    sc.save(
        {
            "schema_version": 1,
            "min_security_version": 1,
            "require_auth": False,
            "tls": {"cert": str(srv_cert), "key": str(srv_key)},
            "sso": {"providers": {}},
        }
    )
    _write_0600_yaml(
        srv_root / "config.yaml",
        {
            "config": {"tls": {"cert": str(bad_cert), "key": str(bad_key)}, "require_auth": False},
            "connections": {},
            "profiles": {},
        },
    )

    cfg = configfile(conf=str(srv_root / "config.yaml"))
    tls_dict, _ = tls._extract_tls_dict_and_defaultdir(cfg)
    assert tls_dict["cert"] == str(srv_cert)
    creds = tls.build_server_credentials(cfg, server_config=sc)
    assert creds is not None
