"""SPEC-20A CRUD, protobuf, locked-vault invariant (C4), Rec 3, Rec 4, and Rec 5 tests."""

from __future__ import annotations

import collections
import datetime
import hashlib
import json
import os
from concurrent import futures
from copy import deepcopy
from functools import lru_cache
from types import SimpleNamespace

import grpc
import pytest
import yaml

from connpy.cli.forms import Forms
from connpy.configfile import configfile
from connpy.grpc_layer import connpy_pb2_grpc, server
from connpy.grpc_layer.stubs import ConfigStub, NodeStub
from connpy.grpc_layer.user_registry import UserRegistry
from connpy.secret_store import (
    KEYBAG_FILENAME,
    VAULT_KEYSET_FILENAME,
    SecretStore,
    generate_node_unique_id,
    is_enc_v2_blob,
)
from connpy.server_config import ServerConfig
from connpy.services.config_service import ConfigService
from connpy.services.exceptions import (
    AADOwnerMismatchError,
    KeybagLockedError,
    SecretFormatSkewError,
)
from connpy.services.import_export_service import ImportExportService
from connpy.services.node_service import NodeService
from connpy.services.profile_service import ProfileService

_UTC = datetime.timezone.utc  # noqa: UP017
_FAST_KDF = {"time_cost": 1, "memory_cost": 8192, "parallelism": 1}
_TEST_PW = "CorrectHorseBatteryStaple2026!"


@lru_cache(maxsize=1)
def _shared_test_rsa_pem() -> bytes:
    from Crypto.PublicKey import RSA

    return RSA.generate(2048).export_key("PEM")


def _init_v2_dir(cfg_dir, *, passphrase: str = _TEST_PW, unlock: bool = True) -> configfile:
    cfg_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    cfg_path = cfg_dir / "config.yaml"
    if not cfg_path.exists():
        cfg_path.write_text(
            yaml.safe_dump(
                {
                    "config": {"case": False, "idletime": 30, "fzf": False, "min_security_version": 2},
                    "connections": {},
                    "profiles": {"default": {"host": "", "protocol": "ssh", "port": "", "user": "", "password": "", "options": "", "logs": "", "tags": "", "jumphost": "", "fallback": ""}},
                },
                sort_keys=False,
            )
        )
        os.chmod(cfg_path, 0o600)

    bundle = SecretStore.build_initial_migration_bundle(
        dir_hash16="0" * 16,
        passphrase=passphrase,
        kdf_params=_FAST_KDF,
        include_keyring_slot=False,
    )
    kb_path = cfg_dir / KEYBAG_FILENAME
    kb_path.write_text(json.dumps(bundle["keybag_dict"], indent=2))
    os.chmod(kb_path, 0o600)
    ks_path = cfg_dir / VAULT_KEYSET_FILENAME
    ks_path.write_text(bundle["keyset_public_id"] + "\n")
    os.chmod(ks_path, 0o600)

    cfg = configfile(conf=str(cfg_path))
    if unlock:
        cfg.secret_store.unlock_with_passphrase(passphrase, cache_session=False)
    return cfg


def test_c4_uniform_locked_vault_invariant_across_all_write_routes(tmp_path):
    cfg = _init_v2_dir(tmp_path / "c4_vault", unlock=True)
    node_svc = NodeService(cfg, enforce_context=False)
    prof_svc = ProfileService(cfg)
    imp_svc = ImportExportService(cfg, enforce_context=False)
    cfg_svc = ConfigService(cfg)

    uid_a = generate_node_unique_id()
    uid_b = generate_node_unique_id()
    tok_a = cfg_svc.encrypt_password("secret-A", owner_scope=f"node:{uid_a}", field_type="node.password")
    tok_b = cfg_svc.encrypt_password("secret-B", owner_scope=f"node:{uid_b}", field_type="node.password")
    tok_prof = cfg_svc.encrypt_password("secret-P", owner_scope="profile:p1", field_type="node.password")

    assert is_enc_v2_blob(tok_a)
    node_svc.add_node("node_a", {"host": "10.0.0.1", "password": tok_a, "unique_id": uid_a})
    node_svc.add_node("node_b", {"host": "10.0.0.2", "password": tok_b, "unique_id": uid_b})
    prof_svc.add_profile("p1", {"host": "10.0.0.10", "password": tok_prof})

    # Lock vault and snapshot disk config.yaml digest
    cfg.secret_store.lock()
    with open(cfg.file, "rb") as fp:
        disk_sha_before = hashlib.sha256(fp.read()).hexdigest()

    # 1. add_node with grafted token_A fails closed
    with pytest.raises(KeybagLockedError):
        node_svc.add_node("new_grafted", {"host": "10.0.0.3", "password": tok_a})

    # 2. add_profile with grafted token_A fails closed
    with pytest.raises(KeybagLockedError):
        prof_svc.add_profile("p_new", {"host": "10.0.0.4", "password": tok_a})

    # 3. clone_node with copy_secrets=True fails closed while locked
    with pytest.raises(KeybagLockedError):
        node_svc.clone_node("node_a", "node_clone", copy_secrets=True)

    # 4. move_node(copy=True, strip_secrets=False) fails closed while locked
    with pytest.raises(KeybagLockedError):
        node_svc.move_node("node_a", "node_copy", copy=True, strip_secrets=False)

    # 5. bulk_add with token_A fails closed while locked
    with pytest.raises(KeybagLockedError):
        node_svc.bulk_add(["bulk1"], ["10.0.0.5"], {"password": tok_a})

    # 6. import_from_dict with new node OR overwriting node_b with tok_a fails closed
    with pytest.raises(KeybagLockedError):
        imp_svc.import_from_dict(
            {"imp1": {"type": "connection", "host": "10.0.0.6", "unique_id": generate_node_unique_id(), "password": tok_a}}
        )
    with pytest.raises(KeybagLockedError):
        imp_svc.import_from_dict(
            {"node_b": {"type": "connection", "host": "10.0.0.2", "unique_id": uid_b, "password": tok_a}}
        )

    # 7. update_node swapping tok_a onto node_b OR putting node_a's password token into fallback fails closed
    with pytest.raises(KeybagLockedError):
        node_svc.update_node("node_b", {"password": tok_a})
    with pytest.raises(KeybagLockedError):
        node_svc.update_node("node_a", {"fallback": tok_a})

    # 8. update_profile swapping tok_a onto p1 fails closed
    with pytest.raises(KeybagLockedError):
        prof_svc.update_profile("p1", {"password": tok_a})

    # 9. full_replace trying to copy tok_a to a new node fails closed
    bad_conns = deepcopy(cfg.connections)
    bad_conns["fr_node"] = {
        "host": "10.0.0.99", "options": "", "logs": "", "password": tok_a,
        "port": "", "protocol": "ssh", "user": "", "tags": "", "jumphost": "", "fallback": "",
        "type": "connection", "unique_id": generate_node_unique_id(),
    }
    with pytest.raises(KeybagLockedError):
        node_svc.full_replace(bad_conns, deepcopy(cfg.profiles))

    # Zero writes allowed during all 9 rejected operations!
    with open(cfg.file, "rb") as fp:
        assert hashlib.sha256(fp.read()).hexdigest() == disk_sha_before

    # Positive locked-vault operations:
    # A. move_node(copy=False) preserves unique_id & node-bound tok_a cleanly while locked!
    node_svc.move_node("node_a", "node_a_moved", copy=False)
    assert cfg.connections["node_a_moved"]["unique_id"] == uid_a
    assert cfg.connections["node_a_moved"]["password"] == tok_a

    # B. move_node(copy=True, strip_secrets=True) succeeds while locked with empty password
    node_svc.move_node("node_a_moved", "node_stripped", copy=True, strip_secrets=True)
    assert cfg.connections["node_stripped"]["password"] == ""
    assert cfg.connections["node_stripped"]["unique_id"] != uid_a

    # C. Metadata-only update on node_a_moved keeping unchanged (node:<uid_a>, node.password) succeeds while locked!
    node_svc.update_node("node_a_moved", {"host": "10.9.9.9"})
    assert cfg.connections["node_a_moved"]["host"] == "10.9.9.9"
    assert cfg.connections["node_a_moved"]["password"] == tok_a


def test_import_preserves_existing_uid_rejects_squatting_and_rec5_non_tx_move_rollback(tmp_path):
    cfg = _init_v2_dir(tmp_path / "rec5_vault", unlock=True)
    node_svc = NodeService(cfg, enforce_context=False)
    imp_svc = ImportExportService(cfg, enforce_context=False)

    uid_n1 = generate_node_unique_id()
    uid_n2 = generate_node_unique_id()
    node_svc.add_node("n1", {"host": "10.1.1.1", "unique_id": uid_n1})
    node_svc.add_node("n2", {"host": "10.1.1.2", "unique_id": uid_n2})

    # _connections_add_unlocked with unique_id='' preserves existing coordinate unique_id
    cfg.transactional_update(lambda c: c._connections_add_unlocked(id="n1", host="10.1.1.11", unique_id=""))
    assert cfg.connections["n1"]["unique_id"] == uid_n1

    # Same-coordinate import without unique_id preserves existing uid_n1
    imp_svc.import_from_dict({"n1": {"type": "connection", "host": "10.1.1.12"}})
    assert cfg.connections["n1"]["unique_id"] == uid_n1
    assert cfg.connections["n1"]["host"] == "10.1.1.12"

    # Cross-coordinate UID squatting rejected with AADOwnerMismatchError
    with pytest.raises(AADOwnerMismatchError):
        imp_svc.import_from_dict({"rogue": {"type": "connection", "host": "10.9.9.9", "unique_id": uid_n1}})

    # Rec 5: non-transactional move_node(copy=False) rollback restores RAM, UID index, gen, and v2 cache
    cfg._is_v2_security_active()
    gen_before = cfg._connections_mutation_gen
    orig_conns = deepcopy(cfg.connections)
    with open(cfg.file, "rb") as fp:
        disk_sha_before = hashlib.sha256(fp.read()).hexdigest()

    # Temporarily disable transactional_update path on this instance and fail _saveconfig
    def _fail_save(_path):
        raise OSError("disk error during non-tx save")

    cfg.transactional_update = None  # type: ignore[assignment]
    cfg._saveconfig = _fail_save  # type: ignore[assignment]
    with pytest.raises(OSError, match="disk error during non-tx save"):
        node_svc.move_node("n1", "n1_moved", copy=False)

    assert cfg.connections == orig_conns
    assert cfg._connections_mutation_gen > gen_before
    assert cfg._uid_index_gen == -1
    assert cfg._v2_active_cache is None
    with open(cfg.file, "rb") as fp:
        assert hashlib.sha256(fp.read()).hexdigest() == disk_sha_before
    # Rebuilding coherent index succeeds cleanly with 0 duplicate IDs
    idx = cfg._get_coherent_uid_index_unlocked()
    assert idx[uid_n1] == ("", "", "n1")


def test_rec3_rec4_per_user_v2_detection_sso_denial_and_remote_strip_secrets(tmp_path):
    srv_dir = tmp_path / "srv"
    srv_dir.mkdir(mode=0o700)
    shared_cfg_path = srv_dir / "config.yaml"
    shared_cfg_path.write_text(
        yaml.safe_dump({"config": {"case": False, "service_mode": "local"}, "connections": {}, "profiles": {}})
    )
    os.chmod(shared_cfg_path, 0o600)
    (srv_dir / ".osk").write_bytes(_shared_test_rsa_pem())
    os.chmod(srv_dir / ".osk", 0o600)

    registry = UserRegistry(str(srv_dir))
    for uname in ("alice", "bob"):
        u_dir = srv_dir / "users" / uname
        u_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        u_osk = u_dir / ".osk"
        u_osk.write_bytes(_shared_test_rsa_pem())
        os.chmod(u_osk, 0o600)
        registry.user_service.create_user(uname, f"pass-{uname[0]}", config_path=str(u_dir))

    # Migrate ONLY Alice to enc:v2; leave Bob on v1
    alice_dir = srv_dir / "users" / "alice"
    alice_cfg = _init_v2_dir(alice_dir, unlock=True)
    uid_a = generate_node_unique_id()
    alice_node_svc = NodeService(alice_cfg, enforce_context=False)
    alice_node_svc.add_node("a1", {"host": "10.10.1.1", "password": "topsecret-alice", "unique_id": uid_a})

    # Per-call test interceptor setting _current_user from x-test-user gRPC metadata
    class _UserCtxInterceptor(grpc.ServerInterceptor):
        def intercept_service(self, continuation, handler_call_details):
            handler = continuation(handler_call_details)
            if handler is None or handler.unary_unary is None:
                return handler
            meta = dict(handler_call_details.invocation_metadata or ())
            user_val = meta.get("x-test-user")
            inner = handler.unary_unary

            def _wrapped(request, context):
                tok = server._current_user.set(user_val)
                auth_tok = server._current_auth_type.set("jwt") if user_val else None
                amr_tok = server._current_auth_amr.set("pwd") if user_val else None
                try:
                    return inner(request, context)
                finally:
                    if amr_tok is not None:
                        server._current_auth_amr.reset(amr_tok)
                    if auth_tok is not None:
                        server._current_auth_type.reset(auth_tok)
                    server._current_user.reset(tok)

            return grpc.unary_unary_rpc_method_handler(
                _wrapped,
                request_deserializer=handler.request_deserializer,
                response_serializer=handler.response_serializer,
            )

    fallback_provider = registry.get_provider("bob")
    grpc_srv = grpc.server(futures.ThreadPoolExecutor(max_workers=4), interceptors=[_UserCtxInterceptor()])
    connpy_pb2_grpc.add_ConfigServiceServicer_to_server(
        server.ConfigServicer(fallback_provider, registry=registry),
        grpc_srv,
    )
    connpy_pb2_grpc.add_NodeServiceServicer_to_server(
        server.NodeServicer(fallback_provider, registry=registry),
        grpc_srv,
    )
    port = grpc_srv.add_insecure_port("127.0.0.1:0")
    grpc_srv.start()

    try:
        def _chan_for(user: str):
            class _ClientCallDetails(
                collections.namedtuple(
                    "_ClientCallDetails",
                    ("method", "timeout", "metadata", "credentials", "wait_for_ready", "compression"),
                ),
                grpc.ClientCallDetails,
            ):
                pass

            class _AddMeta(grpc.UnaryUnaryClientInterceptor):
                def intercept_unary_unary(self, continuation, client_call_details, request):
                    md = list(client_call_details.metadata or []) + [("x-test-user", user)]
                    new_details = _ClientCallDetails(
                        client_call_details.method,
                        client_call_details.timeout,
                        md,
                        client_call_details.credentials,
                        client_call_details.wait_for_ready,
                        client_call_details.compression,
                    )
                    return continuation(new_details, request)

            raw_ch = grpc.insecure_channel(
                f"127.0.0.1:{port}",
                options=[("grpc.enable_http_proxy", 0)],
            )
            return grpc.intercept_channel(raw_ch, _AddMeta()), raw_ch

        ch_alice, raw_alice = _chan_for("alice")
        ch_bob, raw_bob = _chan_for("bob")
        try:
            cfg_stub_alice = ConfigStub(ch_alice, f"127.0.0.1:{port}")
            cfg_stub_bob = ConfigStub(ch_bob, f"127.0.0.1:{port}")
            node_stub_alice = NodeStub(ch_alice, f"127.0.0.1:{port}")
            node_stub_bob = NodeStub(ch_bob, f"127.0.0.1:{port}")

            # Rec 3: ConfigStub.is_v2_security_active() reflects each user's vault via get_settings (0 new RPCs!)
            assert cfg_stub_alice.is_v2_security_active() is True
            assert cfg_stub_bob.is_v2_security_active() is False

            # Remote --strip-secrets against v1 user (Bob) fails closed with SecretFormatSkewError
            with pytest.raises(SecretFormatSkewError):
                node_stub_bob.move_node("missing", "dst", copy=True, strip_secrets=True)

            # Remote --strip-secrets against v2 user (Alice) succeeds while locked or unlocked!
            registry.get_provider("alice").config.secret_store.lock()
            node_stub_alice.move_node("a1", "a1_stripped", copy=True, strip_secrets=True)
            assert node_stub_alice.get_node_details("a1_stripped")["password"] == ""

            # Forms client floor check against v1 remote user raises SecretFormatSkewError
            fake_app = SimpleNamespace(
                config=SimpleNamespace(config={"min_security_version": 2}),
                services=SimpleNamespace(mode="remote", config_svc=cfg_stub_bob),
            )
            with pytest.raises(SecretFormatSkewError):
                Forms(fake_app)._is_v2_mode()

            # Unlock Alice on registry provider and test Rec 4 non-oracle + pre-SPEC-21 SSO PERMISSION_DENIED
            alice_prov = registry.get_provider("alice")
            alice_prov.config.secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)

            # Pre-SPEC-21 multi-user sso:<provider> ALWAYS returns PERMISSION_DENIED
            with pytest.raises(Exception) as exc_sso:
                cfg_stub_alice.encrypt_password("oidc-sec", owner_scope="sso:okta", field_type="sso.secret")
            assert getattr(exc_sso.value, "grpc_code", None) == grpc.StatusCode.PERMISSION_DENIED

            # Even when vault is locked, sso:okta returns PERMISSION_DENIED cleanly (non-oracle)
            alice_prov.config.secret_store.lock()
            with pytest.raises(Exception) as exc_sso_locked:
                cfg_stub_alice.encrypt_password("oidc-sec", owner_scope="sso:okta", field_type="sso.secret")
            assert getattr(exc_sso_locked.value, "grpc_code", None) == grpc.StatusCode.PERMISSION_DENIED

            # Inject role="admin" on user record -> succeeds with v2_active=True & non-empty kek_kid!
            alice_prov.config.secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)
            reg_yaml_path = srv_dir / "users" / "registry.yaml"
            reg_doc = yaml.safe_load(reg_yaml_path.read_text())
            reg_doc["users"]["alice"]["role"] = "admin"
            reg_yaml_path.write_text(yaml.safe_dump(reg_doc, sort_keys=False))

            srv_cfg = ServerConfig(str(srv_dir))
            srv_cfg.init_vault(passphrase=_TEST_PW, interactive=False, kdf_params=_FAST_KDF)
            registry.get_server_config().secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)

            sso_tok = cfg_stub_alice.encrypt_password("oidc-sec", owner_scope="sso:okta", field_type="sso.secret")
            assert is_enc_v2_blob(sso_tok)
            assert (
                registry.get_server_config().secret_store.decrypt(
                    sso_tok, owner_scope="sso:okta", field_type="sso.secret"
                )
                == "oidc-sec"
            )

            # Non-oracle INVALID_ARGUMENT on global:keybag / oversized payload
            with pytest.raises(Exception) as exc_kb:
                cfg_stub_alice.encrypt_password("x", owner_scope="global:keybag", field_type="canary")
            assert getattr(exc_kb.value, "grpc_code", None) == grpc.StatusCode.INVALID_ARGUMENT
            with pytest.raises(Exception) as exc_big:
                cfg_stub_alice.encrypt_password("A" * 16385, owner_scope=f"node:{uid_a}", field_type="node.password")
            assert getattr(exc_big.value, "grpc_code", None) == grpc.StatusCode.INVALID_ARGUMENT

            # Migrate Bob -> UserRegistry hot-reloads via _vault_dir_stamp and Bob becomes v2!
            _init_v2_dir(srv_dir / "users" / "bob", unlock=False)
            assert cfg_stub_bob.is_v2_security_active() is True
        finally:
            raw_alice.close()
            raw_bob.close()
    finally:
        grpc_srv.stop(grace=0)
