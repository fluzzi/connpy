"""SPEC-20A TDD & counterexample suite: enc:v2 crypto, AAD scoping, C1, C2, C3, Rec 2, Rec 6."""

from __future__ import annotations

import datetime
import json
import os
import threading
from copy import deepcopy
from unittest.mock import MagicMock, patch

import pytest
import yaml

from connpy.ai import PlaybookBuilderAgent, ai
from connpy.auth_token_store import TokenStore, mask_cli_display_data
from connpy.auth_utils import mask_node_secrets, resolve_fallback_entries
from connpy.cli.security_handler import SecurityHandler
from connpy.configfile import configfile
from connpy.core import node
from connpy.secret_store import (
    _VAULT_LOCK_REGISTRY,
    DEFAULT_UNLOCK_TTL_SECONDS,
    KEYBAG_FILENAME,
    VAULT_KEYSET_FILENAME,
    SecretStore,
    VaultFileLock,
    decode_legacy_rsa_bytes_literal,
    generate_node_unique_id,
    parse_enc_v2_header,
    parse_unlock_ttl,
    validate_client_aad_pair,
)
from connpy.services.exceptions import (
    AADOwnerMismatchError,
    InvalidConfigurationError,
    KeybagIntegrityError,
    LegacyCiphertextRejectedError,
    SecretKeyMismatchError,
    VaultLockBusyError,
)
from connpy.services.node_service import NodeService

_UTC = datetime.timezone.utc  # noqa: UP017
_FAST_KDF = {"time_cost": 1, "memory_cost": 8192, "parallelism": 1}
_TEST_PW = "CorrectHorseBatteryStaple2026!"


class _FakeKeyring:
    def __init__(self) -> None:
        self.data: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, account: str) -> str | None:
        return self.data.get((service, account))

    def set_password(self, service: str, account: str, secret: str) -> None:
        self.data[(service, account)] = secret

    def delete_password(self, service: str, account: str) -> None:
        if (service, account) not in self.data:
            raise KeyError(account)
        del self.data[(service, account)]


def _init_v2_vault(tmp_dir, *, passphrase: str = _TEST_PW, unlock: bool = True) -> tuple[configfile, SecretStore, dict]:
    cfg_dir = tmp_dir
    cfg_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    cfg_path = cfg_dir / "config.yaml"
    if not cfg_path.exists():
        base_doc = {
            "config": {"case": False, "idletime": 30, "fzf": False, "min_security_version": 2},
            "connections": {},
            "profiles": {"default": {"host": "", "protocol": "ssh", "port": "", "user": "", "password": "", "options": "", "logs": "", "tags": "", "jumphost": "", "fallback": ""}},
        }
        cfg_path.write_text(yaml.safe_dump(base_doc, sort_keys=False))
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
    store = cfg.secret_store
    if unlock:
        store.unlock_with_passphrase(passphrase, cache_session=False)
    return cfg, store, bundle


def test_secret_store_aad_scoping_canary_and_legacy_decoder(tmp_path):
    _cfg, store, _bundle = _init_v2_vault(tmp_path / "vault")
    uid_a = generate_node_unique_id()
    uid_b = generate_node_unique_id()

    # Granular encryption per (owner_scope, field_type)
    tok_node_a = store.encrypt("secret-a", owner_scope=f"node:{uid_a}", field_type="node.password")
    tok_eng = store.encrypt("sk-eng-123", owner_scope="global:ai", field_type="ai.engineer.api_key")
    tok_okta = store.encrypt("oidc-secret", owner_scope="sso:okta", field_type="sso.secret")

    assert store.decrypt(tok_node_a, owner_scope=f"node:{uid_a}", field_type="node.password") == "secret-a"
    assert store.decrypt(tok_eng, owner_scope="global:ai", field_type="ai.engineer.api_key") == "sk-eng-123"
    assert store.decrypt(tok_okta, owner_scope="sso:okta", field_type="sso.secret") == "oidc-secret"

    # Cross-owner / cross-field / cross-provider AAD swap rejections
    with pytest.raises(AADOwnerMismatchError):
        store.decrypt(tok_node_a, owner_scope=f"node:{uid_b}", field_type="node.password")
    with pytest.raises(AADOwnerMismatchError):
        store.decrypt(tok_node_a, owner_scope=f"node:{uid_a}", field_type="node.fallback")
    with pytest.raises(AADOwnerMismatchError):
        store.decrypt(tok_eng, owner_scope="global:ai", field_type="ai.architect.api_key")
    with pytest.raises(AADOwnerMismatchError):
        store.decrypt(tok_okta, owner_scope="sso:azure", field_type="sso.secret")

    # Internal canary pair forbidden externally
    with pytest.raises(AADOwnerMismatchError):
        validate_client_aad_pair("global:keybag", "canary")
    with pytest.raises(AADOwnerMismatchError):
        store.encrypt("x", owner_scope="global:keybag", field_type="canary")

    # Foreign kid rejected as SecretKeyMismatchError
    parsed = parse_enc_v2_header(tok_node_a)
    forged_kid = f"enc:v2:deadbeef00112233:{parsed['nonce_b64'] if 'nonce_b64' in parsed else tok_node_a.split(':')[3]}:{tok_node_a.split(':')[4]}:{tok_node_a.split(':')[5]}"
    with pytest.raises(SecretKeyMismatchError):
        store.decrypt(forged_kid, owner_scope=f"node:{uid_a}", field_type="node.password")

    # O(N) legacy RSA literal decoder handles escapes without ast.literal_eval
    raw = b"abc\x00\xff'\n\t\\done\101"
    assert decode_legacy_rsa_bytes_literal(repr(raw)) == raw
    with pytest.raises(ValueError):
        decode_legacy_rsa_bytes_literal("b'unterminated")
    with pytest.raises(ValueError):
        decode_legacy_rsa_bytes_literal("not-a-bytes-literal")


def test_scoped_secret_str_across_profile_jumphost_ai_and_masking(tmp_path):
    cfg, store, _ = _init_v2_vault(tmp_path / "chain_vault")
    uid_target = generate_node_unique_id()
    uid_jump = generate_node_unique_id()

    enc_prof = store.encrypt("prof-pass", owner_scope="profile:bastion_prof", field_type="node.password")
    enc_fb_prof = store.encrypt("fb-pass", owner_scope="profile:fb_prof", field_type="node.password")
    enc_eng = store.encrypt("eng-secret-xyz", owner_scope="global:ai", field_type="ai.engineer.api_key")
    enc_arch = store.encrypt("arch-secret-xyz", owner_scope="global:ai", field_type="ai.architect.api_key")

    def _setup(c):
        c.profiles["bastion_prof"] = {"host": "", "protocol": "ssh", "port": "", "user": "jumpu", "password": enc_prof, "options": "", "logs": "", "tags": "", "jumphost": "", "fallback": ""}
        c.profiles["fb_prof"] = {"host": "", "protocol": "ssh", "port": "", "user": "fbu", "password": enc_fb_prof, "options": "", "logs": "", "tags": "", "jumphost": "", "fallback": ""}
        c._connections_add_unlocked(id="jump1", host="10.1.0.1", user="jumpu", password="@bastion_prof", protocol="ssh", unique_id=uid_jump)
        c._connections_add_unlocked(
            id="srv1",
            host="10.2.0.2",
            user="appu",
            password=store.encrypt("target-pass", owner_scope=f"node:{uid_target}", field_type="node.password"),
            jumphost="jump1",
            fallback="@fb_prof",
            protocol="ssh",
            unique_id=uid_target,
        )
        c.config["ai"] = {
            "engineer_api_key": enc_eng,
            "architect_auth": {"api_key": enc_arch, "provider": "anthropic"},
        }

    cfg.transactional_update(_setup)

    extracted = cfg.getitem("srv1", extract=True)
    n = node("srv1", **extracted, config=cfg)
    assert n.unique_id == uid_target
    # Local decryptor decrypts both target node, fallback @profile, and jumphost @profile via provenance
    cands, hop_pws, _ = n._resolve_runtime_credentials(allow_fallback=True, unattended=True)
    assert [c.password for c in cands] == ["target-pass", "fb-pass"]
    assert hop_pws == [["prof-pass"]]

    # Legacy RSA ciphertext fails closed when v2 is active
    with pytest.raises(LegacyCiphertextRejectedError):
        n._passtx(["b'legacy-rsa-blob'"])

    # AI JIT decryption preserves encrypted config.config["ai"] untouched in RAM
    ai_agent = ai(cfg)
    assert ai_agent.engineer_key == "eng-secret-xyz"
    assert ai_agent.architect_auth["api_key"] == "arch-secret-xyz"
    assert cfg.config["ai"]["engineer_api_key"] == enc_eng
    assert cfg.config["ai"]["architect_auth"]["api_key"] == enc_arch

    pb = PlaybookBuilderAgent(cfg)
    assert pb.key == "eng-secret-xyz"
    assert cfg.config["ai"]["engineer_api_key"] == enc_eng

    # Masking hides enc:v2 tokens while preserving non-secret unique_id
    masked = mask_cli_display_data({"unique_id": uid_target, "password": enc_prof, "ai": cfg.config["ai"]})
    assert masked["unique_id"] == uid_target
    assert masked["password"] == "********"
    assert masked["ai"]["engineer_api_key"] == "********"
    assert masked["ai"]["architect_auth"]["api_key"] == "********"
    assert mask_node_secrets({"unique_id": uid_target, "password": enc_prof}) == {"unique_id": uid_target, "password": "***"}

    # Fallback provenance & load_validated_snapshot preservation
    fb_res = resolve_fallback_entries("@fb_prof", cfg.profiles)
    assert getattr(fb_res[0]["password"], "owner_scope", "") == "profile:fb_prof"
    snap = configfile.load_validated_snapshot(cfg.file)
    assert snap._is_v2_security_active() is True
    assert snap.getitem("srv1", extract=False)["unique_id"] == uid_target


def test_c1_uid_to_coord_index_coherence_across_delete_rollback_folder_reload_replace(tmp_path):
    cfg, _store, _ = _init_v2_vault(tmp_path / "c1_vault")
    svc = NodeService(cfg, enforce_context=False)

    uid1 = generate_node_unique_id()
    cfg.transactional_update(lambda c: c._folder_add_unlocked(folder="f1"))
    svc.add_node("n1", {"host": "10.0.0.1", "unique_id": uid1, "password": "pw1"})

    # 1. move_node del+add preserving unique_id and moving back to original coordinate
    svc.move_node("n1", "n1@f1", copy=False)
    assert cfg.connections["f1"]["n1"]["unique_id"] == uid1
    assert cfg._get_coherent_uid_index_unlocked()[uid1] == ("f1", "", "n1")
    svc.move_node("n1@f1", "n1", copy=False)
    assert cfg._get_coherent_uid_index_unlocked()[uid1] == ("", "", "n1")

    # 2. transactional_update exception after adding node rolls back index cleanly
    uid_fail = generate_node_unique_id()

    def _failing_tx(c):
        c._connections_add_unlocked(id="n_fail", host="10.0.0.99", unique_id=uid_fail)
        raise RuntimeError("boom mid-tx")

    with pytest.raises(RuntimeError, match="boom mid-tx"):
        cfg.transactional_update(_failing_tx)
    assert "n_fail" not in cfg.connections
    assert uid_fail not in cfg._get_coherent_uid_index_unlocked()
    # Reusing uid_fail now succeeds without false duplicate!
    svc.add_node("n_fail", {"host": "10.0.0.99", "unique_id": uid_fail})

    # 3. _folder_del_unlocked purges child unique_ids
    uid_child = generate_node_unique_id()
    svc.add_node("child1@f1", {"host": "10.0.0.2", "unique_id": uid_child})
    cfg.transactional_update(lambda c: c._folder_del_unlocked(folder="f1"))
    assert uid_child not in cfg._get_coherent_uid_index_unlocked()
    svc.add_node("child1", {"host": "10.0.0.2", "unique_id": uid_child})

    # 4. Out-of-band SHA-256 disk reload and full_replace rebuild index cleanly
    ext_doc = yaml.safe_load((tmp_path / "c1_vault" / "config.yaml").read_text())
    uid_ext = generate_node_unique_id()
    ext_doc["connections"]["ext_node"] = {
        "host": "10.0.0.77", "options": "", "logs": "", "password": "",
        "port": "", "protocol": "ssh", "user": "", "tags": "", "jumphost": "", "fallback": "",
        "type": "connection", "unique_id": uid_ext,
    }
    (tmp_path / "c1_vault" / "config.yaml").write_text(yaml.safe_dump(ext_doc, sort_keys=False))
    uid_after = generate_node_unique_id()
    svc.add_node("after_ext", {"host": "10.0.0.78", "unique_id": uid_after})
    assert cfg._get_coherent_uid_index_unlocked()[uid_ext] == ("", "", "ext_node")

    uid_rep = generate_node_unique_id()
    svc.full_replace(
        {"rep1": {"host": "10.0.0.80", "options": "", "logs": "", "password": "", "port": "", "protocol": "ssh", "user": "", "tags": "", "jumphost": "", "fallback": "", "type": "connection", "unique_id": uid_rep}},
        deepcopy(cfg.profiles),
    )
    assert list(cfg._get_coherent_uid_index_unlocked().keys()) == [uid_rep]


def test_c2_bare_object_new_clone_fail_closed_on_v2_and_safe_on_v1(tmp_path):
    raw_cls = getattr(configfile, "cls", configfile)
    # v2 vault bare clone MUST raise KeybagIntegrityError
    cfg_v2, _, _ = _init_v2_vault(tmp_path / "c2_v2")
    bare_v2 = raw_cls.__new__(raw_cls)
    bare_v2.file = None
    bare_v2.defaultdir = cfg_v2.defaultdir
    bare_v2.config = deepcopy(cfg_v2.config)
    bare_v2.connections = deepcopy(cfg_v2.connections)
    bare_v2.profiles = deepcopy(cfg_v2.profiles)

    with pytest.raises(KeybagIntegrityError):
        bare_v2._is_v2_security_active()

    # Bare clone with min_security_version=1 but enc:v2 token still fails closed
    bare_tok = raw_cls.__new__(raw_cls)
    bare_tok.file = None
    bare_tok.defaultdir = ""
    bare_tok.config = {"min_security_version": 1}
    bare_tok.connections = {"n1": {"type": "connection", "password": "enc:v2:abcd1234:aa:bb:cc"}}
    bare_tok.profiles = {}
    with pytest.raises(KeybagIntegrityError):
        bare_tok._is_v2_security_active()

    # Pure v1 bare clone returns False cleanly
    bare_v1 = raw_cls.__new__(raw_cls)
    bare_v1.file = None
    bare_v1.defaultdir = str(tmp_path / "empty_v1_dir")
    bare_v1.config = {"case": False, "idletime": 30}
    bare_v1.connections = {"n1": {"type": "connection", "host": "1.1.1.1"}}
    bare_v1.profiles = {}
    assert bare_v1._is_v2_security_active() is False


def test_c3_two_phase_lock_free_prompts_and_concurrent_revision_abort(tmp_path):
    fake_kr = _FakeKeyring()
    kek_dir = tmp_path / "k8s_kek"
    kek_dir.mkdir(mode=0o700)
    (kek_dir / "kek.key").write_text("01" * 32)
    os.chmod(kek_dir / "kek.key", 0o600)

    cfg, store, _ = _init_v2_vault(tmp_path / "c3_vault", unlock=False)

    def _assert_locks_free():
        # Verify _mutation_lock and VaultFileLock registry have 0 active locks during prompt/KDF
        lock_key = os.path.realpath(store.config_dir)
        assert lock_key not in _VAULT_LOCK_REGISTRY or _VAULT_LOCK_REGISTRY[lock_key].owner_tid is None
        with VaultFileLock(store.config_dir, non_blocking=True):
            pass

    def _pw_spy(_prompt: str) -> str:
        _assert_locks_free()
        return _TEST_PW

    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr):
        res_kr = store.enroll_keyring(config_obj=cfg, interactive=True, passphrase_provider=_pw_spy)
        assert res_kr["revision"] == 2

    store.lock()
    res_k8s = store.enroll_k8s(str(kek_dir), config_obj=cfg, interactive=True, passphrase_provider=_pw_spy)
    assert res_k8s["revision"] == 3

    store.lock()
    res_pw = store.change_passphrase(
        config_obj=cfg,
        interactive=True,
        passphrase_provider=_pw_spy,
        new_passphrase_provider=lambda: (_assert_locks_free() or "BrandNewPassphrase2026!"),
        kdf_params=_FAST_KDF,
    )
    assert res_pw["revision"] == 4

    store.lock()
    res_rec = store.rotate_recovery(
        config_obj=cfg,
        interactive=True,
        passphrase_provider=lambda _p: (_assert_locks_free() or "BrandNewPassphrase2026!"),
        confirm_provider=lambda rk: (_assert_locks_free() or rk),
        kdf_params=_FAST_KDF,
    )
    assert res_rec["recovery_key"]

    # Concurrent revision bump between Phase 1 and Phase 2 aborts cleanly with 0 writes
    store.lock()
    kb_path = cfg.defaultdir + "/keybag.json"

    def _bump_keybag_on_prompt(_p: str) -> str:
        with open(kb_path) as fp:
            doc = json.load(fp)
        doc["revision"] += 1
        with open(kb_path, "w") as fp:
            json.dump(doc, fp)
        return "BrandNewPassphrase2026!"

    # First let Phase 1 unlock with current revision, then bump during Phase 2?
    # Re-create prompt spy that bumps keybag right after unlock returns VMK (via confirm_provider!)
    def _bump_during_confirm(rk: str) -> str:
        with open(kb_path) as fp:
            doc = json.load(fp)
        doc["revision"] += 1
        with open(kb_path, "w") as fp:
            json.dump(doc, fp)
        return rk

    with open(kb_path, "rb") as fp:
        before_bytes = fp.read()
    # Unlock first cleanly so Phase 1 holds stamp N, then confirm bumps disk to N+1
    store.unlock_with_passphrase("BrandNewPassphrase2026!", cache_session=False)
    pre_snap = store.read_keybag_public_header()
    with pytest.raises(InvalidConfigurationError, match="changed concurrently"):
        store.rotate_recovery(
            config_obj=cfg,
            interactive=True,
            confirm_provider=_bump_during_confirm,
            kdf_params=_FAST_KDF,
        )
    with open(kb_path) as fp:
        assert json.load(fp)["revision"] == pre_snap["revision"] + 1
    assert len(before_bytes) > 0


def test_enroll_keyring_rollback_and_k8s_live_rotation_and_vault_lock(tmp_path):
    fake_kr = _FakeKeyring()
    cfg, store, bundle = _init_v2_vault(tmp_path / "rb_vault")
    pub_id = bundle["keyset_public_id"]

    # 1. Rollback with no prior keyring slot: deletes newly written /r2
    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr),
        patch.object(store, "_commit_updated_keybag_locked", side_effect=OSError("disk full")),
        pytest.raises(OSError, match="disk full"),
    ):
        store.enroll_keyring(config_obj=cfg, interactive=False)
    assert not any(acc.endswith("/r2") for _, acc in fake_kr.data)

    # 2. Succeed enrolling /r2, then fail enrolling /r3 -> /r2 remains intact!
    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr):
        r2 = store.enroll_keyring(config_obj=cfg, interactive=False)
        assert r2["account"].endswith(f"/{pub_id}/r2")
        with (
            patch.object(store, "_commit_updated_keybag_locked", side_effect=OSError("disk full 2")),
            pytest.raises(OSError, match="disk full 2"),
        ):
            store.enroll_keyring(config_obj=cfg, interactive=False)
        assert (TokenStore.KEYRING_SERVICE_NAME if hasattr(TokenStore, "KEYRING_SERVICE_NAME") else "connpy", r2["account"]) in fake_kr.data
        assert not any(acc.endswith("/r3") for _, acc in fake_kr.data)

    # 3. K8s kek.key -> kek.prev.key live rotation recovery
    kek_dir = tmp_path / "rot_k8s"
    kek_dir.mkdir(mode=0o700)
    old_kek = "aa" * 32
    new_kek = "bb" * 32
    (kek_dir / "kek.key").write_text(old_kek)
    os.chmod(kek_dir / "kek.key", 0o600)
    store.enroll_k8s(str(kek_dir), config_obj=cfg, interactive=False)
    store.lock()
    assert store.ensure_unlocked(interactive=False) is True

    # Rotate KEK on disk: old moved to kek.prev.key, new written to kek.key with different mtime/content
    (kek_dir / "kek.prev.key").write_text(old_kek)
    os.chmod(kek_dir / "kek.prev.key", 0o600)
    (kek_dir / "kek.key").write_text(new_kek)
    os.chmod(kek_dir / "kek.key", 0o600)
    st_cur = os.stat(kek_dir / "kek.key")
    os.utime(kek_dir / "kek.key", ns=(st_cur.st_atime_ns, st_cur.st_mtime_ns + 1_000_000_000))
    # Headless ensure_unlocked detects stat change and recovers via kek.prev.key
    assert store.ensure_unlocked(interactive=False) is True

    # 4. VaultFileLock refcount cleanup & non_blocking busy check across threads
    lock_key = os.path.realpath(store.config_dir)
    busy_errs: list[BaseException] = []
    entered = threading.Event()
    release = threading.Event()

    def _holder():
        with VaultFileLock(store.config_dir, timeout=1.0):
            entered.set()
            release.wait(timeout=2.0)

    t = threading.Thread(target=_holder)
    t.start()
    assert entered.wait(timeout=2.0)
    try:
        with VaultFileLock(store.config_dir, non_blocking=True):
            pass
    except VaultLockBusyError as exc:
        busy_errs.append(exc)
    finally:
        release.set()
        t.join(timeout=2.0)
    assert len(busy_errs) == 1
    assert lock_key not in _VAULT_LOCK_REGISTRY


def test_rec2_vault_keyset_drift_repair_and_rec6_reentrant_tx(tmp_path):
    cfg, _store, bundle = _init_v2_vault(tmp_path / "rec26_vault")
    app_mock = MagicMock()
    app_mock.config = cfg
    app_mock.services = MagicMock(mode="local")
    sec_handler = SecurityHandler(app_mock)

    ks_path = tmp_path / "rec26_vault" / VAULT_KEYSET_FILENAME
    ks_path.unlink()
    st_res = sec_handler.status()
    assert st_res["vault_keyset_repaired"] is True
    assert st_res["vault_keyset_consistent"] is True
    assert ks_path.read_text().strip() == bundle["keyset_public_id"]

    # Corrupt .vault.keyset -> verify repairs it cleanly
    ks_path.write_text("0" * 32 + "\n")
    ver_res = sec_handler.verify(interactive=False)
    assert ver_res["vault_keyset_repaired"] is True
    assert ks_path.read_text().strip() == bundle["keyset_public_id"]

    # Rec 6: Nested transactional_update preserves _tx_v2_active_val until outer exit
    observed = []

    def _outer(c):
        observed.append(("outer_enter", c._tx_v2_active_depth, c._is_v2_security_active()))

        def _inner(c2):
            observed.append(("inner", c2._tx_v2_active_depth, c2._is_v2_security_active()))

        c.transactional_update(_inner)
        observed.append(("outer_after_inner", c._tx_v2_active_depth, c._tx_v2_active_val))

    cfg.transactional_update(_outer)
    assert observed == [
        ("outer_enter", 1, True),
        ("inner", 2, True),
        ("outer_after_inner", 1, True),
    ]
    assert cfg._tx_v2_active_depth == 0
    assert cfg._tx_v2_active_val is None
    assert parse_unlock_ttl("24h") == DEFAULT_UNLOCK_TTL_SECONDS


def test_mask_cli_display_data_fail_closed_ai_auth_dicts():
    """Counterexample (a): engineer_auth/architect_auth dicts mask arbitrary secrets fail-closed while preserving refs/empty/bools."""
    payload = {
        "ai": {
            "engineer_auth": {
                "aws_secret_access_key": "AKIA_ENGINEER_REAL_SECRET",
                "vertex_credentials": '{"type": "service_account", "private_key": "-----BEGIN PRIVATE KEY-----"}',
                "headers": {
                    "Authorization": "Bearer super-secret-eng-token",
                    "X-Env-Header": "$ENG_HDR_ENV",
                    "X-Prof-Header": "@eng-hdr-prof",
                    "Enabled": True,
                    "Empty": "",
                    "Null": None,
                },
                "enc_token": "enc:v2:1:kid01:iv01:tag01:ct01",
                "env_ref": "$ENGINEER_SECRET_ENV",
                "profile_ref": "@corp-engineer",
                "empty_str": "",
                "none_val": None,
                "use_adc": True,
                "skip_verify": False,
            },
            "architect_auth": {
                "aws_secret_access_key": "AKIA_ARCHITECT_REAL_SECRET",
                "vertex_credentials": '{"private_key": "arch-priv-key"}',
                "headers": {
                    "Authorization": "enc:v2:1:kid02:iv02:tag02:ct02",
                    "X-Trace-Ref": "$ARCH_TRACE_ENV",
                },
                "custom_secret": "plain-arch-secret",
                "enabled": True,
                "empty_str": "",
                "none_val": None,
            },
        }
    }
    masked = mask_cli_display_data(payload)
    eng = masked["ai"]["engineer_auth"]
    assert eng["aws_secret_access_key"] == "********"
    assert eng["vertex_credentials"] == "********"
    assert eng["headers"]["Authorization"] == "********"
    assert eng["headers"]["X-Env-Header"] == "$ENG_HDR_ENV"
    assert eng["headers"]["X-Prof-Header"] == "@eng-hdr-prof"
    assert eng["headers"]["Enabled"] is True
    assert eng["headers"]["Empty"] == ""
    assert eng["headers"]["Null"] is None
    assert eng["enc_token"] == "********"
    assert eng["env_ref"] == "$ENGINEER_SECRET_ENV"
    assert eng["profile_ref"] == "@corp-engineer"
    assert eng["empty_str"] == ""
    assert eng["none_val"] is None
    assert eng["use_adc"] is True
    assert eng["skip_verify"] is False

    arch = masked["ai"]["architect_auth"]
    assert arch["aws_secret_access_key"] == "********"
    assert arch["vertex_credentials"] == "********"
    assert arch["headers"]["Authorization"] == "********"
    assert arch["headers"]["X-Trace-Ref"] == "$ARCH_TRACE_ENV"
    assert arch["custom_secret"] == "********"
    assert arch["enabled"] is True
    assert arch["empty_str"] == ""
    assert arch["none_val"] is None

    # Non-dict leaves obey the same fail-closed vs ref rules
    refs_preserved = mask_cli_display_data(
        {"engineer_auth": "$ENG_AUTH_ENV", "architect_auth": "@arch-prof"}
    )
    assert refs_preserved == {"engineer_auth": "$ENG_AUTH_ENV", "architect_auth": "@arch-prof"}
    assert mask_cli_display_data({"engineer_auth": "raw-scalar-secret"}) == {
        "engineer_auth": "********"
    }
    assert mask_cli_display_data({"engineer_auth": None, "architect_auth": ""}) == {
        "engineer_auth": None,
        "architect_auth": "",
    }


def test_profile_inherited_fallback_and_tags_fallback_resolve_runtime_credentials(tmp_path):
    """Counterexample (b): ProfileService.resolve_node_data + core.node resolve @profile-inherited enc:v2 fallback & tags['fallback']."""
    from connpy.secret_store import is_enc_v2_blob
    from connpy.services.profile_service import ProfileService

    cfg, store, _ = _init_v2_vault(tmp_path / "vault_fb_inherit")
    psvc = ProfileService(cfg)

    psvc.add_profile(
        "p_fb",
        {
            "user": "p1_user",
            "password": "p1-password",
            "fallback": [{"user": "fb1_user", "password": "fb1-password"}],
        },
    )
    tag_fb_ct = store.encrypt(
        "fb2-tag-password", owner_scope="profile:p_tag_fb", field_type="node.fallback"
    )
    psvc.add_profile(
        "p_tag_fb",
        {
            "user": "p2_user",
            "password": "p2-password",
            "tags": {"fallback": [{"user": "fb2_user", "password": tag_fb_ct}]},
        },
    )

    assert is_enc_v2_blob(cfg.profiles["p_fb"]["fallback"][0]["password"])
    assert is_enc_v2_blob(cfg.profiles["p_tag_fb"]["tags"]["fallback"][0]["password"])

    nsvc = NodeService(cfg)
    nsvc.add_node("r1", {"host": "10.0.1.1", "user": "@p_fb", "protocol": "ssh"})
    nsvc.add_node("r2", {"host": "10.0.1.2", "user": "@p_tag_fb", "protocol": "ssh"})
    nsvc.add_node(
        "r3",
        {
            "host": "10.0.1.3",
            "user": "u3",
            "password": "p3-password",
            "protocol": "ssh",
            "tags": {"fallback": [{"user": "own_fb", "password": "own-tag-fb-password"}]},
        },
    )

    cfg_reloaded = configfile(conf=cfg.file)
    cfg_reloaded.secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)
    psvc_reloaded = ProfileService(cfg_reloaded)

    prof_direct = psvc_reloaded.get_profile("p_fb", resolve=True)
    assert getattr(prof_direct["fallback"][0]["password"], "owner_scope", "") == "profile:p_fb"
    prof_tag = psvc_reloaded.get_profile("p_tag_fb", resolve=True)
    assert getattr(prof_tag["tags"]["fallback"][0]["password"], "owner_scope", "") == "profile:p_tag_fb"

    for nid, expected_fb_pw in (
        ("r1", "fb1-password"),
        ("r2", "fb2-tag-password"),
        ("r3", "own-tag-fb-password"),
    ):
        raw_entry = deepcopy(cfg_reloaded.connections[nid])
        resolved = psvc_reloaded.resolve_node_data(raw_entry)
        rt_node = node(
            unique=nid,
            host=resolved["host"],
            port=resolved.get("port", ""),
            protocol=resolved.get("protocol", "ssh"),
            user=resolved.get("user", ""),
            password=resolved.get("password", ""),
            options=resolved.get("options", ""),
            logs=resolved.get("logs", ""),
            tags=resolved.get("tags", ""),
            jumphost=resolved.get("jumphost", ""),
            fallback=resolved.get("fallback"),
            unique_id=resolved.get("unique_id", ""),
            config=cfg_reloaded,
        )
        cands, _, _ = rt_node._resolve_runtime_credentials(allow_fallback=True, unattended=True)
        fb_cands = [c for c in cands if c.is_fallback]
        assert fb_cands and fb_cands[0].password == expected_fb_pw

    # Counterexample: mismatched AAD on inherited profile fallback must still raise AADOwnerMismatchError
    cfg_reloaded.profiles["p_fb"]["fallback"][0]["password"] = cfg_reloaded.secret_store.encrypt(
        "forged-owner-secret", owner_scope="profile:forged_other_profile", field_type="node.fallback"
    )
    resolved_bad = psvc_reloaded.resolve_node_data(
        deepcopy(cfg_reloaded.connections["r1"])
    )
    rt_bad = node(
        unique="r1",
        host=resolved_bad["host"],
        protocol="ssh",
        user=resolved_bad.get("user", ""),
        password=resolved_bad.get("password", ""),
        fallback=resolved_bad.get("fallback"),
        unique_id=resolved_bad.get("unique_id", ""),
        config=cfg_reloaded,
    )
    with pytest.raises(AADOwnerMismatchError):
        rt_bad._resolve_runtime_credentials(allow_fallback=True, unattended=True)


def test_bare_object_new_unlocked_add_methods_fail_closed_on_v2_and_pass_on_v1(tmp_path):
    """Counterexample (c): bare raw_cls.__new__(raw_cls) _connections_add_unlocked and _profiles_add_unlocked fail closed on v2."""
    from Crypto.PublicKey import RSA

    raw_cls = getattr(configfile, "cls", configfile)

    cfg_v2, _, _ = _init_v2_vault(tmp_path / "bare_v2")
    bare_v2 = raw_cls.__new__(raw_cls)
    bare_v2.file = None
    bare_v2.defaultdir = cfg_v2.defaultdir
    bare_v2.key = cfg_v2.key
    bare_v2.config = deepcopy(cfg_v2.config)
    bare_v2.connections = deepcopy(cfg_v2.connections)
    bare_v2.profiles = deepcopy(cfg_v2.profiles)
    assert "secret_store" not in bare_v2.__dict__

    with pytest.raises(KeybagIntegrityError):
        bare_v2._connections_add_unlocked(id="new_node", host="10.0.0.1", password="p")
    with pytest.raises(KeybagIntegrityError):
        bare_v2._profiles_add_unlocked(id="new_prof", user="u", password="p")
    assert "new_node" not in bare_v2.connections
    assert "new_prof" not in bare_v2.profiles

    v1_dir = tmp_path / "bare_v1"
    v1_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    osk_path = v1_dir / ".osk"
    osk_path.write_bytes(RSA.generate(2048).export_key("PEM"))
    os.chmod(osk_path, 0o600)
    cfg_v1 = configfile(conf=str(v1_dir / "config.yaml"))

    bare_v1 = raw_cls.__new__(raw_cls)
    bare_v1.file = None
    bare_v1.defaultdir = cfg_v1.defaultdir
    bare_v1.key = cfg_v1.key
    bare_v1.config = deepcopy(cfg_v1.config)
    bare_v1.connections = deepcopy(cfg_v1.connections)
    bare_v1.profiles = deepcopy(cfg_v1.profiles)
    assert "secret_store" not in bare_v1.__dict__

    bare_v1._connections_add_unlocked(id="v1_node", host="10.0.0.5", password="")
    bare_v1._profiles_add_unlocked(id="v1_prof", user="u", password="")
    assert "v1_node" in bare_v1.connections
    assert "v1_prof" in bare_v1.profiles


def test_decrypt_ai_secret_jit_negative_matrix(tmp_path):
    """Counterexample (e): _decrypt_ai_secret_jit enforces locked vault, cross-role AAD, and legacy RSA rejection."""
    from connpy.ai import _decrypt_ai_secret_jit
    from connpy.services.exceptions import KeybagLockedError

    cfg, store, _ = _init_v2_vault(tmp_path / "ai_jit_neg")
    eng_ct = store.encrypt(
        "sk-eng-secret", owner_scope="global:ai", field_type="ai.engineer.api_key"
    )
    arch_ct = store.encrypt(
        "sk-arch-secret", owner_scope="global:ai", field_type="ai.architect.api_key"
    )

    assert (
        _decrypt_ai_secret_jit(
            cfg, eng_ct, field_group="engineer", field_type="ai.engineer.api_key"
        )
        == "sk-eng-secret"
    )

    # Cross-role AAD swap must fail closed
    with pytest.raises(AADOwnerMismatchError):
        _decrypt_ai_secret_jit(
            cfg, eng_ct, field_group="architect", field_type="ai.architect.api_key"
        )
    with pytest.raises(AADOwnerMismatchError):
        _decrypt_ai_secret_jit(
            cfg, arch_ct, field_group="engineer", field_type="ai.engineer.api_key"
        )

    # Legacy RSA ciphertext string must be rejected when enc:v2 is active
    legacy_rsa_blob = repr(b"\xde\xad\xbe\xef" * 16)
    with pytest.raises(LegacyCiphertextRejectedError):
        _decrypt_ai_secret_jit(
            cfg, legacy_rsa_blob, field_group="engineer", field_type="ai.engineer.api_key"
        )

    # Locked vault must fail closed with KeybagLockedError
    store.lock()
    with pytest.raises(KeybagLockedError):
        _decrypt_ai_secret_jit(
            cfg, eng_ct, field_group="engineer", field_type="ai.engineer.api_key"
        )


def test_spec45_secret_store_ensure_unlocked_st_rdonly_skips_sidecar_merge_and_vault_lock(
    tmp_path,
):
    """SPEC-45: ensure_unlocked forces merge_sidecar=False on ST_RDONLY even with pending sidecar."""
    import errno
    from types import SimpleNamespace

    from connpy.secret_store import PORTABLE_KEYBAG_PENDING_FILENAME

    cfg, store, _bundle = _init_v2_vault(tmp_path / "rdonly_v2")
    uid = generate_node_unique_id()
    ct = store.encrypt("pw-rdonly-123", owner_scope=f"node:{uid}", field_type="node.password")

    kek_dir = tmp_path / "rdonly_kek"
    kek_dir.mkdir(mode=0o700)
    (kek_dir / "kek.key").write_text("cc" * 32)
    os.chmod(kek_dir / "kek.key", 0o600)
    store.enroll_k8s(str(kek_dir), config_obj=cfg, interactive=False)

    portable_doc = store.export_portable_keybag()
    sidecar_path = tmp_path / "rdonly_v2" / PORTABLE_KEYBAG_PENDING_FILENAME
    sidecar_path.write_text(json.dumps(portable_doc, indent=2))
    os.chmod(sidecar_path, 0o600)
    sidecar_before = sidecar_path.read_text()

    store.lock()
    real_statvfs = os.statvfs
    ro_root = os.path.abspath(str(tmp_path / "rdonly_v2"))
    st_rdonly = getattr(os, "ST_RDONLY", 1)

    def _fake_statvfs(path):
        abs_p = os.path.abspath(str(path))
        if abs_p == ro_root or abs_p.startswith(ro_root + os.sep):
            return SimpleNamespace(f_flag=st_rdonly)
        return real_statvfs(path)

    with (
        patch("os.statvfs", side_effect=_fake_statvfs),
        patch.object(
            VaultFileLock,
            "__enter__",
            side_effect=OSError(errno.EROFS, "Read-only file system"),
        ),
    ):
        assert store.ensure_unlocked(interactive=False, merge_sidecar=True) is True
        assert store.decrypt(ct, owner_scope=f"node:{uid}", field_type="node.password") == "pw-rdonly-123"

    assert sidecar_path.read_text() == sidecar_before
