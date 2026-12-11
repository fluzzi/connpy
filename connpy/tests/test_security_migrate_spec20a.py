"""SPEC-20A crash-journaled migration matrix (Rec 1), recovery, repair-ids & retire-legacy tests."""

from __future__ import annotations

import datetime
import hashlib
import os
from functools import lru_cache
from unittest.mock import MagicMock, patch

import pytest
import yaml

from connpy.auth_token_store import TokenStore
from connpy.cli.security_handler import SecurityHandler
from connpy.configfile import configfile
from connpy.mcp_core.proposals import ProposalStatus, ProposalStore
from connpy.secret_store import (
    KEYBAG_FILENAME,
    MIGRATE_JOURNAL_FILENAME,
    VAULT_KEYSET_FILENAME,
    generate_node_unique_id,
    is_enc_v2_blob,
    parse_cli_bootstrap_args,
)
from connpy.services.exceptions import (
    InvalidConfigurationError,
    KeybagIntegrityError,
    KeybagLockedError,
    LegacyCiphertextRejectedError,
)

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


class _CrashInjectedError(RuntimeError):
    pass


@lru_cache(maxsize=1)
def _shared_test_rsa_pem() -> bytes:
    from Crypto.PublicKey import RSA

    return RSA.generate(2048).export_key("PEM")


def _make_v1_vault(tmp_dir, *, with_secrets: bool = True, bad_profile: bool = False) -> configfile:
    tmp_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    cfg_path = tmp_dir / "config.yaml"
    osk_path = tmp_dir / ".osk"
    if not osk_path.exists():
        osk_path.write_bytes(_shared_test_rsa_pem())
        os.chmod(osk_path, 0o600)
    cfg = configfile(conf=str(cfg_path))
    if with_secrets:
        pw_enc = cfg.encrypt("node-v1-secret")
        prof_enc = cfg.encrypt("prof-v1-secret")
        fb_enc = cfg.encrypt("fb-v1-secret")
        eng_enc = cfg.encrypt("eng-v1-key")
        sso_enc = cfg.encrypt("sso-v1-secret")

        def _seed(c):
            c.profiles["p_v1"] = {
                "host": "10.0.0.10",
                "protocol": "ssh",
                "port": "",
                "user": "u_p",
                "password": prof_enc,
                "options": "",
                "logs": "",
                "tags": "",
                "jumphost": "",
                "fallback": fb_enc,
            }
            if bad_profile:
                c.profiles["bad profile!"] = {"host": "10.0.0.99", "protocol": "ssh", "password": ""}
            c._connections_add_unlocked(
                id="r1",
                host="10.1.1.1",
                user="u1",
                password=f"compose:{pw_enc}+'-sfx'",
                protocol="ssh",
                fallback="@p_v1",
            )
            c.config["ai"] = {"engineer_api_key": eng_enc}
            c.config["sso"] = {"providers": {"okta": {"username_claim": "sub", "secret": sso_enc}}}

        cfg.transactional_update(_seed)
    return cfg


def _make_handler(cfg: configfile) -> SecurityHandler:
    app_mock = MagicMock()
    app_mock.config = cfg
    app_mock.services = MagicMock(mode="local")
    return SecurityHandler(app_mock)


def test_rec1_full_migrate_crash_window_matrix_resume_and_rollback(tmp_path):
    # Test EVERY crash boundary:
    # (a) keyring_written (staging + s_keyring written) -> --rollback cleans s_keyring & libkeyutils
    # (b) keybag_replaced -> --resume completes cleanly while locked
    # (c) vault_keyset_synced (before config.yaml replace) -> normal boot gives journal error (NOT LegacyCiphertextRejectedError), --resume succeeds
    # (d) config_replaced (AFTER config.yaml v2 on disk, journal + cache remain) -> BOTH --resume and --rollback!

    # Boundary (a): crash after keyring_written -> --rollback
    d_a = tmp_path / "crash_a"
    cfg_a = _make_v1_vault(d_a)
    src_cfg_sha_a = hashlib.sha256((d_a / "config.yaml").read_bytes()).hexdigest()
    fake_kr_a = _FakeKeyring()
    h_a = _make_handler(cfg_a)

    def _boom_a(stage: str):
        if stage == "keyring_written":
            raise _CrashInjectedError("crash after s_keyring write")

    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr_a),
        patch("connpy.cli.security_handler.purge_session_caches") as purge_mock,
    ):
        with pytest.raises(_CrashInjectedError):
            h_a.migrate(
                passphrase_provider=lambda _p: _TEST_PW,
                confirm_passphrase_provider=lambda _p: _TEST_PW,
                kdf_params=_FAST_KDF,
                _on_phase_c_stage=_boom_a,
            )
        assert len(fake_kr_a.data) == 1
        assert (d_a / MIGRATE_JOURNAL_FILENAME).exists()

        # Normal startup MUST fail closed with interrupted migration message (NEVER LegacyCiphertextRejectedError)
        with pytest.raises(InvalidConfigurationError, match="--resume"):
            configfile(conf=str(d_a / "config.yaml"))

        # Rollback in recovery_mode restores v1, deletes journal/keybag/keyset, deletes s_keyring & purges libkeyutils
        rec_cfg_a = configfile(conf=str(d_a / "config.yaml"), recovery_mode=True)
        _make_handler(rec_cfg_a).migrate(rollback=True)
        assert purge_mock.called
        assert len(fake_kr_a.data) == 0
        assert not (d_a / MIGRATE_JOURNAL_FILENAME).exists()
        assert not (d_a / KEYBAG_FILENAME).exists()
        assert not (d_a / VAULT_KEYSET_FILENAME).exists()
        assert hashlib.sha256((d_a / "config.yaml").read_bytes()).hexdigest() == src_cfg_sha_a

    # Boundary (b) & (c): crash after keybag_replaced and after vault_keyset_synced -> --resume offline while locked
    for boundary in ("keybag_replaced", "vault_keyset_synced"):
        d_bc = tmp_path / f"crash_{boundary}"
        cfg_bc = _make_v1_vault(d_bc)
        fake_kr_bc = _FakeKeyring()

        def _boom_bc(stage: str, target=boundary):
            if stage == target:
                raise _CrashInjectedError(f"crash at {target}")

        with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr_bc):
            with pytest.raises(_CrashInjectedError):
                _make_handler(cfg_bc).migrate(
                    passphrase_provider=lambda _p: _TEST_PW,
                    confirm_passphrase_provider=lambda _p: _TEST_PW,
                    kdf_params=_FAST_KDF,
                    _on_phase_c_stage=_boom_bc,
                )

            with pytest.raises(InvalidConfigurationError, match="--resume") as boot_exc:
                configfile(conf=str(d_bc / "config.yaml"))
            assert not isinstance(boot_exc.value, LegacyCiphertextRejectedError)

            rec_bc = configfile(conf=str(d_bc / "config.yaml"), recovery_mode=True)
            # Even WITHOUT keyring backend available (vault locked offline), --resume in committing succeeds!
            with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None):
                _make_handler(rec_bc).migrate(resume=True)

            assert not (d_bc / MIGRATE_JOURNAL_FILENAME).exists()
            fresh = configfile(conf=str(d_bc / "config.yaml"))
            assert fresh._is_v2_security_active() is True
            fresh.secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)
            assert _make_handler(fresh).verify(interactive=False)["verified_envelopes"] >= 5

    # Boundary (d1) & (d2): crash AFTER config_replaced (v2 config.yaml already live on disk, journal + cache remain!)
    for mode in ("resume", "rollback"):
        d_d = tmp_path / f"crash_after_config_{mode}"
        cfg_d = _make_v1_vault(d_d)
        src_sha_d = hashlib.sha256((d_d / "config.yaml").read_bytes()).hexdigest()
        fake_kr_d = _FakeKeyring()

        def _boom_d(stage: str):
            if stage == "config_replaced":
                raise _CrashInjectedError("crash right after config.yaml os.replace")

        with (
            patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr_d),
            patch("connpy.cli.security_handler.purge_session_caches"),
        ):
            with pytest.raises(_CrashInjectedError):
                _make_handler(cfg_d).migrate(
                    passphrase_provider=lambda _p: _TEST_PW,
                    confirm_passphrase_provider=lambda _p: _TEST_PW,
                    kdf_params=_FAST_KDF,
                    _on_phase_c_stage=_boom_d,
                )
            assert (d_d / MIGRATE_JOURNAL_FILENAME).exists()
            assert (d_d / ".config.cache.json").exists()
            assert yaml.safe_load((d_d / "config.yaml").read_text())["config"]["min_security_version"] == 2

            rec_d = configfile(conf=str(d_d / "config.yaml"), recovery_mode=True)
            if mode == "resume":
                _make_handler(rec_d).migrate(resume=True)
                assert not (d_d / MIGRATE_JOURNAL_FILENAME).exists()
                assert not (d_d / ".config.cache.json").exists()
                live = configfile(conf=str(d_d / "config.yaml"))
                assert live._is_v2_security_active() is True
                live.secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)
                assert is_enc_v2_blob(live.profiles["p_v1"]["password"])
            else:
                _make_handler(rec_d).migrate(rollback=True)
                assert not (d_d / MIGRATE_JOURNAL_FILENAME).exists()
                assert not (d_d / KEYBAG_FILENAME).exists()
                assert len(fake_kr_d.data) == 0
                assert hashlib.sha256((d_d / "config.yaml").read_bytes()).hexdigest() == src_sha_d
                restored_cfg = configfile(conf=str(d_d / "config.yaml"))
                assert restored_cfg._is_v2_security_active() is False


def test_migrate_cas_invalid_profile_proposals_remnants_and_corrupt_keybag_lock(tmp_path):
    # 1. Invalid legacy profile name fails with actionable remediation
    d_badp = tmp_path / "bad_profile_vault"
    cfg_badp = _make_v1_vault(d_badp, bad_profile=True)
    with pytest.raises(InvalidConfigurationError, match="bad profile!"):
        _make_handler(cfg_badp).migrate(
            passphrase_provider=lambda _p: _TEST_PW,
            confirm_passphrase_provider=lambda _p: _TEST_PW,
            kdf_params=_FAST_KDF,
        )

    # 2. Pending MCP v1 proposals block migrate unless --reject-pending-proposals
    d_prop = tmp_path / "prop_vault"
    cfg_prop = _make_v1_vault(d_prop)
    pdir = d_prop / "mcp_proposals"
    pstore = ProposalStore(str(pdir), create_key=True)
    pstore.create_proposal(
        action="add_node",
        target="x1",
        before_inventory_hash=f"file:sha256:{'a' * 64}",
        before_osk_hash="h2",
        policy_hash="p1",
        semantic_policy_hash="sp1",
        enforce_context=False,
        mutation_fingerprint="fp_x1",
        mutation={"host": "10.0.0.1"},
        diff="+ x1",
    )
    assert pstore.count_pending_proposals() == 1

    with pytest.raises(InvalidConfigurationError, match="--reject-pending-proposals"):
        _make_handler(cfg_prop).migrate(
            passphrase_provider=lambda _p: _TEST_PW,
            confirm_passphrase_provider=lambda _p: _TEST_PW,
            kdf_params=_FAST_KDF,
        )

    # Stale pre-journal remnants are safely overwritten, and --reject-pending-proposals rejects pending items
    (d_prop / "config.yaml.v1.bak").write_text("stale remnant")
    (d_prop / ".osk.bak").write_text("stale osk remnant")
    os.chmod(d_prop / "config.yaml.v1.bak", 0o600)
    os.chmod(d_prop / ".osk.bak", 0o600)

    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None):
        _make_handler(cfg_prop).migrate(
            reject_pending_proposals=True,
            passphrase_provider=lambda _p: _TEST_PW,
            confirm_passphrase_provider=lambda _p: _TEST_PW,
            kdf_params=_FAST_KDF,
        )
    assert pstore.count_pending_proposals() == 0
    assert ProposalStore(str(pdir), create_key=False, read_only=True).list_proposals(status=ProposalStatus.REJECTED.value)["proposals"]

    # 3. Dual CAS mismatch on .osk between Phase A and Phase C aborts cleanly
    d_cas = tmp_path / "cas_vault"
    cfg_cas = _make_v1_vault(d_cas)

    def _tamper_osk_during_prompt(_p: str) -> str:
        with open(cfg_cas.key, "ab") as fp:
            fp.write(b"\n# concurrent edit\n")
        return _TEST_PW

    with pytest.raises(InvalidConfigurationError, match="Concurrent modification"):
        _make_handler(cfg_cas).migrate(
            passphrase_provider=_tamper_osk_during_prompt,
            confirm_passphrase_provider=lambda _p: _TEST_PW,
            kdf_params=_FAST_KDF,
        )
    assert not (d_cas / KEYBAG_FILENAME).exists()

    # 4. Corrupt keybag.json on v1 config blocks normal boot, but recovery `security lock` works cleanly
    d_cor = tmp_path / "corrupt_kb_v1"
    _make_v1_vault(d_cor, with_secrets=False)
    (d_cor / KEYBAG_FILENAME).write_text("{not valid json")
    os.chmod(d_cor / KEYBAG_FILENAME, 0o600)
    with pytest.raises(KeybagIntegrityError):
        configfile(conf=str(d_cor / "config.yaml"))

    cfg_path, rec_mode = parse_cli_bootstrap_args(["connpy", "--config-dir", str(d_cor), "security", "lock"])
    assert rec_mode is True
    assert cfg_path == str(d_cor / "config.yaml")
    cor_recovery_cfg = configfile(conf=cfg_path, recovery_mode=True)
    with patch("connpy.secret_store.purge_session_caches") as p_mock:
        assert _make_handler(cor_recovery_cfg).lock()["status"] == "locked"
        assert p_mock.called


def test_repair_ids_retire_legacy_negative_matrix_and_config_dir_downgrade_warning(tmp_path):
    # 1. retire-legacy negative tests + positive retirement
    d_ret = tmp_path / "retire_vault"
    cfg_ret = _make_v1_vault(d_ret)
    h_ret = _make_handler(cfg_ret)

    # Neg test 1: missing --yes on v2/v1
    with pytest.raises(InvalidConfigurationError, match="--yes"):
        h_ret.retire_legacy(yes=False)

    # Neg test 2: v1 vault (not migrated) cannot retire .osk
    with pytest.raises(InvalidConfigurationError, match="not active"):
        h_ret.retire_legacy(yes=True)
    assert (d_ret / ".osk").exists()

    # Migrate and then test Neg test 3: residual RSA ciphertext blocks retire-legacy --yes
    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None),
        patch("connpy.cli.security_handler.printer.warning") as warn_spy,
    ):
        res_mig = h_ret.migrate(
            passphrase_provider=lambda _p: _TEST_PW,
            confirm_passphrase_provider=lambda _p: _TEST_PW,
            kdf_params=_FAST_KDF,
        )
        assert res_mig["status"] == "migrated"
        assert any("Legacy v1 clients" in str(call) for call in warn_spy.call_args_list)

    cfg_ret.secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)
    cfg_ret.transactional_update(lambda c: c.connections["r1"].__setitem__("fallback", "b'legacy-leftover'"))
    with pytest.raises(LegacyCiphertextRejectedError):
        h_ret.retire_legacy(yes=True)
    assert (d_ret / ".osk").exists()

    # Remove residual RSA -> retire-legacy --yes succeeds and restart does NOT regenerate .osk!
    cfg_ret.transactional_update(lambda c: c.connections["r1"].__setitem__("fallback", ""))
    ret_out = h_ret.retire_legacy(yes=True)
    assert str(d_ret / ".osk") in ret_out["removed"]
    assert not (d_ret / ".osk").exists()
    reopened = configfile(conf=str(d_ret / "config.yaml"))
    assert not (d_ret / ".osk").exists()
    assert reopened._is_v2_security_active() is True

    # 2. repair-ids duplicate UIDs + locked --strip-secrets --yes requirement + unlocked re-key
    uid_dup = generate_node_unique_id()
    raw_doc = yaml.safe_load((d_ret / "config.yaml").read_text())
    reopened.secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)
    sec_tok = reopened.secret_store.encrypt("dup-pw", owner_scope=f"node:{uid_dup}", field_type="node.password")
    raw_doc["connections"]["dup_a"] = {
        "host": "10.2.2.1", "options": "", "logs": "", "password": sec_tok,
        "port": "", "protocol": "ssh", "user": "", "tags": "", "jumphost": "", "fallback": "",
        "type": "connection", "unique_id": uid_dup,
    }
    raw_doc["connections"]["dup_b"] = {
        "host": "10.2.2.2", "options": "", "logs": "", "password": sec_tok,
        "port": "", "protocol": "ssh", "user": "", "tags": "", "jumphost": "", "fallback": "",
        "type": "connection", "unique_id": uid_dup,
    }
    (d_ret / "config.yaml").write_text(yaml.safe_dump(raw_doc, sort_keys=False))

    # Normal startup rejects duplicate UIDs; recovery mode captures diagnostic list
    with pytest.raises((InvalidConfigurationError, ValueError)):
        configfile(conf=str(d_ret / "config.yaml"))
    diag_cfg = configfile(conf=str(d_ret / "config.yaml"), recovery_mode=True)
    assert len(diag_cfg._diagnostic_duplicate_uids) == 1
    assert diag_cfg._recovery_readonly is True

    # Locked duplicate without --strip-secrets fails closed; --strip-secrets without --yes fails
    diag_cfg.secret_store.lock()
    with pytest.raises(KeybagLockedError):
        _make_handler(diag_cfg).repair_ids()
    with pytest.raises(InvalidConfigurationError, match="--yes"):
        _make_handler(diag_cfg).repair_ids(strip_secrets=True, yes=False)

    # Unlocked repair-ids re-seals dup_b cleanly under new unique_id without losing secret!
    diag_cfg.secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)
    rep_res = _make_handler(diag_cfg).repair_ids()
    assert rep_res["reassigned_duplicates"] == 1
    reloaded_ok = configfile(conf=str(d_ret / "config.yaml"))
    new_b_uid = reloaded_ok.connections["dup_b"]["unique_id"]
    assert new_b_uid != uid_dup
    reloaded_ok.secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)
    assert reloaded_ok.secret_store.decrypt(
        reloaded_ok.connections["dup_b"]["password"],
        owner_scope=f"node:{new_b_uid}",
        field_type="node.password",
    ) == "dup-pw"
