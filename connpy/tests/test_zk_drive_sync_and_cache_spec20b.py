"""SPEC-20B TDD & counterexample suite: ZK Drive Sync, Step-3 idempotent --resume, 3-pass --rollback, leaf .sync.pending, coherence --abandon, read-only verify/status, SHA-256 cache."""

from __future__ import annotations

import datetime
import io
import json
import os
import threading
import time
import zipfile
from types import SimpleNamespace
from unittest.mock import MagicMock, call, patch

import pytest
import yaml
from Crypto.PublicKey import RSA

from connpy import completion as completion_mod
from connpy.auth_token_store import TokenStore
from connpy.cli.security_handler import SecurityHandler
from connpy.cli.sync_handler import SyncHandler
from connpy.configfile import _GuardedRLock, configfile
from connpy.connapp import connapp
from connpy.secret_store import (
    KEYBAG_FILENAME,
    KEYRING_SERVICE_NAME,
    PENDING_SYNC_FLUSH_TIMEOUT_SECONDS,
    PORTABLE_KEYBAG_PENDING_FILENAME,
    RESTORE_JOURNAL_FILENAME,
    SYNC_PENDING_FILENAME,
    SYNC_PENDING_LOCK_FILENAME,
    VAULT_KEYSET_FILENAME,
    SecretStore,
    SyncPendingLock,
    VaultFileLock,
    _read_pending_marker_raw,
    _read_pending_token_raw,
    _sync_pending_lock_held_tls,
    _write_pending_token_raw,
    delete_keyring_entry,
    generate_node_unique_id,
    parse_cli_bootstrap_args,
    read_restore_journal_strict,
    sha256_or_none,
    verify_live_vault_structural_coherence,
)
from connpy.services.exceptions import (
    ActiveKeyMismatchError,
    InvalidConfigurationError,
    KeybagIntegrityError,
    KeybagLockedError,
    LegacyCiphertextRejectedError,
    PlaintextSecretRejectedError,
    UnsupportedKeySlotError,
    VaultLockBusyError,
)
from connpy.services.sync_service import (
    PORTABLE_KEYBAG_FILENAME,
    SyncService,
    _validate_inventory_dict_secrets,
    abandon_restore_transaction,
    rollback_restore_transaction,
)

_UTC = datetime.timezone.utc  # noqa: UP017
_FAST_KDF = {"time_cost": 1, "memory_cost": 8192, "parallelism": 1}
_PW = "CorrectHorseBatteryStaple2026!"


class _CrashSim(BaseException):
    """Simulates mid-transaction SIGKILL without triggering regular Exception handlers."""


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


def _init_v2_vault(
    tmp_dir,
    *,
    passphrase: str = _PW,
    node_name: str = "router1",
    node_secret: str = "s3cr3t-v2",
    unlock: bool = True,
) -> tuple[configfile, SecretStore, dict]:
    cfg_dir = tmp_dir
    cfg_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    bundle = SecretStore.build_initial_migration_bundle(
        dir_hash16="0" * 16,
        passphrase=passphrase,
        kdf_params=_FAST_KDF,
        include_keyring_slot=False,
    )
    (cfg_dir / KEYBAG_FILENAME).write_text(
        json.dumps(bundle["keybag_dict"], indent=2), encoding="utf-8"
    )
    os.chmod(cfg_dir / KEYBAG_FILENAME, 0o600)
    (cfg_dir / VAULT_KEYSET_FILENAME).write_text(
        bundle["keyset_public_id"] + "\n", encoding="utf-8"
    )
    os.chmod(cfg_dir / VAULT_KEYSET_FILENAME, 0o600)

    uid = generate_node_unique_id()
    cfg_path = cfg_dir / "config.yaml"
    base_doc = {
        "config": {
            "case": False,
            "idletime": 30,
            "fzf": False,
            "sync": True,
            "sync_remote": False,
            "min_security_version": 2,
        },
        "connections": {
            node_name: {
                "host": "10.1.2.3",
                "type": "connection",
                "protocol": "ssh",
                "port": "",
                "user": "admin",
                "password": "",
                "options": "",
                "logs": "",
                "tags": "",
                "jumphost": "",
                "fallback": "",
                "unique_id": uid,
            }
        },
        "profiles": {
            "default": {
                "host": "",
                "protocol": "ssh",
                "port": "",
                "user": "",
                "password": "",
                "options": "",
                "logs": "",
                "tags": "",
                "jumphost": "",
                "fallback": "",
            }
        },
    }
    cfg_path.write_text(yaml.safe_dump(base_doc, sort_keys=False), encoding="utf-8")
    os.chmod(cfg_path, 0o600)

    cfg = configfile(conf=str(cfg_path))
    store = cfg.secret_store
    store.unlock_with_passphrase(passphrase, cache_session=False)
    ct = store.encrypt(node_secret, owner_scope=f"node:{uid}", field_type="node.password")
    cfg.connections[node_name]["password"] = ct
    cfg._saveconfig(cfg.file)
    if not unlock:
        store.lock(local_only=True)
    return cfg, store, bundle


def _make_zk_backup_zip(
    zip_path,
    *,
    portable_kb: dict,
    connections: dict,
    profiles: dict | None = None,
    config_sec: dict | None = None,
    extra_entries: dict[str, bytes] | None = None,
) -> None:
    doc = {
        "config": config_sec or {"case": False, "idletime": 30, "fzf": False, "sync": True, "min_security_version": 2},
        "connections": connections,
        "profiles": profiles or {"default": {"host": "", "protocol": "ssh", "port": "", "user": "", "password": "", "options": "", "logs": "", "tags": "", "jumphost": "", "fallback": ""}},
    }
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("config.yaml", yaml.safe_dump(doc, sort_keys=False))
        zf.writestr(PORTABLE_KEYBAG_FILENAME, json.dumps(portable_kb, indent=2))
        if extra_entries:
            for k, v in extra_entries.items():
                zf.writestr(k, v)


def _setup_crashing_branch3_restore(tmp_path, subname: str) -> tuple[configfile, SecretStore, str, _FakeKeyring, str]:
    """Prepare a local v2 vault (with keyring slot + legacy .osk + sidecar) and a distinct-keyset backup ZIP."""
    d_local = tmp_path / f"{subname}_local"
    cfg_l, store_l, _bundle_l = _init_v2_vault(d_local, passphrase=_PW, node_name="oldnode", unlock=True)
    fake_kr = _FakeKeyring()
    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr):
        enr = store_l.enroll_keyring(config_obj=cfg_l, interactive=False)
    old_pub = store_l.keyset_public_id
    old_kr_acc = store_l._keyring_account_for(old_pub, enr["revision"])
    assert (KEYRING_SERVICE_NAME, old_kr_acc) in fake_kr.data

    # Add a pending portable sidecar and legacy .osk pre-images so ALL 5 journaled artifacts exist!
    local_port = store_l.export_portable_keybag()
    (d_local / PORTABLE_KEYBAG_PENDING_FILENAME).write_text(json.dumps(local_port, indent=2))
    os.chmod(d_local / PORTABLE_KEYBAG_PENDING_FILENAME, 0o600)
    (d_local / ".osk").write_bytes(RSA.generate(1024).export_key("PEM"))
    os.chmod(d_local / ".osk", 0o600)

    # Distinct remote v2 vault for Branch 3 keyset replacement
    d_rem = tmp_path / f"{subname}_remote"
    cfg_r, store_r, _bundle_r = _init_v2_vault(d_rem, passphrase=_PW, node_name="newnode", node_secret="rem-pw", unlock=True)
    rem_port = store_r.export_portable_keybag()
    zip_path = str(tmp_path / f"{subname}.zip")
    _make_zk_backup_zip(
        zip_path,
        portable_kb=rem_port,
        connections=cfg_r.connections,
        profiles=cfg_r.profiles,
        config_sec=cfg_r.config,
    )
    return cfg_l, store_l, zip_path, fake_kr, old_kr_acc


# ---------------------------------------------------------------------------
# Crit 1: Step-3 ("post_commit_cleanup") SIGKILL --resume idempotency matrix
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "crash_point",
    [
        "after_keyring_and_session_purge",
        "after_unlink_bak_config",
        "after_unlink_bak_keybag",
        "after_unlink_bak_keyset",
        "after_unlink_bak_pending_sidecar",
        "after_unlink_bak_osk",
        "before_journal_unlink",
    ],
)
def test_crit1_step3_post_commit_cleanup_7point_crash_resume_matrix(tmp_path, crash_point):
    """Crit 1: Crashing at any Step-3 point leaves journal=post_commit_cleanup; --resume converges cleanly."""
    cfg_l, _store_l, zip_path, fake_kr, old_kr_acc = _setup_crashing_branch3_restore(
        tmp_path, f"crit1_{crash_point}"
    )
    sync_svc = SyncService(cfg_l)

    def _boom(stage: str) -> None:
        if stage == crash_point:
            raise _CrashSim(stage)

    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr),
        pytest.raises(_CrashSim),
    ):
        sync_svc.perform_restore(
            zip_path,
            force_rekey=True,
            passphrase=_PW,
            interactive=False,
            step3_hook=_boom,
        )

    journal_path = os.path.join(cfg_l.defaultdir, RESTORE_JOURNAL_FILENAME)
    assert os.path.lexists(journal_path)
    jdoc = read_restore_journal_strict(journal_path, config_dir=cfg_l.defaultdir, for_rollback=False)
    assert jdoc["state"] == "post_commit_cleanup"
    # Even if --rollback is attempted now, it must fail closed!
    with pytest.raises(InvalidConfigurationError):
        read_restore_journal_strict(journal_path, config_dir=cfg_l.defaultdir, for_rollback=True)

    # Boot fresh configfile in recovery_mode and resume cleanly without needing any .pre_restore.bak
    rec_cfg = configfile(conf=cfg_l.file, recovery_mode=True)
    app_ns = SimpleNamespace(config=rec_cfg, services=SimpleNamespace(mode="local"))
    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr):
        res = SecurityHandler(app_ns).restore_recover(resume=True)

    assert res["status"] == "resumed"
    assert not os.path.lexists(journal_path)
    assert not os.path.lexists(os.path.join(cfg_l.defaultdir, ".osk"))
    for fname in ("config.yaml", KEYBAG_FILENAME, VAULT_KEYSET_FILENAME, PORTABLE_KEYBAG_PENDING_FILENAME, ".osk"):
        assert not os.path.lexists(os.path.join(cfg_l.defaultdir, f"{fname}.pre_restore.bak"))
        assert not os.path.lexists(os.path.join(cfg_l.defaultdir, f".{fname}.staged"))

    assert (KEYRING_SERVICE_NAME, old_kr_acc) not in fake_kr.data
    assert delete_keyring_entry(old_kr_acc) is False

    # Normal startup succeeds and decrypts restored secret with new keyset!
    fresh_cfg = configfile(conf=cfg_l.file)
    assert "newnode" in fresh_cfg.connections
    assert fresh_cfg.secret_store.unlock_with_passphrase(_PW, cache_session=False) is True
    uid = fresh_cfg.connections["newnode"]["unique_id"]
    assert (
        fresh_cfg.secret_store.decrypt(
            fresh_cfg.connections["newnode"]["password"],
            owner_scope=f"node:{uid}",
            field_type="node.password",
        )
        == "rem-pw"
    )


# ---------------------------------------------------------------------------
# Crit 2 & Rec 1, 2, 5, 6, 10: .sync.pending terminal/healing, lock & drain
# ---------------------------------------------------------------------------


def test_crit2_malformed_and_symlink_pending_anti_loop_heal_and_clear(tmp_path):
    """Crit 2: Corrupt/symlink .sync.pending -> 0 startup uploads over 3 boots, healed by --once, cleared by --clear-pending."""
    cfg, _store, _bundle = _init_v2_vault(tmp_path / "crit2_heal")
    pending_path = os.path.join(cfg.defaultdir, SYNC_PENDING_FILENAME)

    for variant in ("corrupt_json", "symlink"):
        if os.path.lexists(pending_path):
            os.unlink(pending_path)
        if variant == "corrupt_json":
            with open(pending_path, "w", encoding="utf-8") as fp:
                fp.write("{bad-json")
            os.chmod(pending_path, 0o600)
        else:
            os.symlink("/etc/passwd", pending_path)

        with SyncPendingLock(cfg.defaultdir, timeout=1.0):
            assert _read_pending_token_raw(cfg.defaultdir) == "present_malformed"

        # 3 consecutive CLI startups trigger ZERO Drive uploads and emit warning
        upload_calls = 0
        for _ in range(3):
            app = connapp(cfg, recovery_mode=False)
            app.services.sync.check_login_status = lambda: True

            def _spy_upload(*args, **kwargs):
                nonlocal upload_calls
                upload_calls += 1
                return True

            app.services.sync.compress_and_upload = _spy_upload
            app.start(["sync", "status"])
        assert upload_calls == 0

    # connpy sync --once heals "present_malformed" symlink/corrupt marker in Phase A & clears in Phase B
    if os.path.lexists(pending_path):
        os.unlink(pending_path)
    with open(pending_path, "w", encoding="utf-8") as fp:
        fp.write("NOT-HEX-MARKER")
    os.chmod(pending_path, 0o600)
    sync_svc = SyncService(cfg)
    sync_svc.check_login_status = lambda: True
    sync_svc.list_backups = list
    sync_svc.upload_file = lambda _zp, _ts: True
    sh_app = SimpleNamespace(config=cfg, services=SimpleNamespace(mode="local", sync=sync_svc))
    SyncHandler(sh_app).once(SimpleNamespace())
    assert not os.path.lexists(pending_path)

    # Re-create symlinked and corrupt markers and test --clear-pending & sync 0-arg error
    os.symlink("/etc/passwd", pending_path)
    app_cli = connapp(cfg, recovery_mode=False)
    app_cli.services.sync.check_login_status = lambda: False
    app_cli.start(["sync", "--clear-pending"])
    assert not os.path.lexists(pending_path)

    with open(pending_path, "w", encoding="utf-8") as fp:
        fp.write("{corrupt")
    app_cli.start(["sync", "status", "--clear-pending"])
    assert not os.path.lexists(pending_path)

    with pytest.raises(SystemExit):
        app_cli.start(["sync"])


@pytest.mark.parametrize(
    "perm_exc",
    [
        ActiveKeyMismatchError("remote active_kid mismatch"),
        LegacyCiphertextRejectedError("v1 token rejected"),
        UnsupportedKeySlotError("unknown slot pq-experimental"),
    ],
)
def test_crit2_permanent_sync_errors_write_zero_pending_and_remote_notice(tmp_path, perm_exc):
    """Crit 2 + Rec 10: Permanent errors catch cleanly in worker, write 0 .sync.pending, and sync status warns about SPEC-22."""
    cfg, _store, _bundle = _init_v2_vault(tmp_path / f"perm_{type(perm_exc).__name__}")
    sync_svc = SyncService(cfg)
    sync_svc.check_login_status = lambda: True
    sync_svc._bg_sync_pending = True

    with patch.object(sync_svc, "compress_and_upload", side_effect=perm_exc):
        app_ns = SimpleNamespace(config=cfg, services=SimpleNamespace(mode="local", sync=sync_svc))
        t = sync_svc.perform_sync(app_ns, blocking=True)
        assert t is not None

    assert sync_svc._bg_sync_pending is False
    assert not os.path.lexists(os.path.join(cfg.defaultdir, SYNC_PENDING_FILENAME))

    # Rec 10: sync status in remote mode with sync_remote=True prints explicit SPEC-22 notice
    sync_svc.sync_remote = True
    warnings_seen: list[str] = []
    with patch("connpy.cli.sync_handler.printer.warning", side_effect=warnings_seen.append):
        sh = SyncHandler(
            SimpleNamespace(config=cfg, services=SimpleNamespace(mode="remote", sync=sync_svc))
        )
        sh.status(SimpleNamespace())
    assert any("SPEC-22" in w for w in warnings_seen)


def test_perform_sync_2s_immediate_retry_selectivity(tmp_path):
    """Counterexample (2): 2.0s immediate retry on VaultLockBusyError & 'Snapshot changed' only; 0 retries on KeybagLockedError."""
    cfg, _store, _bundle = _init_v2_vault(tmp_path / "retry_sel")
    sync_svc = SyncService(cfg)
    sync_svc.check_login_status = lambda: True
    app_ns = SimpleNamespace(config=cfg, services=SimpleNamespace(mode="local", sync=sync_svc))

    for transient_exc in (
        VaultLockBusyError("vault lock busy"),
        InvalidConfigurationError("Snapshot changed concurrently during sync"),
    ):
        sync_svc._bg_sync_pending = True
        sync_svc._clear_bg_warning_dedup()
        with (
            patch("connpy.services.sync_service.time.sleep") as sleep_mock,
            patch.object(
                sync_svc,
                "compress_and_upload",
                side_effect=[transient_exc, True],
            ) as upload_mock,
        ):
            t = sync_svc.perform_sync(app_ns, blocking=True)
            assert t is not None
        assert sleep_mock.call_args_list == [call(2.0)]
        assert upload_mock.call_count == 2
        assert sync_svc._bg_sync_pending is False
        assert _read_pending_marker_raw(cfg.defaultdir) == (None, None)

    # KeybagLockedError must NOT retry or sleep; immediately writes retryable .sync.pending marker
    with (
        patch("connpy.services.sync_service.time.sleep") as sleep_locked,
        patch.object(
            sync_svc,
            "compress_and_upload",
            side_effect=KeybagLockedError("keybag locked"),
        ) as upload_locked,
    ):
        t_locked = sync_svc.perform_sync(app_ns, blocking=True)
        assert t_locked is not None
    assert sleep_locked.call_count == 0
    assert upload_locked.call_count == 1
    assert sync_svc._bg_sync_pending is True
    tok, obj = _read_pending_marker_raw(cfg.defaultdir)
    assert isinstance(tok, str) and len(tok) == 32
    assert isinstance(obj, dict) and obj.get("retryable") is True
    assert obj.get("reason") == "KeybagLockedError"


def test_rec1_rec2_rec6_durable_save_ordering_phase_b_tolerance_and_leaf_guard(tmp_path):
    """Rec 1, Rec 2, Rec 6: config.yaml durably saved BEFORE pending marker; Phase B lock timeout non-fatal; SyncPendingLock guards."""
    cfg, _store, _bundle = _init_v2_vault(tmp_path / "rec126")
    order_log: list[str] = []

    orig_atomic = cfg._atomic_write_text_unlocked
    sync_svc = SyncService(cfg)
    sync_svc.check_login_status = lambda: False
    orig_write_marker = sync_svc._write_sync_pending_marker

    def _spy_atomic(target_path, *args, **kwargs):
        res = orig_atomic(target_path, *args, **kwargs)
        if os.path.abspath(target_path) == os.path.abspath(cfg.file):
            order_log.append("config_saved_durable")
        return res

    def _spy_marker(*args, **kwargs):
        order_log.append("marker_written")
        assert "config_saved_durable" in order_log
        return orig_write_marker(*args, **kwargs)

    cfg._atomic_write_text_unlocked = _spy_atomic
    sync_svc._write_sync_pending_marker = _spy_marker

    # Simulate auto_sync_hook via _saveconfig post-hook
    cfg._saveconfig.register_post_hook(lambda *_a, **_kw: sync_svc.perform_sync(None))
    cfg.connections["router1"]["host"] = "10.9.9.9"
    cfg._saveconfig(cfg.file)
    assert order_log == ["config_saved_durable", "marker_written"]

    # Rec 6: Runtime leaf-lock guard raises RuntimeError if VaultFileLock or _mutation_lock taken under SyncPendingLock
    with SyncPendingLock(cfg.defaultdir, timeout=1.0):
        with pytest.raises(RuntimeError, match="SyncPendingLock"), VaultFileLock(cfg.defaultdir):
            pass
        with pytest.raises(RuntimeError, match="SyncPendingLock"), cfg._mutation_lock:
            pass
    assert int(getattr(_sync_pending_lock_held_tls, "depth", 0)) == 0

    # Rec 2: Phase B lock timeout / OSError is strictly non-fatal and returns True without re-upload
    pending_tok = "a" * 32
    with SyncPendingLock(cfg.defaultdir, timeout=1.0):
        _write_pending_token_raw(cfg.defaultdir, pending_tok, reason="test", retryable=True)

    sync_svc2 = SyncService(cfg)
    sync_svc2.list_backups = list
    upload_count = 0

    def _up_once(*_a, **_kw):
        nonlocal upload_count
        upload_count += 1
        return True

    sync_svc2.upload_file = _up_once

    real_lock_cls = SyncPendingLock
    enter_calls = 0

    class _PhaseBFailLock:
        def __init__(self, *a, **kw):
            self._inner = real_lock_cls(*a, **kw)

        def __enter__(self):
            nonlocal enter_calls
            enter_calls += 1
            if enter_calls >= 2:
                raise VaultLockBusyError("Simulated Phase B contention")
            return self._inner.__enter__()

        def __exit__(self, *a):
            return self._inner.__exit__(*a)

    with patch("connpy.services.sync_service.SyncPendingLock", _PhaseBFailLock):
        assert sync_svc2.compress_and_upload(background=False) is True
    assert upload_count == 1
    with SyncPendingLock(cfg.defaultdir, timeout=1.0):
        assert _read_pending_token_raw(cfg.defaultdir) == pending_tok

    # Deterministic compare-vs-unlink race: newer tok_2 survives if written while upload was in flight
    tok_2 = "b" * 32

    def _upload_and_rotate_marker(*_a, **_kw):
        with real_lock_cls(cfg.defaultdir, timeout=1.0):
            _write_pending_token_raw(cfg.defaultdir, tok_2, reason="concurrent", retryable=True)
        return True

    sync_svc2.upload_file = _upload_and_rotate_marker
    assert sync_svc2.compress_and_upload(background=False) is True
    with real_lock_cls(cfg.defaultdir, timeout=1.0):
        assert _read_pending_token_raw(cfg.defaultdir) == tok_2

    # Rec 2: Symlink .sync.pending.lock raises KeybagIntegrityError immediately; max_reopen=1 retries once then fails closed
    lock_path = os.path.join(cfg.defaultdir, SYNC_PENDING_LOCK_FILENAME)
    if os.path.lexists(lock_path):
        os.unlink(lock_path)
    os.symlink("/etc/passwd", lock_path)
    with pytest.raises(KeybagIntegrityError), real_lock_cls(cfg.defaultdir, timeout=1.0):
        pass
    os.unlink(lock_path)

    real_lstat = os.lstat
    lstat_hits = 0

    def _lstat_mismatch_once(p, *a, **kw):
        nonlocal lstat_hits
        st = real_lstat(p, *a, **kw)
        if os.path.abspath(p) == os.path.abspath(lock_path):
            lstat_hits += 1
            # First try mismatches once; second try succeeds -> max_reopen=1 passes
            if lstat_hits == 1:
                lst = list(st)
                lst[1] = st.st_ino + 99999
                return os.stat_result(lst)
        return st

    with patch("connpy.secret_store.os.lstat", side_effect=_lstat_mismatch_once), real_lock_cls(cfg.defaultdir, max_reopen=1):
        pass

    def _lstat_always_mismatch(p, *a, **kw):
        st = real_lstat(p, *a, **kw)
        if os.path.abspath(p) == os.path.abspath(lock_path):
            lst = list(st)
            lst[1] = st.st_ino + 88888
            return os.stat_result(lst)
        return st

    with (
        patch("connpy.secret_store.os.lstat", side_effect=_lstat_always_mismatch),
        pytest.raises(KeybagIntegrityError),
        real_lock_cls(cfg.defaultdir, max_reopen=1),
    ):
        pass


def test_rec5_bounded_daemon_flush_zero_locks_on_timeout_and_remote_force_rekey(tmp_path):
    """Rec 5: Hung HTTP inside flush_pending_sync_best_effort leaves 0 held locks; remote --force-rekey fails closed."""
    cfg, _store, _bundle = _init_v2_vault(tmp_path / "rec5_flush")
    sync_svc = SyncService(cfg)
    assert PENDING_SYNC_FLUSH_TIMEOUT_SECONDS == 5.0
    sync_svc.check_login_status = lambda: True
    sync_svc.list_backups = list
    with SyncPendingLock(cfg.defaultdir, timeout=1.0):
        _write_pending_token_raw(cfg.defaultdir, "c" * 32, reason="retry", retryable=True)

    gate = threading.Event()

    def _hung_upload(*_a, **_kw):
        gate.wait(timeout=3.0)
        return False

    sync_svc.upload_file = _hung_upload
    t0 = time.monotonic()
    res = sync_svc.flush_pending_sync_best_effort(timeout_seconds=0.2, non_interactive=True)
    elapsed = time.monotonic() - t0
    assert res is False
    assert elapsed < 1.5
    # CRITICAL: Timed-out daemon thread holds ZERO file/thread locks!
    with VaultFileLock(cfg.defaultdir, non_blocking=True), SyncPendingLock(cfg.defaultdir, non_blocking=True):
        pass
    gate.set()

    # Remote --force-rekey fails closed with 0 Drive/disk mutations
    fake_app = SimpleNamespace(config=cfg, services=SimpleNamespace(mode="remote", sync=sync_svc))
    sync_svc.list_backups = MagicMock(side_effect=AssertionError("must not query Drive"))
    with pytest.raises(InvalidConfigurationError, match="--force-rekey"):
        SyncHandler(fake_app).restore(SimpleNamespace(id=None, force_rekey=True))


# ---------------------------------------------------------------------------
# Rec 3 & Rec 4: 4-part --abandon --yes coherence, orphan rename, read-only verify/status
# ---------------------------------------------------------------------------


def test_rec3_rec4_abandon_coherence_orphan_rename_and_readonly_status_verify(tmp_path):
    """Rec 3 + Rec 4: --abandon rejects mixed config/keybag, renames orphans on coherent vault, verify/status skip _loadconfig."""
    cfg, _store, zip_path, fake_kr, _ = _setup_crashing_branch3_restore(tmp_path, "rec34")
    # Create coherent v2 vault with a corrupt .restore.journal.json and orphan .bak/.staged files
    journal_path = os.path.join(cfg.defaultdir, RESTORE_JOURNAL_FILENAME)
    bak_cfg = os.path.join(cfg.defaultdir, "config.yaml.pre_restore.bak")
    staged_kb = os.path.join(cfg.defaultdir, f".{KEYBAG_FILENAME}.staged")
    with open(bak_cfg, "w", encoding="utf-8") as fp:
        fp.write("orphan-bak")
    os.chmod(bak_cfg, 0o600)
    with open(staged_kb, "w", encoding="utf-8") as fp:
        fp.write("orphan-staged")
    os.chmod(staged_kb, 0o600)

    # Inject corrupt JSON in .restore.journal.json
    with open(journal_path, "w", encoding="utf-8") as fp:
        fp.write("{corrupt-journal-bytes")
    os.chmod(journal_path, 0o600)

    # Rec 4: parse_cli_bootstrap_args puts status, verify, restore-recover & sync --restore into recovery_mode=True
    assert parse_cli_bootstrap_args(["connpy", "--config-dir", cfg.defaultdir, "security", "status"])[1] is True
    assert parse_cli_bootstrap_args(["connpy", "--config-dir", cfg.defaultdir, "security", "verify"])[1] is True
    assert parse_cli_bootstrap_args(["connpy", "--config-dir", cfg.defaultdir, "sync", "--restore"])[1] is True

    # Rec 4: Drift .vault.keyset temporarily and assert BOTH security status and security verify
    # never call _loadconfig, _assert_no_active_journals_locked, or overwrite .vault.keyset when corrupt journal exists!
    ks_path = os.path.join(cfg.defaultdir, VAULT_KEYSET_FILENAME)
    with open(ks_path, encoding="utf-8") as fp:
        orig_ks = fp.read()
    with open(ks_path, "w", encoding="utf-8") as fp:
        fp.write("drifted_pub_id\n")

    with (
        patch.object(configfile, "_loadconfig", side_effect=AssertionError("must not call _loadconfig")),
        patch("connpy.cli.security_handler._assert_no_active_journals_locked", side_effect=AssertionError("must not gate")),
    ):
        cfg_ro = configfile(conf=cfg.file, recovery_mode=True)
        sec_h = SecurityHandler(SimpleNamespace(config=cfg_ro, services=SimpleNamespace(mode="local")))
        st = sec_h.status()
        assert st["restore_journal_present"] is True
        assert st["vault_keyset_repaired"] is False
        with open(ks_path, encoding="utf-8") as fp:
            assert fp.read() == "drifted_pub_id\n"
        # Unlock read-only without sidecar merge & check verify cleanly
        cfg_ro.secret_store.unlock_with_passphrase(_PW, cache_session=False, merge_sidecar=False)
        vr = sec_h.verify(interactive=False)
        assert vr["vault_keyset_repaired"] is False
        with open(ks_path, encoding="utf-8") as fp:
            assert fp.read() == "drifted_pub_id\n"

    # Restore matching .vault.keyset, then break config.yaml enc:v2 kid -> --abandon --yes MUST REFUSE!
    with open(ks_path, "w", encoding="utf-8") as fp:
        fp.write(orig_ks)
    with open(cfg.file, encoding="utf-8") as fp:
        raw_yaml = fp.read()
    broken_yaml = raw_yaml.replace(cfg.secret_store.active_kid, "deadbeefkid9999", 1)
    with open(cfg.file, "w", encoding="utf-8") as fp:
        fp.write(broken_yaml)
    rec_cfg = configfile(conf=cfg.file, recovery_mode=True)
    with pytest.raises(KeybagIntegrityError):
        abandon_restore_transaction(rec_cfg, yes=True)
    assert os.path.lexists(journal_path)

    # Restore coherent config.yaml -> --abandon --yes succeeds, renames orphans to *.abandoned.<ts>, subsequent sync --restore works!
    with open(cfg.file, "w", encoding="utf-8") as fp:
        fp.write(raw_yaml)
    rec_cfg2 = configfile(conf=cfg.file, recovery_mode=True)
    ab_res = abandon_restore_transaction(rec_cfg2, yes=True)
    assert ab_res["status"] == "abandoned"
    assert not os.path.lexists(journal_path)
    assert not os.path.lexists(bak_cfg)
    assert not os.path.lexists(staged_kb)
    ab_files = [n for n in os.listdir(cfg.defaultdir) if ".abandoned." in n]
    assert len(ab_files) >= 2

    # Subsequent perform_restore must succeed with 0 O_EXCL staging collisions!
    fresh_cfg = configfile(conf=cfg.file)
    fresh_sync = SyncService(fresh_cfg)
    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr):
        assert fresh_sync.perform_restore(zip_path, force_rekey=True, passphrase=_PW, interactive=False) is True
    assert "newnode" in configfile(conf=cfg.file).connections


# ---------------------------------------------------------------------------
# 3-pass --rollback matrix + Universal journal gate + Post-unlink reload
# ---------------------------------------------------------------------------


def test_3pass_rollback_matrix_and_post_unlink_reload_and_universal_gate(tmp_path):
    """3-pass --rollback handles Step-1 & Pass-2 crashes; journal gate blocks all mutators; post-unlink reload never recreates journal."""
    cfg_l, store_l, zip_path, fake_kr, _ = _setup_crashing_branch3_restore(tmp_path, "rb3p")
    pre_cfg_sha = sha256_or_none(cfg_l.file)
    pre_kb_sha = sha256_or_none(cfg_l.secret_store.keybag_path)
    sync_svc = SyncService(cfg_l)

    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr),
        pytest.raises(_CrashSim),
    ):
        sync_svc.perform_restore(
            zip_path,
            force_rekey=True,
            passphrase=_PW,
            interactive=False,
            step2_hook=lambda st: (_ for _ in ()).throw(_CrashSim(st)) if st == "after_commit_keybag" else None,
        )

    # Universal journal gate refuses mutators while .restore.journal.json exists
    with pytest.raises(InvalidConfigurationError):
        configfile(conf=cfg_l.file)
    with pytest.raises(InvalidConfigurationError):
        configfile.load_validated_snapshot(cfg_l.file)
    with pytest.raises(InvalidConfigurationError):
        cfg_l._saveconfig_unlocked(cfg_l.file)
    with pytest.raises(InvalidConfigurationError):
        cfg_l.refresh_cache()
    with pytest.raises(InvalidConfigurationError):
        cfg_l._ensure_in_memory_fresh_unlocked()
    with pytest.raises(InvalidConfigurationError):
        store_l.unlock_with_passphrase(_PW, cache_session=False)
    with pytest.raises(InvalidConfigurationError):
        store_l.change_passphrase("AnotherPassphrase99!", interactive=False)
    with pytest.raises(InvalidConfigurationError):
        sync_svc.compress_and_upload()

    # Rollback crashing mid Pass 2 right after unlinking 2nd .bak -> second --rollback converges via already_restored
    rec_cfg = configfile(conf=cfg_l.file, recovery_mode=True)
    with pytest.raises(_CrashSim):
        rollback_restore_transaction(
            rec_cfg,
            step1_hook=lambda st: (_ for _ in ()).throw(_CrashSim(st)) if st == "pass2_after_unlink_bak_keybag" else None,
        )
    assert rollback_restore_transaction(rec_cfg)["status"] == "rolled_back"
    assert not os.path.lexists(os.path.join(cfg_l.defaultdir, RESTORE_JOURNAL_FILENAME))
    assert sha256_or_none(cfg_l.file) == pre_cfg_sha
    assert sha256_or_none(cfg_l.secret_store.keybag_path) == pre_kb_sha

    # Post-unlink reload failure NEVER recreates journal and marks _in_memory_stale = True
    cfg_reload_err, _, _ = _init_v2_vault(tmp_path / "post_unlink_reload", node_name="pre_n")
    with patch.object(cfg_reload_err, "_ensure_in_memory_fresh_unlocked", side_effect=RuntimeError("boom")):
        from connpy.services.sync_service import _reload_after_journal_unlink
        assert _reload_after_journal_unlink(cfg_reload_err) is False
    assert cfg_reload_err._in_memory_stale is True
    assert not os.path.lexists(os.path.join(cfg_reload_err.defaultdir, RESTORE_JOURNAL_FILENAME))


@pytest.mark.parametrize(
    "rb_crash",
    [
        "pass2_after_unlink_bak_config",
        "pass2_after_unlink_bak_keybag",
        "pass2_after_unlink_bak_keyset",
        "pass2_after_unlink_bak_pending_sidecar",
        "pass2_after_unlink_bak_osk",
        "before_journal_unlink",
    ],
)
def test_pass2_pass3_rollback_6point_crash_matrix(tmp_path, rb_crash):
    """Counterexample (3): All 6 Pass-2/Pass-3 rollback crash points converge on retry with pre-images intact."""
    cfg_l, _store_l, zip_path, fake_kr, _ = _setup_crashing_branch3_restore(tmp_path, f"rb6_{rb_crash}")
    pre_hashes = {
        fname: sha256_or_none(os.path.join(cfg_l.defaultdir, fname))
        for fname in (
            "config.yaml",
            KEYBAG_FILENAME,
            VAULT_KEYSET_FILENAME,
            PORTABLE_KEYBAG_PENDING_FILENAME,
            ".osk",
        )
    }
    sync_svc = SyncService(cfg_l)

    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr),
        pytest.raises(_CrashSim),
    ):
        sync_svc.perform_restore(
            zip_path,
            force_rekey=True,
            passphrase=_PW,
            interactive=False,
            step2_hook=lambda st: (_ for _ in ()).throw(_CrashSim(st)) if st == "after_commit_keybag" else None,
        )

    rec_cfg = configfile(conf=cfg_l.file, recovery_mode=True)
    with pytest.raises(_CrashSim):
        rollback_restore_transaction(
            rec_cfg,
            step1_hook=lambda st: (_ for _ in ()).throw(_CrashSim(st)) if st == rb_crash else None,
        )
    assert rollback_restore_transaction(rec_cfg)["status"] == "rolled_back"
    assert not os.path.lexists(os.path.join(cfg_l.defaultdir, RESTORE_JOURNAL_FILENAME))
    for fname, pre_sha in pre_hashes.items():
        assert sha256_or_none(os.path.join(cfg_l.defaultdir, fname)) == pre_sha
        assert not os.path.lexists(os.path.join(cfg_l.defaultdir, f"{fname}.pre_restore.bak"))
        assert not os.path.lexists(os.path.join(cfg_l.defaultdir, f".{fname}.staged"))


def test_step1b_oserror_rollback_and_pre_journal_sigkill_orphan_abandon(tmp_path):
    """Counterexamples (1a) & (1b): Step-1b OSError unlinks created artifacts; _CrashSim orphans are healed via --abandon --yes."""
    # (1a) In-process OSError during Step-1b rolls back created .bak/.staged and leaves live files intact
    cfg_a, _store_a, zip_a, fake_kr_a, _ = _setup_crashing_branch3_restore(tmp_path, "step1b_oserr")
    live_bytes_before: dict[str, bytes] = {}
    for fname in ("config.yaml", KEYBAG_FILENAME, VAULT_KEYSET_FILENAME):
        with open(os.path.join(cfg_a.defaultdir, fname), "rb") as fp:
            live_bytes_before[fname] = fp.read()
    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr_a),
        pytest.raises(OSError, match="simulated ENOSPC"),
    ):
        SyncService(cfg_a).perform_restore(
            zip_a,
            force_rekey=True,
            passphrase=_PW,
            interactive=False,
            step1_hook=lambda st: (_ for _ in ()).throw(OSError("simulated ENOSPC"))
            if st == "after_stage_keybag"
            else None,
        )
    for fname, before_raw in live_bytes_before.items():
        with open(os.path.join(cfg_a.defaultdir, fname), "rb") as fp:
            assert fp.read() == before_raw
    leftover_step1 = [
        name
        for name in os.listdir(cfg_a.defaultdir)
        if name.endswith((".pre_restore.bak", ".staged")) or name == RESTORE_JOURNAL_FILENAME
    ]
    assert leftover_step1 == []

    # (1b) _CrashSim(BaseException) at Step-1b leaves unjournaled orphans; retry fails closed; --abandon --yes heals
    cfg_b, _store_b, zip_b, fake_kr_b, _ = _setup_crashing_branch3_restore(tmp_path, "step1b_sigkill")
    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr_b),
        pytest.raises(_CrashSim),
    ):
        SyncService(cfg_b).perform_restore(
            zip_b,
            force_rekey=True,
            passphrase=_PW,
            interactive=False,
            step1_hook=lambda st: (_ for _ in ()).throw(_CrashSim(st)) if st == "after_stage_config" else None,
        )
    bak_cfg = os.path.join(cfg_b.defaultdir, "config.yaml.pre_restore.bak")
    staged_cfg = os.path.join(cfg_b.defaultdir, ".config.yaml.staged")
    assert os.path.lexists(bak_cfg)
    assert os.path.lexists(staged_cfg)
    assert not os.path.lexists(os.path.join(cfg_b.defaultdir, RESTORE_JOURNAL_FILENAME))

    # Subsequent perform_restore fails closed with actionable restore-recover / --abandon --yes message & preserves orphans
    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr_b),
        pytest.raises(InvalidConfigurationError) as exc_orphan,
    ):
        SyncService(cfg_b).perform_restore(
            zip_b,
            force_rekey=True,
            passphrase=_PW,
            interactive=False,
        )
    assert "restore-recover" in str(exc_orphan.value)
    assert "--abandon --yes" in str(exc_orphan.value)
    assert os.path.lexists(bak_cfg)
    assert os.path.lexists(staged_cfg)

    # abandon_restore_transaction(yes=True) validates coherence & quarantines orphans to *.abandoned.<ts>
    ab_res = abandon_restore_transaction(cfg_b, yes=True)
    assert ab_res["status"] == "abandoned"
    assert ab_res["coherence"]["v2_active"] is True
    assert not os.path.lexists(bak_cfg)
    assert not os.path.lexists(staged_cfg)
    assert len([n for n in os.listdir(cfg_b.defaultdir) if ".abandoned." in n]) >= 2

    # Calling --abandon --yes again with neither journal nor orphans raises KeybagIntegrityError
    with pytest.raises(KeybagIntegrityError):
        abandon_restore_transaction(cfg_b, yes=True)

    # Clean retry succeeds
    fresh_b = configfile(conf=cfg_b.file)
    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr_b):
        assert SyncService(fresh_b).perform_restore(
            zip_b,
            force_rekey=True,
            passphrase=_PW,
            interactive=False,
        ) is True
    assert "newnode" in configfile(conf=cfg_b.file).connections


# ---------------------------------------------------------------------------
# Rec 7: 1000+-node SHA-256 .config.cache.json & zero-unlink fallback
# ---------------------------------------------------------------------------


def test_rec7_completion_cache_sha256_1000_nodes_and_zero_unlink(tmp_path, monkeypatch):
    """Rec 7: 1050-node .config.cache.json verifies SHA-256 fast; mismatches & legacy v1 fall back read-only with 0 os.unlink."""
    cfg_dir = tmp_path / "perf1000"
    cfg_dir.mkdir(mode=0o700)
    (cfg_dir / ".osk").write_bytes(RSA.generate(1024).export_key("PEM"))
    os.chmod(cfg_dir / ".osk", 0o600)

    conns = {
        f"node_{i:04d}": {
            "host": f"10.0.{i // 250}.{i % 250}",
            "type": "connection",
            "protocol": "ssh",
            "port": "",
            "user": "ops",
            "password": "",
            "options": "",
            "logs": "",
            "tags": "",
            "jumphost": "",
            "fallback": "",
        }
        for i in range(1050)
    }
    doc = {"config": {"case": False, "idletime": 30, "fzf": False, "marker": "from_yaml"}, "connections": conns, "profiles": {"default": {"host": "", "protocol": "ssh", "port": "", "user": "", "password": "", "options": "", "logs": "", "tags": "", "jumphost": ""}}}
    cfg_path = cfg_dir / "config.yaml"
    cfg_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    cfg = configfile(conf=str(cfg_path), key=str(cfg_dir / ".osk"))
    cfg._saveconfig(cfg.file)

    cache_obj = json.loads((cfg_dir / ".config.cache.json").read_text(encoding="utf-8"))
    assert cache_obj["schema_version"] == 2
    assert cache_obj["config_sha256"] == sha256_or_none(str(cfg_path))

    # Write a dummy core plugin with legacy _connpy_completion API to test completion.py path end-to-end
    plugin_path = cfg_dir / "legacy_comp.py"
    plugin_path.write_text(
        "def _connpy_completion(n, words, info):\n    return [str(info['config'].get('config', {}).get('marker', 'missing'))]\n",
        encoding="utf-8",
    )
    os.chmod(plugin_path, 0o600)

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(completion_mod, "_get_plugins", lambda _w, _d: {"myplug": str(plugin_path)})
    monkeypatch.setattr("connpy.auth_token_store.read_safe_folder_pointer", lambda *a, **kw: str(cfg_dir))

    def _run_completion_once() -> str:
        with (
            patch("connpy.completion.os.unlink", side_effect=AssertionError("must never unlink cache")),
            patch("connpy.completion.sys.argv", ["completion.py", "bash", "3", "connpy", "myplug", "sub", ""]),
        ):
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                completion_mod.main()
            return buf.getvalue().strip()

    t0 = time.monotonic()
    out_hit = _run_completion_once()
    dt = time.monotonic() - t0
    assert "from_yaml" in out_hit
    assert dt < 0.25  # fast path with 1050 nodes

    # Mismatched config_sha256 in cache -> falls back read-only to YAML without os.unlink
    cache_obj["config"]["marker"] = "stale_cache"
    cache_obj["config_sha256"] = "0" * 64
    (cfg_dir / ".config.cache.json").write_text(json.dumps(cache_obj), encoding="utf-8")
    os.chmod(cfg_dir / ".config.cache.json", 0o600)
    out_mismatch = _run_completion_once()
    assert "from_yaml" in out_mismatch
    assert os.path.lexists(cfg_dir / ".config.cache.json")

    # Mixed-version v1 cache (no schema_version) -> falls back read-only to YAML without os.unlink
    (cfg_dir / ".config.cache.json").write_text(
        json.dumps({"config": {"marker": "legacy_v1_stale"}, "connections": {}, "profiles": {}}),
        encoding="utf-8",
    )
    os.chmod(cfg_dir / ".config.cache.json", 0o600)
    out_legacy = _run_completion_once()
    assert "from_yaml" in out_legacy


# ---------------------------------------------------------------------------
# Post-Flight & Sign-Off Counterexamples (id=205 / id=206)
# ---------------------------------------------------------------------------


def test_loadconfig_concurrent_mutation_sha_and_recovery_skip_harden(tmp_path):
    """(b) Single-read _loadconfig prevents (sha(A), data_B) poisoning; refresh_cache refuses dirty RAM; recovery_mode skips chmod."""
    import hashlib

    cdir = tmp_path / "single_read"
    cdir.mkdir(mode=0o700)
    cfg_path = cdir / "config.yaml"
    doc_a = {
        "config": {"case": False, "idletime": 30, "fzf": False, "marker": "doc_A"},
        "connections": {},
        "profiles": {"default": {"host": "", "protocol": "ssh", "port": "", "user": "", "password": "", "options": "", "logs": "", "tags": "", "jumphost": "", "fallback": ""}},
    }
    doc_b = {
        "config": {"case": False, "idletime": 99, "fzf": False, "marker": "doc_B"},
        "connections": {},
        "profiles": {"default": {"host": "", "protocol": "ssh", "port": "", "user": "", "password": "", "options": "", "logs": "", "tags": "", "jumphost": "", "fallback": ""}},
    }
    raw_a = yaml.safe_dump(doc_a, sort_keys=False).encode("utf-8")
    raw_b = yaml.safe_dump(doc_b, sort_keys=False).encode("utf-8")
    sha_a = hashlib.sha256(raw_a).hexdigest()
    cfg_path.write_bytes(raw_a)
    os.chmod(cfg_path, 0o600)
    (cdir / ".osk").write_bytes(RSA.generate(1024).export_key("PEM"))
    os.chmod(cdir / ".osk", 0o600)

    orig_safe_load = yaml.safe_load
    injected = False

    def _interleave_on_parse(stream):
        nonlocal injected
        res = orig_safe_load(stream)
        if not injected and isinstance(stream, str) and "doc_A" in stream:
            injected = True
            tmp_b = cdir / "config.yaml.race.tmp"
            tmp_b.write_bytes(raw_b)
            os.chmod(tmp_b, 0o600)
            os.replace(tmp_b, cfg_path)
        return res

    with patch("connpy.configfile.yaml.safe_load", side_effect=_interleave_on_parse):
        cfg = configfile(conf=str(cfg_path), key=str(cdir / ".osk"))

    assert injected is True
    assert cfg.config["marker"] == "doc_A"
    assert cfg._loaded_config_sha256 == sha_a
    cache_obj = json.loads((cdir / ".config.cache.json").read_text(encoding="utf-8"))
    assert cache_obj["config_sha256"] == sha_a
    assert cache_obj["config"]["marker"] == "doc_A"

    # refresh_cache refuses writing mismatched .config.cache.json when RAM differs from disk
    cfg.config["marker"] = "dirty_ram_unsaved"
    assert cfg.refresh_cache() is False
    cache_after = json.loads((cdir / ".config.cache.json").read_text(encoding="utf-8"))
    assert cache_after["config_sha256"] == sha_a
    assert cache_after["config"]["marker"] == "doc_A"

    # recovery_mode=True skips _harden_existing_config_files_0600()
    os.chmod(cfg_path, 0o644)
    with patch.object(
        configfile,
        "_harden_existing_config_files_0600",
        side_effect=AssertionError("recovery_mode must not harden/chmod"),
    ):
        cfg_rec = configfile(conf=str(cfg_path), key=str(cdir / ".osk"), recovery_mode=True)
    assert (os.lstat(cfg_path).st_mode & 0o777) == 0o644
    assert cfg_rec._recovery_mode is True


def test_migrate_and_unlock_blocked_by_restore_journal_and_status_no_writes_and_sync_conflicts(tmp_path):
    """(c) migrate & unlock fail closed on .restore.journal.json (even without sidecar); status repair_keyset=False; --clear-pending conflicts."""
    # v1 vault with .restore.journal.json blocks SecurityHandler.migrate
    v1_dir = tmp_path / "v1_mig_block"
    v1_dir.mkdir(mode=0o700)
    v1_cfg_p = v1_dir / "config.yaml"
    v1_cfg_p.write_text(
        yaml.safe_dump(
            {
                "config": {"case": False, "idletime": 30, "fzf": False},
                "connections": {},
                "profiles": {"default": {"host": "", "protocol": "ssh", "port": "", "user": "", "password": "", "options": "", "logs": "", "tags": "", "jumphost": ""}},
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    os.chmod(v1_cfg_p, 0o600)
    (v1_dir / ".osk").write_bytes(RSA.generate(1024).export_key("PEM"))
    os.chmod(v1_dir / ".osk", 0o600)
    (v1_dir / RESTORE_JOURNAL_FILENAME).write_text("{}", encoding="utf-8")
    os.chmod(v1_dir / RESTORE_JOURNAL_FILENAME, 0o600)

    rec_v1 = configfile(conf=str(v1_cfg_p), key=str(v1_dir / ".osk"), recovery_mode=True)
    sec_v1 = SecurityHandler(SimpleNamespace(config=rec_v1, services=SimpleNamespace(mode="local")))
    with pytest.raises(InvalidConfigurationError, match="restore.journal"):
        sec_v1.migrate(
            passphrase_provider=lambda _: _PW,
            confirm_passphrase_provider=lambda _: _PW,
            confirm_recovery_provider=lambda _: "rk",
        )

    # v2 vault WITHOUT .keybag.portable.pending.json still blocks unlock_with_passphrase & unlock_with_recovery on .restore.journal.json
    cfg_v2, _, bundle_v2 = _init_v2_vault(tmp_path / "v2_unlock_block")
    rk = bundle_v2["recovery_key"]
    cfg_v2.secret_store.lock(local_only=True)
    assert not os.path.lexists(os.path.join(cfg_v2.defaultdir, PORTABLE_KEYBAG_PENDING_FILENAME))
    rj_v2 = os.path.join(cfg_v2.defaultdir, RESTORE_JOURNAL_FILENAME)
    with open(rj_v2, "w", encoding="utf-8") as fp:
        fp.write("{}")
    os.chmod(rj_v2, 0o600)

    with pytest.raises(InvalidConfigurationError):
        cfg_v2.secret_store.unlock_with_passphrase(_PW, cache_session=False)
    assert cfg_v2.secret_store.is_unlocked() is False
    with pytest.raises(InvalidConfigurationError):
        cfg_v2.secret_store.unlock_with_recovery(rk, cache_session=False)
    assert cfg_v2.secret_store.is_unlocked() is False

    # CLI / recovery_mode=True status() performs 0 disk writes even with NO journals on disk
    os.unlink(rj_v2)
    ks_path = os.path.join(cfg_v2.defaultdir, VAULT_KEYSET_FILENAME)
    with open(ks_path, "w", encoding="utf-8") as fp:
        fp.write("drifted_pub_no_journal\n")
    rec_status_cfg = configfile(conf=cfg_v2.file, key=cfg_v2.key, recovery_mode=True)
    sec_ro = SecurityHandler(SimpleNamespace(config=rec_status_cfg, services=SimpleNamespace(mode="local")))
    st_ro = sec_ro.status()
    assert st_ro["vault_keyset_repaired"] is False
    assert st_ro["read_only_mode"] == "lockless"
    with open(ks_path, encoding="utf-8") as fp:
        assert fp.read() == "drifted_pub_no_journal\n"

    # VaultLockBusyError or concurrent journal TOCTOU inside VaultFileLock skips repair cleanly
    with patch("connpy.secret_store.VaultFileLock.__enter__", side_effect=VaultLockBusyError("busy")):
        st_busy = cfg_v2.secret_store.get_status(repair_keyset=True)
    assert st_busy["vault_keyset_repaired"] is False
    with open(ks_path, encoding="utf-8") as fp:
        assert fp.read() == "drifted_pub_no_journal\n"

    orig_vfl_enter = VaultFileLock.__enter__

    def _create_journal_on_lock(lock_self):
        res = orig_vfl_enter(lock_self)
        with open(rj_v2, "w", encoding="utf-8") as fp:
            fp.write("{}")
        os.chmod(rj_v2, 0o600)
        return res

    with patch.object(VaultFileLock, "__enter__", _create_journal_on_lock):
        st_toctou = cfg_v2.secret_store.get_status(repair_keyset=True)
    assert st_toctou["vault_keyset_repaired"] is False
    assert st_toctou["restore_journal_present"] is True
    with open(ks_path, encoding="utf-8") as fp:
        assert fp.read() == "drifted_pub_no_journal\n"
    os.unlink(rj_v2)

    # Programmatic non-recovery status() safely repairs .vault.keyset under VaultFileLock
    sec_v2 = SecurityHandler(SimpleNamespace(config=cfg_v2, services=SimpleNamespace(mode="local")))
    st = sec_v2.status()
    assert st["vault_keyset_repaired"] is True
    assert st["read_only_mode"] == "repaired_under_vault_lock"
    with open(ks_path, encoding="utf-8") as fp:
        assert fp.read().strip() == bundle_v2["keyset_public_id"]

    # --clear-pending combined with --once, --restore, or --list fails via syncparser.error / SyncHandler.dispatch
    app_cli = connapp(cfg_v2, recovery_mode=False)
    app_cli.services.sync.check_login_status = lambda: False
    for conflict_flag in ("--once", "--restore", "--list"):
        with pytest.raises(SystemExit):
            app_cli.start(["sync", "--clear-pending", conflict_flag])
        with pytest.raises(InvalidConfigurationError):
            SyncHandler(app_cli).dispatch(SimpleNamespace(action=conflict_flag[2:], clear_pending=True))


@pytest.fixture(autouse=True)
def _isolate_saveconfig_class_post_hooks():
    """Prevent connapp(recovery_mode=False) calls in this module from leaking class-level _saveconfig hooks."""
    from connpy.configfile import configfile as _cfg_cls

    before = list(_cfg_cls._saveconfig.post_hooks)
    try:
        yield
    finally:
        _cfg_cls._saveconfig.post_hooks[:] = before


def test_concurrent_transactional_update_and_unlock_no_deadlock(tmp_path):
    """(d) 2-thread interleaving of transactional_update vs unlock_with_passphrase (_config_settings_getter) completes without AB-BA deadlock."""
    cfg, _, _ = _init_v2_vault(tmp_path / "abba_race")
    store = cfg.secret_store
    store.lock(local_only=True)
    orig_getter = store._config_settings_getter
    lock_free_checks: list[bool] = []

    def _checked_getter() -> dict:
        acquired = store._state_lock.acquire(blocking=False)
        lock_free_checks.append(bool(acquired))
        if acquired:
            store._state_lock.release()
        return orig_getter() if orig_getter else {}

    store._config_settings_getter = _checked_getter
    errors: list[BaseException] = []
    start_barrier = threading.Barrier(2)

    def _tx_worker() -> None:
        try:
            start_barrier.wait(timeout=5.0)
            for i in range(12):
                cfg.transactional_update(
                    lambda c, idx=i: c.config.__setitem__("idletime", 30 + (idx % 5)),
                    _run_post_hooks=False,
                )
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    def _unlock_worker() -> None:
        try:
            start_barrier.wait(timeout=5.0)
            for _ in range(12):
                assert store.unlock_with_passphrase(_PW, cache_session=False) is True
                store.lock(local_only=True)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    assert isinstance(cfg._mutation_lock, _GuardedRLock)
    t1 = threading.Thread(target=_tx_worker)
    t2 = threading.Thread(target=_unlock_worker)
    t1.start()
    t2.start()
    t1.join(timeout=20.0)
    t2.join(timeout=20.0)
    assert not t1.is_alive() and not t2.is_alive()
    assert errors == []
    assert lock_free_checks and all(lock_free_checks)


def test_canonical_ai_sso_schema_and_env_var_coherence_and_inventory_validation(tmp_path):
    """Counterexample (2): canonical config.ai.* and config.sso.providers.*.secret allow $ENV_VAR/enc:v2 and fail closed on unknown-kid/RSA/plaintext."""
    from copy import deepcopy

    from Crypto.Cipher import PKCS1_OAEP

    cfg, store, _ = _init_v2_vault(tmp_path / "ai_sso_main", unlock=True)
    cfg_dir = cfg.defaultdir
    _, other_store, _ = _init_v2_vault(tmp_path / "ai_sso_other", unlock=True)

    enc_eng = store.encrypt("eng-sec-1", owner_scope="global:ai", field_type="ai.engineer.api_key")
    enc_arch = store.encrypt("arch-sec-1", owner_scope="global:ai", field_type="ai.architect.api_key")
    enc_eng_auth = store.encrypt("eng-auth-sec-1", owner_scope="global:ai", field_type="ai.engineer.api_key")
    enc_arch_auth = store.encrypt("arch-auth-sec-1", owner_scope="global:ai", field_type="ai.architect.api_key")
    enc_sso = store.encrypt("sso-sec-1", owner_scope="sso:okta", field_type="sso.secret")

    with open(cfg.file, encoding="utf-8") as fp:
        base_doc = yaml.safe_load(fp)

    base_doc["config"]["ai"] = {
        "engineer_api_key": enc_eng,
        "architect_api_key": enc_arch,
        "engineer_auth": {"api_key": enc_eng_auth, "provider": "openai"},
        "architect_auth": {"api_key": enc_arch_auth, "provider": "anthropic"},
    }
    base_doc["config"]["sso"] = {
        "providers": {
            "okta": {"secret": enc_sso},
            "azure": {"secret": "$AZURE_CLIENT_SECRET"},
        }
    }

    with open(cfg.file, "w", encoding="utf-8") as fp:
        yaml.safe_dump(base_doc, fp, sort_keys=False)
    os.chmod(cfg.file, 0o600)

    res = verify_live_vault_structural_coherence(cfg_dir)
    assert res["v2_active"] is True
    _validate_inventory_dict_secrets(
        base_doc,
        v2_active=True,
        declared_kids={store.active_kid},
        is_remote=False,
    )

    # All 5 canonical paths accept $ENV_VAR references
    env_doc = deepcopy(base_doc)
    env_doc["config"]["ai"] = {
        "engineer_api_key": "$OPENAI_API_KEY",
        "architect_api_key": "$ANTHROPIC_API_KEY",
        "engineer_auth": {"api_key": "$ENG_AUTH_KEY"},
        "architect_auth": {"api_key": "$ARCH_AUTH_KEY"},
    }
    env_doc["config"]["sso"] = {"providers": {"okta": {"secret": "$OKTA_CLIENT_SECRET"}}}
    with open(cfg.file, "w", encoding="utf-8") as fp:
        yaml.safe_dump(env_doc, fp, sort_keys=False)
    os.chmod(cfg.file, 0o600)
    assert verify_live_vault_structural_coherence(cfg_dir)["v2_active"] is True
    _validate_inventory_dict_secrets(
        env_doc,
        v2_active=True,
        declared_kids={store.active_kid},
        is_remote=False,
    )

    # Every canonical path must reject unknown-kid enc:v2, legacy v1 RSA, and raw plaintext
    unk_tok = other_store.encrypt("bad-kid", owner_scope="global:ai", field_type="ai.engineer.api_key")
    rsa_pub = RSA.generate(1024).publickey()
    rsa_blob = repr(PKCS1_OAEP.new(rsa_pub).encrypt(b"rsa-secret"))

    def _set_path(doc: dict, path: tuple[str, ...], val: str) -> None:
        cur = doc
        for p in path[:-1]:
            cur = cur[p]
        cur[path[-1]] = val

    canonical_paths = [
        ("config", "ai", "engineer_api_key"),
        ("config", "ai", "architect_api_key"),
        ("config", "ai", "engineer_auth", "api_key"),
        ("config", "ai", "architect_auth", "api_key"),
        ("config", "sso", "providers", "okta", "secret"),
    ]
    for path in canonical_paths:
        for bad_val,coh_exc,inv_exc in (
            (unk_tok, KeybagIntegrityError, ActiveKeyMismatchError),
            (rsa_blob, LegacyCiphertextRejectedError, LegacyCiphertextRejectedError),
            ("raw-plaintext-leak", PlaintextSecretRejectedError, PlaintextSecretRejectedError),
        ):
            bad_doc = deepcopy(env_doc)
            _set_path(bad_doc, path, bad_val)
            with open(cfg.file, "w", encoding="utf-8") as fp:
                yaml.safe_dump(bad_doc, fp, sort_keys=False)
            os.chmod(cfg.file, 0o600)
            with pytest.raises(coh_exc):
                verify_live_vault_structural_coherence(cfg_dir)
            with pytest.raises(inv_exc):
                _validate_inventory_dict_secrets(
                    bad_doc,
                    v2_active=True,
                    declared_kids={store.active_kid},
                    is_remote=False,
                )


def test_perform_restore_split_keyset_rejects_partial_and_reconciles_ai_sso(tmp_path):
    """Counterexample (3): Branch 3 & Branch 4 reject restore_nodes=False; restore_nodes=True clears incompatible ai/sso, preserves $ENV_VAR, and passes verify."""
    from Crypto.Cipher import PKCS1_OAEP

    # Build remote ZK v2 backup archive
    d_rem = tmp_path / "split_rem"
    cfg_r, store_r, _ = _init_v2_vault(d_rem, passphrase=_PW, node_name="newnode", node_secret="rem-pw", unlock=True)
    rem_port = store_r.export_portable_keybag()
    zip_path = str(tmp_path / "split_rem.zip")
    _make_zk_backup_zip(
        zip_path,
        portable_kb=rem_port,
        connections=cfg_r.connections,
        profiles=cfg_r.profiles,
        config_sec=cfg_r.config,
    )

    # --- Branch 3: local v2 vault with old-keyset ai/sso enc:v2 + $ENV_VAR ---
    cfg_b3, store_b3, _ = _init_v2_vault(tmp_path / "split_b3", passphrase=_PW, node_name="oldnode", unlock=True)
    with open(cfg_b3.file, encoding="utf-8") as fp:
        b3_doc = yaml.safe_load(fp)
    b3_doc["config"]["ai"] = {
        "engineer_api_key": store_b3.encrypt("old-eng", owner_scope="global:ai", field_type="ai.engineer.api_key"),
        "architect_api_key": "$OPENAI_API_KEY",
        "engineer_auth": {
            "api_key": store_b3.encrypt("old-eng-auth", owner_scope="global:ai", field_type="ai.engineer.api_key")
        },
        "architect_auth": {
            "api_key": store_b3.encrypt("old-arch-auth", owner_scope="global:ai", field_type="ai.architect.api_key")
        },
    }
    b3_doc["config"]["sso"] = {
        "providers": {
            "okta": {"secret": store_b3.encrypt("old-sso", owner_scope="sso:okta", field_type="sso.secret")},
            "env_sso": {"secret": "$SSO_ENV_SECRET"},
        }
    }
    with open(cfg_b3.file, "w", encoding="utf-8") as fp:
        yaml.safe_dump(b3_doc, fp, sort_keys=False)
    os.chmod(cfg_b3.file, 0o600)
    cfg_b3 = configfile(conf=cfg_b3.file)
    cfg_b3.secret_store.unlock_with_passphrase(_PW, cache_session=False)

    # Partial restore (restore_nodes=False / --config --force-rekey) MUST fail closed
    with open(cfg_b3.file, "rb") as fp:
        before_cfg_bytes = fp.read()
    with pytest.raises(InvalidConfigurationError):
        SyncService(cfg_b3).perform_restore(
            zip_path,
            passphrase=_PW,
            restore_config=True,
            restore_nodes=False,
            force_rekey=True,
            interactive=False,
        )
    with open(cfg_b3.file, "rb") as fp:
        assert fp.read() == before_cfg_bytes

    # Full restore_nodes=True + force_rekey=True succeeds, clears incompatible ai/sso, preserves $ENV_VAR
    fake_kr = _FakeKeyring()
    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr):
        assert SyncService(cfg_b3).perform_restore(
            zip_path,
            passphrase=_PW,
            restore_config=True,
            restore_nodes=True,
            force_rekey=True,
            interactive=False,
        ) is True

    with open(cfg_b3.file, encoding="utf-8") as fp:
        b3_after = yaml.safe_load(fp)
    assert b3_after["config"]["ai"]["engineer_api_key"] == ""
    assert b3_after["config"]["ai"]["architect_api_key"] == "$OPENAI_API_KEY"
    assert b3_after["config"]["ai"]["engineer_auth"]["api_key"] == ""
    assert b3_after["config"]["ai"]["architect_auth"]["api_key"] == ""
    assert b3_after["config"]["sso"]["providers"]["okta"]["secret"] == ""
    assert b3_after["config"]["sso"]["providers"]["env_sso"]["secret"] == "$SSO_ENV_SECRET"
    assert verify_live_vault_structural_coherence(cfg_b3.defaultdir)["v2_active"] is True

    cfg_b3_ver = configfile(conf=cfg_b3.file)
    cfg_b3_ver.secret_store.unlock_with_passphrase(_PW, cache_session=False)
    sec_h3 = SecurityHandler(SimpleNamespace(config=cfg_b3_ver, services=SimpleNamespace(mode="local")))
    assert sec_h3.verify(interactive=False, json_output=False)["status"] == "verified"

    # --- Branch 4: local v1 vault with .osk RSA + plaintext/RSA ai/sso + $ENV_VAR ---
    d_b4 = tmp_path / "split_b4"
    d_b4.mkdir(mode=0o700)
    rsa_key = RSA.generate(1024)
    (d_b4 / ".osk").write_bytes(rsa_key.export_key("PEM"))
    os.chmod(d_b4 / ".osk", 0o600)
    rsa_ct = repr(PKCS1_OAEP.new(rsa_key.publickey()).encrypt(b"v1-node-pw"))
    rsa_ai = repr(PKCS1_OAEP.new(rsa_key.publickey()).encrypt(b"v1-ai-pw"))
    b4_doc = {
        "config": {
            "case": False,
            "idletime": 30,
            "fzf": False,
            "sync": True,
            "min_security_version": 1,
            "ai": {
                "engineer_api_key": rsa_ai,
                "architect_api_key": "$OPENAI_API_KEY",
                "engineer_auth": {"api_key": "plain-v1-key"},
                "architect_auth": {"api_key": rsa_ai},
            },
            "sso": {
                "providers": {
                    "okta": {"secret": rsa_ai},
                    "env_sso": {"secret": "$SSO_ENV_SECRET"},
                }
            },
        },
        "connections": {
            "v1node": {
                "host": "10.9.9.9",
                "type": "connection",
                "protocol": "ssh",
                "port": "",
                "user": "admin",
                "password": rsa_ct,
                "options": "",
                "logs": "",
                "tags": "",
                "jumphost": "",
                "fallback": "",
                "unique_id": generate_node_unique_id(),
            }
        },
        "profiles": {"default": {"host": "", "protocol": "ssh", "port": "", "user": "", "password": "", "options": "", "logs": "", "tags": "", "jumphost": "", "fallback": ""}},
    }
    b4_cfg_p = d_b4 / "config.yaml"
    b4_cfg_p.write_text(yaml.safe_dump(b4_doc, sort_keys=False), encoding="utf-8")
    os.chmod(b4_cfg_p, 0o600)
    cfg_b4 = configfile(conf=str(b4_cfg_p), key=str(d_b4 / ".osk"))

    before_b4_bytes = b4_cfg_p.read_bytes()
    with pytest.raises(InvalidConfigurationError):
        SyncService(cfg_b4).perform_restore(
            zip_path,
            passphrase=_PW,
            restore_config=True,
            restore_nodes=False,
            force_rekey=True,
            interactive=False,
        )
    assert b4_cfg_p.read_bytes() == before_b4_bytes

    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr):
        assert SyncService(cfg_b4).perform_restore(
            zip_path,
            passphrase=_PW,
            restore_config=True,
            restore_nodes=True,
            force_rekey=True,
            interactive=False,
        ) is True

    b4_after = yaml.safe_load(b4_cfg_p.read_text(encoding="utf-8"))
    assert b4_after["config"]["ai"]["engineer_api_key"] == ""
    assert b4_after["config"]["ai"]["architect_api_key"] == "$OPENAI_API_KEY"
    assert b4_after["config"]["ai"]["engineer_auth"]["api_key"] == ""
    assert b4_after["config"]["ai"]["architect_auth"]["api_key"] == ""
    assert b4_after["config"]["sso"]["providers"]["okta"]["secret"] == ""
    assert b4_after["config"]["sso"]["providers"]["env_sso"]["secret"] == "$SSO_ENV_SECRET"
    assert not (d_b4 / ".osk").exists()
    assert verify_live_vault_structural_coherence(str(d_b4))["v2_active"] is True

    cfg_b4_ver = configfile(conf=str(b4_cfg_p))
    cfg_b4_ver.secret_store.unlock_with_passphrase(_PW, cache_session=False)
    sec_h4 = SecurityHandler(SimpleNamespace(config=cfg_b4_ver, services=SimpleNamespace(mode="local")))
    assert sec_h4.verify(interactive=False, json_output=False)["status"] == "verified"

    # Finding 4 check: CLI sync status escapes Rich markup / ANSI in .sync.pending reason
    with SyncPendingLock(cfg_b3.defaultdir):
        _write_pending_token_raw(
            cfg_b3.defaultdir,
            "a" * 32,
            reason="[red]injected\x1b[31m_reason[/red]",
            retryable=True,
        )
    app_st = connapp(cfg_b3_ver, recovery_mode=False)
    app_st.services.sync.check_login_status = lambda: True
    captured_infos: list[str] = []
    with patch("connpy.cli.sync_handler.printer.info", side_effect=lambda m: captured_infos.append(str(m))):
        SyncHandler(app_st).status(SimpleNamespace())
    pending_lines = [line for line in captured_infos if "Pending Sync Marker: Present" in line]
    assert len(pending_lines) == 1
    assert "\x1b" not in pending_lines[0]
    assert "\\[red]injected" in pending_lines[0]
