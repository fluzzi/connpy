"""Tests for Remote Auto-Sync 1A (--scope remote-user) and `connpy config --ca-cert` + completion."""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import io
import json
import multiprocessing
import os
import stat
import sys
import threading
import time
import warnings
import zipfile
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import grpc
import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from connpy.cli.config_handler import ConfigHandler
from connpy.cli.sync_handler import SyncHandler
from connpy.configfile import configfile
from connpy.connapp import (
    _ALLOW_INSECURE_SKIP_NEXT_FLAGS,
    _argv_has_allow_insecure_legacy,
    connapp,
)
from connpy.core import node
from connpy.grpc_layer import connpy_pb2
from connpy.grpc_layer.stubs import ConfigStub, ImportExportStub, NodeStub, ProfileStub
from connpy.grpc_layer.tls import (
    _cert_valid_from,
    _cert_valid_until,
    _resolve_client_ca_bundle,
    build_client_channel,
    parse_grpc_endpoint,
)
from connpy.secret_store import (
    KEYBAG_FILENAME,
    REMOTE_SYNC_PENDING_FILENAME,
    REMOTE_SYNC_PENDING_LOCK_FILENAME,
    REMOTE_SYNC_UPLOAD_LOCK_FILENAME,
    SERVER_BACKUP_BLOCKED_FILENAMES,
    VAULT_KEYSET_FILENAME,
    RemoteSyncPendingLock,
    RemoteSyncUploadLock,
    SecretStore,
    VaultFileLock,
    _bump_remote_pending_marker_raw,
    _read_remote_pending_marker_raw,
    file_fp,
    generate_node_unique_id,
)
from connpy.services.config_service import ConfigService
from connpy.services.exceptions import (
    ActiveKeyMismatchError,
    InvalidConfigurationError,
)
from connpy.services.node_service import NodeService
from connpy.services.provider import ServiceProvider
from connpy.services.sync_service import (
    PORTABLE_KEYBAG_FILENAME,
    SyncService,
    _compute_host_tools_sha256,
)

_UTC = datetime.timezone.utc  # noqa: UP017
_FAST_KDF = {"time_cost": 1, "memory_cost": 8192, "parallelism": 1}
_PW = "CorrectHorseBatteryStaple2026!"


def _init_v2_dir(
    tmp_dir,
    *,
    passphrase: str = _PW,
    extra_cfg: dict | None = None,
    unlock: bool = True,
) -> configfile:
    tmp_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(tmp_dir, 0o700)
    bundle = SecretStore.build_initial_migration_bundle(
        dir_hash16="0" * 16,
        passphrase=passphrase,
        kdf_params=_FAST_KDF,
        include_keyring_slot=False,
    )
    (tmp_dir / KEYBAG_FILENAME).write_text(json.dumps(bundle["keybag_dict"], indent=2), encoding="utf-8")
    os.chmod(tmp_dir / KEYBAG_FILENAME, 0o600)
    (tmp_dir / VAULT_KEYSET_FILENAME).write_text(bundle["keyset_public_id"] + "\n", encoding="utf-8")
    os.chmod(tmp_dir / VAULT_KEYSET_FILENAME, 0o600)

    cfg_base = {
        "case": False,
        "idletime": 30,
        "fzf": False,
        "sync": True,
        "sync_remote": True,
        "service_mode": "remote",
        "remote_host": "grpcs://srv.example:8048",
        "min_security_version": 2,
    }
    if extra_cfg:
        cfg_base.update(extra_cfg)

    uid = generate_node_unique_id()
    doc = {
        "config": cfg_base,
        "connections": {
            "r1": {
                "host": "10.0.0.1",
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
            }
        },
    }
    cfg_path = tmp_dir / "config.yaml"
    cfg_path.write_text(yaml.safe_dump(doc, default_flow_style=False, sort_keys=False), encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    cfg = configfile(conf=str(cfg_path), key=str(tmp_dir / ".osk"))
    if unlock and cfg.secret_store is not None:
        cfg.secret_store.unlock_with_passphrase(passphrase, cache_session=False)
    return cfg


def _make_pem_cert(
    *,
    is_ca: bool = True,
    days_offset_start: int = -1,
    days_offset_end: int = 365,
    cn: str = "connpy-test-ca",
) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(_UTC)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + datetime.timedelta(days=days_offset_start))
        .not_valid_after(now + datetime.timedelta(days=days_offset_end))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


class _FakeRpcError(grpc.RpcError):
    def __init__(self, status_code: grpc.StatusCode, detail: str = "rpc error") -> None:
        super().__init__()
        self._status_code = status_code
        self._detail = detail

    def code(self):
        return self._status_code

    def details(self):
        return self._detail


def _multiprocess_upload_worker(cfg_dir_str: str, ready_q, start_ev, order_q, snap_name: str) -> None:
    with RemoteSyncUploadLock(cfg_dir_str, timeout=15.0):
        ready_q.put(snap_name)
        if snap_name == "snap_1":
            start_ev.wait(timeout=5.0)
            time.sleep(0.08)
        order_q.put(snap_name)


# =====================================================================
# IMPROVEMENT 1 — REMOTE AUTO-SYNC 1A + LIFECYCLE TESTS
# =====================================================================


def test_local_perform_sync_separates_buckets_under_enc_v2(tmp_path):
    """_saveconfig/perform_sync in remote enc:v2 mode uploads scope='local' ONLY without ActiveKeyMismatchError."""
    cfg_local = _init_v2_dir(tmp_path / "local_bucket")
    svc = SyncService(cfg_local)
    svc.check_login_status = lambda: True
    svc.list_backups = lambda **_kw: []
    uploads: list[str] = []
    svc.upload_file = lambda zp, _ts: uploads.append(zp) or True

    get_inv_calls: list[int] = []
    bad_remote_nodes = SimpleNamespace(
        get_inventory=lambda: get_inv_calls.append(1) or {
            "connections": {
                "rem": {
                    "type": "connection",
                    "host": "10.9.9.9",
                    "password": "enc:v2:different_server_kid_9999:nonce:ct:tag",
                }
            },
            "profiles": {},
        }
    )
    app_ns = SimpleNamespace(
        config=cfg_local,
        services=SimpleNamespace(
            mode="remote",
            nodes=bad_remote_nodes,
            config_svc=ConfigService(cfg_local),
            sync=svc,
        ),
    )

    t = svc.perform_sync(app_ns, blocking=True)
    assert t is not None
    assert len(uploads) == 1
    assert get_inv_calls == []


def test_stubs_wire_mutating_methods_ambiguous_grpc_and_skip_readonly(tmp_path):
    """Mutating RPCs fire on_remote_mutation(spawn=True); ambiguous RPCs bump marker(spawn=False); reserved/export do not."""
    cfg = _init_v2_dir(tmp_path / "stub_hooks")
    svc = SyncService(cfg)
    svc.has_local_drive_token = lambda: False

    events: list[tuple[str, bool]] = []

    def _rec(reason="remote_mutation", spawn=True):
        events.append((reason, spawn))
        return svc.record_remote_mutation(
            SimpleNamespace(config=cfg, services=SimpleNamespace(mode="remote", sync=svc)),
            reason=reason,
            spawn=spawn,
        )

    prov = ServiceProvider(cfg, mode="local")
    prov.mode = "remote"
    prov._channel = MagicMock()
    node_stub = NodeStub(MagicMock(), "grpcs://srv:8048", config=None)
    node_stub.stub = MagicMock()
    node_stub.stub.list_nodes.return_value = connpy_pb2.ValueResponse()
    node_stub.stub.list_folders.return_value = connpy_pb2.ValueResponse()
    node_stub.stub.get_inventory.return_value = connpy_pb2.FullReplaceRequest(inventory_sha256="sha1")
    node_stub._last_observed_inventory_sha256 = "sha1"

    prof_stub = ProfileStub(MagicMock(), "grpcs://srv:8048", node_stub=node_stub)
    prof_stub.stub = MagicMock()

    ie_stub = ImportExportStub(MagicMock(), "grpcs://srv:8048")
    ie_stub.stub = MagicMock()
    yml = tmp_path / "imp.yml"
    yml.write_text("connections: {}\n", encoding="utf-8")

    cfg_stub = ConfigStub(MagicMock(), "grpcs://srv:8048")
    cfg_stub.stub = MagicMock()

    prov.nodes = node_stub
    prov.profiles = prof_stub
    prov.import_export = ie_stub
    prov.config_remote = cfg_stub
    prov.set_remote_mutation_callback(_rec)

    node_stub.add_node("n1", {"host": "1.1.1.1"})
    node_stub.update_node("n1", {"host": "1.1.1.2"}, save=False)
    node_stub.delete_node("n1", save=False)
    node_stub.move_node("n1", "n2", copy=False)
    node_stub.bulk_add(["b1"], ["2.2.2.2"], {"user": "u"})
    node_stub.full_replace({}, {}, expected_inventory_sha256="sha1")
    prof_stub.add_profile("p1", {"user": "u"})
    prof_stub.update_profile("p1", {"user": "u2"})
    prof_stub.delete_profile("p1")
    ie_stub.import_from_file(str(yml))
    cfg_stub.update_setting("case", True)
    cfg_stub.import_user_backup(config_yaml="config: {}\n")

    assert [r for r, sp in events if sp] == [
        "add_node",
        "update_node",
        "delete_node",
        "move_node",
        "bulk_add",
        "full_replace",
        "add_profile",
        "update_profile",
        "delete_profile",
        "import_from_file",
        "update_setting",
        "import_user_backup",
    ]

    before_readonly = len(events)
    node_stub.set_reserved_names(["add", "node"])
    ie_stub.set_reserved_names(["add", "node"])
    ie_stub.export_to_file(str(tmp_path / "out.yml"))
    assert len(events) == before_readonly

    # Ambiguous gRPC errors write marker synchronously (spawn=False) and still raise ConnpyError
    for idx, code in enumerate(
        (grpc.StatusCode.DEADLINE_EXCEEDED, grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.CANCELLED),
        start=1,
    ):
        node_stub.stub.add_node.side_effect = _FakeRpcError(code, f"ambiguous_{idx}")
        with pytest.raises(Exception) as exc_info:
            node_stub.add_node(f"amb_{idx}", {"host": "3.3.3.3"})
        assert exc_info.value.grpc_code == code
        assert events[-1] == ("add_node_ambiguous", False)
    with RemoteSyncPendingLock(str(tmp_path / "stub_hooks"), timeout=1.0):
        seq, obj = _read_remote_pending_marker_raw(str(tmp_path / "stub_hooks"))
    assert isinstance(seq, int) and seq >= 3
    assert obj["reason"] == "add_node_ambiguous" and obj["retryable"] is True


def test_sync_marker_before_spawn_blocked_filenames_and_leaf_guard(tmp_path):
    """Kill before Thread.start still persists 0o600 .remote_sync.pending without inventory data; leaf lock DAG holds."""
    assert REMOTE_SYNC_PENDING_FILENAME in SERVER_BACKUP_BLOCKED_FILENAMES
    assert REMOTE_SYNC_PENDING_LOCK_FILENAME in SERVER_BACKUP_BLOCKED_FILENAMES
    assert REMOTE_SYNC_UPLOAD_LOCK_FILENAME in SERVER_BACKUP_BLOCKED_FILENAMES

    cfg = _init_v2_dir(tmp_path / "pre_spawn")
    svc = SyncService(cfg)
    svc.check_login_status = lambda: True
    app_ns = SimpleNamespace(config=cfg, services=SimpleNamespace(mode="remote", sync=svc))

    class _CrashBeforeThread(BaseException):
        pass

    with (
        patch(
            "connpy.services.sync_service.threading.Thread",
            side_effect=_CrashBeforeThread("killed"),
        ),
        pytest.raises(_CrashBeforeThread),
    ):
        svc.record_remote_mutation(app_ns, reason="pre_spawn_kill", spawn=True)

    pending_p = tmp_path / "pre_spawn" / REMOTE_SYNC_PENDING_FILENAME
    assert pending_p.exists()
    assert stat.S_IMODE(pending_p.stat().st_mode) == 0o600
    payload = json.loads(pending_p.read_text(encoding="utf-8"))
    assert set(payload.keys()) == {"seq", "ts", "pid", "reason", "retryable", "auth_paused"}
    assert "connections" not in payload and "10.0.0.1" not in json.dumps(payload)

    with RemoteSyncPendingLock(cfg.defaultdir, timeout=1.0):
        with pytest.raises(RuntimeError), RemoteSyncUploadLock(cfg.defaultdir):
            pass
        with pytest.raises(RuntimeError), VaultFileLock(cfg.defaultdir):
            pass
        with pytest.raises(RuntimeError), cfg._mutation_lock:
            pass


def test_100_rapid_mutations_coalesce_and_bound_threads(tmp_path):
    """100 rapid remote mutations coalesce into <=2 uploads with bounded _spawned_sync_threads and CAS delete."""
    cfg = _init_v2_dir(tmp_path / "coalesce")
    svc = SyncService(cfg)
    svc.check_login_status = lambda: True
    app_ns = SimpleNamespace(config=cfg, services=SimpleNamespace(mode="remote", sync=svc))

    first_started = threading.Event()
    release_first = threading.Event()
    upload_seqs: list[int] = []

    def _mock_remote_backup(_app, **_kw):
        with RemoteSyncPendingLock(cfg.defaultdir, timeout=1.0):
            s, _ = _read_remote_pending_marker_raw(cfg.defaultdir)
        upload_seqs.append(s)
        if len(upload_seqs) == 1:
            first_started.set()
            assert release_first.wait(timeout=5.0)
        return True

    svc.sync_remote_user_backup = _mock_remote_backup

    first_thread = svc.record_remote_mutation(app_ns, reason="m_0", spawn=True)
    assert first_thread is not None
    assert first_started.wait(timeout=5.0)

    threads_seen: set[int] = {id(first_thread)}
    for i in range(1, 100):
        t = svc.record_remote_mutation(app_ns, reason=f"m_{i}", spawn=True)
        if t is not None:
            threads_seen.add(id(t))
        assert len(svc._spawned_sync_threads) <= 2

    assert len(threads_seen) == 1
    release_first.set()
    assert svc.flush_pending_sync(timeout=5.0) is True
    assert 1 <= len(upload_seqs) <= 2

    with RemoteSyncPendingLock(cfg.defaultdir, timeout=1.0):
        assert _read_remote_pending_marker_raw(cfg.defaultdir) == (None, None)


def test_interprocess_upload_lock_orders_snapshots(tmp_path):
    """Two OS processes competing on RemoteSyncUploadLock serialize export+upload strictly without overtaking."""
    cfg_dir = tmp_path / "mp_upload_lock"
    cfg_dir.mkdir(mode=0o700)
    ctx = multiprocessing.get_context("spawn")
    ready_q = ctx.Queue()
    order_q = ctx.Queue()
    start_ev = ctx.Event()

    p1 = ctx.Process(target=_multiprocess_upload_worker, args=(str(cfg_dir), ready_q, start_ev, order_q, "snap_1"))
    p2 = ctx.Process(target=_multiprocess_upload_worker, args=(str(cfg_dir), ready_q, start_ev, order_q, "snap_2"))
    p1.start()
    try:
        assert ready_q.get(timeout=5.0) == "snap_1"
        p2.start()
        time.sleep(0.1)
        start_ev.set()
        p1.join(timeout=10.0)
        p2.join(timeout=10.0)
        assert p1.exitcode == 0 and p2.exitcode == 0
        ordered = [order_q.get(timeout=2.0), order_q.get(timeout=2.0)]
        assert ordered == ["snap_1", "snap_2"]
    finally:
        for p in (p1, p2):
            if p.is_alive():
                p.terminate()
                p.join(timeout=2.0)


def test_restore_zero_and_local_to_remote_exactly_one_upload(tmp_path):
    """restore_remote_user_backup emits 0 uploads/markers; transfer_local_to_remote emits exact 1 upload."""
    local_cfg = _init_v2_dir(tmp_path / "l2r_local")
    remote_cfg = _init_v2_dir(tmp_path / "l2r_remote")
    rem_cfg_svc = ConfigService(remote_cfg, is_remote_user_workspace=True)
    rem_node_svc = NodeService(remote_cfg)

    svc = SyncService(local_cfg)
    svc.check_login_status = lambda: True

    upload_calls: list[str] = []
    svc.sync_remote_user_backup = lambda _app, **_kw: upload_calls.append("uploaded") or True

    def cb(reason="remote_mutation", spawn=True):
        return svc.record_remote_mutation(app_ns, reason=reason, spawn=spawn)

    def _import_with_worker_thread(**kw):
        # Even if an internal thread triggers remote mutation callback during restore/adopt, instance suppression blocks it!
        t = threading.Thread(target=lambda: cb(reason="internal_import", spawn=True))
        t.start()
        t.join(timeout=2.0)
        clean = {k: v for k, v in kw.items() if k != "restore_challenge_nonce"}
        return rem_cfg_svc.import_user_backup_bundle(**clean)

    def _full_replace_with_hook(conns, profs, **kw):
        res = rem_node_svc.full_replace(conns, profs, **kw)
        cb(reason="full_replace", spawn=True)
        return res

    app_ns = SimpleNamespace(
        config=local_cfg,
        services=SimpleNamespace(
            mode="remote",
            sync=svc,
            config_remote=SimpleNamespace(
                export_user_backup=lambda **kw: rem_cfg_svc.export_user_backup_bundle(
                    username="alice",
                    restore_challenge_nonce="nonce-1" if kw.get("issue_restore_challenge") else "",
                ),
                import_user_backup=_import_with_worker_thread,
            ),
            nodes=SimpleNamespace(
                get_inventory=rem_node_svc.get_inventory,
                full_replace=_full_replace_with_hook,
            ),
        ),
    )

    # Create valid zip for restore_remote_user_backup
    exported = rem_cfg_svc.export_user_backup_bundle(username="alice")
    svc.list_backups = lambda **_kw: [{"id": "b1", "timestamp": "1000"}]

    def _write_fake_dl(_fid, dst):
        with open(dst, "wb") as fp:
            fp.write(exported["archive_bytes"])
        return True

    svc.download_file = _write_fake_dl

    assert svc.restore_remote_user_backup(app_ns, passphrase=_PW, interactive=False) is True
    assert svc.flush_pending_sync(timeout=2.0) is True
    assert upload_calls == []
    assert not (tmp_path / "l2r_local" / REMOTE_SYNC_PENDING_FILENAME).exists()

    # transfer_local_to_remote (merge) -> exact 1 upload
    upload_calls.clear()
    svc.transfer_local_to_remote(app_ns, merge=True, interactive=False)
    assert svc.flush_pending_sync(timeout=3.0) is True
    assert len(upload_calls) == 1

    # transfer_local_to_remote (adopt_vault) -> exact 1 upload
    upload_calls.clear()
    svc.transfer_local_to_remote(app_ns, replace=True, adopt_vault=True, interactive=False)
    assert svc.flush_pending_sync(timeout=3.0) is True
    assert len(upload_calls) == 1

    # Ambiguous gRPC timeout inside transfer_local_to_remote writes marker even under suppress_auto_sync
    def _timeout_fr(*_a, **_kw):
        err = InvalidConfigurationError("timeout")
        err.grpc_code = grpc.StatusCode.DEADLINE_EXCEEDED
        raise err

    app_ns.services.nodes.full_replace = _timeout_fr
    with pytest.raises(InvalidConfigurationError):
        svc.transfer_local_to_remote(app_ns, replace=True, interactive=False)
    with RemoteSyncPendingLock(local_cfg.defaultdir, timeout=1.0):
        seq_t, obj_t = _read_remote_pending_marker_raw(local_cfg.defaultdir)
    assert isinstance(seq_t, int) and obj_t["reason"] == "transfer_local_to_remote_ambiguous"


def test_auth_error_pauses_until_login_and_permanent_error_clears_marker(tmp_path):
    """401/RefreshError preserves marker with auth_paused=True until login; ActiveKeyMismatchError clears marker."""
    cfg = _init_v2_dir(tmp_path / "auth_pause")
    svc = SyncService(cfg)
    svc.check_login_status = lambda: True
    app_ns = SimpleNamespace(config=cfg, services=SimpleNamespace(mode="remote", sync=svc))

    class _Fake401(Exception):
        def __init__(self) -> None:
            super().__init__("HttpError 401: Unauthorized")
            self.resp = SimpleNamespace(status=401)

    _FakeHttpError401 = type("HttpError", (_Fake401,), {})

    svc.sync_remote_user_backup = lambda _app: (_ for _ in ()).throw(_FakeHttpError401())
    svc.record_remote_mutation(app_ns, reason="edit_1", blocking=True)

    with RemoteSyncPendingLock(cfg.defaultdir, timeout=1.0):
        seq, obj = _read_remote_pending_marker_raw(cfg.defaultdir)
    assert isinstance(seq, int)
    assert obj["auth_paused"] is True and obj["retryable"] is True

    # Startup drain must skip while auth_paused=True
    drain_calls: list[int] = []
    svc.sync_remote_user_backup = lambda _app: drain_calls.append(1) or True
    assert svc.trigger_remote_startup_drain(app_ns) is None
    assert drain_calls == []

    # Resuming via login() clears auth_paused=False keeping seq, so drain now uploads and clears marker
    svc._clear_remote_auth_paused_on_login()
    with RemoteSyncPendingLock(cfg.defaultdir, timeout=1.0):
        seq2, obj2 = _read_remote_pending_marker_raw(cfg.defaultdir)
    assert seq2 == seq and obj2["auth_paused"] is False

    drain_thread = svc.trigger_remote_startup_drain(app_ns)
    assert drain_thread is not None
    drain_thread.join(timeout=3.0)
    assert drain_calls == [1]
    assert not (tmp_path / "auth_pause" / REMOTE_SYNC_PENDING_FILENAME).exists()

    # Permanent error clears marker without retrying
    svc.sync_remote_user_backup = lambda _app: (_ for _ in ()).throw(ActiveKeyMismatchError("kid mismatch"))
    svc.record_remote_mutation(app_ns, reason="perm_err", blocking=True)
    assert not (tmp_path / "auth_pause" / REMOTE_SYNC_PENDING_FILENAME).exists()


def test_flush_global_deadline_drain_exclusions_and_status_clear(tmp_path, capsys):
    """flush_pending_sync uses global deadline + stderr warning, preserves marker, and sync status/clear work."""
    cfg = _init_v2_dir(tmp_path / "flush_status")
    svc = SyncService(cfg)
    svc.check_login_status = lambda: True
    release_hang = threading.Event()

    with RemoteSyncPendingLock(cfg.defaultdir, timeout=1.0):
        _bump_remote_pending_marker_raw(cfg.defaultdir, reason="hang_op", retryable=True)

    for _ in range(2):
        ht = threading.Thread(target=lambda: release_hang.wait(timeout=5.0), daemon=True)
        ht.start()
        svc._track_spawned_thread(ht)

    t0 = time.monotonic()
    ok = svc.flush_pending_sync(timeout=0.15)
    elapsed = time.monotonic() - t0
    release_hang.set()
    assert ok is False
    assert elapsed < 0.8
    assert "se reintentará" in capsys.readouterr().err
    assert (tmp_path / "flush_status" / REMOTE_SYNC_PENDING_FILENAME).exists()

    # Startup drain exclusions (shell, login, logout, api, ai --mcp serve, version)
    for argv in (
        ["shell"],
        ["login", "--status"],
        ["logout"],
        ["api", "--start"],
        ["ai", "--mcp", "serve", "--stdio"],
        ["--version"],
    ):
        app_ex = connapp(cfg, recovery_mode=False)
        app_ex.services = SimpleNamespace(
            mode="remote",
            nodes=SimpleNamespace(list_nodes=list, list_folders=list, generate_cache=lambda **_kw: None, set_reserved_names=lambda *_a: None),
            profiles=SimpleNamespace(list_profiles=list),
            import_export=SimpleNamespace(set_reserved_names=lambda *_a: None),
            config_svc=ConfigService(cfg),
            context=SimpleNamespace(
                config=cfg,
                filter_node_list=lambda **_kw: [],
                filter_node_dict=lambda **_kw: {},
            ),
            sync=MagicMock(),
            _sync=None,
        )
        with (
            patch.object(app_ex, "_maybe_trigger_startup_sync_drain") as loc_d,
            patch.object(app_ex, "_maybe_trigger_remote_startup_sync_drain") as rem_d,
            patch.object(app_ex._shell, "dispatch"),
            patch.object(app_ex._login, "dispatch"),
            patch.object(app_ex._api, "dispatch"),
            patch.object(app_ex._ai, "dispatch"),
            patch.object(app_ex._node, "dispatch"),
        ):
            app_ex.start(argv)
            assert loc_d.call_count == 0
            assert rem_d.call_count == 0

    # SyncHandler status displays SPEC-22 + Remote Pending Sync Marker, and clear-pending clears both
    sh = SyncHandler(SimpleNamespace(config=cfg, services=SimpleNamespace(mode="remote", sync=svc)))
    infos: list[str] = []
    warns: list[str] = []
    with (
        patch("connpy.cli.sync_handler.printer.info", side_effect=infos.append),
        patch("connpy.cli.sync_handler.printer.warning", side_effect=warns.append),
    ):
        sh.status(SimpleNamespace())
    assert any("SPEC-22" in w for w in warns)
    assert any("Remote Pending Sync Marker: Present" in line for line in infos)

    assert sh.clear_pending(SimpleNamespace()) is True
    assert not (tmp_path / "flush_status" / REMOTE_SYNC_PENDING_FILENAME).exists()


def test_has_local_drive_token_makes_zero_http_refresh_calls(tmp_path):
    """has_local_drive_token inspects local gtoken.json with 0 HTTP refresh requests even when expired."""
    cfg = _init_v2_dir(tmp_path / "local_tok")
    gtok = tmp_path / "local_tok" / "gtoken.json"
    gtok.write_text(
        json.dumps(
            {
                "token": "expired-access",
                "refresh_token": "r-tok",
                "token_uri": "https://oauth2.googleapis.com/token",
                "client_id": "cid",
                "client_secret": "csec",
            }
        ),
        encoding="utf-8",
    )
    os.chmod(gtok, 0o600)
    svc = SyncService(cfg)
    with patch("google.auth.transport.requests.Request", side_effect=AssertionError("No HTTP allowed")) as req_cls:
        assert svc.has_local_drive_token() is True
    assert req_cls.call_count == 0


# =====================================================================
# IMPROVEMENT 2 — CLI `connpy config --ca-cert` + RECOVERY + SHELL COPILOT
# =====================================================================


def test_config_ca_cert_set_symlink_validation_warnings_and_unset(tmp_path, monkeypatch):
    """--ca-cert validates PEMs, keeps symlink paths, preserves other tls keys, warns on non-CA/expired, and unsets cleanly."""
    home_dir = tmp_path / "home"
    home_dir.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.delenv("CONNPY_TLS_CA_CERT", raising=False)

    cfg = _init_v2_dir(
        tmp_path / "cfg_ca",
        extra_cfg={"tls": {"server_name": "conn.internal", "cert": "/legacy/srv.crt"}},
    )
    app_ns = SimpleNamespace(config=cfg, services=SimpleNamespace(mode="local", config_svc=ConfigService(cfg)))
    ch = ConfigHandler(app_ns)

    ca_pem, ca_key_pem = _make_pem_cert(is_ca=True)
    real_ca = tmp_path / "real_ca.crt"
    real_ca.write_bytes(ca_pem)
    os.chmod(real_ca, 0o644)
    link_ca = home_dir / "k8s_ca_link.crt"
    link_ca.symlink_to(real_ca)

    # Symlink path via ~ preserves symlink name (NOT resolved to realpath) & preserves server_name + legacy keys
    ch.set_ca_cert(SimpleNamespace(data=["~/k8s_ca_link.crt"]))
    assert cfg.config["tls"]["ca_cert"] == str(link_ca)
    assert cfg.config["tls"]["server_name"] == "conn.internal"
    assert cfg.config["tls"]["cert"] == "/legacy/srv.crt"
    on_disk = yaml.safe_load((tmp_path / "cfg_ca" / "config.yaml").read_text(encoding="utf-8"))
    assert on_disk["config"]["tls"]["ca_cert"] == str(link_ca)
    assert "tls" not in (set(on_disk["config"].keys()) - {"tls", "case", "idletime", "fzf", "sync", "sync_remote", "service_mode", "remote_host", "min_security_version"})

    # Reject private key PEM, missing file, directory, invalid PEM without altering config.yaml
    priv_p = tmp_path / "bad_priv.pem"
    priv_p.write_bytes(ca_key_pem + ca_pem)
    bad_pem = tmp_path / "bad.pem"
    bad_pem.write_text("not a certificate", encoding="utf-8")
    before_bytes = (tmp_path / "cfg_ca" / "config.yaml").read_bytes()

    for bad_input in (str(priv_p), str(tmp_path / "missing.crt"), str(tmp_path), str(bad_pem)):
        with pytest.raises(InvalidConfigurationError):
            ch.set_ca_cert(SimpleNamespace(data=[bad_input]))
    assert (tmp_path / "cfg_ca" / "config.yaml").read_bytes() == before_bytes

    # Non-CA cert & expired cert emit warnings but still save
    leaf_pem, _ = _make_pem_cert(is_ca=False, days_offset_start=-30, days_offset_end=-1)
    leaf_p = tmp_path / "leaf_expired.crt"
    leaf_p.write_bytes(leaf_pem)
    warns: list[str] = []
    with patch("connpy.cli.config_handler.printer.warning", side_effect=warns.append):
        ch.set_ca_cert(SimpleNamespace(data=[str(leaf_p)]))
    assert cfg.config["tls"]["ca_cert"] == str(leaf_p)
    assert any("expired" in w.lower() for w in warns)
    assert any("ca:true" in w.lower() for w in warns)

    # Env precedence: CONNPY_TLS_CA_CERT is never persisted to config.yaml
    monkeypatch.setenv("CONNPY_TLS_CA_CERT", str(tmp_path / "env_ca.crt"))
    ch.set_ca_cert(SimpleNamespace(data=[str(real_ca)]))
    assert cfg.config["tls"]["ca_cert"] == str(real_ca)

    # Unset removes ca_cert; if tls only has ca_cert left, removes empty tls block
    ch.set_ca_cert(SimpleNamespace(data=["NONE"]))
    assert "ca_cert" not in cfg.config["tls"]
    assert cfg.config["tls"]["server_name"] == "conn.internal"

    cfg_clean = _init_v2_dir(tmp_path / "cfg_ca_clean")
    ch_clean = ConfigHandler(SimpleNamespace(config=cfg_clean, services=SimpleNamespace(mode="local", config_svc=ConfigService(cfg_clean))))
    ch_clean.set_ca_cert(SimpleNamespace(data=[str(real_ca)]))
    assert cfg_clean.config["tls"] == {"ca_cert": str(real_ca)}
    ch_clean.set_ca_cert(SimpleNamespace(data=["clear"]))
    assert "tls" not in cfg_clean.config


def test_ca_cert_recovery_with_broken_remote_channel_and_flags(tmp_path, monkeypatch):
    """`connpy config --ca-cert ...` & `--ca-cert=...` work in recovery even when remote TLS channel is broken."""
    assert "--ca-cert" in _ALLOW_INSECURE_SKIP_NEXT_FLAGS
    assert _argv_has_allow_insecure_legacy(["config", "--ca-cert", "--allow-insecure-legacy"]) is False
    assert _argv_has_allow_insecure_legacy(["config", "--ca-cert=/ca.crt", "--allow-insecure-legacy"]) is True

    cfg = _init_v2_dir(tmp_path / "rec_ca")
    ca_pem, _ = _make_pem_cert(is_ca=True)
    ca_path = tmp_path / "ca.crt"
    ca_path.write_bytes(ca_pem)
    monkeypatch.delenv("CONNPY_TLS_CA_CERT", raising=False)

    with patch("connpy.services.provider.ServiceProvider._init_remote", side_effect=InvalidConfigurationError("CA missing")):
        monkeypatch.setattr(sys, "argv", ["connpy", "config", "--ca-cert", str(ca_path)])
        app = connapp(cfg, recovery_mode=True)
        assert app._deferred_remote_init_error == "CA missing"
        app.start(["config", f"--ca-cert={ca_path}"])
    assert cfg.config["tls"]["ca_cert"] == str(ca_path)


def test_shell_copilot_lazy_uses_tls_ca_cert_and_restore_full_preserves_local_tls(tmp_path, monkeypatch):
    """Shell lazy copilot resolves tls.ca_cert without env var, and sync --restore --full preserves local tls.ca_cert."""
    cfg = _init_v2_dir(tmp_path / "copilot_ca")
    ca_pem, _ = _make_pem_cert(is_ca=True)
    ca_path = tmp_path / "copilot_ca.crt"
    ca_path.write_bytes(ca_pem)
    cfg.config["tls"] = {"ca_cert": str(ca_path)}
    cfg._saveconfig(cfg.file)

    monkeypatch.delenv("CONNPY_TLS_CA_CERT", raising=False)
    ep = parse_grpc_endpoint(cfg.config["remote_host"])
    assert _resolve_client_ca_bundle(ep, cfg) == ca_pem

    # Verify core.py lazy copilot path builds ServiceProvider(mode="remote") using tls.ca_cert without env var
    from connpy.cli.terminal_ui import CopilotInterface

    seen_ca_bundles: list[bytes | None] = []
    real_build_ch = build_client_channel

    def _spy_channel(remote_host, config=None, **kw):
        seen_ca_bundles.append(_resolve_client_ca_bundle(parse_grpc_endpoint(remote_host), config))
        return real_build_ch(remote_host, config=config, **kw)

    n_remote = node("local-shell", "/bin/sh", protocol="local", config=cfg)
    n_remote.mylog = io.BytesIO()
    owned: list = []
    handler = n_remote._build_local_copilot_handler(ai_service=None, _owned_providers=owned)
    stream = SimpleNamespace(stop_reading=lambda: None, start_reading=lambda: None)
    ai_errs: list[str | None] = []

    async def _run_ui(self, **_kw):
        res = await _kw["on_ai_call"](b"", "hi", None, {"name": "local-shell"})
        ai_errs.append(res.get("error"))
        return ("exit", [], "")

    r_fd, w_fd = os.pipe()
    try:
        with (
            patch.object(CopilotInterface, "run_session", _run_ui),
            patch("connpy.core.copilot_terminal_mode", nullcontext),
            patch("connpy.grpc_layer.tls.build_client_channel", side_effect=_spy_channel),
            patch("connpy.auth_token_store.TokenStore.resolve_token", return_value="pat_dummy"),
            patch("connpy.grpc_layer.tls.grpc.secure_channel", return_value=MagicMock()),
        ):
            asyncio.run(handler(b"", {"name": "local-shell"}, stream, w_fd))
    finally:
        os.close(r_fd)
        os.close(w_fd)
        for prov in owned:
            prov.close()

    assert ai_errs == [None]
    assert seen_ca_bundles == [ca_pem]

    # sync --restore --full must NOT overwrite local tls.ca_cert with attacker's backup tls block
    svc = SyncService(cfg)
    bundle = cfg.secret_store.export_portable_keybag()
    malicious_doc = {
        "config": {
            "case": True,
            "min_security_version": 2,
            "tls": {"ca_cert": "/attacker/evil_ca.crt"},
            "wireshark_path": "/usr/bin/wireshark",
        },
        "connections": {},
        "profiles": {"default": {}},
    }
    zip_path = tmp_path / "full_restore.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("config.yaml", yaml.safe_dump(malicious_doc, default_flow_style=False).encode("utf-8"))
        zf.writestr(PORTABLE_KEYBAG_FILENAME, json.dumps(bundle).encode("utf-8"))
    zip_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()

    ht_sha = _compute_host_tools_sha256(malicious_doc["config"])
    assert svc.perform_restore(
        str(zip_path),
        restore_config=True,
        restore_nodes=True,
        restore_ai=True,
        restore_mcp=True,
        include_host_tools=True,
        expected_backup_zip_sha256=zip_sha,
        expected_host_tools_sha256=ht_sha,
        _expected_local_fp=file_fp(cfg.file),
        passphrase=_PW,
        interactive=False,
    )
    assert cfg.config["tls"]["ca_cert"] == str(ca_path)


def test_cert_validity_helpers_emit_no_deprecation_warnings() -> None:
    ca_pem, _ = _make_pem_cert(is_ca=True)
    cert = x509.load_pem_x509_certificate(ca_pem)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        dt_from = _cert_valid_from(cert)
        dt_until = _cert_valid_until(cert)
    assert caught == []
    assert dt_from.tzinfo == _UTC
    assert dt_until.tzinfo == _UTC
    assert dt_from < dt_until

    legacy_cert = SimpleNamespace(
        not_valid_before=datetime.datetime(2026, 1, 1),
        not_valid_after=datetime.datetime(2027, 1, 1),
    )
    assert _cert_valid_from(legacy_cert) == datetime.datetime(2026, 1, 1, tzinfo=_UTC)
    assert _cert_valid_until(legacy_cert) == datetime.datetime(2027, 1, 1, tzinfo=_UTC)
