"""SPEC-31: Backend & Core Completion Engine verification suite."""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import io
import json
import os
import sqlite3
import stat
import threading
import time
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import grpc
import pytest
import yaml

from connpy.cli.run_handler import RunHandler
from connpy.configfile import configfile
from connpy.core import node
from connpy.exceptions import ConnpyError, InvalidConfigurationError
from connpy.grpc_layer import connpy_pb2, connpy_pb2_grpc, tls
from connpy.grpc_layer.server import (
    CompletionServicer,
    NodeServicer,
    _build_and_start_grpc_server,
)
from connpy.grpc_layer.stubs import (
    UNIMPLEMENTED_REPROBE_TTL_SECONDS,
    CompletionStub,
    ExecutionStub,
    NodeStub,
)
from connpy.grpc_layer.user_registry import UserRegistry
from connpy.mcp_server import ConnpyMCPServer
from connpy.secret_store import (
    COMMAND_HISTORY_DB_FILENAME,
    COMMAND_HISTORY_JOURNAL_FILENAME,
    COMMAND_HISTORY_SHM_FILENAME,
    COMMAND_HISTORY_WAL_FILENAME,
    KEYBAG_FILENAME,
    SERVER_BACKUP_BLOCKED_FILENAMES,
    VAULT_KEYSET_FILENAME,
    SecretStore,
    generate_node_unique_id,
)
from connpy.services.completion_service import (
    _OS_CATALOG,
    ALL_CISCO_COMPLETION_SCOPES,
    CISCO_SUB_PLATFORMS,
    COMPLETION_SYNC_FILENAME,
    COMPLETION_SYNC_SCHEMA_VERSION,
    MAX_COMPLETION_SYNC_BYTES,
    MAX_INGEST_EVENTS,
    MAX_NODE_SCOPE_HISTORY,
    MAX_RECORD_BATCH_SIZE,
    MAX_SNIPPETS,
    MAX_SNIPPETS_JSON_BYTES,
    MAX_TIMESTAMP_FUTURE_SKEW_MS,
    MAX_TIMESTAMP_PAST_SKEW_MS,
    MAX_USE_COUNT,
    MAX_USER_HISTORY,
    SYNC_CAP_PER_OS_FAMILY,
    CompletionService,
    CompletionStore,
    CompletionStoreHub,
    TerminalLineTracker,
    _hub_key,
    _row_completion_scope,
    _StoreClosedError,
    classify_completion_risk_tier,
    enqueue_captured_commands_nowait,
    is_node_history_enabled,
    normalize_completion_os_alias,
    parse_and_validate_sync_snapshot,
    resolve_completion_os_family,
    resolve_completion_os_scope,
    should_drop_command,
)
from connpy.services.config_service import ConfigService
from connpy.services.execution_service import ExecutionService
from connpy.services.node_service import NodeService
from connpy.services.provider import ServiceProvider
from connpy.services.sync_service import SyncService
from connpy.utils import (
    ALT_SCREEN_CSI_RE,
    KEEPALIVE_BLOCKED_TAIL_RE,
    TRAILING_INCOMPLETE_ALT_RE,
    TRAILING_SPACE_BEFORE_ANSI_RE,
    VERTICAL_CURSOR_UP_RE,
    clean_cisco_scrolling,
)

_UTC = datetime.timezone.utc  # noqa: UP017


@pytest.fixture(autouse=True)
def _clean_completion_hub():
    CompletionStoreHub.evict_all(drain=False)
    yield
    CompletionStoreHub.evict_all(drain=False)


def _make_config(
    cfg_dir: Path,
    *,
    connections: dict | None = None,
    profiles: dict | None = None,
    config_section: dict | None = None,
) -> configfile:
    cfg_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg_dir, 0o700)
    conf_path = cfg_dir / "config.yaml"
    doc = {
        "config": config_section if config_section is not None else {},
        "connections": connections if connections is not None else {},
        "profiles": profiles if profiles is not None else {},
    }
    conf_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    os.chmod(conf_path, 0o600)
    return configfile(conf=str(conf_path))


def _run_bounded(fn, *, timeout: float = 15.0, label: str = "call") -> Any:
    box: list[tuple[bool, Any]] = []

    def _target() -> None:
        try:
            box.append((True, fn()))
        except BaseException as exc:  # noqa: BLE001
            box.append((False, exc))

    t = threading.Thread(target=_target, daemon=True)
    t.start()
    t.join(timeout=timeout)
    if t.is_alive():
        raise TimeoutError(f"{label} did not finish within {timeout}s")
    if not box:
        raise RuntimeError(f"{label} exited without result")
    ok, val = box[0]
    if ok:
        return val
    raise val


def _wait_for_rows(db_path: Path, expected_count: int, timeout: float = 3.0) -> list[tuple]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if db_path.exists():
            conn = sqlite3.connect(str(db_path))
            try:
                rows = conn.execute(
                    "SELECT id, node_scope, os_family, cli_mode, command, use_count FROM command_history ORDER BY id ASC"
                ).fetchall()
            except sqlite3.OperationalError:
                rows = []
            finally:
                conn.close()
            if len(rows) >= expected_count:
                return rows
        time.sleep(0.02)
    if not db_path.exists():
        return []
    conn = sqlite3.connect(str(db_path))
    try:
        return conn.execute(
            "SELECT id, node_scope, os_family, cli_mode, command, use_count FROM command_history ORDER BY id ASC"
        ).fetchall()
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 1. SQLite 0600, O_NOFOLLOW, Lazy Creation & Single _hub_key Symlink Identity
# ---------------------------------------------------------------------------


def test_lazy_creation_0600_wal_and_symlink_rejection(tmp_path: Path):
    cfg = _make_config(
        tmp_path / "ws",
        connections={
            "r1": {
                "type": "connection",
                "host": "10.0.0.1",
                "protocol": "ssh",
                "tags": {"os": "iosxe"},
            }
        },
    )
    svc = CompletionService(cfg)
    db_path = tmp_path / "ws" / COMMAND_HISTORY_DB_FILENAME

    # Read-only operations MUST NOT create command_history.db
    boot = svc.get_bootstrap(node_id="r1")
    assert boot["meta"]["os_family"] == "nos_cisco"
    assert boot["candidates"]
    assert svc.suggest_commands(query="show", node_id="r1")
    assert svc.list_snippets() == []
    assert svc.delete_history_entry(command="show version") == 0
    assert svc.clear_history(all=True) == 0
    assert svc.delete_snippet(snippet_id="missing") is False
    assert CompletionStoreHub.export_sync_snapshot_bytes(cfg) is None
    assert not db_path.exists()

    # First write creates 0600 WAL DB
    rec = svc.record_commands(node_id="r1", commands=["show version"])
    assert rec == {"recorded": 1, "dropped": 0, "deduplicated": False}
    assert db_path.exists()
    assert stat.S_IMODE(os.lstat(db_path).st_mode) == 0o600
    for suffix in ("-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if p.exists():
            assert stat.S_IMODE(os.lstat(p).st_mode) == 0o600

    # Existing 0644 DB tightened back to 0600 on reopen
    CompletionStoreHub.evict_all(drain=True)
    os.chmod(db_path, 0o644)
    svc.record_commands(node_id="r1", commands=["show inventory"])
    assert stat.S_IMODE(os.lstat(db_path).st_mode) == 0o600

    # Symlink rejection on DB and sidecars (-wal, -shm, -journal)
    target = tmp_path / "outside.db"
    target.write_bytes(b"")
    for fname in (
        COMMAND_HISTORY_DB_FILENAME,
        COMMAND_HISTORY_WAL_FILENAME,
        COMMAND_HISTORY_SHM_FILENAME,
        COMMAND_HISTORY_JOURNAL_FILENAME,
    ):
        d = tmp_path / f"sym_{fname}"
        cfg_s = _make_config(d)
        (d / fname).symlink_to(target)
        svc_s = CompletionService(cfg_s)
        with pytest.raises(InvalidConfigurationError):
            svc_s.record_commands(commands=["show version"])


def test_single_hub_key_symlink_defaultdir_identity(tmp_path: Path):
    real_dir = tmp_path / "real_cfg"
    _make_config(real_dir)
    sym_dir = tmp_path / "link_cfg"
    sym_dir.symlink_to(real_dir)

    cfg_link = configfile(conf=str(sym_dir / "config.yaml"))
    cfg_link_2 = SimpleNamespace(defaultdir=str(sym_dir))

    assert _hub_key(cfg_link) == _hub_key(cfg_link_2)
    store1 = CompletionStoreHub.get_store(cfg_link)
    assert enqueue_captured_commands_nowait(
        cfg_link_2,
        node_id="r1",
        commands=("show version",),
        os_hint="iosxe",
    ) is True
    store2 = CompletionStoreHub.get_store(cfg_link_2)
    assert store1 is store2
    store1.close(drain=True)
    # Symlinked parent_dir MUST be rejected fail-closed by _open_validated_sqlite_connection
    assert not (real_dir / COMMAND_HISTORY_DB_FILENAME).exists()

    # Non-symlinked real_dir resolves both callers to the same store and persists rows
    cfg_real_a = configfile(conf=str(real_dir / "config.yaml"))
    cfg_real_b = SimpleNamespace(defaultdir=str(real_dir))
    assert _hub_key(cfg_real_a) == _hub_key(cfg_real_b)
    sr_a = CompletionStoreHub.get_store(cfg_real_a)
    assert enqueue_captured_commands_nowait(
        cfg_real_b,
        node_id="r1",
        commands=("show version",),
        os_hint="iosxe",
    ) is True
    assert sr_a is CompletionStoreHub.get_store(cfg_real_b)
    sr_a.close(drain=True, drain_timeout=2.0)
    rows = _wait_for_rows(real_dir / COMMAND_HISTORY_DB_FILENAME, 1)
    assert len(rows) == 1
    assert rows[0][4] == "show version"


# ---------------------------------------------------------------------------
# 2. Input Bounds & parse_and_validate_sync_snapshot Negative Tests
# ---------------------------------------------------------------------------


def test_input_bounds_and_snapshot_validation_negative(tmp_path: Path):
    cfg = _make_config(tmp_path / "bounds")
    svc = CompletionService(cfg)

    with pytest.raises(InvalidConfigurationError):
        svc.get_bootstrap(node_id="x" * 257)
    with pytest.raises(InvalidConfigurationError):
        svc.get_bootstrap(os_hint="x" * 65)
    with pytest.raises(InvalidConfigurationError):
        svc.get_bootstrap(protocol="ssh;bad")
    with pytest.raises(InvalidConfigurationError):
        svc.get_bootstrap(protocol="p" * 65)
    with pytest.raises(InvalidConfigurationError):
        svc.suggest_commands(query="q" * 257)
    with pytest.raises(InvalidConfigurationError):
        svc.list_snippets(folder_scope="f" * 129)
    with pytest.raises(InvalidConfigurationError):
        svc.get_bootstrap(cli_mode="invalid")
    with pytest.raises(InvalidConfigurationError):
        svc.upsert_snippet(snippet_id="bad id!", title="t", command_template="show version")
    with pytest.raises(InvalidConfigurationError):
        svc.record_commands(commands=["show version"] * (MAX_RECORD_BATCH_SIZE + 1))
    with pytest.raises(InvalidConfigurationError):
        svc.clear_history()
    with pytest.raises(InvalidConfigurationError):
        svc.record_commands(client_event_id="has space", commands=["show version"])
    with pytest.raises(InvalidConfigurationError):
        svc.record_commands(node_id="bad\x00node", commands=["show version"])

    # Empty snippet_id generates UUIDv4
    sn = svc.upsert_snippet(title="Check Ver", command_template="show version", os_family="nos_cisco")
    assert len(sn["snippet_id"]) == 36
    assert sn["snippet_id"].count("-") == 4

    # Sync snapshot negative cases
    now_ms = int(time.time() * 1000)
    cmd = "show version"
    cmd_hash = hashlib.sha256(cmd.encode("utf-8")).hexdigest()
    good_h = {
        "node_scope": "node:abc",
        "last_node_id": "r1",
        "os_family": "nos_cisco",
        "os_alias": "iosxe",
        "protocol": "ssh",
        "cli_mode": "exec",
        "command": cmd,
        "cmd_hash": cmd_hash,
        "use_count": 3,
        "first_seen_ms": now_ms - 10_000,
        "last_used_ms": now_ms - 1_000,
    }
    good_s = {
        "snippet_id": "sn-1",
        "title": "Ver",
        "command_template": "show version",
        "description": "ok",
        "os_family": "nos_cisco",
        "protocol": "ssh",
        "folder_scope": "",
        "pinned": False,
        "use_count": 0,
        "last_used_ms": 0,
        "updated_ms": now_ms - 1_000,
    }
    valid_snap = parse_and_validate_sync_snapshot(
        json.dumps({"schema_version": 1, "top_history": [good_h], "snippets": [good_s]})
    )
    assert valid_snap["snippets"][0]["last_used_ms"] == 0

    # Timestamp clamping (past & future) and first_seen_ms <= last_used_ms
    skewed_h = {
        **good_h,
        "first_seen_ms": now_ms + 999_999_999,
        "last_used_ms": 1,
    }
    parsed_skew = parse_and_validate_sync_snapshot(
        json.dumps({"schema_version": 1, "top_history": [skewed_h], "snippets": []})
    )
    res_h = parsed_skew["top_history"][0]
    assert res_h["last_used_ms"] >= max(1, now_ms - MAX_TIMESTAMP_PAST_SKEW_MS - 5000)
    assert res_h["first_seen_ms"] <= res_h["last_used_ms"]

    future_h = {**good_h, "last_used_ms": now_ms + 999_999_999}
    parsed_fut = parse_and_validate_sync_snapshot(
        json.dumps({"schema_version": 1, "top_history": [future_h], "snippets": []})
    )
    assert parsed_fut["top_history"][0]["last_used_ms"] <= now_ms + MAX_TIMESTAMP_FUTURE_SKEW_MS + 5000

    bad_payloads = [
        b"{" + b" " * (MAX_COMPLETION_SYNC_BYTES + 10) + b"}",
        json.dumps({"schema_version": 1, "extra": 1, "top_history": [], "snippets": []}),
        json.dumps({"schema_version": 2, "top_history": [], "snippets": []}),
        '{"schema_version": 1, "top_history": [], "snippets": [], "bad": NaN}',
        json.dumps({"schema_version": 1, "top_history": [{**good_h, "last_used_ms": -5}], "snippets": []}),
        json.dumps({"schema_version": 1, "top_history": [{**good_h, "use_count": True}], "snippets": []}),
        json.dumps({"schema_version": 1, "top_history": [{**good_h, "use_count": 0}], "snippets": []}),
        json.dumps({"schema_version": 1, "top_history": [{**good_h, "use_count": MAX_USE_COUNT + 1}], "snippets": []}),
        json.dumps({"schema_version": 1, "top_history": [{**good_h, "cmd_hash": "0" * 64}], "snippets": []}),
        json.dumps({"schema_version": 1, "top_history": [], "snippets": [{**good_s, "snippet_id": f"s{i}"} for i in range(MAX_SNIPPETS + 1)]}),
        json.dumps({"schema_version": 1, "top_history": [], "snippets": [{**good_s, "snippet_id": f"b{i}", "description": "d" * 512} for i in range(420)]}),
    ]
    # Confirm last payload exceeds 192 KiB snippets JSON
    assert len(json.dumps(json.loads(bad_payloads[-1])["snippets"]).encode("utf-8")) > MAX_SNIPPETS_JSON_BYTES
    for bad in bad_payloads:
        with pytest.raises(InvalidConfigurationError):
            parse_and_validate_sync_snapshot(bad)


# ---------------------------------------------------------------------------
# 3. Fail-Closed DROP Sanitizer, Env Over-Match & Non-False-Positives
# ---------------------------------------------------------------------------


def test_drop_sanitizer_and_history_enabled_matrix(tmp_path: Path):
    cfg = _make_config(
        tmp_path / "san",
        profiles={
            "hist_off": {"tags": {"os": "linux", "history": False}},
            "hist_on": {"tags": {"os": "linux", "history": "yes"}},
            "hist_chain": {"tags": "@hist_off"},
        },
    )
    assert is_node_history_enabled(None, config=cfg) is True
    assert is_node_history_enabled("", config=cfg) is True
    assert is_node_history_enabled("legacy_tag", config=cfg) is True
    assert is_node_history_enabled(False, config=cfg) is False
    assert is_node_history_enabled({"history": False}, config=cfg) is False
    assert is_node_history_enabled({"history": 0}, config=cfg) is False
    assert is_node_history_enabled({"history": "false"}, config=cfg) is False
    assert is_node_history_enabled({"history": "0"}, config=cfg) is False
    assert is_node_history_enabled({"history": "invalid"}, config=cfg) is False
    assert is_node_history_enabled("@missing_profile", config=cfg) is False
    assert is_node_history_enabled("@hist_off", config=None) is False
    assert is_node_history_enabled("@hist_chain", config=cfg) is False
    assert is_node_history_enabled("@hist_on", config=cfg) is True

    must_drop = [
        " show version",
        "\tshow version",
        "y",
        "n",
        "yes",
        "no",
        "exit",
        "quit",
        "logout",
        "a",
        "x" * 1025,
        "show\x00version",
        "echo [REDACTED]",
        "MONKEY=1",
        "export TURNKEY=x",
        "PASSWORD=secret",
        "API_TOKEN=abc123",
        "cli --token abc",
        "cli --password=xyz",
        "cli --api-key=123",
        "curl https://alice:s3cr3t@example.com/api",
        "mysql -u root -psecret",
        "redis-cli -a secret PING",
        "sshpass -p hunter2 ssh user@host",
        "curl -u admin:pass https://host",
        "docker login -u me -p tok registry.local",
        "vault login s.abc",
        "openssl enc -aes-256-cbc -pass pass:foo",
        "gpg2 --passphrase secret -d f.gpg",
        "passwd alice",
        "sudo chpasswd",
        "kubectl create secret generic s --from-literal=k=v",
        "ALTER USER u IDENTIFIED BY 'pw'",
        "SELECT PASSWORD('abc')",
        "SET PASSWORD FOR 'a'='b'",
        "\\password alice",
        "ldapsearch -x -w secret",
        "smbclient -U alice%secret //host/share",
        "htpasswd -nb alice secret",
        "sqlcmd -S host -P secret",
        "mongosh -u admin -p secret",
        "ssh-keygen -t rsa -N secret",
        "net user alice Secret123",
    ]
    for cmd in must_drop:
        assert should_drop_command(cmd, known_secrets=("MyVaultSecret!",)) is True, cmd
    assert should_drop_command("echo MyVaultSecret!", known_secrets=("MyVaultSecret!",)) is True
    assert should_drop_command("show version", incognito=True) is True
    assert should_drop_command("show version", history_enabled=False) is True

    must_allow = [
        "show ip ospf neighbor",
        "grep -r token_count src/",
        "cat /etc/passwd",
        "show bgp ipv4 unicast summary",
        "kubectl get pods -n kube-system",
        "mysql -u root -P 3306 db",
    ]
    for cmd in must_allow:
        assert should_drop_command(cmd) is False, cmd

    svc = CompletionService(cfg)
    res = svc.record_commands(commands=must_drop + must_allow, os_hint="linux")
    assert res["recorded"] == len(must_allow)
    assert res["dropped"] == len(must_drop)
    db_path = tmp_path / "san" / COMMAND_HISTORY_DB_FILENAME
    conn = sqlite3.connect(str(db_path))
    try:
        stored = [r[0] for r in conn.execute("SELECT command FROM command_history").fetchall()]
    finally:
        conn.close()
    assert set(stored) == set(must_allow)
    assert all("[REDACTED" not in c for c in stored)


# ---------------------------------------------------------------------------
# 4. Quotas, Multi-Process Count, move_node & client_event_id Idempotency
# ---------------------------------------------------------------------------


def test_quotas_move_node_and_idempotency(tmp_path: Path):
    cfg = _make_config(
        tmp_path / "q",
        connections={
            "f1": {"type": "folder"},
            "r1": {
                "type": "connection",
                "host": "10.0.0.1",
                "protocol": "ssh",
                "unique_id": "uid-r1",
                "tags": {"os": "iosxe"},
            },
        },
    )
    svc = CompletionService(cfg)

    # Idempotency via client_event_id
    r1 = svc.record_commands(node_id="r1", commands=["show version"], client_event_id="evt-1")
    r2 = svc.record_commands(node_id="r1", commands=["show version"], client_event_id="evt-1")
    assert r1 == {"recorded": 1, "dropped": 0, "deduplicated": False}
    assert r2 == {"recorded": 1, "dropped": 0, "deduplicated": True}

    # move_node preserves node:<unique_id> history
    NodeService(cfg).move_node("r1", "r1@f1")
    boot = svc.get_bootstrap(node_id="r1@f1")
    assert boot["meta"]["node_scope"] == "node:uid-r1"
    assert any(c["command"] == "show version" and c["source"] == "node_history" for c in boot["candidates"])

    # Per-scope quota 525 -> 500
    for batch_i in range(6):
        cmds = [f"show item {batch_i * 100 + j}" for j in range(100) if batch_i * 100 + j < 525]
        if cmds:
            svc.record_commands(node_id="r1@f1", commands=cmds)
    db_path = tmp_path / "q" / COMMAND_HISTORY_DB_FILENAME
    conn = sqlite3.connect(str(db_path))
    try:
        cnt = conn.execute(
            "SELECT COUNT(*) FROM command_history WHERE node_scope = 'node:uid-r1'"
        ).fetchone()[0]
    finally:
        conn.close()
    assert cnt == MAX_NODE_SCOPE_HISTORY

    # Global quota 5200 -> 5000 across 11 scopes
    store = CompletionStoreHub.get_store(cfg)
    now_ms = int(time.time() * 1000)
    with store._db_lock:
        c = store._ensure_conn_locked(create=True)
        assert c is not None
        rows = []
        for s_idx in range(11):
            sc = f"node:bulk-{s_idx}"
            for i in range(473):
                if len(rows) >= 5200:
                    break
                cmd = f"show bulk {s_idx} {i}"
                ch = hashlib.sha256(cmd.encode("utf-8")).hexdigest()
                rows.append((sc, f"n{s_idx}", "nos_cisco", "iosxe", "ssh", "exec", cmd, ch, 1, now_ms + i, now_ms + i))
        c.execute("BEGIN IMMEDIATE")
        c.execute("DELETE FROM command_history")
        c.executemany(
            "INSERT INTO command_history (node_scope, last_node_id, os_family, os_alias, protocol, cli_mode, command, cmd_hash, use_count, first_seen_ms, last_used_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            rows,
        )
        c.execute("COMMIT")
        store._counts_dirty = True
    # Trigger quota prune via a single new insert from another CompletionService handle
    svc.record_commands(node_id="r1@f1", commands=["show final trigger"])
    conn2 = sqlite3.connect(str(db_path))
    try:
        total = conn2.execute("SELECT COUNT(*) FROM command_history").fetchone()[0]
    finally:
        conn2.close()
    assert total == MAX_USER_HISTORY

    # Ingest event cap 1024 pruning
    with store._db_lock:
        c = store._ensure_conn_locked(create=True)
        assert c is not None
        c.execute("BEGIN IMMEDIATE")
        c.executemany(
            "INSERT OR REPLACE INTO completion_ingest_events (client_event_id, recorded_count, dropped_count, created_ms) VALUES (?,?,?,?)",
            [(f"old-{i}", 1, 0, now_ms - 10000 + i) for i in range(MAX_INGEST_EVENTS + 50)],
        )
        c.execute("COMMIT")
    svc.record_commands(node_id="r1@f1", commands=["show evt prune"], client_event_id="evt-cap-last")
    conn3 = sqlite3.connect(str(db_path))
    try:
        evt_total = conn3.execute("SELECT COUNT(*) FROM completion_ingest_events").fetchone()[0]
    finally:
        conn3.close()
    assert evt_total == MAX_INGEST_EVENTS


# ---------------------------------------------------------------------------
# 5. Worker Idle-Exit vs finally: Interleaving, Inline Drain & Eviction
# ---------------------------------------------------------------------------


def test_worker_idle_exit_vs_finally_interleaving_and_inline_drain(tmp_path: Path):
    db_path = tmp_path / "race" / COMMAND_HISTORY_DB_FILENAME
    db_path.parent.mkdir(parents=True, exist_ok=True)
    store = CompletionStore(str(db_path))

    entered_finally = threading.Event()
    release_finally = threading.Event()

    def _hook():
        if not entered_finally.is_set():
            entered_finally.set()
            release_finally.wait(timeout=3.0)

    store._test_before_finally_hook = _hook

    assert store.enqueue_nowait({"node_id": "r1", "os_hint": "iosxe", "entries": [("show first", "exec")]}) is True
    assert entered_finally.wait(timeout=3.0)
    w1 = threading.enumerate()
    w1_threads = [t for t in w1 if t.name == "connpy-completion-capture"]
    assert len(w1_threads) == 1

    # Enqueue B2 while W1 is paused between idle in-lock return and finally:
    assert store.enqueue_nowait({"node_id": "r1", "os_hint": "iosxe", "entries": [("show second", "exec")]}) is True
    w2 = store._worker_thread
    assert w2 is not None and w2 is not w1_threads[0]
    assert store._worker_running is True

    # Release W1: W1's finally MUST NOT clobber W2!
    release_finally.set()
    w1_threads[0].join(timeout=3.0)
    assert store._worker_thread in (w2, None)
    if store._worker_thread is w2:
        w2.join(timeout=3.0)

    rows = _wait_for_rows(db_path, 2)
    assert {r[4] for r in rows} == {"show first", "show second"}
    store.close(drain=True)

    # Inline caller drain counterexample: pending batches with NO worker alive
    db_path2 = tmp_path / "drain" / COMMAND_HISTORY_DB_FILENAME
    db_path2.parent.mkdir(parents=True, exist_ok=True)
    store2 = CompletionStore(str(db_path2))
    store2._pending_batches.append({"node_id": "r2", "os_hint": "linux", "entries": [("ip addr show", "exec")]})
    store2._worker_running = False
    store2._worker_thread = None
    store2.close(drain=True, drain_timeout=1.0)
    assert store2._conn is None
    assert store2.enqueue_nowait({"node_id": "r2", "entries": [("uname -a", "exec")]}) is False
    with pytest.raises(_StoreClosedError):
        store2.record_commands(
            meta={"node_scope": "global", "os_family": "linux", "os_alias": "linux", "protocol": "ssh", "history_enabled": True},
            node_id="",
            items=[("uname -a", "exec", int(time.time() * 1000))],
        )
    rows2 = _wait_for_rows(db_path2, 1)
    assert [r[4] for r in rows2] == ["ip addr show"]

    # drain=False drops pending batch without writing
    db_path3 = tmp_path / "nodrain" / COMMAND_HISTORY_DB_FILENAME
    db_path3.parent.mkdir(parents=True, exist_ok=True)
    store3 = CompletionStore(str(db_path3))
    store3._pending_batches.append({"node_id": "r3", "os_hint": "linux", "entries": [("uptime", "exec")]})
    store3.close(drain=False)
    assert not db_path3.exists()


def test_lock_free_on_registry_evict_after_delete_user(tmp_path: Path):
    srv_dir = tmp_path / "srv"
    _make_config(srv_dir)
    registry = UserRegistry(str(srv_dir))
    registry.user_service.create_user("alice", "AlicePass123!")
    prov = registry.get_provider("alice")
    prov.completion.record_commands(commands=["show version"], os_hint="iosxe")
    assert len(CompletionStoreHub._stores) == 1

    servicer = CompletionServicer(
        ServiceProvider(configfile(conf=str(srv_dir / "config.yaml")), mode="local", enforce_context=False),
        registry=registry,
    )
    registry.register_evict_callback(servicer.on_registry_evict)
    registry.user_service.delete_user("alice")

    # on_registry_evict MUST NOT invoke user_service at all
    with patch.object(registry.user_service, "get_user", side_effect=AssertionError("must not call user_service")):
        registry.evict("alice")
    assert len(CompletionStoreHub._stores) == 0


# ---------------------------------------------------------------------------
# 6. Backup Exclusion, connpy sync Top-N Merge & Non-Fatal Step B Fault
# ---------------------------------------------------------------------------


def test_backup_exclusion_sync_roundtrip_and_step_b_fault(tmp_path: Path):
    for fn in (
        COMMAND_HISTORY_DB_FILENAME,
        COMMAND_HISTORY_WAL_FILENAME,
        COMMAND_HISTORY_SHM_FILENAME,
        COMMAND_HISTORY_JOURNAL_FILENAME,
    ):
        assert fn in SERVER_BACKUP_BLOCKED_FILENAMES

    # Empty workspace backup omits completion_sync.json and does not create DB
    ws_empty = tmp_path / "ws_empty"
    cfg_empty = _make_config(ws_empty)
    bundle_empty = ConfigService(cfg_empty).export_user_backup_bundle(username="bob")
    assert not (ws_empty / COMMAND_HISTORY_DB_FILENAME).exists()
    with zipfile.ZipFile(io.BytesIO(bundle_empty["archive_bytes"]), "r") as zf:
        assert COMPLETION_SYNC_FILENAME not in zf.namelist()

    # Populated workspace exports deterministic completion_sync.json
    ws_src = tmp_path / "ws_src"
    cfg_src = _make_config(
        ws_src,
        connections={
            "r1": {
                "type": "connection",
                "host": "10.0.0.1",
                "unique_id": "uid-sync",
                "tags": {"os": "iosxe"},
            }
        },
    )
    svc_src = CompletionService(cfg_src)
    svc_src.record_commands(node_id="r1", commands=["show version", "show ip route"])
    svc_src.upsert_snippet(snippet_id="sn-sync", title="BGP", command_template="show ip bgp summary", os_family="nos_cisco", pinned=True)

    b1 = ConfigService(cfg_src).export_user_backup_bundle(username="alice")
    b2 = ConfigService(cfg_src).export_user_backup_bundle(username="alice")
    with zipfile.ZipFile(io.BytesIO(b1["archive_bytes"]), "r") as zf1, zipfile.ZipFile(io.BytesIO(b2["archive_bytes"]), "r") as zf2:
        c1 = zf1.read(COMPLETION_SYNC_FILENAME)
        c2 = zf2.read(COMPLETION_SYNC_FILENAME)
    assert c1 == c2
    assert len(c1) <= MAX_COMPLETION_SYNC_BYTES

    # Corrupt completion_sync.json fails closed BEFORE Step 1 (config.yaml intact)
    ws_dst = tmp_path / "ws_dst"
    cfg_dst = _make_config(ws_dst, config_section={"idletime": 42})
    orig_yaml = (ws_dst / "config.yaml").read_text(encoding="utf-8")
    corrupt_zip = tmp_path / "corrupt.zip"
    with zipfile.ZipFile(corrupt_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("config.yaml", yaml.safe_dump({"config": {"idletime": 999}, "connections": {}, "profiles": {}}))
        zf.writestr(COMPLETION_SYNC_FILENAME, b'{"schema_version": 999}')
    assert SyncService(cfg_dst).perform_restore(str(corrupt_zip), interactive=False) is False
    assert (ws_dst / "config.yaml").read_text(encoding="utf-8") == orig_yaml

    # Step B fault injection: config.yaml stays committed, perform_restore returns True, error captured
    good_zip = tmp_path / "good.zip"
    with zipfile.ZipFile(good_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("config.yaml", yaml.safe_dump({"config": {"idletime": 77}, "connections": {}, "profiles": {}}))
        zf.writestr(COMPLETION_SYNC_FILENAME, c1)
    sync_dst = SyncService(cfg_dst)
    with patch.object(CompletionStoreHub, "merge_sync_snapshot", side_effect=RuntimeError("disk full")):
        ok = sync_dst.perform_restore(str(good_zip), interactive=False)
    assert ok is True
    assert sync_dst.last_completion_merge_error == "disk full"
    assert yaml.safe_load((ws_dst / "config.yaml").read_text(encoding="utf-8"))["config"]["idletime"] == 77

    # ConfigService.import_user_backup_bundle surfaces completion_merge_error
    with patch.object(CompletionStoreHub, "merge_sync_snapshot", side_effect=RuntimeError("sqlite locked")):
        imp_res = ConfigService(cfg_dst).import_user_backup_bundle(archive_bytes=good_zip.read_bytes(), username="alice")
    assert imp_res["completion_merge_error"] == "sqlite locked"

    # Normal import merges history & snippets
    ws_ok = tmp_path / "ws_ok"
    cfg_ok = _make_config(ws_ok)
    res_ok = ConfigService(cfg_ok).import_user_backup_bundle(archive_bytes=b1["archive_bytes"], username="alice")
    assert res_ok["completion_merge_error"] is None
    assert len(CompletionService(cfg_ok).list_snippets()) == 1

    # _restore_remote_user_backup_impl preserves completion_sync.json across clean_zip_buf
    captured_import: dict = {}

    class _FakeRemoteCfg:
        def export_user_backup(self, issue_restore_challenge=False):
            return {"restore_challenge_nonce": "nonce-1", "username": "alice", "inventory_sha256": "abc"}

        def import_user_backup(self, **kwargs):
            captured_import.update(kwargs)

    fake_app = SimpleNamespace(
        config=cfg_ok,
        services=SimpleNamespace(config_remote=_FakeRemoteCfg(), config_svc=_FakeRemoteCfg()),
    )
    sync_ok = SyncService(cfg_ok)
    with patch.object(sync_ok, "_call_list_backups_compat", return_value=[{"id": "bkp-1", "timestamp": "1"}]), patch.object(
        sync_ok,
        "download_file",
        side_effect=lambda _fid, dst: Path(dst).write_bytes(good_zip.read_bytes()) or True,
    ):
        assert sync_ok._restore_remote_user_backup_impl(fake_app, interactive=False) is True
    with zipfile.ZipFile(io.BytesIO(captured_import["archive_bytes"]), "r") as zf_rem:
        assert COMPLETION_SYNC_FILENAME in zf_rem.namelist()


# ---------------------------------------------------------------------------
# 7. Frecency, Locked-Vault risk_tier, Scoped {var} Exclusion & @MethodHook
# ---------------------------------------------------------------------------


def test_frecency_locked_vault_risk_tier_and_scoped_var_exclusion(tmp_path: Path):
    ws = tmp_path / "enc_ws"
    ws.mkdir(parents=True, exist_ok=True)
    os.chmod(ws, 0o700)
    uid_r1 = generate_node_unique_id()
    uid_r2 = generate_node_unique_id()
    vault_pw = "CorrectHorseVault99!"
    bundle = SecretStore.build_initial_migration_bundle(
        dir_hash16="0" * 16,
        passphrase=vault_pw,
        kdf_params={"time_cost": 1, "memory_cost": 8192, "parallelism": 1},
        include_keyring_slot=False,
    )
    kb_path = ws / KEYBAG_FILENAME
    kb_path.write_text(json.dumps(bundle["keybag_dict"], indent=2), encoding="utf-8")
    os.chmod(kb_path, 0o600)
    ks_path = ws / VAULT_KEYSET_FILENAME
    ks_path.write_text(bundle["keyset_public_id"] + "\n", encoding="utf-8")
    os.chmod(ks_path, 0o600)
    init_store = SecretStore(str(ws))
    init_store.unlock_with_passphrase(vault_pw, cache_session=False)
    enc_pw = init_store.encrypt(
        "SuperSecretRouterPw!",
        owner_scope=f"node:{uid_r1}",
        field_type="node.password",
    )
    init_store.lock(local_only=True)

    cfg = _make_config(
        ws,
        config_section={"min_security_version": 2},
        connections={
            "r1": {
                "type": "connection",
                "host": "10.0.0.1",
                "unique_id": uid_r1,
                "password": enc_pw,
                "tags": {"os": "iosxe"},
            },
            "r2": {
                "type": "connection",
                "host": "10.0.0.2",
                "unique_id": uid_r2,
                "tags": {"os": "iosxe"},
            },
        },
    )
    # Lock secret store so any decryption raises
    store = cfg.secret_store
    assert store is not None
    store.lock(local_only=True)
    assert store.is_unlocked() is False

    svc = CompletionService(cfg)
    with patch.object(store, "decrypt", side_effect=AssertionError("must not decrypt")):
        svc.record_commands(node_id="r1", commands=["show ip route"])
        svc.record_commands(node_id="r2", commands=["show bgp summary"])
        svc.upsert_snippet(
            title="Iface",
            command_template="show interface {iface}",
            os_family="nos_cisco",
            pinned=True,
        )
        boot = svc.get_bootstrap(node_id="r1")
    sources = [c["source"] for c in boot["candidates"]]
    assert sources[0] == "node_history"
    assert "snippet" in sources
    assert "os_history" in sources
    assert "catalog" in sources
    assert sources.index("node_history") < sources.index("snippet") < sources.index("os_history") < sources.index("catalog")

    assert classify_completion_risk_tier("show interface {iface}", os_family="nos_cisco") == "L0_READONLY"
    assert classify_completion_risk_tier("show version; reload", os_family="nos_cisco") == "L2_DESTRUCTIVE"
    assert classify_completion_risk_tier("$(evil)", os_family="linux") == "UNKNOWN_CMD"

    # Scoped Option A {var} rule in ExecutionService.run_commands
    ws_var = tmp_path / "var_ws"
    cfg_var = _make_config(
        ws_var,
        connections={
            "n1": {
                "type": "connection",
                "host": "10.0.0.9",
                "protocol": "ssh",
                "unique_id": "uid-var",
                "tags": {"os": "linux"},
            }
        },
    )
    exec_svc = ExecutionService(cfg_var, enforce_context=False)

    class _FakeNodes:
        def __init__(self, node_data, config=None):
            self.status = dict.fromkeys(node_data, 0)
            self.fallback_used = {}
            self.durations_ms = {}

        def run(self, **kwargs):
            return {k: "ok" for k in self.status}

    with patch("connpy.services.execution_service.Nodes", _FakeNodes):
        # variables=None: literal brace commands MUST be captured!
        exec_svc.run_commands(
            "n1",
            ["awk '{print $1}' /etc/hosts", "find /tmp -exec stat {} \\;"],
            variables=None,
        )
        CompletionStoreHub.get_store(cfg_var).close(drain=True, drain_timeout=2.0)
        rows_lit = _wait_for_rows(ws_var / COMMAND_HISTORY_DB_FILENAME, 2)
        assert {r[4] for r in rows_lit} == {"awk '{print $1}' /etc/hosts", "find /tmp -exec stat {} \\;"}

        # Clear and test variables={...}: templates MUST be excluded!
        CompletionService(cfg_var).clear_history(all=True)
        exec_svc.run_commands(
            "n1",
            ["show version", "set-auth {custom_var}", "neighbor 10.0.0.2 password {pw}", "show interface {iface}"],
            variables={"custom_var": "TopSecretToken99", "pw": "ab", "iface": "Gi0/1"},
        )
        CompletionStoreHub.get_store(cfg_var).close(drain=True, drain_timeout=2.0)
        rows_var = _wait_for_rows(ws_var / COMMAND_HISTORY_DB_FILENAME, 1)
        assert [r[4] for r in rows_var] == ["show version"]


def test_method_hook_and_node_service_incognito(tmp_path: Path):
    ws = tmp_path / "inc_ws"
    cfg = _make_config(
        ws,
        connections={
            "n1": {
                "type": "connection",
                "host": "127.0.0.1",
                "protocol": "ssh",
                "tags": {"os": "iosxe"},
            }
        },
    )
    hook_seen: list[dict] = []

    def _pre_hook(*args, **kwargs):
        hook_seen.append(dict(kwargs))
        return args, kwargs

    node.interact.register_pre_hook(_pre_hook)
    target_cls = getattr(node, "cls", node)
    try:
        with patch.object(target_cls, "_connect", return_value=True), patch.object(
            target_cls, "_setup_interact_environment"
        ), patch.object(target_cls, "_teardown_interact_environment"), patch.object(
            target_cls, "_async_interact_loop", new=lambda *a, **k: asyncio.sleep(0)
        ), patch("connpy.core.LocalStream"):
            NodeService(cfg, enforce_context=False).connect_node("n1", incognito=True)
    finally:
        if _pre_hook in node.interact.pre_hooks:
            node.interact.pre_hooks.remove(_pre_hook)

    assert any(kw.get("incognito") is True for kw in hook_seen)
    assert not (ws / COMMAND_HISTORY_DB_FILENAME).exists()


# ---------------------------------------------------------------------------
# 8. TerminalLineTracker, Catch-All Zero-IO, E2E TLS gRPC & 300s UNIMPLEMENTED
# ---------------------------------------------------------------------------


def test_terminal_line_tracker_and_shared_utils_regexes():
    assert node._TRAILING_INCOMPLETE_ALT_RE is TRAILING_INCOMPLETE_ALT_RE
    assert node._ALT_SCREEN_CSI_RE is ALT_SCREEN_CSI_RE
    assert node._VERTICAL_CURSOR_UP_RE is VERTICAL_CURSOR_UP_RE
    assert node._TRAILING_SPACE_BEFORE_ANSI_RE is TRAILING_SPACE_BEFORE_ANSI_RE
    assert node._KEEPALIVE_BLOCKED_TAIL_RE is KEEPALIVE_BLOCKED_TAIL_RE
    assert callable(clean_cisco_scrolling)

    now = [100.0]
    tracker = TerminalLineTracker(os_family="nos_cisco", protocol="ssh", clock=lambda: now[0])

    # Tab completion echoed from stdout
    tracker.on_output(b"Router#")
    tracker.on_input(b"show ver\t")
    tracker.on_output(b"show version")
    tracker.on_input(b"\r")
    assert tracker.on_output(b"\r\nCisco IOS\r\nRouter#") == [("show version", "exec")]

    # Config mode detection (Cisco)
    tracker.on_output(b"Router(config)#")
    tracker.on_input(b"interface Gi0/1\r")
    assert tracker.on_output(b"interface Gi0/1\r\n") == [("interface Gi0/1", "config")]

    # Single-chunk paste + delayed echo
    tracker.on_output(b"Router#")
    tracker.on_input(b"show ip route\r")
    assert tracker.on_output(b"show ip route\r\nCodes: C\r\n") == [("show ip route", "exec")]

    # Bash ignorespace preserved
    linux_tr = TerminalLineTracker(os_family="linux", protocol="ssh", clock=lambda: now[0])
    linux_tr.on_output(b"user@host:~$ ")
    linux_tr.on_input(b" secret_cmd\r")
    out_sp = linux_tr.on_output(b" secret_cmd\r\n")
    assert out_sp == [(" secret_cmd", "exec")]
    assert should_drop_command(out_sp[0][0]) is True

    # Password prompt suppressed
    linux_tr.on_output(b"Password: ")
    linux_tr.on_input(b"mysecret\r")
    assert linux_tr.on_output(b"\r\n") == []

    # Fragmented alt_screen enter & exit
    linux_tr.on_output(b"user@host:~$ \x1b[?10")
    linux_tr.on_output(b"49h")
    assert linux_tr.alt_screen_active is True
    linux_tr.on_input(b"vim foo\r")
    assert linux_tr.on_output(b"user@host:~$ vim foo\r\n") == []
    linux_tr.on_output(b"\x1b[?1049l")
    assert linux_tr.alt_screen_active is False

    # Ctrl+C cancels pending enter
    tracker.on_output(b"Router#")
    tracker.on_input(b"reload\x03")
    assert tracker.on_output(b"^C\r\nRouter#") == []

    # Expired enter TTL (>5.0s)
    tracker.on_output(b"Router#")
    tracker.on_input(b"show clock\r")
    now[0] += 6.0
    assert tracker.on_output(b"show clock\r\n") == []

    # 6WIND and Junos cli_mode
    sw_tr = TerminalLineTracker(os_family="nos_6wind", protocol="ssh", clock=lambda: now[0])
    sw_tr.on_output(b"vrouter running config#")
    sw_tr.on_input(b"show interface\r")
    assert sw_tr.on_output(b"show interface\r\n") == [("show interface", "config")]

    jn_tr = TerminalLineTracker(os_family="nos_junos", protocol="ssh", clock=lambda: now[0])
    jn_tr.on_output(b"user@junos# ")
    jn_tr.on_input(b"show | compare\r")
    assert jn_tr.on_output(b"show | compare\r\n") == [("show | compare", "config")]

    # termios ECHO == 0 suppresses capture on local protocol
    import termios

    loc_tr = TerminalLineTracker(os_family="linux", protocol="local", child_fd=0, clock=lambda: now[0])
    with patch.object(termios, "tcgetattr", return_value=[0, 0, 0, 0, 0, 0, []]):
        loc_tr.on_output(b"user@host:~$ ")
        loc_tr.on_input(b"secret_entry\r")
    assert loc_tr.on_output(b"secret_entry\r\n") == []


def test_catch_all_enqueue_zero_syscalls_and_mock_configs(tmp_path: Path):
    assert enqueue_captured_commands_nowait(None, node_id="r1", commands=("show version",)) is False
    assert enqueue_captured_commands_nowait(MagicMock(), node_id="r1", commands=("show version",)) is False

    ws = tmp_path / "zero_io"
    cfg = _make_config(ws)
    caller_tid = threading.get_ident()
    caller_syscalls: list[str] = []
    real_lstat = os.lstat
    real_connect = sqlite3.connect

    def _spy_lstat(path, *args, **kwargs):
        if threading.get_ident() == caller_tid:
            caller_syscalls.append(f"lstat:{path}")
        return real_lstat(path, *args, **kwargs)

    def _spy_connect(database, *args, **kwargs):
        if threading.get_ident() == caller_tid:
            caller_syscalls.append(f"connect:{database}")
        return real_connect(database, *args, **kwargs)

    # Must execute 0 lstat/sqlite3.connect syscalls on calling thread while worker persists normally
    with patch("os.lstat", side_effect=_spy_lstat), patch(
        "sqlite3.connect", side_effect=_spy_connect
    ):
        assert enqueue_captured_commands_nowait(
            cfg,
            node_id="r1",
            commands=("show version",),
            os_hint="iosxe",
        ) is True
        assert caller_syscalls == []
    CompletionStoreHub.get_store(cfg).close(drain=True, drain_timeout=2.0)
    assert len(_wait_for_rows(ws / COMMAND_HISTORY_DB_FILENAME, 1)) == 1


def test_e2e_tls_grpc_completion_skip_history_and_interact_branches(tmp_path: Path):
    srv_dir = tmp_path / "grpc_srv"
    _make_config(srv_dir, config_section={"require_auth": True})
    (srv_dir / "server.yaml").write_text(
        yaml.safe_dump({"require_auth": True}),
        encoding="utf-8",
    )
    os.chmod(srv_dir / "server.yaml", 0o600)
    _srv_key, _srv_crt, ca_bytes = tls.ensure_local_server_pki(str(srv_dir / "certs"))

    registry = UserRegistry(str(srv_dir))
    registry.user_service.create_user("alice", "AlicePass123!")
    registry.user_service.create_user("bob", "BobPass123!")
    for uname in ("alice", "bob"):
        u_dir = srv_dir / "users" / uname
        _make_config(
            u_dir,
            connections={
                "r1": {
                    "type": "connection",
                    "host": "10.0.0.1",
                    "protocol": "ssh",
                    "unique_id": f"uid-{uname}",
                    "tags": {"os": "iosxe"},
                }
            },
        )

    bound_ports: list[int] = []
    orig_grpc_srv = grpc.server

    def _cap_srv(*args, **kwargs):
        s = orig_grpc_srv(*args, **kwargs)
        orig_add = s.add_secure_port

        def _add_cap(addr, creds):
            p = orig_add(addr, creds)
            bound_ports.append(p)
            return p

        s.add_secure_port = _add_cap
        return s

    cfg = configfile(conf=str(srv_dir / "config.yaml"))
    with patch("connpy.grpc_layer.server.grpc.server", side_effect=_cap_srv):
        server = _build_and_start_grpc_server(cfg, port=0, bind_host="127.0.0.1")
    free_port = bound_ports[0]
    raw_ch = None
    try:
        creds = grpc.ssl_channel_credentials(root_certificates=ca_bytes)
        raw_ch = grpc.secure_channel(
            f"127.0.0.1:{free_port}",
            creds,
            options=[("grpc.enable_http_proxy", 0)],
        )
        auth_stub = connpy_pb2_grpc.AuthServiceStub(raw_ch)
        alice_tok = auth_stub.login(
            connpy_pb2.LoginRequest(username="alice", password="AlicePass123!"),
            timeout=10.0,
        ).token
        bob_tok = auth_stub.login(
            connpy_pb2.LoginRequest(username="bob", password="BobPass123!"),
            timeout=10.0,
        ).token

        class _BearerIntercept(grpc.UnaryUnaryClientInterceptor, grpc.UnaryStreamClientInterceptor):
            def __init__(self, tok: str):
                self._tok = tok

            def _add(self, d):
                md = list(d.metadata) if d.metadata is not None else []
                md.append(("authorization", f"Bearer {self._tok}"))
                return d._replace(metadata=md)

            def intercept_unary_unary(self, cont, d, req):
                return cont(self._add(d), req)

            def intercept_unary_stream(self, cont, d, req):
                return cont(self._add(d), req)

        alice_ch = grpc.intercept_channel(raw_ch, _BearerIntercept(alice_tok))
        bob_ch = grpc.intercept_channel(raw_ch, _BearerIntercept(bob_tok))
        alice_comp = CompletionStub(alice_ch, f"127.0.0.1:{free_port}")
        bob_comp = CompletionStub(bob_ch, f"127.0.0.1:{free_port}")
        alice_exec = ExecutionStub(alice_ch, f"127.0.0.1:{free_port}")

        # Exercise all 8 CompletionService RPCs + multi-user isolation
        rec = alice_comp.record_commands(
            node_id="r1",
            commands=["show alice secretless"],
            client_event_id="ev-a1",
            timeout=10.0,
        )
        assert rec["recorded"] == 1
        assert alice_comp.get_bootstrap(node_id="r1", timeout=10.0)["meta"]["node_scope"] == "node:uid-alice"
        assert any(c["command"] == "show alice secretless" for c in alice_comp.suggest_commands(query="alice", node_id="r1", timeout=10.0))
        assert not any(c["command"] == "show alice secretless" for c in bob_comp.suggest_commands(query="alice", node_id="r1", timeout=10.0))
        sn = alice_comp.upsert_snippet(title="AliceSnip", command_template="show version", os_family="nos_cisco", pinned=True, timeout=10.0)
        assert len(alice_comp.list_snippets(timeout=10.0)) == 1
        assert len(bob_comp.list_snippets(timeout=10.0)) == 0
        assert alice_comp.delete_snippet(snippet_id=sn["snippet_id"], timeout=10.0) is True
        assert alice_comp.delete_history_entry(node_id="r1", command="show alice secretless", timeout=10.0) == 1
        alice_comp.record_commands(node_id="r1", commands=["show ip route"], timeout=10.0)
        assert alice_comp.clear_history(all=True, timeout=10.0) == 1

        # Remote execution with skip_history_capture=True captures 0 rows on server
        class _FakeNodes:
            def __init__(self, node_data, config=None):
                self.status = dict.fromkeys(node_data, 0)
                self.fallback_used = {}
                self.durations_ms = {}

            def run(self, **kwargs):
                return {k: "ok" for k in self.status}

        with patch("connpy.services.execution_service.Nodes", _FakeNodes):
            _run_bounded(
                lambda: alice_exec.run_commands(["r1"], ["show automated run"], capture_history=False),
                label="alice_exec.run_commands(capture_history=False)",
            )
            script_file = tmp_path / "script.txt"
            script_file.write_text("show script cmd\n", encoding="utf-8")
            _run_bounded(
                lambda: alice_exec.run_cli_script("r1", str(script_file), capture_history=False),
                label="alice_exec.run_cli_script(capture_history=False)",
            )
            CompletionStoreHub.evict_all(drain=True)
            assert alice_comp.suggest_commands(query="automated", node_id="r1", timeout=10.0) == []
            assert alice_comp.suggest_commands(query="script", node_id="r1", timeout=10.0) == []

            # Direct capture_history=True DOES capture on server
            _run_bounded(
                lambda: alice_exec.run_commands(["r1"], ["show operator run"], capture_history=True),
                label="alice_exec.run_commands(capture_history=True)",
            )
            assert len(_wait_for_rows(srv_dir / "users" / "alice" / COMMAND_HISTORY_DB_FILENAME, 1)) >= 1
    finally:
        try:
            if raw_ch is not None:
                _run_bounded(raw_ch.close, timeout=10.0, label="raw_ch.close")
        finally:
            _run_bounded(lambda: server.stop(0), timeout=10.0, label="server.stop(0)")

    # Verify all 4 branches of NodeServicer.interact_node forward incognito + emit session_meta
    u_cfg = _make_config(
        tmp_path / "u_branches",
        connections={
            "base": {
                "type": "connection",
                "host": "10.0.0.5",
                "protocol": "ssh",
                "tags": {"os": "iosxe", "prompt": r"Router#"},
            }
        },
    )
    u_prov = ServiceProvider(u_cfg, mode="local", enforce_context=False)
    ns = NodeServicer(u_prov)
    branch_payloads = [
        connpy_pb2.InteractRequest(id="base", incognito=True),
        connpy_pb2.InteractRequest(id="dyn", incognito=True, connection_params_json=json.dumps({"base_node": "base", "host": "10.0.0.6"})),
        connpy_pb2.InteractRequest(id="dyn", incognito=True, connection_params_json=json.dumps({"base_node": "missing", "host": "10.0.0.7"})),
        connpy_pb2.InteractRequest(id="dyn", incognito=False, connection_params_json=json.dumps({"host": "10.0.0.8", "tags": {"os": "linux"}})),
    ]
    seen_incognito: list[bool] = []
    node_cls = getattr(node, "cls", node)
    real_node_init = node_cls.__init__

    def _spy_init(self, *args, **kwargs):
        seen_incognito.append(bool(kwargs.get("incognito", False)))
        return real_node_init(self, *args, **kwargs)

    ctx = MagicMock()
    with patch.object(node_cls, "__init__", _spy_init), patch.object(node_cls, "_connect", return_value=True), patch.object(
        node_cls, "_setup_interact_environment"
    ), patch.object(node_cls, "_teardown_interact_environment"), patch.object(
        node_cls, "_async_interact_loop", new=lambda *a, **k: asyncio.sleep(0)
    ), patch("asyncio.run", side_effect=lambda coro: coro.close()):
        for req in branch_payloads:
            frames = _run_bounded(
                lambda r=req: list(ns.interact_node(iter([r]), ctx)),
                label=f"ns.interact_node({req.id})",
            )
            ok_frame = next(f for f in frames if f.success)
            assert ok_frame.HasField("session_meta")
            assert ok_frame.session_meta.history_enabled is (not req.incognito)
    assert seen_incognito == [True, True, True, False]

    # Verify RunHandler playbooks (:1185, :1472) & ConnpyMCPServer pass capture_history=False
    fake_exec = MagicMock()

    def _capture_run(nodes_filter, commands, variables=None, parallel=10, timeout=20, folder=None, prompt=None, on_node_complete=None, capture_history=True):
        return {"r1": {"output": "ok", "status": 0}}

    fake_exec.run_commands = MagicMock(side_effect=_capture_run)
    app_mock = SimpleNamespace(
        services=SimpleNamespace(
            execution=fake_exec,
            nodes=SimpleNamespace(list_nodes=lambda _f: ["r1"]),
        )
    )
    rh = RunHandler(app_mock)
    pb_path = tmp_path / "pb.yaml"
    pb_path.write_text(
        yaml.safe_dump({
            "tasks": [{
                "name": "t1",
                "action": "run",
                "nodes": ["r1"],
                "commands": ["show version"],
                "output": "stdout",
            }]
        }),
        encoding="utf-8",
    )
    rh.cli_run(yaml.safe_load(pb_path.read_text())["tasks"][0], pre_resolved_nodes=["r1"])
    assert fake_exec.run_commands.call_args.kwargs["capture_history"] is False
    fake_exec.run_commands.reset_mock()
    with pytest.raises(SystemExit) as exc_info:
        rh._yaml_run_json(SimpleNamespace(data=[str(pb_path)]))
    assert exc_info.value.code == 0
    assert fake_exec.run_commands.call_args.kwargs["capture_history"] is False

    fake_exec.run_commands.reset_mock()
    mcp = object.__new__(ConnpyMCPServer)
    snap = SimpleNamespace(
        services=SimpleNamespace(execution=fake_exec),
        config=SimpleNamespace(config={}),
    )
    with patch.object(mcp, "_build_mcp_results_list", return_value=([], set())), patch.object(
        mcp, "_safe_context_name", return_value="default"
    ), patch.object(mcp, "_compute_exec_status", return_value="success"):
        mcp._execute_run_locked(snap=snap, pinned_filter="^r1$", commands=["show version"])
    assert fake_exec.run_commands.call_args.kwargs["capture_history"] is False


def test_legacy_unimplemented_300s_ttl_reprobe():
    now = [10.0]

    class _FakeUnimplErr(grpc.RpcError):
        def code(self):
            return grpc.StatusCode.UNIMPLEMENTED

        def details(self):
            return "Method not found"

    calls = {"boot": 0, "upsert": 0, "del": 0}
    mode = {"legacy": True}

    def _boot(req):
        calls["boot"] += 1
        if mode["legacy"]:
            raise _FakeUnimplErr()
        return connpy_pb2.CompletionBootstrapResponse()

    def _upsert(req):
        calls["upsert"] += 1
        if mode["legacy"]:
            raise _FakeUnimplErr()
        return connpy_pb2.SnippetEntry(snippet_id="s1", title=req.title, command_template=req.command_template)

    def _del(req):
        calls["del"] += 1
        if mode["legacy"]:
            raise _FakeUnimplErr()
        return connpy_pb2.DeleteSnippetResponse(deleted=True)

    stub = CompletionStub(MagicMock(), "host:8048", clock=lambda: now[0])
    stub.stub = SimpleNamespace(
        get_bootstrap=_boot,
        suggest_commands=_boot,
        record_commands=_boot,
        delete_history_entry=_boot,
        clear_history=_boot,
        list_snippets=_boot,
        upsert_snippet=_upsert,
        delete_snippet=_del,
    )
    mut_cb = MagicMock()
    stub._on_remote_mutation = mut_cb

    res = stub.get_bootstrap(node_id="r1")
    assert res["candidates"] == []
    assert calls["boot"] == 1
    assert stub._remote_unsupported is True

    # Short-circuits within 300s TTL
    now[0] += 100.0
    assert stub.get_bootstrap(node_id="r1")["candidates"] == []
    assert calls["boot"] == 1

    # Write RPCs ALWAYS hit live RPC and do NOT fire _on_remote_mutation on UNIMPLEMENTED
    with pytest.raises(ConnpyError) as ei1:
        stub.upsert_snippet(title="t", command_template="show version")
    assert ei1.value.grpc_code == grpc.StatusCode.UNIMPLEMENTED
    with pytest.raises(ConnpyError) as ei2:
        stub.delete_snippet(snippet_id="s1")
    assert ei2.value.grpc_code == grpc.StatusCode.UNIMPLEMENTED
    assert calls["upsert"] == 1
    assert calls["del"] == 1
    mut_cb.assert_not_called()

    # Re-probes after 300s TTL expires and clears latch on success
    now[0] += UNIMPLEMENTED_REPROBE_TTL_SECONDS
    mode["legacy"] = False
    stub.get_bootstrap(node_id="r1")
    assert calls["boot"] == 2
    assert stub._remote_unsupported is False

    # Legacy NodeStub session_meta absent -> last_session_meta is None
    ns_stub = NodeStub(MagicMock(), "host:8048")
    ns_stub.stub = SimpleNamespace(
        interact_node=lambda _it: iter([connpy_pb2.InteractResponse(success=True)]),
        get_node_details=lambda _r: connpy_pb2.StructResponse(),
    )
    with patch("termios.tcgetattr", return_value=[0] * 7), patch("termios.tcsetattr"), patch(
        "tty.setraw"
    ), patch("sys.stdin") as mock_stdin:
        mock_stdin.fileno.return_value = 0
        _run_bounded(lambda: ns_stub.connect_node("r1"), label="ns_stub.connect_node")
        assert ns_stub.last_session_meta is None
        _run_bounded(
            lambda: ns_stub.connect_dynamic({"host": "10.0.0.1"}),
            label="ns_stub.connect_dynamic",
        )
        assert ns_stub.last_session_meta is None


# ---------------------------------------------------------------------------
# 9. SPEC-37: clean_cisco_scrolling, log_cleaner, OS parity & TerminalLineTracker
# ---------------------------------------------------------------------------


def test_spec37_clean_cisco_scrolling_ansi_edits_vs_genuine_dollar_scroll():
    import importlib.util
    import sys

    from connpy import utils as connpy_utils
    from connpy.mcp_core import policy as mcp_policy

    # Normal ANSI CUB/CHA/backspace/IRM/RIS edits without '$' scroll marker
    assert clean_cisco_scrolling("show statx\x1b[1D\x1b[Ke") == "show state"
    assert clean_cisco_scrolling("show statx\x1b[1D \x1b[1De") == "show state"
    assert clean_cisco_scrolling("show xxxxx\x1b[5Dip route\x1b[K") == "show ip route"
    assert clean_cisco_scrolling("show xxxxx\x08\x08\x08\x08\x08\x1b[Kstate") == "show state"
    assert clean_cisco_scrolling("6WIND-PE1> sh\x1b[12Gshow state") == "6WIND-PE1> show state"
    assert connpy_utils.log_cleaner("show route\x1b[5D\x1b[4hip \x1b[4l") == "show ip route"
    assert connpy_utils.log_cleaner("abc\x1b[5G\x1b[4hx\x1b[4l") == "abc x"
    assert connpy_utils.log_cleaner("garbage\x1b[4h\x1bc6WIND-PE1> show") == "6WIND-PE1> show"
    assert clean_cisco_scrolling("show route\x1b[5D\x1b[4hip \x1b[4l") == "show ip route"

    # Counterexamples: /bin/sh col-1 '$ ' prompt redraw (short & >40 chars) and short CUB before $VAR
    assert clean_cisco_scrolling("$ echx\x1b[1G$ echo") == "$ echo"
    long_sh = "$ echo very_long_argument_list_12345x\x1b[1G$ echo very_long_argument_list_12345\x1b[K"
    assert clean_cisco_scrolling(long_sh) == "$ echo very_long_argument_list_12345"
    assert clean_cisco_scrolling("user@host:~$ echo $FOO\x1b[4D$BAR") == "user@host:~$ echo $BAR"

    # Genuine Cisco IOS ($\r, \x08{8}$) and IOS-XR (\x1b[1G$) horizontal scroll preserved
    part1 = 'RP/0/RP0/CPU0:xrd#show interfaces * | inc "rate|up|descr$'
    part2 = 'up|descr|extra"'
    assert "show interfaces * | inc \"rate|up|descr|extra\"" in clean_cisco_scrolling(
        part1 + "\r" + part2
    )
    assert "show interfaces * | inc \"rate|up|descr|extra\"" in clean_cisco_scrolling(
        part1[:-1] + "\x1b[1G$" + part2
    )
    assert clean_cisco_scrolling("Router#show ip rout\x08\x08\x08\x08\x08\x08\x08\x08$ip route brief") == (
        "Router#show ip route brief"
    )

    # Non-CSI ECMA-48/VT100/xterm escape stripping & bounded CSI allocation (DoS/OOM guard)
    assert connpy_utils.log_cleaner("\x1b[32m6WIND-PE1>\x1b(B\x1b[m ") == "6WIND-PE1>"
    assert clean_cisco_scrolling("\x1b[32m6WIND-PE1>\x1b(B\x1b[m ") == "6WIND-PE1>"
    assert connpy_utils.log_cleaner("Password:\x1b(B\x1b[m ") == "Password:"
    assert KEEPALIVE_BLOCKED_TAIL_RE.search(connpy_utils.log_cleaner("Password:\x1b(B\x1b[m ")) is not None
    assert connpy_utils.log_cleaner("\x1b[?1h\x1b=:\x1b[K") == ":"
    assert connpy_utils.log_cleaner("a\x1b)0\x1b#8\x1b=\x1b>\x1b7\x1b8b") == "ab"
    assert connpy_utils.log_cleaner("a\x1b[12;3") == "a"
    assert connpy_utils.log_cleaner("a\x1b(") == "a"
    assert len(connpy_utils.log_cleaner("abc\x1b[9999999999Gx")) <= connpy_utils.MAX_LOG_LINE_COLS
    assert len(connpy_utils.log_cleaner("abc\x1b[9999999999@x")) <= connpy_utils.MAX_LOG_LINE_COLS
    assert (
        len(connpy_utils.log_cleaner("abc\x1b[4h\x1b[9999999999Gx"))
        <= connpy_utils.MAX_LOG_LINE_COLS
    )
    assert (
        len(connpy_utils.log_cleaner("abc\x1b[" + "9" * 5000 + "G"))
        <= connpy_utils.MAX_LOG_LINE_COLS
    )
    long_line = "x" * 5000
    assert connpy_utils.log_cleaner(long_line + "\x1b[3Dyyy") == "x" * 4997 + "yyy"

    # Exhaustive resolve_os_family parity across utils, mcp_core.policy, and standalone hud_mux
    assert connpy_utils.OS_FAMILIES == mcp_policy.OS_FAMILIES
    assert connpy_utils.OS_ALIAS_MAP == mcp_policy.OS_ALIAS_MAP

    hud_path = Path(__file__).resolve().parents[1] / "cli" / "hud_mux.py"
    spec = importlib.util.spec_from_file_location("hud_mux_standalone_spec37", str(hud_path))
    assert spec is not None and spec.loader is not None
    standalone_mux = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = standalone_mux
    try:
        spec.loader.exec_module(standalone_mux)
    finally:
        sys.modules.pop(spec.name, None)

    samples: list[Any] = [
        "",
        None,
        123,
        "unknown",
        "custom os!",
        " 6WIND  ",
        "Cisco IOS-XR",
        "IOS_XE",
        "ARISTA_EOS",
        "Ubuntu",
        "bad\x00os",
        "x" * 260,
    ]
    for fam_aliases in mcp_policy.OS_FAMILIES.values():
        samples.extend(sorted(fam_aliases))
    samples.extend(mcp_policy.OS_ALIAS_MAP.keys())
    samples.extend(mcp_policy.OS_ALIAS_MAP.values())
    for sample in samples:
        expected = mcp_policy.resolve_os_family(sample)
        assert connpy_utils.resolve_os_family(sample) == expected, f"utils mismatch for {sample!r}"
        assert standalone_mux.resolve_os_family(sample) == expected, (
            f"standalone hud_mux mismatch for {sample!r}"
        )


def test_spec37_terminal_line_tracker_6wind_prompt_ignorespace_midline_symbols_and_wraps():
    now = [200.0]

    # 1. Custom 6WIND prompt_regex without trailing whitespace: resting, split, single-chunk & accept payload
    sw = TerminalLineTracker(
        prompt_regex="6WIND-PE1>", os_family="6wind", protocol="ssh", clock=lambda: now[0]
    )
    sw.on_output(b"6WIND-PE1> ")
    sw.on_input(b"show state\r")
    assert sw.on_output(b"show state\r\n") == [("show state", "exec")]

    # Split-chunk resting prompt
    sw.on_output(b"6WIND-PE1>")
    sw.on_output(b" ")
    sw.on_input(b"show config\r")
    assert sw.on_output(b"show config\r\n") == [("show config", "exec")]

    # Single-chunk prompt+command without prior resting prompt
    sw_single = TerminalLineTracker(
        prompt_regex="6WIND-PE1>", os_family="6wind", protocol="ssh", clock=lambda: now[0]
    )
    sw_single.on_input(b"show state\r")
    assert sw_single.on_output(b"6WIND-PE1> show state\r\n") == [("show state", "exec")]

    # Single-chunk ignorespace (2 spaces: 1 delimiter + 1 user leading space)
    sw_sp = TerminalLineTracker(
        prompt_regex="6WIND-PE1>", os_family="6wind", protocol="ssh", clock=lambda: now[0]
    )
    sw_sp.on_input(b" secret\r")
    out_sp = sw_sp.on_output(b"6WIND-PE1>  secret\r\n")
    assert out_sp == [(" secret", "exec")]
    assert should_drop_command(out_sp[0][0]) is True

    # Accept payload (\x05\x15cmd vs \x05\x15 secret)
    sw.on_output(b"6WIND-PE1> ")
    sw.on_input(b"\x05\x15show state\r")
    assert sw.on_output(b"show state\r\n") == [("show state", "exec")]

    sw.on_output(b"6WIND-PE1> ")
    sw.on_input(b"\x05\x15 secret\r")
    out_acc_sp = sw.on_output(b" secret\r\n")
    assert out_acc_sp == [(" secret", "exec")]
    assert should_drop_command(out_acc_sp[0][0]) is True

    # Colored bash prompt preserves trailing space and ignorespace
    lx = TerminalLineTracker(os_family="linux", protocol="ssh", clock=lambda: now[0])
    lx.on_output(b"\x1b[32muser@host:~$ \x1b[0m")
    lx.on_input(b" secret\r")
    out_col = lx.on_output(b" secret\r\n")
    assert out_col == [(" secret", "exec")]
    assert should_drop_command(out_col[0][0]) is True

    # Double-space bash resting prompt
    lx.on_output(b"user@host:~$ ")
    lx.on_input(b" secret2\r")
    out_b2 = lx.on_output(b" secret2\r\n")
    assert out_b2 == [(" secret2", "exec")]
    assert should_drop_command(out_b2[0][0]) is True

    # Zero-space resting sh-5.1$ ignorespace (single-line)
    sh = TerminalLineTracker(os_family="linux", protocol="ssh", clock=lambda: now[0])
    sh.on_output(b"sh-5.1$")
    sh.on_input(b" secret\r")
    out_sh = sh.on_output(b" secret\r\n")
    assert out_sh == [(" secret", "exec")]
    assert should_drop_command(out_sh[0][0]) is True

    # Multiline backslash continuation with leading space on zero-space sh-5.1$ (and Ctrl+U on line 2)
    sh.on_output(b"sh-5.1$")
    sh.on_input(b" echo secret1 \\\r")
    assert sh.on_output(b" echo secret1 \\\r\n> ") == []
    sh.on_input(b"typo\x15secret2\r")
    out_ml_sp = sh.on_output(b"secret2\r\n")
    assert out_ml_sp == [(" echo secret1 secret2", "exec")]
    assert should_drop_command(out_ml_sp[0][0]) is True

    # 2. Phase-1 gRPC configure() re-evaluates buffered prompt without short-circuiting
    cfg_tr = TerminalLineTracker(os_family="unknown", protocol="ssh", clock=lambda: now[0])
    cfg_tr.on_output(b"admin>")
    cfg_tr.on_output(b"6WIND-PE1> ")
    cfg_tr.configure(prompt_regex="6WIND-PE1>", os_family="6wind")
    assert cfg_tr._last_prompt_prefix == "admin>6WIND-PE1> "
    cfg_tr.on_input(b"show state\r")
    assert cfg_tr.on_output(b"show state\r\n") == [("show state", "exec")]

    cfg_tr_cr = TerminalLineTracker(os_family="unknown", protocol="ssh", clock=lambda: now[0])
    cfg_tr_cr.on_output(b"admin>\r6WIND-PE1> ")
    cfg_tr_cr.configure(prompt_regex="6WIND-PE1>", os_family="6wind")
    assert cfg_tr_cr._last_prompt_prefix == "6WIND-PE1> "
    cfg_tr_cr.on_input(b"show state\r")
    assert cfg_tr_cr.on_output(b"show state\r\n") == [("show state", "exec")]

    # Ctrl+C clears cached prompt so in-place \r prompt redraw updates cli_mode
    cfg_tr.on_output(b"6WIND-PE1> ")
    cfg_tr.on_input(b"partial\x03")
    cfg_tr.on_output(b"\r6WIND-PE1 running config# ")
    assert cfg_tr._last_cli_mode == "config"
    cfg_tr.on_input(b"show config\r")
    assert cfg_tr.on_output(b"show config\r\n") == [("show config", "config")]

    # 3. Mid-line >, #, password: never clobber prompt; \rPassword: overwrite blocks capture
    lx.on_output(b"user@host:~$ ")
    lx.on_input(b"echo hello > /tmp/out.txt\r")
    lx.on_output(b"echo hello > ")
    assert lx._last_prompt_prefix == "user@host:~$ "
    assert lx.on_output(b"/tmp/out.txt\r\n") == [("echo hello > /tmp/out.txt", "exec")]

    sw.on_output(b"6WIND-PE1> ")
    sw.on_input(b"show state | match #1\r")
    assert sw.on_output(b"show state | match #1\r\n") == [("show state | match #1", "exec")]

    lx.on_output(b"user@host:~$ ")
    lx.on_input(b"grep -i password: /var/log/messages\r")
    lx.on_output(b"grep -i password: ")
    assert lx._last_prompt_blocked is False
    assert lx.on_output(b"/var/log/messages\r\n") == [
        ("grep -i password: /var/log/messages", "exec")
    ]

    lx.on_output(b"user@host:~$ ")
    lx.on_output(b"\rPassword: ")
    assert lx._last_prompt_blocked is True
    lx.on_input(b"s3cr3t\r")
    assert lx.on_output(b"\r\n") == []

    # 4. Soft wraps, 3-line Linux '\' continuation vs nos_6wind '\', show ?, reset_pending_line, cap
    sw.on_output(b"6WIND-PE1> ")
    sw.on_input(b"inter")
    assert sw.on_output(b"inter\r\n") == []
    sw.on_input(b"face\r")
    assert sw.on_output(b"face\r\n") == [("interface", "exec")]

    sw.on_output(b"6WIND-PE1> ")
    sw.on_input(b"inter ")
    assert sw.on_output(b"inter \x08\r\n") == []
    sw.on_input(b"face\r")
    assert sw.on_output(b"face\r\n") == [("inter face", "exec")]

    # 3-line Linux backslash continuation (no duplication of line 1)
    lx.on_output(b"user@host:~$ ")
    lx.on_input(b"echo one \\\r")
    assert lx.on_output(b"echo one \\\r\n> ") == []
    lx.on_input(b"two \\\r")
    assert lx.on_output(b"two \\\r\n> ") == []
    lx.on_input(b"three\r")
    assert lx.on_output(b"three\r\n") == [("echo one two three", "exec")]

    # nos_6wind command ending in '\' executes immediately on first Enter
    sw.on_output(b"6WIND-PE1> ")
    sw.on_input(b"show state \\\r")
    assert sw.on_output(b"show state \\\r\n") == [("show state \\", "exec")]

    # show ? help dump + re-printed prompt
    sw.on_output(b"6WIND-PE1> ")
    sw.on_input(b"show ?")
    assert sw.on_output(b"show ?\r\n  state  Show state\r\n  config Show config\r\n6WIND-PE1> show ") == []
    sw.on_input(b"state\r")
    assert sw.on_output(b"state\r\n") == [("show state", "exec")]

    # reset_pending_line() before Copilot prompt-changing execution
    sw.on_output(b"6WIND-PE1> ")
    sw.on_input(b"@explain")
    sw.reset_pending_line()
    assert sw.on_output(b"edit running\r\n6WIND-PE1 running config# ") == []
    assert sw._last_cli_mode == "config"
    sw.on_input(b"commit\r")
    assert sw.on_output(b"commit\r\n") == [("commit", "config")]

    # Wrap cap: >20 soft-wrapped lines bounded to <= 16 segments and <= 4096 chars
    sw.on_output(b"6WIND-PE1> ")
    sw.on_input(b"longcmd")
    for idx in range(25):
        sw.on_output(f"seg{idx:02d}_".encode() + b"x" * 20 + b"\r\n")
    assert len(sw._wrapped_segments) <= 16
    assert sum(len(s) for s in sw._wrapped_segments) <= 4096
    sw.on_input(b"\r")
    sw.on_output(b"end\r\n")
    assert sw._wrapped_segments == []
    assert sw._wrap_depth == 0

    # Non-CSI (B sequence never leaks into TerminalLineTracker prompts or Password: guard
    sw.on_output(b"\x1b[32m6WIND-PE1>\x1b(B\x1b[m ")
    assert sw._last_prompt_prefix == "6WIND-PE1> "
    assert sw._last_prompt_blocked is False
    sw.on_output(b"\rPassword:\x1b(B\x1b[m ")
    assert sw._last_prompt_blocked is True


# ---------------------------------------------------------------------------
# 10. SPEC-40: Cisco Sub-OS Separation (ios/iosxe, iosxr, nxos) & Counterexamples
# ---------------------------------------------------------------------------


def test_spec40_cisco_catalog_separation_and_risk_tiers(tmp_path: Path):
    from connpy.mcp_core import policy as mcp_policy

    # Read-only policy contract preserved untouched
    assert mcp_policy.OS_ALIAS_MAP["nos_cisco"] == "cisco"
    assert mcp_policy.OS_ALIAS_MAP["ios"] == "cisco"
    assert mcp_policy.resolve_os_family("cisco_ios_xr") == "unknown"

    assert CISCO_SUB_PLATFORMS == frozenset({"ios", "iosxr", "nxos"})
    assert ALL_CISCO_COMPLETION_SCOPES == frozenset({"ios", "iosxr", "nxos", "nos_cisco"})

    truth_rows = [
        ("ios", "nos_cisco", "ios", "ios"),
        ("cisco_ios", "nos_cisco", "ios", "ios"),
        ("cisco-ios", "nos_cisco", "ios", "ios"),
        ("Cisco IOS", "nos_cisco", "ios", "ios"),
        ("iosxe", "nos_cisco", "iosxe", "ios"),
        ("ios-xe", "nos_cisco", "iosxe", "ios"),
        ("cisco_xe", "nos_cisco", "iosxe", "ios"),
        ("Cisco IOS-XE", "nos_cisco", "iosxe", "ios"),
        ("cisco_ios_xe", "nos_cisco", "iosxe", "ios"),
        ("cisco-ios-xe", "nos_cisco", "iosxe", "ios"),
        ("cisco", "nos_cisco", "cisco", "ios"),
        ("iosxr", "nos_cisco", "iosxr", "iosxr"),
        ("ios-xr", "nos_cisco", "iosxr", "iosxr"),
        ("cisco_xr", "nos_cisco", "iosxr", "iosxr"),
        ("Cisco IOS XR", "nos_cisco", "iosxr", "iosxr"),
        ("cisco_ios_xr", "nos_cisco", "iosxr", "iosxr"),
        ("cisco-ios-xr", "nos_cisco", "iosxr", "iosxr"),
        ("nxos", "nos_cisco", "nxos", "nxos"),
        ("nx-os", "nos_cisco", "nxos", "nxos"),
        ("cisco_nxos", "nos_cisco", "nxos", "nxos"),
        ("Cisco NX-OS", "nos_cisco", "nxos", "nxos"),
        ("cisco-nxos", "nos_cisco", "nxos", "nxos"),
        ("cisco-nx-os", "nos_cisco", "nxos", "nxos"),
        ("cisco_nx_os", "nos_cisco", "nxos", "nxos"),
        ("nos_cisco", "nos_cisco", "nos_cisco", "nos_cisco"),
        ("ubuntu", "linux", "linux", "linux"),
        ("6wind", "nos_6wind", "6wind", "nos_6wind"),
        ("junos", "nos_junos", "junos", "nos_junos"),
        ("arista", "nos_arista", "arista", "nos_arista"),
        ("huawei", "unknown", "huawei", "huawei"),
        ("", "unknown", "", ""),
        ("   ", "unknown", "", ""),
        ("unknown", "unknown", "", "unknown"),
        ("cisco!bad", "unknown", "", "cisco!bad"),
    ]
    for raw_os, exp_fam, exp_wire_alias, exp_scope in truth_rows:
        assert resolve_completion_os_family(raw_os) == exp_fam, raw_os
        assert normalize_completion_os_alias(raw_os) == exp_wire_alias, raw_os
        assert resolve_completion_os_scope(raw_os) == exp_scope, raw_os

    assert set(_OS_CATALOG.keys()) == {
        "linux",
        "nos_6wind",
        "nos_junos",
        "nos_arista",
        "ios",
        "iosxr",
        "nxos",
    }
    for sub in ("ios", "iosxr", "nxos"):
        for cmd, _desc, _mode in _OS_CATALOG[sub]:
            assert should_drop_command(cmd) is False, (sub, cmd)
            tier = classify_completion_risk_tier(cmd, os_family="nos_cisco")
            assert tier in ("L0_READONLY", "L1_CONFIGURE"), (sub, cmd, tier)

    cfg = _make_config(tmp_path / "cat")
    svc = CompletionService(cfg)

    for tok in ("ios", "iosxe", "cisco"):
        exec_cmds = {
            c["command"]
            for c in svc.get_bootstrap(os_hint=tok, cli_mode="exec")["candidates"]
        }
        cfg_cmds = {
            c["command"]
            for c in svc.get_bootstrap(os_hint=tok, cli_mode="config")["candidates"]
        }
        assert {"show ip interface brief", "write memory"} <= exec_cmds
        assert {"show ipv4 interface brief", "show isis neighbors", "show vpc", "configure"}.isdisjoint(exec_cmds)
        assert cfg_cmds == {"end"}

    xr_exec = {c["command"] for c in svc.get_bootstrap(os_hint="iosxr", cli_mode="exec")["candidates"]}
    xr_cfg = {c["command"] for c in svc.get_bootstrap(os_hint="iosxr", cli_mode="config")["candidates"]}
    assert {"show ipv4 interface brief", "show isis neighbors", "show platform", "configure"} <= xr_exec
    assert {"show vlan brief", "write memory", "show vpc", "show cdp neighbors"}.isdisjoint(xr_exec)
    assert {"commit", "commit check", "commit confirmed 60", "abort", "show configuration", "show configuration failed"} == xr_cfg

    nx_exec = {c["command"] for c in svc.get_bootstrap(os_hint="nxos", cli_mode="exec")["candidates"]}
    nx_cfg = {c["command"] for c in svc.get_bootstrap(os_hint="nxos", cli_mode="config")["candidates"]}
    assert {"show vpc", "show port-channel summary", "show environment", "show logging last 50", "copy running-config startup-config"} <= nx_exec
    assert {"show ipv4 interface brief", "show isis neighbors", "write memory", "show platform"}.isdisjoint(nx_exec)
    assert nx_cfg == {"show running-config diff", "end"}

    # Explicit nos_cisco returns deduplicated union
    wc_exec_list = [c["command"] for c in svc.get_bootstrap(os_hint="nos_cisco", cli_mode="exec")["candidates"]]
    wc_cfg_list = [c["command"] for c in svc.get_bootstrap(os_hint="nos_cisco", cli_mode="config")["candidates"]]
    assert len(wc_exec_list) == len(set(wc_exec_list))
    assert len(wc_cfg_list) == len(set(wc_cfg_list))
    assert {"write memory", "show ipv4 interface brief", "show vpc"} <= set(wc_exec_list)
    assert {"commit", "show running-config diff", "end"} <= set(wc_cfg_list)

    # Non-Cisco catalogs untouched
    assert any(c["command"] == "ip addr show" for c in svc.get_bootstrap(os_hint="linux")["candidates"])
    assert any(c["command"] == "show state" for c in svc.get_bootstrap(os_hint="6wind")["candidates"])
    assert any(c["command"] == "show interfaces terse" for c in svc.get_bootstrap(os_hint="junos")["candidates"])
    assert any(c["command"] == "show mlag" for c in svc.get_bootstrap(os_hint="arista")["candidates"])

    # Counterexample (b): extra Cisco tokens risk-tier & TerminalLineTracker
    sn = svc.upsert_snippet(
        title="XR Commit",
        command_template="commit",
        os_family="cisco_ios_xr",
    )
    assert sn["os_family"] == "cisco_ios_xr"
    assert sn["risk_tier"] == "L1_CONFIGURE"
    assert classify_completion_risk_tier("configure", os_family="cisco-nxos") == "L1_CONFIGURE"
    assert classify_completion_risk_tier("commit", os_family="cisco_ios_xr") == "L1_CONFIGURE"
    assert classify_completion_risk_tier("configure terminal", os_family="cisco_ios_xe") == "L1_CONFIGURE"

    tr_xr = TerminalLineTracker(os_family="cisco_ios_xr")
    assert tr_xr.os_family == "nos_cisco"
    assert tr_xr._effective_os_family() == "nos_cisco"
    tr_nx = TerminalLineTracker(os_family="cisco-nx-os")
    assert tr_nx.os_family == "nos_cisco"
    tr_cfg = TerminalLineTracker(os_family="unknown")
    tr_cfg.configure(os_family="cisco_nx_os")
    assert tr_cfg.os_family == "nos_cisco"

    # Store record_commands upgrades ('unknown', 'cisco_ios_xr') -> ('nos_cisco', 'iosxr') and creates index
    store = CompletionStoreHub.get_store(cfg)
    store.record_commands(
        meta={
            "node_scope": "node:uid-direct",
            "os_family": "unknown",
            "os_alias": "cisco_ios_xr",
            "protocol": "ssh",
            "history_enabled": True,
        },
        node_id="xr-direct",
        items=[("commit", "config", int(time.time() * 1000))],
    )
    conn = sqlite3.connect(str(tmp_path / "cat" / COMMAND_HISTORY_DB_FILENAME))
    try:
        idx_names = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='command_history'"
            ).fetchall()
        }
        assert "idx_cmd_hist_os_alias_mode" in idx_names
        row = conn.execute("SELECT os_family, os_alias FROM command_history").fetchone()
        assert row == ("nos_cisco", "iosxr")
        conn.execute("UPDATE command_history SET os_family='unknown', os_alias='cisco_ios_xr'")
        conn.commit()
    finally:
        conn.close()
    hist_risk = svc.list_history(os_family="iosxr")
    assert len(hist_risk) == 1
    assert hist_risk[0]["risk_tier"] == "L1_CONFIGURE"


def test_spec40_os_history_and_snippet_isolation_with_legacy_rows(tmp_path: Path):
    cfg = _make_config(
        tmp_path / "iso",
        connections={
            "ios_n": {"type": "connection", "host": "10.0.0.1", "unique_id": "uid-ios", "tags": {"os": "ios"}},
            "xe_n": {"type": "connection", "host": "10.0.0.2", "unique_id": "uid-xe", "tags": {"os": "iosxe"}},
            "c_n": {"type": "connection", "host": "10.0.0.3", "unique_id": "uid-c", "tags": {"os": "cisco"}},
            "xr_n": {"type": "connection", "host": "10.0.0.4", "unique_id": "uid-xr", "tags": {"os": "iosxr"}},
            "xr_n2": {"type": "connection", "host": "10.0.0.5", "unique_id": "uid-xr2", "tags": {"os": "cisco_ios_xr"}},
            "nx_n": {"type": "connection", "host": "10.0.0.6", "unique_id": "uid-nx", "tags": {"os": "nxos"}},
            "wc_n": {"type": "connection", "host": "10.0.0.7", "unique_id": "uid-wc", "tags": {"os": "nos_cisco"}},
            "lx_n": {"type": "connection", "host": "10.0.0.8", "unique_id": "uid-lx", "tags": {"os": "linux"}},
            "hw_n1": {"type": "connection", "host": "10.0.0.9", "unique_id": "uid-hw1", "tags": {"os": "huawei"}},
            "hw_n2": {"type": "connection", "host": "10.0.0.10", "unique_id": "uid-hw2", "tags": {"os": "huawei"}},
        },
    )
    svc = CompletionService(cfg)
    svc.record_commands(node_id="ios_n", commands=["show ios-only cmd"])
    svc.record_commands(node_id="xe_n", commands=["show xe-only cmd"])
    svc.record_commands(node_id="xr_n", commands=["show xr-only cmd"])
    svc.record_commands(node_id="xr_n2", commands=["show shared xr legacy"])
    svc.record_commands(node_id="nx_n", commands=["show nx-only cmd"])
    svc.record_commands(node_id="lx_n", commands=["show lx-only cmd"])
    svc.record_commands(node_id="hw_n1", commands=["show huawei-only cmd"])

    # Insert high-use legacy (os_family='nos_cisco', os_alias='') rows directly in SQLite
    now_ms = int(time.time() * 1000)
    db_path = tmp_path / "iso" / COMMAND_HISTORY_DB_FILENAME
    conn = sqlite3.connect(str(db_path))
    try:
        for cmd in ("show legacy-only cisco", "show shared xr legacy"):
            conn.execute(
                "INSERT INTO command_history (node_scope, last_node_id, os_family, os_alias, protocol, cli_mode, "
                "command, cmd_hash, use_count, first_seen_ms, last_used_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "node:uid-legacy",
                    "leg1",
                    "nos_cisco",
                    "",
                    "ssh",
                    "exec",
                    cmd,
                    hashlib.sha256(cmd.encode("utf-8")).hexdigest(),
                    500_000,
                    now_ms,
                    now_ms,
                ),
            )
        conn.commit()
    finally:
        conn.close()

    def _os_hist_map(node_id: str) -> dict[str, dict[str, Any]]:
        cands = svc.get_bootstrap(node_id=node_id, max_candidates=500)["candidates"]
        return {c["command"]: c for c in cands if c["source"] == "os_history"}

    c_hist = _os_hist_map("c_n")
    assert {"show ios-only cmd", "show xe-only cmd"} <= set(c_hist)
    assert {"show xr-only cmd", "show nx-only cmd", "show lx-only cmd", "show huawei-only cmd"}.isdisjoint(c_hist)

    ios_hist = _os_hist_map("ios_n")
    assert "show xe-only cmd" in ios_hist
    assert {"show xr-only cmd", "show nx-only cmd", "show lx-only cmd", "show huawei-only cmd"}.isdisjoint(ios_hist)

    xr_hist = _os_hist_map("xr_n")
    assert {"show ios-only cmd", "show xe-only cmd", "show nx-only cmd", "show lx-only cmd", "show huawei-only cmd"}.isdisjoint(xr_hist)
    # Colliding command retains exact iosxr use_count=1 and score >= 300.0 (never legacy 500_000)
    assert xr_hist["show shared xr legacy"]["use_count"] == 1
    assert xr_hist["show shared xr legacy"]["score"] >= 300.0
    # Legacy-only command strictly bounded in [200.0, 299.0]
    leg_score = xr_hist["show legacy-only cisco"]["score"]
    assert 200.0 <= leg_score <= 299.0
    leg_exact = svc.suggest_commands(query="show legacy-only cisco", node_id="xr_n")
    assert leg_exact[0]["command"] == "show legacy-only cisco"
    assert 200.0 <= leg_exact[0]["score"] <= 299.0

    nx_hist = _os_hist_map("nx_n")
    assert 200.0 <= nx_hist["show legacy-only cisco"]["score"] <= 299.0
    assert {"show ios-only cmd", "show xe-only cmd", "show xr-only cmd", "show lx-only cmd", "show huawei-only cmd"}.isdisjoint(nx_hist)

    wc_hist = _os_hist_map("wc_n")
    assert {
        "show ios-only cmd",
        "show xe-only cmd",
        "show xr-only cmd",
        "show nx-only cmd",
        "show legacy-only cisco",
    } <= set(wc_hist)
    assert all(wc_hist[k]["score"] >= 300.0 for k in ("show ios-only cmd", "show xr-only cmd", "show nx-only cmd", "show legacy-only cisco"))
    assert {"show lx-only cmd", "show huawei-only cmd"}.isdisjoint(wc_hist)

    hw_hist = _os_hist_map("hw_n2")
    assert "show huawei-only cmd" in hw_hist
    assert {"show ios-only cmd", "show xr-only cmd", "show nx-only cmd", "show lx-only cmd"}.isdisjoint(hw_hist)

    # Snippet Tier-2 and list_snippets() isolation
    for sid, sos in (
        ("sn-global", ""),
        ("sn-ios", "ios"),
        ("sn-xe", "iosxe"),
        ("sn-xr", "iosxr"),
        ("sn-nx", "nxos"),
        ("sn-wc", "nos_cisco"),
        ("sn-lx", "linux"),
    ):
        svc.upsert_snippet(snippet_id=sid, title=sid, command_template=f"show {sid}", os_family=sos)

    def _snip_ids_in_boot(node_id: str) -> set[str]:
        return {
            c["snippet_id"]
            for c in svc.get_bootstrap(node_id=node_id, max_candidates=500)["candidates"]
            if c["source"] == "snippet"
        }

    assert _snip_ids_in_boot("ios_n") == {"sn-global", "sn-ios", "sn-xe", "sn-wc"}
    assert _snip_ids_in_boot("xr_n") == {"sn-global", "sn-xr", "sn-wc"}
    assert _snip_ids_in_boot("nx_n") == {"sn-global", "sn-nx", "sn-wc"}
    assert _snip_ids_in_boot("wc_n") == {"sn-global", "sn-ios", "sn-xe", "sn-xr", "sn-nx", "sn-wc"}

    assert {s["snippet_id"] for s in svc.list_snippets()} == {
        "sn-global", "sn-ios", "sn-xe", "sn-xr", "sn-nx", "sn-wc", "sn-lx"
    }
    assert {s["snippet_id"] for s in svc.list_snippets(os_family="iosxr")} == {"sn-xr"}
    assert {s["snippet_id"] for s in svc.list_snippets(os_family="ios")} == {"sn-ios", "sn-xe"}
    assert {s["snippet_id"] for s in svc.list_snippets(os_family="nxos")} == {"sn-nx"}
    assert {s["snippet_id"] for s in svc.list_snippets(os_family="nos_cisco")} == {
        "sn-ios", "sn-xe", "sn-xr", "sn-nx", "sn-wc"
    }
    assert svc.list_snippets(os_family="cisco!bad") == []


def test_spec40_history_list_clear_pagination_rollback_and_sync_fairness(tmp_path: Path):
    # 1. Pagination counterexample: 60 newer iosxe + 5 older iosxr
    cfg_pag = _make_config(tmp_path / "pag")
    svc_pag = CompletionService(cfg_pag)
    now_ms = int(time.time() * 1000)
    svc_pag.record_commands(
        os_hint="iosxr",
        entries=[(f"show xr-old-{i}", "exec", now_ms - 10_000 - i) for i in range(5)],
    )
    svc_pag.record_commands(
        os_hint="iosxe",
        entries=[(f"show xe-new-{i}", "exec", now_ms - i) for i in range(60)],
    )
    xr_list = svc_pag.list_history(os_family="iosxr", limit=10)
    assert len(xr_list) == 5
    assert {e["command"] for e in xr_list} == {f"show xr-old-{i}" for i in range(5)}

    # 2. Destructive clear_history, invalid syntax guard & 0-match COMMIT closure
    with pytest.raises(InvalidConfigurationError):
        svc_pag.clear_history(os_family="   ")
    svc_pag.record_commands(os_hint="ios", commands=["show ios-keep"])
    svc_pag.record_commands(os_hint="nxos", commands=["show nx-keep"])
    svc_pag.record_commands(os_hint="linux", commands=["ip addr show"])
    svc_pag.record_commands(os_hint="unknown", commands=["show unk-keep"])
    svc_pag.record_commands(os_hint="huawei", commands=["display version"])
    db_pag = tmp_path / "pag" / COMMAND_HISTORY_DB_FILENAME
    conn_p = sqlite3.connect(str(db_pag))
    try:
        conn_p.execute(
            "INSERT INTO command_history (node_scope, last_node_id, os_family, os_alias, protocol, cli_mode, "
            "command, cmd_hash, use_count, first_seen_ms, last_used_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                "node:uid-leg-p",
                "legp",
                "nos_cisco",
                "",
                "ssh",
                "exec",
                "show legacy-keep",
                hashlib.sha256(b"show legacy-keep").hexdigest(),
                1,
                now_ms,
                now_ms,
            ),
        )
        conn_p.commit()
    finally:
        conn_p.close()

    assert svc_pag.list_history(os_family="cisco!bad") == []
    assert svc_pag.clear_history(os_family="cisco!bad") == 0
    store_pag = CompletionStoreHub.get_store(cfg_pag)
    assert store_pag._conn is not None
    assert store_pag._conn.in_transaction is False
    assert any(e["command"] == "show unk-keep" for e in svc_pag.list_history(limit=200))

    assert svc_pag.clear_history(os_family="iosxr") == 5
    after_xr = {e["command"] for e in svc_pag.list_history(limit=200)}
    assert {"show ios-keep", "show nx-keep", "ip addr show", "show unk-keep", "display version", "show legacy-keep"} <= after_xr
    assert all(not c.startswith("show xr-old-") for c in after_xr)

    cleared_wc = svc_pag.clear_history(os_family="nos_cisco")
    assert cleared_wc == 63  # 60 iosxe + 1 ios + 1 nxos + 1 legacy ('nos_cisco', '')
    after_wc = {e["command"] for e in svc_pag.list_history(limit=200)}
    assert after_wc == {"ip addr show", "show unk-keep", "display version"}

    # 3. Multi-chunk rollback counterexample (>550 iosxr rows, fault on 2nd delete chunk)
    cfg_rb = _make_config(tmp_path / "rb")
    store_rb = CompletionStoreHub.get_store(cfg_rb)
    with store_rb._db_lock:
        rc = store_rb._ensure_conn_locked(create=True)
        assert rc is not None
        bulk = []
        for i in range(560):
            cmd = f"show xr-chunk-{i}"
            sc = f"node:xr-rb-{i // 200}"
            bulk.append((sc, "xr", "nos_cisco", "iosxr", "ssh", "exec", cmd, hashlib.sha256(cmd.encode()).hexdigest(), 1, now_ms, now_ms))
        for i in range(2):
            cmd = f"show nx-rb-{i}"
            bulk.append(("node:nx-rb", "nx", "nos_cisco", "nxos", "ssh", "exec", cmd, hashlib.sha256(cmd.encode()).hexdigest(), 1, now_ms, now_ms))
        rc.execute("BEGIN IMMEDIATE")
        rc.executemany(
            "INSERT INTO command_history (node_scope, last_node_id, os_family, os_alias, protocol, cli_mode, "
            "command, cmd_hash, use_count, first_seen_ms, last_used_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            bulk,
        )
        rc.execute("COMMIT")

    delete_calls = [0]

    class _FaultyConnProxy:
        def __init__(self, inner: sqlite3.Connection) -> None:
            self._inner = inner

        def execute(self, sql: str, params=()):
            if sql.startswith("DELETE FROM command_history WHERE id IN ("):
                delete_calls[0] += 1
                if delete_calls[0] == 2:
                    raise sqlite3.OperationalError("injected chunk fault")
            return self._inner.execute(sql, params)

    real_rb_conn = store_rb._conn
    assert real_rb_conn is not None
    with (
        patch.object(store_rb, "_conn", _FaultyConnProxy(real_rb_conn)),
        pytest.raises(sqlite3.OperationalError, match="injected chunk fault"),
    ):
        store_rb.clear_history(os_family="iosxr")
    assert delete_calls[0] == 2
    assert real_rb_conn.in_transaction is False
    assert real_rb_conn.execute("SELECT COUNT(*) FROM command_history").fetchone()[0] == 562

    # 4. Coupled (os_family, os_alias) cross-family retag & stale merge counterexample (c)
    cfg_retag = _make_config(
        tmp_path / "retag",
        connections={"x1": {"type": "connection", "host": "10.0.0.50", "unique_id": "uid-x", "tags": {"os": "iosxe"}}},
    )
    svc_rt = CompletionService(cfg_retag)
    t1 = now_ms - 60_000
    t2 = now_ms - 10_000
    svc_rt.record_commands(node_id="x1", entries=[("show retag test", "exec", t1)])
    # Retag node:uid-x to huawei at t2 > t1
    svc_rt.record_commands(node_id="x1", os_hint="huawei", entries=[("show retag test", "exec", t2)])
    rt_row = svc_rt.list_history(node_id="x1")[0]
    assert (rt_row["os_family"], rt_row["os_alias"]) == ("unknown", "huawei")

    # Merge stale iosxe snapshot (t1 < t2): MUST NOT produce hybrid ('nos_cisco', 'huawei')
    stale_snap = parse_and_validate_sync_snapshot(
        json.dumps({
            "schema_version": 1,
            "top_history": [{
                "node_scope": "node:uid-x",
                "last_node_id": "x1",
                "os_family": "nos_cisco",
                "os_alias": "iosxe",
                "protocol": "ssh",
                "cli_mode": "exec",
                "command": "show retag test",
                "cmd_hash": hashlib.sha256(b"show retag test").hexdigest(),
                "use_count": 5,
                "first_seen_ms": t1,
                "last_used_ms": t1,
            }],
            "snippets": [],
        })
    )
    CompletionStoreHub.merge_sync_snapshot(cfg_retag, stale_snap)
    rt_after = svc_rt.list_history(node_id="x1")[0]
    assert (rt_after["os_family"], rt_after["os_alias"]) == ("unknown", "huawei")

    # Legacy ('nos_cisco', '') heals cleanly on older same-family snapshot backfill; populated alias resists empty-alias downgrade
    store_rt = CompletionStoreHub.get_store(cfg_retag)
    with store_rt._db_lock:
        c_rt = store_rt._ensure_conn_locked(create=True)
        assert c_rt is not None
        c_rt.execute("BEGIN IMMEDIATE")
        c_rt.execute(
            "INSERT INTO command_history (node_scope, last_node_id, os_family, os_alias, protocol, cli_mode, "
            "command, cmd_hash, use_count, first_seen_ms, last_used_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("node:uid-leg", "l1", "nos_cisco", "", "ssh", "exec", "show heal me", hashlib.sha256(b"show heal me").hexdigest(), 1, t2, t2),
        )
        c_rt.execute(
            "INSERT INTO command_history (node_scope, last_node_id, os_family, os_alias, protocol, cli_mode, "
            "command, cmd_hash, use_count, first_seen_ms, last_used_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("node:uid-nodown", "n1", "nos_cisco", "iosxr", "ssh", "exec", "show keep alias", hashlib.sha256(b"show keep alias").hexdigest(), 1, t1, t1),
        )
        c_rt.execute("COMMIT")
    heal_snap = parse_and_validate_sync_snapshot(
        json.dumps({
            "schema_version": 1,
            "top_history": [
                {
                    "node_scope": "node:uid-leg",
                    "last_node_id": "l1",
                    "os_family": "nos_cisco",
                    "os_alias": "iosxr",
                    "protocol": "ssh",
                    "cli_mode": "exec",
                    "command": "show heal me",
                    "cmd_hash": hashlib.sha256(b"show heal me").hexdigest(),
                    "use_count": 1,
                    "first_seen_ms": t1,
                    "last_used_ms": t1,
                },
                {
                    "node_scope": "node:uid-nodown",
                    "last_node_id": "n1",
                    "os_family": "nos_cisco",
                    "os_alias": "",
                    "protocol": "ssh",
                    "cli_mode": "exec",
                    "command": "show keep alias",
                    "cmd_hash": hashlib.sha256(b"show keep alias").hexdigest(),
                    "use_count": 1,
                    "first_seen_ms": t2,
                    "last_used_ms": t2,
                },
            ],
            "snippets": [],
        })
    )
    CompletionStoreHub.merge_sync_snapshot(cfg_retag, heal_snap)
    by_cmd_rt = {e["command"]: (e["os_family"], e["os_alias"]) for e in svc_rt.list_history(limit=20)}
    assert by_cmd_rt["show heal me"] == ("nos_cisco", "iosxr")
    assert by_cmd_rt["show keep alias"] == ("nos_cisco", "iosxr")

    # 5. 2-Scope SYNC_CAP_PER_OS_FAMILY=40 fairness & verbatim round-trip counterexample (a)
    cfg_sync = _make_config(
        tmp_path / "sync_fair",
        connections={
            "xe1": {"type": "connection", "host": "10.1.0.1", "unique_id": "uid-xe1", "tags": {"os": "iosxe"}},
            "xe2": {"type": "connection", "host": "10.1.0.2", "unique_id": "uid-xe2", "tags": {"os": "iosxe"}},
            "xr1": {"type": "connection", "host": "10.1.0.3", "unique_id": "uid-xr1", "tags": {"os": "iosxr"}},
            "nx1": {"type": "connection", "host": "10.1.0.4", "unique_id": "uid-nx1", "tags": {"os": "nxos"}},
            "wc1": {"type": "connection", "host": "10.1.0.5", "unique_id": "uid-wc1", "tags": {"os": "nos_cisco"}},
            "ios1": {"type": "connection", "host": "10.1.0.6", "unique_id": "uid-ios1", "tags": {"os": "ios"}},
        },
    )
    svc_sync = CompletionService(cfg_sync)
    svc_sync.record_commands(node_id="xe1", commands=[f"show xe1 cmd {i}" for i in range(25)])
    svc_sync.record_commands(node_id="xe2", commands=[f"show xe2 cmd {i}" for i in range(20)])
    svc_sync.record_commands(node_id="xr1", commands=[f"show xr1 cmd {i}" for i in range(15)])
    svc_sync.record_commands(node_id="nx1", commands=[f"show nx1 cmd {i}" for i in range(15)])
    svc_sync.record_commands(node_id="wc1", commands=["show wc cmd"], os_hint="nos_cisco")
    # Record twice so ios1 outranks iosxe entries inside the shared 'ios' cap of 40
    svc_sync.record_commands(node_id="ios1", commands=["show ios cmd", "show ios cmd"], os_hint="ios")
    svc_sync.upsert_snippet(snippet_id="sn-wc-sync", title="WC", command_template="show version", os_family="nos_cisco")

    raw_snap = CompletionStoreHub.export_sync_snapshot_bytes(cfg_sync)
    assert raw_snap is not None
    parsed_snap = parse_and_validate_sync_snapshot(raw_snap)
    assert parsed_snap["schema_version"] == COMPLETION_SYNC_SCHEMA_VERSION == 1

    scope_counts: dict[str, int] = {}
    for entry in parsed_snap["top_history"]:
        sk = _row_completion_scope(entry["os_family"], entry["os_alias"])
        scope_counts[sk] = scope_counts.get(sk, 0) + 1
    assert scope_counts["ios"] == SYNC_CAP_PER_OS_FAMILY
    assert scope_counts["iosxr"] == 15
    assert scope_counts["nxos"] == 15
    assert scope_counts["nos_cisco"] == 1

    aliases_by_cmd = {e["command"]: e["os_alias"] for e in parsed_snap["top_history"]}
    assert aliases_by_cmd["show wc cmd"] == "nos_cisco"
    assert aliases_by_cmd["show ios cmd"] == "ios"
    assert parsed_snap["snippets"][0]["os_family"] == "nos_cisco"

    cfg_dst = _make_config(tmp_path / "sync_dst")
    CompletionStoreHub.merge_sync_snapshot(cfg_dst, parsed_snap)
    svc_dst = CompletionService(cfg_dst)
    dst_aliases = {e["command"]: e["os_alias"] for e in svc_dst.list_history(limit=200)}
    assert dst_aliases["show wc cmd"] == "nos_cisco"
    assert dst_aliases["show ios cmd"] == "ios"
    assert svc_dst.list_snippets()[0]["os_family"] == "nos_cisco"

    # parse_and_validate_sync_snapshot upgrades unknown+cisco_ios_xr family while preserving unknown+huawei
    mixed_snap = parse_and_validate_sync_snapshot(
        json.dumps({
            "schema_version": 1,
            "top_history": [
                {
                    "node_scope": "node:u1",
                    "last_node_id": "u1",
                    "os_family": "unknown",
                    "os_alias": "cisco_ios_xr",
                    "protocol": "ssh",
                    "cli_mode": "exec",
                    "command": "show platform",
                    "cmd_hash": hashlib.sha256(b"show platform").hexdigest(),
                    "use_count": 1,
                    "first_seen_ms": now_ms,
                    "last_used_ms": now_ms,
                },
                {
                    "node_scope": "node:u2",
                    "last_node_id": "u2",
                    "os_family": "unknown",
                    "os_alias": "huawei",
                    "protocol": "ssh",
                    "cli_mode": "exec",
                    "command": "display version",
                    "cmd_hash": hashlib.sha256(b"display version").hexdigest(),
                    "use_count": 1,
                    "first_seen_ms": now_ms,
                    "last_used_ms": now_ms,
                },
            ],
            "snippets": [],
        })
    )
    by_cmd_mixed = {e["command"]: (e["os_family"], e["os_alias"]) for e in mixed_snap["top_history"]}
    assert by_cmd_mixed["show platform"] == ("nos_cisco", "cisco_ios_xr")
    assert by_cmd_mixed["display version"] == ("unknown", "huawei")
