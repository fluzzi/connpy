"""SPEC-26 TDD & counterexample tests: `conn status`, atomic `conn login` onboarding, and mini-pack hardening."""

from __future__ import annotations

import base64
import datetime
import errno
import fcntl
import io
import json
import os
import subprocess
import sys
import threading
import time
from concurrent import futures
from contextlib import suppress
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import grpc
import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import connpy.__main__ as connpy_main
import connpy.auth_token_store as ats
from connpy import printer
from connpy.auth_token_store import (
    MAX_TOKEN_FILE_BYTES,
    TokenStore,
    TokenStoreError,
    TokenStoreSecurityError,
    canonicalize_token_scope,
)
from connpy.cli.login_handler import LoginHandler
from connpy.cli.security_handler import SecurityHandler
from connpy.cli.status_handler import (
    STATUS_FAST_KEYRING_TIMEOUT_SECONDS,
    StatusHandler,
    is_status_fastpath_argv,
)
from connpy.cli.sync_handler import SyncHandler
from connpy.completion import _TREE_META_KEYS, _build_tree, resolve_completion
from connpy.configfile import configfile
from connpy.connapp import connapp
from connpy.grpc_layer import connpy_pb2, connpy_pb2_grpc
from connpy.mcp_core.proposals import ProposalStore
from connpy.secret_store import (
    KEYBAG_FILENAME,
    MIGRATE_JOURNAL_FILENAME,
    PORTABLE_KEYBAG_PENDING_FILENAME,
    REMOTE_SYNC_PENDING_FILENAME,
    REMOTE_SYNC_PENDING_LOCK_FILENAME,
    RESTORE_JOURNAL_FILENAME,
    SERVER_MIGRATE_JOURNAL_FILENAME,
    SERVER_MIGRATED_FILENAME,
    SERVER_RESTART_REQUIRED_FILENAME,
    SERVER_RESTORE_JOURNAL_FILENAME,
    SYNC_PENDING_FILENAME,
    SYNC_PENDING_LOCK_FILENAME,
    VAULT_LOCK_FILENAME,
    SecretStore,
    VaultFileLock,
    parse_cli_bootstrap_args_ex,
)

_UTC = datetime.timezone.utc  # noqa: UP017
_PW = "TestPassphrase2026!"
_SAMPLE_PAT = "cnp_pat_" + "a1b2c3d4" * 8
_ALT_PAT = "cnp_pat_" + "deadbeef" * 8


@pytest.fixture(autouse=True)
def _isolate_token_store(monkeypatch):
    monkeypatch.delenv("CONNPY_TOKEN", raising=False)
    monkeypatch.delenv("CONNPY_TLS_CA_CERT", raising=False)
    monkeypatch.delenv("CONNPY_MCP_PROPOSAL_DIR", raising=False)
    TokenStore.clear_ram_cache()
    yield
    TokenStore.clear_ram_cache()


@pytest.fixture
def recorded_printer(monkeypatch):
    events: list[tuple[str, str]] = []
    monkeypatch.setattr(printer, "info", lambda msg: events.append(("info", str(msg))))
    monkeypatch.setattr(printer, "success", lambda msg: events.append(("success", str(msg))))
    monkeypatch.setattr(printer, "warning", lambda msg: events.append(("warning", str(msg))))
    monkeypatch.setattr(printer, "error", lambda msg: events.append(("error", str(msg))))
    monkeypatch.setattr(printer, "data", lambda title, msg: events.append(("data", f"{title}: {msg}")))
    return events


def _mkdir_0700(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, 0o700)
    return p


def _snapshot_tree(root: Path) -> dict[str, tuple[int, int, int, int]]:
    if not root.exists():
        return {}
    snap: dict[str, tuple[int, int, int, int]] = {}
    for cur, dirs, files in os.walk(root):
        for name in sorted(dirs) + sorted(files):
            fp = os.path.join(cur, name)
            st = os.lstat(fp)
            snap[os.path.relpath(fp, root)] = (
                int(st.st_mode),
                int(st.st_ino),
                int(st.st_mtime_ns),
                int(st.st_size),
            )
    return snap


def _make_jwt(payload: object) -> str:
    h = base64.urlsafe_b64encode(json.dumps({"alg": "HS256"}).encode()).decode().rstrip("=")
    b = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return f"{h}.{b}.sig"


def _make_ca_and_leaf(
    *,
    cn: str = "127.0.0.1",
    san_dns: str = "localhost",
    san_ip: str = "127.0.0.1",
    days_valid: int = 365,
    ca_days_valid: int = 365,
    is_ca: bool = True,
):
    now = datetime.datetime.now(_UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "connpy-test-ca")])
    ca_nvb = (
        now - datetime.timedelta(days=max(0, -ca_days_valid) + 10)
        if ca_days_valid < 0
        else now - datetime.timedelta(minutes=5)
    )
    ca_builder = (
        x509.CertificateBuilder()
        .subject_name(ca_subj)
        .issuer_name(ca_subj)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(ca_nvb)
        .not_valid_after(now + datetime.timedelta(days=ca_days_valid))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    ca_cert = ca_builder.sign(ca_key, hashes.SHA256())

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    import ipaddress

    san_names: list[x509.GeneralName] = [
        x509.DNSName(san_dns),
        x509.IPAddress(ipaddress.ip_address(san_ip)),
    ]
    leaf_nvb = (
        now - datetime.timedelta(days=max(0, -days_valid) + 10)
        if days_valid < 0
        else now - datetime.timedelta(minutes=5)
    )
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_subj)
        .issuer_name(ca_subj)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(leaf_nvb)
        .not_valid_after(now + datetime.timedelta(days=days_valid))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(san_names), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return (
        ca_cert.public_bytes(serialization.Encoding.PEM),
        leaf_cert.public_bytes(serialization.Encoding.PEM),
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


def _write_v2_dir(
    d: Path,
    *,
    service_mode: str = "local",
    remote_host: str | None = None,
    extra_config: dict | None = None,
    connections: dict | None = None,
    include_keyring_slot: bool = False,
) -> tuple[Path, dict]:
    _mkdir_0700(d)
    bundle = SecretStore.build_initial_migration_bundle(
        dir_hash16="0" * 16,
        passphrase=_PW,
        kdf_params={"time_cost": 1, "memory_cost": 8192, "parallelism": 1},
        include_keyring_slot=include_keyring_slot,
    )
    kb = d / KEYBAG_FILENAME
    kb.write_text(json.dumps(bundle["keybag_dict"]), encoding="utf-8")
    os.chmod(kb, 0o600)
    cfg_section: dict = {
        "case": False,
        "idletime": 30,
        "fzf": False,
        "min_security_version": 2,
        "service_mode": service_mode,
    }
    if remote_host is not None:
        cfg_section["remote_host"] = remote_host
    if extra_config:
        cfg_section.update(extra_config)
    doc = {
        "config": cfg_section,
        "connections": connections or {},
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
    cfg_path = d / "config.yaml"
    cfg_path.write_text(yaml.dump(doc, default_flow_style=False, sort_keys=False), encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    return cfg_path, bundle


class _MemoryKeyring:
    priority = 5

    def __init__(self) -> None:
        self.data: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, account: str) -> str | None:
        return self.data.get((service, account))

    def set_password(self, service: str, account: str, value: str) -> None:
        self.data[(service, account)] = value

    def delete_password(self, service: str, account: str) -> None:
        if (service, account) not in self.data:
            err_cls = type("PasswordDeleteError", (Exception,), {})
            raise err_cls("not found")
        del self.data[(service, account)]


class _TestAuthServicer(connpy_pb2_grpc.AuthServiceServicer):
    def __init__(
        self,
        *,
        providers: list[str] | None = None,
        login_token: str | None = None,
        pat_raw: str | None = None,
        pat_id: str = "tok_test_1",
        pat_expires_at: str = "",
        auth_error: tuple[grpc.StatusCode, str] | None = None,
    ) -> None:
        self.providers = list(providers or ["okta"])
        self.login_token = login_token or _make_jwt({"sub": "alice", "exp": time.time() + 36000})
        self.pat_raw = pat_raw or _SAMPLE_PAT
        self.pat_id = pat_id
        self.pat_expires_at = pat_expires_at
        self.auth_error = auth_error
        self.create_calls: list[tuple[str, int]] = []
        self.revoked_ids: list[str] = []
        self.login_calls: list[tuple[str, str]] = []

    def get_sso_providers(self, request, context):
        del request, context
        return connpy_pb2.SSOProvidersResponse(providers=self.providers)

    def login(self, request, context):
        self.login_calls.append((request.username, request.password))
        if self.auth_error is not None:
            context.abort(self.auth_error[0], self.auth_error[1])
        return connpy_pb2.LoginResponse(
            token=self.login_token,
            username=request.username,
            expires_at=int(time.time()) + 36000,
        )

    def list_api_tokens(self, request, context):
        del request
        if self.auth_error is not None:
            context.abort(self.auth_error[0], self.auth_error[1])
        info = connpy_pb2.ApiTokenInfo(
            token_id=self.pat_id,
            name="ci",
            token_prefix=self.pat_raw[:16],
            created_at="2026-01-01T00:00:00+00:00",
            last_used_at="",
            expires_at=self.pat_expires_at,
        )
        return connpy_pb2.ListApiTokensResponse(tokens=[info])

    def create_api_token(self, request, context):
        if self.auth_error is not None:
            context.abort(self.auth_error[0], self.auth_error[1])
        self.create_calls.append((request.name, int(request.expires_in_days)))
        return connpy_pb2.CreateApiTokenResponse(
            token_id=self.pat_id,
            raw_token=self.pat_raw,
            name=request.name,
        )

    def revoke_api_token(self, request, context):
        del context
        self.revoked_ids.append(request.token_id)
        return connpy_pb2.Empty()


def _start_tls_grpc_server(servicer: _TestAuthServicer, leaf_cert: bytes, leaf_key: bytes):
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
    connpy_pb2_grpc.add_AuthServiceServicer_to_server(servicer, server)
    creds = grpc.ssl_server_credentials([(leaf_key, leaf_cert)])
    port = server.add_secure_port("127.0.0.1:0", creds)
    server.start()
    return server, port


# ===========================================================================
# 1. `conn status`: 0-disk/kernel-writes, lockless non-blocking & diagnostics
# ===========================================================================


@pytest.mark.parametrize(
    "argv_mode",
    [
        "default_home",
        "space_flag",
        "eq_flag_json",
        "allow_insecure_flag",
        "connapp_start",
    ],
)
@pytest.mark.parametrize("scenario", ["fresh_nonexistent", "valid_no_cache", "server_registry"])
def test_status_universal_zero_writes_zero_locks_zero_keyutils(
    tmp_path: Path, monkeypatch, capsys, argv_mode: str, scenario: str
):
    home = _mkdir_0700(tmp_path / "home")
    monkeypatch.setenv("HOME", str(home))
    if argv_mode == "default_home":
        target_dir = home / ".config" / "conn"
    else:
        target_dir = tmp_path / f"cfg_{scenario}"

    if scenario == "fresh_nonexistent":
        assert not target_dir.exists()
    elif scenario == "valid_no_cache":
        _write_v2_dir(target_dir, service_mode="local")
        assert not (target_dir / ".fzf_nodes_cache.txt").exists()
        assert not (target_dir / VAULT_LOCK_FILENAME).exists()
    else:
        _write_v2_dir(target_dir, service_mode="local")
        udir = _mkdir_0700(target_dir / "users")
        reg = udir / "registry.yaml"
        reg.write_text(
            yaml.safe_dump({"users": {"alice": {"config_path": str(target_dir)}}}),
            encoding="utf-8",
        )
        os.chmod(reg, 0o600)

    before = _snapshot_tree(target_dir)

    if argv_mode == "default_home":
        argv = ["connpy", "status"]
    elif argv_mode == "space_flag":
        argv = ["connpy", "--config-dir", str(target_dir), "status"]
    elif argv_mode == "eq_flag_json":
        argv = ["connpy", f"--config-dir={target_dir}", "status", "--json"]
    elif argv_mode == "allow_insecure_flag":
        argv = ["connpy", "--allow-insecure-legacy", "--config-dir", str(target_dir), "status"]
    else:
        argv = ["connpy", "--config-dir", str(target_dir), "status"]

    with (
        patch.object(VaultFileLock, "__enter__", side_effect=AssertionError("must not lock")),
        patch("connpy.secret_store._write_keyutils_dek", side_effect=AssertionError("must not write keyutils")),
        patch("connpy.services.user_service.UserService", side_effect=AssertionError("must not init UserService")),
    ):
        if argv_mode == "connapp_start":
            _, rec, ro = parse_cli_bootstrap_args_ex(argv)
            assert rec is True and ro is True
            cfg = configfile(
                conf=os.path.join(str(target_dir), "config.yaml"),
                recovery_mode=rec,
                read_only=ro,
            )
            with patch.object(sys, "argv", argv):
                app = connapp(cfg, recovery_mode=True)
                app.start(["status"])
        else:
            with patch.object(sys, "argv", argv):
                connpy_main.main()

    out = capsys.readouterr().out
    if argv_mode == "eq_flag_json":
        parsed = json.loads(out.strip())
        assert parsed["overall_status"] in ("OK", "WARN", "FAIL")
    else:
        assert "Connpy Status" in out

    if scenario == "fresh_nonexistent":
        assert not target_dir.exists()
    else:
        assert _snapshot_tree(target_dir) == before
        assert not (target_dir / VAULT_LOCK_FILENAME).exists()
        assert not (target_dir / ".fzf_nodes_cache.txt").exists()


def test_status_check_with_keyring_slot_zero_keyutils_writes_and_zero_vault_locks(tmp_path: Path):
    d = _mkdir_0700(tmp_path / "kr_status")
    cfg_path, bundle = _write_v2_dir(d, service_mode="local", include_keyring_slot=True)
    mem_kr = _MemoryKeyring()
    slot = next(s for s in bundle["keybag_dict"]["slots"] if s.get("type") == "keyring")
    raw_kek = bundle["keyring_secret"]
    mem_kr.set_password("connpy", slot["account"], raw_kek)

    cfg = configfile(conf=str(cfg_path), recovery_mode=True, read_only=True)
    app = SimpleNamespace(config=cfg, services=None, allow_insecure_legacy=False)

    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=mem_kr),
        patch.object(VaultFileLock, "__enter__", side_effect=AssertionError("must not acquire VaultFileLock")),
        patch("connpy.secret_store._write_keyutils_dek", side_effect=AssertionError("must not write keyutils")),
    ):
        report = StatusHandler(app).dispatch(SimpleNamespace(check=True, json_output=False))

    assert report["vault"]["unlocked"] is True
    assert report["vault"]["unlock_source"] == "keyring"
    assert not (d / VAULT_LOCK_FILENAME).exists()


def test_status_nonblocking_on_held_locks_and_hung_keyring_inproc_and_subprocess(tmp_path: Path):
    d = _mkdir_0700(tmp_path / "held_locks")
    cfg_path, _ = _write_v2_dir(d, service_mode="remote", remote_host="grpcs://127.0.0.1:8048")
    held_fds: list[int] = []
    for lname in (VAULT_LOCK_FILENAME, SYNC_PENDING_LOCK_FILENAME, REMOTE_SYNC_PENDING_LOCK_FILENAME):
        lp = d / lname
        lp.touch()
        os.chmod(lp, 0o600)
        fd = os.open(str(lp), os.O_WRONLY)
        fcntl.flock(fd, fcntl.LOCK_EX)
        held_fds.append(fd)

    release_evt = threading.Event()
    worker_done = threading.Event()

    class _HungKr:
        priority = 5

        def get_password(self, _s: str, _a: str) -> str | None:
            try:
                release_evt.wait(timeout=5.0)
                return None
            finally:
                worker_done.set()

    try:
        cfg = configfile(conf=str(cfg_path), recovery_mode=True, read_only=True)
        app = SimpleNamespace(config=cfg, services=None, allow_insecure_legacy=False)
        with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=_HungKr()):
            t0 = time.monotonic()
            report = StatusHandler(app).dispatch(SimpleNamespace(check=False, json_output=False))
            elapsed = time.monotonic() - t0
        assert elapsed < 0.25
        assert report["vault"]["lock_state"] == "busy"
        assert report["sync"]["pending_lock_state"] == "busy"
        assert report["sync"]["remote_pending_lock_state"] == "busy"
        fast_warn = [
            f
            for f in report["findings"]
            if "OS keyring lookup did not complete within 80ms" in f["summary"]
        ]
        assert len(fast_warn) == 1
        assert fast_warn[0]["severity"] == "WARN"
        assert fast_warn[0]["fix"] == "conn status --check"
        assert "--allow-file-store" not in str(fast_warn[0])
    finally:
        release_evt.set()
        worker_done.wait(timeout=2.0)
        TokenStore.clear_ram_cache()
        for fd in held_fds:
            try:
                with suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                with suppress(OSError):
                    os.close(fd)

    # Real subprocess timing proof: hung 5s keyring still exits well under 1.5s wall & <0.25s over import baseline
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    base_script = "import connpy.__main__, connpy.cli.status_handler, connpy.configfile"
    t_b0 = time.monotonic()
    subprocess.run([sys.executable, "-c", base_script], cwd=repo_root, check=True)
    baseline = time.monotonic() - t_b0

    hung_script = f"""
import sys, time
from unittest.mock import patch
import connpy.__main__ as m
from connpy.auth_token_store import TokenStore

class HungKr:
    priority = 5
    def get_password(self, _s, _a):
        time.sleep(5.0)
        return None

with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=HungKr()):
    sys.argv = ["connpy", "--config-dir", {str(d)!r}, "status", "--json"]
    m.main()
"""
    t_r0 = time.monotonic()
    res = subprocess.run(
        [sys.executable, "-c", hung_script],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    wall = time.monotonic() - t_r0
    assert wall < 1.5
    assert (wall - baseline) < 0.35
    parsed = json.loads(res.stdout.strip())
    assert STATUS_FAST_KEYRING_TIMEOUT_SECONDS == 0.08
    assert any("80ms" in f["summary"] for f in parsed["findings"])


def test_status_diagnostic_matrix_local_and_check_remote(tmp_path: Path, monkeypatch, capsys):
    # 1. Context != all, misplaced SERVER_ONLY_SETTING_KEYS (incl login_rate_limit),
    #    residual .osk, journals, State C, legacy "status" node shadowing, unsafe cache, MCP proposals
    d = _mkdir_0700(tmp_path / "diag_full")
    ca_pem, leaf_pem, leaf_key, _ = _make_ca_and_leaf(ca_days_valid=7, days_valid=7)
    ca_path = tmp_path / "expiring_ca.crt"
    ca_path.write_bytes(ca_pem)

    cfg_path, _ = _write_v2_dir(
        d,
        service_mode="remote",
        remote_host="grpcs://127.0.0.1:8048",
        extra_config={
            "current_context": "prod",
            "contexts": {"all": [".*"], "prod": ["^prod"]},
            "login_rate_limit": {"enabled": True},
            "require_auth": True,
            "sync": True,
            "tls": {"ca_cert": str(ca_path)},
        },
        connections={"status": {"host": "10.0.0.9", "type": "connection", "unique_id": "dup1"}, "other": {"host": "10.0.0.8", "type": "connection", "unique_id": "dup1"}},
    )
    (d / ".osk").write_text("dummy-osk", encoding="utf-8")
    os.chmod(d / ".osk", 0o600)
    (d / MIGRATE_JOURNAL_FILENAME).write_text("{}", encoding="utf-8")
    (d / RESTORE_JOURNAL_FILENAME).write_text("{}", encoding="utf-8")
    (d / SERVER_MIGRATE_JOURNAL_FILENAME).write_text("{}", encoding="utf-8")
    (d / SERVER_RESTORE_JOURNAL_FILENAME).write_text("{}", encoding="utf-8")
    (d / SERVER_RESTART_REQUIRED_FILENAME).write_text("{}", encoding="utf-8")
    (d / SERVER_MIGRATED_FILENAME).write_text("{}", encoding="utf-8")
    (d / PORTABLE_KEYBAG_PENDING_FILENAME).write_text("{}", encoding="utf-8")
    (d / SYNC_PENDING_FILENAME).write_text("{corrupt", encoding="utf-8")
    (d / REMOTE_SYNC_PENDING_FILENAME).write_text("{corrupt", encoding="utf-8")
    cache_txt = d / ".fzf_nodes_cache.txt"
    cache_txt.write_text("node1\n", encoding="utf-8")
    os.chmod(cache_txt, 0o644)

    udir = _mkdir_0700(d / "users")
    reg = udir / "registry.yaml"
    reg.write_text(yaml.safe_dump({"users": {"bob": {"config_path": str(d)}}}), encoding="utf-8")
    os.chmod(reg, 0o600)

    pdir = _mkdir_0700(d / "proposals")
    ps = ProposalStore(str(pdir), create_key=True, read_only=False)
    ps.create_proposal(
        action="add_node",
        target="r1",
        before_inventory_hash="file:sha256:" + ("a" * 64),
        mutation_fingerprint="fp1",
        mutation={"host": "10.0.0.1", "type": "connection"},
        diff="+ r1",
    )

    with (
        patch("connpy.secret_store.query_keyutils_remaining_ttl", return_value="23h"),
        patch.object(SecretStore, "get_status", return_value={
            "v2_active": True,
            "keybag_exists": True,
            "unlocked": True,
            "unlock_source": "libkeyutils",
            "keyutils_ttl_remaining": "23h",
            "slots": ["passphrase"],
            "vault_keyset_consistent": True,
        }),
    ):
        cfg = configfile(conf=str(cfg_path), recovery_mode=True, read_only=True)
        app = SimpleNamespace(config=cfg, services=None, allow_insecure_legacy=False)
        report = StatusHandler(app).dispatch(SimpleNamespace(check=False, json_output=False))

    out_panel = capsys.readouterr().out
    assert "Connpy Status" in out_panel
    assert "23h" in out_panel
    fixes = {f["fix"] for f in report["findings"] if f.get("fix")}
    assert {
        "conn context all --set",
        "conn node -s status",
        "conn security migrate --resume",
        "conn security restore-recover --resume",
        "conn security retire-legacy",
        "conn security repair-ids",
        "conn server migrate",
        "conn server show",
        "conn sync --login",
        "conn sync --clear-pending",
        "conn security unlock",
        "conn ai --mcp proposals list",
        "conn config",
    } <= fixes
    assert report["overall_status"] == "FAIL"
    assert report["vault"]["server_state"] == "C"
    assert report["vault"]["mode_b_at_root"] is True
    assert "login_rate_limit" in report["vault"]["misplaced_server_keys"]
    assert report["mcp_completion"]["pending_proposals"] == 1

    # 2. Broken .folder + --json purity on stdout (warnings redirected to stderr)
    home_j = _mkdir_0700(tmp_path / "home_j")
    cdir_j = _mkdir_0700(home_j / ".config" / "conn")
    (cdir_j / ".folder").write_text("/nonexistent/../escape\n", encoding="utf-8")
    os.chmod(cdir_j / ".folder", 0o600)
    monkeypatch.setenv("HOME", str(home_j))
    with patch.object(sys, "argv", ["connpy", "status", "--json"]):
        connpy_main.main()
    cap = capsys.readouterr()
    assert json.loads(cap.out.strip())["overall_status"] in ("OK", "WARN", "FAIL")
    assert ".folder" in cap.err

    # 3. Live --check against TLS gRPC server: OK/WARN (exit 0) vs expired/unauth PAT (exit 1)
    srv_dir = _mkdir_0700(tmp_path / "live_chk")
    ca_p = srv_dir / "ca.crt"
    ca_p.write_bytes(ca_pem)
    soon_exp = (datetime.datetime.now(_UTC) + datetime.timedelta(days=3)).isoformat()
    servicer = _TestAuthServicer(providers=["authelia"], pat_raw=_SAMPLE_PAT, pat_expires_at=soon_exp)
    server, port = _start_tls_grpc_server(servicer, leaf_pem, leaf_key)
    try:
        cfg_chk_path, _ = _write_v2_dir(
            srv_dir,
            service_mode="remote",
            remote_host=f"grpcs://127.0.0.1:{port}",
            extra_config={"tls": {"ca_cert": str(ca_p)}},
        )
        store_chk = TokenStore(str(srv_dir))
        store_chk.save_token(_SAMPLE_PAT, f"grpcs://127.0.0.1:{port}", allow_file_store=True)
        cfg_chk = configfile(conf=str(cfg_chk_path), recovery_mode=True, read_only=True)
        app_chk = SimpleNamespace(config=cfg_chk, services=None, allow_insecure_legacy=False)

        with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None):
            rep_warn = StatusHandler(app_chk).dispatch(SimpleNamespace(check=True, json_output=False))
        assert rep_warn["auth_tls"]["remote_reachable"] is True
        assert rep_warn["auth_tls"]["auth_verified"] is True
        assert rep_warn["auth_tls"]["sso_providers"] == ["authelia"]
        assert _SAMPLE_PAT not in json.dumps(rep_warn)

        # Invalid/revoked PAT under --check -> FAIL and sys.exit(1), while without --check -> exit 0
        servicer.auth_error = (grpc.StatusCode.UNAUTHENTICATED, "Invalid or expired token")
        with (
            patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None),
            pytest.raises(SystemExit) as ex_fail,
        ):
            StatusHandler(app_chk).dispatch(SimpleNamespace(check=True, json_output=False))
        assert ex_fail.value.code == 1
    finally:
        server.stop(grace=0)

    # 4. v1_legacy vault, missing/expired CA -> FAIL, Server State A login_rate_limit=disabled -> WARN,
    #    uninitialized proposals/ -> 0 key created, tampered proposal -> FAIL
    d_v1 = _mkdir_0700(tmp_path / "v1_diag")
    expired_ca_pem, _, _, _ = _make_ca_and_leaf(ca_days_valid=-2, days_valid=-2)
    expired_ca_path = tmp_path / "expired_ca.crt"
    expired_ca_path.write_bytes(expired_ca_pem)
    cfg_v1_doc = {
        "config": {
            "case": False,
            "idletime": 30,
            "fzf": False,
            "service_mode": "remote",
            "remote_host": "grpcs://127.0.0.1:8048",
            "tls": {"ca_cert": str(expired_ca_path)},
        },
        "connections": {},
        "profiles": {},
    }
    cfg_v1_path = d_v1 / "config.yaml"
    cfg_v1_path.write_text(yaml.safe_dump(cfg_v1_doc), encoding="utf-8")
    os.chmod(cfg_v1_path, 0o600)
    (d_v1 / ".osk").write_text("legacy-osk", encoding="utf-8")
    os.chmod(d_v1 / ".osk", 0o600)
    (d_v1 / "server.yaml").write_text(
        yaml.safe_dump({
            "schema_version": 1,
            "login_rate_limit": {"enabled": False},
        }),
        encoding="utf-8",
    )
    os.chmod(d_v1 / "server.yaml", 0o600)
    empty_pdir = _mkdir_0700(d_v1 / "proposals")
    cfg_v1 = configfile(conf=str(cfg_v1_path), recovery_mode=True, read_only=True)
    rep_v1 = StatusHandler(SimpleNamespace(config=cfg_v1, services=None, allow_insecure_legacy=False)).dispatch(
        SimpleNamespace(check=False, json_output=False)
    )
    assert rep_v1["vault"]["mode"] == "v1_legacy"
    assert rep_v1["vault"]["server_state"] == "A"
    assert rep_v1["vault"]["login_rate_limit_enabled"] is False
    assert rep_v1["auth_tls"]["ca_valid"] is False
    assert not (empty_pdir / ".proposal_hmac.key").exists()
    v1_summaries = " | ".join(f["summary"] for f in rep_v1["findings"])
    assert "legacy v1 RSA encryption" in v1_summaries
    assert "login_rate_limit protection is disabled" in v1_summaries
    assert "expired or not yet valid" in v1_summaries
    assert "conn security migrate" in {f.get("fix") for f in rep_v1["findings"]}

    # Tampered proposal triggers integrity_failures FAIL
    pstore_tamper = ProposalStore(str(empty_pdir), create_key=True, read_only=False)
    created_p = pstore_tamper.create_proposal(
        action="add_node",
        target="tampered",
        before_inventory_hash="file:sha256:" + ("b" * 64),
        mutation_fingerprint="fp2",
        mutation={"host": "10.0.0.2", "type": "connection"},
        diff="+ tampered",
    )
    pfile = empty_pdir / f"{created_p.proposal_id}.json"
    pdata = json.loads(pfile.read_text(encoding="utf-8"))
    pdata["target"] = "evil-tampered"
    pfile.write_text(json.dumps(pdata), encoding="utf-8")
    rep_tamper = StatusHandler(
        SimpleNamespace(config=cfg_v1, services=None, allow_insecure_legacy=False)
    ).dispatch(SimpleNamespace(check=False, json_output=False))
    assert len(rep_tamper["mcp_completion"]["proposal_integrity_failures"]) == 1
    with pytest.raises(SystemExit) as ex_tamper:
        StatusHandler(SimpleNamespace(config=cfg_v1, services=None, allow_insecure_legacy=False)).dispatch(
            SimpleNamespace(check=True, json_output=False)
        )
    assert ex_tamper.value.code == 1


@pytest.mark.parametrize(
    "bad_tok,expected_sub",
    [
        ("not-a-jwt", "Unparseable local session token"),
        ("a.!!!.c", "Unparseable local session token"),
        (f"a.{base64.urlsafe_b64encode(b'not-json').decode().rstrip('=')}.c", "Unparseable local session token"),
        (_make_jwt([1, 2, 3]), "Unparseable local session token"),
        (_make_jwt({"sub": "a", "exp": True}), "Unparseable local session token"),
        (_make_jwt({"sub": "a", "exp": "nan"}), "Unparseable local session token"),
        (_make_jwt({"sub": "a", "exp": 1e20}), "Unparseable local session token"),
        (_make_jwt({"sub": "a", "exp": 1000}), "expired"),
        ("__EXPIRING_SOON__", "expires in"),
    ],
    ids=[
        "non_jwt",
        "bad_b64",
        "not_json",
        "list_payload",
        "bool_exp",
        "nan_exp",
        "overflow_exp",
        "expired",
        "expiring_soon",
    ],
)
def test_status_malformed_and_expiring_jwt_tokens(tmp_path: Path, monkeypatch, bad_tok: str, expected_sub: str):
    if bad_tok == "__EXPIRING_SOON__":
        bad_tok = _make_jwt({"sub": "a", "exp": time.time() + 1800})
    d = _mkdir_0700(tmp_path / "jwt_diag")
    cfg_path, _ = _write_v2_dir(d, service_mode="remote", remote_host="grpcs://127.0.0.1:8048")
    monkeypatch.setenv("CONNPY_TOKEN", bad_tok)
    cfg = configfile(conf=str(cfg_path), recovery_mode=True, read_only=True)
    app = SimpleNamespace(config=cfg, services=None, allow_insecure_legacy=False)
    rep = StatusHandler(app).dispatch(SimpleNamespace(check=False, json_output=False))
    assert any(expected_sub.lower() in f["summary"].lower() for f in rep["findings"])
    assert bad_tok not in json.dumps(rep)


def test_legacy_status_node_remains_accessible_while_add_status_blocked(tmp_path: Path, recorded_printer):
    d = _mkdir_0700(tmp_path / "node_status")
    cfg_path, _ = _write_v2_dir(
        d,
        service_mode="local",
        connections={"status": {"host": "10.0.0.5", "type": "connection", "unique_id": "uid_st"}},
    )
    cfg = configfile(conf=str(cfg_path))
    app = connapp(cfg)
    dp, _ = app.get_parser()

    with patch.object(sys, "argv", ["connpy", "-a", "status"]), pytest.raises(SystemExit) as ex_add:
        app.start(["-a", "status"])
    assert ex_add.value.code == 2

    with patch.object(sys, "argv", ["connpy", "node", "status"]):
        ns_conn = dp.parse_args(["node", "status"])
        assert ns_conn.data == "status" and ns_conn.action == "connect"
        assert app._type_node("status") == "status"
    with patch.object(sys, "argv", ["connpy", "node", "-s", "status"]):
        ns_show = dp.parse_args(["node", "-s", "status"])
        assert ns_show.data == "status" and ns_show.action == "show"
        app.start(["node", "-s", "status"])
        assert any("10.0.0.5" in msg for _, msg in recorded_printer)
    with patch.object(sys, "argv", ["connpy", "node", "-r", "status"]):
        ns_del = dp.parse_args(["node", "-r", "status"])
        assert ns_del.data == "status" and ns_del.action == "del"
        assert app._type_node("status") == "status"


# ===========================================================================
# 2. `conn login`: validation, 3-state snapshot, exact rollback & sanitization
# ===========================================================================


@pytest.mark.parametrize(
    "ns_kwargs",
    [
        {"remote_host": "   "},
        {"tls_ca_cert": "   "},
        {"remote_host": "grpc://127.0.0.1:8048", "tls_ca_cert": "/tmp/ca.crt"},
        {"remote_host": "grpc://127.0.0.1:8048", "tls_ca_cert": "none"},
        {"switch_remote": True},
        {"tls_ca_cert": "/tmp/ca.crt"},
        {"dry_run": True},
        {"remote_host": "grpcs://127.0.0.1:8048", "dry_run": True, "create_token": "ci"},
        {"remote_host": "grpcs://127.0.0.1:8048", "create_token": "ci", "save_token": False},
        {"remote_host": "grpcs://127.0.0.1:8048", "status": True},
        {"remote_host": "grpcs://127.0.0.1:8048", "list_tokens": True},
        {"remote_host": "grpcs://127.0.0.1:8048", "revoke_token": "tok_1"},
    ],
)
def test_login_onboarding_validation_exit_2_matrix(tmp_path: Path, ns_kwargs: dict):
    d = _mkdir_0700(tmp_path / "val_dir")
    cfg_path, _ = _write_v2_dir(d, service_mode="local", remote_host=None)
    cfg = configfile(conf=str(cfg_path))
    app = SimpleNamespace(config=cfg, services=SimpleNamespace(mode="local", remote_host=None, auth=None))
    base = {
        "action": "login",
        "username": None,
        "status": False,
        "with_token": False,
        "create_token": None,
        "list_tokens": False,
        "revoke_token": None,
        "expires_days": None,
        "permanent": False,
        "save_token": False,
        "print_token": False,
        "allow_file_store": False,
        "remote_host": None,
        "tls_ca_cert": None,
        "switch_remote": False,
        "dry_run": False,
    }
    base.update(ns_kwargs)
    with pytest.raises(SystemExit) as ex:
        LoginHandler(app).login(SimpleNamespace(**base))
    assert ex.value.code == 2


def test_login_onboarding_interactive_prepersist_failures_dry_run_and_hints(tmp_path: Path, recorded_printer):
    d = _mkdir_0700(tmp_path / "onboard_ok")
    ca_pem, leaf_pem, leaf_key, priv_pem = _make_ca_and_leaf(cn="srv.[bold red]cn\x1b[31m", san_dns="localhost")
    ca_path = tmp_path / "ca.crt"
    ca_path.write_bytes(ca_pem)
    priv_path = tmp_path / "priv.key"
    priv_path.write_bytes(priv_pem)
    wrong_ca_pem, _, _, _ = _make_ca_and_leaf()
    wrong_ca = tmp_path / "wrong_ca.crt"
    wrong_ca.write_bytes(wrong_ca_pem)

    cfg_path, _ = _write_v2_dir(d, service_mode="local")
    orig_bytes = cfg_path.read_bytes()

    servicer = _TestAuthServicer(providers=["authelia\x1b[31m"])
    server, port = _start_tls_grpc_server(servicer, leaf_pem, leaf_key)
    target = f"127.0.0.1:{port}"
    try:
        cfg = configfile(conf=str(cfg_path))
        app = SimpleNamespace(config=cfg, services=SimpleNamespace(mode="local", remote_host=None, auth=None))
        handler = LoginHandler(app)

        def _ns(**kw):
            base = {
                "action": "login",
                "username": None,
                "status": False,
                "with_token": False,
                "create_token": None,
                "list_tokens": False,
                "revoke_token": None,
                "expires_days": None,
                "permanent": False,
                "save_token": False,
                "print_token": False,
                "allow_file_store": True,
                "remote_host": target,
                "tls_ca_cert": str(ca_path),
                "switch_remote": True,
                "dry_run": False,
            }
            base.update(kw)
            return SimpleNamespace(**base)

        # 1. Private key as --ca-cert -> exit 1, 0 mutations
        with pytest.raises(SystemExit) as ex_priv:
            handler.login(_ns(tls_ca_cert=str(priv_path)))
        assert ex_priv.value.code == 1
        assert cfg_path.read_bytes() == orig_bytes

        # 2. Wrong CA handshake -> exit 1, 0 mutations
        with pytest.raises(SystemExit) as ex_wca:
            handler.login(_ns(tls_ca_cert=str(wrong_ca)))
        assert ex_wca.value.code == 1
        assert cfg_path.read_bytes() == orig_bytes

        # 3. InsecureKeyringError hint
        recorded_printer.clear()
        with (
            patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None),
            pytest.raises(SystemExit) as ex_ik,
        ):
            handler.login(_ns(allow_file_store=False))
        assert ex_ik.value.code == 1
        msg_all = "\n".join(m for _, m in recorded_printer)
        assert "--allow-file-store" in msg_all and "CONNPY_TOKEN" in msg_all

        # 4. --dry-run -> 0 mutations & 0 token writes & ANSI sanitized
        recorded_printer.clear()
        with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None):
            handler.login(_ns(dry_run=True, allow_file_store=False))
        assert cfg_path.read_bytes() == orig_bytes
        assert not (d / ".token").exists()
        dry_out = "\n".join(m for _, m in recorded_printer)
        assert "\x1b" not in dry_out and r"\[bold red]" in dry_out

        # 5. Wrong password -> exit 1, 0 mutations
        servicer.auth_error = (grpc.StatusCode.UNAUTHENTICATED, "bad creds [bold red]\x1b[31m")
        with (
            patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None),
            patch("builtins.input", return_value="alice"),
            patch("getpass.getpass", return_value="wrong"),
            pytest.raises(SystemExit) as ex_pw,
        ):
            handler.login(_ns())
        assert ex_pw.value.code == 1
        assert cfg_path.read_bytes() == orig_bytes
        assert not (d / ".token").exists()

        # 6. Invalid --with-token PAT -> exit 1, 0 mutations
        with (
            patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None),
            patch.object(sys, "stdin", io.StringIO(_SAMPLE_PAT)),
            pytest.raises(SystemExit) as ex_wt,
        ):
            handler.login(_ns(with_token=True))
        assert ex_wt.value.code == 1
        assert cfg_path.read_bytes() == orig_bytes

        # 7. Interactive prompt success -> persists tls.ca_cert, remote_host, service_mode='remote', token
        servicer.auth_error = None
        with (
            patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None),
            patch("builtins.input", return_value="alice"),
            patch("getpass.getpass", return_value="goodpass"),
        ):
            handler.login(_ns())
        saved_yaml = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
        assert saved_yaml["config"]["service_mode"] == "remote"
        assert saved_yaml["config"]["remote_host"] == f"grpcs://{target}"
        assert saved_yaml["config"]["tls"]["ca_cert"] == str(ca_path)
        assert TokenStore(str(d)).resolve_token(f"grpcs://{target}") == servicer.login_token
    finally:
        server.stop(grace=0)


def test_login_onboarding_unreadable_prior_snapshot_fails_closed_before_pat(tmp_path: Path, recorded_printer):
    d = _mkdir_0700(tmp_path / "snap_unreadable")
    ca_pem, leaf_pem, leaf_key, _ = _make_ca_and_leaf()
    ca_path = tmp_path / "ca.crt"
    ca_path.write_bytes(ca_pem)
    cfg_path, _ = _write_v2_dir(d, service_mode="local")
    orig_bytes = cfg_path.read_bytes()

    servicer = _TestAuthServicer()
    server, port = _start_tls_grpc_server(servicer, leaf_pem, leaf_key)
    target = f"grpcs://127.0.0.1:{port}"
    try:
        cfg = configfile(conf=str(cfg_path))
        app = SimpleNamespace(config=cfg, services=SimpleNamespace(mode="local", remote_host=None, auth=None))

        # Case A: 0o644 .token -> TokenStoreSecurityError fail-closed BEFORE create_api_token/save_token
        dot_tok = d / ".token"
        dot_tok.write_text(_ALT_PAT, encoding="utf-8")
        os.chmod(dot_tok, 0o644)
        recorded_printer.clear()
        with (
            patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None),
            patch.object(TokenStore, "save_token", side_effect=AssertionError("must not call save_token")),
            patch.object(TokenStore, "clear_credentials", side_effect=AssertionError("must not call clear")),
            pytest.raises(SystemExit) as ex_644,
        ):
            LoginHandler(app).login(
                SimpleNamespace(
                    action="login",
                    username=None,
                    status=False,
                    with_token=False,
                    create_token="ci",
                    list_tokens=False,
                    revoke_token=None,
                    expires_days=None,
                    permanent=False,
                    save_token=True,
                    print_token=False,
                    allow_file_store=True,
                    remote_host=target,
                    tls_ca_cert=str(ca_path),
                    switch_remote=True,
                    dry_run=False,
                )
            )
        assert ex_644.value.code == 1
        assert servicer.create_calls == []
        assert dot_tok.read_text(encoding="utf-8") == _ALT_PAT
        assert cfg_path.read_bytes() == orig_bytes
        snap_out = "\n".join(m for _, m in recorded_printer)
        assert "chmod 600" in snap_out
        assert "unsafe/oversized/malformed .token file" in snap_out
        assert "without onboarding flags" in snap_out

        # Case B: Hung keyring timeout during snapshot -> fail-closed BEFORE login/create_api_token
        dot_tok.unlink()
        release_evt = threading.Event()
        worker_done = threading.Event()

        class _HungKr:
            priority = 5

            def get_password(self, _s, _a):
                try:
                    release_evt.wait(timeout=5.0)
                    return "existing-kr-secret"
                finally:
                    worker_done.set()

        try:
            with (
                patch.object(ats, "KEYRING_RESOLVE_TIMEOUT_SECONDS", 0.05),
                patch.object(TokenStore, "_get_secure_keyring_backend", return_value=_HungKr()),
                patch.object(TokenStore, "save_token", side_effect=AssertionError("must not call save_token")),
                pytest.raises(SystemExit) as ex_kr,
            ):
                LoginHandler(app).login(
                    SimpleNamespace(
                        action="login",
                        username="alice",
                        status=False,
                        with_token=False,
                        create_token=None,
                        list_tokens=False,
                        revoke_token=None,
                        expires_days=None,
                        permanent=False,
                        save_token=False,
                        print_token=False,
                        allow_file_store=False,
                        remote_host=target,
                        tls_ca_cert=str(ca_path),
                        switch_remote=True,
                        dry_run=False,
                    )
                )
            assert ex_kr.value.code == 1
            assert servicer.login_calls == []
            assert cfg_path.read_bytes() == orig_bytes
        finally:
            release_evt.set()
            worker_done.wait(timeout=2.0)
            TokenStore.clear_ram_cache()
    finally:
        server.stop(grace=0)


@pytest.mark.parametrize("prior_src", ["OS keyring", ".token", None])
@pytest.mark.parametrize("mode", ["login", "create_token"])
@pytest.mark.parametrize("fail_kind", ["enospc", "sigint"])
def test_login_onboarding_step6_exact_backend_rollback_matrix(
    tmp_path: Path, monkeypatch, prior_src: str | None, mode: str, fail_kind: str
):
    d = _mkdir_0700(tmp_path / f"rb_{prior_src}_{mode}_{fail_kind}")
    ca_pem, leaf_pem, leaf_key, _ = _make_ca_and_leaf()
    ca_path = tmp_path / "ca.crt"
    ca_path.write_bytes(ca_pem)
    cfg_path, _ = _write_v2_dir(d, service_mode="local", remote_host=None)
    orig_bytes = cfg_path.read_bytes()

    servicer = _TestAuthServicer(login_token="jwt-new-tok", pat_raw=_SAMPLE_PAT, pat_id="tok_rb_1")
    server, port = _start_tls_grpc_server(servicer, leaf_pem, leaf_key)
    target = f"grpcs://127.0.0.1:{port}"
    scope_uri, _ = canonicalize_token_scope(target)

    mem_kr = _MemoryKeyring()
    store = TokenStore(str(d))
    prior_tok = "prior-secret-tok"

    try:
        if prior_src == "OS keyring":
            mem_kr.set_password("connpy", scope_uri, prior_tok)
        elif prior_src == ".token":
            # Active keyring is ALSO available, so Step 5 writes new_token to keyring & purges .token;
            # Step 6 rollback MUST restore prior_tok strictly to .token and leave keyring empty!
            store.save_token(prior_tok, target, allow_file_store=True, force_backend="file")
            TokenStore.clear_ram_cache()
        elif mode == "create_token":
            monkeypatch.setenv("CONNPY_TOKEN", "env-admin-jwt")

        cfg = configfile(conf=str(cfg_path))
        orig_cfg_ram = dict(cfg.config)
        app = SimpleNamespace(config=cfg, services=SimpleNamespace(mode="local", remote_host=None, auth=None))

        def _boom_save(_self, _conf, *, _raise_on_error=False, expected_fingerprint=None):
            if fail_kind == "sigint":
                raise KeyboardInterrupt()
            raise OSError(errno.ENOSPC, "No space left on device")

        with (
            patch.object(TokenStore, "_get_secure_keyring_backend", return_value=mem_kr),
            patch.object(cfg, "_saveconfig_unlocked", side_effect=lambda *a, **kw: _boom_save(cfg, *a, **kw)),
            patch("getpass.getpass", return_value="pw"),
            pytest.raises(SystemExit) as ex,
        ):
            LoginHandler(app).login(
                SimpleNamespace(
                    action="login",
                    username=("alice" if mode == "login" else None),
                    status=False,
                    with_token=False,
                    create_token=("ci" if mode == "create_token" else None),
                    list_tokens=False,
                    revoke_token=None,
                    expires_days=None,
                    permanent=False,
                    save_token=(mode == "create_token"),
                    print_token=False,
                    allow_file_store=True,
                    remote_host=target,
                    tls_ca_cert=str(ca_path),
                    switch_remote=True,
                    dry_run=False,
                )
            )
        assert ex.value.code == (130 if fail_kind == "sigint" else 1)
        assert cfg_path.read_bytes() == orig_bytes
        assert cfg.config == orig_cfg_ram

        if mode == "create_token":
            assert servicer.revoked_ids == ["tok_rb_1"]

        with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=mem_kr):
            restored_tok, restored_src = store.resolve_token_with_source(target, include_env=False)
        if prior_src == "OS keyring":
            assert (restored_tok, restored_src) == (prior_tok, "OS keyring")
        elif prior_src == ".token":
            assert (restored_tok, restored_src) == (prior_tok, store.token_file)
            assert ("connpy", scope_uri) not in mem_kr.data
        else:
            assert (restored_tok, restored_src) == (None, None)
            assert ("connpy", scope_uri) not in mem_kr.data
    finally:
        server.stop(grace=0)


@pytest.mark.parametrize("prior_src", ["OS keyring", ".token", None])
@pytest.mark.parametrize("fail_kind", ["exception", "sigint"])
def test_login_onboarding_save_token_midwrite_failure_and_sigint_rollback(
    tmp_path: Path, monkeypatch, prior_src: str | None, fail_kind: str
):
    d = _mkdir_0700(tmp_path / f"savemb_{prior_src}_{fail_kind}")
    ca_pem, leaf_pem, leaf_key, _ = _make_ca_and_leaf()
    ca_path = tmp_path / "ca.crt"
    ca_path.write_bytes(ca_pem)
    cfg_path, _ = _write_v2_dir(d, service_mode="local", remote_host=None)
    orig_bytes = cfg_path.read_bytes()

    servicer = _TestAuthServicer(pat_raw=_SAMPLE_PAT, pat_id="tok_savemb_1")
    server, port = _start_tls_grpc_server(servicer, leaf_pem, leaf_key)
    target = f"grpcs://127.0.0.1:{port}"
    scope_uri, _ = canonicalize_token_scope(target)

    mem_kr = _MemoryKeyring()
    store = TokenStore(str(d))
    prior_tok = "prior-save-tok"
    orig_save_token = TokenStore.save_token
    fail_armed = True

    def _midwrite_failing_save(
        self_store: TokenStore,
        token: str,
        remote_host: str | None = None,
        *,
        allow_file_store: bool = False,
        force_backend: str | None = None,
    ) -> str:
        nonlocal fail_armed
        res = orig_save_token(
            self_store,
            token,
            remote_host,
            allow_file_store=allow_file_store,
            force_backend=force_backend,
        )
        if fail_armed and token == _SAMPLE_PAT and force_backend is None:
            fail_armed = False
            if fail_kind == "sigint":
                raise KeyboardInterrupt()
            raise OSError(errno.EIO, "Injected failure after writing new token")
        return res

    try:
        if prior_src == "OS keyring":
            mem_kr.set_password("connpy", scope_uri, prior_tok)
        elif prior_src == ".token":
            store.save_token(prior_tok, target, allow_file_store=True, force_backend="file")
            TokenStore.clear_ram_cache()
        else:
            monkeypatch.setenv("CONNPY_TOKEN", "env-admin-jwt")

        cfg = configfile(conf=str(cfg_path))
        orig_cfg_ram = dict(cfg.config)
        app = SimpleNamespace(config=cfg, services=SimpleNamespace(mode="local", remote_host=None, auth=None))

        with (
            patch.object(TokenStore, "_get_secure_keyring_backend", return_value=mem_kr),
            patch.object(TokenStore, "save_token", autospec=True, side_effect=_midwrite_failing_save),
            pytest.raises(SystemExit) as ex,
        ):
            LoginHandler(app).login(
                SimpleNamespace(
                    action="login",
                    username=None,
                    status=False,
                    with_token=False,
                    create_token="ci",
                    list_tokens=False,
                    revoke_token=None,
                    expires_days=None,
                    permanent=False,
                    save_token=True,
                    print_token=False,
                    allow_file_store=True,
                    remote_host=target,
                    tls_ca_cert=str(ca_path),
                    switch_remote=True,
                    dry_run=False,
                )
            )
        assert ex.value.code == (130 if fail_kind == "sigint" else 1)
        assert cfg_path.read_bytes() == orig_bytes
        assert cfg.config == orig_cfg_ram
        assert servicer.revoked_ids == ["tok_savemb_1"]

        with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=mem_kr):
            restored_tok, restored_src = store.resolve_token_with_source(target, include_env=False)
        if prior_src == "OS keyring":
            assert (restored_tok, restored_src) == (prior_tok, "OS keyring")
        elif prior_src == ".token":
            assert (restored_tok, restored_src) == (prior_tok, store.token_file)
            assert ("connpy", scope_uri) not in mem_kr.data
        else:
            assert (restored_tok, restored_src) == (None, None)
            assert ("connpy", scope_uri) not in mem_kr.data
    finally:
        server.stop(grace=0)


# ===========================================================================
# 3. Mini-pack hardening counterexamples
# ===========================================================================


def test_bootstrap_args_ex_keep_cacert_and_status_variants(tmp_path: Path):
    d = _mkdir_0700(tmp_path / "boot")
    assert parse_cli_bootstrap_args_ex(["connpy", "--config-dir", str(d), "status"]) == (
        str(d / "config.yaml"),
        True,
        True,
    )
    assert parse_cli_bootstrap_args_ex(["conn", "status", f"--config-dir={d}"]) == (
        str(d / "config.yaml"),
        True,
        True,
    )
    assert parse_cli_bootstrap_args_ex(["connpy", "sync", "--prune", "--keep", "5"]) == (None, False, False)
    assert parse_cli_bootstrap_args_ex(["connpy", "sync", "--prune", "--keep=5"]) == (None, False, False)
    assert parse_cli_bootstrap_args_ex(["connpy", "login", "--ca-cert", "status"]) == (None, False, False)
    assert parse_cli_bootstrap_args_ex(["connpy", "node", "status"]) == (None, False, False)
    assert parse_cli_bootstrap_args_ex(["connpy", "--", "status"]) == (None, False, False)
    assert is_status_fastpath_argv(["--", "status"]) is False
    assert is_status_fastpath_argv(["-h", "status"]) is False
    assert is_status_fastpath_argv(["--config-dir", "status"]) is False
    assert is_status_fastpath_argv(["--config-dir", str(d), "status", "--check", "--json"]) is True


def test_token_lock_fifo_and_oversized_dot_token_fail_closed(tmp_path: Path):
    d = _mkdir_0700(tmp_path / "fifo_tok")
    lock_path = d / ".token.lock"
    os.mkfifo(lock_path, 0o600)
    store = TokenStore(str(d))

    # 1. Planted FIFO with no reader (ENXIO) -> <100ms TokenStoreSecurityError
    t0 = time.monotonic()
    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None),
        pytest.raises(TokenStoreSecurityError),
    ):
        store.save_token("tok1", "grpcs://h:8048", allow_file_store=True)
    assert (time.monotonic() - t0) < 0.1

    # 2. Planted FIFO with open reader (S_ISFIFO) -> <100ms TokenStoreSecurityError
    r_fd = os.open(str(lock_path), os.O_RDONLY | os.O_NONBLOCK)
    try:
        t1 = time.monotonic()
        with (
            patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None),
            pytest.raises(TokenStoreSecurityError),
        ):
            store.save_token("tok1", "grpcs://h:8048", allow_file_store=True)
        assert (time.monotonic() - t1) < 0.1
    finally:
        os.close(r_fd)
    lock_path.unlink()

    # 3. 65,537-byte .token exceeds MAX_TOKEN_FILE_BYTES -> TokenStoreSecurityError
    assert MAX_TOKEN_FILE_BYTES == 64 * 1024
    tok_file = d / ".token"
    tok_file.write_text("x" * (MAX_TOKEN_FILE_BYTES + 1), encoding="utf-8")
    os.chmod(tok_file, 0o600)
    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None),
        pytest.raises(TokenStoreSecurityError),
    ):
        store.resolve_token("grpcs://h:8048")


def test_token_store_three_tier_breaker_and_epoch_free_inflight(tmp_path: Path, monkeypatch):
    d = _mkdir_0700(tmp_path / "sf_epoch")
    store = TokenStore(str(d))
    host = "grpcs://sf-breaker.example:8048"
    monkeypatch.setattr(ats, "KEYRING_RESOLVE_TIMEOUT_SECONDS", 0.08)
    monkeypatch.setattr(ats, "KEYRING_CIRCUIT_BREAKER_SECONDS", 15.0)

    call_count = 0
    release_evt = threading.Event()
    entered_evt = threading.Event()
    worker_done = threading.Event()

    class _HungKr:
        priority = 5

        def get_password(self, _s: str, _a: str) -> str | None:
            nonlocal call_count
            call_count += 1
            entered_evt.set()
            if call_count == 1:
                try:
                    release_evt.wait(timeout=5.0)
                finally:
                    worker_done.set()
            return "recovered-tok"

    try:
        with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=_HungKr()):
            # (a) invalidate() mid-hang -> timeout -> fast-fail TokenStoreError
            def _inv_mid():
                assert entered_evt.wait(timeout=2.0)
                time.sleep(0.02)
                store.invalidate(host)

            inv_thr = threading.Thread(target=_inv_mid)
            inv_thr.start()
            with pytest.raises(TokenStoreError, match="timed out"):
                store.resolve_token(host)
            inv_thr.join(timeout=2.0)
            assert call_count == 1

            # (b) timeout -> invalidate() while STILL hung -> fast-fail with call_count == 1!
            store.invalidate(host)
            t0 = time.monotonic()
            with pytest.raises(TokenStoreError, match="timed out"):
                store.resolve_token(host)
            assert (time.monotonic() - t0) < 0.05
            assert call_count == 1

            # (c) release + invalidate() -> recovery call_count == 2
            release_evt.set()
            assert worker_done.wait(timeout=2.0)
            time.sleep(0.02)
            store.invalidate(host)
            assert store.resolve_token(host) == "recovered-tok"
            assert call_count == 2
    finally:
        release_evt.set()
        if entered_evt.is_set():
            worker_done.wait(timeout=2.0)
        TokenStore.clear_ram_cache()


def test_sync_and_security_status_markup_sanitization(tmp_path: Path, recorded_printer):
    d = _mkdir_0700(tmp_path / "san_status")
    cfg_path, _ = _write_v2_dir(d, service_mode="local")
    cfg = configfile(conf=str(cfg_path))
    app = SimpleNamespace(
        config=cfg,
        services=SimpleNamespace(
            mode="local",
            sync=SimpleNamespace(
                check_login_status=lambda: True,
                sync_enabled=False,
                sync_remote=False,
            ),
        ),
    )

    # SyncHandler.status sanitizes retryable, r_seq, r_retry, r_paused, and exc
    (d / SYNC_PENDING_FILENAME).write_text(
        json.dumps({"token": "a" * 32, "retryable": "[bold red]yes\x1b[31m", "reason": "[u]r\x1b[32m"}),
        encoding="utf-8",
    )
    (d / REMOTE_SYNC_PENDING_FILENAME).write_text(
        json.dumps({
            "seq": 3,
            "retryable": "[red]true\x1b[31m",
            "auth_paused": "[blue]false\x1b[0m",
            "reason": "[b]rr\x1b[33m",
        }),
        encoding="utf-8",
    )
    SyncHandler(app).status(SimpleNamespace())
    sync_out = "\n".join(m for _, m in recorded_printer)
    assert "\x1b" not in sync_out
    assert r"\[bold red]" in sync_out and r"\[red]" in sync_out and r"\[blue]" in sync_out

    # SecurityHandler.status & server_status sanitize keybag_error and escape Rich JSON fallback
    recorded_printer.clear()
    with patch.object(SecretStore, "get_status", side_effect=RuntimeError("boom [bold red]\x1b[31m")):
        st_user = SecurityHandler(app).status(json_output=False)
        st_srv = SecurityHandler(app).server_status(json_output=False)
    assert "\x1b" not in st_user["keybag_error"] and "\x1b" not in st_srv["keybag_error"]
    sec_out = "\n".join(m for _, m in recorded_printer)
    assert "\x1b" not in sec_out
    assert r"\[bold red]" in sec_out


def test_completion_dunder_nodes_and_status_login_flags(tmp_path: Path):
    tree = _build_tree(["__lab", "r1"], ["@office"], ["default"], {}, str(tmp_path))
    assert "__lab" in resolve_completion([""], tree)
    lab_comp = resolve_completion(["__lab", ""], tree)
    assert "--debug" in lab_comp and "--sftp" in lab_comp
    assert "--debug" in resolve_completion(["node", "__lab", ""], tree)
    for meta in _TREE_META_KEYS:
        assert resolve_completion([meta, ""], tree) == []
        assert resolve_completion(["ai", meta, ""], tree) == []

    st_comp = resolve_completion(["status", ""], tree)
    assert {"--check", "--json", "--help"} <= set(st_comp)
    login_comp = resolve_completion(["login", ""], tree)
    assert {"--remote", "--ca-cert", "--switch-remote", "--dry-run"} <= set(login_comp)
    assert "--switch-remote" in resolve_completion(["login", "--remote", "srv:8048", ""], tree)

    d = _mkdir_0700(tmp_path / "type_node")
    cfg_path, _ = _write_v2_dir(d, service_mode="local")
    app = connapp(configfile(conf=str(cfg_path)))
    assert app._type_node("__lab") == "__lab"
    for meta in _TREE_META_KEYS:
        with pytest.raises(SystemExit) as ex_m:
            app._type_node(meta)
        assert ex_m.value.code == 2


def test_main_non_status_lazy_imports_skip_status_handler(tmp_path: Path):
    d = _mkdir_0700(tmp_path / "lazy_main")
    _write_v2_dir(d, service_mode="local")
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    script = f"""
import json, sys
from unittest.mock import patch
import connpy.__main__ as m

with patch.object(m, "run_shell_fastpath", return_value=None):
    sys.argv = ["connpy", "--config-dir", {str(d)!r}, "shell"]
    m.main()

print(json.dumps({{
    "status_handler": "connpy.cli.status_handler" in sys.modules,
    "tls": "connpy.grpc_layer.tls" in sys.modules,
    "grpc": "grpc" in sys.modules,
}}))
"""
    res = subprocess.run(
        [sys.executable, "-c", script],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    loaded = json.loads(res.stdout.strip())
    assert loaded == {"status_handler": False, "tls": False, "grpc": False}


def test_token_store_nonfinite_keyring_timeout_and_expired_breaker_purge(tmp_path: Path):
    d = _mkdir_0700(tmp_path / "kt_breaker")
    store = TokenStore(str(d))
    host = "grpcs://breaker-purge.example:8048"
    scope_uri, _ = canonicalize_token_scope(host)
    cache_key = (store._cache_dir_key, scope_uri)

    mem_kr = _MemoryKeyring()
    mem_kr.set_password("connpy", scope_uri, "fresh-tok")

    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=mem_kr):
        for bad_to in (float("inf"), float("-inf"), float("nan"), 1e20, -1.0, True):
            with pytest.raises(TokenStoreError, match="Invalid keyring_timeout"):
                store.resolve_token(host, keyring_timeout=bad_to)
        assert not ats._INFLIGHT

        # Expired _BREAKER_UNTIL entry is purged cleanly on lookup and allows fresh resolution
        ats._BREAKER_UNTIL[cache_key] = time.monotonic() - 1.0
        assert store.resolve_token(host) == "fresh-tok"
        assert cache_key not in ats._BREAKER_UNTIL
