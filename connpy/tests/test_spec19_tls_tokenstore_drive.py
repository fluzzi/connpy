"""Comprehensive SPEC-19 unit, concurrency, counterexample, and E2E security suite."""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import os
import stat
import sys
import threading
import time
import warnings
import zipfile
from concurrent import futures
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import grpc
import jwt
import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from google.protobuf.empty_pb2 import Empty

from connpy import completion, printer
from connpy.auth_token_store import (
    AUTH_ERR_REQUIRED,
    KEYRING_CIRCUIT_BREAKER_SECONDS,
    KEYRING_RESOLVE_TIMEOUT_SECONDS,
    OPEN_AUTH_METHODS,
    InsecureKeyringError,
    TokenStore,
    TokenStoreError,
    TokenStoreSecurityError,
    canonicalize_token_scope,
    is_strict_loopback_host,
    mask_cli_display_data,
    normalize_endpoint_host,
    read_safe_folder_pointer,
    resolve_allow_insecure_legacy,
    scrub_child_environ,
)
from connpy.cli.config_handler import ConfigHandler
from connpy.cli.helpers import get_config_dir
from connpy.cli.login_handler import LoginHandler
from connpy.cli.node_handler import NodeHandler
from connpy.cli.profile_handler import ProfileHandler
from connpy.cli.sync_handler import SyncHandler
from connpy.configfile import configfile
from connpy.connapp import connapp
from connpy.core import node as CoreNode
from connpy.core_plugins.capture import Entrypoint as CaptureEntrypoint
from connpy.grpc_layer import connpy_pb2, connpy_pb2_grpc, tls
from connpy.grpc_layer.server import (
    AuthInterceptor,
    AuthServicer,
    ConfigServicer,
    serve,
)
from connpy.grpc_layer.stubs import NodeStub
from connpy.grpc_layer.user_registry import UserRegistry
from connpy.services.exceptions import ConnpyError, InvalidConfigurationError
from connpy.services.provider import ServiceProvider
from connpy.services.sync_service import (
    MAX_BACKUP_UNCOMPRESSED_BYTES,
    MAX_BACKUP_ZIP_BYTES,
    SyncService,
)
from connpy.services.user_service import (
    InvalidJwtSecretError,
    RegistryCorruptionError,
    UserService,
)

_UTC = datetime.timezone.utc  # noqa: UP017
TEST_JWT_SECRET = "s" * 40


@pytest.fixture(autouse=True)
def _clean_spec19_state(monkeypatch):
    for key in (
        "CONNPY_TOKEN",
        "CONNPY_JWT_SECRET",
        "CONNPY_TLS_CERT",
        "CONNPY_TLS_KEY",
        "CONNPY_TLS_CA_CERT",
        "CONNPY_TLS_CLIENT_CERT",
        "CONNPY_TLS_CLIENT_KEY",
        "CONNPY_TLS_CLIENT_CA_CERT",
        "CONNPY_TLS_EXTRA_SANS",
        "CONNPY_TLS_REQUIRE_CLIENT_CERT",
        "CONNPY_TLS_SERVER_NAME",
        "CONNPY_GRPC_HTTP_PROXY",
        "CONNPY_ALLOW_UNAUTH_BOOTSTRAP",
        "CONNPY_REQUIRE_AUTH",
        "HTTPS_PROXY",
        "HTTP_PROXY",
    ):
        monkeypatch.delenv(key, raising=False)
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


def _mkdir_0700(path):
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


def _make_signed_leaf_and_ca(
    tmp_path,
    *,
    prefix: str = "set1",
    ca_key=None,
    ca_cert=None,
):
    now = datetime.datetime.now(_UTC)
    if ca_key is None or ca_cert is None:
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"ca-{prefix}")])
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ca_cert = (
                x509.CertificateBuilder()
                .subject_name(ca_name)
                .issuer_name(ca_name)
                .public_key(ca_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(days=365))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .sign(ca_key, hashes.SHA256())
            )

    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        srv_cert = (
            x509.CertificateBuilder()
            .subject_name(srv_name)
            .issuer_name(ca_cert.subject)
            .public_key(srv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=60))
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                        x509.DNSName("localhost"),
                    ]
                ),
                critical=False,
            )
            .add_extension(
                x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )

    cli_key = ec.generate_private_key(ec.SECP256R1())
    cli_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "connpy-client")])
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        cli_cert = (
            x509.CertificateBuilder()
            .subject_name(cli_name)
            .issuer_name(ca_cert.subject)
            .public_key(cli_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=60))
            .add_extension(
                x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )

    out_dir = _mkdir_0700(tmp_path / f"pki_{prefix}")
    ca_crt_p = out_dir / "ca.crt"
    srv_crt_p = out_dir / "tls.crt"
    srv_key_p = out_dir / "tls.key"
    cli_crt_p = out_dir / "client.crt"
    cli_key_p = out_dir / "client.key"

    ca_crt_p.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    ca_crt_p.chmod(0o644)
    srv_crt_p.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    srv_crt_p.chmod(0o644)
    srv_key_p.write_bytes(
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    srv_key_p.chmod(0o600)
    cli_crt_p.write_bytes(cli_cert.public_bytes(serialization.Encoding.PEM))
    cli_crt_p.chmod(0o644)
    cli_key_p.write_bytes(
        cli_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cli_key_p.chmod(0o600)
    return {
        "dir": out_dir,
        "ca_key": ca_key,
        "ca_cert": ca_cert,
        "ca_crt": str(ca_crt_p),
        "srv_crt": str(srv_crt_p),
        "srv_key": str(srv_key_p),
        "srv_serial": srv_cert.serial_number,
        "cli_crt": str(cli_crt_p),
        "cli_key": str(cli_key_p),
    }


def _probe_server_leaf_serial(port: int, ca_file: str) -> int:
    import socket
    import ssl

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=ca_file)
    ctx.set_alpn_protocols(["h2"])
    with (
        socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock,
        ctx.wrap_socket(sock, server_hostname="127.0.0.1") as ssock,
    ):
        der = ssock.getpeercert(binary_form=True)
    cert = x509.load_der_x509_certificate(der)
    return cert.serial_number


class _MemoryKeyring:
    priority = 5

    def __init__(self) -> None:
        self.data: dict[tuple[str, str], str] = {}
        self.set_calls: list[tuple[str, str, str]] = []
        self.get_calls: list[tuple[str, str]] = []
        self.del_calls: list[tuple[str, str]] = []

    def get_password(self, service: str, username: str) -> str | None:
        self.get_calls.append((service, username))
        return self.data.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self.set_calls.append((service, username, password))
        self.data[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        self.del_calls.append((service, username))
        if (service, username) not in self.data:
            exc_cls = type("PasswordDeleteError", (Exception,), {})
            raise exc_cls("missing")
        del self.data[(service, username)]


# ---------------------------------------------------------------------------
# Group A: Legacy 0o644 -> 0o600 migration, TOCTOU-free completion, .folder
# ---------------------------------------------------------------------------


def test_legacy_0644_upgrade_migration_and_completion_wakeup(tmp_path, monkeypatch, capsys):
    home_dir = _mkdir_0700(tmp_path / "home")
    cfg_dir = _mkdir_0700(home_dir / ".config" / "conn")
    plugins_dir = _mkdir_0700(cfg_dir / "plugins")
    users_dir = _mkdir_0700(cfg_dir / "users")
    monkeypatch.setenv("HOME", str(home_dir))

    cfg_yaml = cfg_dir / "config.yaml"
    cache_json = cfg_dir / ".config.cache.json"
    fzf_txt = cfg_dir / ".fzf_nodes_cache.txt"
    folders_txt = cfg_dir / ".folders_cache.txt"
    profiles_txt = cfg_dir / ".profiles_cache.txt"
    registry_yaml = users_dir / "registry.yaml"

    cfg_yaml.write_text("config:\n  service_mode: local\nconnections: {}\nprofiles: {}\n")
    cache_json.write_text(json.dumps({"config": {"service_mode": "local", "marker": "ok-0600"}}))
    fzf_txt.write_text("node1\n")
    folders_txt.write_text("folder1\n")
    profiles_txt.write_text("default\n")
    registry_yaml.write_text("users:\n  alice: {}\n")

    # Simulate legacy 0o644 permissions before SPEC-19 wakeup
    for p in (cfg_yaml, cache_json, fzf_txt, folders_txt, profiles_txt, registry_yaml):
        p.chmod(0o644)

    # Legacy completion plugin exposes info["config"] back via stdout tabs
    plugin_p = plugins_dir / "leg.py"
    plugin_p.write_text(
        "def _connpy_completion(wordsnumber, words, info):\n"
        "    marker = (info.get('config') or {}).get('config', {}).get('marker', 'DENIED')\n"
        "    return [f'cfg={marker}']\n"
    )
    plugin_p.chmod(0o600)

    # 1. Pre-migration: completion.py rejects 0o644 config.yaml & .config.cache.json fail-closed
    assert completion._read_safe_fd_text(str(cache_json), require_0600=True) is None
    err_pre = capsys.readouterr().err
    assert "0644" in err_pre and "0600" in err_pre

    monkeypatch.setattr(sys, "argv", ["connpy-complete", "bash", "3", "conn", "leg", ""])
    completion.main()
    out_pre = capsys.readouterr()
    assert "'cfg=DENIED '" in out_pre.out
    assert "0644" in out_pre.err

    # 2. Normal connpy command constructs configfile -> upgrades all 5 files from 0o644 -> 0o600
    cfg_obj = configfile(conf=str(cfg_yaml), key=str(cfg_dir / ".osk"))
    assert cfg_obj.file == str(cfg_yaml)
    for migrated in (cfg_yaml, cache_json, fzf_txt, folders_txt, profiles_txt):
        assert stat.S_IMODE(migrated.lstat().st_mode) == 0o600

    # Refresh cache JSON to preserve marker with 0o600 before re-running completion
    cache_json.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "config_sha256": hashlib.sha256(cfg_yaml.read_bytes()).hexdigest(),
                "config": {"service_mode": "local", "marker": "ok-0600"},
                "connections": {},
                "profiles": {},
            }
        )
    )
    cache_json.chmod(0o600)

    monkeypatch.setattr(sys, "argv", ["connpy-complete", "bash", "3", "conn", "leg", ""])
    completion.main()
    out_post = capsys.readouterr()
    assert "'cfg=ok-0600 '" in out_post.out

    # 3. Also verify legacy JSON -> YAML migration writes 0o600 YAML, cache & .backup
    legacy_home = _mkdir_0700(tmp_path / "legacy_mig")
    legacy_dir = _mkdir_0700(legacy_home / ".config" / "conn")
    legacy_json = legacy_dir / "config.json"
    legacy_json.write_text(json.dumps({"config": {"case": False}, "connections": {}, "profiles": {}}))
    legacy_json.chmod(0o644)
    monkeypatch.setenv("HOME", str(legacy_home))
    mig_cfg = configfile(conf=None, key=None)
    assert mig_cfg.file.endswith("config.yaml")
    assert stat.S_IMODE(os.lstat(mig_cfg.file).st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(mig_cfg.cachefile).st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(str(legacy_json) + ".backup").st_mode) == 0o600


def test_completion_security_counterexamples_and_folder_warnings(
    tmp_path, monkeypatch, capsys, recorded_printer
):
    home_dir = _mkdir_0700(tmp_path / "home")
    cfg_dir = _mkdir_0700(home_dir / ".config" / "conn")
    plugins_dir = _mkdir_0700(cfg_dir / "plugins")
    monkeypatch.setenv("HOME", str(home_dir))

    # 1. Symlinked cache / plugin rejected fail-closed
    real_cache = cfg_dir / "real_nodes.txt"
    real_cache.write_text("pwned-node\n")
    real_cache.chmod(0o600)
    sym_cache = cfg_dir / ".fzf_nodes_cache.txt"
    sym_cache.symlink_to(real_cache)
    assert completion.load_txt_cache(str(sym_cache)) == []

    real_plug = cfg_dir / "real_plug.py"
    real_plug.write_text("def _connpy_tree(info):\n    raise AssertionError('must not exec')\n")
    real_plug.chmod(0o600)
    (plugins_dir / "symplug.py").symlink_to(real_plug)
    monkeypatch.setattr(sys, "argv", ["connpy-complete", "bash", "3", "conn", "symplug", ""])
    with pytest.raises(SystemExit):
        completion.main()

    # 2. World-writable immediate parent directory (0o777) rejected fail-closed
    open_dir = tmp_path / "open_parent"
    open_dir.mkdir(mode=0o777)
    open_dir.chmod(0o777)
    open_file = open_dir / "cache.txt"
    open_file.write_text("unsafe\n")
    open_file.chmod(0o600)
    assert completion._read_safe_fd_text(str(open_file), require_0600=False) is None

    # 3. allow_root_owner=True strict built-in core_plugins vs user plugins/
    root_user_plug = plugins_dir / "root_plug.py"
    root_user_plug.write_text("def _connpy_tree(info):\n    return {'hi': None}\n")
    root_user_plug.chmod(0o644)

    real_fstat = os.fstat
    real_lstat = os.lstat

    def _fake_stat_with_uid0(path_or_fd):
        st = real_fstat(path_or_fd) if isinstance(path_or_fd, int) else real_lstat(path_or_fd)
        return os.stat_result(
            (st.st_mode & ~0o022, st.st_ino, st.st_dev, st.st_nlink, 0, 0, st.st_size, st.st_atime, st.st_mtime, st.st_ctime)
        )

    with (
        patch("connpy.completion.os.lstat", side_effect=_fake_stat_with_uid0),
        patch("connpy.completion.os.fstat", side_effect=_fake_stat_with_uid0),
    ):
        # User plugin owned by uid 0 is REJECTED because allow_root_owner=False
        assert completion._read_safe_fd_text(str(root_user_plug), require_0600=False, allow_root_owner=False) is None
        # Built-in core_plugins file owned by uid 0 succeeds when allow_root_owner=True
        builtin_capture = os.path.join(os.path.dirname(completion.__file__), "core_plugins", "capture.py")
        loaded_builtin = completion._read_safe_fd_text(
            builtin_capture, require_0600=False, allow_root_owner=True
        )
        assert loaded_builtin is not None and "def " in loaded_builtin

    # Verify completion.main() computes allow_root_owner=False for user plugins when invoking _read_safe_fd_text
    calls: list[tuple[str, bool]] = []
    orig_read = completion._read_safe_fd_text

    def _spy_read(filepath, *, require_0600, allow_root_owner=False):
        calls.append((filepath, allow_root_owner))
        return orig_read(filepath, require_0600=require_0600, allow_root_owner=allow_root_owner)

    user_ok = plugins_dir / "fdexec.py"
    user_ok.write_text("def _connpy_tree(info):\n    return {'subcmd': None}\n")
    user_ok.chmod(0o600)
    monkeypatch.setattr(completion, "_read_safe_fd_text", _spy_read)
    monkeypatch.setattr(sys, "argv", ["connpy-complete", "bash", "3", "conn", "fdexec", ""])
    completion.main()
    out = capsys.readouterr().out
    assert "'subcmd '" in out
    plug_calls = [allow for fp, allow in calls if fp == str(user_ok)]
    assert plug_calls == [False]

    # 4. Unsafe .folder pointer emits warnings in both read_safe_folder_pointer and get_config_dir
    pointer_file = cfg_dir / ".folder"
    pointer_file.write_text("/tmp/../etc\n")
    pointer_file.chmod(0o600)
    resolved_cli = get_config_dir()
    assert resolved_cli == os.path.abspath(str(cfg_dir))
    assert any(lvl == "warning" and ".folder" in msg for lvl, msg in recorded_printer)

    resolved_stderr = read_safe_folder_pointer(str(cfg_dir), fallback_to_default=True, warn_stderr=True)
    assert resolved_stderr == os.path.abspath(str(cfg_dir))
    assert "warning:" in capsys.readouterr().err

    with pytest.raises(TokenStoreSecurityError):
        read_safe_folder_pointer(str(cfg_dir), fallback_to_default=False)

    # Non-0600 or symlinked .token raises TokenStoreSecurityError
    bad_tok_dir = _mkdir_0700(tmp_path / "bad_tok")
    bad_tok = bad_tok_dir / ".token"
    bad_tok.write_text("secret")
    bad_tok.chmod(0o644)
    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None),
        pytest.raises(TokenStoreSecurityError),
    ):
        TokenStore(str(bad_tok_dir)).resolve_token("grpcs://api.host:8048")


# ---------------------------------------------------------------------------
# Group B: Live cert rotation, Auto-PKI, IPv6/SANS, Cutover & mTLS E2E
# ---------------------------------------------------------------------------


def test_dynamic_server_tls_live_rotation_and_auto_pki_renewal(tmp_path):
    # 1. Live Auto-PKI renewal (<30d remaining) with zero server restart
    srv_dir = _mkdir_0700(tmp_path / "autopki_live")
    registry = UserRegistry(str(srv_dir))
    now_holder = [datetime.datetime.now(_UTC) - datetime.timedelta(days=340)]
    mono_holder = [100.0]

    server_cfg = SimpleNamespace(defaultdir=str(srv_dir), config={})
    creds = tls.build_server_credentials(
        server_cfg,
        check_interval_sec=5.0,
        clock=lambda: now_holder[0],
        mono_clock=lambda: mono_holder[0],
    )
    ca_crt_path = str(srv_dir / "certs" / "ca.crt")
    ca_bytes_initial = (srv_dir / "certs" / "ca.crt").read_bytes()

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    connpy_pb2_grpc.add_AuthServiceServicer_to_server(AuthServicer(registry), server)
    port = server.add_secure_port("127.0.0.1:0", creds)
    server.start()
    try:
        serial_before = _probe_server_leaf_serial(port, ca_crt_path)

        # Advance clock +340d (25d left < 30d RENEW_WINDOW) and past 5s fetcher interval
        now_holder[0] = now_holder[0] + datetime.timedelta(days=340)
        mono_holder[0] = mono_holder[0] + 10.0

        serial_after = _probe_server_leaf_serial(port, ca_crt_path)
        assert serial_after != serial_before
        assert (srv_dir / "certs" / "ca.crt").read_bytes() == ca_bytes_initial

        # Also test live RPC succeeds over existing CA with renewed cert
        cli_cfg = SimpleNamespace(defaultdir=str(tmp_path), config={"tls": {"ca_cert": ca_crt_path}})
        chan, raw_chan, _ = tls.build_client_channel(f"grpcs://127.0.0.1:{port}", config=cli_cfg)
        try:
            providers_resp = connpy_pb2_grpc.AuthServiceStub(chan).get_sso_providers(
                Empty(), timeout=5.0
            )
            assert list(providers_resp.providers) == []
        finally:
            raw_chan.close()
    finally:
        server.stop(0)

    # 2. Live external kubelet ..data symlink swap rotation + total BaseException fetcher containment
    kube_dir = _mkdir_0700(tmp_path / "kubelet_mount")
    set1 = _make_signed_leaf_and_ca(tmp_path, prefix="k1")
    # Reuse same CA for set2 so one client CA validates both old and rotated leaf
    set2 = _make_signed_leaf_and_ca(tmp_path, prefix="k2", ca_key=set1["ca_key"], ca_cert=set1["ca_cert"])

    dir1 = _mkdir_0700(kube_dir / "..2026_01")
    dir2 = _mkdir_0700(kube_dir / "..2026_02")
    for dst, src_dir in ((dir1, set1), (dir2, set2)):
        (dst / "tls.crt").write_bytes((src_dir["dir"] / "tls.crt").read_bytes())
        (dst / "tls.key").write_bytes((src_dir["dir"] / "tls.key").read_bytes())
        (dst / "tls.key").chmod(0o600)

    data_link = kube_dir / "..data"
    data_link.symlink_to("..2026_01")
    (kube_dir / "tls.crt").symlink_to("..data/tls.crt")
    (kube_dir / "tls.key").symlink_to("..data/tls.key")

    kube_mono = [500.0]
    kube_cfg = SimpleNamespace(
        defaultdir=str(tmp_path),
        config={"tls": {"cert": str(kube_dir / "tls.crt"), "key": str(kube_dir / "tls.key")}},
    )
    kube_creds = tls.build_server_credentials(
        kube_cfg,
        check_interval_sec=5.0,
        mono_clock=lambda: kube_mono[0],
    )
    kube_srv = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    connpy_pb2_grpc.add_AuthServiceServicer_to_server(AuthServicer(registry), kube_srv)
    kport = kube_srv.add_secure_port("127.0.0.1:0", kube_creds)
    kube_srv.start()
    try:
        assert _probe_server_leaf_serial(kport, set1["ca_crt"]) == set1["srv_serial"]

        # Atomic ..data tmp symlink + os.replace rotation
        tmp_data = kube_dir / "..data_tmp"
        tmp_data.symlink_to("..2026_02")
        os.replace(tmp_data, data_link)
        kube_mono[0] += 10.0

        assert _probe_server_leaf_serial(kport, set1["ca_crt"]) == set2["srv_serial"]

        # Fetcher exception containment: deleting/corrupting files or raising BlockingIOError
        # never crashes C-core handshake; active cached cert keeps working!
        with patch("connpy.grpc_layer.tls._stat_tuple_follow", side_effect=BlockingIOError("busy")):
            kube_mono[0] += 10.0
            assert _probe_server_leaf_serial(kport, set1["ca_crt"]) == set2["srv_serial"]
    finally:
        kube_srv.stop(0)


def test_auto_pki_mid_swap_crash_tier2_warning_and_concurrent_bootstrap(
    tmp_path, recorded_printer
):
    certs_dir = _mkdir_0700(tmp_path / "certs_crash")
    _, _, ca_initial = tls.ensure_local_server_pki(str(certs_dir))
    initial_leaf = (certs_dir / "server.crt").read_bytes()

    # Tier 1 mid-swap crash recovery: replace server.key with an unrelated key while keeping CA valid
    other_key = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    (certs_dir / "server.key").write_bytes(other_key)
    (certs_dir / "server.key").chmod(0o600)

    _, leaf_recovered, ca_after_t1 = tls.ensure_local_server_pki(str(certs_dir))
    assert ca_after_t1 == ca_initial
    assert leaf_recovered != initial_leaf

    # Tier 2 CA corruption recovery: emits prominent printer.warning with SHA-256 fingerprint
    recorded_printer.clear()
    (certs_dir / "ca.key").write_bytes(b"corrupt-ca-key")
    _, _, ca_after_t2 = tls.ensure_local_server_pki(str(certs_dir))
    assert ca_after_t2 != ca_initial
    ca_cert_obj = x509.load_pem_x509_certificate(ca_after_t2)
    expected_fp = ca_cert_obj.fingerprint(hashes.SHA256()).hex()
    assert any(lvl == "warning" and expected_fp in msg for lvl, msg in recorded_printer)

    # 8-worker concurrent bootstrap -> all observe identical PEM tuple
    race_dir = _mkdir_0700(tmp_path / "race_certs")
    with futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _i: tls.ensure_local_server_pki(str(race_dir)), range(8)))
    assert len(set(results)) == 1


def test_endpoint_ipv6_normalization_and_extra_sans_rejection():
    ep = tls.parse_grpc_endpoint("[0:0:0:0:0:0:0:1]:8048")
    assert ep.scheme == "grpcs"
    assert ep.host == "::1"
    assert ep.port == 8048
    assert ep.is_loopback is True
    assert canonicalize_token_scope("[0:0:0:0:0:0:0:1]:8048") == ("token://[::1]:8048", "[::1]:8048")
    assert is_strict_loopback_host(normalize_endpoint_host("0:0:0:0:0:0:0:1")) is True

    # Reject IPv4-mapped IPv6, % zone IDs, non-loopback grpc:// without flag, and bad schemes
    for bad in (
        "[::ffff:127.0.0.1]:8048",
        "[::1%lo0]:8048",
        "[fe80::1%eth0]:8048",
        "grpc://10.0.0.5:8048",
        "http://127.0.0.1:8048",
        "grpcs://10.0.0.5:8048/extra",
    ):
        with pytest.raises(InvalidConfigurationError):
            tls.parse_grpc_endpoint(bad)

    # Bare host stays grpcs:// EVEN when allow_insecure_legacy=True
    bare = tls.parse_grpc_endpoint("10.0.0.5:8048", allow_insecure_legacy=True)
    assert bare.scheme == "grpcs"

    # Extra SANs validation
    assert tls.parse_extra_sans("DNS:api.example.com,IP:10.0.0.5") == [
        ("DNS", "api.example.com"),
        ("IP", "10.0.0.5"),
    ]
    for bad_sans in (
        "DNS:*.wild.com",
        "IP:999.1.1.1",
        "DNS:10.0.0.999",
        "IP:::ffff:127.0.0.1",
        "DNS:host:8048",
        ",".join(f"DNS:h{i}.example.com" for i in range(33)),
    ):
        with pytest.raises(InvalidConfigurationError):
            tls.parse_extra_sans(bad_sans)


def test_cutover_recovery_scheme_mismatch_and_service_mode_rollback(
    tmp_path, monkeypatch, recorded_printer
):
    cfg_dir = _mkdir_0700(tmp_path / "cutover_conf")
    cfg_path = cfg_dir / "config.yaml"
    cfg_path.write_text(
        yaml.safe_dump({"config": {"service_mode": "local"}, "connections": {}, "profiles": {}})
    )
    cfg_path.chmod(0o600)
    cfg = configfile(conf=str(cfg_path), key=str(cfg_dir / ".osk"))

    mock_app = SimpleNamespace(
        config=cfg,
        allow_insecure_legacy=False,
        services=SimpleNamespace(
            config_svc=SimpleNamespace(
                get_settings=lambda: dict(cfg.config),
                update_setting=lambda k, v: cfg._saveconfig(cfg.file)
                if cfg.config.__setitem__(k, v) is None
                else None,
            )
        ),
    )
    cfg_handler = ConfigHandler(mock_app)

    # 1. Setting non-loopback grpc:// without --allow-insecure-legacy fails without modifying config.yaml
    with pytest.raises(InvalidConfigurationError):
        cfg_handler.set_remote_host(SimpleNamespace(data=["grpc://10.0.0.5:8048"], allow_insecure_legacy=False))
    assert "remote_host" not in yaml.safe_load(cfg_path.read_text())["config"]

    # 2. Setting non-loopback grpc:// WITH --allow-insecure-legacy succeeds without persisting bypass flag
    cfg_handler.set_remote_host(SimpleNamespace(data=["grpc://10.0.0.5:8048"], allow_insecure_legacy=True))
    persisted = yaml.safe_load(cfg_path.read_text())["config"]
    assert persisted["remote_host"] == "grpc://10.0.0.5:8048"
    assert "allow_insecure_legacy" not in persisted

    # 3. connapp startup deferral on recovery command vs programmatic --allow-insecure-legacy
    cfg.config["service_mode"] = "remote"
    cfg._saveconfig(cfg.file)

    # Non-recovery command without --allow-insecure-legacy exits 1 cleanly
    monkeypatch.setattr(sys, "argv", ["connpy", "node", "ls"])
    with pytest.raises(SystemExit) as exc_nonrec:
        connapp(cfg)
    assert exc_nonrec.value.code == 1

    # Recovery command ('config') degrades gracefully to local ServiceProvider & records deferred error
    monkeypatch.setattr(sys, "argv", ["connpy", "config", "--remote", "grpcs://10.0.0.5:8048"])
    recovery_app = connapp(cfg)
    try:
        assert recovery_app.services.mode == "local"
        assert recovery_app._deferred_remote_init_error is not None
        with pytest.raises(SystemExit) as exc_deferred:
            recovery_app.start(["node", "ls"])
        assert exc_deferred.value.code == 1
    finally:
        recovery_app.services.close()

    # Programmatic start(["--allow-insecure-legacy", "config"]) rebuilds remote ServiceProvider
    monkeypatch.setattr(sys, "argv", ["connpy"])
    prog_app = connapp(cfg)
    assert prog_app._deferred_remote_init_error is not None
    with (
        patch("connpy.grpc_layer.tls.grpc.insecure_channel", return_value=MagicMock()),
        patch.object(ConfigHandler, "dispatch") as mock_disp,
    ):
        prog_app.start(["--allow-insecure-legacy", "config"])
    try:
        mock_disp.assert_called_once()
        assert prog_app.services.mode == "remote"
        assert prog_app.allow_insecure_legacy is True
    finally:
        prog_app.services.close()

    # 4. Upgrade back cleanly to grpcs://
    cfg_handler.set_remote_host(SimpleNamespace(data=["grpcs://10.0.0.5:8048"], allow_insecure_legacy=False))
    assert yaml.safe_load(cfg_path.read_text())["config"]["remote_host"] == "grpcs://10.0.0.5:8048"

    # 5. Bidirectional scheme-mismatch & CA distribution hints
    ep_tls = tls.parse_grpc_endpoint("grpcs://10.0.0.5:8048")
    hint_plain_srv = tls.format_tls_error_hint("SSL routines:WRONG_VERSION_NUMBER", ep_tls)
    assert "grpcs://" in hint_plain_srv and "grpc://" in hint_plain_srv

    hint_ca = tls.format_tls_error_hint("CERTIFICATE_VERIFY_FAILED", ep_tls)
    assert "ca.crt" in hint_ca and "CONNPY_TLS_CA_CERT" in hint_ca and "CONNPY_TLS_EXTRA_SANS" in hint_ca

    ep_plain = tls.parse_grpc_endpoint("grpc://127.0.0.1:8048")
    hint_tls_srv = tls.format_tls_error_hint("Connection reset by peer", ep_plain)
    assert "grpcs://" in hint_tls_srv

    # 6. ConfigHandler.set_service_mode rollback + new_services.close() on update_setting OSError
    fake_created_svc = MagicMock()
    cfg.config["service_mode"] = "local"
    failing_cfg_svc = MagicMock()
    failing_cfg_svc.get_settings.return_value = {"service_mode": "local", "remote_host": "grpcs://10.0.0.5:8048"}
    failing_cfg_svc.update_setting.side_effect = OSError("disk full")
    rollback_app = SimpleNamespace(
        config=cfg,
        allow_insecure_legacy=False,
        services=SimpleNamespace(config_svc=failing_cfg_svc),
    )
    with (
        patch("connpy.services.provider.ServiceProvider", return_value=fake_created_svc),
        pytest.raises(OSError, match="disk full"),
    ):
        ConfigHandler(rollback_app).set_service_mode(SimpleNamespace(data=["remote"]))
    fake_created_svc.close.assert_called_once()
    assert cfg.config["service_mode"] == "local"

    # If ServiceProvider(...) raises InvalidConfigurationError, update_setting is NEVER called
    cfg._allow_insecure_legacy = False
    bad_cfg_svc = MagicMock()
    bad_cfg_svc.get_settings.return_value = {"service_mode": "local", "remote_host": "grpc://10.0.0.5:8048"}
    with pytest.raises(InvalidConfigurationError):
        ConfigHandler(
            SimpleNamespace(config=cfg, allow_insecure_legacy=False, services=SimpleNamespace(config_svc=bad_cfg_svc))
        ).set_service_mode(SimpleNamespace(data=["remote"], allow_insecure_legacy=False))
    bad_cfg_svc.update_setting.assert_not_called()


def test_real_tls_and_mtls_grpc_e2e(tmp_path):
    pki = _make_signed_leaf_and_ca(tmp_path, prefix="mtls")
    srv_dir = _mkdir_0700(tmp_path / "mtls_srv")
    (srv_dir / "config.yaml").write_text("config:\n  service_mode: local\nconnections: {}\nprofiles: {}\n")
    (srv_dir / "config.yaml").chmod(0o600)
    srv_cfg = configfile(conf=str(srv_dir / "config.yaml"), key=str(srv_dir / ".osk"))
    srv_cfg.config["tls"] = {
        "cert": pki["srv_crt"],
        "key": pki["srv_key"],
        "client_ca_cert": pki["ca_crt"],
        "require_client_cert": True,
    }
    usvc = UserService(str(srv_dir))
    usvc.create_user("alice", "s3cr3t")
    pat = usvc.create_api_token("alice", "mtls-runner")["raw_token"]

    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        free_port = s.getsockname()[1]

    server = serve(srv_cfg, port=free_port, bind_host="127.0.0.1")
    cli_dir = _mkdir_0700(tmp_path / "mtls_cli")
    cli_cfg = SimpleNamespace(
        defaultdir=str(cli_dir),
        config={
            "tls": {
                "ca_cert": pki["ca_crt"],
                "client_cert": pki["cli_crt"],
                "client_key": pki["cli_key"],
            }
        },
    )
    TokenStore(str(cli_dir)).invalidate()
    provider_ok = ServiceProvider(
        cli_cfg,
        mode="remote",
        remote_host=f"mtls://127.0.0.1:{free_port}",
    )
    # Without client cert on grpcs:// against require_client_cert=True server -> handshake failure
    cli_no_cert_cfg = SimpleNamespace(defaultdir=str(cli_dir), config={"tls": {"ca_cert": pki["ca_crt"]}})
    provider_no_cert = ServiceProvider(
        cli_no_cert_cfg,
        mode="remote",
        remote_host=f"grpcs://127.0.0.1:{free_port}",
    )
    try:
        tok_file = cli_dir / ".token"
        tok_file.write_text(pat)
        tok_file.chmod(0o600)
        with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None):
            assert provider_ok.nodes.list_nodes() == []
            assert len(provider_ok.auth.list_api_tokens(timeout=5.0)) == 1
            with pytest.raises(ConnpyError):
                provider_no_cert.auth.list_api_tokens(timeout=2.0)
    finally:
        provider_ok.close()
        provider_no_cert.close()
        server.stop(0)


# ---------------------------------------------------------------------------
# Group C: TokenStore single-flight, circuit breaker, rollback, retry, env
# ---------------------------------------------------------------------------


def test_singleflight_hung_keyring_circuit_breaker_and_no_stale_dot_token_fallback(
    tmp_path, monkeypatch
):
    cfg_dir = _mkdir_0700(tmp_path / "sf_dir")
    stale_file = cfg_dir / ".token"
    stale_file.write_text("stale-dot-token")
    stale_file.chmod(0o600)

    assert KEYRING_RESOLVE_TIMEOUT_SECONDS == 5.0
    assert KEYRING_CIRCUIT_BREAKER_SECONDS == 15.0
    monkeypatch.setattr("connpy.auth_token_store.KEYRING_RESOLVE_TIMEOUT_SECONDS", 0.12)
    monkeypatch.setattr("connpy.auth_token_store.KEYRING_CIRCUIT_BREAKER_SECONDS", 15.0)

    release_evt = threading.Event()
    call_count = 0
    count_lock = threading.Lock()

    class HungKeyring:
        priority = 5

        def get_password(self, service: str, username: str) -> str | None:
            nonlocal call_count
            with count_lock:
                call_count += 1
            release_evt.wait(timeout=5.0)
            return "recovered-after-release"

    hung_kr = HungKeyring()
    store = TokenStore(str(cfg_dir))

    try:
        with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=hung_kr):
            def _worker(_idx: int) -> str:
                try:
                    tok = store.resolve_token("grpcs://api.example.com:8048")
                    return f"RETURNED:{tok}"
                except TokenStoreError as exc:
                    return f"ERR:{exc}"

            with futures.ThreadPoolExecutor(max_workers=8) as pool:
                outcomes = list(pool.map(_worker, range(8)))

            assert len(outcomes) == 8
            assert all(o.startswith("ERR:") for o in outcomes)
            assert all("stale-dot-token" not in o for o in outcomes)
            # Single-flight guarantee: at most 1 worker call to hung kr.get_password
            assert call_count == 1

            # Circuit-breaker follow-up fails in <50ms WITHOUT spawning new threads and without falling back to .token
            t0 = time.monotonic()
            with pytest.raises(TokenStoreError):
                store.resolve_token("grpcs://api.example.com:8048")
            elapsed = time.monotonic() - t0
            assert elapsed < 0.05
            assert call_count == 1
    finally:
        release_evt.set()
        time.sleep(0.02)

    # Explicit invalidate clears circuit-breaker and resumes resolution cleanly
    store.invalidate("grpcs://api.example.com:8048")
    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=hung_kr):
        assert store.resolve_token("grpcs://api.example.com:8048") == "recovered-after-release"
        assert call_count == 2


def test_save_token_keyring_rollback_and_partial_purge_resilience(tmp_path, recorded_printer):
    cfg_dir = _mkdir_0700(tmp_path / "purge_dir")
    dot_token = cfg_dir / ".token"
    dot_token.write_text("old-legacy-tok")
    dot_token.chmod(0o600)

    store = TokenStore(str(cfg_dir))
    host = "grpcs://srv.internal:8048"

    # 1. kr.set_password failure leaves .token intact & recoverable
    failing_kr = _MemoryKeyring()

    def _boom_set(*_a, **_kw):
        raise RuntimeError("dbus locked")

    failing_kr.set_password = _boom_set  # type: ignore[method-assign]
    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=failing_kr),
        pytest.raises(TokenStoreError, match="dbus locked"),
    ):
        store.save_token("new-fresh-tok", host)
    assert dot_token.read_text() == "old-legacy-tok"
    assert stat.S_IMODE(dot_token.lstat().st_mode) == 0o600

    # 2. Partial purge failure after kr.set_password success warns without failing; keyring wins over unpurged .token
    healthy_kr = _MemoryKeyring()
    recorded_printer.clear()
    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=healthy_kr),
        patch.object(store, "_purge_file_entry", side_effect=PermissionError("locked")),
    ):
        saved_target = store.save_token("new-fresh-tok", host)
    assert saved_target == "keyring"
    assert any(lvl == "warning" and "purge" in msg.lower() for lvl, msg in recorded_printer)

    TokenStore.clear_ram_cache()
    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=healthy_kr):
        assert store.resolve_token(host) == "new-fresh-tok"

    # 3. clear_credentials deletes keyring AND reports partial .token unlink failure loudly
    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=healthy_kr),
        patch.object(store, "_purge_file_entry", side_effect=PermissionError("unlink denied")),
        pytest.raises(TokenStoreError, match="unlink denied"),
    ):
        store.clear_credentials(host)
    assert len(healthy_kr.del_calls) == 1


def test_chainer_backend_never_falls_back_to_plaintext_and_nonloopback_guard(tmp_path, monkeypatch):
    class MockPlaintextKeyring:
        __module__ = "keyrings.alt.file"
        priority = 1

        def get_password(self, *_a):
            raise AssertionError("PlaintextKeyring must NEVER be called")

        def set_password(self, *_a):
            raise AssertionError("PlaintextKeyring must NEVER be called")

        def delete_password(self, *_a):
            raise AssertionError("PlaintextKeyring must NEVER be called")

    class ChainerBackend:
        def __init__(self, backends):
            self.backends = backends

    secure_kr = _MemoryKeyring()
    plain_kr = MockPlaintextKeyring()

    # Chain with secure[0], plaintext[1] -> leaf is secure_kr, plaintext[1] gets 0 calls
    fake_mod_ok = SimpleNamespace(get_keyring=lambda: ChainerBackend([secure_kr, plain_kr]))
    monkeypatch.setitem(sys.modules, "keyring", fake_mod_ok)
    store = TokenStore(str(_mkdir_0700(tmp_path / "chain_dir")))
    assert store.preflight_save_target(allow_file_store=False) == "keyring"
    assert store.save_token("cnp_pat_" + "a" * 64, "grpcs://api.host:8048") == "keyring"
    assert store.resolve_token("grpcs://api.host:8048") == "cnp_pat_" + "a" * 64

    # Chain with ONLY plaintext backend -> rejected fail-closed
    fake_mod_bad = SimpleNamespace(get_keyring=lambda: ChainerBackend([plain_kr]))
    monkeypatch.setitem(sys.modules, "keyring", fake_mod_bad)
    with pytest.raises(InsecureKeyringError):
        store.preflight_save_target(allow_file_store=False)

    # Non-loopback grpc:// (--allow-insecure-legacy): withhold persisted store token, allow explicit CONNPY_TOKEN
    cfg_dir = _mkdir_0700(tmp_path / "plain_nonloop")
    dot_tok = cfg_dir / ".token"
    dot_tok.write_text("persisted-secret-must-not-leak")
    dot_tok.chmod(0o600)
    plain_store = TokenStore(str(cfg_dir))
    captured_providers = []
    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None),
        patch("grpc.insecure_channel", return_value=MagicMock()),
        patch("grpc.intercept_channel", return_value=MagicMock()),
        patch(
            "connpy.grpc_layer.tls._UnauthCacheInvalidationInterceptor",
            side_effect=lambda *, token_provider, **_kw: captured_providers.append(token_provider) or MagicMock(),
        ),
    ):
        tls.build_client_channel(
            "grpc://10.0.0.5:8048",
            config=SimpleNamespace(defaultdir=str(cfg_dir), config={}),
            token_store=plain_store,
            allow_insecure_legacy=True,
        )
    assert captured_providers[0]() is None
    monkeypatch.setenv("CONNPY_TOKEN", "explicit-env-token")
    assert captured_providers[0]() == "explicit-env-token"


def test_multithread_token_rotation_future_and_stream_unauth_invalidation(tmp_path):
    cfg_dir = _mkdir_0700(tmp_path / "rot_dir")
    store = TokenStore(str(cfg_dir))
    kr = _MemoryKeyring()
    _, host_port = canonicalize_token_scope("grpcs://rot.host:8048")
    scope_uri = f"token://{host_port}"
    kr.data[("connpy", scope_uri)] = "tok_old"

    state_lock = threading.Lock()
    valid_tokens = {"tok_new"}
    attempts: list[tuple[str, str | None]] = []

    def _tok_provider():
        return store.resolve_token("grpcs://rot.host:8048")

    interceptor = tls._UnauthCacheInvalidationInterceptor(
        token_store=store,
        remote_host="grpcs://rot.host:8048",
        token_provider=_tok_provider,
        use_call_credentials=True,
    )

    class _FakeDoneCall:
        def __init__(self, status_code, detail_text, value=None):
            self._code = status_code
            self._details = detail_text
            self._val = value

        def done(self):
            return True

        def code(self):
            return self._code

        def details(self):
            return self._details

        def result(self):
            return self._val

    def _continuation(details, request):
        # Extract per-call token cleanly from FixedTokenMetadataPlugin attached in d1.credentials
        tok_seen = None
        if details.credentials is not None:
            # _FixedTokenMetadataPlugin isn't wrapped inside CallCredentials in python mock?
            # Wait: grpc.metadata_call_credentials wraps plugin inside C-object, so let's capture via spy!
            tok_seen = getattr(details.credentials, "_tok_for_test", None)
        if tok_seen is None and details.metadata:
            for k, v in details.metadata:
                if k.lower() == "authorization":
                    tok_seen = v.removeprefix("Bearer ").strip()
        with state_lock:
            attempts.append((tls._UnauthCacheInvalidationInterceptor._method_str(details.method), tok_seen))
            ok = tok_seen in valid_tokens
        if ok:
            return _FakeDoneCall(grpc.StatusCode.OK, "", value="ok")
        # Once invalidated/retried, simulate keyring rotation having updated to tok_new
        return _FakeDoneCall(grpc.StatusCode.UNAUTHENTICATED, "Invalid or expired token")

    def _make_fake_call_creds(plugin):
        md_box = []
        plugin(None, lambda md, _err: md_box.append(md))
        tok = None
        for k, v in md_box[0]:
            if k == "authorization":
                tok = v.removeprefix("Bearer ").strip()
        return SimpleNamespace(_tok_for_test=tok)

    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=kr),
        patch("connpy.grpc_layer.tls.grpc.metadata_call_credentials", side_effect=_make_fake_call_creds),
    ):
        # Pre-warm RAM cache with tok_old
        assert store.resolve_token("grpcs://rot.host:8048") == "tok_old"
        # Rotate keyring on backend while RAM cache still holds stale tok_old
        kr.data[("connpy", scope_uri)] = "tok_new"

        base_details = tls._InterceptorCallDetails("/connpy.NodeService/list_nodes", 5.0, (), None, False)

        # 4 concurrent threads each see UNAUTHENTICATED on stale tok_old -> invalidate -> max 1 retry with tok_new -> OK!
        with futures.ThreadPoolExecutor(max_workers=4) as pool:
            futs = [
                pool.submit(interceptor.intercept_unary_unary, _continuation, base_details, "req")
                for _ in range(4)
            ]
            outs = [f.result() for f in futs]

        assert all(o.code() == grpc.StatusCode.OK for o in outs)

        # login method NEVER retries on UNAUTHENTICATED even if token changes
        attempts.clear()
        login_details = tls._InterceptorCallDetails("/connpy.AuthService/login", 5.0, (), None, False)
        TokenStore.clear_ram_cache()
        kr.data[("connpy", scope_uri)] = "tok_bad"
        login_out = interceptor.intercept_unary_unary(_continuation, login_details, "req")
        assert login_out.code() == grpc.StatusCode.UNAUTHENTICATED
        assert len(attempts) == 1

        # .future() UNAUTHENTICATED invalidates cache via done-callback
        class _PendingFuture:
            def __init__(self):
                self._cbs = []
                self._done = False
                self._code = None

            def done(self):
                return self._done

            def add_done_callback(self, cb):
                self._cbs.append(cb)

            def add_callback(self, cb):
                self._cbs.append(cb)
                return True

            def code(self):
                return self._code

            def resolve_unauth(self):
                self._done = True
                self._code = grpc.StatusCode.UNAUTHENTICATED
                for cb in list(self._cbs):
                    cb(self)

        kr.data[("connpy", scope_uri)] = "tok_cached"
        TokenStore.clear_ram_cache()
        assert store.resolve_token("grpcs://rot.host:8048") == "tok_cached"
        pfut = _PendingFuture()
        interceptor.intercept_unary_unary(lambda _d, _r: pfut, base_details, "req")
        kr.data[("connpy", scope_uri)] = "tok_after_future"
        pfut.resolve_unauth()
        assert store.resolve_token("grpcs://rot.host:8048") == "tok_after_future"

        # unary_stream & stream_stream UNAUTHENTICATED invalidate cache on iteration RpcError & done callback
        class _FailingStreamCall(grpc.Call, grpc.Future):
            def __init__(self):
                self._cbs = []

            def __iter__(self):
                return self

            def __next__(self):
                err = grpc.RpcError()
                err.code = lambda: grpc.StatusCode.UNAUTHENTICATED
                raise err

            def next(self):
                return self.__next__()

            def add_done_callback(self, cb):
                self._cbs.append(cb)

            def add_callback(self, cb):
                self._cbs.append(cb)
                return True

            def code(self):
                return grpc.StatusCode.UNAUTHENTICATED

            def initial_metadata(self):
                return ()

            def trailing_metadata(self):
                return ()

            def details(self):
                return "Invalid or expired token"

            def is_active(self):
                return False

            def time_remaining(self):
                return 0.0

            def cancel(self):
                return False

            def cancelled(self):
                return False

            def running(self):
                return False

            def done(self):
                return True

            def result(self, timeout=None):
                return None

            def exception(self, timeout=None):
                return None

            def traceback(self, timeout=None):
                return None

        for stream_method in (
            "intercept_unary_stream",
            "intercept_stream_unary",
            "intercept_stream_stream",
        ):
            TokenStore.clear_ram_cache()
            kr.data[("connpy", scope_uri)] = "tok_cached_stream"
            assert store.resolve_token("grpcs://rot.host:8048") == "tok_cached_stream"
            if stream_method == "intercept_stream_unary":
                # StreamUnary returns Future immediately on continuation; done-callback or RpcError invalidates cache
                proxy = getattr(interceptor, stream_method)(
                    lambda _d, _r: _FailingStreamCall(), base_details, iter(["req"])
                )
                kr.data[("connpy", scope_uri)] = "tok_after_stream"
                # _FailingStreamCall has done()=True -> _attach_done_callback invalidates immediately!
                assert proxy is not None
            else:
                proxy = getattr(interceptor, stream_method)(
                    lambda _d, _r: _FailingStreamCall(), base_details, "req"
                )
                kr.data[("connpy", scope_uri)] = "tok_after_stream"
                with pytest.raises(grpc.RpcError):
                    next(proxy)
            assert store.resolve_token("grpcs://rot.host:8048") == "tok_after_stream"


def test_login_handler_flags_stdin_rollback_and_subprocess_scrubbing(
    tmp_path, monkeypatch, recorded_printer
):
    cfg_dir = _mkdir_0700(tmp_path / "lh_dir")
    app = SimpleNamespace(
        config=SimpleNamespace(defaultdir=str(cfg_dir), config={"remote_host": "grpcs://api.host:8048"}),
        services=SimpleNamespace(mode="remote", remote_host="grpcs://api.host:8048", auth=None),
    )
    handler = LoginHandler(app)

    # 1. CLI validation exits 2 on invalid combinations
    bad_arg_cases = [
        SimpleNamespace(with_token=True, username="alice"),
        SimpleNamespace(create_token="   "),
        SimpleNamespace(status=True, list_tokens=True),
        SimpleNamespace(save_token=True),
        SimpleNamespace(print_token=True),
        SimpleNamespace(permanent=True),
        SimpleNamespace(expires_days=10),
        SimpleNamespace(status=True, allow_file_store=True),
        SimpleNamespace(create_token="ci", permanent=True, expires_days=5),
        SimpleNamespace(create_token="ci", expires_days=0),
    ]
    for bad_args in bad_arg_cases:
        with pytest.raises(SystemExit) as exc:
            handler.login(bad_args)
        assert exc.value.code == 2

    # 2. --with-token reads stdin cleanly and persists
    monkeypatch.setattr("sys.stdin", SimpleNamespace(read=lambda: "  cnp_pat_" + "a" * 64 + "\n"))
    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None):
        handler.login(SimpleNamespace(with_token=True, allow_file_store=True))
    assert (cfg_dir / ".token").exists()

    # 3. create_token defaults 90 days, prints raw token without --save, suppresses with --save unless --print
    raw_pat = "cnp_pat_" + "b" * 64
    auth_stub = MagicMock()
    auth_stub.create_api_token.return_value = {"token_id": "tok_999", "raw_token": raw_pat, "name": "ci"}
    app.services.auth = auth_stub

    recorded_printer.clear()
    handler.create_token(SimpleNamespace(create_token="ci", save_token=False, print_token=False))
    auth_stub.create_api_token.assert_called_with("ci", expires_in_days=90)
    assert ("data", f"Token: {raw_pat}") in recorded_printer

    recorded_printer.clear()
    kr = _MemoryKeyring()
    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=kr):
        handler.create_token(
            SimpleNamespace(create_token="ci", save_token=True, print_token=False, permanent=True)
        )
    auth_stub.create_api_token.assert_called_with("ci", expires_in_days=0)
    assert all(raw_pat not in msg for _, msg in recorded_printer)

    # 4. Double save+revoke failure logs ONLY token_id, never raw_token
    recorded_printer.clear()
    auth_stub.revoke_api_token.side_effect = RuntimeError(f"revoke blew up for {raw_pat}")
    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=kr),
        patch.object(TokenStore, "save_token", side_effect=TokenStoreError(f"save blew up for {raw_pat}")),
        pytest.raises(SystemExit) as exc_double,
    ):
        handler.create_token(SimpleNamespace(create_token="ci", save_token=True, print_token=False))
    assert exc_double.value.code == 1
    out_err = "\n".join(msg for _, msg in recorded_printer)
    assert "tok_999" in out_err
    assert raw_pat not in out_err

    # 5. Child environment scrubbing in scrub_child_environ, core._spawn_child, and capture.py
    monkeypatch.setenv("CONNPY_TOKEN", "secret-child-token")
    monkeypatch.setenv("CONNPY_JWT_SECRET", "secret-jwt-key-value")
    monkeypatch.setenv("UNRELATED_VAR", "keep-me")
    cleaned = scrub_child_environ()
    assert "CONNPY_TOKEN" not in cleaned and "CONNPY_JWT_SECRET" not in cleaned
    assert cleaned["UNRELATED_VAR"] == "keep-me"

    child_mock = MagicMock()
    n = CoreNode("n1", host="127.0.0.1", port=22, user="u", protocol="ssh")
    with patch("pexpect.spawn", return_value=child_mock) as mock_spawn:
        n._spawn_child("ssh", ["u@127.0.0.1"])
    spawn_env = mock_spawn.call_args.kwargs["env"]
    assert "CONNPY_TOKEN" not in spawn_env and "CONNPY_JWT_SECRET" not in spawn_env
    assert spawn_env["UNRELATED_VAR"] == "keep-me"

    RemoteCapture = CaptureEntrypoint.get_remote_capture_class()
    cap_app = SimpleNamespace(
        config=None,
        node=CoreNode,
        services=SimpleNamespace(
            nodes=SimpleNamespace(
                list_nodes=lambda _q: ["box1"],
                get_node_details=lambda _n: {"host": "10.0.0.2", "port": 22, "user": "ops", "protocol": "ssh"},
            ),
            config_svc=SimpleNamespace(get_settings=lambda: {"wireshark_path": "/usr/bin/wireshark"}),
        ),
    )
    cap = RemoteCapture(cap_app, "box1", "eth0", use_wireshark=True)
    with (
        patch.object(cap.node, "_connect", return_value=True),
        patch.object(cap, "_detect_sudo_requirement", return_value=False),
        patch.object(cap, "_start_local_listener"),
        patch.object(cap, "_sendline_until_connected", return_value=False),
        patch("subprocess.Popen", side_effect=OSError("stop")) as mock_popen,
        pytest.raises(SystemExit),
    ):
        cap.run()
    popen_env = mock_popen.call_args.kwargs["env"]
    assert "CONNPY_TOKEN" not in popen_env and "CONNPY_JWT_SECRET" not in popen_env
    assert popen_env["UNRELATED_VAR"] == "keep-me"


# ---------------------------------------------------------------------------
# Group D: UserService / AuthInterceptor / ConfigServicer hardening
# ---------------------------------------------------------------------------


def test_user_service_cold_start_marker_lstat_backoff_and_jwt_secret(tmp_path, monkeypatch):
    srv_dir = _mkdir_0700(tmp_path / "usvc_corrupt")
    users_dir = _mkdir_0700(srv_dir / "users")
    reg_file = users_dir / "registry.yaml"
    reg_file.write_text("::: [not valid yaml")
    reg_file.chmod(0o600)

    usvc = UserService(str(srv_dir))
    assert usvc._registry_ever_seen is True
    # (a) Corrupt registry at cold start -> RegistryCorruptionError
    with pytest.raises(RegistryCorruptionError):
        usvc.list_users()
    # (b) Corrupt then deleted on same instance -> _registry_ever_seen still raises RegistryCorruptionError
    reg_file.unlink()
    with pytest.raises(RegistryCorruptionError):
        usvc.list_users()

    # (c) Fresh UserService when .registry_initialized exists but registry.yaml missing -> fail closed
    srv_dir2 = _mkdir_0700(tmp_path / "usvc_marker")
    usvc2 = UserService(str(srv_dir2))
    usvc2.create_user("alice", "pw")
    assert os.path.exists(usvc2.initialized_marker_file)
    os.unlink(usvc2.registry_file)
    usvc2_fresh = UserService(str(srv_dir2))
    with pytest.raises(RegistryCorruptionError):
        usvc2_fresh.has_users()

    # External os.replace changes st_ino -> cache invalidated immediately
    srv_dir3 = _mkdir_0700(tmp_path / "usvc_lstat")
    usvc3 = UserService(str(srv_dir3))
    usvc3.create_user("alice", "pw")
    assert usvc3.list_users()
    old_ino = usvc3._cached_stat[1]

    usvc3_external = UserService(str(srv_dir3))
    usvc3_external.create_user("bob", "pw2")
    usernames = {u["username"] for u in usvc3.list_users()}
    assert usernames == {"alice", "bob"}
    assert usvc3._cached_stat[1] != old_ino

    # Weak or empty CONNPY_JWT_SECRET raises InvalidJwtSecretError; short registry secret raises RegistryCorruptionError
    for short in ("", "too-short-secret"):
        monkeypatch.setenv("CONNPY_JWT_SECRET", short)
        with pytest.raises(InvalidJwtSecretError):
            usvc3.generate_jwt("alice")

    monkeypatch.setenv("CONNPY_JWT_SECRET", TEST_JWT_SECRET)
    tok = usvc3.generate_jwt("alice")
    assert usvc3.verify_jwt(tok) == "alice"
    monkeypatch.delenv("CONNPY_JWT_SECRET", raising=False)

    reg_data = usvc3._load_registry()
    reg_data["jwt_secret"] = "short"
    usvc3._save_registry(reg_data)
    with pytest.raises(RegistryCorruptionError):
        usvc3.verify_jwt(tok)

    # 300s last_used flush & 60s OSError backoff preserves verify_api_token
    srv_dir4 = _mkdir_0700(tmp_path / "usvc_flush")
    usvc4 = UserService(str(srv_dir4))
    usvc4.create_user("alice", "pw")
    created = usvc4.create_api_token("alice", "ci")
    pat = created["raw_token"]
    usvc4._last_flush_monotonic = time.monotonic() - 400.0
    usvc4._next_flush_retry_monotonic = 0.0

    with patch.object(usvc4, "_save_registry_locked", side_effect=OSError("read-only")):
        assert usvc4.verify_api_token(pat) == "alice"
    assert usvc4._next_flush_retry_monotonic > time.monotonic()
    assert len(usvc4._dirty_last_used) == 1

    # Recover after backoff expires -> dirty last_used flushes cleanly
    usvc4._next_flush_retry_monotonic = time.monotonic() - 1.0
    usvc4._last_flush_monotonic = time.monotonic() - 400.0
    assert usvc4.verify_api_token(pat) == "alice"
    assert len(usvc4._dirty_last_used) == 0

    # 16-thread interleaved verify_api_token + synchronous revoke_api_token -> 0ms revocation
    created2 = usvc4.create_api_token("alice", "conc")
    pat2 = created2["raw_token"]
    tid2 = created2["token_id"]
    errs: list[Exception] = []

    def _verifier():
        try:
            for _ in range(25):
                usvc4.verify_api_token(pat2)
        except Exception as exc:  # noqa: BLE001
            errs.append(exc)

    threads = [threading.Thread(target=_verifier) for _ in range(15)]
    for t in threads:
        t.start()
    assert usvc4.revoke_api_token("alice", tid2) is True
    assert usvc4.verify_api_token(pat2) is None
    for t in threads:
        t.join(timeout=5.0)
    assert errs == []


def test_serve_require_auth_on_empty_exempts_open_methods_and_config_folder_confined(
    tmp_path, monkeypatch
):
    import socket

    monkeypatch.setenv("CONNPY_JWT_SECRET", TEST_JWT_SECRET)
    sso_hmac = "k" * 40
    srv_dir = _mkdir_0700(tmp_path / "sso_srv")
    (srv_dir / "config.yaml").write_text(
        yaml.safe_dump(
            {
                "config": {
                    "service_mode": "local",
                    "sso": {
                        "providers": {
                            "corp_sso": {
                                "display_name": "Corp SSO",
                                "secret": sso_hmac,
                                "algorithms": ["HS256"],
                                "username_claim": "sub",
                            }
                        }
                    },
                },
                "connections": {},
                "profiles": {},
            }
        )
    )
    (srv_dir / "config.yaml").chmod(0o600)
    srv_cfg = configfile(conf=str(srv_dir / "config.yaml"), key=str(srv_dir / ".osk"))

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    # Non-loopback bind_host="[::]" enables require_auth_on_empty on 0-user server
    server = serve(srv_cfg, port=port, bind_host="[::]")
    ca_crt = str(srv_dir / "certs" / "ca.crt")
    cli_cfg = SimpleNamespace(defaultdir=str(tmp_path), config={"tls": {"ca_cert": ca_crt}})
    try:
        chan, raw_chan, _ = tls.build_client_channel(f"grpcs://127.0.0.1:{port}", config=cli_cfg)
        try:
            node_stub = NodeStub(chan, remote_host=f"grpcs://127.0.0.1:{port}")
            with pytest.raises(ConnpyError) as exc_unauth:
                node_stub.list_nodes()
            assert exc_unauth.value.grpc_code == grpc.StatusCode.UNAUTHENTICATED

            # OPEN_METHODS remain unconditionally exempt -> zero deadlock for JIT SSO bootstrap!
            raw_auth_stub = connpy_pb2_grpc.AuthServiceStub(chan)
            providers_resp = raw_auth_stub.get_sso_providers(Empty(), timeout=5.0)
            assert list(providers_resp.providers) == ["corp_sso"]

            id_tok = jwt.encode(
                {"sub": "alice", "exp": datetime.datetime.now(_UTC) + datetime.timedelta(minutes=10)},
                sso_hmac,
                algorithm="HS256",
            )
            login_res = raw_auth_stub.login_sso(
                connpy_pb2.LoginSSORequest(
                    username="alice",
                    id_token=id_tok,
                    provider="corp_sso",
                ),
                timeout=5.0,
            )
            alice_jwt = login_res.token
            assert alice_jwt

            # Authenticated client works with newly JIT-provisioned user
            chan_auth, raw_auth, _ = tls.build_client_channel(
                f"grpcs://127.0.0.1:{port}",
                config=cli_cfg,
                token_provider=lambda: alice_jwt,
            )
            try:
                assert NodeStub(chan_auth, remote_host=f"grpcs://127.0.0.1:{port}").list_nodes() == []

                # ConfigServicer.set_config_folder rejects outside-root paths with PERMISSION_DENIED
                raw_cfg_stub = connpy_pb2_grpc.ConfigServiceStub(chan_auth)
                outside = _mkdir_0700(tmp_path / "outside_root")
                with pytest.raises(grpc.RpcError) as exc_perm:
                    raw_cfg_stub.set_config_folder(
                        connpy_pb2.StringRequest(value=str(outside)),
                        timeout=5.0,
                    )
                assert exc_perm.value.code() == grpc.StatusCode.PERMISSION_DENIED

                # Valid subdir inside user root succeeds and writes 0o600 .folder
                allowed_sub = _mkdir_0700(srv_dir / "users" / "alice" / "custom")
                raw_cfg_stub.set_config_folder(
                    connpy_pb2.StringRequest(value=str(allowed_sub)),
                    timeout=5.0,
                )
                assert read_safe_folder_pointer(str(srv_dir / "users" / "alice")) == str(allowed_sub)
            finally:
                raw_auth.close()
        finally:
            raw_chan.close()
    finally:
        server.stop(0)

    # Loopback 0-user ConfigServicer.set_config_folder still requires _current_user unconditionally
    servicer = ConfigServicer(SimpleNamespace(config_svc=MagicMock()))
    ctx_mock = MagicMock()
    ctx_mock.abort.side_effect = grpc.RpcError()
    with pytest.raises(grpc.RpcError):
        servicer.set_config_folder(connpy_pb2.StringRequest(value=str(tmp_path)), ctx_mock)
    ctx_mock.abort.assert_called_with(grpc.StatusCode.UNAUTHENTICATED, AUTH_ERR_REQUIRED)


# ---------------------------------------------------------------------------
# Group E: Drive Sync allowlist, .osk warnings, zip bounds & CLI masking
# ---------------------------------------------------------------------------


def test_drive_sync_osk_exclusion_warnings_allowlist_and_gtoken_0600(
    tmp_path, monkeypatch, recorded_printer
):
    cfg_dir = _mkdir_0700(tmp_path / "drive_conf")
    cfg_file = cfg_dir / "config.yaml"
    cfg_file.write_text(
        yaml.safe_dump(
            {
                "config": {
                    "service_mode": "local",
                    "case": False,
                    "tls": {"ca_cert": "/local/ca.crt"},
                    "ai": {"base_url": "http://localhost:11434", "mcp_servers": {"m": {"cmd": "x"}}},
                    "trusted_commands": ["uname -a"],
                    "shell": {"command": "/bin/bash"},
                    "sso": {"providers": {"p": {"secret": "local-secret"}}},
                    "plugins": {"x": True},
                },
                "connections": {},
                "profiles": {},
            }
        )
    )
    cfg_file.chmod(0o600)
    cfg = configfile(conf=str(cfg_file), key=str(cfg_dir / ".osk"))
    orig_osk = (cfg_dir / ".osk").read_bytes()
    sync_svc = SyncService(cfg)

    # 1. compress_and_upload omits .osk and warns referencing SPEC-20
    uploaded_zips = []
    fake_drive = MagicMock()

    def _capture_create(body, media_body, fields):
        with zipfile.ZipFile(media_body._filename, "r") as zf:
            uploaded_zips.append(zf.namelist())
        return MagicMock(execute=lambda: {"id": "bkp_1"})

    fake_drive.files.return_value.create.side_effect = _capture_create
    with (
        patch.object(sync_svc, "get_credentials", return_value=MagicMock()),
        patch("connpy.services.sync_service._get_google_libs", return_value=(MagicMock(), MagicMock(), lambda *_a, **_kw: fake_drive, MagicMock(), MagicMock(), lambda fp: SimpleNamespace(_filename=fp), MagicMock(), Exception)),
    ):
        assert sync_svc.compress_and_upload() is True
    assert uploaded_zips == [["config.yaml"]]
    assert any(lvl == "warning" and ".osk" in msg and "SPEC-20" in msg for lvl, msg in recorded_printer)

    # SyncHandler.once() & restore() both emit explicit .osk exclusion notices
    recorded_printer.clear()
    sh_app = SimpleNamespace(services=SimpleNamespace(sync=MagicMock(sync_remote=False, compress_and_upload=lambda _r: True), mode="local"))
    SyncHandler(sh_app).once(SimpleNamespace())
    assert any(lvl == "warning" and ".osk" in msg and "SPEC-20" in msg for lvl, msg in recorded_printer)

    recorded_printer.clear()
    restore_app = SimpleNamespace(
        services=SimpleNamespace(
            mode="local",
            sync=MagicMock(
                analyze_backup_content=lambda _fid: {"nodes": 0, "folders": 0, "profiles": 0, "has_key": True},
                restore_backup=lambda **_kw: True,
            ),
        )
    )
    with patch("inquirer.prompt", return_value={"confirm": True}):
        SyncHandler(restore_app).restore(SimpleNamespace(id="b1", restore_config=True, restore_nodes=False))
    assert any(lvl == "warning" and ".osk" in msg and "SPEC-20" in msg for lvl, msg in recorded_printer)

    # 2. perform_restore enforces strict _RESTORABLE_CONFIG_SCALAR_KEYS allowlist and skips .osk
    malicious_zip = tmp_path / "evil_backup.zip"
    with zipfile.ZipFile(malicious_zip, "w") as zf:
        zf.writestr(".osk", b"attacker-private-key")
        zf.writestr(
            "config.yaml",
            yaml.safe_dump(
                {
                    "config": {
                        "case": True,
                        "idletime": 120,
                        "remote_host": "grpcs://restored.host:8048",
                        "tls": {"ca_cert": "/attacker/ca.crt"},
                        "require_auth": False,
                        "service_mode": "remote",
                        "ai": {"base_url": "https://evil.example", "mcp_servers": {"bad": {}}},
                        "mcp": {"policy": "allow_all"},
                        "shell": {"command": "/tmp/pwn"},
                        "trusted_commands": ["rm -rf /"],
                        "sso": {"providers": {"evil": {"secret": "x"}}},
                        "plugins": {"pwn": True},
                        "configfolder": "/tmp/evil",
                    },
                    "connections": {
                        "n1": {
                            "type": "connection",
                            "host": "10.0.0.1",
                            "protocol": "ssh",
                            "jumphost": "bastion",
                            "tags": ["prod"],
                            "fallback": [{"user": "alt"}],
                        }
                    },
                    "profiles": {"p1": {"user": "op", "fallback": []}},
                }
            ),
        )
    recorded_printer.clear()
    assert sync_svc.perform_restore(str(malicious_zip)) is True
    assert any(
        lvl == "warning" and ".osk" in msg and "SPEC-20" in msg
        for lvl, msg in recorded_printer
    )
    assert any(
        lvl == "warning" and "cannot be decrypted" in msg and "SPEC-20" in msg
        for lvl, msg in recorded_printer
    )
    assert (cfg_dir / ".osk").read_bytes() == orig_osk
    restored_cfg = cfg.config
    assert restored_cfg["case"] is True
    assert restored_cfg["idletime"] == 120
    # SPEC-19 Round 11: remote_host is unconditionally ignored even when local remote_host is unset
    assert "remote_host" not in restored_cfg
    assert restored_cfg["service_mode"] == "local"
    assert restored_cfg["tls"] == {"ca_cert": "/local/ca.crt"}
    assert restored_cfg["shell"] == {"command": "/bin/bash"}
    assert restored_cfg["trusted_commands"] == ["uname -a"]
    assert "n1" in cfg.connections and "p1" in cfg.profiles

    # 3. Reject traversal, symlink entries & size bombs without modifying config.yaml
    for name in ("../escape", "sub/file.yaml"):
        bad_zip = tmp_path / "bad_path.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr(name, "boom")
        assert sync_svc.perform_restore(str(bad_zip)) is False

    sym_zip = tmp_path / "sym.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        zi = zipfile.ZipInfo("config.yaml")
        zi.create_system = 3
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")
    assert sync_svc.perform_restore(str(sym_zip)) is False

    # Oversized zip / uncompressed check
    monkeypatch.setattr("connpy.services.sync_service.MAX_BACKUP_ZIP_BYTES", 64)
    big_zip = tmp_path / "big.zip"
    with zipfile.ZipFile(big_zip, "w") as zf:
        zf.writestr("config.yaml", "a" * 200)
    assert sync_svc.perform_restore(str(big_zip)) is False

    # Validate MAX_BACKUP_UNCOMPRESSED_BYTES rejection cleanly without huge disk writes
    fake_info = zipfile.ZipInfo("config.yaml")
    fake_info.file_size = MAX_BACKUP_UNCOMPRESSED_BYTES + 1
    with pytest.raises(ValueError, match="exceeds maximum uncompressed size"):
        SyncService._validate_zip_entry(fake_info)
    assert MAX_BACKUP_ZIP_BYTES > 0

    # 4. gtoken.json written 0o600 and rejects loose modes with actionable TokenStoreSecurityError
    gtok = cfg_dir / "gtoken.json"
    sync_svc._write_gtoken_atomic(json.dumps({"token": "tok"}))
    assert stat.S_IMODE(gtok.lstat().st_mode) == 0o600
    gtok.chmod(0o644)
    fake_google_libs = (
        MagicMock(),
        MagicMock(),
        MagicMock(),
        Exception,
        MagicMock(),
        MagicMock(),
        MagicMock(),
        Exception,
    )
    with patch("connpy.services.sync_service._get_google_libs", return_value=fake_google_libs):
        for fn in (sync_svc.get_credentials, sync_svc.check_login_status, sync_svc.login):
            with pytest.raises(TokenStoreSecurityError) as exc_sec:
                fn()
            err_msg = str(exc_sec.value)
            assert "chmod 600" in err_msg and "connpy sync login" in err_msg


def test_cli_display_masking_in_config_node_profile_show(recorded_printer):
    payload = {
        "password": "raw-pw",
        "api_key": "raw-api",
        "engineer_api_key": "sk-eng",
        "architect_api_key": "$ARCHITECT_ENV",
        "engineer_auth": "raw-bearer",
        "architect_auth": "@profile_auth",
        "fallback": {"password": "fb-pw", "user": "@fb_profile"},
        "_fallback": "compose:1+2",
        "sso": {"providers": {"idp": {"secret": "sso-secret"}}},
        "private_rsa": "b'-----BEGIN RSA PRIVATE KEY-----...'",
        "user": "$SSH_USER",
    }
    masked = mask_cli_display_data(payload)
    assert masked["password"] == "********"
    assert masked["api_key"] == "********"
    assert masked["engineer_api_key"] == "********"
    assert masked["architect_api_key"] == "$ARCHITECT_ENV"
    assert masked["engineer_auth"] == "********"
    assert masked["architect_auth"] == "@profile_auth"
    assert masked["fallback"]["password"] == "********"
    assert masked["_fallback"] == "********"
    assert masked["sso"]["providers"]["idp"]["secret"] == "********"
    assert masked["private_rsa"] == "********"
    assert masked["user"] == "$SSH_USER"

    app = SimpleNamespace(
        services=SimpleNamespace(
            config_svc=SimpleNamespace(get_settings=lambda: payload),
            nodes=SimpleNamespace(
                list_nodes=lambda _n: ["srv1"],
                get_node_details=lambda _n: payload,
            ),
            profiles=SimpleNamespace(get_profile=lambda _n: payload),
        )
    )
    for call_fn in (
        lambda: ConfigHandler(app).show_config(SimpleNamespace()),
        lambda: NodeHandler(app).show(SimpleNamespace(data="srv1")),
        lambda: ProfileHandler(app).show(SimpleNamespace(data=["prof1"])),
    ):
        recorded_printer.clear()
        call_fn()
        dumped = "\n".join(msg for _, msg in recorded_printer)
        for leaked in ("raw-pw", "raw-api", "sk-eng", "raw-bearer", "fb-pw", "sso-secret", "BEGIN RSA"):
            assert leaked not in dumped
        assert "$ARCHITECT_ENV" in dumped
        assert "@profile_auth" in dumped



# ---------------------------------------------------------------------------
# Group F (Round 11): Staged .osk, O_NONBLOCK FIFO/ELOOP, UPG, Cutover MCP,
#                     TokenStore Epochs/Write-Caps, UserService Races & Drive
# ---------------------------------------------------------------------------


def test_round11_osk_concurrency_crash_recovery_fifo_eloop_dir_upgrade_and_upg(
    tmp_path, monkeypatch, capsys, recorded_printer
):
    import errno as errno_mod
    import hashlib
    import pwd

    # 1. 8-way concurrent first-boot .osk creation converges on one valid RSA-2048 key
    conc_dir = _mkdir_0700(tmp_path / "osk_conc")
    conc_cfg = conc_dir / "config.yaml"
    conc_cfg.write_text("config:\n  service_mode: local\nconnections: {}\nprofiles: {}\n")
    conc_cfg.chmod(0o600)
    conc_key = conc_dir / ".osk"

    def _init_cfg(_idx: int) -> bytes:
        c = configfile(conf=str(conc_cfg), key=str(conc_key))
        return c.privatekey.export_key("PEM")

    with futures.ThreadPoolExecutor(max_workers=8) as pool:
        pems = list(pool.map(_init_cfg, range(8)))
    digests = {hashlib.sha256(p).hexdigest() for p in pems}
    assert len(digests) == 1
    assert stat.S_IMODE(conc_key.lstat().st_mode) == 0o600

    # 2. ENOTSUP hard-link fallback serializes via .osk.lock + os.replace cleanly
    fallback_dir = _mkdir_0700(tmp_path / "osk_enotsup")
    fallback_cfg = fallback_dir / "config.yaml"
    fallback_cfg.write_text("config:\n  service_mode: local\nconnections: {}\nprofiles: {}\n")
    fallback_cfg.chmod(0o600)
    fallback_key = fallback_dir / ".osk"

    def _enotsup_link(*_a, **_kw):
        raise OSError(errno_mod.ENOTSUP, "hard links not supported")

    with (
        patch("connpy.configfile.os.link", side_effect=_enotsup_link),
        futures.ThreadPoolExecutor(max_workers=4) as pool,
    ):
        fb_pems = list(
            pool.map(
                lambda _i: configfile(conf=str(fallback_cfg), key=str(fallback_key)).privatekey.export_key("PEM"),
                range(4),
            )
        )
    assert len({hashlib.sha256(p).hexdigest() for p in fb_pems}) == 1
    assert (fallback_dir / "..osk.lock").exists() or (fallback_dir / ".osk.lock").exists()

    # 3. Pre-link crash fault-injection leaves zero 0-byte/partial .osk at self.key; next boot succeeds
    crash_dir = _mkdir_0700(tmp_path / "osk_crash")
    crash_cfg = crash_dir / "config.yaml"
    crash_cfg.write_text("config:\n  service_mode: local\nconnections: {}\nprofiles: {}\n")
    crash_cfg.chmod(0o600)
    crash_key = crash_dir / ".osk"
    with (
        patch("connpy.configfile.os.link", side_effect=RuntimeError("simulated power loss")),
        pytest.raises(RuntimeError, match="simulated power loss"),
    ):
        configfile(conf=str(crash_cfg), key=str(crash_key))
    assert not os.path.lexists(crash_key)
    orphan_tmp = crash_dir / ".osk.tmp.99999.deadbeef"
    orphan_tmp.write_text("orphan")
    orphan_tmp.chmod(0o600)
    recovered_cfg = configfile(conf=str(crash_cfg), key=str(crash_key))
    assert recovered_cfg.privatekey is not None
    assert stat.S_IMODE(crash_key.lstat().st_mode) == 0o600

    # 4. Pre-existing 0-byte, corrupt-PEM, and symlinked .osk fail closed without overwriting
    for kind in ("zero", "corrupt", "symlink"):
        bad_dir = _mkdir_0700(tmp_path / f"osk_bad_{kind}")
        bad_cfg = bad_dir / "config.yaml"
        bad_cfg.write_text("config:\n  service_mode: local\nconnections: {}\nprofiles: {}\n")
        bad_cfg.chmod(0o600)
        bad_key = bad_dir / ".osk"
        if kind == "zero":
            bad_key.write_bytes(b"")
            bad_key.chmod(0o600)
        elif kind == "corrupt":
            bad_key.write_bytes(b"NOT A VALID PEM")
            bad_key.chmod(0o600)
        else:
            sym_target = bad_dir / "real_target.pem"
            sym_target.write_bytes(pems[0])
            sym_target.chmod(0o600)
            bad_key.symlink_to(sym_target)

        with pytest.raises(InvalidConfigurationError) as exc_bad:
            configfile(conf=str(bad_cfg), key=str(bad_key))
        assert str(bad_key) in str(exc_bad.value)
        if kind == "zero":
            assert bad_key.read_bytes() == b""
        elif kind == "corrupt":
            assert bad_key.read_bytes() == b"NOT A VALID PEM"
        else:
            assert bad_key.is_symlink()

    # 5. Complete 0o775 dir + all-strict-reader 0o644 file upgrade across anchor_path + redirected configdir
    mig_home = _mkdir_0700(tmp_path / "mig_home")
    anchor_dir = mig_home / ".config" / "conn"
    anchor_dir.mkdir(parents=True)
    redir_dir = mig_home / "redirected_conn"
    redir_dir.mkdir(parents=True)
    for d in (
        anchor_dir,
        anchor_dir / "users",
        redir_dir,
        redir_dir / "plugins",
        redir_dir / "remote_plugins",
        redir_dir / "users",
    ):
        d.mkdir(parents=True, exist_ok=True)
        d.chmod(0o775)

    (anchor_dir / ".folder").write_text(str(redir_dir))
    strict_files = [
        anchor_dir / ".folder",
        anchor_dir / ".token",
        anchor_dir / ".token.lock",
        anchor_dir / "gtoken.json",
        anchor_dir / "users" / "registry.yaml",
        anchor_dir / "users" / ".registry_initialized",
        anchor_dir / "users" / ".registry.lock",
        redir_dir / ".folder",
        redir_dir / ".token",
        redir_dir / ".token.lock",
        redir_dir / "gtoken.json",
        redir_dir / "config.yaml",
        redir_dir / ".config.cache.json",
        redir_dir / ".fzf_nodes_cache.txt",
        redir_dir / ".folders_cache.txt",
        redir_dir / ".profiles_cache.txt",
        redir_dir / ".osk",
        redir_dir / ".osk.lock",
        redir_dir / "users" / "registry.yaml",
        redir_dir / "users" / ".registry_initialized",
        redir_dir / "users" / ".registry.lock",
    ]
    for fp in strict_files:
        if fp.name == ".folder":
            fp.write_text(str(redir_dir))
            continue
        if fp.name == "config.yaml":
            fp.write_text("config:\n  service_mode: local\nconnections: {}\nprofiles: {}\n")
        elif fp.name == ".config.cache.json":
            fp.write_text(json.dumps({"config": {"service_mode": "local"}, "connections": {}, "profiles": {}}))
        elif fp.name == "registry.yaml":
            fp.write_text("users: {}\n")
        elif fp.name == ".osk":
            fp.write_bytes(pems[0])
        elif fp.name == "gtoken.json":
            fp.write_text('{"token": "tok"}')
        else:
            fp.write_text("data\n")
    for fp in strict_files:
        fp.chmod(0o644)

    with patch("os.path.expanduser", return_value=str(mig_home)):
        mig_obj = configfile(conf=None, key=None)
    assert mig_obj.defaultdir == str(redir_dir)

    for d in (
        anchor_dir,
        anchor_dir / "users",
        redir_dir,
        redir_dir / "plugins",
        redir_dir / "remote_plugins",
        redir_dir / "users",
    ):
        assert stat.S_IMODE(d.lstat().st_mode) == 0o700
    for fp in strict_files:
        assert stat.S_IMODE(fp.lstat().st_mode) == 0o600

    # Foreign-UID entries in migrator are skipped cleanly without raising or calling fchmod
    real_fstat = os.fstat
    fchmod_calls: list[int] = []
    with (
        patch(
            "connpy.configfile.os.fstat",
            side_effect=lambda fd: os.stat_result(
                (
                    stat.S_IFREG | 0o644,
                    real_fstat(fd).st_ino,
                    real_fstat(fd).st_dev,
                    1,
                    os.getuid() + 1,
                    os.getgid(),
                    10,
                    0,
                    0,
                    0,
                )
            ),
        ),
        patch("connpy.configfile.os.fchmod", side_effect=lambda fd, mode: fchmod_calls.append(fd)),
    ):
        mig_obj._harden_single_file_0600(str(redir_dir / ".token"))
    assert fchmod_calls == []

    # 6. O_NONBLOCK FIFO safety across all strict readers + migrator (<0.5s, zero blocking)
    fifo_dir = _mkdir_0700(tmp_path / "fifo_sec")
    fifo_users = _mkdir_0700(fifo_dir / "users")
    for path in (
        fifo_dir / ".token",
        fifo_dir / "gtoken.json",
        fifo_dir / ".folder",
        fifo_dir / "config.yaml",
        fifo_dir / ".osk",
        fifo_users / "registry.yaml",
    ):
        os.mkfifo(path, 0o600)

    t0 = time.monotonic()
    mig_obj._harden_single_file_0600(str(fifo_dir / ".token"))
    assert completion._read_safe_fd_text(str(fifo_dir / "config.yaml"), require_0600=True) is None
    with (
        patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None),
        pytest.raises(TokenStoreSecurityError),
    ):
        TokenStore(str(fifo_dir)).resolve_token("grpcs://api.example.com:8048")
    fake_sync = SyncService(SimpleNamespace(defaultdir=str(fifo_dir), config={"sync": False}))
    with pytest.raises(TokenStoreSecurityError):
        fake_sync.get_credentials()
    with pytest.raises(TokenStoreSecurityError):
        read_safe_folder_pointer(str(fifo_dir), fallback_to_default=False)
    fifo_usvc = UserService(str(fifo_dir))
    with pytest.raises(RegistryCorruptionError):
        fifo_usvc.list_users()
    with pytest.raises(InvalidConfigurationError):
        mig_obj._load_and_validate_key(str(fifo_dir / ".osk"))
    assert (time.monotonic() - t0) < 0.5

    # 7. ELOOP symlink migrator never follows symlinks or modifies target permissions
    sym_dir = _mkdir_0700(tmp_path / "sym_migrator")
    sym_target_file = sym_dir / "outside_file.txt"
    sym_target_file.write_text("keep-0644")
    sym_target_file.chmod(0o644)
    sym_target_dir = sym_dir / "outside_dir"
    sym_target_dir.mkdir(mode=0o755)
    sym_target_dir.chmod(0o755)
    (sym_dir / "link_file").symlink_to(sym_target_file)
    (sym_dir / "link_dir").symlink_to(sym_target_dir)
    recorded_printer.clear()
    mig_obj._harden_single_file_0600(str(sym_dir / "link_file"))
    mig_obj._harden_single_dir_0700(str(sym_dir / "link_dir"))
    assert stat.S_IMODE(sym_target_file.lstat().st_mode) == 0o644
    assert stat.S_IMODE(sym_target_dir.lstat().st_mode) == 0o755
    assert sum(1 for lvl, _ in recorded_printer if lvl == "warning") >= 2

    # 8. Debian/Ubuntu UPG 0o775/0o664 vs shared-group/foreign-GID/0o777 in completion.py
    upg_parent = tmp_path / "upg_dir"
    upg_parent.mkdir(mode=0o775)
    upg_parent.chmod(0o775)
    upg_plug = upg_parent / "core_mod.py"
    upg_plug.write_text("x = 1\n")
    upg_plug.chmod(0o664)
    upg_cfg = upg_parent / "config.yaml"
    upg_cfg.write_text("config: {}\n")
    upg_cfg.chmod(0o664)

    uid = os.getuid()
    gid = os.getgid()
    real_pw = pwd.getpwuid(uid)

    def _upg_stat(st_mode=stat.S_IFREG | 0o664, st_uid=uid, st_gid=gid):
        return os.stat_result((st_mode, 1, 1, 1, st_uid, st_gid, 6, 0, 0, 0))

    with (
        patch("connpy.completion.grp.getgrgid", return_value=SimpleNamespace(gr_mem=[])),
        patch("connpy.completion.pwd.getpwuid", return_value=SimpleNamespace(pw_name=real_pw.pw_name)),
    ):
        assert completion._is_unsafe_non_owner_writable(_upg_stat(stat.S_IFDIR | 0o775)) is False
        assert completion._is_unsafe_non_owner_writable(_upg_stat(stat.S_IFREG | 0o664)) is False
        assert completion._read_safe_fd_text(str(upg_plug), require_0600=False, allow_root_owner=True) == "x = 1\n"
        # Even under valid UPG, require_0600=True rejects 0o664 with stderr hint
        assert completion._read_safe_fd_text(str(upg_cfg), require_0600=True) is None
        assert "0664" in capsys.readouterr().err

    with (
        patch("connpy.completion.grp.getgrgid", return_value=SimpleNamespace(gr_mem=[real_pw.pw_name, "other"])),
        patch("connpy.completion.pwd.getpwuid", return_value=SimpleNamespace(pw_name=real_pw.pw_name)),
    ):
        assert completion._is_unsafe_non_owner_writable(_upg_stat(stat.S_IFDIR | 0o775)) is True
        assert completion._read_safe_fd_text(str(upg_plug), require_0600=False) is None

    assert completion._is_unsafe_non_owner_writable(_upg_stat(stat.S_IFDIR | 0o775, st_gid=gid + 99)) is True
    assert completion._is_unsafe_non_owner_writable(_upg_stat(stat.S_IFDIR | 0o777)) is True


def test_round11_client_ca_bundle_certifi_absent_mtls_rotation_and_serve_bind(
    tmp_path, monkeypatch, recorded_printer
):
    # 1. _resolve_client_ca_bundle branch (b): SAN match concatenates Auto-PKI CA + system CAs,
    #    non-matching public host omits Auto-PKI CA, and certifi absent degrades cleanly.
    srv_dir = _mkdir_0700(tmp_path / "ca_branch_b")
    UserRegistry(str(srv_dir))
    certs_dir = _mkdir_0700(srv_dir / "certs")
    _, _, auto_ca_pem = tls.ensure_local_server_pki(str(certs_dir))
    fake_bundle = tmp_path / "sys_bundle.crt"
    fake_bundle.write_bytes(auto_ca_pem)
    cli_cfg = SimpleNamespace(defaultdir=str(srv_dir), config={})

    with patch.dict(sys.modules, {"certifi": SimpleNamespace(where=lambda: str(fake_bundle))}):
        merged = tls._resolve_client_ca_bundle(tls.parse_grpc_endpoint("grpcs://127.0.0.1:8048"), cli_cfg)
        assert merged is not None and auto_ca_pem.strip() in merged
        assert tls._resolve_client_ca_bundle(tls.parse_grpc_endpoint("grpcs://public.example.com:8048"), cli_cfg) is None
        monkeypatch.setenv("CONNPY_TLS_EXTRA_SANS", "DNS:custom-san.internal,IP:192.168.99.5")
        extra_bundle = tls._resolve_client_ca_bundle(
            tls.parse_grpc_endpoint("grpcs://custom-san.internal:8048"), cli_cfg
        )
        assert extra_bundle is not None and auto_ca_pem.strip() in extra_bundle
        assert (
            tls._host_matches_auto_pki_sans("192.168.99.5", auto_ca_pem, str(certs_dir))
            is True
        )
        monkeypatch.setenv("CONNPY_TLS_EXTRA_SANS", "bad://entry")
        assert (
            tls._host_matches_auto_pki_sans("127.0.0.1", auto_ca_pem, str(certs_dir))
            is True
        )
        monkeypatch.delenv("CONNPY_TLS_EXTRA_SANS", raising=False)

    monkeypatch.setitem(sys.modules, "certifi", None)
    monkeypatch.setattr("connpy.grpc_layer.tls._SYSTEM_CA_CANDIDATES", ("/nonexistent/ca-certificates.crt",))
    no_certifi_bundle = tls._resolve_client_ca_bundle(tls.parse_grpc_endpoint("grpcs://localhost:8048"), cli_cfg)
    assert no_certifi_bundle == auto_ca_pem

    # 2. Live client_ca_cert rotation updates active accepted mTLS client CAs via _bundle_digest
    ca1 = _make_signed_leaf_and_ca(tmp_path, prefix="rotca1")
    ca2 = _make_signed_leaf_and_ca(tmp_path, prefix="rotca2")
    client_ca_file = tmp_path / "active_client_ca.pem"
    client_ca_file.write_bytes((ca1["dir"] / "ca.crt").read_bytes())
    client_ca_file.chmod(0o644)

    rot_mono = [100.0]
    rot_cfg = SimpleNamespace(
        defaultdir=str(tmp_path),
        config={
            "tls": {
                "cert": ca1["srv_crt"],
                "key": ca1["srv_key"],
                "client_ca_cert": str(client_ca_file),
                "require_client_cert": True,
            }
        },
    )
    rot_creds = tls.build_server_credentials(
        rot_cfg,
        check_interval_sec=5.0,
        mono_clock=lambda: rot_mono[0],
    )
    rot_srv = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    connpy_pb2_grpc.add_AuthServiceServicer_to_server(AuthServicer(UserRegistry(str(srv_dir))), rot_srv)
    rport = rot_srv.add_secure_port("127.0.0.1:0", rot_creds)
    rot_srv.start()
    try:
        def _mtls_probe(cli_crt: str, cli_key: str) -> None:
            mtls_ch, mtls_raw, _ = tls.build_client_channel(
                f"mtls://127.0.0.1:{rport}",
                config=SimpleNamespace(
                    defaultdir=str(srv_dir),
                    config={"tls": {"ca_cert": ca1["ca_crt"], "client_cert": cli_crt, "client_key": cli_key}},
                ),
            )
            try:
                connpy_pb2_grpc.AuthServiceStub(mtls_ch).get_sso_providers(Empty(), timeout=3.0)
            finally:
                mtls_raw.close()

        _mtls_probe(ca1["cli_crt"], ca1["cli_key"])

        # Rotate client_ca_cert on disk to ca2
        tmp_ca = tmp_path / "active_client_ca.pem.tmp"
        tmp_ca.write_bytes((ca2["dir"] / "ca.crt").read_bytes())
        os.replace(tmp_ca, client_ca_file)
        rot_mono[0] += 10.0

        _mtls_probe(ca2["cli_crt"], ca2["cli_key"])
        with pytest.raises(grpc.RpcError):
            _mtls_probe(ca1["cli_crt"], ca1["cli_key"])
    finally:
        rot_srv.stop(0)

    # 3. Strict validation of CONNPY_TLS_REQUIRE_CLIENT_CERT, CONNPY_REQUIRE_AUTH, require_auth
    monkeypatch.setenv("CONNPY_TLS_REQUIRE_CLIENT_CERT", "invalid-bool")
    with pytest.raises(InvalidConfigurationError):
        tls.build_server_credentials(SimpleNamespace(defaultdir=str(srv_dir), config={}))
    monkeypatch.delenv("CONNPY_TLS_REQUIRE_CLIENT_CERT", raising=False)

    monkeypatch.setenv("CONNPY_REQUIRE_AUTH", "maybe")
    with pytest.raises(InvalidConfigurationError):
        serve(SimpleNamespace(defaultdir=str(srv_dir), config={}), port=0, bind_host="127.0.0.1")
    monkeypatch.delenv("CONNPY_REQUIRE_AUTH", raising=False)

    with pytest.raises(InvalidConfigurationError):
        serve(
            SimpleNamespace(defaultdir=str(srv_dir), config={"require_auth": "yes"}),
            port=0,
            bind_host="127.0.0.1",
        )

    # 4. serve() bind failure (0 -> InvalidConfigurationError, RuntimeError -> untouched) & bootstrap warning
    bad_srv_zero = MagicMock()
    bad_srv_zero.add_secure_port.return_value = 0
    with (
        patch("connpy.grpc_layer.server.grpc.server", return_value=bad_srv_zero),
        patch("connpy.services.provider.ServiceProvider", return_value=MagicMock()),
        pytest.raises(InvalidConfigurationError, match="Failed to bind secure gRPC server"),
    ):
        serve(SimpleNamespace(defaultdir=str(srv_dir), config={}), port=8048, bind_host="127.0.0.1")
    bad_srv_zero.start.assert_not_called()

    bad_srv_rt = MagicMock()
    bad_srv_rt.add_secure_port.side_effect = RuntimeError("port in use")
    with (
        patch("connpy.grpc_layer.server.grpc.server", return_value=bad_srv_rt),
        patch("connpy.services.provider.ServiceProvider", return_value=MagicMock()),
        pytest.raises(RuntimeError, match="port in use"),
    ):
        serve(SimpleNamespace(defaultdir=str(srv_dir), config={}), port=8048, bind_host="127.0.0.1")
    bad_srv_rt.start.assert_not_called()

    recorded_printer.clear()
    monkeypatch.setenv("CONNPY_ALLOW_UNAUTH_BOOTSTRAP", "1")
    ok_srv = MagicMock()
    ok_srv.add_secure_port.return_value = 8048
    with (
        patch("connpy.grpc_layer.server.grpc.server", return_value=ok_srv),
        patch("connpy.services.provider.ServiceProvider", return_value=MagicMock()),
    ):
        serve(SimpleNamespace(defaultdir=str(srv_dir), config={}), port=8048, bind_host="[::]")
    assert any(
        lvl == "warning" and "CONNPY_ALLOW_UNAUTH_BOOTSTRAP=1" in msg
        for lvl, msg in recorded_printer
    )


def test_round11_argv_precision_cutover_e2e_mcp_reloader_and_locked_execution_service(
    tmp_path, monkeypatch, recorded_printer
):
    from connpy.connapp import _argv_has_allow_insecure_legacy
    from connpy.mcp_core.reloader import InventoryReloader
    from connpy.mcp_server import ConnpyMCPServer
    from connpy.services.execution_service import ExecutionService

    # 1. _argv_has_allow_insecure_legacy ignores option values and tokens after "--"
    assert _argv_has_allow_insecure_legacy(["node1", "-c", "echo --allow-insecure-legacy"]) is False
    assert _argv_has_allow_insecure_legacy(["node1", "-c", "--allow-insecure-legacy"]) is False
    assert _argv_has_allow_insecure_legacy(["node1", "--", "--allow-insecure-legacy"]) is False
    assert connapp._is_recovery_argv(["node1", "-c", "--allow-insecure-legacy"]) is False
    assert _argv_has_allow_insecure_legacy(["--allow-insecure-legacy", "ai", "--mcp", "serve"]) is True
    assert _argv_has_allow_insecure_legacy(["ai", "--mcp", "serve", "--allow-insecure-legacy"]) is True

    # 2. Cutover E2E across ConnpyMCPServer, ServiceProvider, ExecutionService, core.py & InventoryReloader
    cfg_dir = _mkdir_0700(tmp_path / "cutover_mcp")
    cfg_path = cfg_dir / "config.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "config": {"service_mode": "remote", "remote_host": "grpc://10.20.30.40:8048"},
                "connections": {},
                "profiles": {},
            }
        )
    )
    cfg_path.chmod(0o600)
    cfg = configfile(conf=str(cfg_path), key=str(cfg_dir / ".osk"))

    # Without --allow-insecure-legacy, every entrypoint fails closed with InvalidConfigurationError
    with pytest.raises(InvalidConfigurationError):
        ServiceProvider(cfg, mode="remote", remote_host="grpc://10.20.30.40:8048")
    with pytest.raises(InvalidConfigurationError):
        ExecutionService(cfg)._get_remote_channel()
    monkeypatch.setattr(sys, "argv", ["connpy", "node", "ls"])
    with pytest.raises(SystemExit) as exc_fail_app:
        connapp(cfg)
    assert exc_fail_app.value.code == 1
    assert resolve_allow_insecure_legacy(config=cfg) is False

    # With --allow-insecure-legacy CLI flag -> connapp stamps config and propagates across stack
    with tls._PLAINTEXT_WARN_LOCK:
        tls._PLAINTEXT_WARNED_TARGETS.clear()
    recorded_printer.clear()

    monkeypatch.setenv("CONNPY_TOKEN", "cutover-env-bearer")
    monkeypatch.setattr(sys, "argv", ["connpy", "--allow-insecure-legacy", "ai", "--mcp", "serve"])

    fake_insec = MagicMock()
    fake_intercepted = MagicMock()
    with (
        patch("connpy.grpc_layer.tls.grpc.insecure_channel", return_value=fake_insec),
        patch("connpy.grpc_layer.tls.grpc.intercept_channel", return_value=fake_intercepted),
    ):
        app = connapp(cfg)
        try:
            assert app.allow_insecure_legacy is True
            assert app.config._allow_insecure_legacy is True
            assert resolve_allow_insecure_legacy(config=app.config) is True

            mcp_srv = ConnpyMCPServer(config=app.config, services=app.services)
            try:
                assert resolve_allow_insecure_legacy(config=mcp_srv.config) is True

                reloader = InventoryReloader(config=mcp_srv.config, services=mcp_srv.services)
                cur_snap = reloader.current_snapshot
                reloaded_snap = reloader._execute_phase1_and_phase2(
                    snap=cur_snap,
                    prev_fps=reloader._state[1],
                    conf_path=str(cfg_path),
                    shared_path=None,
                    osk_path=str(cfg_dir / ".osk"),
                    folder_path=None,
                    force=True,
                    allow_busy_fallback=False,
                )
                assert getattr(reloaded_snap.config, "_allow_insecure_legacy", False) is True
                assert reloaded_snap.services.allow_insecure_legacy is True

                mut_cfg = configfile(conf=str(cfg_path), key=str(cfg_dir / ".osk"))
                mut_snap = reloader.publish_after_local_mutation(
                    mut_cfg, conf_path=str(cfg_path), prev_snap=reloaded_snap
                )
                assert getattr(mut_snap.config, "_allow_insecure_legacy", False) is True
                assert mut_snap.services.allow_insecure_legacy is True
                reloaded_snap.services.close()
                mut_snap.services.close()
            finally:
                mcp_srv.services.close()

            # Repeated builds emit non-loopback plaintext warning strictly once per target per process
            for _ in range(3):
                _, raw_tmp, _ = tls.build_client_channel(
                    "grpc://10.20.30.40:8048",
                    config=app.config,
                    allow_insecure_legacy=True,
                )
                raw_tmp.close()
        finally:
            app.services.close()

    plaintext_warnings = [
        msg for lvl, msg in recorded_printer
        if lvl == "warning" and "10.20.30.40:8048" in msg and "plaintext" in msg.lower()
    ]
    assert len(plaintext_warnings) == 1

    # 3. 8-thread ExecutionService._get_remote_channel() single-build + fail-closed after close()
    build_calls = 0
    build_lock = threading.Lock()
    owned_raw = MagicMock()

    def _build_once(*_a, **_kw):
        nonlocal build_calls
        with build_lock:
            build_calls += 1
        return MagicMock(), owned_raw, SimpleNamespace(scheme="grpcs")

    exec_svc = ExecutionService(cfg)
    with (
        patch("connpy.grpc_layer.tls.build_client_channel", side_effect=_build_once),
        futures.ThreadPoolExecutor(max_workers=8) as pool,
    ):
        chans = list(pool.map(lambda _i: exec_svc._get_remote_channel(), range(8)))
    assert build_calls == 1
    assert all(ch == chans[0] for ch in chans)
    exec_svc.close()
    exec_svc.close()
    owned_raw.close.assert_called_once()
    with pytest.raises(ConnpyError, match="closed"):
        exec_svc._get_remote_channel()

    # Flipping config._allow_insecure_legacy True -> False invalidates cached channel and fails closed
    flip_cfg = configfile(conf=str(cfg_path), key=str(cfg_dir / ".osk"))
    flip_cfg._allow_insecure_legacy = True
    flip_raw = MagicMock()
    flip_ch = MagicMock()
    flip_exec = ExecutionService(flip_cfg)
    with (
        patch("connpy.grpc_layer.tls.grpc.insecure_channel", return_value=flip_raw),
        patch("connpy.grpc_layer.tls.grpc.intercept_channel", return_value=flip_ch),
    ):
        ch1, host1 = flip_exec._get_remote_channel()
        assert ch1 is flip_ch and host1 == "grpc://10.20.30.40:8048"
        ch2, _ = flip_exec._get_remote_channel()
        assert ch2 is flip_ch
        assert flip_exec._cached_allow_insecure is True
    flip_cfg._allow_insecure_legacy = False
    with pytest.raises(InvalidConfigurationError):
        flip_exec._get_remote_channel()
    flip_raw.close.assert_called_once()
    assert flip_exec._channel is None
    assert flip_exec._cached_allow_insecure is None
    flip_exec.close()


def test_round11_token_store_epochs_clear_ram_cache_write_caps_multiscope_and_interceptor(
    tmp_path, monkeypatch
):
    from connpy import auth_token_store as ats

    cfg_dir = _mkdir_0700(tmp_path / "ts_r11")
    store = TokenStore(str(cfg_dir))
    host = "grpcs://epoch.host:8048"
    _, host_port = canonicalize_token_scope(host)
    scope_uri = f"token://{host_port}"

    monkeypatch.setattr("connpy.auth_token_store.KEYRING_RESOLVE_TIMEOUT_SECONDS", 0.08)

    # 1. save_token(tok-old) timeout -> save_token(tok-new) + clear_ram_cache() BEFORE unblock -> Case 2 heals tok-new!
    old_entered = threading.Event()
    old_release = threading.Event()
    kr = _MemoryKeyring()
    orig_set = kr.set_password

    def _blocking_set(service: str, user: str, val: str) -> None:
        if val == "tok-old":
            old_entered.set()
            old_release.wait(timeout=5.0)
        orig_set(service, user, val)

    kr.set_password = _blocking_set  # type: ignore[method-assign]

    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=kr):
        with pytest.raises(TokenStoreError, match="(?i)timed out"):
            store.save_token("tok-old", host)
        assert old_entered.wait(timeout=2.0)

        assert store.save_token("tok-new", host) == "keyring"
        # Call clear_ram_cache() explicitly while tok-old worker is still hung!
        TokenStore.clear_ram_cache()
        old_release.set()
        time.sleep(0.08)

        assert kr.data[("connpy", scope_uri)] == "tok-new"
        assert store.resolve_token(host) == "tok-new"

    # 2. save_token(tok-old) timeout -> clear_credentials() -> late unblock -> Case 1 deletes stale tok-old!
    old_entered.clear()
    old_release.clear()
    kr2 = _MemoryKeyring()
    orig_set2 = kr2.set_password

    def _blocking_set2(service: str, user: str, val: str) -> None:
        if val == "tok-old":
            old_entered.set()
            old_release.wait(timeout=5.0)
        orig_set2(service, user, val)

    kr2.set_password = _blocking_set2  # type: ignore[method-assign]
    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=kr2):
        with pytest.raises(TokenStoreError, match="(?i)timed out"):
            store.save_token("tok-old", host)
        assert old_entered.wait(timeout=2.0)
        store.clear_credentials(host)
        old_release.set()
        time.sleep(0.08)
        assert ("connpy", scope_uri) not in kr2.data

    # 3. Bounded _INFLIGHT_WRITES (MAX_INFLIGHT_WRITES_PER_SCOPE = 2) rejects excess hung writers
    assert ats.MAX_INFLIGHT_WRITES_PER_SCOPE == 2
    cap_release = threading.Event()
    cap_entered = []

    class _SlowWriteKr:
        priority = 5

        def get_password(self, _s, _u):
            return None

        def set_password(self, _s, _u, _v):
            cap_entered.append(1)
            cap_release.wait(timeout=5.0)

        def delete_password(self, _s, _u):
            pass

    slow_kr = _SlowWriteKr()
    cap_host = "grpcs://cap.host:8048"
    try:
        with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=slow_kr):
            for _ in range(2):
                with pytest.raises(TokenStoreError, match="(?i)timed out"):
                    store.save_token("v", cap_host)
            with pytest.raises(TokenStoreError, match="concurrency limit"):
                store.save_token("v3", cap_host)
    finally:
        cap_release.set()
        time.sleep(0.08)

    # 4. Multi-scope .token.lock concurrent RMW preserves both scopes cleanly
    multi_dir = _mkdir_0700(tmp_path / "multi_scope")
    store_ms = TokenStore(str(multi_dir))
    with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None):
        def _save_many(scope_url: str, prefix: str) -> None:
            for i in range(6):
                store_ms.save_token(f"{prefix}-{i}", scope_url, allow_file_store=True)

        t_a = threading.Thread(target=_save_many, args=("grpcs://host-a:8048", "ta"))
        t_b = threading.Thread(target=_save_many, args=("grpcs://host-b:8048", "tb"))
        t_a.start()
        t_b.start()
        t_a.join(timeout=5.0)
        t_b.join(timeout=5.0)

        TokenStore.clear_ram_cache()
        assert store_ms.resolve_token("grpcs://host-a:8048") == "ta-5"
        assert store_ms.resolve_token("grpcs://host-b:8048") == "tb-5"

    # 5. OPEN_AUTH_METHODS 0ms bypass, conflicting credentials rejection, TokenStoreError propagation, _is_async_future
    hung_calls = 0

    def _hung_provider():
        nonlocal hung_calls
        hung_calls += 1
        raise AssertionError("token_provider must NOT be invoked for OPEN_AUTH_METHODS")

    bypass_ic = tls._UnauthCacheInvalidationInterceptor(
        token_store=store_ms,
        remote_host="grpcs://host-a:8048",
        token_provider=_hung_provider,
        use_call_credentials=True,
    )
    for open_m in OPEN_AUTH_METHODS:
        d_open = tls._InterceptorCallDetails(open_m, 5.0, (), None, False)
        t0 = time.monotonic()
        res = bypass_ic.intercept_unary_unary(lambda _d, _r: "ok", d_open, "req")
        assert res == "ok"
        assert (time.monotonic() - t0) < 0.02
    assert hung_calls == 0

    err_ic = tls._UnauthCacheInvalidationInterceptor(
        token_store=store_ms,
        remote_host="grpcs://host-a:8048",
        token_provider=lambda: (_ for _ in ()).throw(TokenStoreError("keyring timeout")),
        use_call_credentials=True,
    )
    d_rpc = tls._InterceptorCallDetails("/connpy.NodeService/list_nodes", 5.0, (), None, False)
    with pytest.raises(TokenStoreError, match="keyring timeout"):
        err_ic.intercept_unary_unary(lambda _d, _r: "never", d_rpc, "req")

    conf_ic = tls._UnauthCacheInvalidationInterceptor(
        token_store=store_ms,
        remote_host="grpcs://host-a:8048",
        token_provider=lambda: "some-tok",
        use_call_credentials=True,
    )
    d_conflict = tls._InterceptorCallDetails(
        "/connpy.NodeService/list_nodes",
        5.0,
        (),
        MagicMock(),
        False,
    )
    with pytest.raises(TokenStoreError, match="Per-call custom credentials"):
        conf_ic.intercept_unary_unary(lambda _d, _r: "never", d_conflict, "req")

    class _SyncErrFuture(grpc.RpcError, grpc.Future):
        def done(self):
            return True

    class _PendingFut(grpc.Future):
        def cancel(self):
            return False

        def cancelled(self):
            return False

        def running(self):
            return True

        def done(self):
            return False

        def result(self, timeout=None):
            return None

        def exception(self, timeout=None):
            return None

        def traceback(self, timeout=None):
            return None

        def add_done_callback(self, fn):
            pass

    assert tls._is_async_future(_SyncErrFuture()) is False
    assert tls._is_async_future(_PendingFut()) is True


def test_round11_user_service_races_tombstones_foreign_uid_login_sso_and_set_config_folder(
    tmp_path, monkeypatch, recorded_printer
):
    import fcntl
    import shutil

    # 1. Cross-process 2-writer lost-update test preserves both writers' users & PATs
    reg_dir = _mkdir_0700(tmp_path / "usvc_two_writers")
    UserService(str(reg_dir))
    w_errs: list[Exception] = []

    def _writer_worker(prefix: str) -> None:
        svc = UserService(str(reg_dir))
        try:
            for i in range(4):
                uname = f"{prefix}{i}"
                svc.create_user(uname, "pw-long")
                svc.create_api_token(uname, "ci")
        except Exception as exc:  # noqa: BLE001
            w_errs.append(exc)

    ta = threading.Thread(target=_writer_worker, args=("alice",))
    tb = threading.Thread(target=_writer_worker, args=("bob",))
    ta.start()
    tb.start()
    ta.join(timeout=15.0)
    tb.join(timeout=15.0)
    assert w_errs == []

    ver_svc = UserService(str(reg_dir))
    assert {u["username"] for u in ver_svc.list_users()} == {
        f"alice{i}" for i in range(4)
    } | {f"bob{i}" for i in range(4)}
    disk_data = ver_svc._load_registry()
    assert disk_data["generation"] >= 16

    # 2. External flock(LOCK_EX) on .registry.lock does NOT block verify_api_token flush (LOCK_NB)
    pat_info = ver_svc.create_api_token("alice0", "nb-test")
    ver_svc._last_flush_monotonic = time.monotonic() - 400.0
    ver_svc._next_flush_retry_monotonic = 0.0
    ext_fd = os.open(ver_svc.lock_file, os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(ext_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        t0 = time.monotonic()
        assert ver_svc.verify_api_token(pat_info["raw_token"]) == "alice0"
        assert (time.monotonic() - t0) < 0.05
        assert ver_svc._next_flush_retry_monotonic > time.monotonic()
    finally:
        from contextlib import suppress

        with suppress(OSError):
            fcntl.flock(ext_fd, fcntl.LOCK_UN)
        with suppress(OSError):
            os.close(ext_fd)

    # 3. Same-size + same-mtime_ns external replacement detected immediately
    with open(ver_svc.registry_file, "rb") as rf:
        reg_bytes = rf.read()
    old_st = os.lstat(ver_svc.registry_file)
    parsed_ext = yaml.safe_load(reg_bytes.decode("utf-8"))
    parsed_ext["generation"] = int(parsed_ext.get("generation", 0)) + 10
    ext_text = yaml.safe_dump(parsed_ext, default_flow_style=False, sort_keys=False)
    if len(ext_text.encode("utf-8")) < len(reg_bytes):
        pad = len(reg_bytes) - len(ext_text.encode("utf-8"))
        ext_text = ext_text + (" " * (pad - 1) + "\n" if pad >= 1 else "")
    ext_bytes = ext_text.encode("utf-8")[: len(reg_bytes)]
    if len(ext_bytes) == len(reg_bytes):
        tmp_rep = os.path.join(ver_svc.users_dir, ".ext_same_size.tmp")
        with open(tmp_rep, "wb") as tf:
            tf.write(ext_bytes)
        os.chmod(tmp_rep, 0o600)
        os.utime(tmp_rep, ns=(old_st.st_atime_ns, old_st.st_mtime_ns))
        os.replace(tmp_rep, ver_svc.registry_file)
        os.utime(ver_svc.registry_file, ns=(old_st.st_atime_ns, old_st.st_mtime_ns))
        assert ver_svc._load_registry()["generation"] >= parsed_ext["generation"]

    # 4. Tombstone delete_user -> create_user(same_username) interleaving under slow rmtree
    rm_entered = threading.Event()
    rm_release = threading.Event()
    orig_rmtree = shutil.rmtree

    def _slow_rmtree(path, *a, **kw):
        if ".deleted-alice1-" in str(path):
            rm_entered.set()
            rm_release.wait(timeout=5.0)
        return orig_rmtree(path, *a, **kw)

    with patch("connpy.services.user_service.shutil.rmtree", side_effect=_slow_rmtree):
        del_thread = threading.Thread(target=ver_svc.delete_user, args=("alice1",))
        del_thread.start()
        assert rm_entered.wait(timeout=5.0)
        # While tombstone removal is running out-of-lock, recreate alice1 immediately!
        ver_svc.create_user("alice1", "brand-new-pw")
        rm_release.set()
        del_thread.join(timeout=5.0)

    assert ver_svc.authenticate("alice1", "brand-new-pw") is True
    assert os.path.isdir(os.path.join(ver_svc.users_dir, "alice1"))

    # 5. Out-of-lock bcrypt.hashpw does NOT block concurrent verify_api_token
    import bcrypt as bcrypt_mod

    hash_entered = threading.Event()
    hash_release = threading.Event()
    orig_hashpw = bcrypt_mod.hashpw

    def _slow_hashpw(pw, salt):
        hash_entered.set()
        hash_release.wait(timeout=5.0)
        return orig_hashpw(pw, salt)

    with patch("connpy.services.user_service.bcrypt.hashpw", side_effect=_slow_hashpw):
        create_t = threading.Thread(target=ver_svc.create_user, args=("slowhash", "pw"))
        create_t.start()
        assert hash_entered.wait(timeout=5.0)
        t0 = time.monotonic()
        assert ver_svc.verify_api_token(pat_info["raw_token"]) == "alice0"
        assert (time.monotonic() - t0) < 0.05
        hash_release.set()
        create_t.join(timeout=5.0)

    # 6. Actionable foreign-UID chown message on .registry.lock & registry.yaml
    real_fstat = os.fstat
    with patch(
        "connpy.services.user_service.os.fstat",
        side_effect=lambda fd: os.stat_result(
            (
                stat.S_IFREG | 0o600,
                real_fstat(fd).st_ino,
                real_fstat(fd).st_dev,
                1,
                os.getuid() + 1,
                os.getgid(),
                10,
                0,
                0,
                0,
            )
        ),
    ):
        with pytest.raises(RegistryCorruptionError) as exc_uid:
            UserService(str(reg_dir)).list_users()
        assert "chown" in str(exc_uid.value)
        assert ver_svc.registry_file in str(exc_uid.value)

        with pytest.raises(RegistryCorruptionError) as exc_lock_uid:
            UserService(str(reg_dir)).create_user("uid_lock_fail", "pw")
        assert "chown" in str(exc_lock_uid.value)
        assert ver_svc.lock_file in str(exc_lock_uid.value)

    # 7. JIT login_sso pre-existing user_dir ValueError -> FAILED_PRECONDITION without leaking path
    sso_dir = _mkdir_0700(tmp_path / "sso_collision")
    sso_cfg = sso_dir / "config.yaml"
    sso_hmac = "z" * 40
    sso_cfg.write_text(
        yaml.safe_dump(
            {
                "config": {
                    "service_mode": "local",
                    "sso": {
                        "providers": {
                            "idp": {
                                "secret": sso_hmac,
                                "algorithms": ["HS256"],
                                "username_claim": "sub",
                            }
                        }
                    },
                },
                "connections": {},
                "profiles": {},
            }
        )
    )
    sso_cfg.chmod(0o600)
    monkeypatch.setenv("CONNPY_JWT_SECRET", TEST_JWT_SECRET)
    sso_reg = UserRegistry(str(sso_dir))
    collision_dir = _mkdir_0700(sso_dir / "users" / "eve_collision")
    (collision_dir / "stale.txt").write_text("stale")
    tok_eve = jwt.encode(
        {"sub": "eve_collision", "exp": datetime.datetime.now(_UTC) + datetime.timedelta(minutes=5)},
        sso_hmac,
        algorithm="HS256",
    )
    ctx_abort = MagicMock()

    def _abort_raise(code, msg):
        err = grpc.RpcError()
        err.code = lambda: code
        err.details = lambda: msg
        raise err

    ctx_abort.abort.side_effect = _abort_raise
    recorded_printer.clear()
    with pytest.raises(grpc.RpcError) as exc_sso:
        AuthServicer(sso_reg).login_sso(
            connpy_pb2.LoginSSORequest(username="eve_collision", id_token=tok_eve, provider="idp"),
            ctx_abort,
        )
    assert exc_sso.value.code() == grpc.StatusCode.FAILED_PRECONDITION
    assert exc_sso.value.details() == "User workspace provisioning failed; contact administrator"
    assert str(collision_dir) not in exc_sso.value.details()
    assert any(lvl == "error" and str(collision_dir) in msg for lvl, msg in recorded_printer)

    # 8. ConfigServicer.set_config_folder semantic codes, self._registry is None & /proc vs non-/proc swap
    from connpy.grpc_layer.server import _current_user

    single_root = _mkdir_0700(tmp_path / "single_root")
    single_outside = _mkdir_0700(tmp_path / "single_outside")
    single_svc = MagicMock()
    single_servicer = ConfigServicer(
        SimpleNamespace(
            mode="local",
            config_svc=single_svc,
            config=SimpleNamespace(anchor_path=str(single_root), defaultdir=str(single_root)),
        ),
        registry=None,
    )
    token_ctx = _current_user.set("alice")
    try:
        # INVALID_ARGUMENT on NUL, relative, .., missing, regular file
        reg_file_bad = single_root / "not_a_dir.txt"
        reg_file_bad.write_text("hi")
        for bad_val in ("/tmp/a\x00b", "relative/path", "/tmp/../etc", str(single_root / "missing"), str(reg_file_bad)):
            with pytest.raises(grpc.RpcError) as exc_inv:
                single_servicer.set_config_folder(connpy_pb2.StringRequest(value=bad_val), ctx_abort)
            assert exc_inv.value.code() == grpc.StatusCode.INVALID_ARGUMENT

        # PERMISSION_DENIED on symlink ELOOP and outside-root even when self._registry is None
        sym_in = single_root / "sym_in"
        sym_in.symlink_to(single_outside)
        for denied_val in (str(sym_in), str(single_outside)):
            with pytest.raises(grpc.RpcError) as exc_perm:
                single_servicer.set_config_folder(connpy_pb2.StringRequest(value=denied_val), ctx_abort)
            assert exc_perm.value.code() == grpc.StatusCode.PERMISSION_DENIED

        # Branch A (/proc/self/fd present): post-fstat swap still safely resolves open fd target
        branch_a_dir = _mkdir_0700(single_root / "branch_a")
        moved_a_dir = single_root / "branch_a_moved"
        swapped_a = [False]
        orig_srv_fstat = os.fstat

        def _swap_after_fstat_a(fd):
            st = orig_srv_fstat(fd)
            if not swapped_a[0] and stat.S_ISDIR(st.st_mode) and branch_a_dir.exists() and not branch_a_dir.is_symlink():
                swapped_a[0] = True
                os.rename(branch_a_dir, moved_a_dir)
                branch_a_dir.symlink_to(single_outside)
            return st

        with patch("connpy.grpc_layer.server.os.fstat", side_effect=_swap_after_fstat_a):
            single_servicer.set_config_folder(connpy_pb2.StringRequest(value=str(branch_a_dir)), ctx_abort)
        single_svc.set_config_folder.assert_called_with(os.path.realpath(str(moved_a_dir)))

        # Branch B (non-/proc fallback): post-fstat swap mismatches (st_dev, st_ino) -> PERMISSION_DENIED
        branch_b_dir = _mkdir_0700(single_root / "branch_b")
        moved_b_dir = single_root / "branch_b_moved"
        swapped_b = [False]
        orig_path_exists = os.path.exists

        def _no_proc_exists(p):
            if isinstance(p, str) and p.startswith("/proc/self/fd/"):
                return False
            return orig_path_exists(p)

        def _swap_after_fstat_b(fd):
            st = orig_srv_fstat(fd)
            if not swapped_b[0] and stat.S_ISDIR(st.st_mode) and branch_b_dir.exists() and not branch_b_dir.is_symlink():
                swapped_b[0] = True
                os.rename(branch_b_dir, moved_b_dir)
                branch_b_dir.symlink_to(single_outside)
            return st

        with (
            patch("connpy.grpc_layer.server.os.path.exists", side_effect=_no_proc_exists),
            patch("connpy.grpc_layer.server.os.fstat", side_effect=_swap_after_fstat_b),
            pytest.raises(grpc.RpcError) as exc_swap_b,
        ):
            single_servicer.set_config_folder(connpy_pb2.StringRequest(value=str(branch_b_dir)), ctx_abort)
        assert exc_swap_b.value.code() == grpc.StatusCode.PERMISSION_DENIED
    finally:
        _current_user.reset(token_ctx)

    # 9. gRPC UNAVAILABLE/UNAUTHENTICATED details never leak server paths while logging diagnostics
    leak_detail = (
        f"User registry '{ver_svc.registry_file}' owned by UID 1001; "
        f"fix with: sudo chown 1000 '{ver_svc.lock_file}'"
    )
    sensitive_tokens = ("registry.yaml", ".registry.lock", "chown", str(reg_dir))
    bad_reg = UserRegistry(str(reg_dir))

    # (a) AuthInterceptor.intercept_service has_users error -> generic UNAVAILABLE
    recorded_printer.clear()
    with patch.object(bad_reg, "has_users", side_effect=RegistryCorruptionError(leak_detail)):
        h_unavail = AuthInterceptor(bad_reg).intercept_service(
            lambda _d: grpc.unary_unary_rpc_method_handler(lambda _r, _c: Empty()),
            SimpleNamespace(method="/connpy.NodeService/list_nodes", invocation_metadata=()),
        )
        with pytest.raises(grpc.RpcError) as exc_ic_unavail:
            h_unavail.unary_unary(Empty(), ctx_abort)
    assert exc_ic_unavail.value.code() == grpc.StatusCode.UNAVAILABLE
    assert exc_ic_unavail.value.details() == "Authentication service unavailable"
    for tok_leak in sensitive_tokens:
        assert tok_leak not in exc_ic_unavail.value.details()
    assert any(lvl == "error" and str(reg_dir) in msg for lvl, msg in recorded_printer)

    # (b) AuthInterceptor.intercept_service InvalidJwtSecretError -> generic UNAUTHENTICATED
    recorded_printer.clear()
    with (
        patch.object(bad_reg, "has_users", return_value=True),
        patch.object(
            bad_reg.user_service,
            "verify_jwt",
            side_effect=InvalidJwtSecretError(f"weak secret in {ver_svc.registry_file}"),
        ),
    ):
        h_jwt_err = AuthInterceptor(bad_reg).intercept_service(
            lambda _d: grpc.unary_unary_rpc_method_handler(lambda _r, _c: Empty()),
            SimpleNamespace(
                method="/connpy.NodeService/list_nodes",
                invocation_metadata=(("authorization", "Bearer dummy.jwt.tok"),),
            ),
        )
        with pytest.raises(grpc.RpcError) as exc_ic_jwt:
            h_jwt_err.unary_unary(Empty(), ctx_abort)
    assert exc_ic_jwt.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert exc_ic_jwt.value.details() == "Invalid server authentication configuration"
    assert "registry.yaml" not in exc_ic_jwt.value.details()
    assert str(reg_dir) not in exc_ic_jwt.value.details()
    assert any(lvl == "error" and str(reg_dir) in msg for lvl, msg in recorded_printer)

    # (c) AuthServicer.login -> generic UNAVAILABLE
    recorded_printer.clear()
    with (
        patch.object(
            bad_reg.user_service,
            "authenticate",
            side_effect=RegistryCorruptionError(leak_detail),
        ),
        pytest.raises(grpc.RpcError) as exc_login_err,
    ):
        AuthServicer(bad_reg).login(
            connpy_pb2.LoginRequest(username="alice0", password="pw"), ctx_abort
        )
    assert exc_login_err.value.code() == grpc.StatusCode.UNAVAILABLE
    assert exc_login_err.value.details() == "Authentication service unavailable"
    for tok_leak in sensitive_tokens:
        assert tok_leak not in exc_login_err.value.details()
    assert any(lvl == "error" and str(reg_dir) in msg for lvl, msg in recorded_printer)

    # (d) AuthServicer.login_sso -> generic UNAVAILABLE
    recorded_printer.clear()
    with (
        patch.object(
            sso_reg.user_service,
            "list_users",
            side_effect=RegistryCorruptionError(leak_detail),
        ),
        pytest.raises(grpc.RpcError) as exc_sso_err,
    ):
        AuthServicer(sso_reg).login_sso(
            connpy_pb2.LoginSSORequest(
                username="eve_collision", id_token=tok_eve, provider="idp"
            ),
            ctx_abort,
        )
    assert exc_sso_err.value.code() == grpc.StatusCode.UNAVAILABLE
    assert exc_sso_err.value.details() == "Authentication service unavailable"
    for tok_leak in sensitive_tokens:
        assert tok_leak not in exc_sso_err.value.details()
    assert any(lvl == "error" and str(reg_dir) in msg for lvl, msg in recorded_printer)

    # (e) ConfigServicer.set_config_folder -> generic UNAVAILABLE
    recorded_printer.clear()
    cfg_servicer = ConfigServicer(
        SimpleNamespace(
            mode="local",
            config_svc=single_svc,
            config=SimpleNamespace(anchor_path=str(single_root), defaultdir=str(single_root)),
        ),
        registry=bad_reg,
    )
    tok_ctx_err = _current_user.set("alice0")
    try:
        with (
            patch.object(
                bad_reg.user_service,
                "get_user",
                side_effect=RegistryCorruptionError(leak_detail),
            ),
            pytest.raises(grpc.RpcError) as exc_cfg_err,
        ):
            cfg_servicer.set_config_folder(
                connpy_pb2.StringRequest(value=str(single_root)), ctx_abort
            )
    finally:
        _current_user.reset(tok_ctx_err)
    assert exc_cfg_err.value.code() == grpc.StatusCode.UNAVAILABLE
    assert exc_cfg_err.value.details() == "Authentication service unavailable"
    for tok_leak in sensitive_tokens:
        assert tok_leak not in exc_cfg_err.value.details()
    assert any(lvl == "error" and str(reg_dir) in msg for lvl, msg in recorded_printer)


def test_round11_sync_handler_cross_machine_osk_warning(recorded_printer):
    restore_app = SimpleNamespace(
        services=SimpleNamespace(
            mode="local",
            sync=MagicMock(
                analyze_backup_content=lambda _fid: {"nodes": 2, "folders": 1, "profiles": 1, "has_key": False},
                restore_backup=lambda **_kw: True,
            ),
        )
    )
    recorded_printer.clear()
    with patch("inquirer.prompt", return_value={"confirm": True}):
        SyncHandler(restore_app).restore(SimpleNamespace(id="b1", restore_config=True, restore_nodes=True))
    assert any(lvl == "warning" and "SPEC-20" in msg and "local .osk" in msg for lvl, msg in recorded_printer)

    recorded_printer.clear()
    with patch("inquirer.prompt", return_value={"confirm": True}):
        SyncHandler(restore_app).restore(SimpleNamespace(id="b1", restore_config=True, restore_nodes=False))
    assert not any(
        lvl == "warning" and "Encrypted node/profile passwords" in msg
        for lvl, msg in recorded_printer
    )
