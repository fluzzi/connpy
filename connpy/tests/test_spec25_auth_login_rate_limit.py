"""SPEC-25 comprehensive unit, concurrency, counterexample, and E2E login rate-limit suite."""

from __future__ import annotations

import ast
import datetime
import json
import os
import subprocess
import sys
import threading
from collections import OrderedDict
from concurrent import futures
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import bcrypt
import grpc
import pytest
import yaml

import connpy.grpc_layer.server as grpc_server
from connpy import printer
from connpy.auth_token_store import TokenStore, mask_cli_display_data
from connpy.cli.login_handler import LoginHandler
from connpy.configfile import configfile
from connpy.grpc_layer import connpy_pb2, connpy_pb2_grpc, tls
from connpy.grpc_layer.stubs import AuthStub
from connpy.grpc_layer.user_registry import UserRegistry
from connpy.login_rate_limit import (
    ALLOWED_LOGIN_RATE_LIMIT_KEYS,
    LOG_THROTTLE_SECONDS,
    MAX_EVICTION_SCAN_STEPS,
    MAX_TRUSTED_PEERS_PER_USER,
    POLICY_REFRESH_INTERVAL_SECONDS,
    TRUSTED_CONCURRENT_RESERVE,
    TRUSTED_PAIR_TTL_SECONDS,
    LoginRateLimitConfig,
    LoginRateLimiter,
    derive_scope3_origin_key,
    extract_peer_rate_limit_key,
    normalize_username_rate_limit_key,
    parse_login_rate_limit_env,
    resolve_login_rate_limit_config,
    validate_login_rate_limit_section,
)
from connpy.secret_store import ServerRestoreFenceError
from connpy.server_config import (
    ALLOWED_SERVER_TOP_LEVEL_KEYS,
    LEGACY_SERVER_TOP_LEVEL_KEYS,
    SERVER_ONLY_SETTING_KEYS,
    ServerConfig,
    ServerConfigError,
    extract_legacy_daemon_keys_from_config_dict,
    strip_legacy_daemon_keys_in_place,
)
from connpy.services.config_service import ConfigService
from connpy.services.exceptions import ConnpyError, InvalidConfigurationError
from connpy.services.user_service import (
    InvalidJwtSecretError,
    RegistryCorruptionError,
    UserService,
)

_UTC = datetime.timezone.utc  # noqa: UP017
_ALL_RATE_LIMIT_ENV_VARS = (
    "CONNPY_LOGIN_RATE_LIMIT_ENABLED",
    "CONNPY_LOGIN_RATE_LIMIT_WINDOW_SECONDS",
    "CONNPY_LOGIN_RATE_LIMIT_GLOBAL_MAX_CONCURRENT",
    "CONNPY_LOGIN_RATE_LIMIT_GLOBAL_MAX_ATTEMPTS",
    "CONNPY_LOGIN_RATE_LIMIT_IP_MAX_ATTEMPTS",
    "CONNPY_LOGIN_RATE_LIMIT_IP_FAILURE_THRESHOLD",
    "CONNPY_LOGIN_RATE_LIMIT_IP_USER_FAILURE_THRESHOLD",
    "CONNPY_LOGIN_RATE_LIMIT_USERNAME_FAILURE_THRESHOLD",
    "CONNPY_LOGIN_RATE_LIMIT_BASE_BACKOFF_SECONDS",
    "CONNPY_LOGIN_RATE_LIMIT_MAX_BACKOFF_SECONDS",
    "CONNPY_LOGIN_RATE_LIMIT_USERNAME_MAX_BACKOFF_SECONDS",
    "CONNPY_LOGIN_RATE_LIMIT_MAX_KEYS",
)


@pytest.fixture(autouse=True)
def _clean_spec25_env(monkeypatch):
    for key in (
        *_ALL_RATE_LIMIT_ENV_VARS,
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
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
    ):
        monkeypatch.delenv(key, raising=False)
    TokenStore.clear_ram_cache()
    yield
    TokenStore.clear_ram_cache()


class _AbortRpcError(grpc.RpcError):
    def __init__(self, code: grpc.StatusCode, details: str) -> None:
        super().__init__()
        self._code = code
        self._details = details

    def code(self) -> grpc.StatusCode:
        return self._code

    def details(self) -> str:
        return self._details


class _FakeContext:
    def __init__(self, peer_str: str = "ipv4:198.51.100.10:50001") -> None:
        self._peer = peer_str
        self.trailing_metadata: tuple[tuple[str, str], ...] = ()

    def peer(self) -> str:
        return self._peer

    def set_trailing_metadata(self, metadata) -> None:
        self.trailing_metadata = tuple(metadata)

    def abort(self, code: grpc.StatusCode, details: str) -> None:
        raise _AbortRpcError(code, details)


def _retry_after_from_ctx(ctx: _FakeContext) -> int | None:
    for k, v in ctx.trailing_metadata:
        if k == "retry-after":
            return int(v)
    return None


def _make_registry_with_users(tmp_path, users: dict[str, str]) -> UserRegistry:
    srv_dir = tmp_path / "srv"
    srv_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    reg = UserRegistry(str(srv_dir))
    for uname, pw in users.items():
        reg.user_service.create_user(uname, pw)
    return reg


# ---------------------------------------------------------------------------
# 0. Import Isolation, Module Naming & Python 3.10+ Compatibility
# ---------------------------------------------------------------------------


def test_login_rate_limit_import_isolation_and_ast_invariants():
    assert "grpc" not in LoginRateLimiter.__module__
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import connpy.login_rate_limit, sys; "
                "assert 'grpc' not in sys.modules, f'unexpected grpc import: {list(sys.modules)}'"
            ),
        ],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    lrl_path = os.path.join(repo_root, "connpy", "login_rate_limit.py")
    with open(lrl_path, encoding="utf-8") as fh:
        lrl_src = fh.read()
    tree = ast.parse(lrl_src, filename=lrl_path)

    allowed_stdlib = {
        "__future__",
        "collections",
        "collections.abc",
        "dataclasses",
        "hashlib",
        "ipaddress",
        "itertools",
        "math",
        "os",
        "threading",
        "time",
        "typing",
        "unicodedata",
        "urllib.parse",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name in allowed_stdlib
        elif isinstance(node, ast.ImportFrom):
            if node.level == 1 and node.module == "services.exceptions":
                assert [a.name for a in node.names] == ["InvalidConfigurationError"]
            else:
                assert node.level == 0
                assert node.module in allowed_stdlib

    for forbidden_tok in ("grpc", "cryptography", "secret_store", "assert_called", "_is_mock_obj"):
        assert forbidden_tok not in lrl_src

    forbidden_dt_utc = "datetime." + "UTC"
    for rel_path in (
        "connpy/login_rate_limit.py",
        "connpy/server_config.py",
        "connpy/grpc_layer/server.py",
        "connpy/tests/test_spec25_auth_login_rate_limit.py",
    ):
        with open(os.path.join(repo_root, rel_path), encoding="utf-8") as fh:
            src = fh.read()
        assert forbidden_dt_utc not in src
        mod_ast = ast.parse(src, filename=rel_path)
        for node in ast.walk(mod_ast):
            assert not (
                isinstance(node, ast.Attribute)
                and node.attr == "UTC"
                and isinstance(node.value, ast.Name)
                and node.value.id == "datetime"
            )


# ---------------------------------------------------------------------------
# 1. Pre-bcrypt Zero-CPU Rejection, >72B Pre-Check & Exception Precedence
# ---------------------------------------------------------------------------


def test_pre_bcrypt_all_five_gates_and_anti_enumeration_parity(tmp_path):
    reg = _make_registry_with_users(tmp_path, {"alice": "ValidPass123!"})
    # Add quarantined case-colliding legacy entries in registry.yaml
    reg_file = tmp_path / "srv" / "users" / "registry.yaml"
    reg_doc = yaml.safe_load(reg_file.read_text(encoding="utf-8"))
    reg_doc["users"]["qlegacy"] = dict(reg_doc["users"]["alice"])
    reg_doc["users"]["QLEGACY"] = dict(reg_doc["users"]["alice"])
    reg_file.write_text(yaml.safe_dump(reg_doc, sort_keys=False), encoding="utf-8")
    os.chmod(reg_file, 0o600)

    clock = [100.0]

    def _run_gate_check(policy: LoginRateLimitConfig, setup_fn, probe_peer: str):
        limiter = LoginRateLimiter(policy, clock=lambda: clock[0])
        servicer = grpc_server.AuthServicer(
            reg, rate_limiter=limiter, clock=lambda: clock[0]
        )
        setup_fn(servicer, limiter)

        observed = []
        with patch("connpy.services.user_service.bcrypt.checkpw", wraps=bcrypt.checkpw) as spy_b:
            for uname in ("alice", "unknown_user", "qlegacy", ""):
                ctx = _FakeContext(probe_peer)
                with pytest.raises(_AbortRpcError) as exc_info:
                    servicer.login(
                        connpy_pb2.LoginRequest(username=uname, password="wrong"),
                        ctx,
                    )
                observed.append(
                    (
                        exc_info.value.code(),
                        exc_info.value.details(),
                        _retry_after_from_ctx(ctx),
                    )
                )
            assert spy_b.call_count == 0
        assert len(set(observed)) == 1
        code, detail, retry_s = observed[0]
        assert code == grpc.StatusCode.RESOURCE_EXHAUSTED
        assert retry_s is not None and retry_s >= 1
        assert detail == f"Too many login attempts; please retry in {retry_s}s"

    # Gate 0a: global_concurrency
    _run_gate_check(
        LoginRateLimitConfig(global_max_concurrent=1),
        lambda _s, lim: lim.check_and_acquire("ip:198.51.100.1", "user:other"),
        "ipv4:198.51.100.2:1234",
    )
    # Gate 0b: global_rate
    _run_gate_check(
        LoginRateLimitConfig(global_max_attempts=1, ip_max_attempts=50),
        lambda _s, lim: lim.release_inflight(
            lim.check_and_acquire("ip:198.51.100.3", "user:other")
        ),
        "ipv4:198.51.100.4:1234",
    )
    # Gate 1: ip_max_attempts
    _run_gate_check(
        LoginRateLimitConfig(ip_max_attempts=1, global_max_attempts=100),
        lambda _s, lim: lim.release_inflight(
            lim.check_and_acquire("ip:198.51.100.5", "user:other")
        ),
        "ipv4:198.51.100.5:9999",
    )
    # Gate 2: ip_user
    lim_g2 = LoginRateLimiter(
        LoginRateLimitConfig(ip_user_failure_threshold=1, ip_failure_threshold=50),
        clock=lambda: clock[0],
    )
    svc_g2 = grpc_server.AuthServicer(reg, rate_limiter=lim_g2, clock=lambda: clock[0])
    for target_u in ("alice", "unknown_user", "qlegacy", ""):
        lim_g2.record_failure("ip:198.51.100.6", normalize_username_rate_limit_key(target_u))
    with patch("connpy.services.user_service.bcrypt.checkpw", wraps=bcrypt.checkpw) as spy_g2:
        for target_u in ("alice", "unknown_user", "qlegacy", ""):
            ctx = _FakeContext("ipv4:198.51.100.6:4444")
            with pytest.raises(_AbortRpcError) as exc_g2:
                svc_g2.login(
                    connpy_pb2.LoginRequest(username=target_u, password="bad"),
                    ctx,
                )
            assert exc_g2.value.code() == grpc.StatusCode.RESOURCE_EXHAUSTED
            assert _retry_after_from_ctx(ctx) == 2
        assert spy_g2.call_count == 0

    # Gate 3: user
    lim_g3 = LoginRateLimiter(
        LoginRateLimitConfig(
            username_failure_threshold=2,
            ip_user_failure_threshold=5,
            ip_failure_threshold=10,
        ),
        clock=lambda: clock[0],
    )
    svc_g3 = grpc_server.AuthServicer(reg, rate_limiter=lim_g3, clock=lambda: clock[0])
    for target_u in ("alice", "unknown_user", "qlegacy", ""):
        uk = normalize_username_rate_limit_key(target_u)
        lim_g3.record_failure("ip:203.0.113.10", uk)
        lim_g3.record_failure("ip:203.0.113.11", uk)
    with patch("connpy.services.user_service.bcrypt.checkpw", wraps=bcrypt.checkpw) as spy_g3:
        for target_u in ("alice", "unknown_user", "qlegacy", ""):
            ctx = _FakeContext("ipv4:203.0.113.12:4444")
            with pytest.raises(_AbortRpcError) as exc_g3:
                svc_g3.login(
                    connpy_pb2.LoginRequest(username=target_u, password="bad"),
                    ctx,
                )
            assert exc_g3.value.code() == grpc.StatusCode.RESOURCE_EXHAUSTED
            assert _retry_after_from_ctx(ctx) == 2
        assert spy_g3.call_count == 0


def test_over_72_byte_and_surrogate_password_precheck_and_exception_precedence(tmp_path):
    reg = _make_registry_with_users(tmp_path, {"alice": "ValidPass123!"})
    clock = [10.0]
    limiter = LoginRateLimiter(
        LoginRateLimitConfig(ip_user_failure_threshold=3),
        clock=lambda: clock[0],
    )
    servicer = grpc_server.AuthServicer(
        reg, rate_limiter=limiter, clock=lambda: clock[0]
    )

    # 1. >72 UTF-8 bytes ("x"*200, "é"*37=74B) and lone surrogate fail BEFORE authenticate()
    with (
        patch.object(
            reg.user_service, "authenticate", wraps=reg.user_service.authenticate
        ) as auth_spy,
        patch("connpy.services.user_service.bcrypt.checkpw", wraps=bcrypt.checkpw) as bcrypt_spy,
    ):
        for bad_pw in ("x" * 200, "\u00e9" * 37, "\ud800"):
            req = (
                SimpleNamespace(username="alice", password=bad_pw)
                if "\ud800" in bad_pw
                else connpy_pb2.LoginRequest(username="alice", password=bad_pw)
            )
            with pytest.raises(_AbortRpcError) as exc_pw:
                servicer.login(
                    req,
                    _FakeContext("ipv4:198.51.100.20:1001"),
                )
            assert exc_pw.value.code() == grpc.StatusCode.UNAUTHENTICATED
            assert exc_pw.value.details() == "Invalid username or password"
        assert auth_spy.call_count == 0
        assert bcrypt_spy.call_count == 0

    # 3 pre-check failures triggered ip_user_failure_threshold=3 -> 4th attempt is RESOURCE_EXHAUSTED
    with pytest.raises(_AbortRpcError) as exc_rl:
        servicer.login(
            connpy_pb2.LoginRequest(username="alice", password="ValidPass123!"),
            _FakeContext("ipv4:198.51.100.20:1001"),
        )
    assert exc_rl.value.code() == grpc.StatusCode.RESOURCE_EXHAUSTED

    # Exact 72-byte UTF-8 password DOES pass pre-check into authenticate()
    with patch.object(
        reg.user_service, "authenticate", wraps=reg.user_service.authenticate
    ) as auth_spy_72:
        with pytest.raises(_AbortRpcError) as exc_72:
            servicer.login(
                connpy_pb2.LoginRequest(username="alice", password="x" * 72),
                _FakeContext("ipv4:198.51.100.21:1001"),
            )
        assert exc_72.value.code() == grpc.StatusCode.UNAUTHENTICATED
        assert auth_spy_72.call_count == 1

    # 2. Strict exception precedence inside authenticate() and generate_jwt()
    unavail_exceptions = [
        json.JSONDecodeError("bad json", "{", 0),
        UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad utf8"),
        RegistryCorruptionError("corrupt registry"),
        InvalidJwtSecretError("weak secret"),
        OSError("disk offline"),
        yaml.YAMLError("bad yaml"),
    ]
    for exc_obj in unavail_exceptions:
        lim_e = LoginRateLimiter(
            LoginRateLimitConfig(ip_user_failure_threshold=2),
            clock=lambda: clock[0],
        )
        svc_e = grpc_server.AuthServicer(reg, rate_limiter=lim_e, clock=lambda: clock[0])
        with (
            patch.object(reg.user_service, "authenticate", side_effect=exc_obj),
            patch.object(lim_e, "record_failure", wraps=lim_e.record_failure) as spy_fail,
            patch.object(lim_e, "record_success", wraps=lim_e.record_success) as spy_succ,
            pytest.raises(_AbortRpcError) as exc_auth_err,
        ):
            svc_e.login(
                connpy_pb2.LoginRequest(username="alice", password="pw"),
                _FakeContext("ipv4:198.51.100.22:1002"),
            )
        assert exc_auth_err.value.code() == grpc.StatusCode.UNAVAILABLE
        assert spy_fail.call_count == 0
        assert spy_succ.call_count == 0
        assert lim_e._untrusted_inflight == 0
        assert lim_e._ip_entries["ip:198.51.100.22"].inflight == 0

        # Also inside generate_jwt() after authenticate() succeeds
        with (
            patch.object(reg.user_service, "authenticate", return_value=True),
            patch.object(reg.user_service, "generate_jwt", side_effect=exc_obj),
            patch.object(lim_e, "record_failure", wraps=lim_e.record_failure) as spy_fail2,
            patch.object(lim_e, "record_success", wraps=lim_e.record_success) as spy_succ2,
            pytest.raises(_AbortRpcError) as exc_jwt_err,
        ):
            svc_e.login(
                connpy_pb2.LoginRequest(username="alice", password="pw"),
                _FakeContext("ipv4:198.51.100.23:1002"),
            )
        assert exc_jwt_err.value.code() == grpc.StatusCode.UNAVAILABLE
        assert spy_fail2.call_count == 0
        assert spy_succ2.call_count == 0
        assert ("ip:198.51.100.23", "user:alice") not in lim_e._trusted_ip_user
        assert lim_e._untrusted_inflight == 0

    # ServerRestoreFenceError propagates to @handle_errors -> UNAVAILABLE [SERVER_RESTORE_FENCE]
    lim_f = LoginRateLimiter(clock=lambda: clock[0])
    svc_f = grpc_server.AuthServicer(reg, rate_limiter=lim_f, clock=lambda: clock[0])
    for target_method in ("authenticate", "generate_jwt"):
        patches = [
            patch.object(lim_f, "record_failure", wraps=lim_f.record_failure),
            patch.object(lim_f, "record_success", wraps=lim_f.record_success),
        ]
        if target_method == "authenticate":
            patches.append(
                patch.object(
                    reg.user_service,
                    "authenticate",
                    side_effect=ServerRestoreFenceError("fence active"),
                )
            )
        else:
            patches.append(patch.object(reg.user_service, "authenticate", return_value=True))
            patches.append(
                patch.object(
                    reg.user_service,
                    "generate_jwt",
                    side_effect=ServerRestoreFenceError("fence active"),
                )
            )
        with patches[0] as sp_f, patches[1] as sp_s, patches[2]:
            if len(patches) == 4:
                with patches[3], pytest.raises(_AbortRpcError) as exc_rf:
                    svc_f.login(
                        connpy_pb2.LoginRequest(username="alice", password="pw"),
                        _FakeContext("ipv4:198.51.100.24:1002"),
                    )
            else:
                with pytest.raises(_AbortRpcError) as exc_rf:
                    svc_f.login(
                        connpy_pb2.LoginRequest(username="alice", password="pw"),
                        _FakeContext("ipv4:198.51.100.24:1002"),
                    )
        assert exc_rf.value.code() == grpc.StatusCode.UNAVAILABLE
        assert "[SERVER_RESTORE_FENCE]" in exc_rf.value.details()
        assert sp_f.call_count == 0
        assert sp_s.call_count == 0
        assert lim_f._untrusted_inflight == 0

    # Concurrent user deletion ValueError in generate_jwt -> UNAUTHENTICATED without record_success
    with (
        patch.object(reg.user_service, "authenticate", return_value=True),
        patch.object(reg.user_service, "generate_jwt", side_effect=ValueError("User not found")),
        patch.object(lim_f, "record_success", wraps=lim_f.record_success) as sp_val_succ,
        pytest.raises(_AbortRpcError) as exc_val,
    ):
        svc_f.login(
            connpy_pb2.LoginRequest(username="alice", password="pw"),
            _FakeContext("ipv4:198.51.100.25:1002"),
        )
    assert exc_val.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert sp_val_succ.call_count == 0
    assert lim_f._untrusted_inflight == 0


# ---------------------------------------------------------------------------
# 2. Layer 0a/0b Trusted-Pair Anti-DoS & 1,000-/64 Distributed Flood
# ---------------------------------------------------------------------------


def test_layer_0a_and_0b_saturation_never_blocks_trusted_pair(tmp_path):
    reg = _make_registry_with_users(tmp_path, {"admin": "AdminSecret1!", "bob": "BobPass1!"})
    clock = [100.0]
    limiter = LoginRateLimiter(
        LoginRateLimitConfig(
            global_max_concurrent=4,
            global_max_attempts=20,
            ip_max_attempts=50,
            ip_failure_threshold=50,
            ip_user_failure_threshold=50,
            username_failure_threshold=50,
        ),
        clock=lambda: clock[0],
    )
    servicer = grpc_server.AuthServicer(
        reg, rate_limiter=limiter, clock=lambda: clock[0]
    )

    # Pre-authenticate trusted pair (203.0.113.5, admin)
    resp_init = servicer.login(
        connpy_pb2.LoginRequest(username="admin", password="AdminSecret1!"),
        _FakeContext("ipv4:203.0.113.5:50000"),
    )
    assert resp_init.token
    assert ("ip:203.0.113.5", "user:admin") in limiter._trusted_ip_user

    # 4 attacking origins burn 16 attempts -> total global attempts = 17 (including admin's 1? Wait: admin was untrusted initially, so 1)
    # Burn remaining 15 to reach 16, leaving 4 slots for concurrent attackers to saturate 20/20 AND 4/4 concurrency!
    for i in range(15):
        with pytest.raises(_AbortRpcError) as exc_pre:
            servicer.login(
                connpy_pb2.LoginRequest(username=f"u_{i}", password="bad"),
                _FakeContext(f"ipv4:198.51.100.{10 + (i % 4)}:4000"),
            )
        assert exc_pre.value.code() == grpc.StatusCode.UNAUTHENTICATED

    entered_all = threading.Event()
    release_attackers = threading.Event()
    entered_count = 0
    entered_lock = threading.Lock()
    orig_auth = reg.user_service.authenticate

    def _blocking_auth(username: str, password: str) -> bool:
        nonlocal entered_count
        if username.startswith("atk_"):
            with entered_lock:
                entered_count += 1
                if entered_count == 4:
                    entered_all.set()
            release_attackers.wait(timeout=10.0)
            return False
        return orig_auth(username, password)

    attacker_errors: list[tuple[int, grpc.StatusCode]] = []

    def _run_attacker(idx: int) -> None:
        try:
            servicer.login(
                connpy_pb2.LoginRequest(username=f"atk_{idx}", password="wrong"),
                _FakeContext(f"ipv4:198.51.100.{50 + idx}:5001"),
            )
        except _AbortRpcError as exc:
            attacker_errors.append((idx, exc.code()))

    with patch.object(reg.user_service, "authenticate", side_effect=_blocking_auth) as auth_spy:
        threads = [threading.Thread(target=_run_attacker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        try:
            assert entered_all.wait(timeout=5.0)
            assert limiter._untrusted_inflight == 4
            assert len(limiter._global_attempt_timestamps) == 20

            # (a) New untrusted login (198.51.100.99, bob) rejected pre-bcrypt (0 authenticate calls for bob)
            calls_before = auth_spy.call_count
            with pytest.raises(_AbortRpcError) as exc_bob:
                servicer.login(
                    connpy_pb2.LoginRequest(username="bob", password="BobPass1!"),
                    _FakeContext("ipv4:198.51.100.99:5555"),
                )
            assert exc_bob.value.code() == grpc.StatusCode.RESOURCE_EXHAUSTED
            assert auth_spy.call_count == calls_before

            # (b) Trusted pair (203.0.113.5, admin) succeeds immediately via TRUSTED_CONCURRENT_RESERVE!
            trusted_resp = servicer.login(
                connpy_pb2.LoginRequest(username="admin", password="AdminSecret1!"),
                _FakeContext("ipv4:203.0.113.5:50002"),
            )
            assert trusted_resp.username == "admin"
            assert trusted_resp.token

            # (c) Trusted reserve itself caps cleanly at TRUSTED_CONCURRENT_RESERVE (2)
            held_trusted = [
                limiter.check_and_acquire("ip:203.0.113.5", "user:admin")
                for _ in range(TRUSTED_CONCURRENT_RESERVE)
            ]
            assert all(d.allowed for d in held_trusted)
            assert limiter._trusted_inflight == TRUSTED_CONCURRENT_RESERVE
            blocked_trusted = limiter.check_and_acquire("ip:203.0.113.5", "user:admin")
            assert blocked_trusted.allowed is False
            assert blocked_trusted.reason == "global_concurrency"
            limiter.release_inflight(held_trusted[0])
            assert limiter._trusted_inflight == TRUSTED_CONCURRENT_RESERVE - 1
            resumed_trusted = limiter.check_and_acquire("ip:203.0.113.5", "user:admin")
            assert resumed_trusted.allowed is True
            limiter.release_inflight(resumed_trusted)
            limiter.release_inflight(held_trusted[1])
            assert limiter._trusted_inflight == 0
        finally:
            release_attackers.set()
            for t in threads:
                t.join(timeout=5.0)

    assert len(attacker_errors) == 4
    assert all(code == grpc.StatusCode.UNAUTHENTICATED for _, code in attacker_errors)
    assert limiter._untrusted_inflight == 0
    assert limiter._trusted_inflight == 0


def test_1000_slash64_distributed_flood_bounds_concurrency_and_avoids_starvation(
    tmp_path,
):
    srv_dir = tmp_path / "flood_srv"
    srv_dir.mkdir(mode=0o700)
    sc = ServerConfig(str(srv_dir), raise_on_error=True)
    sc.save(
        {
            "schema_version": 1,
            "min_security_version": 1,
            "require_auth": True,
            "tls": {},
            "sso": {"providers": {}},
            "login_rate_limit": {
                "global_max_concurrent": 4,
                "global_max_attempts": 25,
                "ip_max_attempts": 10,
            },
        }
    )
    reg = UserRegistry(str(srv_dir))
    reg.user_service.create_user("alice", "AlicePass123!")
    pat = reg.user_service.create_api_token("alice", "monitor")["raw_token"]

    active_bcrypt = 0
    max_active_bcrypt = 0
    total_auth_calls = 0
    count_lock = threading.Lock()
    auth_gate = threading.Event()
    auth_gate.set()

    def _counting_auth(username: str, password: str) -> bool:
        nonlocal active_bcrypt, max_active_bcrypt, total_auth_calls
        with count_lock:
            active_bcrypt += 1
            total_auth_calls += 1
            max_active_bcrypt = max(max_active_bcrypt, active_bcrypt)
        try:
            auth_gate.wait(timeout=5.0)
            return False
        finally:
            with count_lock:
                active_bcrypt -= 1

    # Verify real 32-worker gRPC server keeps authenticated NodeService & verify_api_token
    # starvation-free while all 4 global_max_concurrent untrusted bcrypt slots are held!
    cfg = configfile(conf=str(srv_dir / "config.yaml"))
    assert grpc_server.SERVER_GRPC_MAX_WORKERS == 32

    bound_ports: list[int] = []
    orig_grpc_srv = grpc.server

    def _wrap_srv(*args, **kwargs):
        s = orig_grpc_srv(*args, **kwargs)
        orig_add = s.add_secure_port

        def _add_cap(addr, creds):
            p = orig_add(addr, creds)
            bound_ports.append(p)
            return p

        s.add_secure_port = _add_cap
        return s

    hold_slots = threading.Event()
    slots_full = threading.Event()
    held_count = 0
    held_lock = threading.Lock()

    def _hold_4_bcrypt(username: str, password: str) -> bool:
        nonlocal held_count
        with held_lock:
            held_count += 1
            if held_count == 4:
                slots_full.set()
        hold_slots.wait(timeout=10.0)
        return False

    with patch("connpy.grpc_layer.server.grpc.server", side_effect=_wrap_srv):
        live_srv = grpc_server.serve(cfg, port=0, bind_host="127.0.0.1")

    try:
        port = bound_ports[0]
        ca_crt = str(srv_dir / "certs" / "ca.crt")
        cli_cfg = SimpleNamespace(defaultdir=str(tmp_path), config={"tls": {"ca_cert": ca_crt}})
        chan, raw_chan, _ = tls.build_client_channel(
            f"grpcs://127.0.0.1:{port}", config=cli_cfg
        )
        try:
            with patch(
                "connpy.services.user_service.UserService.authenticate",
                side_effect=_hold_4_bcrypt,
            ):
                def _blocked_login_call(idx: int) -> None:
                    c, r_c, _ = tls.build_client_channel(
                        f"grpcs://127.0.0.1:{port}", config=cli_cfg
                    )
                    try:
                        with pytest.raises(ConnpyError):
                            AuthStub(c, remote_host=f"grpcs://127.0.0.1:{port}").login(
                                f"flood_{idx}", "bad"
                            )
                    finally:
                        r_c.close()

                login_threads = [
                    threading.Thread(target=_blocked_login_call, args=(i,))
                    for i in range(4)
                ]
                for lt in login_threads:
                    lt.start()
                try:
                    assert slots_full.wait(timeout=5.0)

                    # While 4 untrusted bcrypt threads are held, authenticated NodeService RPC and
                    # UserService.verify_api_token complete promptly on the 10-worker pool!
                    node_stub = connpy_pb2_grpc.NodeServiceStub(chan)
                    res_nodes = node_stub.list_nodes(
                        connpy_pb2.FilterRequest(),
                        metadata=[("authorization", f"Bearer {pat}")],
                        timeout=5.0,
                    )
                    assert res_nodes is not None
                    assert reg.user_service.verify_api_token(pat) == "alice"
                finally:
                    hold_slots.set()
                    for lt in login_threads:
                        lt.join(timeout=5.0)
        finally:
            raw_chan.close()
    finally:
        live_srv.stop(0)

    # 1,000 /64 distributed random-username flood against AuthServicer
    clock = [50.0]
    servicer = grpc_server.AuthServicer(reg, clock=lambda: clock[0])
    rejected_count = 0
    unauth_count = 0
    res_lock = threading.Lock()

    with patch.object(reg.user_service, "authenticate", side_effect=_counting_auth):
        def _worker(idx: int) -> None:
            nonlocal rejected_count, unauth_count
            ctx = _FakeContext(f"ipv6:[2001:db8:{idx // 256:x}:{idx % 256:x}::1]:40000")
            try:
                servicer.login(
                    connpy_pb2.LoginRequest(username=f"rand_{idx}", password="bad"),
                    ctx,
                )
            except _AbortRpcError as exc:
                with res_lock:
                    if exc.code() == grpc.StatusCode.RESOURCE_EXHAUSTED:
                        rejected_count += 1
                    elif exc.code() == grpc.StatusCode.UNAUTHENTICATED:
                        unauth_count += 1

        with futures.ThreadPoolExecutor(max_workers=16) as pool:
            list(pool.map(_worker, range(1000)))

    assert max_active_bcrypt <= 4
    assert total_auth_calls == 25
    assert unauth_count == 25
    assert rejected_count == 975
    assert reg.user_service.verify_api_token(pat) == "alice"


# ---------------------------------------------------------------------------
# 3. Peer IP Canonicalization, Username NFC+Casefold Parity & Spoofed Headers
# ---------------------------------------------------------------------------


def test_peer_ip_canonicalization_username_folding_and_spoofed_headers(tmp_path):
    assert extract_peer_rate_limit_key("ipv4:192.0.2.10:51234") == "ip:192.0.2.10"
    assert extract_peer_rate_limit_key("ipv6:%5B::ffff:192.0.2.10%5D:60001") == "ip:192.0.2.10"
    assert extract_peer_rate_limit_key("ipv6:[::ffff:192.0.2.10]:60002") == "ip:192.0.2.10"

    p64_a = extract_peer_rate_limit_key("ipv6:[2001:db8:1:2:aaaa::1]:4000")
    p64_b = extract_peer_rate_limit_key("ipv6:2001:db8:1:2:bbbb::99")
    assert p64_a == "ip:2001:db8:1:2::/64"
    assert p64_b == "ip:2001:db8:1:2::/64"
    assert derive_scope3_origin_key(p64_a) == "ip6_48:2001:db8:1::/48"
    assert derive_scope3_origin_key("ip:192.0.2.10") == "ip:192.0.2.10"

    assert extract_peer_rate_limit_key("ipv6:%5B::1%5D:54150") == "ip:::1"
    assert extract_peer_rate_limit_key("ipv6:[::]:443") == "ip:::"
    assert extract_peer_rate_limit_key("ipv6:fe80::1%25eth0") == "ip:fe80::/64"
    assert extract_peer_rate_limit_key("ipv6:[fe80::1%25eth0]:9999") == "ip:fe80::/64"
    assert extract_peer_rate_limit_key("unix:/tmp/connpy.sock") == "peer:unix"
    assert extract_peer_rate_limit_key("unix-abstract:connpy") == "peer:unix"
    assert extract_peer_rate_limit_key(b"ipv4:198.51.100.7:1234") == "ip:198.51.100.7"

    for bad_peer in (
        None,
        "",
        123,
        MagicMock(),
        "ipv4:1.2.3.4%0a",
        "ipv4:1.2.3.4:99999",
        "ipv4:1.2.3.4:abc",
        "ipv6:fe80::1%",
        "ipv6:[]",
        "ipv6:[::1]bad",
        "http:1.2.3.4:80",
        "x" * 600,
    ):
        assert extract_peer_rate_limit_key(bad_peer) == "peer:unknown"

    # Spoofed proxy headers in invocation_metadata are unconditionally ignored
    reg = _make_registry_with_users(tmp_path, {"alice": "Secret123!"})
    clock = [1.0]
    limiter = LoginRateLimiter(
        LoginRateLimitConfig(ip_max_attempts=2), clock=lambda: clock[0]
    )
    servicer = grpc_server.AuthServicer(reg, rate_limiter=limiter, clock=lambda: clock[0])

    class _SpoofingContext(_FakeContext):
        def __init__(self, real_peer: str, fake_ip: str) -> None:
            super().__init__(real_peer)
            self._fake_ip = fake_ip

        def invocation_metadata(self):
            return (
                ("x-forwarded-for", self._fake_ip),
                ("x-real-ip", self._fake_ip),
                ("forwarded", f"for={self._fake_ip}"),
                ("cf-connecting-ip", self._fake_ip),
                ("true-client-ip", self._fake_ip),
                (":authority", f"{self._fake_ip}:8048"),
            )

    for idx in range(2):
        with pytest.raises(_AbortRpcError) as e_un:
            servicer.login(
                connpy_pb2.LoginRequest(username="alice", password="wrong"),
                _SpoofingContext("ipv4:198.51.100.88:5000", f"203.0.113.{idx}"),
            )
        assert e_un.value.code() == grpc.StatusCode.UNAUTHENTICATED

    with pytest.raises(_AbortRpcError) as e_rl:
        servicer.login(
            connpy_pb2.LoginRequest(username="alice", password="wrong"),
            _SpoofingContext("ipv4:198.51.100.88:5001", "203.0.113.99"),
        )
    assert e_rl.value.code() == grpc.StatusCode.RESOURCE_EXHAUSTED
    assert "ip:198.51.100.88" in limiter._ip_entries
    assert not any("203.0.113" in k for k in limiter._ip_entries)

    # Username NFC + casefold + whitespace + 3 MiB hashing
    assert normalize_username_rate_limit_key("Alice") == "user:alice"
    assert normalize_username_rate_limit_key("ALICE") == "user:alice"
    assert normalize_username_rate_limit_key(" alice ") == "user:alice"
    assert normalize_username_rate_limit_key("e\u0301") == normalize_username_rate_limit_key("\u00e9")
    assert normalize_username_rate_limit_key("") == "user:<empty>"
    assert normalize_username_rate_limit_key("   ") == "user:<empty>"
    assert normalize_username_rate_limit_key(None) == "user:<empty>"
    huge_key = normalize_username_rate_limit_key("a" * (3 * 1024 * 1024))
    assert huge_key.startswith("user_sha256:")
    assert len(huge_key) == len("user_sha256:") + 32


# ---------------------------------------------------------------------------
# 4. Scope-3 Anti-DoS, /48 Rotation, Trusted Failure Accounting & Quota
# ---------------------------------------------------------------------------


def test_scope3_cross_ip_dos_resistance_and_trusted_pair_lifecycle(tmp_path):
    reg = _make_registry_with_users(tmp_path, {"admin": "AdminPass1!", "mallory": "MalPass1!"})
    clock = [100.0]

    # (a) Single-IP 20-attempt burst -> 5 authenticate + 15 RESOURCE_EXHAUSTED; clean IP succeeds
    lim_a = LoginRateLimiter(
        LoginRateLimitConfig(ip_user_failure_threshold=5, ip_failure_threshold=50),
        clock=lambda: clock[0],
    )
    svc_a = grpc_server.AuthServicer(reg, rate_limiter=lim_a, clock=lambda: clock[0])
    with patch.object(
        reg.user_service, "authenticate", wraps=reg.user_service.authenticate
    ) as auth_spy:
        for i in range(20):
            with pytest.raises(_AbortRpcError) as exc_a:
                svc_a.login(
                    connpy_pb2.LoginRequest(username="admin", password="wrong"),
                    _FakeContext("ipv4:198.51.100.1:4000"),
                )
            expected_code = (
                grpc.StatusCode.UNAUTHENTICATED
                if i < 5
                else grpc.StatusCode.RESOURCE_EXHAUSTED
            )
            assert exc_a.value.code() == expected_code
        assert auth_spy.call_count == 5

    ok_clean = svc_a.login(
        connpy_pb2.LoginRequest(username="admin", password="AdminPass1!"),
        _FakeContext("ipv4:203.0.113.5:4000"),
    )
    assert ok_clean.token

    # (b) 6-IP x 4-attempt botnet (username_failure_threshold=20) -> 20 auth + 4 Scope-3 rejects
    lim_b = LoginRateLimiter(
        LoginRateLimitConfig(username_failure_threshold=20, ip_user_failure_threshold=5),
        clock=lambda: clock[0],
    )
    svc_b = grpc_server.AuthServicer(reg, rate_limiter=lim_b, clock=lambda: clock[0])
    # Pre-trust (203.0.113.5, admin)
    svc_b.login(
        connpy_pb2.LoginRequest(username="admin", password="AdminPass1!"),
        _FakeContext("ipv4:203.0.113.5:5000"),
    )

    with patch.object(
        reg.user_service, "authenticate", wraps=reg.user_service.authenticate
    ) as auth_spy_b:
        unauth_b = 0
        rl_b = 0
        for ip_idx in range(6):
            for _ in range(4):
                ctx = _FakeContext(f"ipv4:198.51.100.{10 + ip_idx}:5000")
                try:
                    svc_b.login(
                        connpy_pb2.LoginRequest(username="admin", password="bad"),
                        ctx,
                    )
                except _AbortRpcError as exc:
                    if exc.code() == grpc.StatusCode.UNAUTHENTICATED:
                        unauth_b += 1
                    elif exc.code() == grpc.StatusCode.RESOURCE_EXHAUSTED:
                        rl_b += 1
                        assert _retry_after_from_ctx(ctx) <= 30
        assert auth_spy_b.call_count == 20
        assert unauth_b == 20
        assert rl_b == 4

    # Trusted pair (203.0.113.5, admin) logs in across 5 Scope-3 lock cycles without wiping Scope 3!
    for cycle in range(5):
        resp_t = svc_b.login(
            connpy_pb2.LoginRequest(username="admin", password="AdminPass1!"),
            _FakeContext("ipv4:203.0.113.5:5000"),
        )
        assert resp_t.token
        # Untrusted attacker IP STILL sees Scope 3 locked!
        with pytest.raises(_AbortRpcError) as exc_still_locked:
            svc_b.login(
                connpy_pb2.LoginRequest(username="admin", password="bad"),
                _FakeContext(f"ipv4:192.0.2.{100 + cycle}:5000"),
            )
        assert exc_still_locked.value.code() == grpc.StatusCode.RESOURCE_EXHAUSTED

    # (c) Trusted pair failures 1..4 increment ONLY ip and ip_user (0 Scope-3 increments);
    # failure #5 revokes trust and locks Scope 2!
    lim_t = LoginRateLimiter(
        LoginRateLimitConfig(
            ip_user_failure_threshold=5,
            ip_failure_threshold=50,
            username_failure_threshold=20,
        ),
        clock=lambda: clock[0],
    )
    lim_t.record_success("ip:203.0.113.5", "user:admin")
    assert ("ip:203.0.113.5", "user:admin") in lim_t._trusted_ip_user
    for step in range(4):
        lim_t.record_failure("ip:203.0.113.5", "user:admin")
        assert ("ip:203.0.113.5", "user:admin") in lim_t._trusted_ip_user
        assert "user:admin" not in lim_t._user_entries
        assert lim_t._ip_entries["ip:203.0.113.5"].consecutive_failures == step + 1
        assert lim_t._ip_user_entries[("ip:203.0.113.5", "user:admin")].consecutive_failures == step + 1

    # Failure #5 revokes trust & locks Scope 2
    lim_t.record_failure("ip:203.0.113.5", "user:admin")
    assert ("ip:203.0.113.5", "user:admin") not in lim_t._trusted_ip_user
    assert "user:admin" not in lim_t._trusted_peers_by_user
    d_locked = lim_t.check_and_acquire("ip:203.0.113.5", "user:admin")
    assert d_locked.allowed is False
    assert d_locked.reason == "ip_user"

    # Post-cooldown untrusted failure now increments Scope 3
    clock[0] += 5.0
    d_post = lim_t.check_and_acquire("ip:203.0.113.5", "user:admin")
    assert d_post.allowed is True
    lim_t.release_inflight(d_post)
    lim_t.record_failure("ip:203.0.113.5", "user:admin")
    assert lim_t._user_entries["user:admin"].consecutive_failures == 1

    # 7-day trusted TTL expiry
    lim_ttl = LoginRateLimiter(clock=lambda: clock[0])
    t0 = clock[0]
    lim_ttl.record_success("ip:203.0.113.9", "user:admin")
    assert ("ip:203.0.113.9", "user:admin") in lim_ttl._trusted_ip_user
    clock[0] = t0 + TRUSTED_PAIR_TTL_SECONDS
    d_exp = lim_ttl.check_and_acquire("ip:203.0.113.9", "user:admin")
    assert d_exp.allowed is True
    assert d_exp._lease.used_trusted_pool is False
    assert ("ip:203.0.113.9", "user:admin") not in lim_ttl._trusted_ip_user
    lim_ttl.release_inflight(d_exp)


@pytest.mark.parametrize(
    ("ip_user_thresh", "user_thresh", "expected_cap"),
    [
        (5, 20, 5),
        (25, 20, 19),
    ],
)
def test_ipv6_slash48_rotation_never_trips_scope3_alone(
    ip_user_thresh: int, user_thresh: int, expected_cap: int
):
    clock = [0.0]
    limiter = LoginRateLimiter(
        LoginRateLimitConfig(
            ip_user_failure_threshold=ip_user_thresh,
            username_failure_threshold=user_thresh,
            ip_failure_threshold=100,
            global_max_attempts=1000,
        ),
        clock=lambda: clock[0],
    )
    for subnet_idx in range(10):
        peer = f"ip:2001:db8:abcd:{subnet_idx:x}::/64"
        for _ in range(ip_user_thresh):
            d = limiter.check_and_acquire(peer, "user:alice")
            assert d.allowed is True
            limiter.release_inflight(d)
            limiter.record_failure(peer, "user:alice")

    usr_b = limiter._user_entries["user:alice"]
    assert usr_b.consecutive_failures == expected_cap
    assert usr_b.consecutive_failures < user_thresh
    # Untrusted fresh origin is still NOT locked by Scope 3!
    d_fresh = limiter.check_and_acquire("ip:203.0.113.77", "user:alice")
    assert d_fresh.allowed is True
    limiter.release_inflight(d_fresh)


def test_compromised_low_priv_trust_quota_mallory_interleaving_liveness_and_tiebreak():
    clock = [10.0]
    # 1. Per-user trust quota prevents mallory from evicting admin's trusted pair
    lim = LoginRateLimiter(
        LoginRateLimitConfig(
            max_keys=64,
            ip_failure_threshold=10,
            ip_user_failure_threshold=5,
            username_failure_threshold=20,
            base_backoff_seconds=2.0,
            max_backoff_seconds=300.0,
            username_max_backoff_seconds=30.0,
        ),
        clock=lambda: clock[0],
    )
    lim.record_success("ip:203.0.113.5", "user:admin")
    for idx in range(100):
        lim.record_success(f"ip:198.51.{idx // 256}.{idx % 256}", "user:mallory")

    assert len(lim._trusted_peers_by_user["user:mallory"]) <= MAX_TRUSTED_PEERS_PER_USER
    assert len(lim._trusted_ip_user) <= 9
    assert ("ip:203.0.113.5", "user:admin") in lim._trusted_ip_user

    # 2. Mallory interleaving: record_success(shared_ip, alice) NEVER resets Scope 1 ip failure count
    shared_ip = "ip:192.0.2.50"
    for _ in range(4):
        lim.record_failure(shared_ip, "user:bob")
    lim.record_success(shared_ip, "user:alice")
    assert lim._ip_entries[shared_ip].consecutive_failures == 4
    for _ in range(6):
        lim.record_failure(shared_ip, "user:carol")
    assert lim._ip_entries[shared_ip].consecutive_failures == 10
    d_ip_ban = lim.check_and_acquire(shared_ip, "user:alice")
    assert d_ip_ban.allowed is False
    assert d_ip_ban.reason == "ip"

    # 3. Early-retry liveness: rejected calls mutate zero timestamps -> advancing past cooldown admits
    for _ in range(4):
        clock[0] += 0.25
        d_early = lim.check_and_acquire(shared_ip, "user:alice")
        assert d_early.allowed is False
    clock[0] += 2.0
    d_after = lim.check_and_acquire(shared_ip, "user:alice")
    assert d_after.allowed is True
    lim.release_inflight(d_after)

    # 4. Multi-violation tie-breaking & max-wait selection
    lim_mv = LoginRateLimiter(
        LoginRateLimitConfig(
            ip_failure_threshold=2,
            ip_user_failure_threshold=2,
            base_backoff_seconds=2.0,
            max_backoff_seconds=300.0,
        ),
        clock=lambda: clock[0],
    )
    # 2 failures on (ip, dave) -> equal 2s blocks on ip and ip_user; tie breaks to ip (priority_idx 2 < 3)
    lim_mv.record_failure("ip:192.0.2.77", "user:dave")
    lim_mv.record_failure("ip:192.0.2.77", "user:dave")
    d_tie = lim_mv.check_and_acquire("ip:192.0.2.77", "user:dave")
    assert d_tie.allowed is False
    assert d_tie.reason == "ip"
    assert d_tie.retry_after_seconds == 2

    # ip_user blocked for 8s while ip is blocked for 2s -> max-wait selects ip_user (8s)
    lim_mv2 = LoginRateLimiter(
        LoginRateLimitConfig(
            ip_failure_threshold=5,
            ip_user_failure_threshold=2,
            base_backoff_seconds=2.0,
        ),
        clock=lambda: clock[0],
    )
    for _ in range(4):
        lim_mv2.record_failure("ip:192.0.2.88", "user:dave")
    lim_mv2.record_failure("ip:192.0.2.88", "user:eve")
    d_mv = lim_mv2.check_and_acquire("ip:192.0.2.88", "user:dave")
    assert d_mv.allowed is False
    assert d_mv.reason == "ip_user"
    assert d_mv.retry_after_seconds == 8


# ---------------------------------------------------------------------------
# 5. Bounded Memory, O(1) Scan, Replacement Lease Identity & Policy Cache
# ---------------------------------------------------------------------------


def test_bounded_memory_o1_scan_replacement_lease_and_policy_cache(tmp_path):
    clock = [0.0]
    # 1. max_keys=32 -> 8+8+8+8 partitioned quotas under 500-IP/500-user flood
    lim = LoginRateLimiter(
        LoginRateLimitConfig(max_keys=32, ip_user_failure_threshold=2, ip_failure_threshold=2),
        clock=lambda: clock[0],
    )
    # Create active ban on banned_ip
    lim.record_failure("ip:192.0.2.1", "user:banned")
    lim.record_failure("ip:192.0.2.1", "user:banned")
    # Insert 7 idle entries so total == 8, then flood 500 others
    for i in range(500):
        pk = f"ip:198.51.{i // 256}.{i % 256}"
        uk = f"user:u_{i}"
        d = lim.check_and_acquire(pk, uk)
        if d.allowed:
            lim.release_inflight(d)
    assert len(lim._ip_entries) <= 8
    assert len(lim._ip_user_entries) <= 8
    assert len(lim._user_entries) <= 8
    assert (
        len(lim._ip_entries)
        + len(lim._ip_user_entries)
        + len(lim._user_entries)
        + len(lim._trusted_ip_user)
    ) <= 32

    # 2. O(1) bounded scan counter on cap=256 un-expired table inspects <= 32 entries
    class _CountingOrderedDict(OrderedDict):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.iter_steps = 0

        def items(self):
            for kv in super().items():
                self.iter_steps += 1
                yield kv

    lim_scan = LoginRateLimiter(
        LoginRateLimitConfig(max_keys=1024),  # ip_cap == 256
        clock=lambda: clock[0],
    )
    counting_od = _CountingOrderedDict()
    lim_scan._ip_entries = counting_od
    for i in range(256):
        lim_scan.record_failure(f"ip:10.0.{i // 256}.{i % 256}", "user:scan")
    assert len(counting_od) == 256
    counting_od.iter_steps = 0
    lim_scan.record_failure("ip:10.99.99.99", "user:scan")
    assert counting_od.iter_steps <= MAX_EVICTION_SCAN_STEPS
    assert len(counting_od) == 256

    # 3. Eviction + Replacement-Bucket _InflightLease identity counterexample (Rec #6)
    lim_rep = LoginRateLimiter(
        LoginRateLimitConfig(max_keys=32, global_max_concurrent=10),
        clock=lambda: clock[0],
    )
    d_old = lim_rep.check_and_acquire("ip:198.51.100.1", "user:alice")
    assert d_old.allowed is True
    b_ip_old = lim_rep._ip_entries["ip:198.51.100.1"]
    b_ipu_old = lim_rep._ip_user_entries[("ip:198.51.100.1", "user:alice")]
    b_usr_old = lim_rep._user_entries["user:alice"]
    assert b_ip_old.inflight == 1
    assert lim_rep._untrusted_inflight == 1

    # Add 4 more entries so shrink to max_keys=16 (cap=4) evicts the oldest (B_old)
    extra_leases = []
    for i in range(4):
        extra_leases.append(
            lim_rep.check_and_acquire(f"ip:198.51.100.{10 + i}", f"user:other_{i}")
        )
    lim_rep.update_policy(LoginRateLimitConfig(max_keys=16, global_max_concurrent=10))
    assert "ip:198.51.100.1" not in lim_rep._ip_entries
    assert ("ip:198.51.100.1", "user:alice") not in lim_rep._ip_user_entries
    assert "user:alice" not in lim_rep._user_entries

    # Release extra leases so only d_old remains inflight (1)
    for dl in extra_leases:
        lim_rep.release_inflight(dl)
    assert lim_rep._untrusted_inflight == 1

    # Re-insert replacement bucket B_new for same key
    d_new = lim_rep.check_and_acquire("ip:198.51.100.1", "user:alice")
    assert d_new.allowed is True
    b_ip_new = lim_rep._ip_entries["ip:198.51.100.1"]
    b_ipu_new = lim_rep._ip_user_entries[("ip:198.51.100.1", "user:alice")]
    b_usr_new = lim_rep._user_entries["user:alice"]
    assert b_ip_new is not b_ip_old
    assert b_ip_new.inflight == 1
    assert lim_rep._untrusted_inflight == 2

    # Release d_old -> B_new MUST stay untouched at 1, untrusted_inflight 2 -> 1!
    lim_rep.release_inflight(d_old)
    assert b_ip_old.inflight == 0
    assert b_ipu_old.inflight == 0
    assert b_usr_old.inflight == 0
    assert b_ip_new.inflight == 1
    assert b_ipu_new.inflight == 1
    assert b_usr_new.inflight == 1
    assert lim_rep._untrusted_inflight == 1

    # Release d_new -> 1 -> 0
    lim_rep.release_inflight(d_new)
    assert b_ip_new.inflight == 0
    assert lim_rep._untrusted_inflight == 0

    # 4. Toggle enabled True -> False -> True mid-flight
    d_mid = lim_rep.check_and_acquire("ip:198.51.100.2", "user:bob")
    assert lim_rep._untrusted_inflight == 1
    lim_rep.update_policy(LoginRateLimitConfig(enabled=False, max_keys=16))
    d_disabled = lim_rep.check_and_acquire("ip:198.51.100.2", "user:bob")
    assert d_disabled.allowed is True
    assert d_disabled._lease is None
    lim_rep.release_inflight(d_mid)
    assert lim_rep._untrusted_inflight == 0
    lim_rep.update_policy(LoginRateLimitConfig(enabled=True, max_keys=16))

    # 5. Policy cache flood test starting at fake clock 0.0 + hot reload across 1.0s
    srv_dir = tmp_path / "policy_cache"
    srv_dir.mkdir(mode=0o700)
    sc = ServerConfig(str(srv_dir), raise_on_error=True)
    sc.save(
        {
            "schema_version": 1,
            "min_security_version": 1,
            "require_auth": True,
            "tls": {},
            "sso": {"providers": {}},
            "login_rate_limit": {"ip_max_attempts": 1},
        }
    )
    reg_p = UserRegistry(str(srv_dir))
    reg_p.user_service.create_user("alice", "AlicePass1!")

    fake_clock = [0.0]
    with patch.object(
        reg_p, "get_server_config", wraps=reg_p.get_server_config
    ) as cfg_spy:
        svc_p = grpc_server.AuthServicer(reg_p, clock=lambda: fake_clock[0])
        assert cfg_spy.call_count == 1

        # 1st attempt fails UNAUTHENTICATED, then 200 flood rejections within < 1.0s call get_server_config 0 more times!
        with pytest.raises(_AbortRpcError):
            svc_p.login(
                connpy_pb2.LoginRequest(username="alice", password="wrong"),
                _FakeContext("ipv4:198.51.100.55:1000"),
            )
        for step in range(200):
            fake_clock[0] = 0.0 + (step * 0.004)
            with pytest.raises(_AbortRpcError) as exc_flood:
                svc_p.login(
                    connpy_pb2.LoginRequest(username="alice", password="wrong"),
                    _FakeContext("ipv4:198.51.100.55:1000"),
                )
            assert exc_flood.value.code() == grpc.StatusCode.RESOURCE_EXHAUSTED
        assert cfg_spy.call_count == 1

        # Hot reload ip_max_attempts upward & advance past 1.0s
        sc.mutate(lambda d, _s: {**d, "login_rate_limit": {"ip_max_attempts": 10}})
        fake_clock[0] = POLICY_REFRESH_INTERVAL_SECONDS + 0.01
        ok_reload = svc_p.login(
            connpy_pb2.LoginRequest(username="alice", password="AlicePass1!"),
            _FakeContext("ipv4:198.51.100.55:1000"),
        )
        assert ok_reload.token
        assert cfg_spy.call_count == 2


def test_policy_sync_invalid_env_fail_closed_and_nonblocking_concurrent_refresh(
    tmp_path, monkeypatch
):
    reg = _make_registry_with_users(tmp_path, {"alice": "AlicePass1!"})
    clock = [10.0]
    monkeypatch.setenv("CONNPY_LOGIN_RATE_LIMIT_MAX_KEYS", "bad-int")

    # Direct AuthServicer construction without serve() leaves refresh uninitialized, next login fails closed UNAVAILABLE
    svc = grpc_server.AuthServicer(reg, clock=lambda: clock[0])
    assert svc._next_policy_refresh_mono is None
    with (
        patch.object(reg.user_service, "authenticate", wraps=reg.user_service.authenticate) as sp,
        pytest.raises(_AbortRpcError) as exc_bad_env,
    ):
        svc.login(
            connpy_pb2.LoginRequest(username="alice", password="AlicePass1!"),
            _FakeContext("ipv4:198.51.100.60:5000"),
        )
    assert exc_bad_env.value.code() == grpc.StatusCode.UNAVAILABLE
    assert sp.call_count == 0

    # Fixing env recovers immediately on next call
    monkeypatch.delenv("CONNPY_LOGIN_RATE_LIMIT_MAX_KEYS", raising=False)
    ok = svc.login(
        connpy_pb2.LoginRequest(username="alice", password="AlicePass1!"),
        _FakeContext("ipv4:198.51.100.60:5000"),
    )
    assert ok.token
    assert svc._next_policy_refresh_mono == 10.0 + POLICY_REFRESH_INTERVAL_SECONDS

    # Non-blocking loser thread on 1.0s refresh tick proceeds immediately without waiting
    entered_refresh = threading.Event()
    release_refresh = threading.Event()
    orig_get_sc = reg.get_server_config

    def _slow_get_sc():
        entered_refresh.set()
        release_refresh.wait(timeout=5.0)
        return orig_get_sc()

    clock[0] = 20.0
    loser_result: list[str] = []

    with patch.object(reg, "get_server_config", side_effect=_slow_get_sc):
        t_winner = threading.Thread(
            target=lambda: svc.login(
                connpy_pb2.LoginRequest(username="alice", password="AlicePass1!"),
                _FakeContext("ipv4:198.51.100.61:5000"),
            )
        )
        t_winner.start()
        try:
            assert entered_refresh.wait(timeout=5.0)

            # Loser thread does NOT block on slow refresh lock!
            resp_loser = svc.login(
                connpy_pb2.LoginRequest(username="alice", password="AlicePass1!"),
                _FakeContext("ipv4:198.51.100.62:5000"),
            )
            loser_result.append(resp_loser.token)
        finally:
            release_refresh.set()
            t_winner.join(timeout=5.0)

    assert len(loser_result) == 1 and loser_result[0]


# ---------------------------------------------------------------------------
# 6. server.yaml / Migration / Env Fail-Closed, Startup Warnings & E2E TLS
# ---------------------------------------------------------------------------


def test_server_config_migration_config_service_and_masking(tmp_path):
    assert "login_rate_limit" in ALLOWED_SERVER_TOP_LEVEL_KEYS
    assert "login_rate_limit" in SERVER_ONLY_SETTING_KEYS
    assert "login_rate_limit" not in LEGACY_SERVER_TOP_LEVEL_KEYS

    srv_dir = tmp_path / "srv_cfg"
    srv_dir.mkdir(mode=0o700)
    sc = ServerConfig(str(srv_dir), raise_on_error=True)

    # Omitted login_rate_limit stays omitted from normalized server.yaml
    saved_default = sc.save(
        {
            "schema_version": 1,
            "min_security_version": 1,
            "require_auth": False,
            "tls": {},
            "sso": {"providers": {}},
        }
    )
    assert "login_rate_limit" not in saved_default

    # Valid section accepted and unmasked by mask_cli_display_data
    full_lrl = {
        "enabled": True,
        "window_seconds": 45.0,
        "global_max_concurrent": 3,
        "global_max_attempts": 100,
        "ip_max_attempts": 20,
        "ip_failure_threshold": 8,
        "ip_user_failure_threshold": 4,
        "username_failure_threshold": 15,
        "base_backoff_seconds": 1.5,
        "max_backoff_seconds": 120.0,
        "username_max_backoff_seconds": 25.0,
        "max_keys": 512,
    }
    assert set(full_lrl.keys()) == ALLOWED_LOGIN_RATE_LIMIT_KEYS
    saved_custom = sc.save({**saved_default, "login_rate_limit": full_lrl})
    assert saved_custom["login_rate_limit"] == full_lrl
    assert mask_cli_display_data(saved_custom)["login_rate_limit"] == full_lrl

    # Invalid sections fail closed with ServerConfigError
    for bad_section in (
        "not-a-mapping",
        ["list"],
        {"unknown_key": 1},
        {"enabled": "true"},
        {"global_max_concurrent": True},
        {"global_max_concurrent": 2.5},
        {"global_max_concurrent": 0},
        {"max_keys": 15},
        {"window_seconds": float("nan")},
        {"window_seconds": float("inf")},
        {"window_seconds": 0.5},
        {"base_backoff_seconds": 20.0, "max_backoff_seconds": 10.0},
        {"base_backoff_seconds": 400.0},
    ):
        with pytest.raises(ServerConfigError):
            validate_login_rate_limit_section(bad_section, error_cls=ServerConfigError)

    # ConfigService rejects update_setting and strips get_settings
    user_dir = tmp_path / "user_cfg"
    user_dir.mkdir(mode=0o700)
    (user_dir / "config.yaml").write_text(
        yaml.safe_dump(
            {
                "config": {"login_rate_limit": {"enabled": False}, "theme": "dark"},
                "connections": {},
                "profiles": {},
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    os.chmod(user_dir / "config.yaml", 0o600)
    ucfg = configfile(conf=str(user_dir / "config.yaml"))
    csvc = ConfigService(ucfg)
    assert "login_rate_limit" not in csvc.get_settings()
    with pytest.raises(InvalidConfigurationError):
        csvc.update_setting("login_rate_limit", {"enabled": False})

    # State B personal config.yaml login_rate_limit is ignored, flagged, stripped by migrate, restored on rollback
    mig_dir = tmp_path / "mig_srv"
    mig_dir.mkdir(mode=0o700)
    personal_bytes = yaml.safe_dump(
        {
            "config": {"login_rate_limit": {"enabled": False}, "theme": "light"},
            "connections": {},
            "profiles": {},
        },
        sort_keys=False,
    ).encode("utf-8")
    (mig_dir / "config.yaml").write_bytes(personal_bytes)
    os.chmod(mig_dir / "config.yaml", 0o600)

    extracted, present = extract_legacy_daemon_keys_from_config_dict(
        yaml.safe_load(personal_bytes.decode("utf-8"))
    )
    assert "login_rate_limit" in present
    assert "login_rate_limit" not in extracted

    with patch.object(printer, "warning") as warn_spy:
        sc_b = ServerConfig(str(mig_dir), raise_on_error=True)
    assert sc_b.state == "B"
    assert any("State B fallback" in str(c) for c in warn_spy.call_args_list)
    assert resolve_login_rate_limit_config(server_config=sc_b).enabled is True
    with pytest.raises(InvalidConfigurationError, match="login_rate_limit"):
        sc_b.bootstrap_if_virgin()

    class _CrashAfterJournal(RuntimeError):
        pass

    # Crash during migrate right after config commit -> rollback restores exact personal_bytes
    def _fault_on_config_commit(stage: str) -> None:
        if stage == "after_config_commit":
            raise _CrashAfterJournal()

    with pytest.raises(_CrashAfterJournal):
        sc_b.migrate(
            has_mode_b_at_root=False,
            registry_fp=None,
            _fault_hook=_fault_on_config_commit,
        )
    mid_personal = yaml.safe_load((mig_dir / "config.yaml").read_text(encoding="utf-8"))
    assert "login_rate_limit" not in mid_personal["config"]
    sc_b.rollback_migration()
    assert (mig_dir / "config.yaml").read_bytes() == personal_bytes

    # Clean migrate strips login_rate_limit from personal config.yaml and does NOT copy into server.yaml
    res_mig = sc_b.migrate(has_mode_b_at_root=False, registry_fp=None)
    assert res_mig["status"] == "migrated"
    post_personal = yaml.safe_load((mig_dir / "config.yaml").read_text(encoding="utf-8"))
    assert "login_rate_limit" not in post_personal["config"]
    assert "login_rate_limit" not in ServerConfig(str(mig_dir), raise_on_error=True).config

    # State A warns explicitly if residual login_rate_limit reappears in personal config.yaml
    (mig_dir / "config.yaml").write_bytes(personal_bytes)
    os.chmod(mig_dir / "config.yaml", 0o600)
    with patch.object(printer, "warning") as warn_res:
        sc_a_res = ServerConfig(str(mig_dir), raise_on_error=True)
    assert sc_a_res.state == "A"
    assert any("login_rate_limit" in str(c) for c in warn_res.call_args_list)

    test_strip_dict = {"login_rate_limit": {"enabled": False}, "theme": "dark"}
    assert strip_legacy_daemon_keys_in_place(test_strip_dict) is True
    assert test_strip_dict == {"theme": "dark"}


@pytest.mark.parametrize(
    ("env_key", "env_val"),
    [
        ("CONNPY_LOGIN_RATE_LIMIT_ENABLED", "   "),
        ("CONNPY_LOGIN_RATE_LIMIT_ENABLED", "maybe"),
        ("CONNPY_LOGIN_RATE_LIMIT_GLOBAL_MAX_CONCURRENT", "4.0"),
        ("CONNPY_LOGIN_RATE_LIMIT_GLOBAL_MAX_CONCURRENT", "0"),
        ("CONNPY_LOGIN_RATE_LIMIT_GLOBAL_MAX_CONCURRENT", "1_0"),
        ("CONNPY_LOGIN_RATE_LIMIT_WINDOW_SECONDS", "nan"),
        ("CONNPY_LOGIN_RATE_LIMIT_WINDOW_SECONDS", "inf"),
        ("CONNPY_LOGIN_RATE_LIMIT_WINDOW_SECONDS", "0.5"),
        ("CONNPY_LOGIN_RATE_LIMIT_MAX_KEYS", "15"),
        ("CONNPY_LOGIN_RATE_LIMIT_BASE_BACKOFF_SECONDS", "400"),
    ],
)
def test_env_validation_fail_closed_at_serve_startup(
    tmp_path, monkeypatch, env_key: str, env_val: str
):
    srv_dir = tmp_path / "env_fail"
    srv_dir.mkdir(mode=0o700)
    cfg = configfile(conf=str(srv_dir / "config.yaml"))
    monkeypatch.setenv(env_key, env_val)
    with (
        patch("connpy.grpc_layer.server.grpc.server") as srv_mock,
        pytest.raises(InvalidConfigurationError),
    ):
        grpc_server.serve(cfg, port=0, bind_host="127.0.0.1")
    srv_mock.assert_not_called()


def test_env_empty_means_unset_and_startup_warnings_and_e2e_tls_cli_and_log_throttle(
    tmp_path, monkeypatch
):
    # Empty "" env var means unset -> defaults apply
    monkeypatch.setenv("CONNPY_LOGIN_RATE_LIMIT_ENABLED", "")
    assert parse_login_rate_limit_env() == {}

    # 1. Startup warning when disabled on [::], no disabled warning on 127.0.0.1
    srv_warn_dir = tmp_path / "warn_srv"
    srv_warn_dir.mkdir(mode=0o700)
    sc_w = ServerConfig(str(srv_warn_dir), raise_on_error=True)
    sc_w.save(
        {
            "schema_version": 1,
            "min_security_version": 1,
            "require_auth": True,
            "tls": {},
            "sso": {"providers": {}},
            "login_rate_limit": {"enabled": False},
        }
    )
    cfg_w = configfile(conf=str(srv_warn_dir / "config.yaml"))
    with patch.object(printer, "warning") as warn_disabled:
        s1 = grpc_server.serve(cfg_w, port=0, bind_host="[::]")
        s1.stop(0)
    assert any("disabled on a non-loopback bind" in str(c) for c in warn_disabled.call_args_list)

    with patch.object(printer, "warning") as warn_loop:
        s2 = grpc_server.serve(cfg_w, port=0, bind_host="127.0.0.1")
        s2.stop(0)
    assert not any("disabled on a non-loopback bind" in str(c) for c in warn_loop.call_args_list)

    # 2. Startup warning when global_max_concurrent + TRUSTED_CONCURRENT_RESERVE >= SERVER_GRPC_MAX_WORKERS
    sc_w.mutate(
        lambda d, _s: {
            **d,
            "login_rate_limit": {"enabled": True, "global_max_concurrent": 30},
        }
    )
    with patch.object(printer, "warning") as warn_pool:
        s3 = grpc_server.serve(cfg_w, port=0, bind_host="127.0.0.1")
        s3.stop(0)
    assert any("SERVER_GRPC_MAX_WORKERS" in str(c) for c in warn_pool.call_args_list)

    # 3. E2E real TLS serve(cfg, port=0, bind_host="[::]") + AuthStub + LoginHandler.login
    e2e_dir = tmp_path / "e2e_srv"
    e2e_dir.mkdir(mode=0o700)
    UserService(str(e2e_dir)).create_user("alice", "GoodPass123!")
    e2e_cfg = configfile(conf=str(e2e_dir / "config.yaml"))
    monkeypatch.setenv("CONNPY_LOGIN_RATE_LIMIT_IP_USER_FAILURE_THRESHOLD", "2")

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

    with patch("connpy.grpc_layer.server.grpc.server", side_effect=_cap_srv):
        e2e_srv = grpc_server.serve(e2e_cfg, port=0, bind_host="[::]")

    try:
        port = bound_ports[0]
        ca_crt = str(e2e_dir / "certs" / "ca.crt")
        cli_dir = tmp_path / "e2e_cli"
        cli_dir.mkdir(mode=0o700)
        cli_cfg_file = cli_dir / "config.yaml"
        cli_cfg_file.write_text(
            yaml.safe_dump(
                {
                    "config": {
                        "service_mode": "remote",
                        "remote_host": f"grpcs://127.0.0.1:{port}",
                        "tls": {"ca_cert": ca_crt},
                    },
                    "connections": {},
                    "profiles": {},
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        os.chmod(cli_cfg_file, 0o600)
        cli_cfg = configfile(conf=str(cli_cfg_file))

        chan, raw_chan, _ = tls.build_client_channel(
            f"grpcs://127.0.0.1:{port}", config=cli_cfg
        )
        try:
            stub = AuthStub(chan, remote_host=f"grpcs://127.0.0.1:{port}")
            for _ in range(2):
                with pytest.raises(ConnpyError) as exc_bad:
                    stub.login("alice", "WrongPass!")
                assert exc_bad.value.grpc_code == grpc.StatusCode.UNAUTHENTICATED

            with pytest.raises(ConnpyError) as exc_rl:
                stub.login("alice", "WrongPass!")
            assert exc_rl.value.grpc_code == grpc.StatusCode.RESOURCE_EXHAUSTED
            assert "Too many login attempts; please retry in " in str(exc_rl.value)

            # Also verify retry-after trailing metadata on raw gRPC call
            raw_auth = connpy_pb2_grpc.AuthServiceStub(chan)
            with pytest.raises(grpc.RpcError) as raw_exc:
                raw_auth.login(connpy_pb2.LoginRequest(username="alice", password="WrongPass!"))
            assert raw_exc.value.code() == grpc.StatusCode.RESOURCE_EXHAUSTED
            trailing = dict(raw_exc.value.trailing_metadata())
            assert int(trailing["retry-after"]) >= 1
        finally:
            raw_chan.close()

        # LoginHandler.login on rate-limited server exits 1, writes 0 tokens, closes channel
        cli_app = SimpleNamespace(
            config=cli_cfg,
            services=SimpleNamespace(mode="remote", remote_host=f"grpcs://127.0.0.1:{port}", auth=None),
        )
        login_args = SimpleNamespace(
            action="login",
            username="alice",
            status=False,
            with_token=False,
            create_token=None,
            list_tokens=False,
            revoke_token=None,
            save_token=False,
            print_token=False,
            permanent=False,
            expires_days=None,
            allow_file_store=True,
            allow_insecure_legacy=False,
        )
        recorded_err: list[str] = []
        with (
            patch("getpass.getpass", return_value="WrongPass!"),
            patch.object(printer, "error", side_effect=lambda m: recorded_err.append(str(m))),
            pytest.raises(SystemExit) as sys_ex,
        ):
            LoginHandler(cli_app).login(login_args)
        assert sys_ex.value.code == 1
        assert any(
            "Login failed: Too many login attempts; please retry in " in m
            for m in recorded_err
        )
        assert not (cli_dir / ".token").exists()
    finally:
        e2e_srv.stop(0)

    # 4. 10.0s throttled sanitized printer.warning
    monkeypatch.delenv("CONNPY_LOGIN_RATE_LIMIT_IP_USER_FAILURE_THRESHOLD", raising=False)
    reg_log = _make_registry_with_users(tmp_path / "log_t", {"alice": "Pass123!"})
    clock_log = [50.0]
    lim_log = LoginRateLimiter(
        LoginRateLimitConfig(ip_max_attempts=1), clock=lambda: clock_log[0]
    )
    svc_log = grpc_server.AuthServicer(reg_log, rate_limiter=lim_log, clock=lambda: clock_log[0])

    # Consume 1 allowed attempt
    with pytest.raises(_AbortRpcError):
        svc_log.login(
            connpy_pb2.LoginRequest(username="alice", password="wrong"),
            _FakeContext("ipv4:198.51.100.77:5000"),
        )

    warnings_emitted: list[str] = []
    secret_pw = "SuperSecretPw99!"
    malicious_user = f"\x1b[31m{secret_pw}_" + ("Z" * 100)

    with patch.object(printer, "warning", side_effect=lambda m: warnings_emitted.append(str(m))):
        for step in range(10):
            clock_log[0] = 50.0 + step * 0.5
            with pytest.raises(_AbortRpcError):
                svc_log.login(
                    connpy_pb2.LoginRequest(username=malicious_user, password=secret_pw),
                    _FakeContext("ipv4:198.51.100.77:5000"),
                )
        assert len(warnings_emitted) == 1
        assert secret_pw not in warnings_emitted[0]
        assert "\x1b" not in warnings_emitted[0]
        assert "Z" * 80 not in warnings_emitted[0]

        clock_log[0] += LOG_THROTTLE_SECONDS
        with pytest.raises(_AbortRpcError):
            svc_log.login(
                connpy_pb2.LoginRequest(username=malicious_user, password=secret_pw),
                _FakeContext("ipv4:198.51.100.77:5000"),
            )
        assert len(warnings_emitted) == 2
