"""Tests for SPEC-15: PAT and CONNPY_TOKEN support in ``connpy login -s``."""

from __future__ import annotations

import base64
import builtins
import datetime
import json
from concurrent import futures
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import grpc
import pytest
from google.protobuf.empty_pb2 import Empty

from connpy import printer
from connpy.auth_token_store import TokenStore
from connpy.cli.login_handler import LoginHandler
from connpy.configfile import configfile
from connpy.grpc_layer import connpy_pb2_grpc
from connpy.grpc_layer.server import AuthInterceptor, AuthServicer
from connpy.grpc_layer.stubs import AuthStub
from connpy.grpc_layer.user_registry import UserRegistry
from connpy.services.exceptions import ConnpyError
from connpy.services.provider import ServiceProvider

_UTC = datetime.timezone.utc  # noqa: UP017
SAMPLE_PAT = "cnp_pat_" + "a1b2c3d4" * 8
SAMPLE_PAT_PREFIX = SAMPLE_PAT[:16]
SAFE_PAT_PREFIX = f"{SAMPLE_PAT_PREFIX}..."
ALT_PAT = "cnp_pat_" + "deadbeef" * 8


def _make_jwt(payload: object) -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return f"{header}.{body}.signature"


def _make_app(tmp_path, *, mode="local", remote_host=None, auth_stub=None):
    config_dir = tmp_path / ".config" / "conn"
    config_dir.mkdir(parents=True, exist_ok=True)
    config_dir.chmod(0o700)
    cfg = {"remote_host": remote_host} if remote_host is not None else {}
    app = SimpleNamespace(
        config=SimpleNamespace(defaultdir=str(config_dir), config=cfg),
        services=SimpleNamespace(mode=mode, remote_host=remote_host, auth=auth_stub),
    )
    return app, config_dir


def _write_token_file(config_dir, content):
    TokenStore.clear_ram_cache()
    token_file = config_dir / ".token"
    if isinstance(content, bytes):
        token_file.write_bytes(content)
    else:
        token_file.write_text(content)
    token_file.chmod(0o600)
    return token_file


class _DummyRpcError(grpc.RpcError):
    def __init__(self, code=None, details=None, text="dummy rpc error"):
        super().__init__()
        self._code = code
        self._details = details
        self._text = text

    def code(self):
        return self._code

    def details(self):
        return self._details

    def __str__(self):
        return self._text


@pytest.fixture
def recorded_printer(monkeypatch):
    events: list[tuple[str, str]] = []
    monkeypatch.setattr(printer, "info", lambda msg: events.append(("info", str(msg))))
    monkeypatch.setattr(printer, "success", lambda msg: events.append(("success", str(msg))))
    monkeypatch.setattr(printer, "warning", lambda msg: events.append(("warning", str(msg))))
    monkeypatch.setattr(printer, "error", lambda msg: events.append(("error", str(msg))))
    monkeypatch.setattr(printer, "data", lambda title, msg: events.append(("data", f"{title}: {msg}")))
    return events


@pytest.fixture(autouse=True)
def clean_connpy_token(monkeypatch):
    monkeypatch.delenv("CONNPY_TOKEN", raising=False)
    TokenStore.clear_ram_cache()
    yield
    TokenStore.clear_ram_cache()


def _all_text(events: list[tuple[str, str]]) -> str:
    return "\n".join(msg for _, msg in events)


class TestPATOnlineVerification:
    def test_permanent_pat_verified_via_reused_stub(self, tmp_path, recorded_printer):
        auth_stub = MagicMock()
        auth_stub.list_api_tokens.return_value = [
            {
                "token_id": "tok_abc123",
                "name": "ci-deploy",
                "token_prefix": SAMPLE_PAT_PREFIX,
                "created_at": "2026-01-01T00:00:00+00:00",
                "last_used_at": "",
                "expires_at": "",
            }
        ]
        app, config_dir = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=auth_stub
        )
        token_file = _write_token_file(config_dir, SAMPLE_PAT)

        LoginHandler(app).show_status()

        auth_stub.list_api_tokens.assert_called_once_with(timeout=5.0)
        assert ("success", "Authenticated via Personal Access Token 'ci-deploy' (tok_abc123)") in recorded_printer
        assert ("info", f"Token prefix: {SAFE_PAT_PREFIX}") in recorded_printer
        assert ("info", f"Source: {token_file}") in recorded_printer
        assert ("info", "Expires: Never (permanent)") in recorded_printer
        assert SAMPLE_PAT not in _all_text(recorded_printer)

    def test_expiring_pat_future_plus00(self, tmp_path, recorded_printer):
        future = datetime.datetime.now(_UTC) + datetime.timedelta(
            days=2, hours=3, minutes=15, seconds=30
        )
        auth_stub = MagicMock()
        auth_stub.list_api_tokens.return_value = [
            {
                "token_id": "tok_exp1",
                "name": "expiring",
                "token_prefix": SAMPLE_PAT_PREFIX,
                "expires_at": future.isoformat(),
            }
        ]
        app, config_dir = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=auth_stub
        )
        _write_token_file(config_dir, SAMPLE_PAT)

        LoginHandler(app).show_status()

        expected_utc = future.astimezone(_UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        assert ("info", f"Expires at: {expected_utc}") in recorded_printer
        remaining_msgs = [m for lvl, m in recorded_printer if lvl == "info" and m.startswith("Time remaining: ")]
        assert len(remaining_msgs) == 1
        assert "2d 3h " in remaining_msgs[0]

    def test_expiring_pat_z_suffix_and_fractional_seconds(self, tmp_path, recorded_printer):
        future = datetime.datetime.now(_UTC) + datetime.timedelta(
            hours=5, minutes=20, seconds=45
        )
        expected_utc = future.astimezone(_UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        for suffix in ("Z", "z"):
            recorded_printer.clear()
            iso_z = future.strftime(f"%Y-%m-%dT%H:%M:%S.654321{suffix}")
            auth_stub = MagicMock()
            auth_stub.list_api_tokens.return_value = [
                {
                    "token_id": "tok_z",
                    "name": "z-token",
                    "token_prefix": SAMPLE_PAT_PREFIX,
                    "expires_at": iso_z,
                }
            ]
            app, config_dir = _make_app(
                tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=auth_stub
            )
            _write_token_file(config_dir, SAMPLE_PAT)

            LoginHandler(app).show_status()

            assert ("info", f"Expires at: {expected_utc}") in recorded_printer
            remaining_msgs = [
                m for lvl, m in recorded_printer if lvl == "info" and m.startswith("Time remaining: ")
            ]
            assert len(remaining_msgs) == 1
            assert remaining_msgs[0].startswith("Time remaining: 5h ")

    def test_expiring_pat_clock_skew_past(self, tmp_path, recorded_printer):
        past = datetime.datetime.now(_UTC) - datetime.timedelta(minutes=5)
        auth_stub = MagicMock()
        auth_stub.list_api_tokens.return_value = [
            {
                "token_id": "tok_past",
                "name": "skew-token",
                "token_prefix": SAMPLE_PAT_PREFIX,
                "expires_at": past.isoformat(),
            }
        ]
        app, config_dir = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=auth_stub
        )
        _write_token_file(config_dir, SAMPLE_PAT)

        LoginHandler(app).show_status()

        assert ("warning", "Time remaining: expired (clock skew or pending expiry)") in recorded_printer
        expected_utc = past.astimezone(_UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        assert ("info", f"Expires at: {expected_utc}") in recorded_printer
        assert "-1h" not in _all_text(recorded_printer)

    @pytest.mark.parametrize(
        "extreme_iso",
        ["9999-12-31T23:59:59-05:00", "0001-01-01T00:00:00+05:00"],
    )
    def test_expiring_pat_extreme_offset_overflow_fallback(
        self, tmp_path, recorded_printer, extreme_iso
    ):
        auth_stub = MagicMock()
        auth_stub.list_api_tokens.return_value = [
            {
                "token_id": "tok_ext",
                "name": "extreme",
                "token_prefix": SAMPLE_PAT_PREFIX,
                "expires_at": extreme_iso,
            }
        ]
        app, config_dir = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=auth_stub
        )
        _write_token_file(config_dir, SAMPLE_PAT)

        LoginHandler(app).show_status()

        assert ("info", f"Expires at: {extreme_iso}") in recorded_printer
        assert not any("Time remaining:" in msg for _, msg in recorded_printer)

    def test_expiring_pat_non_iso_fallback(self, tmp_path, recorded_printer):
        auth_stub = MagicMock()
        auth_stub.list_api_tokens.return_value = [
            {
                "token_id": f"tok_{SAMPLE_PAT[:36]}\x1b[31m",
                "name": f"custom-{SAMPLE_PAT}\x1b[31m",
                "token_prefix": SAMPLE_PAT_PREFIX,
                "expires_at": f"end-of-quarter-{SAMPLE_PAT[:36]}\x1b[31m",
            }
        ]
        app, config_dir = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=auth_stub
        )
        _write_token_file(config_dir, SAMPLE_PAT)

        LoginHandler(app).show_status()

        output = _all_text(recorded_printer)
        assert SAMPLE_PAT not in output
        assert SAMPLE_PAT[:36] not in output
        assert "\x1b" not in output
        assert (
            "success",
            f"Authenticated via Personal Access Token 'custom-{SAFE_PAT_PREFIX}' (tok_{SAFE_PAT_PREFIX})",
        ) in recorded_printer
        assert ("info", f"Expires at: end-of-quarter-{SAFE_PAT_PREFIX}") in recorded_printer

    def test_prefix_collision_and_zero_matches_show_generic_verified(self, tmp_path, recorded_printer):
        for returned_tokens in (
            [],
            [
                {"token_id": "tok_1", "name": "one", "token_prefix": SAMPLE_PAT_PREFIX},
                {"token_id": "tok_2", "name": "two", "token_prefix": SAMPLE_PAT_PREFIX},
            ],
        ):
            recorded_printer.clear()
            auth_stub = MagicMock()
            auth_stub.list_api_tokens.return_value = returned_tokens
            app, config_dir = _make_app(
                tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=auth_stub
            )
            _write_token_file(config_dir, SAMPLE_PAT)

            LoginHandler(app).show_status()

            assert ("success", "Authenticated via Personal Access Token (PAT) (verified with server).") in recorded_printer
            assert ("info", f"Token prefix: {SAFE_PAT_PREFIX}") in recorded_printer
            assert "one" not in _all_text(recorded_printer)
            assert "two" not in _all_text(recorded_printer)


class TestConnpyTokenPrecedenceAndNormalization:
    def test_env_token_overrides_dot_token_everywhere(self, tmp_path, monkeypatch, recorded_printer):
        app, config_dir = _make_app(tmp_path, mode="local", remote_host="localhost:50051")
        jwt_tok = _make_jwt({"sub": "file-user"})
        _write_token_file(config_dir, jwt_tok)
        monkeypatch.setenv("CONNPY_TOKEN", f"  {SAMPLE_PAT} \n")

        handler = LoginHandler(app)
        handler.show_status()

        assert ("info", f"Token prefix: {SAFE_PAT_PREFIX}") in recorded_printer
        assert ("info", "Source: CONNPY_TOKEN env var") in recorded_printer
        assert "file-user" not in _all_text(recorded_printer)

        # Verify _get_auth_service uses stripped CONNPY_TOKEN
        captured_providers = []
        mock_channel = MagicMock()

        def fake_plugin(provider):
            captured_providers.append(provider)
            return MagicMock()

        with patch("grpc.secure_channel", return_value=mock_channel), \
             patch("grpc.metadata_call_credentials", return_value=MagicMock()), \
             patch("grpc.composite_channel_credentials", return_value=MagicMock()), \
             patch("connpy.grpc_layer.tls._BearerMetadataPlugin", side_effect=fake_plugin), \
             patch("connpy.grpc_layer.stubs.AuthStub", return_value=MagicMock()):
            handler._get_auth_service()

        assert len(captured_providers) == 1
        assert captured_providers[0]() == SAMPLE_PAT

        # Verify ServiceProvider._init_remote() uses stripped CONNPY_TOKEN
        sp_providers = []

        def sp_interceptor(*, token_provider=None, **_kwargs):
            sp_providers.append(token_provider)
            return MagicMock()

        with patch("grpc.secure_channel", return_value=MagicMock()), \
             patch("grpc.intercept_channel", return_value=MagicMock()), \
             patch("connpy.grpc_layer.tls._UnauthCacheInvalidationInterceptor", side_effect=sp_interceptor):
            ServiceProvider(app.config, mode="remote", remote_host="localhost:50051")

        assert len(sp_providers) == 1
        assert sp_providers[0]() == SAMPLE_PAT

    def test_whitespace_only_env_falls_back_to_dot_token_and_empty_returns_none(
        self, tmp_path, monkeypatch, recorded_printer
    ):
        app, config_dir = _make_app(tmp_path, mode="local", remote_host="localhost:50051")
        token_file = _write_token_file(config_dir, f"  {ALT_PAT}  \n")
        monkeypatch.setenv("CONNPY_TOKEN", "   \t\n  ")

        handler = LoginHandler(app)
        token, source = handler._resolve_local_token()
        assert token == ALT_PAT
        assert source == str(token_file)

        sp_providers = []
        with patch("grpc.secure_channel", return_value=MagicMock()), \
             patch("grpc.intercept_channel", return_value=MagicMock()), \
             patch(
                 "connpy.grpc_layer.tls._UnauthCacheInvalidationInterceptor",
                 side_effect=lambda *, token_provider=None, **_kw: sp_providers.append(token_provider) or MagicMock(),
             ):
            ServiceProvider(app.config, mode="remote", remote_host="localhost:50051")

        assert sp_providers[0]() == ALT_PAT

        # Empty/whitespace .token must resolve to None on both paths
        _write_token_file(config_dir, "   \n\t ")
        TokenStore.clear_ram_cache()
        assert handler._resolve_local_token() == (None, None)
        assert sp_providers[0]() is None

    def test_login_and_logout_emit_connpy_token_notices(self, tmp_path, monkeypatch, recorded_printer):
        auth_stub = MagicMock()
        auth_stub.login.return_value = {"token": _make_jwt({"sub": "alice"})}
        app, config_dir = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=auth_stub
        )
        handler = LoginHandler(app)
        args_login = SimpleNamespace(
            username="alice",
            status=False,
            create_token=None,
            list_tokens=False,
            revoke_token=None,
            allow_file_store=True,
            print_token=False,
            permanent=False,
            expires_days=None,
            with_token=False,
        )

        with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=None):
            monkeypatch.setenv("CONNPY_TOKEN", SAMPLE_PAT)
            with patch("getpass.getpass", return_value="pw"):
                handler.login(args_login)

            assert (
                "warning",
                "Note: CONNPY_TOKEN environment variable is set and takes precedence over ~/.config/conn/.token.",
            ) in recorded_printer
            assert (config_dir / ".token").exists()

            recorded_printer.clear()
            handler.logout(SimpleNamespace())
            assert (
                "info",
                "Note: CONNPY_TOKEN environment variable is still set and will continue to authenticate remote requests until unset.",
            ) in recorded_printer
            assert not (config_dir / ".token").exists()

            # Also emits notice on logout when .token already absent
            recorded_printer.clear()
            handler.logout(SimpleNamespace())
            assert ("info", "No active session found (already logged out).") in recorded_printer
            assert (
                "info",
                "Note: CONNPY_TOKEN environment variable is still set and will continue to authenticate remote requests until unset.",
            ) in recorded_printer

            # Whitespace-only CONNPY_TOKEN should not emit notices
            recorded_printer.clear()
            monkeypatch.setenv("CONNPY_TOKEN", "   ")
            with patch("getpass.getpass", return_value="pw"):
                handler.login(args_login)
            handler.logout(SimpleNamespace())
            assert not any("CONNPY_TOKEN" in msg for _, msg in recorded_printer)

            # login() closes temporary channel on success and on ConnpyError
            app.services.auth = None
            temp_login_chan = MagicMock()
            with (
                patch("getpass.getpass", return_value="pw"),
                patch("grpc.secure_channel", return_value=temp_login_chan),
                patch("connpy.grpc_layer.stubs.AuthStub", return_value=auth_stub),
            ):
                handler.login(args_login)
            temp_login_chan.close.assert_called_once()

            err_login_chan = MagicMock()
            err_auth_stub = MagicMock()
            err_auth_stub.login.side_effect = ConnpyError("bad creds")
            with (
                patch("getpass.getpass", return_value="pw"),
                patch("grpc.secure_channel", return_value=err_login_chan),
                patch("connpy.grpc_layer.stubs.AuthStub", return_value=err_auth_stub),
                pytest.raises(SystemExit) as exc_info,
            ):
                handler.login(args_login)
            assert exc_info.value.code == 1
            err_login_chan.close.assert_called_once()


class TestLocalModeAndNoRemoteIsolation:
    def test_local_mode_never_calls_auth_stub_or_opens_channel(self, tmp_path, recorded_printer):
        fake_auth = MagicMock()
        fake_auth.list_api_tokens.side_effect = AssertionError("must not call remote in local mode")
        app, config_dir = _make_app(
            tmp_path, mode="local", remote_host="127.0.0.1:50051", auth_stub=fake_auth
        )
        token_file = _write_token_file(config_dir, SAMPLE_PAT)

        imported_modules: list[str] = []
        real_import = builtins.__import__

        def tracking_import(name, globals=None, locals=None, fromlist=(), level=0):
            if "grpc" in name or "stubs" in name:
                imported_modules.append(name)
            return real_import(name, globals, locals, fromlist, level)

        with patch("builtins.__import__", side_effect=tracking_import):
            LoginHandler(app).show_status()

        assert imported_modules == []
        fake_auth.list_api_tokens.assert_not_called()
        assert (
            "success",
            "Personal Access Token (PAT) configured locally (service-mode is 'local'; remote verification skipped).",
        ) in recorded_printer
        assert ("info", f"Token prefix: {SAFE_PAT_PREFIX}") in recorded_printer
        assert ("info", f"Source: {token_file}") in recorded_printer

    def test_remote_mode_without_host_or_auth_reports_no_remote(self, tmp_path, recorded_printer):
        app, config_dir = _make_app(tmp_path, mode="remote", remote_host=None, auth_stub=None)
        _write_token_file(config_dir, SAMPLE_PAT)

        with patch("grpc.secure_channel", side_effect=AssertionError("must not open grpc channel")):
            LoginHandler(app).show_status()

        assert (
            "success",
            "Personal Access Token (PAT) configured locally (no remote host configured to verify).",
        ) in recorded_printer
        assert ("info", f"Token prefix: {SAFE_PAT_PREFIX}") in recorded_printer


class TestErrorClassificationAndChannelLifecycle:
    @pytest.mark.parametrize(
        "exc",
        [
            ConnpyError("bad"),
            ConnpyError("Invalid or expired token"),
            ConnpyError("Authorization token is missing"),
            ConnpyError("Authentication required"),
        ],
    )
    def test_unauthenticated_classification(self, tmp_path, recorded_printer, exc):
        if str(exc) == "bad":
            exc.grpc_code = grpc.StatusCode.UNAUTHENTICATED
        auth_stub = MagicMock()
        auth_stub.list_api_tokens.side_effect = exc
        app, config_dir = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=auth_stub
        )
        _write_token_file(config_dir, SAMPLE_PAT)

        LoginHandler(app).show_status()

        assert ("error", "Personal Access Token (PAT) is invalid, revoked, or expired.") in recorded_printer
        assert ("info", f"Token prefix: {SAFE_PAT_PREFIX}") in recorded_printer

    def test_permission_denied_classification(self, tmp_path, recorded_printer):
        err = ConnpyError("Access denied")
        err.grpc_code = grpc.StatusCode.PERMISSION_DENIED
        auth_stub = MagicMock()
        auth_stub.list_api_tokens.side_effect = err
        app, config_dir = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=auth_stub
        )
        _write_token_file(config_dir, SAMPLE_PAT)

        LoginHandler(app).show_status()

        assert (
            "warning",
            "Personal Access Token (PAT) is configured, but the server denied permission to verify token metadata.",
        ) in recorded_printer
        assert ("warning", "Server response: Access denied") in recorded_printer
        assert "offline" not in _all_text(recorded_printer).lower()

    @pytest.mark.parametrize(
        "code,msg",
        [
            (grpc.StatusCode.UNAVAILABLE, "Failed to connect to remote host at localhost:50051 (Connection refused)"),
            (grpc.StatusCode.DEADLINE_EXCEEDED, "Request to localhost:50051 timed out"),
            (None, "Failed to connect to remote host at localhost:50051 (Connection refused)"),
        ],
    )
    def test_unavailable_and_temp_channel_timeout_cleanup(
        self, tmp_path, recorded_printer, code, msg
    ):
        err = ConnpyError(msg)
        if code is not None:
            err.grpc_code = code

        mock_channel = MagicMock()
        mock_auth_stub = MagicMock()
        mock_auth_stub.list_api_tokens.side_effect = err
        app, config_dir = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=None
        )
        _write_token_file(config_dir, SAMPLE_PAT)

        with patch("grpc.secure_channel", return_value=mock_channel), \
             patch("connpy.grpc_layer.stubs.AuthStub", return_value=mock_auth_stub):
            LoginHandler(app).show_status()

        mock_auth_stub.list_api_tokens.assert_called_once_with(timeout=5.0)
        mock_channel.close.assert_called_once()
        assert (
            "success",
            "Personal Access Token (PAT) configured locally (offline — could not verify with remote server).",
        ) in recorded_printer
        assert ("warning", f"Remote verification skipped: {msg}") in recorded_printer

    @pytest.mark.parametrize("code", [grpc.StatusCode.INTERNAL, grpc.StatusCode.UNKNOWN])
    def test_server_error_not_labeled_offline(self, tmp_path, recorded_printer, code):
        err = ConnpyError("Internal server error")
        err.grpc_code = code
        auth_stub = MagicMock()
        auth_stub.list_api_tokens.side_effect = err
        app, config_dir = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=auth_stub
        )
        _write_token_file(config_dir, SAMPLE_PAT)

        LoginHandler(app).show_status()

        assert (
            "warning",
            "Personal Access Token (PAT) is configured locally, but remote verification returned a server error.",
        ) in recorded_printer
        assert ("warning", "Server error: Internal server error") in recorded_printer
        assert "offline" not in _all_text(recorded_printer).lower()

    def test_legacy_stub_without_timeout_fallback_vs_unrelated_typeerror(
        self, tmp_path, recorded_printer
    ):
        class LegacyStub:
            def list_api_tokens(self):
                return []

        app, config_dir = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=LegacyStub()
        )
        _write_token_file(config_dir, SAMPLE_PAT)
        LoginHandler(app).show_status()
        assert (
            "success",
            "Authenticated via Personal Access Token (PAT) (verified with server).",
        ) in recorded_printer

        # Unrelated TypeError inside list_api_tokens(timeout=...) must NOT be retried or masked
        recorded_printer.clear()

        class BrokenStub:
            calls = 0

            def list_api_tokens(self, timeout=None):
                self.calls += 1
                raise TypeError("cannot unpack non-iterable NoneType object")

        broken = BrokenStub()
        app.services.auth = broken
        LoginHandler(app).show_status()
        assert broken.calls == 1
        assert (
            "warning",
            "Personal Access Token (PAT) is configured locally, but remote verification returned a server error.",
        ) in recorded_printer

    def test_handle_errors_none_details_and_auth_stub_timeout(self):
        auth_stub = AuthStub(MagicMock(), remote_host="localhost:50051")
        auth_stub.stub = MagicMock()

        # 1. details() returning None does not raise TypeError and preserves grpc_code
        auth_stub.stub.list_api_tokens.side_effect = _DummyRpcError(
            code=grpc.StatusCode.INTERNAL, details=None, text="boom-text"
        )
        with pytest.raises(ConnpyError) as exc_info:
            auth_stub.list_api_tokens(timeout=5.0)
        assert "boom-text" in str(exc_info.value)
        assert exc_info.value.grpc_code == grpc.StatusCode.INTERNAL

        # 2. timeout=None keeps legacy call signature Empty() without timeout kwarg
        resp = MagicMock()
        resp.tokens = []
        auth_stub.stub.list_api_tokens.side_effect = None
        auth_stub.stub.list_api_tokens.return_value = resp
        assert auth_stub.list_api_tokens() == []
        auth_stub.stub.list_api_tokens.assert_called_with(Empty())

        # 3. timeout=5.0 passes timeout=5.0
        assert auth_stub.list_api_tokens(timeout=5.0) == []
        auth_stub.stub.list_api_tokens.assert_called_with(Empty(), timeout=5.0)

        # 4. Broken custom RpcError whose details() and code() raise does not escape
        class _RaisingRpcError(grpc.RpcError):
            def code(self):
                raise RuntimeError("code broken")

            def details(self):
                raise RuntimeError("details broken")

            def __str__(self):
                return "fallback-raising-rpc"

        auth_stub.stub.list_api_tokens.side_effect = _RaisingRpcError()
        with pytest.raises(ConnpyError) as exc_info:
            auth_stub.list_api_tokens(timeout=5.0)
        assert "fallback-raising-rpc" in str(exc_info.value)
        assert exc_info.value.grpc_code is None

    def test_classify_pat_error_broken_exc_methods_never_escape(self, tmp_path, recorded_printer):
        class _RaisingCustomExc(Exception):
            def code(self):
                raise RuntimeError("code broken")

            def details(self):
                raise RuntimeError("details broken")

            def __str__(self):
                return "custom-broken-exc"

        auth_stub = MagicMock()
        auth_stub.list_api_tokens.side_effect = _RaisingCustomExc()
        app, config_dir = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=auth_stub
        )
        _write_token_file(config_dir, SAMPLE_PAT)

        LoginHandler(app).show_status()

        assert (
            "warning",
            "Personal Access Token (PAT) is configured locally, but remote verification returned a server error.",
        ) in recorded_printer
        assert ("warning", "Server error: custom-broken-exc") in recorded_printer


class TestSecurityAndFormatCounterexamples:
    @pytest.mark.parametrize(
        "bad_token",
        [
            "cnp_pat_",
            "cnp_pat_12345678",
            "cnp_pat_" + "a" * 63,
            "cnp_pat_" + "a" * 65,
            "cnp_pat_" + "A" * 64,
            "cnp_pat_" + "a" * 30 + " " + "b" * 33,
            "cnp_pat_" + "a" * 32 + "\n" + "b" * 31,
            "cnp_pat_deadbeef\ninjected",
        ],
    )
    def test_rejects_malformed_pats_without_network_or_leak(
        self, tmp_path, recorded_printer, bad_token
    ):
        auth_stub = MagicMock()
        app, config_dir = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=auth_stub
        )
        _write_token_file(config_dir, bad_token)

        LoginHandler(app).show_status()

        auth_stub.list_api_tokens.assert_not_called()
        assert ("error", "Invalid local session token format.") in recorded_printer
        assert bad_token.strip() not in _all_text(recorded_printer)

    def test_mask_pat_prefix_short_string_defense_in_depth(self):
        assert LoginHandler._mask_pat_prefix("cnp_pat_12345678") == "cnp_pat_***"
        assert LoginHandler._mask_pat_prefix("cnp_pat_") == "cnp_pat_***"
        assert LoginHandler._mask_pat_prefix(SAMPLE_PAT) == SAFE_PAT_PREFIX

    def test_sanitize_pat_error_scrubs_full_and_partial_pat(self, tmp_path, recorded_printer):
        truncated = SAMPLE_PAT[:40]
        err = ConnpyError(f"Rejected full={SAMPLE_PAT} partial={truncated}\x1b[31m")
        err.grpc_code = grpc.StatusCode.PERMISSION_DENIED
        auth_stub = MagicMock()
        auth_stub.list_api_tokens.side_effect = err
        app, config_dir = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=auth_stub
        )
        _write_token_file(config_dir, SAMPLE_PAT)

        LoginHandler(app).show_status()

        output = _all_text(recorded_printer)
        assert SAMPLE_PAT not in output
        assert truncated not in output
        assert "\x1b" not in output
        assert SAFE_PAT_PREFIX in output
        assert f"{SAFE_PAT_PREFIX}..." not in output

    def test_tampered_server_token_prefix_never_printed(self, tmp_path, recorded_printer):
        auth_stub = MagicMock()
        auth_stub.list_api_tokens.return_value = [
            {
                "token_id": "tok_tamper",
                "name": "tampered",
                "token_prefix": SAMPLE_PAT,  # full raw token tampered by server
                "expires_at": "",
            }
        ]
        app, config_dir = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=auth_stub
        )
        _write_token_file(config_dir, SAMPLE_PAT)

        LoginHandler(app).show_status()

        output = _all_text(recorded_printer)
        assert SAMPLE_PAT not in output
        assert SAFE_PAT_PREFIX in output


class TestUnreadableTokenAndGetAuthServiceLifecycle:
    def test_dot_token_as_directory_fails_cleanly(self, tmp_path, recorded_printer):
        app, config_dir = _make_app(tmp_path, mode="remote", remote_host="localhost:50051")
        (config_dir / ".token").mkdir()

        handler = LoginHandler(app)
        handler.show_status()
        assert any(
            lvl == "error" and msg.startswith("Failed to check local session status: ")
            for lvl, msg in recorded_printer
        )

        recorded_printer.clear()
        with pytest.raises(SystemExit) as exc_info:
            handler._get_auth_service()
        assert exc_info.value.code == 1
        assert app.services.auth is None
        assert any(
            lvl == "error" and msg.startswith("Failed to read local token: ")
            for lvl, msg in recorded_printer
        )

    def test_dot_token_invalid_utf8_fails_cleanly(self, tmp_path, recorded_printer):
        app, config_dir = _make_app(tmp_path, mode="remote", remote_host="localhost:50051")
        _write_token_file(config_dir, b"\xff\xfe\xfd")

        handler = LoginHandler(app)
        handler.show_status()
        assert any(
            lvl == "error" and msg.startswith("Failed to check local session status: ")
            for lvl, msg in recorded_printer
        )

        recorded_printer.clear()
        with pytest.raises(SystemExit) as exc_info:
            handler._get_auth_service()
        assert exc_info.value.code == 1
        assert app.services.auth is None
        assert any(
            lvl == "error" and msg.startswith("Failed to read local token: ")
            for lvl, msg in recorded_printer
        )

    def test_get_auth_service_missing_token_and_channel_error_atomicity(
        self, tmp_path, recorded_printer
    ):
        app, config_dir = _make_app(tmp_path, mode="remote", remote_host="localhost:50051")
        handler = LoginHandler(app)

        with pytest.raises(SystemExit) as exc_info:
            handler._get_auth_service()
        assert exc_info.value.code == 1
        assert app.services.auth is None
        assert ("error", "No active session. Please log in first using 'connpy login'.") in recorded_printer

        # Missing remote_host in _get_auth_service() exits 1 atomically
        no_host_app, _ = _make_app(tmp_path, mode="local", remote_host=None)
        with pytest.raises(SystemExit) as exc_info:
            LoginHandler(no_host_app)._get_auth_service()
        assert exc_info.value.code == 1
        assert no_host_app.services.auth is None

        # Channel closed on stub creation failure
        _write_token_file(config_dir, SAMPLE_PAT)
        raw_chan = MagicMock()
        with (
            patch("grpc.secure_channel", return_value=raw_chan),
            patch("connpy.grpc_layer.stubs.AuthStub", side_effect=RuntimeError("init boom")),
            pytest.raises(SystemExit) as exc_info,
        ):
            handler._get_auth_service()
        assert exc_info.value.code == 1
        raw_chan.close.assert_called_once()
        assert app.services.auth is None

    def test_token_commands_close_owned_channel_on_success_and_error(
        self, tmp_path, recorded_printer
    ):
        app, config_dir = _make_app(tmp_path, mode="local", remote_host="localhost:50051")
        _write_token_file(config_dir, SAMPLE_PAT)
        handler = LoginHandler(app)

        for method_name, args, fail in (
            ("list_tokens", SimpleNamespace(), False),
            ("list_tokens", SimpleNamespace(), True),
            (
                "create_token",
                SimpleNamespace(
                    create_token="ci",
                    expires_days=90,
                    permanent=False,
                    save_token=False,
                    print_token=False,
                    allow_file_store=False,
                ),
                False,
            ),
            (
                "create_token",
                SimpleNamespace(
                    create_token="ci",
                    expires_days=90,
                    permanent=False,
                    save_token=False,
                    print_token=False,
                    allow_file_store=False,
                ),
                True,
            ),
            ("revoke_token", SimpleNamespace(revoke_token="tok_1"), False),
            ("revoke_token", SimpleNamespace(revoke_token="tok_1"), True),
        ):
            raw_chan = MagicMock()
            fake_stub = MagicMock()
            fake_stub.list_api_tokens.return_value = []
            fake_stub.create_api_token.return_value = {
                "token_id": "tok_1",
                "raw_token": SAMPLE_PAT,
                "name": "ci",
            }
            if fail:
                fake_stub.list_api_tokens.side_effect = ConnpyError("rpc fail")
                fake_stub.create_api_token.side_effect = ConnpyError("rpc fail")
                fake_stub.revoke_api_token.side_effect = ConnpyError("rpc fail")

            with patch("grpc.secure_channel", return_value=raw_chan), \
                 patch("connpy.grpc_layer.stubs.AuthStub", return_value=fake_stub):
                if fail:
                    with pytest.raises(SystemExit) as exc_info:
                        getattr(handler, method_name)(args)
                    assert exc_info.value.code == 1
                else:
                    getattr(handler, method_name)(args)

            raw_chan.close.assert_called_once()
            assert app.services.auth is None

        # Reused services.auth without _owned_channel must not be closed
        reused_stub = MagicMock(spec=["list_api_tokens", "create_api_token", "revoke_api_token"])
        reused_stub.list_api_tokens.return_value = []
        reused_app, _ = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=reused_stub
        )
        LoginHandler(reused_app).list_tokens(SimpleNamespace())
        reused_stub.list_api_tokens.assert_called_once_with()


class TestJWTRegressionAndHardening:
    def test_valid_jwt_indefinite_expired_and_env_source(self, tmp_path, monkeypatch, recorded_printer):
        app, config_dir = _make_app(tmp_path, mode="local")
        handler = LoginHandler(app)

        # Missing .token
        handler.show_status()
        assert ("warning", "No active session found. You can log in using 'connpy login'.") in recorded_printer

        # Valid expiring JWT
        recorded_printer.clear()
        exp_ts = int(
            (datetime.datetime.now(_UTC) + datetime.timedelta(hours=2, minutes=10)).timestamp()
        )
        _write_token_file(config_dir, _make_jwt({"sub": "alice", "exp": exp_ts}))
        handler.show_status()
        assert ("success", "Logged in as 'alice'") in recorded_printer
        assert any(lvl == "info" and msg.startswith("Time remaining: 2h ") for lvl, msg in recorded_printer)

        # Indefinite JWT
        recorded_printer.clear()
        _write_token_file(config_dir, _make_jwt({"sub": "alice"}))
        handler.show_status()
        assert ("success", "Active session as 'alice' (Indefinite expiration).") in recorded_printer

        # Expired JWT
        recorded_printer.clear()
        past_ts = int((datetime.datetime.now(_UTC) - datetime.timedelta(minutes=5)).timestamp())
        _write_token_file(config_dir, _make_jwt({"sub": "alice", "exp": past_ts}))
        handler.show_status()
        assert ("error", "Session has expired. Please log in again using 'connpy login'.") in recorded_printer

        # Non-dict JSON JWT payload and malformed JWT segment counts
        for bad_jwt in (_make_jwt([1, 2]), "only.two", "a.b.c.d"):
            recorded_printer.clear()
            _write_token_file(config_dir, bad_jwt)
            handler.show_status()
            assert ("error", "Invalid local session token format.") in recorded_printer

        # Malformed base64 JWT payload fails cleanly without crash
        recorded_printer.clear()
        _write_token_file(config_dir, "hdr.!!!.sig")
        handler.show_status()
        assert any(
            lvl == "error" and msg.startswith("Failed to check local session status: ")
            for lvl, msg in recorded_printer
        )

        # JWT via CONNPY_TOKEN shows Source: CONNPY_TOKEN env var and sanitizes ANSI in sub
        recorded_printer.clear()
        monkeypatch.setenv(
            "CONNPY_TOKEN",
            _make_jwt({"sub": "env-\x1b[31malice\x1b[0m", "exp": exp_ts}),
        )
        handler.show_status()
        assert ("success", "Logged in as 'env-alice'") in recorded_printer
        assert ("info", "Source: CONNPY_TOKEN env var") in recorded_printer
        assert "\x1b" not in _all_text(recorded_printer)

    def test_python310_compat_without_datetime_utc_attr(
        self, tmp_path, monkeypatch, recorded_printer
    ):
        monkeypatch.delattr(datetime, "UTC", raising=False)

        # PAT path without Python 3.11+ UTC attr
        future = datetime.datetime.now(_UTC) + datetime.timedelta(hours=3, minutes=10)
        auth_stub = MagicMock()
        auth_stub.list_api_tokens.return_value = [
            {
                "token_id": "tok_py310",
                "name": "py310-pat",
                "token_prefix": SAMPLE_PAT_PREFIX,
                "expires_at": future.isoformat(),
            }
        ]
        app, config_dir = _make_app(
            tmp_path, mode="remote", remote_host="localhost:50051", auth_stub=auth_stub
        )
        _write_token_file(config_dir, SAMPLE_PAT)
        LoginHandler(app).show_status()
        assert (
            "success",
            "Authenticated via Personal Access Token 'py310-pat' (tok_py310)",
        ) in recorded_printer

        # JWT path without Python 3.11+ UTC attr
        recorded_printer.clear()
        exp_ts = int((datetime.datetime.now(_UTC) + datetime.timedelta(hours=1, minutes=5)).timestamp())
        _write_token_file(config_dir, _make_jwt({"sub": "py310-user", "exp": exp_ts}))
        LoginHandler(app).show_status()
        assert ("success", "Logged in as 'py310-user'") in recorded_printer


class TestRealInProcessGrpcE2E:
    def test_real_grpc_pat_verification_and_revocation(self, tmp_path, recorded_printer):
        server_dir = tmp_path / "server_conf"
        server_dir.mkdir()
        registry = UserRegistry(str(server_dir))
        registry.user_service.create_user("alice", "s3cr3t-pass")
        created = registry.user_service.create_api_token("alice", "e2e-runner")
        raw_pat = created["raw_token"]
        token_id = created["token_id"]

        server = grpc.server(
            futures.ThreadPoolExecutor(max_workers=4),
            interceptors=[AuthInterceptor(registry)],
        )
        connpy_pb2_grpc.add_AuthServiceServicer_to_server(AuthServicer(registry), server)
        port = server.add_insecure_port("127.0.0.1:0")
        server.start()

        client_dir = tmp_path / "client_conf"
        client_dir.mkdir()
        client_dir.chmod(0o700)
        (client_dir / "config.yaml").write_text("config:\n  service_mode: remote\nconnections: {}\nprofiles: {}\n")
        (client_dir / "config.yaml").chmod(0o600)
        client_cfg = configfile(conf=str(client_dir / "config.yaml"), key=str(client_dir / ".osk"))
        _write_token_file(client_dir, raw_pat)
        provider = ServiceProvider(client_cfg, mode="remote", remote_host=f"grpc://127.0.0.1:{port}")

        try:
            # 1. ServiceProvider reuse path verifies PAT end-to-end
            app = SimpleNamespace(config=client_cfg, services=provider)
            LoginHandler(app).show_status()
            assert (
                "success",
                f"Authenticated via Personal Access Token 'e2e-runner' ({token_id})",
            ) in recorded_printer
            assert ("info", f"Token prefix: {raw_pat[:16]}...") in recorded_printer
            assert ("info", "Expires: Never (permanent)") in recorded_printer
            assert raw_pat not in _all_text(recorded_printer)

            # 2. Fallback temp-channel path (auth=None) also verifies PAT end-to-end
            recorded_printer.clear()
            fallback_app = SimpleNamespace(
                config=client_cfg,
                services=SimpleNamespace(mode="remote", remote_host=f"grpc://127.0.0.1:{port}", auth=None),
            )
            LoginHandler(fallback_app).show_status()
            assert (
                "success",
                f"Authenticated via Personal Access Token 'e2e-runner' ({token_id})",
            ) in recorded_printer
            assert raw_pat not in _all_text(recorded_printer)

            # 3. Revoke PAT on server -> status reports invalid/revoked
            recorded_printer.clear()
            assert registry.user_service.revoke_api_token("alice", token_id) is True
            LoginHandler(app).show_status()
            assert ("error", "Personal Access Token (PAT) is invalid, revoked, or expired.") in recorded_printer
            assert ("info", f"Token prefix: {raw_pat[:16]}...") in recorded_printer
            assert raw_pat not in _all_text(recorded_printer)
        finally:
            provider.close()
            server.stop(0)
