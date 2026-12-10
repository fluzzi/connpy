import base64
import datetime
import getpass
import json
import os
import re
import sys
from contextlib import suppress

from .. import printer
from ..auth_token_store import (
    InsecureKeyringError,
    TokenStore,
    TokenStoreError,
    resolve_allow_insecure_legacy,
)
from ..auth_utils import sanitize_log_message
from ..grpc_layer import tls
from ..services.exceptions import ConnpyError, InvalidConfigurationError

_UTC = datetime.timezone.utc  # noqa: UP017
_PAT_TOKEN_RE = re.compile(r"^cnp_pat_[0-9a-f]{64}$")
_PAT_SUBSTRING_RE = re.compile(r"cnp_pat_[A-Za-z0-9_-]+")

_NON_VERIFIED_PAT_STATUS_MAP: dict[str, tuple[str, str, str | None]] = {
    "unauthenticated": (
        "error",
        "Personal Access Token (PAT) is invalid, revoked, or expired.",
        None,
    ),
    "permission_denied": (
        "warning",
        "Personal Access Token (PAT) is configured, but the server denied permission to verify token metadata.",
        "Server response",
    ),
    "local_mode": (
        "success",
        "Personal Access Token (PAT) configured locally (service-mode is 'local'; remote verification skipped).",
        None,
    ),
    "no_remote": (
        "success",
        "Personal Access Token (PAT) configured locally (no remote host configured to verify).",
        None,
    ),
    "unavailable": (
        "success",
        "Personal Access Token (PAT) configured locally (offline — could not verify with remote server).",
        "Remote verification skipped",
    ),
    "server_error": (
        "warning",
        "Personal Access Token (PAT) is configured locally, but remote verification returned a server error.",
        "Server error",
    ),
}


class LoginHandler:
    """CLI handler for login, logout, session status, and API token commands."""

    _UTC = _UTC
    _PAT_TOKEN_RE = _PAT_TOKEN_RE
    _PAT_SUBSTRING_RE = _PAT_SUBSTRING_RE

    def __init__(self, app):
        self.app = app

    def dispatch(self, args):
        action = getattr(args, "action", None)
        if action == "login":
            return self.login(args)
        elif action == "logout":
            return self.logout(args)
        else:
            printer.error(f"Unknown action: {action}")
            sys.exit(1)

    def _allow_insecure_legacy(self, args=None) -> bool:
        return resolve_allow_insecure_legacy(args=args, app=self.app)

    def _resolve_local_token(self) -> tuple[str | None, str | None]:
        """Resolve token with precedence: CONNPY_TOKEN -> OS keyring -> 0o600 .token."""
        store = TokenStore.for_config(self.app.config)
        return store.resolve_token_with_source(self._resolve_remote_host())

    @staticmethod
    def _mask_pat_prefix(token: str) -> str:
        """Return a safe masked prefix for a PAT without exposing the full secret."""
        if len(token) >= 32 and token.startswith("cnp_pat_"):
            return f"{token[:16]}..."
        return "cnp_pat_***"

    @staticmethod
    def _sanitize_pat_error(message: str, raw_token: str, safe_prefix: str) -> str:
        """Scrub exact or partial PAT strings and control/ANSI chars from an error."""
        text = str(message) if message is not None else ""
        if raw_token:
            text = text.replace(raw_token, safe_prefix)

        def _replace_match(match: re.Match[str]) -> str:
            end = match.end()
            if (
                safe_prefix.endswith("...")
                and match.group(0) == safe_prefix[:-3]
                and text[end : end + 3] == "..."
            ):
                return match.group(0)
            return safe_prefix

        text = _PAT_SUBSTRING_RE.sub(_replace_match, text)
        return sanitize_log_message(text)

    def _resolve_remote_host(self) -> str | None:
        """Resolve configured remote_host from active services or config dict."""
        remote_host = getattr(self.app.services, "remote_host", None)
        if not remote_host:
            cfg = getattr(self.app.config, "config", None)
            if isinstance(cfg, dict):
                remote_host = cfg.get("remote_host")
        if isinstance(remote_host, str):
            remote_host = remote_host.strip()
        return remote_host or None

    def _classify_pat_error(
        self, exc: Exception, raw_token: str, safe_prefix: str
    ) -> tuple[str, None, str]:
        """Classify a PAT verification error into a normalized state tuple."""
        raw_details = None
        if callable(getattr(exc, "details", None)):
            with suppress(Exception):
                raw_details = exc.details()
        raw_msg = raw_details if raw_details else str(exc)
        safe_err = self._sanitize_pat_error(raw_msg, raw_token, safe_prefix)

        grpc_code = getattr(exc, "grpc_code", None)
        if grpc_code is None and callable(getattr(exc, "code", None)):
            with suppress(Exception):
                grpc_code = exc.code()

        if grpc_code is not None:
            import grpc

            if grpc_code == grpc.StatusCode.UNAUTHENTICATED:
                return ("unauthenticated", None, safe_err)
            if grpc_code == grpc.StatusCode.PERMISSION_DENIED:
                return ("permission_denied", None, safe_err)
            if grpc_code in (grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.DEADLINE_EXCEEDED):
                return ("unavailable", None, safe_err)
            return ("server_error", None, safe_err)

        lower_msg = safe_err.lower()
        if any(
            marker in lower_msg
            for marker in (
                "unauthenticated",
                "invalid or expired token",
                "authorization token is missing",
                "authentication required",
            )
        ):
            return ("unauthenticated", None, safe_err)
        if any(
            marker in lower_msg
            for marker in (
                "connection refused",
                "failed to connect",
                "timed out",
                "deadline exceeded",
                "unavailable",
            )
        ) or isinstance(exc, (TimeoutError, ConnectionError)):
            return ("unavailable", None, safe_err)
        return ("server_error", None, safe_err)

    def _verify_pat_remote(
        self, token: str, timeout: float = 5.0
    ) -> tuple[str, list[dict] | None, str | None]:
        """Verify a PAT against the remote server when service-mode is 'remote'."""
        if getattr(self.app.services, "mode", "local") != "remote":
            return ("local_mode", None, None)

        safe_prefix = self._mask_pat_prefix(token)
        auth_stub = getattr(self.app.services, "auth", None)
        temp_channel = None
        endpoint = None

        try:
            if auth_stub is None:
                remote_host = self._resolve_remote_host()
                if not remote_host:
                    return ("no_remote", None, None)

                from ..grpc_layer.stubs import AuthStub

                intercepted, temp_channel, endpoint = tls.build_client_channel(
                    remote_host,
                    config=self.app.config,
                    token_provider=lambda: token,
                    allow_insecure_legacy=self._allow_insecure_legacy(),
                )
                auth_stub = AuthStub(intercepted, remote_host=remote_host)

            try:
                tokens = auth_stub.list_api_tokens(timeout=timeout)
            except TypeError as te:
                if "timeout" in str(te) and "unexpected keyword" in str(te):
                    tokens = auth_stub.list_api_tokens()
                else:
                    raise
            return ("verified", tokens, None)
        except Exception as exc:  # noqa: BLE001
            state, none_val, err_msg = self._classify_pat_error(exc, token, safe_prefix)
            if state == "unavailable" and endpoint is not None:
                err_msg = tls.format_tls_error_hint(err_msg, endpoint)
            return (state, none_val, err_msg)
        finally:
            if temp_channel is not None:
                with suppress(Exception):
                    temp_channel.close()

    @classmethod
    def _print_pat_expiration(
        cls, expires_at: object, token: str = "", safe_prefix: str = "cnp_pat_***"
    ) -> None:
        """Render PAT expiration metadata with UTC conversion and ISO fallback."""
        if not expires_at or (isinstance(expires_at, str) and not expires_at.strip()):
            printer.info("Expires: Never (permanent)")
            return

        if not isinstance(expires_at, str):
            safe_exp = cls._sanitize_pat_error(str(expires_at), token, safe_prefix)
            printer.info(f"Expires at: {safe_exp}")
            return

        raw_exp = expires_at.strip()
        iso_exp = raw_exp[:-1] + "+00:00" if raw_exp.endswith(("Z", "z")) else raw_exp
        try:
            exp_dt = datetime.datetime.fromisoformat(iso_exp)
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=_UTC)
            remaining = (exp_dt - datetime.datetime.now(_UTC)).total_seconds()
            utc_str = exp_dt.astimezone(_UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        except (ValueError, TypeError, OverflowError):
            safe_exp = cls._sanitize_pat_error(str(expires_at), token, safe_prefix)
            printer.info(f"Expires at: {safe_exp}")
            return

        if remaining <= 0:
            printer.warning("Time remaining: expired (clock skew or pending expiry)")
        else:
            total_minutes = int(remaining // 60)
            days, rem_minutes = divmod(total_minutes, 24 * 60)
            hours, minutes = divmod(rem_minutes, 60)
            rem_str = f"{days}d {hours}h {minutes}m" if days > 0 else f"{hours}h {minutes}m"
            printer.info(f"Time remaining: {rem_str}")

        printer.info(f"Expires at: {utc_str}")

    def _render_pat_status(self, token: str, source: str) -> None:
        """Validate, verify, and display status for a Personal Access Token."""
        if not _PAT_TOKEN_RE.fullmatch(token):
            printer.error("Invalid local session token format.")
            return

        safe_prefix = self._mask_pat_prefix(token)
        state, tokens, err_msg = self._verify_pat_remote(token, timeout=5.0)

        if state == "verified":
            matches = [
                t
                for t in (tokens or [])
                if isinstance(t, dict) and t.get("token_prefix") == token[:16]
            ]
            if len(matches) == 1:
                matched = matches[0]
                tok_name = self._sanitize_pat_error(
                    str(matched.get("name") or "unknown"), token, safe_prefix
                )
                tok_id = self._sanitize_pat_error(
                    str(matched.get("token_id") or "unknown"), token, safe_prefix
                )
                printer.success(
                    f"Authenticated via Personal Access Token '{tok_name}' ({tok_id})"
                )
                printer.info(f"Token prefix: {safe_prefix}")
                printer.info(f"Source: {source}")
                self._print_pat_expiration(
                    matched.get("expires_at"), token=token, safe_prefix=safe_prefix
                )
            else:
                printer.success(
                    "Authenticated via Personal Access Token (PAT) (verified with server)."
                )
                printer.info(f"Token prefix: {safe_prefix}")
                printer.info(f"Source: {source}")
            return

        level, headline, detail_label = _NON_VERIFIED_PAT_STATUS_MAP.get(
            state, _NON_VERIFIED_PAT_STATUS_MAP["server_error"]
        )
        getattr(printer, level)(headline)
        printer.info(f"Token prefix: {safe_prefix}")
        printer.info(f"Source: {source}")
        if detail_label and err_msg:
            printer.warning(f"{detail_label}: {err_msg}")

    @staticmethod
    def _render_jwt_status(token: str, source: str) -> None:
        """Decode and display status for a 3-part local JWT session token."""
        try:
            parts = token.split(".")
            if len(parts) != 3:
                printer.error("Invalid local session token format.")
                return

            payload_b64 = parts[1]
            payload_b64 += "=" * ((4 - len(payload_b64) % 4) % 4)
            payload_bytes = base64.urlsafe_b64decode(payload_b64)
            payload = json.loads(payload_bytes.decode("utf-8"))
            if not isinstance(payload, dict):
                printer.error("Invalid local session token format.")
                return

            raw_sub = payload.get("sub")
            username = sanitize_log_message(str(raw_sub)) if raw_sub is not None else None
            exp = payload.get("exp")

            if not exp:
                printer.success(f"Active session as '{username}' (Indefinite expiration).")
                if source == "CONNPY_TOKEN env var":
                    printer.info(f"Source: {source}")
                return

            now = datetime.datetime.now(_UTC).timestamp()
            if now > exp:
                printer.error("Session has expired. Please log in again using 'connpy login'.")
                if source == "CONNPY_TOKEN env var":
                    printer.info(f"Source: {source}")
                return

            remaining = exp - now
            hours = int(remaining // 3600)
            minutes = int((remaining % 3600) // 60)

            printer.success(f"Logged in as '{username}'")
            printer.info(f"Time remaining: {hours}h {minutes}m")

            exp_dt = datetime.datetime.fromtimestamp(exp, _UTC)
            printer.info(f"Expires at: {exp_dt.strftime('%Y-%m-%d %H:%M:%S UTC')}")
            if source == "CONNPY_TOKEN env var":
                printer.info(f"Source: {source}")
        except (ValueError, TypeError, UnicodeDecodeError, OverflowError, OSError) as e:
            printer.error(f"Failed to check local session status: {sanitize_log_message(str(e))}")

    @staticmethod
    def _close_owned_channel(auth_service) -> None:
        """Close temporary gRPC channel created by _get_auth_service if present."""
        owned = getattr(auth_service, "_owned_channel", None)
        if owned is not None:
            with suppress(Exception):
                owned.close()

    def _validate_login_args(self, args) -> None:
        create_raw = getattr(args, "create_token", None)
        revoke_raw = getattr(args, "revoke_token", None)
        has_create = create_raw is not None
        has_list = bool(getattr(args, "list_tokens", False))
        has_revoke = revoke_raw is not None
        has_status = bool(getattr(args, "status", False))
        has_with_token = bool(getattr(args, "with_token", False))
        has_username = bool(getattr(args, "username", None))

        action_count = sum([has_create, has_list, has_revoke, has_status, has_with_token])
        if action_count > 1:
            printer.error("Conflicting login action flags specified.")
            sys.exit(2)

        if has_create and not str(create_raw).strip():
            printer.error("Token name cannot be empty.")
            sys.exit(2)
        if has_revoke and not str(revoke_raw).strip():
            printer.error("Token ID cannot be empty.")
            sys.exit(2)

        if has_with_token and has_username:
            printer.error("Positional username cannot be used with --with-token.")
            sys.exit(2)
        if (has_create or has_list or has_revoke or has_status) and has_username:
            printer.error("Positional username cannot be combined with token/status actions.")
            sys.exit(2)

        save_token = bool(getattr(args, "save_token", False))
        print_token = bool(getattr(args, "print_token", False))
        permanent = bool(getattr(args, "permanent", False))
        expires_days = getattr(args, "expires_days", None)
        allow_file_store = bool(getattr(args, "allow_file_store", False))

        if not has_create and (save_token or print_token or permanent or expires_days is not None):
            printer.error("--save, --print, --permanent, and --expires-days are only valid with --create-token.")
            sys.exit(2)

        if allow_file_store and (has_status or has_list or has_revoke or (has_create and not save_token)):
            printer.error(
                "--allow-file-store is only valid when storing credentials (login, --with-token, or --create-token --save)."
            )
            sys.exit(2)

        if has_create:
            if permanent and expires_days is not None:
                printer.error("--permanent and --expires-days cannot be used together.")
                sys.exit(2)
            if expires_days is not None and expires_days <= 0:
                printer.error("--expires-days must be a positive integer.")
                sys.exit(2)

    def _login_with_stdin_token(self, args) -> None:
        allow_file_store = bool(getattr(args, "allow_file_store", False))
        remote_host = self._resolve_remote_host()
        store = TokenStore.for_config(self.app.config)

        try:
            store.preflight_save_target(allow_file_store=allow_file_store)
        except InsecureKeyringError as exc:
            printer.error(str(exc))
            sys.exit(1)

        raw_stdin = sys.stdin.read()
        token = raw_stdin.strip() if isinstance(raw_stdin, str) else ""
        if not token or any(ord(ch) < 32 or ord(ch) == 127 for ch in token):
            printer.error("Invalid or empty token provided on stdin.")
            sys.exit(1)

        try:
            target = store.save_token(token, remote_host, allow_file_store=allow_file_store)
        except TokenStoreError as exc:
            printer.error(f"Failed to store token: {sanitize_log_message(str(exc))}")
            sys.exit(1)

        printer.success(f"Token saved to {target}.")
        if (os.environ.get("CONNPY_TOKEN") or "").strip():
            printer.warning(
                "Note: CONNPY_TOKEN environment variable is set and takes precedence over persisted credentials."
            )

    def login(self, args):
        self._validate_login_args(args)

        if getattr(args, "create_token", None) is not None:
            return self.create_token(args)
        if getattr(args, "list_tokens", False):
            return self.list_tokens(args)
        if getattr(args, "revoke_token", None) is not None:
            return self.revoke_token(args)
        if getattr(args, "status", False):
            return self.show_status()
        if getattr(args, "with_token", False):
            return self._login_with_stdin_token(args)

        if self.app.services.mode != "remote":
            printer.warning(
                "Note: Your current configuration is set to local mode. "
                "Logging in will save credentials, but they will only apply when service-mode is set to 'remote'."
            )

        allow_file_store = bool(getattr(args, "allow_file_store", False))
        remote_host = self._resolve_remote_host()
        store = TokenStore.for_config(self.app.config)
        try:
            store.preflight_save_target(allow_file_store=allow_file_store)
        except InsecureKeyringError as exc:
            printer.error(str(exc))
            sys.exit(1)

        username = getattr(args, "username", None)
        if not username:
            try:
                username = input("Username: ").strip()
                if not username:
                    printer.error("Username cannot be empty.")
                    sys.exit(1)
            except (KeyboardInterrupt, EOFError):
                printer.warning("\nOperation cancelled.")
                sys.exit(130)

        try:
            password = getpass.getpass("Password: ")
            if not password:
                printer.error("Password cannot be empty.")
                sys.exit(1)
        except (KeyboardInterrupt, EOFError):
            printer.warning("\nOperation cancelled.")
            sys.exit(130)

        auth_service = getattr(self.app.services, "auth", None)
        owned_channel = None
        endpoint = None
        if not auth_service:
            if not remote_host:
                printer.error("Remote host is not configured. Run 'connpy config --remote HOST:PORT' first.")
                sys.exit(1)
            from ..grpc_layer.stubs import AuthStub

            try:
                channel, owned_channel, endpoint = tls.build_client_channel(
                    remote_host,
                    config=self.app.config,
                    allow_insecure_legacy=self._allow_insecure_legacy(args),
                )
                auth_service = AuthStub(channel, remote_host=remote_host)
            except Exception as e:  # noqa: BLE001
                if owned_channel is not None:
                    with suppress(Exception):
                        owned_channel.close()
                hinted = tls.format_tls_error_hint(str(e), endpoint)
                printer.error(f"Failed to connect to remote server for login: {hinted}")
                sys.exit(1)

        try:
            res = auth_service.login(username, password)
            token = res["token"]
            store.save_token(token, remote_host, allow_file_store=allow_file_store)

            printer.success(f"Logged in successfully as '{username}'. Session expires in 12 hours.")
            if (os.environ.get("CONNPY_TOKEN") or "").strip():
                printer.warning(
                    "Note: CONNPY_TOKEN environment variable is set and takes precedence over ~/.config/conn/.token."
                )
        except ConnpyError as e:
            hinted = tls.format_tls_error_hint(str(e), endpoint)
            printer.error(f"Login failed: {hinted}")
            sys.exit(1)
        except Exception as e:
            hinted = tls.format_tls_error_hint(str(e), endpoint)
            printer.error(f"Login failed with unexpected error: {hinted}")
            sys.exit(1)
        finally:
            if owned_channel is not None:
                with suppress(Exception):
                    owned_channel.close()

    def logout(self, args):
        remote_host = self._resolve_remote_host()
        store = TokenStore.for_config(self.app.config)
        try:
            res = store.clear_credentials(remote_host)
        except TokenStoreError as e:
            printer.error(f"Failed to clear session: {sanitize_log_message(str(e))}")
            sys.exit(1)

        if res.get("keyring") or res.get("file"):
            printer.success("Logged out successfully. Local session cleared.")
        else:
            printer.info("No active session found (already logged out).")

        if (os.environ.get("CONNPY_TOKEN") or "").strip():
            printer.info(
                "Note: CONNPY_TOKEN environment variable is still set and will continue to authenticate remote requests until unset."
            )

    def show_status(self):
        try:
            token, source = self._resolve_local_token()
        except Exception as e:  # noqa: BLE001
            printer.error(f"Failed to check local session status: {sanitize_log_message(str(e))}")
            return

        if not token:
            printer.warning("No active session found. You can log in using 'connpy login'.")
            return

        if token.startswith("cnp_pat_"):
            self._render_pat_status(token, source or "")
            return

        self._render_jwt_status(token, source or "")

    def _get_auth_service(self, args=None):
        """Gets an authenticated auth service stub, reusing existing or creating one."""
        auth_service = getattr(self.app.services, "auth", None)
        if not auth_service:
            remote_host = self._resolve_remote_host()
            if not remote_host:
                printer.error("Remote host is not configured. Run 'connpy config --remote HOST:PORT' first.")
                sys.exit(1)

            try:
                session_token, _ = self._resolve_local_token()
            except (ConnpyError, OSError, UnicodeDecodeError) as e:
                printer.error(f"Failed to read local token: {sanitize_log_message(str(e))}")
                sys.exit(1)

            if not session_token:
                printer.error("No active session. Please log in first using 'connpy login'.")
                sys.exit(1)

            from ..grpc_layer.stubs import AuthStub

            raw_channel = None
            endpoint = None
            try:
                channel, raw_channel, endpoint = tls.build_client_channel(
                    remote_host,
                    config=self.app.config,
                    token_provider=lambda: session_token,
                    allow_insecure_legacy=self._allow_insecure_legacy(args),
                )
                auth_service = AuthStub(channel, remote_host=remote_host)
                auth_service._owned_channel = raw_channel
                auth_service._endpoint = endpoint
            except Exception as e:  # noqa: BLE001
                if raw_channel is not None:
                    with suppress(Exception):
                        raw_channel.close()
                hinted = tls.format_tls_error_hint(str(e), endpoint)
                printer.error(f"Failed to connect to remote server: {hinted}")
                sys.exit(1)
        return auth_service

    def create_token(self, args):
        name = args.create_token
        if not isinstance(name, str) or not name.strip():
            printer.error("Token name cannot be empty.")
            sys.exit(2)

        permanent = bool(getattr(args, "permanent", False))
        raw_expires = getattr(args, "expires_days", None)
        if permanent and raw_expires is not None:
            printer.error("--permanent and --expires-days cannot be used together.")
            sys.exit(2)
        if raw_expires is not None and raw_expires <= 0:
            printer.error("--expires-days must be a positive integer.")
            sys.exit(2)

        expires_days = 0 if permanent else (raw_expires if raw_expires is not None else 90)
        save_token = bool(getattr(args, "save_token", False))
        print_token = bool(getattr(args, "print_token", False))
        allow_file_store = bool(getattr(args, "allow_file_store", False))

        store = TokenStore.for_config(self.app.config)
        if save_token:
            try:
                store.preflight_save_target(allow_file_store=allow_file_store)
            except InsecureKeyringError as exc:
                printer.error(str(exc))
                sys.exit(1)

        auth_service = self._get_auth_service(args=args)
        endpoint = getattr(auth_service, "_endpoint", None)
        if endpoint is None:
            remote_host = self._resolve_remote_host()
            if remote_host:
                with suppress(InvalidConfigurationError):
                    endpoint = tls.parse_grpc_endpoint(
                        remote_host,
                        allow_insecure_legacy=self._allow_insecure_legacy(args),
                    )

        try:
            result = auth_service.create_api_token(name, expires_in_days=expires_days)
            save_target = None
            if save_token:
                remote_host = self._resolve_remote_host()
                try:
                    save_target = store.save_token(
                        result["raw_token"],
                        remote_host,
                        allow_file_store=allow_file_store,
                    )
                except Exception as save_exc:  # noqa: BLE001
                    safe_save_err = sanitize_log_message(str(save_exc), secrets=(result["raw_token"],))
                    try:
                        auth_service.revoke_api_token(result["token_id"])
                    except Exception as revoke_exc:  # noqa: BLE001
                        safe_rev_err = sanitize_log_message(
                            str(revoke_exc), secrets=(result["raw_token"],)
                        )
                        printer.error(
                            f"Failed to save token locally ({safe_save_err}) AND failed to revoke token "
                            f"'{result['token_id']}' on server ({safe_rev_err}). Revoke '{result['token_id']}' manually."
                        )
                        sys.exit(1)
                    printer.error(
                        f"Failed to save token locally ({safe_save_err}); token '{result['token_id']}' was rolled back and revoked."
                    )
                    sys.exit(1)

            printer.success(f"API token '{name}' created successfully.")
            if (not save_token) or print_token:
                printer.warning("⚠  Copy this token now. It will NOT be shown again:")
                printer.data("Token", result["raw_token"])
            else:
                printer.info(
                    f"Token saved securely to {save_target} (suppressed from output; pass --print to display)."
                )
            printer.info(f"Token ID: {result['token_id']}")
            if expires_days > 0:
                printer.info(f"Expires in: {expires_days} days")
            else:
                printer.info("Expires: Never (permanent)")
        except ConnpyError as e:
            printer.error(f"Failed to create token: {tls.format_tls_error_hint(str(e), endpoint)}")
            sys.exit(1)
        except Exception as e:
            printer.error(f"Failed to create token: {tls.format_tls_error_hint(str(e), endpoint)}")
            sys.exit(1)
        finally:
            self._close_owned_channel(auth_service)

    def list_tokens(self, args):
        auth_service = self._get_auth_service(args=args)

        try:
            tokens = auth_service.list_api_tokens()
            if not tokens:
                printer.info("No API tokens found.")
                return

            import yaml

            # Clean up empty strings from protobuf defaults
            cleaned = []
            for t in tokens:
                cleaned.append({
                    "token_id": t["token_id"],
                    "name": t["name"],
                    "prefix": t["token_prefix"],
                    "created": t["created_at"] or "N/A",
                    "last_used": t["last_used_at"] or "Never",
                    "expires": t["expires_at"] or "Never",
                })
            yaml_str = yaml.dump(cleaned, sort_keys=False, default_flow_style=False)
            printer.data("API Tokens", yaml_str)
        except ConnpyError as e:
            printer.error(f"Failed to list tokens: {e}")
            sys.exit(1)
        except Exception as e:
            printer.error(f"Failed to list tokens: {e}")
            sys.exit(1)
        finally:
            self._close_owned_channel(auth_service)

    def revoke_token(self, args):
        auth_service = self._get_auth_service(args=args)
        token_id = args.revoke_token

        try:
            auth_service.revoke_api_token(token_id)
            printer.success(f"Token '{token_id}' revoked successfully.")
        except ConnpyError as e:
            printer.error(f"Failed to revoke token: {e}")
            sys.exit(1)
        except Exception as e:
            printer.error(f"Failed to revoke token: {e}")
            sys.exit(1)
        finally:
            self._close_owned_channel(auth_service)
