import base64
import datetime
import getpass
import json
import os
import re
import sys
from contextlib import suppress

from .. import printer
from ..auth_utils import sanitize_log_message
from ..services.exceptions import ConnpyError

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

    def _resolve_local_token(self) -> tuple[str | None, str | None]:
        """Resolve token with precedence: CONNPY_TOKEN env var -> <defaultdir>/.token."""
        env_token = os.environ.get("CONNPY_TOKEN")
        if env_token is not None and env_token.strip():
            return (env_token.strip(), "CONNPY_TOKEN env var")

        token_path = os.path.join(self.app.config.defaultdir, ".token")
        if os.path.exists(token_path):
            with open(token_path, encoding="utf-8") as f:
                file_token = f.read().strip()
            if file_token:
                return (file_token, token_path)
        return (None, None)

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

        try:
            if auth_stub is None:
                remote_host = self._resolve_remote_host()
                if not remote_host:
                    return ("no_remote", None, None)

                import grpc

                from ..grpc_layer.stubs import AuthClientInterceptor, AuthStub

                temp_channel = grpc.insecure_channel(remote_host)
                intercepted = grpc.intercept_channel(
                    temp_channel,
                    AuthClientInterceptor(lambda: token),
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
            return self._classify_pat_error(exc, token, safe_prefix)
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

    def login(self, args):
        # Handle token management actions first
        if getattr(args, "create_token", None):
            return self.create_token(args)
        if getattr(args, "list_tokens", False):
            return self.list_tokens(args)
        if getattr(args, "revoke_token", None):
            return self.revoke_token(args)

        if getattr(args, "status", False):
            return self.show_status()

        if self.app.services.mode != "remote":
            printer.warning(
                "Note: Your current configuration is set to local mode. "
                "Logging in will save credentials, but they will only apply when service-mode is set to 'remote'."
            )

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

        # Make the gRPC login call via self.app.services.auth stub
        # We need to make sure auth is initialized in remote mode.
        # If we are in local mode, self.app.services.auth is not initialized on ServiceProvider.
        # Let's instantiate it dynamically if it's not present.
        auth_service = getattr(self.app.services, "auth", None)
        owned_channel = None
        if not auth_service:
            remote_host = self._resolve_remote_host()
            if not remote_host:
                printer.error("Remote host is not configured. Run 'connpy config --remote HOST:PORT' first.")
                sys.exit(1)
            import grpc

            from ..grpc_layer.stubs import AuthStub

            try:
                owned_channel = grpc.insecure_channel(remote_host)
                auth_service = AuthStub(owned_channel, remote_host=remote_host)
            except Exception as e:  # noqa: BLE001
                if owned_channel is not None:
                    with suppress(Exception):
                        owned_channel.close()
                printer.error(f"Failed to connect to remote server for login: {e}")
                sys.exit(1)

        try:
            res = auth_service.login(username, password)
            token = res["token"]

            # Save token to ~/.config/conn/.token
            token_path = os.path.join(self.app.config.defaultdir, ".token")
            with open(token_path, "w", encoding="utf-8") as f:
                f.write(token)
            os.chmod(token_path, 0o600)

            printer.success(f"Logged in successfully as '{username}'. Session expires in 8 hours.")
            if (os.environ.get("CONNPY_TOKEN") or "").strip():
                printer.warning(
                    "Note: CONNPY_TOKEN environment variable is set and takes precedence over ~/.config/conn/.token."
                )
        except ConnpyError as e:
            printer.error(f"Login failed: {e}")
            sys.exit(1)
        except Exception as e:
            printer.error(f"Login failed with unexpected error: {e}")
            sys.exit(1)
        finally:
            if owned_channel is not None:
                with suppress(Exception):
                    owned_channel.close()

    def logout(self, args):
        token_path = os.path.join(self.app.config.defaultdir, ".token")
        if os.path.exists(token_path):
            try:
                os.remove(token_path)
                printer.success("Logged out successfully. Local session cleared.")
            except Exception as e:
                printer.error(f"Failed to clear session: {e}")
                sys.exit(1)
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

    def _get_auth_service(self):
        """Gets an authenticated auth service stub, reusing existing or creating one."""
        auth_service = getattr(self.app.services, "auth", None)
        if not auth_service:
            remote_host = self._resolve_remote_host()
            if not remote_host:
                printer.error("Remote host is not configured. Run 'connpy config --remote HOST:PORT' first.")
                sys.exit(1)

            try:
                session_token, _ = self._resolve_local_token()
            except (OSError, UnicodeDecodeError) as e:
                printer.error(f"Failed to read local token: {sanitize_log_message(str(e))}")
                sys.exit(1)

            if not session_token:
                printer.error("No active session. Please log in first using 'connpy login'.")
                sys.exit(1)

            import grpc

            from ..grpc_layer.stubs import AuthClientInterceptor, AuthStub

            raw_channel = None
            try:
                raw_channel = grpc.insecure_channel(remote_host)
                interceptor = AuthClientInterceptor(lambda: session_token)
                channel = grpc.intercept_channel(raw_channel, interceptor)
                auth_service = AuthStub(channel, remote_host=remote_host)
                auth_service._owned_channel = raw_channel
            except Exception as e:  # noqa: BLE001
                if raw_channel is not None:
                    with suppress(Exception):
                        raw_channel.close()
                printer.error(f"Failed to connect to remote server: {sanitize_log_message(str(e))}")
                sys.exit(1)
        return auth_service

    def create_token(self, args):
        auth_service = self._get_auth_service()
        name = args.create_token
        expires_days = getattr(args, "expires_days", 0) or 0

        try:
            result = auth_service.create_api_token(name, expires_in_days=expires_days)
            printer.success(f"API token '{name}' created successfully.")
            printer.warning("⚠  Copy this token now. It will NOT be shown again:")
            printer.data("Token", result["raw_token"])
            printer.info(f"Token ID: {result['token_id']}")
            if expires_days > 0:
                printer.info(f"Expires in: {expires_days} days")
            else:
                printer.info("Expires: Never (permanent)")
        except ConnpyError as e:
            printer.error(f"Failed to create token: {e}")
            sys.exit(1)
        except Exception as e:
            printer.error(f"Failed to create token: {e}")
            sys.exit(1)
        finally:
            self._close_owned_channel(auth_service)

    def list_tokens(self, args):
        auth_service = self._get_auth_service()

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
        auth_service = self._get_auth_service()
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
